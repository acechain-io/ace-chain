//! Network message types for gossipsub communication.

use ace_runtime::config::MAX_P2P_MESSAGE_BYTES;
use ace_runtime::crypto::sig_algo::{SignatureAlgorithm, TaggedSignature};
use ace_runtime::types::block::{Block, BlockHeader};
use ace_runtime::types::block::{DecryptionResponse, EncryptedEnvelope, EncryptedLaneResolution};
use ace_runtime::types::capability::CommitteeApprovalMessage;
use ace_runtime::types::finality::{
    BtcHardFinalityAttestation, BtcHardFinalityCertificate, BtcPayoutFinalityCertificate,
    FinalityCertificate, FinalityState, PhaseBFinalityAttestation, PhaseBFinalityCertificate,
};
use ace_runtime::types::transaction::Transaction;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Arc;

use crate::config::{
    TOPIC_BLOCKS, TOPIC_COMMITTEE, TOPIC_FINALITY, TOPIC_MEV_ACE, TOPIC_PRECOMMITS, TOPIC_PREVOTES,
    TOPIC_PROPOSALS, TOPIC_SYNC, TOPIC_TAKEOVER, TOPIC_TRANSACTIONS, TOPIC_VADAR,
};
use crate::takeover::IdentityTakeoverMsg;

/// A block proposal for Tendermint consensus.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkProposal {
    pub height: u64,
    pub round: u32,
    pub block: Block,
    /// If re-proposing a previously locked block, the round in which it was locked.
    pub valid_round: Option<u32>,
    pub proposer: [u8; 32],
    pub signature: TaggedSignature,
    pub chain_id: u32,
}

/// A compact block proposal that carries only tx hashes instead of full
/// transactions.  Receivers reconstruct the full block from their local
/// mempool and request any missing transactions via the TxFetch protocol.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompactNetworkProposal {
    pub height: u64,
    pub round: u32,
    pub header: BlockHeader,
    /// Ordered list of canonical transaction identifiers for mempool lookup.
    pub tx_hashes: Vec<[u8; 32]>,
    /// Ordered list of hashes over the full serialized transaction bytes.
    ///
    /// This lets receivers distinguish a mempool hit whose wire bytes differ
    /// from the proposer's block body (for example after certificate attachment).
    #[serde(default)]
    pub tx_wire_hashes: Vec<[u8; 32]>,
    /// `Block.mev_ace`: verdicts for the parent block's envelopes.
    #[serde(default)]
    pub mev_ace: EncryptedLaneResolution,
    /// `env_hash` of each envelope of `Block.encrypted`, in block order.
    /// Receivers take the envelopes from their encrypted
    /// mempool and fetch the others with TxFetch, as for transactions.
    #[serde(default)]
    pub encrypted_hashes: Vec<[u8; 32]>,
    /// `Block.round_timeouts`: timeout certificates of earlier rounds.
    #[serde(default)]
    pub round_timeouts: Vec<ace_runtime::types::block::RoundTimeoutCertificate>,
    pub valid_round: Option<u32>,
    pub proposer: [u8; 32],
    pub signature: TaggedSignature,
    pub chain_id: u32,
    /// PeerId of the authenticated gossipsub author (set locally after deserialization, not transmitted).
    #[serde(skip)]
    pub proposer_peer_id: Option<String>,
}

/// Relay-only credential commitment carried alongside a stripped PQC gossip tx.
///
/// Allows receivers to prefetch the full ML-DSA-44 credential asynchronously
/// (before a compact proposal arrives), so compact proposal hit rate is 100%
/// and TxFetch is eliminated from the consensus critical path.
///
/// Not part of the canonical `Transaction` — lives only in the gossip envelope.
/// The commitment is an availability guarantee, not a security proof: final
/// validity still requires `Verify(pubkey, msg, full_credential)` at block
/// inclusion time.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CredentialCommitment {
    pub algorithm: SignatureAlgorithm,
    /// Expected length of the full credential bytes (2420 for ML-DSA-44).
    pub credential_len: u16,
    /// SHA-256 of the full credential bytes.
    pub credential_hash: [u8; 32],
}

/// Request missing transactions via the TxFetch protocol.
///
/// Two modes:
/// - `CompactBlock`: validator needs missing txs to reconstruct a specific compact
///   proposal.  Responder looks up from the compact-block cache keyed by block_hash.
/// - `Mempool`: receiver of a stripped PQC gossip tx needs the full credential.
///   Responder looks up from its local mempool (full-credential path).
///   Each request carries the `CredentialCommitment` so the responder can verify
///   it is serving the right credential version, and the requester can verify the
///   response.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum TxFetchRequest {
    /// Compact-proposal reconstruction: fetch txs missing from a specific block.
    CompactBlock {
        /// Block hash identifying which compact proposal triggered this fetch.
        block_hash: [u8; 32],
        /// Canonical tx hashes of the missing transactions.
        tx_hashes: Vec<[u8; 32]>,
        /// `env_hash` of the missing envelopes of `Block.encrypted`.
        env_hashes: Vec<[u8; 32]>,
    },
    /// Credential prefetch: fetch full-credential PQC txs from the peer's mempool.
    /// Sent immediately after receiving a stripped gossip tx with a commitment,
    /// so the full credential is in the local mempool before any compact proposal
    /// arrives.
    Mempool {
        tx_hashes: Vec<[u8; 32]>,
        /// Commitments in the same order as tx_hashes, for response verification.
        credential_commitments: Vec<CredentialCommitment>,
    },
}

impl TxFetchRequest {
    /// Returns the tx_hashes slice regardless of mode.
    pub fn tx_hashes(&self) -> &[[u8; 32]] {
        match self {
            TxFetchRequest::CompactBlock { tx_hashes, .. } => tx_hashes,
            TxFetchRequest::Mempool { tx_hashes, .. } => tx_hashes,
        }
    }
}

/// Response with the requested transactions.
///
/// Carries `Transaction::to_bytes()` payloads (canonical execution wire format).
/// The variant mirrors the request so the receiver can route the response correctly.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TxFetchResponse {
    /// Response to a CompactBlock request.  block_hash routes it to the pending
    /// compact reconstruction state machine.
    CompactBlock {
        block_hash: [u8; 32],
        transactions_wire: Vec<Vec<u8>>,
        /// Canonical encodings of requested envelopes of `Block.encrypted`.
        envelopes_wire: Vec<Vec<u8>>,
    },
    /// Response to a Mempool (credential prefetch) request.
    Mempool { transactions_wire: Vec<Vec<u8>> },
}

impl TxFetchResponse {
    pub fn transactions_wire(&self) -> &[Vec<u8>] {
        match self {
            TxFetchResponse::CompactBlock {
                transactions_wire, ..
            } => transactions_wire,
            TxFetchResponse::Mempool { transactions_wire } => transactions_wire,
        }
    }
}

/// Internal notification that a tx-fetch request failed before reconstruction completed.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TxFetchFailure {
    pub block_hash: [u8; 32],
    pub peer_id: String,
    pub error: String,
}

/// A Tendermint prevote transmitted over the network.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkPrevote {
    pub height: u64,
    pub round: u32,
    /// Block hash being voted for, or [0; 32] for nil.
    pub block_hash: [u8; 32],
    pub voter: [u8; 32],
    pub voter_stake: u64,
    pub signature: TaggedSignature,
    pub chain_id: u32,
}

/// A Tendermint precommit transmitted over the network.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkPrecommit {
    pub height: u64,
    pub round: u32,
    /// Block hash being committed, or [0; 32] for nil.
    pub block_hash: [u8; 32],
    pub voter: [u8; 32],
    pub voter_stake: u64,
    pub signature: TaggedSignature,
    pub chain_id: u32,
}

/// A commit certificate proving that 2/3+ validators precommitted a block.
///
/// Broadcast after a node commits a block so that peers who missed
/// individual precommit messages can verify the quorum and commit directly.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommitCertificate {
    pub height: u64,
    pub round: u32,
    pub block_hash: [u8; 32],
    pub chain_id: u32,
    /// The signed precommits that form the 2/3+ quorum.
    pub precommits: Vec<NetworkPrecommit>,
}

/// A Proof-of-Lock (POL) certificate proving that 2/3+ validators prevoted a block.
///
/// Gossiped when a non-nil prevote quorum is observed so peers who missed
/// individual prevotes can verify `valid_round` claims on re-proposals.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolCertificate {
    pub height: u64,
    pub round: u32,
    pub block_hash: [u8; 32],
    pub chain_id: u32,
    /// The signed prevotes that form the 2/3+ quorum.
    pub prevotes: Vec<NetworkPrevote>,
}

/// MEV-ACE message carried over public gossip.
///
/// Size limits are those of the runtime type's canonical decoder:
/// [`DecryptionResponse::decode`] rejects more than `MAX_TXS_PER_BLOCK` items
/// and a signature longer than `MEV_ACE_MAX_SIGNATURE_BYTES`, within the
/// overall [`MAX_MESSAGE_BYTES`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum MevAceNetworkMessage {
    /// One committee member's answer for every envelope of a committed block.
    DecryptionResponse(DecryptionResponse),
    /// Ask peers to send their cached responses for the committed block
    /// `block_hash` at `height`.
    DecryptionResponseRequest { height: u64, block_hash: [u8; 32] },
    /// An encrypted-lane envelope gossiped from the node that accepted it
    /// (for example a public RPC node) to the validators' mempools.
    Envelope(EncryptedEnvelope),
}

/// Request a contiguous block range from peers.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlockSyncRequest {
    pub start_slot: u64,
    pub limit: u16,
    /// Peer ID of the requester, stamped by the network layer after deserialization.
    /// Not transmitted over the wire — derived from libp2p connection metadata.
    #[serde(skip)]
    pub requester_peer_id: Option<String>,
}

/// A block plus its known finality metadata for catch-up.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlockSyncRecord {
    pub block: Block,
    pub finality_state: Option<FinalityState>,
    pub finality_cert: Option<FinalityCertificate>,
    /// Signed precommit quorum for `block`. The receiver marks the block
    /// confirmed (Soft) only when this verifies against its validator set for
    /// that height; `finality_state` alone is never trusted for that.
    pub commit_certificate: Option<CommitCertificate>,
}

/// Respond to a block sync request with ordered canonical records.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlockSyncResponse {
    pub start_slot: u64,
    pub latest_slot: u64,
    pub records: Vec<BlockSyncRecord>,
    /// Echoed from the request so the network layer can match by (peer_id, start_slot).
    #[serde(skip)]
    pub peer_id: Option<String>,
}

/// Request a state snapshot from peers for fast catch-up.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StateSyncRequest {
    /// The height we want a snapshot for (0 = latest available).
    pub target_height: u64,
    /// Ask only for a signed attestation of `target_height` (no state data).
    #[serde(default)]
    pub attest_only: bool,
    /// Requester, stamped by the network layer; not transmitted.
    #[serde(skip)]
    pub requester_peer_id: Option<String>,
}

/// A validator's signed statement of the state at a height.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StateSyncAttestation {
    pub validator: [u8; 32],
    pub signature: TaggedSignature,
}

/// Response with a state snapshot (or only an attestation).
///
/// A far-behind node trusts a snapshot when `commit_certificate` carries a
/// quorum for `block` under its current validator set, `state_data` rebuilds
/// `block.header.state_root`, and validators holding more than 1/3 of stake
/// attest the same `governance_hash` (governance is not in the state root).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StateSyncResponse {
    /// The height this snapshot was taken at.
    pub height: u64,
    /// Block hash at this height (for verification).
    pub block_hash: [u8; 32],
    /// State root hash (for verification after applying).
    pub state_root: [u8; 32],
    /// Serialized state snapshot (empty for attestation-only responses).
    pub state_data: Vec<u8>,
    /// Block at `height`.
    #[serde(default)]
    pub block: Option<Block>,
    /// Commit quorum for `block`.
    #[serde(default)]
    pub commit_certificate: Option<CommitCertificate>,
    /// Serialized governance state after `height` (empty when attest-only).
    #[serde(default)]
    pub governance_checkpoint: Vec<u8>,
    /// SHA-256 of the governance checkpoint.
    #[serde(default)]
    pub governance_hash: [u8; 32],
    #[serde(default)]
    pub attestation: Option<StateSyncAttestation>,
    /// Whether this answers an attestation-only request.
    #[serde(default)]
    pub attest_only: bool,
    /// Requester to route the response to; not transmitted.
    #[serde(skip)]
    pub requester_peer_id: Option<String>,
}

/// Bytes a validator signs to attest the state at a height.
pub fn state_sync_attestation_message(
    chain_id: u32,
    height: u64,
    block_hash: &[u8; 32],
    state_root: &[u8; 32],
    governance_hash: &[u8; 32],
) -> Vec<u8> {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(b"ACE-STATE-SYNC-ATTEST-V1");
    hasher.update(chain_id.to_le_bytes());
    hasher.update(height.to_le_bytes());
    hasher.update(block_hash);
    hasher.update(state_root);
    hasher.update(governance_hash);
    hasher.finalize().to_vec()
}

/// Plaintext public peer metadata used to bootstrap per-peer E2EE.
///
/// `signature` covers [`identity_announcement_message`] and must verify against
/// `auth_pubkey`. Unsigned announcements are rejected. With `peer_id` set (V2)
/// the signature binds the publishing libp2p peer, so a relay or replayer
/// cannot claim the identity; a known validator idcom additionally needs
/// `validator_signature` by that validator's consensus key.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IdentityAnnouncement {
    pub x25519: String,
    pub idcom: Option<[u8; 32]>,
    pub auth_pubkey: Option<ace_runtime::crypto::TaggedPubkey>,
    #[serde(default)]
    pub timestamp_ms: u64,
    /// Signature over [`identity_announcement_message`] by `auth_pubkey`.
    #[serde(default)]
    pub signature: Option<Vec<u8>>,
    /// Publishing libp2p peer id (V2 announcements).
    #[serde(default)]
    pub peer_id: Option<String>,
    /// Validator consensus-key signature over the same V2 message.
    #[serde(default)]
    pub validator_signature: Option<Vec<u8>>,
    /// Validator idcoms this peer is directly connected to (drives vote relay).
    /// Integrity comes from the gossipsub publisher signature.
    #[serde(default)]
    pub validator_neighbors: Vec<[u8; 32]>,
}

/// Bytes signed by an identity announcement.
///
/// V1 (no peer id): `"ACE-IDANN-V1" || x25519 || idcom || timestamp_ms`.
/// V2: `"ACE-IDANN-V2" || peer_id || x25519 || idcom || timestamp_ms`.
pub fn identity_announcement_message(
    peer_id: Option<&str>,
    x25519: &str,
    idcom: &[u8; 32],
    timestamp_ms: u64,
) -> Vec<u8> {
    let mut msg = Vec::new();
    match peer_id {
        Some(peer_id) => {
            msg.extend_from_slice(b"ACE-IDANN-V2");
            msg.extend_from_slice(&(peer_id.len() as u32).to_le_bytes());
            msg.extend_from_slice(peer_id.as_bytes());
        }
        None => msg.extend_from_slice(b"ACE-IDANN-V1"),
    }
    msg.extend_from_slice(x25519.as_bytes());
    msg.extend_from_slice(idcom);
    msg.extend_from_slice(&timestamp_ms.to_le_bytes());
    msg
}

/// Signing message for a Tendermint proposal.
///
/// `tx_hashes` are the block's canonical transaction ids in block order. A
/// compact proposal signs the list it carries and a full proposal the ids of
/// its transactions, so both forms of one proposal share one signature, and a
/// relay cannot rewrite the ids a compact proposal is reconstructed from.
pub fn proposal_sign_message(
    height: u64,
    round: u32,
    block_hash: &[u8; 32],
    proposer: &[u8; 32],
    chain_id: u32,
    valid_round: Option<u32>,
    tx_hashes: &[[u8; 32]],
) -> Vec<u8> {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(b"ACE-PROPOSAL-V2");
    hasher.update(chain_id.to_le_bytes());
    hasher.update(height.to_le_bytes());
    hasher.update(round.to_le_bytes());
    hasher.update(block_hash);
    hasher.update(proposer);
    hasher.update(valid_round.unwrap_or(u32::MAX).to_le_bytes());
    hasher.update((tx_hashes.len() as u64).to_le_bytes());
    for tx_hash in tx_hashes {
        hasher.update(tx_hash);
    }
    hasher.finalize().to_vec()
}

/// Signing message for a Tendermint prevote.
pub fn prevote_sign_message(
    height: u64,
    round: u32,
    block_hash: &[u8; 32],
    voter: &[u8; 32],
    chain_id: u32,
) -> Vec<u8> {
    vote_sign_message(
        b"ACE-PREVOTE-V1",
        height,
        round,
        block_hash,
        voter,
        chain_id,
    )
}

/// Signing message for a Tendermint precommit.
pub fn precommit_sign_message(
    height: u64,
    round: u32,
    block_hash: &[u8; 32],
    voter: &[u8; 32],
    chain_id: u32,
) -> Vec<u8> {
    vote_sign_message(
        b"ACE-PRECOMMIT-V1",
        height,
        round,
        block_hash,
        voter,
        chain_id,
    )
}

fn vote_sign_message(
    domain: &[u8],
    height: u64,
    round: u32,
    block_hash: &[u8; 32],
    voter: &[u8; 32],
    chain_id: u32,
) -> Vec<u8> {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(domain);
    hasher.update(chain_id.to_le_bytes());
    hasher.update(height.to_le_bytes());
    hasher.update(round.to_le_bytes());
    hasher.update(block_hash);
    hasher.update(voter);
    hasher.finalize().to_vec()
}

/// Consensus keys that prove ownership of announced validator idcoms.
#[derive(Default)]
pub struct ValidatorAnnounceKeys {
    /// Validator idcom → consensus signing public key.
    pub pubkeys: HashMap<[u8; 32], ace_runtime::crypto::TaggedPubkey>,
    /// Consensus validator idcom advertised by this node. This is distinct
    /// from the transport identity's chain idcom.
    pub local_idcom: Option<[u8; 32]>,
    /// This node's validator consensus key, when it is a validator.
    pub local_signer: Option<Arc<ace_runtime::crypto::sig_algo::LocalSigningKey>>,
}

impl IdentityAnnouncement {
    pub fn to_bytes(&self) -> Result<Vec<u8>, serde_json::Error> {
        serde_json::to_vec(self)
    }

    pub fn from_bytes(data: &[u8]) -> Result<Self, serde_json::Error> {
        serde_json::from_slice(data)
    }
}

/// Per-recipient encrypted transport envelope for network messages.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EncryptedNetworkEnvelope {
    pub recipient_peer_id: String,
    pub sender_peer_id: String,
    pub sender_idcom: Option<[u8; 32]>,
    pub payload: ace_identity::AceEncryptedPayload,
}

impl EncryptedNetworkEnvelope {
    pub fn to_bytes(&self) -> Result<Vec<u8>, String> {
        let data = bincode::serialize(self).map_err(|e| e.to_string())?;
        if data.len() > MAX_MESSAGE_BYTES {
            return Err(format!(
                "message too large: {} bytes (max {})",
                data.len(),
                MAX_MESSAGE_BYTES
            ));
        }
        Ok(data)
    }

    pub fn from_bytes(data: &[u8]) -> Result<Self, String> {
        use bincode::Options;
        if data.len() > MAX_MESSAGE_BYTES {
            return Err(format!(
                "message too large: {} bytes (max {})",
                data.len(),
                MAX_MESSAGE_BYTES
            ));
        }
        bincode::DefaultOptions::new()
            .with_fixint_encoding()
            .with_limit(MAX_MESSAGE_BYTES as u64)
            .reject_trailing_bytes()
            .deserialize(data)
            .map_err(|e| e.to_string())
    }
}

/// Maximum serialized message size in bytes.
pub const MAX_MESSAGE_BYTES: usize = MAX_P2P_MESSAGE_BYTES;

/// Messages exchanged over the P2P network.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum NetworkMessage {
    /// A new transaction from the network.
    ///
    /// For stripped PQC (ML-DSA-44) txs, `credential_commitment` carries the
    /// SHA-256 of the full credential so receivers can prefetch it asynchronously.
    /// `source_peer_id` is injected by the P2P service after deserialization —
    /// never transmitted.  Both fields are `None` for Ed25519/non-PQC txs.
    NewTransaction {
        tx: Transaction,
        #[serde(default)]
        credential_commitment: Option<CredentialCommitment>,
        #[serde(skip)]
        source_peer_id: Option<String>,
    },
    /// A newly produced block.
    NewBlock(Block),
    /// A finality certificate.
    FinalityCert(FinalityCertificate),
    /// Validator signature emitted only after local runtime Hard finality.
    BtcHardFinalityAttestation {
        chain_id: u32,
        height: u64,
        block_hash: [u8; 32],
        runtime_finality_certificate_hash: [u8; 32],
        attestation: BtcHardFinalityAttestation,
    },
    /// Aggregated >2/3 certificate used by the BTC exit proof.
    BtcHardFinalityCertificate(BtcHardFinalityCertificate),
    /// Validator signature over an independently observed Bitcoin payout block
    /// and the Bitcoin tip that buries it.
    BtcPayoutFinalityAttestation {
        ace_chain_id: u32,
        bitcoin_network: u8,
        payout_block_hash: [u8; 32],
        payout_block_height: u32,
        observed_tip_hash: [u8; 32],
        observed_tip_height: u32,
        attestation: BtcHardFinalityAttestation,
    },
    /// Aggregated >2/3 Bitcoin payout-finality certificate.
    BtcPayoutFinalityCertificate(BtcPayoutFinalityCertificate),
    /// Validator secp256k1 signature over a hard-final Phase B header statement.
    PhaseBFinalityAttestation {
        ace_chain_id: u64,
        destination_domain: [u8; 32],
        epoch: u64,
        height: u64,
        block_hash: [u8; 32],
        state_root: [u8; 32],
        withdrawals_root: [u8; 32],
        attestation: PhaseBFinalityAttestation,
    },
    /// Aggregated >2/3 Phase B finality certificate for one destination.
    PhaseBFinalityCertificate(PhaseBFinalityCertificate),
    /// A request for historical block records.
    BlockSyncRequest(BlockSyncRequest),
    /// A response containing canonical block records.
    BlockSyncResponse(BlockSyncResponse),
    /// A committee approval for a raw BTC/Solana ingress transaction.
    CommitteeApproval(CommitteeApprovalMessage),
    /// An identity takeover request ("New Kicks Old").
    IdentityTakeover(IdentityTakeoverMsg),
    /// A Tendermint block proposal (full block — legacy / fallback).
    Proposal(NetworkProposal),
    /// A compact Tendermint block proposal (tx hashes only).
    CompactProposal(CompactNetworkProposal),
    /// A Tendermint prevote.
    Prevote(NetworkPrevote),
    /// A Tendermint precommit.
    Precommit(NetworkPrecommit),
    /// A commit certificate with 2/3+ signed precommits for catch-up.
    CommitCertificate(CommitCertificate),
    /// A Proof-of-Lock certificate with 2/3+ signed prevotes for valid_round catch-up.
    PolCertificate(PolCertificate),
    /// MEV-ACE decryption response or response request.
    MevAce(MevAceNetworkMessage),
    /// A state sync request for fast catch-up.
    StateSyncRequest(StateSyncRequest),
    /// A state sync response with snapshot data.
    StateSyncResponse(StateSyncResponse),
    /// A tx-fetch response received via request-response (not gossipsub).
    /// Routed through consensus channel for compact proposal reconstruction.
    TxFetchResponse(TxFetchResponse),
    /// Internal notification that a tx-fetch request failed.
    TxFetchFailure(TxFetchFailure),
    /// Internal command: dial a public peer address discovered out-of-band.
    DialPeer { addr: String },
    /// Signed VA-DAR discovery record for multi-node replication.
    VadarReplication { payload: Vec<u8> },
    /// Deprecated wire variant: **never sent, always ignored**.
    ///
    /// Unauthenticated fetch was an amplifier (one small request triggered
    /// topic-wide ~4KB replication). Kept so mixed-version peers that still
    /// encode `VadarFetch` do not fail to decode the rest of the enum.
    /// New code must not publish this variant.
    VadarFetch { discovery_id: [u8; 32] },
}

impl NetworkMessage {
    /// Whether this is a consensus-critical message (Proposal, Prevote, Precommit).
    ///
    /// Encrypted-lane decryption responses and their requests are consensus traffic. An
    /// encrypted-lane `Envelope` is user-submitted, like a transaction: it is gossiped on the
    /// transaction topic, under its size cap, rate limits and queue.
    pub fn is_consensus(&self) -> bool {
        matches!(
            self,
            NetworkMessage::Proposal(_)
                | NetworkMessage::CompactProposal(_)
                | NetworkMessage::TxFetchResponse(_)
                | NetworkMessage::TxFetchFailure(_)
                | NetworkMessage::Prevote(_)
                | NetworkMessage::Precommit(_)
                | NetworkMessage::CommitCertificate(_)
                | NetworkMessage::PolCertificate(_)
                | NetworkMessage::MevAce(
                    MevAceNetworkMessage::DecryptionResponse(_)
                        | MevAceNetworkMessage::DecryptionResponseRequest { .. }
                )
        )
    }

    /// Whether this message carries public chain data that does not require
    /// per-peer E2EE.  Transactions, blocks, finality certificates, committee
    /// approvals, and consensus votes are all publicly verifiable — encrypting
    /// them per-peer only adds O(n) CPU cost and latency with no privacy gain.
    ///
    /// Only `IdentityTakeover` is considered private (contains identity
    /// migration credentials that should be encrypted in transit).
    pub fn is_public(&self) -> bool {
        !matches!(self, NetworkMessage::IdentityTakeover(_))
    }

    /// Get the gossipsub topic for this message type.
    pub fn topic(&self) -> &'static str {
        match self {
            NetworkMessage::NewTransaction { .. }
            | NetworkMessage::MevAce(MevAceNetworkMessage::Envelope(_)) => TOPIC_TRANSACTIONS,
            NetworkMessage::NewBlock(_) => TOPIC_BLOCKS,
            NetworkMessage::FinalityCert(_)
            | NetworkMessage::BtcHardFinalityAttestation { .. }
            | NetworkMessage::BtcHardFinalityCertificate(_)
            | NetworkMessage::BtcPayoutFinalityAttestation { .. }
            | NetworkMessage::BtcPayoutFinalityCertificate(_)
            | NetworkMessage::PhaseBFinalityAttestation { .. }
            | NetworkMessage::PhaseBFinalityCertificate(_) => TOPIC_FINALITY,
            NetworkMessage::BlockSyncRequest(_) | NetworkMessage::BlockSyncResponse(_) => {
                TOPIC_SYNC
            }
            NetworkMessage::CommitteeApproval(_) => TOPIC_COMMITTEE,
            NetworkMessage::IdentityTakeover(_) => TOPIC_TAKEOVER,
            NetworkMessage::Proposal(_) | NetworkMessage::CompactProposal(_) => TOPIC_PROPOSALS,
            NetworkMessage::Prevote(_) | NetworkMessage::PolCertificate(_) => TOPIC_PREVOTES,
            NetworkMessage::Precommit(_) | NetworkMessage::CommitCertificate(_) => TOPIC_PRECOMMITS,
            NetworkMessage::MevAce(_) => TOPIC_MEV_ACE,
            NetworkMessage::StateSyncRequest(_) | NetworkMessage::StateSyncResponse(_) => {
                TOPIC_SYNC
            }
            // TxFetchResponse / TxFetchFailure are internal request-response events, not gossipsub.
            // This topic is never actually used for publishing.
            NetworkMessage::TxFetchResponse(_) | NetworkMessage::TxFetchFailure(_) => {
                TOPIC_PROPOSALS
            }
            NetworkMessage::DialPeer { .. } => TOPIC_SYNC,
            NetworkMessage::VadarReplication { .. } | NetworkMessage::VadarFetch { .. } => {
                TOPIC_VADAR
            }
        }
    }

    /// Serialize the message to bytes for gossipsub.
    pub fn encoded_len(&self) -> Result<usize, String> {
        let encoded_len = bincode::serialized_size(self).map_err(|e| e.to_string())? as usize;
        if encoded_len > MAX_MESSAGE_BYTES {
            return Err(format!(
                "message too large: {encoded_len} bytes (max {MAX_MESSAGE_BYTES})"
            ));
        }
        Ok(encoded_len)
    }

    /// Serialize the message to bytes for gossipsub.
    pub fn to_bytes(&self) -> Result<Vec<u8>, String> {
        let data = bincode::serialize(self).map_err(|e| e.to_string())?;
        if data.len() > MAX_MESSAGE_BYTES {
            return Err(format!(
                "message too large: {} bytes (max {})",
                data.len(),
                MAX_MESSAGE_BYTES
            ));
        }
        Ok(data)
    }

    /// Deserialize a message from bytes with a size limit.
    pub fn from_bytes(data: &[u8]) -> Result<Self, String> {
        use bincode::Options;
        if data.len() > MAX_MESSAGE_BYTES {
            return Err(format!(
                "message too large: {} bytes (max {})",
                data.len(),
                MAX_MESSAGE_BYTES
            ));
        }
        bincode::DefaultOptions::new()
            .with_fixint_encoding()
            .with_limit(MAX_MESSAGE_BYTES as u64)
            .reject_trailing_bytes()
            .deserialize(data)
            .map_err(|e| e.to_string())
    }
}
