//! Encrypted-lane RPC.
//!
//! The RPC reads block headers and commit certificates from the block store. Committees,
//! the encrypted mempool and envelope status belong to the node, which implements
//! [`EncryptedLaneProvider`].

use ace_model::block_store::BlockStore;
use ace_p2p::messages::CommitCertificate;
use ace_runtime::types::block::{Block, BlockHeader, EncryptedEnvelope, EnvelopeVerdict};
use ace_runtime::types::transaction::Transaction;
use parking_lot::RwLock;
use serde::Serialize;

use crate::error::RpcError;

/// Committee changes one `ace_getCommitteeProof` response carries at most. With 64 members a
/// change is about 400 KB (member keys plus the certificate's ML-DSA-44 signatures), so 16 of
/// them stay within the server's 8 MiB response limit. A longer range continues from
/// `nextFromHeight`.
pub const MAX_COMMITTEE_PROOF_CHANGES: usize = 16;

/// Stored blocks searched back from the latest one for the proof head: a block with a commit
/// certificate that does not itself change the committee.
pub const COMMITTEE_PROOF_HEAD_SEARCH: usize = 32;

/// Where an envelope is in its lifecycle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "status", rename_all = "camelCase")]
pub enum EncryptedTxStatus {
    /// This node neither holds the envelope in its encrypted mempool nor knows a block that
    /// includes it.
    Unknown,
    /// In this node's encrypted mempool, not yet included.
    Pending,
    /// Included in `Block.encrypted` of the block at `includedHeight`; the next block has not
    /// yet carried its verdict.
    #[serde(rename_all = "camelCase")]
    Included { included_height: u64 },
    /// The block at `resolvedHeight` carried the envelope's verdict. `success` is present for a
    /// `valid` verdict and tells whether the inner transaction executed successfully.
    #[serde(rename_all = "camelCase")]
    Resolved {
        included_height: u64,
        resolved_height: u64,
        verdict: EnvelopeOutcome,
        #[serde(skip_serializing_if = "Option::is_none")]
        success: Option<bool>,
    },
}

/// The verdict kind of a resolved envelope.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum EnvelopeOutcome {
    Valid,
    Invalid,
    Undecryptable,
}

/// Node-side data the encrypted-lane RPC needs. Implemented by the node.
pub trait EncryptedLaneProvider: Send + Sync {
    /// The committee whose `committee_root` is `root`, for the current committee
    /// and every committee since the oldest checkpoint a wallet may hold (7 days).
    fn committee_by_root(&self, root: &[u8; 32]) -> Option<ace_te::Committee>;

    /// Heights in `[from, to]`, ascending, of the stored blocks whose `next_committee_root`
    /// differs from their parent's.
    fn committee_change_heights(&self, from: u64, to: u64) -> Result<Vec<u64>, String>;

    /// Admit a decoded envelope to the encrypted mempool and gossip it. The node
    /// applies every admission check; the error says why an envelope was refused.
    fn submit_envelope(&self, envelope: EncryptedEnvelope) -> Result<(), RpcError>;

    /// The lifecycle of the envelope with this `env_hash`.
    fn envelope_status(&self, env_hash: &[u8; 32]) -> EncryptedTxStatus;

    /// The genesis `mev_ace_encrypted.size_buckets`, in `size_bucket` order.
    fn size_buckets(&self) -> Vec<RpcSizeBucket>;

    /// `TX_FEE`, the flat term of the inclusion fee.
    fn tx_fee(&self) -> u64;

    /// The genesis `mev_ace_encrypted.encrypted_byte_fee`, charged per envelope byte at inclusion.
    fn encrypted_byte_fee(&self) -> u64;
}

/// A size bucket: its padded plaintext length and the gas limit of the inner transaction of an
/// envelope in it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RpcSizeBucket {
    pub bytes: u64,
    pub gas_limit: u64,
}

/// `ace_getEncryptedLaneParams` result: the genesis size buckets in `size_bucket` order, which
/// the wallet's built-in checkpoint records, and the terms of the inclusion fee
/// `txFee + encryptedByteFee × envelope bytes + gasLimit(bucket) × evmGasPrice`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RpcEncryptedLaneParams {
    pub size_buckets: Vec<RpcSizeBucket>,
    pub tx_fee: u64,
    pub encrypted_byte_fee: u64,
    pub evm_gas_price: u64,
}

/// Decrypted inner transactions `block` executes before its own transactions: one for each
/// Valid verdict it carries for its parent's envelopes. Their receipts take the
/// block's first receipt positions, so the block's own transaction `i` has receipt position
/// `decrypted_tx_count(block) + i`.
pub fn decrypted_tx_count(block: &Block) -> usize {
    block
        .mev_ace
        .verdicts
        .iter()
        .filter(|verdict| matches!(verdict, EnvelopeVerdict::Valid { .. }))
        .count()
}

/// The `env_hash`es of the decrypted inner transactions `block` executes, in execution order:
/// the Valid envelopes of `parent` (the block whose `encrypted` the verdicts
/// answer) ordered by `ace_te::execution_order` under `seed_N`, as the node orders them. They
/// are the transaction hashes of the block's first [`decrypted_tx_count`] positions, computed
/// from the two blocks alone.
pub fn decrypted_tx_hashes(block: &Block, parent: &Block) -> Vec<[u8; 32]> {
    let valid: Vec<(&EncryptedEnvelope, [u8; 32])> = parent
        .encrypted
        .iter()
        .zip(&block.mev_ace.verdicts)
        .filter_map(|(envelope, verdict)| match verdict {
            EnvelopeVerdict::Valid { k } => Some((envelope, *k)),
            _ => None,
        })
        .collect();
    let keyed: Vec<([u8; 32], [u8; 32])> = valid.iter().map(|(env, k)| (env.env_hash(), *k)).collect();
    let seed = ace_te::ordering_seed(parent.header.slot, &keyed);
    let order_keys: Vec<([u8; 32], u64)> = valid
        .iter()
        .map(|(env, _)| (env.envelope.header.payer, env.envelope.header.nonce))
        .collect();
    ace_te::execution_order(&seed, &order_keys)
        .into_iter()
        .map(|i| keyed[i].0)
        .collect()
}

/// The block's own transaction at receipt position `index`; `None` at the position of a
/// decrypted inner transaction or past the end.
pub fn own_transaction_at(block: &Block, index: u32) -> Option<&Transaction> {
    (index as usize)
        .checked_sub(decrypted_tx_count(block))
        .and_then(|i| block.transactions.get(i))
}

/// A committee member entry `(x, id_com, signing_pubkey, ek, key_period)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RpcCommitteeMember {
    pub x: u8,
    pub id_com: String,
    pub signing_pubkey: String,
    pub ek: String,
    pub key_period: u64,
}

/// A committee as JSON, the shape `ace-te-wasm`'s `parse_committee` reads. Hex without 0x;
/// members in position order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RpcEncryptionCommittee {
    pub genesis_hash: String,
    pub chain_id: u32,
    pub n: usize,
    pub t: usize,
    pub committee_root: String,
    pub members: Vec<RpcCommitteeMember>,
}

impl RpcEncryptionCommittee {
    pub fn from_committee(committee: &ace_te::Committee) -> Self {
        Self {
            genesis_hash: hex::encode(committee.genesis_hash()),
            chain_id: committee.chain_id(),
            n: committee.n(),
            t: committee.t(),
            committee_root: hex::encode(committee.root()),
            members: committee
                .members()
                .iter()
                .enumerate()
                .map(|(i, m)| RpcCommitteeMember {
                    x: (i + 1) as u8,
                    id_com: hex::encode(m.id_com),
                    signing_pubkey: hex::encode(&m.signing_pubkey),
                    ek: hex::encode(m.ek),
                    key_period: m.key_period,
                })
                .collect(),
        }
    }
}

/// Every field of a block header, from which a wallet recomputes `BlockHeader::hash`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RpcProofHeader {
    pub slot: u64,
    pub parent_hash: String,
    pub state_root: String,
    pub tx_merkle_root: String,
    pub attest_merkle_root: String,
    pub poh_hash: String,
    pub leader_idcom: String,
    pub timestamp: u64,
    pub tx_count: u32,
    pub round: u32,
    pub next_committee_root: String,
    pub mev_ace_material_hash: String,
    /// `BlockHeader::hash`, for convenience; the wallet recomputes it.
    pub hash: String,
}

impl RpcProofHeader {
    pub fn from_header(h: &BlockHeader) -> Self {
        Self {
            slot: h.slot,
            parent_hash: hex::encode(h.parent_hash),
            state_root: hex::encode(h.state_root),
            tx_merkle_root: hex::encode(h.tx_merkle_root),
            attest_merkle_root: hex::encode(h.attest_merkle_root),
            poh_hash: hex::encode(h.poh_hash),
            leader_idcom: hex::encode(h.leader_idcom),
            timestamp: h.timestamp,
            tx_count: h.tx_count,
            round: h.round,
            next_committee_root: hex::encode(h.next_committee_root),
            mev_ace_material_hash: hex::encode(h.mev_ace_material_hash),
            hash: hex::encode(h.hash()),
        }
    }
}

/// One signed precommit of a commit certificate. Its signing message is
/// `ace_p2p::messages::precommit_sign_message(height, round, blockHash, voter, chainId)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RpcPrecommit {
    pub height: u64,
    pub round: u32,
    pub block_hash: String,
    pub chain_id: u32,
    pub voter: String,
    pub algorithm: &'static str,
    pub signature: String,
}

/// A commit certificate (`ace_p2p::messages::CommitCertificate`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RpcCommitCertificate {
    pub height: u64,
    pub round: u32,
    pub block_hash: String,
    pub chain_id: u32,
    pub precommits: Vec<RpcPrecommit>,
}

impl RpcCommitCertificate {
    pub fn from_certificate(c: &CommitCertificate) -> Self {
        Self {
            height: c.height,
            round: c.round,
            block_hash: hex::encode(c.block_hash),
            chain_id: c.chain_id,
            precommits: c
                .precommits
                .iter()
                .map(|p| RpcPrecommit {
                    height: p.height,
                    round: p.round,
                    block_hash: hex::encode(p.block_hash),
                    chain_id: p.chain_id,
                    voter: hex::encode(p.voter),
                    algorithm: p.signature.algorithm.metric_label(),
                    signature: hex::encode(&p.signature.bytes),
                })
                .collect(),
        }
    }
}

/// A committee-changing block `H_i` with its parent `P_i`, its commit certificate and the
/// committee whose root is `H_i.next_committee_root`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RpcCommitteeChange {
    pub parent: RpcProofHeader,
    pub header: RpcProofHeader,
    pub certificate: RpcCommitCertificate,
    pub committee: RpcEncryptionCommittee,
}

/// The chain head of a proof with its parent and commit certificate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RpcProofHead {
    pub parent: RpcProofHeader,
    pub header: RpcProofHeader,
    pub certificate: RpcCommitCertificate,
}

/// `ace_getCommitteeProof` result. When the range holds more than
/// [`MAX_COMMITTEE_PROOF_CHANGES`] changes, `head` is null and the caller continues from
/// `nextFromHeight` with the committee of the last change.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RpcCommitteeProof {
    pub from_height: u64,
    pub changes: Vec<RpcCommitteeChange>,
    pub head: Option<RpcProofHead>,
    pub next_from_height: Option<u64>,
}

fn parse_hash(field: &str, hex_str: &str) -> Result<[u8; 32], RpcError> {
    let bytes = hex::decode(hex_str.strip_prefix("0x").unwrap_or(hex_str))
        .map_err(|e| RpcError::InvalidHex(format!("{field}: {e}")))?;
    bytes
        .try_into()
        .map_err(|b: Vec<u8>| RpcError::InvalidParameter(format!("{field} is {} bytes, expected 32", b.len())))
}

fn provider(p: Option<&dyn EncryptedLaneProvider>) -> Result<&dyn EncryptedLaneProvider, RpcError> {
    p.ok_or_else(|| RpcError::ServerError("the encrypted lane is not available on this node".into()))
}

fn committee_json(p: &dyn EncryptedLaneProvider, root: &[u8; 32]) -> Result<RpcEncryptionCommittee, RpcError> {
    p.committee_by_root(root)
        .map(|c| RpcEncryptionCommittee::from_committee(&c))
        .ok_or_else(|| RpcError::ServerError(format!("committee {} is not known to this node", hex::encode(root))))
}

/// `ace_getEncryptionCommittee`: the committee for the block after the latest stored block,
/// i.e. the one whose root is that block's `next_committee_root`.
pub fn encryption_committee<B: BlockStore + ?Sized>(
    store: &B,
    p: Option<&dyn EncryptedLaneProvider>,
) -> Result<RpcEncryptionCommittee, RpcError> {
    let p = provider(p)?;
    let head = store
        .read_block_by_slot(store.latest_slot())
        .map_err(RpcError::ServerError)?
        .ok_or(RpcError::BlockNotFound)?;
    committee_json(p, &head.header.next_committee_root)
}

/// The header of the block at `slot` and its parent's header, read without decoding either block's
/// body. `Ok(None)` means the block or its parent is not stored.
fn stored_header_and_parent<B: BlockStore + ?Sized>(
    store: &B,
    slot: u64,
) -> Result<Option<(BlockHeader, BlockHeader)>, RpcError> {
    let Some(header) = store.read_header_by_slot(slot).map_err(RpcError::ServerError)? else {
        return Ok(None);
    };
    let parent = store
        .read_header_by_hash(&header.parent_hash)
        .map_err(RpcError::ServerError)?;
    Ok(parent.map(|parent| (header, parent)))
}

fn stored_certificate<B: BlockStore + ?Sized>(store: &B, slot: u64) -> Option<CommitCertificate> {
    bincode::deserialize(&store.get_commit_certificate(slot)?).ok()
}

/// The proof head: the latest stored block at or above `from_height` whose parent is stored, that
/// has a commit certificate and that does not itself change the committee, searched back at most
/// [`COMMITTEE_PROOF_HEAD_SEARCH`] blocks. A block whose parent is not stored is passed over.
fn proof_head<B: BlockStore + ?Sized>(
    store: &B,
    from_height: u64,
) -> Result<(BlockHeader, BlockHeader, CommitCertificate), RpcError> {
    let mut slot = store.latest_slot();
    if from_height > slot {
        return Err(RpcError::InvalidParameter(format!(
            "from_height {from_height} is above the latest block {slot}"
        )));
    }
    for _ in 0..COMMITTEE_PROOF_HEAD_SEARCH {
        if let Some((header, parent)) = stored_header_and_parent(store, slot)? {
            if header.next_committee_root == parent.next_committee_root {
                if let Some(cert) = stored_certificate(store, slot) {
                    return Ok((header, parent, cert));
                }
            }
        }
        match store.last_block_slot_before(slot) {
            Some(prev) if prev >= from_height => slot = prev,
            _ => break,
        }
    }
    Err(RpcError::ServerError(
        "no recent block with a commit certificate and an unchanged committee".into(),
    ))
}

/// `ace_getCommitteeProof(from_height)`: every committee-changing block from
/// `from_height` to the proof head (see [`proof_head`]), then the head. The block store is read
/// locked only while headers and certificates are read; the provider's committee-change and
/// committee lookups run without the lock.
pub fn committee_proof<B: BlockStore + ?Sized>(
    store: &RwLock<B>,
    p: Option<&dyn EncryptedLaneProvider>,
    from_height: u64,
) -> Result<RpcCommitteeProof, RpcError> {
    let p = provider(p)?;
    crate::eth_rpc::require_block_history(&*store.read(), from_height)?;
    let (head_header, head_parent, head_cert) = proof_head(&*store.read(), from_height)?;

    let heights = p
        .committee_change_heights(from_height, head_header.slot)
        .map_err(RpcError::ServerError)?;
    let truncated = heights.len() > MAX_COMMITTEE_PROOF_CHANGES;
    let stored = {
        let store = store.read();
        heights
            .iter()
            .take(MAX_COMMITTEE_PROOF_CHANGES)
            .map(|&h| {
                let (header, parent) = stored_header_and_parent(&*store, h)?.ok_or_else(|| {
                    RpcError::ServerError(format!("block {h} or its parent is not stored on this node"))
                })?;
                let certificate = stored_certificate(&*store, h).ok_or_else(|| {
                    RpcError::ServerError(format!("the commit certificate of block {h} is not stored"))
                })?;
                Ok((header, parent, certificate))
            })
            .collect::<Result<Vec<_>, RpcError>>()?
    };
    let mut changes = Vec::with_capacity(stored.len());
    for (header, parent, certificate) in stored {
        changes.push(RpcCommitteeChange {
            committee: committee_json(p, &header.next_committee_root)?,
            parent: RpcProofHeader::from_header(&parent),
            header: RpcProofHeader::from_header(&header),
            certificate: RpcCommitCertificate::from_certificate(&certificate),
        });
    }
    let next_from_height = truncated.then(|| changes.last().map(|c| c.header.slot + 1)).flatten();
    Ok(RpcCommitteeProof {
        from_height,
        changes,
        head: (!truncated).then(|| RpcProofHead {
            parent: RpcProofHeader::from_header(&head_parent),
            header: RpcProofHeader::from_header(&head_header),
            certificate: RpcCommitCertificate::from_certificate(&head_cert),
        }),
        next_from_height,
    })
}

/// `ace_sendEncryptedTransaction(envelope_hex)`: decode the canonical `EncryptedEnvelope`
/// bytes and hand the envelope to the node. Returns its `env_hash` as hex.
pub fn send_encrypted_transaction(
    p: Option<&dyn EncryptedLaneProvider>,
    envelope_hex: &str,
) -> Result<String, RpcError> {
    let p = provider(p)?;
    let bytes = hex::decode(envelope_hex.strip_prefix("0x").unwrap_or(envelope_hex))
        .map_err(|e| RpcError::InvalidHex(e.to_string()))?;
    let envelope = EncryptedEnvelope::decode(&bytes)
        .map_err(|e| RpcError::InvalidParameter(format!("invalid encrypted envelope: {e}")))?;
    let env_hash = envelope.env_hash();
    p.submit_envelope(envelope)?;
    Ok(hex::encode(env_hash))
}

/// `ace_getEncryptedTxStatus(env_hash_hex)`.
pub fn encrypted_tx_status(
    p: Option<&dyn EncryptedLaneProvider>,
    env_hash_hex: &str,
) -> Result<EncryptedTxStatus, RpcError> {
    let p = provider(p)?;
    let env_hash = parse_hash("env_hash", env_hash_hex)?;
    Ok(p.envelope_status(&env_hash))
}

/// `ace_getEncryptedLaneParams`.
pub fn encrypted_lane_params(p: Option<&dyn EncryptedLaneProvider>) -> Result<RpcEncryptedLaneParams, RpcError> {
    let p = provider(p)?;
    Ok(RpcEncryptedLaneParams {
        size_buckets: p.size_buckets(),
        tx_fee: p.tx_fee(),
        encrypted_byte_fee: p.encrypted_byte_fee(),
        evm_gas_price: ace_n_vm::evm::engine::EVM_GAS_PRICE,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ace_model::block_store::InMemoryBlockStore;
    use ace_p2p::messages::NetworkPrecommit;
    use ace_runtime::crypto::sig_algo::{SignatureAlgorithm, TaggedSignature};
    use ace_runtime::types::block::Block;
    use parking_lot::Mutex;

    const GENESIS: [u8; 32] = [0x6e; 32];
    const CHAIN_ID: u32 = 122_756;

    fn committee(seed: u8, n: u8) -> ace_te::Committee {
        let members = (0..n)
            .map(|i| {
                let (ek, _) = ace_te::derive_member_keypair(&[seed.wrapping_add(i); 32], &GENESIS, CHAIN_ID, 0);
                ace_te::Member { id_com: [i + 1; 32], signing_pubkey: vec![i; 1312], ek, key_period: 0 }
            })
            .collect();
        ace_te::Committee::new(GENESIS, CHAIN_ID, members).unwrap()
    }

    #[derive(Default)]
    struct MockLane {
        committees: Vec<ace_te::Committee>,
        changes: Vec<u64>,
        submitted: Mutex<Vec<EncryptedEnvelope>>,
    }

    impl EncryptedLaneProvider for MockLane {
        fn committee_by_root(&self, root: &[u8; 32]) -> Option<ace_te::Committee> {
            self.committees.iter().find(|c| &c.root() == root).cloned()
        }
        fn committee_change_heights(&self, from: u64, to: u64) -> Result<Vec<u64>, String> {
            Ok(self.changes.iter().copied().filter(|h| (from..=to).contains(h)).collect())
        }
        fn submit_envelope(&self, envelope: EncryptedEnvelope) -> Result<(), RpcError> {
            self.submitted.lock().push(envelope);
            Ok(())
        }
        fn envelope_status(&self, env_hash: &[u8; 32]) -> EncryptedTxStatus {
            if env_hash == &[1; 32] {
                EncryptedTxStatus::Resolved {
                    included_height: 7,
                    resolved_height: 8,
                    verdict: EnvelopeOutcome::Valid,
                    success: Some(false),
                }
            } else {
                EncryptedTxStatus::Unknown
            }
        }
        fn size_buckets(&self) -> Vec<RpcSizeBucket> {
            vec![
                RpcSizeBucket { bytes: 512, gas_limit: 200_000 },
                RpcSizeBucket { bytes: 2048, gas_limit: 1_000_000 },
            ]
        }
        fn tx_fee(&self) -> u64 {
            20_000
        }
        fn encrypted_byte_fee(&self) -> u64 {
            3
        }
    }

    /// A chain of blocks at slots 0..`roots.len()`, block `i` with `next_committee_root = roots[i]`,
    /// each with a one-precommit certificate unless its slot is in `uncertified`.
    fn chain(roots: &[[u8; 32]], uncertified: &[u64]) -> InMemoryBlockStore {
        let mut store = InMemoryBlockStore::new();
        let mut parent_hash = [0u8; 32];
        for (i, root) in roots.iter().enumerate() {
            let slot = i as u64;
            let block = Block {
                header: BlockHeader {
                    slot,
                    parent_hash,
                    state_root: [1; 32],
                    tx_merkle_root: [2; 32],
                    attest_merkle_root: [2; 32],
                    poh_hash: [4; 32],
                    leader_idcom: [3; 32],
                    timestamp: 1_000 + slot * 500,
                    tx_count: 0,
                    round: 1,
                    next_committee_root: *root,
                    mev_ace_material_hash: [0; 32],
                },
                transactions: vec![],
                mev_ace: Default::default(),
                encrypted: vec![],
                round_timeouts: Vec::new(),
            };
            parent_hash = block.hash();
            if !uncertified.contains(&slot) {
                let cert = CommitCertificate {
                    height: slot,
                    round: 1,
                    block_hash: parent_hash,
                    chain_id: CHAIN_ID,
                    precommits: vec![NetworkPrecommit {
                        height: slot,
                        round: 1,
                        block_hash: parent_hash,
                        voter: [1; 32],
                        voter_stake: 100,
                        signature: TaggedSignature { algorithm: SignatureAlgorithm::MlDsa44, bytes: vec![9; 2420] },
                        chain_id: CHAIN_ID,
                    }],
                };
                store.put_commit_certificate(slot, bincode::serialize(&cert).unwrap());
            }
            store.put_block(block).unwrap();
        }
        store
    }

    #[test]
    fn methods_fail_without_a_provider() {
        let store = chain(&[[0; 32]; 2], &[]);
        assert!(matches!(encryption_committee(&store, None), Err(RpcError::ServerError(_))));
        assert!(matches!(committee_proof(&RwLock::new(chain(&[[0; 32]; 2], &[])), None, 0), Err(RpcError::ServerError(_))));
        assert!(matches!(send_encrypted_transaction(None, "00"), Err(RpcError::ServerError(_))));
        assert!(matches!(encrypted_tx_status(None, &"11".repeat(32)), Err(RpcError::ServerError(_))));
    }

    /// The committee JSON carries `n`, `t`, the root and members in position order with `x`,
    /// under the field names `ace-te-wasm`'s parser reads.
    #[test]
    fn encryption_committee_is_the_next_block_committee_in_wallet_shape() {
        let c = committee(10, 4);
        let store = chain(&[[0; 32], c.root()], &[]);
        let lane = MockLane { committees: vec![c.clone()], ..Default::default() };
        let got = encryption_committee(&store, Some(&lane)).unwrap();
        assert_eq!(got, RpcEncryptionCommittee::from_committee(&c));
        let v = serde_json::to_value(&got).unwrap();
        assert_eq!(v["genesisHash"], hex::encode(GENESIS));
        assert_eq!(v["chainId"], CHAIN_ID);
        assert_eq!(v["n"], 4);
        assert_eq!(v["t"], 2);
        assert_eq!(v["committeeRoot"], hex::encode(c.root()));
        let members = v["members"].as_array().unwrap();
        for (i, m) in members.iter().enumerate() {
            assert_eq!(m["x"], i + 1);
            assert_eq!(m["idCom"], hex::encode([i as u8 + 1; 32]));
            assert_eq!(m["signingPubkey"].as_str().unwrap().len(), 2 * 1312);
            assert_eq!(m["ek"].as_str().unwrap().len(), 2 * ace_te::EK_LEN);
            assert_eq!(m["keyPeriod"], 0);
        }

        // A root the node does not know is an error, not an empty committee.
        let store = chain(&[[0; 32], [5; 32]], &[]);
        assert!(encryption_committee(&store, Some(&lane)).is_err());
    }

    /// Changes come with their parents, certificates and new committees; the head is the
    /// latest certified block that does not change the committee.
    #[test]
    fn committee_proof_lists_changes_then_an_unchanged_certified_head() {
        let (a, b, c) = (committee(10, 3), committee(20, 4), committee(30, 4));
        // Slot 2 changes a -> b; slot 5 changes b -> c and is the latest block; slot 4 has no
        // certificate, so the head is slot 3.
        let roots = [a.root(), a.root(), b.root(), b.root(), b.root(), c.root()];
        let store = RwLock::new(chain(&roots, &[4]));
        let lane = MockLane { committees: vec![a, b.clone(), c], changes: vec![2, 5], ..Default::default() };
        let proof = committee_proof(&store, Some(&lane), 1).unwrap();
        assert_eq!(proof.changes.len(), 1);
        let change = &proof.changes[0];
        assert_eq!(change.header.slot, 2);
        assert_eq!(change.header.parent_hash, change.parent.hash);
        assert_eq!(change.certificate.block_hash, change.header.hash);
        assert_eq!(change.committee, RpcEncryptionCommittee::from_committee(&b));
        let head = proof.head.unwrap();
        assert_eq!(head.header.slot, 3);
        assert_eq!(head.header.next_committee_root, hex::encode(b.root()));
        assert_eq!(head.parent.next_committee_root, head.header.next_committee_root);
        assert_eq!(head.certificate.height, 3);
        assert_eq!(head.certificate.precommits[0].algorithm, "ml-dsa-44");
        assert_eq!(proof.next_from_height, None);

        // The header JSON carries every hashed field.
        let v = serde_json::to_value(&change.header).unwrap();
        for field in [
            "slot", "parentHash", "stateRoot", "txMerkleRoot", "attestMerkleRoot", "pohHash", "leaderIdcom",
            "timestamp", "txCount", "round", "nextCommitteeRoot", "mevAceMaterialHash", "hash",
        ] {
            assert!(v.get(field).is_some(), "{field}");
        }

        assert!(matches!(committee_proof(&store, Some(&lane), 6), Err(RpcError::InvalidParameter(_))));
    }

    /// Below the history floor the changes are no longer stored; the proof used to fail on the first missing
    /// block with a server error instead of saying the history is not held.
    #[test]
    fn committee_proof_below_the_history_floor_is_refused() {
        use ace_model::block_store::BlockStore as _;
        let (a, b) = (committee(10, 3), committee(20, 4));
        let roots = [a.root(), a.root(), b.root(), b.root(), b.root()];
        let store = RwLock::new(chain(&roots, &[]));
        let lane = MockLane { committees: vec![a, b], changes: vec![2], ..Default::default() };
        assert_eq!(store.write().prune_history_below(3, std::time::Duration::from_secs(60)).unwrap(), 3);
        let Err(RpcError::InvalidParameter(message)) = committee_proof(&store, Some(&lane), 1) else {
            panic!("a proof from below the floor must be refused");
        };
        assert!(message.contains("history floor: block 3"), "{message}");
        assert!(committee_proof(&store, Some(&lane), 3).is_ok());
    }

    #[test]
    fn committee_proof_continues_past_the_change_limit() {
        let committees: Vec<_> = (0..=MAX_COMMITTEE_PROOF_CHANGES as u8 + 1).map(|i| committee(i * 7, 3)).collect();
        // Block i changes to committee i for i = 1..=17; two unchanged blocks follow.
        let mut roots: Vec<[u8; 32]> = committees.iter().map(|c| c.root()).collect();
        let last = *roots.last().unwrap();
        roots.extend([last, last]);
        let store = RwLock::new(chain(&roots, &[]));
        let changes = (1..committees.len() as u64).collect();
        let lane = MockLane { committees, changes, ..Default::default() };
        let proof = committee_proof(&store, Some(&lane), 0).unwrap();
        assert_eq!(proof.changes.len(), MAX_COMMITTEE_PROOF_CHANGES);
        assert!(proof.head.is_none());
        assert_eq!(proof.next_from_height, Some(MAX_COMMITTEE_PROOF_CHANGES as u64 + 1));
        let rest = committee_proof(&store, Some(&lane), proof.next_from_height.unwrap()).unwrap();
        assert_eq!(rest.changes.len(), 1);
        assert!(rest.head.is_some());
    }

    /// A block whose parent is not stored is passed over in the head search
    /// instead of failing the call, and the provider's lookups run while the block store is not
    /// locked (a queued writer could otherwise block them behind the RPC's read lock).
    #[test]
    fn committee_proof_passes_over_a_missing_parent_and_looks_up_outside_the_lock() {
        struct LockCheckingLane {
            inner: MockLane,
            store: std::sync::Arc<RwLock<InMemoryBlockStore>>,
        }
        impl EncryptedLaneProvider for LockCheckingLane {
            fn committee_by_root(&self, root: &[u8; 32]) -> Option<ace_te::Committee> {
                assert!(self.store.try_write().is_some(), "committee lookup under the block store lock");
                self.inner.committee_by_root(root)
            }
            fn committee_change_heights(&self, from: u64, to: u64) -> Result<Vec<u64>, String> {
                assert!(self.store.try_write().is_some(), "change lookup under the block store lock");
                self.inner.committee_change_heights(from, to)
            }
            fn submit_envelope(&self, envelope: EncryptedEnvelope) -> Result<(), RpcError> {
                self.inner.submit_envelope(envelope)
            }
            fn envelope_status(&self, env_hash: &[u8; 32]) -> EncryptedTxStatus {
                self.inner.envelope_status(env_hash)
            }
            fn size_buckets(&self) -> Vec<RpcSizeBucket> {
                self.inner.size_buckets()
            }
            fn tx_fee(&self) -> u64 {
                self.inner.tx_fee()
            }
            fn encrypted_byte_fee(&self) -> u64 {
                self.inner.encrypted_byte_fee()
            }
        }

        let (a, b) = (committee(10, 3), committee(20, 4));
        // Slot 2 changes a -> b. Slot 4 is deleted, so the latest block (5) has no stored parent.
        let roots = [a.root(), a.root(), b.root(), b.root(), b.root(), b.root()];
        let mut blocks = chain(&roots, &[]);
        blocks.delete_block_by_slot(4).unwrap();
        let store = std::sync::Arc::new(RwLock::new(blocks));
        let lane = LockCheckingLane {
            inner: MockLane { committees: vec![a, b.clone()], changes: vec![2], ..Default::default() },
            store: std::sync::Arc::clone(&store),
        };
        let proof = committee_proof(&*store, Some(&lane), 0).unwrap();
        assert_eq!(proof.changes.len(), 1);
        assert_eq!(proof.changes[0].committee, RpcEncryptionCommittee::from_committee(&b));
        assert_eq!(proof.head.unwrap().header.slot, 3);
    }

    /// Malformed hex, truncated, padded and random bytes are refused with -32602 before the
    /// node sees them; a well-formed envelope reaches the node and its env_hash is returned.
    #[test]
    fn send_encrypted_transaction_rejects_malformed_envelopes_without_panicking() {
        let lane = MockLane::default();
        let c = committee(10, 3);
        let envelope = ace_te::encrypt(&c, [7; 32], 3, 0, &[42; 32], b"inner payload").unwrap();
        let encoded = EncryptedEnvelope {
            envelope,
            credential: TaggedSignature { algorithm: SignatureAlgorithm::Ed25519, bytes: vec![5; 64] },
        }
        .encode();

        let mut bad: Vec<String> = vec!["zz".into(), "abc".into(), String::new(), "00".into()];
        for cut in [1, 10, ace_te::HEADER_LEN, ace_te::HEADER_LEN + 4, encoded.len() / 2, encoded.len() - 1] {
            bad.push(hex::encode(&encoded[..cut]));
        }
        bad.push(hex::encode([encoded.as_slice(), &[0]].concat()));
        let mut wrong_alg = encoded.clone();
        let alg_at = encoded.len() - 64 - 4 - 1;
        wrong_alg[alg_at] = SignatureAlgorithm::Secp256k1.tag();
        bad.push(hex::encode(&wrong_alg));
        let mut huge_n = encoded.clone();
        huge_n[ace_te::HEADER_LEN..ace_te::HEADER_LEN + 4].copy_from_slice(&u32::MAX.to_be_bytes());
        bad.push(hex::encode(&huge_n));
        let mut x = 0x9e37_79b9u32;
        for len in [1usize, 77, 4096, 20_000] {
            let noise: Vec<u8> = (0..len)
                .map(|_| {
                    x ^= x << 13;
                    x ^= x >> 17;
                    x ^= x << 5;
                    x as u8
                })
                .collect();
            bad.push(hex::encode(noise));
        }
        for input in &bad {
            let err = send_encrypted_transaction(Some(&lane), input).unwrap_err();
            assert!(matches!(err, RpcError::InvalidHex(_) | RpcError::InvalidParameter(_)), "{err}");
            assert_eq!(jsonrpsee::types::ErrorObjectOwned::from(err).code(), -32602);
        }
        assert!(lane.submitted.lock().is_empty());

        let env_hash = send_encrypted_transaction(Some(&lane), &format!("0x{}", hex::encode(&encoded))).unwrap();
        let submitted = lane.submitted.lock();
        assert_eq!(submitted.len(), 1);
        assert_eq!(env_hash, hex::encode(submitted[0].env_hash()));
        assert_eq!(submitted[0].encode(), encoded);
    }

    /// `ace_getEncryptedLaneParams` returns the node's genesis size buckets in `size_bucket`
    /// order and the inclusion fee terms.
    #[test]
    fn encrypted_lane_params_list_the_size_buckets_in_order() {
        assert!(matches!(encrypted_lane_params(None), Err(RpcError::ServerError(_))));
        let params = encrypted_lane_params(Some(&MockLane::default())).unwrap();
        assert_eq!(
            serde_json::to_value(params).unwrap(),
            serde_json::json!({
                "sizeBuckets": [
                    { "bytes": 512, "gasLimit": 200_000 },
                    { "bytes": 2048, "gasLimit": 1_000_000 },
                ],
                "txFee": 20_000,
                "encryptedByteFee": 3,
                "evmGasPrice": 1,
            })
        );
    }

    #[test]
    fn encrypted_tx_status_validates_the_hash_and_encodes_the_status() {
        let lane = MockLane::default();
        for bad in ["", "zz", &"11".repeat(31), &"11".repeat(33)] {
            assert_eq!(
                jsonrpsee::types::ErrorObjectOwned::from(encrypted_tx_status(Some(&lane), bad).unwrap_err()).code(),
                -32602
            );
        }
        let resolved = encrypted_tx_status(Some(&lane), &format!("0x{}", "01".repeat(32))).unwrap();
        assert_eq!(
            serde_json::to_value(resolved).unwrap(),
            serde_json::json!({
                "status": "resolved", "includedHeight": 7, "resolvedHeight": 8, "verdict": "valid", "success": false
            })
        );
        let unknown = encrypted_tx_status(Some(&lane), &"22".repeat(32)).unwrap();
        assert_eq!(serde_json::to_value(unknown).unwrap(), serde_json::json!({ "status": "unknown" }));
        assert_eq!(
            serde_json::to_value(EncryptedTxStatus::Included { included_height: 4 }).unwrap(),
            serde_json::json!({ "status": "included", "includedHeight": 4 })
        );
        assert_eq!(
            serde_json::to_value(EncryptedTxStatus::Resolved {
                included_height: 4,
                resolved_height: 5,
                verdict: EnvelopeOutcome::Undecryptable,
                success: None,
            })
            .unwrap(),
            serde_json::json!({ "status": "resolved", "includedHeight": 4, "resolvedHeight": 5, "verdict": "undecryptable" })
        );
    }
}
