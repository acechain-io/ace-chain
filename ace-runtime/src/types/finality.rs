//! Finality types: FinalityCertificate and FinalityState.
//!
//! ## FinalityCertificate (Definition 7 in the paper)
//! Base fields:
//! - block_hash: 32 bytes
//! - slot: 8 bytes
//! - proof: opaque bytes (mock fixed-size 256; STARK proofs are variable-size)
//! - id_com_commitment: 32 bytes
//!
//! ## FinalityState
//! Five states from Algorithm 2 (Finality State Machine):
//! {Pending, Soft, BackupWait, Hard, RolledBack}

use serde::de::{self, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use std::fmt;

use crate::crypto::sig_algo::{TaggedPubkey, TaggedSignature};

use crate::config::MOCK_PROOF_BYTES;

/// Header for an empty finality certificate proof (0-entry bundle).
/// Format: PROOF_BUNDLE_MAGIC (4) + version (1) + count=0 (4) = 9 bytes.
/// Used when a block has no ZK-provable transactions, such as an empty block
/// or an all-raw-chain block.
pub const EMPTY_FC_PROOF_HEADER: [u8; 9] = [0x41, 0x43, 0x50, 0x53, 3, 0, 0, 0, 0]; // ACPS, v3, 0 entries

/// A ZK proof representation.
///
/// In the reference implementation, this is an opaque byte array.
/// Mock mode uses a fixed 256-byte payload; STARK mode carries
/// variable-size proofs for block-level verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZkProof {
    /// Raw proof bytes.
    pub data: Vec<u8>,
}

impl ZkProof {
    /// Create a proof from raw bytes.
    pub fn from_bytes(data: Vec<u8>) -> Self {
        Self { data }
    }

    /// Mock proof size (used by MockProver).
    pub const SIZE: usize = MOCK_PROOF_BYTES;

    /// Check if the proof is structurally well-formed.
    ///
    /// STARK proofs are variable size — just check non-empty.
    /// Mock proofs are fixed-size (256 bytes).
    pub fn is_well_formed(&self) -> bool {
        !self.data.is_empty()
    }
}

/// Semantic mode for the finality proof payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum FinalityProofMode {
    /// STARK proof bundle (`ACPS`) with STARK-based verification.
    #[default]
    StarkV1,
}

/// Serde default for `proof_mode` when deserializing historical FCs that
/// predate the field.
fn default_proof_mode() -> FinalityProofMode {
    FinalityProofMode::StarkV1
}

/// Finality certificate: proof that a block is finalized.
///
/// Mock mode uses a fixed-size 256-byte proof. STARK mode carries a
/// proof bundle whose entries contain variable-size STARK proofs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FinalityCertificate {
    /// SHA-256 hash of the finalized block header.
    pub block_hash: [u8; 32],
    /// Slot number of the finalized block.
    pub slot: u64,
    /// ZK proof (mock or STARK bundle).
    pub proof: ZkProof,
    /// Commitment to the list of identity commitments in the block.
    pub id_com_commitment: [u8; 32],
    /// Semantic interpretation of `proof`.
    ///
    /// Defaults to `StarkV1` when deserializing historical data that
    /// predates this field.
    #[serde(default = "default_proof_mode")]
    pub proof_mode: FinalityProofMode,
    /// Commitment to the ordered authorization statements in the block.
    #[serde(default)]
    pub statement_root: [u8; 32],
    /// Number of transactions covered by the proof.
    ///
    /// Legacy certificates created before this field existed deserialize with
    /// `0` and are still accepted via compatibility rules.
    #[serde(default)]
    pub tx_count: u32,
}

impl FinalityCertificate {
    /// Check structural well-formedness (not cryptographic validity).
    pub fn is_well_formed(&self) -> bool {
        match self.proof_mode {
            FinalityProofMode::StarkV1 => self.proof.is_well_formed(),
        }
    }
}

/// Validator snapshot pinned by a BTC exit graph.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BtcHardFinalityValidator {
    pub id: [u8; 32],
    pub stake: u64,
    pub signing_pubkey: TaggedPubkey,
}

/// A validator signature emitted only after its local finality FSM reaches Hard.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BtcHardFinalityAttestation {
    pub voter: [u8; 32],
    pub signature: TaggedSignature,
}

/// A >2/3 stake certificate consumable by the BTC peg-out proof program.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BtcHardFinalityCertificate {
    pub chain_id: u32,
    pub height: u64,
    pub block_hash: [u8; 32],
    pub runtime_finality_certificate_hash: [u8; 32],
    pub validators: Vec<BtcHardFinalityValidator>,
    pub attestations: Vec<BtcHardFinalityAttestation>,
}

/// Minimum Bitcoin confirmation depth (inclusive of the payout block itself)
/// that validators must observe before signing a payout-finality attestation.
///
/// This is the same depth the BitVM peg-out guest enforces; both sides read
/// this constant so an attestation can never be accepted at a shallower depth
/// than the proof program requires.
pub const MIN_BTC_PAYOUT_CONFIRMATIONS: u32 = 6;

/// A >2/3 stake certificate that a Bitcoin payout block is buried in the
/// canonical chain observed by the validator snapshot pinned by a BitVM graph.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BtcPayoutFinalityCertificate {
    pub ace_chain_id: u32,
    pub bitcoin_network: u8,
    pub payout_block_hash: [u8; 32],
    pub payout_block_height: u32,
    pub observed_tip_hash: [u8; 32],
    pub observed_tip_height: u32,
    pub validators: Vec<BtcHardFinalityValidator>,
    pub attestations: Vec<BtcHardFinalityAttestation>,
}

/// Signature scheme a Phase B committee member uses when attesting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[repr(u8)]
pub enum PhaseBSigScheme {
    /// secp256k1 `ecrecover` attesting address (`ProofVerifiedRelease`).
    #[default]
    Secp256k1 = 0,
    /// ACE consensus Ed25519 key (`ProofVerifiedReleaseEd25519`).
    Ed25519 = 1,
}

fn default_phase_b_sig_scheme() -> PhaseBSigScheme {
    PhaseBSigScheme::Secp256k1
}

fn optional_bincode_trailing<'de, T, A>(seq: &mut A) -> Result<Option<T>, A::Error>
where
    T: Deserialize<'de>,
    A: SeqAccess<'de>,
{
    match seq.next_element::<T>() {
        Ok(value) => Ok(value),
        Err(error) => {
            let msg = error.to_string().to_ascii_lowercase();
            if msg.contains("eof")
                || msg.contains("end of file")
                || msg.contains("io error")
                || msg.contains("unexpected end")
            {
                Ok(None)
            } else {
                Err(error)
            }
        }
    }
}

/// One member of a Phase B proof-verified egress committee.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PhaseBFinalityValidator {
    /// ACE validator id (`id_com`).
    pub ace_id: [u8; 32],
    /// secp256k1 attesting address registered on the destination contract.
    pub attestor: [u8; 20],
    /// ACE stake weighting the quorum.
    pub stake: u64,
    /// Which attesting key this member signs with.
    #[serde(default = "default_phase_b_sig_scheme")]
    pub scheme: PhaseBSigScheme,
    /// Ed25519 public key when `scheme == Ed25519`; zero when secp.
    #[serde(default)]
    pub ed25519_pubkey: [u8; 32],
}

/// One validator signature over a Phase B hard-final header statement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PhaseBFinalityAttestation {
    pub voter: [u8; 32],
    /// `r || s || v` Ethereum-style signature over the attestation digest.
    pub signature: Vec<u8>,
}

/// Aggregated >2/3 stake certificate for one hard-final Phase B header.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PhaseBFinalityCertificate {
    pub ace_chain_id: u64,
    pub destination_domain: [u8; 32],
    pub epoch: u64,
    pub height: u64,
    pub block_hash: [u8; 32],
    pub state_root: [u8; 32],
    pub withdrawals_root: [u8; 32],
    /// Signature scheme every attestation in this certificate uses.
    pub scheme: PhaseBSigScheme,
    pub validators: Vec<PhaseBFinalityValidator>,
    pub attestations: Vec<PhaseBFinalityAttestation>,
    /// L2 vault deposits tree root (Tron / Ethereum). Bound into the L2 commit
    /// digest when non-zero; zero on legacy V2 / BSC certificates.
    pub deposits_root: [u8; 32],
    /// Hash of the ACE genesis block, bound into the statement.
    pub ace_genesis_hash: [u8; 32],
    /// Identity of the destination vault instance, as registered in the chain registry.
    pub vault_id: [u8; 32],
    /// Header time of the attested ACE block, Unix milliseconds.
    pub ace_timestamp_ms: u64,
}

impl<'de> Deserialize<'de> for PhaseBFinalityCertificate {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        const FIELDS: &[&str] = &[
            "ace_chain_id",
            "destination_domain",
            "epoch",
            "height",
            "block_hash",
            "state_root",
            "withdrawals_root",
            "scheme",
            "validators",
            "attestations",
            "deposits_root",
            "ace_genesis_hash",
            "vault_id",
            "ace_timestamp_ms",
        ];
        deserializer.deserialize_struct("PhaseBFinalityCertificate", FIELDS, PhaseBCertVisitor)
    }
}

struct PhaseBCertVisitor;

impl<'de> Visitor<'de> for PhaseBCertVisitor {
    type Value = PhaseBFinalityCertificate;

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("PhaseBFinalityCertificate")
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        Ok(PhaseBFinalityCertificate {
            ace_chain_id: seq
                .next_element()?
                .ok_or_else(|| de::Error::invalid_length(0, &self))?,
            destination_domain: seq
                .next_element()?
                .ok_or_else(|| de::Error::invalid_length(1, &self))?,
            epoch: seq
                .next_element()?
                .ok_or_else(|| de::Error::invalid_length(2, &self))?,
            height: seq
                .next_element()?
                .ok_or_else(|| de::Error::invalid_length(3, &self))?,
            block_hash: seq
                .next_element()?
                .ok_or_else(|| de::Error::invalid_length(4, &self))?,
            state_root: seq
                .next_element()?
                .ok_or_else(|| de::Error::invalid_length(5, &self))?,
            withdrawals_root: seq
                .next_element()?
                .ok_or_else(|| de::Error::invalid_length(6, &self))?,
            scheme: seq
                .next_element()?
                .ok_or_else(|| de::Error::invalid_length(7, &self))?,
            validators: seq
                .next_element()?
                .ok_or_else(|| de::Error::invalid_length(8, &self))?,
            attestations: seq
                .next_element()?
                .ok_or_else(|| de::Error::invalid_length(9, &self))?,
            deposits_root: seq
                .next_element()?
                .ok_or_else(|| de::Error::invalid_length(10, &self))?,
            ace_genesis_hash: seq
                .next_element()?
                .ok_or_else(|| de::Error::invalid_length(11, &self))?,
            vault_id: seq
                .next_element()?
                .ok_or_else(|| de::Error::invalid_length(12, &self))?,
            ace_timestamp_ms: seq
                .next_element()?
                .ok_or_else(|| de::Error::invalid_length(13, &self))?,
        })
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut ace_chain_id = None;
        let mut destination_domain = None;
        let mut epoch = None;
        let mut height = None;
        let mut block_hash = None;
        let mut state_root = None;
        let mut withdrawals_root = None;
        let mut scheme = None;
        let mut validators = None;
        let mut attestations = None;
        let mut deposits_root = None;
        let mut ace_genesis_hash = None;
        let mut vault_id = None;
        let mut ace_timestamp_ms = None;
        while let Some(key) = map.next_key::<String>()? {
            match key.as_str() {
                "ace_chain_id" => ace_chain_id = Some(map.next_value()?),
                "destination_domain" => destination_domain = Some(map.next_value()?),
                "epoch" => epoch = Some(map.next_value()?),
                "height" => height = Some(map.next_value()?),
                "block_hash" => block_hash = Some(map.next_value()?),
                "state_root" => state_root = Some(map.next_value()?),
                "withdrawals_root" => withdrawals_root = Some(map.next_value()?),
                "scheme" => scheme = Some(map.next_value()?),
                "validators" => validators = Some(map.next_value()?),
                "attestations" => attestations = Some(map.next_value()?),
                "deposits_root" => deposits_root = Some(map.next_value()?),
                "ace_genesis_hash" => ace_genesis_hash = Some(map.next_value()?),
                "vault_id" => vault_id = Some(map.next_value()?),
                "ace_timestamp_ms" => ace_timestamp_ms = Some(map.next_value()?),
                _ => {
                    let _: de::IgnoredAny = map.next_value()?;
                }
            }
        }
        Ok(PhaseBFinalityCertificate {
            ace_chain_id: ace_chain_id.ok_or_else(|| de::Error::missing_field("ace_chain_id"))?,
            destination_domain: destination_domain
                .ok_or_else(|| de::Error::missing_field("destination_domain"))?,
            epoch: epoch.ok_or_else(|| de::Error::missing_field("epoch"))?,
            height: height.ok_or_else(|| de::Error::missing_field("height"))?,
            block_hash: block_hash.ok_or_else(|| de::Error::missing_field("block_hash"))?,
            state_root: state_root.ok_or_else(|| de::Error::missing_field("state_root"))?,
            withdrawals_root: withdrawals_root
                .ok_or_else(|| de::Error::missing_field("withdrawals_root"))?,
            scheme: scheme.unwrap_or(PhaseBSigScheme::Secp256k1),
            validators: validators.ok_or_else(|| de::Error::missing_field("validators"))?,
            attestations: attestations.ok_or_else(|| de::Error::missing_field("attestations"))?,
            deposits_root: deposits_root.ok_or_else(|| de::Error::missing_field("deposits_root"))?,
            ace_genesis_hash: ace_genesis_hash
                .ok_or_else(|| de::Error::missing_field("ace_genesis_hash"))?,
            vault_id: vault_id.ok_or_else(|| de::Error::missing_field("vault_id"))?,
            ace_timestamp_ms: ace_timestamp_ms
                .ok_or_else(|| de::Error::missing_field("ace_timestamp_ms"))?,
        })
    }
}

/// Aggregation key for Phase B attestations.
pub type PhaseBFinalityKey = ([u8; 32], u64, u64, [u8; 32], [u8; 32], [u8; 32]);

impl PhaseBFinalityCertificate {
    pub fn key(&self) -> PhaseBFinalityKey {
        (
            self.destination_domain,
            self.epoch,
            self.height,
            self.block_hash,
            self.withdrawals_root,
            self.vault_id,
        )
    }
}

/// Per-height snapshot of Phase B withdrawals Merkle roots.
///
/// Recorded when height `H` is committed (post-state), then used to emit/verify
/// Phase B finality attestations for that height instead of reading live tip state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PhaseBWithdrawalsCheckpoint {
    pub height: u64,
    pub block_hash: [u8; 32],
    pub state_root: [u8; 32],
    /// `(destination_domain, withdrawals_root, leaf_count)`
    pub roots: Vec<([u8; 32], [u8; 32], u64)>,
    /// `(destination_domain, deposits_root, leaf_count)` — Tron/Ethereum L2 vaults.
    pub deposit_roots: Vec<([u8; 32], [u8; 32], u64)>,
    /// Previous checkpoint inherited by this sparse delta. `None` denotes a
    /// legacy/materialized checkpoint containing all roots.
    #[serde(default)]
    pub parent_height: Option<u64>,
}

impl<'de> Deserialize<'de> for PhaseBWithdrawalsCheckpoint {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        const FIELDS: &[&str] = &[
            "height",
            "block_hash",
            "state_root",
            "roots",
            "deposit_roots",
            "parent_height",
        ];
        deserializer.deserialize_struct(
            "PhaseBWithdrawalsCheckpoint",
            FIELDS,
            PhaseBCheckpointVisitor,
        )
    }
}

struct PhaseBCheckpointVisitor;

impl<'de> Visitor<'de> for PhaseBCheckpointVisitor {
    type Value = PhaseBWithdrawalsCheckpoint;

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("PhaseBWithdrawalsCheckpoint")
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        Ok(PhaseBWithdrawalsCheckpoint {
            height: seq
                .next_element()?
                .ok_or_else(|| de::Error::invalid_length(0, &self))?,
            block_hash: seq
                .next_element()?
                .ok_or_else(|| de::Error::invalid_length(1, &self))?,
            state_root: seq
                .next_element()?
                .ok_or_else(|| de::Error::invalid_length(2, &self))?,
            roots: seq
                .next_element()?
                .ok_or_else(|| de::Error::invalid_length(3, &self))?,
            deposit_roots: optional_bincode_trailing(&mut seq)?.unwrap_or_default(),
            parent_height: optional_bincode_trailing(&mut seq)?.unwrap_or_default(),
        })
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut height = None;
        let mut block_hash = None;
        let mut state_root = None;
        let mut roots = None;
        let mut deposit_roots = None;
        let mut parent_height = None;
        while let Some(key) = map.next_key::<String>()? {
            match key.as_str() {
                "height" => height = Some(map.next_value()?),
                "block_hash" => block_hash = Some(map.next_value()?),
                "state_root" => state_root = Some(map.next_value()?),
                "roots" => roots = Some(map.next_value()?),
                "deposit_roots" => deposit_roots = Some(map.next_value()?),
                "parent_height" => parent_height = Some(map.next_value()?),
                _ => {
                    let _: de::IgnoredAny = map.next_value()?;
                }
            }
        }
        Ok(PhaseBWithdrawalsCheckpoint {
            height: height.ok_or_else(|| de::Error::missing_field("height"))?,
            block_hash: block_hash.ok_or_else(|| de::Error::missing_field("block_hash"))?,
            state_root: state_root.ok_or_else(|| de::Error::missing_field("state_root"))?,
            roots: roots.ok_or_else(|| de::Error::missing_field("roots"))?,
            deposit_roots: deposit_roots.unwrap_or_default(),
            parent_height: parent_height.unwrap_or_default(),
        })
    }
}

impl PhaseBWithdrawalsCheckpoint {
    pub fn root_for(&self, destination_domain: &[u8; 32]) -> Option<[u8; 32]> {
        self.roots
            .iter()
            .find(|(domain, _, _)| domain == destination_domain)
            .map(|(_, root, _)| *root)
    }

    pub fn leaf_count_for(&self, destination_domain: &[u8; 32]) -> Option<u64> {
        self.roots
            .iter()
            .find(|(domain, _, _)| domain == destination_domain)
            .map(|(_, _, leaf_count)| *leaf_count)
    }

    pub fn deposit_root_for(&self, destination_domain: &[u8; 32]) -> Option<[u8; 32]> {
        self.deposit_roots
            .iter()
            .find(|(domain, _, _)| domain == destination_domain)
            .map(|(_, root, _)| *root)
    }
}

/// Decode a stored/gossiped Phase B certificate. Custom [`Deserialize`] on the
/// type is what makes nested P2P `NetworkMessage` bytes work; this helper is
/// the same decoder used by RocksDB.
pub fn decode_phase_b_finality_certificate(
    bytes: &[u8],
) -> Result<PhaseBFinalityCertificate, bincode::Error> {
    bincode::deserialize(bytes)
}

/// Decode a stored Phase B checkpoint, accepting the pre-Tron layout that
/// lacked `deposit_roots`.
pub fn decode_phase_b_withdrawals_checkpoint(
    bytes: &[u8],
) -> Result<PhaseBWithdrawalsCheckpoint, bincode::Error> {
    bincode::deserialize(bytes)
}

/// Storage key for one persisted Phase B certificate.
pub fn phase_b_finality_storage_key(destination_domain: &[u8; 32], height: u64) -> [u8; 40] {
    let mut key = [0u8; 40];
    key[..32].copy_from_slice(destination_domain);
    key[32..].copy_from_slice(&height.to_le_bytes());
    key
}

/// Canonical BitVM2 commitment to a validator snapshot.
///
/// These are the exact bytes the BitVM peg-out guest recomputes from its own
/// validator list (`ace/bitvm2/validator-set/v1`, sorted by id, canonical
/// bincode), so a node can compare its live set against the commitment frozen
/// into a graph setup without linking the guest or host BitVM crates.
pub fn btc_bitvm_validator_set_commitment(validators: &[BtcHardFinalityValidator]) -> [u8; 32] {
    use sha2::{Digest, Sha256};

    let mut sorted = validators.to_vec();
    sorted.sort_by(|left, right| left.id.cmp(&right.id));
    let encoded =
        bincode::serialize(&sorted).expect("validator snapshot serialization cannot fail");
    let mut hasher = Sha256::new();
    hasher.update(b"ace/bitvm2/validator-set/v1");
    hasher.update(encoded);
    hasher.finalize().into()
}

/// Canonical commitment to the runtime finality certificate attested for BTC exits.
pub fn btc_runtime_finality_certificate_hash(cert: &FinalityCertificate) -> [u8; 32] {
    use sha2::{Digest, Sha256};

    let encoded = bincode::serialize(cert).expect("FinalityCertificate serialization cannot fail");
    let mut hasher = Sha256::new();
    hasher.update(b"ace/bitvm2/runtime-finality-certificate/v1");
    hasher.update((encoded.len() as u64).to_le_bytes());
    hasher.update(encoded);
    hasher.finalize().into()
}

/// Domain-separated signing input for post-Hard-finality attestations.
pub fn btc_hard_finality_signing_message(
    chain_id: u32,
    height: u64,
    block_hash: &[u8; 32],
    runtime_finality_certificate_hash: &[u8; 32],
    voter: &[u8; 32],
) -> [u8; 32] {
    use sha2::{Digest, Sha256};

    let mut hasher = Sha256::new();
    hasher.update(b"ACE-BITVM-HARD-FINALITY-V1");
    hasher.update(chain_id.to_le_bytes());
    hasher.update(height.to_le_bytes());
    hasher.update(block_hash);
    hasher.update(runtime_finality_certificate_hash);
    hasher.update(voter);
    hasher.finalize().into()
}

/// Domain-separated signing input for a canonical Bitcoin payout observation.
pub fn btc_payout_finality_signing_message(
    ace_chain_id: u32,
    bitcoin_network: u8,
    payout_block_hash: &[u8; 32],
    payout_block_height: u32,
    observed_tip_hash: &[u8; 32],
    observed_tip_height: u32,
    voter: &[u8; 32],
) -> [u8; 32] {
    use sha2::{Digest, Sha256};

    let mut hasher = Sha256::new();
    hasher.update(b"ACE-BITVM-BTC-PAYOUT-FINALITY-V2");
    hasher.update(ace_chain_id.to_le_bytes());
    hasher.update([bitcoin_network]);
    hasher.update(payout_block_hash);
    hasher.update(payout_block_height.to_le_bytes());
    hasher.update(observed_tip_hash);
    hasher.update(observed_tip_height.to_le_bytes());
    hasher.update(voter);
    hasher.finalize().into()
}

/// Finality state of a block (Algorithm 2 in the paper).
///
/// State machine transitions:
/// - `Pending` → `Soft`: on receiving ⅔ stake-weighted votes
/// - `Soft` → `Hard`: on receiving a valid finality certificate
/// - `Soft` → `BackupWait`: on builder timeout (K slots), builder slashed
/// - `Soft` → `RolledBack`: on receiving an invalid FC
/// - `BackupWait` → `Hard`: on receiving a valid FC from backup prover
/// - `BackupWait` → `RolledBack`: on backup timeout (K+K' slots), txs requeued
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum FinalityState {
    /// Block has been proposed but not yet confirmed by ⅔ votes.
    Pending,
    /// Block has achieved soft finality (⅔ BFT votes, ~400 ms).
    Soft,
    /// Builder timed out; waiting for backup prover (slashed builder).
    BackupWait,
    /// Block has achieved hard finality (valid ZK proof verified).
    Hard,
    /// Block has been rolled back (invalid/missing FC or full timeout).
    RolledBack,
}

#[cfg(test)]
mod btc_finality_tests {
    use super::*;

    fn payout_message(
        chain: u32,
        network: u8,
        block: [u8; 32],
        height: u32,
        tip: [u8; 32],
        tip_height: u32,
        voter: [u8; 32],
    ) -> [u8; 32] {
        btc_payout_finality_signing_message(
            chain, network, &block, height, &tip, tip_height, &voter,
        )
    }

    #[test]
    fn payout_signing_message_binds_every_field() {
        let base = payout_message(7, 3, [1; 32], 100, [2; 32], 105, [3; 32]);
        let variants = [
            payout_message(8, 3, [1; 32], 100, [2; 32], 105, [3; 32]),
            payout_message(7, 4, [1; 32], 100, [2; 32], 105, [3; 32]),
            payout_message(7, 3, [9; 32], 100, [2; 32], 105, [3; 32]),
            payout_message(7, 3, [1; 32], 101, [2; 32], 105, [3; 32]),
            payout_message(7, 3, [1; 32], 100, [9; 32], 105, [3; 32]),
            payout_message(7, 3, [1; 32], 100, [2; 32], 106, [3; 32]),
            payout_message(7, 3, [1; 32], 100, [2; 32], 105, [9; 32]),
        ];
        for variant in variants {
            assert_ne!(base, variant);
        }
        assert_eq!(
            base,
            payout_message(7, 3, [1; 32], 100, [2; 32], 105, [3; 32])
        );
    }

    #[test]
    fn payout_and_hard_finality_domains_do_not_collide() {
        // Both messages hash a chain id, a 32-byte block hash, a second
        // 32-byte commitment and a voter; only the domain tag separates them.
        let payout = payout_message(7, 0, [1; 32], 0, [2; 32], 6, [3; 32]);
        let hard = btc_hard_finality_signing_message(7, 0, &[1; 32], &[2; 32], &[3; 32]);
        assert_ne!(payout, hard);
    }

    #[test]
    fn min_payout_confirmations_is_a_meaningful_depth() {
        assert!(MIN_BTC_PAYOUT_CONFIRMATIONS >= 6);
    }

    #[test]
    fn bitvm_validator_set_commitment_is_order_independent_and_stake_bound() {
        let validator = |id: u8, stake: u64| BtcHardFinalityValidator {
            id: [id; 32],
            stake,
            signing_pubkey: TaggedPubkey::ed25519([id; 32]),
        };
        let ascending = [validator(1, 10), validator(2, 20)];
        let descending = [validator(2, 20), validator(1, 10)];
        assert_eq!(
            btc_bitvm_validator_set_commitment(&ascending),
            btc_bitvm_validator_set_commitment(&descending)
        );

        // Stake movement is a set change: the commitment must follow it.
        let restaked = [validator(1, 11), validator(2, 20)];
        assert_ne!(
            btc_bitvm_validator_set_commitment(&ascending),
            btc_bitvm_validator_set_commitment(&restaked)
        );
        // So is losing or gaining a member.
        assert_ne!(
            btc_bitvm_validator_set_commitment(&ascending),
            btc_bitvm_validator_set_commitment(&ascending[..1])
        );
    }
}

#[cfg(test)]
mod phase_b_bincode_compat_tests {
    use super::*;
    use serde::{Deserialize, Serialize};

    #[test]
    fn old_checkpoint_without_deposit_roots_still_decodes() {
        #[derive(Serialize)]
        struct LegacyCheckpoint {
            height: u64,
            block_hash: [u8; 32],
            state_root: [u8; 32],
            roots: Vec<([u8; 32], [u8; 32], u64)>,
        }
        let bytes = bincode::serialize(&LegacyCheckpoint {
            height: 1,
            block_hash: [2; 32],
            state_root: [3; 32],
            roots: vec![([4; 32], [5; 32], 6)],
        })
        .unwrap();
        let decoded = decode_phase_b_withdrawals_checkpoint(&bytes).unwrap();
        assert_eq!(decoded.height, 1);
        assert_eq!(decoded.roots.len(), 1);
        assert!(decoded.deposit_roots.is_empty());
        let nested = bincode::deserialize::<PhaseBWithdrawalsCheckpoint>(&bytes).unwrap();
        assert!(nested.deposit_roots.is_empty());
    }

    /// Certificates carry their vault binding in every encoding: stored and gossiped nested in a
    /// network message. The binding took effect from genesis, so no certificate lacks it.
    #[test]
    fn certificate_round_trips_with_its_binding() {
        #[derive(Serialize, Deserialize)]
        enum Wrap {
            Cert(PhaseBFinalityCertificate),
        }
        let current = PhaseBFinalityCertificate {
            ace_chain_id: 1,
            destination_domain: [2; 32],
            epoch: 3,
            height: 4,
            block_hash: [5; 32],
            state_root: [6; 32],
            withdrawals_root: [7; 32],
            scheme: PhaseBSigScheme::Secp256k1,
            validators: Vec::new(),
            attestations: Vec::new(),
            deposits_root: [9; 32],
            ace_genesis_hash: [10; 32],
            vault_id: [11; 32],
            ace_timestamp_ms: 12,
        };
        let bytes = bincode::serialize(&current).unwrap();
        assert_eq!(decode_phase_b_finality_certificate(&bytes).unwrap(), current);
        let Wrap::Cert(nested) = bincode::deserialize(&bincode::serialize(&Wrap::Cert(current.clone())).unwrap()).unwrap();
        assert_eq!(nested, current);
        assert!(bincode::deserialize::<PhaseBFinalityCertificate>(&bytes[..bytes.len() - 8]).is_err());
    }

    /// Review fix 7 (2026-11-27): attestations for another vault identity are aggregated under their own key.
    #[test]
    fn certificate_key_separates_vault_ids() {
        let cert = PhaseBFinalityCertificate {
            ace_chain_id: 1,
            destination_domain: [2; 32],
            epoch: 3,
            height: 4,
            block_hash: [5; 32],
            state_root: [6; 32],
            withdrawals_root: [7; 32],
            scheme: PhaseBSigScheme::Secp256k1,
            validators: Vec::new(),
            attestations: Vec::new(),
            deposits_root: [9; 32],
            ace_genesis_hash: [10; 32],
            vault_id: [11; 32],
            ace_timestamp_ms: 12,
        };
        let other_vault = PhaseBFinalityCertificate { vault_id: [12; 32], ..cert.clone() };
        assert_ne!(cert.key(), other_vault.key());
    }

    #[test]
    fn current_checkpoint_still_round_trips_first() {
        let checkpoint = PhaseBWithdrawalsCheckpoint {
            height: 9,
            block_hash: [1; 32],
            state_root: [2; 32],
            roots: Vec::new(),
            deposit_roots: vec![([3; 32], [4; 32], 5)],
            parent_height: None,
        };
        let bytes = bincode::serialize(&checkpoint).unwrap();
        let decoded = decode_phase_b_withdrawals_checkpoint(&bytes).unwrap();
        assert_eq!(decoded.deposit_roots, checkpoint.deposit_roots);
    }
}

impl FinalityState {
    /// Returns true if this is a terminal state.
    pub fn is_terminal(&self) -> bool {
        matches!(self, FinalityState::Hard | FinalityState::RolledBack)
    }

    /// Returns true if the block is considered confirmed (soft or hard).
    pub fn is_confirmed(&self) -> bool {
        matches!(
            self,
            FinalityState::Soft | FinalityState::BackupWait | FinalityState::Hard
        )
    }
}
