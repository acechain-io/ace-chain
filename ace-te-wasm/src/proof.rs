//! Wallet-side committee verification.
//!
//! The wallet trusts only a committee checkpoint built into it. From the checkpoint it walks
//! the `ace_getCommitteeProof` pages (ace-rpc `encrypted_lane.rs`) and, for each committee
//! change `H_i` with parent `P_i`, checks
//!
//! 1. `BlockHeader::hash(P_i) = H_i.parent_hash` and `P_i.next_committee_root = r`, the root
//!    known so far (an omitted change, implicit ones included, breaks this link);
//! 2. the commit certificate of `H_i`: its precommits for `BlockHeader::hash(H_i)` signed with
//!    ML-DSA-44 over `ace_p2p::messages::precommit_sign_message` by more than 2/3 of the known
//!    committee, counted per member (equal stake);
//! 3. the new members hash to `H_i.next_committee_root` under the checkpoint's `genesis_hash`
//!    and `chain_id` (a proof from another reset of the chain fails here);
//!
//! and then for the head: the same parent link, the head's own `next_committee_root = r`
//! (the head must not be an omitted change), its certificate, and a head timestamp no
//! older than [`WALLET_HEAD_FRESHNESS_MS`] by the local clock. A checkpoint older
//! than [`WALLET_CHECKPOINT_MAX_AGE_MS`] is refused before anything else.

use std::collections::HashSet;
use std::fmt;

use ace_te::{has_quorum, Committee};
use serde::Deserialize;
use sha2::{Digest, Sha256};

/// `wallet_checkpoint_max_age`: 7 days.
pub const WALLET_CHECKPOINT_MAX_AGE_MS: u64 = 7 * 24 * 60 * 60 * 1000;

/// `wallet_head_freshness_ms`: 60 seconds.
pub const WALLET_HEAD_FRESHNESS_MS: u64 = 60 * 1000;

/// Raw ML-DSA-44 public key and signature lengths (FIPS 204).
const ML_DSA_44_PK_LEN: usize = 1312;
const ML_DSA_44_SIG_LEN: usize = 2420;

/// Why a checkpoint or a committee proof was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProofError {
    /// Malformed JSON or field.
    Format(String),
    /// The checkpoint is older than [`WALLET_CHECKPOINT_MAX_AGE_MS`].
    CheckpointTooOld,
    /// A change or the head is not above the height verified before it.
    HeightOrder { height: u64, after: u64 },
    /// `BlockHeader::hash(parent) != header.parent_hash`.
    ParentLink { height: u64 },
    /// The parent's `next_committee_root` is not the known root: a committee change is missing.
    MissingChange { height: u64 },
    /// The certificate does not name the header, or it is for another chain.
    CertificateTarget { height: u64 },
    /// Fewer than a quorum of valid precommits from the known committee.
    NoQuorum { height: u64, valid: usize, n: usize },
    /// The new committee is for another chain or reset, or does not hash to the header's root.
    CommitteeRoot { height: u64 },
    /// The head changes the committee (`next_committee_root` differs from the known root).
    HeadChangesCommittee { height: u64 },
    /// The proof ends without a head, or a head is followed by more pages.
    MissingHead,
    /// The head timestamp is older than [`WALLET_HEAD_FRESHNESS_MS`] by the local clock.
    StaleHead { timestamp_ms: u64, now_ms: u64 },
}

impl fmt::Display for ProofError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Format(e) => write!(f, "committee proof: {e}"),
            Self::CheckpointTooOld => write!(
                f,
                "the wallet's committee checkpoint is older than 7 days; update the wallet to a newer release"
            ),
            Self::HeightOrder { height, after } => {
                write!(f, "committee proof: block {height} is not above the verified height {after}")
            }
            Self::ParentLink { height } => {
                write!(f, "committee proof: the parent of block {height} does not hash to its parent hash")
            }
            Self::MissingChange { height } => write!(
                f,
                "committee proof: the parent of block {height} commits to a committee the proof did not establish"
            ),
            Self::CertificateTarget { height } => {
                write!(f, "committee proof: the commit certificate of block {height} names another block or chain")
            }
            Self::NoQuorum { height, valid, n } => write!(
                f,
                "committee proof: block {height} carries {valid} valid precommits from a committee of {n}, not more than two thirds"
            ),
            Self::CommitteeRoot { height } => {
                write!(f, "committee proof: the committee of block {height} does not match its committee root")
            }
            Self::HeadChangesCommittee { height } => {
                write!(f, "committee proof: the head block {height} changes the committee")
            }
            Self::MissingHead => write!(f, "committee proof: the proof does not end with a chain head"),
            Self::StaleHead { timestamp_ms, now_ms } => write!(
                f,
                "committee proof: the chain head ({timestamp_ms} ms) is more than 60 seconds older than the local clock ({now_ms} ms)"
            ),
        }
    }
}

impl std::error::Error for ProofError {}

fn hex32(field: &str, s: &str) -> Result<[u8; 32], ProofError> {
    crate::hex_array::<32>(field, s).map_err(ProofError::Format)
}

fn hex_vec(field: &str, s: &str) -> Result<Vec<u8>, ProofError> {
    hex::decode(s.strip_prefix("0x").unwrap_or(s)).map_err(|e| ProofError::Format(format!("{field}: {e}")))
}

/// A built-in checkpoint: the committee whose root is `next_committee_root` of the block at
/// `height`, i.e. the committee of block `height + 1`, and that block's timestamp.
///
/// JSON: `{ "height": u64, "timestampMs": u64, "committee": <committee JSON>, "sizeBuckets":
/// [{ "bytes", "gasLimit" }], "txFee": u64, "encryptedByteFee": u64, "evmGasPrice": u64 }`, the
/// committee in the `ace_getEncryptionCommittee` shape, which carries `genesisHash` and
/// `chainId`, the network's genesis size-bucket table (`mev_ace_encrypted.size_buckets`, design
/// 4.2 and 8) and the terms of the inclusion fee `txFee + encryptedByteFee × envelope bytes +
/// bucket gas cap × evmGasPrice`, all as `ace_getEncryptedLaneParams` reports them.
/// The wallet takes the bucket gas caps and the fee terms only from here, never from the RPC.
pub struct Checkpoint {
    pub height: u64,
    pub timestamp_ms: u64,
    pub committee: Committee,
    /// Gas cap of each size bucket, in `size_bucket` order.
    pub gas_caps: Vec<u64>,
    /// `TX_FEE`, in ACE base units.
    pub tx_fee: u64,
    /// Genesis `mev_ace_encrypted.encrypted_byte_fee`, in ACE base units per envelope byte.
    pub encrypted_byte_fee: u64,
    /// `EVM_GAS_PRICE`, in ACE base units per unit of gas.
    pub evm_gas_price: u64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CheckpointJson {
    height: u64,
    timestamp_ms: u64,
    committee: serde_json::Value,
    size_buckets: serde_json::Value,
    tx_fee: u64,
    encrypted_byte_fee: u64,
    evm_gas_price: u64,
}

/// Parses a checkpoint document.
pub fn parse_checkpoint(json: &str) -> Result<Checkpoint, ProofError> {
    let c: CheckpointJson =
        serde_json::from_str(json).map_err(|e| ProofError::Format(format!("checkpoint: {e}")))?;
    let committee = crate::parse_committee(&c.committee.to_string()).map_err(ProofError::Format)?;
    let gas_caps = crate::evm_call::parse_size_buckets(&c.size_buckets.to_string()).map_err(ProofError::Format)?;
    Ok(Checkpoint {
        height: c.height,
        timestamp_ms: c.timestamp_ms,
        committee,
        gas_caps,
        tx_fee: c.tx_fee,
        encrypted_byte_fee: c.encrypted_byte_fee,
        evm_gas_price: c.evm_gas_price,
    })
}

/// `RpcProofHeader`: every hashed field of `ace_runtime::types::block::BlockHeader`.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct HeaderJson {
    slot: u64,
    parent_hash: String,
    state_root: String,
    tx_merkle_root: String,
    attest_merkle_root: String,
    poh_hash: String,
    leader_idcom: String,
    timestamp: u64,
    tx_count: u32,
    round: u32,
    next_committee_root: String,
    mev_ace_material_hash: String,
}

/// The hashed fields of a block header.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Header {
    pub slot: u64,
    pub parent_hash: [u8; 32],
    pub state_root: [u8; 32],
    pub tx_merkle_root: [u8; 32],
    pub attest_merkle_root: [u8; 32],
    pub poh_hash: [u8; 32],
    pub leader_idcom: [u8; 32],
    pub timestamp: u64,
    pub tx_count: u32,
    pub round: u32,
    pub next_committee_root: [u8; 32],
    pub mev_ace_material_hash: [u8; 32],
}

/// Length of the [`Header::hash`] preimage: 12 + 8 + 6·32 + 8 + 4 + 4 + 2·32.
pub const HEADER_PREIMAGE_LEN: usize = 292;

impl Header {
    /// The SHA-256 preimage of `ace_runtime::types::block::BlockHeader::hash`.
    pub fn preimage(&self) -> Vec<u8> {
        let mut p = Vec::with_capacity(HEADER_PREIMAGE_LEN);
        p.extend_from_slice(b"ACE-BLOCK-V1");
        p.extend_from_slice(&self.slot.to_le_bytes());
        for h in [
            &self.parent_hash,
            &self.state_root,
            &self.tx_merkle_root,
            &self.attest_merkle_root,
            &self.poh_hash,
            &self.leader_idcom,
        ] {
            p.extend_from_slice(h);
        }
        p.extend_from_slice(&self.timestamp.to_le_bytes());
        p.extend_from_slice(&self.tx_count.to_le_bytes());
        p.extend_from_slice(&self.round.to_le_bytes());
        p.extend_from_slice(&self.next_committee_root);
        p.extend_from_slice(&self.mev_ace_material_hash);
        p
    }

    /// `ace_runtime::types::block::BlockHeader::hash`.
    pub fn hash(&self) -> [u8; 32] {
        Sha256::digest(self.preimage()).into()
    }

    fn from_json(h: &HeaderJson) -> Result<Self, ProofError> {
        Ok(Self {
            slot: h.slot,
            parent_hash: hex32("parentHash", &h.parent_hash)?,
            state_root: hex32("stateRoot", &h.state_root)?,
            tx_merkle_root: hex32("txMerkleRoot", &h.tx_merkle_root)?,
            attest_merkle_root: hex32("attestMerkleRoot", &h.attest_merkle_root)?,
            poh_hash: hex32("pohHash", &h.poh_hash)?,
            leader_idcom: hex32("leaderIdcom", &h.leader_idcom)?,
            timestamp: h.timestamp,
            tx_count: h.tx_count,
            round: h.round,
            next_committee_root: hex32("nextCommitteeRoot", &h.next_committee_root)?,
            mev_ace_material_hash: hex32("mevAceMaterialHash", &h.mev_ace_material_hash)?,
        })
    }
}

/// `ace_p2p::messages::precommit_sign_message`: SHA-256 of `"ACE-PRECOMMIT-V1" ‖
/// u32 LE chain_id ‖ u64 LE height ‖ u32 LE round ‖ block_hash ‖ voter`.
pub fn precommit_sign_message(height: u64, round: u32, block_hash: &[u8; 32], voter: &[u8; 32], chain_id: u32) -> Vec<u8> {
    let mut h = Sha256::new();
    h.update(b"ACE-PRECOMMIT-V1");
    h.update(chain_id.to_le_bytes());
    h.update(height.to_le_bytes());
    h.update(round.to_le_bytes());
    h.update(block_hash);
    h.update(voter);
    h.finalize().to_vec()
}

/// ML-DSA-44 verification with the empty context, as `ace_runtime::crypto::sig_algo`.
pub fn verify_ml_dsa_44(pubkey: &[u8], message: &[u8], signature: &[u8]) -> bool {
    use fips204::ml_dsa_44;
    use fips204::traits::{SerDes, Verifier};
    let (Ok(pk), Ok(sig)) = (
        <[u8; ML_DSA_44_PK_LEN]>::try_from(pubkey),
        <[u8; ML_DSA_44_SIG_LEN]>::try_from(signature),
    ) else {
        return false;
    };
    let Ok(vk) = ml_dsa_44::PublicKey::try_from_bytes(pk) else {
        return false;
    };
    vk.verify(message, &sig, &[])
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PrecommitJson {
    height: u64,
    round: u32,
    block_hash: String,
    chain_id: u32,
    voter: String,
    algorithm: String,
    signature: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CertificateJson {
    height: u64,
    round: u32,
    block_hash: String,
    chain_id: u32,
    precommits: Vec<PrecommitJson>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ChangeJson {
    parent: HeaderJson,
    header: HeaderJson,
    certificate: CertificateJson,
    committee: serde_json::Value,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct HeadJson {
    parent: HeaderJson,
    header: HeaderJson,
    certificate: CertificateJson,
}

/// One `ace_getCommitteeProof` result.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ProofJson {
    changes: Vec<ChangeJson>,
    head: Option<HeadJson>,
}

/// The committee a proof establishes, with the head it was verified up to.
pub struct VerifiedCommittee {
    pub committee: Committee,
    pub head_height: u64,
    pub head_timestamp_ms: u64,
}

/// Checks that `cert` certifies `header` with more than 2/3 of `committee` (by count).
fn verify_certificate(committee: &Committee, chain_id: u32, header: &Header, cert: &CertificateJson) -> Result<(), ProofError> {
    let height = header.slot;
    let block_hash = hex32("blockHash", &cert.block_hash)?;
    if cert.chain_id != chain_id || cert.height != height || block_hash != header.hash() {
        return Err(ProofError::CertificateTarget { height });
    }
    let n = committee.n();
    // At most one vote per member, as the node's `certificate_fits`.
    if cert.precommits.len() > n {
        return Err(ProofError::Format(format!(
            "certificate of block {height} has {} precommits for a committee of {n}",
            cert.precommits.len()
        )));
    }
    let mut voters = HashSet::new();
    for p in &cert.precommits {
        if p.height != cert.height || p.round != cert.round || p.chain_id != chain_id || p.algorithm != "ml-dsa-44" {
            continue;
        }
        let (Ok(pc_hash), Ok(voter)) = (hex32("blockHash", &p.block_hash), hex32("voter", &p.voter)) else {
            continue;
        };
        if pc_hash != block_hash || voters.contains(&voter) {
            continue;
        }
        let Some(x) = committee.position_of(&voter) else {
            continue;
        };
        let Ok(signature) = hex_vec("signature", &p.signature) else {
            continue;
        };
        let member = &committee.members()[usize::from(x) - 1];
        let message = precommit_sign_message(p.height, p.round, &block_hash, &voter, p.chain_id);
        if verify_ml_dsa_44(&member.signing_pubkey, &message, &signature) {
            voters.insert(voter);
        }
    }
    if !has_quorum(voters.len() as u64, n as u64) {
        return Err(ProofError::NoQuorum { height, valid: voters.len(), n });
    }
    Ok(())
}

/// Checks `parent → header` against the known root and returns both headers.
fn link(parent: &HeaderJson, header: &HeaderJson, root: &[u8; 32], after: u64) -> Result<Header, ProofError> {
    let parent = Header::from_json(parent)?;
    let header = Header::from_json(header)?;
    let height = header.slot;
    if height <= after {
        return Err(ProofError::HeightOrder { height, after });
    }
    if parent.hash() != header.parent_hash {
        return Err(ProofError::ParentLink { height });
    }
    if &parent.next_committee_root != root {
        return Err(ProofError::MissingChange { height });
    }
    Ok(header)
}

/// Verifies `pages`, the `ace_getCommitteeProof` results from `checkpoint.height + 1` onward
/// in order (each but the last truncated, with a null head), against `checkpoint` at local
/// time `now_ms` (Unix milliseconds). Only this function yields a [`VerifiedCommittee`].
pub fn verify_committee_proof(checkpoint: &Checkpoint, pages: &[&str], now_ms: u64) -> Result<VerifiedCommittee, ProofError> {
    if now_ms > checkpoint.timestamp_ms.saturating_add(WALLET_CHECKPOINT_MAX_AGE_MS) {
        return Err(ProofError::CheckpointTooOld);
    }
    let genesis_hash = checkpoint.committee.genesis_hash();
    let chain_id = checkpoint.committee.chain_id();
    let mut committee = checkpoint.committee.clone();
    let mut root = committee.root();
    let mut after = checkpoint.height;

    let Some((last, earlier)) = pages.split_last() else {
        return Err(ProofError::MissingHead);
    };
    let mut head = None;
    for (i, page) in earlier.iter().chain([last]).enumerate() {
        let page: ProofJson =
            serde_json::from_str(page).map_err(|e| ProofError::Format(format!("page {i}: {e}")))?;
        for change in &page.changes {
            let header = link(&change.parent, &change.header, &root, after)?;
            verify_certificate(&committee, chain_id, &header, &change.certificate)?;
            let height = header.slot;
            let next = crate::parse_committee(&change.committee.to_string()).map_err(ProofError::Format)?;
            if next.genesis_hash() != genesis_hash || next.chain_id() != chain_id || next.root() != header.next_committee_root {
                return Err(ProofError::CommitteeRoot { height });
            }
            committee = next;
            root = header.next_committee_root;
            after = height;
        }
        let is_last = i == earlier.len();
        match (page.head, is_last) {
            (Some(h), true) => head = Some(h),
            (None, false) => {}
            _ => return Err(ProofError::MissingHead),
        }
    }
    let head = head.ok_or(ProofError::MissingHead)?;
    let header = link(&head.parent, &head.header, &root, after)?;
    if header.next_committee_root != root {
        return Err(ProofError::HeadChangesCommittee { height: header.slot });
    }
    verify_certificate(&committee, chain_id, &header, &head.certificate)?;
    if header.timestamp.saturating_add(WALLET_HEAD_FRESHNESS_MS) < now_ms {
        return Err(ProofError::StaleHead { timestamp_ms: header.timestamp, now_ms });
    }
    Ok(VerifiedCommittee { committee, head_height: header.slot, head_timestamp_ms: header.timestamp })
}
