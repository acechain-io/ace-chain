//! Block and BlockHeader types (Section 3.4 in the paper).
//!
//! ## Block structure
//! - **Header** (~256 bytes): slot, parent_hash, state_root, tx_merkle_root,
//!   attest_merkle_root, poh_hash, leader_idcom, timestamp, tx_count
//! - **Body**: vector of transactions + attestations (no signatures, no proofs)
//!
//! Blocks are constrained by both transaction count (`MAX_TXS_PER_BLOCK` =
//! 80,000) and total wire size (`MAX_BLOCK_BYTES` = 32 MiB).  At ~300
//! bytes/tx a full native-transfer block is ~24 MB.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::transaction::Transaction;
use crate::config::{MAX_BLOCK_BYTES, MAX_TXS_PER_BLOCK};
use crate::crypto::sig_algo::{SignatureAlgorithm, TaggedSignature, SLH_DSA_SHA2_128S_SIG_LEN};

/// Equivocation evidence: two conflicting signed votes from one validator. `0x6B` is
/// outside the Move range `0x50..=0x5F`.
pub const OP_EQUIVOCATION_EVIDENCE: u8 = 0x6B;

/// Block header (~256 bytes on the wire).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockHeader {
    /// Slot number.
    pub slot: u64,
    /// Hash of the parent block header.
    pub parent_hash: [u8; 32],
    /// Post-execution state root.
    pub state_root: [u8; 32],
    /// Merkle root of all full transaction bodies in this block.
    ///
    /// This commitment covers execution-relevant transaction data, including
    /// raw legacy ingress bytes and any attached committee certificates.
    pub tx_merkle_root: [u8; 32],
    /// Merkle root of all attestations in this block.
    pub attest_merkle_root: [u8; 32],
    /// Proof-of-History hash at slot boundary.
    pub poh_hash: [u8; 32],
    /// Leader's identity commitment for this slot.
    pub leader_idcom: [u8; 32],
    /// Block production timestamp (Unix milliseconds).
    pub timestamp: u64,
    /// Number of transactions in the block.
    pub tx_count: u32,
    /// Tendermint round number, included in the canonical block hash. A
    /// re-proposal keeps the header of the original proposal, so a block
    /// locked in an earlier round keeps its hash.
    #[serde(default)]
    pub round: u32,
    /// Committee root that applies to the next block, computed after
    /// executing this block. The committee
    /// root of a block is its parent's `next_committee_root`.
    pub next_committee_root: [u8; 32],
    /// `H(tag("ace/te/v1/material") ‖ H(resolution) ‖ encrypted_root)` over
    /// `Block.mev_ace` and `Block.encrypted`. Computed for every
    /// block, including one with an empty resolution and no envelopes.
    #[serde(default)]
    pub mev_ace_material_hash: [u8; 32],
}

impl BlockHeader {
    /// Approximate wire size: 8 + 32*6 + 8 + 4 = 212 bytes.
    /// With potential padding/alignment: ~256 bytes as stated in the paper.
    pub const APPROX_WIRE_SIZE: usize = 256;

    /// Compute the SHA-256 hash of this block header.
    pub fn hash(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(b"ACE-BLOCK-V1");
        hasher.update(self.slot.to_le_bytes());
        hasher.update(self.parent_hash);
        hasher.update(self.state_root);
        hasher.update(self.tx_merkle_root);
        hasher.update(self.attest_merkle_root);
        hasher.update(self.poh_hash);
        hasher.update(self.leader_idcom);
        hasher.update(self.timestamp.to_le_bytes());
        hasher.update(self.tx_count.to_le_bytes());
        hasher.update(self.round.to_le_bytes());
        hasher.update(self.next_committee_root);
        hasher.update(self.mev_ace_material_hash);
        let result = hasher.finalize();
        let mut hash = [0u8; 32];
        hash.copy_from_slice(&result);
        hash
    }
}


/// Largest signature carried in MEV-ACE messages: the longest
/// [`SignatureAlgorithm::signature_len`](crate::crypto::sig_algo::SignatureAlgorithm::signature_len)
/// (SLH-DSA-SHA2-128s).
pub const MEV_ACE_MAX_SIGNATURE_BYTES: usize = SLH_DSA_SHA2_128S_SIG_LEN;

/// A non-empty MEV-ACE signature of at most [`MEV_ACE_MAX_SIGNATURE_BYTES`].
///
/// The constructor and the deserializer enforce both bounds. It carries the
/// validator signatures of [`DecryptionResponse`] and
/// [`RegisterKemKey`](super::transaction::RegisterKemKey).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "Vec<u8>", into = "Vec<u8>")]
pub struct MevAceSignature(Vec<u8>);

impl MevAceSignature {
    pub fn new(bytes: Vec<u8>) -> Result<Self, String> {
        if bytes.is_empty() {
            return Err("MEV-ACE signature is empty".into());
        }
        if bytes.len() > MEV_ACE_MAX_SIGNATURE_BYTES {
            return Err(format!(
                "MEV-ACE signature is {} bytes, limit {MEV_ACE_MAX_SIGNATURE_BYTES}",
                bytes.len()
            ));
        }
        Ok(Self(bytes))
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl TryFrom<Vec<u8>> for MevAceSignature {
    type Error = String;

    fn try_from(bytes: Vec<u8>) -> Result<Self, String> {
        Self::new(bytes)
    }
}

impl From<MevAceSignature> for Vec<u8> {
    fn from(sig: MevAceSignature) -> Self {
        sig.0
    }
}

// ──────────────────────────────────────────────────────────────
// Encrypted lane
//
// Canonical encodings use fixed-length big-endian integers and
// a u32 big-endian length or count before every variable-length field. The
// hashes and signature inputs come from `ace-te`.
// ──────────────────────────────────────────────────────────────

/// Cursor over canonical bytes. Every read checks the remaining length, so a
/// truncated or malformed input yields an error and never panics.
pub(crate) struct CanonicalReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> CanonicalReader<'a> {
    pub(crate) fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    pub(crate) fn take(&mut self, n: usize) -> Result<&'a [u8], String> {
        let end = self
            .pos
            .checked_add(n)
            .filter(|end| *end <= self.data.len())
            .ok_or_else(|| "canonical encoding is truncated".to_string())?;
        let out = &self.data[self.pos..end];
        self.pos = end;
        Ok(out)
    }

    pub(crate) fn array<const N: usize>(&mut self) -> Result<[u8; N], String> {
        let mut out = [0u8; N];
        out.copy_from_slice(self.take(N)?);
        Ok(out)
    }

    pub(crate) fn u8(&mut self) -> Result<u8, String> {
        Ok(self.array::<1>()?[0])
    }

    pub(crate) fn u32(&mut self) -> Result<u32, String> {
        Ok(u32::from_be_bytes(self.array()?))
    }

    pub(crate) fn u64(&mut self) -> Result<u64, String> {
        Ok(u64::from_be_bytes(self.array()?))
    }

    /// A u32 count or length, rejected above `limit`.
    pub(crate) fn len(&mut self, limit: usize, what: &str) -> Result<usize, String> {
        let n = self.u32()? as usize;
        if n > limit {
            return Err(format!("{what} is {n}, limit {limit}"));
        }
        Ok(n)
    }

    /// Reject trailing bytes.
    pub(crate) fn finish(self) -> Result<(), String> {
        if self.pos != self.data.len() {
            return Err(format!(
                "canonical encoding has {} trailing bytes",
                self.data.len() - self.pos
            ));
        }
        Ok(())
    }
}

pub(crate) fn put_u32_len(out: &mut Vec<u8>, n: usize) {
    out.extend_from_slice(&(n as u32).to_be_bytes());
}

/// An encrypted transaction included in `Block.encrypted`.
///
/// The wire form (serde) is the canonical encoding
/// `header ‖ u32(n) ‖ (ct_x ‖ w_x ‖ c_x)… ‖ u32(len body) ‖ body ‖
/// u8(algorithm) ‖ u32(len credential) ‖ credential`, from which
/// [`Self::env_hash`] is computed. `credential` is the payer's Ed25519 or
/// ML-DSA-44 signature over [`ace_te::Envelope::signing_message`]; the node
/// verifies it at inclusion.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "Vec<u8>", into = "Vec<u8>")]
pub struct EncryptedEnvelope {
    pub envelope: ace_te::Envelope,
    pub credential: TaggedSignature,
}

impl EncryptedEnvelope {
    /// Length of [`Self::encode`].
    pub fn encoded_len(&self) -> usize {
        self.envelope.encoded_len() + 1 + 4 + self.credential.bytes.len()
    }

    /// Canonical encoding: [`ace_te::Envelope::encode`] followed
    /// by the credential.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.encoded_len());
        out.extend_from_slice(&self.envelope.encode());
        out.push(self.credential.algorithm.tag());
        put_u32_len(&mut out, self.credential.bytes.len());
        out.extend_from_slice(&self.credential.bytes);
        out
    }

    /// Inverse of [`Self::encode`]. Rejects more than
    /// [`ace_te::MAX_COMMITTEE_SIZE`] entries, a body longer than the largest
    /// bucket plus the AEAD tag, a credential that is not a full Ed25519 or
    /// ML-DSA-44 signature, truncation and trailing bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, String> {
        let (envelope, rest) =
            ace_te::Envelope::decode_prefix(bytes).map_err(|e| format!("envelope: {e}"))?;
        let mut r = CanonicalReader::new(rest);
        let algorithm = SignatureAlgorithm::from_tag(r.u8()?)
            .filter(|a| matches!(a, SignatureAlgorithm::Ed25519 | SignatureAlgorithm::MlDsa44))
            .ok_or_else(|| "envelope credential is not Ed25519 or ML-DSA-44".to_string())?;
        let sig_len = r.len(algorithm.signature_len(), "envelope credential length")?;
        if sig_len != algorithm.signature_len() {
            return Err(format!(
                "envelope credential is {sig_len} bytes, expected {}",
                algorithm.signature_len()
            ));
        }
        let credential = TaggedSignature {
            algorithm,
            bytes: r.take(sig_len)?.to_vec(),
        };
        r.finish()?;
        Ok(Self {
            envelope,
            credential,
        })
    }

    /// `env_hash = H(tag("ace/te/v1/envelope") ‖ canonical encoding)`.
    pub fn env_hash(&self) -> [u8; 32] {
        ace_te::envelope_hash(&self.encode())
    }
}

impl TryFrom<Vec<u8>> for EncryptedEnvelope {
    type Error = String;

    fn try_from(bytes: Vec<u8>) -> Result<Self, String> {
        Self::decode(&bytes)
    }
}

impl From<EncryptedEnvelope> for Vec<u8> {
    fn from(envelope: EncryptedEnvelope) -> Self {
        envelope.encode()
    }
}

/// `encrypted_root = H(tag("ace/te/v1/envelopes") ‖ u32(B_N) ‖ env_hash…)` in
/// block order.
pub fn encrypted_root(encrypted: &[EncryptedEnvelope]) -> [u8; 32] {
    let hashes: Vec<[u8; 32]> = encrypted.iter().map(EncryptedEnvelope::env_hash).collect();
    ace_te::encrypted_root(&hashes)
}

/// One committee member's answer for every envelope of block `height`,
/// signed with its ML-DSA-44 consensus key over
/// [`Self::signing_message`].
///
/// The wire form (serde) is the canonical encoding
/// `u32(chain_id) ‖ u64(height) ‖ block_hash ‖ u8(position) ‖ u32(B_N) ‖
/// items ‖ u32(len signature) ‖ signature`, each item `0x00` (unavailable)
/// or `0x01 ‖ s_x`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "Vec<u8>", into = "Vec<u8>")]
pub struct DecryptionResponse {
    pub chain_id: u32,
    pub height: u64,
    pub block_hash: [u8; 32],
    /// Committee position `x` (1..n), not `Validator.index`.
    pub position: u8,
    /// One item per envelope of block `height`, in block order.
    pub items: Vec<ace_te::ShareItem>,
    pub signature: MevAceSignature,
}

impl DecryptionResponse {
    /// Signature input, starting with `tag("ace/te/v1/sig-response")`.
    pub fn signing_message(&self) -> Vec<u8> {
        ace_te::response_signing_message(
            self.chain_id,
            self.height,
            &self.block_hash,
            self.position,
            &self.items,
        )
    }

    /// Canonical encoding.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + 8 + 32 + 1 + 4 + self.items.len() * 33 + 4 + 2420);
        out.extend_from_slice(&self.chain_id.to_be_bytes());
        out.extend_from_slice(&self.height.to_be_bytes());
        out.extend_from_slice(&self.block_hash);
        out.push(self.position);
        put_u32_len(&mut out, self.items.len());
        for item in &self.items {
            match item {
                ace_te::ShareItem::Unavailable => out.push(0x00),
                ace_te::ShareItem::Share(s) => {
                    out.push(0x01);
                    out.extend_from_slice(s);
                }
            }
        }
        put_u32_len(&mut out, self.signature.as_bytes().len());
        out.extend_from_slice(self.signature.as_bytes());
        out
    }

    /// Inverse of [`Self::encode`]. Rejects more than [`MAX_TXS_PER_BLOCK`]
    /// items, an unknown item tag, an empty or oversized signature,
    /// truncation and trailing bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, String> {
        let mut r = CanonicalReader::new(bytes);
        let chain_id = r.u32()?;
        let height = r.u64()?;
        let block_hash = r.array()?;
        let position = r.u8()?;
        let count = r.len(MAX_TXS_PER_BLOCK, "decryption response item count")?;
        let mut items = Vec::new();
        for _ in 0..count {
            items.push(match r.u8()? {
                0x00 => ace_te::ShareItem::Unavailable,
                0x01 => ace_te::ShareItem::Share(r.array()?),
                tag => return Err(format!("unknown decryption response item tag {tag:#04x}")),
            });
        }
        let sig_len = r.len(MEV_ACE_MAX_SIGNATURE_BYTES, "decryption response signature")?;
        let signature = MevAceSignature::new(r.take(sig_len)?.to_vec())?;
        r.finish()?;
        Ok(Self {
            chain_id,
            height,
            block_hash,
            position,
            items,
            signature,
        })
    }
}

impl TryFrom<Vec<u8>> for DecryptionResponse {
    type Error = String;

    fn try_from(bytes: Vec<u8>) -> Result<Self, String> {
        Self::decode(&bytes)
    }
}

impl From<DecryptionResponse> for Vec<u8> {
    fn from(response: DecryptionResponse) -> Self {
        response.encode()
    }
}

/// The verdict for one envelope of the parent block. Whether a
/// verdict holds is checked with `ace_te::check_valid`, `check_invalid` and
/// `check_undecryptable`, which also enforce distinct share positions and at
/// most one response per position.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnvelopeVerdict {
    /// `Valid(k)`.
    Valid { k: [u8; 32] },
    /// `Invalid(shares)`: `t` pairs `(x, s_x)`.
    Invalid { shares: Vec<(u8, [u8; 32])> },
    /// `Undecryptable`, decided by the block's shared response set.
    Undecryptable,
}

/// `Block.mev_ace`: one verdict per envelope of the parent block, in the
/// parent's `encrypted` order, and the response set `R` shared by every
/// `Undecryptable` verdict.
///
/// The wire form (serde) is the canonical encoding `u32(count) ‖ verdict… ‖
/// u32(len R) ‖ (u32(len) ‖ response)…`, each verdict `0x00 ‖ k`,
/// `0x01 ‖ u32(t) ‖ (x ‖ s_x)…` or `0x02`. It is the resolution encoding in
/// `mev_ace_material_hash`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "Vec<u8>", into = "Vec<u8>")]
pub struct EncryptedLaneResolution {
    pub verdicts: Vec<EnvelopeVerdict>,
    pub responses: Vec<DecryptionResponse>,
}

impl EncryptedLaneResolution {
    /// Canonical encoding.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        put_u32_len(&mut out, self.verdicts.len());
        for verdict in &self.verdicts {
            match verdict {
                EnvelopeVerdict::Valid { k } => {
                    out.push(0x00);
                    out.extend_from_slice(k);
                }
                EnvelopeVerdict::Invalid { shares } => {
                    out.push(0x01);
                    put_u32_len(&mut out, shares.len());
                    for (x, s) in shares {
                        out.push(*x);
                        out.extend_from_slice(s);
                    }
                }
                EnvelopeVerdict::Undecryptable => out.push(0x02),
            }
        }
        put_u32_len(&mut out, self.responses.len());
        for response in &self.responses {
            let bytes = response.encode();
            put_u32_len(&mut out, bytes.len());
            out.extend_from_slice(&bytes);
        }
        out
    }

    /// Inverse of [`Self::encode`]. Rejects more than [`MAX_TXS_PER_BLOCK`]
    /// verdicts, more than [`ace_te::MAX_COMMITTEE_SIZE`] shares in one
    /// verdict or responses in the set, an unknown verdict tag, a malformed
    /// response, truncation and trailing bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, String> {
        let mut r = CanonicalReader::new(bytes);
        let count = r.len(MAX_TXS_PER_BLOCK, "verdict count")?;
        let mut verdicts = Vec::new();
        for _ in 0..count {
            verdicts.push(match r.u8()? {
                0x00 => EnvelopeVerdict::Valid { k: r.array()? },
                0x01 => {
                    let t = r.len(ace_te::MAX_COMMITTEE_SIZE, "Invalid share count")?;
                    let mut shares = Vec::with_capacity(t);
                    for _ in 0..t {
                        shares.push((r.u8()?, r.array()?));
                    }
                    EnvelopeVerdict::Invalid { shares }
                }
                0x02 => EnvelopeVerdict::Undecryptable,
                tag => return Err(format!("unknown verdict tag {tag:#04x}")),
            });
        }
        let responses_len = r.len(ace_te::MAX_COMMITTEE_SIZE, "response set size")?;
        let mut responses = Vec::with_capacity(responses_len);
        for _ in 0..responses_len {
            let len = r.u32()? as usize;
            responses.push(DecryptionResponse::decode(r.take(len)?)?);
        }
        r.finish()?;
        Ok(Self {
            verdicts,
            responses,
        })
    }

    /// `mev_ace_material_hash` of a block carrying this resolution and the
    /// envelopes `encrypted`.
    pub fn material_hash(&self, encrypted: &[EncryptedEnvelope]) -> [u8; 32] {
        ace_te::material_hash(&self.encode(), &encrypted_root(encrypted))
    }
}

impl TryFrom<Vec<u8>> for EncryptedLaneResolution {
    type Error = String;

    fn try_from(bytes: Vec<u8>) -> Result<Self, String> {
        Self::decode(&bytes)
    }
}

impl From<EncryptedLaneResolution> for Vec<u8> {
    fn from(resolution: EncryptedLaneResolution) -> Self {
        resolution.encode()
    }
}

/// Bytes of the encrypted lane in a block: the canonical encodings of the
/// resolution and of every envelope. They count against both
/// `MAX_BLOCK_BYTES` and `max_encrypted_bytes_per_block`.
pub fn encrypted_lane_bytes(
    resolution: &EncryptedLaneResolution,
    encrypted: &[EncryptedEnvelope],
) -> usize {
    resolution.encode().len()
        + encrypted
            .iter()
            .map(EncryptedEnvelope::encoded_len)
            .sum::<usize>()
}

/// Which Tendermint voting step an [`EquivocationProof`] covers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EquivocationVoteType {
    Prevote,
    Precommit,
}

impl EquivocationVoteType {
    pub fn tag(self) -> u8 {
        match self {
            Self::Prevote => 0,
            Self::Precommit => 1,
        }
    }
}

/// Portable proof that one validator signed two different block hashes for the
/// same height, round and voting step.
///
/// Equivocation is detected locally — a node only knows about the votes that
/// reached it — so slashing directly from that local observation would make the
/// state root depend on gossip delivery and fork the chain. This type turns the
/// observation into evidence any node can re-verify from the payload alone, so
/// the punishment happens during block execution and is identical everywhere.
///
/// The two votes are stored ordered by `block_hash`, so the same equivocation
/// always encodes to the same bytes regardless of which vote arrived first.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EquivocationProof {
    pub chain_id: u32,
    pub height: u64,
    pub round: u32,
    pub vote_type: EquivocationVoteType,
    pub voter: [u8; 32],
    /// Lower of the two conflicting block hashes, with its signature.
    pub block_hash_a: [u8; 32],
    pub signature_a: TaggedSignature,
    /// Higher of the two conflicting block hashes, with its signature.
    pub block_hash_b: [u8; 32],
    pub signature_b: TaggedSignature,
}

impl EquivocationProof {
    /// Build a canonically ordered proof from two conflicting votes.
    ///
    /// Returns `None` when the hashes are equal — that is a duplicate vote, not
    /// equivocation.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        chain_id: u32,
        height: u64,
        round: u32,
        vote_type: EquivocationVoteType,
        voter: [u8; 32],
        first_hash: [u8; 32],
        first_signature: TaggedSignature,
        second_hash: [u8; 32],
        second_signature: TaggedSignature,
    ) -> Option<Self> {
        use std::cmp::Ordering;
        let (block_hash_a, signature_a, block_hash_b, signature_b) =
            match first_hash.cmp(&second_hash) {
                Ordering::Less => (first_hash, first_signature, second_hash, second_signature),
                Ordering::Greater => (second_hash, second_signature, first_hash, first_signature),
                Ordering::Equal => return None,
            };
        Some(Self {
            chain_id,
            height,
            round,
            vote_type,
            voter,
            block_hash_a,
            signature_a,
            block_hash_b,
            signature_b,
        })
    }
}

pub fn encode_equivocation_evidence_payload(proof: &EquivocationProof) -> Result<Vec<u8>, String> {
    let bytes = bincode::serialize(proof)
        .map_err(|e| format!("invalid equivocation proof encoding: {e}"))?;
    let len = u32::try_from(bytes.len())
        .map_err(|_| "equivocation proof payload exceeds u32 length".to_string())?;
    let mut payload = Vec::with_capacity(1 + 4 + bytes.len());
    payload.push(OP_EQUIVOCATION_EVIDENCE);
    payload.extend_from_slice(&len.to_le_bytes());
    payload.extend_from_slice(&bytes);
    Ok(payload)
}

pub fn is_equivocation_evidence_payload(payload: &[u8]) -> bool {
    payload.first() == Some(&OP_EQUIVOCATION_EVIDENCE)
}

pub fn decode_equivocation_evidence_payload(payload: &[u8]) -> Result<EquivocationProof, String> {
    if payload.len() < 5 || payload[0] != OP_EQUIVOCATION_EVIDENCE {
        return Err("not an equivocation evidence payload".into());
    }
    let len = u32::from_le_bytes(
        payload[1..5]
            .try_into()
            .map_err(|_| "invalid equivocation evidence length prefix")?,
    ) as usize;
    let end = 5usize
        .checked_add(len)
        .ok_or_else(|| "equivocation evidence length overflow".to_string())?;
    if payload.len() != end {
        return Err(format!(
            "invalid equivocation evidence length: expected {end}, got {}",
            payload.len()
        ));
    }
    let proof: EquivocationProof = bincode::deserialize(&payload[5..end])
        .map_err(|e| format!("invalid equivocation evidence encoding: {e}"))?;
    if proof.block_hash_a >= proof.block_hash_b {
        return Err("equivocation evidence hashes are not canonically ordered".into());
    }
    Ok(proof)
}

/// Deterministic identity of an equivocation report.
///
/// Derived only from the offence (voter, height, round, step) and not from the
/// signatures, so two nodes that saw the same double-signature produce the same
/// transaction and the mempool deduplicates them.
pub fn equivocation_evidence_tx_idcom(proof: &EquivocationProof) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"ACE-EQUIVOCATION-EVIDENCE-TX-V1");
    hasher.update(proof.chain_id.to_le_bytes());
    hasher.update(proof.height.to_le_bytes());
    hasher.update(proof.round.to_le_bytes());
    hasher.update([proof.vote_type.tag()]);
    hasher.update(proof.voter);
    let result = hasher.finalize();
    let mut id = [0u8; 32];
    id.copy_from_slice(&result);
    id
}

/// One validator's nil precommit inside a [`RoundTimeoutCertificate`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoundTimeoutVote {
    pub voter: [u8; 32],
    /// Signature over the ordinary precommit message for `NIL_BLOCK_HASH` at
    /// the block's height and the certificate's round.
    pub signature: TaggedSignature,
}

/// Proof that round `round` of the block's height ended by timeout: nil
/// precommits from distinct validators of the height's effective set holding
/// more than 2/3 of its stake. Only rounds with
/// such a certificate count as missed by their proposer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoundTimeoutCertificate {
    pub round: u32,
    pub votes: Vec<RoundTimeoutVote>,
}

/// A complete ACE Runtime block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Block {
    /// Block header.
    pub header: BlockHeader,
    /// Ordered list of transactions (with embedded attestations).
    pub transactions: Vec<Transaction>,
    /// Verdicts for the parent block's envelopes.
    pub mev_ace: EncryptedLaneResolution,
    /// Envelopes included by this block. Not transactions and
    /// not part of the fair-ordering lane.
    pub encrypted: Vec<EncryptedEnvelope>,
    /// Timeout certificates for earlier rounds of this height, in strictly
    /// increasing round order, bound by `mev_ace_material_hash`.
    #[serde(default)]
    pub round_timeouts: Vec<RoundTimeoutCertificate>,
}

impl Block {
    /// Approximate total wire size of the block.
    pub fn wire_size(&self) -> usize {
        BlockHeader::APPROX_WIRE_SIZE
            + self
                .transactions
                .iter()
                .map(|tx| tx.wire_size())
                .sum::<usize>()
            + self.encrypted_lane_bytes()
    }

    /// Resolution and envelope bytes.
    pub fn encrypted_lane_bytes(&self) -> usize {
        encrypted_lane_bytes(&self.mev_ace, &self.encrypted)
    }

    /// Reject a block whose resolution and envelopes together exceed
    /// `max_encrypted_bytes_per_block`.
    pub fn check_encrypted_lane_budget(
        &self,
        max_encrypted_bytes_per_block: usize,
    ) -> Result<(), BlockBuilderError> {
        let bytes = self.encrypted_lane_bytes();
        if bytes > max_encrypted_bytes_per_block {
            return Err(BlockBuilderError::EncryptedBudgetExceeded {
                bytes,
                limit: max_encrypted_bytes_per_block,
            });
        }
        Ok(())
    }

    /// `mev_ace_material_hash` recomputed from the body.
    pub fn material_hash(&self) -> [u8; 32] {
        body_material_hash(&self.mev_ace, &self.encrypted, &self.round_timeouts)
    }

    /// Compute the block hash (hash of the header).
    pub fn hash(&self) -> [u8; 32] {
        self.header.hash()
    }
}

/// The header's `mev_ace_material_hash`: the encrypted-lane material hash,
/// and with timeout certificates
/// `H("ACE-ROUND-TIMEOUTS-V1" ‖ lane material ‖ H(bincode(certificates)))`, so the
/// certificates are part of the block hash without changing the header layout.
pub fn body_material_hash(
    mev_ace: &EncryptedLaneResolution,
    encrypted: &[EncryptedEnvelope],
    round_timeouts: &[RoundTimeoutCertificate],
) -> [u8; 32] {
    bind_round_timeouts(mev_ace.material_hash(encrypted), round_timeouts)
}

/// Fold timeout certificates into an already-computed lane material hash.
/// An empty list leaves the lane hash unchanged. Compact-proposal checks use
/// this with the lane hash of the envelope hashes, which is the same input
/// [`EncryptedLaneResolution::material_hash`] hashes.
pub fn bind_round_timeouts(
    lane: [u8; 32],
    round_timeouts: &[RoundTimeoutCertificate],
) -> [u8; 32] {
    if round_timeouts.is_empty() {
        return lane;
    }
    let encoded = bincode::serialize(round_timeouts).expect("timeout certificates serialize");
    let mut hasher = Sha256::new();
    hasher.update(b"ACE-ROUND-TIMEOUTS-V1");
    hasher.update(lane);
    hasher.update(Sha256::digest(&encoded));
    hasher.finalize().into()
}

/// Builder for constructing blocks from validated transactions.
pub struct BlockBuilder {
    slot: u64,
    parent_hash: [u8; 32],
    poh_hash: [u8; 32],
    leader_idcom: [u8; 32],
    round: u32,
    next_committee_root: [u8; 32],
    mev_ace: EncryptedLaneResolution,
    resolution_bytes: usize,
    encrypted: Vec<EncryptedEnvelope>,
    encrypted_budget: Option<usize>,
    envelope_bytes: usize,
    estimated_wire_size: usize,
    transactions: Vec<Transaction>,
    round_timeouts: Vec<RoundTimeoutCertificate>,
}

impl BlockBuilder {
    /// Create a new block builder for the given slot.
    pub fn new(
        slot: u64,
        parent_hash: [u8; 32],
        poh_hash: [u8; 32],
        leader_idcom: [u8; 32],
    ) -> Self {
        let mev_ace = EncryptedLaneResolution::default();
        let resolution_bytes = mev_ace.encode().len();
        Self {
            slot,
            parent_hash,
            poh_hash,
            leader_idcom,
            round: 0,
            next_committee_root: [0u8; 32],
            mev_ace,
            resolution_bytes,
            encrypted: Vec::new(),
            encrypted_budget: None,
            envelope_bytes: 0,
            estimated_wire_size: BlockHeader::APPROX_WIRE_SIZE + resolution_bytes,
            transactions: Vec::new(),
            round_timeouts: Vec::new(),
        }
    }

    /// Attach the timeout certificates of earlier rounds of this height.
    pub fn with_round_timeouts(mut self, round_timeouts: Vec<RoundTimeoutCertificate>) -> Self {
        self.round_timeouts = round_timeouts;
        self
    }

    /// Set the Tendermint round number.
    pub fn with_round(mut self, round: u32) -> Self {
        self.round = round;
        self
    }

    /// Set the committee root that applies to the next block.
    pub fn with_next_committee_root(mut self, root: [u8; 32]) -> Self {
        self.next_committee_root = root;
        self
    }

    /// Attach the verdicts for the parent block's envelopes. Call before
    /// adding envelopes so that the encrypted-lane budget counts it.
    pub fn with_mev_ace_material(mut self, material: EncryptedLaneResolution) -> Self {
        let bytes = material.encode().len();
        self.estimated_wire_size = self.estimated_wire_size - self.resolution_bytes + bytes;
        self.resolution_bytes = bytes;
        self.mev_ace = material;
        self
    }

    /// Limit the resolution and envelope bytes to
    /// `max_encrypted_bytes_per_block`.
    pub fn with_encrypted_budget(mut self, max_encrypted_bytes_per_block: usize) -> Self {
        self.encrypted_budget = Some(max_encrypted_bytes_per_block);
        self
    }

    fn check_count(&self) -> Result<(), BlockBuilderError> {
        // Envelopes count against MAX_TXS_PER_BLOCK with the transactions.
        if self.transactions.len() + self.encrypted.len() >= MAX_TXS_PER_BLOCK {
            return Err(BlockBuilderError::BlockFull);
        }
        Ok(())
    }

    fn check_bytes(&self, next: usize) -> Result<(), BlockBuilderError> {
        if self.estimated_wire_size + next > MAX_BLOCK_BYTES {
            return Err(BlockBuilderError::BlockTooLarge {
                current: self.estimated_wire_size,
                next_tx: next,
                limit: MAX_BLOCK_BYTES,
            });
        }
        Ok(())
    }

    /// Add a transaction to the block. Returns `Err` if the block is full.
    pub fn add_transaction(&mut self, tx: Transaction) -> Result<(), BlockBuilderError> {
        self.check_count()?;
        let tx_wire_size = tx.wire_size();
        self.check_bytes(tx_wire_size)?;
        self.estimated_wire_size += tx_wire_size;
        self.transactions.push(tx);
        Ok(())
    }

    /// Add an envelope to `Block.encrypted`. Returns `Err` if the block is
    /// full or the envelope would exceed the encrypted-lane budget.
    pub fn add_envelope(&mut self, envelope: EncryptedEnvelope) -> Result<(), BlockBuilderError> {
        self.check_count()?;
        let size = envelope.encoded_len();
        self.check_bytes(size)?;
        let bytes = self.resolution_bytes + self.envelope_bytes + size;
        if let Some(limit) = self.encrypted_budget {
            if bytes > limit {
                return Err(BlockBuilderError::EncryptedBudgetExceeded { bytes, limit });
            }
        }
        self.envelope_bytes += size;
        self.estimated_wire_size += size;
        self.encrypted.push(envelope);
        Ok(())
    }

    /// Build the block, computing Merkle roots and state root.
    ///
    /// `state_root` is provided by the execution layer after processing
    /// all transactions.
    pub fn build(self, state_root: [u8; 32], timestamp: u64) -> Block {
        let tx_merkle_root = compute_tx_merkle_root(&self.transactions);
        let attest_merkle_root = compute_attest_merkle_root(&self.transactions);
        let mev_ace_material_hash =
            body_material_hash(&self.mev_ace, &self.encrypted, &self.round_timeouts);

        let header = BlockHeader {
            slot: self.slot,
            parent_hash: self.parent_hash,
            state_root,
            tx_merkle_root,
            attest_merkle_root,
            poh_hash: self.poh_hash,
            leader_idcom: self.leader_idcom,
            timestamp,
            tx_count: self.transactions.len() as u32,
            round: self.round,
            next_committee_root: self.next_committee_root,
            mev_ace_material_hash,
        };

        Block {
            header,
            transactions: self.transactions,
            mev_ace: self.mev_ace,
            encrypted: self.encrypted,
            round_timeouts: self.round_timeouts,
        }
    }
}

/// Errors from the block builder.
#[derive(Debug, Clone, thiserror::Error)]
pub enum BlockBuilderError {
    #[error("block is full (max {MAX_TXS_PER_BLOCK} transactions and envelopes)")]
    BlockFull,
    #[error("block would exceed byte limit: current={current} next_tx={next_tx} limit={limit}")]
    BlockTooLarge {
        current: usize,
        next_tx: usize,
        limit: usize,
    },
    #[error("encrypted lane would exceed the block budget: bytes={bytes} limit={limit}")]
    EncryptedBudgetExceeded { bytes: usize, limit: usize },
}

/// Compute the Merkle root over a list of already-hashed leaves.
pub fn compute_merkle_root_from_hashes(hashes: &[[u8; 32]]) -> [u8; 32] {
    if hashes.is_empty() {
        return [0u8; 32];
    }

    let mut level = hashes.to_vec();
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        for pair in level.chunks(2) {
            if pair.len() > 1 {
                let mut hasher = Sha256::new();
                hasher.update(pair[0]);
                hasher.update(pair[1]);
                let mut hash = [0u8; 32];
                hash.copy_from_slice(&hasher.finalize());
                next.push(hash);
            } else {
                // Odd leaf: promote directly without double-hashing
                next.push(pair[0]);
            }
        }
        level = next;
    }

    level[0]
}

/// Compute a simple Merkle root over full transaction-body hashes.
///
/// Uses SHA-256 over [`Transaction::to_bytes`] so the block header commits the
/// full execution-relevant transaction body, not only the VM payload bytes.
/// For an empty set, returns the zero hash.
pub fn compute_tx_merkle_root(txs: &[Transaction]) -> [u8; 32] {
    let hashes: Vec<[u8; 32]> = txs.iter().map(Transaction::wire_hash).collect();
    compute_merkle_root_from_hashes(&hashes)
}

/// Compute a simple Merkle root over attestation bytes.
pub fn compute_attest_merkle_root(txs: &[Transaction]) -> [u8; 32] {
    let hashes: Vec<[u8; 32]> = txs
        .iter()
        .map(|tx| {
            let mut hasher = Sha256::new();
            hasher.update(tx.attestation.to_bytes());
            let result = hasher.finalize();
            let mut h = [0u8; 32];
            h.copy_from_slice(&result);
            h
        })
        .collect();
    compute_merkle_root_from_hashes(&hashes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::sig_algo::{TaggedPubkey, TaggedSignature};
    use crate::types::attestation::{Attestation, Domain};
    use crate::types::capability::{CommitteeApproval, CommitteeCertificate, CommitteeDomain};
    use crate::types::transaction::RawChainKind;

    /// A Move call with opcode 0x50 is not equivocation evidence.
    #[test]
    fn move_opcode_0x50_is_not_equivocation_evidence() {
        assert!(!(0x50..=0x5F).contains(&OP_EQUIVOCATION_EVIDENCE));
        let move_call = [0x50u8; 80];
        assert!(!is_equivocation_evidence_payload(&move_call));
        assert!(decode_equivocation_evidence_payload(&move_call).is_err());
    }

    fn raw_btc_tx() -> Transaction {
        Transaction::with_raw_chain(
            vec![0x31, 0x01],
            Attestation {
                obj_hash: [0x11; 32],
                idcom: [0x22; 32],
                domain: Domain::new(1, 7),
                context_tag: [0u8; 16],
                credential: TaggedSignature::ed25519([0u8; 64]),
            },
            RawChainKind::Btc,
            vec![0x01, 0x02, 0x03],
        )
    }

    #[test]
    fn tx_merkle_root_commits_committee_certificate() {
        let tx = raw_btc_tx();
        let root_without_cert = compute_tx_merkle_root(std::slice::from_ref(&tx));

        let mut certified_tx = tx.clone();
        certified_tx.attach_committee_certificate(CommitteeCertificate {
            domain: CommitteeDomain::BtcPayments,
            tx_hash: tx.tx_hash(),
            approvals: vec![CommitteeApproval {
                signer: TaggedPubkey::ed25519([0x33; 32]),
                signature: TaggedSignature::ed25519([0x44; 64]),
            }],
        });
        let root_with_cert = compute_tx_merkle_root(&[certified_tx]);

        assert_ne!(root_without_cert, root_with_cert);
    }

    fn sig(byte: u8, len: usize) -> MevAceSignature {
        MevAceSignature::new(vec![byte; len]).unwrap()
    }

    fn envelope(seed: u8, n: usize, credential: TaggedSignature) -> EncryptedEnvelope {
        EncryptedEnvelope {
            envelope: ace_te::Envelope {
                header: ace_te::Header {
                    chain_id: 122766,
                    committee_root: [seed; 32],
                    payer: [seed.wrapping_add(1); 32],
                    nonce: 7 + u64::from(seed),
                    size_bucket: 0,
                },
                entries: (0..n)
                    .map(|i| ace_te::Entry {
                        ct: [seed ^ i as u8; ace_te::CT_LEN],
                        w: [0xA0 ^ i as u8; 32],
                        c: [0xB0 ^ i as u8; 32],
                    })
                    .collect(),
                body: vec![seed; ace_te::SIZE_BUCKETS[0] + ace_te::AEAD_TAG_LEN],
            },
            credential,
        }
    }

    fn ed_envelope(seed: u8) -> EncryptedEnvelope {
        envelope(seed, 4, TaggedSignature::ed25519([0x5A; 64]))
    }

    fn response(position: u8, items: usize) -> DecryptionResponse {
        DecryptionResponse {
            chain_id: 122766,
            height: 41,
            block_hash: [0x42; 32],
            position,
            items: (0..items)
                .map(|i| {
                    if i % 2 == 0 {
                        ace_te::ShareItem::Share([i as u8; 32])
                    } else {
                        ace_te::ShareItem::Unavailable
                    }
                })
                .collect(),
            signature: sig(0x43, 2420),
        }
    }

    fn resolution() -> EncryptedLaneResolution {
        EncryptedLaneResolution {
            verdicts: vec![
                EnvelopeVerdict::Valid { k: [0x01; 32] },
                EnvelopeVerdict::Invalid {
                    shares: vec![(1, [0x02; 32]), (3, [0x03; 32])],
                },
                EnvelopeVerdict::Undecryptable,
            ],
            responses: vec![response(1, 3), response(2, 3), response(4, 3)],
        }
    }

    /// Every strict prefix and an appended byte must be rejected; flipping
    /// bytes must never panic.
    fn assert_malformed_rejected<T: std::fmt::Debug>(
        bytes: &[u8],
        decode: impl Fn(&[u8]) -> Result<T, String>,
    ) {
        assert!(decode(bytes).is_ok());
        for len in 0..bytes.len() {
            assert!(decode(&bytes[..len]).is_err(), "prefix {len} accepted");
        }
        let mut trailing = bytes.to_vec();
        trailing.push(0);
        assert!(decode(&trailing).is_err(), "trailing byte accepted");
        for i in (0..bytes.len()).step_by(7) {
            let mut flipped = bytes.to_vec();
            flipped[i] ^= 0xFF;
            let _ = decode(&flipped);
        }
    }

    fn block_with(
        resolution: EncryptedLaneResolution,
        encrypted: Vec<EncryptedEnvelope>,
        round: u32,
        next_committee_root: [u8; 32],
    ) -> Block {
        let mut builder = BlockBuilder::new(28, [0x0C; 32], [0x0D; 32], [0x0E; 32])
            .with_round(round)
            .with_next_committee_root(next_committee_root)
            .with_mev_ace_material(resolution);
        for env in encrypted {
            builder.add_envelope(env).unwrap();
        }
        builder.add_transaction(raw_btc_tx()).unwrap();
        builder.build([0x0F; 32], 1_000)
    }

    #[test]
    fn mev_ace_signature_requires_non_empty_bounded_bytes() {
        assert!(MevAceSignature::new(Vec::new()).is_err());
        assert!(MevAceSignature::new(vec![0; MEV_ACE_MAX_SIGNATURE_BYTES + 1]).is_err());
        assert!(MevAceSignature::new(vec![0; MEV_ACE_MAX_SIGNATURE_BYTES]).is_ok());
    }

    #[test]
    fn envelope_round_trip_and_env_hash() {
        let ml_dsa = envelope(3, 7, TaggedSignature::ml_dsa_44(vec![0x5B; 2420]));
        for env in [ed_envelope(1), ml_dsa] {
            let bytes = env.encode();
            assert_eq!(bytes.len(), env.encoded_len());
            assert_eq!(EncryptedEnvelope::decode(&bytes).unwrap(), env);
            assert_eq!(env.env_hash(), ace_te::envelope_hash(&bytes));
            let wire = bincode::serialize(&env).unwrap();
            assert_eq!(bincode::deserialize::<EncryptedEnvelope>(&wire).unwrap(), env);
        }
        assert_ne!(ed_envelope(1).env_hash(), ed_envelope(2).env_hash());
        assert_eq!(
            encrypted_root(&[ed_envelope(1), ed_envelope(2)]),
            ace_te::encrypted_root(&[ed_envelope(1).env_hash(), ed_envelope(2).env_hash()])
        );
    }

    /// The wire format is byte-identical to the encoding before the unsigned
    /// prefix moved to `ace_te::Envelope::encode`: length and SHA-256 of the
    /// earlier output for the same envelopes.
    #[test]
    fn envelope_encoding_matches_previous_output() {
        use sha2::{Digest, Sha256};
        let ml_dsa = envelope(3, 7, TaggedSignature::ml_dsa_44(vec![0x5B; 2420]));
        for (env, len, sha) in [
            (ed_envelope(1), 5290, "54ab64183cbc62047495ab7b6d62815e78648568172f88d27ca87c94b5eec4b0"),
            (ml_dsa, 11102, "fe3d131265c5b26cf0304ba2de94840a4d378b9f119ca1a5990f3f7db734ff3c"),
        ] {
            let bytes = env.encode();
            assert_eq!(bytes.len(), len);
            assert_eq!(bytes.len(), env.encoded_len());
            assert_eq!(hex::encode(Sha256::digest(&bytes)), sha);
            assert_eq!(EncryptedEnvelope::decode(&bytes).unwrap(), env);
        }
    }

    #[test]
    fn envelope_decoder_rejects_malformed_input() {
        assert_malformed_rejected(&ed_envelope(1).encode(), EncryptedEnvelope::decode);

        // Credential algorithm other than Ed25519 / ML-DSA-44, and a stripped credential.
        let secp = envelope(1, 2, TaggedSignature::secp256k1([0x01; 64])).encode();
        assert!(EncryptedEnvelope::decode(&secp).is_err());
        let stripped = envelope(1, 2, TaggedSignature::ml_dsa_44_stripped()).encode();
        assert!(EncryptedEnvelope::decode(&stripped).is_err());

        // More entries than the largest committee.
        let too_many = envelope(1, ace_te::MAX_COMMITTEE_SIZE + 1, TaggedSignature::default());
        assert!(EncryptedEnvelope::decode(&too_many.encode()).is_err());
        let at_cap = envelope(1, ace_te::MAX_COMMITTEE_SIZE, TaggedSignature::default());
        assert!(EncryptedEnvelope::decode(&at_cap.encode()).is_ok());

        // Body longer than the largest bucket plus the AEAD tag.
        let mut long_body = ed_envelope(1);
        long_body.envelope.body = vec![0; ace_te::MAX_BODY_LEN + 1];
        assert!(EncryptedEnvelope::decode(&long_body.encode()).is_err());

        // A huge entry count must fail on the limit, not allocate.
        let mut huge = ed_envelope(1).encode();
        huge[ace_te::HEADER_LEN..ace_te::HEADER_LEN + 4].copy_from_slice(&u32::MAX.to_be_bytes());
        assert!(EncryptedEnvelope::decode(&huge).is_err());
    }

    #[test]
    fn decryption_response_round_trip_and_signing_message() {
        let r = response(2, 5);
        let bytes = r.encode();
        assert_eq!(DecryptionResponse::decode(&bytes).unwrap(), r);
        let wire = bincode::serialize(&r).unwrap();
        assert_eq!(bincode::deserialize::<DecryptionResponse>(&wire).unwrap(), r);
        assert_eq!(
            r.signing_message(),
            ace_te::response_signing_message(122766, 41, &[0x42; 32], 2, &r.items)
        );
        assert!(r.signing_message().starts_with(&ace_te::tag(ace_te::TAG_SIG_RESPONSE)));
    }

    #[test]
    fn decryption_response_decoder_rejects_malformed_input() {
        let bytes = response(2, 5).encode();
        assert_malformed_rejected(&bytes, DecryptionResponse::decode);

        let item_tag = 4 + 8 + 32 + 1 + 4;
        let mut bad_tag = bytes.clone();
        bad_tag[item_tag] = 0x02;
        assert!(DecryptionResponse::decode(&bad_tag).is_err());

        let mut huge = bytes.clone();
        huge[item_tag - 4..item_tag].copy_from_slice(&u32::MAX.to_be_bytes());
        assert!(DecryptionResponse::decode(&huge).is_err());

        // Empty signature.
        let mut empty_sig = bytes[..bytes.len() - 2420 - 4].to_vec();
        empty_sig.extend_from_slice(&0u32.to_be_bytes());
        assert!(DecryptionResponse::decode(&empty_sig).is_err());
    }

    #[test]
    fn resolution_round_trip() {
        for res in [EncryptedLaneResolution::default(), resolution()] {
            let bytes = res.encode();
            assert_eq!(EncryptedLaneResolution::decode(&bytes).unwrap(), res);
            let wire = bincode::serialize(&res).unwrap();
            assert_eq!(bincode::deserialize::<EncryptedLaneResolution>(&wire).unwrap(), res);
        }
    }

    #[test]
    fn resolution_decoder_rejects_malformed_input() {
        let bytes = resolution().encode();
        assert_malformed_rejected(&bytes, EncryptedLaneResolution::decode);

        let mut bad_tag = bytes.clone();
        bad_tag[4] = 0x03;
        assert!(EncryptedLaneResolution::decode(&bad_tag).is_err());

        let mut huge = bytes.clone();
        huge[..4].copy_from_slice(&u32::MAX.to_be_bytes());
        assert!(EncryptedLaneResolution::decode(&huge).is_err());

        let too_many_shares = EncryptedLaneResolution {
            verdicts: vec![EnvelopeVerdict::Invalid {
                shares: vec![(1, [0; 32]); ace_te::MAX_COMMITTEE_SIZE + 1],
            }],
            responses: Vec::new(),
        };
        assert!(EncryptedLaneResolution::decode(&too_many_shares.encode()).is_err());

        let too_many_responses = EncryptedLaneResolution {
            verdicts: vec![EnvelopeVerdict::Undecryptable],
            responses: vec![response(1, 1); ace_te::MAX_COMMITTEE_SIZE + 1],
        };
        assert!(EncryptedLaneResolution::decode(&too_many_responses.encode()).is_err());
    }

    #[test]
    fn block_round_trips_with_encrypted_lane() {
        let block = block_with(resolution(), vec![ed_envelope(1), ed_envelope(2)], 3, [0x77; 32]);
        let wire = bincode::serialize(&block).unwrap();
        assert_eq!(bincode::deserialize::<Block>(&wire).unwrap(), block);
        assert_eq!(block.header.mev_ace_material_hash, block.material_hash());
    }

    #[test]
    fn material_hash_binds_resolution_and_encrypted() {
        let block = block_with(resolution(), vec![ed_envelope(1)], 0, [0x77; 32]);
        assert_eq!(
            block.header.mev_ace_material_hash,
            ace_te::material_hash(&resolution().encode(), &encrypted_root(&[ed_envelope(1)]))
        );
        let mut other = resolution();
        other.verdicts[0] = EnvelopeVerdict::Valid { k: [0x09; 32] };
        let other_block = block_with(other, vec![ed_envelope(1)], 0, [0x77; 32]);
        assert_ne!(other_block.hash(), block.hash());
    }

    /// Timeout certificates are bound by the material hash; a block
    /// without them keeps the lane material hash unchanged.
    #[test]
    fn material_hash_binds_round_timeouts() {
        let block = block_with(resolution(), vec![ed_envelope(1)], 2, [0x77; 32]);
        assert_eq!(
            block.header.mev_ace_material_hash,
            block.mev_ace.material_hash(&block.encrypted)
        );
        let cert = RoundTimeoutCertificate {
            round: 1,
            votes: vec![RoundTimeoutVote {
                voter: [0x11; 32],
                signature: TaggedSignature::ed25519([0x22; 64]),
            }],
        };
        let mut builder = BlockBuilder::new(28, [0x0C; 32], [0x0D; 32], [0x0E; 32])
            .with_round(2)
            .with_next_committee_root([0x77; 32])
            .with_mev_ace_material(resolution())
            .with_round_timeouts(vec![cert.clone()]);
        builder.add_envelope(ed_envelope(1)).unwrap();
        builder.add_transaction(raw_btc_tx()).unwrap();
        let with_cert = builder.build([0x0F; 32], 1_000);
        assert_eq!(with_cert.header.mev_ace_material_hash, with_cert.material_hash());
        assert_ne!(with_cert.hash(), block.hash());

        // Stripping or altering the certificate under the same header no longer matches.
        let mut stripped = with_cert.clone();
        stripped.round_timeouts.clear();
        assert_ne!(stripped.material_hash(), stripped.header.mev_ace_material_hash);
        let mut altered = with_cert;
        altered.round_timeouts[0].round = 0;
        assert_ne!(altered.material_hash(), altered.header.mev_ace_material_hash);
    }

    /// Replacing `Block.encrypted` changes the block hash.
    #[test]
    fn replacing_encrypted_changes_block_hash() {
        let block = block_with(resolution(), vec![ed_envelope(1)], 0, [0x77; 32]);
        for encrypted in [
            vec![ed_envelope(2)],
            vec![ed_envelope(1), ed_envelope(2)],
            Vec::new(),
        ] {
            let other = block_with(resolution(), encrypted.clone(), 0, [0x77; 32]);
            assert_eq!(other.header.tx_merkle_root, block.header.tx_merkle_root);
            assert_ne!(other.hash(), block.hash());

            // A block whose body was swapped under the original header no
            // longer matches its committed material hash.
            let mut swapped = block.clone();
            swapped.encrypted = encrypted;
            assert_ne!(swapped.material_hash(), swapped.header.mev_ace_material_hash);
        }
    }

    #[test]
    fn next_committee_root_and_round_change_block_hash() {
        let block = block_with(resolution(), vec![ed_envelope(1)], 0, [0x77; 32]);
        let other_root = block_with(resolution(), vec![ed_envelope(1)], 0, [0x78; 32]);
        assert_ne!(other_root.hash(), block.hash());
        let other_round = block_with(resolution(), vec![ed_envelope(1)], 1, [0x77; 32]);
        assert_ne!(other_round.hash(), block.hash());

        let mut header = block.header.clone();
        header.next_committee_root[0] ^= 1;
        assert_ne!(header.hash(), block.hash());
        let mut header = block.header.clone();
        header.round += 1;
        assert_ne!(header.hash(), block.hash());
    }

    /// The material hash is computed for every block, with no zero sentinel
    /// for an empty resolution and no envelopes.
    #[test]
    fn empty_material_hash_follows_the_spec() {
        let block = BlockBuilder::new(1, [0; 32], [0; 32], [0; 32]).build([0; 32], 0);
        let expected = ace_te::material_hash(
            &EncryptedLaneResolution::default().encode(),
            &ace_te::encrypted_root(&[]),
        );
        assert_eq!(block.header.mev_ace_material_hash, expected);
        assert_ne!(block.header.mev_ace_material_hash, [0u8; 32]);
        assert_eq!(block.material_hash(), expected);
    }

    #[test]
    fn encrypted_budget_counts_resolution_and_envelopes() {
        let res = resolution();
        let res_bytes = res.encode().len();
        let env_bytes = ed_envelope(1).encoded_len();
        let limit = res_bytes + 2 * env_bytes;

        let mut builder = BlockBuilder::new(1, [0; 32], [0; 32], [0; 32])
            .with_mev_ace_material(res.clone())
            .with_encrypted_budget(limit);
        builder.add_envelope(ed_envelope(1)).unwrap();
        builder.add_envelope(ed_envelope(2)).unwrap();
        assert!(matches!(
            builder.add_envelope(ed_envelope(3)),
            Err(BlockBuilderError::EncryptedBudgetExceeded { .. })
        ));
        builder.add_transaction(raw_btc_tx()).unwrap();
        let block = builder.build([0; 32], 0);
        assert_eq!(block.encrypted.len(), 2);
        assert_eq!(block.encrypted_lane_bytes(), limit);
        assert!(block.check_encrypted_lane_budget(limit).is_ok());
        assert!(matches!(
            block.check_encrypted_lane_budget(limit - 1),
            Err(BlockBuilderError::EncryptedBudgetExceeded { .. })
        ));

        // The resolution counts: two envelopes fit `limit - 1` on their own,
        // but not together with the resolution.
        let mut builder = BlockBuilder::new(1, [0; 32], [0; 32], [0; 32])
            .with_mev_ace_material(res)
            .with_encrypted_budget(limit - 1);
        builder.add_envelope(ed_envelope(1)).unwrap();
        assert!(builder.add_envelope(ed_envelope(2)).is_err());

        assert_eq!(
            block.wire_size(),
            BlockHeader::APPROX_WIRE_SIZE + raw_btc_tx().wire_size() + limit
        );
    }
}
