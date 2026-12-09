//! Injective encodings, hashes and domain tags (4.1).
//!
//! Integers are fixed-length big-endian (`chain_id` u32; `period`, `nonce`, heights and slots
//! u64; positions, `n`, `t` and bucket ids u8). Variable-length fields carry a u32 big-endian
//! length prefix. A domain tag is encoded as `tag(label) = u8(len label) ‖ label`, so no tag
//! encoding is a prefix of another. Every hash, KDF and signature input starts with a tag.

use alloc::vec::Vec;
use hkdf::Hkdf;
use sha2::{Digest, Sha256};

use crate::envelope::ShareItem;
use crate::{Error, EK_LEN, SECRET_LEN};

/// Header hash `hdr` (4.2).
pub const TAG_HDR: &[u8] = b"ace/te/v1/hdr";
/// Polynomial coefficients (4.3 step 2).
pub const TAG_COEF: &[u8] = b"ace/te/v1/coef";
/// Per-position ML-KEM encapsulation seed (4.3 step 3).
pub const TAG_KEM: &[u8] = b"ace/te/v1/kem";
/// Share wrapping key (4.3 step 4).
pub const TAG_WRAP: &[u8] = b"ace/te/v1/wrap";
/// Share commitment (4.3 step 5).
pub const TAG_SHARE: &[u8] = b"ace/te/v1/share";
/// AEAD key (4.3 step 6).
pub const TAG_AEAD: &[u8] = b"ace/te/v1/aead";
/// `H(entries)` (4.1).
pub const TAG_ENTRIES: &[u8] = b"ace/te/v1/entries";
/// `env_hash` (4.1).
pub const TAG_ENVELOPE: &[u8] = b"ace/te/v1/envelope";
/// `encrypted_root` (4.1).
pub const TAG_ENVELOPES: &[u8] = b"ace/te/v1/envelopes";
/// `mev_ace_material_hash` (4.4).
pub const TAG_MATERIAL: &[u8] = b"ace/te/v1/material";
/// Inner hash of the resolution inside the material hash (4.4).
pub const TAG_RESOLUTION: &[u8] = b"ace/te/v1/resolution";
/// Ordering seed (4.7).
pub const TAG_ORDER: &[u8] = b"ace/te/v1/order";
/// Ordering key (4.7).
pub const TAG_ORDER_KEY: &[u8] = b"ace/te/v1/order-key";
/// Committee root (4.1).
pub const TAG_COMMITTEE: &[u8] = b"ace/te/v1/committee";
/// Envelope signature input (4.2).
pub const TAG_SIG_ENVELOPE: &[u8] = b"ace/te/v1/sig-envelope";
/// Decryption response signature input (4.5).
pub const TAG_SIG_RESPONSE: &[u8] = b"ace/te/v1/sig-response";
/// KEM key registration signature input (5.2).
pub const TAG_SIG_KEM_REGISTER: &[u8] = b"ace/te/v1/sig-kem-register";
/// ACE-GF derivation context prefix (4.1).
pub const TAG_KEM_CONTEXT: &[u8] = b"ace/te-kem/v1";

/// Every label above, for the prefix-freeness test.
pub const ALL_TAGS: [&[u8]; 18] = [
    TAG_HDR, TAG_COEF, TAG_KEM, TAG_WRAP, TAG_SHARE, TAG_AEAD, TAG_ENTRIES, TAG_ENVELOPE,
    TAG_ENVELOPES, TAG_MATERIAL, TAG_RESOLUTION, TAG_ORDER, TAG_ORDER_KEY, TAG_COMMITTEE, TAG_SIG_ENVELOPE,
    TAG_SIG_RESPONSE, TAG_SIG_KEM_REGISTER, TAG_KEM_CONTEXT,
];

/// `tag(label) = u8(len label) ‖ label` (4.1).
pub fn tag(label: &[u8]) -> Vec<u8> {
    let mut t = Vec::with_capacity(1 + label.len());
    t.push(label.len() as u8);
    t.extend_from_slice(label);
    t
}

/// Padded plaintext sizes, indexed by `size_bucket` (4.2).
pub const SIZE_BUCKETS: [usize; 5] = [512, 2 * 1024, 8 * 1024, 32 * 1024, 128 * 1024];

/// Byte length of [`Header::encode`].
pub const HEADER_LEN: usize = 4 + 32 + 32 + 8 + 1;

/// Padded plaintext length of a bucket.
pub fn bucket_len(size_bucket: u8) -> Option<usize> {
    SIZE_BUCKETS.get(usize::from(size_bucket)).copied()
}

/// Largest payload a bucket holds (the padding carries a u32 length prefix).
pub fn max_payload_len(size_bucket: u8) -> Option<usize> {
    bucket_len(size_bucket).map(|l| l - 4)
}

/// `pad(P, size_bucket)` = `u32(len P) ‖ P ‖ 0…0`, exactly the bucket length (4.3 step 6).
pub fn pad_payload(payload: &[u8], size_bucket: u8) -> Result<Vec<u8>, Error> {
    let total = bucket_len(size_bucket).ok_or(Error::UnknownBucket)?;
    if payload.len() > total - 4 {
        return Err(Error::PayloadTooLarge);
    }
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(payload);
    out.resize(total, 0);
    Ok(out)
}

/// Inverse of [`pad_payload`]. Rejects a length beyond the buffer and any non-zero padding
/// byte, so exactly one padded buffer maps to each payload.
pub fn unpad_payload(padded: &[u8]) -> Option<&[u8]> {
    let len_bytes: [u8; 4] = padded.get(..4)?.try_into().ok()?;
    let len = u32::from_be_bytes(len_bytes) as usize;
    let rest = &padded[4..];
    if len > rest.len() || rest[len..].iter().any(|b| *b != 0) {
        return None;
    }
    Some(&rest[..len])
}

/// Public envelope header; [`Header::hash`] is `hdr` (4.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    /// Chain identifier.
    pub chain_id: u32,
    /// Committee root of the including block.
    pub committee_root: [u8; 32],
    /// Paying account (`id_com`), the inner transaction's sender.
    pub payer: [u8; 32],
    /// Paying account sequence number, consumed at inclusion.
    pub nonce: u64,
    /// Padded plaintext bucket.
    pub size_bucket: u8,
}

impl Header {
    /// `chain_id ‖ committee_root ‖ payer ‖ nonce ‖ size_bucket`.
    pub fn encode(&self) -> [u8; HEADER_LEN] {
        let mut out = [0u8; HEADER_LEN];
        out[0..4].copy_from_slice(&self.chain_id.to_be_bytes());
        out[4..36].copy_from_slice(&self.committee_root);
        out[36..68].copy_from_slice(&self.payer);
        out[68..76].copy_from_slice(&self.nonce.to_be_bytes());
        out[76] = self.size_bucket;
        out
    }

    /// Inverse of [`Header::encode`].
    pub fn decode(bytes: &[u8; HEADER_LEN]) -> Self {
        let mut committee_root = [0u8; 32];
        committee_root.copy_from_slice(&bytes[4..36]);
        let mut payer = [0u8; 32];
        payer.copy_from_slice(&bytes[36..68]);
        Header {
            chain_id: u32::from_be_bytes(bytes[0..4].try_into().unwrap()),
            committee_root,
            payer,
            nonce: u64::from_be_bytes(bytes[68..76].try_into().unwrap()),
            size_bucket: bytes[76],
        }
    }

    /// `hdr = H(tag("ace/te/v1/hdr") ‖ encode())`.
    pub fn hash(&self) -> [u8; 32] {
        sha256(&[&tag(TAG_HDR), &self.encode()])
    }
}

/// `RegisterKemKey` signature input (5.2):
/// `tag(sig-kem-register) ‖ genesis_hash ‖ chain_id ‖ period ‖ validator ‖ ek`.
pub fn kem_register_signing_message(
    genesis_hash: &[u8; 32],
    chain_id: u32,
    period: u64,
    validator: &[u8; 32],
    ek: &[u8; EK_LEN],
) -> Vec<u8> {
    let mut m = tag(TAG_SIG_KEM_REGISTER);
    m.reserve(32 + 4 + 8 + 32 + EK_LEN);
    m.extend_from_slice(genesis_hash);
    m.extend_from_slice(&chain_id.to_be_bytes());
    m.extend_from_slice(&period.to_be_bytes());
    m.extend_from_slice(validator);
    m.extend_from_slice(ek);
    m
}

/// `DecryptionResponse` signature input (4.5): `tag(sig-response) ‖ chain_id ‖ height ‖
/// block_hash ‖ position ‖ u32(len items) ‖ items`, each item `0x00` (Unavailable) or
/// `0x01 ‖ s_x`.
pub fn response_signing_message(
    chain_id: u32,
    height: u64,
    block_hash: &[u8; 32],
    position: u8,
    items: &[ShareItem],
) -> Vec<u8> {
    let mut m = tag(TAG_SIG_RESPONSE);
    m.reserve(49 + items.len() * 33);
    m.extend_from_slice(&chain_id.to_be_bytes());
    m.extend_from_slice(&height.to_be_bytes());
    m.extend_from_slice(block_hash);
    m.push(position);
    m.extend_from_slice(&(items.len() as u32).to_be_bytes());
    for item in items {
        match item {
            ShareItem::Unavailable => m.push(0),
            ShareItem::Share(s) => {
                m.push(1);
                m.extend_from_slice(s);
            }
        }
    }
    m
}

/// `env_hash = H(tag("ace/te/v1/envelope") ‖ canonical envelope encoding)` (4.1). The
/// canonical encoding (including the credential) is the runtime type's (R1).
pub fn envelope_hash(canonical_encoding: &[u8]) -> [u8; 32] {
    sha256(&[&tag(TAG_ENVELOPE), canonical_encoding])
}

/// `encrypted_root = H(tag("ace/te/v1/envelopes") ‖ u32(B_N) ‖ env_hash…)` in block order (4.1).
pub fn encrypted_root(env_hashes: &[[u8; 32]]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(tag(TAG_ENVELOPES));
    h.update((env_hashes.len() as u32).to_be_bytes());
    for e in env_hashes {
        h.update(e);
    }
    h.finalize().into()
}

/// `mev_ace_material_hash = H(tag("ace/te/v1/material") ‖ H(tag("ace/te/v1/resolution") ‖
/// resolution) ‖ encrypted_root)` (4.4). The canonical resolution encoding is the runtime
/// type's (R1).
pub fn material_hash(resolution_encoding: &[u8], encrypted_root: &[u8; 32]) -> [u8; 32] {
    let inner = sha256(&[&tag(TAG_RESOLUTION), resolution_encoding]);
    sha256(&[&tag(TAG_MATERIAL), &inner, encrypted_root])
}

pub(crate) fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

/// `KDF(label, info, ikm, L) = HKDF-SHA-256(salt = empty, IKM = ikm, info = tag(label) ‖ info,
/// L)` (4.1); `L = out.len()`.
pub(crate) fn kdf(label: &[u8], info: &[&[u8]], ikm: &[u8], out: &mut [u8]) {
    let t = tag(label);
    let mut parts: Vec<&[u8]> = Vec::with_capacity(1 + info.len());
    parts.push(&t);
    parts.extend_from_slice(info);
    Hkdf::<Sha256>::new(Some(&[]), ikm)
        .expand_multi_info(&parts, out)
        .expect("output length is at most 255 * 32 bytes");
}

/// Constant-time equality of two 32-byte values.
pub(crate) fn ct_eq32(a: &[u8; SECRET_LEN], b: &[u8; SECRET_LEN]) -> bool {
    let mut d = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        d |= x ^ y;
    }
    d == 0
}
