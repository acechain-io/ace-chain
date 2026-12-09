//! ACE encrypted lane: post-quantum share-then-KEM threshold encryption.
//!
//! A wallet picks a 32-byte key `k` from the operating-system CSPRNG and calls [`encrypt`].
//! `k` is Shamir-shared over GF(2^8) with threshold `t = q - f` ([`threshold`]); share `x`
//! is wrapped under an ML-KEM-768 encapsulation to committee member `x` whose seed, like the
//! polynomial coefficients and the AEAD key, is derived from `k`. After the including block
//! is committed, each member runs [`decrypt_share`]; the next proposer runs [`resolve`] and
//! every validator checks the verdict with [`check_valid`], [`check_invalid`] or
//! [`check_undecryptable`]. [`ordering_seed`] and [`execution_order`] fix the execution order;
//! [`envelope_hash`], [`encrypted_root`] and [`material_hash`] are the 4.1/4.4 hashes.
//!
//! The crate has no randomness source: every operation is deterministic given `k`.
//!
//! Section numbers in this crate's comments (for example 4.1, 4.3 step 2, 5.1) refer to the
//! encrypted-lane protocol design, which is not yet published; the code is the reference.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

mod committee;
mod encoding;
mod envelope;
mod gf256;
mod resolve;

pub use committee::{
    check_encapsulation_key, derive_member_keypair, has_quorum, kem_context, max_faulty, quorum_size, threshold, Committee,
    Member, ACEGF_ML_KEM_INFO_REV32, KEM_CONTEXT_LEN,
};
pub use encoding::{
    bucket_len, encrypted_root, envelope_hash, kem_register_signing_message, material_hash,
    max_payload_len, pad_payload, response_signing_message, tag, unpad_payload, Header, ALL_TAGS,
    HEADER_LEN, SIZE_BUCKETS, TAG_AEAD, TAG_COEF, TAG_COMMITTEE, TAG_ENTRIES, TAG_ENVELOPE,
    TAG_ENVELOPES, TAG_HDR, TAG_KEM, TAG_KEM_CONTEXT, TAG_MATERIAL, TAG_ORDER, TAG_ORDER_KEY, TAG_RESOLUTION,
    TAG_SHARE, TAG_SIG_ENVELOPE, TAG_SIG_KEM_REGISTER, TAG_SIG_RESPONSE, TAG_WRAP,
};
pub use envelope::{decrypt_share, encrypt, Entry, Envelope, ShareItem};
pub use resolve::{
    check_envelope, check_invalid, check_undecryptable, check_valid, execution_order,
    ordering_seed, resolve, Reject, Verdict,
};

pub use fips203::ml_kem_768::{DecapsKey, EncapsKey};

/// Length of `k`, of each share and of each hash output.
pub const SECRET_LEN: usize = 32;
/// ML-KEM-768 encapsulation key length.
pub const EK_LEN: usize = fips203::ml_kem_768::EK_LEN;
/// ML-KEM-768 ciphertext length.
pub const CT_LEN: usize = fips203::ml_kem_768::CT_LEN;
/// One envelope entry: `ct_x ‖ w_x ‖ c_x` (4.2).
pub const ENTRY_LEN: usize = CT_LEN + 2 * SECRET_LEN;
/// AES-256-GCM-SIV tag length.
pub const AEAD_TAG_LEN: usize = 16;
/// `max_committee_size` (F6, F10).
pub const MAX_COMMITTEE_SIZE: usize = 64;
/// Largest envelope body: the largest size bucket plus the AEAD tag.
pub const MAX_BODY_LEN: usize = SIZE_BUCKETS[SIZE_BUCKETS.len() - 1] + AEAD_TAG_LEN;

/// Structural errors: inputs that do not fit the committee or the encoding rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// Committee size outside `1..=MAX_COMMITTEE_SIZE`.
    CommitteeSize,
    /// Two members with the same `id_com`.
    DuplicateMember,
    /// An encapsulation key fails the FIPS 203 section 7.2 input check.
    InvalidEncapsKey,
    /// `size_bucket` is not a defined bucket.
    UnknownBucket,
    /// The payload does not fit the bucket.
    PayloadTooLarge,
    /// `chain_id` differs from the committee's.
    WrongChain,
    /// `committee_root` differs from the committee's (F7).
    WrongCommitteeRoot,
    /// The number of entries differs from `n`.
    WrongEntryCount,
    /// `body` length differs from the bucket length plus the AEAD tag.
    WrongBodyLength,
    /// A position outside `1..=n`.
    InvalidPosition,
    /// An envelope encoding ends before its last field.
    Truncated,
    /// An envelope encoding has bytes after its body.
    TrailingBytes,
    /// An envelope encoding declares more than [`MAX_COMMITTEE_SIZE`] entries.
    TooManyEntries,
    /// An envelope encoding declares a body longer than [`MAX_BODY_LEN`].
    BodyTooLong,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        core::fmt::Debug::fmt(self, f)
    }
}
