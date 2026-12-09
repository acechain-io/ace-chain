//! Committee, threshold and member key derivation (4.1, 5.1–5.3).

use alloc::vec::Vec;
use fips203::ml_kem_768::{DecapsKey, EncapsKey, KG};
use fips203::traits::{KeyGen, SerDes};
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::encoding::{sha256, tag, TAG_COMMITTEE, TAG_KEM_CONTEXT};
use crate::{Error, EK_LEN, MAX_COMMITTEE_SIZE};

/// Mirror of `ace_runtime::config::has_quorum`: strictly more than 2/3 of `total_stake`;
/// `false` for zero total stake. Kept here so the crate stays `no_std`; a test asserts that
/// both functions agree.
pub fn has_quorum(votes: u64, total_stake: u64) -> bool {
    if total_stake == 0 {
        return false;
    }
    (votes as u128) * 3 > 2 * (total_stake as u128)
}

/// `q`: the smallest number of equal-weight members that satisfies [`has_quorum`] (5.1).
pub fn quorum_size(n: usize) -> usize {
    (1..=n)
        .find(|q| has_quorum(*q as u64, n as u64))
        .unwrap_or(n)
}

/// `f`: the largest integer with `3f < n` (5.1).
pub fn max_faulty(n: usize) -> usize {
    n.saturating_sub(1) / 3
}

/// `t = q - f` (5.1, F1).
pub fn threshold(n: usize) -> usize {
    quorum_size(n) - max_faulty(n)
}

/// ACE-GF HKDF label for ML-KEM-768 seeds derived from a REV32 identity root. Must equal
/// `ACEGFCore::ML_KEM_INFO_REV32` in `vendor/acegf-wallet/src/acegf_core.rs`.
pub const ACEGF_ML_KEM_INFO_REV32: &[u8] = b"ACEGF-REV32-V1-ML-KEM-768-PQC-IDENTITY";

/// ACE-GF derivation context `tag("ace/te-kem/v1") ‖ genesis_hash ‖ chain_id ‖ period` (4.1).
pub fn kem_context(genesis_hash: &[u8; 32], chain_id: u32, period: u64) -> [u8; KEM_CONTEXT_LEN] {
    let mut c = [0u8; KEM_CONTEXT_LEN];
    c[0] = TAG_KEM_CONTEXT.len() as u8;
    c[1..14].copy_from_slice(TAG_KEM_CONTEXT);
    c[14..46].copy_from_slice(genesis_hash);
    c[46..50].copy_from_slice(&chain_id.to_be_bytes());
    c[50..58].copy_from_slice(&period.to_be_bytes());
    c
}

/// Byte length of [`kem_context`].
pub const KEM_CONTEXT_LEN: usize = 1 + 13 + 32 + 4 + 8;

/// A member's ML-KEM-768 keypair for `(genesis_hash, chain_id, period)`, derived from its
/// ACE-GF REV32 identity root exactly as `ACEGFCore::derive_ml_kem_seed_from_rev32_with_context`
/// does with a non-empty context: `seed = HKDF-SHA-256(salt = none, ikm = identity_root,
/// info = ML_KEM_INFO_REV32 ‖ ":" ‖ context, L = 64)`, then `KeyGen_internal(d = seed[..32],
/// z = seed[32..])`.
pub fn derive_member_keypair(
    identity_root: &[u8; 32],
    genesis_hash: &[u8; 32],
    chain_id: u32,
    period: u64,
) -> ([u8; EK_LEN], DecapsKey) {
    let mut seed = Zeroizing::new([0u8; 64]);
    Hkdf::<Sha256>::new(None, identity_root)
        .expand_multi_info(
            &[ACEGF_ML_KEM_INFO_REV32, b":", &kem_context(genesis_hash, chain_id, period)],
            &mut seed[..],
        )
        .expect("64 bytes is a valid HKDF-SHA-256 output length");
    let mut d = Zeroizing::new([0u8; 32]);
    let mut z = Zeroizing::new([0u8; 32]);
    d.copy_from_slice(&seed[..32]);
    z.copy_from_slice(&seed[32..]);
    let (ek, dk) = KG::keygen_from_seed(*d, *z);
    (ek.into_bytes(), dk)
}

/// FIPS 203 section 7.2 encapsulation key input check: the key must decode to
/// coefficients below `q`. Returns the parsed key, or [`Error::InvalidEncapsKey`].
pub fn check_encapsulation_key(ek: &[u8; EK_LEN]) -> Result<EncapsKey, Error> {
    EncapsKey::try_from_bytes(*ek).map_err(|_| Error::InvalidEncapsKey)
}

/// A committee member entry `(id_com, signing_pubkey, ek, key_period)` (4.1); its position
/// `x` follows from the `id_com` order.
#[derive(Clone)]
pub struct Member {
    /// Validator identity commitment.
    pub id_com: [u8; 32],
    /// ML-DSA-44 consensus public key (the node checks the algorithm, 5.2).
    pub signing_pubkey: Vec<u8>,
    /// Current registered ML-KEM-768 encapsulation key.
    pub ek: [u8; EK_LEN],
    /// Period in which `ek` was registered; may be older than the current period (5.3).
    pub key_period: u64,
}

/// The committee of one block: its consensus set ordered by `id_com` (4.1, 5.1).
#[derive(Clone)]
pub struct Committee {
    genesis_hash: [u8; 32],
    chain_id: u32,
    members: Vec<Member>,
    keys: Vec<EncapsKey>,
    t: usize,
    root: [u8; 32],
}

impl Committee {
    /// Builds the committee from its members in any order. Members are sorted by `id_com`;
    /// position `x` is the sorted index plus one. Each key is checked per FIPS 203 section 7.2.
    pub fn new(genesis_hash: [u8; 32], chain_id: u32, mut members: Vec<Member>) -> Result<Self, Error> {
        if members.is_empty() || members.len() > MAX_COMMITTEE_SIZE {
            return Err(Error::CommitteeSize);
        }
        members.sort_by(|a, b| a.id_com.cmp(&b.id_com));
        if members.windows(2).any(|w| w[0].id_com == w[1].id_com) {
            return Err(Error::DuplicateMember);
        }
        let keys = members
            .iter()
            .map(|m| check_encapsulation_key(&m.ek))
            .collect::<Result<Vec<_>, _>>()?;
        let n = members.len();
        let t = threshold(n);

        // H(tag(committee) ‖ genesis_hash ‖ chain_id ‖ n ‖ t ‖ (x ‖ id_com ‖ u32 len ‖
        // signing_pubkey ‖ ek ‖ key_period) for x = 1..n).
        let mut input = tag(TAG_COMMITTEE);
        input.extend_from_slice(&genesis_hash);
        input.extend_from_slice(&chain_id.to_be_bytes());
        input.push(n as u8);
        input.push(t as u8);
        for (i, m) in members.iter().enumerate() {
            input.push((i + 1) as u8);
            input.extend_from_slice(&m.id_com);
            input.extend_from_slice(&(m.signing_pubkey.len() as u32).to_be_bytes());
            input.extend_from_slice(&m.signing_pubkey);
            input.extend_from_slice(&m.ek);
            input.extend_from_slice(&m.key_period.to_be_bytes());
        }
        let root = sha256(&[&input]);
        Ok(Committee { genesis_hash, chain_id, members, keys, t, root })
    }

    /// Genesis hash.
    pub fn genesis_hash(&self) -> [u8; 32] {
        self.genesis_hash
    }

    /// Chain identifier.
    pub fn chain_id(&self) -> u32 {
        self.chain_id
    }

    /// `n`.
    pub fn n(&self) -> usize {
        self.members.len()
    }

    /// `t = q - f`.
    pub fn t(&self) -> usize {
        self.t
    }

    /// `committee_root` (4.1).
    pub fn root(&self) -> [u8; 32] {
        self.root
    }

    /// Members in position order (position = index + 1).
    pub fn members(&self) -> &[Member] {
        &self.members
    }

    /// The Shamir x-coordinate of a member: its position in `id_com` order plus one.
    /// Never `Validator.index`.
    pub fn position_of(&self, id_com: &[u8; 32]) -> Option<u8> {
        self.members
            .binary_search_by(|m| m.id_com.cmp(id_com))
            .ok()
            .map(|i| (i + 1) as u8)
    }

    pub(crate) fn key(&self, position: u8) -> &EncapsKey {
        &self.keys[usize::from(position) - 1]
    }
}
