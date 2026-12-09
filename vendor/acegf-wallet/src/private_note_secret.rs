//! REV-derived private-note material.
//!
//! This module is intentionally private to ace-gf. Only its derived outputs
//! may cross the wallet/WASM boundary.

use zk_ace::stwo::native::hash::{poseidon2_hash, private_note_tag};
use zk_ace::stwo::types::{
    bytes_to_elements, elements_to_bytes, u64_to_domain_elements,
};

const DOMAIN_SPEND_KEY: u32 = 6;
const DOMAIN_POLICY: u32 = 7;
const DOMAIN_VIEWING: u32 = 9;
const DOMAIN_NULLIFIER_KEY: u32 = 13;

/// The domain is the sponge's relation tag (capacity), not an absorbed element.
fn derive(rev: &[u8; 32], domain: u32, scalars: &[u64]) -> [u8; 32] {
    let mut input = Vec::with_capacity(9 + scalars.len() * 3);
    input.extend_from_slice(&bytes_to_elements(rev));
    for scalar in scalars {
        input.extend_from_slice(&u64_to_domain_elements(*scalar));
    }
    elements_to_bytes(&poseidon2_hash(private_note_tag(domain), &input))
}

pub(crate) fn viewing_key(rev: &[u8; 32], period: u64) -> [u8; 32] {
    derive(rev, DOMAIN_VIEWING, &[period])
}

pub(crate) fn nullifier_key(rev: &[u8; 32], period: u64) -> [u8; 32] {
    derive(rev, DOMAIN_NULLIFIER_KEY, &[period])
}

pub(crate) fn spend_key_commitment(rev: &[u8; 32]) -> [u8; 32] {
    derive(rev, DOMAIN_SPEND_KEY, &[])
}

pub(crate) fn policy_commitment(rev: &[u8; 32], epoch: u64) -> [u8; 32] {
    derive(rev, DOMAIN_POLICY, &[epoch])
}
