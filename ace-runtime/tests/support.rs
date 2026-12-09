#![allow(dead_code)]

use ace_runtime::crypto::attestation::{auth_public_key_from_seed, make_credential};
#[cfg(feature = "test-utils")]
use ace_runtime::crypto::proof::PrivateWitness;
use ace_runtime::crypto::TaggedPubkey;
use ace_runtime::pipeline::attest::HashSetRegistry;
use ace_runtime::types::attestation::{Attestation, Domain};
use ace_runtime::types::transaction::Transaction;
use sha2::{Digest, Sha256};

pub fn test_seed(tag: u8) -> [u8; 32] {
    let mut seed = [tag; 32];
    seed[0] ^= 0xA5;
    seed[31] ^= 0x5A;
    seed
}

pub fn test_mnemonic(tag: u8) -> String {
    format!("mock-witness-{tag:02x}")
}

pub fn test_idcom(tag: u8, domain: Domain) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"ACE-TEST-IDCOM-V1");
    hasher.update([tag]);
    hasher.update(domain.to_bytes());
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

pub fn payload_hash(payload: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(payload);
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

pub fn make_test_attestation(
    auth_signing_seed: &[u8; 32],
    idcom: [u8; 32],
    payload: &[u8],
    domain: Domain,
) -> Attestation {
    let obj_hash = payload_hash(payload);
    let credential = make_credential(auth_signing_seed, &obj_hash, &idcom, &domain, &[0u8; 16]);
    Attestation {
        obj_hash,
        idcom,
        domain,
        context_tag: [0u8; 16],
        credential,
    }
}

pub fn make_test_tx(
    auth_signing_seed: &[u8; 32],
    idcom: [u8; 32],
    payload: &[u8],
    domain: Domain,
) -> Transaction {
    Transaction::new(
        payload.to_vec(),
        make_test_attestation(auth_signing_seed, idcom, payload, domain),
    )
}

#[cfg(feature = "test-utils")]
pub fn make_mock_witness(tag: u8) -> PrivateWitness {
    PrivateWitness::with_defaults(test_mnemonic(tag), [0u8; 32])
}

pub fn auth_pubkey_for(tag: u8) -> TaggedPubkey {
    auth_public_key_from_seed(&test_seed(tag))
}

/// Registry holding the real auth pubkeys for `test_seed(tag)` identities.
///
/// Credential verification is mandatory in `attest_check`, so tests whose
/// transactions are meant to be *accepted* must register the key they signed
/// with rather than relying on a registry that waves credentials through.
pub fn test_registry(tags: &[u8], domains: &[Domain]) -> HashSetRegistry {
    let mut registry = HashSetRegistry::new();
    for &tag in tags {
        for &domain in domains {
            registry.register_with_pubkey(
                test_idcom(tag, domain),
                auth_public_key_from_seed(&test_seed(tag)),
            );
        }
    }
    registry
}
