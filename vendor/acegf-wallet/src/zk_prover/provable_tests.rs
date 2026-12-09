//! Attached-proof finality tests (moved from `ace-runtime/tests/provable_tests.rs`).
//!
//! They need a real ZK-ACE proof for a transaction, and the prover takes REV,
//! so they live with the prover. The helpers below are the ones the ace-runtime
//! test used from `ace-runtime/tests/support.rs`.

use ace_runtime::crypto::attestation::make_credential;
use ace_runtime::crypto::proof::{
    certificate_from_attached_proofs, ProofVerifier, StarkVerifierOnly,
};
use ace_runtime::types::attestation::{Attestation, Domain};
use ace_runtime::types::block::{Block, BlockBuilder};
use ace_runtime::types::transaction::{Transaction, ZkAuth};
use sha2::{Digest, Sha256};
use zk_ace::ReplayMode;

use crate::zk_prover::engine;
use crate::zk_prover::types::Witness;

fn test_seed(tag: u8) -> [u8; 32] {
    let mut seed = [tag; 32];
    seed[0] ^= 0xA5;
    seed[31] ^= 0x5A;
    seed
}

fn test_idcom(tag: u8, domain: Domain) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"ACE-TEST-IDCOM-V1");
    hasher.update([tag]);
    hasher.update(domain.to_bytes());
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

fn payload_hash(payload: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(payload);
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

fn make_test_attestation(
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

fn make_test_tx(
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

fn credential_tx(tag: u8, slot: u32) -> Transaction {
    let domain = Domain::new(1, slot);
    make_test_tx(&test_seed(tag), test_idcom(tag, domain), &[0x30, tag], domain)
}

fn block_of(txs: Vec<Transaction>) -> Block {
    let mut builder = BlockBuilder::new(100, [0u8; 32], [0u8; 32], [0u8; 32]);
    for tx in txs {
        builder.add_transaction(tx).unwrap();
    }
    builder.build([0u8; 32], 0)
}

/// A `zk_auth` tx carrying a real STARK proof bound to its own fields.
fn proven_zk_tx(tag: u8, slot: u32) -> Transaction {
    let witness = Witness {
        rev: [tag; 32],
        salt: [tag.wrapping_add(1); 32],
        alg_id: 1,
        domain: 1,
        index: 0,
        nonce: 1,
    };
    let mode = ReplayMode::NonceRegistry;
    let id_com = engine::compute_public_inputs(&witness, &[0u8; 32], 1, mode)
        .unwrap()
        .id_com;
    let mut tx = make_test_tx(&test_seed(tag), id_com, &[0x30, tag], Domain::new(1, slot));
    let pi = engine::compute_public_inputs(&witness, &tx.zk_bound_hash(), 1, mode).unwrap();
    let proof = engine::prove(&witness, &pi, mode).unwrap();
    tx.zk_auth = Some(ZkAuth {
        proof,
        target: pi.target,
        rp_com: pi.rp_com,
        nonce: 1,
    });
    tx
}

#[test]
fn attached_proofs_certify_a_block_without_witnesses() {
    let zk = proven_zk_tx(5, 100);
    ace_runtime::crypto::zk_auth::verify_zk_auth(&zk, zk.zk_auth.as_ref().unwrap())
        .expect("attached proof verifies against its own tx");

    let block = block_of(vec![credential_tx(1, 100), zk.clone()]);
    let fc = certificate_from_attached_proofs(&block).expect("certificate");
    assert!(StarkVerifierOnly.verify_finality_certificate_for_block(&fc, &block));

    // The certificate is for this block only.
    let other = block_of(vec![zk]);
    assert!(!StarkVerifierOnly.verify_finality_certificate_for_block(&fc, &other));
}

#[test]
fn attached_proofs_reject_tampered_or_missing_proofs() {
    let mut tampered = proven_zk_tx(6, 100);
    tampered.zk_auth.as_mut().unwrap().rp_com = [0xEE; 32];
    assert!(certificate_from_attached_proofs(&block_of(vec![tampered])).is_err());

    let plain = block_of(vec![credential_tx(1, 100)]);
    assert!(certificate_from_attached_proofs(&plain).is_err());
}
