//! End-to-end SLH-DSA-SHA2-128s authorization tests.
//!
//! Covers the architectural embedding path:
//!   credential sign/verify → attest_check → AR-ACE strip → mempool semantics
//!   (strip identity preserved via tx_hash).

use ace_runtime::crypto::attestation::{
    auth_public_key_from_slh_dsa_sha2_128s_seed, make_credential_slh_dsa_sha2_128s,
    verify_credential,
};
use ace_runtime::crypto::sig_algo::{
    verify_signature, LocalSigningKey, SignatureAlgorithm, SLH_DSA_SHA2_128S_PK_LEN,
    SLH_DSA_SHA2_128S_SIG_LEN,
};
use ace_runtime::pipeline::attest::{attest_check, HashSetRegistry, RejectReason};
use ace_runtime::types::attestation::{Attestation, Domain};
use ace_runtime::types::transaction::Transaction;
use sha2::{Digest, Sha256};

fn payload_hash(payload: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(payload);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

fn make_slh_tx(seed: &[u8; 32], idcom: [u8; 32], payload: &[u8], domain: Domain) -> Transaction {
    let obj_hash = payload_hash(payload);
    let credential =
        make_credential_slh_dsa_sha2_128s(seed, &obj_hash, &idcom, &domain, &[0u8; 16]);
    Transaction::new(
        payload.to_vec(),
        Attestation {
            obj_hash,
            idcom,
            domain,
            context_tag: [0u8; 16],
            credential,
        },
    )
}

#[test]
fn e2e_slh_dsa_sign_attest_and_strip_preserves_identity() {
    let seed = [0x5Eu8; 32];
    let domain = Domain::new(1, 42);
    let idcom = {
        let h = Sha256::digest(b"ACE-SLH-E2E-IDCOM");
        let mut out = [0u8; 32];
        out.copy_from_slice(&h);
        out[0] ^= 0xA5;
        out
    };
    let payload = b"slh-dsa-e2e-transfer-payload";

    let tx = make_slh_tx(&seed, idcom, payload, domain);
    assert_eq!(
        tx.attestation.credential.algorithm,
        SignatureAlgorithm::SlhDsaSha2128s
    );
    assert_eq!(
        tx.attestation.credential.bytes.len(),
        SLH_DSA_SHA2_128S_SIG_LEN
    );
    assert!(!tx.is_credential_stripped());

    // Credential verifies against the derived pubkey.
    let pk = auth_public_key_from_slh_dsa_sha2_128s_seed(&seed);
    assert_eq!(pk.bytes.len(), SLH_DSA_SHA2_128S_PK_LEN);
    assert!(verify_credential(&tx.attestation, payload, &pk));

    // Attest-check admits the full-credential tx.
    let mut registry = HashSetRegistry::new();
    registry.register_with_pubkey(idcom, pk.clone());
    let admitted = attest_check(vec![tx.clone()], &domain, &registry);
    assert_eq!(admitted.valid.len(), 1);
    assert!(admitted.rejected.is_empty());

    // AR-ACE strip: identity hash stable, wire form shrinks, execution refused.
    let stripped = tx.stripped_for_gossip();
    assert!(stripped.is_credential_stripped());
    assert_eq!(stripped.tx_hash(), tx.tx_hash());
    assert!(stripped.to_bytes().len() < tx.to_bytes().len());
    assert!(!stripped.attestation.credential.is_well_formed());
    assert!(!verify_credential(&stripped.attestation, payload, &pk));

    // Stripped form must not pass attest_check (no verifiable auth).
    let rejected = attest_check(vec![stripped.clone()], &domain, &registry);
    assert_eq!(rejected.valid.len(), 0);
    assert_eq!(rejected.rejected.len(), 1);
    assert_eq!(rejected.rejected[0].1, RejectReason::InvalidCredential);

    // Wire round-trip of stripped placeholder.
    let decoded = Transaction::from_bytes(&stripped.to_bytes()).expect("decode stripped");
    assert!(decoded.is_credential_stripped());
    assert_eq!(decoded.tx_hash(), tx.tx_hash());
}

#[test]
fn e2e_slh_dsa_wrong_key_and_wrong_payload_rejected() {
    let seed = [0x11u8; 32];
    let wrong_seed = [0x22u8; 32];
    let domain = Domain::new(7, 1);
    let idcom = [0xAB; 32];
    let payload = b"authorized-payload";
    let tx = make_slh_tx(&seed, idcom, payload, domain);

    let good_pk = auth_public_key_from_slh_dsa_sha2_128s_seed(&seed);
    let bad_pk = auth_public_key_from_slh_dsa_sha2_128s_seed(&wrong_seed);

    assert!(verify_credential(&tx.attestation, payload, &good_pk));
    assert!(!verify_credential(&tx.attestation, payload, &bad_pk));
    assert!(!verify_credential(&tx.attestation, b"tampered", &good_pk));

    let mut registry = HashSetRegistry::new();
    registry.register_with_pubkey(idcom, bad_pk);
    let result = attest_check(vec![tx], &domain, &registry);
    assert_eq!(result.valid.len(), 0);
    assert_eq!(result.rejected[0].1, RejectReason::InvalidCredential);
}

#[test]
fn e2e_slh_dsa_local_signing_key_matches_attestation_pubkey() {
    let seed = [0x42u8; 32];
    let key = LocalSigningKey::from_seed(&seed, SignatureAlgorithm::SlhDsaSha2128s).unwrap();
    let pk_from_key = key.public_key();
    let pk_from_attest = auth_public_key_from_slh_dsa_sha2_128s_seed(&seed);
    assert_eq!(pk_from_key, pk_from_attest);

    let msg = b"cross-check message";
    let sig = key.sign(msg);
    assert!(verify_signature(&pk_from_attest, msg, &sig));
}

#[test]
fn e2e_slh_and_ml_dsa_strip_share_ar_ace_contract() {
    // Both fat PQC algorithms must be stripable and preserve tx_hash.
    let domain = Domain::new(1, 0);
    let idcom = [9u8; 32];
    let payload = b"shared-ar-ace-contract";

    let slh_seed = [0xA1u8; 32];
    let slh_tx = make_slh_tx(&slh_seed, idcom, payload, domain);
    let slh_stripped = slh_tx.stripped_for_gossip();
    assert!(SignatureAlgorithm::SlhDsaSha2128s.is_ar_ace_stripable());
    assert!(slh_stripped.is_credential_stripped());
    assert_eq!(slh_stripped.tx_hash(), slh_tx.tx_hash());

    use ace_runtime::crypto::attestation::make_credential_ml_dsa_44;
    let ml_seed = [0xA2u8; 32];
    let obj_hash = payload_hash(payload);
    let ml_tx = Transaction::new(
        payload.to_vec(),
        Attestation {
            obj_hash,
            idcom,
            domain,
            context_tag: [0u8; 16],
            credential: make_credential_ml_dsa_44(
                &ml_seed, &obj_hash, &idcom, &domain, &[0u8; 16],
            ),
        },
    );
    let ml_stripped = ml_tx.stripped_for_gossip();
    assert!(SignatureAlgorithm::MlDsa44.is_ar_ace_stripable());
    assert!(ml_stripped.is_credential_stripped());
    assert_eq!(ml_stripped.tx_hash(), ml_tx.tx_hash());

    // Compact algorithms are not stripable.
    assert!(!SignatureAlgorithm::Ed25519.is_ar_ace_stripable());
    assert!(!SignatureAlgorithm::Secp256k1.is_ar_ace_stripable());
}
