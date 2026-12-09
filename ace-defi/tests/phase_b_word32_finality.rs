//! A Solana-destination finality certificate: validators sign ACE's statement for the 32-byte-word
//! vault family with their Ed25519 consensus keys, and certificate verification accepts exactly that.

use ace_defi::phase_b_ed25519::{ed25519_pubkey_of, sign_ed25519_attestation};
use ace_defi::phase_b_egress::{phase_b_destination_domain, phase_b_header_digest};
use ace_defi::{
    phase_b_certificate_header_digest, verify_phase_b_finality_certificate,
    verify_phase_b_finality_certificate_signatures,
};
use ace_runtime::types::finality::{
    PhaseBFinalityAttestation, PhaseBFinalityCertificate, PhaseBFinalityValidator, PhaseBSigScheme,
};
use ed25519_dalek::SigningKey;

const CHAIN_ID: u64 = 122_766;

fn committee() -> (Vec<SigningKey>, Vec<PhaseBFinalityValidator>) {
    let keys: Vec<SigningKey> = (1u8..=3).map(|b| SigningKey::from_bytes(&[b; 32])).collect();
    let validators = keys
        .iter()
        .enumerate()
        .map(|(i, key)| PhaseBFinalityValidator {
            ace_id: [0xA0 + i as u8; 32],
            attestor: [0; 20],
            stake: 100,
            scheme: PhaseBSigScheme::Ed25519,
            ed25519_pubkey: ed25519_pubkey_of(key),
        })
        .collect();
    (keys, validators)
}

fn cert(validators: Vec<PhaseBFinalityValidator>, destination: &str, deposits_root: [u8; 32]) -> PhaseBFinalityCertificate {
    PhaseBFinalityCertificate {
        ace_chain_id: CHAIN_ID,
        destination_domain: phase_b_destination_domain(destination),
        epoch: 1,
        height: 42,
        block_hash: [0x44; 32],
        state_root: [0x55; 32],
        withdrawals_root: [0x66; 32],
        scheme: PhaseBSigScheme::Ed25519,
        validators,
        attestations: Vec::new(),
        deposits_root,
        ace_genesis_hash: [0u8; 32],
        vault_id: [0u8; 32],
        ace_timestamp_ms: 0,
    }
}

fn sign_all(cert: &mut PhaseBFinalityCertificate, keys: &[SigningKey], signers: &[usize]) {
    let header = phase_b_certificate_header_digest(cert);
    cert.attestations = signers
        .iter()
        .map(|&i| {
            let voter = [0xA0 + i as u8; 32];
            PhaseBFinalityAttestation {
                voter,
                signature: sign_ed25519_attestation(&keys[i], &header, &voter).to_vec(),
            }
        })
        .collect();
}

#[test]
fn a_solana_certificate_verifies_with_a_quorum_of_ed25519_attestations() {
    let (keys, validators) = committee();
    let domain = phase_b_destination_domain("solana");
    let mut c = cert(validators, "solana", [0x77; 32]);
    sign_all(&mut c, &keys, &[0, 1, 2]);
    assert!(verify_phase_b_finality_certificate_signatures(&c, CHAIN_ID, &domain, 1));
    assert!(verify_phase_b_finality_certificate(&c, CHAIN_ID, &domain, 1));

    // One signature short of more than two thirds of the stake is not a quorum.
    sign_all(&mut c, &keys, &[0, 1]);
    assert!(verify_phase_b_finality_certificate_signatures(&c, CHAIN_ID, &domain, 1));
    assert!(!verify_phase_b_finality_certificate(&c, CHAIN_ID, &domain, 1));
}

#[test]
fn the_signed_statement_is_the_solana_vault_statement_and_binds_the_deposits_root() {
    let (_, validators) = committee();
    let c = cert(validators.clone(), "solana", [0x77; 32]);
    let header = phase_b_certificate_header_digest(&c);
    // Not the legacy V2 statement an unknown destination would get.
    assert_ne!(
        header,
        phase_b_header_digest(CHAIN_ID, &c.destination_domain, 1, 42, &c.block_hash, &c.state_root, &c.withdrawals_root, &ace_defi::PhaseBVaultBinding::default())
    );
    // Moving only the deposits root moves the digest, so a vault commit cannot be replayed across trees.
    assert_ne!(header, phase_b_certificate_header_digest(&cert(validators, "solana", [0x78; 32])));
}

#[test]
fn attestations_do_not_transfer_between_destinations() {
    let (keys, validators) = committee();
    let mut solana = cert(validators.clone(), "solana", [0x77; 32]);
    sign_all(&mut solana, &keys, &[0, 1, 2]);
    // The same signatures presented for another destination domain do not verify.
    let mut moved = cert(validators, "tron", [0x77; 32]);
    moved.attestations = solana.attestations.clone();
    assert!(!verify_phase_b_finality_certificate(&moved, CHAIN_ID, &phase_b_destination_domain("tron"), 1));
}
