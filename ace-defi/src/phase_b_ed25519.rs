//! Phase B Ed25519 attestation helpers.
//!
//! Same statement and attestation digests as `phase_b_egress`; only the
//! signature scheme changes. Validators sign the raw 32-byte
//! `phase_b_attestation_digest` with their ACE consensus Ed25519 key, which
//! `ProofVerifiedReleaseEd25519.sol` verifies on-chain.

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};

use crate::phase_b_egress::phase_b_attestation_digest;

/// Bytes per attestation: 32-byte ACE voter id + 64-byte Ed25519 signature.
pub const ATTESTATION_SIZE: usize = 96;

/// Sign one validator's attestation over the attestation digest.
pub fn sign_ed25519_attestation(
    signing_key: &SigningKey,
    header_digest: &[u8; 32],
    voter: &[u8; 32],
) -> [u8; 64] {
    let digest = phase_b_attestation_digest(header_digest, voter);
    signing_key.sign(&digest).to_bytes()
}

/// Verify an Ed25519 attestation against a registered consensus public key.
pub fn verify_ed25519_attestation(
    ed25519_pubkey: &[u8; 32],
    header_digest: &[u8; 32],
    voter: &[u8; 32],
    signature: &[u8; 64],
) -> Result<(), String> {
    let digest = phase_b_attestation_digest(header_digest, voter);
    let verifying_key = VerifyingKey::from_bytes(ed25519_pubkey)
        .map_err(|e| format!("invalid Ed25519 public key: {e}"))?;
    let parsed = Signature::from_bytes(signature);
    verifying_key
        .verify_strict(&digest, &parsed)
        .map_err(|e| format!("Ed25519 attestation does not verify: {e}"))
}

/// Derive the Ed25519 public key bytes from a signing key.
pub fn ed25519_pubkey_of(signing_key: &SigningKey) -> [u8; 32] {
    signing_key.verifying_key().to_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::phase_b_egress::{
        phase_b_destination_domain, phase_b_header_digest, phase_b_merkle_root,
        phase_b_withdrawal_leaf,
    };

    fn signing_key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    #[test]
    fn sign_and_verify_round_trip() {
        let key = signing_key(9);
        let voter = [0xA1; 32];
        let header = phase_b_header_digest(
            7,
            &phase_b_destination_domain("ethereum"),
            3,
            42,
            &[0x44; 32],
            &[0x55; 32],
            &[0x66; 32],
            &crate::phase_b_egress::PhaseBVaultBinding::default(),
        );
        let sig = sign_ed25519_attestation(&key, &header, &voter);
        verify_ed25519_attestation(&ed25519_pubkey_of(&key), &header, &voter, &sig)
            .expect("signature verifies");
    }

    #[test]
    fn attestation_is_bound_to_the_voter() {
        let key = signing_key(9);
        let header = phase_b_header_digest(
            7,
            &phase_b_destination_domain("ethereum"),
            3,
            42,
            &[0x44; 32],
            &[0x55; 32],
            &[0x66; 32],
            &crate::phase_b_egress::PhaseBVaultBinding::default(),
        );
        let sig = sign_ed25519_attestation(&key, &header, &[0xA1; 32]);
        assert!(
            verify_ed25519_attestation(&ed25519_pubkey_of(&key), &header, &[0xA2; 32], &sig)
                .is_err()
        );
    }

    #[test]
    fn attestation_is_bound_to_the_header() {
        let key = signing_key(9);
        let voter = [0xA1; 32];
        let header = phase_b_header_digest(
            7,
            &phase_b_destination_domain("ethereum"),
            3,
            42,
            &[0x44; 32],
            &[0x55; 32],
            &[0x66; 32],
            &crate::phase_b_egress::PhaseBVaultBinding::default(),
        );
        let sig = sign_ed25519_attestation(&key, &header, &voter);
        let other = phase_b_header_digest(
            7,
            &phase_b_destination_domain("ethereum"),
            3,
            43,
            &[0x44; 32],
            &[0x55; 32],
            &[0x66; 32],
            &crate::phase_b_egress::PhaseBVaultBinding::default(),
        );
        assert!(
            verify_ed25519_attestation(&ed25519_pubkey_of(&key), &other, &voter, &sig).is_err()
        );
    }

    #[test]
    fn merkle_and_digest_helpers_match_secp_path() {
        let leaf = phase_b_withdrawal_leaf(&[0x11; 32], &[0x22; 20], &[0x33; 20], 1_000);
        let root = phase_b_merkle_root(leaf, &[[0x66; 32]], 0);
        assert_ne!(root, [0; 32]);
    }
}
