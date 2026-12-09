//! Phase B finality certificate verification helpers.

use ace_runtime::types::finality::{
    PhaseBFinalityAttestation, PhaseBFinalityCertificate, PhaseBFinalityValidator, PhaseBSigScheme,
};
use k256::ecdsa::{RecoveryId, Signature, VerifyingKey};
use tiny_keccak::{Hasher, Keccak};

use crate::phase_b_ed25519::verify_ed25519_attestation;
use crate::phase_b_egress::{
    phase_b_attestation_digest, phase_b_header_digest_for_destination_with, DynamicDestinations,
    PhaseBVaultBinding,
};

/// Recompute the attestation digest one voter signs for this certificate header.
pub fn phase_b_finality_attestation_digest(
    cert: &PhaseBFinalityCertificate,
    voter: &[u8; 32],
) -> [u8; 32] {
    phase_b_finality_attestation_digest_with(&DynamicDestinations::none(), cert, voter)
}

/// [`phase_b_finality_attestation_digest`] that also knows the chains registered in the chain registry.
pub fn phase_b_finality_attestation_digest_with(
    dynamic: &DynamicDestinations,
    cert: &PhaseBFinalityCertificate,
    voter: &[u8; 32],
) -> [u8; 32] {
    phase_b_attestation_digest(&phase_b_certificate_header_digest_with(dynamic, cert), voter)
}

pub fn phase_b_certificate_header_digest(cert: &PhaseBFinalityCertificate) -> [u8; 32] {
    phase_b_certificate_header_digest_with(&DynamicDestinations::none(), cert)
}

/// [`phase_b_certificate_header_digest`] that also knows the chains registered in the chain registry. With no
/// registered chains it returns exactly what the plain function does.
pub fn phase_b_certificate_header_digest_with(
    dynamic: &DynamicDestinations,
    cert: &PhaseBFinalityCertificate,
) -> [u8; 32] {
    phase_b_header_digest_for_destination_with(
        dynamic,
        cert.ace_chain_id,
        &cert.destination_domain,
        cert.epoch,
        cert.height,
        &cert.block_hash,
        &cert.state_root,
        &cert.withdrawals_root,
        &cert.deposits_root,
        &phase_b_certificate_binding(cert),
    )
}

/// The vault binding a certificate carries.
pub fn phase_b_certificate_binding(cert: &PhaseBFinalityCertificate) -> PhaseBVaultBinding {
    PhaseBVaultBinding {
        ace_genesis_hash: cert.ace_genesis_hash,
        vault_id: cert.vault_id,
        ace_timestamp_ms: cert.ace_timestamp_ms,
    }
}

fn keccak(chunks: &[&[u8]]) -> [u8; 32] {
    let mut hasher = Keccak::v256();
    for chunk in chunks {
        hasher.update(chunk);
    }
    let mut out = [0u8; 32];
    hasher.finalize(&mut out);
    out
}

/// `ECDSA.toEthSignedMessageHash(digest)` as the destination contract applies.
pub fn eth_signed_message_hash(digest: &[u8; 32]) -> [u8; 32] {
    keccak(&[b"\x19Ethereum Signed Message:\n32", digest])
}

fn evm_address_from_verifying_key(verifying_key: &VerifyingKey) -> [u8; 20] {
    let encoded = verifying_key.to_encoded_point(false);
    let hash = keccak(&[&encoded.as_bytes()[1..]]);
    let mut address = [0u8; 20];
    address.copy_from_slice(&hash[12..]);
    address
}

/// Recover the attesting address from a 65-byte `r || s || v` signature.
pub fn recover_attestor(digest: &[u8; 32], signature: &[u8]) -> Result<[u8; 20], String> {
    let signature: [u8; 65] = signature
        .try_into()
        .map_err(|_| "Phase B signature must be 65 bytes".to_string())?;
    let parsed = Signature::from_slice(&signature[..64])
        .map_err(|e| format!("invalid Phase B signature: {e}"))?;
    let recovery = signature[64]
        .checked_sub(27)
        .and_then(RecoveryId::from_byte)
        .ok_or_else(|| "Phase B signature has an invalid v byte".to_string())?;
    let verifying_key =
        VerifyingKey::recover_from_prehash(&eth_signed_message_hash(digest), &parsed, recovery)
            .map_err(|e| format!("Phase B signature does not recover: {e}"))?;
    Ok(evm_address_from_verifying_key(&verifying_key))
}

fn verify_attestation_for_validator(
    scheme: PhaseBSigScheme,
    header: &[u8; 32],
    attestation: &PhaseBFinalityAttestation,
    validator: &PhaseBFinalityValidator,
) -> bool {
    let digest = phase_b_attestation_digest(header, &attestation.voter);
    match scheme {
        PhaseBSigScheme::Secp256k1 => {
            let signer = match recover_attestor(&digest, &attestation.signature) {
                Ok(address) => address,
                Err(_) => return false,
            };
            signer == validator.attestor
        }
        PhaseBSigScheme::Ed25519 => {
            let signature: [u8; 64] = match attestation.signature.as_slice().try_into() {
                Ok(bytes) => bytes,
                Err(_) => return false,
            };
            verify_ed25519_attestation(
                &validator.ed25519_pubkey,
                header,
                &attestation.voter,
                &signature,
            )
            .is_ok()
        }
    }
}

/// Verify certificate metadata and every attestation signature, without
/// requiring a ⅔ quorum. Used while aggregating individual attestations.
pub fn verify_phase_b_finality_certificate_signatures(
    cert: &PhaseBFinalityCertificate,
    expected_chain_id: u64,
    expected_destination_domain: &[u8; 32],
    expected_epoch: u64,
) -> bool {
    verify_phase_b_finality_certificate_signatures_with(
        &DynamicDestinations::none(),
        cert,
        expected_chain_id,
        expected_destination_domain,
        expected_epoch,
    )
}

pub fn verify_phase_b_finality_certificate_signatures_with(
    dynamic: &DynamicDestinations,
    cert: &PhaseBFinalityCertificate,
    expected_chain_id: u64,
    expected_destination_domain: &[u8; 32],
    expected_epoch: u64,
) -> bool {
    if cert.ace_chain_id != expected_chain_id
        || cert.destination_domain != *expected_destination_domain
        || cert.epoch != expected_epoch
        || cert.block_hash == [0; 32]
        || cert.state_root == [0; 32]
        || cert.withdrawals_root == [0; 32]
        || cert.validators.is_empty()
    {
        return false;
    }
    let header = phase_b_certificate_header_digest_with(dynamic, cert);
    let total_stake: u128 = cert
        .validators
        .iter()
        .map(|validator| u128::from(validator.stake))
        .sum();
    if total_stake == 0 {
        return false;
    }
    for validator in &cert.validators {
        if validator.scheme != cert.scheme {
            return false;
        }
        match cert.scheme {
            PhaseBSigScheme::Secp256k1 if validator.attestor == [0; 20] => return false,
            PhaseBSigScheme::Ed25519 if validator.ed25519_pubkey == [0; 32] => return false,
            _ => {}
        }
    }
    let mut seen = std::collections::BTreeSet::new();
    for attestation in &cert.attestations {
        if !seen.insert(attestation.voter) {
            return false;
        }
        let Some(validator) = cert
            .validators
            .iter()
            .find(|validator| validator.ace_id == attestation.voter)
        else {
            return false;
        };
        if !verify_attestation_for_validator(cert.scheme, &header, attestation, validator) {
            return false;
        }
    }
    true
}

/// Verify a single Phase B attestation against a committee member.
pub fn verify_phase_b_attestation(
    scheme: PhaseBSigScheme,
    cert: &PhaseBFinalityCertificate,
    attestation: &PhaseBFinalityAttestation,
    validator: &PhaseBFinalityValidator,
) -> bool {
    verify_phase_b_attestation_with(&DynamicDestinations::none(), scheme, cert, attestation, validator)
}

pub fn verify_phase_b_attestation_with(
    dynamic: &DynamicDestinations,
    scheme: PhaseBSigScheme,
    cert: &PhaseBFinalityCertificate,
    attestation: &PhaseBFinalityAttestation,
    validator: &PhaseBFinalityValidator,
) -> bool {
    let header = phase_b_certificate_header_digest_with(dynamic, cert);
    verify_attestation_for_validator(scheme, &header, attestation, validator)
}

/// True when `cert.validators` exactly matches the local expected committee
/// (same ace_id / stake / keys / scheme), independent of attestation quorum.
pub fn phase_b_committee_matches(
    cert: &PhaseBFinalityCertificate,
    expected: &[PhaseBFinalityValidator],
) -> bool {
    if cert.validators.len() != expected.len() {
        return false;
    }
    cert.validators.iter().zip(expected.iter()).all(|(a, b)| {
        a.ace_id == b.ace_id
            && a.stake == b.stake
            && a.scheme == b.scheme
            && a.attestor == b.attestor
            && a.ed25519_pubkey == b.ed25519_pubkey
    })
}

/// Verify a persisted or gossiped Phase B finality certificate.
pub fn verify_phase_b_finality_certificate(
    cert: &PhaseBFinalityCertificate,
    expected_chain_id: u64,
    expected_destination_domain: &[u8; 32],
    expected_epoch: u64,
) -> bool {
    verify_phase_b_finality_certificate_with(
        &DynamicDestinations::none(),
        cert,
        expected_chain_id,
        expected_destination_domain,
        expected_epoch,
    )
}

pub fn verify_phase_b_finality_certificate_with(
    dynamic: &DynamicDestinations,
    cert: &PhaseBFinalityCertificate,
    expected_chain_id: u64,
    expected_destination_domain: &[u8; 32],
    expected_epoch: u64,
) -> bool {
    if !verify_phase_b_finality_certificate_signatures_with(
        dynamic,
        cert,
        expected_chain_id,
        expected_destination_domain,
        expected_epoch,
    ) {
        return false;
    }
    let total_stake: u128 = cert
        .validators
        .iter()
        .map(|validator| u128::from(validator.stake))
        .sum();
    let mut signed_stake = 0u128;
    for attestation in &cert.attestations {
        let Some(validator) = cert
            .validators
            .iter()
            .find(|validator| validator.ace_id == attestation.voter)
        else {
            return false;
        };
        signed_stake += u128::from(validator.stake);
    }
    signed_stake * 3 > total_stake * 2
}

/// Parse `aceId:attestor:stake` (secp) or `aceId:ed25519Pubkey:stake` committee entries.
pub fn parse_phase_b_committee_member(
    entry: &str,
    scheme: PhaseBSigScheme,
) -> Result<PhaseBFinalityValidator, String> {
    let parts: Vec<&str> = entry.split(':').map(str::trim).collect();
    if parts.len() != 3 {
        return Err(format!(
            "Phase B validator must be aceId:attestor:stake, got {entry:?}"
        ));
    }
    let ace_id = parse_bytes32(parts[0])?;
    let stake = parts[2]
        .parse::<u64>()
        .map_err(|e| format!("invalid Phase B stake: {e}"))?;
    if ace_id == [0; 32] || stake == 0 {
        return Err("Phase B validator needs non-zero ace id and stake".into());
    }
    match scheme {
        PhaseBSigScheme::Secp256k1 => {
            let attestor = parse_evm_address(parts[1])?;
            if attestor == [0; 20] {
                return Err("Phase B secp validator needs a non-zero attestor".into());
            }
            Ok(PhaseBFinalityValidator {
                ace_id,
                attestor,
                stake,
                scheme,
                ed25519_pubkey: [0; 32],
            })
        }
        PhaseBSigScheme::Ed25519 => {
            let ed25519_pubkey = parse_bytes32(parts[1])?;
            if ed25519_pubkey == [0; 32] {
                return Err("Phase B Ed25519 validator needs a non-zero pubkey".into());
            }
            Ok(PhaseBFinalityValidator {
                ace_id,
                attestor: [0; 20],
                stake,
                scheme,
                ed25519_pubkey,
            })
        }
    }
}

pub fn parse_bytes32(value: &str) -> Result<[u8; 32], String> {
    let bytes = hex::decode(value.strip_prefix("0x").unwrap_or(value))
        .map_err(|e| format!("invalid 32-byte hex: {e}"))?;
    bytes
        .try_into()
        .map_err(|bytes: Vec<u8>| format!("expected 32 bytes, got {}", bytes.len()))
}

pub fn parse_evm_address(value: &str) -> Result<[u8; 20], String> {
    let bytes = hex::decode(value.strip_prefix("0x").unwrap_or(value))
        .map_err(|e| format!("invalid EVM address hex: {e}"))?;
    bytes
        .try_into()
        .map_err(|bytes: Vec<u8>| format!("expected 20 bytes, got {}", bytes.len()))
}

pub fn parse_phase_b_attestor_scheme(value: &str) -> Result<PhaseBSigScheme, String> {
    match value.trim().to_ascii_lowercase().as_str() {
        "" | "secp256k1" | "secp" | "ecrecover" => Ok(PhaseBSigScheme::Secp256k1),
        "ed25519" | "eddsa" => Ok(PhaseBSigScheme::Ed25519),
        other => Err(format!(
            "unknown Phase B attestor scheme {other:?}, expected secp256k1 or ed25519"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::phase_b_ed25519::{ed25519_pubkey_of, sign_ed25519_attestation};
    use crate::phase_b_egress::phase_b_destination_domain;
    use ace_runtime::types::finality::PhaseBFinalityCertificate;
    use ed25519_dalek::SigningKey as Ed25519SigningKey;
    use k256::ecdsa::{signature::hazmat::PrehashSigner, SigningKey};

    fn signing_key(byte: u8) -> SigningKey {
        SigningKey::from_bytes((&[byte; 32]).into()).unwrap()
    }

    fn ed25519_key(byte: u8) -> Ed25519SigningKey {
        Ed25519SigningKey::from_bytes(&[byte; 32])
    }

    fn attestor_address(key: &SigningKey) -> [u8; 20] {
        let encoded = key.verifying_key().to_encoded_point(false);
        let hash = keccak(&[&encoded.as_bytes()[1..]]);
        let mut address = [0u8; 20];
        address.copy_from_slice(&hash[12..]);
        address
    }

    fn sign_voter(
        key: &SigningKey,
        voter: [u8; 32],
        cert: &PhaseBFinalityCertificate,
    ) -> PhaseBFinalityAttestation {
        let digest = eth_signed_message_hash(&phase_b_finality_attestation_digest(cert, &voter));
        let (signature, recovery_id) = key.sign_prehash_recoverable(&digest).unwrap();
        let mut out = [0u8; 65];
        out[..64].copy_from_slice(&signature.to_bytes());
        out[64] = recovery_id.to_byte() + 27;
        PhaseBFinalityAttestation {
            voter,
            signature: out.to_vec(),
        }
    }

    fn sign_ed25519_voter(
        key: &Ed25519SigningKey,
        voter: [u8; 32],
        cert: &PhaseBFinalityCertificate,
    ) -> PhaseBFinalityAttestation {
        let header = phase_b_certificate_header_digest(cert);
        let signature = sign_ed25519_attestation(key, &header, &voter);
        PhaseBFinalityAttestation {
            voter,
            signature: signature.to_vec(),
        }
    }

    fn sample_cert(
        scheme: PhaseBSigScheme,
        validators: Vec<PhaseBFinalityValidator>,
    ) -> PhaseBFinalityCertificate {
        PhaseBFinalityCertificate {
            ace_chain_id: 7,
            destination_domain: phase_b_destination_domain("ethereum"),
            epoch: 3,
            height: 42,
            block_hash: [0x44; 32],
            state_root: [0x55; 32],
            withdrawals_root: [0x66; 32],
            scheme,
            validators,
            attestations: Vec::new(),
            deposits_root: [0; 32],
            ace_genesis_hash: [0u8; 32],
            vault_id: [0u8; 32],
            ace_timestamp_ms: 0,
        }
    }

    #[test]
    fn certificate_verification_is_stake_weighted() {
        let key_a = signing_key(1);
        let key_b = signing_key(2);
        let validators = vec![
            PhaseBFinalityValidator {
                ace_id: [1; 32],
                attestor: attestor_address(&key_a),
                stake: 10,
                scheme: PhaseBSigScheme::Secp256k1,
                ed25519_pubkey: [0; 32],
            },
            PhaseBFinalityValidator {
                ace_id: [2; 32],
                attestor: attestor_address(&key_b),
                stake: 20,
                scheme: PhaseBSigScheme::Secp256k1,
                ed25519_pubkey: [0; 32],
            },
        ];
        let cert = sample_cert(PhaseBSigScheme::Secp256k1, validators);
        let domain = cert.destination_domain;
        let mut partial = cert.clone();
        partial.attestations = vec![sign_voter(&key_a, [1; 32], &cert)];
        assert!(!verify_phase_b_finality_certificate(
            &partial, 7, &domain, 3
        ));

        partial
            .attestations
            .push(sign_voter(&key_b, [2; 32], &cert));
        assert!(verify_phase_b_finality_certificate(&partial, 7, &domain, 3));
    }

    #[test]
    fn ed25519_certificate_verification_is_stake_weighted() {
        let key_a = ed25519_key(1);
        let key_b = ed25519_key(2);
        let validators = vec![
            PhaseBFinalityValidator {
                ace_id: [1; 32],
                attestor: [0; 20],
                stake: 10,
                scheme: PhaseBSigScheme::Ed25519,
                ed25519_pubkey: ed25519_pubkey_of(&key_a),
            },
            PhaseBFinalityValidator {
                ace_id: [2; 32],
                attestor: [0; 20],
                stake: 20,
                scheme: PhaseBSigScheme::Ed25519,
                ed25519_pubkey: ed25519_pubkey_of(&key_b),
            },
        ];
        let cert = sample_cert(PhaseBSigScheme::Ed25519, validators);
        let domain = cert.destination_domain;
        let mut partial = cert.clone();
        partial.attestations = vec![sign_ed25519_voter(&key_a, [1; 32], &cert)];
        assert!(!verify_phase_b_finality_certificate(
            &partial, 7, &domain, 3
        ));

        partial
            .attestations
            .push(sign_ed25519_voter(&key_b, [2; 32], &cert));
        assert!(verify_phase_b_finality_certificate(&partial, 7, &domain, 3));
    }

    #[test]
    fn attestation_cannot_be_replayed_under_another_voter() {
        let key = signing_key(9);
        let attestor = attestor_address(&key);
        let cert = sample_cert(
            PhaseBSigScheme::Secp256k1,
            vec![PhaseBFinalityValidator {
                ace_id: [9; 32],
                attestor,
                stake: 10,
                scheme: PhaseBSigScheme::Secp256k1,
                ed25519_pubkey: [0; 32],
            }],
        );
        let honest = sign_voter(&key, [9; 32], &cert);
        let mut stolen = cert.clone();
        stolen.attestations = vec![PhaseBFinalityAttestation {
            voter: [8; 32],
            signature: honest.signature.clone(),
        }];
        stolen.validators = vec![PhaseBFinalityValidator {
            ace_id: [8; 32],
            attestor,
            stake: 10,
            scheme: PhaseBSigScheme::Secp256k1,
            ed25519_pubkey: [0; 32],
        }];
        assert!(!verify_phase_b_finality_certificate(
            &stolen,
            7,
            &cert.destination_domain,
            3
        ));
    }

    #[test]
    fn ed25519_attestation_cannot_be_replayed_under_another_voter() {
        let key = ed25519_key(9);
        let pubkey = ed25519_pubkey_of(&key);
        let cert = sample_cert(
            PhaseBSigScheme::Ed25519,
            vec![PhaseBFinalityValidator {
                ace_id: [9; 32],
                attestor: [0; 20],
                stake: 10,
                scheme: PhaseBSigScheme::Ed25519,
                ed25519_pubkey: pubkey,
            }],
        );
        let honest = sign_ed25519_voter(&key, [9; 32], &cert);
        let mut stolen = cert.clone();
        stolen.attestations = vec![PhaseBFinalityAttestation {
            voter: [8; 32],
            signature: honest.signature.clone(),
        }];
        stolen.validators = vec![PhaseBFinalityValidator {
            ace_id: [8; 32],
            attestor: [0; 20],
            stake: 10,
            scheme: PhaseBSigScheme::Ed25519,
            ed25519_pubkey: pubkey,
        }];
        assert!(!verify_phase_b_finality_certificate(
            &stolen,
            7,
            &cert.destination_domain,
            3
        ));
    }

    #[test]
    fn committee_parsing_respects_scheme() {
        let secp = parse_phase_b_committee_member(
            &format!("0x{}:0x{}:10", hex::encode([1; 32]), hex::encode([2; 20])),
            PhaseBSigScheme::Secp256k1,
        )
        .expect("secp entry parses");
        assert_eq!(secp.scheme, PhaseBSigScheme::Secp256k1);
        assert_eq!(secp.ed25519_pubkey, [0; 32]);

        let ed = parse_phase_b_committee_member(
            &format!("0x{}:{}:10", hex::encode([3; 32]), hex::encode([4; 32])),
            PhaseBSigScheme::Ed25519,
        )
        .expect("ed25519 entry parses");
        assert_eq!(ed.scheme, PhaseBSigScheme::Ed25519);
        assert_eq!(ed.attestor, [0; 20]);
        assert_eq!(ed.ed25519_pubkey, [4; 32]);
    }
}
