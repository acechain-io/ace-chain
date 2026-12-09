//! Phase B proof-verified egress builder for `ProofVerifiedReleaseEd25519`.
//!
//! Encoding mirrors `phase_b.rs` except attestations are 96-byte
//! `voterId || ed25519Signature` entries and committee members carry a 32-byte
//! consensus Ed25519 public key instead of a secp256k1 attestor address.

use crate::error::{RelayerError, Result};
use crate::phase_b::{parse_bytes32, PhaseBRelease};
use ace_defi::phase_b_ed25519::{sign_ed25519_attestation, verify_ed25519_attestation};
use ace_defi::phase_b_egress::phase_b_header_digest;
use ace_runtime::types::finality::{PhaseBFinalityCertificate, PhaseBSigScheme};
use ed25519_dalek::SigningKey;

/// Solidity `release(...)` signature; identical layout to the secp contract.
const RELEASE_SIGNATURE: &[u8] =
    b"release((bytes32,address,address,uint256),(uint64,uint64,bytes32,bytes32,bytes32,uint64),bytes,bytes32[],uint256)";

/// Bytes per attestation: 32-byte ACE voter id + 64-byte Ed25519 signature.
pub const ATTESTATION_SIZE: usize = 96;

/// One member of the Ed25519 attesting committee.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PhaseBEd25519Validator {
    pub ace_id: [u8; 32],
    pub ed25519_pubkey: [u8; 32],
    pub stake: u128,
}

/// The Ed25519 attesting committee for one destination chain and epoch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PhaseBEd25519Committee {
    pub epoch: u64,
    pub validators: Vec<PhaseBEd25519Validator>,
    pub quorum_threshold_bps: u32,
}

impl PhaseBEd25519Committee {
    pub fn new(
        epoch: u64,
        validators: Vec<PhaseBEd25519Validator>,
        quorum_threshold_bps: u32,
    ) -> Result<Self> {
        if validators.is_empty() {
            return Err(RelayerError::ConfigError(
                "Phase B Ed25519 committee must have at least one validator".into(),
            ));
        }
        if quorum_threshold_bps == 0 || quorum_threshold_bps > 10_000 {
            return Err(RelayerError::ConfigError(
                "Phase B Ed25519 quorum threshold must be within (0, 10000] bps".into(),
            ));
        }
        for validator in &validators {
            if validator.ace_id == [0; 32]
                || validator.ed25519_pubkey == [0; 32]
                || validator.stake == 0
            {
                return Err(RelayerError::ConfigError(
                    "Phase B Ed25519 validator needs non-zero ACE id, pubkey and stake".into(),
                ));
            }
        }
        let mut ids: Vec<[u8; 32]> = validators.iter().map(|v| v.ace_id).collect();
        ids.sort_unstable();
        ids.dedup();
        if ids.len() != validators.len() {
            return Err(RelayerError::ConfigError(
                "Phase B Ed25519 committee has a duplicate ACE validator id".into(),
            ));
        }
        Ok(Self {
            epoch,
            validators,
            quorum_threshold_bps,
        })
    }

    /// `aceId:ed25519Pubkey:stake` per validator, comma separated.
    pub fn from_env(chain_name: &str) -> Result<Self> {
        let suffix = crate::registry::env_key(&chain_name);
        let raw = std::env::var(format!("ACE_DEFI_PHASE_B_ED25519_VALIDATORS_{suffix}"))
            .or_else(|_| std::env::var("ACE_DEFI_PHASE_B_ED25519_VALIDATORS"))
            .map_err(|_| {
                RelayerError::ConfigError(format!(
                    "missing ACE_DEFI_PHASE_B_ED25519_VALIDATORS_{suffix} or ACE_DEFI_PHASE_B_ED25519_VALIDATORS"
                ))
            })?;
        let validators = raw
            .split(',')
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(parse_validator)
            .collect::<Result<Vec<_>>>()?;
        let quorum_threshold_bps = env_u64(
            &format!("ACE_DEFI_PHASE_B_QUORUM_BPS_{suffix}"),
            "ACE_DEFI_PHASE_B_QUORUM_BPS",
        )?
        .unwrap_or(6_667) as u32;
        let epoch = env_u64(
            &format!("ACE_DEFI_PHASE_B_EPOCH_{suffix}"),
            "ACE_DEFI_PHASE_B_EPOCH",
        )?
        .unwrap_or(0);
        Self::new(epoch, validators, quorum_threshold_bps)
    }

    pub fn total_stake(&self) -> u128 {
        self.validators.iter().map(|v| v.stake).sum()
    }

    pub fn meets_quorum(&self, signed_stake: u128) -> bool {
        signed_stake * 10_000 > self.total_stake() * u128::from(self.quorum_threshold_bps)
    }

    fn get(&self, ace_id: &[u8; 32]) -> Option<&PhaseBEd25519Validator> {
        self.validators.iter().find(|v| &v.ace_id == ace_id)
    }
}

fn env_u64(specific: &str, fallback: &str) -> Result<Option<u64>> {
    std::env::var(specific)
        .or_else(|_| std::env::var(fallback))
        .ok()
        .map(|value| {
            value
                .trim()
                .parse::<u64>()
                .map_err(|e| RelayerError::ConfigError(format!("invalid {specific}: {e}")))
        })
        .transpose()
}

fn parse_validator(entry: &str) -> Result<PhaseBEd25519Validator> {
    let parts: Vec<&str> = entry.split(':').map(str::trim).collect();
    if parts.len() != 3 {
        return Err(RelayerError::ConfigError(format!(
            "Phase B Ed25519 validator must be aceId:ed25519Pubkey:stake, got {entry:?}"
        )));
    }
    Ok(PhaseBEd25519Validator {
        ace_id: parse_bytes32(parts[0])?,
        ed25519_pubkey: parse_bytes32(parts[1])?,
        stake: parts[2]
            .parse::<u128>()
            .map_err(|e| RelayerError::ConfigError(format!("invalid Phase B stake: {e}")))?,
    })
}

/// One Ed25519 attestation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PhaseBEd25519Attestation {
    pub voter: [u8; 32],
    pub signature: [u8; 64],
}

/// One locally held ACE consensus Ed25519 key.
#[derive(Debug, Clone)]
pub struct PhaseBEd25519AttestingKey {
    pub ace_id: [u8; 32],
    pub signing_key: SigningKey,
}

pub fn sign_attestation(
    signing_key: &SigningKey,
    voter: &[u8; 32],
    release: &PhaseBRelease,
) -> Result<PhaseBEd25519Attestation> {
    let signature = sign_ed25519_attestation(signing_key, &release.header_digest(), voter);
    Ok(PhaseBEd25519Attestation {
        voter: *voter,
        signature,
    })
}

pub fn sign_release_with_keys(
    keys: &[PhaseBEd25519AttestingKey],
    release: &PhaseBRelease,
) -> Result<Vec<PhaseBEd25519Attestation>> {
    let mut attestations = Vec::with_capacity(keys.len());
    for key in keys {
        attestations.push(sign_attestation(&key.signing_key, &key.ace_id, release)?);
    }
    attestations.sort_by_key(|attestation| attestation.voter);
    Ok(attestations)
}

/// Convert a gossip-aggregated ACE certificate into Ed25519 relayer attestations, verified against this
/// relayer's own genesis and vault id, so a certificate signed for another vault or genesis never reaches quorum.
pub fn attestations_from_certificate(
    cert: &PhaseBFinalityCertificate,
    committee: &PhaseBEd25519Committee,
    ace_genesis_hash: &[u8; 32],
    vault_id: &[u8; 32],
) -> Result<Vec<PhaseBEd25519Attestation>> {
    if cert.scheme != PhaseBSigScheme::Ed25519 {
        return Err(RelayerError::WithdrawalError(
            "Phase B certificate is not Ed25519-scheme".into(),
        ));
    }
    if cert.epoch != committee.epoch {
        return Err(RelayerError::WithdrawalError(format!(
            "Phase B certificate epoch {} does not match committee epoch {}",
            cert.epoch, committee.epoch
        )));
    }
    let header = phase_b_header_digest(
        cert.ace_chain_id,
        &cert.destination_domain,
        cert.epoch,
        cert.height,
        &cert.block_hash,
        &cert.state_root,
        &cert.withdrawals_root,
        &crate::phase_b::own_certificate_binding(cert, ace_genesis_hash, vault_id),
    );
    let mut attestations = Vec::with_capacity(cert.attestations.len());
    for attestation in &cert.attestations {
        let signature: [u8; 64] = attestation.signature.as_slice().try_into().map_err(|_| {
            RelayerError::WithdrawalError(
                "Phase B Ed25519 certificate attestation signature must be 64 bytes".into(),
            )
        })?;
        attestations.push(PhaseBEd25519Attestation {
            voter: attestation.voter,
            signature,
        });
    }
    attestations.sort_by_key(|attestation| attestation.voter);
    let mut signed_stake = 0u128;
    for attestation in &attestations {
        let validator = committee.get(&attestation.voter).ok_or_else(|| {
            RelayerError::WithdrawalError(format!(
                "Phase B Ed25519 certificate attestation from non-committee voter 0x{}",
                hex::encode(attestation.voter)
            ))
        })?;
        verify_ed25519_attestation(
            &validator.ed25519_pubkey,
            &header,
            &attestation.voter,
            &attestation.signature,
        )
        .map_err(RelayerError::WithdrawalError)?;
        signed_stake += validator.stake;
    }
    if !committee.meets_quorum(signed_stake) {
        return Err(RelayerError::WithdrawalError(
            "Phase B Ed25519 certificate does not meet the configured quorum".into(),
        ));
    }
    Ok(attestations)
}

/// Whether the relayer should target `ProofVerifiedReleaseEd25519`.
pub fn phase_b_sig_is_ed25519(chain_name: &str) -> Result<bool> {
    let suffix = crate::registry::env_key(&chain_name);
    let raw = std::env::var(format!("ACE_DEFI_PHASE_B_SIG_{suffix}"))
        .or_else(|_| std::env::var("ACE_DEFI_PHASE_B_SIG"));
    match raw {
        Err(_) => Ok(false),
        Ok(value) => match value.trim().to_ascii_lowercase().as_str() {
            "" | "secp256k1" | "secp" | "ecrecover" => Ok(false),
            "ed25519" | "eddsa" => Ok(true),
            other => Err(RelayerError::ConfigError(format!(
                "unknown ACE_DEFI_PHASE_B_SIG {other:?}, expected secp256k1 or ed25519"
            ))),
        },
    }
}

/// Build `release(...)` calldata for `ProofVerifiedReleaseEd25519`.
pub fn release_calldata(
    release: &PhaseBRelease,
    committee: &PhaseBEd25519Committee,
    attestations: &[PhaseBEd25519Attestation],
) -> Result<Vec<u8>> {
    release.validate()?;
    if release.epoch != committee.epoch {
        return Err(RelayerError::WithdrawalError(format!(
            "Phase B release is for epoch {}, committee is epoch {}",
            release.epoch, committee.epoch
        )));
    }

    let header = release.header_digest();
    let mut previous = [0u8; 32];
    let mut signed_stake = 0u128;
    for attestation in attestations {
        if attestation.voter <= previous {
            return Err(RelayerError::WithdrawalError(
                "Phase B Ed25519 attestations must be sorted by ACE voter id, without duplicates"
                    .into(),
            ));
        }
        previous = attestation.voter;

        let validator = committee.get(&attestation.voter).ok_or_else(|| {
            RelayerError::WithdrawalError(format!(
                "Phase B Ed25519 attestation from non-committee voter 0x{}",
                hex::encode(attestation.voter)
            ))
        })?;
        verify_ed25519_attestation(
            &validator.ed25519_pubkey,
            &header,
            &attestation.voter,
            &attestation.signature,
        )
        .map_err(RelayerError::WithdrawalError)?;
        signed_stake += validator.stake;
    }
    if !committee.meets_quorum(signed_stake) {
        return Err(RelayerError::WithdrawalError(format!(
            "Phase B Ed25519 quorum not met: {signed_stake} of {} stake attested, {} bps required",
            committee.total_stake(),
            committee.quorum_threshold_bps
        )));
    }

    let selector = keccak(&[RELEASE_SIGNATURE]);
    let head_words = 13usize;
    let attestation_bytes = attestations.len() * ATTESTATION_SIZE;
    let attestation_padded = attestation_bytes.div_ceil(32) * 32;
    let attestations_offset = (head_words * 32) as u64;
    let proof_offset = attestations_offset + 32 + attestation_padded as u64;

    let mut data = Vec::with_capacity(4 + head_words * 32 + 64 + attestation_padded);
    data.extend_from_slice(&selector[..4]);
    data.extend_from_slice(&release.withdrawal_id);
    data.extend_from_slice(&address_word(&release.token));
    data.extend_from_slice(&address_word(&release.recipient));
    data.extend_from_slice(&u256_word(release.amount));
    data.extend_from_slice(&u256_word(u128::from(release.epoch)));
    data.extend_from_slice(&u256_word(u128::from(release.ace_height)));
    data.extend_from_slice(&release.ace_block_hash);
    data.extend_from_slice(&release.ace_state_root);
    data.extend_from_slice(&release.withdrawals_root);
    data.extend_from_slice(&u256_word(u128::from(release.binding.ace_timestamp_ms)));
    data.extend_from_slice(&u256_word(u128::from(attestations_offset)));
    data.extend_from_slice(&u256_word(u128::from(proof_offset)));
    data.extend_from_slice(&u256_word(u128::from(release.proof_index)));

    data.extend_from_slice(&u256_word(attestation_bytes as u128));
    for attestation in attestations {
        data.extend_from_slice(&attestation.voter);
        data.extend_from_slice(&attestation.signature);
    }
    data.resize(4 + head_words * 32 + 32 + attestation_padded, 0);

    data.extend_from_slice(&u256_word(release.proof.len() as u128));
    for sibling in &release.proof {
        data.extend_from_slice(sibling);
    }
    Ok(data)
}

fn keccak(chunks: &[&[u8]]) -> [u8; 32] {
    use tiny_keccak::{Hasher, Keccak};
    let mut hasher = Keccak::v256();
    for chunk in chunks {
        hasher.update(chunk);
    }
    let mut out = [0u8; 32];
    hasher.finalize(&mut out);
    out
}

fn u256_word(value: u128) -> [u8; 32] {
    let mut word = [0u8; 32];
    word[16..].copy_from_slice(&value.to_be_bytes());
    word
}

fn address_word(address: &[u8; 20]) -> [u8; 32] {
    let mut word = [0u8; 32];
    word[12..].copy_from_slice(address);
    word
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::phase_b::PhaseBRelease;
    use ace_defi::ed25519_pubkey_of;
    use ace_defi::phase_b_egress::{phase_b_destination_domain, phase_b_merkle_root};

    fn attesting_key(byte: u8) -> PhaseBEd25519AttestingKey {
        PhaseBEd25519AttestingKey {
            ace_id: [byte; 32],
            signing_key: SigningKey::from_bytes(&[byte; 32]),
        }
    }

    fn validator(key: &PhaseBEd25519AttestingKey, stake: u128) -> PhaseBEd25519Validator {
        PhaseBEd25519Validator {
            ace_id: key.ace_id,
            ed25519_pubkey: ed25519_pubkey_of(&key.signing_key),
            stake,
        }
    }

    fn release(sibling: [u8; 32]) -> PhaseBRelease {
        let mut release = PhaseBRelease {
            ace_chain_id: 7,
            destination_domain: phase_b_destination_domain("ethereum"),
            epoch: 3,
            withdrawal_id: [0x11; 32],
            token: [0x22; 20],
            recipient: [0x33; 20],
            amount: 1_000,
            ace_height: 42,
            ace_block_hash: [0x44; 32],
            ace_state_root: [0x55; 32],
            withdrawals_root: [0; 32],
            deposits_root: [0; 32],
            binding: Default::default(),
            proof: vec![sibling],
            proof_index: 0,
        };
        release.withdrawals_root = phase_b_merkle_root(release.leaf(), &release.proof, 0);
        release
    }

    #[test]
    fn calldata_uses_96_byte_attestations() {
        let item = release([0x66; 32]);
        let keys = vec![attesting_key(9)];
        let committee =
            PhaseBEd25519Committee::new(3, vec![validator(&keys[0], 10)], 6_667).unwrap();
        let attestations = sign_release_with_keys(&keys, &item).unwrap();
        let calldata = release_calldata(&item, &committee, &attestations).unwrap();
        let word = |index: usize| &calldata[4 + index * 32..4 + (index + 1) * 32];
        assert_eq!(word(13), &u256_word(96));
        assert_eq!(calldata.len(), 4 + 13 * 32 + 32 + 96 + 64);
    }

    #[test]
    fn certificate_attestations_convert_to_relayer_form() {
        let honest = attesting_key(1);
        let other = attesting_key(2);
        let committee = PhaseBEd25519Committee::new(
            3,
            vec![validator(&honest, 10), validator(&other, 20)],
            6_667,
        )
        .unwrap();
        let item = release([0x66; 32]);
        let att_a = sign_attestation(&honest.signing_key, &honest.ace_id, &item).unwrap();
        let att_b = sign_attestation(&other.signing_key, &other.ace_id, &item).unwrap();
        let cert = PhaseBFinalityCertificate {
            ace_chain_id: item.ace_chain_id,
            destination_domain: item.destination_domain,
            epoch: item.epoch,
            height: item.ace_height,
            block_hash: item.ace_block_hash,
            state_root: item.ace_state_root,
            withdrawals_root: item.withdrawals_root,
            scheme: PhaseBSigScheme::Ed25519,
            validators: vec![
                ace_runtime::types::finality::PhaseBFinalityValidator {
                    ace_id: honest.ace_id,
                    attestor: [0; 20],
                    stake: 10,
                    scheme: PhaseBSigScheme::Ed25519,
                    ed25519_pubkey: ed25519_pubkey_of(&honest.signing_key),
                },
                ace_runtime::types::finality::PhaseBFinalityValidator {
                    ace_id: other.ace_id,
                    attestor: [0; 20],
                    stake: 20,
                    scheme: PhaseBSigScheme::Ed25519,
                    ed25519_pubkey: ed25519_pubkey_of(&other.signing_key),
                },
            ],
            attestations: vec![
                ace_runtime::types::finality::PhaseBFinalityAttestation {
                    voter: honest.ace_id,
                    signature: att_a.signature.to_vec(),
                },
                ace_runtime::types::finality::PhaseBFinalityAttestation {
                    voter: other.ace_id,
                    signature: att_b.signature.to_vec(),
                },
            ],
            deposits_root: [0; 32],
            ace_genesis_hash: [0u8; 32],
            vault_id: [0u8; 32],
            ace_timestamp_ms: 0,
        };
        let genesis = item.binding.ace_genesis_hash;
        let vault_id = item.binding.vault_id;
        let converted = attestations_from_certificate(&cert, &committee, &genesis, &vault_id).unwrap();
        assert_eq!(converted.len(), 2);
        assert_eq!(converted[0].voter, honest.ace_id);
        assert_eq!(converted[0].signature, att_a.signature);
        // Verified against this relayer's own genesis and vault id.
        assert!(attestations_from_certificate(&cert, &committee, &[0x5f; 32], &vault_id).is_err());
        let other_vault = crate::phase_b::evm_vault_id(1, &[0x98; 20]);
        assert!(attestations_from_certificate(&cert, &committee, &genesis, &other_vault).is_err());
    }

    #[test]
    fn an_attestation_cannot_be_replayed_under_another_voter() {
        let item = release([0x66; 32]);
        let honest = attesting_key(1);
        let other = attesting_key(2);
        let committee = PhaseBEd25519Committee::new(
            3,
            vec![validator(&honest, 10), validator(&other, 10)],
            4_000,
        )
        .unwrap();

        let attestation = sign_attestation(&honest.signing_key, &honest.ace_id, &item).unwrap();
        assert!(release_calldata(&item, &committee, &[attestation.clone()]).is_ok());

        let stolen = PhaseBEd25519Attestation {
            voter: other.ace_id,
            signature: attestation.signature,
        };
        assert!(release_calldata(&item, &committee, &[stolen]).is_err());
    }

    #[test]
    fn parity_vectors_match_the_solidity_suite() {
        assert_eq!(
            hex::encode(phase_b_destination_domain("ethereum")),
            "60074d23442a05884b08ddd847d8f96f20f5239a61be971730fdfb72ae28acb6"
        );
        let mut item = PhaseBRelease {
            ace_chain_id: 42,
            destination_domain: phase_b_destination_domain("ethereum"),
            epoch: 5,
            withdrawal_id: [0xAB; 32],
            token: [0x11; 20],
            recipient: [0x22; 20],
            amount: 1_500_000,
            ace_height: 987_654,
            ace_block_hash: [0xCD; 32],
            ace_state_root: [0xEF; 32],
            withdrawals_root: [0; 32],
            deposits_root: [0; 32],
            binding: Default::default(),
            proof: vec![[0x77; 32]],
            proof_index: 1,
        };
        assert_eq!(
            hex::encode(item.leaf()),
            "16520ad78eb97cf594036d03b215098fe9680bca68090329ce4062c623ffc79c"
        );
        item.withdrawals_root = phase_b_merkle_root(item.leaf(), &item.proof, item.proof_index);
        assert_eq!(
            hex::encode(item.withdrawals_root),
            "e036005ed3dc2f1f5c1fba6db8022dbab80f1775b780775df176f0bde1ea2509"
        );
        assert_eq!(
            hex::encode(item.header_digest()),
            "3e1b6644f3486468a3f4ad3d80a5c8cdbd470e7e388fdff3ff05c493e3e464e8"
        );
        assert_eq!(hex::encode(&keccak(&[RELEASE_SIGNATURE])[..4]), "eab8f0b6");
    }
}
