//! Phase B independent attestation configuration for ACE validators.
//!
//! Validators with a configured attesting key sign hard-final header statements
//! for one destination chain and gossip them for stake aggregation.

use std::fs;
use std::path::Path;

use ace_defi::phase_b_egress::phase_b_destination_domain;
use ace_defi::{
    eth_signed_message_hash, parse_phase_b_attestor_scheme, parse_phase_b_committee_member,
    phase_b_certificate_header_digest_with, phase_b_finality_attestation_digest_with,
    sign_ed25519_attestation, verify_phase_b_finality_certificate_with,
};
use ace_runtime::types::finality::{
    PhaseBFinalityAttestation, PhaseBFinalityCertificate, PhaseBFinalityValidator, PhaseBSigScheme,
};
use ed25519_dalek::SigningKey as Ed25519SigningKey;
use k256::ecdsa::SigningKey as SecpSigningKey;
use serde::{Deserialize, Serialize};

fn default_phase_b_attestor_scheme() -> String {
    "secp256k1".to_string()
}

/// Node configuration for one Phase B destination attester.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PhaseBAttestorConfig {
    /// Destination chain name, e.g. `ethereum`, or [`EVERY_REGISTERED_CHAIN`].
    pub destination: String,
    /// Committee epoch bound into every signed statement.
    pub epoch: u64,
    /// Signature scheme: `secp256k1` (default) or `ed25519`.
    #[serde(default = "default_phase_b_attestor_scheme")]
    pub scheme: String,
    /// Path to a 32-byte secp256k1 private key (hex, optional `0x` prefix).
    #[serde(default)]
    pub secp_key_path: Option<String>,
    /// Path to a 32-byte Ed25519 seed (hex, optional `0x` prefix).
    #[serde(default)]
    pub ed25519_key_path: Option<String>,
    /// Committee members as `aceId:attestor:stake` (secp) or
    /// `aceId:ed25519Pubkey:stake` (Ed25519) strings.
    pub validators: Vec<String>,
}

/// Chains registered in the chain registry, as of the last block this process committed. Node-local, never consensus
/// state: it only tells the attestor which header statement a registered vault verifies. Refreshed on every commit.
static DYNAMIC_DESTINATIONS: std::sync::RwLock<Option<std::sync::Arc<ace_defi::DynamicDestinations>>> =
    std::sync::RwLock::new(None);
static EMPTY_DYNAMIC_DESTINATIONS: std::sync::LazyLock<
    std::sync::Arc<ace_defi::DynamicDestinations>,
> = std::sync::LazyLock::new(|| std::sync::Arc::new(ace_defi::DynamicDestinations::default()));

/// `destination` of an entry that serves every chain in the on-chain registry whose Phase B profile uses the entry's
/// scheme (2026-11-18), so a chain registered later is attested without changing or restarting the validators. An
/// entry that names a chain takes precedence for that chain.
pub const EVERY_REGISTERED_CHAIN: &str = "*";

/// Registered chains with a Phase B profile and the signature scheme it names, as of the last block this process
/// committed. Node-local, never consensus state; refreshed on every commit.
static REGISTERED_PHASE_B_CHAINS: std::sync::RwLock<Vec<(String, PhaseBSigScheme)>> = std::sync::RwLock::new(Vec::new());

pub fn set_registered_phase_b_chains(chains: Vec<(String, PhaseBSigScheme)>) {
    if let Ok(mut guard) = REGISTERED_PHASE_B_CHAINS.write() {
        if *guard != chains {
            *guard = chains;
        }
    }
}

pub fn registered_phase_b_chains() -> Vec<(String, PhaseBSigScheme)> {
    REGISTERED_PHASE_B_CHAINS.read().map(|guard| guard.clone()).unwrap_or_default()
}

/// The scheme of the registered chain whose destination domain is `domain`.
pub fn registered_phase_b_scheme(domain: &[u8; 32]) -> Option<PhaseBSigScheme> {
    registered_phase_b_chains()
        .into_iter()
        .find(|(chain, _)| phase_b_destination_domain(chain) == *domain)
        .map(|(_, scheme)| scheme)
}

pub fn set_dynamic_destinations(dynamic: std::sync::Arc<ace_defi::DynamicDestinations>) {
    if let Ok(mut guard) = DYNAMIC_DESTINATIONS.write() {
        if guard
            .as_deref()
            .is_some_and(|current| current == dynamic.as_ref())
        {
            return;
        }
        *guard = Some(dynamic);
    }
}

pub fn dynamic_destinations() -> std::sync::Arc<ace_defi::DynamicDestinations> {
    DYNAMIC_DESTINATIONS
        .read()
        .ok()
        .and_then(|guard| guard.as_ref().cloned())
        .unwrap_or_else(|| EMPTY_DYNAMIC_DESTINATIONS.clone())
}

/// This node's ACE genesis hash, set once at startup; every Phase B statement binds it.
static ACE_GENESIS_HASH: std::sync::OnceLock<[u8; 32]> = std::sync::OnceLock::new();

pub fn set_ace_genesis_hash(genesis_hash: [u8; 32]) {
    let _ = ACE_GENESIS_HASH.set(genesis_hash);
}

pub fn ace_genesis_hash() -> [u8; 32] {
    ACE_GENESIS_HASH.get().copied().unwrap_or([0u8; 32])
}

/// The vault instance the founder registered for `destination_domain` (chain registry kind 15) in the given committed
/// state; `None` until one is registered, and no statement is signed for a destination without one.
pub fn vault_id(state: &ace_model::StateTree, destination_domain: &[u8; 32]) -> Option<[u8; 32]> {
    let record = ace_defi::ChainRegistry::list(state)
        .ok()?
        .into_iter()
        .find(|record| record.destination_domain() == *destination_domain)?;
    ace_defi::ChainRegistry::vault_id(state, record.id).ok().flatten()
}

#[derive(Clone)]
enum ResolvedSigningKey {
    Secp256k1(SecpSigningKey),
    Ed25519(Ed25519SigningKey),
}

/// Loaded attester state used by the consensus loop.
#[derive(Clone)]
pub struct ResolvedPhaseBAttestor {
    pub destination: String,
    pub destination_domain: [u8; 32],
    pub epoch: u64,
    pub scheme: PhaseBSigScheme,
    pub ace_id: [u8; 32],
    signing_key: ResolvedSigningKey,
    pub validators: Vec<PhaseBFinalityValidator>,
}

impl ResolvedPhaseBAttestor {
    /// Parse the configured Phase B committee without loading a local signing key.
    /// Used by non-validator / sync nodes that only verify certificates.
    pub fn committee_from_config(
        config: &PhaseBAttestorConfig,
    ) -> Result<(PhaseBSigScheme, Vec<PhaseBFinalityValidator>, u64, [u8; 32]), String> {
        let scheme = parse_phase_b_attestor_scheme(&config.scheme)?;
        let destination_domain = phase_b_destination_domain(&config.destination);
        let validators = config
            .validators
            .iter()
            .map(|entry| parse_phase_b_committee_member(entry, scheme))
            .collect::<Result<Vec<_>, _>>()?;
        if validators.is_empty() {
            return Err("phase_b_attestor.validators must not be empty".into());
        }
        let mut seen = std::collections::BTreeSet::new();
        for validator in &validators {
            if !seen.insert(validator.ace_id) {
                return Err("phase_b_attestor.validators has a duplicate ACE id".into());
            }
        }
        Ok((scheme, validators, config.epoch, destination_domain))
    }

    pub fn resolve(config: &PhaseBAttestorConfig, local_ace_id: [u8; 32]) -> Result<Self, String> {
        let scheme = parse_phase_b_attestor_scheme(&config.scheme)?;
        let destination_domain = phase_b_destination_domain(&config.destination);
        let validators = config
            .validators
            .iter()
            .map(|entry| parse_phase_b_committee_member(entry, scheme))
            .collect::<Result<Vec<_>, _>>()?;
        if validators.is_empty() {
            return Err("phase_b_attestor.validators must not be empty".into());
        }
        let mut ids = validators.iter().map(|v| v.ace_id).collect::<Vec<_>>();
        ids.sort_unstable();
        ids.dedup();
        if ids.len() != validators.len() {
            return Err("phase_b_attestor.validators has a duplicate ACE id".into());
        }
        let member = validators
            .iter()
            .find(|validator| validator.ace_id == local_ace_id)
            .ok_or_else(|| {
                format!(
                    "local validator 0x{} is not in phase_b_attestor.validators",
                    hex::encode(local_ace_id)
                )
            })?;
        let signing_key = match scheme {
            PhaseBSigScheme::Secp256k1 => {
                let path = config.secp_key_path.as_deref().ok_or_else(|| {
                    "phase_b_attestor.secp_key_path is required when scheme is secp256k1"
                        .to_string()
                })?;
                let key = load_secp_signing_key(path)?;
                let attestor = secp_attestor_address(&key);
                if attestor != member.attestor {
                    return Err(format!(
                        "phase_b_attestor secp key recovers to 0x{}, expected registered attestor 0x{}",
                        hex::encode(attestor),
                        hex::encode(member.attestor)
                    ));
                }
                ResolvedSigningKey::Secp256k1(key)
            }
            PhaseBSigScheme::Ed25519 => {
                let path = config.ed25519_key_path.as_deref().ok_or_else(|| {
                    "phase_b_attestor.ed25519_key_path is required when scheme is ed25519"
                        .to_string()
                })?;
                let key = load_ed25519_signing_key(path)?;
                let pubkey = key.verifying_key().to_bytes();
                if pubkey != member.ed25519_pubkey {
                    return Err(format!(
                        "phase_b_attestor ed25519 key derives pubkey 0x{}, expected registered pubkey 0x{}",
                        hex::encode(pubkey),
                        hex::encode(member.ed25519_pubkey)
                    ));
                }
                ResolvedSigningKey::Ed25519(key)
            }
        };
        Ok(Self {
            destination: config.destination.clone(),
            destination_domain,
            epoch: config.epoch,
            scheme,
            ace_id: local_ace_id,
            signing_key,
            validators,
        })
    }

    /// This `*` entry's committee and key, attesting for the registered chain `chain`.
    pub fn for_chain(&self, chain: &str) -> Self {
        Self {
            destination: chain.to_string(),
            destination_domain: phase_b_destination_domain(chain),
            ..self.clone()
        }
    }

    pub fn sign_attestation(
        &self,
        cert: &PhaseBFinalityCertificate,
    ) -> Result<PhaseBFinalityAttestation, String> {
        match (&self.signing_key, self.scheme) {
            (ResolvedSigningKey::Secp256k1(signing_key), PhaseBSigScheme::Secp256k1) => {
                use k256::ecdsa::signature::hazmat::PrehashSigner;
                let dynamic = dynamic_destinations();
                let digest = phase_b_finality_attestation_digest_with(dynamic.as_ref(), cert, &self.ace_id);
                let digest = eth_signed_message_hash(&digest);
                let (signature, recovery_id) = signing_key
                    .sign_prehash_recoverable(&digest)
                    .map_err(|e| format!("Phase B attestation signing failed: {e}"))?;
                let mut out = [0u8; 65];
                out[..64].copy_from_slice(&signature.to_bytes());
                out[64] = recovery_id.to_byte() + 27;
                Ok(PhaseBFinalityAttestation {
                    voter: self.ace_id,
                    signature: out.to_vec(),
                })
            }
            (ResolvedSigningKey::Ed25519(signing_key), PhaseBSigScheme::Ed25519) => {
                let dynamic = dynamic_destinations();
                let header = phase_b_certificate_header_digest_with(dynamic.as_ref(), cert);
                let signature = sign_ed25519_attestation(signing_key, &header, &self.ace_id);
                Ok(PhaseBFinalityAttestation {
                    voter: self.ace_id,
                    signature: signature.to_vec(),
                })
            }
            _ => Err("Phase B attestor signing key does not match configured scheme".into()),
        }
    }

    pub fn verify_certificate(
        &self,
        cert: &PhaseBFinalityCertificate,
        expected_chain_id: u64,
    ) -> bool {
        let dynamic = dynamic_destinations();
        verify_phase_b_finality_certificate_with(
            dynamic.as_ref(),
            cert,
            expected_chain_id,
            &self.destination_domain,
            self.epoch,
        )
    }
}

fn load_secp_signing_key(path: &str) -> Result<SecpSigningKey, String> {
    let raw = fs::read_to_string(Path::new(path))
        .map_err(|e| format!("failed to read phase_b_attestor secp key at {path}: {e}"))?
        .trim()
        .to_string();
    let bytes = hex::decode(raw.strip_prefix("0x").unwrap_or(&raw))
        .map_err(|e| format!("phase_b_attestor secp key is not hex: {e}"))?;
    let key_bytes: [u8; 32] = bytes.try_into().map_err(|bytes: Vec<u8>| {
        format!("phase_b secp key must be 32 bytes, got {}", bytes.len())
    })?;
    SecpSigningKey::from_bytes((&key_bytes).into())
        .map_err(|_| "phase_b_attestor secp key is not a valid secp256k1 scalar".into())
}

fn load_ed25519_signing_key(path: &str) -> Result<Ed25519SigningKey, String> {
    let raw = fs::read_to_string(Path::new(path))
        .map_err(|e| format!("failed to read phase_b_attestor ed25519 key at {path}: {e}"))?
        .trim()
        .to_string();
    let bytes = hex::decode(raw.strip_prefix("0x").unwrap_or(&raw))
        .map_err(|e| format!("phase_b_attestor ed25519 key is not hex: {e}"))?;
    let key_bytes: [u8; 32] = bytes.try_into().map_err(|bytes: Vec<u8>| {
        format!("phase_b ed25519 key must be 32 bytes, got {}", bytes.len())
    })?;
    Ok(Ed25519SigningKey::from_bytes(&key_bytes))
}

fn secp_attestor_address(key: &SecpSigningKey) -> [u8; 20] {
    use tiny_keccak::{Hasher, Keccak};
    let encoded = key.verifying_key().to_encoded_point(false);
    let mut hasher = Keccak::v256();
    hasher.update(&encoded.as_bytes()[1..]);
    let mut hash = [0u8; 32];
    hasher.finalize(&mut hash);
    let mut address = [0u8; 20];
    address.copy_from_slice(&hash[12..]);
    address
}

#[cfg(test)]
mod tests {
    use super::*;
    use ace_defi::ed25519_pubkey_of;
    use tempfile::NamedTempFile;

    #[test]
    fn resolved_attestor_checks_committee_membership_and_key_binding() {
        let key = SecpSigningKey::from_bytes((&[7u8; 32]).into()).unwrap();
        let attestor = secp_attestor_address(&key);
        let ace_id = [0xAB; 32];
        let tmp = NamedTempFile::new().unwrap();
        fs::write(tmp.path(), hex::encode([7u8; 32])).unwrap();
        let config = PhaseBAttestorConfig {
            destination: "ethereum".to_string(),
            epoch: 2,
            scheme: "secp256k1".to_string(),
            secp_key_path: Some(tmp.path().to_string_lossy().to_string()),
            ed25519_key_path: None,
            validators: vec![format!(
                "0x{}:{}:10",
                hex::encode(ace_id),
                hex::encode(attestor)
            )],
        };
        assert!(ResolvedPhaseBAttestor::resolve(&config, [0xCD; 32]).is_err());
        let resolved = ResolvedPhaseBAttestor::resolve(&config, ace_id).unwrap();
        assert_eq!(
            resolved.destination_domain,
            phase_b_destination_domain("ethereum")
        );
        assert_eq!(resolved.scheme, PhaseBSigScheme::Secp256k1);
    }

    #[test]
    fn resolved_ed25519_attestor_signs_64_byte_attestations() {
        let key = Ed25519SigningKey::from_bytes(&[8u8; 32]);
        let pubkey = ed25519_pubkey_of(&key);
        let ace_id = [0xAC; 32];
        let tmp = NamedTempFile::new().unwrap();
        fs::write(tmp.path(), hex::encode([8u8; 32])).unwrap();
        let config = PhaseBAttestorConfig {
            destination: "ethereum".to_string(),
            epoch: 2,
            scheme: "ed25519".to_string(),
            secp_key_path: None,
            ed25519_key_path: Some(tmp.path().to_string_lossy().to_string()),
            validators: vec![format!(
                "0x{}:{}:10",
                hex::encode(ace_id),
                hex::encode(pubkey)
            )],
        };
        let resolved = ResolvedPhaseBAttestor::resolve(&config, ace_id).unwrap();
        assert_eq!(resolved.scheme, PhaseBSigScheme::Ed25519);
        let cert = PhaseBFinalityCertificate {
            ace_chain_id: 7,
            destination_domain: resolved.destination_domain,
            epoch: 2,
            height: 42,
            block_hash: [0x44; 32],
            state_root: [0x55; 32],
            withdrawals_root: [0x66; 32],
            scheme: PhaseBSigScheme::Ed25519,
            validators: resolved.validators.clone(),
            attestations: Vec::new(),
            deposits_root: [0; 32],
            ace_genesis_hash: [0u8; 32],
            vault_id: [0u8; 32],
            ace_timestamp_ms: 0,
        };
        let attestation = resolved.sign_attestation(&cert).unwrap();
        assert_eq!(attestation.signature.len(), 64);
        assert!(resolved.verify_certificate(
            &{
                let mut signed = cert.clone();
                signed.attestations = vec![attestation];
                signed
            },
            7
        ));
    }
}
