// src/hfi_pay.rs
//
// HFI Pay helpers for registration, claim authorization, and verified-quote
// binding metadata.

use base64ct::{Base64, Encoding};
use ed25519_dalek::SigningKey;
use sha2::{Digest, Sha256};

use crate::acegf_core::ACEGFCore;

#[cfg(feature = "zk")]
use stwo::core::fields::m31::M31;
#[cfg(feature = "zk")]
use crate::zk_prover::commitment::{compute_id_com, compute_target};
#[cfg(feature = "zk")]
use zk_ace::native::hash::{poseidon2_hash, TAG_HFI_ID_SALT};
#[cfg(feature = "zk")]
use zk_ace::stwo::types::{
    u64_to_domain_elements, DerivationContext, ELEMENTS_PER_HASH,
};

const REGISTER_DOMAIN: &[u8] = b"hfipay:register";

#[cfg(feature = "zk")]
const HFIPAY_ID_DOMAIN_LABEL: &[u8] = b"hfipay:id-domain:v1";
#[cfg(feature = "zk")]
const HFIPAY_BIND_ALG_LABEL: &[u8] = b"hfipay:claim-bind:alg:v1";
#[cfg(feature = "zk")]
const HFIPAY_BIND_DOMAIN_LABEL: &[u8] = b"hfipay:claim-bind:domain:v1";

/// Compute the HFI Pay registration message hash.
///
/// Returns the hex-encoded SHA-256 hash, or an error string prefixed with "error:".
pub fn registration_message(xid_hex: &str, identifier: &str) -> String {
    let xid_bytes = match hex::decode(xid_hex) {
        Ok(b) if b.len() == 32 => b,
        _ => return "error:invalid xid hex (expected 64 hex chars)".to_string(),
    };
    let mut hasher = Sha256::new();
    hasher.update(REGISTER_DOMAIN);
    hasher.update(&xid_bytes);
    hasher.update(identifier.as_bytes());
    hex::encode(hasher.finalize())
}

/// Derive the Ed25519 public key used by HFI Pay claim signatures.
pub fn claim_pubkey_hex(mnemonic: &str, passphrase: &str) -> Result<String, String> {
    let seeds = ACEGFCore::unseal_to_seeds(mnemonic, passphrase, None)
        .map_err(|e| format!("unseal failed: {:?}", e))?;
    let signing_key = SigningKey::from_bytes(&seeds.ed25519_solana);
    Ok(hex::encode(signing_key.verifying_key().to_bytes()))
}

/// Result of signing a registration message.
#[derive(Debug)]
pub struct RegistrationSignature {
    /// Base64-encoded public key (Ed25519 32B or ML-DSA-44 1312B).
    pub pubkey: String,
    /// Base64-encoded signature (Ed25519 64B or ML-DSA-44 2420B).
    pub signature: String,
    /// Hex-encoded 32-byte message hash that was signed.
    pub message: String,
    /// Hex-encoded public key (for on-chain registration).
    pub pubkey_hex: String,
    /// Signature algorithm identifier (0=Ed25519, 2=ML-DSA-44).
    pub algorithm: u8,
}

/// Compute and sign the HFI Pay registration message using ML-DSA-44 (post-quantum).
///
/// Returns a `RegistrationSignature` on success, or an error string.
pub fn sign_registration(
    mnemonic: &str,
    passphrase: &str,
    xid_hex: &str,
    identifier: &str,
) -> Result<RegistrationSignature, String> {
    use crate::pqclean_ffi::MlDsa44;

    let xid_bytes = match hex::decode(xid_hex) {
        Ok(b) if b.len() == 32 => b,
        _ => return Err("invalid xid hex (expected 64 hex chars)".to_string()),
    };

    // Compute registration message
    let mut hasher = Sha256::new();
    hasher.update(REGISTER_DOMAIN);
    hasher.update(&xid_bytes);
    hasher.update(identifier.as_bytes());
    let msg_hash: [u8; 32] = hasher.finalize().into();

    // Get ML-DSA-44 keypair from seed
    let seeds = ACEGFCore::unseal_to_seeds(mnemonic, passphrase, None)
        .map_err(|e| format!("unseal failed: {:?}", e))?;
    let (pk, sk) = MlDsa44::keypair_from_seed(&seeds.ml_dsa_44)
        .map_err(|e| format!("ML-DSA-44 keygen failed: {}", e))?;

    // Sign with ML-DSA-44
    let sig = MlDsa44::sign(&sk, &msg_hash).map_err(|e| format!("ML-DSA-44 sign failed: {}", e))?;

    Ok(RegistrationSignature {
        pubkey: Base64::encode_string(&pk),
        signature: Base64::encode_string(&sig),
        message: hex::encode(msg_hash),
        pubkey_hex: hex::encode(pk),
        algorithm: 2, // ML-DSA-44
    })
}

/// Binding metadata required by sender-verifiable HFI Pay quotes.
pub struct BindingMetadata {
    pub identity_commitment_hex: String,
    pub claim_binding_handle_hex: String,
    pub binding_epoch: u64,
}

/// Derive the verified-quote binding tuple for HFI Pay.
///
/// The resulting values are re-derivable from the recipient's mnemonic, which
/// keeps the portal flow stateless while still aligning with the paper's
/// `IDcom_B` / `u_{B,e}` story:
///
/// - `identity_commitment = Poseidon2(REV, salt(REV), domain_id)`
/// - `claim_binding_handle = Poseidon2(Derive(REV, Ctx_bind(e)))`
pub fn derive_binding_metadata(
    mnemonic: &str,
    passphrase: &str,
    binding_epoch: u64,
) -> Result<BindingMetadata, String> {
    #[cfg(feature = "zk")]
    {
        let rev_m31 = crate::zk::mnemonic_to_rev_m31(mnemonic, passphrase)
            .map_err(|e| format!("failed to recover identity: {e}"))?;

        // salt = Poseidon2_{TAG_HFI_ID_SALT}(REV); the tag in the sponge
        // capacity is the domain separation (it replaced an in-rate label limb).
        let salt_hash: [M31; ELEMENTS_PER_HASH] = poseidon2_hash(TAG_HFI_ID_SALT, &rev_m31);
        // Extend salt from 8 hash elements to 9 bytes32 elements (pad with zero overflow)
        let mut salt_m31 = [M31(0u32); 9];
        salt_m31[..ELEMENTS_PER_HASH].copy_from_slice(&salt_hash);

        // domain = u64_to_domain_elements from label hash
        let id_domain_m31 = {
            let label_elem = label_to_m31_elem(HFIPAY_ID_DOMAIN_LABEL);
            u64_to_domain_elements(label_elem.0 as u64)
        };

        let identity_commitment = compute_id_com(&rev_m31, &salt_m31, &id_domain_m31);

        if binding_epoch >= 0x7FFF_FFFF {
            return Err(format!(
                "binding_epoch {} exceeds M31 field bound (must be < 0x7FFF_FFFF)",
                binding_epoch
            ));
        }
        let bind_ctx = DerivationContext {
            alg_id: label_to_m31_elem(HFIPAY_BIND_ALG_LABEL),
            domain: label_to_m31_elem(HFIPAY_BIND_DOMAIN_LABEL),
            index: M31(binding_epoch as u32),
        };
        let claim_binding_handle = compute_target(&rev_m31, &bind_ctx);

        return Ok(BindingMetadata {
            identity_commitment_hex: hash8_to_hex(&identity_commitment),
            claim_binding_handle_hex: hash8_to_hex(&claim_binding_handle),
            binding_epoch,
        });
    }

    #[cfg(not(feature = "zk"))]
    {
        let _ = mnemonic;
        let _ = passphrase;
        let _ = binding_epoch;
        Err("HFI Pay binding derivation requires ace-gf built with the zk feature".to_string())
    }
}

pub fn default_binding_epoch() -> u64 {
    0
}

/// Hash a label with SHA-256 and take the lower 31 bits as a single M31 element.
///
/// **Collision bound**: Only 31 bits of entropy — birthday threshold ~2^15.5 (~46K).
/// Safe for the small fixed set of internal HFI Pay labels. Do NOT use with
/// user-controlled or unbounded label inputs.
#[cfg(feature = "zk")]
fn label_to_m31_elem(label: &[u8]) -> M31 {
    let digest = Sha256::digest(label);
    let val = u32::from_le_bytes([digest[0], digest[1], digest[2], digest[3]]) & 0x7FFF_FFFF;
    M31(val)
}

/// Convert an 8-element M31 hash to a hex string (little-endian u32s).
#[cfg(feature = "zk")]
fn hash8_to_hex(elems: &[M31; ELEMENTS_PER_HASH]) -> String {
    let mut bytes = [0u8; 32];
    for (i, e) in elems.iter().enumerate() {
        bytes[i * 4..(i + 1) * 4].copy_from_slice(&e.0.to_le_bytes());
    }
    hex::encode(bytes)
}
