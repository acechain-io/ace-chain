//! ACE Chain native attestation: build and verify.
//!
//! All signing for ACE Runtime goes through the functions in this module. The unsealed REV32, the identity root and
//! the derived seeds are created and dropped inside this crate; callers only ever receive public keys, signatures
//! and wire bytes. `ace-identity` re-exports these functions and must never derive a root or a seed itself.
//!
//! Since AR-ACE PR2: the deprecated HMAC-SHA256 104-byte wire attestation was removed.
//! Public API: `ace_build_auth_credential_v2_ml_dsa_44_wallet` — ML-DSA-44 v2 auth credential.
//!
//! The `*_rev32` builders were removed: they read the 24 words as a raw REV32
//! and derived the root with an unauthenticated Argon2, so a wrong passphrase silently produced another key.
//! No wallet produces such a mnemonic and only tests called them.

use crate::acegf_core::ACEGFCore;
use crate::acegf_structs::AcegfError;
use sha2::{Digest, Sha256};

// ────────────────────────────────────────────────────────────────────────────
// AR-ACE Profile A — wallet-side relay attestation builder (paper 11 §5.1)
// ────────────────────────────────────────────────────────────────────────────

/// Wire size of an AR-ACE [`RelayAttestation`] (mirrors the runtime constant).
pub const ACE_RELAY_ATTESTATION_WIRE_SIZE: usize = 32 + 32 + 8 + 16 + 64; // 152
/// Domain-separation prefix mixed into relay signing messages.
/// MUST stay in sync with `ace_runtime::crypto::contexts::RELAY_SIGNING_PREFIX`.
const RELAY_SIGNING_PREFIX: &[u8; 2] = b"R1";
const ML_DSA_44_ALG_TAG: u8 = 2;

/// Compose the canonical 90-byte relay signing message used by AR-ACE.
pub fn relay_signing_message(
    obj_hash: &[u8; 32],
    idcom: &[u8; 32],
    domain: &[u8; 8],
    context_tag: &[u8; 16],
) -> [u8; 90] {
    let mut msg = [0u8; 90];
    msg[0..2].copy_from_slice(RELAY_SIGNING_PREFIX);
    msg[2..34].copy_from_slice(obj_hash);
    msg[34..66].copy_from_slice(idcom);
    msg[66..74].copy_from_slice(domain);
    msg[74..90].copy_from_slice(context_tag);
    msg
}

/// Compose the canonical v2 auth signing message used by ACE Runtime.
fn auth_signing_message_v2(
    obj_hash: &[u8; 32],
    idcom: &[u8; 32],
    domain: &[u8; 8],
    context_tag: &[u8; 16],
) -> [u8; 89] {
    let mut msg = [0u8; 89];
    msg[0] = ML_DSA_44_ALG_TAG;
    msg[1..33].copy_from_slice(obj_hash);
    msg[33..65].copy_from_slice(idcom);
    msg[65..73].copy_from_slice(domain);
    msg[73..89].copy_from_slice(context_tag);
    msg
}

/// Build domain bytes: `chain_id` (4 LE) || `slot` (4 LE).
pub fn domain_bytes(chain_id: u32, slot: u32) -> [u8; 8] {
    let mut buf = [0u8; 8];
    buf[..4].copy_from_slice(&chain_id.to_le_bytes());
    buf[4..8].copy_from_slice(&slot.to_le_bytes());
    buf
}

/// ML-DSA-44 v2 credential from the wallet seed (`unseal_to_seeds`).
///
/// This is the key a normal ACE-GF account registers.
pub fn ace_build_auth_credential_v2_ml_dsa_44_wallet(
    mnemonic: &str,
    passphrase: &str,
    payload: &[u8],
    idcom: &[u8; 32],
    chain_id: u32,
    slot: u32,
    context_tag: &[u8; 16],
) -> Result<Vec<u8>, AcegfError> {
    let seeds = ACEGFCore::unseal_to_seeds(mnemonic.trim(), passphrase, None)?;
    credential_from_ml_dsa_seed(&seeds.ml_dsa_44, payload, idcom, chain_id, slot, context_tag)
}

/// Wallet ML-DSA-44 public key (1312 bytes). Public verification material.
pub fn ace_wallet_ml_dsa_44_pubkey(mnemonic: &str, passphrase: &str) -> Result<Vec<u8>, AcegfError> {
    use fips204::ml_dsa_44;
    use fips204::traits::{KeyGen, SerDes};

    let seeds = ACEGFCore::unseal_to_seeds(mnemonic.trim(), passphrase, None)?;
    let (pk, _sk) = ml_dsa_44::KG::keygen_from_seed(&*seeds.ml_dsa_44);
    Ok(pk.into_bytes().to_vec())
}

fn credential_from_ml_dsa_seed(
    auth_seed: &[u8; 32],
    payload: &[u8],
    idcom: &[u8; 32],
    chain_id: u32,
    slot: u32,
    context_tag: &[u8; 16],
) -> Result<Vec<u8>, AcegfError> {
    use fips204::ml_dsa_44;
    use fips204::traits::{KeyGen, Signer as PqcSigner};

    let (_pk, sk) = ml_dsa_44::KG::keygen_from_seed(auth_seed);
    let domain = domain_bytes(chain_id, slot);
    let mut hasher = Sha256::new();
    hasher.update(payload);
    let obj_hash_arr = hasher.finalize();
    let mut obj_hash = [0u8; 32];
    obj_hash.copy_from_slice(&obj_hash_arr);

    let mut message = auth_signing_message_v2(&obj_hash, idcom, &domain, context_tag);
    let sig = sk
        .try_sign(&message, &[])
        .map_err(|_| AcegfError::KdfError)?;
    message.iter_mut().for_each(|b| *b = 0);

    let mut wire = Vec::with_capacity(88 + 3 + sig.len());
    wire.extend_from_slice(&obj_hash);
    wire.extend_from_slice(idcom);
    wire.extend_from_slice(&domain);
    wire.extend_from_slice(context_tag);
    wire.push(ML_DSA_44_ALG_TAG);
    let sig_len = sig.len() as u16;
    wire.extend_from_slice(&sig_len.to_le_bytes());
    wire.extend_from_slice(&sig);
    Ok(wire)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_domain_bytes() {
        let d = domain_bytes(1, 100);
        assert_eq!(d[..4], 1u32.to_le_bytes());
        assert_eq!(d[4..8], 100u32.to_le_bytes());
    }
}
