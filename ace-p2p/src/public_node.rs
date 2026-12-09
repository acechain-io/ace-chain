//! Signed advertisements for the portal public-node directory.

use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::service::persistent_local_keypair;

pub const REGISTRATION_DOMAIN: &[u8] = b"ACE-PUBLIC-NODE-V1";
pub const MAX_SKEW_MS: u64 = 5 * 60 * 1000;

pub fn registration_message(peer_id: &str, chain_id: u32, timestamp_ms: u64) -> Vec<u8> {
    let mut message = Vec::with_capacity(REGISTRATION_DOMAIN.len() + 4 + 8 + peer_id.len());
    message.extend_from_slice(REGISTRATION_DOMAIN);
    message.extend_from_slice(&chain_id.to_le_bytes());
    message.extend_from_slice(&timestamp_ms.to_le_bytes());
    message.extend_from_slice(peer_id.as_bytes());
    message
}

#[derive(Debug, Clone)]
pub struct PublicNodeRegistrationProof {
    pub peer_id: String,
    pub public_key_hex: String,
    pub signature_hex: String,
    pub timestamp_ms: u64,
}

pub fn sign_public_node_registration(
    data_dir: Option<&Path>,
    chain_id: u32,
) -> Option<PublicNodeRegistrationProof> {
    let keypair = persistent_local_keypair(data_dir)?;
    let peer_id = keypair.public().to_peer_id().to_string();
    let timestamp_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;
    let ed = keypair.public().try_into_ed25519().ok()?;
    let signature = keypair.sign(&registration_message(&peer_id, chain_id, timestamp_ms)).ok()?;
    Some(PublicNodeRegistrationProof {
        peer_id,
        public_key_hex: hex::encode(ed.to_bytes()),
        signature_hex: hex::encode(signature),
        timestamp_ms,
    })
}

pub fn verify_public_node_registration(
    peer_id: &str,
    public_key_hex: &str,
    signature_hex: &str,
    chain_id: u32,
    timestamp_ms: u64,
    now_ms: u64,
) -> Result<(), String> {
    if timestamp_ms.abs_diff(now_ms) > MAX_SKEW_MS {
        return Err("registration timestamp is outside the allowed window".into());
    }
    let pk_bytes = parse_hex32(public_key_hex, "public_key")?;
    let sig_bytes = parse_hex(signature_hex, "signature")?;
    let ed = libp2p::identity::ed25519::PublicKey::try_from_bytes(&pk_bytes)
        .map_err(|e| format!("invalid ed25519 public_key: {e}"))?;
    let public = libp2p::identity::PublicKey::from(ed.clone());
    let expected = public.to_peer_id().to_string();
    if expected != peer_id {
        return Err("peer_id does not match public_key".into());
    }
    let message = registration_message(peer_id, chain_id, timestamp_ms);
    if !public.verify(&message, &sig_bytes) {
        return Err("invalid node registration signature".into());
    }
    Ok(())
}

fn parse_hex32(raw: &str, field: &str) -> Result<[u8; 32], String> {
    let bytes = parse_hex(raw, field)?;
    bytes
        .try_into()
        .map_err(|_| format!("{field} must be 32 bytes"))
}

fn parse_hex(raw: &str, field: &str) -> Result<Vec<u8>, String> {
    let trimmed = raw.trim().trim_start_matches("0x");
    hex::decode(trimmed).map_err(|e| format!("invalid {field} hex: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn signed_registration_round_trips() {
        let dir = TempDir::new().unwrap();
        let proof = sign_public_node_registration(Some(dir.path()), 122766).unwrap();
        let now = proof.timestamp_ms;
        verify_public_node_registration(
            &proof.peer_id,
            &proof.public_key_hex,
            &proof.signature_hex,
            122766,
            proof.timestamp_ms,
            now,
        )
        .unwrap();
        assert!(verify_public_node_registration(
            &proof.peer_id,
            &proof.public_key_hex,
            &proof.signature_hex,
            1,
            proof.timestamp_ms,
            now,
        )
        .is_err());
    }
}
