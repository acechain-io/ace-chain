//! Sign an ACE attestation credential from a 32-byte seed (stdout JSON for portal relay).
use ace_runtime::crypto::attestation::make_credential_for_algorithm;
use ace_runtime::crypto::SignatureAlgorithm;
use ace_runtime::types::attestation::Domain;
use sha2::{Digest, Sha256};
use std::env;

fn parse_hex32(name: &str, raw: &str) -> [u8; 32] {
    let bytes = hex::decode(raw.trim()).unwrap_or_else(|e| {
        eprintln!("invalid {name} hex: {e}");
        std::process::exit(1);
    });
    if bytes.len() != 32 {
        eprintln!("{name} must be 32 bytes, got {}", bytes.len());
        std::process::exit(1);
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    out
}

fn main() {
    let seed_hex = env::var("SEED_HEX")
        .or_else(|_| env::args().nth(1).ok_or_else(|| env::VarError::NotPresent))
        .expect("usage: sign_attestation_from_seed <seed_hex> (or SEED_HEX env)");
    let idcom_hex = env::var("IDCOM_HEX").expect("IDCOM_HEX required");
    let payload_hex = env::var("PAYLOAD_HEX").expect("PAYLOAD_HEX required");
    let chain_id: u32 = env::var("CHAIN_ID")
        .expect("CHAIN_ID required")
        .parse()
        .expect("CHAIN_ID must be u32");
    let slot: u32 = env::var("SLOT")
        .expect("SLOT required")
        .parse()
        .expect("SLOT must be u32");
    let algo = match env::var("ALGO")
        .unwrap_or_else(|_| "ed25519".into())
        .as_str()
    {
        "ml-dsa-44" | "mldsa44" => SignatureAlgorithm::MlDsa44,
        "ed25519" => SignatureAlgorithm::Ed25519,
        other => {
            eprintln!("unsupported ALGO: {other}");
            std::process::exit(1);
        }
    };

    let seed = parse_hex32("seed", &seed_hex);
    let idcom = parse_hex32("idcom", &idcom_hex);
    let payload = hex::decode(payload_hex.trim()).unwrap_or_else(|e| {
        eprintln!("invalid PAYLOAD_HEX: {e}");
        std::process::exit(1);
    });

    let mut hasher = Sha256::new();
    hasher.update(&payload);
    let mut obj_hash = [0u8; 32];
    obj_hash.copy_from_slice(&hasher.finalize());

    let credential = make_credential_for_algorithm(
        &seed,
        &obj_hash,
        &idcom,
        &Domain::new(chain_id, slot),
        &[0u8; 16],
        algo,
    )
    .expect("make_credential_for_algorithm failed");

    let pubkey = match algo {
        SignatureAlgorithm::Ed25519 => {
            ace_runtime::crypto::attestation::auth_public_key_from_seed(&seed)
        }
        SignatureAlgorithm::MlDsa44 => {
            ace_runtime::crypto::attestation::auth_public_key_from_ml_dsa_44_seed(&seed)
        }
        _ => unreachable!(),
    };

    println!(
        "{{\"credential_hex\":\"{}\",\"pubkey_hex\":\"{}\"}}",
        hex::encode(credential.bytes),
        hex::encode(pubkey.bytes)
    );
}
