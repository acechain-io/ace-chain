//! `envelope_hash` (the wasm export the wallet hashes its signed envelope with)
//! equals the node's `EncryptedEnvelope::env_hash` for an envelope from the shipped wasm package
//! (`tests/fixtures/wasm_envelopes.json`) with an ML-DSA-44 credential, and the fixture
//! `tests/fixtures/envelope_hash.json` that `tests/envelope_hash_wasm.mjs` checks the wasm
//! export against records that hash.
//!
//! Regenerate the fixture: `ACE_TE_WRITE_ENV_HASH=1 cargo test --test envelope_hash`.

use ace_runtime::types::block::EncryptedEnvelope;
use serde_json::{json, Value};
use std::path::PathBuf;

fn fixtures() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

#[test]
fn envelope_hash_matches_the_node_env_hash() {
    let wasm: Value =
        serde_json::from_str(&std::fs::read_to_string(fixtures().join("wasm_envelopes.json")).unwrap()).unwrap();
    let mut encoding = hex::decode(wasm["envelopes"][0]["envelope"].as_str().unwrap()).unwrap();
    // u8(ML-DSA-44) ‖ u32 BE(2420) ‖ signature, as the wallet's withCredential appends it.
    encoding.push(2);
    encoding.extend_from_slice(&2420u32.to_be_bytes());
    encoding.extend((0..2420u32).map(|i| i as u8));

    let node = EncryptedEnvelope::decode(&encoding).unwrap();
    let hash = ace_te_wasm::envelope_hash(&encoding);
    assert_eq!(hash, node.env_hash());

    let path = fixtures().join("envelope_hash.json");
    let fixture = json!({ "encoding": hex::encode(&encoding), "envHash": hex::encode(hash) });
    if std::env::var_os("ACE_TE_WRITE_ENV_HASH").is_some() {
        std::fs::write(&path, serde_json::to_string_pretty(&fixture).unwrap() + "\n").unwrap();
    }
    let recorded: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    let recorded_encoding = hex::decode(recorded["encoding"].as_str().unwrap()).unwrap();
    assert_eq!(
        recorded["envHash"].as_str().unwrap(),
        hex::encode(EncryptedEnvelope::decode(&recorded_encoding).unwrap().env_hash())
    );
}
