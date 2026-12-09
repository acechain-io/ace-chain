//! Golden vectors for the NFT program payloads a credential issuer signs: CreateCollection of its encrypted mailbox and
//! MintUniqueEncrypted to a holder (the same builders `ace_buildNftCreateCollection` and
//! `ace_buildNftMintUniqueEncrypted` use).
//!
//! ace-sdk/vc encodes these payloads itself, so that it never signs bytes an RPC server returned; its tests read the
//! fixture in `tests/fixtures/` and must reproduce it byte for byte.
//! Regenerate with `UPDATE_FIXTURE=1 cargo test -p ace-n-vm --test nft_payload_golden`.

use ace_n_vm::nft_runtime::STANDARD_UNIQUE721;
use ace_n_vm::svm::programs::{
    build_nft_create_collection_payload, build_nft_mint_unique_encrypted_payload, user_collection_id,
};
use serde_json::{json, Value};

const FIXTURE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/nft_mail_payloads.json");

#[test]
fn nft_mail_payloads_match_the_golden_fixture() {
    let creator = [0xA5u8; 32];
    let seed = [0xC1u8; 32];
    let collection = user_collection_id(&creator, &seed);
    let to = [0x7Eu8; 32];
    let commitment = [0x5Au8; 32];
    let envelope = br#"{"v":2,"ciphertext":"AAEC"}"#;
    let (flags, name, symbol, base_uri) = (0b110u16, "ACE Mail", "MAIL", "ace://mail/");
    let (item_flags, uri, binds, kind) = (1u8, "ace://vc-credential/5a5a", 0u8, "vc-credential");

    let create =
        build_nft_create_collection_payload(&collection, &seed, STANDARD_UNIQUE721, flags, name, symbol, base_uri);
    let mint =
        build_nft_mint_unique_encrypted_payload(&collection, &to, item_flags, uri, &commitment, binds, kind, envelope);
    let fixture = json!({
        "create_collection": {
            "creator": hex::encode(creator), "seed": hex::encode(seed),
            "collection_id": hex::encode(collection), "flags": flags, "name": name, "symbol": symbol,
            "base_uri": base_uri, "payload_hex": hex::encode(create),
        },
        "mint_unique_encrypted": {
            "collection_id": hex::encode(collection), "to": hex::encode(to), "item_flags": item_flags, "uri": uri,
            "content_commitment": hex::encode(commitment), "commitment_binds": binds, "kind": kind,
            "envelope_hex": hex::encode(envelope), "payload_hex": hex::encode(mint),
        },
    });
    if std::env::var_os("UPDATE_FIXTURE").is_some() {
        std::fs::write(FIXTURE, serde_json::to_string_pretty(&fixture).unwrap() + "\n").unwrap();
    }
    let stored: Value = serde_json::from_str(&std::fs::read_to_string(FIXTURE).unwrap()).unwrap();
    assert_eq!(stored, fixture, "regenerate with UPDATE_FIXTURE=1");
}
