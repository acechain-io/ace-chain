//! Cross-language vectors for the Aptos vault (`ace-defi-contracts/aptos`).
//!
//! ACE's consensus code produces these encodings; the Move module must reproduce them. The vectors are
//! frozen in `tests/fixtures/aptos_move_vectors.json`, and this test also checks that the Move unit tests
//! contain every one of them verbatim, so a vector cannot change on one side only.
//! Regenerate with `UPDATE_GOLDEN=1`.

use ace_defi::phase_b_egress::*;
use serde_json::{json, Value};

const MOVE_TESTS: &str = include_str!("../../ace-defi-contracts/aptos/tests/vault_tests.move");

fn h(bytes: &[u8]) -> String {
    hex::encode(bytes)
}

fn vectors() -> Value {
    let domain = phase_b_destination_domain("aptos");
    let (block, state, wroot, droot) = ([1u8; 32], [2u8; 32], [3u8; 32], [4u8; 32]);
    // The Move tests run with Aptos chain id 4 and the module at the dev address 0xcafe.
    let (mut chain_word, mut vault_address) = ([0u8; 32], [0u8; 32]);
    chain_word[31] = 4;
    vault_address[30..].copy_from_slice(&[0xca, 0xfe]);
    let vault_id = phase_b_vault_id(&chain_word, &vault_address);
    let binding = ace_defi::PhaseBVaultBinding { ace_genesis_hash: [0x6E; 32], vault_id, ace_timestamp_ms: 5_000 };
    let header = phase_b_header_digest_for_destination(122_766, &domain, 1, 42, &block, &state, &wroot, &droot, &binding);
    let voter = [0xA0u8; 32];
    let (intent, depositor, token, recipient) = ([0x22u8; 32], [0x11u8; 32], [0x47u8; 32], [0xACu8; 32]);
    let deposit_id = word32_deposit_id("aptos", &vault_address, &intent, &depositor, &token, 25_000_000, &recipient).unwrap();
    let withdrawal_id = [0x77u8; 32];
    let payee = [0x55u8; 32];
    json!({
        "destination_domain": h(&domain),
        "vault_id": h(&vault_id),
        "header_digest": h(&header),
        "attestation_digest": h(&phase_b_attestation_digest(&header, &voter)),
        "deposit_id": h(&deposit_id),
        "deposit_leaf": h(&word32_deposit_leaf(&deposit_id, &token, &depositor, 25_000_000, &recipient)),
        "withdrawal_leaf": h(&word32_withdrawal_leaf(&withdrawal_id, &token, &payee, 7_000_000)),
    })
}

#[test]
fn the_move_vault_vectors_match_aces_encodings() {
    let actual = vectors();
    let path = format!("{}/tests/fixtures/aptos_move_vectors.json", env!("CARGO_MANIFEST_DIR"));
    if std::env::var("UPDATE_GOLDEN").as_deref() == Ok("1") {
        std::fs::write(&path, serde_json::to_string_pretty(&actual).unwrap() + "\n").unwrap();
    }
    let expected: Value = serde_json::from_slice(&std::fs::read(&path).expect("fixture")).unwrap();
    assert_eq!(actual, expected, "an encoding ACE produces for the Aptos vault changed");
    for (name, value) in expected.as_object().unwrap() {
        assert!(
            MOVE_TESTS.contains(value.as_str().unwrap()),
            "the Move tests do not contain the `{name}` vector {value}"
        );
    }
}
