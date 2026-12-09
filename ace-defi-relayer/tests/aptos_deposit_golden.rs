//! Golden vectors for a client-side Aptos deposit id and withdrawal payload.
//!
//! Browser clients build the same bytes in TypeScript; this test builds them
//! with ACE's own functions and compares them to the fixture in `tests/fixtures/`. Regenerate with
//! `UPDATE_FIXTURE=1 cargo test -p ace-defi-relayer --test aptos_deposit_golden`.

use ace_defi::phase_b_egress::word32_deposit_id;
use serde_json::{json, Value};

const FIXTURE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/aptos_deposit.fixture.json"
);

fn h(b: &[u8]) -> String {
    format!("0x{}", hex::encode(b))
}

fn fixture() -> Value {
    let (intent, depositor, metadata, recipient) = ([0x11u8; 32], [0xD1u8; 32], [0x47u8; 32], [0xACu8; 32]);
    let vault = [0xCAu8; 32];
    let amount = 25_000_000u64;
    let deposit_id = word32_deposit_id("aptos", &vault, &intent, &depositor, &metadata, amount as u128, &recipient).unwrap();
    let (nonce, withdraw_amount, canonical, payee) = (9u64, 7_000_000u64, [0xC1u8; 32], [0x5Eu8; 32]);
    let payload = ace_defi::wire::build_oasset_withdraw_payload(
        nonce,
        intent,
        ace_defi::CanonicalAssetId(canonical),
        withdraw_amount,
        &ace_defi::ExternalAsset::AptosFa(metadata),
        &payee,
    )
    .unwrap();
    json!({
        "vault": h(&vault),
        "intent": h(&intent),
        "depositor": h(&depositor),
        "metadata": h(&metadata),
        "ace_recipient": h(&recipient),
        "amount": amount.to_string(),
        "deposit_id": h(&deposit_id),
        "withdraw_nonce": nonce.to_string(),
        "withdraw_amount": withdraw_amount.to_string(),
        "withdraw_canonical": h(&canonical),
        "withdraw_recipient": h(&payee),
        "withdraw_payload": h(&payload),
    })
}

#[test]
fn web_client_fixture_matches_aces_encodings() {
    let expected = fixture();
    if std::env::var("UPDATE_FIXTURE").as_deref() == Ok("1") {
        std::fs::write(FIXTURE, serde_json::to_string_pretty(&expected).unwrap() + "\n").unwrap();
    }
    let on_disk: Value = serde_json::from_slice(&std::fs::read(FIXTURE).expect("fixture file")).unwrap();
    assert_eq!(on_disk, expected, "fixture is stale; rerun with UPDATE_FIXTURE=1");
}
