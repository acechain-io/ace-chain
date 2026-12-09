//! Wire golden for `OP_BRIDGE_ADMIN` requests that already exist on chain.
//!
//! Adding the destination-profile kind must not change how any existing admin
//! request is encoded or decoded: historical blocks carry these payloads and are
//! replayed by every new node. Regenerate deliberately with `UPDATE_GOLDEN=1`.

use ace_defi::{
    build_bitcoin_system_payload, decode_bridge_admin_action, BridgeAdminAction, BridgeAdminRequest,
    ExternalAsset, ExternalChain, RiskConfig, RiskTier, BRIDGE_ADMIN_APPROVE_RELAYER,
    BRIDGE_ADMIN_MAP, BRIDGE_ADMIN_REGISTER, BRIDGE_ADMIN_SET_FLAGS, OP_BRIDGE_ADMIN,
};
use serde_json::{json, Value};

fn request(nonce: u64, kind: u8) -> BridgeAdminRequest {
    BridgeAdminRequest {
        nonce,
        kind,
        symbol: "oTRX".into(),
        decimals: 6,
        asset: ExternalAsset::Native(ExternalChain::Tron),
        external_decimals: 6,
        deposit_paused: false,
        withdraw_paused: true,
        mint_enabled: true,
        withdraw_enabled: false,
        risk_tier: RiskTier::Tier2,
        risk: RiskConfig::tier1_stablecoin(),
        relayer_pubkey_hex: if kind == BRIDGE_ADMIN_APPROVE_RELAYER { "ab".repeat(32) } else { String::new() },
    }
}

#[test]
fn existing_bridge_admin_payloads_are_frozen() {
    let mut actual = serde_json::Map::new();
    for (name, kind) in [
        ("set_flags", BRIDGE_ADMIN_SET_FLAGS),
        ("register", BRIDGE_ADMIN_REGISTER),
        ("map", BRIDGE_ADMIN_MAP),
        ("approve_relayer", BRIDGE_ADMIN_APPROVE_RELAYER),
    ] {
        let req = request(3, kind);
        let payload = build_bitcoin_system_payload(OP_BRIDGE_ADMIN, &req).unwrap();
        // Every legacy kind still decodes as a legacy request, to the same value.
        match decode_bridge_admin_action(&payload).unwrap() {
            BridgeAdminAction::Legacy(decoded) => assert_eq!(decoded, req, "{name}"),
            other => panic!("{name} decoded as {other:?}"),
        }
        actual.insert(name.into(), json!(format!("0x{}", hex::encode(&payload))));
    }
    let actual = Value::Object(actual);

    let path = format!("{}/tests/fixtures/bridge_admin_wire_golden.json", env!("CARGO_MANIFEST_DIR"));
    if std::env::var("UPDATE_GOLDEN").as_deref() == Ok("1") {
        std::fs::write(&path, serde_json::to_string_pretty(&actual).unwrap() + "\n").unwrap();
    }
    let expected: Value = serde_json::from_slice(&std::fs::read(&path).expect("golden fixture")).unwrap();
    assert_eq!(actual, expected, "an existing bridge admin payload changed its encoding");
}
