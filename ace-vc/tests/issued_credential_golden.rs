//! Golden vector for an issued credential: fixed issuer key, subject, claims, times and salts.
//!
//! Issuers that sign credentials outside this crate (ace-sdk/vc, a Node service) must produce exactly this bundle from
//! the same inputs and salts, and wallets (ace-portal) must accept it. Both read the fixture in `tests/fixtures/`.
//! Regenerate with `UPDATE_FIXTURE=1 cargo test -p ace-vc --test issued_credential_golden`.

use ace_vc::{issue_credential, verify_credential, AceDid, ClaimEntry};
use ed25519_dalek::SigningKey;
use rand::SeedableRng;
use serde_json::{json, Value};

const FIXTURE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/issued_credential.fixture.json");

#[test]
fn issued_credential_matches_the_golden_fixture() {
    let issuer_seed = [0x31u8; 32];
    let issuer = SigningKey::from_bytes(&issuer_seed);
    let holder = AceDid::from_signing_key(&SigningKey::from_bytes(&[0x42u8; 32]));
    let claims: Vec<ClaimEntry> = [
        ("given_name", json!("Anna")),
        ("family_name", json!("Müller")),
        ("age_over_18", json!(true)),
        ("kyc_tier", json!(2)),
        ("resident_country", json!("CA")),
    ]
    .into_iter()
    .map(|(id, value)| ClaimEntry { id: id.into(), value })
    .collect();
    let (valid_from, valid_until) = ("2026-12-01T00:00:00Z", "2031-12-01T23:59:59Z");
    let (id, created) = ("urn:ace:vc:golden-1", "2026-12-01T00:00:00Z");

    let mut rng = rand::rngs::StdRng::seed_from_u64(11);
    let bundle =
        issue_credential(&issuer, &holder, &claims, valid_from, Some(valid_until), id, created, &mut rng).unwrap();
    verify_credential(&bundle.credential, "2027-01-01T00:00:00Z").unwrap();

    let fixture = json!({
        "issuer_seed_hex": hex::encode(issuer_seed),
        "subject_did": holder.as_str(),
        "claims": claims.iter().map(|c| json!({ "id": c.id, "value": c.value })).collect::<Vec<_>>(),
        "valid_from": valid_from,
        "valid_until": valid_until,
        "id": id,
        "created": created,
        "bundle": serde_json::to_value(&bundle).unwrap(),
    });
    if std::env::var_os("UPDATE_FIXTURE").is_some() {
        std::fs::create_dir_all(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures")).unwrap();
        std::fs::write(FIXTURE, serde_json::to_string_pretty(&fixture).unwrap() + "\n").unwrap();
    }
    let stored: Value = serde_json::from_str(&std::fs::read_to_string(FIXTURE).unwrap()).unwrap();
    assert_eq!(stored, fixture, "regenerate with UPDATE_FIXTURE=1");
}
