//! Golden vector for a trusted-issuer application with proof of possession (`0x61 / 0x0A`).
//!
//! Wallets build the possession message and the payload in TypeScript (ace-sdk/vc). This test builds both with the
//! engine's own encoders, checks that the engine accepts the transaction, and compares them to the fixture in
//! `tests/fixtures/`, which the SDK's tests read.
//! Regenerate with `UPDATE_FIXTURE=1 cargo test -p ace-engine --test vc_issuer_application_golden`.

use ace_engine::executor::{execute_transaction, ExecutionPolicy, TransactionOp};
use ace_engine::vc_issuer_registry::{get_issuer_application, issuer_application_possession_message};
use ace_model::account::{Account, AccountId};
use ace_model::state_tree::StateTree;
use ace_runtime::crypto::attestation::{auth_public_key_from_seed, make_credential};
use ace_runtime::crypto::sig_algo::{LocalSigningKey, SignatureAlgorithm};
use ace_runtime::types::attestation::{Attestation, Domain};
use ace_runtime::types::transaction::Transaction;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const FIXTURE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/vc_issuer_application.fixture.json");
const CHAIN_ID: u32 = 122_766;
const NONCE: u64 = 7;
const PROFILE: &str = r#"{"type":"bank","name":"Example Bank","domain":"bank.example.com","country":"CA"}"#;

#[test]
fn issuer_application_matches_the_golden_fixture() {
    let sender_seed = [0x21u8; 32];
    let applicant = AccountId::from_bytes([0xA7u8; 32]);
    let issuer_sk = LocalSigningKey::from_seed(&[0x55u8; 32], SignatureAlgorithm::Ed25519).unwrap();
    let issuer_pubkey: [u8; 32] = issuer_sk.public_key().bytes.as_slice().try_into().unwrap();

    let message = issuer_application_possession_message(CHAIN_ID, &applicant.0, PROFILE.as_bytes(), NONCE);
    let signature: [u8; 64] = issuer_sk.sign(&message).bytes.as_slice().try_into().unwrap();
    let payload = TransactionOp::VcApplyTrustedIssuer {
        nonce: NONCE,
        issuer_pubkey,
        profile: PROFILE.as_bytes().to_vec(),
        possession_signature: Some(signature),
    }
    .encode();

    // The engine accepts the transaction the fixture describes.
    let mut tree = StateTree::new();
    let mut account = Account::with_auth(applicant, 1_000_000, auth_public_key_from_seed(&sender_seed));
    account.nonce = NONCE;
    tree.insert(account);
    let obj_hash: [u8; 32] = Sha256::digest(&payload).into();
    let domain = Domain::new(CHAIN_ID, 0);
    let tx = Transaction::new(
        payload.clone(),
        Attestation {
            obj_hash,
            idcom: applicant.0,
            domain,
            context_tag: [0u8; 16],
            credential: make_credential(&sender_seed, &obj_hash, &applicant.0, &domain, &[0u8; 16]),
        },
    );
    execute_transaction(&mut tree, &tx, &ExecutionPolicy { founder_id_com: None }).unwrap();
    assert_eq!(get_issuer_application(&tree, &issuer_pubkey).unwrap().applicant, applicant.0);

    let fixture = json!({
        "chain_id": CHAIN_ID,
        "applicant_hex": hex::encode(applicant.0),
        "nonce": NONCE,
        "profile": PROFILE,
        "issuer_pubkey_hex": hex::encode(issuer_pubkey),
        "possession_message_hex": hex::encode(message),
        "possession_signature_hex": hex::encode(signature),
        "payload_hex": hex::encode(&payload),
    });
    if std::env::var_os("UPDATE_FIXTURE").is_some() {
        std::fs::write(FIXTURE, serde_json::to_string_pretty(&fixture).unwrap() + "\n").unwrap();
    }
    let stored: Value = serde_json::from_str(&std::fs::read_to_string(FIXTURE).unwrap()).unwrap();
    assert_eq!(stored, fixture, "regenerate with UPDATE_FIXTURE=1");
}
