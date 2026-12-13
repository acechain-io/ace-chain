//! Golden wire vectors for the thin graph protocol.
//!
//! The TypeScript SDK (`ace-sdk/graph/test/golden.test.ts`) builds the same
//! cases from `tests/fixtures/graph_payloads.json`, so a wire change fails one
//! side. Set `GRAPH_GOLDEN_DUMP=1` to print a refreshed fixture.

use ace_n_vm::graph::{
    self, build_apply_credit_payload, build_create_document_payload, build_create_edge_payload,
    build_pledge_payload, build_register_schema_payload, build_release_pledge_payload,
    build_revoke_edge_payload, build_update_document_status_payload, builtin_schema_by_name,
};
use serde_json::json;

const ISSUER: [u8; 32] = [0x11; 32];
const SUBJECT: [u8; 32] = [0x22; 32];
const FINANCING: [u8; 32] = [0x33; 32];
const CREDIT: [u8; 32] = [0x55; 32];
const SALT: [u8; 32] = [0x44; 32];
const PAYLOAD_HASH: [u8; 32] = [0xaa; 32];
const REASON: [u8; 32] = [0x66; 32];
const REVOKE_REASON: [u8; 32] = [0x77; 32];

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn graph_wire_vectors_match_fixture() {
    let document = builtin_schema_by_name("ace", "document", 1).unwrap();
    let invoice = builtin_schema_by_name("ace", "invoice", 1).unwrap();
    let finance = builtin_schema_by_name("ace", "finance", 1).unwrap();
    let edge_schema = builtin_schema_by_name("ace", "edge", 1).unwrap();

    let (_, register) = build_register_schema_payload(
        "acme",
        "purchase-order",
        1,
        r#"{"schema":"acme.purchase-order","version":1}"#,
        &[0u8; 32],
    );
    let (doc_id, create_doc) = build_create_document_payload(
        &invoice.schema_id,
        invoice.schema_version,
        &invoice.schema_hash,
        &ISSUER,
        &SUBJECT,
        "invoice",
        "VAT-123",
        "INV-1",
        "USD",
        1_000_000,
        800_000,
        1_700_000_000,
        1_700_086_400,
        &PAYLOAD_HASH,
        "ace://invoice/INV-1",
    );
    let update = build_update_document_status_payload(&doc_id, graph::DOC_STATUS_ACCEPTED, &REASON);
    let (edge_id, create_edge) = build_create_edge_payload(
        &doc_id,
        &[0x99; 32],
        &graph::relation_id(
            graph::REL_GENERIC_RELATED.0,
            graph::REL_GENERIC_RELATED.1,
            graph::REL_GENERIC_RELATED.2,
        ),
        graph::REL_GENERIC_RELATED.0,
        graph::REL_GENERIC_RELATED.1,
        graph::REL_GENERIC_RELATED.2,
        &edge_schema.schema_id,
        edge_schema.schema_version,
        &edge_schema.schema_hash,
        0,
        "USD",
        &[0u8; 32],
        &SALT,
    );
    let revoke = build_revoke_edge_payload(&edge_id, &REVOKE_REASON);
    let (pledge_id, pledge) = build_pledge_payload(&doc_id, &FINANCING, 250_000, "USD", &SALT);
    let release = build_release_pledge_payload(&doc_id, &pledge_id);
    let (credit_id, credit) = build_apply_credit_payload(&doc_id, &CREDIT, 100_000, "USD", &SALT);

    let fixture = json!({
        "issuer_hex": hex(&ISSUER),
        "subject_hex": hex(&SUBJECT),
        "financing_id_hex": hex(&FINANCING),
        "credit_id_input_hex": hex(&CREDIT),
        "salt_hex": hex(&SALT),
        "payload_hash_hex": hex(&PAYLOAD_HASH),
        "reason_hex": hex(&REASON),
        "revoke_reason_hex": hex(&REVOKE_REASON),
        "document_schema_id": hex(&document.schema_id),
        "document_schema_hash": hex(&document.schema_hash),
        "invoice_schema_id": hex(&invoice.schema_id),
        "invoice_schema_hash": hex(&invoice.schema_hash),
        "finance_schema_id": hex(&finance.schema_id),
        "finance_schema_hash": hex(&finance.schema_hash),
        "edge_schema_id": hex(&edge_schema.schema_id),
        "edge_schema_hash": hex(&edge_schema.schema_hash),
        "schema_id": hex(&graph::schema_id("acme", "purchase-order", 1)),
        "relation_id": hex(&graph::relation_id(
            graph::REL_GENERIC_RELATED.0,
            graph::REL_GENERIC_RELATED.1,
            graph::REL_GENERIC_RELATED.2,
        )),
        "document_id": hex(&doc_id),
        "edge_id": hex(&edge_id),
        "pledge_id": hex(&pledge_id),
        "credit_id": hex(&credit_id),
        "register_schema_payload": hex(&register),
        "create_document_payload": hex(&create_doc),
        "update_status_payload": hex(&update),
        "create_edge_payload": hex(&create_edge),
        "revoke_edge_payload": hex(&revoke),
        "pledge_payload": hex(&pledge),
        "release_payload": hex(&release),
        "credit_payload": hex(&credit),
    });

    if std::env::var("GRAPH_GOLDEN_DUMP").is_ok() {
        println!("{}", serde_json::to_string_pretty(&fixture).unwrap());
        return;
    }
    let path = format!(
        "{}/tests/fixtures/graph_payloads.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let expected: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&path).expect("fixture exists")).unwrap();
    assert_eq!(fixture, expected);
}
