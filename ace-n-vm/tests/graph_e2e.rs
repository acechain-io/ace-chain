//! End-to-end: graph payloads dispatched through the SVM engine, then read
//! back from the same state tree.

use ace_model::account::{Account, AccountId};
use ace_model::state_tree::StateTree;
use ace_n_vm::graph::{
    self, build_create_document_payload, build_pledge_payload, builtin_schema_by_name,
    get_document, get_exposure,
};
use ace_n_vm::svm::engine::SvmEngine;
use ace_n_vm::vm::VmEngine;
use ace_runtime::crypto::TaggedSignature;
use ace_runtime::types::attestation::{Attestation, Domain};
use ace_runtime::types::transaction::Transaction;
use sha2::{Digest, Sha256};

fn tx(sender: [u8; 32], payload: Vec<u8>) -> Transaction {
    let mut obj_hash = [0u8; 32];
    obj_hash.copy_from_slice(&Sha256::digest(&payload));
    Transaction::new(
        payload,
        Attestation {
            obj_hash,
            idcom: sender,
            domain: Domain::new(1, 0),
            context_tag: [0u8; 16],
            credential: TaggedSignature::ed25519([0u8; 64]),
        },
    )
}

#[test]
fn graph_invoice_pledge_through_svm_engine() {
    let mut state = StateTree::new();
    let issuer = AccountId::from_bytes([0x11; 32]);
    let financier = AccountId::from_bytes([0x33; 32]);
    state.insert(Account::new(issuer));
    state.insert(Account::new(financier));

    let schema = builtin_schema_by_name("ace", "invoice", 1).unwrap();
    let (doc_id, create) = build_create_document_payload(
        &schema.schema_id,
        schema.schema_version,
        &schema.schema_hash,
        issuer.as_bytes(),
        &[0x22; 32],
        "invoice",
        "VAT-123",
        "INV-1",
        "EUR",
        1_000_000,
        800_000,
        1_700_000_000,
        1_700_086_400,
        &[0xaa; 32],
        "ace://invoice/INV-1",
    );

    let engine = SvmEngine::default();
    let receipt = engine
        .execute(&mut state, &tx(issuer.0, create), 0)
        .unwrap();
    assert!(receipt.success, "{:?}", receipt.error);

    let doc = get_document(&state, &doc_id).expect("document persisted");
    assert_eq!(doc.doc_number, "INV-1");
    assert_eq!(doc.currency, "EUR");
    assert_eq!(get_exposure(&state, &doc_id).unwrap().financed_amount, 0);

    let finance_schema = builtin_schema_by_name("ace", "finance", 1).unwrap();
    let (financing_doc, create_finance) = build_create_document_payload(
        &finance_schema.schema_id,
        finance_schema.schema_version,
        &finance_schema.schema_hash,
        financier.as_bytes(),
        &issuer.0,
        "finance",
        "FIN-1",
        "FAC-1",
        "EUR",
        0,
        0,
        1_700_000_000,
        1_700_086_400,
        &[0; 32],
        "",
    );
    let receipt = engine
        .execute(&mut state, &tx(financier.0, create_finance), 0)
        .unwrap();
    assert!(receipt.success, "{:?}", receipt.error);
    assert!(get_document(&state, &financing_doc).is_some());

    let (pledge_id, pledge) =
        build_pledge_payload(&doc_id, &financing_doc, 600_000, "EUR", &[0x44; 32]);
    let receipt = engine
        .execute(&mut state, &tx(issuer.0, pledge), 0)
        .unwrap();
    assert!(receipt.success, "{:?}", receipt.error);
    assert_eq!(
        get_exposure(&state, &doc_id).unwrap().financed_amount,
        600_000
    );

    let (_, too_much) = build_pledge_payload(&doc_id, &financing_doc, 300_000, "EUR", &[0x55; 32]);
    let err = engine
        .execute(&mut state, &tx(issuer.0, too_much), 0)
        .expect_err("over-capacity pledge must fail");
    assert!(
        err.to_string().contains("exceeds financing capacity"),
        "{err}"
    );
    assert_eq!(
        get_exposure(&state, &doc_id).unwrap().financed_amount,
        600_000
    );

    let edge = graph::get_edge(&state, &pledge_id).expect("pledge edge persisted");
    assert_eq!(edge.amount, 600_000);
    assert_eq!(edge.creator, issuer.0);
}
