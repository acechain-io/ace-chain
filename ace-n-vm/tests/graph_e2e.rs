//! End-to-end: graph payloads dispatched through the SVM engine, then read
//! back from the same state tree.

use ace_model::account::{Account, AccountId};
use ace_model::state_tree::StateTree;
use ace_n_vm::graph::{
    self, build_apply_credit_payload, build_create_document_payload, build_create_edge_payload,
    build_pledge_payload, build_release_pledge_payload, build_revoke_edge_payload,
    build_update_document_status_payload, builtin_schema_by_name, get_document, get_edge,
    get_exposure, list_edges_by_parent, relation_id, DOC_STATUS_SETTLED, EDGE_STATUS_REVOKED,
    REL_GENERIC_RELATED,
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

fn run(state: &mut StateTree, engine: &SvmEngine, sender: [u8; 32], payload: Vec<u8>) -> Result<(), String> {
    engine
        .execute(state, &tx(sender, payload), 0)
        .map(|_| ())
        .map_err(|err| err.to_string())
}

fn issue(
    state: &mut StateTree,
    engine: &SvmEngine,
    issuer: [u8; 32],
    subject: [u8; 32],
    schema_name: &str,
    doc_type: &str,
    legal_id: &str,
    number: &str,
    face: u128,
    base: u128,
) -> [u8; 32] {
    let schema = builtin_schema_by_name("ace", schema_name, 1).unwrap();
    let (id, payload) = build_create_document_payload(
        &schema.schema_id,
        schema.schema_version,
        &schema.schema_hash,
        &issuer,
        &subject,
        doc_type,
        legal_id,
        number,
        "USD",
        face,
        base,
        1_700_000_000,
        1_700_086_400,
        &[0xAB; 32],
        "",
    );
    run(state, engine, issuer, payload).unwrap();
    id
}

fn relate(
    parent: [u8; 32],
    child: [u8; 32],
    salt: u8,
) -> ([u8; 32], Vec<u8>) {
    let relation = relation_id(
        REL_GENERIC_RELATED.0,
        REL_GENERIC_RELATED.1,
        REL_GENERIC_RELATED.2,
    );
    let schema = builtin_schema_by_name("ace", "edge", 1).unwrap();
    build_create_edge_payload(
        &parent,
        &child,
        &relation,
        REL_GENERIC_RELATED.0,
        REL_GENERIC_RELATED.1,
        REL_GENERIC_RELATED.2,
        &schema.schema_id,
        1,
        &schema.schema_hash,
        0,
        "USD",
        &[0u8; 32],
        &[salt; 32],
    )
}

/// Invoice, shipment, facility, pledge, credit and settlement, each submitted
/// as an SVM transaction and read back from the same state.
#[test]
fn commercial_paper_lifecycle_through_svm_engine() {
    let mut state = StateTree::new();
    let engine = SvmEngine::default();
    let seller = [0x11u8; 32];
    let buyer = [0x22u8; 32];
    let lender = [0x33u8; 32];
    let stranger = [0x44u8; 32];
    for id in [seller, buyer, lender, stranger] {
        state.insert(Account::new(AccountId::from_bytes(id)));
    }

    let invoice = issue(
        &mut state, &engine, seller, buyer, "invoice", "invoice", "VAT-1", "INV-1", 1_000, 800,
    );
    let shipment = issue(
        &mut state, &engine, seller, buyer, "document", "shipment", "VAT-1", "SHIP-1", 0, 0,
    );
    let buyer_note = issue(
        &mut state, &engine, buyer, seller, "document", "note", "VAT-2", "NOTE-1", 1, 0,
    );
    let (junk_edge, junk) = relate(invoice, buyer_note, 0x01);
    let err = run(&mut state, &engine, buyer, junk).unwrap_err();
    assert!(err.contains("issuer of both"), "{err}");
    assert!(get_edge(&state, &junk_edge).is_none());

    let (ship_edge, ship) = relate(invoice, shipment, 0x02);
    run(&mut state, &engine, seller, ship).unwrap();
    assert_eq!(list_edges_by_parent(&state, &invoice).len(), 1);
    run(
        &mut state,
        &engine,
        seller,
        build_revoke_edge_payload(&ship_edge, &[0u8; 32]),
    )
    .unwrap();
    assert_eq!(get_edge(&state, &ship_edge).unwrap().status, EDGE_STATUS_REVOKED);
    assert!(list_edges_by_parent(&state, &invoice).is_empty());
    let (ship_again, again_payload) = relate(invoice, shipment, 0x03);
    run(&mut state, &engine, seller, again_payload).unwrap();
    assert_eq!(get_edge(&state, &ship_again).unwrap().status, 0);

    let facility = issue(
        &mut state, &engine, lender, seller, "finance", "finance", "FIN-1", "FAC-1", 1_000, 0,
    );
    let (_, stranger_pledge) = build_pledge_payload(&invoice, &facility, 100, "USD", &[0x51; 32]);
    let err = run(&mut state, &engine, stranger, stranger_pledge).unwrap_err();
    assert!(err.contains("only the document issuer"), "{err}");

    let (pledge_id, pledge) = build_pledge_payload(&invoice, &facility, 600, "USD", &[0x52; 32]);
    run(&mut state, &engine, seller, pledge).unwrap();
    assert_eq!(get_exposure(&state, &invoice).unwrap().financed_amount, 600);
    assert_eq!(get_document(&state, &invoice).unwrap().status, graph::DOC_STATUS_FINANCED);

    let settle = build_update_document_status_payload(&invoice, DOC_STATUS_SETTLED, &[0u8; 32]);
    let err = run(&mut state, &engine, buyer, settle.clone()).unwrap_err();
    assert!(err.contains("not allowed"), "{err}");
    let err = run(&mut state, &engine, seller, settle).unwrap_err();
    assert!(err.contains("not allowed"), "{err}");
    assert_eq!(get_document(&state, &invoice).unwrap().status, graph::DOC_STATUS_FINANCED);

    let release = build_release_pledge_payload(&invoice, &pledge_id);
    let err = run(&mut state, &engine, seller, release.clone()).unwrap_err();
    assert!(err.contains("financing document issuer"), "{err}");
    assert_eq!(get_exposure(&state, &invoice).unwrap().financed_amount, 600);

    let credit = issue(
        &mut state, &engine, seller, buyer, "invoice", "credit", "VAT-1", "CN-1", 300, 0,
    );
    let (_, too_much_credit) = build_apply_credit_payload(&invoice, &credit, 300, "USD", &[0x61; 32]);
    let err = run(&mut state, &engine, seller, too_much_credit).unwrap_err();
    assert!(err.contains("outstanding pledges"), "{err}");
    assert_eq!(get_exposure(&state, &invoice).unwrap().financing_base, 800);

    run(&mut state, &engine, lender, release).unwrap();
    assert_eq!(get_edge(&state, &pledge_id).unwrap().status, EDGE_STATUS_REVOKED);
    assert_eq!(get_exposure(&state, &invoice).unwrap().financed_amount, 0);
    assert!(list_edges_by_parent(&state, &invoice)
        .iter()
        .all(|edge| edge.edge_id != pledge_id));

    let (_, credit_payload) = build_apply_credit_payload(&invoice, &credit, 100, "USD", &[0x62; 32]);
    run(&mut state, &engine, seller, credit_payload).unwrap();
    assert_eq!(get_exposure(&state, &invoice).unwrap().financing_base, 700);

    let settle = build_update_document_status_payload(&invoice, DOC_STATUS_SETTLED, &[0u8; 32]);
    run(&mut state, &engine, seller, settle).unwrap();
    assert_eq!(get_document(&state, &invoice).unwrap().status, DOC_STATUS_SETTLED);
    assert_eq!(get_exposure(&state, &invoice).unwrap().financing_base, 0);

    let left = issue(
        &mut state, &engine, seller, buyer, "document", "order", "VAT-1", "ORD-1", 0, 0,
    );
    let right = issue(
        &mut state, &engine, seller, buyer, "document", "order", "VAT-1", "ORD-2", 0, 0,
    );
    let (_, forward) = relate(left, right, 0x71);
    run(&mut state, &engine, seller, forward).unwrap();
    let (_, backward) = relate(right, left, 0x72);
    let err = run(&mut state, &engine, seller, backward).unwrap_err();
    assert!(err.contains("cycle"), "{err}");
}
