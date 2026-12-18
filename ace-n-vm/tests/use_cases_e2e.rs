//! Use cases through the n-VM dispatcher: a real account key signs each
//! payload, a bad signature or a rejected instruction rolls the state back,
//! and the following read is what RPC serves.
//!
//! Private-note transfer and unshield need a STARK proof. A shield's opening
//! is public, but consensus still refuses it until that verifier is in the
//! build. The wallet-proof lifecycle is
//! `ace-engine/tests/private_note_redeem_lifecycle.rs` (`--features stark`).
//! Private-note settlement of a document is the PNS12 circuit, proved in
//! `ace-engine/tests/private_note_settlement.rs`. A full parent index, a full
//! facility index and a lineage walk past the visit budget are signed through
//! this same dispatcher in `graph::tests`.

use ace_engine::{
    admit_private_asset, execute_private_note_op, pn_escrow_balance, set_private_note_controls,
    PrivateNoteControls, RejectingPrivateNoteProofVerifier,
};
use ace_model::account::{Account, AccountId};
use ace_model::state_tree::StateTree;
use ace_n_vm::graph::{
    build_apply_credit_payload, build_create_document_payload, build_create_edge_payload,
    build_pledge_payload, build_register_schema_payload, build_release_pledge_payload,
    build_revoke_edge_payload, build_update_document_status_payload, builtin_schema_by_name,
    get_document, get_document_by_identity, get_edge, get_exposure, get_schema,
    list_documents_by_issuer, list_documents_by_subject, list_edges_by_parent, relation_id,
    DOC_STATUS_ACCEPTED, DOC_STATUS_FINANCED, DOC_STATUS_SETTLED, DOC_STATUS_VOIDED,
    EDGE_STATUS_REVOKED, REL_DOCUMENT_SUPERSEDES, REL_GENERIC_RELATED,
};
use ace_n_vm::nft_runtime::{
    self, get_collection, get_item, get_payload, list_nfts_by_owner, stored_envelope_len,
    COL_FLAG_BURNABLE, COL_FLAG_ENCRYPTED_ALLOWED, COL_FLAG_TRANSFERABLE,
    COMMITMENT_BINDS_ENVELOPE, ITEM_FLAG_BURNED, ITEM_FLAG_SOULBOUND, STANDARD_UNIQUE721,
};
use ace_n_vm::svm::programs::{
    build_nft_burn_payload, build_nft_create_collection_payload, build_nft_mint_unique_payload,
    build_nft_mint_unique_encrypted_payload, build_nft_transfer_payload,
    native_storage_surcharge_fee_for_payload, user_collection_id,
};
use ace_n_vm::NVm;
use ace_runtime::crypto::attestation::{auth_public_key_from_seed, make_credential};
use ace_runtime::types::attestation::{Attestation, Domain};
use ace_runtime::types::private_note::{
    compute_note_commitment, EncryptedNote, PrivateAssetId, PrivateNoteOp, PrivateOutput, Shield,
    PRIVATE_NOTE_VERSION,
};
use ace_runtime::types::transaction::Transaction;
use sha2::{Digest, Sha256};

fn seed(tag: u8) -> [u8; 32] {
    let mut out = [tag; 32];
    out[0] ^= 0xA5;
    out[31] ^= 0x5A;
    out
}

fn id_for(tag: u8) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"ACE-USE-CASE-ID-V1");
    hasher.update([tag]);
    hasher.finalize().into()
}

fn party(state: &mut StateTree, tag: u8) -> ([u8; 32], [u8; 32]) {
    let id = id_for(tag);
    let key = seed(tag);
    state.insert(Account::with_auth(
        AccountId::from_bytes(id),
        1_000_000,
        auth_public_key_from_seed(&key),
    ));
    (id, key)
}

fn signed(key: &[u8; 32], id: [u8; 32], payload: Vec<u8>) -> Transaction {
    let mut obj_hash = [0u8; 32];
    obj_hash.copy_from_slice(&Sha256::digest(&payload));
    let domain = Domain::new(1, 1);
    Transaction::new(
        payload,
        Attestation {
            obj_hash,
            idcom: id,
            domain,
            context_tag: [0u8; 16],
            credential: make_credential(key, &obj_hash, &id, &domain, &[0u8; 16]),
        },
    )
}

fn submit(
    state: &mut StateTree,
    vm: &NVm,
    key: &[u8; 32],
    id: [u8; 32],
    payload: Vec<u8>,
) -> Result<(), String> {
    vm.execute_transaction(state, &signed(key, id, payload), 1, 0)
        .map(|_| ())
        .map_err(|err| err.to_string())
}

fn issue(
    state: &mut StateTree,
    vm: &NVm,
    issuer: [u8; 32],
    key: &[u8; 32],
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
    submit(state, vm, key, issuer, payload).unwrap();
    id
}

fn document_payload(
    issuer: [u8; 32],
    subject: [u8; 32],
    schema_name: &str,
    doc_type: &str,
    legal_id: &str,
    number: &str,
    face: u128,
    base: u128,
    issued_at: u64,
) -> ([u8; 32], Vec<u8>) {
    let schema = builtin_schema_by_name("ace", schema_name, 1).unwrap();
    build_create_document_payload(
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
        issued_at,
        issued_at + 86_400,
        &[0xAB; 32],
        "",
    )
}

fn relate(parent: [u8; 32], child: [u8; 32], salt: u8) -> ([u8; 32], Vec<u8>) {
    let relation = relation_id(REL_GENERIC_RELATED.0, REL_GENERIC_RELATED.1, REL_GENERIC_RELATED.2);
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

#[test]
fn signed_commercial_paper_use_cases() {
    let mut state = StateTree::new();
    let vm = NVm::with_defaults();
    let (seller, seller_key) = party(&mut state, 1);
    let (buyer, buyer_key) = party(&mut state, 2);
    let (lender, lender_key) = party(&mut state, 3);
    let (stranger, stranger_key) = party(&mut state, 4);

    let invoice = issue(
        &mut state, &vm, seller, &seller_key, buyer, "invoice", "invoice", "VAT-1", "INV-1",
        1_000, 800,
    );
    let found = get_document_by_identity(&state, &seller, "VAT-1", "INV-1", "USD").unwrap();
    assert_eq!(found.doc_id, invoice);
    assert!(list_documents_by_issuer(&state, &seller)
        .iter()
        .any(|doc| doc.doc_id == invoice));
    let (_, duplicate) = document_payload(
        seller, buyer, "invoice", "invoice", "VAT-1", "INV-1", 1_000, 800, 1_700_000_001,
    );
    let err = submit(&mut state, &vm, &seller_key, seller, duplicate).unwrap_err();
    assert!(err.contains("identity"), "{err}");
    assert_eq!(get_document(&state, &invoice).unwrap().face_amount, 1_000);

    let forged = build_update_document_status_payload(&invoice, DOC_STATUS_VOIDED, &[0u8; 32]);
    let err = submit(&mut state, &vm, &buyer_key, seller, forged).unwrap_err();
    assert!(err.to_lowercase().contains("credential") || err.to_lowercase().contains("invalid"), "{err}");
    assert_eq!(get_document(&state, &invoice).unwrap().status, 0);

    let (schema_id, schema_payload) = build_register_schema_payload(
        "acme",
        "packing-list",
        1,
        r#"{"fields":["packages"]}"#,
        &[0u8; 32],
    );
    submit(&mut state, &vm, &seller_key, seller, schema_payload).unwrap();
    let custom = get_schema(&state, &schema_id).unwrap();
    let (packing, packing_payload) = build_create_document_payload(
        &custom.schema_id,
        custom.schema_version,
        &custom.schema_hash,
        &seller,
        &buyer,
        "packing-list",
        "VAT-1",
        "PKG-1",
        "USD",
        0,
        0,
        1_700_000_000,
        1_700_086_400,
        &[0xCD; 32],
        "",
    );
    submit(&mut state, &vm, &seller_key, seller, packing_payload).unwrap();
    assert_eq!(get_document(&state, &packing).unwrap().doc_number, "PKG-1");

    let shipment = issue(
        &mut state, &vm, seller, &seller_key, buyer, "document", "shipment", "VAT-1", "SHIP-1", 0, 0,
    );
    let buyer_note = issue(
        &mut state, &vm, buyer, &buyer_key, seller, "document", "note", "VAT-2", "NOTE-1", 1, 0,
    );
    let (_, junk) = relate(invoice, buyer_note, 0x01);
    let err = submit(&mut state, &vm, &buyer_key, buyer, junk).unwrap_err();
    assert!(err.contains("issuer of both"), "{err}");

    let (ship_edge, ship) = relate(invoice, shipment, 0x02);
    submit(&mut state, &vm, &seller_key, seller, ship).unwrap();
    submit(
        &mut state,
        &vm,
        &seller_key,
        seller,
        build_revoke_edge_payload(&ship_edge, &[0u8; 32]),
    )
    .unwrap();
    assert_eq!(get_edge(&state, &ship_edge).unwrap().status, EDGE_STATUS_REVOKED);
    assert!(list_edges_by_parent(&state, &invoice).is_empty());
    let (_, ship_again) = relate(invoice, shipment, 0x03);
    submit(&mut state, &vm, &seller_key, seller, ship_again).unwrap();

    let accept = build_update_document_status_payload(&invoice, DOC_STATUS_ACCEPTED, &[0u8; 32]);
    let err = submit(&mut state, &vm, &seller_key, seller, accept.clone()).unwrap_err();
    assert!(err.contains("not allowed"), "{err}");
    submit(&mut state, &vm, &buyer_key, buyer, accept).unwrap();
    assert_eq!(get_document(&state, &invoice).unwrap().status, DOC_STATUS_ACCEPTED);
    assert!(list_documents_by_subject(&state, &buyer)
        .iter()
        .any(|doc| doc.doc_id == invoice));

    let facility = issue(
        &mut state, &vm, lender, &lender_key, seller, "finance", "finance", "FIN-1", "FAC-1", 1_000, 0,
    );
    let (_, stranger_pledge) = build_pledge_payload(&invoice, &facility, 100, "USD", &[0x51; 32]);
    let err = submit(&mut state, &vm, &stranger_key, stranger, stranger_pledge).unwrap_err();
    assert!(err.contains("only the document issuer"), "{err}");

    let (pledge_id, pledge) = build_pledge_payload(&invoice, &facility, 600, "USD", &[0x52; 32]);
    submit(&mut state, &vm, &seller_key, seller, pledge).unwrap();
    assert_eq!(get_exposure(&state, &invoice).unwrap().financed_amount, 600);
    assert_eq!(get_document(&state, &invoice).unwrap().status, DOC_STATUS_FINANCED);

    let settle = build_update_document_status_payload(&invoice, DOC_STATUS_SETTLED, &[0u8; 32]);
    assert!(submit(&mut state, &vm, &buyer_key, buyer, settle.clone()).is_err());
    assert!(submit(&mut state, &vm, &seller_key, seller, settle).is_err());
    assert_eq!(get_document(&state, &invoice).unwrap().status, DOC_STATUS_FINANCED);

    let release = build_release_pledge_payload(&invoice, &pledge_id);
    let err = submit(&mut state, &vm, &seller_key, seller, release.clone()).unwrap_err();
    assert!(err.contains("financing document issuer"), "{err}");

    let credit = issue(
        &mut state, &vm, seller, &seller_key, buyer, "invoice", "credit", "VAT-1", "CN-1", 300, 0,
    );
    let (_, too_much) = build_apply_credit_payload(&invoice, &credit, 300, "USD", &[0x61; 32]);
    let err = submit(&mut state, &vm, &seller_key, seller, too_much).unwrap_err();
    assert!(err.contains("outstanding pledges"), "{err}");
    assert_eq!(get_exposure(&state, &invoice).unwrap().financing_base, 800);

    submit(&mut state, &vm, &lender_key, lender, release).unwrap();
    assert_eq!(get_edge(&state, &pledge_id).unwrap().status, EDGE_STATUS_REVOKED);
    assert_eq!(get_exposure(&state, &invoice).unwrap().financed_amount, 0);

    let (_, credit_payload) = build_apply_credit_payload(&invoice, &credit, 100, "USD", &[0x62; 32]);
    submit(&mut state, &vm, &seller_key, seller, credit_payload).unwrap();
    assert_eq!(get_exposure(&state, &invoice).unwrap().financing_base, 700);

    let settle = build_update_document_status_payload(&invoice, DOC_STATUS_SETTLED, &[0u8; 32]);
    submit(&mut state, &vm, &seller_key, seller, settle).unwrap();
    assert_eq!(get_document(&state, &invoice).unwrap().status, DOC_STATUS_SETTLED);
    assert_eq!(get_exposure(&state, &invoice).unwrap().financing_base, 0);

    let open = issue(
        &mut state, &vm, seller, &seller_key, buyer, "invoice", "invoice", "VAT-1", "INV-VOID", 50, 0,
    );
    submit(
        &mut state,
        &vm,
        &seller_key,
        seller,
        build_update_document_status_payload(&open, DOC_STATUS_VOIDED, &[0u8; 32]),
    )
    .unwrap();
    assert_eq!(get_document(&state, &open).unwrap().status, DOC_STATUS_VOIDED);
    assert_eq!(get_exposure(&state, &open).unwrap().financing_base, 0);

    let old = issue(
        &mut state, &vm, seller, &seller_key, buyer, "invoice", "invoice", "VAT-1", "INV-OLD", 40, 0,
    );
    let new = issue(
        &mut state, &vm, seller, &seller_key, buyer, "invoice", "invoice", "VAT-1", "INV-NEW", 40, 0,
    );
    let relation = relation_id(
        REL_DOCUMENT_SUPERSEDES.0,
        REL_DOCUMENT_SUPERSEDES.1,
        REL_DOCUMENT_SUPERSEDES.2,
    );
    let edge_schema = builtin_schema_by_name("ace", "edge", 1).unwrap();
    let (_, supersede) = build_create_edge_payload(
        &new,
        &old,
        &relation,
        REL_DOCUMENT_SUPERSEDES.0,
        REL_DOCUMENT_SUPERSEDES.1,
        REL_DOCUMENT_SUPERSEDES.2,
        &edge_schema.schema_id,
        1,
        &edge_schema.schema_hash,
        0,
        "USD",
        &[0u8; 32],
        &[0x91; 32],
    );
    submit(&mut state, &vm, &seller_key, seller, supersede).unwrap();
    assert_eq!(get_document(&state, &old).unwrap().status, DOC_STATUS_VOIDED);

    let left = issue(
        &mut state, &vm, seller, &seller_key, buyer, "document", "order", "VAT-1", "ORD-1", 0, 0,
    );
    let right = issue(
        &mut state, &vm, seller, &seller_key, buyer, "document", "order", "VAT-1", "ORD-2", 0, 0,
    );
    let (_, forward) = relate(left, right, 0x71);
    submit(&mut state, &vm, &seller_key, seller, forward).unwrap();
    let (_, backward) = relate(right, left, 0x72);
    let err = submit(&mut state, &vm, &seller_key, seller, backward).unwrap_err();
    assert!(err.contains("cycle"), "{err}");
}

#[test]
fn signed_nft_use_cases() {
    let mut state = StateTree::new();
    let vm = NVm::with_defaults();
    let (sender, sender_key) = party(&mut state, 1);
    let (recipient, recipient_key) = party(&mut state, 2);
    let (squatter, squatter_key) = party(&mut state, 3);

    let public_seed = [0x11u8; 32];
    let public_collection = user_collection_id(&sender, &public_seed);
    let public_flags = COL_FLAG_TRANSFERABLE | COL_FLAG_BURNABLE;
    let create_public = build_nft_create_collection_payload(
        &public_collection,
        &public_seed,
        STANDARD_UNIQUE721,
        public_flags,
        "ACE Site",
        "SITE",
        "ace://site/",
    );
    let err = submit(&mut state, &vm, &squatter_key, squatter, create_public.clone()).unwrap_err();
    assert!(err.contains("user_collection_id"), "{err}");
    submit(&mut state, &vm, &sender_key, sender, create_public).unwrap();

    let commitment = [0x5Au8; 32];
    let mint_public = build_nft_mint_unique_payload(
        &public_collection,
        &sender,
        0,
        "ace-site://alpha",
        &commitment,
        "ace-site/v1",
    );
    submit(&mut state, &vm, &sender_key, sender, mint_public).unwrap();
    assert_eq!(get_item(&state, &public_collection, 0).unwrap().owner_idcom, sender);
    assert_eq!(list_nfts_by_owner(&state, &sender).len(), 1);

    let transfer = build_nft_transfer_payload(&public_collection, &recipient, 0);
    submit(&mut state, &vm, &sender_key, sender, transfer).unwrap();
    assert_eq!(get_item(&state, &public_collection, 0).unwrap().owner_idcom, recipient);
    assert!(list_nfts_by_owner(&state, &sender).is_empty());
    assert_eq!(list_nfts_by_owner(&state, &recipient).len(), 1);

    let mail_seed = [0xC1u8; 32];
    let mail = user_collection_id(&sender, &mail_seed);
    let create_mail = build_nft_create_collection_payload(
        &mail,
        &mail_seed,
        STANDARD_UNIQUE721,
        COL_FLAG_BURNABLE | COL_FLAG_ENCRYPTED_ALLOWED,
        "ACE Mail",
        "MAIL",
        "ace://mail/",
    );
    submit(&mut state, &vm, &sender_key, sender, create_mail).unwrap();
    assert_eq!(get_collection(&state, &mail).unwrap().next_token_id, 0);

    let envelope = br#"{"v":3,"ciphertext":"sealed-for-the-recipient"}"#;
    let envelope_commitment: [u8; 32] = Sha256::digest(envelope).into();
    let mint_mail = build_nft_mint_unique_encrypted_payload(
        &mail,
        &recipient,
        0,
        "ace://message/hidden",
        &envelope_commitment,
        COMMITMENT_BINDS_ENVELOPE,
        "message",
        envelope,
    );
    let mut bad = envelope_commitment;
    bad[0] ^= 1;
    let mismatched = build_nft_mint_unique_encrypted_payload(
        &mail,
        &recipient,
        0,
        "ace://message/hidden",
        &bad,
        COMMITMENT_BINDS_ENVELOPE,
        "message",
        envelope,
    );
    let err = submit(&mut state, &vm, &sender_key, sender, mismatched).unwrap_err();
    assert!(err.contains("SHA-256(envelope)"), "{err}");
    assert!(get_item(&state, &mail, 0).is_none());
    submit(&mut state, &vm, &sender_key, sender, mint_mail).unwrap();
    let item = get_item(&state, &mail, 0).unwrap();
    assert_eq!(item.owner_idcom, recipient);
    assert_ne!(item.flags & ITEM_FLAG_SOULBOUND, 0);
    assert_eq!(get_payload(&state, &mail, 0).unwrap().envelope, envelope);
    assert_eq!(stored_envelope_len(&state, &mail, 0), envelope.len() as u64);
    assert_eq!(get_collection(&state, &mail).unwrap().next_token_id, 1);

    let move_mail = build_nft_transfer_payload(&mail, &sender, 0);
    let err = submit(&mut state, &vm, &recipient_key, recipient, move_mail).unwrap_err();
    assert!(err.contains("soulbound"), "{err}");

    let short = build_nft_burn_payload(&mail, 0, 1);
    assert_eq!(
        native_storage_surcharge_fee_for_payload(&short),
        nft_runtime::envelope_storage_fee(1)
    );
    let err = submit(&mut state, &vm, &recipient_key, recipient, short).unwrap_err();
    assert!(err.contains("does not match"), "{err}");
    assert_eq!(get_payload(&state, &mail, 0).unwrap().envelope, envelope);

    let burn = build_nft_burn_payload(&mail, 0, envelope.len() as u32);
    assert_eq!(
        native_storage_surcharge_fee_for_payload(&burn),
        nft_runtime::envelope_storage_fee(envelope.len())
    );
    submit(&mut state, &vm, &recipient_key, recipient, burn).unwrap();
    assert!(get_payload(&state, &mail, 0).is_none());
    assert_ne!(get_item(&state, &mail, 0).unwrap().flags & ITEM_FLAG_BURNED, 0);
    assert!(list_nfts_by_owner(&state, &recipient)
        .iter()
        .all(|entry| entry.collection_id != mail));
}

#[test]
fn private_note_shield_use_case() {
    let mut state = StateTree::new();
    let sender = AccountId::from_bytes(id_for(1));
    state.insert(Account::with_balance(sender, 1_000));
    let amount = 100u64;
    let asset = PrivateAssetId::NATIVE_ACE;
    let (owner_commitment, rho, rseed) = ([9u8; 32], [10u8; 32], [11u8; 32]);
    let commitment = compute_note_commitment(asset, amount, owner_commitment, rho, rseed);
    let op = PrivateNoteOp::Shield(Shield {
        from_idcom: sender.0,
        asset_id: asset,
        public_amount: amount,
        output: PrivateOutput {
            commitment,
            encrypted_notes: vec![EncryptedNote {
                recipient_hint: [0u8; 32],
                envelope_version: PRIVATE_NOTE_VERSION,
                envelope: b"invoice:INV-1".to_vec(),
            }],
        },
        owner_commitment,
        rho,
        rseed,
    });
    let verifier = RejectingPrivateNoteProofVerifier;
    let err = execute_private_note_op(&mut state, sender, [1u8; 32], op.clone(), &verifier, 1)
        .unwrap_err();
    assert!(err.to_string().contains("disabled"), "{err}");
    assert_eq!(state.get(&sender).unwrap().balance, 1_000);

    set_private_note_controls(
        &mut state,
        &PrivateNoteControls {
            authority: sender,
            enabled: true,
            shield_paused: false,
            transfer_paused: false,
            unshield_paused: false,
        },
    );
    admit_private_asset(&mut state, asset, true).unwrap();
    // Two separate rules meet here, and which one bites depends on the build.
    //
    // A shield never consults the proof verifier: it is a public operation, so
    // the opening is revealed rather than proven and shape validation
    // recomputes the commitment from the debited `public_amount`. The note's
    // value is bound by arithmetic the node redoes itself.
    //
    // A shield does require a build that can verify private-note spends at
    // all, or funds would enter a pool this node cannot police. Cargo feature
    // unification settles that differently for `-p ace-n-vm` and for
    // `--workspace`, so branch on the capability rather than on the build.
    let result = execute_private_note_op(&mut state, sender, [1u8; 32], op, &verifier, 1);
    if ace_engine::private_note::private_note_proofs_available() {
        result.expect("a shield reveals its opening and needs no proof");
        assert_eq!(state.get(&sender).unwrap().balance, 900);
        assert_eq!(pn_escrow_balance(&state, asset), 100);
        assert!(state.private_note_commitment_contains(&commitment.0));
    } else {
        let err = result.expect_err("a build that cannot verify spends must refuse a shield");
        assert!(err.to_string().contains("verifier"), "{err}");
        assert_eq!(state.get(&sender).unwrap().balance, 1_000);
        assert_eq!(pn_escrow_balance(&state, asset), 0);
        assert!(!state.private_note_commitment_contains(&commitment.0));
    }
}
