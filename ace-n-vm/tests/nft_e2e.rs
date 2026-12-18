//! End-to-end: encrypted NFT payloads dispatched through the SVM engine.
//!
//! Creates the sender's collection, mints a sealed envelope to the recipient,
//! refuses a transfer and a burn that understates the envelope, then burns
//! with the stored length and reads the item back. Private-note settlement of
//! a document is the PNS12 circuit in `ace-engine/tests/private_note_settlement.rs`.

use ace_model::account::{Account, AccountId};
use ace_model::state_tree::StateTree;
use ace_n_vm::nft_runtime::{
    self, get_collection, get_item, get_payload, stored_envelope_len, COL_FLAG_BURNABLE,
    COL_FLAG_ENCRYPTED_ALLOWED, COMMITMENT_BINDS_ENVELOPE, ITEM_FLAG_BURNED, ITEM_FLAG_HAS_PAYLOAD,
    ITEM_FLAG_SOULBOUND, STANDARD_UNIQUE721,
};
use ace_n_vm::svm::engine::SvmEngine;
use ace_n_vm::svm::programs::{
    build_nft_burn_payload, build_nft_create_collection_payload,
    build_nft_mint_unique_encrypted_payload, build_nft_transfer_payload,
    native_storage_surcharge_fee_for_payload, user_collection_id,
};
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

fn run(state: &mut StateTree, engine: &SvmEngine, sender: [u8; 32], payload: Vec<u8>) -> Result<(), String> {
    engine
        .execute(state, &tx(sender, payload), 0)
        .map(|_| ())
        .map_err(|err| err.to_string())
}

#[test]
fn encrypted_nft_mint_transfer_and_burn_through_svm_engine() {
    let mut state = StateTree::new();
    let engine = SvmEngine::default();
    let sender = [0xA5u8; 32];
    let recipient = [0x7Eu8; 32];
    let squatter = [0xB6u8; 32];
    for id in [sender, recipient, squatter] {
        state.insert(Account::new(AccountId::from_bytes(id)));
    }

    let seed = [0xC1u8; 32];
    let collection = user_collection_id(&sender, &seed);
    let flags = COL_FLAG_BURNABLE | COL_FLAG_ENCRYPTED_ALLOWED;
    let create = build_nft_create_collection_payload(
        &collection,
        &seed,
        STANDARD_UNIQUE721,
        flags,
        "ACE Mail",
        "MAIL",
        "ace://mail/",
    );
    let err = run(&mut state, &engine, squatter, create.clone()).unwrap_err();
    assert!(err.contains("user_collection_id"), "{err}");
    assert!(get_collection(&state, &collection).is_none());
    run(&mut state, &engine, sender, create).unwrap();
    let col = get_collection(&state, &collection).unwrap();
    assert_eq!(col.authority, sender);
    assert_eq!(col.next_token_id, 0);
    assert_eq!(col.flags & COL_FLAG_ENCRYPTED_ALLOWED, COL_FLAG_ENCRYPTED_ALLOWED);

    let envelope = br#"{"v":3,"ciphertext":"sealed-for-the-recipient"}"#;
    let commitment: [u8; 32] = Sha256::digest(envelope).into();
    let mint = build_nft_mint_unique_encrypted_payload(
        &collection,
        &recipient,
        0,
        "ace://message/hidden",
        &commitment,
        COMMITMENT_BINDS_ENVELOPE,
        "message",
        envelope,
    );
    let mut bad_commitment = commitment;
    bad_commitment[0] ^= 1;
    let mismatched = build_nft_mint_unique_encrypted_payload(
        &collection,
        &recipient,
        0,
        "ace://message/hidden",
        &bad_commitment,
        COMMITMENT_BINDS_ENVELOPE,
        "message",
        envelope,
    );
    let err = run(&mut state, &engine, sender, mismatched).unwrap_err();
    assert!(err.contains("SHA-256(envelope)"), "{err}");
    run(&mut state, &engine, sender, mint).unwrap();

    let item = get_item(&state, &collection, 0).unwrap();
    assert_eq!(item.owner_idcom, recipient);
    assert_eq!(item.token_id, 0);
    assert_eq!(item.kind, "message");
    assert_eq!(item.content_commitment, commitment);
    assert_ne!(item.flags & ITEM_FLAG_SOULBOUND, 0);
    assert_ne!(item.flags & ITEM_FLAG_HAS_PAYLOAD, 0);
    assert_eq!(get_payload(&state, &collection, 0).unwrap().envelope, envelope);
    assert_eq!(stored_envelope_len(&state, &collection, 0), envelope.len() as u64);
    assert_eq!(get_collection(&state, &collection).unwrap().next_token_id, 1);

    let transfer = build_nft_transfer_payload(&collection, &sender, 0);
    let err = run(&mut state, &engine, recipient, transfer).unwrap_err();
    assert!(err.contains("soulbound"), "{err}");
    assert_eq!(get_item(&state, &collection, 0).unwrap().owner_idcom, recipient);

    let short = build_nft_burn_payload(&collection, 0, 1);
    assert_eq!(
        native_storage_surcharge_fee_for_payload(&short),
        nft_runtime::envelope_storage_fee(1)
    );
    let err = run(&mut state, &engine, recipient, short).unwrap_err();
    assert!(err.contains("does not match"), "{err}");
    assert_eq!(get_payload(&state, &collection, 0).unwrap().envelope, envelope);

    let burn = build_nft_burn_payload(&collection, 0, envelope.len() as u32);
    assert_eq!(
        native_storage_surcharge_fee_for_payload(&burn),
        nft_runtime::envelope_storage_fee(envelope.len())
    );
    let err = run(&mut state, &engine, sender, burn.clone()).unwrap_err();
    assert!(err.contains("not item owner"), "{err}");
    run(&mut state, &engine, recipient, burn).unwrap();
    assert!(get_payload(&state, &collection, 0).is_none());
    let burned = get_item(&state, &collection, 0).unwrap();
    assert_ne!(burned.flags & ITEM_FLAG_BURNED, 0);
    assert_eq!(burned.flags & ITEM_FLAG_HAS_PAYLOAD, 0);
    assert_eq!(get_collection(&state, &collection).unwrap().total_burned, 1);
}
