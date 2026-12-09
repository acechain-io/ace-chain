use ace_engine::executor::{execute_block, execute_transaction, ExecutionPolicy, TransactionOp};
use ace_model::account::{Account, AccountId};
use ace_model::state_tree::StateTree;
use ace_runtime::crypto::attestation::{auth_public_key_from_seed, make_credential};
use ace_runtime::crypto::TaggedPubkey;
use ace_runtime::types::attestation::{Attestation, Domain};
use ace_runtime::types::transaction::Transaction;
use sha2::{Digest, Sha256};

fn make_tx(sender_id: [u8; 32], sender_seed: [u8; 32], payload: Vec<u8>) -> Transaction {
    let mut hasher = Sha256::new();
    hasher.update(&payload);
    let result = hasher.finalize();
    let mut obj_hash = [0u8; 32];
    obj_hash.copy_from_slice(&result);
    let domain = Domain::new(1, 0);

    Transaction::new(
        payload,
        Attestation {
            obj_hash,
            idcom: sender_id,
            domain,
            context_tag: [0u8; 16],
            credential: make_credential(&sender_seed, &obj_hash, &sender_id, &domain, &[0u8; 16]),
        },
    )
}

fn setup() -> (StateTree, AccountId, [u8; 32], AccountId, [u8; 32]) {
    let mut tree = StateTree::new();
    let alice = AccountId::from_bytes([1u8; 32]);
    let bob = AccountId::from_bytes([2u8; 32]);
    let alice_seed = make_auth_pubkey_seed(0x11);
    let bob_seed = make_auth_pubkey_seed(0x22);
    tree.insert(Account::with_auth(
        alice,
        10_000,
        auth_public_key_from_seed(&alice_seed),
    ));
    tree.insert(Account::with_auth(
        bob,
        5_000,
        auth_public_key_from_seed(&bob_seed),
    ));
    (tree, alice, alice_seed, bob, bob_seed)
}

fn make_auth_pubkey_seed(seed: u8) -> [u8; 32] {
    [seed; 32]
}

#[test]
fn execute_transfer_transaction() {
    let (mut tree, alice, alice_seed, bob, _) = setup();
    let op = TransactionOp::Transfer {
        nonce: 0,
        to: bob,
        amount: 100,
    };
    let tx = make_tx(alice.0, alice_seed, op.encode());

    let policy = ExecutionPolicy::default();
    let receipt = execute_transaction(&mut tree, &tx, &policy).unwrap();
    assert!(receipt.success);
    assert_eq!(tree.get(&alice).unwrap().balance, 9_900);
    assert_eq!(tree.get(&bob).unwrap().balance, 5_100);
}

#[test]
fn execute_create_account() {
    let (mut tree, _alice, _alice_seed, _, _) = setup();
    // Self-creation: sender == id_com (sender does not yet exist in tree)
    let new_id = AccountId::from_bytes([99u8; 32]);
    let new_seed = make_auth_pubkey_seed(0x44);
    let auth_pubkey = auth_public_key_from_seed(&new_seed);
    let op = TransactionOp::CreateAccount {
        nonce: 0,
        id_com: new_id,
        initial_credit: 0,
        auth_pubkey: auth_pubkey.clone(),
    };
    let tx = make_tx(new_id.0, new_seed, op.encode());

    let policy = ExecutionPolicy::default();
    let err = execute_transaction(&mut tree, &tx, &policy).expect_err("self-create is closed");
    let message = err.to_string();
    assert!(
        message.contains("ZK-ACE") || message.contains("not found"),
        "got: {message}"
    );
    assert!(!tree.contains(&new_id));
}

#[test]
fn execute_create_duplicate_account_fails() {
    let (mut tree, alice, alice_seed, bob, _) = setup();
    let op = TransactionOp::CreateAccount {
        nonce: 0,
        id_com: bob,
        initial_credit: 0,
        auth_pubkey: auth_public_key_from_seed(&make_auth_pubkey_seed(0x55)),
    };
    let tx = make_tx(alice.0, alice_seed, op.encode());

    let policy = ExecutionPolicy::default();
    let result = execute_transaction(&mut tree, &tx, &policy);
    assert!(result.is_err());
}

#[test]
fn execute_block_mixed_results() {
    let (mut tree, alice, alice_seed, bob, _) = setup();

    let txs = vec![
        // Valid transfer
        make_tx(
            alice.0,
            alice_seed,
            TransactionOp::Transfer {
                nonce: 0,
                to: bob,
                amount: 100,
            }
            .encode(),
        ),
        // Invalid: insufficient balance
        make_tx(
            alice.0,
            alice_seed,
            TransactionOp::Transfer {
                nonce: 1,
                to: bob,
                amount: 999_999,
            }
            .encode(),
        ),
        // Valid transfer
        make_tx(
            alice.0,
            alice_seed,
            TransactionOp::Transfer {
                nonce: 1,
                to: bob,
                amount: 50,
            }
            .encode(),
        ),
    ];

    let policy = ExecutionPolicy::default();
    let receipts = execute_block(&mut tree, &txs, &policy);
    assert_eq!(receipts.len(), 3);
    assert!(receipts[0].success);
    assert!(!receipts[1].success);
    assert!(receipts[1].error.is_some());
    assert!(receipts[2].success);

    assert_eq!(tree.get(&alice).unwrap().balance, 10_000 - 100 - 50);
}

#[test]
fn hfi_pay_claim_roundtrips_with_and_without_claim_zk() {
    use ace_engine::executor::HfiPayClaimZk;

    let claim = |claim_zk: Option<HfiPayClaimZk>| TransactionOp::HfiPayClaim {
        intent_id: [1u8; 32],
        destination: vec![2u8; 32],
        destination_auth: None,
        auth_commitment: [3u8; 32],
        claim_zk,
    };
    let zk = HfiPayClaimZk {
        identity_commitment: [5u8; 32],
        proof: vec![9, 8, 7],
    };
    for claim_zk in [None, Some(zk)] {
        match TransactionOp::decode(&claim(claim_zk.clone()).encode()).unwrap() {
            TransactionOp::HfiPayClaim {
                auth_commitment,
                claim_zk: decoded,
                ..
            } => {
                assert_eq!(auth_commitment, [3u8; 32]);
                assert_eq!(decoded, claim_zk);
            }
            _ => panic!("wrong op type"),
        }
    }

    // Without a STARK the payload keeps the pre-existing layout: it ends at
    // auth_commitment, and an unknown trailing flag is rejected.
    let legacy = claim(None).encode();
    assert!(legacy.ends_with(&[3u8; 32]));
    let mut unknown_flag = legacy.clone();
    unknown_flag.push(2);
    assert!(TransactionOp::decode(&unknown_flag).is_err());
}

#[test]
fn transaction_op_encode_decode_roundtrip() {
    let to = AccountId::from_bytes([42u8; 32]);
    let op = TransactionOp::Transfer {
        nonce: 7,
        to,
        amount: 12345,
    };
    let encoded = op.encode();
    let decoded = TransactionOp::decode(&encoded).unwrap();
    match decoded {
        TransactionOp::Transfer {
            nonce,
            to: t,
            amount: a,
        } => {
            assert_eq!(nonce, 7);
            assert_eq!(t, to);
            assert_eq!(a, 12345);
        }
        _ => panic!("wrong op type"),
    }

    let id = AccountId::from_bytes([77u8; 32]);
    let auth_pubkey = auth_public_key_from_seed(&make_auth_pubkey_seed(0x66));
    let op2 = TransactionOp::CreateAccount {
        nonce: 3,
        id_com: id,
        initial_credit: 50,
        auth_pubkey: auth_pubkey.clone(),
    };
    let encoded2 = op2.encode();
    let decoded2 = TransactionOp::decode(&encoded2).unwrap();
    match decoded2 {
        TransactionOp::CreateAccount {
            nonce,
            id_com,
            initial_credit,
            auth_pubkey: decoded_auth_pubkey,
        } => {
            assert_eq!(nonce, 3);
            assert_eq!(id_com, id);
            assert_eq!(initial_credit, 50);
            assert_eq!(decoded_auth_pubkey, auth_pubkey);
        }
        _ => panic!("wrong op type"),
    }
}

#[test]
fn create_account_rejects_zero_auth_pubkey() {
    let id = AccountId::from_bytes([7u8; 32]);
    let payload = TransactionOp::CreateAccount {
        nonce: 0,
        id_com: id,
        initial_credit: 0,
        auth_pubkey: TaggedPubkey::ed25519([0u8; 32]),
    }
    .encode();
    let result = TransactionOp::decode(&payload);
    assert!(result.is_err());
}

#[test]
fn invalid_opcode_rejected() {
    let result = TransactionOp::decode(&[0xFF, 0, 0]);
    assert!(result.is_err());
}

#[test]
fn empty_payload_rejected() {
    let result = TransactionOp::decode(&[]);
    assert!(result.is_err());
}

#[test]
fn state_root_changes_after_execution() {
    let (mut tree, alice, alice_seed, bob, _) = setup();
    let root_before = tree.compute_root();

    let op = TransactionOp::Transfer {
        nonce: 0,
        to: bob,
        amount: 1,
    };
    let tx = make_tx(alice.0, alice_seed, op.encode());
    let policy = ExecutionPolicy::default();
    execute_transaction(&mut tree, &tx, &policy).unwrap();

    let root_after = tree.compute_root();
    assert_ne!(root_before, root_after);
}

#[test]
fn replayed_transfer_nonce_is_rejected() {
    let (mut tree, alice, alice_seed, bob, _) = setup();
    let payload = TransactionOp::Transfer {
        nonce: 0,
        to: bob,
        amount: 100,
    }
    .encode();

    let first = make_tx(alice.0, alice_seed, payload.clone());
    let policy = ExecutionPolicy::default();
    execute_transaction(&mut tree, &first, &policy).unwrap();

    let replay = make_tx(alice.0, alice_seed, payload);
    let err = execute_transaction(&mut tree, &replay, &policy).unwrap_err();
    assert!(err.to_string().contains("invalid nonce"));
}

#[test]
fn presigned_skips_credential_but_rejects_bad_nonce() {
    use ace_engine::executor::execute_transaction_presigned;

    let (mut tree, alice, alice_seed, bob, _) = setup();
    let payload = TransactionOp::Transfer {
        nonce: 0,
        to: bob,
        amount: 100,
    }
    .encode();

    let first = make_tx(alice.0, alice_seed, payload.clone());
    let policy = ExecutionPolicy::default();
    execute_transaction(&mut tree, &first, &policy).unwrap();
    assert_eq!(tree.get(&alice).unwrap().nonce, 1);

    // Garbage credential: normal execute must reject.
    let mut forged = make_tx(alice.0, alice_seed, payload.clone());
    forged.attestation.credential.bytes = vec![0u8; 64];
    assert!(execute_transaction(&mut tree, &forged, &policy).is_err());

    // Presigned path trusts the caller and skips verify, but still enforces nonce.
    let err = execute_transaction_presigned(&mut tree, &forged, &policy).unwrap_err();
    assert!(
        err.to_string().contains("invalid nonce"),
        "presigned must still reject replayed nonce, got: {err}"
    );
    assert_eq!(tree.get(&alice).unwrap().balance, 9_900);
}

/// An already-sequenced payload neither
/// checks nor changes the account nonce, while the normal entries still do.
#[test]
fn sequenced_transfer_neither_checks_nor_changes_the_nonce() {
    use ace_engine::executor::{execute_sequenced_transaction, execute_transaction_presigned};
    use ace_engine::StateChange;

    let (mut tree, alice, alice_seed, bob, _) = setup();
    tree.get_mut(&alice).unwrap().nonce = 8;
    let policy = ExecutionPolicy::default();

    // The payload's nonce field (5) differs from the account nonce (8), and
    // the transaction carries no valid credential.
    let mut tx = make_tx(alice.0, alice_seed, TransactionOp::Transfer { nonce: 5, to: bob, amount: 100 }.encode());
    tx.attestation.credential.bytes = Vec::new();

    let receipt = execute_sequenced_transaction(&mut tree, &tx).unwrap();
    assert!(receipt.success);
    assert!(!receipt
        .state_changes
        .iter()
        .any(|change| matches!(change, StateChange::NonceIncrement { .. })));
    assert_eq!(tree.get(&alice).unwrap().nonce, 8);
    assert_eq!(tree.get(&alice).unwrap().balance, 9_900);
    assert_eq!(tree.get(&bob).unwrap().balance, 5_100);

    // The normal entry rejects the same payload's nonce and leaves the state alone.
    let err = execute_transaction_presigned(&mut tree, &tx, &policy).unwrap_err();
    assert!(err.to_string().contains("invalid nonce"), "{err}");
    assert_eq!(tree.get(&alice).unwrap().nonce, 8);
    assert_eq!(tree.get(&alice).unwrap().balance, 9_900);

    // With the matching nonce the normal entry consumes it.
    let current = make_tx(alice.0, alice_seed, TransactionOp::Transfer { nonce: 8, to: bob, amount: 100 }.encode());
    execute_transaction(&mut tree, &current, &policy).unwrap();
    assert_eq!(tree.get(&alice).unwrap().nonce, 9);

    // Only Transfer is an already-sequenced native payload here.
    let other = make_tx(alice.0, alice_seed, TransactionOp::SetAuthPubkey { nonce: 9, auth_pubkey: auth_public_key_from_seed(&alice_seed) }.encode());
    assert!(execute_sequenced_transaction(&mut tree, &other).is_err());
    assert_eq!(tree.get(&alice).unwrap().nonce, 9);
}

// ── Multi-key authentication tests ──

fn make_tx_ml_dsa(sender_id: [u8; 32], sender_seed: [u8; 32], payload: Vec<u8>) -> Transaction {
    use ace_runtime::crypto::attestation::make_credential_ml_dsa_44;
    let mut hasher = Sha256::new();
    hasher.update(&payload);
    let result = hasher.finalize();
    let mut obj_hash = [0u8; 32];
    obj_hash.copy_from_slice(&result);
    let domain = Domain::new(1, 0);

    Transaction::new(
        payload,
        Attestation {
            obj_hash,
            idcom: sender_id,
            domain,
            context_tag: [0u8; 16],
            credential: make_credential_ml_dsa_44(
                &sender_seed,
                &obj_hash,
                &sender_id,
                &domain,
                &[0u8; 16],
            ),
        },
    )
}

fn make_tx_slh(sender_id: [u8; 32], sender_seed: [u8; 32], payload: Vec<u8>) -> Transaction {
    use ace_runtime::crypto::attestation::make_credential_slh_dsa_sha2_128s;
    let mut hasher = Sha256::new();
    hasher.update(&payload);
    let result = hasher.finalize();
    let mut obj_hash = [0u8; 32];
    obj_hash.copy_from_slice(&result);
    let domain = Domain::new(1, 0);

    Transaction::new(
        payload,
        Attestation {
            obj_hash,
            idcom: sender_id,
            domain,
            context_tag: [0u8; 16],
            credential: make_credential_slh_dsa_sha2_128s(
                &sender_seed,
                &obj_hash,
                &sender_id,
                &domain,
                &[0u8; 16],
            ),
        },
    )
}

fn ml_dsa_pubkey_from_seed(seed: &[u8; 32]) -> TaggedPubkey {
    use ace_runtime::crypto::sig_algo::{LocalSigningKey, SignatureAlgorithm};
    LocalSigningKey::from_seed(seed, SignatureAlgorithm::MlDsa44)
        .unwrap()
        .public_key()
}

fn slh_pubkey_from_seed(seed: &[u8; 32]) -> TaggedPubkey {
    use ace_runtime::crypto::sig_algo::{LocalSigningKey, SignatureAlgorithm};
    LocalSigningKey::from_seed(seed, SignatureAlgorithm::SlhDsaSha2128s)
        .unwrap()
        .public_key()
}

#[test]
fn add_auth_key_success() {
    let (mut tree, alice, alice_seed, _bob, _) = setup();
    let ml_dsa_seed = [0x77u8; 32];
    let ml_dsa_pk = ml_dsa_pubkey_from_seed(&ml_dsa_seed);

    // Add ML-DSA-44 key to Alice's account (which uses Ed25519 primary key)
    let op = TransactionOp::AddAuthKey {
        nonce: 0,
        auth_pubkey: ml_dsa_pk.clone(),
    };
    let tx = make_tx(alice.0, alice_seed, op.encode());
    let policy = ExecutionPolicy::default();
    let receipt = execute_transaction(&mut tree, &tx, &policy).unwrap();
    assert!(receipt.success);

    // Verify the key was added
    let account = tree.get(&alice).unwrap();
    assert_eq!(account.auth_keys.len(), 1);
    assert_eq!(account.auth_keys[0], ml_dsa_pk);
    assert_eq!(account.nonce, 1);

    // Original primary key should be unchanged
    assert_eq!(account.auth_pubkey, auth_public_key_from_seed(&alice_seed));
}

#[test]
fn add_auth_key_duplicate_algorithm_rejected() {
    let (mut tree, alice, _alice_seed, _bob, _) = setup();

    // Alice already has Ed25519 primary key. Try adding another Ed25519 key.
    let another_ed_seed = [0x88u8; 32];
    let another_ed_pk = auth_public_key_from_seed(&another_ed_seed);
    let op = TransactionOp::AddAuthKey {
        nonce: 0,
        auth_pubkey: another_ed_pk,
    };
    let tx = make_tx(alice.0, make_auth_pubkey_seed(0x11), op.encode());
    let policy = ExecutionPolicy::default();
    let result = execute_transaction(&mut tree, &tx, &policy);
    assert!(result.is_err());
    assert!(
        result
            .unwrap_err()
            .to_string()
            .contains("primary key already uses"),
        "should reject duplicate algorithm"
    );
}

#[test]
fn add_auth_key_max_keys() {
    let alice = AccountId::from_bytes([1u8; 32]);
    let alice_seed = make_auth_pubkey_seed(0x11);
    let mut tree = StateTree::new();
    // Create alice with Ed25519 primary key
    tree.insert(Account::with_auth(
        alice,
        10_000,
        auth_public_key_from_seed(&alice_seed),
    ));

    // Manually add keys for Secp256k1 and HmacSha256 to fill up slots
    // (max 4 total = 1 primary + 3 additional)
    {
        let account = tree.get_mut(&alice).unwrap();
        account
            .add_auth_key(TaggedPubkey::secp256k1([0xAA; 33]))
            .unwrap();
        account
            .add_auth_key(TaggedPubkey::hmac_sha256([0xBB; 32]))
            .unwrap();
    }

    // Now add ML-DSA-44 (3rd additional = 4th total, should succeed)
    let ml_dsa_seed = [0xCC; 32];
    let ml_dsa_pk = ml_dsa_pubkey_from_seed(&ml_dsa_seed);
    let op = TransactionOp::AddAuthKey {
        nonce: 0,
        auth_pubkey: ml_dsa_pk,
    };
    let tx = make_tx(alice.0, alice_seed, op.encode());
    let policy = ExecutionPolicy::default();
    let result = execute_transaction(&mut tree, &tx, &policy);
    // Should fail because we already have 3 additional keys (total 4 = max)
    // The add_auth_key check: auth_keys.len() + 1 >= MAX_AUTH_KEYS (4)
    // auth_keys.len() = 2, 2 + 1 = 3, 3 >= 4 is false, so this should succeed
    // After adding: auth_keys.len() = 3, next would be 3 + 1 = 4 >= 4 = true, rejected
    assert!(result.is_ok());

    // Verify account now has 3 additional keys
    assert_eq!(tree.get(&alice).unwrap().auth_keys.len(), 3);
}

#[test]
fn set_auth_pubkey_rotates_by_algorithm() {
    let (mut tree, alice, _alice_seed, _bob, _) = setup();

    // First add an ML-DSA-44 key
    let ml_dsa_seed = [0x77u8; 32];
    let ml_dsa_pk = ml_dsa_pubkey_from_seed(&ml_dsa_seed);
    {
        let account = tree.get_mut(&alice).unwrap();
        account.add_auth_key(ml_dsa_pk.clone()).unwrap();
    }

    // Now rotate the Ed25519 key (primary) using SetAuthPubkey
    let new_ed_seed = [0x99u8; 32];
    let new_ed_pk = auth_public_key_from_seed(&new_ed_seed);
    let op = TransactionOp::SetAuthPubkey {
        nonce: 0,
        auth_pubkey: new_ed_pk.clone(),
    };
    let tx = make_tx(alice.0, make_auth_pubkey_seed(0x11), op.encode());
    let policy = ExecutionPolicy::default();
    let receipt = execute_transaction(&mut tree, &tx, &policy).unwrap();
    assert!(receipt.success);

    // Verify primary key was rotated
    let account = tree.get(&alice).unwrap();
    assert_eq!(account.auth_pubkey, new_ed_pk);
    // ML-DSA-44 key should be unchanged
    assert_eq!(account.auth_keys.len(), 1);
    assert_eq!(account.auth_keys[0], ml_dsa_pk);
}

#[test]
fn set_auth_pubkey_cannot_claim_an_unprovisioned_account() {
    let sender = AccountId::from_bytes([9u8; 32]);
    let mut tree = StateTree::new();
    tree.insert(Account::with_balance(sender, 1_000));

    let ml_dsa_seed = [0x5Au8; 32];
    let ml_dsa_pk = ml_dsa_pubkey_from_seed(&ml_dsa_seed);
    let op = TransactionOp::SetAuthPubkey {
        nonce: 0,
        auth_pubkey: ml_dsa_pk.clone(),
    };
    let tx = make_tx_ml_dsa(sender.0, ml_dsa_seed, op.encode());

    let policy = ExecutionPolicy::default();
    let error = execute_transaction(&mut tree, &tx, &policy)
        .expect_err("an unprovisioned account has no owner who can authorize a key install");
    assert!(matches!(
        error,
        ace_engine::error::EngineError::InvalidCredential(_)
    ));

    let account = tree.get(&sender).unwrap();
    assert!(account.auth_pubkey.is_zero());
    assert!(account.auth_keys.is_empty());
    assert!(!account.has_provisioned_auth_key());
}

#[test]
fn zk_auth_set_auth_pubkey_is_not_rejected_as_wrong_opcode() {
    use ace_runtime::types::transaction::ZkAuth;

    let sender = AccountId::from_bytes([9u8; 32]);
    let mut tree = StateTree::new();
    tree.insert(Account::with_balance(sender, 1_000));

    let ml_dsa_seed = [0x5Au8; 32];
    let ml_dsa_pk = ml_dsa_pubkey_from_seed(&ml_dsa_seed);
    let op = TransactionOp::SetAuthPubkey {
        nonce: 0,
        auth_pubkey: ml_dsa_pk,
    };
    let mut tx = make_tx_ml_dsa(sender.0, ml_dsa_seed, op.encode());
    tx.zk_auth = Some(ZkAuth {
        proof: vec![0x01],
        target: [0u8; 32],
        rp_com: [0x11; 32],
        nonce: 0,
    });

    let policy = ExecutionPolicy::default();
    let error = execute_transaction(&mut tree, &tx, &policy).expect_err("proof must be verified");
    let message = error.to_string();
    assert!(
        !message.contains("only permitted for Transfer operations"),
        "ZK-ACE must authorize SetAuthPubkey; got: {message}"
    );
    assert!(tree.get(&sender).unwrap().auth_pubkey.is_zero());
}

#[test]
fn add_auth_key_encode_decode_roundtrip() {
    let ml_dsa_pk = ml_dsa_pubkey_from_seed(&[0x55u8; 32]);
    let op = TransactionOp::AddAuthKey {
        nonce: 7,
        auth_pubkey: ml_dsa_pk.clone(),
    };
    let encoded = op.encode();
    let decoded = TransactionOp::decode(&encoded).unwrap();
    match decoded {
        TransactionOp::AddAuthKey { nonce, auth_pubkey } => {
            assert_eq!(nonce, 7);
            assert_eq!(auth_pubkey, ml_dsa_pk);
        }
        _ => panic!("wrong op type"),
    }
}

#[test]
fn add_slh_dsa_auth_key_success() {
    let (mut tree, alice, alice_seed, _bob, _) = setup();
    let slh_seed = [0x7Au8; 32];
    let slh_pk = slh_pubkey_from_seed(&slh_seed);

    let op = TransactionOp::AddAuthKey {
        nonce: 0,
        auth_pubkey: slh_pk.clone(),
    };
    let tx = make_tx(alice.0, alice_seed, op.encode());
    let policy = ExecutionPolicy::default();
    let receipt = execute_transaction(&mut tree, &tx, &policy).unwrap();
    assert!(receipt.success);

    let account = tree.get(&alice).unwrap();
    assert_eq!(account.auth_keys.len(), 1);
    assert_eq!(account.auth_keys[0], slh_pk);
    assert_eq!(
        account.auth_keys[0].algorithm,
        ace_runtime::crypto::sig_algo::SignatureAlgorithm::SlhDsaSha2128s
    );
}

#[test]
fn execute_transfer_authorized_by_slh_dsa_primary_key() {
    let alice = AccountId::from_bytes([0xA1; 32]);
    let bob = AccountId::from_bytes([0xB2; 32]);
    let slh_seed = [0x5Cu8; 32];
    let slh_pk = slh_pubkey_from_seed(&slh_seed);

    let mut tree = StateTree::new();
    tree.insert(Account::with_auth(alice, 10_000, slh_pk));
    tree.insert(Account::with_balance(bob, 1_000));

    let op = TransactionOp::Transfer {
        nonce: 0,
        to: bob,
        amount: 250,
    };
    let tx = make_tx_slh(alice.0, slh_seed, op.encode());
    let policy = ExecutionPolicy::default();
    let receipt = execute_transaction(&mut tree, &tx, &policy).unwrap();
    assert!(receipt.success);
    assert_eq!(tree.get(&alice).unwrap().balance, 9_750);
    assert_eq!(tree.get(&bob).unwrap().balance, 1_250);
}

#[test]
fn execute_transfer_rejects_stripped_slh_dsa_credential() {
    let alice = AccountId::from_bytes([0xA1; 32]);
    let bob = AccountId::from_bytes([0xB2; 32]);
    let slh_seed = [0x5Cu8; 32];
    let slh_pk = slh_pubkey_from_seed(&slh_seed);

    let mut tree = StateTree::new();
    tree.insert(Account::with_auth(alice, 10_000, slh_pk));
    tree.insert(Account::with_balance(bob, 1_000));

    let op = TransactionOp::Transfer {
        nonce: 0,
        to: bob,
        amount: 250,
    };
    let tx = make_tx_slh(alice.0, slh_seed, op.encode()).stripped_for_gossip();
    assert!(tx.is_credential_stripped());

    let policy = ExecutionPolicy::default();
    let err = execute_transaction(&mut tree, &tx, &policy).expect_err("stripped must fail");
    assert!(matches!(
        err,
        ace_engine::error::EngineError::InvalidCredential(_)
    ));
    assert_eq!(tree.get(&alice).unwrap().balance, 10_000);
}

#[test]
fn add_auth_key_slh_encode_decode_roundtrip() {
    let slh_pk = slh_pubkey_from_seed(&[0x55u8; 32]);
    let op = TransactionOp::AddAuthKey {
        nonce: 3,
        auth_pubkey: slh_pk.clone(),
    };
    let encoded = op.encode();
    let decoded = TransactionOp::decode(&encoded).unwrap();
    match decoded {
        TransactionOp::AddAuthKey { nonce, auth_pubkey } => {
            assert_eq!(nonce, 3);
            assert_eq!(auth_pubkey, slh_pk);
            assert_eq!(auth_pubkey.to_wire_bytes().len(), 3 + 32);
        }
        _ => panic!("wrong op type"),
    }
}

/// Portal `buildSetAuthPubkeyPayload` appends `TaggedPubkey::to_wire_bytes()` (not raw 1312).
#[test]
fn set_auth_pubkey_decodes_ml_dsa_wire_after_nonce() {
    let ml_dsa_pk = ml_dsa_pubkey_from_seed(&[0x55u8; 32]);
    let nonce = 42u64;
    let wire = ml_dsa_pk.to_wire_bytes();
    assert_eq!(wire.len(), 1315);

    let mut payload = Vec::with_capacity(9 + wire.len());
    payload.push(0x03);
    payload.extend_from_slice(&nonce.to_le_bytes());
    payload.extend_from_slice(&wire);

    let decoded = TransactionOp::decode(&payload).unwrap();
    match decoded {
        TransactionOp::SetAuthPubkey {
            nonce: n,
            auth_pubkey,
        } => {
            assert_eq!(n, nonce);
            assert_eq!(auth_pubkey, ml_dsa_pk);
        }
        _ => panic!("wrong op type"),
    }
}

#[test]
fn set_auth_pubkey_replay_nonce_is_rejected() {
    let (mut tree, alice, alice_seed, _bob, _) = setup();
    let new_ed_pk = auth_public_key_from_seed(&[0x99; 32]);
    let payload = TransactionOp::SetAuthPubkey {
        nonce: 0,
        auth_pubkey: new_ed_pk,
    }
    .encode();

    let first = make_tx(alice.0, alice_seed, payload.clone());
    let policy = ExecutionPolicy::default();
    execute_transaction(&mut tree, &first, &policy).expect("first key rotation");
    assert_eq!(tree.get(&alice).unwrap().nonce, 1);

    let replay = make_tx(alice.0, [0x99; 32], payload);
    let err = execute_transaction(&mut tree, &replay, &policy).expect_err("replay should fail");
    assert!(err.to_string().contains("invalid nonce"));
}

#[test]
fn provisioned_account_auth_updates_require_current_key_signature() {
    let (mut tree, alice, _alice_seed, _bob, _) = setup();
    let ml_dsa_seed = [0x77u8; 32];
    let ml_dsa_pk = ml_dsa_pubkey_from_seed(&ml_dsa_seed);
    let tx = make_tx_ml_dsa(
        alice.0,
        ml_dsa_seed,
        TransactionOp::AddAuthKey {
            nonce: 0,
            auth_pubkey: ml_dsa_pk,
        }
        .encode(),
    );

    let policy = ExecutionPolicy::default();
    let err = execute_transaction(&mut tree, &tx, &policy)
        .expect_err("new-key signature must be rejected");
    assert!(err.to_string().contains("invalid credential"));
}

// ── ApproveValidator founder gate (execution layer) ──

fn candidate_authorization() -> ace_engine::executor::CandidateAuthorization {
    ace_engine::executor::CandidateAuthorization {
        expires_at_slot: 99,
        signature: ace_runtime::crypto::sig_algo::TaggedSignature::ed25519([0x33; 64]),
    }
}

fn approve_validator_payload(candidate: AccountId, nonce: u64, signing_pubkey: Vec<u8>) -> Vec<u8> {
    TransactionOp::ApproveValidator {
        nonce,
        candidate_id_com: candidate,
        authorization: candidate_authorization(),
        signing_pubkey,
        kem_key: None,
    }
    .encode()
}

#[test]
fn approve_validator_rejected_when_founder_not_configured_at_execution() {
    let founder_seed = make_auth_pubkey_seed(0xF0);
    let founder = AccountId::from_bytes([0xF0; 32]);
    let mut tree = StateTree::new();
    tree.insert(Account::with_auth(
        founder,
        1_000,
        auth_public_key_from_seed(&founder_seed),
    ));

    let candidate = AccountId::from_bytes([0xC0; 32]);
    let tx = make_tx(
        founder.0,
        founder_seed,
        approve_validator_payload(candidate, 0, vec![0xAB; 32]),
    );
    let policy = ExecutionPolicy::default();

    let err = execute_transaction(&mut tree, &tx, &policy).unwrap_err();
    assert!(err.to_string().contains("disabled"));
}

#[test]
fn approve_validator_rejected_for_non_founder_at_execution() {
    let founder = AccountId::from_bytes([0xF0; 32]);
    let impostor_seed = make_auth_pubkey_seed(0x11);
    let impostor = AccountId::from_bytes([0x11; 32]);
    let mut tree = StateTree::new();
    tree.insert(Account::with_auth(
        impostor,
        1_000,
        auth_public_key_from_seed(&impostor_seed),
    ));

    let candidate = AccountId::from_bytes([0xC0; 32]);
    let tx = make_tx(
        impostor.0,
        impostor_seed,
        approve_validator_payload(candidate, 0, vec![0xAB; 32]),
    );
    let policy = ExecutionPolicy {
        founder_id_com: Some(founder),
    };

    let err = execute_transaction(&mut tree, &tx, &policy).unwrap_err();
    assert!(err.to_string().contains("not the founder"));
}

#[test]
fn approve_validator_founders_nonce_consumed_at_execution() {
    let founder_seed = make_auth_pubkey_seed(0xF0);
    let founder = AccountId::from_bytes([0xF0; 32]);
    let mut tree = StateTree::new();
    tree.insert(Account::with_auth(
        founder,
        1_000,
        auth_public_key_from_seed(&founder_seed),
    ));

    let candidate = AccountId::from_bytes([0xC0; 32]);
    let tx = make_tx(
        founder.0,
        founder_seed,
        approve_validator_payload(candidate, 0, vec![0xAB; 32]),
    );
    let policy = ExecutionPolicy {
        founder_id_com: Some(founder),
    };
    let receipt = execute_transaction(&mut tree, &tx, &policy).unwrap();
    assert!(receipt.success);
    assert_eq!(tree.get(&founder).unwrap().nonce, 1);
}

fn exit_validator_payload(target: AccountId, nonce: u64) -> Vec<u8> {
    TransactionOp::ExitValidator {
        nonce,
        target_id_com: target,
    }
    .encode()
}

#[test]
fn exit_validator_allows_self_exit_at_execution() {
    let seed = make_auth_pubkey_seed(0xC0);
    let target = AccountId::from_bytes([0xC0; 32]);
    let mut tree = StateTree::new();
    tree.insert(Account::with_auth(
        target,
        1_000,
        auth_public_key_from_seed(&seed),
    ));
    let tx = make_tx(target.0, seed, exit_validator_payload(target, 0));
    let policy = ExecutionPolicy {
        founder_id_com: Some(AccountId::from_bytes([0xF0; 32])),
    };
    let receipt = execute_transaction(&mut tree, &tx, &policy).unwrap();
    assert!(receipt.success);
    assert_eq!(tree.get(&target).unwrap().nonce, 1);
}

#[test]
fn exit_validator_rejects_unrelated_third_party() {
    let founder = AccountId::from_bytes([0xF0; 32]);
    let impostor_seed = make_auth_pubkey_seed(0x11);
    let impostor = AccountId::from_bytes([0x11; 32]);
    let target = AccountId::from_bytes([0xC0; 32]);
    let mut tree = StateTree::new();
    tree.insert(Account::with_auth(
        impostor,
        1_000,
        auth_public_key_from_seed(&impostor_seed),
    ));
    let tx = make_tx(
        impostor.0,
        impostor_seed,
        exit_validator_payload(target, 0),
    );
    let policy = ExecutionPolicy {
        founder_id_com: Some(founder),
    };
    let err = execute_transaction(&mut tree, &tx, &policy).unwrap_err();
    assert!(err.to_string().contains("neither the target nor the founder"));
}

#[test]
fn anonymous_private_note_candidate_needs_no_account_credential() {
    use ace_engine::executor::{
        execute_private_note_block_with_verifier, ExecutionPolicy, TransactionOp, ANONYMOUS_SPENDER,
    };
    use ace_engine::RejectingPrivateNoteProofVerifier;
    use ace_runtime::types::private_note::*;

    let transfer = PrivateNoteOp::Transfer(PrivateTransfer {
        asset_id: PrivateAssetId::NATIVE_ACE,
        inputs: vec![
            PrivateInput {
                nullifier: Nullifier([0x21; 32]),
                merkle_root: [0u8; 32],
            },
            PrivateInput {
                nullifier: Nullifier([0x22; 32]),
                merkle_root: [0u8; 32],
            },
        ],
        outputs: vec![
            PrivateOutput {
                commitment: NoteCommitment([0x31; 32]),
                encrypted_notes: vec![EncryptedNote {
                    recipient_hint: [0u8; 32],
                    envelope_version: PRIVATE_NOTE_VERSION,
                    envelope: vec![1],
                }],
            },
            PrivateOutput {
                commitment: NoteCommitment([0x32; 32]),
                encrypted_notes: vec![EncryptedNote {
                    recipient_hint: [0u8; 32],
                    envelope_version: PRIVATE_NOTE_VERSION,
                    envelope: vec![1],
                }],
            },
        ],
        fee: PRIVATE_NOTE_FEE,
        proof: PrivateNoteProof {
            system: PrivateNoteProofSystem::ZkAceCircleStark,
            circuit_id: PRIVATE_NOTE_ZKACE_STARK_CIRCUIT_ID,
            batch_id: None,
            proof: vec![1],
        },
        policy_pseudonym: [0u8; 32],
        attribute_gate: [0u8; 32],
        policy_epoch: 0,
        operation_class: 0,
        trusted_issuer_root: [0u8; 32],
    });
    let payload = TransactionOp::PrivateNote { op: transfer }.encode();
    let mut obj_hash = [0u8; 32];
    obj_hash.copy_from_slice(&Sha256::digest(&payload));
    let domain = Domain::new(1, 0);
    let tx = Transaction::new(
        payload,
        Attestation {
            obj_hash,
            idcom: ANONYMOUS_SPENDER,
            domain,
            context_tag: [0u8; 16],
            credential: ace_runtime::crypto::TaggedSignature::ed25519([0xBB; 64]),
        },
    );

    let mut state = StateTree::new();
    let receipts = execute_private_note_block_with_verifier(
        &mut state,
        &[tx],
        &ExecutionPolicy::default(),
        &RejectingPrivateNoteProofVerifier,
        1,
    );
    let error = receipts[0].error.clone().unwrap_or_default();
    assert!(
        !error.contains("credential")
            && !error.contains("account not found")
            && !error.contains("AccountNotFound"),
        "anonymous spend must not fail credential lookup: {error}"
    );
    assert!(
        error.contains("disabled by consensus") || error.contains("PrivateNote"),
        "{error}"
    );
}

// ── OP_VC_TRUSTED_ISSUER founder gate + registry mutation ──

fn vc_register_payload(issuer: [u8; 32], nonce: u64) -> Vec<u8> {
    TransactionOp::VcRegisterTrustedIssuer {
        nonce,
        issuer_pubkey: issuer,
        valid_from_slot: 0,
        valid_until_slot: 0,
    }
    .encode()
}

#[test]
fn vc_trusted_issuer_roundtrip_encode_decode() {
    let op = TransactionOp::VcSetAssetVcGate {
        nonce: 3,
        asset: [0xAC; 32],
        required: true,
        spend_kind: 1,
        operation_class: 1,
        allowed_gate: [0x42; 32],
    };
    let decoded = TransactionOp::decode(&op.encode()).unwrap();
    match decoded {
        TransactionOp::VcSetAssetVcGate {
            nonce,
            asset,
            required,
            spend_kind,
            operation_class,
            allowed_gate,
        } => {
            assert_eq!(nonce, 3);
            // The kind survives the round trip: a template filed for one kind
            // must not be readable as the other's.
            assert_eq!(spend_kind, 1);
            assert_eq!(asset, [0xAC; 32]);
            assert!(required);
            assert_eq!(operation_class, 1);
            assert_eq!(allowed_gate, [0x42; 32]);
        }
        _ => panic!("unexpected op"),
    }
}

#[test]
fn vc_trusted_issuer_rejected_for_non_founder() {
    let founder = AccountId::from_bytes([0xF0; 32]);
    let impostor_seed = make_auth_pubkey_seed(0x11);
    let impostor = AccountId::from_bytes([0x11; 32]);
    let mut tree = StateTree::new();
    tree.insert(Account::with_auth(
        impostor,
        1_000,
        auth_public_key_from_seed(&impostor_seed),
    ));
    let tx = make_tx(
        impostor.0,
        impostor_seed,
        vc_register_payload([0x55; 32], 0),
    );
    let policy = ExecutionPolicy {
        founder_id_com: Some(founder),
    };
    let err = execute_transaction(&mut tree, &tx, &policy).unwrap_err();
    assert!(err.to_string().contains("not the founder"));
}

#[test]
fn vc_trusted_issuer_founder_registers_and_queries() {
    let founder_seed = make_auth_pubkey_seed(0xF0);
    let founder = AccountId::from_bytes([0xF0; 32]);
    let mut tree = StateTree::new();
    tree.insert(Account::with_auth(
        founder,
        1_000,
        auth_public_key_from_seed(&founder_seed),
    ));
    let issuer = [0x55u8; 32];
    let tx = make_tx(founder.0, founder_seed, vc_register_payload(issuer, 0));
    let policy = ExecutionPolicy {
        founder_id_com: Some(founder),
    };
    let receipt = execute_transaction(&mut tree, &tx, &policy).unwrap();
    assert!(receipt.success);
    assert_eq!(tree.get(&founder).unwrap().nonce, 1);
    assert!(ace_engine::is_trusted_issuer(&tree, &issuer, 0));
}

/// A VC attestation registration is authorized by the issuer's signature over
/// `(leaf, issuer, valid_until_slot)`, and the op is deliberately not
/// founder-gated — so the signature is a bearer token any observer can
/// resubmit from their own account. Revocation must therefore be permanent for
/// that leaf, or it lasts only until someone replays the original transaction.
#[test]
fn revoked_vc_attestation_cannot_be_reinstated_by_replay() {
    use ace_runtime::crypto::sig_algo::{LocalSigningKey, SignatureAlgorithm};

    let founder_seed = make_auth_pubkey_seed(0xF0);
    let founder = AccountId::from_bytes([0xF0; 32]);
    let attacker_seed = make_auth_pubkey_seed(0xA1);
    let attacker = AccountId::from_bytes([0xA1; 32]);

    let mut tree = StateTree::new();
    tree.insert(Account::with_auth(
        founder,
        1_000,
        auth_public_key_from_seed(&founder_seed),
    ));
    tree.insert(Account::with_auth(
        attacker,
        1_000,
        auth_public_key_from_seed(&attacker_seed),
    ));
    let policy = ExecutionPolicy {
        founder_id_com: Some(founder),
    };

    let issuer_sk = LocalSigningKey::from_seed(&[0x55u8; 32], SignatureAlgorithm::Ed25519).unwrap();
    let issuer_pk: [u8; 32] = issuer_sk.public_key().bytes.as_slice().try_into().unwrap();
    let reg_issuer = TransactionOp::VcRegisterTrustedIssuer {
        nonce: 0,
        issuer_pubkey: issuer_pk,
        valid_from_slot: 0,
        valid_until_slot: 0,
    }
    .encode();
    execute_transaction(
        &mut tree,
        &make_tx(founder.0, founder_seed, reg_issuer),
        &policy,
    )
    .unwrap();

    let policy_pseudonym = [0x11u8; 32];
    let attribute_gate = [0x22u8; 32];
    let leaf = ace_engine::compute_vc_attestation_leaf(policy_pseudonym, attribute_gate, 7, 1);
    let msg =
        ace_engine::vc_issuer_registry::vc_attestation_registration_message(
            &Domain::new(1, 0),
            &leaf,
            &issuer_pk,
            0,
        );
    let signature: [u8; 64] = issuer_sk.sign(&msg).bytes.as_slice().try_into().unwrap();

    let register = TransactionOp::VcRegisterAttestation {
        nonce: 0,
        policy_pseudonym,
        attribute_gate,
        policy_epoch: 7,
        operation_class: 1,
        valid_until_slot: 0,
        issuer_pubkey: issuer_pk,
        signature,
    }
    .encode();
    execute_transaction(
        &mut tree,
        &make_tx(attacker.0, attacker_seed, register.clone()),
        &policy,
    )
    .unwrap();
    assert!(ace_engine::vc_attestation_valid_at(&tree, &leaf, 1));

    let revoke = TransactionOp::VcRevokeAttestation { nonce: 1, leaf }.encode();
    execute_transaction(
        &mut tree,
        &make_tx(founder.0, founder_seed, revoke),
        &policy,
    )
    .unwrap();
    assert!(!ace_engine::vc_attestation_valid_at(&tree, &leaf, 1));

    // Same issuer signature, fresh sender nonce: must not bring the leaf back.
    let mut replay = TransactionOp::decode(&register).unwrap();
    if let TransactionOp::VcRegisterAttestation { ref mut nonce, .. } = replay {
        *nonce = 1;
    }
    let replayed = execute_transaction(
        &mut tree,
        &make_tx(attacker.0, attacker_seed, replay.encode()),
        &policy,
    );
    assert!(replayed.is_err(), "replay must be refused outright");
    assert!(
        !ace_engine::vc_attestation_valid_at(&tree, &leaf, 1),
        "revocation must survive a replay of the issuer signature"
    );
}

// ── OP_PRIVATE_NOTE_CTRL founder gate + controls mutation ──

#[test]
fn private_note_ctrl_roundtrip_encode_decode() {
    let op = TransactionOp::PrivateNoteSetControls {
        nonce: 4,
        enabled: true,
        shield_paused: false,
        transfer_paused: false,
        unshield_paused: false,
    };
    let decoded = TransactionOp::decode(&op.encode()).unwrap();
    match decoded {
        TransactionOp::PrivateNoteSetControls {
            nonce,
            enabled,
            shield_paused,
            transfer_paused,
            unshield_paused,
        } => {
            assert_eq!(nonce, 4);
            assert!(enabled);
            assert!(!shield_paused && !transfer_paused && !unshield_paused);
        }
        _ => panic!("unexpected op"),
    }
}

/// Opening the pool selects the circuit by the slot of the block
/// that executes it, as spends do, not by the slot it was signed under. At the
/// rotation boundary the signed slot can be one past the block's.
#[cfg(feature = "stark")]
#[test]
fn opening_the_pool_follows_the_block_slot_at_the_rotation_boundary() {
    use ace_engine::private_note::{private_note_circuit_at, schedule_vk_rotation};
    use ace_runtime::types::private_note::PRIVATE_NOTE_V10_CIRCUIT_ID;

    let founder_seed = make_auth_pubkey_seed(0xF0);
    let founder = AccountId::from_bytes([0xF0; 32]);
    let mut tree = StateTree::new();
    tree.insert(Account::with_auth(
        founder,
        1_000,
        auth_public_key_from_seed(&founder_seed),
    ));
    schedule_vk_rotation(&mut tree, PRIVATE_NOTE_V10_CIRCUIT_ID, 200).unwrap();
    let policy = ExecutionPolicy {
        founder_id_com: Some(founder),
    };
    let enable = TransactionOp::PrivateNoteSetControls {
        nonce: 0,
        enabled: true,
        shield_paused: false,
        transfer_paused: false,
        unshield_paused: false,
    }
    .encode();

    // Signed at the rotation slot, executed in the block before it: a spend in
    // that block would still be checked against the earlier circuit.
    tree.set_block_storage_rules(1, 199);
    assert_ne!(private_note_circuit_at(&tree, tree.block_slot()), PRIVATE_NOTE_V10_CIRCUIT_ID);
    let tx = make_tx_at_slot(founder.0, founder_seed, enable.clone(), 200);
    let err = execute_transaction(&mut tree, &tx, &policy).unwrap_err();
    assert!(err.to_string().contains("PNS10"), "{err}");
    assert!(ace_engine::private_note::private_note_controls(&tree).is_none());

    // Signed one slot before the rotation, executed in the rotation block.
    tree.set_block_storage_rules(1, 200);
    let tx = make_tx_at_slot(founder.0, founder_seed, enable, 199);
    assert!(execute_transaction(&mut tree, &tx, &policy).unwrap().success);
    assert!(ace_engine::private_note::private_note_controls(&tree).unwrap().enabled);
}

#[test]
fn private_note_ctrl_rejected_for_non_founder() {
    let founder = AccountId::from_bytes([0xF0; 32]);
    let impostor_seed = make_auth_pubkey_seed(0x11);
    let impostor = AccountId::from_bytes([0x11; 32]);
    let mut tree = StateTree::new();
    tree.insert(Account::with_auth(
        impostor,
        1_000,
        auth_public_key_from_seed(&impostor_seed),
    ));
    let payload = TransactionOp::PrivateNoteSetControls {
        nonce: 0,
        enabled: true,
        shield_paused: false,
        transfer_paused: false,
        unshield_paused: false,
    }
    .encode();
    let tx = make_tx(impostor.0, impostor_seed, payload.clone());
    let policy = ExecutionPolicy {
        founder_id_com: Some(founder),
    };
    let err = execute_transaction(&mut tree, &tx, &policy).unwrap_err();
    // Controls are founder-or-published-authority. With no authority published
    // yet, the only way in is the founder, so bootstrapping stays founder-only.
    assert!(
        err.to_string()
            .contains("require the founder or the published authority"),
        "unexpected error: {err}"
    );

    // Publishing an authority is itself founder-gated: an impostor cannot
    // appoint itself and then walk in through the delegated door.
    let seize = TransactionOp::PrivateNoteSetAuthority {
        nonce: 0,
        authority: impostor.0,
    }
    .encode();
    let tx = make_tx(impostor.0, impostor_seed, seize);
    let err = execute_transaction(&mut tree, &tx, &policy).unwrap_err();
    assert!(
        err.to_string().contains("not the founder"),
        "unexpected error: {err}"
    );

    // And the refusal is not a message-only gate: nothing was mutated.
    assert!(ace_engine::private_note::private_note_controls(&tree).is_none());
    assert_eq!(tree.get(&impostor).unwrap().nonce, 0);
}

#[cfg(feature = "stark")]
#[test]
fn private_note_ctrl_founder_enables_and_admits() {
    let founder_seed = make_auth_pubkey_seed(0xF0);
    let founder = AccountId::from_bytes([0xF0; 32]);
    let mut tree = StateTree::new();
    tree.insert(Account::with_auth(
        founder,
        1_000,
        auth_public_key_from_seed(&founder_seed),
    ));
    let policy = ExecutionPolicy {
        founder_id_com: Some(founder),
    };

    // Unsafe: enable with shield open but transfer paused — must refuse.
    let bad = TransactionOp::PrivateNoteSetControls {
        nonce: 0,
        enabled: true,
        shield_paused: false,
        transfer_paused: true,
        unshield_paused: false,
    }
    .encode();
    let tx = make_tx(founder.0, founder_seed, bad);
    let err = execute_transaction(&mut tree, &tx, &policy).unwrap_err();
    assert!(err.to_string().contains("Shield open") || err.to_string().contains("paused"));

    // Opening the pool needs PNS10 in force at the execution slot.
    ace_engine::schedule_vk_rotation(
        &mut tree,
        ace_runtime::types::private_note::PRIVATE_NOTE_V10_CIRCUIT_ID,
        0,
    )
    .unwrap();

    let enable = TransactionOp::PrivateNoteSetControls {
        nonce: 0,
        enabled: true,
        shield_paused: false,
        transfer_paused: false,
        unshield_paused: false,
    }
    .encode();
    let tx = make_tx(founder.0, founder_seed, enable);
    let receipt = execute_transaction(&mut tree, &tx, &policy).unwrap();
    assert!(receipt.success);
    let controls = ace_engine::private_note_controls(&tree).unwrap();
    assert!(controls.enabled);
    assert!(!controls.shield_paused);

    let admit = TransactionOp::PrivateNoteAdmitAsset {
        nonce: 1,
        asset: ace_runtime::types::private_note::PrivateAssetId::NATIVE_ACE.0,
        admitted: true,
    }
    .encode();
    let tx = make_tx(founder.0, founder_seed, admit);
    let receipt = execute_transaction(&mut tree, &tx, &policy).unwrap();
    assert!(receipt.success);
    assert!(ace_engine::is_private_asset_admitted(
        &tree,
        ace_runtime::types::private_note::PrivateAssetId::NATIVE_ACE
    ));

    // A second admitted asset used to be refused here: a transfer's asset label
    // chose whose escrow paid the fee and whether that fee minted ACE, and no
    // proof covered it, so a spend of the cheaper asset could be labelled as the
    // dearer. The statement names the asset now, so a relabelled spend is a
    // different statement its proof does not satisfy, and the configuration the
    // interlock was holding shut is safe to enter.
    let second = TransactionOp::PrivateNoteAdmitAsset {
        nonce: 2,
        asset: [0xD7; 32],
        admitted: true,
    }
    .encode();
    let tx = make_tx(founder.0, founder_seed, second);
    let receipt = execute_transaction(&mut tree, &tx, &policy).unwrap();
    assert!(
        receipt.success,
        "a second asset is admissible: {:?}",
        receipt.error
    );
    assert!(ace_engine::is_private_asset_admitted(
        &tree,
        ace_runtime::types::private_note::PrivateAssetId([0xD7; 32])
    ));

    // Withdrawing admission only ever narrows the surface, so it stays open.
    let withdraw = TransactionOp::PrivateNoteAdmitAsset {
        nonce: 3,
        asset: ace_runtime::types::private_note::PrivateAssetId::NATIVE_ACE.0,
        admitted: false,
    }
    .encode();
    let tx = make_tx(founder.0, founder_seed, withdraw);
    assert!(
        execute_transaction(&mut tree, &tx, &policy)
            .unwrap()
            .success
    );
}

#[test]
fn private_note_controls_default_fail_closed() {
    let tree = StateTree::new();
    assert!(ace_engine::private_note_controls(&tree).is_none());
    let defaults = ace_engine::private_note_controls(&tree).unwrap_or_default();
    assert!(!defaults.enabled);
    assert!(defaults.shield_paused && defaults.transfer_paused && defaults.unshield_paused);
}

// ── OP_RECEIVE_POLICY: owner-controlled inbound policy ──

#[test]
fn receive_policy_wire_roundtrip() {
    let ops = [
        TransactionOp::ReceivePolicySetMode { nonce: 7, mode: 1 },
        TransactionOp::ReceivePolicyClaimStake { nonce: 9 },
        TransactionOp::ReceivePolicySetAllowed {
            nonce: 8,
            allowed_sender: [5u8; 32],
            allowed: true,
        },
    ];
    for op in ops {
        let enc = op.encode();
        assert_eq!(TransactionOp::decode(&enc).unwrap().encode(), enc);
    }
    assert!(TransactionOp::decode(&[0x68, 0x09, 0, 0, 0, 0, 0, 0, 0, 0]).is_err());
}

#[test]
fn receive_policy_blocks_unauthorized_native_transfer() {
    let (mut tree, alice, alice_seed, bob, bob_seed) = setup();
    // Enabling a restriction locks the deposit; give Bob enough to cover it.
    let stake = ace_engine::receive_policy::StakeParams::DEFAULT.stake;
    tree.get_mut(&bob).unwrap().balance = stake + 5_000;
    let policy = ExecutionPolicy::default();
    let run = |tree: &mut StateTree, who: AccountId, seed: [u8; 32], op: TransactionOp| {
        execute_transaction(tree, &make_tx(who.0, seed, op.encode()), &policy)
    };

    // Bob restricts inbound to an (initially empty) allowlist.
    run(
        &mut tree,
        bob,
        bob_seed,
        TransactionOp::ReceivePolicySetMode { nonce: 0, mode: 1 },
    )
    .unwrap();
    let err = run(
        &mut tree,
        alice,
        alice_seed,
        TransactionOp::Transfer { nonce: 0, to: bob, amount: 100 },
    );
    assert!(err.is_err(), "alice is not allowlisted");
    assert_eq!(tree.get(&bob).unwrap().balance, 5_000, "stake locked, transfer refused");

    // Bob allowlists Alice, transfer now succeeds.
    run(
        &mut tree,
        bob,
        bob_seed,
        TransactionOp::ReceivePolicySetAllowed {
            nonce: 1,
            allowed_sender: alice.0,
            allowed: true,
        },
    )
    .unwrap();
    run(
        &mut tree,
        alice,
        alice_seed,
        TransactionOp::Transfer { nonce: 0, to: bob, amount: 100 },
    )
    .unwrap();
    assert_eq!(tree.get(&bob).unwrap().balance, 5_100);

    // Only the owner can edit their policy: Alice writing for herself leaves Bob's untouched.
    run(
        &mut tree,
        alice,
        alice_seed,
        TransactionOp::ReceivePolicySetMode { nonce: 1, mode: 0 },
    )
    .unwrap();
    assert_eq!(ace_engine::receive_policy::mode_of(&tree, &bob), 1);
}

#[test]
fn rejected_receive_policy_change_does_not_burn_nonce() {
    let (mut tree, alice, alice_seed, _, _) = setup();
    let op = TransactionOp::ReceivePolicySetMode { nonce: 0, mode: 9 };
    let tx = make_tx(alice.0, alice_seed, op.encode());
    assert!(execute_transaction(&mut tree, &tx, &ExecutionPolicy::default()).is_err());
    assert_eq!(tree.get(&alice).unwrap().nonce, 0);
}

fn make_tx_at_slot(sender_id: [u8; 32], seed: [u8; 32], payload: Vec<u8>, slot: u32) -> Transaction {
    let obj_hash: [u8; 32] = Sha256::digest(&payload).into();
    let domain = Domain::new(1, slot);
    Transaction::new(
        payload,
        Attestation {
            obj_hash,
            idcom: sender_id,
            domain,
            context_tag: [0u8; 16],
            credential: make_credential(&seed, &obj_hash, &sender_id, &domain, &[0u8; 16]),
        },
    )
}

#[test]
fn receive_policy_stake_lifecycle_via_transactions() {
    use ace_engine::receive_policy::{receive_policy_account_id, StakeParams};
    let (mut tree, _alice, _alice_seed, bob, bob_seed) = setup();
    let p = StakeParams::DEFAULT;
    let policy = ExecutionPolicy::default();
    let run = |tree: &mut StateTree, nonce: u64, slot: u32, op: TransactionOp| {
        let _ = nonce;
        execute_transaction(tree, &make_tx_at_slot(bob.0, bob_seed, op.encode(), slot), &policy)
    };

    // Not enough balance for the deposit: refused, nonce not burned.
    assert!(run(&mut tree, 0, 10, TransactionOp::ReceivePolicySetMode { nonce: 0, mode: 2 }).is_err());
    assert_eq!(tree.get(&bob).unwrap().nonce, 0);
    assert!(tree.get(&receive_policy_account_id()).is_none(), "refused enable leaves no escrow");

    tree.get_mut(&bob).unwrap().balance = p.stake + 1_000;
    run(&mut tree, 0, 10, TransactionOp::ReceivePolicySetMode { nonce: 0, mode: 2 }).unwrap();
    assert_eq!(tree.get(&bob).unwrap().balance, 1_000);
    assert_eq!(tree.get(&receive_policy_account_id()).unwrap().balance, p.stake);

    // Back to Open at slot 100; claim before the window ends is refused.
    run(&mut tree, 1, 100, TransactionOp::ReceivePolicySetMode { nonce: 1, mode: 0 }).unwrap();
    let ready = 100 + p.unbond_slots as u32;
    assert!(run(&mut tree, 2, ready - 1, TransactionOp::ReceivePolicyClaimStake { nonce: 2 }).is_err());
    assert_eq!(tree.get(&bob).unwrap().balance, 1_000);
    run(&mut tree, 2, ready, TransactionOp::ReceivePolicyClaimStake { nonce: 2 }).unwrap();
    assert_eq!(tree.get(&bob).unwrap().balance, p.stake + 1_000);
    assert_eq!(tree.get(&receive_policy_account_id()).unwrap().balance, 0);
}

// ── Encrypted-lane key registration ──

fn kem_registration(validator: u8, period: u64) -> ace_runtime::types::RegisterKemKey {
    ace_runtime::types::RegisterKemKey {
        validator: [validator; 32],
        period,
        ek: [0x11; 1184],
        signature: ace_runtime::types::MevAceSignature::new(vec![0x22; 2420]).unwrap(),
    }
}

/// The admission payloads used by the tests: with and without a registration.
fn admission_ops() -> Vec<TransactionOp> {
    let candidate = AccountId::from_bytes([7; 32]);
    let mut ops = vec![];
    for kem_key in [None, Some(kem_registration(7, 0))] {
        ops.push(TransactionOp::ApproveValidator {
            nonce: 3,
            candidate_id_com: candidate,
            authorization: candidate_authorization(),
            signing_pubkey: vec![0xAB; 1312],
            kem_key: kem_key.clone(),
        });
        ops.push(TransactionOp::BootstrapAdmit {
            nonce: 4,
            candidate_id_com: candidate,
            authorization: candidate_authorization(),
            signing_pubkey: vec![0xAB; 1312],
            tier: ace_engine::executor::BOOTSTRAP_TIER_CORE,
            term_epochs: 9,
            kem_key,
        });
    }
    ops
}

fn kem_key_of(op: &TransactionOp) -> Option<ace_runtime::types::RegisterKemKey> {
    match op {
        TransactionOp::ApproveValidator { kem_key, .. }
        | TransactionOp::BootstrapAdmit { kem_key, .. } => kem_key.clone(),
        TransactionOp::RegisterKemKey { registration, .. } => Some(registration.clone()),
        other => panic!("unexpected op {other:?}"),
    }
}

#[test]
fn kem_registration_payloads_round_trip() {
    let register = TransactionOp::RegisterKemKey {
        nonce: 5,
        registration: kem_registration(2, 8),
    };
    let payload = register.encode();
    // 0x6A || nonce(8 LE) || the RegisterKemKey body after its opcode byte.
    assert_eq!(payload[0], 0x6A);
    assert_eq!(&payload[1..9], &5u64.to_le_bytes());
    assert_eq!(&payload[9..], &kem_registration(2, 8).encode_payload()[1..]);
    let decoded = TransactionOp::decode(&payload).unwrap();
    assert!(matches!(decoded, TransactionOp::RegisterKemKey { nonce: 5, .. }));
    assert_eq!(kem_key_of(&decoded), Some(kem_registration(2, 8)));
    assert_eq!(decoded.encode(), payload);

    for op in admission_ops() {
        let payload = op.encode();
        let decoded = TransactionOp::decode(&payload).unwrap();
        assert_eq!(kem_key_of(&decoded), kem_key_of(&op));
        assert_eq!(decoded.encode(), payload);
    }
    // The Ed25519 admission payload decodes without a registration: 73 bytes plus the
    // candidate authorization (8-byte expiry and a 3 + 64 byte tagged signature).
    let ed25519 = approve_validator_payload(AccountId::from_bytes([7; 32]), 0, vec![0xAB; 32]);
    assert_eq!(ed25519.len(), 73 + 8 + 3 + 64);
    let decoded = TransactionOp::decode(&ed25519).unwrap();
    assert_eq!(kem_key_of(&decoded), None);
    assert!(matches!(
        decoded,
        TransactionOp::ApproveValidator { authorization, .. } if authorization == candidate_authorization()
    ));
    assert_eq!(
        ace_engine::vm::VmId::from_opcode(0x6A),
        Some(ace_engine::vm::VmId::AceNative)
    );
}

/// An admission payload without the candidate authorization (the format before
/// 2026-11-28) does not decode, so the transaction fails and nothing is admitted.
#[test]
fn admission_payload_without_candidate_authorization_does_not_decode() {
    let candidate = AccountId::from_bytes([7; 32]);
    let mut approve = vec![ace_engine::executor::OP_APPROVE_VALIDATOR];
    approve.extend_from_slice(&0u64.to_le_bytes());
    approve.extend_from_slice(&candidate.0);
    approve.extend_from_slice(&[0xAB; 32]);
    let mut bootstrap = vec![ace_engine::executor::OP_BOOTSTRAP_ADMIT];
    bootstrap.extend_from_slice(&0u64.to_le_bytes());
    bootstrap.extend_from_slice(&candidate.0);
    bootstrap.extend_from_slice(&32u16.to_le_bytes());
    bootstrap.extend_from_slice(&[0xAB; 32]);
    bootstrap.push(ace_engine::executor::BOOTSTRAP_TIER_CORE);
    bootstrap.extend_from_slice(&9u64.to_le_bytes());
    for payload in [approve, bootstrap] {
        assert!(TransactionOp::decode(&payload).is_err());
    }
}

#[test]
fn malformed_kem_registration_payloads_are_rejected_without_panics() {
    let register = TransactionOp::RegisterKemKey {
        nonce: 5,
        registration: kem_registration(2, 8),
    }
    .encode();
    let mut payloads: Vec<Vec<u8>> = (0..register.len()).map(|len| register[..len].to_vec()).collect();
    let mut trailing = register.clone();
    trailing.push(0);
    payloads.push(trailing);
    // Empty and oversized signatures (u32 BE length at the end of the fixed part).
    let sig_len_at = 9 + 32 + 8 + 1184;
    let mut empty_sig = register[..sig_len_at].to_vec();
    empty_sig.extend_from_slice(&0u32.to_be_bytes());
    payloads.push(empty_sig);
    let mut huge_sig = register.clone();
    huge_sig[sig_len_at..sig_len_at + 4].copy_from_slice(&u32::MAX.to_be_bytes());
    payloads.push(huge_sig);

    for op in admission_ops() {
        let full = op.encode();
        if kem_key_of(&op).is_none() {
            continue;
        }
        let suffix_at = full.len() - kem_registration(7, 0).encode_payload().len();
        // Every truncation inside the registration, a trailing byte, a wrong embedded opcode.
        for len in suffix_at + 1..full.len() {
            payloads.push(full[..len].to_vec());
        }
        let mut trailing = full.clone();
        trailing.push(0);
        payloads.push(trailing);
        let mut wrong_op = full.clone();
        wrong_op[suffix_at] = 0x6B;
        payloads.push(wrong_op);
    }
    // A registration after an Ed25519 key is not an admission encoding.
    let mut ed25519_with_registration =
        approve_validator_payload(AccountId::from_bytes([7; 32]), 0, vec![0xAB; 32]);
    ed25519_with_registration.extend_from_slice(&kem_registration(7, 0).encode_payload());
    payloads.push(ed25519_with_registration);

    for payload in payloads {
        let decoded = std::panic::catch_unwind(|| TransactionOp::decode(&payload))
            .unwrap_or_else(|_| panic!("decode panicked on {} bytes", payload.len()));
        assert!(decoded.is_err(), "{} bytes accepted", payload.len());
    }
}

/// `0x6A` executes like the other governance-hook opcodes: it consumes the sender's
/// account nonce (so the node keeps the fee of a failed one through its replay key)
/// and leaves the registration itself to node.rs and RuntimeGovernance.
#[test]
fn register_kem_key_execution_consumes_the_sender_nonce() {
    let (mut tree, alice, alice_seed, _, _) = setup();
    let payload = TransactionOp::RegisterKemKey {
        nonce: 0,
        registration: kem_registration(9, 1),
    }
    .encode();
    let tx = make_tx(alice.0, alice_seed, payload.clone());
    let policy = ExecutionPolicy::default();
    let receipt = execute_transaction(&mut tree, &tx, &policy).unwrap();
    assert!(receipt.success);
    assert_eq!(receipt.state_changes.len(), 1);
    let account = tree.get(&alice).unwrap();
    assert_eq!(account.nonce, 1);
    assert_eq!(account.balance, 10_000);

    // The same payload again carries a spent nonce.
    let err = execute_transaction(&mut tree, &tx, &policy).unwrap_err();
    assert!(err.to_string().to_lowercase().contains("nonce"), "{err}");
}

