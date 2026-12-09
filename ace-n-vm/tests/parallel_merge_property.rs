//! Parallel merge of an Accounts write set copies only the declared accounts.

use ace_model::account::{Account, AccountId};
use ace_model::state_tree::StateTree;
use ace_n_vm::scheduler::{extract_write_set, merge_write_set, WriteSet};
use ace_runtime::crypto::attestation::{auth_public_key_from_seed, make_credential};
use ace_runtime::crypto::TaggedPubkey;
use ace_runtime::types::attestation::{Attestation, Domain};
use ace_runtime::types::transaction::Transaction;
use sha2::{Digest, Sha256};

fn auth_seed(sender_id: [u8; 32]) -> [u8; 32] {
    sender_id
}

fn auth_pubkey(sender_id: [u8; 32]) -> TaggedPubkey {
    auth_public_key_from_seed(&auth_seed(sender_id))
}

fn funded(id: AccountId, balance: u64) -> Account {
    Account::with_auth(id, balance, auth_pubkey(id.0))
}

fn id_bytes(tag: u8, n: u32) -> [u8; 32] {
    let mut b = [0u8; 32];
    b[0] = tag;
    b[1..5].copy_from_slice(&n.to_le_bytes());
    b
}

fn id(tag: u8, n: u32) -> AccountId {
    AccountId::from_bytes(id_bytes(tag, n))
}

fn make_tx(sender_id: [u8; 32], payload: Vec<u8>) -> Transaction {
    let mut hasher = Sha256::new();
    hasher.update(&payload);
    let mut obj_hash = [0u8; 32];
    obj_hash.copy_from_slice(&hasher.finalize());
    let domain = Domain::new(1, 0);
    let credential = make_credential(
        &auth_seed(sender_id),
        &obj_hash,
        &sender_id,
        &domain,
        &[0u8; 16],
    );
    Transaction::new(
        payload,
        Attestation {
            obj_hash,
            idcom: sender_id,
            domain,
            context_tag: [0u8; 16],
            credential,
        },
    )
}

fn native_xfer(from: AccountId, to: AccountId, amount: u64, nonce: u64) -> Transaction {
    let mut p = vec![0x01];
    p.extend_from_slice(&nonce.to_le_bytes());
    p.extend_from_slice(to.as_bytes());
    p.extend_from_slice(&amount.to_le_bytes());
    make_tx(from.0, p)
}

#[test]
fn merge_write_set_copies_only_declared_accounts() {
    let mut main = StateTree::new();
    let alice = id(1, 1);
    let bob = id(1, 2);
    let carol = id(1, 3);
    main.insert(funded(alice, 1_000));
    main.insert(funded(bob, 0));
    main.insert(funded(carol, 50));
    main.commit();

    let mut local = main.clone();
    local.get_mut(&alice).unwrap().balance = 700;
    local.get_mut(&bob).unwrap().balance = 300;
    local.get_mut(&carol).unwrap().balance = 999; // should NOT merge (not in write set)

    let tx = native_xfer(alice, bob, 300, 0);
    match extract_write_set(&tx) {
        WriteSet::Accounts(set) => {
            assert!(set.contains(&alice) && set.contains(&bob));
            assert!(!set.contains(&carol));
        }
        WriteSet::AccountsWithSlots { .. } => panic!("expected Accounts"),
        WriteSet::Global => panic!("expected Accounts"),
    }
    merge_write_set(&mut main, &local, &tx);
    assert_eq!(main.get(&alice).unwrap().balance, 700);
    assert_eq!(main.get(&bob).unwrap().balance, 300);
    assert_eq!(
        main.get(&carol).unwrap().balance,
        50,
        "undeclared account must not be merged"
    );
}
