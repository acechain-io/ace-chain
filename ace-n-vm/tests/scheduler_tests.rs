//! Tests for the parallel transaction scheduler.

use ace_model::account::{Account, AccountId};
use ace_model::state_tree::StateTree;
use ace_n_vm::cross_vm::AddressResolver;
use ace_n_vm::scheduler::{
    build_batches, build_batches_with_state, extract_write_set, extract_write_set_with_state,
    WriteSet,
};
use ace_runtime::crypto::attestation::{auth_public_key_from_seed, make_credential};
use ace_runtime::crypto::{TaggedPubkey, TaggedSignature};
use ace_runtime::types::attestation::{Attestation, Domain};
use ace_runtime::types::transaction::{RawChainKind, Transaction};
use sha2::{Digest, Sha256};
use std::collections::HashSet;

fn auth_seed(sender_id: [u8; 32]) -> [u8; 32] {
    sender_id
}

fn auth_pubkey(sender_id: [u8; 32]) -> TaggedPubkey {
    auth_public_key_from_seed(&auth_seed(sender_id))
}

fn funded_account(id: AccountId, balance: u64) -> Account {
    Account::with_auth(id, balance, auth_pubkey(id.0))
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

fn id(byte: u8) -> AccountId {
    AccountId::from_bytes([byte; 32])
}

fn native_transfer_payload(to: AccountId, amount: u64) -> Vec<u8> {
    let mut p = vec![0x01];
    p.extend_from_slice(&0u64.to_le_bytes());
    p.extend_from_slice(to.as_bytes());
    p.extend_from_slice(&amount.to_le_bytes());
    p
}

fn svm_transfer_payload(to: AccountId, amount: u64) -> Vec<u8> {
    let mut p = vec![0x21];
    p.extend_from_slice(&0u64.to_le_bytes());
    p.extend_from_slice(to.as_bytes());
    p.extend_from_slice(&amount.to_le_bytes());
    p
}

fn move_payload() -> Vec<u8> {
    let mut p = vec![0x50];
    p.extend_from_slice(&0u64.to_le_bytes());
    p.extend_from_slice(&[0u8; 32]);
    let mut module_name = [0u8; 32];
    module_name[..4].copy_from_slice(b"test");
    p.extend_from_slice(&module_name);
    p.extend_from_slice(&4u16.to_le_bytes());
    p.extend_from_slice(b"call");
    p.extend_from_slice(&0u16.to_le_bytes());
    p
}

/// Build a Move transfer payload: sender→recipient for the given nonce.
/// Layout: [0x50][nonce:8][module_addr:32][module_name:32]
///         [func_name_len:2]["transfer"][args_count:2][tag:1][recipient:32][tag:1][amount:8]
fn move_transfer_payload(recipient: AccountId, nonce: u64) -> Vec<u8> {
    let mut p = vec![0x50];
    p.extend_from_slice(&nonce.to_le_bytes());
    p.extend_from_slice(&[0u8; 32]); // module_addr
    let mut module_name = [0u8; 32];
    module_name[..5].copy_from_slice(b"coin0");
    p.extend_from_slice(&module_name);
    p.extend_from_slice(&8u16.to_le_bytes()); // func_name_len
    p.extend_from_slice(b"transfer");
    p.extend_from_slice(&2u16.to_le_bytes()); // args_count
    p.push(0x05); // Address tag
    p.extend_from_slice(&recipient.0);
    p.push(0x02); // U64 tag
    p.extend_from_slice(&100u64.to_le_bytes());
    p
}

// ── WriteSet extraction tests ──

#[test]
fn write_set_native_transfer() {
    let alice = id(1);
    let bob = id(2);
    let tx = make_tx(alice.0, native_transfer_payload(bob, 100));
    match extract_write_set(&tx) {
        WriteSet::Accounts(set) => {
            assert!(set.contains(&alice));
            assert!(set.contains(&bob));
            assert_eq!(set.len(), 2);
        }
        WriteSet::AccountsWithSlots { .. } => panic!("expected Accounts"),
        WriteSet::Global => panic!("expected Accounts"),
    }
}

#[test]
fn write_set_native_create() {
    let alice = id(1);
    let new_id = id(3);
    let mut payload = vec![0x02];
    payload.extend_from_slice(&0u64.to_le_bytes());
    payload.extend_from_slice(new_id.as_bytes());
    payload.extend_from_slice(&500u64.to_le_bytes());
    let tx = make_tx(alice.0, payload);
    match extract_write_set(&tx) {
        WriteSet::Accounts(set) => {
            assert!(set.contains(&alice));
            assert!(set.contains(&new_id));
        }
        WriteSet::AccountsWithSlots { .. } => panic!("expected Accounts"),
        WriteSet::Global => panic!("expected Accounts"),
    }
}

#[test]
fn write_set_evm_call_is_global() {
    let tx = make_tx([1u8; 32], vec![0x10, 0xAA, 0xBB]);
    assert!(matches!(extract_write_set(&tx), WriteSet::Global));
}

#[test]
fn write_set_evm_create_is_global() {
    let tx = make_tx([1u8; 32], vec![0x11, 0x00]);
    assert!(matches!(extract_write_set(&tx), WriteSet::Global));
}

#[test]
fn write_set_evm_transfer_is_global() {
    // Without state, even a well-formed 0x12 stays Global (conservative).
    let bob = id(2);
    let bob_evm = AddressResolver::to_evm_address(&bob);
    let mut payload = vec![0x12];
    payload.extend_from_slice(&bob_evm);
    payload.extend_from_slice(&100u64.to_le_bytes());
    let tx = make_tx(id(1).0, payload);
    assert!(matches!(extract_write_set(&tx), WriteSet::Global));
    assert!(matches!(
        extract_write_set_with_state(&tx, None),
        WriteSet::Global
    ));
}

#[test]
fn write_set_evm_transfer_precise_with_state() {
    let alice = id(1);
    let bob = id(2);
    let carol = id(3);
    let dave = id(4);

    let mut state = StateTree::new();
    // Account insert maintains evm_index so resolve_evm works for derived addrs.
    state.insert(funded_account(alice, 10_000));
    state.insert(funded_account(bob, 0));
    state.insert(funded_account(carol, 10_000));
    state.insert(funded_account(dave, 0));
    state.commit();

    let bob_evm = AddressResolver::to_evm_address(&bob);
    let dave_evm = AddressResolver::to_evm_address(&dave);

    let mut p1 = vec![0x12];
    p1.extend_from_slice(&bob_evm);
    p1.extend_from_slice(&50u64.to_le_bytes());
    let tx1 = make_tx(alice.0, p1);

    let mut p2 = vec![0x12];
    p2.extend_from_slice(&dave_evm);
    p2.extend_from_slice(&75u64.to_le_bytes());
    let tx2 = make_tx(carol.0, p2);

    match extract_write_set_with_state(&tx1, Some(&state)) {
        WriteSet::Accounts(set) => {
            assert!(set.contains(&alice));
            assert!(set.contains(&bob));
            assert_eq!(set.len(), 2);
        }
        WriteSet::AccountsWithSlots { .. } => {
            panic!("0x12 with resolved recipient must be Accounts")
        }
        WriteSet::Global => panic!("0x12 with resolved recipient must be Accounts"),
    }
    match extract_write_set_with_state(&tx2, Some(&state)) {
        WriteSet::Accounts(set) => {
            assert!(set.contains(&carol));
            assert!(set.contains(&dave));
            assert_eq!(set.len(), 2);
        }
        WriteSet::AccountsWithSlots { .. } => {
            panic!("0x12 with resolved recipient must be Accounts")
        }
        WriteSet::Global => panic!("0x12 with resolved recipient must be Accounts"),
    }

    // Two disjoint EVM transfers pack into one batch when state is available.
    let batches = build_batches_with_state(&[tx1, tx2], Some(&state));
    assert_eq!(
        batches.len(),
        1,
        "disjoint state-aware EVM transfers should co-schedule"
    );
    assert_eq!(batches[0].tx_indices.len(), 2);
}

#[test]
fn write_set_move_is_global() {
    let tx = make_tx([1u8; 32], move_payload());
    assert!(matches!(extract_write_set(&tx), WriteSet::Global));
}

#[test]
fn write_set_svm_invoke_lists_declared_accounts() {
    let alice = id(1);
    let program = id(10);
    let acct_a = id(20);
    let acct_b = id(21);

    // Canonical layout (svm::engine / raw_tx::solana_payload_invoke):
    // 0x20 [program_id:32][num_accounts:1][pubkey:32]...[data...]
    // Account entries are bare 32-byte keys — no per-account signer/writable flags.
    let mut payload = vec![0x20];
    payload.extend_from_slice(program.as_bytes());
    payload.push(2); // num_accounts
    payload.extend_from_slice(acct_a.as_bytes());
    payload.extend_from_slice(acct_b.as_bytes());
    payload.extend_from_slice(&[0xDD; 4]); // data

    let tx = make_tx(alice.0, payload);
    match extract_write_set(&tx) {
        WriteSet::Accounts(set) => {
            assert!(set.contains(&alice));
            assert!(set.contains(&acct_a));
            assert!(set.contains(&acct_b));
            // Custom SBPF also declares the shared token ledger (CPI-safe) and
            // the program-id account 0x25 deploy writes the bytecode to, so a
            // deploy cannot share a parallel batch with an invoke of it.
            assert!(set.contains(&ace_n_vm::token_runtime::token_program_account_id()));
            assert!(set.contains(&program));
            assert_eq!(set.len(), 5);
        }
        WriteSet::AccountsWithSlots { .. } => {
            panic!("expected Accounts write set for well-formed SVM invoke")
        }
        WriteSet::Global => panic!("expected Accounts write set for well-formed SVM invoke"),
    }
}

#[test]
fn write_set_svm_transfer() {
    let alice = id(1);
    let bob = id(2);
    let tx = make_tx(alice.0, svm_transfer_payload(bob, 100));
    match extract_write_set(&tx) {
        WriteSet::Accounts(set) => {
            assert!(set.contains(&alice));
            assert!(set.contains(&bob));
            assert_eq!(set.len(), 2);
        }
        WriteSet::AccountsWithSlots { .. } => panic!("expected Accounts"),
        WriteSet::Global => panic!("expected Accounts"),
    }
}

#[test]
fn write_set_empty_payload() {
    let tx = make_tx([1u8; 32], vec![]);
    match extract_write_set(&tx) {
        WriteSet::Accounts(set) => assert!(set.is_empty()),
        WriteSet::AccountsWithSlots { .. } => panic!("expected empty Accounts"),
        WriteSet::Global => panic!("expected empty Accounts"),
    }
}

#[test]
fn write_set_raw_btc_utxo_is_global() {
    let tx = Transaction::with_raw_chain(
        vec![0x32, 0x00, 0x00],
        Attestation {
            obj_hash: {
                let mut hasher = Sha256::new();
                hasher.update([0x32, 0x00, 0x00]);
                let mut out = [0u8; 32];
                out.copy_from_slice(&hasher.finalize());
                out
            },
            idcom: [1u8; 32],
            domain: Domain::new(1, 0),
            context_tag: [0u8; 16],
            credential: TaggedSignature::ed25519([0u8; 64]),
        },
        RawChainKind::Btc,
        vec![0x00],
    );
    assert!(matches!(extract_write_set(&tx), WriteSet::Global));
}

#[test]
fn write_set_bvm_transfer_is_global() {
    let tx = make_tx([1u8; 32], vec![0x30; 49]);
    assert!(matches!(extract_write_set(&tx), WriteSet::Global));
}

#[test]
fn write_set_native_bvm_utxo_spend_is_global() {
    let tx = make_tx([1u8; 32], vec![0x32, 0x00, 0x00]);
    assert!(matches!(extract_write_set(&tx), WriteSet::Global));
}

// ── Batch building tests ──

#[test]
fn independent_txs_same_batch() {
    // Alice→Bob and Charlie→Dave: disjoint write sets
    let alice = id(1);
    let bob = id(2);
    let charlie = id(3);
    let dave = id(4);

    let txs = vec![
        make_tx(alice.0, native_transfer_payload(bob, 100)),
        make_tx(charlie.0, native_transfer_payload(dave, 200)),
    ];
    let batches = build_batches(&txs);
    assert_eq!(batches.len(), 1);
    assert_eq!(batches[0].tx_indices.len(), 2);
}

#[test]
fn conflicting_recipient_separate_batches() {
    // Alice→Bob and Charlie→Bob: both write to Bob
    let alice = id(1);
    let bob = id(2);
    let charlie = id(3);

    let txs = vec![
        make_tx(alice.0, native_transfer_payload(bob, 100)),
        make_tx(charlie.0, native_transfer_payload(bob, 200)),
    ];
    let batches = build_batches(&txs);
    assert_eq!(batches.len(), 2);
}

#[test]
fn same_sender_separate_batches() {
    // Alice→Bob then Alice→Charlie: same sender nonce ordering
    let alice = id(1);
    let bob = id(2);
    let charlie = id(3);

    let txs = vec![
        make_tx(alice.0, native_transfer_payload(bob, 100)),
        make_tx(alice.0, native_transfer_payload(charlie, 200)),
    ];
    let batches = build_batches(&txs);
    assert_eq!(batches.len(), 2);
}

#[test]
fn evm_call_isolates() {
    // Native tx, then EVM call, then native tx
    let alice = id(1);
    let bob = id(2);
    let charlie = id(3);
    let dave = id(4);

    let txs = vec![
        make_tx(alice.0, native_transfer_payload(bob, 100)),
        make_tx(charlie.0, vec![0x10, 0xAA, 0xBB]), // EVM call → Global
        make_tx(dave.0, native_transfer_payload(id(5), 50)),
    ];
    let batches = build_batches(&txs);
    // EVM call (Global) can't share a batch with anything
    assert!(batches.len() >= 2);
    // The EVM tx should be alone in its batch
    let evm_batch = batches.iter().find(|b| b.tx_indices.contains(&1)).unwrap();
    assert_eq!(evm_batch.tx_indices.len(), 1);
}

#[test]
fn empty_block_no_batches() {
    assert!(build_batches(&[]).is_empty());
}

#[test]
fn many_independent_txs_single_batch() {
    // 10 transfers between disjoint account pairs
    let txs: Vec<Transaction> = (0..10u8)
        .map(|i| {
            let sender = id(i * 2 + 1);
            let recipient = id(i * 2 + 2);
            make_tx(sender.0, native_transfer_payload(recipient, 100))
        })
        .collect();
    let batches = build_batches(&txs);
    assert_eq!(batches.len(), 1);
    assert_eq!(batches[0].tx_indices.len(), 10);
}

// ── Parallel execution integration tests ──

#[test]
fn parallel_batching_stats() {
    // Verify batching produces fewer batches than total txs for independent txs
    let txs: Vec<Transaction> = (0..8u8)
        .map(|i| {
            let sender = id(i * 2 + 1);
            let recipient = id(i * 2 + 2);
            make_tx(sender.0, native_transfer_payload(recipient, 100))
        })
        .collect();
    let batches = build_batches(&txs);
    assert_eq!(batches.len(), 1, "8 independent txs should form 1 batch");

    // Same-sender chain: should produce N batches
    let alice = id(1);
    let chain_txs: Vec<Transaction> = (0..4u8)
        .map(|i| make_tx(alice.0, native_transfer_payload(id(10 + i), 10)))
        .collect();
    let chain_batches = build_batches(&chain_txs);
    assert_eq!(
        chain_batches.len(),
        4,
        "4 same-sender txs should form 4 batches"
    );
}

#[test]
fn write_set_move_transfer_is_accounts_not_global() {
    let alice = id(1);
    let bob = id(2);
    let tx = make_tx(alice.0, move_transfer_payload(bob, 0));
    match extract_write_set(&tx) {
        WriteSet::Accounts(set) => {
            assert!(set.contains(&alice), "sender must be in write set");
            assert!(set.contains(&bob), "recipient must be in write set");
            assert_eq!(set.len(), 2);
        }
        WriteSet::AccountsWithSlots { .. } => {
            panic!("Move transfer should not acquire Global lock")
        }
        WriteSet::Global => panic!("Move transfer should not acquire Global lock"),
    }
}

#[test]
fn write_set_move_non_transfer_is_global() {
    let alice = id(1);
    let tx = make_tx(alice.0, move_payload()); // function = "call"
    match extract_write_set(&tx) {
        WriteSet::Global => {}
        WriteSet::Accounts(_) | WriteSet::AccountsWithSlots { .. } => {
            panic!("non-transfer Move should use Global lock")
        }
    }
}

#[test]
fn move_transfers_parallelize() {
    // 4 independent Move transfers (different senders/recipients) should
    // fit in a single parallel batch.
    let txs: Vec<Transaction> = (0..4u8)
        .map(|i| {
            let sender = id(i * 2 + 1);
            let recipient = id(i * 2 + 2);
            make_tx(sender.0, move_transfer_payload(recipient, 0))
        })
        .collect();
    let batches = build_batches(&txs);
    assert_eq!(
        batches.len(),
        1,
        "4 independent Move transfers should form 1 batch"
    );
}

#[test]
fn write_set_auth_opcodes_are_sender_only() {
    for op in [0x03u8, 0x04] {
        let tx = make_tx(id(1).0, vec![op, 0, 1, 2, 3]);
        match extract_write_set(&tx) {
            WriteSet::Accounts(set) => {
                assert!(set.contains(&id(1)));
                assert_eq!(set.len(), 1);
            }
            WriteSet::AccountsWithSlots { .. } => panic!("0x{op:02x} should be Accounts{{sender}}"),
            WriteSet::Global => panic!("0x{op:02x} should be Accounts{{sender}}"),
        }
    }
}

#[test]
fn write_set_bvm_script_exec_is_sender_only() {
    let tx = make_tx(id(7).0, vec![0x31, 0x00]);
    match extract_write_set(&tx) {
        WriteSet::Accounts(set) => {
            assert_eq!(set.len(), 1);
            assert!(set.contains(&id(7)));
        }
        WriteSet::AccountsWithSlots { .. } => panic!("0x31 should be Accounts"),
        WriteSet::Global => panic!("0x31 should be Accounts"),
    }
}

#[test]
fn write_set_svm_invoke_truncated_accounts_stays_accounts_or_partial() {
    // Header OK but truncated mid-key: extraction should still include sender
    // and any complete keys, not panic into Global unless payload < 34.
    let mut payload = vec![0x20];
    payload.extend_from_slice(&ace_n_vm::svm::programs::SYSTEM_PROGRAM_ID);
    payload.push(2); // claims 2 accounts
    payload.extend_from_slice(id(2).as_bytes()); // only one complete key
    payload.extend_from_slice(&[0xAB; 10]); // truncated second key
    let tx = make_tx(id(1).0, payload);
    match extract_write_set(&tx) {
        WriteSet::Accounts(set) => {
            assert!(set.contains(&id(1)));
            assert!(set.contains(&id(2)));
        }
        WriteSet::AccountsWithSlots { .. } => {
            panic!("partial account parse should remain Accounts")
        }
        WriteSet::Global => panic!("partial account parse should remain Accounts"),
    }
}

#[test]
fn write_set_svm_invoke_too_short_is_global() {
    let tx = make_tx(id(1).0, vec![0x20, 1, 2, 3]);
    assert!(matches!(extract_write_set(&tx), WriteSet::Global));
}

#[test]
fn merge_write_set_global_replaces_tree() {
    use ace_n_vm::scheduler::merge_write_set;
    let mut main = StateTree::new();
    main.insert(funded_account(id(1), 10));
    let mut local = StateTree::new();
    local.insert(funded_account(id(9), 99));
    let tx = make_tx(id(1).0, vec![0x10, 0x00]); // EVM call → Global
    assert!(matches!(extract_write_set(&tx), WriteSet::Global));
    merge_write_set(&mut main, &local, &tx);
    assert!(main.get(&id(1)).is_none());
    assert_eq!(main.get(&id(9)).unwrap().balance, 99);
}

#[test]
fn merge_extracted_write_set_accounts_copies_touched_only() {
    use ace_n_vm::scheduler::merge_extracted_write_set;
    let mut main = StateTree::new();
    main.insert(funded_account(id(1), 10));
    main.insert(funded_account(id(2), 20));
    let mut local = StateTree::new();
    local.insert(funded_account(id(1), 11));
    local.insert(funded_account(id(3), 30));

    let mut touched = HashSet::new();
    touched.insert(id(1));
    touched.insert(id(3));
    merge_extracted_write_set(&mut main, &local, &WriteSet::Accounts(touched));

    assert_eq!(main.get(&id(1)).unwrap().balance, 11);
    assert_eq!(
        main.get(&id(2)).unwrap().balance,
        20,
        "untouched account kept"
    );
    assert_eq!(main.get(&id(3)).unwrap().balance, 30);
}

#[test]
fn merge_extracted_write_set_accounts_removes_deleted() {
    use ace_n_vm::scheduler::merge_extracted_write_set;
    let mut main = StateTree::new();
    main.insert(funded_account(id(1), 10));
    main.insert(funded_account(id(2), 20));
    let local = StateTree::new(); // id(1) absent in local ⇒ delete on merge

    let mut touched = HashSet::new();
    touched.insert(id(1));
    merge_extracted_write_set(&mut main, &local, &WriteSet::Accounts(touched));

    assert!(main.get(&id(1)).is_none());
    assert_eq!(main.get(&id(2)).unwrap().balance, 20);
}

#[test]
fn zk_auth_is_isolated_and_merge_preserves_replay_registry() {
    let mut zk = make_tx([1; 32], native_transfer_payload(id(2), 10));
    zk.zk_auth = Some(ace_runtime::types::transaction::ZkAuth {
        proof: vec![],
        target: [3; 32],
        rp_com: [4; 32],
        nonce: 0,
    });
    let other = make_tx([5; 32], native_transfer_payload(id(6), 10));
    let ws = extract_write_set_with_state(&zk, Some(&StateTree::new()));
    assert!(matches!(ws, WriteSet::Global));
    let batches = build_batches(&[zk, other]);
    assert_eq!(batches.len(), 2);
    assert!(batches.iter().all(|batch| batch.tx_indices.len() == 1));
    let mut main = StateTree::new();
    let mut local = main.clone();
    assert!(local.zk_replay_consume([4; 32], [1; 32]));
    ace_n_vm::scheduler::merge_extracted_write_set(&mut main, &local, &ws);
    assert!(!main.zk_replay_consume([4; 32], [1; 32]));
}

#[test]
fn security_global_batch_is_an_ordering_barrier() {
    let txs = vec![
        make_tx(id(1).0, native_transfer_payload(id(2), 100)),
        make_tx(id(3).0, vec![0x10]),
        make_tx(id(4).0, native_transfer_payload(id(5), 100)),
    ];
    assert_eq!(
        build_batches(&txs)
            .iter()
            .map(|b| b.tx_indices.clone())
            .collect::<Vec<_>>(),
        vec![vec![0], vec![1], vec![2]]
    );
}

