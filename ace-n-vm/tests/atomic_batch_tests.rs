//! Atomic cross-VM batch (`OP_ATOMIC_BATCH`).

use std::collections::HashSet;

use ace_engine::executor::{TransactionOp, MAX_ATOMIC_BATCH_CALLS, OP_ATOMIC_BATCH};
use ace_model::account::{Account, AccountId};
use ace_model::state_tree::StateTree;
use ace_n_vm::dispatcher::NVm;
use ace_n_vm::error::NVmError;
use ace_n_vm::scheduler::{extract_write_set, WriteSet};
use ace_n_vm::vm::VmId;
use ace_runtime::crypto::attestation::{auth_public_key_from_seed, make_credential};
use ace_runtime::types::attestation::{Attestation, Domain};
use ace_runtime::types::transaction::{Transaction, ZkAuth};
use sha2::{Digest, Sha256};

const ALICE_SEED: [u8; 32] = [1u8; 32];
const ALICE: AccountId = AccountId([1u8; 32]);
const BOB: AccountId = AccountId([2u8; 32]);
const CAROL: AccountId = AccountId([3u8; 32]);

fn setup() -> StateTree {
    let mut state = StateTree::new();
    state.insert(Account::with_auth(ALICE, 10_000, auth_public_key_from_seed(&ALICE_SEED)));
    state.insert(Account::with_balance(BOB, 1_000));
    state.insert(Account::with_balance(CAROL, 0));
    state
}

fn signed(payload: Vec<u8>) -> Transaction {
    let obj_hash: [u8; 32] = Sha256::digest(&payload).into();
    let domain = Domain::new(1, 0);
    let credential = make_credential(&ALICE_SEED, &obj_hash, &ALICE.0, &domain, &[0u8; 16]);
    Transaction::new(
        payload,
        Attestation { obj_hash, idcom: ALICE.0, domain, context_tag: [0u8; 16], credential },
    )
}

fn batch(nonce: u64, calls: Vec<Vec<u8>>) -> Vec<u8> {
    TransactionOp::AtomicBatch { nonce, calls }.encode()
}

/// EVM transfer (0x12) of `value` to `to`'s EVM address.
fn evm_transfer(to: AccountId, value: u64) -> Vec<u8> {
    let mut payload = vec![0x12];
    payload.extend_from_slice(&ace_n_vm::cross_vm::AddressResolver::to_evm_address(&to));
    payload.extend_from_slice(&value.to_le_bytes());
    payload
}

/// Move `transfer(recipient, amount)` (0x50) with the sender sequence nonce.
fn move_transfer(nonce: u64, recipient: AccountId, amount: u64) -> Vec<u8> {
    let mut payload = vec![0x50];
    payload.extend_from_slice(&nonce.to_le_bytes());
    payload.extend_from_slice(&[0u8; 32]);
    let mut module_name = [0u8; 32];
    module_name[..4].copy_from_slice(b"test");
    payload.extend_from_slice(&module_name);
    payload.extend_from_slice(&(b"transfer".len() as u16).to_le_bytes());
    payload.extend_from_slice(b"transfer");
    payload.extend_from_slice(&2u16.to_le_bytes());
    payload.push(0x05);
    payload.extend_from_slice(recipient.as_bytes());
    payload.push(0x03);
    payload.extend_from_slice(&amount.to_le_bytes());
    payload
}

fn balance(state: &StateTree, id: &AccountId) -> u64 {
    state.get(id).map(|a| a.balance).unwrap_or(0)
}

fn nonce(state: &StateTree) -> u64 {
    state.get(&ALICE).unwrap().nonce
}

#[test]
fn a_batch_of_an_evm_call_and_a_move_call_takes_effect_together() {
    let mut state = setup();
    let bob_before = balance(&state, &BOB);
    // The batch consumes nonce 0; a native EVM call carries no sequence number and consumes none, so the
    // Move call carries nonce 1: each call sees the account nonce as the calls before it left it.
    let tx = signed(batch(0, vec![evm_transfer(BOB, 500), move_transfer(1, CAROL, 250)]));

    let receipt = NVm::with_defaults().execute_transaction(&mut state, &tx, 0, 0).expect("batch");

    assert!(receipt.success);
    assert_eq!(receipt.vm_id, VmId::AceNative);
    assert_eq!(receipt.gas_used, Some(21_000), "only the EVM call's gas counts");
    assert_ne!(balance(&state, &BOB), bob_before, "the EVM call took effect");
    assert_eq!(balance(&state, &CAROL), 250, "the Move call took effect");
    assert_eq!(nonce(&state), 2, "the batch and the Move call each consume a nonce, the EVM call none");
}

#[test]
fn a_failing_later_call_rolls_back_the_earlier_ones() {
    let vm = NVm::with_defaults();
    // A Move call with a wrong nonce fails with an error; one with a zero amount reports success == false and
    // would still consume its nonce on its own. Both fail the whole batch.
    for failing in [move_transfer(7, CAROL, 250), move_transfer(1, CAROL, 0)] {
        let mut state = setup();
        let before = state.compute_root();
        let tx = signed(batch(0, vec![evm_transfer(BOB, 500), failing]));

        assert!(vm.execute_transaction(&mut state, &tx, 0, 0).is_err());
        assert_eq!(state.compute_root(), before, "nothing of the batch remains, not even its nonce");
    }
}

#[test]
fn a_call_on_a_disabled_surface_fails_the_batch() {
    let mut state = setup();
    let before = state.compute_root();
    let mut vm = NVm::with_defaults();
    vm.set_enabled_surfaces(Some(HashSet::from([VmId::AceNative, VmId::Evm])));
    let tx = signed(batch(0, vec![evm_transfer(BOB, 500), move_transfer(1, CAROL, 250)]));

    let err = vm.execute_transaction(&mut state, &tx, 0, 0).unwrap_err();

    assert!(matches!(err, NVmError::SurfaceDisabled(VmId::Move)), "{err}");
    assert_eq!(state.compute_root(), before);
}

#[test]
fn a_credential_signed_batch_cannot_be_replayed() {
    let mut state = setup();
    let vm = NVm::with_defaults();
    let tx = signed(batch(0, vec![evm_transfer(BOB, 500)]));

    vm.execute_transaction(&mut state, &tx, 0, 0).expect("first");
    let err = vm.execute_transaction(&mut state, &tx, 0, 0).unwrap_err();

    assert!(err.to_string().contains("invalid nonce"), "{err}");
    assert_eq!(nonce(&state), 1, "the first run consumed the batch nonce only");
}

#[test]
fn a_zk_ace_batch_consumes_its_replay_commitment_instead_of_the_nonce() {
    let mut state = setup();
    let vm = NVm::with_defaults();
    // The batch nonce field is ignored under ZK-ACE and the EVM call consumes no nonce, so the Move call carries 0.
    let mut tx = signed(batch(99, vec![evm_transfer(BOB, 500), move_transfer(0, CAROL, 250)]));
    tx.zk_auth = Some(ZkAuth { proof: vec![1], target: [0u8; 32], rp_com: [0x5A; 32], nonce: 0 });

    // The node verifies the proof before execution (`pre_verified`).
    let receipt = vm.execute_transaction_pre_verified(&mut state, &tx, 0, 0, true).expect("zk batch");

    assert!(receipt.success);
    assert!(state.zk_replay_contains(&[0x5A; 32]));
    assert_eq!(nonce(&state), 1, "the Move call consumed a nonce; the batch and the EVM call did not");
    assert_eq!(balance(&state, &CAROL), 250);
    let err = vm.execute_transaction_pre_verified(&mut state, &tx, 0, 0, true).unwrap_err();
    assert!(err.to_string().contains("replay commitment already consumed"), "{err}");
}

#[test]
fn zk_ace_may_authorize_an_atomic_batch() {
    let op = TransactionOp::decode(&batch(0, vec![evm_transfer(BOB, 1)])).unwrap();
    assert!(ace_engine::zk_identity_authorizes(&op));
}

#[test]
fn the_batch_encoding_is_strict() {
    let ok = batch(0, vec![evm_transfer(BOB, 1)]);
    assert!(TransactionOp::decode(&ok).is_ok());

    let mut trailing = ok.clone();
    trailing.push(0);
    let mut bad_version = ok.clone();
    bad_version[1] = 2;
    let too_many = batch(0, vec![evm_transfer(BOB, 1); MAX_ATOMIC_BATCH_CALLS + 1]);
    let empty = batch(0, vec![]);
    let native_transfer = TransactionOp::Transfer { nonce: 0, to: BOB, amount: 1 }.encode();
    let nested = batch(0, vec![ok.clone()]);
    let bvm = batch(0, vec![vec![0x30, 0, 0]]);
    let intercepted_bitcoin = batch(0, vec![vec![0x15, 0, 0]]);
    let amm = batch(0, vec![vec![0x21, 0, 0]]);
    let native_call = batch(0, vec![native_transfer]);
    for (name, payload) in [
        ("trailing", trailing),
        ("version", bad_version),
        ("too many", too_many),
        ("empty", empty),
        ("native", native_call),
        ("nested", nested),
        ("bvm", bvm),
        ("bitcoin system", intercepted_bitcoin),
        ("amm", amm),
    ] {
        assert!(TransactionOp::decode(&payload).is_err(), "{name} must be refused");
    }
    assert_eq!(ok[0], OP_ATOMIC_BATCH);
}

#[test]
fn a_batch_declares_the_gas_of_all_its_evm_calls_and_runs_alone() {
    let payload = batch(0, vec![evm_transfer(BOB, 1), move_transfer(1, CAROL, 1), evm_transfer(CAROL, 1)]);
    assert_eq!(ace_n_vm::evm::engine::evm_tx_gas_limit(&payload), 42_000);
    assert!(matches!(extract_write_set(&signed(payload)), WriteSet::Global));
}

#[test]
fn atomic_batches_apply_from_genesis_on_mainnet_testnet_and_development_chains() {
    // Both public networks open atomic batches from slot 0 (decided 2026-12-12).
    for chain_id in [122_766, 122_776] {
        let domain = Domain::new(chain_id, 9_000_000);
        assert!(
            ace_runtime::config::atomic_batch_active(&domain),
            "chain {chain_id}"
        );
    }
    // Development chains start with them.
    assert!(ace_runtime::config::atomic_batch_active(&Domain::new(1, 0)));
}
