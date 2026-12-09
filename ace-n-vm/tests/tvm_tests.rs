//! Tests for the TVM (Tron-compatible) execution path.
//!
//! TVM runs EVM bytecode through revm, so the interesting behaviour is not the
//! interpreter itself (covered by `evm_tests.rs`) but the TVM-specific parts:
//! opcode remapping (0x40/0x41/0x42 → 0x10/0x11/0x12), the receipt carrying
//! `VmId::Tvm`, and — most importantly — that everything a TVM transaction
//! touches stays inside the Tron address namespace instead of leaking into the
//! EVM one.

use ace_model::account::{Account, AccountId};
use ace_model::state_tree::StateTree;
use ace_n_vm::tvm::engine::TvmEngine;
use ace_n_vm::tvm::{MockTvmEngine, OP_TVM_CALL, OP_TVM_CREATE, OP_TVM_TRANSFER};
use ace_n_vm::vm::{VmEngine, VmId};
use ace_n_vm::NVm;
use ace_runtime::crypto::attestation::{auth_public_key_from_seed, make_credential};
use ace_runtime::crypto::TaggedSignature;
use ace_runtime::crypto::{legacy_idcom_evm, legacy_idcom_tron};
use ace_runtime::types::attestation::{Attestation, Domain};
use ace_runtime::types::transaction::{RawChainKind, Transaction};
use sha2::{Digest, Sha256};

/// Init code deploying a runtime that returns the 32-byte word `42` for any call.
///
/// prefix: PUSH1 0x0a, PUSH1 0x0c, PUSH1 0x00, CODECOPY, PUSH1 0x0a, PUSH1 0x00, RETURN
/// runtime: PUSH1 0x2a, PUSH1 0x00, MSTORE, PUSH1 0x20, PUSH1 0x00, RETURN
const ANSWER_INIT_CODE: &str = "600a600c600039600a6000f3602a60005260206000f3";

/// Init code deploying a runtime that stores the first calldata word at slot 0.
///
/// runtime: PUSH1 0x00, CALLDATALOAD, PUSH1 0x00, SSTORE
const SSTORE_INIT_CODE: &str = "6006600c60003960066000f3600035600055";

fn make_tron_tx(sender_id: [u8; 32], payload: Vec<u8>) -> Transaction {
    let mut obj_hash = [0u8; 32];
    obj_hash.copy_from_slice(&Sha256::digest(&payload));

    let attestation = Attestation {
        obj_hash,
        idcom: sender_id,
        domain: Domain::new(1, 0),
        context_tag: [0u8; 16],
        credential: TaggedSignature::ed25519([0u8; 64]),
    };
    // RawChainKind::Tron is what selects the Tron address namespace in RevmEngine.
    Transaction::with_raw_chain(payload, attestation, RawChainKind::Tron, vec![0x00])
}

const SENDER_SEED: [u8; 32] = [0x07; 32];

/// A properly credentialed transaction with no raw-chain envelope, for tests that
/// go through the dispatcher (which verifies the sender credential).
fn make_native_tx(sender_id: [u8; 32], payload: Vec<u8>) -> Transaction {
    let mut obj_hash = [0u8; 32];
    obj_hash.copy_from_slice(&Sha256::digest(&payload));
    let domain = Domain::new(1, 0);
    let credential = make_credential(&SENDER_SEED, &obj_hash, &sender_id, &domain, &[0u8; 16]);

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

fn funded_native_sender(state: &mut StateTree, id_bytes: [u8; 32], balance: u64) -> AccountId {
    let id = AccountId::from_bytes(id_bytes);
    state.insert(Account::with_auth(
        id,
        balance,
        auth_public_key_from_seed(&SENDER_SEED),
    ));
    id
}

/// Insert a funded account addressed in the Tron namespace.
fn funded_tron_sender(state: &mut StateTree, addr: [u8; 20], balance: u64) -> AccountId {
    let id = AccountId::from_bytes(legacy_idcom_tron(&addr));
    let mut account = Account::with_tron_address(id, addr);
    account.balance = balance;
    state.insert(account);
    id
}

fn create_payload(value: u64, gas_limit: u64, init_code: &str) -> Vec<u8> {
    let mut payload = vec![OP_TVM_CREATE];
    payload.extend_from_slice(&value.to_le_bytes());
    payload.extend_from_slice(&gas_limit.to_le_bytes());
    payload.extend_from_slice(&hex::decode(init_code).unwrap());
    payload
}

fn call_payload(to: &[u8; 20], value: u64, gas_limit: u64, calldata: &[u8]) -> Vec<u8> {
    let mut payload = vec![OP_TVM_CALL];
    payload.extend_from_slice(to);
    payload.extend_from_slice(&value.to_le_bytes());
    payload.extend_from_slice(&gas_limit.to_le_bytes());
    payload.extend_from_slice(calldata);
    payload
}

#[test]
fn tvm_engine_id_and_name() {
    assert_eq!(TvmEngine.vm_id(), VmId::Tvm);
    assert_eq!(TvmEngine.name(), "TVM (Tron-compatible, revm)");
}

#[test]
fn tvm_rejects_empty_payload() {
    let mut state = StateTree::new();
    let sender = funded_tron_sender(&mut state, [0x01; 20], 1_000);

    let err = TvmEngine
        .execute(&mut state, &make_tron_tx(sender.0, vec![]), 0)
        .unwrap_err();
    assert!(err.to_string().contains("payload"), "got: {err}");
}

#[test]
fn tvm_unsupported_opcode_rejected() {
    let mut state = StateTree::new();
    let sender = funded_tron_sender(&mut state, [0x02; 20], 1_000);

    // 0x4F routes to the TVM but is not one of call/create/transfer.
    let err = TvmEngine
        .execute(&mut state, &make_tron_tx(sender.0, vec![0x4F]), 0)
        .unwrap_err();
    assert!(
        err.to_string().contains("unsupported TVM opcode"),
        "got: {err}"
    );
}

#[test]
fn tvm_transfer_moves_balance_within_tron_namespace() {
    let mut state = StateTree::new();
    let sender_addr = [0x11; 20];
    let sender = funded_tron_sender(&mut state, sender_addr, 1_000);

    let recipient_addr = [0x22; 20];
    let recipient = AccountId::from_bytes(legacy_idcom_tron(&recipient_addr));

    let mut payload = vec![OP_TVM_TRANSFER];
    payload.extend_from_slice(&recipient_addr);
    payload.extend_from_slice(&250u64.to_le_bytes());

    let receipt = TvmEngine
        .execute(&mut state, &make_tron_tx(sender.0, payload), 0)
        .unwrap();

    assert!(receipt.success, "transfer failed: {:?}", receipt.error);
    assert_eq!(receipt.vm_id, VmId::Tvm);
    assert_eq!(state.get(&sender).unwrap().balance, 750);
    assert_eq!(state.get(&sender).unwrap().nonce, 0, "a raw Tron call consumes no sequence number");
    assert_eq!(state.get(&recipient).unwrap().balance, 250);
    // The recipient is reachable as a Tron address and only as a Tron address.
    assert_eq!(state.resolve_tron(&recipient_addr), Some(&recipient));
    assert_eq!(state.resolve_evm(&recipient_addr), None);
}

#[test]
fn tvm_create_deploys_contract_and_persists_code() {
    let mut state = StateTree::new();
    let sender = funded_tron_sender(&mut state, [0x33; 20], 1_000_000);

    let receipt = TvmEngine
        .execute(
            &mut state,
            &make_tron_tx(sender.0, create_payload(0, 200_000, ANSWER_INIT_CODE)),
            0,
        )
        .unwrap();

    assert!(receipt.success, "deploy failed: {:?}", receipt.error);
    assert_eq!(
        receipt.vm_id,
        VmId::Tvm,
        "receipt must be attributed to TVM"
    );

    let contract_addr = receipt.contract_address.expect("contract address");
    let contract_id = *state
        .resolve_tron(&contract_addr)
        .expect("contract indexed in the Tron namespace");

    // Deployed runtime code is the 10-byte tail of the init code.
    let expected_runtime = hex::decode("602a60005260206000f3").unwrap();
    assert_eq!(
        state
            .get_code(&contract_id)
            .expect("runtime code persisted"),
        expected_runtime.as_slice()
    );
    assert_eq!(state.tron_address(&contract_id), Some(contract_addr));
    assert_eq!(state.get(&sender).unwrap().nonce, 1);
}

#[test]
fn tvm_deployed_contract_is_not_visible_in_the_evm_namespace() {
    let mut state = StateTree::new();
    let sender = funded_tron_sender(&mut state, [0x44; 20], 1_000_000);

    let receipt = TvmEngine
        .execute(
            &mut state,
            &make_tron_tx(sender.0, create_payload(0, 200_000, ANSWER_INIT_CODE)),
            0,
        )
        .unwrap();
    let contract_addr = receipt.contract_address.expect("contract address");

    // The same 20 bytes under the EVM namespace must be a different, empty account.
    assert_eq!(state.resolve_evm(&contract_addr), None);
    let evm_twin = AccountId::from_bytes(legacy_idcom_evm(&contract_addr));
    assert_ne!(evm_twin, *state.resolve_tron(&contract_addr).unwrap());
    assert!(state.get_code(&evm_twin).is_none());
}

#[test]
fn tvm_create_then_call_executes_deployed_runtime() {
    let mut state = StateTree::new();
    let sender = funded_tron_sender(&mut state, [0x55; 20], 1_000_000);

    let deploy = TvmEngine
        .execute(
            &mut state,
            &make_tron_tx(sender.0, create_payload(0, 200_000, ANSWER_INIT_CODE)),
            0,
        )
        .unwrap();
    let contract_addr = deploy.contract_address.expect("contract address");

    let call = TvmEngine
        .execute(
            &mut state,
            &make_tron_tx(sender.0, call_payload(&contract_addr, 0, 200_000, &[])),
            0,
        )
        .unwrap();

    assert!(call.success, "call failed: {:?}", call.error);
    assert_eq!(call.vm_id, VmId::Tvm);

    // The runtime returns the 32-byte word 42.
    let mut expected = [0u8; 32];
    expected[31] = 42;
    assert_eq!(call.return_data.as_deref(), Some(&expected[..]));
    assert_eq!(state.get(&sender).unwrap().nonce, 1, "the deploy consumes a nonce, the call none");
}

#[test]
fn tvm_call_writes_contract_storage() {
    let mut state = StateTree::new();
    let sender = funded_tron_sender(&mut state, [0x66; 20], 1_000_000);

    let deploy = TvmEngine
        .execute(
            &mut state,
            &make_tron_tx(sender.0, create_payload(0, 200_000, SSTORE_INIT_CODE)),
            0,
        )
        .unwrap();
    assert!(deploy.success, "deploy failed: {:?}", deploy.error);
    let contract_addr = deploy.contract_address.expect("contract address");
    let contract_id = *state.resolve_tron(&contract_addr).unwrap();

    let mut calldata = [0u8; 32];
    calldata[31] = 0x2a;
    let call = TvmEngine
        .execute(
            &mut state,
            &make_tron_tx(
                sender.0,
                call_payload(&contract_addr, 0, 200_000, &calldata),
            ),
            0,
        )
        .unwrap();

    assert!(call.success, "call failed: {:?}", call.error);
    assert_eq!(
        state.get_storage(&contract_id, &[0u8; 32]),
        calldata,
        "calldata word must land in storage slot 0"
    );
}

#[test]
fn tvm_call_with_value_transfers_to_the_contract() {
    let mut state = StateTree::new();
    let sender = funded_tron_sender(&mut state, [0x77; 20], 1_000_000);

    let deploy = TvmEngine
        .execute(
            &mut state,
            &make_tron_tx(sender.0, create_payload(0, 200_000, ANSWER_INIT_CODE)),
            0,
        )
        .unwrap();
    let contract_addr = deploy.contract_address.expect("contract address");
    let contract_id = *state.resolve_tron(&contract_addr).unwrap();
    let sender_balance_before = state.get(&sender).unwrap().balance;

    let call = TvmEngine
        .execute(
            &mut state,
            &make_tron_tx(sender.0, call_payload(&contract_addr, 400, 200_000, &[])),
            0,
        )
        .unwrap();

    assert!(call.success, "call failed: {:?}", call.error);
    assert_eq!(state.get(&contract_id).unwrap().balance, 400);
    assert_eq!(
        state.get(&sender).unwrap().balance,
        sender_balance_before - 400
    );
}

#[test]
fn tvm_create_with_failing_init_code_reports_failure() {
    let mut state = StateTree::new();
    let sender = funded_tron_sender(&mut state, [0x88; 20], 1_000_000);

    // PUSH1 0x00, PUSH1 0x00, REVERT
    let receipt = TvmEngine
        .execute(
            &mut state,
            &make_tron_tx(sender.0, create_payload(0, 200_000, "60006000fd")),
            0,
        )
        .unwrap();

    assert!(!receipt.success);
    assert_eq!(receipt.vm_id, VmId::Tvm);
    assert!(receipt.contract_address.is_none());
    assert!(receipt.error.unwrap().contains("revert"));
}

#[test]
fn tvm_sequential_creates_preserve_prior_runtime_code() {
    // Redeploy matrix smoke: a second CREATE must not clobber the first
    // contract's runtime bytecode (distinct CREATE addresses via nonce).
    let mut state = StateTree::new();
    let sender = funded_tron_sender(&mut state, [0x89; 20], 2_000_000);

    let first = TvmEngine
        .execute(
            &mut state,
            &make_tron_tx(sender.0, create_payload(0, 200_000, ANSWER_INIT_CODE)),
            0,
        )
        .unwrap();
    assert!(first.success, "first deploy: {:?}", first.error);
    let addr1 = first.contract_address.expect("first contract address");
    let id1 = *state.resolve_tron(&addr1).expect("first in TRON namespace");
    let code1 = state.get_code(&id1).expect("first runtime").to_vec();
    assert_eq!(code1, hex::decode("602a60005260206000f3").unwrap());

    let second = TvmEngine
        .execute(
            &mut state,
            &make_tron_tx(sender.0, create_payload(0, 200_000, SSTORE_INIT_CODE)),
            0,
        )
        .unwrap();
    assert!(second.success, "second deploy: {:?}", second.error);
    let addr2 = second.contract_address.expect("second contract address");
    assert_ne!(
        addr1, addr2,
        "sequential CREATE must yield distinct addresses"
    );
    let id2 = *state
        .resolve_tron(&addr2)
        .expect("second in TRON namespace");
    let code2 = state.get_code(&id2).expect("second runtime").to_vec();
    assert_eq!(code2, hex::decode("600035600055").unwrap());

    // Prior deployment unchanged.
    assert_eq!(
        state.get_code(&id1).expect("first still present"),
        code1.as_slice()
    );
    assert_eq!(state.resolve_evm(&addr1), None);
    assert_eq!(state.resolve_evm(&addr2), None);
}

#[test]
fn dispatcher_routes_tvm_create_to_the_real_engine() {
    let mut state = StateTree::new();
    let sender = funded_native_sender(&mut state, [0x99; 32], 1_000_000);

    let receipts = NVm::with_defaults().execute_block(
        &mut state,
        &[make_native_tx(
            sender.0,
            create_payload(0, 200_000, ANSWER_INIT_CODE),
        )],
        0,
        0,
    );

    assert_eq!(receipts.len(), 1);
    let receipt = &receipts[0];
    assert!(receipt.success, "deploy failed: {:?}", receipt.error);
    assert_eq!(receipt.vm_id, VmId::Tvm, "0x41 must route to the TVM");
    assert!(
        !receipt.simulated,
        "with_defaults must route TVM to the real revm-backed engine, not the mock"
    );
    assert!(receipt.contract_address.is_some());
}

/// Regression: TVM remaps 0x41→0x11 before calling revm. Receipt must still carry
/// the original ACE tx hash (0x41 payload), or `ace_getTransactionReceipt` cannot
/// find the tx by the hash `ace_sendRawTransaction` / block listing returned.
#[test]
fn tvm_receipt_tx_hash_matches_original_not_remapped_payload() {
    let mut state = StateTree::new();
    let sender = funded_tron_sender(&mut state, [0x44; 20], 1_000_000);

    let tx = make_tron_tx(sender.0, create_payload(0, 200_000, ANSWER_INIT_CODE));
    let submitted_hash = tx.tx_hash();

    let mut remapped = tx.clone();
    remapped.payload[0] = 0x11; // EVM create — what TvmEngine hands to revm
    let remapped_hash = remapped.tx_hash();
    assert_ne!(
        submitted_hash, remapped_hash,
        "precondition: opcode remap must change ACE tx_hash"
    );

    let receipt = TvmEngine.execute(&mut state, &tx, 0).expect("tvm create");
    assert!(receipt.success, "deploy failed: {:?}", receipt.error);
    assert_eq!(
        receipt.tx_hash, submitted_hash,
        "receipt must keep the submitted/block ACE hash, not the remapped 0x11 hash"
    );
    assert_ne!(receipt.tx_hash, remapped_hash);
}

/// A legacy genesis must replay its native-signed TVM deployments in their original namespace.
#[test]
fn legacy_tvm_create_without_tron_raw_chain_lands_in_the_evm_namespace() {
    let mut state = StateTree::new();
    let sender = funded_native_sender(&mut state, [0xCC; 32], 1_000_000);

    let receipts = NVm::with_defaults().execute_block(
        &mut state,
        &[make_native_tx(
            sender.0,
            create_payload(0, 200_000, ANSWER_INIT_CODE),
        )],
        0,
        0,
    );
    let contract_addr = receipts[0].contract_address.expect("contract address");

    assert!(
        state.resolve_evm(&contract_addr).is_some(),
        "without a Tron raw_chain envelope the contract is EVM-addressed"
    );
    assert!(
        state.resolve_tron(&contract_addr).is_none(),
        "and it is NOT reachable as a Tron address"
    );
}

#[test]
fn tvm_native_signed_create_call_and_transfer_use_the_genesis_namespace() {
    let mut state = StateTree::new();
    ace_n_vm::tvm::enable_tron_namespace_at_genesis(&mut state);
    let sender = funded_native_sender(&mut state, [0xCC; 32], 1_000_000);
    let vm = NVm::with_defaults();
    let deploy = make_native_tx(sender.0, create_payload(0, 200_000, SSTORE_INIT_CODE));
    let receipt = vm.execute_transaction(&mut state, &deploy, 0, 0).unwrap();
    assert_eq!(receipt.tx_hash, deploy.tx_hash());
    let address = receipt.contract_address.unwrap();
    let contract = AccountId::from_bytes(legacy_idcom_tron(&address));
    assert_eq!(state.resolve_tron(&address), Some(&contract));
    assert!(state.resolve_evm(&address).is_none());

    let value = [0x14; 32];
    let call = make_native_tx(sender.0, call_payload(&address, 20, 200_000, &value));
    assert!(vm.execute_transaction(&mut state, &call, 0, 0).unwrap().success);
    assert_eq!(state.get_storage(&contract, &[0; 32]), value);
    assert_eq!(state.get(&contract).unwrap().balance, 20);

    let to = [0x72; 20];
    let evm_account = AccountId::from_bytes(legacy_idcom_evm(&to));
    let tron_account = funded_tron_sender(&mut state, to, 5);
    let mut evm_twin = Account::with_evm_address(evm_account, to);
    evm_twin.balance = 3;
    state.insert(evm_twin);
    let mut payload = vec![OP_TVM_TRANSFER];
    payload.extend(to);
    payload.extend(250u64.to_le_bytes());
    let transfer = make_native_tx(sender.0, payload);
    let receipt = vm.execute_transaction(&mut state, &transfer, 0, 0).unwrap();
    assert!(receipt.success);
    assert_eq!(state.get(&tron_account).unwrap().balance, 255);
    assert_eq!(state.get(&evm_account).unwrap().balance, 3);
    assert_eq!(state.get(&sender).unwrap().balance, 1_000_000 - 270);
    assert_eq!(state.get(&sender).unwrap().nonce, 1, "the create consumes a nonce, the call and the transfer none");
    assert!(vm.execute_transaction(&mut state, &transfer, 0, 0).is_err());
}

// --- Mock engine (test-stub dispatcher path) ---------------------------------

#[test]
fn mock_tvm_engine_id_and_name() {
    assert_eq!(MockTvmEngine.vm_id(), VmId::Tvm);
    assert_eq!(MockTvmEngine.name(), "Mock TVM (Tron-compatible)");
}

#[test]
fn mock_tvm_marks_receipts_as_simulated() {
    let mut state = StateTree::new();
    let sender = funded_tron_sender(&mut state, [0xAA; 20], 1_000);

    for opcode in [OP_TVM_CALL, OP_TVM_CREATE, OP_TVM_TRANSFER] {
        let receipt = MockTvmEngine
            .execute(&mut state, &make_tron_tx(sender.0, vec![opcode, 0x00]), 0)
            .unwrap();
        assert!(receipt.success);
        assert_eq!(receipt.vm_id, VmId::Tvm);
        assert!(
            receipt.simulated,
            "0x{opcode:02x} receipt must be flagged simulated so it is never mistaken for real execution"
        );
        assert!(receipt.contract_address.is_none());
    }
}

#[test]
fn mock_tvm_unsupported_opcode_rejected() {
    let mut state = StateTree::new();
    let sender = funded_tron_sender(&mut state, [0xBB; 20], 1_000);

    let err = MockTvmEngine
        .execute(&mut state, &make_tron_tx(sender.0, vec![0x4E]), 0)
        .unwrap_err();
    assert!(
        err.to_string().contains("unsupported TVM opcode"),
        "got: {err}"
    );
}
