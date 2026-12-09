//! Tests for MockEvmEngine, RevmEngine, and precompiles.

use ace_model::account::{Account, AccountId};
use ace_model::state_tree::StateTree;
use ace_n_vm::evm::engine::RevmEngine;
use ace_n_vm::evm::precompile::{all_precompiles, PRECOMPILE_BASE};
use ace_n_vm::evm::{MockEvmEngine, OP_EVM_CALL, OP_EVM_CREATE, OP_EVM_TRANSFER};
use ace_n_vm::vm::{VmEngine, VmId};
use ace_runtime::crypto::TaggedSignature;
use ace_runtime::crypto::{legacy_idcom_evm, legacy_idcom_tron};
use ace_runtime::types::attestation::{Attestation, Domain};
use ace_runtime::types::transaction::{RawChainKind, Transaction};
use sha2::{Digest, Sha256};

fn make_tx(sender_id: [u8; 32], payload: Vec<u8>) -> Transaction {
    make_tx_with_raw_kind(sender_id, payload, None)
}

fn make_tx_with_raw_kind(
    sender_id: [u8; 32],
    payload: Vec<u8>,
    raw_kind: Option<RawChainKind>,
) -> Transaction {
    let mut hasher = Sha256::new();
    hasher.update(&payload);
    let result = hasher.finalize();
    let mut obj_hash = [0u8; 32];
    obj_hash.copy_from_slice(&result);

    let attestation = Attestation {
        obj_hash,
        idcom: sender_id,
        domain: Domain::new(1, 0),
        context_tag: [0u8; 16],
        credential: TaggedSignature::ed25519([0u8; 64]),
    };

    match raw_kind {
        Some(kind) => Transaction::with_raw_chain(payload, attestation, kind, vec![0x00]),
        None => Transaction::new(payload, attestation),
    }
}

#[test]
fn evm_engine_id_and_name() {
    let engine = MockEvmEngine;
    assert_eq!(engine.vm_id(), VmId::Evm);
    assert_eq!(engine.name(), "Mock EVM (Cancun)");
}

#[test]
fn evm_call_succeeds() {
    let mut state = StateTree::new();
    let alice = AccountId::from_bytes([1u8; 32]);
    state.insert(Account::new(alice));

    let engine = MockEvmEngine;
    let tx = make_tx(alice.0, vec![OP_EVM_CALL, 0xAA]);
    let receipt = engine.execute(&mut state, &tx, 0).unwrap();
    assert!(receipt.success);
    assert_eq!(receipt.vm_id, VmId::Evm);
}

#[test]
fn evm_create_succeeds() {
    let mut state = StateTree::new();
    let alice = AccountId::from_bytes([1u8; 32]);
    state.insert(Account::new(alice));

    let engine = MockEvmEngine;
    let tx = make_tx(alice.0, vec![OP_EVM_CREATE, 0x00]);
    let receipt = engine.execute(&mut state, &tx, 0).unwrap();
    assert!(receipt.success);
}

#[test]
fn evm_transfer_succeeds() {
    let mut state = StateTree::new();
    let alice = AccountId::from_bytes([1u8; 32]);
    state.insert(Account::new(alice));

    let engine = MockEvmEngine;
    let tx = make_tx(alice.0, vec![OP_EVM_TRANSFER, 0x01]);
    let receipt = engine.execute(&mut state, &tx, 0).unwrap();
    assert!(receipt.success);
}

#[test]
fn evm_unsupported_opcode() {
    let mut state = StateTree::new();
    let alice = AccountId::from_bytes([1u8; 32]);
    state.insert(Account::new(alice));

    let engine = MockEvmEngine;
    // 0x1F is in EVM range but not a known sub-opcode
    let tx = make_tx(alice.0, vec![0x1F]);
    let err = engine.execute(&mut state, &tx, 0).unwrap_err();
    assert!(err.to_string().contains("unsupported EVM opcode"));
}

#[test]
#[cfg(feature = "mock-precompile")]
fn precompile_stubs_all_succeed() {
    let precompiles = all_precompiles();
    assert_eq!(precompiles.len(), 8);

    for (i, pc) in precompiles.iter().enumerate() {
        let expected_addr = PRECOMPILE_BASE + i as u16;
        assert_eq!(pc.address(), expected_addr);

        if expected_addr == 0x0106 {
            // CrossVmCall: opcode 0x01 + 20-byte EVM address -> 32-byte ACE AccountId
            let mut input = vec![0x01];
            input.extend_from_slice(&[0xAA; 20]);
            let result = pc.execute(&input).unwrap();
            assert_eq!(result.len(), 32);
        } else if expected_addr == 0x0107 {
            // ResolveSvmAddress: 32-byte ACE AccountId -> 32-byte SVM address
            let result = pc.execute(&[0xBB; 32]).unwrap();
            assert_eq!(result.len(), 32);
        } else {
            let result = pc.execute(&[0x00, 0x01]).unwrap();
            assert_eq!(
                result,
                vec![0xFF, 0x00],
                "mock marker expected for 0x{:04X}",
                expected_addr
            );
        }
    }
}

#[test]
fn revm_transfer_preserves_explicit_raw_evm_addresses() {
    let mut state = StateTree::new();
    let sender_addr = [0x11; 20];
    let sender_id = AccountId::from_bytes(legacy_idcom_evm(&sender_addr));
    let mut sender = Account::with_evm_address(sender_id, sender_addr);
    sender.balance = 1_000;
    state.insert(sender);

    let recipient_addr = [0x22; 20];
    let recipient_id = AccountId::from_bytes(legacy_idcom_evm(&recipient_addr));

    let mut payload = vec![OP_EVM_TRANSFER];
    payload.extend_from_slice(&recipient_addr);
    payload.extend_from_slice(&250u64.to_le_bytes());

    let engine = RevmEngine::default();
    let receipt = engine
        .execute(&mut state, &make_tx(sender_id.0, payload), 0)
        .unwrap();

    assert!(receipt.success);
    assert_eq!(state.get(&sender_id).unwrap().balance, 750);
    assert_eq!(state.get(&sender_id).unwrap().nonce, 0, "a native call consumes no sequence number");
    assert_eq!(state.resolve_evm(&sender_addr), Some(&sender_id));
    assert_eq!(state.resolve_evm(&recipient_addr), Some(&recipient_id));
    assert_eq!(state.evm_address(&recipient_id), Some(recipient_addr));
    assert_eq!(state.get(&recipient_id).unwrap().balance, 250);
}

#[test]
fn revm_create_tracks_contract_under_original_evm_address() {
    let mut state = StateTree::new();
    let sender_addr = [0x33; 20];
    let sender_id = AccountId::from_bytes(legacy_idcom_evm(&sender_addr));
    let mut sender = Account::with_evm_address(sender_id, sender_addr);
    sender.balance = 1_000_000;
    state.insert(sender);

    let init_code = hex::decode("600a600c600039600a6000f3602a60005260206000f3").unwrap();
    let mut payload = vec![OP_EVM_CREATE];
    payload.extend_from_slice(&0u64.to_le_bytes());
    payload.extend_from_slice(&200_000u64.to_le_bytes());
    payload.extend_from_slice(&init_code);

    let engine = RevmEngine::default();
    let receipt = engine
        .execute(&mut state, &make_tx(sender_id.0, payload), 0)
        .unwrap();
    let contract_addr = receipt.contract_address.expect("contract address");
    let contract_id = *state
        .resolve_evm(&contract_addr)
        .expect("contract indexed by canonical address");

    assert!(receipt.success);
    assert!(state.get_code(&contract_id).is_some());
    assert_eq!(state.evm_address(&contract_id), Some(contract_addr));
}

#[test]
fn revm_tron_namespace_keeps_tron_addresses_separate_from_evm() {
    let mut state = StateTree::new();
    let sender_addr = [0x44; 20];
    let sender_id = AccountId::from_bytes(legacy_idcom_tron(&sender_addr));
    let mut sender = Account::with_tron_address(sender_id, sender_addr);
    sender.balance = 100;
    state.insert(sender);

    let recipient_addr = [0x55; 20];
    let recipient_id = AccountId::from_bytes(legacy_idcom_tron(&recipient_addr));

    let mut payload = vec![OP_EVM_TRANSFER];
    payload.extend_from_slice(&recipient_addr);
    payload.extend_from_slice(&40u64.to_le_bytes());

    let engine = RevmEngine::default();
    let receipt = engine.execute(
        &mut state,
        &make_tx_with_raw_kind(sender_id.0, payload, Some(RawChainKind::Tron)),
        0,
    );

    let receipt = receipt.expect("tron transfer");
    assert!(receipt.success);
    assert_eq!(state.resolve_tron(&recipient_addr), Some(&recipient_id));
    assert_eq!(state.resolve_evm(&recipient_addr), None);
    assert_eq!(state.get(&recipient_id).unwrap().balance, 40);
}

#[test]
fn revm_state_diff_rolls_back_when_balance_exceeds_u64() {
    let mut state = StateTree::new();
    let sender_addr = [0x66; 20];
    let sender_id = AccountId::from_bytes(legacy_idcom_evm(&sender_addr));
    let mut sender = Account::with_evm_address(sender_id, sender_addr);
    sender.balance = 10;
    state.insert(sender);

    let recipient_addr = [0x77; 20];
    let recipient_id = AccountId::from_bytes(legacy_idcom_evm(&recipient_addr));
    let mut recipient = Account::with_evm_address(recipient_id, recipient_addr);
    recipient.balance = u64::MAX;
    state.insert(recipient);

    let mut payload = vec![OP_EVM_TRANSFER];
    payload.extend_from_slice(&recipient_addr);
    payload.extend_from_slice(&1u64.to_le_bytes());

    let engine = RevmEngine::default();
    let receipt = engine
        .execute(&mut state, &make_tx(sender_id.0, payload), 0)
        .unwrap();

    assert!(!receipt.success);
    assert!(receipt.error.unwrap().contains("u64::MAX"));
    assert_eq!(state.get(&sender_id).unwrap().balance, 10);
    assert_eq!(state.get(&sender_id).unwrap().nonce, 0, "a native call consumes no sequence number");
    assert_eq!(state.get(&recipient_id).unwrap().balance, u64::MAX);
}

/// revm's `EvmState` is a hash map whose iteration order is seeded per
/// process. The write-back must not depend on it: separate processes that run
/// the same transaction must produce the same state root and state changes.
#[test]
fn revm_write_back_is_identical_across_processes() {
    const CHILD_ENV: &str = "ACE_EVM_WRITE_BACK_CHILD";
    if std::env::var_os(CHILD_ENV).is_some() {
        let mut state = StateTree::new();
        let sender_addr = [0xa1; 20];
        let sender_id = AccountId::from_bytes(legacy_idcom_evm(&sender_addr));
        let mut sender = Account::with_evm_address(sender_id, sender_addr);
        sender.balance = 1_000_000;
        state.insert(sender);

        // Constructor that sends 1 base unit (10^9 wei) to each of six addresses.
        let mut init_code = Vec::new();
        for i in 0..6u8 {
            init_code.extend_from_slice(&[0x60, 0, 0x60, 0, 0x60, 0, 0x60, 0, 0x63, 0x3b, 0x9a, 0xca, 0x00, 0x73]);
            init_code.extend_from_slice(&[0xb0 + i; 20]);
            init_code.extend_from_slice(&[0x5a, 0xf1, 0x50]);
        }
        init_code.push(0x00);
        let mut payload = vec![OP_EVM_CREATE];
        payload.extend_from_slice(&6u64.to_le_bytes());
        payload.extend_from_slice(&1_000_000u64.to_le_bytes());
        payload.extend_from_slice(&init_code);

        let receipt = RevmEngine::default()
            .execute(&mut state, &make_tx(sender_id.0, payload), 0)
            .unwrap();
        assert!(receipt.success, "{:?}", receipt.error);
        println!(
            "WRITE_BACK {} {:?}",
            hex::encode(state.compute_root()),
            receipt.state_changes
        );
        return;
    }

    let exe = std::env::current_exe().unwrap();
    let outputs: Vec<String> = (0..6)
        .map(|_| {
            let out = std::process::Command::new(&exe)
                .args([
                    "revm_write_back_is_identical_across_processes",
                    "--exact",
                    "--nocapture",
                    "--test-threads=1",
                ])
                .env(CHILD_ENV, "1")
                .output()
                .unwrap();
            assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
            String::from_utf8_lossy(&out.stdout)
                .lines()
                .find_map(|l| l.find("WRITE_BACK ").map(|i| l[i..].to_string()))
                .expect("child result line")
        })
        .collect();
    assert!(
        outputs.iter().all(|o| o == &outputs[0]),
        "write-back differs between processes:\n{}",
        outputs.join("\n")
    );
}

/// Two EVM addresses that resolve to one ACE account (its bound address and
/// the legacy address its id derives from) must not each write an absolute
/// balance for that account within one execution.
#[test]
fn revm_two_aliases_of_one_account_do_not_overwrite_its_balance() {
    let mut state = StateTree::new();
    let legacy_addr = [0xc1; 20];
    let bound_addr = [0xc2; 20];
    let account_id = AccountId::from_bytes(legacy_idcom_evm(&legacy_addr));
    let mut account = Account::with_evm_address(account_id, bound_addr);
    account.balance = 1_000;
    state.insert(account);
    assert_eq!(state.resolve_evm_account_id(&bound_addr), Some(account_id));
    assert_eq!(state.resolve_evm_account_id(&legacy_addr), Some(account_id));

    let mut payload = vec![OP_EVM_TRANSFER];
    payload.extend_from_slice(&legacy_addr);
    payload.extend_from_slice(&250u64.to_le_bytes());
    let receipt = RevmEngine::default()
        .execute(&mut state, &make_tx(account_id.0, payload), 0)
        .unwrap();

    assert!(!receipt.success, "aliased write-back must be rejected");
    let account = state.get(&account_id).unwrap();
    assert_eq!(account.balance, 1_000);
    assert_eq!(account.evm_address, Some(bound_addr));
}

/// Inner `CALL` to a runtime ERC-20 alias moves the ledger. A reverted frame does not.
/// Regression: a native call to a runtime ERC-20 alias takes a fast
/// path before revm that bumped the sender's nonce like revm does, so it
/// voided native transactions signed at that sequence. It consumes no
/// sequence number now, succeeding or failing.
#[test]
fn a_native_runtime_erc20_call_consumes_no_sequence_number() {
    use ace_n_vm::token_runtime;

    let mut state = StateTree::new();
    let sender_addr = [0x92; 20];
    let sender_id = AccountId::from_bytes(legacy_idcom_evm(&sender_addr));
    let mut sender = Account::with_evm_address(sender_id, sender_addr);
    sender.balance = 1_000_000;
    state.insert(sender);
    let mint = [0x45u8; 32];
    token_runtime::create_mint(&mut state, &mint, 6, sender_id.as_bytes()).unwrap();
    token_runtime::mint_to_owner(&mut state, &mint, sender_id.as_bytes(), 1_000, &sender_id).unwrap();
    let token = token_runtime::runtime_erc20_address_for_mint(&mint);
    let engine = RevmEngine::default();

    let approved = engine
        .execute(&mut state, &make_tx(sender_id.0, call_token(&token, &abi_approve(&[0x93; 20], 400))), 0)
        .unwrap();
    assert!(approved.success, "{:?}", approved.error);
    assert_eq!(state.get(&sender_id).unwrap().nonce, 0);

    let refused = engine
        .execute(&mut state, &make_tx(sender_id.0, call_token(&token, &[0xde, 0xad, 0xbe, 0xef])), 0)
        .unwrap();
    assert!(!refused.success);
    assert_eq!(state.get(&sender_id).unwrap().nonce, 0);
}

#[test]
fn revm_contract_call_moves_runtime_erc20_and_reverts() {
    use ace_n_vm::token_runtime;

    let mut state = StateTree::new();
    let sender_addr = [0x91; 20];
    let sender_id = AccountId::from_bytes(legacy_idcom_evm(&sender_addr));
    let mut sender = Account::with_evm_address(sender_id, sender_addr);
    sender.balance = 1_000_000;
    state.insert(sender);

    let init = hex::decode(include_str!("fixtures/puller.hex").trim()).unwrap();
    let engine = RevmEngine::default();
    let created = engine
        .execute(&mut state, &make_tx(sender_id.0, call_create(&init)), 0)
        .unwrap();
    assert!(created.success, "{:?}", created.error);
    let puller = created.contract_address.expect("puller");

    let mint = [0x44u8; 32];
    token_runtime::create_mint(&mut state, &mint, 6, sender_id.as_bytes()).unwrap();
    token_runtime::mint_to_owner(&mut state, &mint, sender_id.as_bytes(), 1_000, &sender_id).unwrap();
    let token = token_runtime::runtime_erc20_address_for_mint(&mint);

    let approved = engine
        .execute(
            &mut state,
            &make_tx(sender_id.0, call_token(&token, &abi_approve(&puller, 400))),
            0,
        )
        .unwrap();
    assert!(approved.success, "{:?}", approved.error);

    let pulled = engine
        .execute(
            &mut state,
            &make_tx(sender_id.0, call_contract(&puller, &abi_pull(&token, 400))),
            0,
        )
        .unwrap();
    assert!(pulled.success, "{:?}", pulled.error);
    assert!(
        pulled.state_changes.iter().any(|change| matches!(
            change,
            ace_engine::receipt::StateChange::StorageChange { account, .. }
                if account == &token_runtime::token_program_account_id()
        )),
        "runtime ERC-20 token-program storage must be present in the receipt"
    );
    let returned = pulled.return_data.unwrap();
    assert_eq!(u64::from_be_bytes(returned[24..32].try_into().unwrap()), 400);
    let puller_id = *state.resolve_evm(&puller).unwrap();
    assert_eq!(token_runtime::balance_of(&state, &mint, &sender_id), 600);
    assert_eq!(token_runtime::balance_of(&state, &mint, &puller_id), 400);
    assert!(state.resolve_evm(&token).is_none(), "alias must not become an account");

    let undone = engine
        .execute(
            &mut state,
            &make_tx(sender_id.0, call_contract(&puller, &abi_pull_revert(&token, 100))),
            0,
        )
        .unwrap();
    assert!(!undone.success, "pullAndRevert must revert the frame");
    assert_eq!(token_runtime::balance_of(&state, &mint, &sender_id), 600);
    assert_eq!(token_runtime::balance_of(&state, &mint, &puller_id), 400);
}

/// Runtime ERC-20 tokens paid to a CREATE address before
/// deployment belong to the contract deployed there.
#[test]
fn revm_prefunded_create_address_keeps_runtime_erc20_balance() {
    use ace_n_vm::token_runtime;

    let mut state = StateTree::new();
    let sender_addr = [0x92; 20];
    let sender_id = AccountId::from_bytes(legacy_idcom_evm(&sender_addr));
    let mut sender = Account::with_evm_address(sender_id, sender_addr);
    sender.balance = 1_000_000;
    state.insert(sender);

    let nonce = state.get(&sender_id).unwrap().nonce;
    let future = revm::primitives::Address::from(sender_addr).create(nonce).0 .0;
    let mint = [0x45u8; 32];
    token_runtime::create_mint(&mut state, &mint, 6, sender_id.as_bytes()).unwrap();
    token_runtime::mint_to_owner(&mut state, &mint, &legacy_idcom_evm(&future), 500, &sender_id)
        .unwrap();

    let init = hex::decode(include_str!("fixtures/puller.hex").trim()).unwrap();
    let created = RevmEngine::default()
        .execute(&mut state, &make_tx(sender_id.0, call_create(&init)), 0)
        .unwrap();
    assert!(created.success, "{:?}", created.error);
    assert_eq!(created.contract_address, Some(future));
    let contract_id = *state.resolve_evm(&future).unwrap();
    assert_eq!(token_runtime::balance_of(&state, &mint, &contract_id), 500);
}

/// A failing ACE precompile reverts only its frame, so a
/// caller that ignores it succeeds and the tx consumes its nonce.
#[cfg(not(feature = "mock-precompile"))]
#[test]
fn revm_failing_precompile_is_catchable() {
    let mut state = StateTree::new();
    let sender_addr = [0x93; 20];
    let sender_id = AccountId::from_bytes(legacy_idcom_evm(&sender_addr));
    let mut sender = Account::with_evm_address(sender_id, sender_addr);
    sender.balance = 1_000_000;
    state.insert(sender);

    // CALL(gas, 0x0100, 0, 0, 0, 0, 0); POP; RETURN(0, 0)
    let init = hex::decode("60006000600060006000610100".to_string() + "5af15060006000f3").unwrap();
    let receipt = RevmEngine::default()
        .execute(&mut state, &make_tx(sender_id.0, call_create(&init)), 0)
        .expect("a precompile failure must not abort the tx");
    assert!(receipt.success, "{:?}", receipt.error);
    assert_eq!(state.get(&sender_id).unwrap().nonce, 1);
}

fn deploy_runtime(runtime: &[u8], value: u64) -> Vec<u8> {
    let n = runtime.len() as u8;
    let mut init = vec![0x60, n, 0x60, 0x0c, 0x60, 0x00, 0x39, 0x60, n, 0x60, 0x00, 0xf3];
    init.extend_from_slice(runtime);
    let mut payload = vec![OP_EVM_CREATE];
    payload.extend_from_slice(&value.to_le_bytes());
    payload.extend_from_slice(&2_000_000u64.to_le_bytes());
    payload.extend(init);
    payload
}

/// Native value a contract sends is checked against the recipient's receive
/// policy with the transaction sender as payer. Allowlisting only the
/// forwarder does not admit its caller. A refusal reverts only that call.
#[test]
fn revm_native_value_receive_policy_uses_contract_and_is_catchable() {
    use ace_engine::receive_policy::{self, StakeParams};

    let mut state = StateTree::new();
    let sender_addr = [0x94; 20];
    let sender_id = AccountId::from_bytes(legacy_idcom_evm(&sender_addr));
    let mut sender = Account::with_evm_address(sender_id, sender_addr);
    sender.balance = 1_000_000;
    state.insert(sender);
    let params = StakeParams { stake: 0, unbond_slots: 0 };
    let mut recipient = |addr: [u8; 20], mode: u8| {
        let id = AccountId::from_bytes(legacy_idcom_evm(&addr));
        state.insert(Account::with_evm_address(id, addr));
        receive_policy::set_mode(&mut state, &id, mode, 0, &params).unwrap();
        id
    };
    let deny_addr = [0xA2; 20];
    let deny_id = recipient(deny_addr, receive_policy::MODE_DENY_ALL);
    let allow_addr = [0xA1; 20];
    let allow_id = recipient(allow_addr, receive_policy::MODE_ALLOWLIST_ONLY);

    // CALL(gas, to, 10^9 wei = 1 base unit, 0, 0, 0, 0); SSTORE(0, success); STOP
    let forwarder = |to: &[u8; 20]| {
        let mut code = hex::decode("6000600060006000633b9aca00").unwrap();
        code.push(0x73);
        code.extend_from_slice(to);
        code.extend(hex::decode("5af160005500").unwrap());
        code
    };
    let engine = RevmEngine::default();
    let deploy = |state: &mut StateTree, runtime: Vec<u8>| {
        let receipt = engine
            .execute(state, &make_tx(sender_id.0, deploy_runtime(&runtime, 10)), 0)
            .unwrap();
        assert!(receipt.success, "{:?}", receipt.error);
        receipt.contract_address.unwrap()
    };

    let to_deny = deploy(&mut state, forwarder(&deny_addr));
    let refused = engine
        .execute(&mut state, &make_tx(sender_id.0, call_contract(&to_deny, &[])), 0)
        .expect("a refused credit must not abort the tx");
    assert!(refused.success, "the contract ignores the failed CALL: {:?}", refused.error);
    assert_eq!(state.get(&deny_id).unwrap().balance, 0);

    let to_allow = deploy(&mut state, forwarder(&allow_addr));
    let to_allow_id = *state.resolve_evm(&to_allow).unwrap();
    receive_policy::set_allowed(&mut state, &allow_id, &to_allow_id, true).unwrap();
    let via_contract = engine
        .execute(&mut state, &make_tx(sender_id.0, call_contract(&to_allow, &[])), 0)
        .expect("a refused credit must not abort the tx");
    assert!(via_contract.success, "{:?}", via_contract.error);
    assert_eq!(state.get(&allow_id).unwrap().balance, 0, "an allowlisted forwarder does not admit its caller");

    receive_policy::set_allowed(&mut state, &allow_id, &sender_id, true).unwrap();
    let paid = engine
        .execute(&mut state, &make_tx(sender_id.0, call_contract(&to_allow, &[])), 0)
        .unwrap();
    assert!(paid.success, "{:?}", paid.error);
    assert_eq!(state.get(&allow_id).unwrap().balance, 1);

    // SELFDESTRUCT(deny): the frame reverts instead of paying.
    let mut code = vec![0x73];
    code.extend_from_slice(&deny_addr);
    code.push(0xff);
    let destructor = deploy(&mut state, code);
    let reverted = engine
        .execute(&mut state, &make_tx(sender_id.0, call_contract(&destructor, &[])), 0)
        .expect("a refused credit must not abort the tx");
    assert!(!reverted.success);
    assert_eq!(state.get(&deny_id).unwrap().balance, 0);
}

/// A top-level native EVM transfer (0x12) or call with value (0x10)
/// to an account whose receive policy refuses the sender must not credit it.
#[test]
fn revm_top_level_native_value_respects_the_receive_policy() {
    use ace_engine::receive_policy::{self, StakeParams};

    let mut state = StateTree::new();
    let sender_addr = [0x97; 20];
    let sender_id = AccountId::from_bytes(legacy_idcom_evm(&sender_addr));
    let mut sender = Account::with_evm_address(sender_id, sender_addr);
    sender.balance = 1_000_000;
    state.insert(sender);
    let params = StakeParams { stake: 0, unbond_slots: 0 };
    let deny_addr = [0xA3; 20];
    let deny_id = AccountId::from_bytes(legacy_idcom_evm(&deny_addr));
    state.insert(Account::with_evm_address(deny_id, deny_addr));
    receive_policy::set_mode(&mut state, &deny_id, receive_policy::MODE_DENY_ALL, 0, &params).unwrap();
    let engine = RevmEngine::default();

    let mut transfer = vec![OP_EVM_TRANSFER];
    transfer.extend_from_slice(&deny_addr);
    transfer.extend_from_slice(&250u64.to_le_bytes());
    let receipt = engine.execute(&mut state, &make_tx(sender_id.0, transfer), 0).unwrap();
    assert!(!receipt.success, "0x12 to a DenyAll account must fail");
    assert!(receipt.error.as_deref().unwrap_or("").contains(&hex::encode("receive policy rejected native value")), "{:?}", receipt.error);
    assert_eq!(state.get(&deny_id).unwrap().balance, 0);

    let mut call = vec![OP_EVM_CALL];
    call.extend_from_slice(&deny_addr);
    call.extend_from_slice(&250u64.to_le_bytes());
    call.extend_from_slice(&100_000u64.to_le_bytes());
    let receipt = engine.execute(&mut state, &make_tx(sender_id.0, call), 0).unwrap();
    assert!(!receipt.success, "0x10 with value to a DenyAll account must fail");
    assert!(receipt.error.as_deref().unwrap_or("").contains(&hex::encode("receive policy rejected native value")), "{:?}", receipt.error);
    assert_eq!(state.get(&deny_id).unwrap().balance, 0);
    assert_eq!(state.get(&sender_id).unwrap().balance, 1_000_000);

    // Control: the same transfer to an Open account is credited.
    let open_addr = [0xA4; 20];
    let open_id = AccountId::from_bytes(legacy_idcom_evm(&open_addr));
    state.insert(Account::with_evm_address(open_id, open_addr));
    let mut transfer = vec![OP_EVM_TRANSFER];
    transfer.extend_from_slice(&open_addr);
    transfer.extend_from_slice(&250u64.to_le_bytes());
    let receipt = engine.execute(&mut state, &make_tx(sender_id.0, transfer), 0).unwrap();
    assert!(receipt.success, "{:?}", receipt.error);
    assert_eq!(state.get(&open_id).unwrap().balance, 250);
}

/// The EVM sees native ACE with 18 decimals: 1 base unit (10^-9 ACE) is 10^9 wei.
#[test]
fn revm_presents_native_ace_in_wei() {
    let mut state = StateTree::new();
    let sender_addr = [0x95; 20];
    let sender_id = AccountId::from_bytes(legacy_idcom_evm(&sender_addr));
    let mut sender = Account::with_evm_address(sender_id, sender_addr);
    sender.balance = 1_000_000;
    state.insert(sender);
    let engine = RevmEngine::default();

    // SSTORE(0, SELFBALANCE); SSTORE(1, CALLVALUE); STOP
    let runtime = hex::decode("47600055346001550000").unwrap();
    let deployed = engine
        .execute(&mut state, &make_tx(sender_id.0, deploy_runtime(&runtime, 10)), 0)
        .unwrap();
    assert!(deployed.success, "{:?}", deployed.error);
    let contract = deployed.contract_address.unwrap();
    let contract_id = *state.resolve_evm(&contract).unwrap();
    assert_eq!(state.get(&contract_id).unwrap().balance, 10);

    let mut call = vec![OP_EVM_CALL];
    call.extend_from_slice(&contract);
    call.extend_from_slice(&2u64.to_le_bytes());
    call.extend_from_slice(&200_000u64.to_le_bytes());
    let receipt = engine.execute(&mut state, &make_tx(sender_id.0, call), 0).unwrap();
    assert!(receipt.success, "{:?}", receipt.error);
    let word = |v: u64| {
        let mut w = [0u8; 32];
        w[24..].copy_from_slice(&v.to_be_bytes());
        w
    };
    let mut slot1 = [0u8; 32];
    slot1[31] = 1;
    assert_eq!(state.get_storage(&contract_id, &[0u8; 32]), word(12_000_000_000));
    assert_eq!(state.get_storage(&contract_id, &slot1), word(2_000_000_000));
    assert_eq!(state.get(&contract_id).unwrap().balance, 12);
    assert_eq!(state.get(&sender_id).unwrap().balance, 1_000_000 - 12);
}

/// A balance change that is not a whole number of base units is never rounded:
/// the transaction fails and no state changes.
#[test]
fn revm_refuses_a_sub_base_unit_transfer() {
    let mut state = StateTree::new();
    let sender_addr = [0x96; 20];
    let sender_id = AccountId::from_bytes(legacy_idcom_evm(&sender_addr));
    let mut sender = Account::with_evm_address(sender_id, sender_addr);
    sender.balance = 1_000_000;
    state.insert(sender);
    let engine = RevmEngine::default();

    // CALL(gas, 0x77.., 1 wei, 0, 0, 0, 0); STOP
    let mut runtime = hex::decode("60006000600060006001").unwrap();
    runtime.push(0x73);
    runtime.extend_from_slice(&[0x77; 20]);
    runtime.extend(hex::decode("5af100").unwrap());
    let deployed = engine
        .execute(&mut state, &make_tx(sender_id.0, deploy_runtime(&runtime, 10)), 0)
        .unwrap();
    assert!(deployed.success, "{:?}", deployed.error);
    let contract = deployed.contract_address.unwrap();
    let contract_id = *state.resolve_evm(&contract).unwrap();
    let root = state.compute_root();

    // The transaction fails like a revert: the fee is kept, so the gas burned
    // before the CALL is paid for. A native call consumes no sequence
    // number; the dispatcher's replay marker keeps it from running again.
    let nonce = state.get(&sender_id).unwrap().nonce;
    let balance = state.get(&sender_id).unwrap().balance;
    let receipt = engine
        .execute(&mut state, &make_tx(sender_id.0, call_contract(&contract, &[])), 0)
        .unwrap();
    assert!(!receipt.success);
    let err = receipt.error.unwrap();
    assert!(err.contains("not a whole number of ACE base units"), "{err}");
    assert_eq!(state.compute_root(), root, "nothing of the failed call remains");
    assert_eq!(state.get(&sender_id).unwrap().nonce, nonce);
    assert_eq!(state.get(&sender_id).unwrap().balance, balance);
    assert_eq!(state.get(&contract_id).unwrap().balance, 10);
}

fn call_create(init: &[u8]) -> Vec<u8> {
    let mut payload = vec![OP_EVM_CREATE];
    payload.extend_from_slice(&0u64.to_le_bytes());
    payload.extend_from_slice(&2_000_000u64.to_le_bytes());
    payload.extend(init);
    payload
}

fn call_token(token: &[u8; 20], data: &[u8]) -> Vec<u8> {
    let mut payload = vec![OP_EVM_CALL];
    payload.extend_from_slice(token);
    payload.extend_from_slice(&0u64.to_le_bytes());
    payload.extend_from_slice(&200_000u64.to_le_bytes());
    payload.extend(data);
    payload
}

fn call_contract(to: &[u8; 20], data: &[u8]) -> Vec<u8> {
    call_token(to, data)
}

fn abi_word_address(addr: &[u8; 20]) -> [u8; 32] {
    let mut word = [0u8; 32];
    word[12..].copy_from_slice(addr);
    word
}

fn abi_word_u64(amount: u64) -> [u8; 32] {
    let mut word = [0u8; 32];
    word[24..].copy_from_slice(&amount.to_be_bytes());
    word
}

fn abi_approve(spender: &[u8; 20], amount: u64) -> Vec<u8> {
    let mut data = vec![0x09, 0x5e, 0xa7, 0xb3];
    data.extend(abi_word_address(spender));
    data.extend(abi_word_u64(amount));
    data
}

fn abi_pull(token: &[u8; 20], amount: u64) -> Vec<u8> {
    let mut data = hex::decode("f2d5d56b").unwrap();
    data.extend(abi_word_address(token));
    data.extend(abi_word_u64(amount));
    data
}

fn abi_pull_revert(token: &[u8; 20], amount: u64) -> Vec<u8> {
    let mut data = hex::decode("0684d3c1").unwrap();
    data.extend(abi_word_address(token));
    data.extend(abi_word_u64(amount));
    data
}

/// CHAINID (`block.chainid`) is the chain id the transaction is attested for, not revm's default of 1;
/// EIP-712 domain separators computed by contracts depend on it.
#[test]
fn revm_chainid_opcode_returns_attested_chain_id() {
    let mut state = StateTree::new();
    let sender_addr = [0x66; 20];
    let sender_id = AccountId::from_bytes(legacy_idcom_evm(&sender_addr));
    let mut sender = Account::with_evm_address(sender_id, sender_addr);
    sender.balance = 1_000_000;
    state.insert(sender);

    // runtime: CHAINID PUSH1 0 SSTORE STOP
    let init_code = hex::decode("644660005500600052600560 1bf3".replace(' ', "")).unwrap();
    let mut payload = vec![OP_EVM_CREATE];
    payload.extend_from_slice(&0u64.to_le_bytes());
    payload.extend_from_slice(&200_000u64.to_le_bytes());
    payload.extend_from_slice(&init_code);

    let engine = RevmEngine::default();
    let mut create = make_tx(sender_id.0, payload);
    create.attestation.domain = Domain::new(122766, 0);
    let receipt = engine.execute(&mut state, &create, 0).unwrap();
    assert!(receipt.success);
    let contract_addr = receipt.contract_address.expect("contract address");
    let contract_id = *state.resolve_evm(&contract_addr).expect("contract indexed");

    let mut call = vec![OP_EVM_CALL];
    call.extend_from_slice(&contract_addr);
    call.extend_from_slice(&0u64.to_le_bytes());
    call.extend_from_slice(&100_000u64.to_le_bytes());
    let mut call_tx = make_tx(sender_id.0, call);
    call_tx.attestation.domain = Domain::new(122766, 1);
    let receipt = engine.execute(&mut state, &call_tx, 0).unwrap();
    assert!(receipt.success);

    let stored = state.get_storage(&contract_id, &[0u8; 32]);
    assert_eq!(u64::from_be_bytes(stored[24..].try_into().unwrap()), 122766);
}

/// `block.timestamp` is the including block's header time, whatever the attested slot: a slot-derived
/// time fell 3h46m behind on the testnet after stalls, and contracts compare deadlines and source-chain
/// times against it.
#[test]
fn revm_timestamp_opcode_is_the_block_time() {
    let block_time_ms = 1_795_052_017_000u64;
    let mut state = StateTree::new();
    let sender_addr = [0x67; 20];
    let sender_id = AccountId::from_bytes(legacy_idcom_evm(&sender_addr));
    let mut sender = Account::with_evm_address(sender_id, sender_addr);
    sender.balance = 1_000_000;
    state.insert(sender);

    // runtime: TIMESTAMP PUSH1 0 SSTORE STOP
    let init_code = hex::decode("644260005500600052600560 1bf3".replace(' ', "")).unwrap();
    let mut payload = vec![OP_EVM_CREATE];
    payload.extend_from_slice(&0u64.to_le_bytes());
    payload.extend_from_slice(&200_000u64.to_le_bytes());
    payload.extend_from_slice(&init_code);

    let engine = RevmEngine::default();
    let receipt = engine
        .execute(&mut state, &make_tx(sender_id.0, payload), block_time_ms)
        .unwrap();
    let contract_addr = receipt.contract_address.expect("contract address");
    let contract_id = *state.resolve_evm(&contract_addr).expect("contract indexed");

    let slot = 5_000u32;
    let mut call = vec![OP_EVM_CALL];
    call.extend_from_slice(&contract_addr);
    call.extend_from_slice(&0u64.to_le_bytes());
    call.extend_from_slice(&100_000u64.to_le_bytes());
    let mut call_tx = make_tx(sender_id.0, call);
    call_tx.attestation.domain = Domain::new(122766, slot);
    assert!(engine.execute(&mut state, &call_tx, block_time_ms).unwrap().success);

    let stored = state.get_storage(&contract_id, &[0u8; 32]);
    let seen = u64::from_be_bytes(stored[24..].try_into().unwrap());
    assert_eq!(seen, block_time_ms / 1000);
}

/// `NUMBER` is the height of the block being
/// executed, not the slot the signer put in the transaction.
#[test]
fn revm_number_opcode_is_the_block_slot() {
    let mut state = StateTree::new();
    let sender_addr = [0x68; 20];
    let sender_id = AccountId::from_bytes(legacy_idcom_evm(&sender_addr));
    let mut sender = Account::with_evm_address(sender_id, sender_addr);
    sender.balance = 1_000_000;
    state.insert(sender);

    // runtime: NUMBER PUSH1 0 SSTORE STOP
    let init_code = hex::decode("644360005500600052600560 1bf3".replace(' ', "")).unwrap();
    let mut payload = vec![OP_EVM_CREATE];
    payload.extend_from_slice(&0u64.to_le_bytes());
    payload.extend_from_slice(&200_000u64.to_le_bytes());
    payload.extend_from_slice(&init_code);

    let engine = RevmEngine::default();
    let receipt = engine.execute(&mut state, &make_tx(sender_id.0, payload), 0).unwrap();
    let contract_addr = receipt.contract_address.expect("contract address");
    let contract_id = *state.resolve_evm(&contract_addr).expect("contract indexed");

    let block_slot = 777u64;
    state.set_block_storage_rules(122766, block_slot);
    let mut call = vec![OP_EVM_CALL];
    call.extend_from_slice(&contract_addr);
    call.extend_from_slice(&0u64.to_le_bytes());
    call.extend_from_slice(&100_000u64.to_le_bytes());
    let mut call_tx = make_tx(sender_id.0, call);
    call_tx.attestation.domain = Domain::new(122766, 5_000);
    assert!(engine.execute(&mut state, &call_tx, 0).unwrap().success);

    let stored = state.get_storage(&contract_id, &[0u8; 32]);
    let seen = u64::from_be_bytes(stored[24..].try_into().unwrap());
    assert_eq!(seen, block_slot);
}

fn abi_transfer(to: &[u8; 20], amount: u64) -> Vec<u8> {
    let mut data = vec![0xa9, 0x05, 0x9c, 0xbb];
    data.extend(abi_word_address(to));
    data.extend(abi_word_u64(amount));
    data
}

/// A native ACE credit to an archived account is refused, in both address spaces, so the
/// stub stays and the account can still be resurrected with its proof.
#[test]
fn revm_credit_to_archived_account_is_refused_and_keeps_the_stub() {
    let cases: [(fn(&[u8; 20]) -> [u8; 32], Option<RawChainKind>); 2] =
        [(legacy_idcom_evm, None), (legacy_idcom_tron, Some(RawChainKind::Tron))];
    for (idcom, raw_kind) in cases {
        let mut state = StateTree::new();
        let sender_addr = [0x98; 20];
        let sender_id = AccountId::from_bytes(idcom(&sender_addr));
        let mut sender = match raw_kind {
            None => Account::with_evm_address(sender_id, sender_addr),
            Some(_) => Account::with_tron_address(sender_id, sender_addr),
        };
        sender.balance = 1_000;
        state.insert(sender);
        let archived_addr = [0x99; 20];
        let archived_id = AccountId::from_bytes(idcom(&archived_addr));
        let archived = match raw_kind {
            None => Account::with_evm_address(archived_id, archived_addr),
            Some(_) => Account::with_tron_address(archived_id, archived_addr),
        };
        state.insert(archived);
        let stub = state.expire_account(&archived_id, 10).unwrap();
        let root = state.compute_root();

        let mut payload = vec![OP_EVM_TRANSFER];
        payload.extend_from_slice(&archived_addr);
        payload.extend_from_slice(&250u64.to_le_bytes());
        // A write-back that cannot be made fails the transaction.
        let receipt = RevmEngine::default()
            .execute(&mut state, &make_tx_with_raw_kind(sender_id.0, payload, raw_kind), 0)
            .unwrap();
        assert!(!receipt.success);
        let err = receipt.error.unwrap();
        assert!(err.contains("archived account"), "{err}");
        assert_eq!(state.get_stub(&archived_id), Some(&stub));
        assert!(state.get(&archived_id).is_none());
        assert_eq!(state.get(&sender_id).unwrap().balance, 1_000);
        let _ = root;
    }
}

/// SELFDESTRUCT paying a runtime ERC-20 alias reverts; the alias holds no native ACE.
#[test]
fn revm_selfdestruct_to_runtime_erc20_alias_reverts() {
    use ace_n_vm::token_runtime;

    let mut state = StateTree::new();
    let sender_addr = [0x9a; 20];
    let sender_id = AccountId::from_bytes(legacy_idcom_evm(&sender_addr));
    let mut sender = Account::with_evm_address(sender_id, sender_addr);
    sender.balance = 1_000_000;
    state.insert(sender);
    let mint = [0x46u8; 32];
    token_runtime::create_mint(&mut state, &mint, 6, sender_id.as_bytes()).unwrap();
    let token = token_runtime::runtime_erc20_address_for_mint(&mint);

    let engine = RevmEngine::default();
    let mut code = vec![0x73];
    code.extend_from_slice(&token);
    code.push(0xff);
    let deployed = engine
        .execute(&mut state, &make_tx(sender_id.0, deploy_runtime(&code, 10)), 0)
        .unwrap();
    assert!(deployed.success, "{:?}", deployed.error);
    let destructor = deployed.contract_address.unwrap();
    let destructor_id = *state.resolve_evm(&destructor).unwrap();

    let receipt = engine
        .execute(&mut state, &make_tx(sender_id.0, call_contract(&destructor, &[])), 0)
        .unwrap();
    assert!(!receipt.success);
    assert_eq!(state.get(&destructor_id).unwrap().balance, 10);
}

/// Under EIP-6780 an account created and self-destructed in one transaction is not persisted.
#[test]
fn revm_same_transaction_create_and_selfdestruct_leaves_no_account() {
    let mut state = StateTree::new();
    let sender_addr = [0x9b; 20];
    let sender_id = AccountId::from_bytes(legacy_idcom_evm(&sender_addr));
    let mut sender = Account::with_evm_address(sender_id, sender_addr);
    sender.balance = 1_000_000;
    state.insert(sender);

    // Init code: SELFDESTRUCT(0x77..77)
    let mut init = vec![0x73];
    init.extend_from_slice(&[0x77; 20]);
    init.push(0xff);
    let receipt = RevmEngine::default()
        .execute(&mut state, &make_tx(sender_id.0, call_create(&init)), 0)
        .unwrap();
    assert!(receipt.success, "{:?}", receipt.error);
    let created = revm::primitives::Address::from(sender_addr).create(0).0 .0;
    assert!(state.resolve_evm(&created).is_none());
    assert!(state.get(&AccountId::from_bytes(legacy_idcom_evm(&created))).is_none());
}

/// Runtime ERC-20 logs sit among the contract's own logs in execution order.
#[test]
fn revm_runtime_erc20_logs_keep_execution_order() {
    use ace_n_vm::token_runtime;

    let mut state = StateTree::new();
    let sender_addr = [0x9c; 20];
    let sender_id = AccountId::from_bytes(legacy_idcom_evm(&sender_addr));
    let mut sender = Account::with_evm_address(sender_id, sender_addr);
    sender.balance = 1_000_000;
    state.insert(sender);
    let mint = [0x47u8; 32];
    token_runtime::create_mint(&mut state, &mint, 6, sender_id.as_bytes()).unwrap();
    let token = token_runtime::runtime_erc20_address_for_mint(&mint);

    // LOG0; CALLDATACOPY; CALL(gas, token, 0, 0, size, 0, 0); POP; LOG0; STOP
    let mut code = hex::decode("60006000a0366000600037600060003660006000").unwrap();
    code.push(0x73);
    code.extend_from_slice(&token);
    code.extend(hex::decode("5af15060006000a000").unwrap());
    let engine = RevmEngine::default();
    let deployed = engine
        .execute(&mut state, &make_tx(sender_id.0, deploy_runtime(&code, 0)), 0)
        .unwrap();
    assert!(deployed.success, "{:?}", deployed.error);
    let contract = deployed.contract_address.unwrap();
    let contract_id = *state.resolve_evm(&contract).unwrap();
    token_runtime::mint_to_owner(&mut state, &mint, contract_id.as_bytes(), 100, &sender_id).unwrap();

    let receipt = engine
        .execute(
            &mut state,
            &make_tx(sender_id.0, call_contract(&contract, &abi_transfer(&[0x9d; 20], 10))),
            0,
        )
        .unwrap();
    assert!(receipt.success, "{:?}", receipt.error);
    let order: Vec<[u8; 20]> = receipt.logs.iter().map(|log| log.address).collect();
    assert_eq!(order, vec![contract, token, contract]);
}

/// A runtime ERC-20 operation a contract calls costs its selector's rate even when it is refused.
/// The 2026-11-20 rules charge a refused `transfer` 50,000 gas; before them it was charged 25,000.
#[test]
fn revm_refused_inner_runtime_erc20_call_keeps_its_gas_charge() {
    use ace_n_vm::token_runtime;

    let gas_spent_on_refused_transfer = |chain_id: u32| {
        let mut state = StateTree::new();
        let sender_addr = [0x9e; 20];
        let sender_id = AccountId::from_bytes(legacy_idcom_evm(&sender_addr));
        let mut sender = Account::with_evm_address(sender_id, sender_addr);
        sender.balance = 1_000_000;
        state.insert(sender);
        let mint = [0x48u8; 32];
        token_runtime::create_mint(&mut state, &mint, 6, sender_id.as_bytes()).unwrap();
        let token = token_runtime::runtime_erc20_address_for_mint(&mint);
        let on_chain = |payload: Vec<u8>| {
            let mut tx = make_tx(sender_id.0, payload);
            tx.attestation.domain = Domain::new(chain_id, 0);
            tx
        };

        // CALLDATACOPY; GAS; CALL(100000, token, 0, 0, size, 0, 0); POP; GAS; SWAP1; SUB; SSTORE(0); STOP
        let mut code = hex::decode("3660006000375a600060003660006000").unwrap();
        code.push(0x73);
        code.extend_from_slice(&token);
        code.extend(hex::decode("620186a0f1505a900360005500").unwrap());
        let engine = RevmEngine::default();
        let deployed = engine.execute(&mut state, &on_chain(deploy_runtime(&code, 0)), 0).unwrap();
        assert!(deployed.success, "{:?}", deployed.error);
        let contract = deployed.contract_address.unwrap();
        let contract_id = *state.resolve_evm(&contract).unwrap();

        // The contract holds no tokens, so the transfer is refused.
        let receipt = engine
            .execute(&mut state, &on_chain(call_contract(&contract, &abi_transfer(&[0x9f; 20], 1))), 0)
            .unwrap();
        assert!(receipt.success, "{:?}", receipt.error);
        let word = state.get_storage(&contract_id, &[0u8; 32]);
        u64::from_be_bytes(word[24..].try_into().unwrap())
    };
    // 50,000 for the refused transfer plus the instructions around it; 27,624 before the rules.
    let after = gas_spent_on_refused_transfer(1);
    assert_eq!(after, 52_624);
    assert_eq!(gas_spent_on_refused_transfer(122_766), after, "the testnet applies the 2026-11-20 rules from genesis");
}

/// An SSTORE back to zero removes the slot under the 2026-11-20 rules.
#[test]
fn revm_sstore_back_to_zero_removes_the_slot() {
    let mut state = StateTree::new();
    state.set_block_storage_rules(1, 0);
    let sender_addr = [0x98; 20];
    let sender_id = AccountId::from_bytes(legacy_idcom_evm(&sender_addr));
    let mut sender = Account::with_evm_address(sender_id, sender_addr);
    sender.balance = 1_000_000;
    state.insert(sender);
    let engine = RevmEngine::default();

    // SSTORE(0, CALLDATALOAD(0)); STOP
    let runtime = hex::decode("60003560005500").unwrap();
    let deployed = engine
        .execute(&mut state, &make_tx(sender_id.0, deploy_runtime(&runtime, 0)), 0)
        .unwrap();
    assert!(deployed.success, "{:?}", deployed.error);
    let contract = deployed.contract_address.unwrap();
    let contract_id = *state.resolve_evm(&contract).unwrap();
    let mut one = [0u8; 32];
    one[31] = 1;
    for value in [one, [0u8; 32]] {
        let tx = make_tx(sender_id.0, call_contract(&contract, &value));
        let receipt = engine.execute(&mut state, &tx, 0).unwrap();
        assert!(receipt.success, "{:?}", receipt.error);
    }
    assert!(state
        .get_account_storage(&contract_id)
        .map_or(true, |slots| !slots.contains_key(&[0u8; 32])));
}
