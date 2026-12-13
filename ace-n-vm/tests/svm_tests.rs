//! Tests for MockSvmEngine and syscalls.

use ace_model::account::{Account, AccountId};
use ace_model::state_tree::StateTree;
#[cfg(feature = "mock-precompile")]
use ace_n_vm::svm::syscall::all_syscalls;
use ace_n_vm::svm::{MockSvmEngine, OP_SVM_INVOKE, OP_SVM_TRANSFER};
use ace_n_vm::vm::{VmEngine, VmId};
use ace_runtime::crypto::TaggedSignature;
use ace_runtime::types::attestation::{Attestation, Domain};
use ace_runtime::types::transaction::Transaction;
use sha2::{Digest, Sha256};

fn make_tx(sender_id: [u8; 32], payload: Vec<u8>) -> Transaction {
    make_tx_with_slot(sender_id, payload, 0)
}

fn make_tx_with_slot(sender_id: [u8; 32], payload: Vec<u8>, slot: u32) -> Transaction {
    let mut hasher = Sha256::new();
    hasher.update(&payload);
    let result = hasher.finalize();
    let mut obj_hash = [0u8; 32];
    obj_hash.copy_from_slice(&result);

    Transaction::new(
        payload,
        Attestation {
            obj_hash,
            idcom: sender_id,
            domain: Domain::new(1, slot),
            context_tag: [0u8; 16],
            credential: TaggedSignature::ed25519([0u8; 64]),
        },
    )
}

#[test]
fn svm_engine_id_and_name() {
    let engine = MockSvmEngine;
    assert_eq!(engine.vm_id(), VmId::Svm);
    assert_eq!(engine.name(), "Mock SVM (BPF)");
}

#[test]
fn svm_invoke_succeeds() {
    let mut state = StateTree::new();
    let alice = AccountId::from_bytes([1u8; 32]);
    state.insert(Account::new(alice));

    let engine = MockSvmEngine;
    let tx = make_tx(alice.0, vec![OP_SVM_INVOKE, 0xDD]);
    let receipt = engine.execute(&mut state, &tx, 0).unwrap();
    assert!(receipt.success);
    assert_eq!(receipt.vm_id, VmId::Svm);
}

#[test]
fn svm_transfer_succeeds() {
    let mut state = StateTree::new();
    let alice = AccountId::from_bytes([1u8; 32]);
    state.insert(Account::new(alice));

    let engine = MockSvmEngine;
    let tx = make_tx(alice.0, vec![OP_SVM_TRANSFER, 0xEE]);
    let receipt = engine.execute(&mut state, &tx, 0).unwrap();
    assert!(receipt.success);
}

#[test]
fn svm_unsupported_opcode() {
    let mut state = StateTree::new();
    let alice = AccountId::from_bytes([1u8; 32]);
    state.insert(Account::new(alice));

    let engine = MockSvmEngine;
    // 0x2F is in SVM range but not a known sub-opcode
    let tx = make_tx(alice.0, vec![0x2F]);
    let err = engine.execute(&mut state, &tx, 0).unwrap_err();
    assert!(err.to_string().contains("unsupported SVM opcode"));
}

#[test]
#[cfg(feature = "mock-precompile")]
fn syscall_stubs_all_succeed() {
    let syscalls = all_syscalls();
    assert_eq!(syscalls.len(), 4);

    let expected_names = [
        "attest_check",
        "id_com_verify",
        "cross_vm_call",
        "resolve_evm_address",
    ];
    for (i, sc) in syscalls.iter().enumerate() {
        assert_eq!(sc.name(), expected_names[i]);
        let result = sc.execute(&[0x00]).unwrap();
        assert_eq!(result, vec![0xFF, 0x00], "mock marker expected");
    }
}

#[test]
fn sbpf_deploy_and_invoke_through_svm_engine() {
    use ace_n_vm::svm::bpf::{build_deploy_payload, PROGRAM_KIND_TEXT};
    use ace_n_vm::svm::engine::SvmEngine;
    use solana_sbpf::{assembler::assemble, program::BuiltinProgram, vm::Config};
    use std::sync::Arc;

    // Minimal ContextObject stand-in for assemble only.
    struct Meter {
        remaining: u64,
    }
    impl solana_sbpf::vm::ContextObject for Meter {
        fn trace(&mut self, _: [u64; 12]) {}
        fn consume(&mut self, amount: u64) {
            self.remaining = self.remaining.saturating_sub(amount);
        }
        fn get_remaining(&self) -> u64 {
            self.remaining
        }
    }

    let loader = Arc::new(BuiltinProgram::<Meter>::new_loader(Config::default()));
    let executable = assemble::<Meter>(
        "
        mov64 r0, 0x7e
        exit
        ",
        loader,
    )
    .unwrap();
    let (_addr, text) = executable.get_text_bytes();

    let mut state = StateTree::new();
    let alice = AccountId::from_bytes([0x42; 32]);
    state.insert(Account::new(alice));
    let program_id = ace_n_vm::svm::bpf::derive_deploy_program_id(&alice, PROGRAM_KIND_TEXT, text);

    let engine = SvmEngine::new();
    let deploy_tx = make_tx(
        alice.0,
        build_deploy_payload(&program_id, PROGRAM_KIND_TEXT, text),
    );
    let deploy_receipt = engine.execute(&mut state, &deploy_tx, 0).unwrap();
    assert!(deploy_receipt.success);
    assert!(!deploy_receipt.state_changes.is_empty());

    // Invoke deployed program (no accounts).
    let mut invoke = Vec::new();
    invoke.push(OP_SVM_INVOKE);
    invoke.extend_from_slice(&program_id);
    invoke.push(0); // num_accounts
    let invoke_tx = make_tx(alice.0, invoke);
    let invoke_receipt = engine.execute(&mut state, &invoke_tx, 0).unwrap();
    assert!(invoke_receipt.success);
    assert_eq!(
        invoke_receipt.return_data.as_deref(),
        Some(0x7eu64.to_le_bytes().as_slice())
    );
}

#[test]
fn sbpf_invoke_with_accounts_maps_input_region() {
    use ace_n_vm::svm::bpf::{assemble_text_program, build_deploy_payload, PROGRAM_KIND_TEXT};
    use ace_n_vm::svm::engine::SvmEngine;

    // Accounts are mapped into the input region; program need not read them.
    let text = assemble_text_program(
        "
        mov64 r0, 0x2a
        exit
        ",
    )
    .unwrap();

    let mut state = StateTree::new();
    let alice = AccountId::from_bytes([0x42; 32]);
    state.insert(Account::new(alice));
    let program_id = ace_n_vm::svm::bpf::derive_deploy_program_id(&alice, PROGRAM_KIND_TEXT, &text);
    let engine = SvmEngine::new();
    engine
        .execute(
            &mut state,
            &make_tx(
                alice.0,
                build_deploy_payload(&program_id, PROGRAM_KIND_TEXT, &text),
            ),
            0,
        )
        .unwrap();

    let mut invoke = Vec::new();
    invoke.push(OP_SVM_INVOKE);
    invoke.extend_from_slice(&program_id);
    invoke.push(2);
    invoke.extend_from_slice(alice.as_bytes());
    invoke.extend_from_slice(&[0xAB; 32]);
    let receipt = engine
        .execute(&mut state, &make_tx(alice.0, invoke), 0)
        .unwrap();
    assert!(receipt.success, "{:?}", receipt.error);
    assert_eq!(
        receipt.return_data.as_deref(),
        Some(0x2au64.to_le_bytes().as_slice())
    );
}

#[test]
fn sbpf_cpi_token_transfer_via_sol_invoke_signed() {
    use ace_n_vm::svm::bpf::{
        assemble_text_program, build_deploy_payload, derive_deploy_program_id, PROGRAM_KIND_TEXT,
        SYSCALL_SOL_INVOKE_SIGNED,
    };
    use ace_n_vm::svm::engine::SvmEngine;
    use ace_n_vm::svm::programs::TOKEN_PROGRAM_ID;
    use ace_n_vm::token_runtime;

    let mut state = StateTree::new();
    let alice = AccountId::from_bytes([0x42; 32]);
    let bob = AccountId::from_bytes([0x43; 32]);
    state.insert(Account::new(alice));
    state.insert(Account::new(bob));
    let mint = [0xB7u8; 32];
    token_runtime::create_mint(&mut state, &mint, 8, alice.as_bytes()).unwrap();
    token_runtime::mint_to_owner(&mut state, &mint, alice.as_bytes(), 1_000, &alice).unwrap();

    // Empty-data accounts: 96 bytes each after the 8-byte count.
    let ix_off = 8 + 3 * 96 + 8;
    let text = assemble_text_program(&format!(
        "
        add64 r1, {ix_off}
        mov64 r5, 0
        syscall {syscall}
        mov64 r0, 0
        exit
        ",
        ix_off = ix_off,
        syscall = SYSCALL_SOL_INVOKE_SIGNED,
    ))
    .unwrap();

    let program_id = derive_deploy_program_id(&alice, PROGRAM_KIND_TEXT, &text);
    let engine = SvmEngine::new();
    engine
        .execute(
            &mut state,
            &make_tx(
                alice.0,
                build_deploy_payload(&program_id, PROGRAM_KIND_TEXT, &text),
            ),
            0,
        )
        .unwrap();

    let mut ix = Vec::new();
    ix.extend_from_slice(&TOKEN_PROGRAM_ID);
    ix.push(2);
    ix.extend_from_slice(&mint);
    ix.extend_from_slice(bob.as_bytes());
    ix.extend_from_slice(&9u16.to_le_bytes());
    ix.push(0x02);
    ix.extend_from_slice(&400u64.to_le_bytes());

    let mut invoke = Vec::new();
    invoke.push(OP_SVM_INVOKE);
    invoke.extend_from_slice(&program_id);
    invoke.push(3);
    invoke.extend_from_slice(alice.as_bytes());
    invoke.extend_from_slice(&mint);
    invoke.extend_from_slice(bob.as_bytes());
    invoke.extend_from_slice(&ix);

    let receipt = engine
        .execute(&mut state, &make_tx(alice.0, invoke), 0)
        .unwrap();
    assert!(receipt.success, "{:?}", receipt.error);
    assert_eq!(token_runtime::balance_of(&state, &mint, &alice), 600);
    assert_eq!(token_runtime::balance_of(&state, &mint, &bob), 400);
}

#[test]
fn sbpf_clock_sysvar_uses_block_slot_not_attestation_slot() {
    use ace_n_vm::svm::bpf::{
        assemble_text_program, build_deploy_payload, derive_deploy_program_id, PROGRAM_KIND_TEXT,
        SYSCALL_SOL_GET_CLOCK_SYSVAR,
    };
    use ace_n_vm::svm::engine::SvmEngine;

    let text = assemble_text_program(&format!(
        "
        mov64 r1, 0
        hor64 r1, 3
        syscall {clock}
        ldxdw r0, [r1+0]
        exit
        ",
        clock = SYSCALL_SOL_GET_CLOCK_SYSVAR,
    ))
    .unwrap();

    let mut state = StateTree::new();
    let alice = AccountId::from_bytes([0x42; 32]);
    state.insert(Account::new(alice));
    let program_id = derive_deploy_program_id(&alice, PROGRAM_KIND_TEXT, &text);
    let engine = SvmEngine::new();

    let deploy_receipt = engine
        .execute(
            &mut state,
            &make_tx(
                alice.0,
                build_deploy_payload(&program_id, PROGRAM_KIND_TEXT, &text),
            ),
            0,
        )
        .unwrap();
    assert!(deploy_receipt.success);

    let mut invoke = Vec::new();
    invoke.push(OP_SVM_INVOKE);
    invoke.extend_from_slice(&program_id);
    invoke.push(0);
    // The signer picks the attestation slot; the
    // Clock sysvar reports the height of the block being executed.
    let block_slot = 777u64;
    state.set_block_storage_rules(1, block_slot);
    let receipt = engine
        .execute(&mut state, &make_tx_with_slot(alice.0, invoke, 12_345), 0)
        .unwrap();
    assert!(receipt.success);
    assert_eq!(
        receipt.return_data.as_deref(),
        Some(block_slot.to_le_bytes().as_slice()),
        "engine must feed the block slot into Clock sysvar"
    );
}

#[test]
fn sbpf_invoke_unknown_program_fails_closed() {
    use ace_n_vm::svm::engine::SvmEngine;

    let mut state = StateTree::new();
    let alice = AccountId::from_bytes([0x42; 32]);
    state.insert(Account::new(alice));
    let engine = SvmEngine::new();
    let mut invoke = vec![OP_SVM_INVOKE];
    invoke.extend_from_slice(&[0x99; 32]);
    invoke.push(0);
    let err = engine
        .execute(&mut state, &make_tx(alice.0, invoke), 0)
        .unwrap_err();
    assert!(err.to_string().contains("unknown program"));
}

#[test]
fn svm_transfer_below_the_opening_minimum_does_not_open_the_recipient() {
    use ace_n_vm::svm::engine::SvmEngine;

    let mut state = StateTree::new();
    let alice = AccountId::from_bytes([1u8; 32]);
    let bob = AccountId::from_bytes([2u8; 32]);
    state.insert(Account::with_balance(alice, 10_000));
    let engine = SvmEngine::new();

    let mut payload = vec![OP_SVM_TRANSFER];
    payload.extend_from_slice(&0u64.to_le_bytes());
    payload.extend_from_slice(bob.as_bytes());
    payload.extend_from_slice(&200u64.to_le_bytes());

    let err = engine
        .execute(&mut state, &make_tx(alice.0, payload), 0)
        .unwrap_err();
    assert!(err.to_string().contains("opens its account and must be at least"), "{err}");
    assert!(!state.contains(&bob));
}

#[test]
fn svm_transfer_refuses_length_framed_amm_body() {
    use ace_n_vm::svm::engine::SvmEngine;

    let mut state = StateTree::new();
    let alice = AccountId::from_bytes([1u8; 32]);
    state.insert(Account::with_balance(alice, 10_000));
    let engine = SvmEngine::new();

    let body = [0u8; 8];
    let mut payload = vec![OP_SVM_TRANSFER];
    payload.extend_from_slice(&(body.len() as u32).to_le_bytes());
    payload.extend_from_slice(&body);

    let err = engine
        .execute(&mut state, &make_tx(alice.0, payload), 0)
        .unwrap_err();
    assert!(err.to_string().contains("length-framed 0x21"), "{err}");
}
