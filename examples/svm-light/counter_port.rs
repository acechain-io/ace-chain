//! Vertical slice: deploy + invoke a solana-light counter program.
//!
//! Demonstrates the portability path (not Agave parity):
//! 1. Assemble SBPF text that mutates account data (entrypoint-shaped layout)
//! 2. Deploy via `0x25`
//! 3. Allocate + assign a custom data account (System dialect)
//! 4. Invoke via `0x20` with writable AccountMeta flags
//! 5. Read persisted counter from `account_data`
//!
//! ```bash
//! cargo run -p ace-svm-light-examples --bin counter_port
//! ```
//!
//! Dialect notes: [`docs/SVM_SOLANA_LIGHT_DIALECT.md`](../../docs/SVM_SOLANA_LIGHT_DIALECT.md)

use ace_model::account::{Account, AccountId};
use ace_model::state_tree::StateTree;
use ace_n_vm::svm::account_data;
use ace_n_vm::svm::account_layout::{first_account_data_offset, SvmAccountMeta};
use ace_n_vm::svm::bpf::{
    assemble_text_program, build_deploy_payload, derive_deploy_program_id, execute_bpf_program_metas,
    PROGRAM_KIND_TEXT, SYSCALL_SOL_LOG_64,
};
use ace_n_vm::svm::engine::{encode_invoke_payload, SvmEngine};
use ace_n_vm::svm::programs::{system_allocate_payload, system_assign_payload};
use ace_n_vm::vm::VmEngine;
use ace_runtime::crypto::TaggedSignature;
use ace_runtime::types::attestation::{Attestation, Domain};
use ace_runtime::types::transaction::Transaction;
use sha2::{Digest, Sha256};

fn make_tx(sender: [u8; 32], payload: Vec<u8>) -> Transaction {
    let mut hasher = Sha256::new();
    hasher.update(&payload);
    let digest = hasher.finalize();
    let mut obj_hash = [0u8; 32];
    obj_hash.copy_from_slice(&digest);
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

fn run() {
    println!("=== ACE solana-light counter port demo ===\n");
    println!("Dialect: ACE PDA/program ids; not Solana mainnet.\n");

    let mut state = StateTree::new();
    let deployer = AccountId::from_bytes([0x11; 32]);
    let counter = AccountId::from_bytes([0xC0; 32]);
    state.insert(Account::new(deployer));
    state.insert(Account::new(counter));

    // 1) Assemble increment program (mutates first account's u64 LE data).
    let data_off = first_account_data_offset();
    let src = format!(
        "
        mov64 r6, r1
        ldxdw r7, [r6+{data_off}]
        add64 r7, 1
        stxdw [r6+{data_off}], r7
        mov64 r1, r7
        mov64 r2, 0
        mov64 r3, 0
        mov64 r4, 0
        mov64 r5, 0
        syscall {log64}
        mov64 r0, r7
        exit
        ",
        data_off = data_off,
        log64 = SYSCALL_SOL_LOG_64,
    );
    let code = assemble_text_program(&src).expect("assemble");
    let program_id = derive_deploy_program_id(&deployer, PROGRAM_KIND_TEXT, &code);
    println!("program_id = 0x{}", hex::encode(program_id));

    // 2) Deploy via engine opcode 0x25.
    let engine = SvmEngine::new();
    let deploy_payload = build_deploy_payload(&program_id, PROGRAM_KIND_TEXT, &code);
    let receipt = engine
        .execute(&mut state, &make_tx(*deployer.as_bytes(), deploy_payload), 1_700_000_000_000)
        .expect("deploy");
    assert!(receipt.success);
    println!("deployed {} bytes (kind=text)", code.len());

    // 3) Allocate 8-byte counter blob + assign owner = program.
    //    (Same as submitting system_allocate_payload / system_assign_payload.)
    let _alloc_wire = system_allocate_payload(counter.as_bytes(), 8);
    let _assign_wire = system_assign_payload(counter.as_bytes(), &program_id);
    account_data::allocate(&mut state, counter.as_bytes(), 8).unwrap();
    account_data::assign(&mut state, counter.as_bytes(), &program_id).unwrap();
    println!(
        "counter account allocated (wire sizes: alloc={}, assign={})",
        _alloc_wire.len(),
        _assign_wire.len()
    );

    // 4) Invoke twice with writable meta flags (encoding v2).
    let metas = [SvmAccountMeta::new(*counter.as_bytes(), false, true)];
    for expected in [1u64, 2u64] {
        let payload = encode_invoke_payload(&program_id, &metas, &[], true).unwrap();
        let receipt = engine
            .execute(&mut state, &make_tx(*deployer.as_bytes(), payload), 1_700_000_000_000)
            .expect("invoke");
        assert!(receipt.success);
        let value = u64::from_le_bytes(
            account_data::load(&state, counter.as_bytes())[..8]
                .try_into()
                .unwrap(),
        );
        assert_eq!(value, expected);
        println!(
            "invoke #{expected}: counter={value}, logs={}",
            receipt.logs.len()
        );
    }

    // Direct interpreter path (no tx wrapper) — same commit semantics.
    let (bpf, _) =
        execute_bpf_program_metas(&mut state, &deployer, &program_id, &metas, &[]).unwrap();
    assert_eq!(bpf.return_value, 3);
    println!("direct invoke: return_value={}", bpf.return_value);

    println!("\nPort checklist reminder:");
    println!("  - ACE System/Token program ids (not 1111… / Tokenkeg…)");
    println!("  - PDA domain ace-svm:pda:v1:");
    println!("  - Allocate/Assign before writing custom account data");
    println!("  - Use invoke meta flags (0x80|n) for read-only accounts");
    println!("\nOK");
}

fn main() {
    run();
}

#[test]
fn offline_counter_port_demo() {
    run();
}
