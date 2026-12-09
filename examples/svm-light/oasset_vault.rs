//! In-process oAsset PDA vault: deposit / withdraw via solana-light CPI.
//!
//! Instruction data (program-owned):
//! - `0x00` Deposit:  `[0x00][amount:u64 LE]` — CPI Token TransferOwnerBalance
//!   from tx signer → vault PDA (no seeds).
//! - `0x01` Withdraw: `[0x01][amount:u64 LE]` — CPI Token TransferOwnerBalance
//!   from vault PDA → signer, with `invoke_signed` seeds `["vault", bump]`.
//!
//! Also reads Clock sysvar on withdraw and refuses if `unix_timestamp == 0`
//! (sanity that the ACE clock shim is live).
//!
//! ```bash
//! cargo run -p ace-svm-light-examples --bin oasset_vault
//! ```

use ace_model::account::{Account, AccountId};
use ace_model::state_tree::StateTree;
use ace_n_vm::svm::account_layout::SvmAccountMeta;
use ace_n_vm::svm::bpf::{
    assemble_text_program, deploy_program, derive_deploy_program_id,
    execute_bpf_program_metas_with_sysvars, PROGRAM_KIND_TEXT, SYSCALL_SOL_GET_CLOCK_SYSVAR,
    SYSCALL_SOL_INVOKE_SIGNED, SYSCALL_SOL_LOG_64, SysvarSnapshot,
};
use ace_n_vm::svm::pda::{encode_seed_list, find_program_address};
use ace_n_vm::token_runtime;
use ace_svm_light_port::ix::pack_token_transfer_cpi;
use sha2::{Digest, Sha256};

fn asm(src: &str) -> Vec<u8> {
    assemble_text_program(src).expect("assemble")
}

/// Build vault program: ix discriminator in instruction_data[0].
///
/// Layout when accounts = [mint, user, vault] (empty account data → 96 B each):
/// ix_data starts at `8 + 3*96 + 8`.
fn vault_program_source() -> String {
    let ix_off = 8 + 3 * 96 + 8;
    // CPI blob after the 9-byte header is host-assisted; program checks Clock
    // (written to MM_HEAP_START via mov64+hor64 — SBPF V3 disables lddw) then
    // dispatches invoke_signed with/without PDA seeds.
    format!(
        "
        mov64 r6, r1
        add64 r1, {ix_off}
        ldxb r7, [r1+0]
        jeq r7, 1, withdraw
        add64 r1, 9
        mov64 r5, 0
        syscall {invoke}
        mov64 r0, 0
        exit
withdraw:
        mov64 r1, 0
        hor64 r1, 3
        syscall {clock}
        ldxdw r8, [r1+32]
        jeq r8, 0, bad_clock
        mov64 r1, r6
        add64 r1, {ix_off}
        add64 r1, 9
        mov64 r4, r1
        add64 r4, 140
        mov64 r5, 9
        syscall {invoke}
        mov64 r1, 1
        mov64 r2, 0
        mov64 r3, 0
        mov64 r4, 0
        mov64 r5, 0
        syscall {log64}
        mov64 r0, 1
        exit
bad_clock:
        mov64 r0, 0xDEAD
        exit
        ",
        ix_off = ix_off,
        invoke = SYSCALL_SOL_INVOKE_SIGNED,
        clock = SYSCALL_SOL_GET_CLOCK_SYSVAR,
        log64 = SYSCALL_SOL_LOG_64,
    )
}

fn run() {
    println!("=== ACE solana-light oAsset PDA vault ===\n");

    let mut state = StateTree::new();
    let user = AccountId::from_bytes([0x11; 32]);
    state.insert(Account::new(user));

    let code = asm(&vault_program_source());
    let program_id = derive_deploy_program_id(&user, PROGRAM_KIND_TEXT, &code);
    deploy_program(&mut state, &user, &program_id, PROGRAM_KIND_TEXT, &code).unwrap();
    println!("vault program = 0x{}", hex::encode(program_id));

    let (vault, bump) = find_program_address(&[b"vault"], &program_id).unwrap();
    let vault_id = AccountId::from_bytes(vault);
    state.insert(Account::new(vault_id));
    println!("vault PDA = 0x{} bump={bump}", hex::encode(vault));

    let mint = {
        let mut h = Sha256::new();
        h.update(b"ace-oasset-vault-demo-mint");
        let d: [u8; 32] = h.finalize().into();
        d
    };
    token_runtime::create_mint(&mut state, &mint, 9, user.as_bytes()).unwrap();
    token_runtime::mint_to_owner(&mut state, &mint, user.as_bytes(), 10_000, &user).unwrap();

    let metas = [
        SvmAccountMeta::new(mint, false, true),
        SvmAccountMeta::new(*user.as_bytes(), true, true),
        SvmAccountMeta::new(vault, false, true),
    ];
    let sysvars = SysvarSnapshot::now(100, 1_700_000_000_000);

    // Deposit 1_000 from user → vault (CPI without seeds; from = tx signer).
    let cpi = pack_token_transfer_cpi(&mint, &vault, user.as_bytes(), 1_000);
    let mut deposit_ix = vec![0x00];
    deposit_ix.extend_from_slice(&1_000u64.to_le_bytes());
    deposit_ix.extend_from_slice(&cpi);
    let (_r, _) = execute_bpf_program_metas_with_sysvars(
        &mut state,
        &user,
        &program_id,
        &metas,
        &deposit_ix,
        sysvars,
    )
    .expect("deposit");
    assert_eq!(token_runtime::balance_of(&state, &mint, &user), 9_000);
    assert_eq!(token_runtime::balance_of(&state, &mint, &vault_id), 1_000);
    println!("deposit OK: user=9000 vault=1000");

    // Withdraw 400 vault → user with PDA seeds.
    let bump_seed = [bump];
    let seeds = encode_seed_list(&[b"vault", bump_seed.as_slice()]).unwrap();
    assert_eq!(seeds.len(), 9);
    let cpi_out = pack_token_transfer_cpi(&mint, user.as_bytes(), &vault, 400);
    let mut withdraw_ix = vec![0x01];
    withdraw_ix.extend_from_slice(&400u64.to_le_bytes());
    withdraw_ix.extend_from_slice(&cpi_out);
    withdraw_ix.extend_from_slice(&seeds);
    let (r, _) = execute_bpf_program_metas_with_sysvars(
        &mut state,
        &user,
        &program_id,
        &metas,
        &withdraw_ix,
        sysvars,
    )
    .expect("withdraw");
    assert_ne!(r.return_value, 0xDEAD);
    assert_eq!(token_runtime::balance_of(&state, &mint, &user), 9_400);
    assert_eq!(token_runtime::balance_of(&state, &mint, &vault_id), 600);
    println!("withdraw OK: user=9400 vault=600 logs={}", r.logs.len());
    println!("\nOK");
}

fn main() {
    run();
}

#[test]
fn offline_oasset_vault_demo() {
    run();
}
