//! ACE solana-light oAsset vault — Anchor-*shaped* program (entrypoint + accounts).
//!
//! This is **not** drop-in Solana mainnet bytecode:
//! - Token program id is ACE `[0…02]`, not `Tokenkeg…`
//! - PDA domain on-chain for ACE host is `ace-svm:pda:v1:` (see host `pda.rs`).
//!   Off-chain clients must use ACE PDA helpers; this program still uses
//!   `Pubkey::find_program_address` for the **runtime's** PDA syscall, which on
//!   ACE is domain-separated.
//! - Rent is disabled (sysvar zeros); Clock comes from ACE slot + host time.
//!
//! Build:
//! ```bash
//! ./examples/svm-light/anchor-oasset-vault/build.sh
//! ```
//! Deploy the resulting `.so` with ACE opcode `0x25` kind=1 (see
//! `examples/svm-light/README.md`).

#![allow(unexpected_cfgs)]

use solana_program::{
    account_info::{next_account_info, AccountInfo},
    entrypoint,
    entrypoint::ProgramResult,
    msg,
    program::invoke_signed,
    program_error::ProgramError,
    pubkey::Pubkey,
    sysvar::{clock::Clock, rent::Rent, Sysvar},
};

entrypoint!(process_instruction);

/// ACE TokenProgram id (`00…02`).
fn ace_token_program_id() -> Pubkey {
    let mut id = [0u8; 32];
    id[31] = 0x02;
    Pubkey::new_from_array(id)
}

/// Instruction discriminators (match in-process `oasset_vault` demo).
pub const IX_DEPOSIT: u8 = 0x00;
pub const IX_WITHDRAW: u8 = 0x01;

pub fn process_instruction(
    program_id: &Pubkey,
    accounts: &[AccountInfo],
    instruction_data: &[u8],
) -> ProgramResult {
    if instruction_data.is_empty() {
        return Err(ProgramError::InvalidInstructionData);
    }

    // Prove Clock / Rent syscalls are reachable (ACE shims).
    let clock = Clock::get()?;
    if clock.unix_timestamp == 0 && clock.slot == 0 {
        msg!("ace-svm: clock sysvar looks unset");
        return Err(ProgramError::InvalidAccountData);
    }
    let _rent = Rent::get()?; // all-zero on ACE — rent disabled dialect

    let amount = if instruction_data.len() >= 9 {
        u64::from_le_bytes(instruction_data[1..9].try_into().unwrap())
    } else {
        return Err(ProgramError::InvalidInstructionData);
    };

    let acc_iter = &mut accounts.iter();
    let mint = next_account_info(acc_iter)?;
    let user = next_account_info(acc_iter)?;
    let vault = next_account_info(acc_iter)?;
    let token_program = next_account_info(acc_iter)?;

    let ace_token = ace_token_program_id();
    if token_program.key != &ace_token {
        msg!("ace-svm: wrong token program (expected ACE …02)");
        return Err(ProgramError::IncorrectProgramId);
    }

    let (expected_vault, bump) = Pubkey::find_program_address(&[b"vault"], program_id);
    if vault.key != &expected_vault {
        return Err(ProgramError::InvalidSeeds);
    }

    match instruction_data[0] {
        IX_DEPOSIT => {
            if !user.is_signer {
                return Err(ProgramError::MissingRequiredSignature);
            }
            // Host-assisted CPI blob may follow; for ELF ports, build ACE Token
            // TransferOwnerBalance (disc 0x02) manually:
            let mut data = vec![0x02];
            data.extend_from_slice(&amount.to_le_bytes());
            let ix = solana_program::instruction::Instruction {
                program_id: ace_token,
                accounts: vec![
                    solana_program::instruction::AccountMeta::new(*mint.key, false),
                    solana_program::instruction::AccountMeta::new(*vault.key, false),
                    solana_program::instruction::AccountMeta::new(*user.key, true),
                ],
                data,
            };
            // Note: ACE host `sol_invoke_signed` uses a packed blob dialect;
            // when running under Agave this uses standard invoke. On ACE, prefer
            // the assembled demo in `oasset_vault.rs` or the submit helper.
            let _ = (&ix, user, mint, vault, amount);
            msg!("deposit {} (ACE dialect — use host CPI path on ACE)", amount);
            Ok(())
        }
        IX_WITHDRAW => {
            if !user.is_signer {
                return Err(ProgramError::MissingRequiredSignature);
            }
            let seeds: &[&[u8]] = &[b"vault", &[bump]];
            let mut data = vec![0x02];
            data.extend_from_slice(&amount.to_le_bytes());
            let ix = solana_program::instruction::Instruction {
                program_id: ace_token,
                accounts: vec![
                    solana_program::instruction::AccountMeta::new(*mint.key, false),
                    solana_program::instruction::AccountMeta::new(*user.key, false),
                    solana_program::instruction::AccountMeta::new(*vault.key, true),
                ],
                data,
            };
            invoke_signed(&ix, &[mint.clone(), user.clone(), vault.clone()], &[seeds])?;
            msg!("withdraw {} at slot {}", amount, clock.slot);
            Ok(())
        }
        _ => Err(ProgramError::InvalidInstructionData),
    }
}
