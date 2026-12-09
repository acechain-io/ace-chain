//! ACE System / Token instruction and outer SVM payload encoders.

use ace_n_vm::svm::account_layout::SvmAccountMeta;
use ace_n_vm::svm::bpf::build_deploy_payload;
use ace_n_vm::svm::engine::encode_invoke_payload;
use ace_n_vm::svm::programs::{
    build_transfer_owner_payload, system_allocate_payload, system_assign_payload, TOKEN_PROGRAM_ID,
};

use crate::ids::{NFT_PROGRAM_ID, SYSTEM_PROGRAM_ID};
use crate::pda::parse_32;

pub use ace_n_vm::svm::bpf::{
    derive_deploy_program_id, PROGRAM_KIND_ELF, PROGRAM_KIND_TEXT,
};
pub use ace_n_vm::svm::programs::{
    build_create_mint_payload, build_mint_to_payload, build_set_authority_payload,
};

/// ACE Token `TransferOwnerBalance` (disc `0x02`) as a full `0x20` invoke payload.
pub fn token_transfer_owner_payload(
    mint: &[u8; 32],
    recipient: &[u8; 32],
    amount: u64,
) -> Vec<u8> {
    build_transfer_owner_payload(mint, recipient, amount)
}

/// Packed CPI blob for in-program `sol_invoke_signed` (140 bytes for 3 accounts + 9 data).
///
/// Layout matches host CPI parser in `bpf.rs`:
/// `[program_id:32][n:u8][n×pubkey:32][data_len:u16 LE][data…]`
pub fn pack_token_transfer_cpi(
    mint: &[u8; 32],
    to: &[u8; 32],
    from_authority: &[u8; 32],
    amount: u64,
) -> Vec<u8> {
    let mut ix = Vec::new();
    ix.extend_from_slice(&TOKEN_PROGRAM_ID);
    ix.push(3);
    ix.extend_from_slice(mint);
    ix.extend_from_slice(to);
    ix.extend_from_slice(from_authority);
    ix.extend_from_slice(&9u16.to_le_bytes());
    ix.push(0x02);
    ix.extend_from_slice(&amount.to_le_bytes());
    ix
}

pub fn allocate_payload(account: &[u8; 32], space: u64) -> Vec<u8> {
    system_allocate_payload(account, space)
}

pub fn assign_payload(account: &[u8; 32], owner_program: &[u8; 32]) -> Vec<u8> {
    system_assign_payload(account, owner_program)
}

/// Deploy ELF (`kind=1`) or text (`kind=0`) as opcode `0x25`.
pub fn deploy_payload(program_id: &[u8; 32], kind: u8, code: &[u8]) -> Vec<u8> {
    build_deploy_payload(program_id, kind, code)
}

/// Invoke with AccountMeta flags (`0x80|n` encoding).
pub fn invoke_with_metas(
    program_id: &[u8; 32],
    metas: &[SvmAccountMeta],
    instruction_data: &[u8],
) -> Result<Vec<u8>, String> {
    encode_invoke_payload(program_id, metas, instruction_data, true)
}

/// CLI helper: hex in → hex out for token transfer.
pub fn token_transfer_hex(mint_hex: &str, to_hex: &str, amount: u64) -> Result<String, String> {
    let mint = parse_32(mint_hex)?;
    let to = parse_32(to_hex)?;
    Ok(hex::encode(token_transfer_owner_payload(&mint, &to, amount)))
}

pub fn program_id_table_markdown() -> String {
    format!(
        "| Role | Solana mainnet | ACE solana-light |\n\
         | --- | --- | --- |\n\
         | System | `{sol_sys}` | `{ace_sys}` |\n\
         | Token | `{sol_tok}` | `{ace_tok}` |\n\
         | NFT | Metaplex / … | `{ace_nft}` |\n",
        sol_sys = crate::ids::SOLANA_SYSTEM_PROGRAM_BASE58,
        sol_tok = crate::ids::SOLANA_TOKEN_PROGRAM_BASE58,
        ace_sys = hex::encode(SYSTEM_PROGRAM_ID),
        ace_tok = hex::encode(TOKEN_PROGRAM_ID),
        ace_nft = hex::encode(NFT_PROGRAM_ID),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cpi_blob_is_140_bytes() {
        let mint = [1u8; 32];
        let to = [2u8; 32];
        let from = [3u8; 32];
        let ix = pack_token_transfer_cpi(&mint, &to, &from, 42);
        assert_eq!(ix.len(), 140);
        assert_eq!(&ix[0..32], &TOKEN_PROGRAM_ID);
        assert_eq!(ix[32], 3);
        assert_eq!(&ix[33..65], &mint);
        assert_eq!(ix[131], 0x02);
        assert_eq!(&ix[132..140], &42u64.to_le_bytes());
    }

    #[test]
    fn transfer_payload_starts_with_invoke_opcode() {
        let p = token_transfer_owner_payload(&[9u8; 32], &[8u8; 32], 1);
        assert_eq!(p[0], 0x20);
        assert_eq!(&p[1..33], &TOKEN_PROGRAM_ID);
    }

    #[test]
    fn deploy_and_invoke_encoders_use_dialect_opcodes() {
        let pid = [0xABu8; 32];
        let code = [0u8; 8];
        let deploy = deploy_payload(&pid, PROGRAM_KIND_TEXT, &code);
        assert_eq!(deploy[0], 0x25);
        assert_eq!(&deploy[1..33], &pid);

        let metas = [SvmAccountMeta::new([1u8; 32], true, true)];
        let invoke = invoke_with_metas(&pid, &metas, &[0xDE, 0xAD]).unwrap();
        assert_eq!(invoke[0], 0x20);
        assert_eq!(&invoke[1..33], &pid);

        let hex = token_transfer_hex(&hex::encode([9u8; 32]), &hex::encode([8u8; 32]), 7).unwrap();
        assert!(hex.starts_with("20"));
        assert!(program_id_table_markdown().contains("Tokenkeg"));
    }

    #[test]
    fn allocate_and_assign_payloads_target_system() {
        let acct = [4u8; 32];
        let owner = [5u8; 32];
        let alloc = allocate_payload(&acct, 64);
        assert_eq!(alloc[0], 0x20);
        assert_eq!(&alloc[1..33], &SYSTEM_PROGRAM_ID);
        let assign = assign_payload(&acct, &owner);
        assert_eq!(assign[0], 0x20);
        assert_eq!(&assign[1..33], &SYSTEM_PROGRAM_ID);
    }
}
