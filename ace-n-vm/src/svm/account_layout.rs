//! Solana-light BPF account input region (versioned ACE layout).
//!
//! Layout mirrors the classic BPF loader serialization used by
//! `solana_program::entrypoint` enough for `entrypoint!(process_instruction)`
//! ports, while remaining fail-closed (no rent, no duplicate accounts).
//!
//! ```text
//! [num_accounts:u64 LE]
//! per account:
//!   dup_info:u8 (=0xff original)
//!   is_signer:u8
//!   is_writable:u8
//!   executable:u8
//!   pad: [u8;4]
//!   pubkey: [u8;32]
//!   owner: [u8;32]
//!   lamports: u64 LE
//!   data_len: u64 LE
//!   data: [u8; data_len]  (padded to 8-byte alignment)
//!   rent_epoch: u64 LE
//! [ix_data_len:u64 LE][ix_data…]
//! [program_id:32]
//! ```

use ace_engine::receipt::StateChange;
use ace_model::account::AccountId;
use ace_model::state_tree::StateTree;

use crate::svm::account_data::{self, MAX_ACCOUNT_DATA_BYTES};
use crate::svm::programs::{SYSTEM_PROGRAM_ID, TOKEN_PROGRAM_ID};
use crate::token_runtime;

/// Maximum accounts mapped into an SBPF invoke (solana-light).
pub const MAX_SBPF_ACCOUNTS: usize = 16;
/// Re-export soft cap for custom account data.
pub const MAX_ACCOUNT_DATA: usize = MAX_ACCOUNT_DATA_BYTES;
const DUP_ORIGINAL: u8 = 0xff;

/// Per-account meta for invoke / input serialization.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SvmAccountMeta {
    pub pubkey: [u8; 32],
    pub is_signer: bool,
    pub is_writable: bool,
}

impl SvmAccountMeta {
    pub fn new(pubkey: [u8; 32], is_signer: bool, is_writable: bool) -> Self {
        Self {
            pubkey,
            is_signer,
            is_writable,
        }
    }
}

/// Legacy helper: every key writable; signer iff equals caller.
pub fn metas_from_keys(caller: &AccountId, keys: &[[u8; 32]]) -> Vec<SvmAccountMeta> {
    keys.iter()
        .map(|k| SvmAccountMeta {
            pubkey: *k,
            is_signer: k == caller.as_bytes(),
            is_writable: true,
        })
        .collect()
}

/// Build the mapped input buffer for an SBPF invoke with account metas.
pub fn build_solana_input_region(
    state: &StateTree,
    _caller: &AccountId,
    program_id: &[u8; 32],
    metas: &[SvmAccountMeta],
    instruction_data: &[u8],
) -> Result<Vec<u8>, String> {
    if metas.len() > MAX_SBPF_ACCOUNTS {
        return Err(format!(
            "SBPF invoke exceeds max accounts ({MAX_SBPF_ACCOUNTS})"
        ));
    }

    let mut out = Vec::with_capacity(256 + instruction_data.len());
    out.extend_from_slice(&(metas.len() as u64).to_le_bytes());

    for meta in metas {
        let key = &meta.pubkey;
        out.push(DUP_ORIGINAL);
        out.push(u8::from(meta.is_signer));
        out.push(u8::from(meta.is_writable));
        out.push(u8::from(is_executable_program(state, key)));
        out.extend_from_slice(&[0u8; 4]);
        out.extend_from_slice(key);

        let owner = account_owner(state, key);
        out.extend_from_slice(&owner);

        let id = AccountId::from_bytes(*key);
        let lamports = state.get(&id).map(|a| a.balance).unwrap_or(0);
        out.extend_from_slice(&lamports.to_le_bytes());

        let data = account_data_blob(state, key);
        if data.len() > MAX_ACCOUNT_DATA {
            return Err("account data exceeds solana-light cap".into());
        }
        out.extend_from_slice(&(data.len() as u64).to_le_bytes());
        out.extend_from_slice(&data);
        let pad = (8 - (data.len() % 8)) % 8;
        out.extend(std::iter::repeat(0u8).take(pad));
        out.extend_from_slice(&0u64.to_le_bytes()); // rent_epoch
    }

    out.extend_from_slice(&(instruction_data.len() as u64).to_le_bytes());
    out.extend_from_slice(instruction_data);
    out.extend_from_slice(program_id);
    Ok(out)
}

fn is_executable_program(state: &StateTree, key: &[u8; 32]) -> bool {
    *key == SYSTEM_PROGRAM_ID
        || *key == TOKEN_PROGRAM_ID
        || crate::svm::bpf::load_program_bytes(state, key)
            .ok()
            .flatten()
            .is_some()
}

fn account_owner(state: &StateTree, key: &[u8; 32]) -> [u8; 32] {
    if *key == SYSTEM_PROGRAM_ID || *key == TOKEN_PROGRAM_ID {
        return SYSTEM_PROGRAM_ID;
    }
    if crate::svm::bpf::load_program_bytes(state, key)
        .ok()
        .flatten()
        .is_some()
    {
        return SYSTEM_PROGRAM_ID;
    }
    if token_runtime::get_token_account_meta(state, key).is_some() {
        return TOKEN_PROGRAM_ID;
    }
    account_data::get_owner(state, key)
}

fn account_data_blob(state: &StateTree, key: &[u8; 32]) -> Vec<u8> {
    if let Some(meta) = token_runtime::get_token_account_meta(state, key) {
        let amount = token_runtime::token_account_balance(state, key).unwrap_or(0);
        return token_runtime::encode_spl_token_account_data(meta, amount);
    }
    account_data::load(state, key)
}

/// Refresh lamports / owner / account data in a Solana-style input buffer after CPI.
///
/// Only accounts whose pubkey is in `refresh` are patched (empty `refresh` = all).
/// Data length must not grow past the serialized `data_len` (solana-light).
pub fn writeback_accounts(
    buf: &mut [u8],
    state: &StateTree,
    refresh: &[[u8; 32]],
) -> Result<(), String> {
    if buf.len() < 8 {
        return Err("writeback: truncated input region".into());
    }
    let n = usize::try_from(u64::from_le_bytes(buf[0..8].try_into().unwrap()))
        .map_err(|_| "writeback: account count exceeds host limits")?;
    if n > MAX_SBPF_ACCOUNTS {
        return Err("writeback: too many accounts".into());
    }
    let refresh_all = refresh.is_empty();
    let mut off = 8usize;
    for _ in 0..n {
        if buf.len().saturating_sub(off) < 8 + 32 + 32 + 8 + 8 {
            return Err("writeback: truncated account header".into());
        }
        off += 8;
        let mut key = [0u8; 32];
        key.copy_from_slice(&buf[off..off + 32]);
        off += 32;
        let owner_off = off;
        off += 32;
        let lamports_off = off;
        off += 8;
        let data_len = usize::try_from(u64::from_le_bytes(buf[off..off + 8].try_into().unwrap()))
            .map_err(|_| "writeback: account data length exceeds host limits")?;
        off += 8;
        if data_len > buf.len().saturating_sub(off) {
            return Err("writeback: truncated account data".into());
        }
        let data_off = off;
        let should = refresh_all || refresh.iter().any(|k| k == &key);
        if should {
            let owner = account_owner(state, &key);
            buf[owner_off..owner_off + 32].copy_from_slice(&owner);
            let id = AccountId::from_bytes(key);
            let lamports = state.get(&id).map(|a| a.balance).unwrap_or(0);
            buf[lamports_off..lamports_off + 8].copy_from_slice(&lamports.to_le_bytes());
            let fresh = account_data_blob(state, &key);
            if fresh.len() > data_len {
                return Err("writeback: account data grew beyond serialized len".into());
            }
            buf[data_off..data_off + fresh.len()].copy_from_slice(&fresh);
            if fresh.len() < data_len {
                buf[data_off + fresh.len()..data_off + data_len].fill(0);
            }
        }
        off += data_len;
        let pad = (8 - (data_len % 8)) % 8;
        if buf.len().saturating_sub(off) < pad + 8 {
            return Err("writeback: truncated rent_epoch".into());
        }
        off += pad + 8; // rent_epoch
    }
    Ok(())
}

/// Commit writable custom account **data** from the guest input region into
/// `StateTree` after a successful SBPF run.
///
/// Lamports are **not** taken from the guest buffer (dialect: value moves only
/// via System/Token CPI / host syscalls). Token-program accounts are skipped
/// (they settle through `token_runtime`).
pub fn commit_writable_account_data(
    buf: &[u8],
    state: &mut StateTree,
    metas: &[SvmAccountMeta],
    program_id: &[u8; 32],
) -> Result<Vec<StateChange>, String> {
    if buf.len() < 8 {
        return Err("commit: truncated input region".into());
    }
    let n = usize::try_from(u64::from_le_bytes(buf[0..8].try_into().unwrap()))
        .map_err(|_| "commit: account count exceeds host limits")?;
    if n != metas.len() {
        return Err("commit: meta count mismatch".into());
    }
    let mut changes = Vec::new();
    let mut off = 8usize;
    for meta in metas {
        if buf.len().saturating_sub(off) < 8 + 32 + 32 + 8 + 8 {
            return Err("commit: truncated account header".into());
        }
        let is_writable = buf[off + 2] != 0;
        off += 8;
        let mut key = [0u8; 32];
        key.copy_from_slice(&buf[off..off + 32]);
        off += 32;
        if key != meta.pubkey {
            return Err("commit: pubkey order mismatch".into());
        }
        // Owner comes from state, never from the guest-writable buffer.
        let owner = account_data::get_owner(state, &key);
        off += 32;
        off += 8; // lamports — ignored on commit
        let data_len = usize::try_from(u64::from_le_bytes(buf[off..off + 8].try_into().unwrap()))
            .map_err(|_| "commit: account data length exceeds host limits")?;
        off += 8;
        if data_len > buf.len().saturating_sub(off) {
            return Err("commit: truncated account data".into());
        }
        let data = &buf[off..off + data_len];
        let id = AccountId::from_bytes(key);
        let should_commit = is_writable
            && meta.is_writable
            && state.contains(&id)
            // Only the owning program may rewrite an account's data.
            && owner == *program_id
            && token_runtime::get_token_account_meta(state, &key).is_none()
            && !is_executable_program(state, &key)
            // Only touch accounts that already hold custom data, or that the
            // guest wrote into a pre-allocated buffer (data_len > 0).
            && (data_len > 0 || account_data::get_len(state, &key) > 0);
        if should_commit {
            let mut c = account_data::set_blob(state, &key, &owner, data)?;
            changes.append(&mut c);
        }
        off += data_len;
        let pad = (8 - (data_len % 8)) % 8;
        if buf.len().saturating_sub(off) < pad + 8 {
            return Err("commit: truncated rent_epoch".into());
        }
        off += pad + 8;
    }
    Ok(changes)
}

/// Byte offset of instruction_data inside a Solana-style input region built
/// with `num_accounts` empty-data accounts (96 bytes each after the count).
pub fn ix_data_offset_empty_accounts(num_accounts: usize) -> usize {
    8 + num_accounts * 96 + 8
}

/// Offset of the first account's data bytes when that account has `data_len`
/// and is the first meta (after the 8-byte count).
pub fn first_account_data_offset() -> usize {
    // count(8) + header(8) + pubkey(32) + owner(32) + lamports(8) + data_len(8)
    8 + 8 + 32 + 32 + 8 + 8
}

#[cfg(test)]
mod tests {
    use super::*;
    use ace_model::account::Account;

    #[test]
    fn empty_accounts_still_encode_ix_and_program() {
        let state = StateTree::new();
        let caller = AccountId::from_bytes([1; 32]);
        let program = [9u8; 32];
        let buf = build_solana_input_region(&state, &caller, &program, &[], &[0xAB, 0xCD]).unwrap();
        assert_eq!(&buf[0..8], &0u64.to_le_bytes());
        assert_eq!(&buf[8..16], &2u64.to_le_bytes());
        assert_eq!(&buf[16..18], &[0xAB, 0xCD]);
        assert_eq!(&buf[18..50], &program);
    }

    #[test]
    fn signer_and_writable_flags_honored() {
        let mut state = StateTree::new();
        let caller = AccountId::from_bytes([0x11; 32]);
        state.insert(Account::with_balance(caller, 42));
        let other = [0x22u8; 32];
        let program = [9u8; 32];
        let metas = [
            SvmAccountMeta::new(*caller.as_bytes(), true, true),
            SvmAccountMeta::new(other, false, false),
        ];
        let buf = build_solana_input_region(&state, &caller, &program, &metas, &[]).unwrap();
        assert_eq!(buf[8], DUP_ORIGINAL);
        assert_eq!(buf[9], 1); // signer
        assert_eq!(buf[10], 1); // writable
        let second = 8 + 1 + 1 + 1 + 1 + 4 + 32 + 32 + 8 + 8 + 0 + 0 + 8;
        assert_eq!(buf[second], DUP_ORIGINAL);
        assert_eq!(buf[second + 1], 0); // not signer
        assert_eq!(buf[second + 2], 0); // not writable
    }

    #[test]
    fn writeback_refreshes_lamports() {
        let mut state = StateTree::new();
        let caller = AccountId::from_bytes([0x11; 32]);
        let other = AccountId::from_bytes([0x22; 32]);
        state.insert(Account::with_balance(caller, 100));
        state.insert(Account::with_balance(other, 0));
        let program = [9u8; 32];
        let metas = metas_from_keys(&caller, &[*caller.as_bytes(), *other.as_bytes()]);
        let mut buf = build_solana_input_region(&state, &caller, &program, &metas, &[]).unwrap();
        if let Some(a) = state.get_mut(&caller) {
            a.balance = 60;
        }
        if let Some(a) = state.get_mut(&other) {
            a.balance = 40;
        }
        writeback_accounts(&mut buf, &state, &[*caller.as_bytes(), *other.as_bytes()]).unwrap();
        let caller_lamports_off = 8 + 8 + 32 + 32;
        let other_header = 8 + 8 + 32 + 32 + 8 + 8 + 0 + 0 + 8;
        let other_lamports_off = other_header + 8 + 32 + 32;
        assert_eq!(
            u64::from_le_bytes(
                buf[caller_lamports_off..caller_lamports_off + 8]
                    .try_into()
                    .unwrap()
            ),
            60
        );
        assert_eq!(
            u64::from_le_bytes(
                buf[other_lamports_off..other_lamports_off + 8]
                    .try_into()
                    .unwrap()
            ),
            40
        );
    }

    #[test]
    fn commit_persists_custom_data() {
        let mut state = StateTree::new();
        let caller = AccountId::from_bytes([0x11; 32]);
        let acct = AccountId::from_bytes([0x33; 32]);
        state.insert(Account::new(caller));
        state.insert(Account::new(acct));
        account_data::allocate(&mut state, acct.as_bytes(), 8).unwrap();
        let program = [9u8; 32];
        let metas = [SvmAccountMeta::new(*acct.as_bytes(), false, true)];
        let mut buf = build_solana_input_region(&state, &caller, &program, &metas, &[]).unwrap();
        let data_off = first_account_data_offset();
        buf[data_off..data_off + 8].copy_from_slice(&7u64.to_le_bytes());
        // Not owned by `program`: the write must not be committed.
        commit_writable_account_data(&buf, &mut state, &metas, &program).unwrap();
        assert_eq!(account_data::load(&state, acct.as_bytes()), vec![0u8; 8]);
        account_data::assign(&mut state, acct.as_bytes(), &program).unwrap();
        commit_writable_account_data(&buf, &mut state, &metas, &program).unwrap();
        assert_eq!(
            u64::from_le_bytes(
                account_data::load(&state, acct.as_bytes())[..8]
                    .try_into()
                    .unwrap()
            ),
            7
        );
    }

    #[test]
    fn security_writeback_rejects_guest_length_overflow() {
        let state = StateTree::new();
        let caller = AccountId::from_bytes([1; 32]);
        let metas = metas_from_keys(&caller, &[caller.0]);
        let original = build_solana_input_region(&state, &caller, &[9; 32], &metas, &[]).unwrap();
        for length in [u64::MAX, u64::MAX - 95, original.len() as u64] {
            let mut buf = original.clone();
            buf[88..96].copy_from_slice(&length.to_le_bytes());
            assert!(writeback_accounts(&mut buf, &state, &[]).is_err());
        }
    }
}
