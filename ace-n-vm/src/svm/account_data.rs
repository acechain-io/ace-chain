//! Persistent custom account data blobs for solana-light SBPF.
//!
//! Token accounts still use `token_runtime` encoding. All other program-owned
//! (or system-owned) data lives here so `entrypoint!`-style ports can keep
//! state in account data without Agave AccountsDB.
//!
//! Storage layout (under the account's own `AccountId` storage map):
//! ```text
//! meta  = SHA256("ace-svm:adata:v1:meta:"  || pubkey) ->
//!         [schema:u8=1][owner:32 truncated into slots…]  see encode_meta
//! len   = SHA256("ace-svm:adata:v1:len:"   || pubkey) -> u32 LE in first 4 bytes
//! owner = SHA256("ace-svm:adata:v1:owner:" || pubkey) -> 32-byte program owner
//! chunk = SHA256("ace-svm:adata:v1:chunk:" || pubkey || index:u32) -> 32 bytes
//! ```

use ace_engine::receipt::StateChange;
use ace_model::account::AccountId;
use ace_model::state_tree::StateTree;
use sha2::{Digest, Sha256};

use crate::svm::programs::SYSTEM_PROGRAM_ID;

/// Soft cap for solana-light custom account data (not Agave MAX_PERMITTED_DATA).
pub const MAX_ACCOUNT_DATA_BYTES: usize = 10 * 1024;
const CHUNK_SIZE: usize = 32;

fn len_slot(pubkey: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"ace-svm:adata:v1:len:");
    h.update(pubkey);
    h.finalize().into()
}

fn owner_slot(pubkey: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"ace-svm:adata:v1:owner:");
    h.update(pubkey);
    h.finalize().into()
}

fn chunk_slot(pubkey: &[u8; 32], index: u32) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"ace-svm:adata:v1:chunk:");
    h.update(pubkey);
    h.update(index.to_le_bytes());
    h.finalize().into()
}

/// Owner program id of a custom data account (default: System).
pub fn get_owner(state: &StateTree, pubkey: &[u8; 32]) -> [u8; 32] {
    let id = AccountId::from_bytes(*pubkey);
    if !state.contains(&id) {
        return SYSTEM_PROGRAM_ID;
    }
    let raw = state.get_storage(&id, &owner_slot(pubkey));
    if raw == [0u8; 32] {
        SYSTEM_PROGRAM_ID
    } else {
        raw
    }
}

/// Current data length (0 if unset).
pub fn get_len(state: &StateTree, pubkey: &[u8; 32]) -> usize {
    let id = AccountId::from_bytes(*pubkey);
    if !state.contains(&id) {
        return 0;
    }
    let raw = state.get_storage(&id, &len_slot(pubkey));
    if raw == [0u8; 32] {
        return 0;
    }
    let len = u32::from_le_bytes(raw[0..4].try_into().unwrap()) as usize;
    // `allocate`/`set_blob` never store more than the cap; a larger value was
    // not written by this module.
    if len > MAX_ACCOUNT_DATA_BYTES {
        return 0;
    }
    len
}

/// Load the full data blob (empty if none).
pub fn load(state: &StateTree, pubkey: &[u8; 32]) -> Vec<u8> {
    let len = get_len(state, pubkey);
    if len == 0 {
        return Vec::new();
    }
    let id = AccountId::from_bytes(*pubkey);
    let mut out = vec![0u8; len];
    let mut offset = 0usize;
    let mut index = 0u32;
    while offset < len {
        let chunk = state.get_storage(&id, &chunk_slot(pubkey, index));
        let take = (len - offset).min(CHUNK_SIZE);
        out[offset..offset + take].copy_from_slice(&chunk[..take]);
        offset += take;
        index = index.saturating_add(1);
    }
    out
}

/// Allocate or resize account data to `len` zeroed bytes. Preserves owner.
pub fn allocate(
    state: &mut StateTree,
    pubkey: &[u8; 32],
    len: usize,
) -> Result<Vec<StateChange>, String> {
    if len > MAX_ACCOUNT_DATA_BYTES {
        return Err(format!(
            "account data exceeds solana-light max ({MAX_ACCOUNT_DATA_BYTES} bytes)"
        ));
    }
    let id = AccountId::from_bytes(*pubkey);
    if !state.contains(&id) {
        return Err("allocate: account does not exist".into());
    }
    let owner = get_owner(state, pubkey);
    set_blob(state, pubkey, &owner, &vec![0u8; len])
}

/// Assign owner program id (does not change data bytes).
pub fn assign(
    state: &mut StateTree,
    pubkey: &[u8; 32],
    new_owner: &[u8; 32],
) -> Result<Vec<StateChange>, String> {
    let id = AccountId::from_bytes(*pubkey);
    if !state.contains(&id) {
        return Err("assign: account does not exist".into());
    }
    let slot = owner_slot(pubkey);
    let old = state.get_storage(&id, &slot);
    state.set_storage(&id, slot, *new_owner);
    Ok(vec![StateChange::StorageChange {
        account: id,
        slot,
        old_value: old,
        new_value: *new_owner,
    }])
}

/// Replace data bytes (length = `data.len()`). `owner` is recorded alongside.
pub fn set_blob(
    state: &mut StateTree,
    pubkey: &[u8; 32],
    owner: &[u8; 32],
    data: &[u8],
) -> Result<Vec<StateChange>, String> {
    if data.len() > MAX_ACCOUNT_DATA_BYTES {
        return Err(format!(
            "account data exceeds solana-light max ({MAX_ACCOUNT_DATA_BYTES} bytes)"
        ));
    }
    let id = AccountId::from_bytes(*pubkey);
    if !state.contains(&id) {
        return Err("set_blob: account does not exist".into());
    }

    let mut changes = Vec::new();

    let owner_key = owner_slot(pubkey);
    let old_owner = state.get_storage(&id, &owner_key);
    if old_owner != *owner {
        state.set_storage(&id, owner_key, *owner);
        changes.push(StateChange::StorageChange {
            account: id,
            slot: owner_key,
            old_value: old_owner,
            new_value: *owner,
        });
    }

    let old_len = get_len(state, pubkey);
    let len_key = len_slot(pubkey);
    let mut new_len_raw = [0u8; 32];
    new_len_raw[0..4].copy_from_slice(&(data.len() as u32).to_le_bytes());
    let old_len_raw = state.get_storage(&id, &len_key);
    state.set_storage(&id, len_key, new_len_raw);
    changes.push(StateChange::StorageChange {
        account: id,
        slot: len_key,
        old_value: old_len_raw,
        new_value: new_len_raw,
    });

    let mut offset = 0usize;
    let mut index = 0u32;
    while offset < data.len() {
        let end = (offset + CHUNK_SIZE).min(data.len());
        let mut chunk = [0u8; 32];
        chunk[..end - offset].copy_from_slice(&data[offset..end]);
        let slot = chunk_slot(pubkey, index);
        let old = state.get_storage(&id, &slot);
        if old != chunk {
            state.set_storage(&id, slot, chunk);
            changes.push(StateChange::StorageChange {
                account: id,
                slot,
                old_value: old,
                new_value: chunk,
            });
        }
        offset = end;
        index = index.saturating_add(1);
    }

    // Clear trailing chunks if shrunk.
    let old_chunks = old_len.div_ceil(CHUNK_SIZE) as u32;
    let new_chunks = data.len().div_ceil(CHUNK_SIZE) as u32;
    for index in new_chunks..old_chunks {
        let slot = chunk_slot(pubkey, index);
        let old = state.get_storage(&id, &slot);
        if old != [0u8; 32] {
            state.set_storage(&id, slot, [0u8; 32]);
            changes.push(StateChange::StorageChange {
                account: id,
                slot,
                old_value: old,
                new_value: [0u8; 32],
            });
        }
    }

    Ok(changes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ace_model::account::Account;

    #[test]
    fn round_trip_blob() {
        let mut state = StateTree::new();
        let key = [0xABu8; 32];
        state.insert(Account::new(AccountId::from_bytes(key)));
        let owner = [0xCDu8; 32];
        let data = b"hello-solana-light-account-data".to_vec();
        set_blob(&mut state, &key, &owner, &data).unwrap();
        assert_eq!(get_owner(&state, &key), owner);
        assert_eq!(load(&state, &key), data);
    }

    #[test]
    fn allocate_zeros() {
        let mut state = StateTree::new();
        let key = [0x11u8; 32];
        state.insert(Account::new(AccountId::from_bytes(key)));
        allocate(&mut state, &key, 8).unwrap();
        assert_eq!(load(&state, &key), vec![0u8; 8]);
    }
}
