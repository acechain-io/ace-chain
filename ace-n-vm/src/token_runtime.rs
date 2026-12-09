//! Unified runtime token ledger shared by SVM SPL-compat and EVM ERC-20 compat.
//!
//! Token state lives under the built-in `TokenProgram` account in the ACE state
//! tree. SPL token accounts are modeled as compatibility aliases that resolve to
//! an owner identity commitment plus mint, while ERC-20 contract calls map to
//! deterministic contract addresses derived from the mint id.

use std::cell::Cell;
use std::sync::OnceLock;

use ace_engine::receipt::StateChange;
use ace_model::account::{Account, AccountId};
use ace_model::state_tree::StateTree;
use ed25519_dalek::VerifyingKey;
use sha2::{Digest, Sha256};

use crate::svm::programs::TOKEN_PROGRAM_ID;

const MINT_SLOT_PREFIX: &[u8] = b"mint:";
const MINT_AUTHORITY_SLOT_PREFIX: &[u8] = b"mint-auth:";
const METADATA_HEADER_SLOT_PREFIX: &[u8] = b"metadata:";
const METADATA_CHUNK_SLOT_PREFIX: &[u8] = b"metadata-chunk:";
const BALANCE_SLOT_PREFIX: &[u8] = b"balance:";
const ALLOWANCE_SLOT_PREFIX: &[u8] = b"allowance:";
const TOKEN_ACCOUNT_OWNER_IDCOM_PREFIX: &[u8] = b"ta-owner-idcom:";
const TOKEN_ACCOUNT_OWNER_SOL_PREFIX: &[u8] = b"ta-owner-sol:";
const TOKEN_ACCOUNT_MINT_PREFIX: &[u8] = b"ta-mint:";
/// Founder-set account freeze (ops plan 8.2, L3). A frozen account cannot send any token or request a bridge
/// withdrawal; it can still receive. Consensus state, so every node must run the same rule.
const ACCOUNT_FROZEN_PREFIX: &[u8] = b"frozen:";
thread_local! {
    /// Transfers from the same sender are commonly batched on one executor worker. Cache only the deterministic slot
    /// derivation, never the frozen value, so state rollback and concurrent admin updates remain immediately visible.
    static LAST_FROZEN_SLOT: Cell<Option<(AccountId, [u8; 32])>> = const { Cell::new(None) };
}
const EVM_CONTRACT_MAP_PREFIX: &[u8] = b"erc20-map:";
const EVM_CONTRACT_ADDR_PREFIX: &[u8] = b"erc20-addr:";
/// Per-owner directory of mints with a non-zero balance. Wallets scan this
/// account (`id_com`) rather than listing every registered mint on chain.
const OWNER_MINT_SLOT_PREFIX: &[u8] = b"owner-mint:";
const OWNER_MINT_POS_PREFIX: &[u8] = b"owner-mint-pos:";
/// Cap on indexed mints per owner. Advisory only: past this point new mints
/// stop being indexed but transfers still succeed (see `insert_owner_mint`).
const MAX_OWNER_MINTS: u32 = 256;
/// Global (not per-mint) slot holding the governance-controlled authority that
/// may mark tokens `verified`. Configured at genesis; see
/// [`set_verification_authority`].
const VERIFY_AUTHORITY_SLOT_PREFIX: &[u8] = b"token-verify-authority:global";

const SPL_TOKEN_PROGRAM_ID_B58: &str = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA";
const SPL_ASSOCIATED_TOKEN_PROGRAM_ID_B58: &str = "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL";
const TOKEN_METADATA_VERSION: u8 = 1;
const MAX_TOKEN_SYMBOL_LEN: usize = 32;
const MAX_TOKEN_NAME_LEN: usize = 96;
const MAX_TOKEN_URI_LEN: usize = 256;
const MAX_TOKEN_METADATA_BYTES: usize =
    1 + 1 + 32 + 2 + 2 + 2 + MAX_TOKEN_SYMBOL_LEN + MAX_TOKEN_NAME_LEN + MAX_TOKEN_URI_LEN;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MintMeta {
    pub supply: u64,
    pub decimals: u8,
    /// The identity commitment of the mint authority (who can mint new tokens).
    pub authority: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenMetadata {
    pub symbol: String,
    pub name: String,
    pub uri: String,
    pub update_authority: [u8; 32],
    /// Official verification is deliberately not controlled by token issuers.
    /// Public metadata updates preserve this field; governance/registry code can
    /// later call a dedicated verifier path without changing the storage shape.
    pub verified: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TokenAccountMeta {
    pub mint: [u8; 32],
    pub owner_sol_pubkey: [u8; 32],
    pub owner_idcom: [u8; 32],
}

pub fn token_program_account_id() -> AccountId {
    AccountId::from_bytes(TOKEN_PROGRAM_ID)
}

pub fn spl_token_program_id() -> [u8; 32] {
    static ID: OnceLock<[u8; 32]> = OnceLock::new();
    *ID.get_or_init(|| decode_base58_pubkey(SPL_TOKEN_PROGRAM_ID_B58))
}

pub fn associated_token_program_id() -> [u8; 32] {
    static ID: OnceLock<[u8; 32]> = OnceLock::new();
    *ID.get_or_init(|| decode_base58_pubkey(SPL_ASSOCIATED_TOKEN_PROGRAM_ID_B58))
}

pub fn derive_associated_token_address(owner_sol_pubkey: &[u8; 32], mint: &[u8; 32]) -> [u8; 32] {
    find_program_address(
        &[owner_sol_pubkey, &spl_token_program_id(), mint],
        &associated_token_program_id(),
    )
}

pub fn runtime_erc20_address_for_mint(mint: &[u8; 32]) -> [u8; 20] {
    let mut hasher = Sha256::new();
    hasher.update(EVM_CONTRACT_ADDR_PREFIX);
    hasher.update(mint);
    let digest = hasher.finalize();
    let mut out = [0u8; 20];
    out.copy_from_slice(&digest[12..32]);
    out
}

pub fn mint_for_runtime_erc20_address(state: &StateTree, address: &[u8; 20]) -> Option<[u8; 32]> {
    let program = token_program_account_id();
    let slot = prefixed_slot(EVM_CONTRACT_MAP_PREFIX, address);
    let mint = state.get_storage(&program, &slot);
    (mint != [0u8; 32]).then_some(mint)
}

pub fn get_mint_meta(state: &StateTree, mint: &[u8; 32]) -> Option<MintMeta> {
    let program = token_program_account_id();
    let value = state.get_storage(&program, &prefixed_slot(MINT_SLOT_PREFIX, mint));
    if value == [0u8; 32] {
        return None;
    }
    let authority = state.get_storage(&program, &prefixed_slot(MINT_AUTHORITY_SLOT_PREFIX, mint));
    Some(MintMeta {
        supply: u64::from_le_bytes(value[0..8].try_into().unwrap()),
        decimals: value[8],
        authority,
    })
}

pub fn get_token_metadata(state: &StateTree, mint: &[u8; 32]) -> Option<TokenMetadata> {
    let program = token_program_account_id();
    let header_slot = prefixed_slot(METADATA_HEADER_SLOT_PREFIX, mint);
    let header = state.get_storage(&program, &header_slot);
    let len = u32::from_le_bytes(header[0..4].try_into().unwrap()) as usize;
    let chunks = u32::from_le_bytes(header[4..8].try_into().unwrap()) as usize;
    if len == 0 || chunks == 0 || len > MAX_TOKEN_METADATA_BYTES {
        return None;
    }
    let mut bytes = Vec::with_capacity(chunks * 32);
    for index in 0..chunks {
        let slot = metadata_chunk_slot(mint, index as u32);
        bytes.extend_from_slice(&state.get_storage(&program, &slot));
    }
    bytes.truncate(len);
    decode_token_metadata(&bytes).ok()
}

pub fn create_mint(
    state: &mut StateTree,
    mint: &[u8; 32],
    decimals: u8,
    authority: &[u8; 32],
) -> Result<Vec<StateChange>, String> {
    // A mint record is supply and decimals in one slot, and an all-zero slot reads as no mint: with 0 decimals and no
    // supply the new mint would read as absent, could never mint and could be created again.
    if decimals == 0 {
        return Err("a token needs at least 1 decimal".into());
    }
    ensure_token_program_account(state);
    let program = token_program_account_id();
    let mint_slot = prefixed_slot(MINT_SLOT_PREFIX, mint);
    let existing = state.get_storage(&program, &mint_slot);
    if existing != [0u8; 32] {
        return Err("mint already exists".into());
    }

    let mut value = [0u8; 32];
    value[8] = decimals;
    state.set_storage(&program, mint_slot, value);

    let auth_slot = prefixed_slot(MINT_AUTHORITY_SLOT_PREFIX, mint);
    state.set_storage(&program, auth_slot, *authority);

    let evm_address = runtime_erc20_address_for_mint(mint);
    let evm_slot = prefixed_slot(EVM_CONTRACT_MAP_PREFIX, &evm_address);
    state.set_storage(&program, evm_slot, *mint);

    Ok(vec![
        StateChange::StorageChange {
            account: program,
            slot: mint_slot,
            old_value: [0u8; 32],
            new_value: value,
        },
        StateChange::StorageChange {
            account: program,
            slot: auth_slot,
            old_value: [0u8; 32],
            new_value: *authority,
        },
        StateChange::StorageChange {
            account: program,
            slot: evm_slot,
            old_value: [0u8; 32],
            new_value: *mint,
        },
    ])
}

pub fn set_token_metadata(
    state: &mut StateTree,
    mint: &[u8; 32],
    symbol: &str,
    name: &str,
    uri: &str,
    update_authority: &[u8; 32],
    caller: &AccountId,
) -> Result<Vec<StateChange>, String> {
    ensure_token_program_account(state);
    let mint_meta = get_mint_meta(state, mint).ok_or("mint does not exist")?;
    let existing = get_token_metadata(state, mint);
    let expected_authority = existing
        .as_ref()
        .map(|metadata| metadata.update_authority)
        .unwrap_or(mint_meta.authority);
    if expected_authority == RENOUNCED_AUTHORITY {
        return Err("token metadata is immutable".into());
    }
    if *caller.as_bytes() != expected_authority {
        return Err("caller is not the metadata authority".into());
    }

    let metadata = TokenMetadata {
        symbol: normalize_symbol(symbol)?,
        name: validate_string("name", name, MAX_TOKEN_NAME_LEN)?,
        uri: validate_string("uri", uri, MAX_TOKEN_URI_LEN)?,
        update_authority: *update_authority,
        verified: existing.as_ref().map(|m| m.verified).unwrap_or(false),
    };
    write_token_metadata(state, mint, &metadata)
}

/// Read the global token verification authority (zero if unconfigured).
pub fn verification_authority(state: &StateTree) -> [u8; 32] {
    let program = token_program_account_id();
    state.get_storage(&program, &verify_authority_slot())
}

/// Configure the global token verification authority. Genesis-only: it is not
/// reachable through any VM instruction, so it cannot be changed by a
/// transaction. Setting it to zero disables verification entirely.
pub fn set_verification_authority(state: &mut StateTree, authority: &[u8; 32]) -> Vec<StateChange> {
    ensure_token_program_account(state);
    let program = token_program_account_id();
    let slot = verify_authority_slot();
    let old = state.get_storage(&program, &slot);
    state.set_storage(&program, slot, *authority);
    vec![StateChange::StorageChange {
        account: program,
        slot,
        old_value: old,
        new_value: *authority,
    }]
}

/// Mark a token verified (or revoke). Only the governance-configured
/// [`verification_authority`] may call this — never the token issuer.
pub fn set_token_verified(
    state: &mut StateTree,
    mint: &[u8; 32],
    verified: bool,
    caller: &AccountId,
) -> Result<Vec<StateChange>, String> {
    let authority = verification_authority(state);
    if authority == [0u8; 32] {
        return Err("token verification authority is not configured".into());
    }
    if *caller.as_bytes() != authority {
        return Err("caller is not the token verifier authority".into());
    }
    if get_mint_meta(state, mint).is_none() {
        return Err("mint does not exist".into());
    }
    let mut metadata = get_token_metadata(state, mint).ok_or("token metadata does not exist")?;
    metadata.verified = verified;
    write_token_metadata(state, mint, &metadata)
}

pub fn mint_to_owner(
    state: &mut StateTree,
    mint: &[u8; 32],
    owner_idcom: &[u8; 32],
    amount: u64,
    caller: &AccountId,
) -> Result<Vec<StateChange>, String> {
    if amount == 0 {
        return Ok(vec![]);
    }
    ensure_token_program_account(state);
    let program = token_program_account_id();
    let mint_slot = prefixed_slot(MINT_SLOT_PREFIX, mint);
    let old_mint = state.get_storage(&program, &mint_slot);
    if old_mint == [0u8; 32] {
        return Err("mint does not exist".into());
    }
    // Verify mint authority
    let auth_slot = prefixed_slot(MINT_AUTHORITY_SLOT_PREFIX, mint);
    let authority = state.get_storage(&program, &auth_slot);
    if *caller.as_bytes() != authority {
        return Err("caller is not the mint authority".into());
    }
    let old_supply = u64::from_le_bytes(old_mint[0..8].try_into().unwrap());
    let new_supply = old_supply.checked_add(amount).ok_or("supply overflow")?;

    let owner = AccountId::from_bytes(*owner_idcom);
    ace_engine::receive_policy::check_credit(state, caller, &owner).map_err(|e| e.to_string())?;
    let balance_slot = prefixed_balance_slot(mint, &owner);
    let old_balance_value = state.get_storage(&program, &balance_slot);
    let old_balance = u64::from_le_bytes(old_balance_value[0..8].try_into().unwrap());
    let new_balance = old_balance.checked_add(amount).ok_or("balance overflow")?;

    let mut new_mint = old_mint;
    new_mint[0..8].copy_from_slice(&new_supply.to_le_bytes());
    state.set_storage(&program, mint_slot, new_mint);

    let mut new_balance_value = [0u8; 32];
    new_balance_value[0..8].copy_from_slice(&new_balance.to_le_bytes());
    state.set_storage(&program, balance_slot, new_balance_value);

    let mut changes = vec![
        StateChange::StorageChange {
            account: program,
            slot: mint_slot,
            old_value: old_mint,
            new_value: new_mint,
        },
        StateChange::StorageChange {
            account: program,
            slot: balance_slot,
            old_value: old_balance_value,
            new_value: new_balance_value,
        },
    ];
    changes.extend(sync_owner_mint_index(
        state,
        mint,
        &owner,
        old_balance,
        new_balance,
    )?);
    Ok(changes)
}

/// The reserved "no authority" value. A mint whose authority is set to this
/// can never be minted again: `mint_to_owner` requires `caller == authority`,
/// and no transaction can be authorized for the all-zero identity commitment
/// (it has no signing key). Setting the authority here is irreversible.
pub const RENOUNCED_AUTHORITY: [u8; 32] = [0u8; 32];

/// Set (or renounce) the mint authority. Only the current authority may call
/// this. Pass [`RENOUNCED_AUTHORITY`] to permanently freeze supply — after that
/// no further minting is possible, enforcing a fixed supply on-chain.
pub fn set_mint_authority(
    state: &mut StateTree,
    mint: &[u8; 32],
    new_authority: &[u8; 32],
    caller: &AccountId,
) -> Result<Vec<StateChange>, String> {
    ensure_token_program_account(state);
    let program = token_program_account_id();
    let mint_slot = prefixed_slot(MINT_SLOT_PREFIX, mint);
    if state.get_storage(&program, &mint_slot) == [0u8; 32] {
        return Err("mint does not exist".into());
    }
    let auth_slot = prefixed_slot(MINT_AUTHORITY_SLOT_PREFIX, mint);
    let old_authority = state.get_storage(&program, &auth_slot);
    if *caller.as_bytes() != old_authority {
        return Err("caller is not the mint authority".into());
    }
    if old_authority == RENOUNCED_AUTHORITY {
        return Err("mint authority already renounced".into());
    }
    state.set_storage(&program, auth_slot, *new_authority);
    Ok(vec![StateChange::StorageChange {
        account: program,
        slot: auth_slot,
        old_value: old_authority,
        new_value: *new_authority,
    }])
}

fn frozen_slot(account: &AccountId) -> [u8; 32] {
    LAST_FROZEN_SLOT.with(|cached| {
        if let Some((cached_account, slot)) = cached.get() {
            if cached_account == *account {
                return slot;
            }
        }
        let slot = prefixed_slot(ACCOUNT_FROZEN_PREFIX, account.as_bytes());
        cached.set(Some((*account, slot)));
        slot
    })
}

/// Whether the founder has frozen `account`.
pub fn is_account_frozen(state: &StateTree, account: &AccountId) -> bool {
    let program = token_program_account_id();
    state.get_storage(&program, &frozen_slot(account)) != [0u8; 32]
}

/// Freeze or unfreeze an account. Authority is checked by the caller (founder-only bridge admin op).
pub fn set_account_frozen(state: &mut StateTree, account: &AccountId, frozen: bool) -> Vec<StateChange> {
    ensure_token_program_account(state);
    let program = token_program_account_id();
    let slot = frozen_slot(account);
    let old = state.get_storage(&program, &slot);
    let mut new = [0u8; 32];
    if frozen {
        new[0] = 1;
    }
    if old == new {
        return vec![];
    }
    state.set_storage(&program, slot, new);
    vec![StateChange::StorageChange { account: program, slot, old_value: old, new_value: new }]
}

pub fn transfer_between_owners(
    state: &mut StateTree,
    mint: &[u8; 32],
    from: &AccountId,
    to: &AccountId,
    amount: u64,
) -> Result<Vec<StateChange>, String> {
    if amount == 0 {
        return Ok(vec![]);
    }
    ensure_token_program_account(state);
    let program = token_program_account_id();

    if is_account_frozen(state, from) {
        return Err("account is frozen".into());
    }

    // Verify the mint exists before allowing transfers.
    let mint_slot_val = state.get_storage(&program, &prefixed_slot(MINT_SLOT_PREFIX, mint));
    if mint_slot_val == [0u8; 32] {
        return Err("mint does not exist".into());
    }

    ace_engine::receive_policy::check_credit(state, from, to).map_err(|e| e.to_string())?;

    // Self-transfer: just verify sufficient balance, no state change needed.
    if from == to {
        let from_slot = prefixed_balance_slot(mint, from);
        let old_from = state.get_storage(&program, &from_slot);
        let from_balance = u64::from_le_bytes(old_from[0..8].try_into().unwrap());
        if from_balance < amount {
            return Err("insufficient token balance".into());
        }
        return Ok(vec![]);
    }

    let from_slot = prefixed_balance_slot(mint, from);
    let to_slot = prefixed_balance_slot(mint, to);

    let old_from = state.get_storage(&program, &from_slot);
    let old_to = state.get_storage(&program, &to_slot);
    let from_balance = u64::from_le_bytes(old_from[0..8].try_into().unwrap());
    let to_balance = u64::from_le_bytes(old_to[0..8].try_into().unwrap());
    if from_balance < amount {
        return Err("insufficient token balance".into());
    }
    let new_to_balance = to_balance
        .checked_add(amount)
        .ok_or("recipient balance overflow")?;
    let new_from_balance = from_balance - amount;

    let mut new_from = [0u8; 32];
    new_from[0..8].copy_from_slice(&new_from_balance.to_le_bytes());
    let mut new_to = [0u8; 32];
    new_to[0..8].copy_from_slice(&new_to_balance.to_le_bytes());
    state.set_storage(&program, from_slot, new_from);
    state.set_storage(&program, to_slot, new_to);

    let mut changes = vec![
        StateChange::StorageChange {
            account: program,
            slot: from_slot,
            old_value: old_from,
            new_value: new_from,
        },
        StateChange::StorageChange {
            account: program,
            slot: to_slot,
            old_value: old_to,
            new_value: new_to,
        },
    ];
    changes.extend(sync_owner_mint_index(
        state,
        mint,
        from,
        from_balance,
        new_from_balance,
    )?);
    changes.extend(sync_owner_mint_index(
        state,
        mint,
        to,
        to_balance,
        new_to_balance,
    )?);
    Ok(changes)
}

pub fn balance_of(state: &StateTree, mint: &[u8; 32], owner: &AccountId) -> u64 {
    let program = token_program_account_id();
    let value = state.get_storage(&program, &prefixed_balance_slot(mint, owner));
    u64::from_le_bytes(value[0..8].try_into().unwrap())
}

/// Mint supply/metadata slot, also read by transfer and allowance operations.
pub fn token_mint_slot(mint: &[u8; 32]) -> [u8; 32] {
    prefixed_slot(MINT_SLOT_PREFIX, mint)
}

/// Storage slot for `(mint, owner)` under the token program.
///
/// `SHA-256(b"balance:" || mint || owner)` — wallets match receipt
/// `StorageChange.slot` against this to show oAsset history.
pub fn token_balance_slot(mint: &[u8; 32], owner: &AccountId) -> [u8; 32] {
    prefixed_balance_slot(mint, owner)
}

/// Per-owner mint-index count slot (shared across mints for conflict tracking).
pub fn token_owner_mint_count_slot(owner: &AccountId) -> [u8; 32] {
    owner_mint_count_slot(owner)
}

/// Per-(owner, mint) position slot in the owner-mint index.
pub fn token_owner_mint_pos_slot(owner: &AccountId, mint: &[u8; 32]) -> [u8; 32] {
    owner_mint_pos_slot(owner, mint)
}

/// Allowance slot for `(mint, owner, spender)`.
pub fn token_allowance_slot(mint: &[u8; 32], owner: &AccountId, spender: &AccountId) -> [u8; 32] {
    prefixed_allowance_slot(mint, owner, spender)
}

/// Mints this owner currently holds (non-zero balance), in index order.
///
/// Best-effort: an owner past [`MAX_OWNER_MINTS`] holds mints that are not
/// indexed. Callers that must not miss a specific mint should use
/// [`balance_of`] directly.
pub fn owned_mints(state: &StateTree, owner: &AccountId) -> Vec<[u8; 32]> {
    let program = token_program_account_id();
    let count = storage_u32(&state.get_storage(&program, &owner_mint_count_slot(owner)));
    let mut out = Vec::new();
    for i in 0..count.min(MAX_OWNER_MINTS) {
        let mint = state.get_storage(&program, &owner_mint_at_slot(owner, i));
        if mint != [0u8; 32] && balance_of(state, &mint, owner) > 0 {
            out.push(mint);
        }
    }
    out
}

pub fn set_allowance(
    state: &mut StateTree,
    mint: &[u8; 32],
    owner: &AccountId,
    spender: &AccountId,
    amount: u64,
) -> Result<Vec<StateChange>, String> {
    ensure_token_program_account(state);
    let program = token_program_account_id();
    // Verify mint exists
    let mint_val = state.get_storage(&program, &prefixed_slot(MINT_SLOT_PREFIX, mint));
    if mint_val == [0u8; 32] {
        return Err("mint does not exist".into());
    }
    let slot = prefixed_allowance_slot(mint, owner, spender);
    let old_value = state.get_storage(&program, &slot);
    let mut new_value = [0u8; 32];
    new_value[0..8].copy_from_slice(&amount.to_le_bytes());
    state.set_storage(&program, slot, new_value);
    Ok(vec![StateChange::StorageChange {
        account: program,
        slot,
        old_value,
        new_value,
    }])
}

pub fn allowance_of(
    state: &StateTree,
    mint: &[u8; 32],
    owner: &AccountId,
    spender: &AccountId,
) -> u64 {
    let program = token_program_account_id();
    let value = state.get_storage(&program, &prefixed_allowance_slot(mint, owner, spender));
    u64::from_le_bytes(value[0..8].try_into().unwrap())
}

pub fn transfer_from(
    state: &mut StateTree,
    mint: &[u8; 32],
    spender: &AccountId,
    owner: &AccountId,
    recipient: &AccountId,
    amount: u64,
) -> Result<Vec<StateChange>, String> {
    let allowance = allowance_of(state, mint, owner, spender);
    if allowance < amount {
        return Err("allowance too low".into());
    }
    let mut changes = transfer_between_owners(state, mint, owner, recipient, amount)?;
    let mut allowance_changes = set_allowance(state, mint, owner, spender, allowance - amount)?;
    changes.append(&mut allowance_changes);
    Ok(changes)
}

pub fn register_token_account(
    state: &mut StateTree,
    token_account: &[u8; 32],
    mint: &[u8; 32],
    owner_sol_pubkey: &[u8; 32],
    owner_idcom: &[u8; 32],
) -> Result<Vec<StateChange>, String> {
    if derive_associated_token_address(owner_sol_pubkey, mint) != *token_account {
        return Err("token account is not the expected ATA".into());
    }
    if ace_runtime::crypto::legacy_idcom_solana(owner_sol_pubkey) != *owner_idcom {
        return Err("token account owner identity mismatch".into());
    }
    ensure_token_program_account(state);
    if get_mint_meta(state, mint).is_none() {
        return Err("mint does not exist".into());
    }
    let program = token_program_account_id();
    let mint_slot = prefixed_slot(TOKEN_ACCOUNT_MINT_PREFIX, token_account);
    let owner_idcom_slot = prefixed_slot(TOKEN_ACCOUNT_OWNER_IDCOM_PREFIX, token_account);
    let owner_sol_slot = prefixed_slot(TOKEN_ACCOUNT_OWNER_SOL_PREFIX, token_account);

    let existing_mint = state.get_storage(&program, &mint_slot);
    let existing_owner_sol = state.get_storage(&program, &owner_sol_slot);
    let existing_owner_idcom = state.get_storage(&program, &owner_idcom_slot);
    if existing_mint != [0u8; 32]
        || existing_owner_sol != [0u8; 32]
        || existing_owner_idcom != [0u8; 32]
    {
        return Err("token account already exists".into());
    }

    state.set_storage(&program, mint_slot, *mint);
    state.set_storage(&program, owner_idcom_slot, *owner_idcom);
    state.set_storage(&program, owner_sol_slot, *owner_sol_pubkey);

    Ok(vec![
        StateChange::StorageChange {
            account: program,
            slot: mint_slot,
            old_value: [0u8; 32],
            new_value: *mint,
        },
        StateChange::StorageChange {
            account: program,
            slot: owner_idcom_slot,
            old_value: [0u8; 32],
            new_value: *owner_idcom,
        },
        StateChange::StorageChange {
            account: program,
            slot: owner_sol_slot,
            old_value: [0u8; 32],
            new_value: *owner_sol_pubkey,
        },
    ])
}

pub fn ensure_registered_token_account(
    state: &mut StateTree,
    token_account: &[u8; 32],
    mint: &[u8; 32],
    owner_sol_pubkey: &[u8; 32],
    owner_idcom: &[u8; 32],
) -> Result<Vec<StateChange>, String> {
    if let Some(existing) = get_token_account_meta(state, token_account) {
        if existing.mint == *mint
            && existing.owner_sol_pubkey == *owner_sol_pubkey
            && existing.owner_idcom == *owner_idcom
        {
            return Ok(vec![]);
        }
        return Err("token account already exists with different metadata".into());
    }
    register_token_account(state, token_account, mint, owner_sol_pubkey, owner_idcom)
}

pub fn get_token_account_meta(
    state: &StateTree,
    token_account: &[u8; 32],
) -> Option<TokenAccountMeta> {
    let program = token_program_account_id();
    let mint = state.get_storage(
        &program,
        &prefixed_slot(TOKEN_ACCOUNT_MINT_PREFIX, token_account),
    );
    let owner_sol_pubkey = state.get_storage(
        &program,
        &prefixed_slot(TOKEN_ACCOUNT_OWNER_SOL_PREFIX, token_account),
    );
    let owner_idcom = state.get_storage(
        &program,
        &prefixed_slot(TOKEN_ACCOUNT_OWNER_IDCOM_PREFIX, token_account),
    );
    if mint == [0u8; 32] || owner_sol_pubkey == [0u8; 32] || owner_idcom == [0u8; 32] {
        return None;
    }
    Some(TokenAccountMeta {
        mint,
        owner_sol_pubkey,
        owner_idcom,
    })
}

pub fn token_account_balance(state: &StateTree, token_account: &[u8; 32]) -> Option<u64> {
    let meta = get_token_account_meta(state, token_account)?;
    Some(balance_of(
        state,
        &meta.mint,
        &AccountId::from_bytes(meta.owner_idcom),
    ))
}

pub fn encode_spl_token_account_data(meta: TokenAccountMeta, amount: u64) -> Vec<u8> {
    let mut data = vec![0u8; 165];
    data[0..32].copy_from_slice(&meta.mint);
    data[32..64].copy_from_slice(&meta.owner_sol_pubkey);
    data[64..72].copy_from_slice(&amount.to_le_bytes());
    data[108] = 1; // initialized
    data
}

pub fn encode_spl_mint_data(meta: MintMeta) -> Vec<u8> {
    let mut data = vec![0u8; 82];
    // mint authority option: 1 byte flag + 32 byte pubkey
    if meta.authority != [0u8; 32] {
        data[0] = 1; // COption::Some
        data[1..33].copy_from_slice(&meta.authority);
    }
    data[36..44].copy_from_slice(&meta.supply.to_le_bytes());
    data[44] = meta.decimals;
    data[45] = 1; // initialized
                  // freeze authority option = none
    data
}

pub fn ensure_token_program_account(state: &mut StateTree) -> Option<StateChange> {
    let account = token_program_account_id();
    if state.contains(&account) {
        return None;
    }
    state.insert(Account::new(account));
    Some(StateChange::AccountCreated { account })
}

pub fn register_runtime_erc20_mapping_for_existing_mint(
    state: &mut StateTree,
    mint: &[u8; 32],
) -> Option<StateChange> {
    let program = token_program_account_id();
    let address = runtime_erc20_address_for_mint(mint);
    let slot = prefixed_slot(EVM_CONTRACT_MAP_PREFIX, &address);
    let old_value = state.get_storage(&program, &slot);
    if old_value == *mint {
        return None;
    }
    state.set_storage(&program, slot, *mint);
    Some(StateChange::StorageChange {
        account: program,
        slot,
        old_value,
        new_value: *mint,
    })
}

fn prefixed_balance_slot(mint: &[u8; 32], owner: &AccountId) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(BALANCE_SLOT_PREFIX);
    hasher.update(mint);
    hasher.update(owner.as_bytes());
    let mut slot = [0u8; 32];
    slot.copy_from_slice(&hasher.finalize());
    slot
}

fn storage_u32(value: &[u8; 32]) -> u32 {
    u32::from_le_bytes(value[0..4].try_into().unwrap())
}

fn u32_storage(value: u32) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[0..4].copy_from_slice(&value.to_le_bytes());
    out
}

fn owner_mint_count_slot(owner: &AccountId) -> [u8; 32] {
    // State expiry reads the same slot to keep token holders.
    ace_model::state_tree::token_owner_mint_count_slot(owner)
}

fn owner_mint_at_slot(owner: &AccountId, index: u32) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(OWNER_MINT_SLOT_PREFIX);
    hasher.update(owner.as_bytes());
    hasher.update(index.to_le_bytes());
    let mut slot = [0u8; 32];
    slot.copy_from_slice(&hasher.finalize());
    slot
}

fn owner_mint_pos_slot(owner: &AccountId, mint: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(OWNER_MINT_POS_PREFIX);
    hasher.update(owner.as_bytes());
    hasher.update(mint);
    let mut slot = [0u8; 32];
    slot.copy_from_slice(&hasher.finalize());
    slot
}

fn sync_owner_mint_index(
    state: &mut StateTree,
    mint: &[u8; 32],
    owner: &AccountId,
    old_balance: u64,
    new_balance: u64,
) -> Result<Vec<StateChange>, String> {
    if old_balance == 0 && new_balance > 0 {
        insert_owner_mint(state, mint, owner)
    } else if old_balance > 0 && new_balance == 0 {
        Ok(remove_owner_mint(state, mint, owner))
    } else {
        Ok(vec![])
    }
}

fn insert_owner_mint(
    state: &mut StateTree,
    mint: &[u8; 32],
    owner: &AccountId,
) -> Result<Vec<StateChange>, String> {
    let program = token_program_account_id();
    let pos_slot = owner_mint_pos_slot(owner, mint);
    if storage_u32(&state.get_storage(&program, &pos_slot)) != 0 {
        return Ok(vec![]);
    }
    let count_slot = owner_mint_count_slot(owner);
    let count_old = state.get_storage(&program, &count_slot);
    let count = storage_u32(&count_old);
    if count >= MAX_OWNER_MINTS {
        // The index is a wallet-discovery convenience, never an authorization.
        // Failing here would let anyone permanently block a victim from
        // receiving new assets: `CreateMint` / `MintToOwner` are permissionless
        // and need no consent from the recipient, so 257 spam mints would wedge
        // the account. Stop indexing instead; `balance_of` stays authoritative
        // and `ace_getOwnedTokens` falls back to probing canonical assets.
        return Ok(vec![]);
    }
    let at_slot = owner_mint_at_slot(owner, count);
    let at_old = state.get_storage(&program, &at_slot);
    let pos_old = state.get_storage(&program, &pos_slot);
    let pos_new = u32_storage(count + 1);
    let count_new = u32_storage(count + 1);

    state.set_storage(&program, at_slot, *mint);
    state.set_storage(&program, pos_slot, pos_new);
    state.set_storage(&program, count_slot, count_new);

    Ok(vec![
        StateChange::StorageChange {
            account: program,
            slot: at_slot,
            old_value: at_old,
            new_value: *mint,
        },
        StateChange::StorageChange {
            account: program,
            slot: pos_slot,
            old_value: pos_old,
            new_value: pos_new,
        },
        StateChange::StorageChange {
            account: program,
            slot: count_slot,
            old_value: count_old,
            new_value: count_new,
        },
    ])
}

fn remove_owner_mint(
    state: &mut StateTree,
    mint: &[u8; 32],
    owner: &AccountId,
) -> Vec<StateChange> {
    let program = token_program_account_id();
    let pos_slot = owner_mint_pos_slot(owner, mint);
    let pos_old = state.get_storage(&program, &pos_slot);
    let pos = storage_u32(&pos_old);
    if pos == 0 {
        return vec![];
    }
    let idx = pos - 1;
    let count_slot = owner_mint_count_slot(owner);
    let count_old = state.get_storage(&program, &count_slot);
    let count = storage_u32(&count_old);
    if count == 0 || idx >= count {
        state.set_storage(&program, pos_slot, [0u8; 32]);
        return vec![StateChange::StorageChange {
            account: program,
            slot: pos_slot,
            old_value: pos_old,
            new_value: [0u8; 32],
        }];
    }

    let mut changes = Vec::new();
    let last_idx = count - 1;
    if idx != last_idx {
        let last_slot = owner_mint_at_slot(owner, last_idx);
        let last_mint = state.get_storage(&program, &last_slot);
        let idx_slot = owner_mint_at_slot(owner, idx);
        let idx_old = state.get_storage(&program, &idx_slot);
        state.set_storage(&program, idx_slot, last_mint);
        changes.push(StateChange::StorageChange {
            account: program,
            slot: idx_slot,
            old_value: idx_old,
            new_value: last_mint,
        });
        if last_mint != [0u8; 32] {
            let last_pos_slot = owner_mint_pos_slot(owner, &last_mint);
            let last_pos_old = state.get_storage(&program, &last_pos_slot);
            let last_pos_new = u32_storage(idx + 1);
            state.set_storage(&program, last_pos_slot, last_pos_new);
            changes.push(StateChange::StorageChange {
                account: program,
                slot: last_pos_slot,
                old_value: last_pos_old,
                new_value: last_pos_new,
            });
        }
    }

    let last_slot = owner_mint_at_slot(owner, last_idx);
    let last_old = state.get_storage(&program, &last_slot);
    state.set_storage(&program, last_slot, [0u8; 32]);
    changes.push(StateChange::StorageChange {
        account: program,
        slot: last_slot,
        old_value: last_old,
        new_value: [0u8; 32],
    });

    state.set_storage(&program, pos_slot, [0u8; 32]);
    changes.push(StateChange::StorageChange {
        account: program,
        slot: pos_slot,
        old_value: pos_old,
        new_value: [0u8; 32],
    });

    let count_new = u32_storage(count - 1);
    state.set_storage(&program, count_slot, count_new);
    changes.push(StateChange::StorageChange {
        account: program,
        slot: count_slot,
        old_value: count_old,
        new_value: count_new,
    });
    changes
}

fn prefixed_allowance_slot(mint: &[u8; 32], owner: &AccountId, spender: &AccountId) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(ALLOWANCE_SLOT_PREFIX);
    hasher.update(mint);
    hasher.update(owner.as_bytes());
    hasher.update(spender.as_bytes());
    let mut slot = [0u8; 32];
    slot.copy_from_slice(&hasher.finalize());
    slot
}

fn prefixed_slot(prefix: &[u8], suffix: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(prefix);
    hasher.update(suffix);
    let mut slot = [0u8; 32];
    slot.copy_from_slice(&hasher.finalize());
    slot
}

fn verify_authority_slot() -> [u8; 32] {
    prefixed_slot(VERIFY_AUTHORITY_SLOT_PREFIX, &[])
}

fn metadata_chunk_slot(mint: &[u8; 32], index: u32) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(METADATA_CHUNK_SLOT_PREFIX);
    hasher.update(mint);
    hasher.update(index.to_le_bytes());
    let mut slot = [0u8; 32];
    slot.copy_from_slice(&hasher.finalize());
    slot
}

fn write_token_metadata(
    state: &mut StateTree,
    mint: &[u8; 32],
    metadata: &TokenMetadata,
) -> Result<Vec<StateChange>, String> {
    let encoded = encode_token_metadata(metadata)?;
    let chunks = encoded.len().div_ceil(32);
    let program = token_program_account_id();
    let header_slot = prefixed_slot(METADATA_HEADER_SLOT_PREFIX, mint);
    let old_header = state.get_storage(&program, &header_slot);
    let mut header = [0u8; 32];
    header[0..4].copy_from_slice(&(encoded.len() as u32).to_le_bytes());
    header[4..8].copy_from_slice(&(chunks as u32).to_le_bytes());
    header[8] = TOKEN_METADATA_VERSION;
    state.set_storage(&program, header_slot, header);

    let mut changes = vec![StateChange::StorageChange {
        account: program,
        slot: header_slot,
        old_value: old_header,
        new_value: header,
    }];
    for (index, chunk) in encoded.chunks(32).enumerate() {
        let slot = metadata_chunk_slot(mint, index as u32);
        let old_value = state.get_storage(&program, &slot);
        let mut new_value = [0u8; 32];
        new_value[..chunk.len()].copy_from_slice(chunk);
        state.set_storage(&program, slot, new_value);
        changes.push(StateChange::StorageChange {
            account: program,
            slot,
            old_value,
            new_value,
        });
    }
    Ok(changes)
}

fn encode_token_metadata(metadata: &TokenMetadata) -> Result<Vec<u8>, String> {
    let symbol = normalize_symbol(&metadata.symbol)?;
    let name = validate_string("name", &metadata.name, MAX_TOKEN_NAME_LEN)?;
    let uri = validate_string("uri", &metadata.uri, MAX_TOKEN_URI_LEN)?;
    let mut out = Vec::with_capacity(MAX_TOKEN_METADATA_BYTES);
    out.push(TOKEN_METADATA_VERSION);
    out.push(u8::from(metadata.verified));
    out.extend_from_slice(&metadata.update_authority);
    out.extend_from_slice(&(symbol.len() as u16).to_le_bytes());
    out.extend_from_slice(&(name.len() as u16).to_le_bytes());
    out.extend_from_slice(&(uri.len() as u16).to_le_bytes());
    out.extend_from_slice(symbol.as_bytes());
    out.extend_from_slice(name.as_bytes());
    out.extend_from_slice(uri.as_bytes());
    Ok(out)
}

fn decode_token_metadata(bytes: &[u8]) -> Result<TokenMetadata, String> {
    if bytes.len() < 40 {
        return Err("metadata too short".into());
    }
    if bytes[0] != TOKEN_METADATA_VERSION {
        return Err("unsupported token metadata version".into());
    }
    let verified = bytes[1] != 0;
    let mut update_authority = [0u8; 32];
    update_authority.copy_from_slice(&bytes[2..34]);
    let symbol_len = u16::from_le_bytes(bytes[34..36].try_into().unwrap()) as usize;
    let name_len = u16::from_le_bytes(bytes[36..38].try_into().unwrap()) as usize;
    let uri_len = u16::from_le_bytes(bytes[38..40].try_into().unwrap()) as usize;
    if symbol_len > MAX_TOKEN_SYMBOL_LEN
        || name_len > MAX_TOKEN_NAME_LEN
        || uri_len > MAX_TOKEN_URI_LEN
    {
        return Err("metadata field too long".into());
    }
    let expected = 40 + symbol_len + name_len + uri_len;
    if bytes.len() != expected {
        return Err("metadata length mismatch".into());
    }
    let symbol_start = 40;
    let name_start = symbol_start + symbol_len;
    let uri_start = name_start + name_len;
    let symbol = String::from_utf8(bytes[symbol_start..name_start].to_vec())
        .map_err(|_| "symbol is not UTF-8")?;
    let name = String::from_utf8(bytes[name_start..uri_start].to_vec())
        .map_err(|_| "name is not UTF-8")?;
    let uri =
        String::from_utf8(bytes[uri_start..expected].to_vec()).map_err(|_| "uri is not UTF-8")?;
    Ok(TokenMetadata {
        symbol,
        name,
        uri,
        update_authority,
        verified,
    })
}

fn normalize_symbol(symbol: &str) -> Result<String, String> {
    let symbol = validate_string("symbol", symbol, MAX_TOKEN_SYMBOL_LEN)?;
    if symbol.is_empty() {
        return Err("symbol is empty".into());
    }
    Ok(symbol)
}

fn validate_string(field: &str, value: &str, max_len: usize) -> Result<String, String> {
    let value = value.trim().to_string();
    if value.len() > max_len {
        return Err(format!("{field} exceeds {max_len} bytes"));
    }
    if value.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(format!("{field} contains control characters"));
    }
    Ok(value)
}

fn decode_base58_pubkey(value: &str) -> [u8; 32] {
    let bytes = bs58::decode(value).into_vec().expect("valid base58 pubkey");
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    out
}

fn find_program_address(seeds: &[&[u8]], program_id: &[u8; 32]) -> [u8; 32] {
    for bump in (0u8..=255).rev() {
        let bump_seed = [bump];
        let mut all_seeds = seeds.to_vec();
        all_seeds.push(&bump_seed);
        if let Ok(address) = create_program_address(&all_seeds, program_id) {
            return address;
        }
    }
    panic!("unable to derive associated token address");
}

fn create_program_address(seeds: &[&[u8]], program_id: &[u8; 32]) -> Result<[u8; 32], String> {
    let mut hasher = Sha256::new();
    for seed in seeds {
        hasher.update(seed);
    }
    hasher.update(program_id);
    hasher.update(b"ProgramDerivedAddress");
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    if VerifyingKey::from_bytes(&out).is_ok() {
        return Err("derived address is on curve".into());
    }
    Ok(out)
}

#[cfg(test)]
mod authority_tests {
    use super::*;

    #[test]
    fn a_mint_with_zero_decimals_is_refused_and_leaves_no_state() {
        // Its record would be all zeros, which reads as no mint: it could never mint and could be created again.
        let authority = AccountId::from_bytes([0x11; 32]);
        let mint = [0x56; 32];
        let mut state = StateTree::new();
        assert!(create_mint(&mut state, &mint, 0, authority.as_bytes()).is_err());
        assert!(get_mint_meta(&state, &mint).is_none());
        assert_eq!(mint_for_runtime_erc20_address(&state, &runtime_erc20_address_for_mint(&mint)), None);
    }

    #[test]
    fn renounce_authority_freezes_supply() {
        let authority = AccountId::from_bytes([0x11; 32]);
        let owner = [0x22; 32];
        let mint = [0x55; 32];

        let mut state = StateTree::new();
        create_mint(&mut state, &mint, 6, authority.as_bytes()).expect("create");
        mint_to_owner(&mut state, &mint, &owner, 100, &authority).expect("mint");

        // Renounce: only the current authority may do it.
        let stranger = AccountId::from_bytes([0x99; 32]);
        assert!(set_mint_authority(&mut state, &mint, &RENOUNCED_AUTHORITY, &stranger).is_err());
        set_mint_authority(&mut state, &mint, &RENOUNCED_AUTHORITY, &authority).expect("renounce");

        // After renouncement supply is frozen and re-renouncing is rejected.
        assert!(mint_to_owner(&mut state, &mint, &owner, 1, &authority).is_err());
        assert!(set_mint_authority(&mut state, &mint, &RENOUNCED_AUTHORITY, &authority).is_err());
        assert_eq!(
            get_mint_meta(&state, &mint).unwrap().authority,
            RENOUNCED_AUTHORITY
        );
    }

    #[test]
    fn metadata_round_trips_and_preserves_verified() {
        let authority = AccountId::from_bytes([0x11; 32]);
        let verifier = AccountId::from_bytes([0x77; 32]);
        let mint = [0x55; 32];

        let mut state = StateTree::new();
        create_mint(&mut state, &mint, 6, authority.as_bytes()).expect("create");
        set_token_metadata(
            &mut state,
            &mint,
            "HFIP",
            "HFI Pay",
            "ipfs://token-metadata",
            authority.as_bytes(),
            &authority,
        )
        .expect("metadata");

        let metadata = get_token_metadata(&state, &mint).expect("read metadata");
        assert_eq!(metadata.symbol, "HFIP");
        assert_eq!(metadata.name, "HFI Pay");
        assert_eq!(metadata.uri, "ipfs://token-metadata");
        assert_eq!(metadata.update_authority, *authority.as_bytes());
        assert!(!metadata.verified);

        set_verification_authority(&mut state, verifier.as_bytes());
        set_token_verified(&mut state, &mint, true, &verifier).expect("verify");
        set_token_metadata(
            &mut state,
            &mint,
            "HFIP",
            "HFI Pay Token",
            "ipfs://updated",
            authority.as_bytes(),
            &authority,
        )
        .expect("update metadata");
        let metadata = get_token_metadata(&state, &mint).expect("read updated metadata");
        assert_eq!(metadata.name, "HFI Pay Token");
        assert!(metadata.verified);
    }

    #[test]
    fn issuer_cannot_self_verify_metadata() {
        let authority = AccountId::from_bytes([0x11; 32]);
        let mint = [0x55; 32];

        let mut state = StateTree::new();
        create_mint(&mut state, &mint, 6, authority.as_bytes()).expect("create");
        set_token_metadata(
            &mut state,
            &mint,
            "FAKE",
            "Fake HFIP",
            "",
            authority.as_bytes(),
            &authority,
        )
        .expect("metadata");

        // A separate governance verifier authority is configured; the issuer is
        // not it, so the issuer's self-verify attempt must fail.
        set_verification_authority(&mut state, &[0x99; 32]);
        assert!(
            set_token_verified(&mut state, &mint, true, &authority).is_err(),
            "issuer should not be able to self-certify"
        );
        assert!(!get_token_metadata(&state, &mint).unwrap().verified);
    }
}

#[cfg(test)]
mod holdings_tests {
    use super::*;

    #[test]
    fn token_balance_slot_is_sha256_of_balance_prefix_mint_owner() {
        let mint = [0x01u8; 32];
        let owner = AccountId::from_bytes([0x02; 32]);
        assert_eq!(
            hex::encode(token_balance_slot(&mint, &owner)),
            "120bae5076c68ab4b0732412f1ce33d5a76aa73b98ab398b8f285e7e03383b96"
        );
    }

    #[test]
    fn owned_mints_lists_only_positive_balances_for_this_owner() {
        let authority = AccountId::from_bytes([0x11; 32]);
        let alice = AccountId::from_bytes([0x22; 32]);
        let bob = AccountId::from_bytes([0x33; 32]);
        let mint_a = [0x51; 32];
        let mint_b = [0x52; 32];
        let mint_c = [0x53; 32];

        let mut state = StateTree::new();
        create_mint(&mut state, &mint_a, 8, authority.as_bytes()).expect("create a");
        create_mint(&mut state, &mint_b, 6, authority.as_bytes()).expect("create b");
        create_mint(&mut state, &mint_c, 9, authority.as_bytes()).expect("create c");

        mint_to_owner(&mut state, &mint_a, alice.as_bytes(), 10, &authority).expect("mint a");
        mint_to_owner(&mut state, &mint_b, alice.as_bytes(), 20, &authority).expect("mint b");
        mint_to_owner(&mut state, &mint_c, bob.as_bytes(), 30, &authority).expect("mint c to bob");

        mint_to_owner(&mut state, &mint_b, alice.as_bytes(), 5, &authority).expect("top up b");
        let mut alice_mints = owned_mints(&state, &alice);
        alice_mints.sort();
        assert_eq!(
            alice_mints,
            vec![mint_a, mint_b],
            "top-up must not duplicate"
        );

        transfer_between_owners(&mut state, &mint_a, &alice, &bob, 10).expect("alice dumps a");
        let mut alice_mints = owned_mints(&state, &alice);
        alice_mints.sort();
        assert_eq!(alice_mints, vec![mint_b]);
        let mut bob_mints = owned_mints(&state, &bob);
        bob_mints.sort();
        assert_eq!(bob_mints, vec![mint_a, mint_c]);
    }

    /// Spam mints must never cost a user the ability to receive a real asset.
    /// `CreateMint` / `MintToOwner` are permissionless and need no consent from
    /// the recipient, so a full index has to degrade discovery, not transfers.
    #[test]
    fn full_owner_mint_index_still_credits_new_mints() {
        let authority = AccountId::from_bytes([0x11; 32]);
        let alice = AccountId::from_bytes([0x22; 32]);
        let bob = AccountId::from_bytes([0x33; 32]);
        let mut state = StateTree::new();
        for i in 0..MAX_OWNER_MINTS {
            let mut mint = [0u8; 32];
            mint[0..4].copy_from_slice(&i.to_le_bytes());
            mint[31] = 0xA5;
            create_mint(&mut state, &mint, 6, authority.as_bytes()).expect("create");
            mint_to_owner(&mut state, &mint, alice.as_bytes(), 1, &authority).expect("mint");
        }
        assert_eq!(owned_mints(&state, &alice).len(), MAX_OWNER_MINTS as usize);

        let mut extra = [0u8; 32];
        extra[31] = 0xA6;
        create_mint(&mut state, &extra, 6, authority.as_bytes()).expect("create extra");
        mint_to_owner(&mut state, &extra, alice.as_bytes(), 7, &authority)
            .expect("a full index must not block a mint");
        assert_eq!(balance_of(&state, &extra, &alice), 7);
        // Over the cap the holding is real but unindexed.
        assert_eq!(owned_mints(&state, &alice).len(), MAX_OWNER_MINTS as usize);

        let mut incoming = [0u8; 32];
        incoming[31] = 0xA7;
        create_mint(&mut state, &incoming, 6, authority.as_bytes()).expect("create incoming");
        mint_to_owner(&mut state, &incoming, bob.as_bytes(), 5, &authority).expect("mint to bob");
        transfer_between_owners(&mut state, &incoming, &bob, &alice, 5)
            .expect("a full index must not block an inbound transfer");
        assert_eq!(balance_of(&state, &incoming, &alice), 5);
    }
}

#[cfg(test)]
mod security_tests {
    use super::*;

    #[test]
    fn security_token_account_cannot_be_registered_to_another_owner() {
        let mut state = StateTree::new();
        let owner = [7; 32];
        let attacker = [8; 32];
        let mint = [9; 32];
        let owner_id = ace_runtime::crypto::legacy_idcom_solana(&owner);
        let attacker_id = ace_runtime::crypto::legacy_idcom_solana(&attacker);
        let ata = derive_associated_token_address(&owner, &mint);
        create_mint(&mut state, &mint, 6, &owner_id).unwrap();
        assert!(register_token_account(&mut state, &ata, &mint, &attacker, &attacker_id).is_err());
        assert!(
            ensure_registered_token_account(&mut state, &ata, &mint, &attacker, &attacker_id)
                .is_err()
        );
        assert!(register_token_account(&mut state, &ata, &mint, &owner, &attacker_id).is_err());
        assert!(get_token_account_meta(&state, &ata).is_none());
        register_token_account(&mut state, &ata, &mint, &owner, &owner_id).unwrap();
        ensure_registered_token_account(&mut state, &ata, &mint, &owner, &owner_id).unwrap();
        assert_eq!(
            get_token_account_meta(&state, &ata).unwrap().owner_idcom,
            owner_id
        );
    }
}

#[cfg(test)]
mod receive_policy_tests {
    use super::*;
    use ace_engine::receive_policy::{set_allowed, set_mode, StakeParams, MODE_ALLOWLIST_ONLY};

    #[test]
    fn token_credit_respects_receive_policy() {
        let mut state = StateTree::new();
        let (auth, friend, owner, stranger) = (
            AccountId::from_bytes([1u8; 32]),
            AccountId::from_bytes([2u8; 32]),
            AccountId::from_bytes([3u8; 32]),
            AccountId::from_bytes([4u8; 32]),
        );
        let mint = [9u8; 32];
        create_mint(&mut state, &mint, 6, auth.as_bytes()).expect("create mint");
        mint_to_owner(&mut state, &mint, stranger.as_bytes(), 10, &auth).unwrap();
        mint_to_owner(&mut state, &mint, friend.as_bytes(), 10, &auth).unwrap();

        state.insert(ace_model::account::Account::with_balance(owner, 10_000));
        let params = StakeParams { stake: 1_000, unbond_slots: 10 };
        set_mode(&mut state, &owner, MODE_ALLOWLIST_ONLY, 0, &params).unwrap();
        // Airdrop (mint) and transfer from a stranger are both refused.
        assert!(mint_to_owner(&mut state, &mint, owner.as_bytes(), 5, &auth).is_err());
        assert!(transfer_between_owners(&mut state, &mint, &stranger, &owner, 1).is_err());
        assert_eq!(balance_of(&state, &mint, &owner), 0);

        set_allowed(&mut state, &owner, &friend, true).unwrap();
        transfer_between_owners(&mut state, &mint, &friend, &owner, 1).unwrap();
        assert_eq!(balance_of(&state, &mint, &owner), 1);
    }
}
