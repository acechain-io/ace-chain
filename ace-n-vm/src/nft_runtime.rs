//! Native NFT ledger (Unique721 Phase 1) — sibling of [`crate::token_runtime`].
//!
//! Storage lives under the built-in [`crate::svm::programs::NFT_PROGRAM_ID`]
//! account. Phase 1 ships:
//! - `CreateCollection` / `MintUnique` / `MintUniqueEncrypted` / `Transfer` / `Burn`
//! - On-chain PQ envelopes ≤ 512 KiB (`AcegfHybridKemV3` only)
//! - Owner reverse index for `ace_getNftsByOwner`
//!
//! Deferred: UriPointer large-blob mint, co-owned, approvals, 1155 editions.

use ace_engine::receipt::StateChange;
use ace_model::account::{Account, AccountId};
use ace_model::state_tree::StateTree;
use sha2::{Digest, Sha256};

use crate::svm::programs::NFT_PROGRAM_ID;

const COL_AUTH_PREFIX: &[u8] = b"nft-col-auth:";
const COL_UPDATE_PREFIX: &[u8] = b"nft-col-upd:";
const COL_FLAGS_PREFIX: &[u8] = b"nft-col-flags:";
const COL_STATS_PREFIX: &[u8] = b"nft-col-stats:";
const COL_META_HDR_PREFIX: &[u8] = b"nft-col-meta:";
const COL_META_CHUNK_PREFIX: &[u8] = b"nft-col-mchunk:";

const ITEM_OWNER_PREFIX: &[u8] = b"nft-item-own:";
const ITEM_META_PREFIX: &[u8] = b"nft-item-meta:";
const ITEM_URI_HDR_PREFIX: &[u8] = b"nft-item-uri:";
const ITEM_URI_CHUNK_PREFIX: &[u8] = b"nft-item-uchunk:";
const ITEM_KIND_PREFIX: &[u8] = b"nft-item-kind:";

const PAY_HDR_PREFIX: &[u8] = b"nft-pay-hdr:";
const PAY_CHUNK_PREFIX: &[u8] = b"nft-pay-chunk:";

const OWN_CNT_PREFIX: &[u8] = b"nft-own-cnt:";
const OWN_LIST_COL_PREFIX: &[u8] = b"nft-own-lcol:";
const OWN_LIST_TID_PREFIX: &[u8] = b"nft-own-ltid:";
const OWN_IDX_PREFIX: &[u8] = b"nft-own-idx:";

pub const NFT_VERSION: u8 = 1;
pub const STANDARD_UNIQUE721: u8 = 0;
pub const ENCRYPTION_NONE: u8 = 0;
pub const ENCRYPTION_ACEGF_HYBRID_KEM_V3: u8 = 1;
/// On-chain VA-DAR SA2 bytes (already passphrase-sealed). Not hybrid KEM.
pub const ENCRYPTION_VADAR_SA2: u8 = 2;
pub const PAYLOAD_NONE: u8 = 0;
pub const PAYLOAD_URI_POINTER: u8 = 1;
pub const PAYLOAD_ONCHAIN_CIPHERTEXT: u8 = 2;
pub const COMMITMENT_BINDS_PLAINTEXT: u8 = 0;
pub const COMMITMENT_BINDS_ENVELOPE: u8 = 1;

pub const COL_FLAG_TRANSFERABLE: u16 = 1 << 0;
pub const COL_FLAG_BURNABLE: u16 = 1 << 1;
pub const COL_FLAG_ENCRYPTED_ALLOWED: u16 = 1 << 2;
pub const COL_FLAG_PAUSED: u16 = 1 << 3;

pub const ITEM_FLAG_SOULBOUND: u8 = 1 << 0;
pub const ITEM_FLAG_BURNED: u8 = 1 << 1;
pub const ITEM_FLAG_HAS_PAYLOAD: u8 = 1 << 2;

pub const MAX_NAME_LEN: usize = 96;
pub const MAX_SYMBOL_LEN: usize = 32;
pub const MAX_BASE_URI_LEN: usize = 256;
pub const MAX_ITEM_URI_LEN: usize = 512;
/// 31, not 32: `write_item_kind` packs the length into byte 0 of the slot and
/// the bytes into the remaining 31. The exported constant is what the SDKs and
/// the RPC builders validate against, so a 32-byte kind used to pass every
/// pre-check, have its storage fee charged, and then fail during execution —
/// the sender paid up to 0.52 ACE for an encrypted mint that wrote nothing.
pub const MAX_KIND_LEN: usize = 31;
/// Testnet on-chain envelope. Compact hybrid JSON (base64 ciphertext) fits
/// ~256 KiB plaintext; serde number-array encoding does not.
pub const MAX_ONCHAIN_ENVELOPE_BYTES: usize = 512 * 1024;
/// Items indexed per owner. Advisory: past this point new items stop being
/// indexed but the mint or transfer still succeeds (see `owner_index_add`).
pub const MAX_OWNER_NFTS: u64 = 4096;

/// Extra ACE (9 decimals) charged per stored envelope byte, on top of the
/// flat native tx fee. 1_000 ≈ 0.000001 ACE/byte ≈ 1 ACE per MiB of
/// permanent replicated state.
pub const ENVELOPE_STORAGE_FEE_PER_BYTE: u64 = 1_000;
/// Match `ace-vadar` inline artifact cap — SA2 is a sealed mnemonic, not a file.
pub const MAX_VADAR_SA2_ENVELOPE_BYTES: usize = 4096;
/// First (and only) token in a per-DiscoveryID SA2 collection.
pub const VADAR_SA2_TOKEN_ID: u128 = 0;
const VADAR_SA2_COLLECTION_PREFIX: &[u8] = b"ace-vadar-sa2-v1:";

/// Deterministic Unique721 collection for one owner's SA2 blob under a
/// DiscoveryID. The owner is part of the id: deriving it from the DiscoveryID
/// alone let anyone who learned a DiscoveryID create that collection first and
/// hold its authority, locking the real owner out of their recovery slot.
/// Recovery does not recompute this — it reads the collection id published in
/// the VA-DAR discovery record — so binding the owner costs nothing there.
pub fn vadar_sa2_collection_id(owner: &[u8; 32], discovery_id: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(VADAR_SA2_COLLECTION_PREFIX);
    hasher.update(owner);
    hasher.update(discovery_id);
    let mut out = [0u8; 32];
    out.copy_from_slice(&hasher.finalize());
    out
}

pub fn encryption_label(encryption: u8) -> &'static str {
    match encryption {
        ENCRYPTION_ACEGF_HYBRID_KEM_V3 => "acegf-hybrid-kem-v3",
        ENCRYPTION_VADAR_SA2 => "vadar-sa2",
        _ => "none",
    }
}

/// Size-based storage fee for an on-chain encrypted NFT envelope.
pub fn envelope_storage_fee(envelope_len: usize) -> u64 {
    (envelope_len as u64).saturating_mul(ENVELOPE_STORAGE_FEE_PER_BYTE)
}

const ZERO32: [u8; 32] = [0u8; 32];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NftCollection {
    pub collection_id: [u8; 32],
    pub authority: [u8; 32],
    pub update_authority: [u8; 32],
    pub name: String,
    pub symbol: String,
    pub base_uri: String,
    pub standard: u8,
    pub flags: u16,
    pub verified: bool,
    pub next_token_id: u128,
    pub total_minted: u64,
    pub total_burned: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NftItem {
    pub collection_id: [u8; 32],
    pub token_id: u128,
    pub owner_idcom: [u8; 32],
    pub uri: String,
    pub content_commitment: [u8; 32],
    pub payload_mode: u8,
    pub encryption: u8,
    pub flags: u8,
    pub kind: String,
    pub commitment_binds: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NftPayload {
    pub encryption: u8,
    pub commitment_binds: u8,
    pub content_commitment: [u8; 32],
    pub envelope: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NftOwnerEntry {
    pub collection_id: [u8; 32],
    pub token_id: u128,
}

pub fn nft_program_account_id() -> AccountId {
    AccountId::from_bytes(NFT_PROGRAM_ID)
}

pub fn ensure_nft_program_account(state: &mut StateTree) -> Option<StateChange> {
    let account = nft_program_account_id();
    if state.contains(&account) {
        return None;
    }
    state.insert(Account::new(account));
    Some(StateChange::AccountCreated { account })
}

pub fn get_collection(state: &StateTree, collection_id: &[u8; 32]) -> Option<NftCollection> {
    let program = nft_program_account_id();
    let flags_raw = state.get_storage(&program, &slot1(COL_FLAGS_PREFIX, collection_id));
    // Existence marker: version byte non-zero in flags slot.
    if flags_raw[0] == 0 {
        return None;
    }
    let auth = state.get_storage(&program, &slot1(COL_AUTH_PREFIX, collection_id));
    let update = state.get_storage(&program, &slot1(COL_UPDATE_PREFIX, collection_id));
    let stats = state.get_storage(&program, &slot1(COL_STATS_PREFIX, collection_id));
    let meta = read_col_meta(state, collection_id)?;
    Some(NftCollection {
        collection_id: *collection_id,
        authority: auth,
        update_authority: update,
        name: meta.0,
        symbol: meta.1,
        base_uri: meta.2,
        standard: flags_raw[1],
        flags: u16::from_le_bytes(flags_raw[2..4].try_into().unwrap()),
        verified: flags_raw[4] != 0,
        next_token_id: u128::from_le_bytes(stats[0..16].try_into().unwrap()),
        total_minted: u64::from_le_bytes(stats[16..24].try_into().unwrap()),
        total_burned: u64::from_le_bytes(stats[24..32].try_into().unwrap()),
    })
}

pub fn get_item(state: &StateTree, collection_id: &[u8; 32], token_id: u128) -> Option<NftItem> {
    let program = nft_program_account_id();
    let meta = state.get_storage(&program, &item_meta_slot(collection_id, token_id));
    if meta[0] == 0 {
        return None;
    }
    let owner = state.get_storage(&program, &item_owner_slot(collection_id, token_id));
    let uri = read_item_uri(state, collection_id, token_id).unwrap_or_default();
    let kind = read_item_kind(state, collection_id, token_id).unwrap_or_default();
    let content_commitment =
        state.get_storage(&program, &item_commit_slot(collection_id, token_id));
    let owner_idcom = if meta[3] & ITEM_FLAG_BURNED != 0 {
        ZERO32
    } else {
        owner
    };
    Some(NftItem {
        collection_id: *collection_id,
        token_id,
        owner_idcom,
        uri,
        content_commitment,
        payload_mode: meta[1],
        encryption: meta[2],
        flags: meta[3],
        kind,
        commitment_binds: meta[4],
    })
}

pub fn get_payload(
    state: &StateTree,
    collection_id: &[u8; 32],
    token_id: u128,
) -> Option<NftPayload> {
    let program = nft_program_account_id();
    let hdr = state.get_storage(&program, &pay_hdr_slot(collection_id, token_id));
    let total = u32::from_le_bytes(hdr[0..4].try_into().unwrap()) as usize;
    let chunks = u16::from_le_bytes(hdr[4..6].try_into().unwrap()) as usize;
    if total == 0 || chunks == 0 || total > MAX_ONCHAIN_ENVELOPE_BYTES {
        return None;
    }
    let encryption = hdr[6];
    let commitment_binds = hdr[7];
    let mut commitment = [0u8; 32];
    // commitment stored in item commit slot
    commitment
        .copy_from_slice(&state.get_storage(&program, &item_commit_slot(collection_id, token_id)));
    let mut envelope = Vec::with_capacity(total);
    for i in 0..chunks {
        let chunk = state.get_storage(&program, &pay_chunk_slot(collection_id, token_id, i as u16));
        envelope.extend_from_slice(&chunk);
    }
    envelope.truncate(total);
    Some(NftPayload {
        encryption,
        commitment_binds,
        content_commitment: commitment,
        envelope,
    })
}

/// One page of the owner index: entries in `start..start+limit`, the total
/// count, and the next start (`None` at the end). Reads only the page's slots,
/// so one RPC call cannot walk the whole index under the state read lock.
pub fn list_nfts_by_owner_page(
    state: &StateTree,
    owner: &[u8; 32],
    start: u64,
    limit: u64,
) -> (Vec<NftOwnerEntry>, u64, Option<u64>) {
    let program = nft_program_account_id();
    let cnt_raw = state.get_storage(&program, &slot1(OWN_CNT_PREFIX, owner));
    // The count comes from storage and bounds the loop, so clamp it.
    let total = u64::from_le_bytes(cnt_raw[0..8].try_into().unwrap()).min(MAX_OWNER_NFTS);
    if limit == 0 || start >= total {
        return (Vec::new(), total, None);
    }
    let end = start.saturating_add(limit).min(total);
    let mut out = Vec::new();
    for index in start..end {
        let col = state.get_storage(&program, &own_list_col_slot(owner, index));
        if col == ZERO32 {
            continue;
        }
        let tid_raw = state.get_storage(&program, &own_list_tid_slot(owner, index));
        out.push(NftOwnerEntry {
            collection_id: col,
            token_id: u128::from_le_bytes(tid_raw[0..16].try_into().unwrap()),
        });
    }
    (out, total, (end < total).then_some(end))
}

pub fn list_nfts_by_owner(state: &StateTree, owner: &[u8; 32]) -> Vec<NftOwnerEntry> {
    let program = nft_program_account_id();
    let cnt_raw = state.get_storage(&program, &slot1(OWN_CNT_PREFIX, owner));
    let count = u64::from_le_bytes(cnt_raw[0..8].try_into().unwrap()) as usize;
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let col = state.get_storage(&program, &own_list_col_slot(owner, i as u64));
        let tid_raw = state.get_storage(&program, &own_list_tid_slot(owner, i as u64));
        if col == ZERO32 {
            continue;
        }
        let token_id = u128::from_le_bytes(tid_raw[0..16].try_into().unwrap());
        out.push(NftOwnerEntry {
            collection_id: col,
            token_id,
        });
    }
    out
}

pub fn create_collection(
    state: &mut StateTree,
    collection_id: &[u8; 32],
    authority: &[u8; 32],
    standard: u8,
    flags: u16,
    name: &str,
    symbol: &str,
    base_uri: &str,
) -> Result<Vec<StateChange>, String> {
    ensure_nft_program_account(state);
    if standard != STANDARD_UNIQUE721 {
        return Err("phase1 only supports Unique721 (standard=0)".into());
    }
    if get_collection(state, collection_id).is_some() {
        return Err("collection already exists".into());
    }
    let name = validate_string("name", name, MAX_NAME_LEN)?;
    let symbol = validate_string("symbol", symbol, MAX_SYMBOL_LEN)?;
    if symbol.is_empty() {
        return Err("symbol is empty".into());
    }
    let base_uri = validate_string("base_uri", base_uri, MAX_BASE_URI_LEN)?;

    let program = nft_program_account_id();
    let mut changes = Vec::new();

    let auth_slot = slot1(COL_AUTH_PREFIX, collection_id);
    state.set_storage(&program, auth_slot, *authority);
    changes.push(storage_change(program, auth_slot, ZERO32, *authority));

    let upd_slot = slot1(COL_UPDATE_PREFIX, collection_id);
    state.set_storage(&program, upd_slot, *authority);
    changes.push(storage_change(program, upd_slot, ZERO32, *authority));

    let mut flags_raw = ZERO32;
    flags_raw[0] = NFT_VERSION;
    flags_raw[1] = standard;
    flags_raw[2..4].copy_from_slice(&flags.to_le_bytes());
    let flags_slot = slot1(COL_FLAGS_PREFIX, collection_id);
    state.set_storage(&program, flags_slot, flags_raw);
    changes.push(storage_change(program, flags_slot, ZERO32, flags_raw));

    let stats_slot = slot1(COL_STATS_PREFIX, collection_id);
    state.set_storage(&program, stats_slot, ZERO32);
    changes.push(storage_change(program, stats_slot, ZERO32, ZERO32));

    changes.extend(write_col_meta(
        state,
        collection_id,
        &name,
        &symbol,
        &base_uri,
    )?);
    Ok(changes)
}

pub fn mint_unique(
    state: &mut StateTree,
    collection_id: &[u8; 32],
    to_idcom: &[u8; 32],
    caller: &AccountId,
    item_flags: u8,
    uri: &str,
    content_commitment: &[u8; 32],
    kind: &str,
) -> Result<(u128, Vec<StateChange>), String> {
    let col = get_collection(state, collection_id).ok_or("collection does not exist")?;
    if col.authority != *caller.as_bytes() {
        return Err("caller is not collection authority".into());
    }
    ace_engine::receive_policy::check_credit(state, caller, &AccountId::from_bytes(*to_idcom))
        .map_err(|e| e.to_string())?;
    if col.flags & COL_FLAG_PAUSED != 0 {
        return Err("collection is paused".into());
    }
    let mut flags = item_flags & ITEM_FLAG_SOULBOUND;
    if col.flags & COL_FLAG_TRANSFERABLE == 0 {
        flags |= ITEM_FLAG_SOULBOUND;
    }
    let uri = validate_string("uri", uri, MAX_ITEM_URI_LEN)?;
    let kind = canonicalize_kind(kind)?;
    let payload_mode = if uri.is_empty() {
        PAYLOAD_NONE
    } else {
        PAYLOAD_URI_POINTER
    };
    mint_item(
        state,
        &col,
        to_idcom,
        flags,
        &uri,
        content_commitment,
        payload_mode,
        ENCRYPTION_NONE,
        COMMITMENT_BINDS_PLAINTEXT,
        &kind,
        None,
    )
}

pub fn mint_unique_encrypted(
    state: &mut StateTree,
    collection_id: &[u8; 32],
    to_idcom: &[u8; 32],
    caller: &AccountId,
    item_flags: u8,
    uri: &str,
    content_commitment: &[u8; 32],
    commitment_binds: u8,
    kind: &str,
    envelope: &[u8],
) -> Result<(u128, Vec<StateChange>), String> {
    let col = get_collection(state, collection_id).ok_or("collection does not exist")?;
    if col.authority != *caller.as_bytes() {
        return Err("caller is not collection authority".into());
    }
    ace_engine::receive_policy::check_credit(state, caller, &AccountId::from_bytes(*to_idcom))
        .map_err(|e| e.to_string())?;
    if col.flags & COL_FLAG_PAUSED != 0 {
        return Err("collection is paused".into());
    }
    if col.flags & COL_FLAG_ENCRYPTED_ALLOWED == 0 {
        return Err("collection does not allow encrypted payloads".into());
    }
    if envelope.is_empty() {
        return Err("encrypted mint requires non-empty envelope".into());
    }
    if envelope.len() > MAX_ONCHAIN_ENVELOPE_BYTES {
        return Err(format!(
            "on-chain envelope exceeds {MAX_ONCHAIN_ENVELOPE_BYTES} bytes (phase1)"
        ));
    }
    if commitment_binds != COMMITMENT_BINDS_PLAINTEXT
        && commitment_binds != COMMITMENT_BINDS_ENVELOPE
    {
        return Err("invalid commitment_binds".into());
    }
    // `COMMITMENT_BINDS_ENVELOPE` is a claim that the commitment is the hash of
    // the stored bytes, and the chain publishes it alongside the commitment.
    // Nothing checked it, so the flag told a verifier nothing. Hashing the
    // envelope costs far less than the writes this mint already pays for.
    // `COMMITMENT_BINDS_PLAINTEXT` stays unverifiable on chain by construction.
    if commitment_binds == COMMITMENT_BINDS_ENVELOPE
        && content_commitment.as_slice() != Sha256::digest(envelope).as_slice()
    {
        return Err("content_commitment must be SHA-256(envelope) when it binds the envelope".into());
    }
    let mut flags = (item_flags & ITEM_FLAG_SOULBOUND) | ITEM_FLAG_HAS_PAYLOAD;
    if col.flags & COL_FLAG_TRANSFERABLE == 0 {
        flags |= ITEM_FLAG_SOULBOUND;
    }
    let uri = validate_string("uri", uri, MAX_ITEM_URI_LEN)?;
    let kind = canonicalize_kind(kind)?;
    mint_item(
        state,
        &col,
        to_idcom,
        flags,
        &uri,
        content_commitment,
        PAYLOAD_ONCHAIN_CIPHERTEXT,
        ENCRYPTION_ACEGF_HYBRID_KEM_V3,
        commitment_binds,
        &kind,
        Some(envelope),
    )
}

/// Mint a soulbound on-chain blob holding a passphrase-sealed VA-DAR SA2.
/// Envelope is the SA2 bytes (version || aead || nonce || ciphertext), not a KEM wrap.
pub fn mint_unique_vadar_sa2(
    state: &mut StateTree,
    collection_id: &[u8; 32],
    to_idcom: &[u8; 32],
    caller: &AccountId,
    item_flags: u8,
    uri: &str,
    content_commitment: &[u8; 32],
    kind: &str,
    envelope: &[u8],
) -> Result<(u128, Vec<StateChange>), String> {
    // Sealed mnemonics in consensus history are grindable forever. Production
    // and shared soft-timings binaries refuse new on-chain SA2 mints; keep the
    // recovery blob in local storage / off-chain backup instead. Local
    // `devnet` builds may opt in with ACE_ALLOW_ONCHAIN_SA2=1.
    #[cfg(not(any(test, feature = "devnet")))]
    {
        let _ = (
            state,
            collection_id,
            to_idcom,
            caller,
            item_flags,
            uri,
            content_commitment,
            kind,
            envelope,
        );
        return Err(
            "on-chain VA-DAR SA2 mint is disabled outside `devnet` builds \
             (sealed mnemonics must not enter consensus history)"
                .into(),
        );
    }
    #[cfg(all(not(test), feature = "devnet"))]
    if std::env::var("ACE_ALLOW_ONCHAIN_SA2").as_deref() != Ok("1") {
        return Err(
            "on-chain VA-DAR SA2 mint requires ACE_ALLOW_ONCHAIN_SA2=1 on devnet builds".into(),
        );
    }
    let col = get_collection(state, collection_id).ok_or("collection does not exist")?;
    if col.authority != *caller.as_bytes() {
        return Err("caller is not collection authority".into());
    }
    if col.flags & COL_FLAG_PAUSED != 0 {
        return Err("collection is paused".into());
    }
    if col.flags & COL_FLAG_ENCRYPTED_ALLOWED == 0 {
        return Err("collection does not allow encrypted payloads".into());
    }
    // One blob, at `VADAR_SA2_TOKEN_ID`. Token ids never repeat, so a second
    // mint would land somewhere the readers never look: recovery resolves a
    // collection from the discovery record and then reads token 0 only. Before
    // burning cleared the payload this was unreachable; now it has to be
    // refused, loudly, rather than storing a blob nobody can find.
    if col.next_token_id != VADAR_SA2_TOKEN_ID {
        return Err(
            "this VA-DAR SA2 collection has already held its blob; recovery only reads token 0"
                .into(),
        );
    }
    if envelope.len() < 14 {
        return Err("SA2 envelope is too short".into());
    }
    if envelope[0] != 0x01 || envelope[1] != 0x01 {
        return Err("SA2 envelope is not version 1 AES-GCM-SIV".into());
    }
    if envelope.len() > MAX_VADAR_SA2_ENVELOPE_BYTES {
        return Err(format!(
            "SA2 envelope exceeds {MAX_VADAR_SA2_ENVELOPE_BYTES} bytes"
        ));
    }
    let digest = Sha256::digest(envelope);
    if content_commitment.as_slice() != digest.as_slice() {
        return Err("content_commitment must be SHA-256(SA2 envelope)".into());
    }
    let mut flags = (item_flags & ITEM_FLAG_SOULBOUND) | ITEM_FLAG_HAS_PAYLOAD;
    if col.flags & COL_FLAG_TRANSFERABLE == 0 {
        flags |= ITEM_FLAG_SOULBOUND;
    }
    let uri = validate_string("uri", uri, MAX_ITEM_URI_LEN)?;
    let kind = canonicalize_kind(kind)?;
    mint_item(
        state,
        &col,
        to_idcom,
        flags,
        &uri,
        content_commitment,
        PAYLOAD_ONCHAIN_CIPHERTEXT,
        ENCRYPTION_VADAR_SA2,
        COMMITMENT_BINDS_ENVELOPE,
        &kind,
        Some(envelope),
    )
}

pub fn transfer_unique(
    state: &mut StateTree,
    collection_id: &[u8; 32],
    token_id: u128,
    to_idcom: &[u8; 32],
    caller: &AccountId,
) -> Result<Vec<StateChange>, String> {
    let col = get_collection(state, collection_id).ok_or("collection does not exist")?;
    if col.flags & COL_FLAG_PAUSED != 0 {
        return Err("collection is paused".into());
    }
    let item = get_item(state, collection_id, token_id).ok_or("item does not exist")?;
    if item.flags & ITEM_FLAG_BURNED != 0 {
        return Err("item is burned".into());
    }
    if item.flags & ITEM_FLAG_SOULBOUND != 0 {
        return Err("item is soulbound".into());
    }
    if col.flags & COL_FLAG_TRANSFERABLE == 0 {
        return Err("collection is non-transferable".into());
    }
    if item.owner_idcom != *caller.as_bytes() {
        return Err("caller is not item owner".into());
    }
    if item.owner_idcom == *to_idcom {
        return Ok(vec![]);
    }
    ace_engine::receive_policy::check_credit(state, caller, &AccountId::from_bytes(*to_idcom))
        .map_err(|e| e.to_string())?;

    let program = nft_program_account_id();
    let mut changes = Vec::new();
    let owner_slot = item_owner_slot(collection_id, token_id);
    let old_owner = item.owner_idcom;
    state.set_storage(&program, owner_slot, *to_idcom);
    changes.push(storage_change(program, owner_slot, old_owner, *to_idcom));
    changes.extend(owner_index_remove(
        state,
        &old_owner,
        collection_id,
        token_id,
    )?);
    changes.extend(owner_index_add(state, to_idcom, collection_id, token_id)?);
    Ok(changes)
}

/// Envelope bytes stored for an item, zero when it holds no payload.
pub fn stored_envelope_len(state: &StateTree, collection_id: &[u8; 32], token_id: u128) -> u64 {
    let hdr = state.get_storage(
        &nft_program_account_id(),
        &pay_hdr_slot(collection_id, token_id),
    );
    u64::from(u32::from_le_bytes(hdr[0..4].try_into().unwrap()))
}

/// Delete an item's envelope. Burning used to leave the header and every chunk
/// in state, so `ace_getNftPayload` kept serving the ciphertext of a burned
/// item and the bytes stayed replicated on every validator for good.
fn clear_payload(
    state: &mut StateTree,
    collection_id: &[u8; 32],
    token_id: u128,
) -> Vec<StateChange> {
    let program = nft_program_account_id();
    let hdr_slot = pay_hdr_slot(collection_id, token_id);
    let hdr = state.get_storage(&program, &hdr_slot);
    let chunks = u16::from_le_bytes(hdr[4..6].try_into().unwrap());
    let mut changes = Vec::new();
    for index in 0..chunks {
        let slot = pay_chunk_slot(collection_id, token_id, index);
        let old = state.get_storage(&program, &slot);
        if old != ZERO32 {
            state.set_storage(&program, slot, ZERO32);
            changes.push(storage_change(program, slot, old, ZERO32));
        }
    }
    if hdr != ZERO32 {
        state.set_storage(&program, hdr_slot, ZERO32);
        changes.push(storage_change(program, hdr_slot, hdr, ZERO32));
    }
    changes
}

/// `declared_bytes` is the envelope length the caller says it is deleting. The
/// fee is charged on that figure before execution, so execution refuses to
/// proceed unless it matches what the item actually stores.
pub fn burn_unique(
    state: &mut StateTree,
    collection_id: &[u8; 32],
    token_id: u128,
    caller: &AccountId,
    declared_bytes: u64,
) -> Result<Vec<StateChange>, String> {
    let col = get_collection(state, collection_id).ok_or("collection does not exist")?;
    if col.flags & COL_FLAG_BURNABLE == 0 {
        return Err("collection is not burnable".into());
    }
    let item = get_item(state, collection_id, token_id).ok_or("item does not exist")?;
    if item.flags & ITEM_FLAG_BURNED != 0 {
        return Err("item already burned".into());
    }
    if item.owner_idcom != *caller.as_bytes() {
        return Err("caller is not item owner".into());
    }
    let stored = stored_envelope_len(state, collection_id, token_id);
    if declared_bytes != stored {
        return Err(format!(
            "burn cleared_bytes {declared_bytes} does not match the stored envelope length {stored}"
        ));
    }

    let program = nft_program_account_id();
    let mut changes = clear_payload(state, collection_id, token_id);

    let owner_slot = item_owner_slot(collection_id, token_id);
    state.set_storage(&program, owner_slot, ZERO32);
    changes.push(storage_change(
        program,
        owner_slot,
        item.owner_idcom,
        ZERO32,
    ));

    let meta_slot = item_meta_slot(collection_id, token_id);
    let old_meta = state.get_storage(&program, &meta_slot);
    let mut new_meta = old_meta;
    new_meta[3] |= ITEM_FLAG_BURNED;
    // The envelope is gone, so the item must stop advertising one.
    new_meta[3] &= !ITEM_FLAG_HAS_PAYLOAD;
    state.set_storage(&program, meta_slot, new_meta);
    changes.push(storage_change(program, meta_slot, old_meta, new_meta));

    changes.extend(owner_index_remove(
        state,
        &item.owner_idcom,
        collection_id,
        token_id,
    )?);

    // bump burned counter
    let stats_slot = slot1(COL_STATS_PREFIX, collection_id);
    let old_stats = state.get_storage(&program, &stats_slot);
    let mut new_stats = old_stats;
    let burned = u64::from_le_bytes(new_stats[24..32].try_into().unwrap()).saturating_add(1);
    new_stats[24..32].copy_from_slice(&burned.to_le_bytes());
    state.set_storage(&program, stats_slot, new_stats);
    changes.push(storage_change(program, stats_slot, old_stats, new_stats));

    Ok(changes)
}

fn mint_item(
    state: &mut StateTree,
    col: &NftCollection,
    to_idcom: &[u8; 32],
    item_flags: u8,
    uri: &str,
    content_commitment: &[u8; 32],
    payload_mode: u8,
    encryption: u8,
    commitment_binds: u8,
    kind: &str,
    envelope: Option<&[u8]>,
) -> Result<(u128, Vec<StateChange>), String> {
    ensure_nft_program_account(state);
    let program = nft_program_account_id();
    let mut changes = Vec::new();
    let token_id = col.next_token_id;

    // stats: next++, minted++
    let stats_slot = slot1(COL_STATS_PREFIX, &col.collection_id);
    let old_stats = state.get_storage(&program, &stats_slot);
    let mut new_stats = old_stats;
    let next = token_id.checked_add(1).ok_or("token_id overflow")?;
    new_stats[0..16].copy_from_slice(&next.to_le_bytes());
    let minted = u64::from_le_bytes(new_stats[16..24].try_into().unwrap())
        .checked_add(1)
        .ok_or("minted overflow")?;
    new_stats[16..24].copy_from_slice(&minted.to_le_bytes());
    state.set_storage(&program, stats_slot, new_stats);
    changes.push(storage_change(program, stats_slot, old_stats, new_stats));

    let owner_slot = item_owner_slot(&col.collection_id, token_id);
    state.set_storage(&program, owner_slot, *to_idcom);
    changes.push(storage_change(program, owner_slot, ZERO32, *to_idcom));

    let mut meta = ZERO32;
    meta[0] = NFT_VERSION;
    meta[1] = payload_mode;
    meta[2] = encryption;
    meta[3] = item_flags;
    meta[4] = commitment_binds;
    let meta_slot = item_meta_slot(&col.collection_id, token_id);
    state.set_storage(&program, meta_slot, meta);
    changes.push(storage_change(program, meta_slot, ZERO32, meta));

    let commit_slot = item_commit_slot(&col.collection_id, token_id);
    state.set_storage(&program, commit_slot, *content_commitment);
    changes.push(storage_change(
        program,
        commit_slot,
        ZERO32,
        *content_commitment,
    ));

    changes.extend(write_item_uri(state, &col.collection_id, token_id, uri)?);
    changes.extend(write_item_kind(state, &col.collection_id, token_id, kind)?);

    if let Some(env) = envelope {
        changes.extend(write_payload(
            state,
            &col.collection_id,
            token_id,
            encryption,
            commitment_binds,
            env,
        )?);
    }

    changes.extend(owner_index_add(
        state,
        to_idcom,
        &col.collection_id,
        token_id,
    )?);
    Ok((token_id, changes))
}

fn write_payload(
    state: &mut StateTree,
    collection_id: &[u8; 32],
    token_id: u128,
    encryption: u8,
    commitment_binds: u8,
    envelope: &[u8],
) -> Result<Vec<StateChange>, String> {
    let program = nft_program_account_id();
    let mut changes = Vec::new();
    let chunks = envelope.chunks(32).count();
    if chunks > u16::MAX as usize {
        return Err("too many payload chunks".into());
    }
    let mut hdr = ZERO32;
    hdr[0..4].copy_from_slice(&(envelope.len() as u32).to_le_bytes());
    hdr[4..6].copy_from_slice(&(chunks as u16).to_le_bytes());
    hdr[6] = encryption;
    hdr[7] = commitment_binds;
    let hdr_slot = pay_hdr_slot(collection_id, token_id);
    let old_hdr = state.get_storage(&program, &hdr_slot);
    state.set_storage(&program, hdr_slot, hdr);
    changes.push(storage_change(program, hdr_slot, old_hdr, hdr));

    for (i, chunk) in envelope.chunks(32).enumerate() {
        let slot = pay_chunk_slot(collection_id, token_id, i as u16);
        let old = state.get_storage(&program, &slot);
        let mut new_value = ZERO32;
        new_value[..chunk.len()].copy_from_slice(chunk);
        state.set_storage(&program, slot, new_value);
        changes.push(storage_change(program, slot, old, new_value));
    }
    Ok(changes)
}

fn owner_index_add(
    state: &mut StateTree,
    owner: &[u8; 32],
    collection_id: &[u8; 32],
    token_id: u128,
) -> Result<Vec<StateChange>, String> {
    let program = nft_program_account_id();
    let mut changes = Vec::new();
    let idx_slot = own_idx_slot(owner, collection_id, token_id);
    let existing = state.get_storage(&program, &idx_slot);
    if existing[0] == 1 {
        return Ok(changes);
    }

    let cnt_slot = slot1(OWN_CNT_PREFIX, owner);
    let old_cnt = state.get_storage(&program, &cnt_slot);
    let count = u64::from_le_bytes(old_cnt[0..8].try_into().unwrap());
    if count >= MAX_OWNER_NFTS {
        // Advisory, as in `token_runtime::insert_owner_mint`. Minting needs no
        // consent from the recipient and a collection authority can make its
        // items both soulbound and non-burnable, so an owner cannot remove
        // what was sent to them. Without a bound the index grows forever and
        // `ace_getNftsByOwner` walks all of it. The item records stay
        // authoritative; only the reverse lookup stops growing.
        return Ok(changes);
    }
    let mut new_cnt = ZERO32;
    new_cnt[0..8].copy_from_slice(&(count + 1).to_le_bytes());
    state.set_storage(&program, cnt_slot, new_cnt);
    changes.push(storage_change(program, cnt_slot, old_cnt, new_cnt));

    let col_slot = own_list_col_slot(owner, count);
    state.set_storage(&program, col_slot, *collection_id);
    changes.push(storage_change(program, col_slot, ZERO32, *collection_id));

    let mut tid = ZERO32;
    tid[0..16].copy_from_slice(&token_id.to_le_bytes());
    let tid_slot = own_list_tid_slot(owner, count);
    state.set_storage(&program, tid_slot, tid);
    changes.push(storage_change(program, tid_slot, ZERO32, tid));

    let mut idx_val = ZERO32;
    idx_val[0] = 1;
    idx_val[1..9].copy_from_slice(&count.to_le_bytes());
    state.set_storage(&program, idx_slot, idx_val);
    changes.push(storage_change(program, idx_slot, ZERO32, idx_val));
    Ok(changes)
}

fn owner_index_remove(
    state: &mut StateTree,
    owner: &[u8; 32],
    collection_id: &[u8; 32],
    token_id: u128,
) -> Result<Vec<StateChange>, String> {
    let program = nft_program_account_id();
    let mut changes = Vec::new();
    let idx_slot = own_idx_slot(owner, collection_id, token_id);
    let idx_val = state.get_storage(&program, &idx_slot);
    if idx_val[0] != 1 {
        return Ok(changes);
    }
    let pos = u64::from_le_bytes(idx_val[1..9].try_into().unwrap());

    let cnt_slot = slot1(OWN_CNT_PREFIX, owner);
    let old_cnt = state.get_storage(&program, &cnt_slot);
    let count = u64::from_le_bytes(old_cnt[0..8].try_into().unwrap());
    if count == 0 {
        return Err("owner index corrupt".into());
    }
    let last = count - 1;

    if pos != last {
        let last_col = state.get_storage(&program, &own_list_col_slot(owner, last));
        let last_tid_raw = state.get_storage(&program, &own_list_tid_slot(owner, last));
        let last_tid = u128::from_le_bytes(last_tid_raw[0..16].try_into().unwrap());

        let pos_col_slot = own_list_col_slot(owner, pos);
        let old_pos_col = state.get_storage(&program, &pos_col_slot);
        state.set_storage(&program, pos_col_slot, last_col);
        changes.push(storage_change(program, pos_col_slot, old_pos_col, last_col));

        let pos_tid_slot = own_list_tid_slot(owner, pos);
        let old_pos_tid = state.get_storage(&program, &pos_tid_slot);
        state.set_storage(&program, pos_tid_slot, last_tid_raw);
        changes.push(storage_change(
            program,
            pos_tid_slot,
            old_pos_tid,
            last_tid_raw,
        ));

        let last_idx_slot = own_idx_slot(owner, &last_col, last_tid);
        let old_last_idx = state.get_storage(&program, &last_idx_slot);
        let mut new_last_idx = ZERO32;
        new_last_idx[0] = 1;
        new_last_idx[1..9].copy_from_slice(&pos.to_le_bytes());
        state.set_storage(&program, last_idx_slot, new_last_idx);
        changes.push(storage_change(
            program,
            last_idx_slot,
            old_last_idx,
            new_last_idx,
        ));
    }

    let last_col_slot = own_list_col_slot(owner, last);
    let old_last_col = state.get_storage(&program, &last_col_slot);
    state.set_storage(&program, last_col_slot, ZERO32);
    changes.push(storage_change(program, last_col_slot, old_last_col, ZERO32));

    let last_tid_slot = own_list_tid_slot(owner, last);
    let old_last_tid = state.get_storage(&program, &last_tid_slot);
    state.set_storage(&program, last_tid_slot, ZERO32);
    changes.push(storage_change(program, last_tid_slot, old_last_tid, ZERO32));

    state.set_storage(&program, idx_slot, ZERO32);
    changes.push(storage_change(program, idx_slot, idx_val, ZERO32));

    let mut new_cnt = ZERO32;
    new_cnt[0..8].copy_from_slice(&last.to_le_bytes());
    state.set_storage(&program, cnt_slot, new_cnt);
    changes.push(storage_change(program, cnt_slot, old_cnt, new_cnt));
    Ok(changes)
}

fn write_col_meta(
    state: &mut StateTree,
    collection_id: &[u8; 32],
    name: &str,
    symbol: &str,
    base_uri: &str,
) -> Result<Vec<StateChange>, String> {
    let mut encoded = Vec::new();
    encoded.extend_from_slice(&(name.len() as u16).to_le_bytes());
    encoded.extend_from_slice(&(symbol.len() as u16).to_le_bytes());
    encoded.extend_from_slice(&(base_uri.len() as u16).to_le_bytes());
    encoded.extend_from_slice(name.as_bytes());
    encoded.extend_from_slice(symbol.as_bytes());
    encoded.extend_from_slice(base_uri.as_bytes());
    write_chunks(
        state,
        COL_META_HDR_PREFIX,
        COL_META_CHUNK_PREFIX,
        collection_id,
        &encoded,
    )
}

fn read_col_meta(state: &StateTree, collection_id: &[u8; 32]) -> Option<(String, String, String)> {
    let bytes = read_chunks(
        state,
        COL_META_HDR_PREFIX,
        COL_META_CHUNK_PREFIX,
        collection_id,
    )?;
    if bytes.len() < 6 {
        return None;
    }
    let name_len = u16::from_le_bytes(bytes[0..2].try_into().ok()?) as usize;
    let symbol_len = u16::from_le_bytes(bytes[2..4].try_into().ok()?) as usize;
    let uri_len = u16::from_le_bytes(bytes[4..6].try_into().ok()?) as usize;
    let expected = 6 + name_len + symbol_len + uri_len;
    if bytes.len() != expected {
        return None;
    }
    let name = String::from_utf8(bytes[6..6 + name_len].to_vec()).ok()?;
    let symbol = String::from_utf8(bytes[6 + name_len..6 + name_len + symbol_len].to_vec()).ok()?;
    let base_uri = String::from_utf8(bytes[6 + name_len + symbol_len..expected].to_vec()).ok()?;
    Some((name, symbol, base_uri))
}

fn write_item_uri(
    state: &mut StateTree,
    collection_id: &[u8; 32],
    token_id: u128,
    uri: &str,
) -> Result<Vec<StateChange>, String> {
    let key = item_key(collection_id, token_id);
    write_chunks(
        state,
        ITEM_URI_HDR_PREFIX,
        ITEM_URI_CHUNK_PREFIX,
        &key,
        uri.as_bytes(),
    )
}

fn read_item_uri(state: &StateTree, collection_id: &[u8; 32], token_id: u128) -> Option<String> {
    let key = item_key(collection_id, token_id);
    let bytes = read_chunks(state, ITEM_URI_HDR_PREFIX, ITEM_URI_CHUNK_PREFIX, &key)?;
    String::from_utf8(bytes).ok()
}

fn write_item_kind(
    state: &mut StateTree,
    collection_id: &[u8; 32],
    token_id: u128,
    kind: &str,
) -> Result<Vec<StateChange>, String> {
    let program = nft_program_account_id();
    let slot = item_kind_slot(collection_id, token_id);
    let old = state.get_storage(&program, &slot);
    let mut new_value = ZERO32;
    let bytes = kind.as_bytes();
    if bytes.len() > 31 {
        return Err("kind exceeds 31 bytes in slot packing".into());
    }
    new_value[0] = bytes.len() as u8;
    new_value[1..1 + bytes.len()].copy_from_slice(bytes);
    state.set_storage(&program, slot, new_value);
    Ok(vec![storage_change(program, slot, old, new_value)])
}

fn read_item_kind(state: &StateTree, collection_id: &[u8; 32], token_id: u128) -> Option<String> {
    let program = nft_program_account_id();
    let raw = state.get_storage(&program, &item_kind_slot(collection_id, token_id));
    let len = raw[0] as usize;
    if len == 0 {
        return Some(String::new());
    }
    if len > 31 {
        return None;
    }
    String::from_utf8(raw[1..1 + len].to_vec()).ok()
}

fn write_chunks(
    state: &mut StateTree,
    hdr_prefix: &[u8],
    chunk_prefix: &[u8],
    key: &[u8],
    data: &[u8],
) -> Result<Vec<StateChange>, String> {
    let program = nft_program_account_id();
    let mut changes = Vec::new();
    let chunks = if data.is_empty() {
        0
    } else {
        data.chunks(32).count()
    };
    let mut hdr = ZERO32;
    hdr[0..4].copy_from_slice(&(data.len() as u32).to_le_bytes());
    hdr[4..8].copy_from_slice(&(chunks as u32).to_le_bytes());
    let hdr_slot = prefixed_slot(hdr_prefix, key);
    let old_hdr = state.get_storage(&program, &hdr_slot);
    state.set_storage(&program, hdr_slot, hdr);
    changes.push(storage_change(program, hdr_slot, old_hdr, hdr));
    for (i, chunk) in data.chunks(32).enumerate() {
        let slot = chunk_slot(chunk_prefix, key, i as u32);
        let old = state.get_storage(&program, &slot);
        let mut new_value = ZERO32;
        new_value[..chunk.len()].copy_from_slice(chunk);
        state.set_storage(&program, slot, new_value);
        changes.push(storage_change(program, slot, old, new_value));
    }
    Ok(changes)
}

fn read_chunks(
    state: &StateTree,
    hdr_prefix: &[u8],
    chunk_prefix: &[u8],
    key: &[u8],
) -> Option<Vec<u8>> {
    let program = nft_program_account_id();
    let hdr = state.get_storage(&program, &prefixed_slot(hdr_prefix, key));
    let len = u32::from_le_bytes(hdr[0..4].try_into().ok()?) as usize;
    let chunks = u32::from_le_bytes(hdr[4..8].try_into().ok()?) as usize;
    if len == 0 {
        return Some(Vec::new());
    }
    if chunks == 0 {
        return None;
    }
    let mut out = Vec::with_capacity(len);
    for i in 0..chunks {
        out.extend_from_slice(
            &state.get_storage(&program, &chunk_slot(chunk_prefix, key, i as u32)),
        );
    }
    out.truncate(len);
    Some(out)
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

fn canonicalize_kind(kind: &str) -> Result<String, String> {
    let kind = validate_string("kind", kind, MAX_KIND_LEN)?;
    if kind.is_empty() {
        return Ok(kind);
    }
    let normalized = crate::nft_content_types::normalize_content_type(&kind);
    if normalized != crate::nft_content_types::CONTENT_TYPE_OTHER {
        return Ok(normalized.to_string());
    }
    // Keep custom extension kinds (e.g. vendor labels) as trimmed original.
    Ok(kind)
}

fn storage_change(
    account: AccountId,
    slot: [u8; 32],
    old_value: [u8; 32],
    new_value: [u8; 32],
) -> StateChange {
    StateChange::StorageChange {
        account,
        slot,
        old_value,
        new_value,
    }
}

fn slot1(prefix: &[u8], key: &[u8; 32]) -> [u8; 32] {
    prefixed_slot(prefix, key)
}

fn prefixed_slot(prefix: &[u8], suffix: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(prefix);
    hasher.update(suffix);
    let mut slot = [0u8; 32];
    slot.copy_from_slice(&hasher.finalize());
    slot
}

fn item_key(collection_id: &[u8; 32], token_id: u128) -> [u8; 48] {
    let mut key = [0u8; 48];
    key[..32].copy_from_slice(collection_id);
    key[32..].copy_from_slice(&token_id.to_be_bytes());
    key
}

fn item_owner_slot(collection_id: &[u8; 32], token_id: u128) -> [u8; 32] {
    prefixed_slot(ITEM_OWNER_PREFIX, &item_key(collection_id, token_id))
}

fn item_meta_slot(collection_id: &[u8; 32], token_id: u128) -> [u8; 32] {
    prefixed_slot(ITEM_META_PREFIX, &item_key(collection_id, token_id))
}

fn item_commit_slot(collection_id: &[u8; 32], token_id: u128) -> [u8; 32] {
    prefixed_slot(b"nft-item-commit:", &item_key(collection_id, token_id))
}

fn item_kind_slot(collection_id: &[u8; 32], token_id: u128) -> [u8; 32] {
    prefixed_slot(ITEM_KIND_PREFIX, &item_key(collection_id, token_id))
}

fn pay_hdr_slot(collection_id: &[u8; 32], token_id: u128) -> [u8; 32] {
    prefixed_slot(PAY_HDR_PREFIX, &item_key(collection_id, token_id))
}

fn pay_chunk_slot(collection_id: &[u8; 32], token_id: u128, index: u16) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(PAY_CHUNK_PREFIX);
    hasher.update(item_key(collection_id, token_id));
    hasher.update(index.to_le_bytes());
    let mut slot = [0u8; 32];
    slot.copy_from_slice(&hasher.finalize());
    slot
}

fn chunk_slot(prefix: &[u8], key: &[u8], index: u32) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(prefix);
    hasher.update(key);
    hasher.update(index.to_le_bytes());
    let mut slot = [0u8; 32];
    slot.copy_from_slice(&hasher.finalize());
    slot
}

fn own_list_col_slot(owner: &[u8; 32], index: u64) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(OWN_LIST_COL_PREFIX);
    hasher.update(owner);
    hasher.update(index.to_le_bytes());
    let mut slot = [0u8; 32];
    slot.copy_from_slice(&hasher.finalize());
    slot
}

fn own_list_tid_slot(owner: &[u8; 32], index: u64) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(OWN_LIST_TID_PREFIX);
    hasher.update(owner);
    hasher.update(index.to_le_bytes());
    let mut slot = [0u8; 32];
    slot.copy_from_slice(&hasher.finalize());
    slot
}

fn own_idx_slot(owner: &[u8; 32], collection_id: &[u8; 32], token_id: u128) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(OWN_IDX_PREFIX);
    hasher.update(owner);
    hasher.update(collection_id);
    hasher.update(token_id.to_be_bytes());
    let mut slot = [0u8; 32];
    slot.copy_from_slice(&hasher.finalize());
    slot
}

#[cfg(test)]
mod tests {
    use super::*;

    fn authority() -> AccountId {
        AccountId::from_bytes([0x11; 32])
    }

    fn bob() -> [u8; 32] {
        [0x22; 32]
    }

    fn alice() -> [u8; 32] {
        [0x33; 32]
    }

    fn collection() -> [u8; 32] {
        [0x44; 32]
    }

    #[test]
    fn transfer_and_burn_roundtrip() {
        let mut state = StateTree::new();
        let auth = authority();
        let col = collection();
        create_collection(
            &mut state,
            &col,
            auth.as_bytes(),
            STANDARD_UNIQUE721,
            COL_FLAG_TRANSFERABLE | COL_FLAG_BURNABLE,
            "Msgs",
            "MSG",
            "",
        )
        .unwrap();

        let (tid, _) = mint_unique(
            &mut state,
            &col,
            &bob(),
            &auth,
            0,
            "https://example/meta.json",
            &[0xAB; 32],
            "",
        )
        .unwrap();
        assert_eq!(tid, 0);
        assert_eq!(list_nfts_by_owner(&state, &bob()).len(), 1);

        let bob_id = AccountId::from_bytes(bob());
        transfer_unique(&mut state, &col, tid, &alice(), &bob_id).unwrap();
        assert!(list_nfts_by_owner(&state, &bob()).is_empty());
        assert_eq!(list_nfts_by_owner(&state, &alice()).len(), 1);
        assert_eq!(get_item(&state, &col, tid).unwrap().owner_idcom, alice());

        let alice_id = AccountId::from_bytes(alice());
        burn_unique(&mut state, &col, tid, &alice_id, 0).unwrap();
        assert!(list_nfts_by_owner(&state, &alice()).is_empty());
        assert!(get_item(&state, &col, tid).unwrap().flags & ITEM_FLAG_BURNED != 0);
    }

    #[test]
    fn encrypted_soulbound_envelope_roundtrip() {
        let mut state = StateTree::new();
        let auth = authority();
        let col = collection();
        create_collection(
            &mut state,
            &col,
            auth.as_bytes(),
            STANDARD_UNIQUE721,
            COL_FLAG_TRANSFERABLE | COL_FLAG_BURNABLE | COL_FLAG_ENCRYPTED_ALLOWED,
            "Sealed",
            "SEAL",
            "",
        )
        .unwrap();

        let envelope = b"acegf-hybrid-kem-v3-fake-envelope-bytes-for-test".to_vec();
        let mut commit = [0u8; 32];
        commit.copy_from_slice(&Sha256::digest(&envelope)[..]);

        let (tid, _) = mint_unique_encrypted(
            &mut state,
            &col,
            &bob(),
            &auth,
            ITEM_FLAG_SOULBOUND,
            "",
            &commit,
            COMMITMENT_BINDS_ENVELOPE,
            "message",
            &envelope,
        )
        .unwrap();

        let item = get_item(&state, &col, tid).unwrap();
        assert_eq!(item.encryption, ENCRYPTION_ACEGF_HYBRID_KEM_V3);
        assert_eq!(item.payload_mode, PAYLOAD_ONCHAIN_CIPHERTEXT);
        assert!(item.flags & ITEM_FLAG_SOULBOUND != 0);
        assert!(item.flags & ITEM_FLAG_HAS_PAYLOAD != 0);
        assert_eq!(item.kind, "message");

        let payload = get_payload(&state, &col, tid).unwrap();
        assert_eq!(payload.envelope, envelope);
        assert_eq!(payload.content_commitment, commit);

        let bob_id = AccountId::from_bytes(bob());
        assert!(transfer_unique(&mut state, &col, tid, &alice(), &bob_id).is_err());
    }

    #[test]
    fn vadar_sa2_blob_roundtrip_and_collection_id() {
        let discovery = [0x02u8; 32];
        let col = vadar_sa2_collection_id(authority().as_bytes(), &discovery);
        assert_eq!(
            hex::encode(col),
            hex::encode({
                let mut hasher = Sha256::new();
                hasher.update(b"ace-vadar-sa2-v1:");
                hasher.update(authority().as_bytes());
                hasher.update(discovery);
                hasher.finalize()
            })
        );

        let mut state = StateTree::new();
        let auth = authority();
        create_collection(
            &mut state,
            &col,
            auth.as_bytes(),
            STANDARD_UNIQUE721,
            COL_FLAG_BURNABLE | COL_FLAG_ENCRYPTED_ALLOWED,
            "VA-DAR SA2",
            "SA2",
            "ace://vadar/",
        )
        .unwrap();

        let mut envelope = vec![0x01, 0x01];
        envelope.extend_from_slice(&[0xABu8; 12]);
        envelope.extend_from_slice(&[0xCDu8; 32]);
        let mut commit = [0u8; 32];
        commit.copy_from_slice(&Sha256::digest(&envelope)[..]);

        let (tid, _) = mint_unique_vadar_sa2(
            &mut state,
            &col,
            &bob(),
            &auth,
            ITEM_FLAG_SOULBOUND,
            "ace://vadar/recovery",
            &commit,
            "vadar-sa2",
            &envelope,
        )
        .unwrap();
        assert_eq!(tid, VADAR_SA2_TOKEN_ID);
        let item = get_item(&state, &col, tid).unwrap();
        assert_eq!(item.encryption, ENCRYPTION_VADAR_SA2);
        assert_eq!(item.kind, "vadar-sa2");
        let payload = get_payload(&state, &col, tid).unwrap();
        assert_eq!(payload.envelope, envelope);
        assert_eq!(encryption_label(item.encryption), "vadar-sa2");
    }

    #[test]
    fn a_burned_sa2_slot_cannot_be_refilled_at_an_unreadable_token() {
        // Recovery resolves the collection from the discovery record and then
        // reads token 0. Token ids never repeat, so a second mint would store
        // the blob at token 1 where nothing looks for it; the wallet would
        // report success and the mnemonic would be unrecoverable.
        let mut state = StateTree::new();
        let auth = authority();
        let discovery = [0x07u8; 32];
        let col = vadar_sa2_collection_id(auth.as_bytes(), &discovery);
        create_collection(
            &mut state,
            &col,
            auth.as_bytes(),
            STANDARD_UNIQUE721,
            COL_FLAG_BURNABLE | COL_FLAG_ENCRYPTED_ALLOWED,
            "VA-DAR SA2",
            "SA2",
            "",
        )
        .unwrap();
        let mut envelope = vec![0x01, 0x01];
        envelope.extend_from_slice(&[0xABu8; 12]);
        let mut commit = [0u8; 32];
        commit.copy_from_slice(&Sha256::digest(&envelope)[..]);

        let (tid, _) = mint_unique_vadar_sa2(
            &mut state, &col, &bob(), &auth, ITEM_FLAG_SOULBOUND, "", &commit, "vadar-sa2",
            &envelope,
        )
        .unwrap();
        assert_eq!(tid, VADAR_SA2_TOKEN_ID);

        let bob_id = AccountId::from_bytes(bob());
        burn_unique(&mut state, &col, tid, &bob_id, envelope.len() as u64).unwrap();
        assert!(get_payload(&state, &col, tid).is_none());

        let err = mint_unique_vadar_sa2(
            &mut state, &col, &bob(), &auth, ITEM_FLAG_SOULBOUND, "", &commit, "vadar-sa2",
            &envelope,
        )
        .unwrap_err();
        assert!(err.contains("only reads token 0"), "{err}");
    }

    #[test]
    fn reject_envelope_over_limit() {
        let mut state = StateTree::new();
        let auth = authority();
        let col = collection();
        create_collection(
            &mut state,
            &col,
            auth.as_bytes(),
            STANDARD_UNIQUE721,
            COL_FLAG_ENCRYPTED_ALLOWED | COL_FLAG_TRANSFERABLE,
            "Big",
            "BIG",
            "",
        )
        .unwrap();
        let huge = vec![0u8; MAX_ONCHAIN_ENVELOPE_BYTES + 1];
        let err = mint_unique_encrypted(
            &mut state,
            &col,
            &bob(),
            &auth,
            0,
            "",
            &[1u8; 32],
            COMMITMENT_BINDS_ENVELOPE,
            "",
            &huge,
        )
        .unwrap_err();
        assert!(
            err.contains("exceeds") || err.contains("64") || err.contains("phase1"),
            "unexpected err: {err}"
        );
    }

    #[test]
    fn contact_card_kind_mints() {
        let mut state = StateTree::new();
        let auth = authority();
        let col = collection();
        create_collection(
            &mut state,
            &col,
            auth.as_bytes(),
            STANDARD_UNIQUE721,
            COL_FLAG_TRANSFERABLE | COL_FLAG_BURNABLE,
            "Cards",
            "CARD",
            "",
        )
        .unwrap();
        let (tid, _) = mint_unique(
            &mut state,
            &col,
            &bob(),
            &auth,
            ITEM_FLAG_SOULBOUND,
            "https://example/vcard.json",
            &[0xCD; 32],
            "contact_card",
        )
        .unwrap();
        let item = get_item(&state, &col, tid).unwrap();
        assert_eq!(item.kind, "contact");
        assert!(item.flags & ITEM_FLAG_SOULBOUND != 0);
    }

    #[test]
    fn envelope_storage_fee_scales_with_bytes() {
        assert_eq!(envelope_storage_fee(0), 0);
        assert_eq!(envelope_storage_fee(1), ENVELOPE_STORAGE_FEE_PER_BYTE);
        assert_eq!(
            envelope_storage_fee(256 * 1024),
            256 * 1024 * ENVELOPE_STORAGE_FEE_PER_BYTE
        );
    }

    #[test]
    fn a_full_owner_index_still_accepts_mints_and_transfers() {
        // Nobody consents to receiving an NFT, and a collection authority can
        // make its items soulbound and non-burnable, so an owner cannot clear
        // this index. Failing closed here would let spam block real receipts.
        let mut state = StateTree::new();
        let auth = authority();
        let col = collection();
        create_collection(
            &mut state,
            &col,
            auth.as_bytes(),
            STANDARD_UNIQUE721,
            COL_FLAG_TRANSFERABLE | COL_FLAG_BURNABLE,
            "Msgs",
            "MSG",
            "",
        )
        .unwrap();

        let mut full = ZERO32;
        full[0..8].copy_from_slice(&MAX_OWNER_NFTS.to_le_bytes());
        state.set_storage(
            &nft_program_account_id(),
            slot1(OWN_CNT_PREFIX, &bob()),
            full,
        );

        let (tid, _) = mint_unique(&mut state, &col, &bob(), &auth, 0, "", &[0xAB; 32], "")
            .expect("a full owner index must not block a mint");
        // The item itself is authoritative even though the listing stopped.
        let item = get_item(&state, &col, tid).unwrap();
        assert_eq!(item.owner_idcom, bob());

        let bob_id = AccountId::from_bytes(bob());
        transfer_unique(&mut state, &col, tid, &alice(), &bob_id)
            .expect("a full owner index must not block a transfer out");
        assert_eq!(get_item(&state, &col, tid).unwrap().owner_idcom, alice());
        assert_eq!(list_nfts_by_owner(&state, &alice()).len(), 1);
    }

    #[test]
    fn an_envelope_commitment_must_match_the_envelope() {
        // The chain publishes `commitment_binds` next to the commitment, so a
        // verifier reads it as "the chain checked this hash". Nothing did.
        let mut state = StateTree::new();
        let auth = authority();
        let col = collection();
        create_collection(
            &mut state,
            &col,
            auth.as_bytes(),
            STANDARD_UNIQUE721,
            COL_FLAG_TRANSFERABLE | COL_FLAG_ENCRYPTED_ALLOWED,
            "Sealed",
            "SEAL",
            "",
        )
        .unwrap();
        let envelope = b"acegf-hybrid-kem-v3-envelope".to_vec();

        let err = mint_unique_encrypted(
            &mut state,
            &col,
            &bob(),
            &auth,
            0,
            "",
            &[0xFF; 32],
            COMMITMENT_BINDS_ENVELOPE,
            "message",
            &envelope,
        )
        .unwrap_err();
        assert!(err.contains("SHA-256(envelope)"), "{err}");

        let mut commit = [0u8; 32];
        commit.copy_from_slice(&Sha256::digest(&envelope)[..]);
        mint_unique_encrypted(
            &mut state,
            &col,
            &bob(),
            &auth,
            0,
            "",
            &commit,
            COMMITMENT_BINDS_ENVELOPE,
            "message",
            &envelope,
        )
        .expect("the matching commitment mints");
    }

    #[test]
    fn the_exported_kind_limit_is_the_one_the_slot_can_hold() {
        // The SDKs and the RPC builders validate against `MAX_KIND_LEN`, so a
        // kind this says is legal must survive `write_item_kind`; otherwise the
        // storage fee is charged and the mint then fails during execution.
        let mut state = StateTree::new();
        let auth = authority();
        let col = collection();
        create_collection(
            &mut state,
            &col,
            auth.as_bytes(),
            STANDARD_UNIQUE721,
            COL_FLAG_TRANSFERABLE,
            "Kinds",
            "KIND",
            "",
        )
        .unwrap();
        let longest = "k".repeat(MAX_KIND_LEN);
        let (tid, _) = mint_unique(&mut state, &col, &bob(), &auth, 0, "", &[1; 32], &longest)
            .expect("a kind of exactly MAX_KIND_LEN bytes must mint");
        assert_eq!(get_item(&state, &col, tid).unwrap().kind, longest);
        let too_long = "k".repeat(MAX_KIND_LEN + 1);
        assert!(mint_unique(&mut state, &col, &bob(), &auth, 0, "", &[2; 32], &too_long).is_err());
    }
}
