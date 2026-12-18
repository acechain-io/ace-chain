//! Built-in SVM programs: SystemProgram, TokenProgram, and NftProgram.
//!
//! Programs operate directly on the ACE StateTree, making them
//! fully compatible with snapshot/rollback for finality.

use std::collections::BTreeMap;

use ace_engine::receipt::StateChange;
use ace_model::account::AccountId;
use ace_model::state_tree::StateTree;
use sha2::{Digest, Sha256};

use crate::nft_runtime;
use crate::svm::account_data;
use crate::token_runtime;

/// A built-in SVM program.
pub trait SvmProgram: Send + Sync {
    fn program_id(&self) -> [u8; 32];
    fn name(&self) -> &str;
    fn execute(
        &self,
        state: &mut StateTree,
        caller: &AccountId,
        accounts: &[[u8; 32]],
        data: &[u8],
    ) -> Result<Vec<StateChange>, String>;
}

/// Registry of built-in SVM programs.
pub struct ProgramRegistry {
    programs: BTreeMap<[u8; 32], Box<dyn SvmProgram>>,
}

impl Default for ProgramRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl ProgramRegistry {
    pub fn new() -> Self {
        Self {
            programs: BTreeMap::new(),
        }
    }

    pub fn with_defaults() -> Self {
        let mut reg = Self::new();
        reg.register(Box::new(SystemProgram));
        reg.register(Box::new(TokenProgram));
        reg.register(Box::new(NftProgram));
        reg.register(Box::new(crate::graph::GraphProgram));
        reg
    }

    pub fn register(&mut self, program: Box<dyn SvmProgram>) {
        self.programs.insert(program.program_id(), program);
    }

    pub fn get(&self, id: &[u8; 32]) -> Option<&dyn SvmProgram> {
        self.programs.get(id).map(|p| p.as_ref())
    }
}

// ── Program IDs ──

/// System Program: `[0..0, 0x01]`
pub const SYSTEM_PROGRAM_ID: [u8; 32] = {
    let mut id = [0u8; 32];
    id[31] = 0x01;
    id
};

/// Token Program: `[0..0, 0x02]`
pub const TOKEN_PROGRAM_ID: [u8; 32] = {
    let mut id = [0u8; 32];
    id[31] = 0x02;
    id
};

/// NFT Program: `[0..0, 0x03]` (Unique721 Phase 1; sibling of TokenProgram).
pub const NFT_PROGRAM_ID: [u8; 32] = {
    let mut id = [0u8; 32];
    id[31] = 0x03;
    id
};

/// Graph Program: `[0..0, 0x04]` (thin document/edge graph; sibling of NftProgram).
pub const GRAPH_PROGRAM_ID: [u8; 32] = {
    let mut id = [0u8; 32];
    id[31] = 0x04;
    id
};

/// SVM invoke opcode (see `svm::engine::SvmEngine`).
const OP_SVM_INVOKE: u8 = 0x20;

/// Encode a `0x20` SVM-invoke payload targeting [`TOKEN_PROGRAM_ID`].
///
/// Wire format must match the canonical encoder
/// (`ace_rpc::raw_tx::solana_payload_invoke`) and the executor
/// (`svm::engine::SvmEngine`):
/// `[0x20][program_id:32][num_accounts:1][pubkey:32]...[instruction_data...]`.
fn token_invoke_payload(accounts: &[[u8; 32]], instruction_data: &[u8]) -> Vec<u8> {
    invoke_payload(&TOKEN_PROGRAM_ID, accounts, instruction_data)
}

fn nft_invoke_payload(accounts: &[[u8; 32]], instruction_data: &[u8]) -> Vec<u8> {
    invoke_payload(&NFT_PROGRAM_ID, accounts, instruction_data)
}

fn invoke_payload(
    program_id: &[u8; 32],
    accounts: &[[u8; 32]],
    instruction_data: &[u8],
) -> Vec<u8> {
    let num_accounts = accounts.len().min(255) as u8;
    let mut payload = Vec::with_capacity(1 + 32 + 1 + accounts.len() * 32 + instruction_data.len());
    payload.push(OP_SVM_INVOKE);
    payload.extend_from_slice(program_id);
    payload.push(num_accounts);
    for account in &accounts[..num_accounts as usize] {
        payload.extend_from_slice(account);
    }
    payload.extend_from_slice(instruction_data);
    payload
}

fn system_invoke_payload(accounts: &[[u8; 32]], instruction_data: &[u8]) -> Vec<u8> {
    invoke_payload(&SYSTEM_PROGRAM_ID, accounts, instruction_data)
}

/// Build SystemProgram `Allocate` (`0x02`) — zeros `space` bytes of custom data.
pub fn system_allocate_payload(account: &[u8; 32], space: u64) -> Vec<u8> {
    let mut data = Vec::with_capacity(9);
    data.push(0x02);
    data.extend_from_slice(&space.to_le_bytes());
    system_invoke_payload(&[*account], &data)
}

/// Build SystemProgram `Assign` (`0x03`) — set custom-data owner program id.
pub fn system_assign_payload(account: &[u8; 32], owner_program: &[u8; 32]) -> Vec<u8> {
    let mut data = Vec::with_capacity(33);
    data.push(0x03);
    data.extend_from_slice(owner_program);
    system_invoke_payload(&[*account], &data)
}

/// Mint id of a token created through `CreateMint`:
/// `SHA256("ace-user-mint:v1" || creator || seed)`.
///
/// Binding the id to the creator keeps anyone from taking the deterministic
/// ids system code mints at (bridge, canonical and LP mints).
pub fn user_mint_id(creator: &[u8; 32], seed: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"ace-user-mint:v1");
    hasher.update(creator);
    hasher.update(seed);
    hasher.finalize().into()
}

/// The id of the NFT collection `creator` creates from `seed`: SHA-256("ace-nft-collection-v1:" || creator || seed).
/// CreateCollection accepts only an id bound to its signer this way (or a Vadar SA2 id, see [`NftProgram`]), so no
/// account can create, or front-run, a collection under an id another account derives for itself.
pub fn user_collection_id(creator: &[u8; 32], seed: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"ace-nft-collection-v1:");
    hasher.update(creator);
    hasher.update(seed);
    hasher.finalize().into()
}

/// Build the payload for a token-issuance transaction (`CreateMint`, `0x00`).
///
/// `creator` is the idcom that will sign the transaction; it becomes the mint
/// authority. `seed` is any 32-byte value the creator picks. Returns
/// `(mint_id, payload)`, where `mint_id = user_mint_id(creator, seed)`. Sign
/// the attestation over the payload and submit via `ace_submitSignedPayload`.
pub fn build_create_mint_payload(
    creator: &[u8; 32],
    seed: &[u8; 32],
    decimals: u8,
) -> ([u8; 32], Vec<u8>) {
    let mint_id = user_mint_id(creator, seed);
    let mut data = Vec::with_capacity(34);
    data.push(0x00);
    data.push(decimals);
    data.extend_from_slice(seed);
    (mint_id, token_invoke_payload(&[mint_id], &data))
}

/// Build the payload for minting `amount` units of `mint_id` to `owner_idcom`
/// (`MintToOwner`, `0x01`). Only the mint authority's signature is accepted by
/// the executor.
pub fn build_mint_to_payload(mint_id: &[u8; 32], owner_idcom: &[u8; 32], amount: u64) -> Vec<u8> {
    let mut data = Vec::with_capacity(9);
    data.push(0x01);
    data.extend_from_slice(&amount.to_le_bytes());
    token_invoke_payload(&[*mint_id, *owner_idcom], &data)
}

/// Build the payload for transferring owner balance (`TransferOwnerBalance`, `0x02`).
///
/// Signer pays; `mint_id` is the shared runtime mint (e.g. canonical oBTC).
pub fn build_transfer_owner_payload(
    mint_id: &[u8; 32],
    recipient_idcom: &[u8; 32],
    amount: u64,
) -> Vec<u8> {
    let mut data = Vec::with_capacity(9);
    data.push(0x02);
    data.extend_from_slice(&amount.to_le_bytes());
    token_invoke_payload(&[*mint_id, *recipient_idcom], &data)
}

/// Build the payload for transferring (or renouncing) the mint authority
/// (`SetAuthority`, `0x05`). Only the current authority may sign it. Pass
/// `new_authority = [0u8; 32]` ([`token_runtime::RENOUNCED_AUTHORITY`]) to
/// permanently freeze supply.
pub fn build_set_authority_payload(mint_id: &[u8; 32], new_authority: &[u8; 32]) -> Vec<u8> {
    token_invoke_payload(&[*mint_id, *new_authority], &[0x05])
}

/// Build the payload for setting token metadata (`SetMetadata`, `0x06`).
///
/// Public metadata updates cannot set `verified`; that flag is reserved for a
/// future governance/registry verifier path.
pub fn build_set_metadata_payload(
    mint_id: &[u8; 32],
    update_authority: &[u8; 32],
    symbol: &str,
    name: &str,
    uri: &str,
) -> Vec<u8> {
    let symbol = symbol.as_bytes();
    let name = name.as_bytes();
    let uri = uri.as_bytes();
    let mut data = Vec::with_capacity(7 + symbol.len() + name.len() + uri.len());
    data.push(0x06);
    data.extend_from_slice(&(symbol.len() as u16).to_le_bytes());
    data.extend_from_slice(&(name.len() as u16).to_le_bytes());
    data.extend_from_slice(&(uri.len() as u16).to_le_bytes());
    data.extend_from_slice(symbol);
    data.extend_from_slice(name);
    data.extend_from_slice(uri);
    token_invoke_payload(&[*mint_id, *update_authority], &data)
}

/// Build the payload for marking a token verified / unverified
/// (`SetVerified`, `0x07`). Only the governance-configured token verification
/// authority may sign it; issuers cannot self-certify.
pub fn build_set_verified_payload(mint_id: &[u8; 32], verified: bool) -> Vec<u8> {
    token_invoke_payload(&[*mint_id], &[0x07, u8::from(verified)])
}

/// Build `CreateCollection` (`0x00`) for [`NFT_PROGRAM_ID`]. `seed` is the seed of [`user_collection_id`], or the
/// DiscoveryID of a Vadar SA2 collection.
pub fn build_nft_create_collection_payload(
    collection_id: &[u8; 32],
    seed: &[u8; 32],
    standard: u8,
    flags: u16,
    name: &str,
    symbol: &str,
    base_uri: &str,
) -> Vec<u8> {
    let name_b = name.as_bytes();
    let symbol_b = symbol.as_bytes();
    let uri_b = base_uri.as_bytes();
    let mut data = Vec::with_capacity(9 + name_b.len() + symbol_b.len() + uri_b.len());
    data.push(0x00);
    data.push(standard);
    data.extend_from_slice(&flags.to_le_bytes());
    data.extend_from_slice(&(name_b.len() as u16).to_le_bytes());
    data.extend_from_slice(&(symbol_b.len() as u16).to_le_bytes());
    data.extend_from_slice(&(uri_b.len() as u16).to_le_bytes());
    data.extend_from_slice(name_b);
    data.extend_from_slice(symbol_b);
    data.extend_from_slice(uri_b);
    nft_invoke_payload(&[*collection_id, *seed], &data)
}

/// Build `MintUnique` (`0x10`).
pub fn build_nft_mint_unique_payload(
    collection_id: &[u8; 32],
    to_idcom: &[u8; 32],
    item_flags: u8,
    uri: &str,
    content_commitment: &[u8; 32],
    kind: &str,
) -> Vec<u8> {
    let uri_b = uri.as_bytes();
    let kind_b = kind.as_bytes();
    let mut data = Vec::with_capacity(4 + uri_b.len() + 32 + 1 + kind_b.len());
    data.push(0x10);
    data.push(item_flags);
    data.extend_from_slice(&(uri_b.len() as u16).to_le_bytes());
    data.extend_from_slice(uri_b);
    data.extend_from_slice(content_commitment);
    data.push(kind_b.len() as u8);
    data.extend_from_slice(kind_b);
    nft_invoke_payload(&[*collection_id, *to_idcom], &data)
}

/// True when `payload` is an NFT `MintUnique` of a VA-DAR SA2 sealed mnemonic,
/// or an atomic batch with such a call (batches do not nest).
///
/// Used by RPC surfaces that must not re-publish the envelope (eth `input`,
/// receipts, public NFT payload reads). Wire: `0x20` SVM invoke → NFT program → ix `0x12`.
pub fn is_vadar_sa2_mint_payload(payload: &[u8]) -> bool {
    if let Some(calls) = crate::atomic_batch::calls(payload) {
        return calls.iter().any(|call| is_vadar_sa2_mint_call(call));
    }
    is_vadar_sa2_mint_call(payload)
}

/// [`is_vadar_sa2_mint_payload`] for a payload that is not an atomic batch.
fn is_vadar_sa2_mint_call(payload: &[u8]) -> bool {
    if payload.len() < 34 || payload[0] != OP_SVM_INVOKE {
        return false;
    }
    if payload[1..33] != NFT_PROGRAM_ID {
        return false;
    }
    matches!(payload.get(invoke_data_start(payload, true)).copied(), Some(0x12))
}

/// Where an SVM invoke's instruction data starts: after the account count byte
/// and the account metas, 33 bytes each when the count byte carries
/// [`INVOKE_META_FLAGS_BIT`] and 32 otherwise, as the executor parses them.
/// Reading every count as 32-byte entries (`flagged_metas` false, the layout
/// before the 2026-11-21 rules) found no envelope in a flagged mint, which
/// then paid no storage fee and escaped the SA2 redaction.
fn invoke_data_start(payload: &[u8], flagged_metas: bool) -> usize {
    let count = payload[33];
    if flagged_metas && count & super::engine::INVOKE_META_FLAGS_BIT != 0 {
        34 + usize::from(count & 0x7f) * 33
    } else {
        34 + usize::from(count) * 32
    }
}

/// Envelope byte length inside a native `MintUniqueEncrypted` payload.
///
/// Used to charge size-based storage fees before execution. Returns `None`
/// when the payload is not a well-formed encrypted mint (those txs pay only
/// the flat native fee).
pub fn encrypted_mint_envelope_len(tx: &ace_runtime::types::transaction::Transaction) -> Option<usize> {
    // An atomic batch pays for the envelopes of all its encrypted mints.
    if let Some(calls) = crate::atomic_batch::calls(&tx.payload) {
        return calls
            .iter()
            .filter_map(|call| encrypted_mint_envelope_len(&crate::atomic_batch::call_tx(tx, call)))
            .reduce(usize::saturating_add);
    }
    let payload = &tx.payload;
    if payload.len() < 34 || payload[0] != OP_SVM_INVOKE {
        return None;
    }
    if payload[1..33] != NFT_PROGRAM_ID {
        return None;
    }
    let data = payload.get(invoke_data_start(payload, true)..)?;
    if !matches!(data.first().copied(), Some(0x11 | 0x12)) || data.len() < 5 {
        return None;
    }
    let uri_len = u16::from_le_bytes(data[3..5].try_into().ok()?) as usize;
    let mut cursor = 5usize.checked_add(uri_len)?.checked_add(32)?;
    let kind_len = *data.get(cursor)? as usize;
    cursor = cursor.checked_add(1)?;
    if data.len() < cursor.checked_add(kind_len)?.checked_add(4)? {
        return None;
    }
    cursor += kind_len;
    let env_len = u32::from_le_bytes(data.get(cursor..cursor + 4)?.try_into().ok()?) as usize;
    cursor = cursor.checked_add(4)?;
    if data.len() != cursor.checked_add(env_len)? {
        return None;
    }
    Some(env_len)
}

/// What a graph record costs in state beyond the instruction that created it.
/// `serde_json` stores each `[u8; 32]` as a decimal array of up to 128
/// characters and each `u128` as up to 39, against 32 and 16 bytes on the
/// wire, and the field names are stored too. Measured worst case over a
/// minimal document, a maximal document and a maximal edge: 768 bytes
/// (`the_storage_surcharge_covers_what_a_graph_write_stores` pins it).
const GRAPH_STORAGE_OVERHEAD_BYTES: u64 = 1024;
const NFT_COLLECTION_STORAGE_OVERHEAD_BYTES: u64 = 256;
const NFT_MINT_STORAGE_OVERHEAD_BYTES: u64 = 640;

/// Deterministic bytes of permanent state an SVM write is charged for before
/// execution. Covers the graph write instructions, NFT collection and mint
/// writes, and the envelope length a burn declares it will delete. Transfer
/// does not move those bytes. Non-SVM payloads are zero.
pub fn native_storage_surcharge_bytes_for_payload(payload: &[u8]) -> u64 {
    if payload.len() < 34 || payload[0] != OP_SVM_INVOKE {
        return 0;
    }
    let Some(data) = payload.get(invoke_data_start(payload, true)..) else {
        return 0;
    };
    let opcode = data.first().copied().unwrap_or(0);
    if payload[1..33] == GRAPH_PROGRAM_ID {
        // Only the instructions that add a record. UpdateDocumentStatus
        // (0x11), RevokeEdge (0x21) and ReleasePledge (0x31) rewrite one in
        // place, so they add no permanent state and this surcharge, which
        // prices permanent state, does not apply to them.
        let adds_record = matches!(opcode, 0x00 | 0x10 | 0x20 | 0x30 | 0x32);
        return if adds_record {
            (data.len() as u64).saturating_add(GRAPH_STORAGE_OVERHEAD_BYTES)
        } else {
            0
        };
    }
    if payload[1..33] == NFT_PROGRAM_ID {
        return match opcode {
            0x00 => (data.len() as u64).saturating_add(NFT_COLLECTION_STORAGE_OVERHEAD_BYTES),
            0x10 | 0x11 | 0x12 => {
                (data.len() as u64).saturating_add(NFT_MINT_STORAGE_OVERHEAD_BYTES)
            }
            // The declared length is what execution deletes. Cap it at the
            // largest envelope a mint can store, so an oversized declaration
            // cannot price itself past that.
            0x22 => {
                if data.len() < 21 {
                    0
                } else {
                    let declared = u32::from_le_bytes(data[17..21].try_into().unwrap()) as u64;
                    declared.min(nft_runtime::MAX_ONCHAIN_ENVELOPE_BYTES as u64)
                }
            }
            _ => 0,
        };
    }
    0
}

/// Permanent-state surcharge bytes for `tx`, summing every call in an atomic batch.
pub fn native_storage_surcharge_bytes(
    tx: &ace_runtime::types::transaction::Transaction,
) -> u64 {
    if let Some(calls) = crate::atomic_batch::calls(&tx.payload) {
        return calls.iter().fold(0u64, |total, call| {
            let call_tx = crate::atomic_batch::call_tx(tx, call);
            total.saturating_add(native_storage_surcharge_bytes_for_payload(
                &call_tx.payload,
            ))
        });
    }
    native_storage_surcharge_bytes_for_payload(&tx.payload)
}

pub fn native_storage_surcharge_fee(
    tx: &ace_runtime::types::transaction::Transaction,
) -> u64 {
    native_storage_surcharge_bytes(tx)
        .saturating_mul(crate::nft_runtime::ENVELOPE_STORAGE_FEE_PER_BYTE)
}

pub fn native_storage_surcharge_fee_for_payload(payload: &[u8]) -> u64 {
    native_storage_surcharge_bytes_for_payload(payload)
        .saturating_mul(crate::nft_runtime::ENVELOPE_STORAGE_FEE_PER_BYTE)
}

/// Build `MintUniqueEncrypted` (`0x11`) — on-chain envelope ≤ 512 KiB, hybrid v3.
pub fn build_nft_mint_unique_encrypted_payload(
    collection_id: &[u8; 32],
    to_idcom: &[u8; 32],
    item_flags: u8,
    uri: &str,
    content_commitment: &[u8; 32],
    commitment_binds: u8,
    kind: &str,
    envelope: &[u8],
) -> Vec<u8> {
    let uri_b = uri.as_bytes();
    let kind_b = kind.as_bytes();
    let mut data = Vec::with_capacity(5 + uri_b.len() + 32 + 1 + kind_b.len() + 4 + envelope.len());
    data.push(0x11);
    data.push(item_flags);
    data.push(commitment_binds);
    data.extend_from_slice(&(uri_b.len() as u16).to_le_bytes());
    data.extend_from_slice(uri_b);
    data.extend_from_slice(content_commitment);
    data.push(kind_b.len() as u8);
    data.extend_from_slice(kind_b);
    data.extend_from_slice(&(envelope.len() as u32).to_le_bytes());
    data.extend_from_slice(envelope);
    nft_invoke_payload(&[*collection_id, *to_idcom], &data)
}

/// Build `MintUnique` sealed VA-DAR SA2 blob (`0x12`). Wire matches `0x11`.
pub fn build_nft_mint_unique_vadar_sa2_payload(
    collection_id: &[u8; 32],
    to_idcom: &[u8; 32],
    item_flags: u8,
    uri: &str,
    content_commitment: &[u8; 32],
    kind: &str,
    envelope: &[u8],
) -> Vec<u8> {
    let uri_b = uri.as_bytes();
    let kind_b = kind.as_bytes();
    let mut data = Vec::with_capacity(5 + uri_b.len() + 32 + 1 + kind_b.len() + 4 + envelope.len());
    data.push(0x12);
    data.push(item_flags);
    data.push(nft_runtime::COMMITMENT_BINDS_ENVELOPE);
    data.extend_from_slice(&(uri_b.len() as u16).to_le_bytes());
    data.extend_from_slice(uri_b);
    data.extend_from_slice(content_commitment);
    data.push(kind_b.len() as u8);
    data.extend_from_slice(kind_b);
    data.extend_from_slice(&(envelope.len() as u32).to_le_bytes());
    data.extend_from_slice(envelope);
    nft_invoke_payload(&[*collection_id, *to_idcom], &data)
}

/// Build `Transfer` (`0x20`).
pub fn build_nft_transfer_payload(
    collection_id: &[u8; 32],
    to_idcom: &[u8; 32],
    token_id: u128,
) -> Vec<u8> {
    let mut data = Vec::with_capacity(17);
    data.push(0x20);
    data.extend_from_slice(&token_id.to_le_bytes());
    nft_invoke_payload(&[*collection_id, *to_idcom], &data)
}

/// Build `Burn` (`0x22`). `cleared_bytes` is the stored envelope length;
/// execution rejects the burn before deleting anything when it does not match.
pub fn build_nft_burn_payload(
    collection_id: &[u8; 32],
    token_id: u128,
    cleared_bytes: u32,
) -> Vec<u8> {
    let mut data = Vec::with_capacity(21);
    data.push(0x22);
    data.extend_from_slice(&token_id.to_le_bytes());
    data.extend_from_slice(&cleared_bytes.to_le_bytes());
    nft_invoke_payload(&[*collection_id], &data)
}

// ── System Program ──

/// Top-level Allocate/Assign: only the caller's own account. A missing owner
/// slot reads as SystemProgram, so accepting any system-owned account let a
/// stranger assign built-in program accounts or another user's account.
fn require_self(caller: &AccountId, account: &[u8; 32]) -> Result<(), String> {
    if caller.as_bytes() == account {
        return Ok(());
    }
    Err("account must be the caller's own account".into())
}

/// Handles native transfers and account creation.
///
/// Instructions:
/// - `0x00` Transfer: `accounts[0]=recipient`, `data[1..9]=amount(u64 LE)`
/// - `0x01` CreateAccount: refused (see the match arm)
/// - `0x02` Allocate: `accounts[0]=account`, `data[1..9]=space(u64 LE)`
/// - `0x03` Assign: `accounts[0]=account`, `data[1..33]=owner_program_id`
pub struct SystemProgram;

impl SvmProgram for SystemProgram {
    fn program_id(&self) -> [u8; 32] {
        SYSTEM_PROGRAM_ID
    }
    fn name(&self) -> &str {
        "SystemProgram"
    }

    fn execute(
        &self,
        state: &mut StateTree,
        caller: &AccountId,
        accounts: &[[u8; 32]],
        data: &[u8],
    ) -> Result<Vec<StateChange>, String> {
        if data.is_empty() {
            return Err("empty instruction data".into());
        }

        match data[0] {
            0x00 => {
                // Transfer
                if accounts.is_empty() {
                    return Err("transfer: missing recipient".into());
                }
                if data.len() < 9 {
                    return Err("transfer: data too short".into());
                }
                let amount = u64::from_le_bytes(data[1..9].try_into().unwrap());
                let to = AccountId::from_bytes(accounts[0]);
                ace_engine::transfer::transfer(state, caller, &to, amount, None)
                    .map_err(|e| e.to_string())
            }
            // CreateAccount is refused: a native account is created only by the
            // native CreateAccount with its ZK-ACE proof. This one took any id
            // without its holder's signature, so it could claim the id of a
            // pending CreateAccount or overwrite an archived stub.
            0x01 => Err("create_account: native accounts are created by CreateAccount with a ZK-ACE proof".into()),
            0x02 => {
                if accounts.is_empty() || data.len() < 9 {
                    return Err("allocate: missing args".into());
                }
                require_self(caller, &accounts[0])?;
                let space = u64::from_le_bytes(data[1..9].try_into().unwrap()) as usize;
                account_data::allocate(state, &accounts[0], space)
            }
            0x03 => {
                if accounts.is_empty() || data.len() < 33 {
                    return Err("assign: missing args".into());
                }
                let mut owner = [0u8; 32];
                owner.copy_from_slice(&data[1..33]);
                require_self(caller, &accounts[0])?;
                account_data::assign(state, &accounts[0], &owner)
            }
            other => Err(format!("SystemProgram: unknown instruction 0x{other:02x}")),
        }
    }
}

// ── Token Program ──

/// Runtime token program shared by SPL and ERC-20 compatibility layers.
///
/// Instructions:
/// - `0x00` CreateMint: `accounts[0]=mint_id`, `data[1]=decimals`, `data[2..34]=seed`;
///   `mint_id` must equal [`user_mint_id`]`(caller, seed)`
/// - `0x01` MintToOwner: `accounts[0]=mint_id, accounts[1]=owner_idcom`, `data[1..9]=amount`
/// - `0x02` TransferOwnerBalance: `accounts[0]=mint_id, accounts[1]=recipient_idcom`, `data[1..9]=amount`
/// - `0x03` Approve: `accounts[0]=mint_id, accounts[1]=spender_idcom`, `data[1..9]=amount`
/// - `0x04` TransferFrom: `accounts[0]=mint_id, accounts[1]=owner_idcom, accounts[2]=recipient_idcom`, `data[1..9]=amount`
/// - `0x05` SetAuthority: `accounts[0]=mint_id, accounts[1]=new_authority`
/// - `0x06` SetMetadata: `accounts[0]=mint_id, accounts[1]=update_authority`, `data[1..]=symbol/name/uri`
/// - `0x10` RegisterTokenAccount: `accounts[0]=token_account, accounts[1]=mint_id, accounts[2]=owner_sol_pubkey`
/// - `0x11` SplTransfer: `accounts[0]=source_token_account, accounts[1]=dest_token_account, accounts[2]=authority_pubkey`, `data[1..9]=amount`
/// - `0x12` SplTransferChecked: `accounts[0]=source_token_account, accounts[1]=mint_id, accounts[2]=dest_token_account, accounts[3]=authority_pubkey`, `data[1..9]=amount, data[9]=decimals`
/// - `0x13` SplTransferWithAta: `accounts[0]=source_token_account, accounts[1]=dest_token_account, accounts[2]=authority_pubkey, accounts[3]=dest_owner_pubkey`, `data[1..9]=amount`
/// - `0x14` SplTransferCheckedWithAta: `accounts[0]=source_token_account, accounts[1]=mint_id, accounts[2]=dest_token_account, accounts[3]=authority_pubkey, accounts[4]=dest_owner_pubkey`, `data[1..9]=amount, data[9]=decimals`
/// - `0x15` EnsureTokenAccount: `accounts[0]=token_account, accounts[1]=mint_id, accounts[2]=owner_sol_pubkey`
pub struct TokenProgram;

impl SvmProgram for TokenProgram {
    fn program_id(&self) -> [u8; 32] {
        TOKEN_PROGRAM_ID
    }
    fn name(&self) -> &str {
        "TokenProgram"
    }

    fn execute(
        &self,
        state: &mut StateTree,
        caller: &AccountId,
        accounts: &[[u8; 32]],
        data: &[u8],
    ) -> Result<Vec<StateChange>, String> {
        if data.is_empty() {
            return Err("empty instruction data".into());
        }

        let mut state_changes = Vec::new();
        if let Some(change) = token_runtime::ensure_token_program_account(state) {
            state_changes.push(change);
        }

        match data[0] {
            // CreateMint
            0x00 => {
                if accounts.is_empty() || data.len() < 34 {
                    return Err("create_mint: missing args".into());
                }
                let seed: [u8; 32] = data[2..34].try_into().unwrap();
                if accounts[0] != user_mint_id(caller.as_bytes(), &seed) {
                    return Err("create_mint: mint id must be user_mint_id(caller, seed)".into());
                }
                // The caller becomes the mint authority
                let mut changes =
                    token_runtime::create_mint(state, &accounts[0], data[1], caller.as_bytes())?;
                state_changes.append(&mut changes);
                Ok(state_changes)
            }
            // MintToOwner
            0x01 => {
                if accounts.len() < 2 || data.len() < 9 {
                    return Err("mint_to: missing args".into());
                }
                let amount = u64::from_le_bytes(data[1..9].try_into().unwrap());
                let mut changes = token_runtime::mint_to_owner(
                    state,
                    &accounts[0],
                    &accounts[1],
                    amount,
                    caller,
                )?;
                state_changes.append(&mut changes);
                Ok(state_changes)
            }
            // Transfer owner balance
            0x02 => {
                if accounts.len() < 2 || data.len() < 9 {
                    return Err("token_transfer: missing args".into());
                }
                let amount = u64::from_le_bytes(data[1..9].try_into().unwrap());
                let recipient = AccountId::from_bytes(accounts[1]);
                let mut changes = token_runtime::transfer_between_owners(
                    state,
                    &accounts[0],
                    caller,
                    &recipient,
                    amount,
                )?;
                state_changes.append(&mut changes);
                Ok(state_changes)
            }
            // Approve
            0x03 => {
                if accounts.len() < 2 || data.len() < 9 {
                    return Err("approve: missing args".into());
                }
                let spender = AccountId::from_bytes(accounts[1]);
                let amount = u64::from_le_bytes(data[1..9].try_into().unwrap());
                let mut changes =
                    token_runtime::set_allowance(state, &accounts[0], caller, &spender, amount)?;
                state_changes.append(&mut changes);
                Ok(state_changes)
            }
            // TransferFrom
            0x04 => {
                if accounts.len() < 3 || data.len() < 9 {
                    return Err("transfer_from: missing args".into());
                }
                let owner = AccountId::from_bytes(accounts[1]);
                let recipient = AccountId::from_bytes(accounts[2]);
                let amount = u64::from_le_bytes(data[1..9].try_into().unwrap());
                let mut changes = token_runtime::transfer_from(
                    state,
                    &accounts[0],
                    caller,
                    &owner,
                    &recipient,
                    amount,
                )?;
                state_changes.append(&mut changes);
                Ok(state_changes)
            }
            // SetAuthority: `accounts[0]=mint_id`, `accounts[1]=new_authority`.
            // Pass the all-zero authority to renounce (freeze supply forever).
            // Only the current mint authority (caller) may invoke this.
            0x05 => {
                if accounts.len() < 2 {
                    return Err("set_authority: missing args".into());
                }
                let mut changes =
                    token_runtime::set_mint_authority(state, &accounts[0], &accounts[1], caller)?;
                state_changes.append(&mut changes);
                Ok(state_changes)
            }
            // SetMetadata: `accounts[0]=mint_id`, `accounts[1]=update_authority`.
            0x06 => {
                if accounts.len() < 2 || data.len() < 7 {
                    return Err("set_metadata: missing args".into());
                }
                let symbol_len = u16::from_le_bytes(data[1..3].try_into().unwrap()) as usize;
                let name_len = u16::from_le_bytes(data[3..5].try_into().unwrap()) as usize;
                let uri_len = u16::from_le_bytes(data[5..7].try_into().unwrap()) as usize;
                let expected = 7 + symbol_len + name_len + uri_len;
                if data.len() != expected {
                    return Err("set_metadata: malformed lengths".into());
                }
                let symbol_start = 7;
                let name_start = symbol_start + symbol_len;
                let uri_start = name_start + name_len;
                let symbol = std::str::from_utf8(&data[symbol_start..name_start])
                    .map_err(|_| "set_metadata: symbol is not UTF-8")?;
                let name = std::str::from_utf8(&data[name_start..uri_start])
                    .map_err(|_| "set_metadata: name is not UTF-8")?;
                let uri = std::str::from_utf8(&data[uri_start..expected])
                    .map_err(|_| "set_metadata: uri is not UTF-8")?;
                let mut changes = token_runtime::set_token_metadata(
                    state,
                    &accounts[0],
                    symbol,
                    name,
                    uri,
                    &accounts[1],
                    caller,
                )?;
                state_changes.append(&mut changes);
                Ok(state_changes)
            }
            // SetVerified: `accounts[0]=mint_id`, `data[1]=verified(0|1)`.
            // Gated by the governance-configured verification authority.
            0x07 => {
                if accounts.is_empty() || data.len() < 2 {
                    return Err("set_verified: missing args".into());
                }
                let verified = data[1] != 0;
                let mut changes =
                    token_runtime::set_token_verified(state, &accounts[0], verified, caller)?;
                state_changes.append(&mut changes);
                Ok(state_changes)
            }
            // RegisterTokenAccount
            0x10 => {
                if accounts.len() < 3 {
                    return Err("register_token_account: missing args".into());
                }
                let owner_idcom = ace_runtime::crypto::legacy_idcom_solana(&accounts[2]);
                let mut changes = token_runtime::register_token_account(
                    state,
                    &accounts[0],
                    &accounts[1],
                    &accounts[2],
                    &owner_idcom,
                )?;
                state_changes.append(&mut changes);
                Ok(state_changes)
            }
            // SplTransfer
            0x11 => {
                if accounts.len() < 3 || data.len() < 9 {
                    return Err("spl_transfer: missing args".into());
                }
                let source = token_runtime::get_token_account_meta(state, &accounts[0])
                    .ok_or("unknown source token account")?;
                let destination = token_runtime::get_token_account_meta(state, &accounts[1])
                    .ok_or("unknown destination token account")?;
                if source.mint != destination.mint {
                    return Err("token account mint mismatch".into());
                }
                // Verify the authenticated caller owns the source account.
                // accounts[2] is untrusted user input — we must check the caller's
                // identity commitment against the on-chain owner_idcom.
                if *caller != AccountId::from_bytes(source.owner_idcom) {
                    return Err("spl transfer: caller does not own the source account".into());
                }
                let amount = u64::from_le_bytes(data[1..9].try_into().unwrap());
                let mut changes = token_runtime::transfer_between_owners(
                    state,
                    &source.mint,
                    &AccountId::from_bytes(source.owner_idcom),
                    &AccountId::from_bytes(destination.owner_idcom),
                    amount,
                )?;
                state_changes.append(&mut changes);
                Ok(state_changes)
            }
            // SplTransferChecked
            0x12 => {
                if accounts.len() < 4 || data.len() < 10 {
                    return Err("spl_transfer_checked: missing args".into());
                }
                let source = token_runtime::get_token_account_meta(state, &accounts[0])
                    .ok_or("unknown source token account")?;
                let destination = token_runtime::get_token_account_meta(state, &accounts[2])
                    .ok_or("unknown destination token account")?;
                if source.mint != accounts[1] || destination.mint != accounts[1] {
                    return Err("token account mint mismatch".into());
                }
                // Verify authenticated caller owns the source account
                if *caller != AccountId::from_bytes(source.owner_idcom) {
                    return Err(
                        "spl transfer checked: caller does not own the source account".into(),
                    );
                }
                let mint = token_runtime::get_mint_meta(state, &accounts[1])
                    .ok_or("mint does not exist")?;
                if data[9] != mint.decimals {
                    return Err("spl transfer checked decimals mismatch".into());
                }
                let amount = u64::from_le_bytes(data[1..9].try_into().unwrap());
                let mut changes = token_runtime::transfer_between_owners(
                    state,
                    &accounts[1],
                    &AccountId::from_bytes(source.owner_idcom),
                    &AccountId::from_bytes(destination.owner_idcom),
                    amount,
                )?;
                state_changes.append(&mut changes);
                Ok(state_changes)
            }
            // SplTransferWithAta
            0x13 => {
                if accounts.len() < 4 || data.len() < 9 {
                    return Err("spl_transfer_with_ata: missing args".into());
                }
                let source = token_runtime::get_token_account_meta(state, &accounts[0])
                    .ok_or("unknown source token account")?;
                // Verify authenticated caller owns the source account
                if *caller != AccountId::from_bytes(source.owner_idcom) {
                    return Err(
                        "spl transfer with ata: caller does not own the source account".into(),
                    );
                }
                let destination_meta = if let Some(meta) =
                    token_runtime::get_token_account_meta(state, &accounts[1])
                {
                    if meta.mint != source.mint || meta.owner_sol_pubkey != accounts[3] {
                        return Err("destination token account metadata mismatch".into());
                    }
                    meta
                } else {
                    let expected_ata =
                        token_runtime::derive_associated_token_address(&accounts[3], &source.mint);
                    if expected_ata != accounts[1] {
                        return Err("destination token account is not the expected ATA".into());
                    }
                    let owner_idcom = ace_runtime::crypto::legacy_idcom_solana(&accounts[3]);
                    let mut create_changes = token_runtime::ensure_registered_token_account(
                        state,
                        &accounts[1],
                        &source.mint,
                        &accounts[3],
                        &owner_idcom,
                    )?;
                    state_changes.append(&mut create_changes);
                    token_runtime::get_token_account_meta(state, &accounts[1])
                        .ok_or("failed to create destination token account")?
                };
                let amount = u64::from_le_bytes(data[1..9].try_into().unwrap());
                let mut changes = token_runtime::transfer_between_owners(
                    state,
                    &source.mint,
                    &AccountId::from_bytes(source.owner_idcom),
                    &AccountId::from_bytes(destination_meta.owner_idcom),
                    amount,
                )?;
                state_changes.append(&mut changes);
                Ok(state_changes)
            }
            // SplTransferCheckedWithAta
            0x14 => {
                if accounts.len() < 5 || data.len() < 10 {
                    return Err("spl_transfer_checked_with_ata: missing args".into());
                }
                let source = token_runtime::get_token_account_meta(state, &accounts[0])
                    .ok_or("unknown source token account")?;
                // Verify authenticated caller owns the source account
                if *caller != AccountId::from_bytes(source.owner_idcom) {
                    return Err(
                        "spl transfer checked with ata: caller does not own the source account"
                            .into(),
                    );
                }
                if source.mint != accounts[1] {
                    return Err("source token account mint mismatch".into());
                }
                let mint = token_runtime::get_mint_meta(state, &accounts[1])
                    .ok_or("mint does not exist")?;
                if data[9] != mint.decimals {
                    return Err("spl transfer checked decimals mismatch".into());
                }
                let destination_meta = if let Some(meta) =
                    token_runtime::get_token_account_meta(state, &accounts[2])
                {
                    if meta.mint != accounts[1] || meta.owner_sol_pubkey != accounts[4] {
                        return Err("destination token account metadata mismatch".into());
                    }
                    meta
                } else {
                    let expected_ata =
                        token_runtime::derive_associated_token_address(&accounts[4], &accounts[1]);
                    if expected_ata != accounts[2] {
                        return Err("destination token account is not the expected ATA".into());
                    }
                    let owner_idcom = ace_runtime::crypto::legacy_idcom_solana(&accounts[4]);
                    let mut create_changes = token_runtime::ensure_registered_token_account(
                        state,
                        &accounts[2],
                        &accounts[1],
                        &accounts[4],
                        &owner_idcom,
                    )?;
                    state_changes.append(&mut create_changes);
                    token_runtime::get_token_account_meta(state, &accounts[2])
                        .ok_or("failed to create destination token account")?
                };
                let amount = u64::from_le_bytes(data[1..9].try_into().unwrap());
                let mut changes = token_runtime::transfer_between_owners(
                    state,
                    &accounts[1],
                    &AccountId::from_bytes(source.owner_idcom),
                    &AccountId::from_bytes(destination_meta.owner_idcom),
                    amount,
                )?;
                state_changes.append(&mut changes);
                Ok(state_changes)
            }
            // EnsureTokenAccount
            0x15 => {
                if accounts.len() < 3 {
                    return Err("ensure_token_account: missing args".into());
                }
                let owner_idcom = ace_runtime::crypto::legacy_idcom_solana(&accounts[2]);
                let mut changes = token_runtime::ensure_registered_token_account(
                    state,
                    &accounts[0],
                    &accounts[1],
                    &accounts[2],
                    &owner_idcom,
                )?;
                state_changes.append(&mut changes);
                Ok(state_changes)
            }
            other => Err(format!("TokenProgram: unknown instruction 0x{other:02x}")),
        }
    }
}

// ── NFT Program ──

/// Native Unique721 NFT program (Phase 1).
///
/// Instructions:
/// - `0x00` CreateCollection: `accounts[0]=collection_id, accounts[1]=seed`; `collection_id` must equal
///   [`user_collection_id`]`(caller, seed)`, or [`nft_runtime::vadar_sa2_collection_id`]`(caller, seed)` with
///   `seed` the DiscoveryID and `caller` the owner bound into the collection id
/// - `0x10` MintUnique: `accounts[0]=collection_id, accounts[1]=to_idcom`
/// - `0x11` MintUniqueEncrypted: same accounts; on-chain hybrid-v3 envelope
/// - `0x12` MintUnique VA-DAR SA2 blob: same wire as `0x11`; passphrase-sealed mnemonic
/// - `0x20` Transfer: `accounts[0]=collection_id, accounts[1]=to_idcom`, `data[1..17]=token_id`
/// - `0x22` Burn: `accounts[0]=collection_id`, `data[1..17]=token_id`, `data[17..21]=cleared envelope bytes`
pub struct NftProgram;

impl SvmProgram for NftProgram {
    fn program_id(&self) -> [u8; 32] {
        NFT_PROGRAM_ID
    }
    fn name(&self) -> &str {
        "NftProgram"
    }

    fn execute(
        &self,
        state: &mut StateTree,
        caller: &AccountId,
        accounts: &[[u8; 32]],
        data: &[u8],
    ) -> Result<Vec<StateChange>, String> {
        if data.is_empty() {
            return Err("empty instruction data".into());
        }

        let mut state_changes = Vec::new();
        if let Some(change) = nft_runtime::ensure_nft_program_account(state) {
            state_changes.push(change);
        }

        match data[0] {
            0x00 => {
                if accounts.len() < 2 || data.len() < 10 {
                    return Err("create_collection: missing args".into());
                }
                if accounts[0] != user_collection_id(caller.as_bytes(), &accounts[1])
                    && accounts[0]
                        != nft_runtime::vadar_sa2_collection_id(caller.as_bytes(), &accounts[1])
                {
                    return Err(
                        "create_collection: collection id must be user_collection_id(caller, seed) or vadar_sa2_collection_id(caller, discovery_id)"
                            .into(),
                    );
                }
                let standard = data[1];
                let flags = u16::from_le_bytes(data[2..4].try_into().unwrap());
                let name_len = u16::from_le_bytes(data[4..6].try_into().unwrap()) as usize;
                let symbol_len = u16::from_le_bytes(data[6..8].try_into().unwrap()) as usize;
                let uri_len = u16::from_le_bytes(data[8..10].try_into().unwrap()) as usize;
                let expected = 10 + name_len + symbol_len + uri_len;
                if data.len() != expected {
                    return Err("create_collection: malformed lengths".into());
                }
                let name_start = 10;
                let symbol_start = name_start + name_len;
                let uri_start = symbol_start + symbol_len;
                let name = std::str::from_utf8(&data[name_start..symbol_start])
                    .map_err(|_| "create_collection: name is not UTF-8")?;
                let symbol = std::str::from_utf8(&data[symbol_start..uri_start])
                    .map_err(|_| "create_collection: symbol is not UTF-8")?;
                let base_uri = std::str::from_utf8(&data[uri_start..expected])
                    .map_err(|_| "create_collection: base_uri is not UTF-8")?;
                let mut changes = nft_runtime::create_collection(
                    state,
                    &accounts[0],
                    caller.as_bytes(),
                    standard,
                    flags,
                    name,
                    symbol,
                    base_uri,
                )?;
                state_changes.append(&mut changes);
                Ok(state_changes)
            }
            0x10 => {
                if accounts.len() < 2 || data.len() < 4 {
                    return Err("mint_unique: missing args".into());
                }
                let item_flags = data[1];
                let uri_len = u16::from_le_bytes(data[2..4].try_into().unwrap()) as usize;
                let mut cursor = 4;
                if data.len() < cursor + uri_len + 32 + 1 {
                    return Err("mint_unique: truncated".into());
                }
                let uri = std::str::from_utf8(&data[cursor..cursor + uri_len])
                    .map_err(|_| "mint_unique: uri is not UTF-8")?;
                cursor += uri_len;
                let mut commitment = [0u8; 32];
                commitment.copy_from_slice(&data[cursor..cursor + 32]);
                cursor += 32;
                let kind_len = data[cursor] as usize;
                cursor += 1;
                if data.len() != cursor + kind_len {
                    return Err("mint_unique: malformed kind".into());
                }
                let kind = std::str::from_utf8(&data[cursor..cursor + kind_len])
                    .map_err(|_| "mint_unique: kind is not UTF-8")?;
                let (_tid, mut changes) = nft_runtime::mint_unique(
                    state,
                    &accounts[0],
                    &accounts[1],
                    caller,
                    item_flags,
                    uri,
                    &commitment,
                    kind,
                )?;
                state_changes.append(&mut changes);
                Ok(state_changes)
            }
            0x11 => {
                if accounts.len() < 2 || data.len() < 5 {
                    return Err("mint_unique_encrypted: missing args".into());
                }
                let item_flags = data[1];
                let commitment_binds = data[2];
                let uri_len = u16::from_le_bytes(data[3..5].try_into().unwrap()) as usize;
                let mut cursor = 5;
                if data.len() < cursor + uri_len + 32 + 1 {
                    return Err("mint_unique_encrypted: truncated".into());
                }
                let uri = std::str::from_utf8(&data[cursor..cursor + uri_len])
                    .map_err(|_| "mint_unique_encrypted: uri is not UTF-8")?;
                cursor += uri_len;
                let mut commitment = [0u8; 32];
                commitment.copy_from_slice(&data[cursor..cursor + 32]);
                cursor += 32;
                let kind_len = data[cursor] as usize;
                cursor += 1;
                if data.len() < cursor + kind_len + 4 {
                    return Err("mint_unique_encrypted: truncated kind/envelope".into());
                }
                let kind = std::str::from_utf8(&data[cursor..cursor + kind_len])
                    .map_err(|_| "mint_unique_encrypted: kind is not UTF-8")?;
                cursor += kind_len;
                let env_len =
                    u32::from_le_bytes(data[cursor..cursor + 4].try_into().unwrap()) as usize;
                cursor += 4;
                if data.len() != cursor + env_len {
                    return Err("mint_unique_encrypted: envelope length mismatch".into());
                }
                let envelope = &data[cursor..cursor + env_len];
                let (_tid, mut changes) = nft_runtime::mint_unique_encrypted(
                    state,
                    &accounts[0],
                    &accounts[1],
                    caller,
                    item_flags,
                    uri,
                    &commitment,
                    commitment_binds,
                    kind,
                    envelope,
                )?;
                state_changes.append(&mut changes);
                Ok(state_changes)
            }
            0x12 => {
                if accounts.len() < 2 || data.len() < 5 {
                    return Err("mint_unique_vadar_sa2: missing args".into());
                }
                let item_flags = data[1];
                let uri_len = u16::from_le_bytes(data[3..5].try_into().unwrap()) as usize;
                let mut cursor = 5;
                if data.len() < cursor + uri_len + 32 + 1 {
                    return Err("mint_unique_vadar_sa2: truncated".into());
                }
                let uri = std::str::from_utf8(&data[cursor..cursor + uri_len])
                    .map_err(|_| "mint_unique_vadar_sa2: uri is not UTF-8")?;
                cursor += uri_len;
                let mut commitment = [0u8; 32];
                commitment.copy_from_slice(&data[cursor..cursor + 32]);
                cursor += 32;
                let kind_len = data[cursor] as usize;
                cursor += 1;
                if data.len() < cursor + kind_len + 4 {
                    return Err("mint_unique_vadar_sa2: truncated kind/envelope".into());
                }
                let kind = std::str::from_utf8(&data[cursor..cursor + kind_len])
                    .map_err(|_| "mint_unique_vadar_sa2: kind is not UTF-8")?;
                cursor += kind_len;
                let env_len =
                    u32::from_le_bytes(data[cursor..cursor + 4].try_into().unwrap()) as usize;
                cursor += 4;
                if data.len() != cursor + env_len {
                    return Err("mint_unique_vadar_sa2: envelope length mismatch".into());
                }
                let envelope = &data[cursor..cursor + env_len];
                let (_tid, mut changes) = nft_runtime::mint_unique_vadar_sa2(
                    state,
                    &accounts[0],
                    &accounts[1],
                    caller,
                    item_flags,
                    uri,
                    &commitment,
                    kind,
                    envelope,
                )?;
                state_changes.append(&mut changes);
                Ok(state_changes)
            }
            0x20 => {
                if accounts.len() < 2 || data.len() < 17 {
                    return Err("nft_transfer: missing args".into());
                }
                let token_id = u128::from_le_bytes(data[1..17].try_into().unwrap());
                let mut changes = nft_runtime::transfer_unique(
                    state,
                    &accounts[0],
                    token_id,
                    &accounts[1],
                    caller,
                )?;
                state_changes.append(&mut changes);
                Ok(state_changes)
            }
            0x22 => {
                if accounts.is_empty() || data.len() < 21 {
                    return Err("nft_burn: missing args".into());
                }
                let token_id = u128::from_le_bytes(data[1..17].try_into().unwrap());
                let declared = u32::from_le_bytes(data[17..21].try_into().unwrap()) as u64;
                let mut changes =
                    nft_runtime::burn_unique(state, &accounts[0], token_id, caller, declared)?;
                state_changes.append(&mut changes);
                Ok(state_changes)
            }
            other => Err(format!("NftProgram: unknown instruction 0x{other:02x}")),
        }
    }
}

#[cfg(test)]
mod payload_builder_tests {
    use super::*;

    /// Decode a `0x20` token-invoke payload the same way `SvmEngine` does, so
    /// the builder and executor stay in lock-step.
    fn decode(payload: &[u8]) -> (Vec<[u8; 32]>, Vec<u8>) {
        assert_eq!(payload[0], OP_SVM_INVOKE);
        assert_eq!(&payload[1..33], &TOKEN_PROGRAM_ID);
        let num_accounts = payload[33] as usize;
        let mut accounts = Vec::with_capacity(num_accounts);
        for i in 0..num_accounts {
            let start = 34 + i * 32;
            let mut acct = [0u8; 32];
            acct.copy_from_slice(&payload[start..start + 32]);
            accounts.push(acct);
        }
        let data = payload[34 + num_accounts * 32..].to_vec();
        (accounts, data)
    }

    fn decode_nft(payload: &[u8]) -> (Vec<[u8; 32]>, Vec<u8>) {
        assert_eq!(payload[0], OP_SVM_INVOKE);
        assert_eq!(&payload[1..33], &NFT_PROGRAM_ID);
        let num_accounts = payload[33] as usize;
        let mut accounts = Vec::with_capacity(num_accounts);
        for i in 0..num_accounts {
            let start = 34 + i * 32;
            let mut acct = [0u8; 32];
            acct.copy_from_slice(&payload[start..start + 32]);
            accounts.push(acct);
        }
        let data = payload[34 + num_accounts * 32..].to_vec();
        (accounts, data)
    }

    #[test]
    fn create_mint_payload_round_trips() {
        let creator = [0x11u8; 32];
        let seed = [0x22u8; 32];
        let (mint, payload) = build_create_mint_payload(&creator, &seed, 6);
        assert_eq!(mint, user_mint_id(&creator, &seed));
        let (accounts, data) = decode(&payload);
        assert_eq!(accounts, vec![mint]);
        assert_eq!(data[..2], [0x00, 6]);
        assert_eq!(data[2..], seed);
    }

    /// Nobody can create a mint at an id not bound to them
    /// (e.g. a deterministic bridge or LP mint id).
    #[test]
    fn create_mint_rejects_ids_not_bound_to_caller() {
        let mut state = StateTree::new();
        let caller = AccountId::from_bytes([0x11; 32]);
        let squat = [0x99u8; 32];
        let mut data = vec![0x00, 6];
        data.extend_from_slice(&[0x22; 32]);
        assert!(TokenProgram.execute(&mut state, &caller, &[squat], &data).is_err());
        assert!(token_runtime::get_mint_meta(&state, &squat).is_none());

        let mint = user_mint_id(caller.as_bytes(), &[0x22; 32]);
        TokenProgram.execute(&mut state, &caller, &[mint], &data).unwrap();
        assert!(token_runtime::get_mint_meta(&state, &mint).is_some());
        // Another caller with the same seed gets a different id.
        let other = AccountId::from_bytes([0x33; 32]);
        assert!(TokenProgram.execute(&mut state, &other, &[mint], &data).is_err());
    }

    #[test]
    fn mint_to_payload_round_trips() {
        let mint = [0x22u8; 32];
        let owner = [0x33u8; 32];
        let (accounts, data) = decode(&build_mint_to_payload(&mint, &owner, 1_000));
        assert_eq!(accounts, vec![mint, owner]);
        assert_eq!(data[0], 0x01);
        assert_eq!(u64::from_le_bytes(data[1..9].try_into().unwrap()), 1_000);
    }

    #[test]
    fn set_authority_payload_round_trips() {
        let mint = [0x22u8; 32];
        let renounce = [0u8; 32];
        let (accounts, data) = decode(&build_set_authority_payload(&mint, &renounce));
        assert_eq!(accounts, vec![mint, renounce]);
        assert_eq!(data, vec![0x05]);
    }

    #[test]
    fn set_metadata_payload_round_trips() {
        let mint = [0x22u8; 32];
        let authority = [0x44u8; 32];
        let (accounts, data) = decode(&build_set_metadata_payload(
            &mint,
            &authority,
            "HFIP",
            "HFI Pay",
            "ipfs://metadata",
        ));
        assert_eq!(accounts, vec![mint, authority]);
        assert_eq!(data[0], 0x06);
        let symbol_len = u16::from_le_bytes(data[1..3].try_into().unwrap()) as usize;
        let name_len = u16::from_le_bytes(data[3..5].try_into().unwrap()) as usize;
        let uri_len = u16::from_le_bytes(data[5..7].try_into().unwrap()) as usize;
        assert_eq!(&data[7..7 + symbol_len], b"HFIP");
        assert_eq!(&data[7 + symbol_len..7 + symbol_len + name_len], b"HFI Pay");
        assert_eq!(
            &data[7 + symbol_len + name_len..7 + symbol_len + name_len + uri_len],
            b"ipfs://metadata"
        );
    }

    #[test]
    fn set_verified_payload_round_trips() {
        let mint = [0x22u8; 32];
        let (accounts, data) = decode(&build_set_verified_payload(&mint, true));
        assert_eq!(accounts, vec![mint]);
        assert_eq!(data, vec![0x07, 0x01]);
        let (_, data_off) = decode(&build_set_verified_payload(&mint, false));
        assert_eq!(data_off, vec![0x07, 0x00]);
    }

    #[test]
    fn nft_create_collection_payload_round_trips() {
        let col = [0x77u8; 32];
        let seed = [0x78u8; 32];
        let (accounts, data) = decode_nft(&build_nft_create_collection_payload(
            &col, &seed, 0, 0x0007, "Msgs", "MSG", "",
        ));
        assert_eq!(accounts, vec![col, seed]);
        assert_eq!(data[0], 0x00);
        assert_eq!(data[1], 0);
        assert_eq!(u16::from_le_bytes(data[2..4].try_into().unwrap()), 0x0007);
    }

    /// A collection id is bound to the account that creates it, so nobody can take (or front-run) the id of a
    /// collection another account derives for itself, including a Vadar SA2 collection for a DiscoveryID.
    #[test]
    fn create_collection_accepts_only_an_id_bound_to_its_creator() {
        let mut state = StateTree::new();
        let owner = AccountId::from_bytes([0x01; 32]);
        let squatter = AccountId::from_bytes([0x02; 32]);
        let seed = [0x33u8; 32];
        let id = user_collection_id(owner.as_bytes(), &seed);
        let create = |state: &mut StateTree, caller: &AccountId, id: [u8; 32], seed: [u8; 32]| {
            let (accounts, data) =
                decode_nft(&build_nft_create_collection_payload(&id, &seed, 0, 0, "Mail", "MAIL", ""));
            NftProgram.execute(state, caller, &accounts, &data)
        };

        let err = create(&mut state, &squatter, id, seed).unwrap_err();
        assert!(err.contains("user_collection_id"), "{err}");
        assert!(nft_runtime::get_collection(&state, &id).is_none());
        assert!(create(&mut state, &owner, id, seed).is_ok());
        assert!(nft_runtime::get_collection(&state, &id).is_some());

        let discovery = [0x44u8; 32];
        let vadar = nft_runtime::vadar_sa2_collection_id(owner.as_bytes(), &discovery);
        assert!(create(&mut state, &squatter, vadar, discovery).is_err());
        assert!(nft_runtime::get_collection(&state, &vadar).is_none());
        assert!(create(&mut state, &owner, vadar, discovery).is_ok());
    }

    #[test]
    fn native_storage_surcharge_prices_graph_and_nft_writes() {
        let schema = crate::graph::builtin_schema_by_name("ace", "invoice", 1).unwrap();
        let graph_doc = crate::graph::build_create_document_payload(
            &schema.schema_id,
            schema.schema_version,
            &schema.schema_hash,
            &[0x11u8; 32],
            &[0x12u8; 32],
            "invoice",
            "VAT-123",
            "INV-1",
            "USD",
            1_000,
            800,
            1_700_000_000,
            1_700_086_400,
            &[0u8; 32],
            "ace://invoice/INV-1",
        )
        .1;
        assert!(native_storage_surcharge_fee_for_payload(&graph_doc) > 0);

        let nft_mint = build_nft_mint_unique_payload(
            &[0x21u8; 32],
            &[0x22u8; 32],
            0,
            "",
            &[0u8; 32],
            "",
        );
        assert!(native_storage_surcharge_fee_for_payload(&nft_mint) > 0);

        let encrypted = build_nft_mint_unique_encrypted_payload(
            &[0x21u8; 32],
            &[0x22u8; 32],
            0,
            "",
            &[0u8; 32],
            0,
            "",
            &[0xABu8; 100],
        );
        assert!(
            native_storage_surcharge_fee_for_payload(&encrypted)
                > nft_runtime::envelope_storage_fee(100)
        );

        let transfer = build_nft_transfer_payload(&[0x21u8; 32], &[0x22u8; 32], 0);
        assert_eq!(native_storage_surcharge_fee_for_payload(&transfer), 0);
        let burn = build_nft_burn_payload(&[0x21u8; 32], 7, 200);
        assert_eq!(
            native_storage_surcharge_fee_for_payload(&burn),
            nft_runtime::envelope_storage_fee(200)
        );
        let short = build_nft_burn_payload(&[0x21u8; 32], 7, 1);
        assert_eq!(
            native_storage_surcharge_fee_for_payload(&short),
            nft_runtime::envelope_storage_fee(1)
        );
        assert_eq!(native_storage_surcharge_fee_for_payload(&[0x01; 40]), 0);

        let batch = ace_engine::TransactionOp::AtomicBatch {
            nonce: 0,
            calls: vec![graph_doc.clone(), nft_mint.clone()],
        }
        .encode();
        assert_eq!(
            native_storage_surcharge_bytes(&fee_tx(&batch, 1)),
            native_storage_surcharge_bytes_for_payload(&graph_doc)
                + native_storage_surcharge_bytes_for_payload(&nft_mint)
        );
    }

    /// SystemProgram CreateAccount is refused, so it cannot take an id without
    /// its holder or overwrite an archived stub.
    #[test]
    fn system_program_does_not_create_accounts() {
        let mut state = StateTree::new();
        let caller = AccountId::from_bytes([0x01; 32]);
        let victim = [0x02u8; 32];
        assert!(SystemProgram.execute(&mut state, &caller, &[victim], &[0x01]).is_err());
        assert!(!state.contains(&AccountId::from_bytes(victim)));
    }

    #[test]
    fn encrypted_mint_envelope_len_matches_builder() {
        let col = [0x71u8; 32];
        let to = [0x72u8; 32];
        let envelope = vec![0xABu8; 210_000];
        let payload = build_nft_mint_unique_encrypted_payload(
            &col,
            &to,
            1,
            "ace://file/doc.pdf",
            &[0xCDu8; 32],
            0,
            "pdf",
            &envelope,
        );
        assert_eq!(encrypted_mint_envelope_len(&fee_tx(&payload, 1)), Some(210_000));
        assert_eq!(
            nft_runtime::envelope_storage_fee(210_000),
            210_000 * nft_runtime::ENVELOPE_STORAGE_FEE_PER_BYTE
        );
        assert_eq!(encrypted_mint_envelope_len(&fee_tx(&[0x01, 0, 0], 1)), None);
        let sa2_env = {
            let mut e = vec![0x01, 0x01];
            e.extend_from_slice(&[0u8; 12]);
            e.extend_from_slice(&[1u8; 16]);
            e
        };
        let sa2_payload = build_nft_mint_unique_vadar_sa2_payload(
            &col,
            &to,
            1,
            "ace://vadar/recovery",
            &[0xCDu8; 32],
            "vadar-sa2",
            &sa2_env,
        );
        assert_eq!(
            encrypted_mint_envelope_len(&fee_tx(&sa2_payload, 1)),
            Some(sa2_env.len())
        );
        assert!(is_vadar_sa2_mint_payload(&sa2_payload));
        assert!(!is_vadar_sa2_mint_payload(&payload));

        // The same mints with flagged 33-byte account metas, which the executor
        // accepts, are charged and redacted the same way, on the testnet
        // too, which applies the 2026-11-21 rules from genesis.
        let flagged = flag_metas(&payload);
        assert_eq!(encrypted_mint_envelope_len(&fee_tx(&flagged, 1)), Some(210_000));
        assert_eq!(encrypted_mint_envelope_len(&fee_tx(&flagged, 122_766)), Some(210_000));
        assert!(is_vadar_sa2_mint_payload(&flag_metas(&sa2_payload)));

        // An SA2 mint inside an atomic batch is detected too.
        let batch = |calls: Vec<Vec<u8>>| ace_engine::TransactionOp::AtomicBatch { nonce: 3, calls }.encode();
        assert!(is_vadar_sa2_mint_payload(&batch(vec![payload.clone(), sa2_payload.clone()])));
        assert!(is_vadar_sa2_mint_payload(&batch(vec![flag_metas(&sa2_payload)])));
        assert!(!is_vadar_sa2_mint_payload(&batch(vec![payload.clone(), flagged.clone()])));
    }

    fn fee_tx(payload: &[u8], chain_id: u32) -> ace_runtime::types::transaction::Transaction {
        use ace_runtime::types::attestation::{Attestation, Domain};
        ace_runtime::types::transaction::Transaction::new(
            payload.to_vec(),
            Attestation {
                obj_hash: [0u8; 32],
                idcom: [0u8; 32],
                domain: Domain::new(chain_id, 1),
                context_tag: [0u8; 16],
                credential: ace_runtime::crypto::TaggedSignature::ed25519([0u8; 64]),
            },
        )
    }

    /// Re-encode an invoke's account metas in the flagged 33-byte layout.
    fn flag_metas(payload: &[u8]) -> Vec<u8> {
        let n = usize::from(payload[33]);
        let mut out = payload[..33].to_vec();
        out.push(super::super::engine::INVOKE_META_FLAGS_BIT | payload[33]);
        for i in 0..n {
            out.extend_from_slice(&payload[34 + i * 32..34 + (i + 1) * 32]);
            out.push(0);
        }
        out.extend_from_slice(&payload[34 + n * 32..]);
        out
    }
}
