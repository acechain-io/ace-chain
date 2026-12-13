//! Parallel transaction scheduler.
//!
//! Builds conflict-free batches from a transaction list and executes
//! each batch in parallel using rayon. Batches run sequentially to
//! preserve block-level determinism.

use std::collections::{HashMap, HashSet};

use ace_model::account::AccountId;
use ace_model::state_tree::StateTree;
use ace_runtime::types::transaction::Transaction;
use sha2::{Digest, Sha256};

/// Derive the per-market ACE Liquid book account from a 32-byte market id.
///
/// Must stay byte-for-byte identical to `ace_liquid::state::market_book_id`
/// (domain `"ace-liquid:book:v1:"`). Duplicated here because `ace-liquid`
/// depends on `ace-n-vm`, so this crate cannot depend on it in return.
fn ace_liquid_book_account(market_id: &[u8; 32]) -> AccountId {
    let mut hasher = Sha256::new();
    hasher.update(b"ace-liquid:book:v1:");
    hasher.update(market_id);
    let result = hasher.finalize();
    let mut id = [0u8; 32];
    id.copy_from_slice(&result);
    AccountId::from_bytes(id)
}

/// The extracted write set for a single transaction.
#[derive(Debug, Clone)]
pub enum WriteSet {
    /// Known, finite set of accounts this transaction writes.
    Accounts(HashSet<AccountId>),
    /// Account metadata writes + fine-grained storage slot writes.
    ///
    /// Used for Token Program transfers so disjoint `(mint, owner)` balance
    /// slots can run in parallel without locking the whole ledger account.
    AccountsWithSlots {
        accounts: HashSet<AccountId>,
        slots: HashMap<AccountId, HashSet<[u8; 32]>>,
    },
    /// Unknown / unbounded write set — conflicts with everything.
    /// Used for EVM call (0x10) and EVM create (0x11).
    Global,
}

impl WriteSet {
    /// Check whether two write sets conflict (have any overlap).
    pub fn conflicts_with(&self, other: &WriteSet) -> bool {
        match (self, other) {
            (WriteSet::Global, _) | (_, WriteSet::Global) => true,
            (WriteSet::Accounts(a), WriteSet::Accounts(b)) => account_sets_overlap(a, b),
            (
                WriteSet::AccountsWithSlots {
                    accounts: a,
                    slots: sa,
                },
                WriteSet::AccountsWithSlots {
                    accounts: b,
                    slots: sb,
                },
            ) => account_sets_overlap(a, b) || slot_maps_overlap(sa, sb),
            (WriteSet::Accounts(a), WriteSet::AccountsWithSlots { accounts: b, slots })
            | (WriteSet::AccountsWithSlots { accounts: b, slots }, WriteSet::Accounts(a)) => {
                account_sets_overlap(a, b) || a.iter().any(|id| slots.contains_key(id))
            }
        }
    }

    /// Account ids whose metadata rows are declared written (excludes slot-only keys).
    pub fn account_meta_ids(&self) -> HashSet<AccountId> {
        match self {
            WriteSet::Accounts(a) | WriteSet::AccountsWithSlots { accounts: a, .. } => a.clone(),
            WriteSet::Global => HashSet::new(),
        }
    }

    /// All account ids touched at account-or-slot granularity (for shard routing).
    pub fn touched_account_ids(&self) -> HashSet<AccountId> {
        match self {
            WriteSet::Accounts(a) => a.clone(),
            WriteSet::AccountsWithSlots { accounts, slots } => {
                let mut out = accounts.clone();
                out.extend(slots.keys().copied());
                out
            }
            WriteSet::Global => HashSet::new(),
        }
    }
}

fn account_sets_overlap(a: &HashSet<AccountId>, b: &HashSet<AccountId>) -> bool {
    let (smaller, larger) = if a.len() <= b.len() { (a, b) } else { (b, a) };
    smaller.iter().any(|id| larger.contains(id))
}

fn slot_maps_overlap(
    a: &HashMap<AccountId, HashSet<[u8; 32]>>,
    b: &HashMap<AccountId, HashSet<[u8; 32]>>,
) -> bool {
    for (account, slots_a) in a {
        if let Some(slots_b) = b.get(account) {
            if slots_a.iter().any(|s| slots_b.contains(s)) {
                return true;
            }
        }
    }
    false
}

fn merge_write_set_union(union: WriteSet, ws: &WriteSet) -> WriteSet {
    match (union, ws) {
        (_, WriteSet::Global) | (WriteSet::Global, _) => WriteSet::Global,
        (WriteSet::Accounts(mut a), WriteSet::Accounts(b)) => {
            a.extend(b.iter().copied());
            WriteSet::Accounts(a)
        }
        (
            WriteSet::Accounts(a),
            WriteSet::AccountsWithSlots {
                accounts: b,
                slots: sb,
            },
        ) => {
            let mut accounts = a;
            accounts.extend(b.iter().copied());
            WriteSet::AccountsWithSlots {
                accounts,
                slots: sb.clone(),
            }
        }
        (
            WriteSet::AccountsWithSlots {
                mut accounts,
                slots,
            },
            WriteSet::Accounts(b),
        ) => {
            accounts.extend(b.iter().copied());
            WriteSet::AccountsWithSlots { accounts, slots }
        }
        (
            WriteSet::AccountsWithSlots {
                mut accounts,
                mut slots,
            },
            WriteSet::AccountsWithSlots {
                accounts: b,
                slots: sb,
            },
        ) => {
            accounts.extend(b.iter().copied());
            for (account, slot_set) in sb {
                slots
                    .entry(*account)
                    .or_default()
                    .extend(slot_set.iter().copied());
            }
            WriteSet::AccountsWithSlots { accounts, slots }
        }
    }
}

/// Merge a parallel worker's local state back into `main_state` for `tx`.
///
/// For `WriteSet::Accounts`, only declared
/// accounts (and their contract storage) are copied; for `Global`, the whole
/// tree is replaced (scheduler should isolate Global txs in singleton batches).
pub fn merge_write_set(
    main_state: &mut ace_model::state_tree::StateTree,
    local_state: &ace_model::state_tree::StateTree,
    tx: &Transaction,
) {
    merge_write_set_with_state(main_state, local_state, tx, None)
}

/// Like [`merge_write_set`], but uses the same state-aware write-set extraction
/// as [`build_batches_with_state`] so EVM `0x12` precise sets merge correctly.
pub fn merge_write_set_with_state(
    main_state: &mut ace_model::state_tree::StateTree,
    local_state: &ace_model::state_tree::StateTree,
    tx: &Transaction,
    schedule_state: Option<&StateTree>,
) {
    let ws = extract_write_set_with_state(tx, schedule_state);
    merge_extracted_write_set(main_state, local_state, &ws);
}

/// Merge using a precomputed write set (avoids re-borrow issues at call sites).
pub fn merge_extracted_write_set(
    main_state: &mut ace_model::state_tree::StateTree,
    local_state: &ace_model::state_tree::StateTree,
    ws: &WriteSet,
) {
    match ws {
        WriteSet::Accounts(accounts) => {
            for account_id in accounts {
                merge_account_row(main_state, local_state, account_id);
            }
        }
        WriteSet::AccountsWithSlots { accounts, slots } => {
            for account_id in accounts {
                merge_account_row(main_state, local_state, account_id);
            }
            for (account_id, declared_slots) in slots {
                // Slot-only accounts (e.g. token program ledger) may be created
                // by `ensure_*` during execute — copy the row if local has it.
                if !accounts.contains(account_id) {
                    if let Some(acct) = local_state.get(account_id) {
                        main_state.insert(acct.clone());
                    }
                }
                merge_storage_slots(main_state, local_state, account_id, Some(declared_slots));
            }
        }
        WriteSet::Global => {
            *main_state = local_state.clone();
            main_state.end_storage_write_log();
        }
    }
}

/// Merge one account's metadata row, then only dirty (or fallback full) storage.
fn merge_account_row(main_state: &mut StateTree, local_state: &StateTree, account_id: &AccountId) {
    match local_state.get(account_id) {
        Some(acct) => {
            if local_state
                .storage_write_log()
                .is_some_and(|log| log.wiped(account_id))
            {
                // Storage was cleared and the account re-created in this tx.
                main_state.remove(account_id);
            }
            main_state.insert(acct.clone());
            merge_storage_slots(main_state, local_state, account_id, None);
        }
        None => {
            main_state.remove(account_id);
        }
    }
}

/// Copy storage from `local_state` into `main_state`.
///
/// - Prefer the per-transaction write log (see
///   [`StateTree::begin_storage_write_log`]): the block-level dirty set also
///   carries earlier batches' slots, and copying those would write this
///   clone's stale values over same-batch merges.
/// - Else use `dirty_storage_slots` (covers owner-mint index writes
///   that transfers may touch beyond the declared balance slots).
/// - If dirty tracking is absent (`None`):
///   - with `only_slots`: copy those declared slots
///   - without: full storage copy (compatibility for trees that never recorded dirty keys)
fn merge_storage_slots(
    main_state: &mut StateTree,
    local_state: &StateTree,
    account_id: &AccountId,
    only_slots: Option<&HashSet<[u8; 32]>>,
) {
    if let Some(log) = local_state.storage_write_log() {
        if let Some(slots) = log.slots(account_id) {
            for slot in slots {
                let value = local_state.get_storage(account_id, slot);
                main_state.set_storage(account_id, *slot, value);
            }
        }
        return;
    }
    match local_state.dirty_storage_slots(account_id) {
        Some(dirty) if !dirty.is_empty() => {
            for slot in dirty {
                let value = local_state.get_storage(account_id, slot);
                main_state.set_storage(account_id, *slot, value);
            }
        }
        Some(_) => {
            // Dirty tracking present but empty: metadata-only, skip storage.
        }
        None => {
            if let Some(declared) = only_slots {
                for slot in declared {
                    let value = local_state.get_storage(account_id, slot);
                    main_state.set_storage(account_id, *slot, value);
                }
            } else if let Some(storage) = local_state.get_account_storage(account_id) {
                for (slot, value) in storage {
                    main_state.set_storage(account_id, *slot, *value);
                }
            }
        }
    }
}

/// Length-prefixed AMM framing: `[opcode][u32 le body_len][body…]`.
///
/// Duplicated structurally from `ace-defi::amm_wire` (that crate depends on
/// `ace-n-vm`). Used only to keep AMM create (`0x21`) on the Global/serial
/// path without pulling ace-defi into this crate.
fn is_amm_length_framed(payload: &[u8]) -> bool {
    const MAX_AMM_PAYLOAD: usize = 64 * 1024;
    if payload.len() < 5 {
        return false;
    }
    let len = u32::from_le_bytes(payload[1..5].try_into().unwrap()) as usize;
    len <= MAX_AMM_PAYLOAD && payload.len() == 5 + len
}

/// Length-prefixed Bitcoin system framing: `[opcode][u32 le body_len][body…]`, the
/// rule of `ace-defi::wire::is_length_prefixed_bitcoin_system_payload` (duplicated
/// structurally, as for [`is_amm_length_framed`]). Opcode `0x20` in this framing is
/// `OP_BITCOIN_VAULT_ROTATION`, which only the serial path executes.
fn is_bitcoin_system_length_framed(payload: &[u8]) -> bool {
    const MAX_BITCOIN_SYSTEM_BODY: usize = 1_000_000;
    if payload.len() < 5 {
        return false;
    }
    let len = u32::from_le_bytes(payload[1..5].try_into().unwrap()) as usize;
    len > 0 && len <= MAX_BITCOIN_SYSTEM_BODY && payload.len() == 5 + len
}

/// Extract the write set for a transaction from its payload (no state context).
///
/// EVM transfers (`0x12`) stay Global here; use [`extract_write_set_with_state`]
/// at schedule time for precise packing.
pub fn extract_write_set(tx: &Transaction) -> WriteSet {
    extract_write_set_with_state(tx, None)
}

/// State-aware write-set extraction. With `state`, EVM `0x12` resolves the
/// 20-byte recipient via the live EVM index / legacy id into
/// `Accounts({sender, to})`.
pub fn extract_write_set_with_state(tx: &Transaction, state: Option<&StateTree>) -> WriteSet {
    // ZK authorization consumes a global replay-registry entry. Account-only
    // merges cannot preserve it, so isolate every ZK-authorized operation.
    if tx.is_zk_auth() {
        return WriteSet::Global;
    }
    if tx.payload.is_empty() {
        return WriteSet::Accounts(HashSet::new());
    }

    let sender = AccountId::from_bytes(tx.attestation.idcom);
    let opcode = tx.payload[0];

    match opcode {
        // 0x01: Native transfer [nonce:8 LE][to:32][amount:8 LE]
        0x01 => {
            let mut set = HashSet::new();
            set.insert(sender);
            let recipient_offset = if tx.payload.len() >= 49 { 9 } else { 1 };
            if tx.payload.len() >= recipient_offset + 32 {
                let mut to = [0u8; 32];
                to.copy_from_slice(&tx.payload[recipient_offset..recipient_offset + 32]);
                set.insert(AccountId::from_bytes(to));
            }
            WriteSet::Accounts(set)
        }
        // 0x02: Sponsored create account [nonce:8][id_com:32][credit:8][pubkey…]
        0x02 => {
            let mut set = HashSet::new();
            set.insert(sender);
            if tx.payload.len() >= 41 {
                let mut new_id = [0u8; 32];
                new_id.copy_from_slice(&tx.payload[9..41]);
                set.insert(AccountId::from_bytes(new_id));
            }
            WriteSet::Accounts(set)
        }
        // 0x10: EVM call — arbitrary bytecode, unknown write set
        // 0x11: EVM create — arbitrary init code, unknown write set
        0x10 | 0x11 => WriteSet::Global,
        // 0x12: EVM transfer [to:20][value:8 LE]
        0x12 => evm_transfer_write_set(sender, &tx.payload, state),
        // 0x13: OmniLiquid oAsset withdrawal — touches token ledger, bridge
        // withdrawal index, and reserve accounting.
        0x13 => WriteSet::Global,
        // 0x20: SVM invoke — extract ALL declared account keys for the write set.
        // Include both writable and read-only accounts because built-in programs
        // (SystemProgram, SPL Token) may internally modify accounts that the
        // caller declared as read-only (e.g., SPL Token debiting a source
        // account that is only marked as signer, not writable).  Over-declaring
        // the write set is safe (reduces parallelism slightly); under-declaring
        // causes data races.
        // Payload: [opcode:1][program_id:32][num_accounts:1][pubkey:32]...[data...]
        // Account entries are bare 32-byte keys (no per-account flags, no
        // data_len prefix); the trailing bytes after the account vector are the
        // raw instruction data. This must match the canonical wire format built
        // by `ace_rpc::raw_tx::solana_payload_invoke` and parsed by
        // `svm::engine::SvmEngine` — stepping any other stride mis-resolves
        // account boundaries and corrupts the write set.
        0x20 => {
            // A length-framed 0x20 is a Bitcoin vault rotation, not an SVM invoke: Global
            // keeps it on the serial path, as 0x21 does for AMM framing.
            if tx.payload.len() < 34 || is_bitcoin_system_length_framed(&tx.payload) {
                return WriteSet::Global;
            }
            let mut program_id = [0u8; 32];
            program_id.copy_from_slice(&tx.payload[1..33]);
            let mut set = HashSet::new();
            set.insert(sender);
            let mut cursor = 1 + 32; // skip opcode + program_id
            // High bit selects the flagged (v2) encoding: 33 bytes per account.
            let stride = if tx.payload[cursor] & crate::svm::engine::INVOKE_META_FLAGS_BIT != 0 {
                33
            } else {
                32
            };
            let num_accounts = (tx.payload[cursor] & 0x7f) as usize;
            cursor += 1;

            for _ in 0..num_accounts {
                if cursor + stride > tx.payload.len() {
                    break;
                }
                let mut pubkey = [0u8; 32];
                pubkey.copy_from_slice(&tx.payload[cursor..cursor + 32]);
                set.insert(AccountId::from_bytes(pubkey));
                cursor += stride;
            }

            if program_id == crate::svm::programs::TOKEN_PROGRAM_ID {
                return token_program_invoke_write_set(sender, set, &tx.payload, cursor);
            }
            if program_id == crate::svm::programs::NFT_PROGRAM_ID {
                set.insert(crate::nft_runtime::nft_program_account_id());
                return WriteSet::Accounts(set);
            }
            if program_id == crate::svm::programs::GRAPH_PROGRAM_ID {
                set.insert(crate::graph::graph_program_account_id());
                return WriteSet::Accounts(set);
            }
            if program_id == crate::svm::programs::SYSTEM_PROGRAM_ID {
                return WriteSet::Accounts(set);
            }
            // Custom SBPF: declared accounts → Accounts (+ token ledger for CPI).
            // Empty account list may still call ace_token_transfer → Global.
            if num_accounts == 0 {
                return WriteSet::Global;
            }
            // Execute loads bytecode from the program-id account that 0x25
            // deploy creates. Include it so deploy → invoke cannot share a
            // parallel batch (under-declaring races as `unknown program`).
            set.insert(AccountId::from_bytes(program_id));
            set.insert(crate::token_runtime::token_program_account_id());
            WriteSet::Accounts(set)
        }
        // 0x21: SVM/Solana transfer OR AMM create-pool (length-prefixed bincode).
        // AMM create must be Global so it stays on the serial path where
        // `ace_defi::is_amm_payload` (decode-gated) runs. Fixed-size transfer
        // layouts (41 / 49 bytes) stay Accounts.
        0x21 => {
            if is_amm_length_framed(&tx.payload) {
                WriteSet::Global
            } else {
                let mut set = HashSet::new();
                set.insert(sender);
                let recipient_offset = if tx.payload.len() >= 49 { 9 } else { 1 };
                if tx.payload.len() >= recipient_offset + 32 {
                    let mut to = [0u8; 32];
                    to.copy_from_slice(&tx.payload[recipient_offset..recipient_offset + 32]);
                    set.insert(AccountId::from_bytes(to));
                }
                WriteSet::Accounts(set)
            }
        }
        // 0x25: SVM SBPF deploy — creates program account under program_id.
        // Payload: [0x25][program_id:32][kind:u8][code…]
        // Outside AMM 0x21..=0x24 so serial node dispatch cannot swallow it.
        0x25 => {
            let mut set = HashSet::new();
            set.insert(sender);
            if tx.payload.len() >= 33 {
                let mut program_id = [0u8; 32];
                program_id.copy_from_slice(&tx.payload[1..33]);
                set.insert(AccountId::from_bytes(program_id));
            }
            WriteSet::Accounts(set)
        }
        // AMM wire (ace-defi): force Global so txs stay on the single-tx serial
        // path where `is_amm_payload` runs. Do not fold 0x21 here — that opcode
        // is shared with SVM transfer write-set extraction above.
        0x22 | 0x23 | 0x24 => WriteSet::Global,
        // 0x30: BVM transfer creates an entry in the global outpoint registry.
        0x30 => WriteSet::Global,
        // 0x31: BVM script_exec — only mutates sender's nonce
        0x31 => {
            let mut set = HashSet::new();
            set.insert(sender);
            WriteSet::Accounts(set)
        }
        // 0x32: BVM utxo_spend [nonce:8 LE][num_inputs:1][inputs...][num_outputs:1][outputs...]
        // 0x32: every successful spend creates outputs in the global registry.
        0x32 | 0x33 => WriteSet::Global,
        // 0x03: SetAuthPubkey — mutates sender's auth_pubkey / auth_keys + nonce
        // 0x04: AddAuthKey   — mutates sender's auth_keys + nonce
        0x03 | 0x04 => {
            let mut set = HashSet::new();
            set.insert(sender);
            WriteSet::Accounts(set)
        }
        // 0x05: CrossVmSettle — touches bridge, swap pool, and withdrawal state
        // 0x06..=0x0B: HFI Pay lifecycle — touches intent registry, recipient
        // indexes, deposit/destination balances, and sometimes nonce state.
        // 0x0D/0x0E: ACE DeFi bridge system transactions — touch bridge
        // registry, deposit/withdrawal markers, and wrapped-token balances.
        // 0x68: OP_RECEIVE_POLICY — writes the shared receive-policy system account.
        // 0x64: RegisterAddresses — mutates the global address uniqueness indexes.
        // 0x69: atomic cross-VM batch — its calls may touch any account or contract storage.
        // 0x6B: equivocation evidence — slashes a bond and writes the treasury marker.
        0x05 | 0x06..=0x0B | 0x0D | 0x0E | 0x60..=0x62 | 0x64 | 0x68 | 0x69 | 0x6B => WriteSet::Global,
        // Bitcoin peg and canonical representation state machines (0x15–0x1F).
        // SVM opcodes 0x20–0x2F are handled above — do not fold 0x20 into this range.
        // 0x43: founder bridge-admin (register / map / pause an already-known chain).
        0x15..=0x1F | 0x43 => WriteSet::Global,
        // 0x0F: ACE Liquid order book. place(0x02)/cancel(0x03) settle entirely
        // inside the per-market account, so they touch only {sender, market
        // book account} and run in parallel across markets. create/deposit/
        // withdraw bridge the shared token ledger → Global.
        0x0F => {
            const SUB_OFFSET: usize = 1;
            const MARKET_ID_OFFSET: usize = 10; // OP(1) + SUB(1) + nonce(8)
            if tx.payload.len() >= MARKET_ID_OFFSET + 32
                && matches!(tx.payload[SUB_OFFSET], 0x02 | 0x03)
            {
                let mut market_id = [0u8; 32];
                market_id.copy_from_slice(&tx.payload[MARKET_ID_OFFSET..MARKET_ID_OFFSET + 32]);
                let mut set = HashSet::new();
                set.insert(sender);
                set.insert(ace_liquid_book_account(&market_id));
                WriteSet::Accounts(set)
            } else {
                WriteSet::Global
            }
        }
        // 0x0C: ApproveValidator — native state only mutates sender nonce;
        // governance admission is applied sequentially by node.rs after execution.
        // 0x63: ExitValidator — same write-set shape (must not collide with 0x0E DeFi).
        // 0x65/0x66/0x67: BootstrapAdmit / BootstrapRecycle / Governance — same:
        // execution only charges the fee and burns the sender nonce.
        // 0x6A: RegisterKemKey — same; node.rs applies the registration to governance.
        0x0C | 0x63 | 0x65..=0x67 | 0x6A => {
            let mut set = HashSet::new();
            set.insert(sender);
            WriteSet::Accounts(set)
        }
        // 0x40–0x4F: TVM — unbounded write set, must not run in parallel
        0x40..=0x4F => WriteSet::Global,
        // 0x50–0x5F: Move VM.
        // Layout: [opcode:1][nonce:8][module_addr:32][module_name:32]
        //         [func_name_len:2][func_name:var][args_count:2][args:var]
        // For "transfer", args[0] is a 33-byte tagged address (tag:1 + addr:32).
        // We can extract sender+recipient without full parsing and allow parallelism.
        // Anything else (publish_module, unknown functions) falls back to Global.
        0x50..=0x5F => {
            // Minimum offset to reach func_name_len field: 1+8+32+32 = 73
            const FUNC_LEN_OFFSET: usize = 73;
            if tx.payload.len() < FUNC_LEN_OFFSET + 2 {
                return WriteSet::Global;
            }
            let func_name_len =
                u16::from_le_bytes([tx.payload[FUNC_LEN_OFFSET], tx.payload[FUNC_LEN_OFFSET + 1]])
                    as usize;
            let func_start = FUNC_LEN_OFFSET + 2;
            if tx.payload.len() < func_start + func_name_len {
                return WriteSet::Global;
            }
            let func_name = &tx.payload[func_start..func_start + func_name_len];
            if func_name == b"transfer" {
                // args layout after func_name: [args_count:2][tag:1][recipient:32]...
                let args_offset = func_start + func_name_len + 2; // skip args_count
                if tx.payload.len() >= args_offset + 1 + 32 {
                    let recipient_bytes: [u8; 32] = tx.payload
                        [args_offset + 1..args_offset + 1 + 32]
                        .try_into()
                        .unwrap();
                    let mut set = HashSet::new();
                    set.insert(sender);
                    set.insert(AccountId::from_bytes(recipient_bytes));
                    return WriteSet::Accounts(set);
                }
            }
            // token_transfer(recipient: Address, mint: Address, amount) moves a
            // sender balance on the shared ledger, like TransferOwnerBalance.
            if func_name == b"token_transfer" {
                let args = func_start + func_name_len + 2; // skip args_count
                let address_at = |at: usize| -> Option<[u8; 32]> {
                    (tx.payload.get(at) == Some(&0x05))
                        .then(|| tx.payload.get(at + 1..at + 33)?.try_into().ok())
                        .flatten()
                };
                if let (Some(recipient), Some(mint)) = (address_at(args), address_at(args + 33)) {
                    let to = AccountId::from_bytes(recipient);
                    return WriteSet::AccountsWithSlots {
                        accounts: [sender, to].into_iter().collect(),
                        slots: token_transfer_slots(&mint, &sender, &to, None),
                    };
                }
                return WriteSet::Global;
            }
            // publish_module and all other functions: conservative global lock
            WriteSet::Global
        }
        // Unknown opcodes: empty write set, will fail at execution
        _ => WriteSet::Accounts(HashSet::new()),
    }
}

/// A batch of transactions that can execute in parallel.
pub struct Batch {
    /// Indices into the original `&[Transaction]` slice.
    pub tx_indices: Vec<usize>,
    /// Union of all write sets in this batch (for fast conflict checking).
    write_set_union: WriteSet,
}

impl Batch {
    fn new() -> Self {
        Self {
            tx_indices: Vec::new(),
            write_set_union: WriteSet::Accounts(HashSet::new()),
        }
    }

    /// Try to add a transaction to this batch.
    /// Returns false if it conflicts with existing batch contents.
    fn try_add(&mut self, tx_idx: usize, ws: &WriteSet) -> bool {
        // Empty batch always accepts any tx.
        if !self.tx_indices.is_empty() && self.write_set_union.conflicts_with(ws) {
            return false;
        }
        self.tx_indices.push(tx_idx);
        self.write_set_union = merge_write_set_union(
            std::mem::replace(
                &mut self.write_set_union,
                WriteSet::Accounts(HashSet::new()),
            ),
            ws,
        );
        true
    }
}

/// Build conflict-free batches from a list of transactions.
///
/// Algorithm (greedy, single-pass):
/// - For each tx in order:
///   1. Determine earliest batch (must be after sender's previous tx for nonce ordering)
///   2. Try to add to earliest eligible batch with no write-set conflict
///   3. If none found, create a new batch
///
/// Invariant: tx ordering within each sender is preserved across batches.
pub fn build_batches(txs: &[Transaction]) -> Vec<Batch> {
    build_batches_with_state(txs, None)
}

/// Like [`build_batches`], but uses state-aware write sets (precise EVM `0x12`).
pub fn build_batches_with_state(txs: &[Transaction], state: Option<&StateTree>) -> Vec<Batch> {
    let write_sets: Vec<WriteSet> = txs
        .iter()
        .map(|tx| extract_write_set_with_state(tx, state))
        .collect();
    build_batches_from_write_sets(txs, &write_sets)
}

/// Like [`build_batches`], but with write sets the caller already computed
/// (`write_sets[i]` belongs to `txs[i]`). A caller that merges parallel results
/// must merge with these same write sets: recomputing them later against a
/// changed state can resolve a different set.
pub fn build_batches_from_write_sets(txs: &[Transaction], write_sets: &[WriteSet]) -> Vec<Batch> {
    let mut batches: Vec<Batch> = Vec::new();
    let mut sender_latest: HashMap<AccountId, usize> = HashMap::new();
    let mut account_latest: HashMap<AccountId, usize> = HashMap::new();
    // Latest batch that wrote any storage slot on an account (slot-scoped writes).
    let mut account_slot_latest: HashMap<AccountId, usize> = HashMap::new();
    let mut slot_latest: HashMap<(AccountId, [u8; 32]), usize> = HashMap::new();
    let mut global_latest: Option<usize> = None;

    for (i, tx) in txs.iter().enumerate() {
        let sender = AccountId::from_bytes(tx.attestation.idcom);
        let ws = &write_sets[i];

        // Earliest batch due to same-sender nonce ordering
        let mut earliest = sender_latest.get(&sender).map(|&b| b + 1).unwrap_or(0);
        earliest = earliest.max(global_latest.map(|b| b + 1).unwrap_or(0));
        match ws {
            WriteSet::Global => earliest = earliest.max(batches.len()),
            WriteSet::Accounts(accounts) => {
                for account in accounts {
                    if let Some(&batch) = account_latest.get(account) {
                        earliest = earliest.max(batch + 1);
                    }
                    if let Some(&batch) = account_slot_latest.get(account) {
                        earliest = earliest.max(batch + 1);
                    }
                }
            }
            WriteSet::AccountsWithSlots { accounts, slots } => {
                for account in accounts {
                    if let Some(&batch) = account_latest.get(account) {
                        earliest = earliest.max(batch + 1);
                    }
                    if let Some(&batch) = account_slot_latest.get(account) {
                        earliest = earliest.max(batch + 1);
                    }
                }
                for (account, slot_set) in slots {
                    if let Some(&batch) = account_latest.get(account) {
                        earliest = earliest.max(batch + 1);
                    }
                    for slot in slot_set {
                        if let Some(&batch) = slot_latest.get(&(*account, *slot)) {
                            earliest = earliest.max(batch + 1);
                        }
                    }
                }
            }
        }

        let mut placed = false;
        for batch_idx in earliest..batches.len() {
            if batches[batch_idx].try_add(i, ws) {
                sender_latest.insert(sender, batch_idx);
                placed = true;
                break;
            }
        }

        if !placed {
            let mut new_batch = Batch::new();
            new_batch.try_add(i, ws);
            sender_latest.insert(sender, batches.len());
            batches.push(new_batch);
        }
        let batch = sender_latest[&sender];
        match ws {
            WriteSet::Global => global_latest = Some(batch),
            WriteSet::Accounts(accounts) => {
                for account in accounts {
                    account_latest.insert(*account, batch);
                }
            }
            WriteSet::AccountsWithSlots { accounts, slots } => {
                for account in accounts {
                    account_latest.insert(*account, batch);
                }
                for (account, slot_set) in slots {
                    account_slot_latest.insert(*account, batch);
                    for slot in slot_set {
                        slot_latest.insert((*account, *slot), batch);
                    }
                }
            }
        }
    }

    batches
}

/// Resolve Token Program `0x20` invoke write sets.
///
/// Transfer / TransferFrom use slot-level locks on the shared ledger account so
/// disjoint `(mint, owner)` pairs can execute in parallel. Other opcodes keep
/// the whole `token_program_account_id()` in `Accounts` (serialize).
fn token_program_invoke_write_set(
    sender: AccountId,
    mut accounts_meta: HashSet<AccountId>,
    payload: &[u8],
    ix_data_offset: usize,
) -> WriteSet {
    accounts_meta.insert(sender);
    let ix = if ix_data_offset < payload.len() {
        &payload[ix_data_offset..]
    } else {
        &[]
    };
    if ix.is_empty() {
        accounts_meta.insert(crate::token_runtime::token_program_account_id());
        return WriteSet::Accounts(accounts_meta);
    }

    // Reconstruct declared account keys (already in accounts_meta) for layouts.
    // Payload: [0x20][program_id:32][num_accounts:1][pubkey:32]×N[ix...]
    let count_byte = payload.get(33).copied().unwrap_or(0);
    let stride = if count_byte & crate::svm::engine::INVOKE_META_FLAGS_BIT != 0 {
        33
    } else {
        32
    };
    let num_accounts = (count_byte & 0x7f) as usize;
    let mut declared = Vec::with_capacity(num_accounts);
    let mut cursor = 34;
    for _ in 0..num_accounts {
        if cursor + stride > payload.len() {
            break;
        }
        let mut key = [0u8; 32];
        key.copy_from_slice(&payload[cursor..cursor + 32]);
        declared.push(key);
        cursor += stride;
    }

    match ix[0] {
        // MintToOwner: supply, balance and owner-index updates. The declared
        // mint slot serializes supply changes per mint; SetAuthority stays on
        // the whole-ledger lock below.
        0x01 if declared.len() >= 2 => {
            let mint = declared[0];
            let owner = AccountId::from_bytes(declared[1]);
            release_mint_row(&mut accounts_meta, &mint, &[sender, owner]);
            let mut slots = token_transfer_slots(&mint, &owner, &owner, None);
            slots
                .entry(crate::token_runtime::token_program_account_id())
                .or_default()
                .insert(crate::token_runtime::token_mint_slot(&mint));
            WriteSet::AccountsWithSlots {
                accounts: accounts_meta,
                slots,
            }
        }
        // Approve writes only this owner's allowance for this spender.
        0x03 if declared.len() >= 2 => {
            let mint = declared[0];
            let spender = AccountId::from_bytes(declared[1]);
            release_mint_row(&mut accounts_meta, &mint, &[sender, spender]);
            let mut ledger_slots = HashSet::new();
            ledger_slots.insert(crate::token_runtime::token_allowance_slot(
                &mint, &sender, &spender,
            ));
            let mut slots = HashMap::new();
            slots.insert(
                crate::token_runtime::token_program_account_id(),
                ledger_slots,
            );
            WriteSet::AccountsWithSlots {
                accounts: accounts_meta,
                slots,
            }
        }
        // TransferOwnerBalance: accounts[0]=mint, accounts[1]=recipient
        0x02 if declared.len() >= 2 => {
            let mint = declared[0];
            let from = sender;
            let to = AccountId::from_bytes(declared[1]);
            release_mint_row(&mut accounts_meta, &mint, &[sender, to]);
            WriteSet::AccountsWithSlots {
                accounts: accounts_meta,
                slots: token_transfer_slots(&mint, &from, &to, None),
            }
        }
        // TransferFrom: accounts[0]=mint, accounts[1]=owner, accounts[2]=recipient
        0x04 if declared.len() >= 3 => {
            let mint = declared[0];
            let owner = AccountId::from_bytes(declared[1]);
            let to = AccountId::from_bytes(declared[2]);
            release_mint_row(&mut accounts_meta, &mint, &[sender, owner, to]);
            WriteSet::AccountsWithSlots {
                accounts: accounts_meta,
                slots: token_transfer_slots(&mint, &owner, &to, Some(&sender)),
            }
        }
        // Create / authority / metadata / SPL / CPI-adjacent: serialize on ledger.
        _ => {
            accounts_meta.insert(crate::token_runtime::token_program_account_id());
            WriteSet::Accounts(accounts_meta)
        }
    }
}

/// A mint id names token-ledger slots, not an account row these opcodes write.
///
/// Transfers only read the mint slot for existence, which changes solely via
/// CreateMint on the whole-ledger lock, so keeping the id in `accounts` would
/// serialize every transfer of a popular token for no conflict.
fn release_mint_row(accounts: &mut HashSet<AccountId>, mint: &[u8; 32], parties: &[AccountId]) {
    let mint = AccountId::from_bytes(*mint);
    if !parties.contains(&mint) {
        accounts.remove(&mint);
    }
}

/// Balance + conservative owner-mint index slots for a transfer.
///
/// Includes `count`/`pos` for both parties so `sync_owner_mint_index` races
/// (zero↔nonzero transitions) conflict without requiring live balances. When
/// `spender` is set (TransferFrom), also locks the allowance slot.
fn token_transfer_slots(
    mint: &[u8; 32],
    from: &AccountId,
    to: &AccountId,
    spender: Option<&AccountId>,
) -> HashMap<AccountId, HashSet<[u8; 32]>> {
    use crate::token_runtime::{
        token_allowance_slot, token_balance_slot, token_owner_mint_count_slot,
        token_owner_mint_pos_slot, token_program_account_id,
    };

    let program = token_program_account_id();
    let mut slots = HashSet::new();
    slots.insert(token_balance_slot(mint, from));
    slots.insert(token_balance_slot(mint, to));
    slots.insert(token_owner_mint_count_slot(from));
    slots.insert(token_owner_mint_count_slot(to));
    slots.insert(token_owner_mint_pos_slot(from, mint));
    slots.insert(token_owner_mint_pos_slot(to, mint));
    if let Some(spender) = spender {
        slots.insert(token_allowance_slot(mint, from, spender));
    }
    let mut map = HashMap::new();
    map.insert(program, slots);
    map
}

/// Resolve an EVM transfer write set. Without state (or malformed payload),
/// falls back to Global — never under-declare.
fn evm_transfer_write_set(
    sender: AccountId,
    payload: &[u8],
    state: Option<&StateTree>,
) -> WriteSet {
    // Payload: 0x12 || to[20] || value[8]
    if payload.len() < 1 + 20 + 8 {
        return WriteSet::Global;
    }
    let Some(state) = state else {
        return WriteSet::Global;
    };
    let mut to_evm = [0u8; 20];
    to_evm.copy_from_slice(&payload[1..21]);
    let Some(to) = state.resolve_evm_account_id(&to_evm) else {
        // Unresolved recipient: keep Global so scheduling stays conservative.
        return WriteSet::Global;
    };
    let mut set = HashSet::new();
    set.insert(sender);
    set.insert(to);
    WriteSet::Accounts(set)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ace_runtime::crypto::sig_algo::{SignatureAlgorithm, TaggedSignature};
    use ace_runtime::types::attestation::{Attestation, Domain};

    fn tx_with_opcode(opcode: u8) -> Transaction {
        tx_with_payload(vec![opcode], [7u8; 32])
    }

    #[test]
    fn flagged_invoke_metas_use_33_byte_stride() {
        // v2 invoke: count byte has the flags bit, each account is key + flags.
        let mut payload = vec![0x20];
        payload.extend_from_slice(&[0xAA; 32]); // custom program id
        payload.push(0x80 | 2);
        payload.extend_from_slice(&[0x11; 32]);
        payload.push(0x03);
        payload.extend_from_slice(&[0x22; 32]);
        payload.push(0x02);
        match extract_write_set(&tx_with_payload(payload, [7u8; 32])) {
            WriteSet::Accounts(set) => {
                assert!(set.contains(&AccountId::from_bytes([0x11; 32])));
                assert!(set.contains(&AccountId::from_bytes([0x22; 32])));
            }
            _ => panic!("unexpected write set"),
        }
    }

    fn tx_with_payload(payload: Vec<u8>, idcom: [u8; 32]) -> Transaction {
        Transaction::new(
            payload,
            Attestation {
                obj_hash: [0u8; 32],
                idcom,
                domain: Domain::new(1, 1),
                context_tag: [0u8; 16],
                credential: TaggedSignature {
                    algorithm: SignatureAlgorithm::MlDsa44,
                    bytes: Vec::new(),
                },
            },
        )
    }

    #[test]
    fn cross_vm_settle_requires_global_write_set() {
        let tx = tx_with_opcode(0x05);
        assert!(matches!(extract_write_set(&tx), WriteSet::Global));
    }

    #[test]
    fn register_addresses_requires_global_write_set() {
        let tx = tx_with_opcode(0x64);
        assert!(matches!(extract_write_set(&tx), WriteSet::Global));
    }

    #[test]
    fn ace_liquid_create_deposit_are_global() {
        // create-market (sub 0x01) and short payloads bridge the shared token
        // ledger / are unclassifiable → Global.
        let tx = tx_with_opcode(0x0F);
        assert!(matches!(extract_write_set(&tx), WriteSet::Global));
    }

    #[test]
    fn ace_liquid_place_is_per_market_parallel() {
        // OP(0x0F) SUB(0x02=place) nonce(8) market_id(32) ...
        let market_id = [0xABu8; 32];
        let sender = [7u8; 32];
        let mut payload = vec![0x0F, 0x02];
        payload.extend_from_slice(&0u64.to_le_bytes());
        payload.extend_from_slice(&market_id);
        payload.extend_from_slice(&[0u8; 19]); // side/type/tif/price/qty
        let tx = tx_with_payload(payload, sender);
        let ws = extract_write_set(&tx);
        let book = ace_liquid_book_account(&market_id);
        match ws {
            WriteSet::Accounts(accounts) => {
                assert!(accounts.contains(&AccountId::from_bytes(sender)));
                assert!(accounts.contains(&book));
                assert_eq!(accounts.len(), 2);
            }
            WriteSet::AccountsWithSlots { .. } => panic!("place order must be Accounts"),
            WriteSet::Global => panic!("place order must be per-market, not Global"),
        }

        // A place on a *different* market must not conflict.
        let other_market = [0xCDu8; 32];
        let mut payload2 = vec![0x0F, 0x02];
        payload2.extend_from_slice(&0u64.to_le_bytes());
        payload2.extend_from_slice(&other_market);
        payload2.extend_from_slice(&[0u8; 19]);
        let tx2 = tx_with_payload(payload2, [8u8; 32]);
        assert!(!extract_write_set(&tx).conflicts_with(&extract_write_set(&tx2)));
    }

    #[test]
    fn svm_sbpf_deploy_write_set_includes_program_id() {
        let sender = [7u8; 32];
        let program_id = [0xABu8; 32];
        let mut payload = vec![0x25];
        payload.extend_from_slice(&program_id);
        payload.push(0); // kind
        payload.extend_from_slice(&[0u8; 8]); // stub code bytes
        match extract_write_set(&tx_with_payload(payload, sender)) {
            WriteSet::Accounts(accounts) => {
                assert!(accounts.contains(&AccountId::from_bytes(sender)));
                assert!(accounts.contains(&AccountId::from_bytes(program_id)));
            }
            WriteSet::AccountsWithSlots { .. } => panic!("SBPF deploy must be Accounts"),
            WriteSet::Global => panic!("SBPF deploy must declare program account write set"),
        }
    }

    #[test]
    fn custom_sbpf_invoke_write_set_includes_program_id() {
        let sender = [7u8; 32];
        let program_id = [0xABu8; 32];
        let account = [0xCDu8; 32];
        let mut payload = vec![0x20];
        payload.extend_from_slice(&program_id);
        payload.push(1);
        payload.extend_from_slice(&account);
        match extract_write_set(&tx_with_payload(payload, sender)) {
            WriteSet::Accounts(accounts) => {
                assert!(accounts.contains(&AccountId::from_bytes(sender)));
                assert!(accounts.contains(&AccountId::from_bytes(program_id)));
                assert!(accounts.contains(&AccountId::from_bytes(account)));
            }
            other => panic!("custom SBPF invoke must declare program account, got {other:?}"),
        }
    }

    #[test]
    fn sbpf_deploy_and_custom_invoke_conflict_on_program_id() {
        let deployer = [1u8; 32];
        let caller = [2u8; 32];
        let program_id = [0xABu8; 32];
        let mut deploy = vec![0x25];
        deploy.extend_from_slice(&program_id);
        deploy.push(0);
        deploy.extend_from_slice(&[0u8; 8]);
        let mut invoke = vec![0x20];
        invoke.extend_from_slice(&program_id);
        invoke.push(1);
        invoke.extend_from_slice(&caller);
        let deploy_tx = tx_with_payload(deploy, deployer);
        let invoke_tx = tx_with_payload(invoke, caller);
        assert!(
            extract_write_set(&deploy_tx).conflicts_with(&extract_write_set(&invoke_tx)),
            "deploy and invoke must conflict on the program account"
        );
        let batches = build_batches(&[deploy_tx, invoke_tx]);
        assert!(
            batches.len() >= 2,
            "deploy → invoke must not share a parallel batch, got {} batches",
            batches.len()
        );
    }

    #[test]
    fn amm_opcodes_force_global_write_set() {
        for op in [0x22u8, 0x23, 0x24] {
            assert!(
                matches!(extract_write_set(&tx_with_opcode(op)), WriteSet::Global),
                "AMM opcode 0x{op:02x} must be Global"
            );
        }
        // Framed AMM create-pool (not a bare 0x21 transfer).
        let mut create = vec![0x21, 8, 0, 0, 0];
        create.extend_from_slice(&[0u8; 8]);
        assert!(matches!(
            extract_write_set(&tx_with_payload(create, [1u8; 32])),
            WriteSet::Global
        ));
        // Fixed-size Solana System transfer stays Accounts.
        let mut xfer = vec![0x21];
        xfer.extend_from_slice(&[2u8; 32]);
        xfer.extend_from_slice(&1u64.to_le_bytes());
        assert!(matches!(
            extract_write_set(&tx_with_payload(xfer, [1u8; 32])),
            WriteSet::Accounts(_)
        ));
    }

    /// A length-framed 0x20 (`OP_BITCOIN_VAULT_ROTATION`) is Global, so a block
    /// holding it and a transfer schedules the rotation alone, on the serial path that
    /// executes it, instead of in a parallel batch that runs it as an SVM invoke.
    #[test]
    fn length_framed_vault_rotation_is_scheduled_alone() {
        let body = vec![0x11u8; 64];
        let mut rotation = vec![0x20];
        rotation.extend_from_slice(&(body.len() as u32).to_le_bytes());
        rotation.extend_from_slice(&body);
        let mut xfer = vec![0x21];
        xfer.extend_from_slice(&[3u8; 32]);
        xfer.extend_from_slice(&1u64.to_le_bytes());
        let txs = vec![
            tx_with_payload(rotation, [1u8; 32]),
            tx_with_payload(xfer, [2u8; 32]),
        ];
        assert!(matches!(extract_write_set(&txs[0]), WriteSet::Global));
        let batches = build_batches(&txs);
        assert_eq!(batches.len(), 2);
        assert_eq!(batches[0].tx_indices, vec![0]);
        assert_eq!(batches[1].tx_indices, vec![1]);
    }

    #[test]
    fn svm_invoke_write_set_resolves_every_account() {
        // Canonical 0x20 layout (see svm::engine / raw_tx::solana_payload_invoke):
        // [0x20][program_id:32][num_accounts:1][pubkey:32]...[instruction_data...]
        // Account entries are bare 32-byte keys. A MintToOwner instruction
        // declares two accounts (mint, owner); the write set must contain both
        // real keys — a stride bug would mis-read the second account.
        let sender = [7u8; 32];
        let program_id = crate::svm::programs::TOKEN_PROGRAM_ID;
        let mint = [0x22u8; 32];
        let owner = [0x33u8; 32];

        let mut payload = vec![0x20];
        payload.extend_from_slice(&program_id);
        payload.push(2); // num_accounts
        payload.extend_from_slice(&mint);
        payload.extend_from_slice(&owner);
        payload.push(0x01); // MintToOwner
        payload.extend_from_slice(&1_000u64.to_le_bytes());

        match extract_write_set(&tx_with_payload(payload, sender)) {
            WriteSet::AccountsWithSlots { accounts, slots } => {
                assert!(accounts.contains(&AccountId::from_bytes(sender)));
                assert!(accounts.contains(&AccountId::from_bytes(owner)));
                let ledger = &slots[&crate::token_runtime::token_program_account_id()];
                assert!(ledger.contains(&crate::token_runtime::token_mint_slot(&mint)));
            }
            other => panic!("MintToOwner should use ledger slot locks, got {other:?}"),
        }
    }

    #[test]
    fn token_mint_and_approve_use_ledger_slots_not_global_lock() {
        let mint = [8; 32];
        let owner = [9; 32];
        let mint_ws = |sender: [u8; 32], owner: [u8; 32]| {
            extract_write_set(&tx_with_payload(
                crate::svm::programs::build_mint_to_payload(&mint, &owner, 1),
                sender,
            ))
        };
        let mut approve_payload =
            crate::svm::programs::build_transfer_owner_payload(&mint, &owner, 1);
        let ix_offset = 34 + 32 * approve_payload[33] as usize;
        approve_payload[ix_offset] = 0x03;
        let approve_ws = extract_write_set(&tx_with_payload(approve_payload, [7; 32]));
        assert!(matches!(
            mint_ws([7; 32], owner),
            WriteSet::AccountsWithSlots { .. }
        ));
        assert!(matches!(approve_ws, WriteSet::AccountsWithSlots { .. }));
        // Two mints of the same token serialize on its supply slot.
        assert!(mint_ws([7; 32], owner).conflicts_with(&mint_ws([12; 32], [13; 32])));
        // Approve does not read supply, so a different sender's mint may run beside it.
        assert!(!mint_ws([12; 32], [13; 32]).conflicts_with(&approve_ws));
        let other = extract_write_set(&tx_with_payload(
            crate::svm::programs::build_mint_to_payload(&[10; 32], &[11; 32], 1),
            [12; 32],
        ));
        assert!(!mint_ws([7; 32], owner).conflicts_with(&other));
        let global_ledger = WriteSet::Accounts(
            [crate::token_runtime::token_program_account_id()]
                .into_iter()
                .collect(),
        );
        assert!(mint_ws([7; 32], owner).conflicts_with(&global_ledger));
        assert!(approve_ws.conflicts_with(&global_ledger));
    }

    #[test]
    fn token_transfer_owner_uses_slot_write_set() {
        let sender = [7u8; 32];
        let mint = [0x22u8; 32];
        let recipient = [0x33u8; 32];
        match extract_write_set(&tx_with_payload(
            crate::svm::programs::build_transfer_owner_payload(&mint, &recipient, 1),
            sender,
        )) {
            WriteSet::AccountsWithSlots { accounts, slots } => {
                assert!(accounts.contains(&AccountId::from_bytes(sender)));
                assert!(!accounts.contains(&AccountId::from_bytes(mint)));
                assert!(accounts.contains(&AccountId::from_bytes(recipient)));
                assert!(!accounts.contains(&crate::token_runtime::token_program_account_id()));
                let program = crate::token_runtime::token_program_account_id();
                let program_slots = slots.get(&program).expect("ledger slots");
                let from = AccountId::from_bytes(sender);
                let to = AccountId::from_bytes(recipient);
                assert!(
                    program_slots.contains(&crate::token_runtime::token_balance_slot(&mint, &from))
                );
                assert!(
                    program_slots.contains(&crate::token_runtime::token_balance_slot(&mint, &to))
                );
            }
            other => panic!("expected AccountsWithSlots, got {other:?}"),
        }

        let tx1 = tx_with_payload(
            crate::svm::programs::build_transfer_owner_payload(&mint, &recipient, 1),
            sender,
        );
        let tx2 = tx_with_payload(
            crate::svm::programs::build_transfer_owner_payload(&[0x44u8; 32], &[0x55u8; 32], 1),
            [8u8; 32],
        );
        assert!(!extract_write_set(&tx1).conflicts_with(&extract_write_set(&tx2)));
        // Same mint, disjoint owners: no shared mint-row lock.
        let tx3 = tx_with_payload(
            crate::svm::programs::build_transfer_owner_payload(&mint, &[0x66u8; 32], 1),
            [9u8; 32],
        );
        assert!(!extract_write_set(&tx1).conflicts_with(&extract_write_set(&tx3)));
    }

    #[test]
    fn parallel_merge_does_not_restore_slots_dirtied_by_earlier_batches() {
        let ledger = AccountId::from_bytes([0xE1; 32]);
        let (alice_m1, carol_m2) = ([1u8; 32], [2u8; 32]);
        let mut main = StateTree::new();
        main.set_storage(&ledger, alice_m1, [100; 32]);
        main.set_storage(&ledger, carol_m2, [50; 32]);
        main.commit();
        let _ = main.take_persist_delta();
        // Earlier batch in the same block: dirty, not committed.
        main.set_storage(&ledger, alice_m1, [90; 32]);

        let mut alice_tx = main.clone();
        alice_tx.begin_storage_write_log();
        alice_tx.set_storage(&ledger, alice_m1, [80; 32]);
        let mut carol_tx = main.clone();
        carol_tx.begin_storage_write_log();
        carol_tx.set_storage(&ledger, carol_m2, [40; 32]);

        let slots_ws = |slot: [u8; 32]| WriteSet::AccountsWithSlots {
            accounts: HashSet::new(),
            slots: [(ledger, [slot].into_iter().collect())]
                .into_iter()
                .collect(),
        };
        merge_extracted_write_set(&mut main, &alice_tx, &slots_ws(alice_m1));
        merge_extracted_write_set(&mut main, &carol_tx, &slots_ws(carol_m2));

        assert_eq!(main.get_storage(&ledger, &alice_m1), [80; 32]);
        assert_eq!(main.get_storage(&ledger, &carol_m2), [40; 32]);
        assert!(main.storage_write_log().is_none());
    }

    #[test]
    fn merge_extracted_write_set_only_copies_dirty_storage_slots() {
        let id = AccountId::from_bytes([0xD1; 32]);
        let mut local = StateTree::new();
        local.insert(ace_model::account::Account::with_balance(id, 1));
        for i in 0..64u32 {
            let mut slot = [0u8; 32];
            slot[..4].copy_from_slice(&i.to_le_bytes());
            local.set_storage(&id, slot, [0x11; 32]);
        }
        let _ = local.take_persist_delta();
        let mut dirty_slot = [0u8; 32];
        dirty_slot[..4].copy_from_slice(&7u32.to_le_bytes());
        local.set_storage(&id, dirty_slot, [0xFF; 32]);
        local.insert(ace_model::account::Account::with_balance(id, 42));

        let mut main = StateTree::new();
        main.insert(ace_model::account::Account::with_balance(id, 0));
        for i in 0..64u32 {
            let mut slot = [0u8; 32];
            slot[..4].copy_from_slice(&i.to_le_bytes());
            main.set_storage(&id, slot, [0x22; 32]);
        }
        let _ = main.take_persist_delta();

        let mut touched = HashSet::new();
        touched.insert(id);
        merge_extracted_write_set(&mut main, &local, &WriteSet::Accounts(touched));

        assert_eq!(main.get(&id).unwrap().balance, 42);
        assert_eq!(main.get_storage(&id, &dirty_slot), [0xFF; 32]);
        for i in 0..64u32 {
            if i == 7 {
                continue;
            }
            let mut slot = [0u8; 32];
            slot[..4].copy_from_slice(&i.to_le_bytes());
            assert_eq!(
                main.get_storage(&id, &slot),
                [0x22; 32],
                "non-dirty slot {i} must not be overwritten"
            );
        }
    }

    #[test]
    fn nft_invoke_write_set_includes_nft_program_account() {
        let sender = [7u8; 32];
        let program_id = crate::svm::programs::NFT_PROGRAM_ID;
        let collection = [0x44u8; 32];

        let mut payload = vec![0x20];
        payload.extend_from_slice(&program_id);
        payload.push(1);
        payload.extend_from_slice(&collection);
        payload.push(0x00);

        match extract_write_set(&tx_with_payload(payload, sender)) {
            WriteSet::Accounts(accounts) => {
                assert!(accounts.contains(&AccountId::from_bytes(sender)));
                assert!(accounts.contains(&AccountId::from_bytes(collection)));
                assert!(accounts.contains(&crate::nft_runtime::nft_program_account_id()));
            }
            WriteSet::AccountsWithSlots { .. } => panic!("NFT invoke should be Accounts"),
            WriteSet::Global => panic!("NFT invoke should produce an account write set"),
        }
    }

    #[test]
    fn custom_sbpf_invoke_is_global_write_set() {
        let mut payload = vec![0x20];
        payload.extend_from_slice(&[0xABu8; 32]); // non-builtin program
        payload.push(0);
        assert!(matches!(
            extract_write_set(&tx_with_payload(payload, [7u8; 32])),
            WriteSet::Global
        ));
    }

    #[test]
    fn custom_sbpf_invoke_with_accounts_is_account_write_set() {
        let mut payload = vec![0x20];
        payload.extend_from_slice(&[0xABu8; 32]);
        payload.push(1);
        payload.extend_from_slice(&[0xCDu8; 32]);
        match extract_write_set(&tx_with_payload(payload, [7u8; 32])) {
            WriteSet::Accounts(accounts) => {
                assert!(accounts.contains(&AccountId::from_bytes([7u8; 32])));
                assert!(accounts.contains(&AccountId::from_bytes([0xABu8; 32])));
                assert!(accounts.contains(&AccountId::from_bytes([0xCDu8; 32])));
                assert!(accounts.contains(&crate::token_runtime::token_program_account_id()));
            }
            WriteSet::AccountsWithSlots { .. } => {
                panic!("custom SBPF should keep full token ledger account lock")
            }
            WriteSet::Global => panic!("declared SBPF invoke should be Accounts"),
        }
    }

    #[test]
    fn hfi_pay_opcodes_force_global_and_serialize() {
        // HFI Pay lifecycle (0x06..=0x0B) touches shared intent/recipient state.
        for op in 0x06u8..=0x0Bu8 {
            assert!(
                matches!(extract_write_set(&tx_with_opcode(op)), WriteSet::Global),
                "HFI Pay opcode 0x{op:02x} must be Global"
            );
        }
        let txs: Vec<_> = (0x06u8..=0x09u8).map(tx_with_opcode).collect();
        assert_eq!(txs.len(), 4);
        let batches = build_batches(&txs);
        assert_eq!(
            batches.len(),
            4,
            "4 Global HFI Pay txs must serialize into 4 batches"
        );
    }
}
