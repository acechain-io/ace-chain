//! Sparse Merkle state tree over accounts.
//!
//! Supports two-tier storage:
//! - **Hot tier**: full `Account` objects in a sorted [`im::OrdMap`].
//! - **Stub tier**: expired accounts compressed to 32-byte hash stubs.
//!
//! Both tiers participate in Merkle root computation, sharing one leaf slot
//! per account id (a hot account shadows its stub).
//!
//! # Structural sharing
//!
//! Account maps, stubs, contract storage, and per-account storage SMTs use
//! [`im::OrdMap`]. Cloning a [`StateTree`] (or taking a [`StateSnapshot`]) is
//! O(1): maps share structure until a write. Mutating a shared map copies only
//! the O(log n) path to the changed key — not the entire map — which is what
//! previously dominated the first write after `Arc<BTreeMap>::make_mut`.
//!
//! # Incremental root
//!
//! The authoritative data still lives in the `OrdMap`s below — they are what
//! every reader and the persistence layer use. Alongside them this type keeps a
//! [`SparseMerkleTree`] that mirrors the leaf set, so [`StateTree::compute_root`]
//! costs `O(changed · log n)` instead of rehashing all state.
//!
//! Mutators do not update that tree directly; they record the affected key in a
//! dirty set. The pending writes are folded in when a root is actually asked
//! for. Two reasons for the indirection:
//!
//! 1. [`StateTree::get_mut`] hands out a `&mut Account`, so there is no moment
//!    at which the tree can know the caller has finished editing. Marking the
//!    id dirty on handout is conservative but always correct.
//! 2. An account written many times while executing a block is re-hashed once,
//!    not once per write.
//!
//! Because `compute_root` takes `&self`, it folds into an `Arc`-clone of the
//! tree (O(1) — see [`crate::smt`]) and leaves the dirty set in place.
//! [`StateTree::commit`] does the same thing in place and clears the set, so
//! repeated root queries between blocks are free; it is an optimisation, never
//! a correctness requirement.
//!
//! Contract storage gets a per-account subtree of its own, so writing one slot
//! costs `O(log slots)` rather than rehashing every slot the account owns. The
//! subtree root is folded into that account's leaf. Dirty storage slots are
//! also tracked for incremental RocksDB persistence via [`PersistDelta`].

use ace_private_note::{private_note_empty_leaf, private_note_leaf, private_note_parent};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

use crate::account::{Account, AccountId, AccountStub, ResurrectionProof};
use crate::smt::{empty_hash, SmtProof, SparseMerkleTree};

// ── Merkle key domains ───────────────────────────────────────────────────────
//
// Every leaf category gets its own domain string so entries from one category
// can never be made to collide with another's.

const KEY_DOMAIN_ACCOUNT: &[u8] = b"ACE-SMT-KEY-ACCOUNT-V1";
const KEY_DOMAIN_HFI_INTENT: &[u8] = b"ACE-SMT-KEY-HFI-INTENT-V1";
const KEY_DOMAIN_HFI_RECIPIENT: &[u8] = b"ACE-SMT-KEY-HFI-RECIPIENT-V1";
const KEY_DOMAIN_ZK_REPLAY: &[u8] = b"ACE-SMT-KEY-ZK-REPLAY-V1";
const KEY_DOMAIN_NOTE_NULLIFIER: &[u8] = b"ACE-SMT-KEY-NOTE-NULLIFIER-V1";
const KEY_DOMAIN_NOTE_ROOT: &[u8] = b"ACE-SMT-KEY-NOTE-ROOT-V1";
const KEY_DOMAIN_STORAGE_SLOT: &[u8] = b"ACE-SMT-KEY-STORAGE-V1";

fn smt_key(domain: &[u8], id: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(domain);
    hasher.update(id);
    let mut out = [0u8; 32];
    out.copy_from_slice(&hasher.finalize());
    out
}

fn digest(parts: &[&[u8]]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update(part);
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&hasher.finalize());
    out
}

/// Merkle key for an account leaf. Hot accounts and stubs share this slot.
pub fn account_leaf_key(id: &AccountId) -> [u8; 32] {
    smt_key(KEY_DOMAIN_ACCOUNT, id.as_bytes())
}

/// Merkle key for a contract-storage slot, within an account's own subtree.
pub fn storage_leaf_key(slot: &[u8; 32]) -> [u8; 32] {
    smt_key(KEY_DOMAIN_STORAGE_SLOT, slot)
}

/// Leaf value for a live account, binding its fields and its storage subtree.
pub fn account_leaf_value(account: &Account, storage_root: &[u8; 32]) -> [u8; 32] {
    digest(&[
        b"ACE-SMT-VAL-ACCOUNT-V1",
        &account.to_hash_bytes(),
        storage_root,
    ])
}

/// Leaf value for an expired account. Domain-separated from a live account so
/// a stub hash can never be replayed as a live-account leaf.
pub fn stub_leaf_value(stub: &AccountStub) -> [u8; 32] {
    digest(&[b"ACE-SMT-VAL-STUB-V1", &stub.hash])
}

/// Leaf value for a single contract-storage slot.
pub fn storage_leaf_value(slot: &[u8; 32], value: &[u8; 32]) -> [u8; 32] {
    digest(&[b"ACE-SMT-VAL-STORAGE-V1", slot, value])
}

fn account_evm_address(account: &Account) -> [u8; 20] {
    account
        .evm_address
        .unwrap_or_else(|| derive_evm_address(&account.id_com))
}

fn account_tron_address(account: &Account) -> [u8; 20] {
    account
        .tron_address
        .unwrap_or_else(|| derive_tron_address(&account.id_com))
}

/// Derive a 20-byte EVM address from an ACE AccountId.
///
/// `SHA-256("evm:" || id_com)[12..32]`
///
/// Lives in ace-model so the StateTree can maintain an incremental
/// EVM address index without circular dependencies on ace-n-vm.
pub fn derive_evm_address(id_com: &AccountId) -> [u8; 20] {
    let mut hasher = Sha256::new();
    hasher.update(b"evm:");
    hasher.update(id_com.as_bytes());
    let result = hasher.finalize();

    let mut addr = [0u8; 20];
    addr.copy_from_slice(&result[12..32]);
    addr
}

/// Derive a 20-byte TRON address from an ACE AccountId.
///
/// `SHA-256("tron:" || id_com)[12..32]`
///
/// Uses a distinct domain separator from EVM so the same AccountId
/// maps to different addresses in EVM and TRON contexts.
pub fn derive_tron_address(id_com: &AccountId) -> [u8; 20] {
    let mut hasher = Sha256::new();
    hasher.update(b"tron:");
    hasher.update(id_com.as_bytes());
    let result = hasher.finalize();

    let mut addr = [0u8; 20];
    addr.copy_from_slice(&result[12..32]);
    addr
}

use std::sync::Arc;

/// In-memory state tree with structurally shared account / storage maps.
///
/// Large maps (`accounts`, `stubs`, `contract_storage`, `storage_trees`) use
/// [`im::OrdMap`] so clone/snapshot is O(1) and first-write after share is
/// O(log n) path copy. Smaller / denser indexes stay behind `Arc` + `make_mut`.
#[derive(Debug, Clone)]
pub struct StateTree {
    accounts: im::OrdMap<AccountId, Account>,
    /// Expired accounts compressed to hash stubs.
    stubs: im::OrdMap<AccountId, AccountStub>,
    /// Contract storage: account → (slot → value).
    contract_storage: im::OrdMap<AccountId, im::OrdMap<[u8; 32], [u8; 32]>>,
    /// XID index: ACE-GF wallet fingerprint → ACE AccountId.
    xid_index: Arc<im::HashMap<[u8; 32], AccountId>>,
    /// Incremental EVM address index.
    evm_index: Arc<im::HashMap<[u8; 20], AccountId>>,
    /// Incremental TRON address index.
    tron_index: Arc<im::HashMap<[u8; 20], AccountId>>,
    /// Solana Ed25519 pubkey index.
    solana_index: Arc<im::HashMap<[u8; 32], AccountId>>,
    /// Bitcoin script pubkey index.
    btc_index: Arc<im::HashMap<Vec<u8>, AccountId>>,
    /// PQC xaddress fingerprint index.
    xaddress_index: Arc<im::HashMap<[u8; 32], AccountId>>,
    /// On-chain HFI Pay intent store — part of consensus state.
    ///
    /// Keyed by `intent_id` (32 bytes). Values are opaque borsh-encoded
    /// `OnChainIntent` bytes, owned by `ace_hfi_pay::onchain`. We store
    /// bytes instead of the typed struct so `ace-model` does not need
    /// to depend on `ace-hfi-pay`. Each intent contributes an extra Merkle leaf
    /// after all account leaves: `SHA-256(b"hfi:intent:v1:" || intent_id || value_bytes)`.
    hfi_intents: Arc<im::OrdMap<[u8; 32], Vec<u8>>>,
    /// On-chain HFI Pay recipient registry — part of consensus state.
    ///
    /// Keyed by `id_hash` (32 bytes, salted SHA-256 of the normalized
    /// identifier). Values are opaque borsh-encoded `RegisteredRecipient`
    /// bytes owned by `ace_hfi_pay::registry`. Each entry contributes an extra
    /// Merkle leaf appended after intent leaves:
    /// `SHA-256(b"hfi:recipient:v1:" || id_hash || value_bytes)`.
    hfi_recipients: Arc<im::OrdMap<[u8; 32], Vec<u8>>>,
    /// Secondary index `identity_commitment → id_hash` for the recipient
    /// registry, so on-chain handlers (e.g. HfiPayCreate) can resolve a
    /// registered recipient from the `identity_commitment` already present in
    /// the intent payload without learning the raw identifier.
    hfi_idcom_index: Arc<im::OrdMap<[u8; 32], [u8; 32]>>,
    /// Derived index: parked-pay marker (`intent.owner`) → intent ids.
    /// Not a Merkle leaf; rebuilt from intent bytes the same way `hfi_idcom_index`
    /// is rebuilt from recipient records.
    hfi_parked_index: Arc<im::OrdMap<[u8; 32], BTreeSet<[u8; 32]>>>,
    /// ZK-ACE replay registry. Keyed by `rp_com`; value is the submitting idcom.
    zk_replay_registry: Arc<im::OrdMap<[u8; 32], [u8; 32]>>,
    /// Append-only private note commitments. Keyed by note position.
    private_note_commitments: Arc<im::OrdMap<u64, [u8; 32]>>,
    /// Commitment index for duplicate prevention and wallet lookup.
    private_note_commitment_index: Arc<im::OrdMap<[u8; 32], u64>>,
    /// Private note nullifier set. Keyed by nullifier; value is consuming tx hash.
    private_note_nullifiers: Arc<im::OrdMap<[u8; 32], [u8; 32]>>,
    /// Incremental state of the note tree's rightmost path, so the root is read
    /// rather than rebuilt. `None` means it has to be derived from the
    /// commitment map before it can be used again.
    private_note_frontier: Arc<Option<PrivateNoteFrontier>>,
    /// Incremental level cache for O(depth) authentication paths.
    /// `None` means the cache must be rebuilt from commitments (same fallback
    /// path as a missing frontier).
    private_note_path_cache: Arc<Option<PrivateNotePathCache>>,

    // ── Incremental Merkle index (see the module docs) ──
    /// Mirrors the leaf set of every category above. Never read directly for
    /// state; it exists only to produce and prove the root.
    smt: Arc<SparseMerkleTree>,
    /// Per-account contract-storage subtrees. Only accounts that actually own
    /// storage appear here. SMT nodes are already `Arc`-shared, so nesting
    /// them in an `OrdMap` keeps clone cheap.
    storage_trees: im::OrdMap<AccountId, SparseMerkleTree>,
    /// Leaves that have been mutated since `smt` was last folded up, plus
    /// slot-level dirty tracking for incremental persistence.
    dirty: Arc<DirtyKeys>,
    /// Writes folded out of `dirty` at [`Self::commit`] (and any direct
    /// [`Self::take_persist_delta`] drain) awaiting RocksDB flush.
    persist_accum: Arc<PersistDelta>,
    /// Per-transaction storage writes; enabled only on parallel clones.
    storage_write_log: Option<StorageWriteLog>,
    /// Whether [`Self::set_storage`] removes a slot written to zero.
    /// Set for each block by [`Self::set_block_storage_rules`]; off for a tree
    /// built or loaded outside block execution, which keeps stored zeros as-is.
    remove_zero_slots: bool,
    /// Slot of the block being executed, set with `remove_zero_slots`; 0 for a
    /// tree outside block execution. Rules that follow the block's actual
    /// execution slot rather than a transaction's signed slot read it.
    block_slot: u64,
    /// Whether the 2026-11-21 execution rules apply to the block being executed,
    /// set with `remove_zero_slots`; off outside block execution.
    rules_2026_11_21: bool,
}

/// The runtime token program's account; its storage is the token ledger.
fn token_program_account_id() -> AccountId {
    let mut id = [0u8; 32];
    id[31] = 0x02;
    AccountId::from_bytes(id)
}

/// Token-ledger slot counting the mints indexed for `owner`, non-zero while it
/// holds an indexed token. `SHA-256("owner-mint-count:" || owner)`; the token
/// runtime writes it through this function.
pub fn token_owner_mint_count_slot(owner: &AccountId) -> [u8; 32] {
    Sha256::digest([b"owner-mint-count:".as_slice(), owner.as_bytes()].concat()).into()
}

/// The rightmost path of the append-only note tree.
///
/// `compute_private_note_root` rebuilds all 33 levels from the whole commitment
/// map, so reading the root was O(notes in the pool) — paid once per spend, and
/// once per shield since spends became anchorable to the root a shield leaves.
/// A note tree is append-only, so the only thing needed to fold a new leaf up to
/// the root is the left sibling at each depth: 32 hashes instead of the tree.
///
/// `root` is the value `compute_private_note_root` would return for the same
/// commitments, and a property test holds the two against each other over
/// random append sequences.
#[derive(Debug, Clone, PartialEq, Eq)]
struct PrivateNoteFrontier {
    /// Left sibling at each depth along the path to the next free leaf.
    filled: [[u8; 32]; PRIVATE_NOTE_TREE_DEPTH],
    /// Leaves appended so far, which is also the next free position.
    count: u64,
    root: [u8; 32],
}

impl PrivateNoteFrontier {
    fn empty() -> Self {
        let empty = private_note_empty_hashes();
        Self {
            filled: [[0u8; 32]; PRIVATE_NOTE_TREE_DEPTH],
            count: 0,
            root: empty[PRIVATE_NOTE_TREE_DEPTH],
        }
    }

    /// Fold one leaf in, updating the rightmost path and the root.
    ///
    /// Mirrors `private_note_levels`: a node with no right sibling yet pairs
    /// with the empty hash for its depth, which is what makes this equal the
    /// rebuild rather than merely resemble it.
    fn push(&mut self, position: u64, commitment: [u8; 32]) {
        let empty = private_note_empty_hashes();
        let mut index = position;
        let mut current = private_note_leaf(position, commitment);

        for depth in 0..PRIVATE_NOTE_TREE_DEPTH {
            if index % 2 == 0 {
                self.filled[depth] = current;
                current = private_note_parent(current, empty[depth]);
            } else {
                current = private_note_parent(self.filled[depth], current);
            }
            index /= 2;
        }

        self.count = position + 1;
        self.root = current;
    }

    /// Rebuild from a commitment map, if it is the contiguous prefix an
    /// append-only tree produces. Out-of-order restores fall back to the full
    /// rebuild rather than being papered over with a frontier that does not
    /// describe the tree.
    fn derive(commitments: &im::OrdMap<u64, [u8; 32]>) -> Option<Self> {
        let mut frontier = Self::empty();
        for (expected, (position, commitment)) in commitments.iter().enumerate() {
            if *position != expected as u64 {
                return None;
            }
            frontier.push(*position, *commitment);
        }
        Some(frontier)
    }
}

/// Cached intermediate levels of the append-only private-note Merkle tree.
///
/// `compute_private_note_merkle_path` used to rebuild every level from every
/// commitment on each RPC / prove query. Appends are sequential, so the same
/// parent-fold as the frontier can keep the full level maps current and serve
/// an authentication path in O(depth).
#[derive(Debug, Clone, PartialEq, Eq)]
struct PrivateNotePathCache {
    /// `levels[0]` is the leaf layer; `levels[depth]` holds nodes at that depth.
    levels: Vec<im::OrdMap<u64, [u8; 32]>>,
    /// Leaves covered so far (also the next free position when contiguous).
    count: u64,
}

impl PrivateNotePathCache {
    fn empty() -> Self {
        Self {
            levels: (0..=PRIVATE_NOTE_TREE_DEPTH)
                .map(|_| im::OrdMap::new())
                .collect(),
            count: 0,
        }
    }

    /// Fold one contiguous leaf into every ancestor on its path.
    fn push(&mut self, position: u64, commitment: [u8; 32]) {
        let empty = private_note_empty_hashes();
        self.levels[0].insert(position, private_note_leaf(position, commitment));

        let mut index = position;
        for depth in 0..PRIVATE_NOTE_TREE_DEPTH {
            let parent = index / 2;
            let left = self.levels[depth]
                .get(&(parent * 2))
                .copied()
                .unwrap_or(empty[depth]);
            let right = self.levels[depth]
                .get(&(parent * 2 + 1))
                .copied()
                .unwrap_or(empty[depth]);
            self.levels[depth + 1].insert(parent, private_note_parent(left, right));
            index = parent;
        }
        self.count = position + 1;
    }

    /// Rebuild from a contiguous commitment map, or `None` when gapped.
    fn derive(commitments: &im::OrdMap<u64, [u8; 32]>) -> Option<Self> {
        for (expected, (position, _)) in commitments.iter().enumerate() {
            if *position != expected as u64 {
                return None;
            }
        }
        Some(Self {
            levels: private_note_levels(commitments)
                .into_iter()
                .map(|m| m.into_iter().collect())
                .collect(),
            count: commitments.len() as u64,
        })
    }

    /// Authentication path matching `compute_private_note_merkle_path`.
    fn path(&self, position: u64) -> Option<Vec<([u8; 32], bool)>> {
        if !self.levels.first()?.contains_key(&position) {
            return None;
        }
        let empty_hashes = private_note_empty_hashes();
        let mut index = position;
        let mut path = Vec::with_capacity(PRIVATE_NOTE_TREE_DEPTH);
        for depth in 0..PRIVATE_NOTE_TREE_DEPTH {
            let sibling_index = index ^ 1;
            let sibling = self.levels[depth]
                .get(&sibling_index)
                .copied()
                .unwrap_or(empty_hashes[depth]);
            path.push((sibling, sibling_index > index));
            index /= 2;
        }
        Some(path)
    }
}

/// Leaf keys whose `smt` entries are stale, plus persist-oriented dirty sets.
///
/// Structurally shared so a per-transaction snapshot or parallel clone does
/// not copy every key dirtied earlier in the block on its first write.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct DirtyKeys {
    /// Account ids whose Merkle leaf must be refreshed (live, stub, or absent).
    accounts: im::OrdSet<AccountId>,
    /// Accounts removed from the hot tier (for RocksDB deletes).
    removed_accounts: im::OrdSet<AccountId>,
    /// Contract-storage slots written since the last [`StateTree::take_persist_delta`].
    storage: im::OrdMap<AccountId, im::OrdSet<[u8; 32]>>,
    /// Accounts whose entire storage map was wiped (remove / expire).
    removed_storage_accounts: im::OrdSet<AccountId>,
    /// Stub ids inserted or updated (persist CF).
    stubs: im::OrdSet<AccountId>,
    /// Stub ids removed (resurrect / hot-tier insert clearing a stub).
    removed_stubs: im::OrdSet<AccountId>,
    hfi_intents: im::OrdSet<[u8; 32]>,
    hfi_recipients: im::OrdSet<[u8; 32]>,
    zk_replay: im::OrdSet<[u8; 32]>,
    note_nullifiers: im::OrdSet<[u8; 32]>,
    note_root: bool,
    note_positions: im::OrdSet<u64>,
}

/// Storage writes made by one transaction on a parallel-execution clone.
///
/// The block-level dirty set also holds writes from earlier batches, so it
/// cannot tell a parallel merge which slots this transaction changed.
#[derive(Debug, Clone, Default)]
pub struct StorageWriteLog {
    slots: im::OrdMap<AccountId, im::OrdSet<[u8; 32]>>,
    wiped: im::OrdSet<AccountId>,
    /// Every account id whose row or storage this transaction wrote, so a
    /// parallel merge can tell whether the writes stayed inside the scheduled
    /// write set.
    accounts: im::OrdSet<AccountId>,
}

impl StorageWriteLog {
    /// Account ids whose row or storage was written.
    pub fn accounts(&self) -> &im::OrdSet<AccountId> {
        &self.accounts
    }

    /// Slots written for `account`, if any.
    pub fn slots(&self, account: &AccountId) -> Option<&im::OrdSet<[u8; 32]>> {
        self.slots.get(account)
    }

    /// Whether the account's whole storage map was cleared.
    pub fn wiped(&self, account: &AccountId) -> bool {
        self.wiped.contains(account)
    }
}

impl DirtyKeys {
    /// Whether the Merkle index has pending leaf updates (ignore persist-only sets).
    fn is_empty(&self) -> bool {
        self.accounts.is_empty()
            && self.hfi_intents.is_empty()
            && self.hfi_recipients.is_empty()
            && self.zk_replay.is_empty()
            && self.note_nullifiers.is_empty()
            && !self.note_root
    }
}

/// Incremental write set for persistence layers (e.g. RocksDB).
///
/// Produced by [`StateTree::take_persist_delta`]. Merkle dirty keys for the
/// SMT remain until [`StateTree::commit`]; this type is for DB upserts/deletes.
///
/// [`StateTree::commit`] folds the current dirty set into an internal accumulator
/// so a later [`StateTree::take_persist_delta`] still sees the block's writes
/// after the Merkle dirty flags have been cleared.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PersistDelta {
    /// Hot-tier accounts to upsert (excludes ids only present in `removed_accounts`).
    pub accounts: BTreeSet<AccountId>,
    /// Hot-tier accounts to delete.
    pub removed_accounts: BTreeSet<AccountId>,
    /// Per-account storage slots to upsert.
    pub storage: BTreeMap<AccountId, BTreeSet<[u8; 32]>>,
    /// Accounts whose full storage map should be deleted.
    pub removed_storage_accounts: BTreeSet<AccountId>,
    /// Stub rows to upsert.
    pub stubs: BTreeSet<AccountId>,
    /// Stub rows to delete.
    pub removed_stubs: BTreeSet<AccountId>,
    pub hfi_intents: BTreeSet<[u8; 32]>,
    pub hfi_recipients: BTreeSet<[u8; 32]>,
    pub zk_replay: BTreeSet<[u8; 32]>,
    pub note_nullifiers: BTreeSet<[u8; 32]>,
    /// Private-note commitment root leaf changed (also implies commitments map).
    pub note_root: bool,
    /// Private-note commitments map changed (same trigger as `note_root` today).
    pub note_commitments: bool,
    /// Exact commitment positions touched by append/restore.
    pub note_positions: BTreeSet<u64>,
}

impl PersistDelta {
    /// True when no upserts/deletes are pending.
    pub fn is_empty(&self) -> bool {
        self.accounts.is_empty()
            && self.removed_accounts.is_empty()
            && self.storage.is_empty()
            && self.removed_storage_accounts.is_empty()
            && self.stubs.is_empty()
            && self.removed_stubs.is_empty()
            && self.hfi_intents.is_empty()
            && self.hfi_recipients.is_empty()
            && self.zk_replay.is_empty()
            && self.note_nullifiers.is_empty()
            && !self.note_root
            && !self.note_commitments
            && self.note_positions.is_empty()
    }

    /// Approximate size used to decide full vs incremental RocksDB persist.
    pub fn account_storage_dirty_count(&self) -> usize {
        self.accounts.len()
            + self
                .storage
                .values()
                .map(|slots| slots.len())
                .sum::<usize>()
    }

    /// Merge `other` (chronologically later) into `self`.
    pub fn merge(&mut self, other: PersistDelta) {
        for id in other.removed_accounts {
            self.accounts.remove(&id);
            self.removed_accounts.insert(id);
        }
        for id in other.accounts {
            self.removed_accounts.remove(&id);
            self.accounts.insert(id);
        }
        for id in other.removed_storage_accounts {
            self.storage.remove(&id);
            self.removed_storage_accounts.insert(id);
        }
        for (account, slots) in other.storage {
            self.storage.entry(account).or_default().extend(slots);
        }
        for id in other.removed_stubs {
            self.stubs.remove(&id);
            self.removed_stubs.insert(id);
        }
        for id in other.stubs {
            self.removed_stubs.remove(&id);
            self.stubs.insert(id);
        }
        self.hfi_intents.extend(other.hfi_intents);
        self.hfi_recipients.extend(other.hfi_recipients);
        self.zk_replay.extend(other.zk_replay);
        self.note_nullifiers.extend(other.note_nullifiers);
        self.note_root |= other.note_root;
        self.note_commitments |= other.note_commitments;
        self.note_positions.extend(other.note_positions);
    }
}

impl StateTree {
    /// Create an empty state tree.
    pub fn new() -> Self {
        Self {
            accounts: im::OrdMap::new(),
            stubs: im::OrdMap::new(),
            contract_storage: im::OrdMap::new(),
            xid_index: Arc::new(im::HashMap::new()),
            evm_index: Arc::new(im::HashMap::new()),
            tron_index: Arc::new(im::HashMap::new()),
            solana_index: Arc::new(im::HashMap::new()),
            btc_index: Arc::new(im::HashMap::new()),
            xaddress_index: Arc::new(im::HashMap::new()),
            hfi_intents: Arc::new(im::OrdMap::new()),
            hfi_recipients: Arc::new(im::OrdMap::new()),
            hfi_idcom_index: Arc::new(im::OrdMap::new()),
            hfi_parked_index: Arc::new(im::OrdMap::new()),
            zk_replay_registry: Arc::new(im::OrdMap::new()),
            private_note_commitments: Arc::new(im::OrdMap::new()),
            private_note_frontier: Arc::new(Some(PrivateNoteFrontier::empty())),
            private_note_path_cache: Arc::new(Some(PrivateNotePathCache::empty())),
            private_note_commitment_index: Arc::new(im::OrdMap::new()),
            private_note_nullifiers: Arc::new(im::OrdMap::new()),
            smt: Arc::new(SparseMerkleTree::new()),
            storage_trees: im::OrdMap::new(),
            dirty: Arc::new(DirtyKeys::default()),
            persist_accum: Arc::new(PersistDelta::default()),
            storage_write_log: None,
            remove_zero_slots: false,
            rules_2026_11_21: false,
            block_slot: 0,
            // An empty tree is a valid cache, not a stale one.
        }
    }

    /// Select how storage writes in the block at `block_slot` on `chain_id`
    /// treat an all-zero value. Under the 2026-11-20 rules
    /// (`ace_runtime::config::rules_2026_11_20_active`) the slot is removed, as
    /// in Ethereum; before them it stays as an explicit zero, so earlier testnet
    /// blocks replay to the same state root. Also records `block_slot` for
    /// [`Self::block_slot`].
    pub fn set_block_storage_rules(&mut self, chain_id: u32, block_slot: u64) {
        let slot = u32::try_from(block_slot).unwrap_or(u32::MAX);
        let domain = ace_runtime::types::attestation::Domain::new(chain_id, slot);
        self.remove_zero_slots = ace_runtime::config::rules_2026_11_20_active(&domain);
        self.rules_2026_11_21 = ace_runtime::config::rules_2026_11_21_active(&domain);
        self.block_slot = block_slot;
    }

    /// Whether the 2026-11-21 execution rules apply to the block being executed
    /// (see [`Self::set_block_storage_rules`]).
    pub fn rules_2026_11_21(&self) -> bool {
        self.rules_2026_11_21
    }

    /// Slot of the block being executed (see [`Self::set_block_storage_rules`]).
    pub fn block_slot(&self) -> u64 {
        self.block_slot
    }

    /// Start recording this clone's own storage writes for a parallel merge.
    pub fn begin_storage_write_log(&mut self) {
        self.storage_write_log = Some(StorageWriteLog::default());
    }

    /// Stop recording storage writes (e.g. after a clone replaces main state).
    pub fn end_storage_write_log(&mut self) {
        self.storage_write_log = None;
    }

    /// Storage writes recorded since [`Self::begin_storage_write_log`].
    pub fn storage_write_log(&self) -> Option<&StorageWriteLog> {
        self.storage_write_log.as_ref()
    }

    fn log_storage_wipe(&mut self, id: &AccountId) {
        if let Some(log) = &mut self.storage_write_log {
            log.slots.remove(id);
            log.wiped.insert(*id);
        }
    }

    fn log_account_write(&mut self, id: &AccountId) {
        if let Some(log) = &mut self.storage_write_log {
            log.accounts.insert(*id);
        }
    }

    // ── Dirty tracking ──

    fn mark_account_dirty(&mut self, id: &AccountId) {
        self.log_account_write(id);
        let dirty = Arc::make_mut(&mut self.dirty);
        dirty.accounts.insert(*id);
        // A later insert/update supersedes a pending remove for persistence.
        dirty.removed_accounts.remove(id);
    }

    /// Account ids with pending Merkle / account dirty flags.
    pub fn dirty_account_ids(&self) -> impl Iterator<Item = &AccountId> {
        self.dirty.accounts.iter()
    }

    /// Storage slots written for `account` since the last persist delta take.
    pub fn dirty_storage_slots(&self, account: &AccountId) -> Option<&im::OrdSet<[u8; 32]>> {
        self.dirty.storage.get(account)
    }

    fn dirty_has_any(dirty: &DirtyKeys) -> bool {
        !dirty.is_empty()
            || !dirty.removed_accounts.is_empty()
            || !dirty.storage.is_empty()
            || !dirty.removed_storage_accounts.is_empty()
            || !dirty.stubs.is_empty()
            || !dirty.removed_stubs.is_empty()
    }

    /// Fold current `dirty` persist-relevant keys into `persist_accum`.
    ///
    /// SMT-oriented dirty keys (`accounts`, HFI, ZK, notes) are copied but left
    /// in place for a subsequent [`Self::commit`]. Storage / remove / stub
    /// persist sets are drained so a subsequent fold does not rewrite the same
    /// rows.
    fn absorb_dirty_into_persist_accum(&mut self) {
        if !Self::dirty_has_any(&self.dirty) {
            return;
        }
        let dirty = Arc::make_mut(&mut self.dirty);
        let removed_accounts: BTreeSet<AccountId> = std::mem::take(&mut dirty.removed_accounts)
            .into_iter()
            .collect();
        let mut accounts: BTreeSet<AccountId> = dirty.accounts.iter().copied().collect();
        for id in &removed_accounts {
            accounts.remove(id);
        }
        let note_root = dirty.note_root;
        let delta = PersistDelta {
            accounts,
            removed_accounts,
            storage: std::mem::take(&mut dirty.storage)
                .into_iter()
                .map(|(id, slots)| (id, slots.into_iter().collect()))
                .collect(),
            removed_storage_accounts: std::mem::take(&mut dirty.removed_storage_accounts)
                .into_iter()
                .collect(),
            stubs: std::mem::take(&mut dirty.stubs).into_iter().collect(),
            removed_stubs: std::mem::take(&mut dirty.removed_stubs)
                .into_iter()
                .collect(),
            hfi_intents: dirty.hfi_intents.iter().copied().collect(),
            hfi_recipients: dirty.hfi_recipients.iter().copied().collect(),
            zk_replay: dirty.zk_replay.iter().copied().collect(),
            note_nullifiers: dirty.note_nullifiers.iter().copied().collect(),
            note_root,
            note_commitments: !dirty.note_positions.is_empty(),
            note_positions: std::mem::take(&mut dirty.note_positions)
                .into_iter()
                .collect(),
        };
        Arc::make_mut(&mut self.persist_accum).merge(delta);
    }

    /// Take the incremental persistence delta and clear persist-only dirty sets.
    ///
    /// Also returns any writes previously folded by [`Self::commit`]. Call this
    /// under a write lock before cloning a snapshot for async RocksDB flush.
    pub fn take_persist_delta(&mut self) -> PersistDelta {
        self.absorb_dirty_into_persist_accum();
        Arc::try_unwrap(std::mem::take(&mut self.persist_accum))
            .unwrap_or_else(|shared| (*shared).clone())
    }

    /// Storage root currently committed for an account's slots.
    fn storage_root_of(&self, id: &AccountId) -> [u8; 32] {
        self.storage_trees
            .get(id)
            .map(|tree| tree.root())
            .unwrap_or_else(empty_hash)
    }

    /// The leaf value an account id should map to right now, or `None` when the
    /// id holds neither a live account nor a stub.
    fn current_account_leaf(&self, id: &AccountId) -> Option<[u8; 32]> {
        if let Some(account) = self.accounts.get(id) {
            return Some(account_leaf_value(account, &self.storage_root_of(id)));
        }
        self.stubs.get(id).map(stub_leaf_value)
    }

    /// Fold every pending write into `smt`.
    fn apply_dirty(&self, smt: &mut SparseMerkleTree) {
        for id in &self.dirty.accounts {
            let key = account_leaf_key(id);
            match self.current_account_leaf(id) {
                Some(value) => smt.insert(key, value),
                None => {
                    smt.remove(&key);
                }
            }
        }

        for intent_id in &self.dirty.hfi_intents {
            let key = smt_key(KEY_DOMAIN_HFI_INTENT, intent_id);
            match self.hfi_intents.get(intent_id) {
                Some(bytes) => {
                    smt.insert(key, digest(&[b"hfi:intent:v1:", intent_id, bytes]));
                }
                None => {
                    smt.remove(&key);
                }
            }
        }

        for id_hash in &self.dirty.hfi_recipients {
            let key = smt_key(KEY_DOMAIN_HFI_RECIPIENT, id_hash);
            match self.hfi_recipients.get(id_hash) {
                Some(bytes) => {
                    smt.insert(key, digest(&[b"hfi:recipient:v1:", id_hash, bytes]));
                }
                None => {
                    smt.remove(&key);
                }
            }
        }

        for rp_com in &self.dirty.zk_replay {
            let key = smt_key(KEY_DOMAIN_ZK_REPLAY, rp_com);
            match self.zk_replay_registry.get(rp_com) {
                Some(idcom) => {
                    smt.insert(key, digest(&[b"zkace:replay:v1:", rp_com, idcom]));
                }
                None => {
                    smt.remove(&key);
                }
            }
        }

        for nullifier in &self.dirty.note_nullifiers {
            let key = smt_key(KEY_DOMAIN_NOTE_NULLIFIER, nullifier);
            match self.private_note_nullifiers.get(nullifier) {
                Some(tx_hash) => {
                    smt.insert(key, digest(&[b"private:nullifier:v1:", nullifier, tx_hash]));
                }
                None => {
                    smt.remove(&key);
                }
            }
        }

        if self.dirty.note_root {
            let key = smt_key(KEY_DOMAIN_NOTE_ROOT, b"");
            if self.private_note_commitments.is_empty() {
                smt.remove(&key);
            } else {
                let note_root = self.private_note_root();
                smt.insert(key, digest(&[b"private:note:root:v1:", &note_root]));
            }
        }
    }

    /// Fold pending writes into the tree in place and clear the dirty set.
    ///
    /// Purely an optimisation: [`Self::compute_root`] is correct whether or not
    /// this has been called. Calling it once after executing a block means
    /// later root queries on the same state cost nothing.
    ///
    /// Persist-oriented dirty keys are folded into [`Self::persist_accum`] so
    /// [`Self::take_persist_delta`] can still drive incremental RocksDB writes
    /// after the Merkle dirty flags are cleared.
    pub fn commit(&mut self) {
        if !self.dirty.is_empty() {
            let mut smt = (*self.smt).clone();
            self.apply_dirty(&mut smt);
            self.smt = Arc::new(smt);
        }
        if Self::dirty_has_any(&self.dirty) {
            self.absorb_dirty_into_persist_accum();
            self.dirty = Arc::new(DirtyKeys::default());
        }
    }

    /// The Merkle index with all pending writes applied.
    fn materialized_smt(&self) -> std::borrow::Cow<'_, SparseMerkleTree> {
        if self.dirty.is_empty() {
            return std::borrow::Cow::Borrowed(&self.smt);
        }
        // Cloning is O(1); only the touched paths are re-allocated.
        let mut smt = (*self.smt).clone();
        self.apply_dirty(&mut smt);
        std::borrow::Cow::Owned(smt)
    }

    /// Every leaf the current data implies, as `(key, value_hash)` pairs.
    ///
    /// The single definition of what belongs in the tree. Both the bulk
    /// rebuild and the cross-check read from here, so they cannot drift from
    /// each other; the incremental path in [`Self::apply_dirty`] must agree
    /// with it leaf for leaf, which is what the differential tests assert.
    fn collect_leaves(&self) -> Vec<([u8; 32], [u8; 32])> {
        let mut leaves = Vec::with_capacity(
            self.accounts.len()
                + self.stubs.len()
                + self.hfi_intents.len()
                + self.hfi_recipients.len()
                + self.zk_replay_registry.len()
                + self.private_note_nullifiers.len()
                + 1,
        );

        for (id, stub) in self.stubs.iter() {
            if self.accounts.contains_key(id) {
                continue; // a live account shadows its stub
            }
            leaves.push((account_leaf_key(id), stub_leaf_value(stub)));
        }
        for (id, account) in self.accounts.iter() {
            let storage_root = self
                .contract_storage
                .get(id)
                .map(|slots| {
                    SparseMerkleTree::from_entries(
                        slots
                            .iter()
                            .map(|(slot, value)| {
                                (storage_leaf_key(slot), storage_leaf_value(slot, value))
                            })
                            .collect(),
                    )
                    .root()
                })
                .unwrap_or_else(empty_hash);
            leaves.push((
                account_leaf_key(id),
                account_leaf_value(account, &storage_root),
            ));
        }
        for (intent_id, bytes) in self.hfi_intents.iter() {
            leaves.push((
                smt_key(KEY_DOMAIN_HFI_INTENT, intent_id),
                digest(&[b"hfi:intent:v1:", intent_id, bytes]),
            ));
        }
        for (id_hash, bytes) in self.hfi_recipients.iter() {
            leaves.push((
                smt_key(KEY_DOMAIN_HFI_RECIPIENT, id_hash),
                digest(&[b"hfi:recipient:v1:", id_hash, bytes]),
            ));
        }
        for (rp_com, idcom) in self.zk_replay_registry.iter() {
            leaves.push((
                smt_key(KEY_DOMAIN_ZK_REPLAY, rp_com),
                digest(&[b"zkace:replay:v1:", rp_com, idcom]),
            ));
        }
        for (nullifier, tx_hash) in self.private_note_nullifiers.iter() {
            leaves.push((
                smt_key(KEY_DOMAIN_NOTE_NULLIFIER, nullifier),
                digest(&[b"private:nullifier:v1:", nullifier, tx_hash]),
            ));
        }
        if !self.private_note_commitments.is_empty() {
            let note_root = self.private_note_root();
            leaves.push((
                smt_key(KEY_DOMAIN_NOTE_ROOT, b""),
                digest(&[b"private:note:root:v1:", &note_root]),
            ));
        }

        leaves
    }

    /// Rebuild the Merkle index from all current data in one bulk pass.
    ///
    /// Restoring state from disk replays every account through [`Self::insert`],
    /// which leaves the whole tree pending. Folding that in one key at a time
    /// re-allocates a root-to-leaf path per account and dominates start-up on a
    /// large chain; this builds each node once instead.
    ///
    /// Also the repair hook if a tree is ever suspected of having drifted.
    pub fn rebuild_index(&mut self) {
        self.storage_trees = self
            .contract_storage
            .iter()
            .map(|(id, slots)| {
                (
                    *id,
                    SparseMerkleTree::from_entries(
                        slots
                            .iter()
                            .map(|(slot, value)| {
                                (storage_leaf_key(slot), storage_leaf_value(slot, value))
                            })
                            .collect(),
                    ),
                )
            })
            .collect();
        self.smt = Arc::new(SparseMerkleTree::from_entries(self.collect_leaves()));
        self.dirty = Arc::new(DirtyKeys::default());
    }

    /// Recompute the root from scratch, ignoring the maintained index.
    ///
    /// This is the cross-check for the incremental path: it reaches the same
    /// answer by a different route (bulk build from the raw data, rather than
    /// folding in dirty keys), so agreement between the two is real evidence.
    /// It must always equal [`Self::compute_root`].
    pub fn rebuild_root(&self) -> [u8; 32] {
        SparseMerkleTree::from_entries(self.collect_leaves()).root()
    }

    // ── Private note pool (on-chain consensus state) ──

    /// Return the current append-only fixed-depth private note commitment root.
    pub fn private_note_root(&self) -> [u8; 32] {
        match self.private_note_frontier.as_ref() {
            Some(frontier) => frontier.root,
            // Only reachable between an out-of-order restore and the next
            // append. Correct, just the cost this cache exists to avoid.
            None => compute_private_note_root(&self.private_note_commitments),
        }
    }

    /// Number of private note commitments.
    pub fn private_note_commitment_count(&self) -> u64 {
        self.private_note_commitments.len() as u64
    }

    /// Return true iff a note commitment already exists.
    pub fn private_note_commitment_contains(&self, commitment: &[u8; 32]) -> bool {
        self.private_note_commitment_index.contains_key(commitment)
    }

    /// Return a note commitment position, if known.
    pub fn private_note_commitment_position(&self, commitment: &[u8; 32]) -> Option<u64> {
        self.private_note_commitment_index.get(commitment).copied()
    }

    /// Append a private note commitment and return its position.
    pub fn private_note_commitment_append(&mut self, commitment: [u8; 32]) -> Result<u64, String> {
        if self.private_note_commitment_index.contains_key(&commitment) {
            return Err("private note commitment already exists".into());
        }
        let position = self.private_note_commitments.len() as u64;
        if position >= (1u64 << ace_runtime::types::private_note::PRIVATE_NOTE_MERKLE_DEPTH) {
            return Err("private note commitment tree is full".into());
        }
        Arc::make_mut(&mut self.private_note_commitments).insert(position, commitment);
        Arc::make_mut(&mut self.private_note_commitment_index).insert(commitment, position);
        self.advance_private_note_caches(position, commitment);
        let dirty = Arc::make_mut(&mut self.dirty);
        dirty.note_root = true;
        dirty.note_positions.insert(position);
        Ok(position)
    }

    /// Fold a newly appended leaf into the frontier and path-level cache.
    ///
    /// Derives both first when either is absent or has fallen behind, so a
    /// restore that landed out of order costs one rebuild here rather than a
    /// wrong root / path or a permanent fallback.
    fn advance_private_note_caches(&mut self, position: u64, commitment: [u8; 32]) {
        let frontier_usable = matches!(
            self.private_note_frontier.as_ref(),
            Some(frontier) if frontier.count == position
        );
        let path_usable = matches!(
            self.private_note_path_cache.as_ref(),
            Some(cache) if cache.count == position
        );
        if !frontier_usable || !path_usable {
            self.private_note_frontier = Arc::new(None);
            self.private_note_path_cache = Arc::new(None);
            let derived_frontier = PrivateNoteFrontier::derive(&self.private_note_commitments);
            let derived_path = PrivateNotePathCache::derive(&self.private_note_commitments);
            self.private_note_frontier = Arc::new(derived_frontier);
            self.private_note_path_cache = Arc::new(derived_path);
            return;
        }
        if let Some(frontier) = Arc::make_mut(&mut self.private_note_frontier).as_mut() {
            frontier.push(position, commitment);
        }
        if let Some(cache) = Arc::make_mut(&mut self.private_note_path_cache).as_mut() {
            cache.push(position, commitment);
        }
    }

    /// Insert a private note commitment at a known position during DB restore.
    pub fn private_note_commitment_restore(
        &mut self,
        position: u64,
        commitment: [u8; 32],
    ) -> Result<(), String> {
        if self.private_note_commitments.contains_key(&position) {
            return Err("private note commitment position already exists".into());
        }
        if self.private_note_commitment_index.contains_key(&commitment) {
            return Err("private note commitment already exists".into());
        }
        Arc::make_mut(&mut self.private_note_commitments).insert(position, commitment);
        Arc::make_mut(&mut self.private_note_commitment_index).insert(commitment, position);
        // A restore replaying in position order is an append by another name and
        // stays incremental; one that jumps drops the caches, and the next
        // append derives them again.
        self.advance_private_note_caches(position, commitment);
        let dirty = Arc::make_mut(&mut self.dirty);
        dirty.note_root = true;
        dirty.note_positions.insert(position);
        Ok(())
    }

    /// Iterate over private note commitments in deterministic position order.
    pub fn private_note_commitment_at(&self, position: u64) -> Option<&[u8; 32]> {
        self.private_note_commitments.get(&position)
    }

    pub fn iter_private_note_commitments(&self) -> impl Iterator<Item = (&u64, &[u8; 32])> {
        self.private_note_commitments.iter()
    }

    /// Build a Merkle authentication path for a private note position.
    ///
    /// Each path element is `(sibling_hash, sibling_is_right)`.
    /// Uses the incremental level cache when available; otherwise rebuilds via
    /// [`private_note_levels`] (tests / non-contiguous restore fallback).
    pub fn private_note_merkle_path(&self, position: u64) -> Option<Vec<([u8; 32], bool)>> {
        if !self.private_note_commitments.contains_key(&position) {
            return None;
        }
        if let Some(cache) = self.private_note_path_cache.as_ref() {
            return cache.path(position);
        }
        compute_private_note_merkle_path(&self.private_note_commitments, position)
    }

    /// Return true iff a private note nullifier has already been consumed.
    pub fn private_note_nullifier_contains(&self, nullifier: &[u8; 32]) -> bool {
        self.private_note_nullifiers.contains_key(nullifier)
    }

    /// Look up the consuming tx hash for a nullifier, if present.
    pub fn private_note_nullifier_get(&self, nullifier: &[u8; 32]) -> Option<[u8; 32]> {
        self.private_note_nullifiers.get(nullifier).copied()
    }

    /// Consume a private note nullifier. Returns false if already consumed.
    pub fn private_note_nullifier_consume(
        &mut self,
        nullifier: [u8; 32],
        tx_hash: [u8; 32],
    ) -> bool {
        let nullifiers = Arc::make_mut(&mut self.private_note_nullifiers);
        if nullifiers.contains_key(&nullifier) {
            return false;
        }
        nullifiers.insert(nullifier, tx_hash);
        Arc::make_mut(&mut self.dirty)
            .note_nullifiers
            .insert(nullifier);
        true
    }

    /// Iterate over private note nullifiers in deterministic order.
    pub fn iter_private_note_nullifiers(&self) -> impl Iterator<Item = (&[u8; 32], &[u8; 32])> {
        self.private_note_nullifiers.iter()
    }

    // ── ZK-ACE replay registry (on-chain consensus state) ──

    /// Return true iff the replay-prevention commitment has already been consumed.
    pub fn zk_replay_contains(&self, rp_com: &[u8; 32]) -> bool {
        self.zk_replay_registry.contains_key(rp_com)
    }

    /// Look up the idcom recorded for a consumed replay commitment.
    pub fn zk_replay_get(&self, rp_com: &[u8; 32]) -> Option<[u8; 32]> {
        self.zk_replay_registry.get(rp_com).copied()
    }

    /// Consume a replay-prevention commitment.
    ///
    /// Returns `false` when the commitment already exists.
    pub fn zk_replay_consume(&mut self, rp_com: [u8; 32], idcom: [u8; 32]) -> bool {
        let registry = Arc::make_mut(&mut self.zk_replay_registry);
        if registry.contains_key(&rp_com) {
            return false;
        }
        registry.insert(rp_com, idcom);
        Arc::make_mut(&mut self.dirty).zk_replay.insert(rp_com);
        true
    }

    /// Iterate over consumed ZK-ACE replay commitments in deterministic order.
    pub fn iter_zk_replay_registry(&self) -> impl Iterator<Item = (&[u8; 32], &[u8; 32])> {
        self.zk_replay_registry.iter()
    }

    /// Number of consumed ZK-ACE replay commitments.
    pub fn zk_replay_count(&self) -> usize {
        self.zk_replay_registry.len()
    }

    // ── HFI Pay recipient registry (on-chain consensus state) ──

    /// Get the raw encoded recipient bytes by id_hash, if present.
    pub fn hfi_recipient(&self, id_hash: &[u8; 32]) -> Option<&[u8]> {
        self.hfi_recipients.get(id_hash).map(|v| v.as_slice())
    }

    /// Insert or overwrite a recipient registry entry. Maintains the idcom
    /// index automatically: the new `identity_commitment` is mapped to
    /// `id_hash`, and any prior idcom mapping for `id_hash` is removed.
    pub fn hfi_recipient_put(
        &mut self,
        id_hash: [u8; 32],
        identity_commitment: [u8; 32],
        bytes: Vec<u8>,
    ) {
        // Remove any stale idcom → id_hash entry that previously pointed here.
        let prev_idcom = self.hfi_recipients.get(&id_hash).and_then(|prev_bytes| {
            // Recipient encoding starts with 32B xid, 32B account_id, 32B idcom...
            if prev_bytes.len() >= 96 {
                let mut prev = [0u8; 32];
                prev.copy_from_slice(&prev_bytes[64..96]);
                Some(prev)
            } else {
                None
            }
        });
        if let Some(prev) = prev_idcom {
            if prev != identity_commitment {
                Arc::make_mut(&mut self.hfi_idcom_index).remove(&prev);
            }
        }
        Arc::make_mut(&mut self.hfi_recipients).insert(id_hash, bytes);
        Arc::make_mut(&mut self.hfi_idcom_index).insert(identity_commitment, id_hash);
        Arc::make_mut(&mut self.dirty)
            .hfi_recipients
            .insert(id_hash);
    }

    /// Return the `id_hash` currently indexed for `identity_commitment`, if any.
    pub fn hfi_idcom_id_hash(&self, identity_commitment: &[u8; 32]) -> Option<[u8; 32]> {
        self.hfi_idcom_index.get(identity_commitment).copied()
    }

    /// Iterate over all recipient entries in deterministic id_hash order.
    pub fn hfi_recipients_iter(&self) -> impl Iterator<Item = (&[u8; 32], &[u8])> {
        self.hfi_recipients.iter().map(|(k, v)| (k, v.as_slice()))
    }

    /// Number of recipients in the registry.
    pub fn hfi_recipient_count(&self) -> usize {
        self.hfi_recipients.len()
    }

    // ── HFI Pay intent store (on-chain consensus state) ──

    /// Get the raw encoded intent bytes, if present.
    pub fn hfi_intent(&self, intent_id: &[u8; 32]) -> Option<&[u8]> {
        self.hfi_intents.get(intent_id).map(|v| v.as_slice())
    }

    /// Insert or overwrite an intent's encoded bytes.
    pub fn hfi_intent_put(&mut self, intent_id: [u8; 32], bytes: Vec<u8>) {
        let prev = self.hfi_intents.get(&intent_id).cloned();
        if let Some(ref prev) = prev {
            self.parked_index_unindex(&intent_id, prev);
        }
        self.parked_index_index(intent_id, &bytes);
        Arc::make_mut(&mut self.hfi_intents).insert(intent_id, bytes);
        Arc::make_mut(&mut self.dirty).hfi_intents.insert(intent_id);
    }

    /// Remove an intent. Returns the previous bytes if any.
    pub fn hfi_intent_remove(&mut self, intent_id: &[u8; 32]) -> Option<Vec<u8>> {
        let removed = Arc::make_mut(&mut self.hfi_intents).remove(intent_id);
        if let Some(ref bytes) = removed {
            self.parked_index_unindex(intent_id, bytes);
            Arc::make_mut(&mut self.dirty)
                .hfi_intents
                .insert(*intent_id);
        }
        removed
    }

    /// Intent ids currently parked under `marker` (Created/Funded owner).
    pub fn hfi_parked_intent_ids(&self, marker: &[u8; 32]) -> Vec<[u8; 32]> {
        self.hfi_parked_index
            .get(marker)
            .map(|set| set.iter().copied().collect())
            .unwrap_or_default()
    }

    /// The first `limit` intent ids parked under `marker`, in id order,
    /// without copying the rest of the set.
    pub fn hfi_parked_intent_ids_first(&self, marker: &[u8; 32], limit: usize) -> Vec<[u8; 32]> {
        self.hfi_parked_index
            .get(marker)
            .map(|set| set.iter().take(limit).copied().collect())
            .unwrap_or_default()
    }

    /// Number of intent ids parked under `marker`, without copying the set.
    pub fn hfi_parked_intent_count(&self, marker: &[u8; 32]) -> usize {
        self.hfi_parked_index.get(marker).map_or(0, |set| set.len())
    }

    fn parked_index_index(&mut self, intent_id: [u8; 32], bytes: &[u8]) {
        if let Some(marker) = peek_parked_marker(bytes) {
            Arc::make_mut(&mut self.hfi_parked_index)
                .entry(marker)
                .or_default()
                .insert(intent_id);
        }
    }

    fn parked_index_unindex(&mut self, intent_id: &[u8; 32], bytes: &[u8]) {
        if let Some(marker) = peek_parked_marker(bytes) {
            let index = Arc::make_mut(&mut self.hfi_parked_index);
            if let Some(set) = index.get_mut(&marker) {
                set.remove(intent_id);
                if set.is_empty() {
                    index.remove(&marker);
                }
            }
        }
    }

    /// Iterate over all intents in deterministic id order.
    pub fn hfi_intents_iter(&self) -> impl Iterator<Item = (&[u8; 32], &[u8])> {
        self.hfi_intents.iter().map(|(k, v)| (k, v.as_slice()))
    }

    /// Number of intents in the store.
    pub fn hfi_intent_count(&self) -> usize {
        self.hfi_intents.len()
    }

    /// Get an immutable reference to an account.
    pub fn get(&self, id: &AccountId) -> Option<&Account> {
        self.accounts.get(id)
    }

    /// Get a mutable reference to an account.
    ///
    /// Handing out a `&mut Account` means the caller can change anything the
    /// leaf hash covers, with no callback when it is done. The id is therefore
    /// marked dirty on handout: a caller that reads without writing costs one
    /// redundant leaf hash, whereas missing a real write would fork the state
    /// root. Cheap insurance in the wrong direction is the only safe default.
    pub fn get_mut(&mut self, id: &AccountId) -> Option<&mut Account> {
        if !self.accounts.contains_key(id) {
            return None;
        }
        self.mark_account_dirty(id);
        self.accounts.get_mut(id)
    }

    /// Insert or update an account.
    ///
    /// Also maintains the EVM address index incrementally.
    pub fn insert(&mut self, account: Account) {
        // Clear any expired stub for this id to prevent dual-existence
        // (e.g. when a raw-chain tx auto-creates a previously expired account).
        if self.stubs.remove(&account.id_com).is_some() {
            let dirty = Arc::make_mut(&mut self.dirty);
            dirty.stubs.remove(&account.id_com);
            dirty.removed_stubs.insert(account.id_com);
        }

        // Collect old index keys before mutating, to batch COW clones.
        // Reading through Arc does NOT trigger COW; only make_mut does.
        let old_keys = self.accounts.get(&account.id_com).map(|existing| {
            (
                account_evm_address(existing),
                account_tron_address(existing),
                existing.xid,
                existing.solana_address,
                existing.btc_address.clone(),
                existing.xaddress,
            )
        });

        // Compute new index keys from the incoming account.
        let new_evm = account_evm_address(&account);
        let new_tron = account_tron_address(&account);
        let id_com = account.id_com;

        // Single COW clone per index: remove old + insert new in one pass.
        let evm_idx = Arc::make_mut(&mut self.evm_index);
        if let Some((ref old_evm, _, _, _, _, _)) = old_keys {
            evm_idx.remove(old_evm);
        }
        if !evm_idx.contains_key(&new_evm) || evm_idx[&new_evm] == id_com {
            evm_idx.insert(new_evm, id_com);
        }

        let tron_idx = Arc::make_mut(&mut self.tron_index);
        if let Some((_, ref old_tron, _, _, _, _)) = old_keys {
            tron_idx.remove(old_tron);
        }
        if !tron_idx.contains_key(&new_tron) || tron_idx[&new_tron] == id_com {
            tron_idx.insert(new_tron, id_com);
        }

        let xid_idx = Arc::make_mut(&mut self.xid_index);
        if let Some((_, _, Some(ref old_xid), _, _, _)) = old_keys {
            xid_idx.remove(old_xid);
        }
        if let Some(xid) = &account.xid {
            if !xid_idx.contains_key(xid) || xid_idx[xid] == id_com {
                xid_idx.insert(*xid, id_com);
            }
        }

        let sol_idx = Arc::make_mut(&mut self.solana_index);
        if let Some((_, _, _, Some(ref old_sol), _, _)) = old_keys {
            sol_idx.remove(old_sol);
        }
        if let Some(sol) = &account.solana_address {
            if !sol_idx.contains_key(sol) || sol_idx[sol] == id_com {
                sol_idx.insert(*sol, id_com);
            }
        }

        let btc_idx = Arc::make_mut(&mut self.btc_index);
        if let Some((_, _, _, _, Some(ref old_btc), _)) = old_keys {
            btc_idx.remove(old_btc);
        }
        if let Some(btc) = &account.btc_address {
            if !btc_idx.contains_key(btc) || btc_idx[btc] == id_com {
                btc_idx.insert(btc.clone(), id_com);
            }
        }

        let xa_idx = Arc::make_mut(&mut self.xaddress_index);
        if let Some((_, _, _, _, _, Some(ref old_xa))) = old_keys {
            xa_idx.remove(old_xa);
        }
        if let Some(xa) = &account.xaddress {
            if !xa_idx.contains_key(xa) || xa_idx[xa] == id_com {
                xa_idx.insert(*xa, id_com);
            }
        }

        self.accounts.insert(id_com, account);
        self.mark_account_dirty(&id_com);
    }

    /// Remove an account by id. Returns the removed account if it existed.
    ///
    /// Also removes the corresponding EVM address index entry.
    pub fn remove(&mut self, id: &AccountId) -> Option<Account> {
        let account = self.accounts.remove(id)?;
        let evm_addr = account_evm_address(&account);
        Arc::make_mut(&mut self.evm_index).remove(&evm_addr);
        let tron_addr = account_tron_address(&account);
        Arc::make_mut(&mut self.tron_index).remove(&tron_addr);
        if let Some(xid) = &account.xid {
            Arc::make_mut(&mut self.xid_index).remove(xid);
        }
        if let Some(sol) = &account.solana_address {
            Arc::make_mut(&mut self.solana_index).remove(sol);
        }
        if let Some(btc) = &account.btc_address {
            Arc::make_mut(&mut self.btc_index).remove(btc);
        }
        if let Some(xa) = &account.xaddress {
            Arc::make_mut(&mut self.xaddress_index).remove(xa);
        }
        let had_storage = self.contract_storage.remove(id).is_some();
        self.storage_trees.remove(id);
        if had_storage {
            self.log_storage_wipe(id);
        }
        // Not necessarily a leaf deletion: a stub may still occupy this slot.
        self.log_account_write(id);
        let dirty = Arc::make_mut(&mut self.dirty);
        dirty.accounts.insert(*id);
        dirty.removed_accounts.insert(*id);
        dirty.storage.remove(id);
        if had_storage {
            dirty.removed_storage_accounts.insert(*id);
        }
        Some(account)
    }

    /// Check whether an account exists in the hot tier.
    pub fn contains(&self, id: &AccountId) -> bool {
        self.accounts.contains_key(id)
    }

    /// Number of accounts in the hot tier.
    pub fn account_count(&self) -> usize {
        self.accounts.len()
    }

    /// Iterate over all hot accounts (sorted by AccountId).
    pub fn iter(&self) -> impl Iterator<Item = (&AccountId, &Account)> {
        self.accounts.iter()
    }

    // ── EVM address index ──

    /// Resolve an EVM 20-byte address to the corresponding ACE AccountId.
    ///
    /// O(1) via the incremental index maintained by `insert()` / `remove()`.
    pub fn resolve_evm(&self, evm_addr: &[u8; 20]) -> Option<&AccountId> {
        self.evm_index.get(evm_addr)
    }

    /// Resolve an EVM address to an account id, falling back to legacy raw-chain
    /// account ids that may predate explicit address aliases.
    pub fn resolve_evm_account_id(&self, evm_addr: &[u8; 20]) -> Option<AccountId> {
        self.resolve_evm(evm_addr).copied().or_else(|| {
            let legacy = AccountId::from_bytes(ace_runtime::crypto::legacy_idcom_evm(evm_addr));
            self.accounts.contains_key(&legacy).then_some(legacy)
        })
    }

    /// Resolve a TRON 20-byte address to the corresponding ACE AccountId.
    ///
    /// O(1) via the incremental index maintained by `insert()` / `remove()`.
    pub fn resolve_tron(&self, tron_addr: &[u8; 20]) -> Option<&AccountId> {
        self.tron_index.get(tron_addr)
    }

    /// Resolve a TRON address to an account id, falling back to legacy raw-chain
    /// account ids that may predate explicit address aliases.
    pub fn resolve_tron_account_id(&self, tron_addr: &[u8; 20]) -> Option<AccountId> {
        self.resolve_tron(tron_addr).copied().or_else(|| {
            let legacy = AccountId::from_bytes(ace_runtime::crypto::legacy_idcom_tron(tron_addr));
            self.accounts.contains_key(&legacy).then_some(legacy)
        })
    }

    /// Return the canonical EVM address for an account, if it exists.
    pub fn evm_address(&self, id: &AccountId) -> Option<[u8; 20]> {
        self.accounts.get(id).map(account_evm_address)
    }

    /// Return the canonical TRON address for an account, if it exists.
    pub fn tron_address(&self, id: &AccountId) -> Option<[u8; 20]> {
        self.accounts.get(id).map(account_tron_address)
    }

    // ── XID index ──

    /// Resolve an ACE-GF XID to the corresponding ACE AccountId.
    pub fn resolve_xid(&self, xid: &[u8; 32]) -> Option<&AccountId> {
        self.xid_index.get(xid)
    }

    /// Resolve an XID to an account id, falling back to the deterministic
    /// `idcom_xid` derivation for accounts that may not have the xid field set.
    pub fn resolve_xid_account_id(&self, xid: &[u8; 32]) -> Option<AccountId> {
        self.resolve_xid(xid).copied().or_else(|| {
            let derived = AccountId::from_bytes(ace_runtime::crypto::idcom_xid(xid));
            self.accounts.contains_key(&derived).then_some(derived)
        })
    }

    // ── Solana index ──

    /// Resolve a Solana Ed25519 public key to the corresponding ACE AccountId.
    pub fn resolve_solana(&self, pubkey: &[u8; 32]) -> Option<&AccountId> {
        self.solana_index.get(pubkey)
    }

    /// Resolve a Solana pubkey to an account id, falling back to legacy derivation.
    pub fn resolve_solana_account_id(&self, pubkey: &[u8; 32]) -> Option<AccountId> {
        self.resolve_solana(pubkey).copied().or_else(|| {
            let legacy = AccountId::from_bytes(ace_runtime::crypto::legacy_idcom_solana(pubkey));
            self.accounts.contains_key(&legacy).then_some(legacy)
        })
    }

    // ── Bitcoin index ──

    /// Resolve a Bitcoin script pubkey to the corresponding ACE AccountId.
    pub fn resolve_btc(&self, script: &[u8]) -> Option<&AccountId> {
        self.btc_index.get(script)
    }

    /// Resolve a Bitcoin script to an account id, falling back to legacy derivation.
    pub fn resolve_btc_account_id(&self, script: &[u8]) -> Option<AccountId> {
        self.resolve_btc(script).copied().or_else(|| {
            let legacy =
                AccountId::from_bytes(ace_runtime::crypto::legacy_idcom_btc_script(script));
            self.accounts.contains_key(&legacy).then_some(legacy)
        })
    }

    // ── xaddress (PQC) index ──

    /// Resolve a PQC xaddress fingerprint to the corresponding ACE AccountId.
    pub fn resolve_xaddress(&self, xaddress: &[u8; 32]) -> Option<&AccountId> {
        self.xaddress_index.get(xaddress)
    }

    /// Resolve an xaddress fingerprint to an account id.
    pub fn resolve_xaddress_account_id(&self, xaddress: &[u8; 32]) -> Option<AccountId> {
        self.resolve_xaddress(xaddress).copied()
    }

    // ── Contract storage ──

    /// Get a storage value for an account. Returns zero-bytes if unset.
    pub fn get_storage(&self, account: &AccountId, slot: &[u8; 32]) -> [u8; 32] {
        self.contract_storage
            .get(account)
            .and_then(|m| m.get(slot))
            .copied()
            .unwrap_or([0u8; 32])
    }

    /// Set a storage value for an account.
    ///
    /// The account's storage subtree is updated straight away — `O(log slots)`
    /// — and the account itself is marked dirty so its leaf picks up the new
    /// subtree root.
    ///
    /// Writing zero removes the slot from the map, the subtree and (through the
    /// dirty set) RocksDB when [`Self::set_block_storage_rules`] selected the
    /// 2026-11-20 rules. Otherwise the slot stays present as an explicit zero,
    /// mirroring `contract_storage`, which is what gets persisted; `get_storage`
    /// cannot tell that apart from an absent slot, but the root must.
    pub fn set_storage(&mut self, account: &AccountId, slot: [u8; 32], value: [u8; 32]) {
        if self.remove_zero_slots && value == [0u8; 32] {
            if let Some(slots) = self.contract_storage.get_mut(account) {
                slots.remove(&slot);
            }
            if let Some(tree) = self.storage_trees.get_mut(account) {
                tree.remove(&storage_leaf_key(&slot));
            }
        } else {
            self.contract_storage
                .entry(*account)
                .or_default()
                .insert(slot, value);
            self.storage_trees
                .entry(*account)
                .or_default()
                .insert(storage_leaf_key(&slot), storage_leaf_value(&slot, &value));
        }
        if let Some(log) = &mut self.storage_write_log {
            log.slots.entry(*account).or_default().insert(slot);
            log.accounts.insert(*account);
        }
        let dirty = Arc::make_mut(&mut self.dirty);
        dirty.storage.entry(*account).or_default().insert(slot);
        // Keep any earlier wipe: persistence must delete old slots before upserts.
        dirty.accounts.insert(*account);
        dirty.removed_accounts.remove(account);
    }

    /// Get the full storage map for an account (if any).
    /// Authoritative storage entries, including storage-only accounts.
    pub fn iter_contract_storage(
        &self,
    ) -> impl Iterator<Item = (&AccountId, &im::OrdMap<[u8; 32], [u8; 32]>)> {
        self.contract_storage.iter()
    }

    pub fn get_account_storage(
        &self,
        account: &AccountId,
    ) -> Option<&im::OrdMap<[u8; 32], [u8; 32]>> {
        self.contract_storage.get(account)
    }

    /// Store bytecode for an account and update its code_hash.
    /// Returns the code_hash.
    pub fn set_code(&mut self, account: &AccountId, code: Vec<u8>) -> Option<[u8; 32]> {
        let acct = self.accounts.get_mut(account)?;
        let mut hasher = Sha256::new();
        hasher.update(&code);
        let mut hash = [0u8; 32];
        hash.copy_from_slice(&hasher.finalize());
        acct.code_hash = Some(hash);
        acct.code = Some(code);
        self.mark_account_dirty(account);
        Some(hash)
    }

    /// Get bytecode for an account.
    pub fn get_code(&self, account: &AccountId) -> Option<&[u8]> {
        self.accounts.get(account).and_then(|a| a.code.as_deref())
    }

    // ── Stub tier (state expiry) ──

    /// Check if an account has been expired to a stub.
    pub fn is_stubbed(&self, id: &AccountId) -> bool {
        self.stubs.contains_key(id)
    }

    /// Get the stub for an expired account.
    pub fn get_stub(&self, id: &AccountId) -> Option<&AccountStub> {
        self.stubs.get(id)
    }

    /// Insert a stub directly (used by `load_tree` during DB restore).
    pub fn insert_stub(&mut self, stub: AccountStub) {
        let id = stub.id_com;
        self.stubs.insert(id, stub);
        self.log_account_write(&id);
        let dirty = Arc::make_mut(&mut self.dirty);
        dirty.stubs.insert(id);
        dirty.removed_stubs.remove(&id);
        dirty.accounts.insert(id);
        dirty.removed_accounts.remove(&id);
    }

    /// Iterate over all stubs (sorted by AccountId).
    pub fn iter_stubs(&self) -> impl Iterator<Item = (&AccountId, &AccountStub)> {
        self.stubs.iter()
    }

    /// Iterate over all HFI recipient registry entries (id_hash → encoded bytes).
    pub fn iter_hfi_recipients(&self) -> impl Iterator<Item = (&[u8; 32], &Vec<u8>)> {
        self.hfi_recipients.iter()
    }

    /// Number of expired account stubs.
    pub fn stub_count(&self) -> usize {
        self.stubs.len()
    }

    /// Expire an account: move from hot tier to stub tier.
    ///
    /// The full account data and storage are hashed into a 32-byte stub.
    /// Returns the stub if successful, `None` if account not found.
    pub fn expire_account(&mut self, id: &AccountId, current_slot: u64) -> Option<AccountStub> {
        let account = self.accounts.remove(id)?;
        let storage = self.contract_storage.remove(id);
        let stub = AccountStub {
            id_com: *id,
            hash: account.compute_stub_hash(storage.as_ref().map(|m| m.iter())),
            expired_at_slot: current_slot,
        };
        let evm_addr = account_evm_address(&account);
        Arc::make_mut(&mut self.evm_index).remove(&evm_addr);
        let tron_addr = account_tron_address(&account);
        Arc::make_mut(&mut self.tron_index).remove(&tron_addr);
        if let Some(xid) = &account.xid {
            Arc::make_mut(&mut self.xid_index).remove(xid);
        }
        if let Some(sol) = &account.solana_address {
            Arc::make_mut(&mut self.solana_index).remove(sol);
        }
        if let Some(btc) = &account.btc_address {
            Arc::make_mut(&mut self.btc_index).remove(btc);
        }
        if let Some(xa) = &account.xaddress {
            Arc::make_mut(&mut self.xaddress_index).remove(xa);
        }
        // Insert into stub tier
        self.stubs.insert(*id, stub);
        self.storage_trees.remove(id);
        if storage.is_some() {
            self.log_storage_wipe(id);
        }
        self.log_account_write(id);
        let dirty = Arc::make_mut(&mut self.dirty);
        dirty.accounts.insert(*id);
        dirty.removed_accounts.insert(*id);
        dirty.stubs.insert(*id);
        dirty.removed_stubs.remove(id);
        dirty.storage.remove(id);
        if storage.is_some() {
            dirty.removed_storage_accounts.insert(*id);
        }
        Some(stub)
    }

    /// Resurrect an expired account using a resurrection proof.
    ///
    /// Verifies that the proof hashes to the stored stub, then restores
    /// the account and its storage to the hot tier.
    pub fn resurrect_account(
        &mut self,
        proof: &ResurrectionProof,
        new_slot: u64,
    ) -> Result<(), &'static str> {
        let stub = self
            .stubs
            .get(&proof.account.id_com)
            .ok_or("account is not expired")?;
        if !proof.verify(stub) {
            return Err("resurrection proof does not match stub hash");
        }
        // Remove stub
        self.stubs.remove(&proof.account.id_com);
        {
            let dirty = Arc::make_mut(&mut self.dirty);
            dirty.stubs.remove(&proof.account.id_com);
            dirty.removed_stubs.insert(proof.account.id_com);
        }
        // Restore account with updated last_touched_slot
        let mut restored = proof.account.clone();
        restored.last_touched_slot = new_slot;
        self.insert(restored);
        // Restore storage
        for (slot, value) in &proof.storage {
            self.set_storage(&proof.account.id_com, *slot, *value);
        }
        Ok(())
    }

    /// Storage-only system accounts keep a zero balance and no executable code,
    /// so the generic rule would sweep them and drop consensus-critical indexes.
    /// Keep this list in the model layer so every expiry caller applies the same
    /// rule without depending on higher-level VM crates.
    fn expiry_exempt_ids() -> [AccountId; 6] {
        let token_program = token_program_account_id().0;
        let mut nft_program = [0u8; 32];
        nft_program[31] = 0x03;
        [
            AccountId::from_bytes(Sha256::digest(b"ace:vc:trusted-issuer:v1").into()),
            AccountId::from_bytes(Sha256::digest(b"ace:private-note:authority:v1").into()),
            AccountId::from_bytes(Sha256::digest(b"ace-bridge-authority").into()),
            AccountId::from_bytes(token_program),
            AccountId::from_bytes(nft_program),
            AccountId::from_bytes(Sha256::digest(b"ace:bvm:utxo-registry:v1").into()),
        ]
    }

    /// Whether `id` keeps assets outside its account record: storage of its own
    /// (receive-policy stakes, transparent private-note balances and the like)
    /// or token balances the token program indexes for it. Under the 2026-11-21
    /// rules such an account is not expired: no transaction restores an expired
    /// account, so what it held would be frozen. Token holdings that
    /// predate the owner index, or past its cap, are not seen.
    fn holds_assets_elsewhere(&self, id: &AccountId) -> bool {
        self.rules_2026_11_21
            && (self
                .contract_storage
                .get(id)
                .is_some_and(|storage| storage.values().any(|value| *value != [0u8; 32]))
                || self.get_storage(&token_program_account_id(), &token_owner_mint_count_slot(id))
                    != [0u8; 32])
    }

    /// Sweep expired accounts. Returns the number of accounts expired.
    ///
    /// An account is eligible for expiry when:
    /// 1. `last_touched_slot + expiry_period < current_slot`
    /// 2. `balance == 0`
    /// 3. `code_hash.is_none()` (v1: don't expire contract accounts)
    /// 4. it holds nothing elsewhere ([`Self::holds_assets_elsewhere`])
    pub fn sweep_expired(&mut self, current_slot: u64, expiry_period: u64) -> usize {
        let cutoff = current_slot.saturating_sub(expiry_period);
        let exempt = Self::expiry_exempt_ids();
        let to_expire: Vec<AccountId> = self
            .accounts
            .iter()
            .filter(|(id, acct)| {
                acct.last_touched_slot < cutoff
                    && acct.balance == 0
                    && acct.code_hash.is_none()
                    && !exempt.contains(id)
                    && !self.holds_assets_elsewhere(id)
            })
            .map(|(id, _)| *id)
            .collect();
        let count = to_expire.len();
        for id in to_expire {
            self.expire_account(&id, current_slot);
        }
        count
    }

    /// Scan at most `max_scan` accounts after `start_after`, returning a
    /// deterministic continuation cursor. `None` means the ordered map was
    /// exhausted and the next sweep should wrap to the beginning.
    pub fn sweep_expired_bounded(
        &mut self,
        current_slot: u64,
        expiry_period: u64,
        start_after: Option<AccountId>,
        max_scan: usize,
    ) -> (usize, Option<AccountId>, usize) {
        use std::ops::Bound::{Excluded, Unbounded};

        if max_scan == 0 {
            return (0, start_after, 0);
        }
        let cutoff = current_slot.saturating_sub(expiry_period);
        let exempt = Self::expiry_exempt_ids();
        let eligible = |id: &AccountId, account: &Account| {
            (
                *id,
                account.last_touched_slot < cutoff
                    && account.balance == 0
                    && account.code_hash.is_none()
                    && !exempt.contains(id)
                    && !self.holds_assets_elsewhere(id),
            )
        };
        let scanned: Vec<(AccountId, bool)> = match start_after {
            Some(cursor) => self
                .accounts
                .range((Excluded(cursor), Unbounded))
                .take(max_scan)
                .map(|(id, account)| eligible(id, account))
                .collect(),
            None => self
                .accounts
                .iter()
                .take(max_scan)
                .map(|(id, account)| eligible(id, account))
                .collect(),
        };
        let scanned_count = scanned.len();
        let next_cursor = if scanned_count == max_scan {
            scanned.last().map(|(id, _)| *id)
        } else {
            None
        };
        let to_expire: Vec<AccountId> = scanned
            .into_iter()
            .filter_map(|(id, should_expire)| should_expire.then_some(id))
            .collect();
        let count = to_expire.len();
        for id in to_expire {
            self.expire_account(&id, current_slot);
        }
        (count, next_cursor, scanned_count)
    }

    // ── Merkle root ──

    /// Merkle root over all consensus state.
    ///
    /// Covers accounts (hot and stubbed, one leaf slot per id), HFI intents and
    /// recipients, the ZK-ACE replay registry, the private-note commitment root
    /// and the note nullifier set. An empty tree hashes to
    /// [`crate::smt::empty_hash`].
    ///
    /// Cost is `O(changed · log n)` in the number of leaves written since the
    /// last [`Self::commit`], not `O(n)` in total state. Takes `&self`, so any
    /// still-pending writes are folded into a throwaway `Arc` clone of the
    /// index rather than being cached; call `commit` to make them stick.
    pub fn compute_root(&self) -> [u8; 32] {
        self.materialized_smt().root()
    }

    // ── Inclusion proofs ──

    /// Prove the state of a single account against [`Self::compute_root`].
    ///
    /// Works for a live account, an expired stub, and an id that holds neither
    /// — the last case yields a proof of absence. A verifier needs nothing but
    /// the returned value and a trusted state root.
    pub fn account_proof(&self, id: &AccountId) -> AccountProof {
        let smt = self.materialized_smt();
        AccountProof {
            id: *id,
            account: self.accounts.get(id).cloned(),
            stub: if self.accounts.contains_key(id) {
                None
            } else {
                self.stubs.get(id).copied()
            },
            storage_root: self.storage_root_of(id),
            proof: smt.proof(&account_leaf_key(id)),
        }
    }

    /// Prove a single contract-storage slot against that account's storage root.
    ///
    /// Pairs with [`Self::account_proof`], which is what binds the storage root
    /// to the state root: verify the account proof first, then feed its
    /// `storage_root` to [`StorageProof::verify`]. Together they carry a slot
    /// value all the way up to a block's `state_root` with no trusted RPC.
    pub fn storage_proof(&self, account: &AccountId, slot: &[u8; 32]) -> StorageProof {
        let leaf_key = storage_leaf_key(slot);
        let (value, proof) = match self.storage_trees.get(account) {
            Some(tree) => (
                self.contract_storage
                    .get(account)
                    .and_then(|slots| slots.get(slot))
                    .copied(),
                tree.proof(&leaf_key),
            ),
            None => (None, SparseMerkleTree::new().proof(&leaf_key)),
        };
        StorageProof {
            account: *account,
            slot: *slot,
            value,
            proof,
        }
    }

    // ── Snapshots ──

    /// Take a snapshot of the current state for rollback support.
    pub fn snapshot(&self) -> StateSnapshot {
        StateSnapshot {
            accounts: self.accounts.clone(),
            stubs: self.stubs.clone(),
            contract_storage: self.contract_storage.clone(),
            xid_index: self.xid_index.clone(),
            evm_index: self.evm_index.clone(),
            tron_index: self.tron_index.clone(),
            solana_index: self.solana_index.clone(),
            btc_index: self.btc_index.clone(),
            xaddress_index: self.xaddress_index.clone(),
            hfi_intents: self.hfi_intents.clone(),
            hfi_recipients: self.hfi_recipients.clone(),
            hfi_idcom_index: self.hfi_idcom_index.clone(),
            hfi_parked_index: self.hfi_parked_index.clone(),
            zk_replay_registry: self.zk_replay_registry.clone(),
            private_note_commitments: self.private_note_commitments.clone(),
            private_note_commitment_index: self.private_note_commitment_index.clone(),
            private_note_nullifiers: self.private_note_nullifiers.clone(),
            private_note_frontier: self.private_note_frontier.clone(),
            private_note_path_cache: self.private_note_path_cache.clone(),
            smt: self.smt.clone(),
            storage_trees: self.storage_trees.clone(),
            dirty: self.dirty.clone(),
            persist_accum: self.persist_accum.clone(),
            storage_write_log: self.storage_write_log.clone(),
        }
    }

    /// Rollback to a previously taken snapshot.
    pub fn rollback(&mut self, snapshot: StateSnapshot) {
        self.accounts = snapshot.accounts;
        self.stubs = snapshot.stubs;
        self.contract_storage = snapshot.contract_storage;
        self.xid_index = snapshot.xid_index;
        self.evm_index = snapshot.evm_index;
        self.tron_index = snapshot.tron_index;
        self.solana_index = snapshot.solana_index;
        self.btc_index = snapshot.btc_index;
        self.xaddress_index = snapshot.xaddress_index;
        self.hfi_intents = snapshot.hfi_intents;
        self.hfi_recipients = snapshot.hfi_recipients;
        self.hfi_idcom_index = snapshot.hfi_idcom_index;
        self.hfi_parked_index = snapshot.hfi_parked_index;
        self.zk_replay_registry = snapshot.zk_replay_registry;
        self.private_note_commitments = snapshot.private_note_commitments;
        self.private_note_commitment_index = snapshot.private_note_commitment_index;
        self.private_note_nullifiers = snapshot.private_note_nullifiers;
        // The frontier / path cache summarise the commitments; restoring one
        // without the other would serve a root or path for a tree that no
        // longer exists.
        self.private_note_frontier = snapshot.private_note_frontier;
        self.private_note_path_cache = snapshot.private_note_path_cache;
        // The index and the pending-write set must travel with the data they
        // describe, or a rolled-back tree would keep hashing leaves that no
        // longer exist.
        self.smt = snapshot.smt;
        self.storage_trees = snapshot.storage_trees;
        self.dirty = snapshot.dirty;
        self.persist_accum = snapshot.persist_accum;
        self.storage_write_log = snapshot.storage_write_log;
    }
}

impl Default for StateTree {
    fn default() -> Self {
        Self::new()
    }
}

/// A proof about one account, verifiable against a state root alone.
///
/// Exactly one of `account` / `stub` is set when the id is occupied; both are
/// `None` when the proof asserts the id does not exist.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountProof {
    pub id: AccountId,
    /// The live account, when the id holds one.
    pub account: Option<Account>,
    /// The stub, when the account has been expired.
    pub stub: Option<AccountStub>,
    /// Root of this account's contract-storage subtree.
    ///
    /// Meaningful only alongside `account`; feed it to [`StorageProof::verify`]
    /// to extend the chain of trust down to an individual slot.
    pub storage_root: [u8; 32],
    /// Authentication path within the state tree.
    pub proof: SmtProof,
}

impl AccountProof {
    /// Check this proof against a trusted state root.
    pub fn verify(&self, state_root: &[u8; 32]) -> bool {
        let key = account_leaf_key(&self.id);
        let expected = match (&self.account, &self.stub) {
            // A live account shadows any stub, so claiming both is malformed.
            (Some(_), Some(_)) => return false,
            (Some(account), None) => {
                if account.id_com != self.id {
                    return false;
                }
                Some(account_leaf_value(account, &self.storage_root))
            }
            (None, Some(stub)) => {
                if stub.id_com != self.id {
                    return false;
                }
                Some(stub_leaf_value(stub))
            }
            (None, None) => None,
        };
        self.proof.verify(state_root, &key, expected)
    }

    /// Whether this proof asserts the account does not exist.
    pub fn is_absence(&self) -> bool {
        self.account.is_none() && self.stub.is_none()
    }
}

/// A proof about one contract-storage slot, verifiable against a storage root.
///
/// Obtain the storage root from a verified [`AccountProof`] — on its own this
/// type says nothing about which chain state it belongs to.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StorageProof {
    pub account: AccountId,
    pub slot: [u8; 32],
    /// The stored value, or `None` when the slot has never been written.
    ///
    /// Note this is distinct from a slot explicitly written to zero, which
    /// carries `Some([0u8; 32])`.
    pub value: Option<[u8; 32]>,
    /// Authentication path within the account's storage subtree.
    pub proof: SmtProof,
}

impl StorageProof {
    /// Check this proof against an account's storage root.
    pub fn verify(&self, storage_root: &[u8; 32]) -> bool {
        let key = storage_leaf_key(&self.slot);
        let expected = self
            .value
            .map(|value| storage_leaf_value(&self.slot, &value));
        self.proof.verify(storage_root, &key, expected)
    }

    /// The slot's effective value, treating an unwritten slot as zero — the
    /// same convention [`StateTree::get_storage`] uses.
    pub fn value_or_zero(&self) -> [u8; 32] {
        self.value.unwrap_or([0u8; 32])
    }
}

/// Immutable snapshot of a `StateTree` for rollback support.
///
/// Used by the consensus layer when `FinalityAction::RequeueTxs`
/// triggers a state revert.
#[derive(Debug, Clone)]
pub struct StateSnapshot {
    accounts: im::OrdMap<AccountId, Account>,
    stubs: im::OrdMap<AccountId, AccountStub>,
    contract_storage: im::OrdMap<AccountId, im::OrdMap<[u8; 32], [u8; 32]>>,
    xid_index: Arc<im::HashMap<[u8; 32], AccountId>>,
    evm_index: Arc<im::HashMap<[u8; 20], AccountId>>,
    tron_index: Arc<im::HashMap<[u8; 20], AccountId>>,
    solana_index: Arc<im::HashMap<[u8; 32], AccountId>>,
    btc_index: Arc<im::HashMap<Vec<u8>, AccountId>>,
    xaddress_index: Arc<im::HashMap<[u8; 32], AccountId>>,
    hfi_intents: Arc<im::OrdMap<[u8; 32], Vec<u8>>>,
    hfi_recipients: Arc<im::OrdMap<[u8; 32], Vec<u8>>>,
    hfi_idcom_index: Arc<im::OrdMap<[u8; 32], [u8; 32]>>,
    hfi_parked_index: Arc<im::OrdMap<[u8; 32], BTreeSet<[u8; 32]>>>,
    zk_replay_registry: Arc<im::OrdMap<[u8; 32], [u8; 32]>>,
    private_note_commitments: Arc<im::OrdMap<u64, [u8; 32]>>,
    private_note_commitment_index: Arc<im::OrdMap<[u8; 32], u64>>,
    private_note_nullifiers: Arc<im::OrdMap<[u8; 32], [u8; 32]>>,
    private_note_frontier: Arc<Option<PrivateNoteFrontier>>,
    private_note_path_cache: Arc<Option<PrivateNotePathCache>>,
    smt: Arc<SparseMerkleTree>,
    storage_trees: im::OrdMap<AccountId, SparseMerkleTree>,
    dirty: Arc<DirtyKeys>,
    persist_accum: Arc<PersistDelta>,
    storage_write_log: Option<StorageWriteLog>,
}

impl StateSnapshot {
    /// Number of accounts in the snapshot.
    pub fn account_count(&self) -> usize {
        self.accounts.len()
    }
}

/// HFI on-chain intent wire is a fixed 287-byte layout.
/// Offsets MUST match `ace_hfi_pay::onchain::{ONCHAIN_INTENT_LEN,
/// ONCHAIN_INTENT_STATUS_OFF, ONCHAIN_INTENT_OWNER_PRESENT_OFF,
/// ONCHAIN_INTENT_OWNER_OFF}`. `ace-hfi-pay` compile-time-asserts equality.
/// Adding a field to `OnChainIntent` without updating both crates silently
/// corrupts parked-intent settlement and the state root.
pub const HFI_INTENT_WIRE_LEN: usize = 287;
pub const HFI_INTENT_STATUS_OFF: usize = 229;
pub const HFI_INTENT_OWNER_PRESENT_OFF: usize = 254;
pub const HFI_INTENT_OWNER_OFF: usize = 255;
/// `IntentStatus::Funded` tag. Mirrors `OnChainIntent::status_tag`.
pub const HFI_INTENT_STATUS_FUNDED: u8 = 1;

/// `Funded` (status 1) is the only settleable state, so it is the only one
/// indexed. Indexing `Created` (0) let anyone submit unfundable `0x07`s under a
/// victim's `onchain_id_hash` and permanently occupy the settle window: a
/// `Created` intent with no `refund_dest` can never reach `Expired` or
/// `Refunded`, so it would sit in the index forever while settling nothing.
fn peek_parked_marker(bytes: &[u8]) -> Option<[u8; 32]> {
    if bytes.len() != HFI_INTENT_WIRE_LEN {
        return None;
    }
    if bytes[HFI_INTENT_STATUS_OFF] != HFI_INTENT_STATUS_FUNDED {
        return None;
    }
    if bytes[HFI_INTENT_OWNER_PRESENT_OFF] == 0 {
        return None;
    }
    let mut marker = [0u8; 32];
    marker.copy_from_slice(&bytes[HFI_INTENT_OWNER_OFF..HFI_INTENT_OWNER_OFF + 32]);
    Some(marker)
}

fn compute_private_note_root(commitments: &im::OrdMap<u64, [u8; 32]>) -> [u8; 32] {
    private_note_levels(commitments)
        .last()
        .and_then(|level| level.get(&0).copied())
        .unwrap_or_else(|| private_note_empty_hashes()[PRIVATE_NOTE_TREE_DEPTH])
}

fn compute_private_note_merkle_path(
    commitments: &im::OrdMap<u64, [u8; 32]>,
    position: u64,
) -> Option<Vec<([u8; 32], bool)>> {
    if !commitments.contains_key(&position) {
        return None;
    }
    let empty_hashes = private_note_empty_hashes();
    let levels = private_note_levels(commitments);
    let mut index = position;
    let mut path = Vec::new();

    for (depth, level) in levels.iter().enumerate().take(PRIVATE_NOTE_TREE_DEPTH) {
        let sibling_index = index ^ 1;
        let sibling = level
            .get(&sibling_index)
            .copied()
            .unwrap_or(empty_hashes[depth]);
        path.push((sibling, sibling_index > index));
        index /= 2;
    }

    Some(path)
}

/// Derived, never restated: the tree the node maintains and the tree the
/// circuit proves membership in must be the same depth.
const PRIVATE_NOTE_TREE_DEPTH: usize =
    ace_runtime::types::private_note::PRIVATE_NOTE_MERKLE_DEPTH as usize;

/// The empty-subtree hash at each depth.
///
/// Computed once. It was rebuilt on every call — 32 hashes — and the frontier
/// needs it per appended leaf, which would have put the cost straight back.
fn private_note_empty_hashes() -> &'static [[u8; 32]; PRIVATE_NOTE_TREE_DEPTH + 1] {
    static CACHE: std::sync::OnceLock<[[u8; 32]; PRIVATE_NOTE_TREE_DEPTH + 1]> =
        std::sync::OnceLock::new();
    CACHE.get_or_init(compute_private_note_empty_hashes)
}

fn compute_private_note_empty_hashes() -> [[u8; 32]; PRIVATE_NOTE_TREE_DEPTH + 1] {
    let mut hashes = [[0u8; 32]; PRIVATE_NOTE_TREE_DEPTH + 1];
    hashes[0] = private_note_empty_leaf();
    for depth in 1..=PRIVATE_NOTE_TREE_DEPTH {
        hashes[depth] = private_note_parent(hashes[depth - 1], hashes[depth - 1]);
    }
    hashes
}

fn private_note_levels(commitments: &im::OrdMap<u64, [u8; 32]>) -> Vec<BTreeMap<u64, [u8; 32]>> {
    let empty_hashes = private_note_empty_hashes();
    let mut levels = Vec::with_capacity(PRIVATE_NOTE_TREE_DEPTH + 1);
    levels.push(private_note_leaves(commitments));
    for depth in 0..PRIVATE_NOTE_TREE_DEPTH {
        let current = levels.last().expect("private note level exists");
        let mut next = BTreeMap::new();
        for parent in current
            .keys()
            .map(|index| index / 2)
            .collect::<BTreeSet<_>>()
        {
            let left = current
                .get(&(parent * 2))
                .copied()
                .unwrap_or(empty_hashes[depth]);
            let right = current
                .get(&(parent * 2 + 1))
                .copied()
                .unwrap_or(empty_hashes[depth]);
            next.insert(parent, private_note_parent(left, right));
        }
        levels.push(next);
    }
    levels
}

fn private_note_leaves(commitments: &im::OrdMap<u64, [u8; 32]>) -> BTreeMap<u64, [u8; 32]> {
    commitments
        .iter()
        .map(|(position, commitment)| (*position, private_note_leaf(*position, *commitment)))
        .collect()
}

#[cfg(test)]
mod private_note_frontier_tests {
    use super::*;

    fn commitment(i: u64) -> [u8; 32] {
        let mut c = [0u8; 32];
        c[..8].copy_from_slice(&i.to_le_bytes());
        c[31] = 0xA5;
        c
    }

    #[test]
    fn the_incremental_root_equals_the_rebuild_at_every_length() {
        // The whole point: the cached root has to be the value the full rebuild
        // would produce, not merely a plausible digest of the same data. If
        // these ever diverge, nodes reading one and proving against the other
        // fork the chain.
        //
        // Every length up to 129 covers each level boundary (1, 2, 4 … 128) and
        // both sides of it, which is where a fold that carries wrongly shows up.
        // Past that the comparison is spot-checked, because the rebuild is
        // O(leaves) of Poseidon and comparing at every length turns the test
        // into the quadratic cost the frontier exists to remove.
        let mut tree = StateTree::new();
        let spot: std::collections::BTreeSet<u64> =
            [130, 200, 255, 256, 257, 383, 384].into_iter().collect();

        for i in 0..385u64 {
            tree.private_note_commitment_append(commitment(i)).unwrap();
            let leaves = i + 1;
            if leaves <= 129 || spot.contains(&leaves) {
                assert_eq!(
                    tree.private_note_root(),
                    compute_private_note_root(&tree.private_note_commitments),
                    "incremental and rebuilt roots diverge at {leaves} leaves"
                );
            }
        }
    }

    #[test]
    fn an_empty_tree_agrees_too() {
        // The boundary the frontier has to seed correctly: no leaves at all.
        let tree = StateTree::new();
        assert_eq!(
            tree.private_note_root(),
            compute_private_note_root(&im::OrdMap::new())
        );
        assert_eq!(
            tree.private_note_root(),
            private_note_empty_hashes()[PRIVATE_NOTE_TREE_DEPTH]
        );
    }

    #[test]
    fn a_restore_in_position_order_stays_incremental_and_agrees() {
        // Restore replaying in order is an append by another name, so it must
        // keep the frontier live rather than quietly dropping to the slow path.
        let mut tree = StateTree::new();
        for i in 0..200u64 {
            tree.private_note_commitment_restore(i, commitment(i))
                .unwrap();
        }
        assert!(
            tree.private_note_frontier.is_some(),
            "restore in order keeps the frontier"
        );
        assert_eq!(
            tree.private_note_root(),
            compute_private_note_root(&tree.private_note_commitments)
        );
    }

    #[test]
    fn an_out_of_order_restore_falls_back_and_then_recovers() {
        // A restore that jumps leaves a map the frontier cannot describe. The
        // root must stay correct meanwhile — served by the rebuild — and the
        // next append has to derive the frontier again rather than fold a leaf
        // onto a stale path.
        let mut tree = StateTree::new();
        tree.private_note_commitment_restore(1, commitment(1))
            .unwrap();
        assert!(
            tree.private_note_frontier.is_none(),
            "a gap cannot be summarised"
        );
        assert!(
            tree.private_note_path_cache.is_none(),
            "a gap cannot keep a path cache either"
        );
        assert_eq!(
            tree.private_note_root(),
            compute_private_note_root(&tree.private_note_commitments),
            "the fallback still has to be right"
        );

        tree.private_note_commitment_restore(0, commitment(0))
            .unwrap();
        assert!(
            tree.private_note_frontier.is_some(),
            "the gap is filled, so it can be derived"
        );
        assert!(
            tree.private_note_path_cache.is_some(),
            "path cache recovers with the gap filled"
        );
        assert_eq!(
            tree.private_note_root(),
            compute_private_note_root(&tree.private_note_commitments)
        );

        tree.private_note_commitment_append(commitment(2)).unwrap();
        assert_eq!(
            tree.private_note_root(),
            compute_private_note_root(&tree.private_note_commitments)
        );
    }

    #[test]
    fn rollback_restores_the_root_with_the_commitments() {
        // The frontier summarises the commitments. Rolling back one without the
        // other would serve a root for a tree that no longer exists — and every
        // spend anchored to it would verify against nothing.
        let mut tree = StateTree::new();
        for i in 0..10u64 {
            tree.private_note_commitment_append(commitment(i)).unwrap();
        }
        let before = tree.private_note_root();
        let snapshot = tree.snapshot();

        for i in 10..20u64 {
            tree.private_note_commitment_append(commitment(i)).unwrap();
        }
        assert_ne!(tree.private_note_root(), before);

        tree.rollback(snapshot);
        assert_eq!(tree.private_note_root(), before);
        assert_eq!(
            tree.private_note_root(),
            compute_private_note_root(&tree.private_note_commitments)
        );
    }

    #[test]
    fn a_clone_that_diverges_keeps_its_own_root() {
        // The frontier lives behind an Arc, so a clone must copy on write. If it
        // did not, appending to one tree would move the other's root.
        let mut tree = StateTree::new();
        tree.private_note_commitment_append(commitment(0)).unwrap();
        let forked = tree.clone();

        tree.private_note_commitment_append(commitment(1)).unwrap();

        assert_ne!(tree.private_note_root(), forked.private_note_root());
        assert_eq!(
            forked.private_note_root(),
            compute_private_note_root(&forked.private_note_commitments)
        );
    }

    #[test]
    fn cached_merkle_path_matches_full_rebuild_for_random_trees() {
        // Property: the incremental level cache must produce the same
        // authentication path as rebuilding every level from scratch.
        let mut rng = 0xC0FFEE_u64;
        let mut next = || {
            rng = rng.wrapping_mul(6364136223846793005).wrapping_add(1);
            rng
        };

        for trial in 0..24u64 {
            let mut tree = StateTree::new();
            let n = 1 + (next() % 64);
            for _i in 0..n {
                let mut c = [0u8; 32];
                c[..8].copy_from_slice(&next().to_le_bytes());
                c[8..16].copy_from_slice(&trial.to_le_bytes());
                c[31] = 0x5A;
                tree.private_note_commitment_append(c).unwrap();
            }
            assert!(
                tree.private_note_path_cache.is_some(),
                "contiguous appends must keep the path cache"
            );
            for position in 0..n {
                let cached = tree
                    .private_note_merkle_path(position)
                    .expect("cached path");
                let rebuilt =
                    compute_private_note_merkle_path(&tree.private_note_commitments, position)
                        .expect("rebuilt path");
                assert_eq!(
                    cached, rebuilt,
                    "path cache diverged from rebuild at trial={trial} pos={position} n={n}"
                );
            }
        }
    }

    #[test]
    fn path_cache_survives_ordered_restore_and_rollback() {
        let mut tree = StateTree::new();
        for i in 0..16u64 {
            tree.private_note_commitment_restore(i, commitment(i))
                .unwrap();
        }
        assert!(tree.private_note_path_cache.is_some());
        let mid = tree.private_note_merkle_path(7).unwrap();
        let snapshot = tree.snapshot();

        for i in 16..24u64 {
            tree.private_note_commitment_append(commitment(i)).unwrap();
        }
        assert_ne!(tree.private_note_merkle_path(7).unwrap(), mid);

        tree.rollback(snapshot);
        assert_eq!(tree.private_note_merkle_path(7).unwrap(), mid);
        assert_eq!(
            tree.private_note_merkle_path(7).unwrap(),
            compute_private_note_merkle_path(&tree.private_note_commitments, 7).unwrap()
        );
    }
}

#[cfg(test)]
mod persist_delta_tests {
    use super::*;
    use crate::account::Account;

    fn account_id(seed: u8) -> AccountId {
        let mut bytes = [0u8; 32];
        bytes[0] = seed;
        AccountId::from_bytes(bytes)
    }

    #[test]
    fn set_storage_records_dirty_slots_and_take_drains_them() {
        let mut tree = StateTree::new();
        let id = account_id(1);
        tree.insert(Account::with_balance(id, 1));
        let slot_a = [0xAA; 32];
        let slot_b = [0xBB; 32];
        tree.set_storage(&id, slot_a, [1u8; 32]);
        tree.set_storage(&id, slot_b, [2u8; 32]);

        let slots = tree
            .dirty_storage_slots(&id)
            .expect("storage dirty")
            .clone();
        assert!(slots.contains(&slot_a));
        assert!(slots.contains(&slot_b));

        let delta = tree.take_persist_delta();
        assert!(delta.accounts.contains(&id));
        assert_eq!(delta.storage.get(&id).map(|s| s.len()), Some(2));
        assert!(tree.dirty_storage_slots(&id).is_none());
        // SMT dirty accounts remain until commit.
        assert!(tree.dirty_account_ids().any(|a| a == &id));
    }

    #[test]
    fn remove_tracks_removed_accounts_and_storage_wipe() {
        let mut tree = StateTree::new();
        let id = account_id(2);
        tree.insert(Account::with_balance(id, 1));
        tree.set_storage(&id, [3u8; 32], [4u8; 32]);
        let _ = tree.take_persist_delta();

        tree.remove(&id).expect("removed");
        let delta = tree.take_persist_delta();
        assert!(delta.removed_accounts.contains(&id));
        assert!(!delta.accounts.contains(&id));
        assert!(delta.removed_storage_accounts.contains(&id));
        assert!(delta.storage.get(&id).is_none());
    }

    #[test]
    fn commit_folds_dirty_into_persist_accum_for_later_take() {
        let mut tree = StateTree::new();
        let id = account_id(4);
        tree.insert(Account::with_balance(id, 7));
        tree.set_storage(&id, [9u8; 32], [8u8; 32]);
        tree.commit();
        assert!(tree.dirty_account_ids().next().is_none());

        let delta = tree.take_persist_delta();
        assert!(delta.accounts.contains(&id));
        assert_eq!(delta.storage.get(&id).map(|s| s.len()), Some(1));
        assert!(tree.take_persist_delta().is_empty());
    }

    #[test]
    fn clone_then_write_does_not_mutate_sibling() {
        let mut tree = StateTree::new();
        let id = account_id(3);
        tree.insert(Account::with_balance(id, 10));
        let forked = tree.clone();
        tree.insert(Account::with_balance(id, 99));
        assert_eq!(forked.get(&id).map(|a| a.balance), Some(10));
        assert_eq!(tree.get(&id).map(|a| a.balance), Some(99));
    }

    /// An idle account with no ACE that holds tokens or storage of its own is
    /// kept under the 2026-11-21 rules; it used to be expired with no way back.
    #[test]
    fn idle_account_holding_assets_elsewhere_is_not_expired() {
        let holder = AccountId::from_bytes([0x51; 32]);
        let stake = AccountId::from_bytes([0x52; 32]);
        let empty = AccountId::from_bytes([0x53; 32]);
        let build = |rules: bool| {
            let mut tree = StateTree::new();
            tree.set_block_storage_rules(if rules { 1 } else { 122_766 }, 10_000);
            for id in [holder, stake, empty] {
                tree.insert(Account::new(id));
            }
            let mut count = [0u8; 32];
            count[0] = 1;
            tree.set_storage(&token_program_account_id(), token_owner_mint_count_slot(&holder), count);
            tree.set_storage(&stake, [0x01; 32], [0x02; 32]);
            tree
        };
        let mut tree = build(true);
        tree.sweep_expired(10_000, 1);
        assert!(tree.get(&holder).is_some());
        assert!(tree.get(&stake).is_some());
        assert!(tree.get(&empty).is_none());

        let mut tree = build(false);
        tree.sweep_expired(10_000, 1);
        assert!(tree.get(&holder).is_some(), "the testnet applies the 2026-11-21 rules from genesis");
    }

    #[test]
    fn expiry_never_sweeps_storage_system_accounts() {
        let mut tree = StateTree::new();
        for id in StateTree::expiry_exempt_ids() {
            tree.insert(Account::new(id));
            tree.set_storage(&id, [1u8; 32], [2u8; 32]);
        }

        assert_eq!(tree.sweep_expired(10_000, 1), 0);
        for id in StateTree::expiry_exempt_ids() {
            assert!(tree.contains(&id));
            assert_eq!(tree.get_storage(&id, &[1u8; 32]), [2u8; 32]);
        }
    }

    /// Under the 2026-11-20 rules a slot written back to zero leaves
    /// the tree, so the root matches a state that never held it.
    #[test]
    fn zero_write_removes_the_slot_under_the_2026_11_20_rules() {
        let id = account_id(2);
        let build = |history: bool| {
            let mut tree = StateTree::new();
            tree.set_block_storage_rules(1, 0);
            tree.insert(Account::with_balance(id, 1));
            tree.set_storage(&id, [0xAA; 32], [1u8; 32]);
            if history {
                tree.set_storage(&id, [0xBB; 32], [5u8; 32]);
                tree.commit();
                tree.set_storage(&id, [0xBB; 32], [0u8; 32]);
            }
            tree
        };
        let mut tree = build(true);
        let clean = build(false);
        assert!(!tree.get_account_storage(&id).unwrap().contains_key(&[0xBB; 32]));
        assert!(tree.dirty_storage_slots(&id).unwrap().contains(&[0xBB; 32]));
        assert_eq!(tree.compute_root(), clean.compute_root());
        tree.rebuild_index();
        assert_eq!(tree.compute_root(), clean.compute_root());
    }
}
