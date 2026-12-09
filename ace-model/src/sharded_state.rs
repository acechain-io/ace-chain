//! Sharded state: wraps multiple `StateTree` instances keyed by `ShardId`.
//!
//! Each shard maintains an independent state tree. Transactions are routed
//! to the appropriate shard based on their `context_tag` (via HKDF context
//! isolation). Different shards have cryptographically disjoint state,
//! enabling zero-coordination parallel execution.
//!
//! A special "default shard" (shard 0) handles transactions with all-zero
//! context tags for backward compatibility.

use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};

use crate::account::{Account, AccountId, AccountStub, ResurrectionProof};
use crate::state_tree::{AccountProof, PersistDelta, StateSnapshot, StateTree};

/// Shard identifier (mirrors `ace_n_vm::context::ShardId` to avoid
/// a dependency from ace-model on ace-n-vm).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
pub struct ShardId(pub u64);

impl From<u64> for ShardId {
    fn from(id: u64) -> Self {
        Self(id)
    }
}

/// Snapshot of the entire sharded state for rollback support.
#[derive(Debug, Clone)]
pub struct ShardedStateSnapshot {
    snapshots: BTreeMap<ShardId, StateSnapshot>,
}

/// Multi-shard state container.
///
/// Wraps a `BTreeMap<ShardId, StateTree>` and provides deterministic,
/// ShardId-ordered access across shards. The default shard (id 0) is
/// always present.
///
/// # Where an account lives
///
/// Placement is derived from the shards themselves — an account is in the
/// shard whose tree actually holds it — and only falls back to
/// [`Self::deterministic_shard`] for ids that do not exist yet.
///
/// Account placement remains derived from shard data. A rebuildable in-memory
/// cache accelerates fallback lookups, is invalidated by every mutable-shard
/// accessor, and is never persisted or included in the state root.
#[derive(Debug)]
pub struct ShardedState {
    shards: BTreeMap<ShardId, StateTree>,
    /// Derived, non-consensus account location cache. Every API that exposes a
    /// mutable shard invalidates it; restored nodes rebuild it from shard data.
    account_shards: Arc<Mutex<Option<HashMap<AccountId, ShardId>>>>,
}

impl Clone for ShardedState {
    fn clone(&self) -> Self {
        Self {
            shards: self.shards.clone(),
            // A cloned state can diverge immediately (proposal previews do),
            // so it must never share a derived location cache with its source.
            account_shards: Arc::new(Mutex::new(None)),
        }
    }
}

/// Number of virtual shards for stable routing.
const NUM_VIRTUAL_SHARDS: u64 = 1024;

/// Per-shard incremental persistence write set.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ShardedPersistDelta {
    pub shards: BTreeMap<ShardId, PersistDelta>,
}

impl ShardedPersistDelta {
    /// Combine consecutive deltas; values are read from the newest snapshot.
    pub fn merge(&mut self, newer: Self) {
        for (shard, delta) in newer.shards {
            self.shards.entry(shard).or_default().merge(delta);
        }
    }

    pub fn is_empty(&self) -> bool {
        self.shards.values().all(|d| d.is_empty())
    }

    /// Sum of dirty accounts + storage slots across shards (full-persist heuristic).
    pub fn account_storage_dirty_count(&self) -> usize {
        self.shards
            .values()
            .map(PersistDelta::account_storage_dirty_count)
            .sum()
    }
}

impl ShardedState {
    fn invalidate_account_shards(&self) {
        *self.account_shards.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }

    /// Create a new sharded state with a single default shard.
    pub fn new() -> Self {
        let mut shards = BTreeMap::new();
        shards.insert(ShardId(0), StateTree::new());
        Self {
            shards,
            account_shards: Arc::new(Mutex::new(None)),
        }
    }

    /// Drain per-shard [`PersistDelta`]s for incremental RocksDB persistence.
    pub fn take_persist_delta(&mut self) -> ShardedPersistDelta {
        let mut shards = BTreeMap::new();
        for (shard_id, tree) in self.shards.iter_mut() {
            let delta = tree.take_persist_delta();
            if !delta.is_empty() {
                shards.insert(*shard_id, delta);
            }
        }
        ShardedPersistDelta { shards }
    }

    /// The shard an account belongs to: where it already lives, or where a new
    /// account with this id would be created.
    pub fn target_shard(&self, id: &AccountId) -> ShardId {
        self.holding_shard(id)
            .unwrap_or_else(|| Self::deterministic_shard(id))
    }

    /// Compute the default ShardId for an AccountId.
    ///
    /// Uses virtual shards (fixed at 1024) to ensure routing remains stable
    /// even if physical shards are added or removed. Only decides where a
    /// *new* account goes; an existing account stays where it is.
    pub fn deterministic_shard(id: &AccountId) -> ShardId {
        let prefix = u16::from_be_bytes([id.0[0], id.0[1]]) as u64;
        ShardId(prefix % NUM_VIRTUAL_SHARDS)
    }

    /// The shard whose tree actually holds this account, live or stubbed.
    ///
    /// Checks the likely shards first so the common case stays O(1), then
    /// falls back to a scan for accounts that execution placed in a
    /// context-tag shard.
    fn holding_shard(&self, id: &AccountId) -> Option<ShardId> {
        let deterministic = Self::deterministic_shard(id);
        for candidate in [deterministic, ShardId(0)] {
            if self
                .shards
                .get(&candidate)
                .is_some_and(|state| state.contains(id) || state.is_stubbed(id))
            {
                return Some(candidate);
            }
        }
        let mut cached = self.account_shards.lock().unwrap_or_else(|e| e.into_inner());
        if cached.is_none() {
            let mut rebuilt = HashMap::new();
            for (shard, state) in &self.shards {
                for (account, _) in state.iter() {
                    rebuilt.entry(*account).or_insert(*shard);
                }
                for (account, _) in state.iter_stubs() {
                    rebuilt.entry(*account).or_insert(*shard);
                }
            }
            *cached = Some(rebuilt);
        }
        cached.as_ref().and_then(|index| index.get(id).copied())
    }

    /// Create from an existing `StateTree` (placed in the default shard).
    ///
    /// This is the primary migration path: existing code using a single
    /// `StateTree` can wrap it in a `ShardedState` with zero overhead.
    pub fn from_state_tree(state: StateTree) -> Self {
        // Everything lands in shard 0 and stays there: placement is read back
        // off the shards, so a migrated account keeps its home until something
        // explicitly moves it.
        let mut shards = BTreeMap::new();
        shards.insert(ShardId(0), state);
        Self {
            shards,
            account_shards: Arc::new(Mutex::new(None)),
        }
    }

    /// Extract the default shard's `StateTree` (for backward compatibility).
    pub fn into_default_state_tree(mut self) -> StateTree {
        self.shards.remove(&ShardId(0)).unwrap_or_default()
    }

    /// Get a reference to the default shard's `StateTree`.
    pub fn default_shard(&self) -> &StateTree {
        self.shards.get(&ShardId(0)).expect("default shard missing")
    }

    /// Get a mutable reference to the default shard's `StateTree`.
    pub fn default_shard_mut(&mut self) -> &mut StateTree {
        *self.account_shards.lock().unwrap_or_else(|e| e.into_inner()) = None;
        self.shards
            .get_mut(&ShardId(0))
            .expect("default shard missing")
    }

    /// Get or create a shard's `StateTree`.
    pub fn shard_mut(&mut self, id: ShardId) -> &mut StateTree {
        *self.account_shards.lock().unwrap_or_else(|e| e.into_inner()) = None;
        self.shards.entry(id).or_default()
    }

    /// Get a shard's `StateTree` mutably, only if it already exists.
    /// Unlike `shard_mut`, this does NOT create new shards.
    pub fn get_shard_mut(&mut self, id: ShardId) -> Option<&mut StateTree> {
        *self.account_shards.lock().unwrap_or_else(|e| e.into_inner()) = None;
        self.shards.get_mut(&id)
    }

    /// Get a shard's `StateTree` if it exists.
    pub fn shard(&self, id: ShardId) -> Option<&StateTree> {
        self.shards.get(&id)
    }

    /// Number of active shards.
    pub fn shard_count(&self) -> usize {
        self.shards.len()
    }

    /// Iterate over all shards.
    pub fn iter_shards(&self) -> impl Iterator<Item = (&ShardId, &StateTree)> {
        self.shards.iter()
    }

    /// Iterate over all shards mutably.
    pub fn iter_shards_mut(&mut self) -> impl Iterator<Item = (&ShardId, &mut StateTree)> {
        *self.account_shards.lock().unwrap_or_else(|e| e.into_inner()) = None;
        self.shards.iter_mut()
    }

    /// Look up an account.
    ///
    /// `target_shard` already resolves to whichever shard holds the account,
    /// so this finds accounts wherever execution placed them — including ones
    /// created directly on shard 0 by transfer auto-create.
    pub fn get(&self, id: &AccountId) -> Option<&Account> {
        let shard_id = self.target_shard(id);
        if let Some(acct) = self.shards.get(&shard_id).and_then(|s| s.get(id)) {
            return Some(acct);
        }
        // Fallback: check default shard for unindexed accounts.
        if shard_id.0 != 0 {
            if let Some(acct) = self.shards.get(&ShardId(0)).and_then(|s| s.get(id)) {
                return Some(acct);
            }
        }
        None
    }

    /// Look up an account mutably with O(1) targeting.
    pub fn get_mut(&mut self, id: &AccountId) -> Option<&mut Account> {
        let shard_id = self.target_shard(id);
        if self.shards.get(&shard_id).and_then(|s| s.get(id)).is_some() {
            return self.shards.get_mut(&shard_id).and_then(|s| s.get_mut(id));
        }
        // Fallback: check default shard.
        if shard_id.0 != 0
            && self
                .shards
                .get(&ShardId(0))
                .and_then(|s| s.get(id))
                .is_some()
        {
            return self.shards.get_mut(&ShardId(0)).and_then(|s| s.get_mut(id));
        }
        None
    }

    /// Check if an account exists with O(1) targeting.
    pub fn contains(&self, id: &AccountId) -> bool {
        let shard_id = self.target_shard(id);
        if self.shards.get(&shard_id).is_some_and(|s| s.contains(id)) {
            return true;
        }
        // Fallback: check default shard for unindexed accounts.
        shard_id.0 != 0 && self.shards.get(&ShardId(0)).is_some_and(|s| s.contains(id))
    }

    /// Total number of accounts across all shards.
    pub fn total_account_count(&self) -> usize {
        self.shards.values().map(|s| s.account_count()).sum()
    }

    /// Global private-note root. Private notes are a chain-level pool and are
    /// stored on the default shard for deterministic RPC/indexer access.
    pub fn private_note_root(&self) -> [u8; 32] {
        self.default_shard().private_note_root()
    }

    pub fn private_note_commitment_count(&self) -> u64 {
        self.default_shard().private_note_commitment_count()
    }

    pub fn private_note_commitment_contains(&self, commitment: &[u8; 32]) -> bool {
        self.default_shard()
            .private_note_commitment_contains(commitment)
    }

    pub fn private_note_commitment_position(&self, commitment: &[u8; 32]) -> Option<u64> {
        self.default_shard()
            .private_note_commitment_position(commitment)
    }

    pub fn private_note_merkle_path(&self, position: u64) -> Option<Vec<([u8; 32], bool)>> {
        self.default_shard().private_note_merkle_path(position)
    }

    pub fn private_note_nullifier_contains(&self, nullifier: &[u8; 32]) -> bool {
        self.default_shard()
            .private_note_nullifier_contains(nullifier)
    }

    // ── Inclusion proofs ──

    /// Prove an account against the aggregated state root.
    ///
    /// The returned proof is self-contained: it carries both the account's
    /// path within its own shard and the shard roots needed to reach the
    /// global root, so a verifier needs nothing but a trusted
    /// [`Self::compute_root`] value.
    pub fn account_proof(&self, id: &AccountId) -> ShardedAccountProof {
        let shard_roots = self.shard_roots();
        match self.holding_shard(id) {
            Some(shard) => ShardedAccountProof {
                shard: Some(shard),
                proofs: vec![(shard.0, self.shards[&shard].account_proof(id))],
                shard_roots,
            },
            // Nothing constrains which shard an account may sit in, so absence
            // has to be shown in every one of them.
            None => ShardedAccountProof {
                shard: None,
                proofs: self
                    .shards
                    .iter()
                    .map(|(shard, state)| (shard.0, state.account_proof(id)))
                    .collect(),
                shard_roots,
            },
        }
    }

    /// Prove a contract-storage slot against its account's storage root.
    pub fn storage_proof(
        &self,
        account: &AccountId,
        slot: &[u8; 32],
    ) -> crate::state_tree::StorageProof {
        match self
            .holding_shard(account)
            .and_then(|shard| self.shards.get(&shard))
        {
            Some(state) => state.storage_proof(account, slot),
            None => StateTree::new().storage_proof(account, slot),
        }
    }

    /// Fold pending Merkle writes into every shard's index.
    ///
    /// Optional; see [`StateTree::commit`].
    pub fn commit(&mut self) {
        for state in self.shards.values_mut() {
            state.commit();
        }
    }

    /// Bulk-rebuild every shard's Merkle index.
    ///
    /// See [`StateTree::rebuild_index`]; used after restoring state from disk.
    pub fn rebuild_index(&mut self) {
        for state in self.shards.values_mut() {
            state.rebuild_index();
        }
    }

    // ── Delegation methods (StateTree-compatible interface) ──

    /// Insert or update an account using O(1) shard targeting.
    ///
    /// The account is placed in its deterministic shard. If it previously
    /// existed in a different shard (e.g. before sharding or manual move),
    /// it is migrated to the new location.
    pub fn insert(&mut self, account: Account) {
        self.invalidate_account_shards();
        let id = account.id_com;
        let shard_id = self.target_shard(&id);

        // Ensure no duplicates: check indexed location first, then default shard.
        // `target_shard` already resolves to wherever the account lives, so a
        // migration only happens for an id that is genuinely somewhere else.
        let carried = match self.holding_shard(&id) {
            Some(old_shard) if old_shard != shard_id => self.evict_for_migration(old_shard, &id),
            _ => None,
        };

        self.shards.entry(shard_id).or_default().insert(account);
        self.restore_migrated_storage(shard_id, &id, carried);
    }

    /// Remove an account from `shard` as part of moving it elsewhere, handing
    /// back the contract storage that move must not destroy.
    ///
    /// `StateTree::remove` drops an account's storage along with the account —
    /// correct for a deletion, but a migration is not a deletion. Callers must
    /// pass the result to [`Self::restore_migrated_storage`] once the account
    /// has landed in its new shard.
    #[must_use = "migrated storage must be restored into the destination shard"]
    fn evict_for_migration(
        &mut self,
        shard: ShardId,
        id: &AccountId,
    ) -> Option<im::OrdMap<[u8; 32], [u8; 32]>> {
        let state = self.shards.get_mut(&shard)?;
        let storage = state.get_account_storage(id).cloned();
        state.remove(id);
        storage
    }

    /// Re-apply storage captured by [`Self::evict_for_migration`].
    fn restore_migrated_storage(
        &mut self,
        shard: ShardId,
        id: &AccountId,
        storage: Option<im::OrdMap<[u8; 32], [u8; 32]>>,
    ) {
        let Some(storage) = storage else { return };
        if storage.is_empty() {
            return;
        }
        let state = self.shards.entry(shard).or_default();
        for (slot, value) in storage {
            state.set_storage(id, slot, value);
        }
    }

    /// Insert an account into a specific shard and update the manual index.
    pub fn insert_into_shard(&mut self, shard: ShardId, account: Account) {
        let id = account.id_com;
        // Maintain invariant: each AccountId exists in at most one shard.
        let carried = match self.holding_shard(&id) {
            Some(old_shard) if old_shard != shard => self.evict_for_migration(old_shard, &id),
            _ => None,
        };
        self.shard_mut(shard).insert(account);
        self.restore_migrated_storage(shard, &id, carried);
    }

    /// Remove an account from whichever shard contains it.
    pub fn remove(&mut self, id: &AccountId) -> Option<Account> {
        self.invalidate_account_shards();
        for state in self.shards.values_mut() {
            if state.contains(id) {
                return state.remove(id);
            }
        }
        None
    }

    /// Number of accounts (alias for total_account_count).
    pub fn account_count(&self) -> usize {
        self.total_account_count()
    }

    /// Iterate over all hot accounts across all shards.
    pub fn iter(&self) -> impl Iterator<Item = (&AccountId, &Account)> {
        self.shards.values().flat_map(|s| s.iter())
    }

    // ── Cross-chain address resolution ──

    /// Resolve an EVM address across all shards.
    pub fn resolve_evm(&self, evm_addr: &[u8; 20]) -> Option<AccountId> {
        for state in self.shards.values() {
            if let Some(id) = state.resolve_evm(evm_addr) {
                return Some(*id);
            }
        }
        None
    }

    /// Resolve an EVM address across all shards.
    pub fn resolve_evm_account_id(&self, evm_addr: &[u8; 20]) -> Option<AccountId> {
        for state in self.shards.values() {
            if let Some(id) = state.resolve_evm_account_id(evm_addr) {
                return Some(id);
            }
        }
        None
    }

    /// Resolve a TRON address across all shards.
    pub fn resolve_tron_account_id(&self, tron_addr: &[u8; 20]) -> Option<AccountId> {
        for state in self.shards.values() {
            if let Some(id) = state.resolve_tron_account_id(tron_addr) {
                return Some(id);
            }
        }
        None
    }

    /// Resolve a Solana pubkey across all shards.
    pub fn resolve_solana_account_id(&self, pubkey: &[u8; 32]) -> Option<AccountId> {
        for state in self.shards.values() {
            if let Some(id) = state.resolve_solana_account_id(pubkey) {
                return Some(id);
            }
        }
        None
    }

    /// Resolve a Bitcoin script across all shards.
    pub fn resolve_btc_account_id(&self, script: &[u8]) -> Option<AccountId> {
        for state in self.shards.values() {
            if let Some(id) = state.resolve_btc_account_id(script) {
                return Some(id);
            }
        }
        None
    }

    /// Resolve an XID across all shards.
    pub fn resolve_xid_account_id(&self, xid: &[u8; 32]) -> Option<AccountId> {
        for state in self.shards.values() {
            if let Some(id) = state.resolve_xid_account_id(xid) {
                return Some(id);
            }
        }
        None
    }

    /// Resolve a PQC xaddress fingerprint across all shards.
    pub fn resolve_xaddress_account_id(&self, xaddress: &[u8; 32]) -> Option<AccountId> {
        for state in self.shards.values() {
            if let Some(id) = state.resolve_xaddress_account_id(xaddress) {
                return Some(id);
            }
        }
        None
    }

    /// Return the EVM address for an account across all shards.
    pub fn evm_address(&self, id: &AccountId) -> Option<[u8; 20]> {
        for state in self.shards.values() {
            if let Some(addr) = state.evm_address(id) {
                return Some(addr);
            }
        }
        None
    }

    /// Return the TRON address for an account across all shards.
    pub fn tron_address(&self, id: &AccountId) -> Option<[u8; 20]> {
        for state in self.shards.values() {
            if let Some(addr) = state.tron_address(id) {
                return Some(addr);
            }
        }
        None
    }

    // ── Contract storage ──

    /// Get a storage value across all shards.
    pub fn get_storage(&self, account: &AccountId, slot: &[u8; 32]) -> [u8; 32] {
        for state in self.shards.values() {
            if state.contains(account) {
                return state.get_storage(account, slot);
            }
        }
        [0u8; 32]
    }

    /// Set a storage value (in the shard containing the account, or default).
    pub fn set_storage(&mut self, account: &AccountId, slot: [u8; 32], value: [u8; 32]) {
        for state in self.shards.values_mut() {
            if state.contains(account) {
                state.set_storage(account, slot, value);
                return;
            }
        }
        self.default_shard_mut().set_storage(account, slot, value);
    }

    /// Get account storage map across all shards.
    pub fn get_account_storage(
        &self,
        account: &AccountId,
    ) -> Option<&im::OrdMap<[u8; 32], [u8; 32]>> {
        for state in self.shards.values() {
            if let Some(storage) = state.get_account_storage(account) {
                return Some(storage);
            }
        }
        None
    }

    /// Store bytecode for an account.
    pub fn set_code(&mut self, account: &AccountId, code: Vec<u8>) -> Option<[u8; 32]> {
        for state in self.shards.values_mut() {
            if state.contains(account) {
                return state.set_code(account, code);
            }
        }
        None
    }

    /// Get bytecode for an account across all shards.
    pub fn get_code(&self, account: &AccountId) -> Option<&[u8]> {
        for state in self.shards.values() {
            if let Some(code) = state.get_code(account) {
                return Some(code);
            }
        }
        None
    }

    // ── Stub tier (state expiry) ──

    /// Check if an account is stubbed in any shard.
    pub fn is_stubbed(&self, id: &AccountId) -> bool {
        self.shards.values().any(|s| s.is_stubbed(id))
    }

    /// Get stub across all shards.
    pub fn get_stub(&self, id: &AccountId) -> Option<&AccountStub> {
        for state in self.shards.values() {
            if let Some(stub) = state.get_stub(id) {
                return Some(stub);
            }
        }
        None
    }

    /// Insert a stub into the default shard.
    pub fn insert_stub(&mut self, stub: AccountStub) {
        self.default_shard_mut().insert_stub(stub);
    }

    /// Iterate over all stubs across all shards.
    pub fn iter_stubs(&self) -> impl Iterator<Item = (&AccountId, &AccountStub)> {
        self.shards.values().flat_map(|s| s.iter_stubs())
    }

    /// Total stub count across all shards.
    pub fn stub_count(&self) -> usize {
        self.shards.values().map(|s| s.stub_count()).sum()
    }

    /// Expire an account in whichever shard contains it.
    pub fn expire_account(&mut self, id: &AccountId, current_slot: u64) -> Option<AccountStub> {
        for state in self.shards.values_mut() {
            if state.contains(id) {
                return state.expire_account(id, current_slot);
            }
        }
        None
    }

    /// Resurrect an expired account.
    pub fn resurrect_account(
        &mut self,
        proof: &ResurrectionProof,
        new_slot: u64,
    ) -> Result<(), &'static str> {
        let id = proof.account.id_com;
        for state in self.shards.values_mut() {
            if state.is_stubbed(&id) {
                return state.resurrect_account(proof, new_slot);
            }
        }
        Err("account is not expired in any shard")
    }

    /// Sweep expired accounts across all shards.
    pub fn sweep_expired(&mut self, current_slot: u64, expiry_period: u64) -> usize {
        self.invalidate_account_shards();
        self.shards
            .values_mut()
            .map(|s| s.sweep_expired(current_slot, expiry_period))
            .sum()
    }

    /// Incrementally sweep across shards in deterministic ShardId/account order.
    pub fn sweep_expired_bounded(
        &mut self,
        current_slot: u64,
        expiry_period: u64,
        start_shard: Option<ShardId>,
        start_account: Option<AccountId>,
        max_scan: usize,
    ) -> (usize, Option<(ShardId, AccountId)>) {
        self.invalidate_account_shards();
        let shard_ids: Vec<ShardId> = self.shards.keys().copied().collect();
        let mut remaining = max_scan;
        let mut expired = 0usize;
        let mut first = true;
        for shard_id in shard_ids {
            if start_shard.is_some_and(|start| shard_id < start) {
                continue;
            }
            if remaining == 0 {
                break;
            }
            let cursor = if first && start_shard == Some(shard_id) {
                start_account
            } else {
                None
            };
            first = false;
            let Some(shard) = self.shards.get_mut(&shard_id) else {
                continue;
            };
            let (count, next, scanned) =
                shard.sweep_expired_bounded(current_slot, expiry_period, cursor, remaining);
            expired += count;
            remaining = remaining.saturating_sub(scanned);
            if let Some(account) = next {
                return (expired, Some((shard_id, account)));
            }
        }
        (expired, None)
    }

    /// Compute the aggregated state root across all shards.
    ///
    /// `global_root = SHA-256(shard_0_root || shard_1_root || ... || shard_N_root)`
    ///
    /// Shard roots are sorted by `ShardId` for determinism.
    /// If only one shard exists, returns that shard's root directly
    /// (backward compatible with pre-sharding state roots).
    pub fn compute_root(&self) -> [u8; 32] {
        if self.shards.len() == 1 {
            // Single shard: return its root directly for backward compatibility.
            return self
                .shards
                .values()
                .next()
                .expect("at least one shard")
                .compute_root();
        }

        aggregate_shard_roots(&self.shard_roots())
    }

    /// Every shard's root, ascending by `ShardId`.
    pub fn shard_roots(&self) -> Vec<(u64, [u8; 32])> {
        // BTreeMap already iterates in ShardId order.
        self.shards
            .iter()
            .map(|(id, state)| (id.0, state.compute_root()))
            .collect()
    }

    /// Take a snapshot of all shards for rollback.
    pub fn snapshot(&self) -> ShardedStateSnapshot {
        ShardedStateSnapshot {
            snapshots: self
                .shards
                .iter()
                .map(|(&id, state)| (id, state.snapshot()))
                .collect(),
        }
    }

    /// Rollback all shards to a previous snapshot.
    pub fn rollback(&mut self, snapshot: ShardedStateSnapshot) {
        self.invalidate_account_shards();
        // Remove shards that weren't in the snapshot.
        self.shards
            .retain(|id, _| snapshot.snapshots.contains_key(id));
        // Restore each shard.
        for (id, snap) in snapshot.snapshots {
            if let Some(state) = self.shards.get_mut(&id) {
                state.rollback(snap);
            } else {
                let mut state = StateTree::new();
                state.rollback(snap);
                self.shards.insert(id, state);
            }
        }
    }
}

/// Combine per-shard roots into the aggregated state root.
///
/// Shared by [`ShardedState::compute_root`] and
/// [`ShardedAccountProof::verify`] so the two can never disagree about what
/// the global root is. `shard_roots` must be ascending by shard id.
///
/// A single shard yields its root unchanged, keeping parity with
/// pre-sharding state roots.
pub fn aggregate_shard_roots(shard_roots: &[(u64, [u8; 32])]) -> [u8; 32] {
    if let [(_, only)] = shard_roots {
        return *only;
    }
    let mut hasher = Sha256::new();
    hasher.update(b"ACE-SHARDED-STATE-V1");
    for (shard_id, root) in shard_roots {
        hasher.update(shard_id.to_le_bytes());
        hasher.update(root);
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&hasher.finalize());
    out
}

/// An account proof that verifies against the aggregated state root.
///
/// Wraps within-shard [`AccountProof`]s with the shard roots needed to climb to
/// the global root. Aggregation is a flat hash over every shard, so all the
/// roots are required — there is no shorter path.
///
/// Presence and absence carry different evidence. A present account needs one
/// membership proof, in the shard that holds it. An absent account needs an
/// absence proof in *every* shard: execution may place an account in any
/// context-tag shard, and nothing in the state root pins it to one, so showing
/// it missing from a single shard proves nothing about the others.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ShardedAccountProof {
    /// Shard holding the account, or `None` when it exists nowhere.
    pub shard: Option<ShardId>,
    /// `(shard_id, proof)` pairs: one membership proof when `shard` is set,
    /// otherwise an absence proof for every shard.
    pub proofs: Vec<(u64, AccountProof)>,
    /// `(shard_id, root)` for every shard, ascending by shard id.
    pub shard_roots: Vec<(u64, [u8; 32])>,
}

impl ShardedAccountProof {
    /// Check this proof against a trusted aggregated state root.
    pub fn verify(&self, state_root: &[u8; 32]) -> bool {
        // Ascending order and uniqueness are what make the aggregate
        // well-defined; a proof that reorders or repeats shards could otherwise
        // present a different multiset of roots.
        if !self.shard_roots.windows(2).all(|w| w[0].0 < w[1].0) {
            return false;
        }
        if aggregate_shard_roots(&self.shard_roots) != *state_root {
            return false;
        }

        // Every carried proof must check out against its own shard's root.
        for (shard_id, proof) in &self.proofs {
            let Some((_, shard_root)) = self.shard_roots.iter().find(|(id, _)| id == shard_id)
            else {
                return false;
            };
            if !proof.verify(shard_root) {
                return false;
            }
        }

        match self.shard {
            // Present: exactly one proof, in the named shard, and it must
            // actually assert presence.
            Some(shard) => {
                matches!(self.proofs.as_slice(), [(shard_id, proof)]
                    if *shard_id == shard.0 && !proof.is_absence())
            }
            // Absent: every shard accounted for, each one showing absence.
            None => {
                self.proofs.len() == self.shard_roots.len()
                    && self.proofs.iter().all(|(_, proof)| proof.is_absence())
                    && self
                        .shard_roots
                        .iter()
                        .all(|(shard_id, _)| self.proofs.iter().any(|(id, _)| id == shard_id))
            }
        }
    }

    /// Whether this proof asserts the account does not exist.
    pub fn is_absence(&self) -> bool {
        self.shard.is_none()
    }

    /// The proved account, when present.
    pub fn account(&self) -> Option<&Account> {
        self.proofs.first()?.1.account.as_ref()
    }

    /// Storage root of the proved account, for chaining a
    /// [`crate::state_tree::StorageProof`].
    pub fn storage_root(&self) -> Option<[u8; 32]> {
        self.shard?;
        Some(self.proofs.first()?.1.storage_root)
    }
}

impl Default for ShardedState {
    fn default() -> Self {
        Self::new()
    }
}

impl ShardedStateSnapshot {
    /// Number of accounts in the snapshot across all shards.
    pub fn account_count(&self) -> usize {
        self.snapshots.values().map(|s| s.account_count()).sum()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::account::Account;

    #[test]
    fn default_shard_exists() {
        let state = ShardedState::new();
        assert_eq!(state.shard_count(), 1);
        assert!(state.shard(ShardId(0)).is_some());
    }

    #[test]
    fn from_state_tree_preserves_accounts() {
        let mut tree = StateTree::new();
        let id = AccountId([1u8; 32]);
        tree.insert(Account::new(id));

        let sharded = ShardedState::from_state_tree(tree);
        assert!(sharded.contains(&id));
        assert_eq!(sharded.total_account_count(), 1);
    }

    #[test]
    fn multi_shard_isolation() {
        let mut state = ShardedState::new();
        let id_a = AccountId([0xAA; 32]);
        let id_b = AccountId([0xBB; 32]);

        state.insert_into_shard(ShardId(0), Account::new(id_a));
        state.insert_into_shard(ShardId(1), Account::new(id_b));

        assert_eq!(state.shard_count(), 2);
        assert!(state.shard(ShardId(0)).unwrap().contains(&id_a));
        assert!(!state.shard(ShardId(0)).unwrap().contains(&id_b));
        assert!(state.shard(ShardId(1)).unwrap().contains(&id_b));
        assert!(!state.shard(ShardId(1)).unwrap().contains(&id_a));
    }

    #[test]
    fn single_shard_root_backward_compatible() {
        let mut tree = StateTree::new();
        let id = AccountId([1u8; 32]);
        tree.insert(Account::new(id));
        let expected_root = tree.compute_root();

        let sharded = ShardedState::from_state_tree(tree);
        assert_eq!(sharded.compute_root(), expected_root);
    }

    #[test]
    fn multi_shard_root_differs_from_single() {
        let mut state = ShardedState::new();
        let id_a = AccountId([0xAA; 32]);
        let id_b = AccountId([0xBB; 32]);
        state.insert(Account::new(id_a));

        let single_root = state.compute_root();

        state.insert_into_shard(ShardId(1), Account::new(id_b));
        let multi_root = state.compute_root();

        assert_ne!(single_root, multi_root);
    }

    #[test]
    fn snapshot_and_rollback() {
        let mut state = ShardedState::new();
        let id = AccountId([1u8; 32]);
        state.insert(Account::with_balance(id, 100));

        let snap = state.snapshot();

        // Modify state
        state.get_mut(&id).unwrap().balance = 0;
        assert_eq!(state.get(&id).unwrap().balance, 0);

        // Rollback
        state.rollback(snap);
        assert_eq!(state.get(&id).unwrap().balance, 100);
    }

    #[test]
    fn cross_shard_lookup() {
        let mut state = ShardedState::new();
        let id = AccountId([0x42; 32]);
        state.insert_into_shard(ShardId(5), Account::new(id));

        // Should find via global lookup
        assert!(state.get(&id).is_some());
        assert!(state.contains(&id));
        assert_eq!(state.total_account_count(), 1);
    }

    #[test]
    fn insert_into_shard_removes_from_old_shard() {
        let mut state = ShardedState::new();
        let id = AccountId([0xCC; 32]);

        // Insert into shard 1
        state.insert_into_shard(ShardId(1), Account::with_balance(id, 50));
        assert!(state.shard(ShardId(1)).unwrap().contains(&id));
        assert_eq!(state.total_account_count(), 1);

        // Move to shard 2 — should be removed from shard 1
        state.insert_into_shard(ShardId(2), Account::with_balance(id, 100));
        assert!(!state.shard(ShardId(1)).unwrap().contains(&id));
        assert!(state.shard(ShardId(2)).unwrap().contains(&id));
        assert_eq!(state.total_account_count(), 1);
        assert_eq!(state.get(&id).unwrap().balance, 100);
    }

    #[test]
    fn deterministic_iteration_order() {
        let mut state = ShardedState::new();
        // Insert shards in non-sequential order
        state.shard_mut(ShardId(5));
        state.shard_mut(ShardId(2));
        state.shard_mut(ShardId(9));

        let ids: Vec<u64> = state.iter_shards().map(|(id, _)| id.0).collect();
        assert_eq!(ids, vec![0, 2, 5, 9]);
    }

    // ── Cross-shard migration must not destroy contract storage ──

    #[test]
    fn migrating_an_account_between_shards_keeps_its_storage() {
        let mut state = ShardedState::new();
        let id = AccountId([7u8; 32]);

        // Land the account in shard 0 with storage, the way an auto-created
        // account does.
        state
            .shard_mut(ShardId(0))
            .insert(Account::with_balance(id, 100));
        state
            .shard_mut(ShardId(0))
            .set_storage(&id, [1u8; 32], [42u8; 32]);
        state
            .shard_mut(ShardId(0))
            .set_storage(&id, [2u8; 32], [43u8; 32]);

        // Re-inserting migrates it to its deterministic shard.
        state.insert(Account::with_balance(id, 100));

        assert_eq!(
            state.get_storage(&id, &[1u8; 32]),
            [42u8; 32],
            "migration must carry contract storage to the new shard"
        );
        assert_eq!(state.get_storage(&id, &[2u8; 32]), [43u8; 32]);
    }

    #[test]
    fn insert_into_shard_carries_storage() {
        let mut state = ShardedState::new();
        let id = AccountId([9u8; 32]);

        state.insert_into_shard(ShardId(3), Account::with_balance(id, 1));
        state
            .shard_mut(ShardId(3))
            .set_storage(&id, [5u8; 32], [55u8; 32]);

        state.insert_into_shard(ShardId(4), Account::with_balance(id, 2));

        assert_eq!(state.get_storage(&id, &[5u8; 32]), [55u8; 32]);
        assert!(state.shard(ShardId(4)).unwrap().contains(&id));
        assert!(!state.shard(ShardId(3)).unwrap().contains(&id));
    }

    #[test]
    fn deleting_an_account_still_drops_its_storage() {
        // The migration fix must not turn `remove` into a leak.
        let mut state = ShardedState::new();
        let id = AccountId([11u8; 32]);
        state.insert(Account::with_balance(id, 1));
        state.set_storage(&id, [1u8; 32], [1u8; 32]);

        state.remove(&id);
        assert_eq!(state.get_storage(&id, &[1u8; 32]), [0u8; 32]);
    }

    // ── Proofs against the aggregated root ──

    #[test]
    fn account_proof_verifies_against_the_global_root_single_shard() {
        let mut state = ShardedState::new();
        for i in 0..40u8 {
            state.insert(Account::with_balance(AccountId([i; 32]), i as u64));
        }
        let root = state.compute_root();

        for i in 0..40u8 {
            let proof = state.account_proof(&AccountId([i; 32]));
            assert!(proof.verify(&root), "proof failed for {i}");
            assert!(!proof.is_absence());
        }
    }

    #[test]
    fn account_proof_verifies_against_the_global_root_multi_shard() {
        let mut state = ShardedState::new();
        for i in 0..60u8 {
            state.insert_into_shard(
                ShardId((i % 4) as u64),
                Account::with_balance(AccountId([i; 32]), i as u64),
            );
        }
        assert!(state.shard_count() > 1, "expected a multi-shard state");
        let root = state.compute_root();

        for i in 0..60u8 {
            let proof = state.account_proof(&AccountId([i; 32]));
            assert!(
                proof.verify(&root),
                "proof for {i} must chain from its shard up to the global root"
            );
        }

        // Absence still proves — and must account for every shard, since
        // nothing constrains which shard an account could occupy.
        let missing = state.account_proof(&AccountId([200u8; 32]));
        assert!(missing.is_absence());
        assert!(missing.verify(&root));
        assert_eq!(
            missing.proofs.len(),
            state.shard_count(),
            "absence must be shown in every shard"
        );
    }

    #[test]
    fn a_proof_with_tampered_shard_roots_fails() {
        let mut state = ShardedState::new();
        for i in 0..30u8 {
            state.insert_into_shard(
                ShardId((i % 3) as u64),
                Account::with_balance(AccountId([i; 32]), i as u64),
            );
        }
        let root = state.compute_root();
        let id = AccountId([5u8; 32]);

        let mut forged = state.account_proof(&id);
        assert!(forged.verify(&root));
        forged.shard_roots[0].1 = [0xAAu8; 32];
        assert!(
            !forged.verify(&root),
            "a tampered shard root must not verify"
        );

        // Reordering the shard roots must also fail, not silently re-hash.
        let mut reordered = state.account_proof(&id);
        reordered.shard_roots.reverse();
        assert!(!reordered.verify(&root));

        // Claiming the account lives in a shard it does not.
        let mut relabelled = state.account_proof(&id);
        relabelled.shard = Some(ShardId(999));
        assert!(!relabelled.verify(&root));

        // Claiming absence while carrying a membership proof.
        let mut mislabelled = state.account_proof(&id);
        mislabelled.shard = None;
        assert!(!mislabelled.verify(&root));

        // A partial absence proof — one shard omitted — must not pass.
        let mut partial = state.account_proof(&AccountId([201u8; 32]));
        assert!(partial.verify(&root));
        partial.proofs.pop();
        assert!(
            !partial.verify(&root),
            "absence in a subset of shards proves nothing"
        );
    }

    #[test]
    fn a_stale_proof_fails_after_the_state_moves() {
        let mut state = ShardedState::new();
        for i in 0..20u8 {
            state.insert(Account::with_balance(AccountId([i; 32]), i as u64));
        }
        let proof = state.account_proof(&AccountId([5u8; 32]));
        assert!(proof.verify(&state.compute_root()));

        state.insert(Account::with_balance(AccountId([5u8; 32]), 9999));
        assert!(!proof.verify(&state.compute_root()));
    }

    #[test]
    fn rebuild_index_preserves_every_shard_root() {
        let mut state = ShardedState::new();
        for i in 0..50u8 {
            state.insert_into_shard(
                ShardId((i % 3) as u64),
                Account::with_balance(AccountId([i; 32]), i as u64),
            );
            state.set_storage(&AccountId([i; 32]), [i; 32], [i.wrapping_mul(3); 32]);
        }
        let before = state.compute_root();

        state.rebuild_index();
        assert_eq!(
            state.compute_root(),
            before,
            "a bulk rebuild must reproduce the incrementally-maintained root"
        );
    }

    // ── Placement must be a function of state, not of history ──

    /// The divergence this closes: execution writes a whole `StateTree` back
    /// through `shard_mut`, which no side index can observe. A long-running
    /// node and a freshly-restored one would then disagree about where an
    /// account lives, place the next write differently, and compute different
    /// aggregate state roots from identical data.
    #[test]
    fn placement_is_read_off_the_shards_not_remembered() {
        let id = AccountId([0x43; 32]);
        let context_shard = ShardId(7);
        assert_ne!(
            ShardedState::deterministic_shard(&id),
            context_shard,
            "test needs an account whose default shard is not the context shard"
        );

        // A node that has been running: execution dropped the account into a
        // context-tag shard by replacing that shard's tree wholesale.
        let mut running = ShardedState::new();
        let mut tree = StateTree::new();
        tree.insert(Account::with_balance(id, 500));
        *running.shard_mut(context_shard) = tree;

        // A node that restored the same data, account placed shard by shard.
        let mut restored = ShardedState::new();
        restored.insert_into_shard(context_shard, Account::with_balance(id, 500));

        assert_eq!(
            running.compute_root(),
            restored.compute_root(),
            "identical data must give identical roots regardless of how it got there"
        );
        assert_eq!(running.target_shard(&id), context_shard);
        assert_eq!(restored.target_shard(&id), context_shard);

        // And the next write must land in the same place on both.
        running.insert(Account::with_balance(id, 600));
        restored.insert(Account::with_balance(id, 600));
        assert_eq!(
            running.compute_root(),
            restored.compute_root(),
            "a subsequent write must not fork placement"
        );
        assert_eq!(running.total_account_count(), 1, "no duplicate copies");
        assert_eq!(restored.total_account_count(), 1);
    }

    #[test]
    fn an_existing_account_is_not_dragged_to_its_default_shard() {
        let id = AccountId([0x43; 32]);
        let context_shard = ShardId(7);
        let mut state = ShardedState::new();
        state.insert_into_shard(context_shard, Account::with_balance(id, 1));
        state.set_storage(&id, [3u8; 32], [4u8; 32]);

        // Re-inserting must update it in place, not relocate it.
        state.insert(Account::with_balance(id, 2));

        assert_eq!(state.target_shard(&id), context_shard);
        assert_eq!(state.get(&id).expect("account").balance, 2);
        assert_eq!(state.get_storage(&id, &[3u8; 32]), [4u8; 32]);
        assert_eq!(state.total_account_count(), 1);
    }

    #[test]
    fn a_brand_new_account_goes_to_its_deterministic_shard() {
        let id = AccountId([0x43; 32]);
        let mut state = ShardedState::new();
        state.insert(Account::with_balance(id, 1));
        assert_eq!(
            state.target_shard(&id),
            ShardedState::deterministic_shard(&id)
        );
    }

    #[test]
    fn a_stubbed_account_keeps_its_shard() {
        let id = AccountId([0x43; 32]);
        let context_shard = ShardId(7);
        let mut state = ShardedState::new();
        state.insert_into_shard(context_shard, Account::with_balance(id, 0));
        state.expire_account(&id, 100);

        assert!(state.shard(context_shard).unwrap().is_stubbed(&id));
        assert_eq!(
            state.target_shard(&id),
            context_shard,
            "an expired account must still resolve to the shard holding its stub"
        );
    }
}
