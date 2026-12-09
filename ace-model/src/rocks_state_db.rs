//! RocksDB-backed state persistence.
//!
//! Stores account data in RocksDB with 32-byte identity commitment keys.
//! Designed to work alongside the in-memory `StateTree` — the tree is the
//! working copy during block execution, and this module persists state
//! at epoch boundaries or on graceful shutdown.

use std::path::Path;
use std::sync::Arc;

use rocksdb::{ColumnFamilyDescriptor, Options, WriteBatch, DB};
use serde::{Deserialize, Serialize};

use crate::account::{Account, AccountId, AccountStub};
use crate::error::ModelError;
use crate::sharded_state::{ShardId, ShardedPersistDelta, ShardedState};
use crate::state_db::StateDB;
use crate::state_tree::{PersistDelta, StateTree};

/// Column family names.
const CF_ACCOUNTS: &str = "accounts";
const CF_STORAGE: &str = "contract_storage";
const CF_META: &str = "state_meta";
const CF_STUBS: &str = "account_stubs";
const CF_HFI_RECIPIENTS: &str = "hfi_recipients";
/// HFI on-chain intents. Merkle leaves under `KEY_DOMAIN_HFI_INTENT`, so they
/// must round-trip through persistence or a restart recomputes a state root
/// that matches no block header and the node refuses to propose.
const CF_HFI_INTENTS: &str = "hfi_intents";
const CF_ZK_REPLAY: &str = "zk_replay_registry";
const CF_PRIVATE_NOTE_COMMITMENTS: &str = "private_note_commitments";
const CF_PRIVATE_NOTE_NULLIFIERS: &str = "private_note_nullifiers";

const META_STATE_ROOT: &[u8] = b"state_root";
const META_GENESIS_HASH: &[u8] = b"genesis_hash";
const META_GENESIS_TIME_MS: &[u8] = b"genesis_time_ms";
const META_GENESIS_CONFIG_HASH: &[u8] = b"genesis_config_hash";
const META_SHARD_IDS: &[u8] = b"shard_ids";
/// Node-side state (governance) that must stay atomic with the account state.
const META_NODE_CHECKPOINT: &[u8] = b"node_checkpoint";
/// Height of the block the persisted state belongs to.
const META_STATE_HEIGHT: &[u8] = b"state_height";
/// Prefix of per-height receipt rows; the height follows as 8 big-endian bytes.
const META_RECEIPTS_PREFIX: &[u8] = b"receipts/";
/// Earliest height from which every receipt is stored: the last `keep_from`.
const META_RECEIPTS_FLOOR: &[u8] = b"receipts_floor";

/// Receipt rows committed in the same batch as the state they belong to, so a
/// restart finds receipts and state at the same height.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReceiptRows {
    /// Delete every stored row before writing `rows` (a full rewrite).
    pub replace_all: bool,
    /// Receipt history floor: rows in `rows` below this height are deleted
    /// (receipts no longer retained). It is stored as the receipt history floor.
    pub keep_from: u64,
    /// Encoded receipts per height; an empty value deletes that height's row.
    pub rows: std::collections::BTreeMap<u64, Vec<u8>>,
}

impl ReceiptRows {
    /// Fold `newer` into these rows; on the same height `newer` wins.
    pub fn merge(&mut self, newer: ReceiptRows) {
        self.replace_all |= newer.replace_all;
        self.keep_from = self.keep_from.max(newer.keep_from);
        self.rows.extend(newer.rows);
    }

    fn write_to(&self, batch: &mut WriteBatch, cf_meta: &impl rocksdb::AsColumnFamilyRef) {
        if self.replace_all {
            batch.delete_range_cf(cf_meta, receipt_key(0), receipt_key(u64::MAX));
            batch.delete_cf(cf_meta, receipt_key(u64::MAX));
        }
        if self.keep_from > 0 {
            batch.put_cf(cf_meta, META_RECEIPTS_FLOOR, self.keep_from.to_be_bytes());
        }
        // Rows below the floor are deleted one key at a time: the receipt store
        // lists every height it evicts. A range delete on every persist piles up
        // nested range tombstones in the memtable until its flush cannot finish.
        for (slot, bytes) in &self.rows {
            if bytes.is_empty() || *slot < self.keep_from {
                batch.delete_cf(cf_meta, receipt_key(*slot));
            } else {
                batch.put_cf(cf_meta, receipt_key(*slot), bytes);
            }
        }
    }
}

fn receipt_key(slot: u64) -> Vec<u8> {
    let mut key = META_RECEIPTS_PREFIX.to_vec();
    key.extend_from_slice(&slot.to_be_bytes());
    key
}

use ace_runtime::crypto::sig_algo::TaggedPubkey;

/// Persisted account row. Mirrors [`Account`] for bincode serialization.
///
/// Uses [`TaggedPubkey`] for the auth key, which encodes algorithm + bytes.
/// Legacy databases with a bare `[u8; 32]` auth_pubkey are handled by the
/// fallback deserialization path in [`deserialize_account`].
#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedAccount {
    id_com: AccountId,
    balance: u64,
    nonce: u64,
    code_hash: Option<[u8; 32]>,
    code: Option<Vec<u8>>,
    storage_root: [u8; 32],
    #[serde(default)]
    xid: Option<[u8; 32]>,
    #[serde(default)]
    xaddress: Option<[u8; 32]>,
    #[serde(default)]
    evm_address: Option<[u8; 20]>,
    #[serde(default)]
    tron_address: Option<[u8; 20]>,
    #[serde(default)]
    solana_address: Option<[u8; 32]>,
    #[serde(default)]
    btc_address: Option<Vec<u8>>,
    auth_pubkey: TaggedPubkey,
    #[serde(default)]
    auth_keys: Vec<TaggedPubkey>,
    #[serde(default)]
    last_touched_slot: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct LegacyPersistedAccount {
    id_com: AccountId,
    balance: u64,
    nonce: u64,
    code_hash: Option<[u8; 32]>,
    code: Option<Vec<u8>>,
    storage_root: [u8; 32],
    auth_pubkey: TaggedPubkey,
    #[serde(default)]
    last_touched_slot: u64,
}

impl From<&Account> for PersistedAccount {
    fn from(account: &Account) -> Self {
        Self {
            id_com: account.id_com,
            balance: account.balance,
            nonce: account.nonce,
            code_hash: account.code_hash,
            code: account.code.clone(),
            storage_root: account.storage_root,
            xid: account.xid,
            xaddress: account.xaddress,
            evm_address: account.evm_address,
            tron_address: account.tron_address,
            solana_address: account.solana_address,
            btc_address: account.btc_address.clone(),
            auth_pubkey: account.auth_pubkey.clone(),
            auth_keys: account.auth_keys.clone(),
            last_touched_slot: account.last_touched_slot,
        }
    }
}

impl From<PersistedAccount> for Account {
    fn from(account: PersistedAccount) -> Self {
        Account {
            id_com: account.id_com,
            balance: account.balance,
            nonce: account.nonce,
            code_hash: account.code_hash,
            code: account.code,
            storage_root: account.storage_root,
            xid: account.xid,
            xaddress: account.xaddress,
            evm_address: account.evm_address,
            tron_address: account.tron_address,
            solana_address: account.solana_address,
            btc_address: account.btc_address,
            auth_pubkey: account.auth_pubkey,
            auth_keys: account.auth_keys,
            last_touched_slot: account.last_touched_slot,
        }
    }
}

fn serialize_account(account: &Account) -> Result<Vec<u8>, ModelError> {
    bincode::serialize(&PersistedAccount::from(account))
        .map_err(|e| ModelError::StorageError(format!("serialize account: {e}")))
}

fn deserialize_account(data: &[u8]) -> Result<Account, ModelError> {
    match bincode::deserialize::<PersistedAccount>(data) {
        Ok(account) => Ok(account.into()),
        Err(new_err) => match bincode::deserialize::<LegacyPersistedAccount>(data) {
            Ok(account) => Ok(Account {
                id_com: account.id_com,
                balance: account.balance,
                nonce: account.nonce,
                code_hash: account.code_hash,
                code: account.code,
                storage_root: account.storage_root,
                xid: None,
                xaddress: None,
                evm_address: None,
                tron_address: None,
                solana_address: None,
                btc_address: None,
                auth_pubkey: account.auth_pubkey,
                auth_keys: Vec::new(),
                last_touched_slot: account.last_touched_slot,
            }),
            Err(old_err) => Err(ModelError::StorageError(format!(
                "deserialize account: {new_err}; legacy fallback: {old_err}"
            ))),
        },
    }
}

fn sharded_account_key(shard_id: u64, id: &AccountId) -> Vec<u8> {
    if shard_id == 0 {
        id.0.to_vec()
    } else {
        let mut key = Vec::with_capacity(40);
        key.extend_from_slice(&shard_id.to_be_bytes());
        key.extend_from_slice(&id.0);
        key
    }
}

fn sharded_storage_key(shard_id: u64, id: &AccountId, slot: &[u8; 32]) -> Vec<u8> {
    if shard_id == 0 {
        let mut key = Vec::with_capacity(64);
        key.extend_from_slice(&id.0);
        key.extend_from_slice(slot);
        key
    } else {
        let mut key = Vec::with_capacity(72);
        key.extend_from_slice(&shard_id.to_be_bytes());
        key.extend_from_slice(&id.0);
        key.extend_from_slice(slot);
        key
    }
}

/// Exclusive end key for `delete_range` over every storage slot of one account.
fn sharded_storage_account_range(shard_id: u64, id: &AccountId) -> (Vec<u8>, Vec<u8>) {
    let prefix = if shard_id == 0 {
        id.0.to_vec()
    } else {
        let mut key = Vec::with_capacity(40);
        key.extend_from_slice(&shard_id.to_be_bytes());
        key.extend_from_slice(&id.0);
        key
    };
    let start = prefix.clone();
    let mut end = prefix;
    for byte in end.iter_mut().rev() {
        if *byte != 0xff {
            *byte += 1;
            return (start, end);
        }
        *byte = 0;
    }
    // Prefix was all 0xff — append a trailing zero so end sorts after start.
    end.push(0);
    (start, end)
}

/// RocksDB-backed state database for production use.
pub struct RocksDbStateDB {
    db: Arc<DB>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChainIdentityMetadata {
    pub genesis_hash: [u8; 32],
    pub genesis_time_ms: u64,
    pub genesis_config_hash: Option<[u8; 32]>,
}

impl RocksDbStateDB {
    /// Open or create a RocksDB state database at the given path.
    pub fn open<P: AsRef<Path>>(path: P) -> Result<Self, rocksdb::Error> {
        let mut opts = Options::default();
        opts.create_if_missing(true);
        opts.create_missing_column_families(true);
        opts.set_max_open_files(256);

        let cfs = vec![
            ColumnFamilyDescriptor::new(CF_ACCOUNTS, Options::default()),
            ColumnFamilyDescriptor::new(CF_STORAGE, Options::default()),
            ColumnFamilyDescriptor::new(CF_META, Options::default()),
            ColumnFamilyDescriptor::new(CF_STUBS, Options::default()),
            ColumnFamilyDescriptor::new(CF_HFI_RECIPIENTS, Options::default()),
            ColumnFamilyDescriptor::new(CF_HFI_INTENTS, Options::default()),
            ColumnFamilyDescriptor::new(CF_ZK_REPLAY, Options::default()),
            ColumnFamilyDescriptor::new(CF_PRIVATE_NOTE_COMMITMENTS, Options::default()),
            ColumnFamilyDescriptor::new(CF_PRIVATE_NOTE_NULLIFIERS, Options::default()),
        ];

        let db = DB::open_cf_descriptors(&opts, path, cfs)?;
        Ok(Self { db: Arc::new(db) })
    }

    /// Persist the full in-memory StateTree to RocksDB.
    ///
    /// Called at epoch boundaries or on graceful shutdown.
    pub fn persist_tree(&mut self, tree: &StateTree) -> Result<(), ModelError> {
        self.persist_tree_inner(tree, self.chain_identity_metadata())
    }

    /// Persist the full in-memory StateTree and chain metadata to RocksDB.
    pub fn persist_tree_with_metadata(
        &mut self,
        tree: &StateTree,
        genesis_hash: [u8; 32],
        genesis_time_ms: u64,
    ) -> Result<(), ModelError> {
        self.persist_tree_with_identity(tree, genesis_hash, genesis_time_ms, None)
    }

    /// Persist the full in-memory StateTree and chain identity metadata to RocksDB.
    pub fn persist_tree_with_identity(
        &mut self,
        tree: &StateTree,
        genesis_hash: [u8; 32],
        genesis_time_ms: u64,
        genesis_config_hash: Option<[u8; 32]>,
    ) -> Result<(), ModelError> {
        self.persist_tree_inner(
            tree,
            Some(ChainIdentityMetadata {
                genesis_hash,
                genesis_time_ms,
                genesis_config_hash,
            }),
        )
    }

    fn persist_tree_inner(
        &mut self,
        tree: &StateTree,
        chain_identity: Option<ChainIdentityMetadata>,
    ) -> Result<(), ModelError> {
        let cf_accounts = self
            .db
            .cf_handle(CF_ACCOUNTS)
            .ok_or_else(|| ModelError::StorageError("cf_accounts not found".into()))?;
        let cf_storage = self
            .db
            .cf_handle(CF_STORAGE)
            .ok_or_else(|| ModelError::StorageError("cf_storage not found".into()))?;
        let cf_meta = self
            .db
            .cf_handle(CF_META)
            .ok_or_else(|| ModelError::StorageError("cf_meta not found".into()))?;
        let cf_stubs = self
            .db
            .cf_handle(CF_STUBS)
            .ok_or_else(|| ModelError::StorageError("cf_stubs not found".into()))?;
        let cf_hfi_recipients = self
            .db
            .cf_handle(CF_HFI_RECIPIENTS)
            .ok_or_else(|| ModelError::StorageError("cf_hfi_recipients not found".into()))?;
        let cf_hfi_intents = self
            .db
            .cf_handle(CF_HFI_INTENTS)
            .ok_or_else(|| ModelError::StorageError("cf_hfi_intents not found".into()))?;
        let cf_zk_replay = self
            .db
            .cf_handle(CF_ZK_REPLAY)
            .ok_or_else(|| ModelError::StorageError("cf_zk_replay not found".into()))?;
        let cf_private_note_commitments = self
            .db
            .cf_handle(CF_PRIVATE_NOTE_COMMITMENTS)
            .ok_or_else(|| {
                ModelError::StorageError("cf_private_note_commitments not found".into())
            })?;
        let cf_private_note_nullifiers =
            self.db
                .cf_handle(CF_PRIVATE_NOTE_NULLIFIERS)
                .ok_or_else(|| {
                    ModelError::StorageError("cf_private_note_nullifiers not found".into())
                })?;
        let mut batch = WriteBatch::default();
        let range_start = Vec::new();
        let range_end = vec![0xFF; 80];

        // Delete existing rows with range tombstones instead of issuing one
        // delete per key; this keeps full-state rewrites from burning CPU.
        batch.delete_range_cf(&cf_accounts, &range_start, &range_end);
        batch.delete_range_cf(&cf_storage, &range_start, &range_end);
        batch.delete_range_cf(&cf_stubs, &range_start, &range_end);
        batch.delete_range_cf(&cf_hfi_recipients, &range_start, &range_end);
        batch.delete_range_cf(&cf_hfi_intents, &range_start, &range_end);
        batch.delete_range_cf(&cf_zk_replay, &range_start, &range_end);
        batch.delete_range_cf(&cf_private_note_commitments, &range_start, &range_end);
        batch.delete_range_cf(&cf_private_note_nullifiers, &range_start, &range_end);

        for (id, account) in tree.iter() {
            let encoded = serialize_account(account)?;
            batch.put_cf(&cf_accounts, id.0, &encoded);

            // Persist contract storage
            if let Some(storage) = tree.get_account_storage(id) {
                for (slot, value) in storage {
                    // Key = account_id(32) || slot(32) = 64 bytes
                    let mut key = Vec::with_capacity(64);
                    key.extend_from_slice(&id.0);
                    key.extend_from_slice(slot);
                    batch.put_cf(&cf_storage, &key, value);
                }
            }
        }

        // Persist expired account stubs
        for (id, stub) in tree.iter_stubs() {
            let encoded = bincode::serialize(stub)
                .map_err(|e| ModelError::StorageError(format!("serialize stub: {e}")))?;
            batch.put_cf(&cf_stubs, id.0, &encoded);
        }

        // Persist HFI recipient registry (consensus state, contributes to state root).
        // Key = id_hash (32 bytes); value = opaque encoded recipient bytes.
        // The secondary idcom index is rebuilt from the value bytes on load.
        for (id_hash, encoded) in tree.iter_hfi_recipients() {
            batch.put_cf(&cf_hfi_recipients, id_hash, encoded);
        }

        // Persist HFI intents. Key = intent_id; value = the 287-byte wire form.
        for (intent_id, encoded) in tree.hfi_intents_iter() {
            batch.put_cf(&cf_hfi_intents, intent_id, encoded);
        }

        // Persist ZK-ACE replay registry. Key = rp_com; value = idcom.
        for (rp_com, idcom) in tree.iter_zk_replay_registry() {
            batch.put_cf(&cf_zk_replay, rp_com, idcom);
        }

        // Persist private note commitments. Key = position_le; value = commitment.
        for (position, commitment) in tree.iter_private_note_commitments() {
            let key = position.to_le_bytes();
            batch.put_cf(&cf_private_note_commitments, key, commitment);
        }

        // Persist private note nullifier set. Key = nullifier; value = consuming tx hash.
        for (nullifier, tx_hash) in tree.iter_private_note_nullifiers() {
            batch.put_cf(&cf_private_note_nullifiers, nullifier, tx_hash);
        }

        // Store state root
        let root = tree.compute_root();
        batch.put_cf(&cf_meta, META_STATE_ROOT, root);

        if let Some(identity) = chain_identity {
            batch.put_cf(&cf_meta, META_GENESIS_HASH, identity.genesis_hash);
            batch.put_cf(
                &cf_meta,
                META_GENESIS_TIME_MS,
                identity.genesis_time_ms.to_le_bytes(),
            );
            if let Some(genesis_config_hash) = identity.genesis_config_hash {
                batch.put_cf(&cf_meta, META_GENESIS_CONFIG_HASH, genesis_config_hash);
            }
        }

        self.db
            .write(batch)
            .map_err(|e| ModelError::StorageError(e.to_string()))?;

        Ok(())
    }

    /// Load the full state from RocksDB into a StateTree.
    ///
    /// Called on node startup to recover state.
    pub fn load_tree(&self) -> Result<StateTree, ModelError> {
        let cf_accounts = self
            .db
            .cf_handle(CF_ACCOUNTS)
            .ok_or_else(|| ModelError::StorageError("cf_accounts not found".into()))?;
        let cf_storage = self
            .db
            .cf_handle(CF_STORAGE)
            .ok_or_else(|| ModelError::StorageError("cf_storage not found".into()))?;

        let mut tree = StateTree::new();

        // Load all accounts
        let iter = self
            .db
            .iterator_cf(&cf_accounts, rocksdb::IteratorMode::Start);
        for item in iter {
            let (_, value) = item.map_err(|e| ModelError::StorageError(e.to_string()))?;
            let account = deserialize_account(&value)?;
            tree.insert(account);
        }

        // Load all contract storage
        let iter = self
            .db
            .iterator_cf(&cf_storage, rocksdb::IteratorMode::Start);
        for item in iter {
            let (key, value) = item.map_err(|e| ModelError::StorageError(e.to_string()))?;
            if key.len() == 64 && value.len() == 32 {
                let mut account_id = [0u8; 32];
                account_id.copy_from_slice(&key[..32]);
                let mut slot = [0u8; 32];
                slot.copy_from_slice(&key[32..]);
                let mut val = [0u8; 32];
                val.copy_from_slice(&value);
                tree.set_storage(&AccountId(account_id), slot, val);
            }
        }

        // Load expired account stubs
        if let Some(cf_stubs) = self.db.cf_handle(CF_STUBS) {
            let iter = self.db.iterator_cf(&cf_stubs, rocksdb::IteratorMode::Start);
            for item in iter {
                let (_, value) = item.map_err(|e| ModelError::StorageError(e.to_string()))?;
                let stub: AccountStub = bincode::deserialize(&value)
                    .map_err(|e| ModelError::StorageError(format!("deserialize stub: {e}")))?;
                tree.insert_stub(stub);
            }
        }

        // Load HFI recipient registry and rebuild the secondary idcom index.
        // The identity_commitment occupies bytes [64..96] of the encoded value
        // (see encode_recipient_record layout in ace-hfi-pay).
        self.load_side_tables(&mut tree)?;

        // Restoring replayed every row through the normal mutators, so the
        // whole Merkle index is pending. Build it in one pass rather than
        // folding in a million keys individually on the first root query.
        tree.rebuild_index();

        Ok(tree)
    }

    /// HFI intents, HFI recipients, ZK replay, and private-note tables all
    /// contribute to `compute_root`. `persist_tree` writes them; sharded
    /// persist/load must too or a restart after `0x07` / `0x0B` / notes
    /// recomputes a root that matches no block header.
    fn load_side_tables(&self, tree: &mut StateTree) -> Result<(), ModelError> {
        if let Some(cf_hfi) = self.db.cf_handle(CF_HFI_RECIPIENTS) {
            let iter = self.db.iterator_cf(&cf_hfi, rocksdb::IteratorMode::Start);
            for item in iter {
                let (key, value) = item.map_err(|e| ModelError::StorageError(e.to_string()))?;
                if key.len() == 32 && value.len() >= 96 {
                    let mut id_hash = [0u8; 32];
                    id_hash.copy_from_slice(&key);
                    let mut idcom = [0u8; 32];
                    idcom.copy_from_slice(&value[64..96]);
                    tree.hfi_recipient_put(id_hash, idcom, value.to_vec());
                }
            }
        }

        if let Some(cf_intents) = self.db.cf_handle(CF_HFI_INTENTS) {
            let iter = self
                .db
                .iterator_cf(&cf_intents, rocksdb::IteratorMode::Start);
            for item in iter {
                let (key, value) = item.map_err(|e| ModelError::StorageError(e.to_string()))?;
                if key.len() == 32 {
                    let mut intent_id = [0u8; 32];
                    intent_id.copy_from_slice(&key);
                    tree.hfi_intent_put(intent_id, value.to_vec());
                }
            }
        }

        if let Some(cf_zk_replay) = self.db.cf_handle(CF_ZK_REPLAY) {
            let iter = self
                .db
                .iterator_cf(&cf_zk_replay, rocksdb::IteratorMode::Start);
            for item in iter {
                let (key, value) = item.map_err(|e| ModelError::StorageError(e.to_string()))?;
                if key.len() == 32 && value.len() == 32 {
                    let mut rp_com = [0u8; 32];
                    rp_com.copy_from_slice(&key);
                    let mut idcom = [0u8; 32];
                    idcom.copy_from_slice(&value);
                    tree.zk_replay_consume(rp_com, idcom);
                }
            }
        }

        if let Some(cf_private_note_commitments) = self.db.cf_handle(CF_PRIVATE_NOTE_COMMITMENTS) {
            let iter = self
                .db
                .iterator_cf(&cf_private_note_commitments, rocksdb::IteratorMode::Start);
            // Keys are little-endian positions, so RocksDB order is not position
            // order. Restore in position order to keep the frontier incremental.
            let mut notes = Vec::new();
            for item in iter {
                let (key, value) = item.map_err(|e| ModelError::StorageError(e.to_string()))?;
                if key.len() == 8 && value.len() == 32 {
                    let position = u64::from_le_bytes(key.as_ref().try_into().unwrap());
                    let mut commitment = [0u8; 32];
                    commitment.copy_from_slice(&value);
                    notes.push((position, commitment));
                }
            }
            notes.sort_unstable_by_key(|(position, _)| *position);
            for (position, commitment) in notes {
                tree.private_note_commitment_restore(position, commitment)
                    .map_err(ModelError::StorageError)?;
            }
        }

        if let Some(cf_private_note_nullifiers) = self.db.cf_handle(CF_PRIVATE_NOTE_NULLIFIERS) {
            let iter = self
                .db
                .iterator_cf(&cf_private_note_nullifiers, rocksdb::IteratorMode::Start);
            for item in iter {
                let (key, value) = item.map_err(|e| ModelError::StorageError(e.to_string()))?;
                if key.len() == 32 && value.len() == 32 {
                    let mut nullifier = [0u8; 32];
                    nullifier.copy_from_slice(&key);
                    let mut tx_hash = [0u8; 32];
                    tx_hash.copy_from_slice(&value);
                    tree.private_note_nullifier_consume(nullifier, tx_hash);
                }
            }
        }

        Ok(())
    }

    /// Get the persisted state root. `Ok(None)` means none is stored (a fresh
    /// database); a root that cannot be read or has the wrong length is an
    /// error, so it is never taken for a fresh database.
    pub fn persisted_state_root(&self) -> Result<Option<[u8; 32]>, ModelError> {
        let cf_meta = self
            .db
            .cf_handle(CF_META)
            .ok_or_else(|| ModelError::StorageError("cf_meta not found".into()))?;
        let Some(data) = self
            .db
            .get_cf(&cf_meta, META_STATE_ROOT)
            .map_err(|e| ModelError::StorageError(format!("failed to read the state root: {e}")))?
        else {
            return Ok(None);
        };
        data.as_slice().try_into().map(Some).map_err(|_| {
            ModelError::StorageError(format!("the stored state root has {} bytes, not 32", data.len()))
        })
    }

    /// Get persisted chain metadata (genesis hash + genesis time).
    pub fn chain_metadata(&self) -> Option<([u8; 32], u64)> {
        let identity = self.chain_identity_metadata()?;
        Some((identity.genesis_hash, identity.genesis_time_ms))
    }

    /// Get persisted chain identity metadata.
    /// Node checkpoint committed with the persisted account state, if any.
    pub fn node_checkpoint(&self) -> Option<Vec<u8>> {
        let cf_meta = self.db.cf_handle(CF_META)?;
        self.db.get_cf(&cf_meta, META_NODE_CHECKPOINT).ok()?
    }

    /// Height of the block the persisted state belongs to, when the last
    /// write recorded one.
    pub fn persisted_state_height(&self) -> Option<u64> {
        let cf_meta = self.db.cf_handle(CF_META)?;
        let bytes = self.db.get_cf(&cf_meta, META_STATE_HEIGHT).ok()??;
        Some(u64::from_be_bytes(bytes.as_slice().try_into().ok()?))
    }

    /// The receipt history floor stored with the rows, if one was stored.
    pub fn receipt_history_floor(&self) -> Result<Option<u64>, ModelError> {
        let cf_meta = self
            .db
            .cf_handle(CF_META)
            .ok_or_else(|| ModelError::StorageError("cf_meta not found".into()))?;
        let Some(bytes) = self
            .db
            .get_cf(&cf_meta, META_RECEIPTS_FLOOR)
            .map_err(|e| ModelError::StorageError(e.to_string()))?
        else {
            return Ok(None);
        };
        let bytes: [u8; 8] = bytes
            .as_slice()
            .try_into()
            .map_err(|_| ModelError::StorageError("malformed receipt history floor".into()))?;
        Ok(Some(u64::from_be_bytes(bytes)))
    }

    /// Stored receipt rows, in height order.
    pub fn receipt_rows(&self) -> Result<Vec<(u64, Vec<u8>)>, ModelError> {
        let cf_meta = self
            .db
            .cf_handle(CF_META)
            .ok_or_else(|| ModelError::StorageError("cf_meta not found".into()))?;
        let mut rows = Vec::new();
        let iter = self.db.iterator_cf(
            &cf_meta,
            rocksdb::IteratorMode::From(META_RECEIPTS_PREFIX, rocksdb::Direction::Forward),
        );
        for item in iter {
            let (key, value) = item.map_err(|e| ModelError::StorageError(e.to_string()))?;
            let Some(height) = key.strip_prefix(META_RECEIPTS_PREFIX) else {
                break;
            };
            let height: [u8; 8] = height
                .try_into()
                .map_err(|_| ModelError::StorageError("malformed receipt row key".into()))?;
            rows.push((u64::from_be_bytes(height), value.to_vec()));
        }
        Ok(rows)
    }

    /// Write receipt rows on their own, for receipts at or below the persisted
    /// state height (moving receipts from the former separate snapshot file).
    pub fn persist_receipt_rows(&mut self, receipts: &ReceiptRows) -> Result<(), ModelError> {
        let cf_meta = self
            .db
            .cf_handle(CF_META)
            .ok_or_else(|| ModelError::StorageError("cf_meta not found".into()))?;
        let mut batch = WriteBatch::default();
        receipts.write_to(&mut batch, &cf_meta);
        self.db
            .write(batch)
            .map_err(|e| ModelError::StorageError(e.to_string()))
    }

    pub fn chain_identity_metadata(&self) -> Option<ChainIdentityMetadata> {
        let cf_meta = self.db.cf_handle(CF_META)?;
        let genesis_hash = self.db.get_cf(&cf_meta, META_GENESIS_HASH).ok()??;
        let genesis_time_ms = self.db.get_cf(&cf_meta, META_GENESIS_TIME_MS).ok()??;
        if genesis_hash.len() != 32 || genesis_time_ms.len() != 8 {
            return None;
        }

        let mut hash = [0u8; 32];
        hash.copy_from_slice(&genesis_hash);
        let genesis_config_hash = self
            .db
            .get_cf(&cf_meta, META_GENESIS_CONFIG_HASH)
            .ok()
            .flatten()
            .and_then(|bytes| {
                if bytes.len() != 32 {
                    return None;
                }
                let mut hash = [0u8; 32];
                hash.copy_from_slice(&bytes);
                Some(hash)
            });

        Some(ChainIdentityMetadata {
            genesis_hash: hash,
            genesis_time_ms: u64::from_le_bytes(genesis_time_ms[..8].try_into().ok()?),
            genesis_config_hash,
        })
    }

    /// Update just the chain identity metadata without rewriting the state rows.
    pub fn persist_chain_identity_metadata(
        &mut self,
        metadata: ChainIdentityMetadata,
    ) -> Result<(), ModelError> {
        let cf_meta = self
            .db
            .cf_handle(CF_META)
            .ok_or_else(|| ModelError::StorageError("cf_meta not found".into()))?;
        let mut batch = WriteBatch::default();
        batch.put_cf(&cf_meta, META_GENESIS_HASH, metadata.genesis_hash);
        batch.put_cf(
            &cf_meta,
            META_GENESIS_TIME_MS,
            metadata.genesis_time_ms.to_le_bytes(),
        );
        if let Some(genesis_config_hash) = metadata.genesis_config_hash {
            batch.put_cf(&cf_meta, META_GENESIS_CONFIG_HASH, genesis_config_hash);
        }
        self.db
            .write(batch)
            .map_err(|e| ModelError::StorageError(e.to_string()))
    }

    /// Persist all shards of a ShardedState.
    ///
    /// Each shard's accounts are stored with a shard-prefixed key:
    /// shard_id(8 bytes BE) || account_id(32 bytes) = 40 bytes
    /// to distinguish accounts across shards. The default shard (id=0)
    /// uses the original 32-byte keys for backward compatibility.
    pub fn persist_sharded_state(
        &mut self,
        state: &ShardedState,
        genesis_hash: [u8; 32],
        genesis_time_ms: u64,
    ) -> Result<(), ModelError> {
        let existing_config_hash = self
            .chain_identity_metadata()
            .and_then(|metadata| metadata.genesis_config_hash);
        self.persist_sharded_state_impl(
            state,
            genesis_hash,
            genesis_time_ms,
            existing_config_hash,
            None,
            None,
        )
    }

    /// Full persist that commits `node_checkpoint`, `receipts` and the height
    /// of the block `state` belongs to in the same write batch.
    pub fn persist_sharded_state_checkpointed(
        &mut self,
        state: &ShardedState,
        genesis_hash: [u8; 32],
        genesis_time_ms: u64,
        node_checkpoint: Option<&[u8]>,
        receipts: &ReceiptRows,
        state_height: u64,
    ) -> Result<(), ModelError> {
        let existing_config_hash = self
            .chain_identity_metadata()
            .and_then(|metadata| metadata.genesis_config_hash);
        self.persist_sharded_state_impl(
            state,
            genesis_hash,
            genesis_time_ms,
            existing_config_hash,
            node_checkpoint,
            Some((receipts, state_height)),
        )
    }

    /// Persist the genesis state plus chain identity metadata, recorded at
    /// state height 0. With the height recorded, a crash after the first
    /// state-changing block is stored but before its state is written still
    /// lets startup replay the stored blocks from height 1.
    pub fn persist_sharded_state_with_identity(
        &mut self,
        state: &ShardedState,
        genesis_hash: [u8; 32],
        genesis_time_ms: u64,
        genesis_config_hash: Option<[u8; 32]>,
    ) -> Result<(), ModelError> {
        self.persist_sharded_state_impl(
            state,
            genesis_hash,
            genesis_time_ms,
            genesis_config_hash,
            None,
            Some((&ReceiptRows::default(), 0)),
        )
    }

    fn persist_sharded_state_impl(
        &mut self,
        state: &ShardedState,
        genesis_hash: [u8; 32],
        genesis_time_ms: u64,
        genesis_config_hash: Option<[u8; 32]>,
        node_checkpoint: Option<&[u8]>,
        receipts: Option<(&ReceiptRows, u64)>,
    ) -> Result<(), ModelError> {
        let cf_accounts = self
            .db
            .cf_handle(CF_ACCOUNTS)
            .ok_or_else(|| ModelError::StorageError("cf_accounts not found".into()))?;
        let cf_storage = self
            .db
            .cf_handle(CF_STORAGE)
            .ok_or_else(|| ModelError::StorageError("cf_storage not found".into()))?;
        let cf_meta = self
            .db
            .cf_handle(CF_META)
            .ok_or_else(|| ModelError::StorageError("cf_meta not found".into()))?;
        let cf_stubs = self
            .db
            .cf_handle(CF_STUBS)
            .ok_or_else(|| ModelError::StorageError("cf_stubs not found".into()))?;
        let cf_hfi_recipients = self
            .db
            .cf_handle(CF_HFI_RECIPIENTS)
            .ok_or_else(|| ModelError::StorageError("cf_hfi_recipients not found".into()))?;
        let cf_hfi_intents = self
            .db
            .cf_handle(CF_HFI_INTENTS)
            .ok_or_else(|| ModelError::StorageError("cf_hfi_intents not found".into()))?;
        let cf_zk_replay = self
            .db
            .cf_handle(CF_ZK_REPLAY)
            .ok_or_else(|| ModelError::StorageError("cf_zk_replay not found".into()))?;
        let cf_private_note_commitments = self
            .db
            .cf_handle(CF_PRIVATE_NOTE_COMMITMENTS)
            .ok_or_else(|| {
                ModelError::StorageError("cf_private_note_commitments not found".into())
            })?;
        let cf_private_note_nullifiers =
            self.db
                .cf_handle(CF_PRIVATE_NOTE_NULLIFIERS)
                .ok_or_else(|| {
                    ModelError::StorageError("cf_private_note_nullifiers not found".into())
                })?;
        let mut batch = WriteBatch::default();
        let range_start = Vec::new();
        let range_end = vec![0xFF; 80];

        // Delete existing rows with range tombstones instead of per-key
        // deletes; the write path still rewrites the state, but avoids an
        // O(existing_rows) pre-pass for every persist.
        batch.delete_range_cf(&cf_accounts, &range_start, &range_end);
        batch.delete_range_cf(&cf_storage, &range_start, &range_end);
        batch.delete_range_cf(&cf_stubs, &range_start, &range_end);
        batch.delete_range_cf(&cf_hfi_recipients, &range_start, &range_end);
        batch.delete_range_cf(&cf_hfi_intents, &range_start, &range_end);
        batch.delete_range_cf(&cf_zk_replay, &range_start, &range_end);
        batch.delete_range_cf(&cf_private_note_commitments, &range_start, &range_end);
        batch.delete_range_cf(&cf_private_note_nullifiers, &range_start, &range_end);

        // Persist each shard
        let mut shard_ids: Vec<u64> = Vec::new();
        for (&shard_id, tree) in state.iter_shards() {
            shard_ids.push(shard_id.0);
            let is_default = shard_id.0 == 0;

            for (id, account) in tree.iter() {
                let encoded = serialize_account(account)?;
                if is_default {
                    // Default shard: 32-byte key (backward compatible)
                    batch.put_cf(&cf_accounts, id.0, &encoded);
                } else {
                    // Non-default shard: shard_id(8 BE) || account_id(32) = 40 bytes
                    let mut key = Vec::with_capacity(40);
                    key.extend_from_slice(&shard_id.0.to_be_bytes());
                    key.extend_from_slice(&id.0);
                    batch.put_cf(&cf_accounts, &key, &encoded);
                }

                // Persist contract storage
                if let Some(storage) = tree.get_account_storage(id) {
                    for (slot, value) in storage {
                        if is_default {
                            // Default shard: account_id(32) || slot(32) = 64 bytes
                            let mut key = Vec::with_capacity(64);
                            key.extend_from_slice(&id.0);
                            key.extend_from_slice(slot);
                            batch.put_cf(&cf_storage, &key, value);
                        } else {
                            // Non-default: shard_id(8 BE) || account_id(32) || slot(32) = 72 bytes
                            let mut key = Vec::with_capacity(72);
                            key.extend_from_slice(&shard_id.0.to_be_bytes());
                            key.extend_from_slice(&id.0);
                            key.extend_from_slice(slot);
                            batch.put_cf(&cf_storage, &key, value);
                        }
                    }
                }
            }

            // Persist expired account stubs
            for (id, stub) in tree.iter_stubs() {
                let encoded = bincode::serialize(stub)
                    .map_err(|e| ModelError::StorageError(format!("serialize stub: {e}")))?;
                if is_default {
                    batch.put_cf(&cf_stubs, id.0, &encoded);
                } else {
                    let mut key = Vec::with_capacity(40);
                    key.extend_from_slice(&shard_id.0.to_be_bytes());
                    key.extend_from_slice(&id.0);
                    batch.put_cf(&cf_stubs, &key, &encoded);
                }
            }
        }

        // Consensus side tables live on the default shard and are part of the
        // Merkle root. Omitting them here is what stalled solo restart after
        // HFI `0x0B` enroll: in-memory root included recipients, load did not.
        let default_tree = state.default_shard();
        for (id_hash, encoded) in default_tree.iter_hfi_recipients() {
            batch.put_cf(&cf_hfi_recipients, id_hash, encoded);
        }
        for (intent_id, encoded) in default_tree.hfi_intents_iter() {
            batch.put_cf(&cf_hfi_intents, intent_id, encoded);
        }
        for (rp_com, idcom) in default_tree.iter_zk_replay_registry() {
            batch.put_cf(&cf_zk_replay, rp_com, idcom);
        }
        for (position, commitment) in default_tree.iter_private_note_commitments() {
            batch.put_cf(
                &cf_private_note_commitments,
                position.to_le_bytes(),
                commitment,
            );
        }
        for (nullifier, tx_hash) in default_tree.iter_private_note_nullifiers() {
            batch.put_cf(&cf_private_note_nullifiers, nullifier, tx_hash);
        }

        // Store shard metadata
        let shard_ids_encoded = bincode::serialize(&shard_ids)
            .map_err(|e| ModelError::StorageError(format!("serialize shard_ids: {e}")))?;
        batch.put_cf(&cf_meta, META_SHARD_IDS, &shard_ids_encoded);

        // Store state root
        let root = state.compute_root();
        batch.put_cf(&cf_meta, META_STATE_ROOT, root);

        // Store chain metadata
        batch.put_cf(&cf_meta, META_GENESIS_HASH, genesis_hash);
        batch.put_cf(
            &cf_meta,
            META_GENESIS_TIME_MS,
            genesis_time_ms.to_le_bytes(),
        );
        if let Some(genesis_config_hash) = genesis_config_hash {
            batch.put_cf(&cf_meta, META_GENESIS_CONFIG_HASH, genesis_config_hash);
        }
        // A write without a checkpoint must not leave an older one paired
        // with newer account state.
        match node_checkpoint {
            Some(bytes) => batch.put_cf(&cf_meta, META_NODE_CHECKPOINT, bytes),
            None => batch.delete_cf(&cf_meta, META_NODE_CHECKPOINT),
        }
        // Receipts and the state height commit with the state, so a restart
        // finds all of them at one height. A write without them must not
        // leave an older height paired with newer state.
        match receipts {
            Some((receipts, state_height)) => {
                receipts.write_to(&mut batch, &cf_meta);
                batch.put_cf(&cf_meta, META_STATE_HEIGHT, state_height.to_be_bytes());
            }
            None => batch.delete_cf(&cf_meta, META_STATE_HEIGHT),
        }

        self.db
            .write(batch)
            .map_err(|e| ModelError::StorageError(e.to_string()))?;

        Ok(())
    }

    /// Incrementally persist dirty keys from `delta` without range-deleting CFs.
    ///
    /// Reads current values from `state` (a snapshot that includes the delta).
    /// Note commitments: when `note_commitments` / `note_root` is set on the
    /// default shard, the note-commitment CF is rewritten for correctness.
    pub fn persist_sharded_state_delta(
        &mut self,
        state: &ShardedState,
        delta: &ShardedPersistDelta,
        genesis_hash: [u8; 32],
        genesis_time_ms: u64,
    ) -> Result<(), ModelError> {
        let existing_config_hash = self
            .chain_identity_metadata()
            .and_then(|metadata| metadata.genesis_config_hash);
        self.persist_sharded_state_delta_impl(
            state,
            delta,
            genesis_hash,
            genesis_time_ms,
            existing_config_hash,
            None,
            None,
        )
    }

    /// Incremental persist that commits `node_checkpoint`, `receipts` and the
    /// height of the block `state` belongs to in the same batch.
    pub fn persist_sharded_state_delta_checkpointed(
        &mut self,
        state: &ShardedState,
        delta: &ShardedPersistDelta,
        genesis_hash: [u8; 32],
        genesis_time_ms: u64,
        node_checkpoint: Option<&[u8]>,
        receipts: &ReceiptRows,
        state_height: u64,
    ) -> Result<(), ModelError> {
        let existing_config_hash = self
            .chain_identity_metadata()
            .and_then(|metadata| metadata.genesis_config_hash);
        self.persist_sharded_state_delta_impl(
            state,
            delta,
            genesis_hash,
            genesis_time_ms,
            existing_config_hash,
            node_checkpoint,
            Some((receipts, state_height)),
        )
    }

    /// Incremental persist plus optional genesis config hash metadata.
    pub fn persist_sharded_state_delta_with_identity(
        &mut self,
        state: &ShardedState,
        delta: &ShardedPersistDelta,
        genesis_hash: [u8; 32],
        genesis_time_ms: u64,
        genesis_config_hash: Option<[u8; 32]>,
    ) -> Result<(), ModelError> {
        self.persist_sharded_state_delta_impl(
            state,
            delta,
            genesis_hash,
            genesis_time_ms,
            genesis_config_hash,
            None,
            None,
        )
    }

    fn persist_sharded_state_delta_impl(
        &mut self,
        state: &ShardedState,
        delta: &ShardedPersistDelta,
        genesis_hash: [u8; 32],
        genesis_time_ms: u64,
        genesis_config_hash: Option<[u8; 32]>,
        node_checkpoint: Option<&[u8]>,
        receipts: Option<(&ReceiptRows, u64)>,
    ) -> Result<(), ModelError> {
        let cf_accounts = self
            .db
            .cf_handle(CF_ACCOUNTS)
            .ok_or_else(|| ModelError::StorageError("cf_accounts not found".into()))?;
        let cf_storage = self
            .db
            .cf_handle(CF_STORAGE)
            .ok_or_else(|| ModelError::StorageError("cf_storage not found".into()))?;
        let cf_meta = self
            .db
            .cf_handle(CF_META)
            .ok_or_else(|| ModelError::StorageError("cf_meta not found".into()))?;
        let cf_stubs = self
            .db
            .cf_handle(CF_STUBS)
            .ok_or_else(|| ModelError::StorageError("cf_stubs not found".into()))?;
        let cf_hfi_recipients = self
            .db
            .cf_handle(CF_HFI_RECIPIENTS)
            .ok_or_else(|| ModelError::StorageError("cf_hfi_recipients not found".into()))?;
        let cf_hfi_intents = self
            .db
            .cf_handle(CF_HFI_INTENTS)
            .ok_or_else(|| ModelError::StorageError("cf_hfi_intents not found".into()))?;
        let cf_zk_replay = self
            .db
            .cf_handle(CF_ZK_REPLAY)
            .ok_or_else(|| ModelError::StorageError("cf_zk_replay not found".into()))?;
        let cf_private_note_commitments = self
            .db
            .cf_handle(CF_PRIVATE_NOTE_COMMITMENTS)
            .ok_or_else(|| {
                ModelError::StorageError("cf_private_note_commitments not found".into())
            })?;
        let cf_private_note_nullifiers =
            self.db
                .cf_handle(CF_PRIVATE_NOTE_NULLIFIERS)
                .ok_or_else(|| {
                    ModelError::StorageError("cf_private_note_nullifiers not found".into())
                })?;

        let mut batch = WriteBatch::default();

        for (&shard_id, shard_delta) in &delta.shards {
            let tree = state.shard(shard_id).ok_or_else(|| {
                ModelError::StorageError(format!(
                    "persist delta references missing shard {}",
                    shard_id.0
                ))
            })?;
            Self::apply_shard_persist_delta(
                &mut batch,
                shard_id.0,
                tree,
                shard_delta,
                &cf_accounts,
                &cf_storage,
                &cf_stubs,
                &cf_hfi_recipients,
                &cf_hfi_intents,
                &cf_zk_replay,
                &cf_private_note_commitments,
                &cf_private_note_nullifiers,
            )?;
        }

        // Keep shard id metadata aligned with the live snapshot.
        let shard_ids: Vec<u64> = state.iter_shards().map(|(id, _)| id.0).collect();
        let shard_ids_encoded = bincode::serialize(&shard_ids)
            .map_err(|e| ModelError::StorageError(format!("serialize shard_ids: {e}")))?;
        batch.put_cf(&cf_meta, META_SHARD_IDS, &shard_ids_encoded);

        let root = state.compute_root();
        batch.put_cf(&cf_meta, META_STATE_ROOT, root);
        batch.put_cf(&cf_meta, META_GENESIS_HASH, genesis_hash);
        batch.put_cf(
            &cf_meta,
            META_GENESIS_TIME_MS,
            genesis_time_ms.to_le_bytes(),
        );
        if let Some(genesis_config_hash) = genesis_config_hash {
            batch.put_cf(&cf_meta, META_GENESIS_CONFIG_HASH, genesis_config_hash);
        }
        // A write without a checkpoint must not leave an older one paired
        // with newer account state.
        match node_checkpoint {
            Some(bytes) => batch.put_cf(&cf_meta, META_NODE_CHECKPOINT, bytes),
            None => batch.delete_cf(&cf_meta, META_NODE_CHECKPOINT),
        }
        // Receipts and the state height commit with the state, so a restart
        // finds all of them at one height. A write without them must not
        // leave an older height paired with newer state.
        match receipts {
            Some((receipts, state_height)) => {
                receipts.write_to(&mut batch, &cf_meta);
                batch.put_cf(&cf_meta, META_STATE_HEIGHT, state_height.to_be_bytes());
            }
            None => batch.delete_cf(&cf_meta, META_STATE_HEIGHT),
        }

        self.db
            .write(batch)
            .map_err(|e| ModelError::StorageError(e.to_string()))?;

        Ok(())
    }

    fn apply_shard_persist_delta(
        batch: &mut WriteBatch,
        shard_id: u64,
        tree: &StateTree,
        delta: &PersistDelta,
        cf_accounts: &impl rocksdb::AsColumnFamilyRef,
        cf_storage: &impl rocksdb::AsColumnFamilyRef,
        cf_stubs: &impl rocksdb::AsColumnFamilyRef,
        cf_hfi_recipients: &impl rocksdb::AsColumnFamilyRef,
        cf_hfi_intents: &impl rocksdb::AsColumnFamilyRef,
        cf_zk_replay: &impl rocksdb::AsColumnFamilyRef,
        cf_private_note_commitments: &impl rocksdb::AsColumnFamilyRef,
        cf_private_note_nullifiers: &impl rocksdb::AsColumnFamilyRef,
    ) -> Result<(), ModelError> {
        for id in &delta.removed_accounts {
            batch.delete_cf(cf_accounts, sharded_account_key(shard_id, id));
        }
        for id in &delta.accounts {
            if let Some(account) = tree.get(id) {
                let encoded = serialize_account(account)?;
                batch.put_cf(cf_accounts, sharded_account_key(shard_id, id), &encoded);
            } else {
                batch.delete_cf(cf_accounts, sharded_account_key(shard_id, id));
            }
        }

        for id in &delta.removed_storage_accounts {
            let (start, end) = sharded_storage_account_range(shard_id, id);
            batch.delete_range_cf(cf_storage, &start, &end);
        }
        for (account, slots) in &delta.storage {
            for slot in slots {
                let key = sharded_storage_key(shard_id, account, slot);
                // Persist the stored map entry (including explicit zeros).
                if let Some(value) = tree
                    .get_account_storage(account)
                    .and_then(|m| m.get(slot))
                    .copied()
                {
                    batch.put_cf(cf_storage, &key, value);
                } else {
                    batch.delete_cf(cf_storage, &key);
                }
            }
        }

        for id in &delta.removed_stubs {
            batch.delete_cf(cf_stubs, sharded_account_key(shard_id, id));
        }
        for id in &delta.stubs {
            if let Some(stub) = tree.get_stub(id) {
                let encoded = bincode::serialize(stub)
                    .map_err(|e| ModelError::StorageError(format!("serialize stub: {e}")))?;
                batch.put_cf(cf_stubs, sharded_account_key(shard_id, id), &encoded);
            } else {
                batch.delete_cf(cf_stubs, sharded_account_key(shard_id, id));
            }
        }

        // Side tables live on the default shard in the full-persist path.
        if shard_id == 0 {
            for id_hash in &delta.hfi_recipients {
                match tree.hfi_recipient(id_hash) {
                    Some(encoded) => batch.put_cf(cf_hfi_recipients, id_hash, encoded),
                    None => batch.delete_cf(cf_hfi_recipients, id_hash),
                }
            }
            for intent_id in &delta.hfi_intents {
                match tree.hfi_intent(intent_id) {
                    Some(encoded) => batch.put_cf(cf_hfi_intents, intent_id, encoded),
                    None => batch.delete_cf(cf_hfi_intents, intent_id),
                }
            }
            for rp_com in &delta.zk_replay {
                match tree.zk_replay_get(rp_com) {
                    Some(idcom) => batch.put_cf(cf_zk_replay, rp_com, idcom),
                    None => batch.delete_cf(cf_zk_replay, rp_com),
                }
            }
            for nullifier in &delta.note_nullifiers {
                match tree.private_note_nullifier_get(nullifier) {
                    Some(tx_hash) => batch.put_cf(cf_private_note_nullifiers, nullifier, tx_hash),
                    None => batch.delete_cf(cf_private_note_nullifiers, nullifier),
                }
            }
            if delta.note_commitments {
                if delta.note_positions.is_empty() {
                    // Compatibility with callers constructing legacy deltas.
                    batch.delete_range_cf(cf_private_note_commitments, &[][..], &[0xFF; 80][..]);
                    for (position, commitment) in tree.iter_private_note_commitments() {
                        batch.put_cf(
                            cf_private_note_commitments,
                            position.to_le_bytes(),
                            commitment,
                        );
                    }
                } else {
                    for position in &delta.note_positions {
                        if let Some(commitment) = tree.private_note_commitment_at(*position) {
                            batch.put_cf(
                                cf_private_note_commitments,
                                position.to_le_bytes(),
                                commitment,
                            );
                        } else {
                            batch.delete_cf(cf_private_note_commitments, position.to_le_bytes());
                        }
                    }
                }
            }
        }

        Ok(())
    }

    /// Load all shards into a ShardedState.
    ///
    /// If shard metadata exists, loads all shards. Otherwise falls back
    /// to loading a single-shard state (backward compatible with old DBs).
    pub fn load_sharded_state(&self) -> Result<ShardedState, ModelError> {
        let cf_meta = self
            .db
            .cf_handle(CF_META)
            .ok_or_else(|| ModelError::StorageError("cf_meta not found".into()))?;

        // Check for shard metadata
        let shard_ids_data = self
            .db
            .get_cf(&cf_meta, META_SHARD_IDS)
            .map_err(|e| ModelError::StorageError(e.to_string()))?;

        match shard_ids_data {
            Some(data) => {
                let shard_ids: Vec<u64> = bincode::deserialize(&data)
                    .map_err(|e| ModelError::StorageError(format!("deserialize shard_ids: {e}")))?;
                self.load_multi_shard(&shard_ids)
            }
            None => {
                // Backward compatible: load as single shard
                let tree = self.load_tree()?;
                Ok(ShardedState::from_state_tree(tree))
            }
        }
    }

    fn load_multi_shard(&self, shard_ids: &[u64]) -> Result<ShardedState, ModelError> {
        let cf_accounts = self
            .db
            .cf_handle(CF_ACCOUNTS)
            .ok_or_else(|| ModelError::StorageError("cf_accounts not found".into()))?;
        let cf_storage = self
            .db
            .cf_handle(CF_STORAGE)
            .ok_or_else(|| ModelError::StorageError("cf_storage not found".into()))?;

        let mut state = ShardedState::new();

        // Ensure all shards exist
        for &sid in shard_ids {
            if sid != 0 {
                state.shard_mut(ShardId(sid));
            }
        }

        // Load all accounts
        let iter = self
            .db
            .iterator_cf(&cf_accounts, rocksdb::IteratorMode::Start);
        for item in iter {
            let (key, value) = item.map_err(|e| ModelError::StorageError(e.to_string()))?;
            let account = deserialize_account(&value)?;
            if key.len() == 32 {
                // Default shard (backward compatible 32-byte key)
                state.shard_mut(ShardId(0)).insert(account);
            } else if key.len() == 40 {
                // Non-default shard: shard_id(8 BE) || account_id(32)
                let shard_id = ShardId(u64::from_be_bytes(key[..8].try_into().unwrap()));
                state.insert_into_shard(shard_id, account);
            }
        }

        // Load all contract storage
        let iter = self
            .db
            .iterator_cf(&cf_storage, rocksdb::IteratorMode::Start);
        for item in iter {
            let (key, value) = item.map_err(|e| ModelError::StorageError(e.to_string()))?;
            if key.len() == 64 && value.len() == 32 {
                // Default shard: account_id(32) || slot(32)
                let mut account_id = [0u8; 32];
                account_id.copy_from_slice(&key[..32]);
                let mut slot = [0u8; 32];
                slot.copy_from_slice(&key[32..]);
                let mut val = [0u8; 32];
                val.copy_from_slice(&value);
                state
                    .shard_mut(ShardId(0))
                    .set_storage(&AccountId(account_id), slot, val);
            } else if key.len() == 72 && value.len() == 32 {
                // Non-default shard: shard_id(8 BE) || account_id(32) || slot(32)
                let shard_id = u64::from_be_bytes(key[..8].try_into().unwrap());
                let mut account_id = [0u8; 32];
                account_id.copy_from_slice(&key[8..40]);
                let mut slot = [0u8; 32];
                slot.copy_from_slice(&key[40..72]);
                let mut val = [0u8; 32];
                val.copy_from_slice(&value);
                state
                    .shard_mut(ShardId(shard_id))
                    .set_storage(&AccountId(account_id), slot, val);
            }
        }

        // Load expired account stubs
        if let Some(cf_stubs) = self.db.cf_handle(CF_STUBS) {
            let iter = self.db.iterator_cf(&cf_stubs, rocksdb::IteratorMode::Start);
            for item in iter {
                let (key, value) = item.map_err(|e| ModelError::StorageError(e.to_string()))?;
                let stub: AccountStub = bincode::deserialize(&value)
                    .map_err(|e| ModelError::StorageError(format!("deserialize stub: {e}")))?;
                if key.len() == 32 {
                    state.shard_mut(ShardId(0)).insert_stub(stub);
                } else if key.len() == 40 {
                    let shard_id = u64::from_be_bytes(key[..8].try_into().unwrap());
                    state.shard_mut(ShardId(shard_id)).insert_stub(stub);
                }
            }
        }

        self.load_side_tables(state.default_shard_mut())?;

        // See `load_tree`: bulk-build each shard's index instead of folding in
        // every restored key one at a time.
        state.rebuild_index();

        Ok(state)
    }
}

impl StateDB for RocksDbStateDB {
    fn get_account(&self, id: &AccountId) -> Result<Option<Account>, ModelError> {
        let cf = self
            .db
            .cf_handle(CF_ACCOUNTS)
            .ok_or_else(|| ModelError::StorageError("cf_accounts not found".into()))?;
        match self.db.get_cf(&cf, id.0) {
            Ok(Some(data)) => {
                let account = deserialize_account(&data)?;
                Ok(Some(account))
            }
            Ok(None) => Ok(None),
            Err(e) => Err(ModelError::StorageError(e.to_string())),
        }
    }

    fn put_account(&mut self, account: &Account) -> Result<(), ModelError> {
        let cf = self
            .db
            .cf_handle(CF_ACCOUNTS)
            .ok_or_else(|| ModelError::StorageError("cf_accounts not found".into()))?;
        let encoded = serialize_account(account)?;
        self.db
            .put_cf(&cf, account.id_com.0, &encoded)
            .map_err(|e| ModelError::StorageError(e.to_string()))
    }

    fn delete_account(&mut self, id: &AccountId) -> Result<(), ModelError> {
        let cf = self
            .db
            .cf_handle(CF_ACCOUNTS)
            .ok_or_else(|| ModelError::StorageError("cf_accounts not found".into()))?;
        self.db
            .delete_cf(&cf, id.0)
            .map_err(|e| ModelError::StorageError(e.to_string()))
    }

    fn has_account(&self, id: &AccountId) -> Result<bool, ModelError> {
        let cf = self
            .db
            .cf_handle(CF_ACCOUNTS)
            .ok_or_else(|| ModelError::StorageError("cf_accounts not found".into()))?;
        match self.db.get_cf(&cf, id.0) {
            Ok(Some(_)) => Ok(true),
            Ok(None) => Ok(false),
            Err(e) => Err(ModelError::StorageError(e.to_string())),
        }
    }

    fn state_root(&self) -> Result<[u8; 32], ModelError> {
        self.persisted_state_root()?
            .ok_or(ModelError::InvalidStateRoot)
    }

    fn get_stub(&self, id: &AccountId) -> Result<Option<AccountStub>, ModelError> {
        let cf = self
            .db
            .cf_handle(CF_STUBS)
            .ok_or_else(|| ModelError::StorageError("cf_stubs not found".into()))?;
        match self.db.get_cf(&cf, id.0) {
            Ok(Some(data)) => {
                let stub: AccountStub = bincode::deserialize(&data)
                    .map_err(|e| ModelError::StorageError(format!("deserialize stub: {e}")))?;
                Ok(Some(stub))
            }
            Ok(None) => Ok(None),
            Err(e) => Err(ModelError::StorageError(e.to_string())),
        }
    }

    fn has_stub(&self, id: &AccountId) -> Result<bool, ModelError> {
        let cf = self
            .db
            .cf_handle(CF_STUBS)
            .ok_or_else(|| ModelError::StorageError("cf_stubs not found".into()))?;
        match self.db.get_cf(&cf, id.0) {
            Ok(Some(_)) => Ok(true),
            Ok(None) => Ok(false),
            Err(e) => Err(ModelError::StorageError(e.to_string())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::account::{Account, AccountId};
    use tempfile::TempDir;

    fn test_account(id_byte: u8, balance: u64) -> Account {
        Account::with_balance(AccountId([id_byte; 32]), balance)
    }

    #[test]
    fn test_put_and_get_account() {
        let tmp = TempDir::new().unwrap();
        let mut db = RocksDbStateDB::open(tmp.path().join("state")).unwrap();

        let acct = test_account(0xAA, 1000);
        db.put_account(&acct).unwrap();

        let retrieved = db.get_account(&acct.id_com).unwrap().unwrap();
        assert_eq!(retrieved.balance, 1000);
        assert!(db.has_account(&acct.id_com).unwrap());
    }

    #[test]
    fn test_delete_account() {
        let tmp = TempDir::new().unwrap();
        let mut db = RocksDbStateDB::open(tmp.path().join("state")).unwrap();

        let acct = test_account(0xBB, 500);
        db.put_account(&acct).unwrap();
        db.delete_account(&acct.id_com).unwrap();

        assert!(!db.has_account(&acct.id_com).unwrap());
        assert!(db.get_account(&acct.id_com).unwrap().is_none());
    }

    #[test]
    fn test_persist_and_load_tree() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("state");

        let mut tree = StateTree::new();
        tree.insert(test_account(0x01, 100));
        tree.insert(test_account(0x02, 200));
        tree.set_storage(&AccountId([0x01; 32]), [0x10; 32], [0xFF; 32]);

        let expected_root = tree.compute_root();

        {
            let mut db = RocksDbStateDB::open(&path).unwrap();
            db.persist_tree(&tree).unwrap();
        }

        // Reopen and load
        let db = RocksDbStateDB::open(&path).unwrap();
        let loaded_tree = db.load_tree().unwrap();

        assert_eq!(loaded_tree.account_count(), 2);
        assert_eq!(
            loaded_tree.get(&AccountId([0x01; 32])).unwrap().balance,
            100
        );
        assert_eq!(
            loaded_tree.get(&AccountId([0x02; 32])).unwrap().balance,
            200
        );
        assert_eq!(
            loaded_tree.get_storage(&AccountId([0x01; 32]), &[0x10; 32]),
            [0xFF; 32]
        );
        assert_eq!(loaded_tree.compute_root(), expected_root);
        assert_eq!(db.persisted_state_root().unwrap(), Some(expected_root));
    }

    #[test]
    fn test_persist_and_load_zk_replay_registry() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("state");

        let mut tree = StateTree::new();
        tree.insert(test_account(0x01, 100));
        assert!(tree.zk_replay_consume([0xA1; 32], [0x01; 32]));
        let expected_root = tree.compute_root();

        {
            let mut db = RocksDbStateDB::open(&path).unwrap();
            db.persist_tree(&tree).unwrap();
        }

        let db = RocksDbStateDB::open(&path).unwrap();
        let loaded_tree = db.load_tree().unwrap();

        assert!(loaded_tree.zk_replay_contains(&[0xA1; 32]));
        assert_eq!(loaded_tree.zk_replay_count(), 1);
        assert_eq!(loaded_tree.compute_root(), expected_root);
        assert_eq!(db.persisted_state_root().unwrap(), Some(expected_root));
    }

    #[test]
    fn test_persist_tree_replaces_removed_rows() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("state");
        let owner = AccountId([0x01; 32]);
        let stale = AccountId([0x02; 32]);

        {
            let mut db = RocksDbStateDB::open(&path).unwrap();
            let mut tree = StateTree::new();
            tree.insert(Account::with_balance(owner, 100));
            tree.insert(Account::with_balance(stale, 50));
            tree.set_storage(&owner, [0x10; 32], [0xAB; 32]);
            db.persist_tree_with_metadata(&tree, [0x11; 32], 1234)
                .unwrap();
        }

        {
            let mut db = RocksDbStateDB::open(&path).unwrap();
            let mut tree = StateTree::new();
            tree.insert(Account::with_balance(owner, 999));
            db.persist_tree(&tree).unwrap();
        }

        let db = RocksDbStateDB::open(&path).unwrap();
        let loaded = db.load_tree().unwrap();
        assert_eq!(loaded.account_count(), 1);
        assert!(loaded.get(&stale).is_none());
        assert_eq!(loaded.get(&owner).unwrap().balance, 999);
        assert_eq!(loaded.get_storage(&owner, &[0x10; 32]), [0u8; 32]);
    }

    #[test]
    fn test_chain_metadata_roundtrip() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("state");
        let mut tree = StateTree::new();
        tree.insert(test_account(0xAA, 42));

        {
            let mut db = RocksDbStateDB::open(&path).unwrap();
            db.persist_tree_with_metadata(&tree, [0x55; 32], 987_654)
                .unwrap();
        }

        let db = RocksDbStateDB::open(&path).unwrap();
        assert_eq!(db.chain_metadata(), Some(([0x55; 32], 987_654)));
    }

    #[test]
    fn test_chain_identity_metadata_roundtrip() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("state");
        let mut tree = StateTree::new();
        tree.insert(test_account(0xAA, 42));

        {
            let mut db = RocksDbStateDB::open(&path).unwrap();
            db.persist_tree_with_identity(&tree, [0x55; 32], 987_654, Some([0x77; 32]))
                .unwrap();
        }

        let db = RocksDbStateDB::open(&path).unwrap();
        assert_eq!(
            db.chain_identity_metadata(),
            Some(ChainIdentityMetadata {
                genesis_hash: [0x55; 32],
                genesis_time_ms: 987_654,
                genesis_config_hash: Some([0x77; 32]),
            })
        );
    }

    #[test]
    fn test_persist_and_load_tree_preserves_contract_code() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("state");
        let contract = AccountId([0xCC; 32]);

        let mut tree = StateTree::new();
        tree.insert(Account::with_balance(contract, 0));
        tree.set_code(&contract, vec![0x60, 0x2A, 0x60, 0x00, 0x52]);

        {
            let mut db = RocksDbStateDB::open(&path).unwrap();
            db.persist_tree(&tree).unwrap();
        }

        let db = RocksDbStateDB::open(&path).unwrap();
        let loaded_tree = db.load_tree().unwrap();
        assert_eq!(
            loaded_tree.get_code(&contract),
            Some(&[0x60, 0x2A, 0x60, 0x00, 0x52][..])
        );
    }

    #[test]
    fn test_empty_state() {
        let tmp = TempDir::new().unwrap();
        let db = RocksDbStateDB::open(tmp.path().join("state")).unwrap();

        assert!(!db.has_account(&AccountId([0x01; 32])).unwrap());
        assert!(db.persisted_state_root().unwrap().is_none());
    }

    #[test]
    fn persist_sharded_state_roundtrips_hfi_recipients() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("state");
        let mut tree = StateTree::new();
        tree.insert(test_account(0x01, 100));
        let id_hash = [0xAAu8; 32];
        let idcom = [0xBBu8; 32];
        let mut rec = vec![0u8; 96];
        rec[64..96].copy_from_slice(&idcom);
        tree.hfi_recipient_put(id_hash, idcom, rec);
        let intent_id = [0xCCu8; 32];
        let mut intent = vec![0u8; crate::state_tree::HFI_INTENT_WIRE_LEN];
        intent[crate::state_tree::HFI_INTENT_STATUS_OFF] =
            crate::state_tree::HFI_INTENT_STATUS_FUNDED;
        intent[crate::state_tree::HFI_INTENT_OWNER_PRESENT_OFF] = 1;
        intent
            [crate::state_tree::HFI_INTENT_OWNER_OFF..crate::state_tree::HFI_INTENT_OWNER_OFF + 32]
            .copy_from_slice(&id_hash);
        tree.hfi_intent_put(intent_id, intent.clone());
        let sharded = ShardedState::from_state_tree(tree);
        let expected = sharded.compute_root();

        {
            let mut db = RocksDbStateDB::open(&path).unwrap();
            db.persist_sharded_state(&sharded, [0x11; 32], 1).unwrap();
        }

        let db = RocksDbStateDB::open(&path).unwrap();
        let loaded = db.load_sharded_state().unwrap();
        assert_eq!(loaded.compute_root(), expected);
        assert_eq!(
            loaded.default_shard().hfi_idcom_id_hash(&idcom),
            Some(id_hash)
        );
        assert_eq!(
            loaded.default_shard().hfi_intent(&intent_id),
            Some(intent.as_slice()),
            "HFI intents are Merkle leaves and must survive a restart"
        );
        assert_eq!(
            loaded.default_shard().hfi_parked_intent_ids(&id_hash),
            vec![intent_id],
            "the parked index must be rebuilt from restored intents"
        );
    }

    #[test]
    fn persist_sharded_state_delta_matches_full_persist() {
        let tmp_full = TempDir::new().unwrap();
        let tmp_delta = TempDir::new().unwrap();
        let path_full = tmp_full.path().join("state");
        let path_delta = tmp_delta.path().join("state");

        let acct_a = AccountId([0x01; 32]);
        let acct_b = AccountId([0x02; 32]);
        let slot = [0x10; 32];

        // Baseline: both DBs start from the same full persist.
        let mut baseline = ShardedState::new();
        baseline.insert(test_account(0x01, 100));
        baseline.set_storage(&acct_a, slot, [0xAA; 32]);
        let _ = baseline.take_persist_delta();
        {
            let mut db = RocksDbStateDB::open(&path_full).unwrap();
            db.persist_sharded_state(&baseline, [0x11; 32], 42).unwrap();
        }
        {
            let mut db = RocksDbStateDB::open(&path_delta).unwrap();
            db.persist_sharded_state(&baseline, [0x11; 32], 42).unwrap();
        }

        // Mutate: update balance, write another slot, add a second account.
        let mut state = baseline;
        if let Some(a) = state.get_mut(&acct_a) {
            a.balance = 250;
        }
        state.set_storage(&acct_a, [0x20; 32], [0xBB; 32]);
        state.insert(test_account(0x02, 75));
        state.commit();
        let expected_root = state.compute_root();
        let delta = state.take_persist_delta();
        assert!(!delta.is_empty());
        assert!(delta.account_storage_dirty_count() >= 2);

        {
            let mut db = RocksDbStateDB::open(&path_full).unwrap();
            db.persist_sharded_state(&state, [0x11; 32], 42).unwrap();
        }
        {
            let mut db = RocksDbStateDB::open(&path_delta).unwrap();
            db.persist_sharded_state_delta(&state, &delta, [0x11; 32], 42)
                .unwrap();
        }

        let loaded_full = RocksDbStateDB::open(&path_full)
            .unwrap()
            .load_sharded_state()
            .unwrap();
        let loaded_delta = RocksDbStateDB::open(&path_delta)
            .unwrap()
            .load_sharded_state()
            .unwrap();

        assert_eq!(loaded_full.compute_root(), expected_root);
        assert_eq!(loaded_delta.compute_root(), expected_root);
        assert_eq!(loaded_delta.get(&acct_a).map(|a| a.balance), Some(250));
        assert_eq!(loaded_delta.get(&acct_b).map(|a| a.balance), Some(75));
        assert_eq!(loaded_delta.get_storage(&acct_a, &slot), [0xAA; 32]);
        assert_eq!(loaded_delta.get_storage(&acct_a, &[0x20; 32]), [0xBB; 32]);
        assert_eq!(
            RocksDbStateDB::open(&path_delta)
                .unwrap()
                .persisted_state_root().unwrap(),
            Some(expected_root)
        );
    }

    #[test]
    fn node_checkpoint_commits_with_state_and_clears_without_one() {
        let tmp = TempDir::new().unwrap();
        let mut db = RocksDbStateDB::open(tmp.path().join("state")).unwrap();
        let mut state = ShardedState::new();
        state
            .shard_mut(crate::sharded_state::ShardId(0))
            .insert(Account::with_balance(AccountId([1; 32]), 5));
        state.commit();
        let delta = state.take_persist_delta();
        db.persist_sharded_state_checkpointed(&state, [0; 32], 0, Some(b"gov-1"), &ReceiptRows::default(), 1)
            .unwrap();
        assert_eq!(db.node_checkpoint().as_deref(), Some(&b"gov-1"[..]));
        db.persist_sharded_state_delta_checkpointed(&state, &delta, [0; 32], 0, Some(b"gov-2"), &ReceiptRows::default(), 2)
            .unwrap();
        assert_eq!(db.node_checkpoint().as_deref(), Some(&b"gov-2"[..]));
        db.persist_sharded_state(&state, [0; 32], 0).unwrap();
        assert_eq!(db.node_checkpoint(), None);
    }

    /// The genesis write records state height 0, so a crash after the first
    /// block is stored but before its state is written is replayed from
    /// height 1 rather than skipped.
    #[test]
    fn genesis_state_write_records_state_height_zero() {
        let tmp = TempDir::new().unwrap();
        let mut db = RocksDbStateDB::open(tmp.path().join("state")).unwrap();
        let mut state = ShardedState::new();
        state.commit();
        db.persist_sharded_state_with_identity(&state, [0x11; 32], 1_000, Some([0x22; 32]))
            .unwrap();
        assert_eq!(db.persisted_state_height(), Some(0));
    }

    #[test]
    fn receipt_rows_commit_with_state() {
        let tmp = TempDir::new().unwrap();
        let mut db = RocksDbStateDB::open(tmp.path().join("state")).unwrap();
        let mut state = ShardedState::new();
        state.commit();
        let delta = state.take_persist_delta();
        let rows = |keep_from: u64, replace_all: bool, rows: &[(u64, &[u8])]| ReceiptRows {
            replace_all,
            keep_from,
            rows: rows.iter().map(|(h, b)| (*h, b.to_vec())).collect(),
        };
        db.persist_sharded_state_checkpointed(
            &state,
            [0; 32],
            0,
            None,
            &rows(0, false, &[(3, b"r3"), (4, b"r4"), (5, b"r5")]),
            5,
        )
        .unwrap();
        assert_eq!(
            db.receipt_rows().unwrap(),
            vec![(3, b"r3".to_vec()), (4, b"r4".to_vec()), (5, b"r5".to_vec())]
        );
        // Listed heights below `keep_from` and empty rows are deleted.
        db.persist_sharded_state_delta_checkpointed(
            &state,
            &delta,
            [0; 32],
            0,
            None,
            &rows(4, false, &[(3, b"r3-rest"), (5, b""), (6, b"r6")]),
            6,
        )
        .unwrap();
        assert_eq!(
            db.receipt_rows().unwrap(),
            vec![(4, b"r4".to_vec()), (6, b"r6".to_vec())]
        );
        assert_eq!(db.persisted_state_height(), Some(6));
        db.persist_sharded_state_checkpointed(&state, [0; 32], 0, None, &rows(0, true, &[(7, b"r7")]), 7)
            .unwrap();
        assert_eq!(db.receipt_rows().unwrap(), vec![(7, b"r7".to_vec())]);
        assert_eq!(db.persisted_state_height(), Some(7));
        // Other metadata is unaffected by the receipt prefix.
        assert!(db.persisted_state_root().unwrap().is_some());
        // A write that does not know the height clears it.
        db.persist_sharded_state(&state, [0; 32], 0).unwrap();
        assert_eq!(db.persisted_state_height(), None);
    }

    #[test]
    fn receipt_floor_rising_on_every_persist_writes_no_range_tombstones() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("state");
        let mut db = RocksDbStateDB::open(&path).unwrap();
        let non_deletes = |db: &RocksDbStateDB| {
            let cf_meta = db.db.cf_handle(CF_META).unwrap();
            let prop = |name| db.db.property_int_value_cf(&cf_meta, name).unwrap().unwrap();
            prop(rocksdb::properties::NUM_ENTRIES_ACTIVE_MEM_TABLE)
                - prop(rocksdb::properties::NUM_DELETES_ACTIVE_MEM_TABLE)
        };
        db.persist_receipt_rows(&ReceiptRows {
            replace_all: false,
            keep_from: 0,
            rows: (0..10).map(|h| (h, b"r".to_vec())).collect(),
        })
        .unwrap();
        let before = non_deletes(&db);
        // Each persist stores one new height and evicts the oldest, raising the
        // floor past it, as the receipt store does once it is full.
        let persists = 200u64;
        for h in 0..persists {
            db.persist_receipt_rows(&ReceiptRows {
                replace_all: false,
                keep_from: h + 1,
                rows: [(h, Vec::new()), (h + 10, b"r".to_vec())].into(),
            })
            .unwrap();
        }
        // Each persist puts one row and the floor; any other entry that is not a
        // point delete is a range tombstone.
        assert_eq!(non_deletes(&db) - before, 2 * persists);
        let expected: Vec<_> = (persists..persists + 10).map(|h| (h, b"r".to_vec())).collect();
        assert_eq!(db.receipt_rows().unwrap(), expected);
        assert_eq!(db.receipt_history_floor().unwrap(), Some(persists));
        drop(db);
        let db = RocksDbStateDB::open(&path).unwrap();
        assert_eq!(db.receipt_rows().unwrap(), expected);
        assert_eq!(db.receipt_history_floor().unwrap(), Some(persists));
    }

    #[test]
    fn coalesced_delta_preserves_storage_wipe_and_note_appends() {
        let tmp = TempDir::new().unwrap();
        let mut db = RocksDbStateDB::open(tmp.path().join("state")).unwrap();
        let mut state = ShardedState::new();
        let id = AccountId([7; 32]);
        let tree = state.shard_mut(crate::sharded_state::ShardId(0));
        tree.insert(Account::with_balance(id, 100));
        tree.set_storage(&id, [1; 32], [2; 32]);
        tree.private_note_commitment_append([3; 32]).unwrap();
        state.commit();
        state.take_persist_delta();
        db.persist_sharded_state(&state, [0; 32], 0).unwrap();
        state
            .shard_mut(crate::sharded_state::ShardId(0))
            .remove(&id);
        state.commit();
        let mut accumulated = state.take_persist_delta();
        let tree = state.shard_mut(crate::sharded_state::ShardId(0));
        tree.insert(Account::with_balance(id, 90));
        tree.set_storage(&id, [4; 32], [5; 32]);
        tree.private_note_commitment_append([6; 32]).unwrap();
        state.commit();
        let delta = state.take_persist_delta();
        assert_eq!(
            delta.shards[&crate::sharded_state::ShardId(0)]
                .note_positions
                .len(),
            1
        );
        accumulated.merge(delta);
        db.persist_sharded_state_delta(&state, &accumulated, [0; 32], 0)
            .unwrap();
        let restored = db.load_sharded_state().unwrap();
        assert_eq!(restored.compute_root(), state.compute_root());
        assert_eq!(restored.get_storage(&id, &[1; 32]), [0; 32]);
        assert_eq!(restored.get_storage(&id, &[4; 32]), [5; 32]);
        assert!(state.take_persist_delta().is_empty());
    }

    #[test]
    fn persist_sharded_state_delta_removes_accounts_and_storage() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("state");
        let acct = AccountId([0x03; 32]);

        let mut state = ShardedState::new();
        state.insert(test_account(0x03, 10));
        state.set_storage(&acct, [0x33; 32], [0x44; 32]);
        state.commit();
        let _ = state.take_persist_delta();
        {
            let mut db = RocksDbStateDB::open(&path).unwrap();
            db.persist_sharded_state(&state, [0x22; 32], 7).unwrap();
        }

        state.remove(&acct).expect("removed");
        state.commit();
        let delta = state.take_persist_delta();
        assert!(delta
            .shards
            .values()
            .any(|d| d.removed_accounts.contains(&acct)));

        {
            let mut db = RocksDbStateDB::open(&path).unwrap();
            db.persist_sharded_state_delta(&state, &delta, [0x22; 32], 7)
                .unwrap();
        }

        let loaded = RocksDbStateDB::open(&path)
            .unwrap()
            .load_sharded_state()
            .unwrap();
        assert!(loaded.get(&acct).is_none());
        assert_eq!(loaded.get_storage(&acct, &[0x33; 32]), [0u8; 32]);
        assert_eq!(loaded.compute_root(), state.compute_root());
    }

    /// A slot written back to zero under the 2026-11-20 rules is
    /// deleted from RocksDB, and the reloaded state has the same root.
    #[test]
    fn zero_write_deletes_the_persisted_slot() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("state");
        let acct = AccountId([0x05; 32]);

        let mut state = ShardedState::new();
        let tree = state.default_shard_mut();
        tree.set_block_storage_rules(1, 0);
        tree.insert(test_account(0x05, 10));
        tree.set_storage(&acct, [0x55; 32], [0x66; 32]);
        state.commit();
        let _ = state.take_persist_delta();
        let mut db = RocksDbStateDB::open(&path).unwrap();
        db.persist_sharded_state(&state, [0x22; 32], 7).unwrap();

        state
            .default_shard_mut()
            .set_storage(&acct, [0x55; 32], [0u8; 32]);
        state.commit();
        let delta = state.take_persist_delta();
        db.persist_sharded_state_delta(&state, &delta, [0x22; 32], 8)
            .unwrap();
        drop(db);

        let loaded = RocksDbStateDB::open(&path)
            .unwrap()
            .load_sharded_state()
            .unwrap();
        assert!(loaded
            .get_account_storage(&acct)
            .map_or(true, |slots| !slots.contains_key(&[0x55; 32])));
        assert_eq!(loaded.compute_root(), state.compute_root());
    }
}
