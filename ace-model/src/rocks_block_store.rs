//! RocksDB-backed block and finality certificate storage.
//!
//! Uses column families to separate blocks, finality certificates, finality states,
//! and metadata. All keys are 8-byte big-endian slot numbers (for natural sort order)
//! except the hash→slot index which uses 32-byte block hashes.

use std::path::Path;
use std::sync::Arc;

use rocksdb::{
    BlockBasedOptions, Cache, ColumnFamilyDescriptor, Direction, IteratorMode, Options,
    WriteBatch, DB,
};

use ace_runtime::types::block::{Block, BlockHeader};
use ace_runtime::types::finality::{
    decode_phase_b_finality_certificate, decode_phase_b_withdrawals_checkpoint,
    phase_b_finality_storage_key, BtcHardFinalityCertificate, BtcPayoutFinalityCertificate,
    FinalityCertificate, FinalityState, PhaseBFinalityCertificate, PhaseBWithdrawalsCheckpoint,
};

use crate::block_store::{block_has_private_note, BlockStore, CachedBlockTip, CommitteeStore, HistoryBlocks};

/// Column family names.
const CF_BLOCKS: &str = "blocks";
const CF_HASH_INDEX: &str = "hash_index";
const CF_FINALITY_CERTS: &str = "finality_certs";
const CF_BTC_HARD_FINALITY_CERTS: &str = "btc_hard_finality_certs";
const CF_BTC_PAYOUT_FINALITY_CERTS: &str = "btc_payout_finality_certs";
const CF_PHASE_B_FINALITY_CERTS: &str = "phase_b_finality_certs";
const CF_PHASE_B_FINALITY_BY_HEIGHT: &str = "phase_b_finality_by_height";
const CF_PHASE_B_WITHDRAWALS_CHECKPOINTS: &str = "phase_b_withdrawals_checkpoints";
const CF_FINALITY_STATES: &str = "finality_states";
const CF_PRIVATE_NOTE_SLOTS: &str = "private_note_slots";
const CF_META: &str = "meta";

const META_LATEST_SLOT: &[u8] = b"latest_slot";
const META_PN_INDEX_READY: &[u8] = b"pn_slots_v1";
const META_PHASE_B_HEIGHT_INDEX_READY: &[u8] = b"phase_b_height_v1";
/// Prefix of the per-slot commit certificate keys in `meta`. Kept in an
/// existing column family so the previous binary can still open the database.
const META_COMMIT_CERT_PREFIX: &[u8] = b"commit_cert/";
const META_RECEIPT_SUMMARY_PREFIX: &[u8] = b"receipt_summary/";
/// Earliest slot from which every block is held (see `BlockStore::history_floor`).
const META_HISTORY_FLOOR: &[u8] = b"history_floor";
/// Encrypted-lane indices in `meta`: an empty value per slot whose block changes the
/// committee (`BlockStore::committee_change_slots`), each committee by root, and the time a committee
/// was replaced.
const META_COMMITTEE_CHANGE_PREFIX: &[u8] = b"committee_change/";
const META_LANE_COMMITTEE_PREFIX: &[u8] = b"lane_committee/";
const META_LANE_COMMITTEE_REPLACED_PREFIX: &[u8] = b"lane_committee_replaced/";
/// Encrypted-lane envelope records (`CommitteeStore::put_envelope_record`): each record by envelope hash,
/// and an empty value keyed by inclusion time and hash, in time order for pruning.
const META_LANE_ENVELOPE_PREFIX: &[u8] = b"lane_envelope/";
const META_LANE_ENVELOPE_TIME_PREFIX: &[u8] = b"lane_envelope_time/";

/// RocksDB-backed block store for production use.
pub struct RocksDbBlockStore {
    db: Arc<DB>,
    /// Last block written or loaded. Consensus reads this instead of the body.
    tip: Option<CachedBlockTip>,
}

impl RocksDbBlockStore {
    /// Open or create a RocksDB block store at the given path.
    pub fn open<P: AsRef<Path>>(path: P) -> Result<Self, rocksdb::Error> {
        let mut opts = Options::default();
        opts.create_if_missing(true);
        opts.create_missing_column_families(true);
        // 256 was below the SST count of a multi-week block DB, so every
        // parent-block read reopened files. -1 keeps the table cache open.
        opts.set_max_open_files(-1);

        // Default cache is 8MB. A full PQC block is larger than that, so the
        // parent body never stayed resident and each consensus wakeup read it
        // back from disk.
        let cache = Cache::new_lru_cache(128 * 1024 * 1024);
        let mut table = BlockBasedOptions::default();
        table.set_block_cache(&cache);
        let mut cf_opts = Options::default();
        cf_opts.set_block_based_table_factory(&table);

        let cfs = vec![
            ColumnFamilyDescriptor::new(CF_BLOCKS, cf_opts),
            ColumnFamilyDescriptor::new(CF_HASH_INDEX, Options::default()),
            ColumnFamilyDescriptor::new(CF_FINALITY_CERTS, Options::default()),
            ColumnFamilyDescriptor::new(CF_BTC_HARD_FINALITY_CERTS, Options::default()),
            ColumnFamilyDescriptor::new(CF_BTC_PAYOUT_FINALITY_CERTS, Options::default()),
            ColumnFamilyDescriptor::new(CF_PHASE_B_FINALITY_CERTS, Options::default()),
            ColumnFamilyDescriptor::new(CF_PHASE_B_FINALITY_BY_HEIGHT, Options::default()),
            ColumnFamilyDescriptor::new(CF_PHASE_B_WITHDRAWALS_CHECKPOINTS, Options::default()),
            ColumnFamilyDescriptor::new(CF_FINALITY_STATES, Options::default()),
            ColumnFamilyDescriptor::new(CF_PRIVATE_NOTE_SLOTS, Options::default()),
            ColumnFamilyDescriptor::new(CF_META, Options::default()),
        ];

        let db = DB::open_cf_descriptors(&opts, path, cfs)?;
        let mut store = Self {
            db: Arc::new(db),
            tip: None,
        };
        store.ensure_private_note_slot_index();
        store.ensure_phase_b_height_index()?;
        let latest = store.latest_slot();
        if latest > 0 {
            if let Some(block) = store.get_block_by_slot(latest) {
                store.tip = Some(CachedBlockTip::from_block(&block));
            }
        }
        Ok(store)
    }

    fn ensure_private_note_slot_index(&self) {
        let Some(cf_meta) = self.db.cf_handle(CF_META) else {
            return;
        };
        if self
            .db
            .get_cf(&cf_meta, META_PN_INDEX_READY)
            .ok()
            .flatten()
            .is_some()
        {
            return;
        }
        let Some(cf_pn) = self.db.cf_handle(CF_PRIVATE_NOTE_SLOTS) else {
            return;
        };
        // A read or decode error must not count as "no block": the index is
        // marked ready only when every stored block was read, so a later start
        // retries the backfill.
        let latest = match self.db.get_cf(&cf_meta, META_LATEST_SLOT) {
            Ok(Some(bytes)) if bytes.len() == 8 => {
                u64::from_be_bytes(bytes[..8].try_into().expect("checked length"))
            }
            Ok(None) => 0,
            Ok(Some(_)) | Err(_) => {
                tracing::error!("ensure_private_note_slot_index: latest slot is unreadable");
                return;
            }
        };
        let Some(cf_blocks) = self.db.cf_handle(CF_BLOCKS) else {
            return;
        };
        let mut batch = WriteBatch::default();
        let mut indexed = 0u64;
        let mut complete = true;
        for slot in 1..=latest {
            let block = match self.db.get_cf(&cf_blocks, Self::slot_key(slot)) {
                Ok(Some(data)) => bincode::deserialize::<Block>(&data).map_err(|e| e.to_string()),
                Ok(None) => continue,
                Err(e) => Err(e.to_string()),
            };
            match block {
                Ok(block) if block_has_private_note(&block) => {
                    batch.put_cf(&cf_pn, Self::slot_key(slot), []);
                    indexed += 1;
                }
                Ok(_) => {}
                Err(e) => {
                    tracing::error!(slot, "ensure_private_note_slot_index: block unreadable: {e}");
                    complete = false;
                }
            }
        }
        if complete {
            batch.put_cf(&cf_meta, META_PN_INDEX_READY, [1u8]);
        }
        if let Err(e) = self.db.write(batch) {
            tracing::error!("ensure_private_note_slot_index: {e}");
            return;
        }
        tracing::info!(latest, indexed, complete, "private-note slot index backfilled");
    }

    /// Backfill the height-first Phase B index once for databases created
    /// before the index existed. New writes maintain both CFs atomically.
    fn ensure_phase_b_height_index(&self) -> Result<(), rocksdb::Error> {
        let (Some(cf_meta), Some(cf_certs), Some(cf_index)) = (
            self.db.cf_handle(CF_META),
            self.db.cf_handle(CF_PHASE_B_FINALITY_CERTS),
            self.db.cf_handle(CF_PHASE_B_FINALITY_BY_HEIGHT),
        ) else {
            return Ok(());
        };
        if self
            .db
            .get_cf(&cf_meta, META_PHASE_B_HEIGHT_INDEX_READY)
            .ok()
            .flatten()
            .is_some()
        {
            return Ok(());
        }

        let mut batch = WriteBatch::default();
        let mut indexed = 0u64;
        for item in self.db.iterator_cf(&cf_certs, IteratorMode::Start) {
            let (key, _) = item?;
            if key.len() != 40 {
                continue;
            }
            let mut domain = [0u8; 32];
            domain.copy_from_slice(&key[..32]);
            let height = u64::from_le_bytes(key[32..].try_into().expect("checked key width"));
            batch.put_cf(&cf_index, Self::phase_b_height_key(height, &domain), []);
            indexed += 1;
        }
        batch.put_cf(&cf_meta, META_PHASE_B_HEIGHT_INDEX_READY, [1u8]);
        self.db.write(batch)?;
        tracing::info!(indexed, "Phase B height index ready");
        Ok(())
    }

    fn phase_b_height_key(height: u64, destination_domain: &[u8; 32]) -> [u8; 40] {
        let mut key = [0u8; 40];
        key[..8].copy_from_slice(&height.to_be_bytes());
        key[8..].copy_from_slice(destination_domain);
        key
    }

    fn slot_key(slot: u64) -> [u8; 8] {
        slot.to_be_bytes()
    }

    fn commit_cert_key(slot: u64) -> Vec<u8> {
        [META_COMMIT_CERT_PREFIX, &slot.to_be_bytes()].concat()
    }

    fn receipt_summary_key(slot: u64) -> Vec<u8> {
        [META_RECEIPT_SUMMARY_PREFIX, &slot.to_be_bytes()].concat()
    }

    fn committee_change_key(slot: u64) -> Vec<u8> {
        [META_COMMITTEE_CHANGE_PREFIX, &slot.to_be_bytes()].concat()
    }

    /// The next stored block above `slot`.
    /// Add the deletes of the block at `slot` and its per-slot rows to `batch`.
    /// `Ok(None)` means no block is stored there. The latest-slot marker is left
    /// to the caller.
    fn stage_block_delete(&self, batch: &mut WriteBatch, slot: u64) -> Result<Option<Block>, String> {
        let cf = |name: &str| {
            self.db
                .cf_handle(name)
                .ok_or_else(|| format!("delete_block_by_slot: missing column family '{name}'"))
        };
        let cf_blocks = cf(CF_BLOCKS)?;
        let cf_idx = cf(CF_HASH_INDEX)?;
        let cf_certs = cf(CF_FINALITY_CERTS)?;
        let cf_btc_certs = cf(CF_BTC_HARD_FINALITY_CERTS)?;
        let cf_states = cf(CF_FINALITY_STATES)?;
        let cf_meta = cf(CF_META)?;

        let key = Self::slot_key(slot);
        let Some(data) = self
            .db
            .get_cf(&cf_blocks, key)
            .map_err(|e| format!("delete_block_by_slot: failed to read slot {slot}: {e}"))?
        else {
            return Ok(None);
        };
        let block: Block = bincode::deserialize(&data)
            .map_err(|e| format!("delete_block_by_slot: failed to decode slot {slot}: {e}"))?;
        let hash = block.hash();

        // The next stored block loses its parent, so it no longer counts as a committee change.
        let child = self.next_stored_block(slot)?;

        batch.delete_cf(&cf_blocks, key);
        batch.delete_cf(&cf_idx, hash);
        batch.delete_cf(&cf_certs, key);
        batch.delete_cf(&cf_btc_certs, key);
        batch.delete_cf(&cf_states, key);
        batch.delete_cf(&cf_meta, Self::commit_cert_key(slot));
        batch.delete_cf(&cf_meta, Self::receipt_summary_key(slot));
        batch.delete_cf(&cf_meta, Self::committee_change_key(slot));
        if let Some(child) = child.filter(|child| child.header.parent_hash == hash) {
            batch.delete_cf(&cf_meta, Self::committee_change_key(child.header.slot));
        }
        if let Some(cf_pn) = self.db.cf_handle(CF_PRIVATE_NOTE_SLOTS) {
            batch.delete_cf(&cf_pn, key);
        }
        // Phase B rows are per height; a replacement block at this height must
        // not inherit the rolled-back block's roots or certificates.
        if let Some(cf) = self.db.cf_handle(CF_PHASE_B_WITHDRAWALS_CHECKPOINTS) {
            batch.delete_cf(&cf, key);
        }
        if let Some(cf) = self.db.cf_handle(CF_PHASE_B_FINALITY_CERTS) {
            if let Some(cf_index) = self.db.cf_handle(CF_PHASE_B_FINALITY_BY_HEIGHT) {
                let prefix = slot.to_be_bytes();
                for item in self
                    .db
                    .iterator_cf(&cf_index, IteratorMode::From(&prefix, Direction::Forward))
                {
                    let (index_key, _) = match item {
                        Ok(entry) => entry,
                        Err(error) => {
                            return Err(format!(
                                "delete_block_by_slot: failed to read Phase B height index for slot {slot}: {error}"
                            ));
                        }
                    };
                    if index_key.len() != 40 || index_key[..8] != prefix {
                        break;
                    }
                    let mut domain = [0u8; 32];
                    domain.copy_from_slice(&index_key[8..]);
                    batch.delete_cf(&cf, phase_b_finality_storage_key(&domain, slot));
                    batch.delete_cf(&cf_index, index_key);
                }
            }
        }

        Ok(Some(block))
    }

    /// Highest stored block slot below `slot`, or 0 when there is none.
    fn highest_block_slot_below(&self, slot: u64) -> Result<u64, String> {
        let cf_blocks = self
            .db
            .cf_handle(CF_BLOCKS)
            .ok_or_else(|| format!("missing column family '{CF_BLOCKS}'"))?;
        for item in self.db.iterator_cf(&cf_blocks, rocksdb::IteratorMode::End) {
            let (k, _) = item.map_err(|e| format!("failed to scan blocks below slot {slot}: {e}"))?;
            if k.len() == 8 {
                let candidate = u64::from_be_bytes(k[..8].try_into().unwrap_or([0; 8]));
                if candidate < slot {
                    return Ok(candidate);
                }
            }
        }
        Ok(0)
    }

    fn next_stored_block(&self, slot: u64) -> Result<Option<Block>, String> {
        match slot.checked_add(1).and_then(|next| self.first_block_slot_from(next)) {
            Some(next) => self.read_block(next),
            None => Ok(None),
        }
    }

    /// The block at `slot`; `Ok(None)` means no block is stored there.
    fn read_block(&self, slot: u64) -> Result<Option<Block>, String> {
        let cf = self
            .db
            .cf_handle(CF_BLOCKS)
            .ok_or_else(|| format!("missing column family '{CF_BLOCKS}'"))?;
        let Some(data) = self
            .db
            .get_cf(&cf, Self::slot_key(slot))
            .map_err(|e| format!("failed to read the block at slot {slot}: {e}"))?
        else {
            return Ok(None);
        };
        bincode::deserialize(&data)
            .map(Some)
            .map_err(|e| format!("failed to deserialize the block at slot {slot}: {e}"))
    }

    /// The header of the block at `slot`; `Ok(None)` means no block is stored there. The header is
    /// the first field of the stored encoding, so it is decoded from the pinned value without copying
    /// the block or decoding its transactions and envelopes.
    fn read_header(&self, slot: u64) -> Result<Option<BlockHeader>, String> {
        let cf = self
            .db
            .cf_handle(CF_BLOCKS)
            .ok_or_else(|| format!("missing column family '{CF_BLOCKS}'"))?;
        let Some(data) = self
            .db
            .get_pinned_cf(&cf, Self::slot_key(slot))
            .map_err(|e| format!("failed to read the block at slot {slot}: {e}"))?
        else {
            return Ok(None);
        };
        bincode::deserialize(&data)
            .map(Some)
            .map_err(|e| format!("failed to deserialize the header of the block at slot {slot}: {e}"))
    }

    /// The slot of the block with `hash` from the hash index; `Ok(None)` means no such block is stored.
    fn slot_by_hash(&self, hash: &[u8; 32]) -> Result<Option<u64>, String> {
        let cf_idx = self
            .db
            .cf_handle(CF_HASH_INDEX)
            .ok_or_else(|| format!("missing column family '{CF_HASH_INDEX}'"))?;
        let Some(slot_bytes) = self
            .db
            .get_cf(&cf_idx, hash)
            .map_err(|e| format!("failed to read the hash index of block {}: {e}", hex::encode(hash)))?
        else {
            return Ok(None);
        };
        slot_bytes.as_slice().try_into().map(u64::from_be_bytes).map(Some).map_err(|_| {
            format!("the hash index of block {} has {} bytes, not 8", hex::encode(hash), slot_bytes.len())
        })
    }

    /// Write `block`, and its receipt summary, a new history floor and its commit certificate when
    /// given, in one batch.
    fn write_block(
        &mut self,
        block: Block,
        receipt_summary: Option<Vec<u8>>,
        history_floor: Option<u64>,
        commit_certificate: Option<Vec<u8>>,
        sync: bool,
    ) -> Result<(), String> {
        let slot = block.header.slot;
        let hash = block.hash();
        let committed_tip = CachedBlockTip {
            slot,
            timestamp: block.header.timestamp,
            state_root: block.header.state_root,
            hash,
            next_committee_root: block.header.next_committee_root,
        };
        let key = Self::slot_key(slot);

        let cf_blocks = match self.db.cf_handle(CF_BLOCKS) {
            Some(cf) => cf,
            None => return Err(format!("put_block: missing column family '{CF_BLOCKS}'")),
        };
        let cf_idx = match self.db.cf_handle(CF_HASH_INDEX) {
            Some(cf) => cf,
            None => return Err(format!("put_block: missing column family '{CF_HASH_INDEX}'")),
        };
        let cf_meta = match self.db.cf_handle(CF_META) {
            Some(cf) => cf,
            None => return Err(format!("put_block: missing column family '{CF_META}'")),
        };
        let cf_pn = self.db.cf_handle(CF_PRIVATE_NOTE_SLOTS);
        let has_notes = block_has_private_note(&block);

        // A new slot has no previous body. Skip the point read on the append path.
        let appending = self.tip.is_some_and(|tip| slot > tip.slot);
        // The committee-change index: this block changes the committee when its parent is stored
        // with another `next_committee_root`. On the append path the parent is the cached tip.
        let parent_committee_root = match self.tip {
            Some(tip) if tip.hash == block.header.parent_hash => Some(tip.next_committee_root),
            _ => self
                .read_block_by_hash(&block.header.parent_hash)?
                .map(|parent| parent.header.next_committee_root),
        };
        let changes_committee =
            parent_committee_root.is_some_and(|root| root != block.header.next_committee_root);
        // A block written below the tip may be the parent of the next stored block, whose entry
        // then follows this block.
        let child = if appending { None } else { self.next_stored_block(slot)? };
        if !appending {
            if let Ok(Some(old_data)) = self.db.get_cf(&cf_blocks, key) {
                if let Ok(old_block) = bincode::deserialize::<Block>(&old_data) {
                    let old_hash = old_block.hash();
                    if old_hash != hash {
                        let _ = self.db.delete_cf(&cf_idx, old_hash);
                    }
                }
            }
        }

        let encoded = match bincode::serialize(&block) {
            Ok(bytes) => bytes,
            Err(e) => return Err(format!("put_block: failed to serialize block at slot {slot}: {e}")),
        };

        // Use WriteBatch for atomic writes
        let mut batch = WriteBatch::default();
        batch.put_cf(&cf_blocks, key, &encoded);
        batch.put_cf(&cf_idx, hash, slot.to_be_bytes());
        if let Some(cf_pn) = cf_pn {
            if has_notes {
                batch.put_cf(&cf_pn, key, []);
            } else {
                batch.delete_cf(&cf_pn, key);
            }
        }

        if let Some(summary) = receipt_summary {
            batch.put_cf(&cf_meta, Self::receipt_summary_key(slot), summary);
        }
        if let Some(floor) = history_floor {
            batch.put_cf(&cf_meta, META_HISTORY_FLOOR, floor.to_be_bytes());
        }
        if let Some(encoded) = commit_certificate {
            batch.put_cf(&cf_meta, Self::commit_cert_key(slot), encoded);
        }
        if changes_committee {
            batch.put_cf(&cf_meta, Self::committee_change_key(slot), []);
        } else {
            batch.delete_cf(&cf_meta, Self::committee_change_key(slot));
        }
        if let Some(child) = child {
            let child_key = Self::committee_change_key(child.header.slot);
            if child.header.parent_hash == hash && child.header.next_committee_root != block.header.next_committee_root {
                batch.put_cf(&cf_meta, child_key, []);
            } else if child.header.parent_hash == hash {
                batch.delete_cf(&cf_meta, child_key);
            }
        }

        // Update latest slot
        let current_latest = self.latest_slot();
        if slot > current_latest {
            batch.put_cf(&cf_meta, META_LATEST_SLOT, slot.to_be_bytes());
        }

        let mut write_opts = rocksdb::WriteOptions::default();
        write_opts.set_sync(sync);
        self.db
            .write_opt(batch, &write_opts)
            .map_err(|e| format!("put_block: WriteBatch failed for slot {slot}: {e}"))?;
        // Sync can write a historical slot. Don't let that replace the chain tip.
        if self.tip.is_none_or(|tip| slot >= tip.slot) {
            self.tip = Some(committed_tip);
        }
        Ok(())
    }
}

impl BlockStore for RocksDbBlockStore {
    fn get_block_by_slot(&self, slot: u64) -> Option<Block> {
        self.read_block(slot).unwrap_or_else(|e| {
            tracing::error!("get_block_by_slot: {e}");
            None
        })
    }

    fn read_block_by_slot(&self, slot: u64) -> Result<Option<Block>, String> {
        self.read_block(slot)
    }

    fn get_block_by_hash(&self, hash: &[u8; 32]) -> Option<Block> {
        self.read_block_by_hash(hash).unwrap_or_else(|e| {
            tracing::error!("get_block_by_hash: {e}");
            None
        })
    }

    fn read_block_by_hash(&self, hash: &[u8; 32]) -> Result<Option<Block>, String> {
        match self.slot_by_hash(hash)? {
            Some(slot) => self.read_block(slot),
            None => Ok(None),
        }
    }

    fn read_header_by_slot(&self, slot: u64) -> Result<Option<BlockHeader>, String> {
        self.read_header(slot)
    }

    fn read_header_by_hash(&self, hash: &[u8; 32]) -> Result<Option<BlockHeader>, String> {
        match self.slot_by_hash(hash)? {
            Some(slot) => self.read_header(slot),
            None => Ok(None),
        }
    }

    fn put_block(&mut self, block: Block) -> Result<(), String> {
        self.write_block(block, None, None, None, false)
    }

    fn put_block_with_receipt_summary(
        &mut self,
        block: Block,
        receipt_summary: Vec<u8>,
        commit_certificate: Option<Vec<u8>>,
    ) -> Result<(), String> {
        self.write_block(block, Some(receipt_summary), None, commit_certificate, true)
    }

    fn put_snapshot_anchor(&mut self, block: Block, commit_certificate: Vec<u8>) -> Result<(), String> {
        let floor = block.header.slot + 1;
        self.write_block(block, None, Some(floor), Some(commit_certificate), false)
    }

    fn prune_history_below(&mut self, target: u64, budget: std::time::Duration) -> Result<u64, String> {
        let floor = self.history_floor()?;
        if target <= floor {
            return Ok(floor);
        }
        let cf_meta = self
            .db
            .cf_handle(CF_META)
            .ok_or_else(|| format!("prune_history_below: missing column family '{CF_META}'"))?;
        let mut batch = WriteBatch::default();
        let started = std::time::Instant::now();
        let mut new_floor = target;
        let mut deleted = false;
        let mut next = floor;
        while let Some(slot) = self.first_block_slot_from(next).filter(|slot| *slot < target) {
            if deleted && started.elapsed() >= budget {
                new_floor = slot;
                break;
            }
            self.stage_block_delete(&mut batch, slot)?;
            deleted = true;
            next = slot + 1;
        }
        batch.put_cf(&cf_meta, META_HISTORY_FLOOR, new_floor.to_be_bytes());
        self.db
            .write(batch)
            .map_err(|e| format!("prune_history_below: WriteBatch failed below slot {new_floor}: {e}"))?;
        Ok(new_floor)
    }

    fn committee_change_slots(&self, from: u64, to: u64) -> Result<Vec<u64>, String> {
        let cf = self
            .db
            .cf_handle(CF_META)
            .ok_or_else(|| format!("missing column family '{CF_META}'"))?;
        let start = Self::committee_change_key(from);
        let mut slots = Vec::new();
        for item in self.db.iterator_cf(&cf, IteratorMode::From(&start, Direction::Forward)) {
            let (key, _) = item.map_err(|e| format!("failed to read the committee-change index: {e}"))?;
            let Some(slot_bytes) = key.strip_prefix(META_COMMITTEE_CHANGE_PREFIX) else {
                break;
            };
            let slot = slot_bytes
                .try_into()
                .map(u64::from_be_bytes)
                .map_err(|_| format!("committee-change index key has {} slot bytes, not 8", slot_bytes.len()))?;
            if slot > to {
                break;
            }
            slots.push(slot);
        }
        Ok(slots)
    }

    fn committee_store(&self) -> Arc<dyn CommitteeStore> {
        Arc::new(RocksCommitteeStore { db: Arc::clone(&self.db) })
    }

    fn cached_tip(&self) -> Option<CachedBlockTip> {
        self.tip
    }

    fn delete_block_by_slot(&mut self, slot: u64) -> Result<Option<Block>, String> {
        let mut batch = WriteBatch::default();
        let Some(block) = self.stage_block_delete(&mut batch, slot)? else {
            return Ok(None);
        };
        if self.latest_slot() == slot {
            let new_latest = self.highest_block_slot_below(slot)?;
            let cf_meta = self
                .db
                .cf_handle(CF_META)
                .ok_or_else(|| format!("delete_block_by_slot: missing column family '{CF_META}'"))?;
            batch.put_cf(&cf_meta, META_LATEST_SLOT, new_latest.to_be_bytes());
        }
        self.db
            .write(batch)
            .map_err(|e| format!("delete_block_by_slot: WriteBatch failed for slot {slot}: {e}"))?;
        if self.tip.is_some_and(|tip| tip.slot == slot) {
            self.tip = None;
        }
        Ok(Some(block))
    }

    fn delete_blocks_from_slot(&mut self, from: u64) -> Result<Vec<Block>, String> {
        let latest = self.latest_slot();
        let mut batch = WriteBatch::default();
        let mut removed = Vec::new();
        if latest >= from {
            for slot in from..=latest {
                if let Some(block) = self.stage_block_delete(&mut batch, slot)? {
                    removed.push(block);
                }
            }
            let new_latest = self.highest_block_slot_below(from)?;
            let cf_meta = self
                .db
                .cf_handle(CF_META)
                .ok_or_else(|| format!("delete_blocks_from_slot: missing column family '{CF_META}'"))?;
            batch.put_cf(&cf_meta, META_LATEST_SLOT, new_latest.to_be_bytes());
        }
        self.db
            .write(batch)
            .map_err(|e| format!("delete_blocks_from_slot: WriteBatch failed from slot {from}: {e}"))?;
        if self.tip.is_some_and(|tip| tip.slot >= from) {
            self.tip = None;
        }
        Ok(removed)
    }

    fn latest_slot(&self) -> u64 {
        let cf_meta = match self.db.cf_handle(CF_META) {
            Some(cf) => cf,
            None => return 0,
        };
        match self.db.get_cf(&cf_meta, META_LATEST_SLOT) {
            Ok(Some(bytes)) if bytes.len() == 8 => {
                u64::from_be_bytes(bytes[..8].try_into().unwrap_or([0; 8]))
            }
            _ => 0,
        }
    }

    fn get_finality_cert(&self, slot: u64) -> Option<FinalityCertificate> {
        let cf = self.db.cf_handle(CF_FINALITY_CERTS)?;
        let data = self.db.get_cf(&cf, Self::slot_key(slot)).ok()??;
        match bincode::deserialize(&data) {
            Ok(cert) => Some(cert),
            Err(e) => {
                tracing::error!(
                    "get_finality_cert: failed to deserialize cert at slot {slot}: {e}"
                );
                None
            }
        }
    }

    fn put_finality_cert(&mut self, cert: FinalityCertificate) {
        let cf = match self.db.cf_handle(CF_FINALITY_CERTS) {
            Some(cf) => cf,
            None => {
                tracing::error!("put_finality_cert: missing column family '{CF_FINALITY_CERTS}'");
                return;
            }
        };
        let encoded = match bincode::serialize(&cert) {
            Ok(bytes) => bytes,
            Err(e) => {
                tracing::error!(
                    "put_finality_cert: failed to serialize cert at slot {}: {e}",
                    cert.slot
                );
                return;
            }
        };
        if let Err(e) = self.db.put_cf(&cf, Self::slot_key(cert.slot), &encoded) {
            tracing::error!(
                "put_finality_cert: RocksDB write failed for slot {}: {e}",
                cert.slot
            );
        }
    }

    fn get_commit_certificate(&self, slot: u64) -> Option<Vec<u8>> {
        let cf = self.db.cf_handle(CF_META)?;
        self.db.get_cf(&cf, Self::commit_cert_key(slot)).ok()?
    }

    fn put_commit_certificate(&mut self, slot: u64, encoded: Vec<u8>) {
        let Some(cf) = self.db.cf_handle(CF_META) else {
            tracing::error!("put_commit_certificate: missing column family '{CF_META}'");
            return;
        };
        if let Err(error) = self.db.put_cf(&cf, Self::commit_cert_key(slot), encoded) {
            tracing::error!(slot, %error, "failed to persist commit certificate");
        }
    }

    fn get_receipt_summary(&self, slot: u64) -> Result<Option<Vec<u8>>, String> {
        let cf = self
            .db
            .cf_handle(CF_META)
            .ok_or_else(|| format!("missing column family '{CF_META}'"))?;
        self.db
            .get_cf(&cf, Self::receipt_summary_key(slot))
            .map_err(|e| format!("failed to read the receipt summary of slot {slot}: {e}"))
    }

    fn get_btc_hard_finality_cert(&self, slot: u64) -> Option<BtcHardFinalityCertificate> {
        let cf = self.db.cf_handle(CF_BTC_HARD_FINALITY_CERTS)?;
        let data = self.db.get_cf(&cf, Self::slot_key(slot)).ok()??;
        bincode::deserialize(&data).ok()
    }

    fn put_btc_hard_finality_cert(&mut self, cert: BtcHardFinalityCertificate) {
        let Some(cf) = self.db.cf_handle(CF_BTC_HARD_FINALITY_CERTS) else {
            tracing::error!("missing column family '{CF_BTC_HARD_FINALITY_CERTS}'");
            return;
        };
        let Ok(encoded) = bincode::serialize(&cert) else {
            tracing::error!(
                height = cert.height,
                "failed to serialize BTC hard-finality cert"
            );
            return;
        };
        if let Err(error) = self.db.put_cf(&cf, Self::slot_key(cert.height), encoded) {
            tracing::error!(height = cert.height, %error, "failed to persist BTC hard-finality cert");
        }
    }

    fn get_btc_payout_finality_cert(
        &self,
        payout_block_hash: &[u8; 32],
    ) -> Option<BtcPayoutFinalityCertificate> {
        let cf = self.db.cf_handle(CF_BTC_PAYOUT_FINALITY_CERTS)?;
        let data = self.db.get_cf(&cf, payout_block_hash).ok()??;
        bincode::deserialize(&data).ok()
    }

    fn put_btc_payout_finality_cert(&mut self, cert: BtcPayoutFinalityCertificate) {
        let Some(cf) = self.db.cf_handle(CF_BTC_PAYOUT_FINALITY_CERTS) else {
            tracing::error!("missing column family '{CF_BTC_PAYOUT_FINALITY_CERTS}'");
            return;
        };
        let Ok(encoded) = bincode::serialize(&cert) else {
            tracing::error!("failed to serialize BTC payout-finality cert");
            return;
        };
        if let Err(error) = self.db.put_cf(&cf, cert.payout_block_hash, encoded) {
            tracing::error!(%error, "failed to persist BTC payout-finality cert");
        }
    }

    fn get_phase_b_finality_cert(
        &self,
        destination_domain: &[u8; 32],
        height: u64,
    ) -> Option<PhaseBFinalityCertificate> {
        let cf = self.db.cf_handle(CF_PHASE_B_FINALITY_CERTS)?;
        let key = phase_b_finality_storage_key(destination_domain, height);
        let data = self.db.get_cf(&cf, key).ok()??;
        decode_phase_b_finality_certificate(&data).ok()
    }

    fn put_phase_b_finality_cert(&mut self, cert: PhaseBFinalityCertificate) {
        let (Some(cf), Some(cf_index)) = (
            self.db.cf_handle(CF_PHASE_B_FINALITY_CERTS),
            self.db.cf_handle(CF_PHASE_B_FINALITY_BY_HEIGHT),
        ) else {
            tracing::error!("missing column family '{CF_PHASE_B_FINALITY_CERTS}'");
            return;
        };
        let key = phase_b_finality_storage_key(&cert.destination_domain, cert.height);
        let index_key = Self::phase_b_height_key(cert.height, &cert.destination_domain);
        let Ok(encoded) = bincode::serialize(&cert) else {
            tracing::error!(
                height = cert.height,
                "failed to serialize Phase B finality cert"
            );
            return;
        };
        let mut batch = WriteBatch::default();
        batch.put_cf(&cf, key, encoded);
        batch.put_cf(&cf_index, index_key, []);
        if let Err(error) = self.db.write(batch) {
            tracing::error!(height = cert.height, %error, "failed to persist Phase B finality cert");
        }
    }

    fn get_phase_b_withdrawals_checkpoint(
        &self,
        height: u64,
    ) -> Option<PhaseBWithdrawalsCheckpoint> {
        let cf = self.db.cf_handle(CF_PHASE_B_WITHDRAWALS_CHECKPOINTS)?;
        let data = self.db.get_cf(&cf, Self::slot_key(height)).ok()??;
        decode_phase_b_withdrawals_checkpoint(&data).ok()
    }

    fn put_phase_b_withdrawals_checkpoint(&mut self, checkpoint: PhaseBWithdrawalsCheckpoint) {
        // First-write-wins.
        if self
            .get_phase_b_withdrawals_checkpoint(checkpoint.height)
            .is_some()
        {
            return;
        }
        let Some(cf) = self.db.cf_handle(CF_PHASE_B_WITHDRAWALS_CHECKPOINTS) else {
            tracing::error!("missing column family '{CF_PHASE_B_WITHDRAWALS_CHECKPOINTS}'");
            return;
        };
        let height = checkpoint.height;
        let Ok(encoded) = bincode::serialize(&checkpoint) else {
            tracing::error!(height, "failed to serialize Phase B withdrawals checkpoint");
            return;
        };
        if let Err(error) = self.db.put_cf(&cf, Self::slot_key(height), encoded) {
            tracing::error!(height, %error, "failed to persist Phase B withdrawals checkpoint");
        }
    }

    fn get_finality_state(&self, slot: u64) -> Option<FinalityState> {
        let cf = self.db.cf_handle(CF_FINALITY_STATES)?;
        let data = self.db.get_cf(&cf, Self::slot_key(slot)).ok()??;
        match bincode::deserialize(&data) {
            Ok(state) => Some(state),
            Err(e) => {
                tracing::error!(
                    "get_finality_state: failed to deserialize state at slot {slot}: {e}"
                );
                None
            }
        }
    }

    fn set_finality_state(&mut self, slot: u64, state: FinalityState) {
        if let Some(current) = self.get_finality_state(slot) {
            if (current == FinalityState::Hard && state != FinalityState::Hard)
                || (current != FinalityState::Pending && state == FinalityState::Pending)
            {
                return;
            }
        }
        let cf = match self.db.cf_handle(CF_FINALITY_STATES) {
            Some(cf) => cf,
            None => {
                tracing::error!("set_finality_state: missing column family '{CF_FINALITY_STATES}'");
                return;
            }
        };
        let encoded = match bincode::serialize(&state) {
            Ok(bytes) => bytes,
            Err(e) => {
                tracing::error!(
                    "set_finality_state: failed to serialize state at slot {slot}: {e}"
                );
                return;
            }
        };
        if let Err(e) = self.db.put_cf(&cf, Self::slot_key(slot), &encoded) {
            tracing::error!("set_finality_state: RocksDB write failed for slot {slot}: {e}");
        }
    }

    fn put_block_finality(
        &mut self,
        slot: u64,
        state: FinalityState,
        finality_cert: Option<FinalityCertificate>,
        commit_certificate: Option<Vec<u8>>,
    ) -> Result<(), String> {
        let column = |name: &str| {
            self.db
                .cf_handle(name)
                .ok_or_else(|| format!("put_block_finality: missing column family '{name}'"))
        };
        let mut batch = WriteBatch::default();
        let lowers = self.get_finality_state(slot).is_some_and(|current| {
            (current == FinalityState::Hard && state != FinalityState::Hard)
                || (current != FinalityState::Pending && state == FinalityState::Pending)
        });
        if !lowers {
            let encoded = bincode::serialize(&state)
                .map_err(|e| format!("put_block_finality: failed to serialize state at slot {slot}: {e}"))?;
            batch.put_cf(&column(CF_FINALITY_STATES)?, Self::slot_key(slot), encoded);
        }
        if let Some(cert) = finality_cert {
            let encoded = bincode::serialize(&cert).map_err(|e| {
                format!("put_block_finality: failed to serialize cert at slot {}: {e}", cert.slot)
            })?;
            batch.put_cf(&column(CF_FINALITY_CERTS)?, Self::slot_key(cert.slot), encoded);
        }
        if let Some(encoded) = commit_certificate {
            batch.put_cf(&column(CF_META)?, Self::commit_cert_key(slot), encoded);
        }
        self.db
            .write(batch)
            .map_err(|e| format!("put_block_finality: WriteBatch failed for slot {slot}: {e}"))
    }

    fn latest_hard_finalized_slot(&self) -> Option<u64> {
        let cf = self.db.cf_handle(CF_FINALITY_STATES)?;
        let start = Self::slot_key(self.latest_slot());
        self.db
            .iterator_cf(&cf, IteratorMode::From(&start, Direction::Reverse))
            .filter_map(Result::ok)
            .find_map(|(key, value)| {
                let state: FinalityState = bincode::deserialize(&value).ok()?;
                if state != FinalityState::Hard || key.len() != 8 {
                    return None;
                }
                let mut bytes = [0u8; 8];
                bytes.copy_from_slice(&key);
                Some(u64::from_be_bytes(bytes))
            })
    }

    fn first_block_slot_from(&self, from_slot: u64) -> Option<u64> {
        let cf = self.db.cf_handle(CF_BLOCKS)?;
        let start = Self::slot_key(from_slot);
        let mut iter = self
            .db
            .iterator_cf(&cf, rocksdb::IteratorMode::From(&start, rocksdb::Direction::Forward));
        let (key, _) = iter.next()?.ok()?;
        Some(u64::from_be_bytes(key.get(..8)?.try_into().ok()?))
    }

    fn last_block_slot_before(&self, slot: u64) -> Option<u64> {
        let cf = self.db.cf_handle(CF_BLOCKS)?;
        let start = Self::slot_key(slot.checked_sub(1)?);
        let mut iter = self
            .db
            .iterator_cf(&cf, rocksdb::IteratorMode::From(&start, rocksdb::Direction::Reverse));
        let (key, _) = iter.next()?.ok()?;
        Some(u64::from_be_bytes(key.get(..8)?.try_into().ok()?))
    }

    fn history_floor(&self) -> Result<u64, String> {
        let cf = self
            .db
            .cf_handle(CF_META)
            .ok_or_else(|| format!("missing column family '{CF_META}'"))?;
        match self
            .db
            .get_cf(&cf, META_HISTORY_FLOOR)
            .map_err(|e| format!("failed to read the history floor: {e}"))?
        {
            None => Ok(0),
            Some(bytes) => bytes
                .as_slice()
                .try_into()
                .map(u64::from_be_bytes)
                .map_err(|_| format!("the stored history floor has {} bytes, not 8", bytes.len())),
        }
    }

    fn history_blocks(&self, from: u64, to: u64) -> Result<HistoryBlocks, String> {
        let floor = self.history_floor()?;
        if from < floor {
            return Ok(HistoryBlocks::Unavailable { floor });
        }
        let mut blocks = Vec::new();
        for slot in from..=to {
            if let Some(block) = self.read_block(slot)? {
                blocks.push(block);
            }
        }
        Ok(HistoryBlocks::Held { floor, blocks })
    }

    fn private_note_slots_from(&self, from_slot: u64, max: usize) -> Vec<u64> {
        let Some(cf) = self.db.cf_handle(CF_PRIVATE_NOTE_SLOTS) else {
            return Vec::new();
        };
        let start = Self::slot_key(from_slot);
        let mut slots = Vec::new();
        let iter = self.db.iterator_cf(
            &cf,
            rocksdb::IteratorMode::From(&start, rocksdb::Direction::Forward),
        );
        for item in iter {
            if slots.len() >= max {
                break;
            }
            let Ok((k, _)) = item else {
                continue;
            };
            if k.len() != 8 {
                continue;
            }
            let slot = u64::from_be_bytes(k[..8].try_into().unwrap_or([0; 8]));
            slots.push(slot);
        }
        slots
    }
}

/// [`CommitteeStore`] of a [`RocksDbBlockStore`], in its `meta` column family.
struct RocksCommitteeStore {
    db: Arc<DB>,
}

impl RocksCommitteeStore {
    fn meta(&self) -> Result<&rocksdb::ColumnFamily, String> {
        self.db
            .cf_handle(CF_META)
            .ok_or_else(|| format!("missing column family '{CF_META}'"))
    }

    fn committee_key(root: &[u8; 32]) -> Vec<u8> {
        [META_LANE_COMMITTEE_PREFIX, root].concat()
    }

    fn replaced_key(root: &[u8; 32]) -> Vec<u8> {
        [META_LANE_COMMITTEE_REPLACED_PREFIX, root].concat()
    }
}

impl CommitteeStore for RocksCommitteeStore {
    fn put_committee(&self, root: &[u8; 32], encoded: &[u8]) -> Result<(), String> {
        let cf = self.meta()?;
        let mut batch = WriteBatch::default();
        batch.put_cf(cf, Self::committee_key(root), encoded);
        batch.delete_cf(cf, Self::replaced_key(root));
        self.db.write(batch).map_err(|e| format!("failed to store committee {}: {e}", hex::encode(root)))
    }

    fn get_committee(&self, root: &[u8; 32]) -> Result<Option<Vec<u8>>, String> {
        self.db
            .get_cf(self.meta()?, Self::committee_key(root))
            .map_err(|e| format!("failed to read committee {}: {e}", hex::encode(root)))
    }

    fn mark_replaced(&self, root: &[u8; 32], at_ms: u64) -> Result<(), String> {
        let cf = self.meta()?;
        if self.get_committee(root)?.is_some() {
            self.db
                .put_cf(cf, Self::replaced_key(root), at_ms.to_be_bytes())
                .map_err(|e| format!("failed to mark committee {} replaced: {e}", hex::encode(root)))?;
        }
        Ok(())
    }

    fn prune_replaced_before(&self, cutoff_ms: u64) -> Result<(), String> {
        let cf = self.meta()?;
        let mut batch = WriteBatch::default();
        let iter = self.db.iterator_cf(
            cf,
            IteratorMode::From(META_LANE_COMMITTEE_REPLACED_PREFIX, Direction::Forward),
        );
        for item in iter {
            let (key, value) = item.map_err(|e| format!("failed to read committee replacement times: {e}"))?;
            let Some(root) = key.strip_prefix(META_LANE_COMMITTEE_REPLACED_PREFIX) else {
                break;
            };
            let at = <[u8; 8]>::try_from(value.as_ref())
                .map(u64::from_be_bytes)
                .map_err(|_| format!("committee replacement time has {} bytes, not 8", value.len()))?;
            if at < cutoff_ms {
                batch.delete_cf(cf, [META_LANE_COMMITTEE_PREFIX, root].concat());
                batch.delete_cf(cf, &key);
            }
        }
        self.db.write(batch).map_err(|e| format!("failed to prune committees: {e}"))
    }

    fn put_envelope_record(&self, env_hash: &[u8; 32], included_ms: u64, encoded: &[u8]) -> Result<(), String> {
        let cf = self.meta()?;
        let mut batch = WriteBatch::default();
        batch.put_cf(cf, [META_LANE_ENVELOPE_PREFIX, env_hash].concat(), encoded);
        batch.put_cf(
            cf,
            [META_LANE_ENVELOPE_TIME_PREFIX, &included_ms.to_be_bytes()[..], env_hash].concat(),
            [],
        );
        self.db
            .write(batch)
            .map_err(|e| format!("failed to store envelope record {}: {e}", hex::encode(env_hash)))
    }

    fn get_envelope_record(&self, env_hash: &[u8; 32]) -> Result<Option<Vec<u8>>, String> {
        self.db
            .get_cf(self.meta()?, [META_LANE_ENVELOPE_PREFIX, env_hash].concat())
            .map_err(|e| format!("failed to read envelope record {}: {e}", hex::encode(env_hash)))
    }

    fn prune_envelope_records_before(&self, cutoff_ms: u64) -> Result<(), String> {
        let cf = self.meta()?;
        let mut batch = WriteBatch::default();
        let iter = self.db.iterator_cf(
            cf,
            IteratorMode::From(META_LANE_ENVELOPE_TIME_PREFIX, Direction::Forward),
        );
        for item in iter {
            let (key, _) = item.map_err(|e| format!("failed to read envelope record times: {e}"))?;
            let Some(rest) = key.strip_prefix(META_LANE_ENVELOPE_TIME_PREFIX) else {
                break;
            };
            if rest.len() != 8 + 32 {
                return Err(format!("envelope record time key has {} bytes, not 40", rest.len()));
            }
            let at = u64::from_be_bytes(rest[..8].try_into().expect("8 bytes"));
            if at >= cutoff_ms {
                break;
            }
            batch.delete_cf(cf, [META_LANE_ENVELOPE_PREFIX, &rest[8..]].concat());
            batch.delete_cf(cf, &key);
        }
        if batch.is_empty() {
            return Ok(());
        }
        self.db.write(batch).map_err(|e| format!("failed to prune envelope records: {e}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block_store::BlockStore;
    use ace_runtime::types::block::{Block, BlockHeader};
    use ace_runtime::types::finality::FinalityState;
    use tempfile::TempDir;

    fn make_test_block(slot: u64) -> Block {
        Block {
            header: BlockHeader {
                slot,
                parent_hash: [0u8; 32],
                state_root: [1u8; 32],
                tx_merkle_root: [2u8; 32],
                attest_merkle_root: [2u8; 32],
                poh_hash: [4u8; 32],
                leader_idcom: [3u8; 32],
                timestamp: 1000 + slot * 400,
                tx_count: 0,
                round: 0,
                next_committee_root: [0u8; 32],
                mev_ace_material_hash: [0u8; 32],
            },
            transactions: vec![],
            mev_ace: Default::default(),
            encrypted: vec![],
            round_timeouts: Vec::new(),
        }
    }

    /// An executed block and its receipt summary are written in one batch. A failed
    /// write stores neither, so the block is never readable without the summary it was applied with.
    #[test]
    fn block_and_receipt_summary_are_written_together_or_not_at_all() {
        let tmp = TempDir::new().unwrap();
        let mut store = RocksDbBlockStore::open(tmp.path().join("blocks")).unwrap();
        store.put_block_with_receipt_summary(make_test_block(1), vec![1; 9], None).unwrap();
        assert!(store.get_block_by_slot(1).is_some());
        assert_eq!(store.get_receipt_summary(1), Ok(Some(vec![1; 9])));

        // The summary cannot be written: the block is not either.
        Arc::get_mut(&mut store.db).unwrap().drop_cf(CF_META).unwrap();
        assert!(store.put_block_with_receipt_summary(make_test_block(2), vec![2; 9], None).is_err());
        assert!(store.get_block_by_slot(2).is_none());
    }

    /// A committed block is written with its commit certificate
    /// in one batch. A node stopped right after that write, before any later step of the commit, reopens
    /// with the certificate stored for the block, so it can still answer for the block's envelopes; a
    /// snapshot anchor keeps its certificate the same way. Before, the certificate was written only after
    /// the commit wait, and a full stop inside that window left every validator without it.
    #[test]
    fn committed_block_and_its_commit_certificate_survive_a_stop_right_after_the_block_write() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("blocks");
        {
            let mut store = RocksDbBlockStore::open(&path).unwrap();
            store.put_snapshot_anchor(make_test_block(3), vec![3; 9]).unwrap();
            store.put_block_with_receipt_summary(make_test_block(4), vec![1; 9], Some(vec![4; 9])).unwrap();
            // The node stops here: nothing after the block write runs.
        }
        let store = RocksDbBlockStore::open(&path).unwrap();
        assert_eq!(store.latest_slot(), 4);
        assert_eq!(store.get_commit_certificate(3), Some(vec![3; 9]));
        assert_eq!(store.get_commit_certificate(4), Some(vec![4; 9]));
    }

    /// History queries tell an empty slot from history below the floor and from a
    /// block that cannot be decoded; a stored block that does not decode is an error, not an empty slot.
    #[test]
    fn history_blocks_report_empty_slots_missing_history_and_unreadable_blocks_apart() {
        let tmp = TempDir::new().unwrap();
        let mut store = RocksDbBlockStore::open(tmp.path().join("blocks")).unwrap();
        store.put_snapshot_anchor(make_test_block(1), vec![1; 9]).unwrap();
        store.put_block(make_test_block(3)).unwrap();
        store.put_block(make_test_block(5)).unwrap();

        // Slot 4 is an empty slot above the floor.
        let held = store.history_blocks(3, 5).unwrap();
        let HistoryBlocks::Held { floor: 2, blocks } = held else {
            panic!("expected held history, got {held:?}");
        };
        assert_eq!(blocks.iter().map(|b| b.header.slot).collect::<Vec<_>>(), vec![3, 5]);
        // Slot 1 is below the floor.
        assert_eq!(store.history_blocks(1, 5), Ok(HistoryBlocks::Unavailable { floor: 2 }));

        // The block at slot 5 no longer decodes.
        let cf = store.db.cf_handle(CF_BLOCKS).unwrap();
        store.db.put_cf(&cf, RocksDbBlockStore::slot_key(5), [0xff; 3]).unwrap();
        let error = store.history_blocks(3, 5).unwrap_err();
        assert!(error.contains("slot 5"), "{error}");
    }

    /// A snapshot anchor and the history floor above it are written in one batch, so
    /// the anchor never becomes the readable tip while the skipped heights below it still count as empty
    /// slots. A failed write stores neither.
    #[test]
    fn snapshot_anchor_and_its_history_floor_are_written_together_or_not_at_all() {
        let tmp = TempDir::new().unwrap();
        let mut store = RocksDbBlockStore::open(tmp.path().join("blocks")).unwrap();
        store.put_snapshot_anchor(make_test_block(7), vec![7; 9]).unwrap();
        assert_eq!(store.latest_slot(), 7);
        assert_eq!(store.history_floor(), Ok(8));
        assert_eq!(store.history_blocks(3, 7), Ok(HistoryBlocks::Unavailable { floor: 8 }));

        // The floor cannot be written: the anchor is not either.
        Arc::get_mut(&mut store.db).unwrap().drop_cf(CF_META).unwrap();
        assert!(store.put_snapshot_anchor(make_test_block(20), vec![20; 9]).is_err());
        assert!(store.get_block_by_slot(20).is_none());
    }

    /// A block looked up by hash for a history query reports a hash index or a block
    /// that cannot be read as an error, not as a block this store does not hold.
    #[test]
    fn block_by_hash_reports_unreadable_index_and_block_apart_from_a_missing_block() {
        let tmp = TempDir::new().unwrap();
        let mut store = RocksDbBlockStore::open(tmp.path().join("blocks")).unwrap();
        let block = make_test_block(4);
        let hash = block.hash();
        store.put_block(block.clone()).unwrap();
        assert_eq!(store.read_block_by_hash(&hash), Ok(Some(block)));
        assert_eq!(store.read_block_by_hash(&[0xee; 32]), Ok(None));

        // The block body no longer decodes.
        let cf_blocks = store.db.cf_handle(CF_BLOCKS).unwrap();
        store.db.put_cf(&cf_blocks, RocksDbBlockStore::slot_key(4), [0xff; 3]).unwrap();
        let error = store.read_block_by_hash(&hash).unwrap_err();
        assert!(error.contains("slot 4"), "{error}");

        // The hash index entry is malformed.
        let cf_idx = store.db.cf_handle(CF_HASH_INDEX).unwrap();
        store.db.put_cf(&cf_idx, hash, [1, 2, 3]).unwrap();
        let error = store.read_block_by_hash(&hash).unwrap_err();
        assert!(error.contains("hash index"), "{error}");
    }

    #[test]
    fn test_put_and_get_block() {
        let tmp = TempDir::new().unwrap();
        let mut store = RocksDbBlockStore::open(tmp.path().join("blocks")).unwrap();

        let block = make_test_block(1);
        let hash = block.hash();

        store.put_block(block.clone()).unwrap();

        let retrieved = store.get_block_by_slot(1).unwrap();
        assert_eq!(retrieved.header.slot, 1);

        let by_hash = store.get_block_by_hash(&hash).unwrap();
        assert_eq!(by_hash.header.slot, 1);

        assert_eq!(store.latest_slot(), 1);
    }

    /// A failed write must reach the caller, and the tip must not move to a
    /// block that was not stored.
    #[test]
    fn put_block_reports_a_failed_write() {
        let tmp = TempDir::new().unwrap();
        let mut store = RocksDbBlockStore::open(tmp.path().join("blocks")).unwrap();
        store.put_block(make_test_block(1)).unwrap();
        Arc::get_mut(&mut store.db)
            .unwrap()
            .drop_cf(CF_HASH_INDEX)
            .unwrap();

        assert!(store.put_block(make_test_block(2)).is_err());
        assert_eq!(store.cached_tip().map(|tip| tip.slot), Some(1));
        assert!(store.get_block_by_slot(2).is_none());
    }

    /// A failed delete must reach the caller as an error, not as the `None`
    /// that means no block is stored at the slot.
    #[test]
    fn delete_block_reports_a_failed_delete() {
        let tmp = TempDir::new().unwrap();
        let mut store = RocksDbBlockStore::open(tmp.path().join("blocks")).unwrap();
        store.put_block(make_test_block(1)).unwrap();
        store.put_block(make_test_block(2)).unwrap();
        Arc::get_mut(&mut store.db)
            .unwrap()
            .drop_cf(CF_HASH_INDEX)
            .unwrap();

        assert!(store.delete_block_by_slot(2).is_err());
        assert!(store.get_block_by_slot(2).is_some());
    }

    /// A rollback deletes its blocks in one write. A block that
    /// cannot be read stops the delete before anything is removed.
    #[test]
    fn rollback_range_delete_is_all_or_nothing() {
        let tmp = TempDir::new().unwrap();
        let mut store = RocksDbBlockStore::open(tmp.path().join("blocks")).unwrap();
        for slot in 1..=4 {
            store.put_block(make_test_block(slot)).unwrap();
        }
        {
            let cf_blocks = store.db.cf_handle(CF_BLOCKS).unwrap();
            store.db.put_cf(&cf_blocks, RocksDbBlockStore::slot_key(4), b"not a block").unwrap();
        }
        assert!(store.delete_blocks_from_slot(2).is_err());
        assert!(store.get_block_by_slot(2).is_some());
        assert!(store.get_block_by_slot(3).is_some());
        assert_eq!(store.latest_slot(), 4);

        {
            let cf_blocks = store.db.cf_handle(CF_BLOCKS).unwrap();
            let encoded = bincode::serialize(&make_test_block(4)).unwrap();
            store.db.put_cf(&cf_blocks, RocksDbBlockStore::slot_key(4), encoded).unwrap();
        }
        let removed = store.delete_blocks_from_slot(2).unwrap();
        assert_eq!(removed.iter().map(|b| b.header.slot).collect::<Vec<_>>(), vec![2, 3, 4]);
        assert!(store.get_block_by_slot(2).is_none());
        assert_eq!(store.latest_slot(), 1);
        drop(store);
        let store = RocksDbBlockStore::open(tmp.path().join("blocks")).unwrap();
        assert_eq!(store.latest_slot(), 1);
        assert!(store.get_block_by_slot(3).is_none());
    }

    /// The finality level and both certificates of a block are written in one batch.
    /// A failed write reports an error and stores none of them, so the store never holds a Hard level
    /// without its certificates.
    #[test]
    fn block_finality_is_written_with_its_certificates_or_not_at_all() {
        let cert = FinalityCertificate {
            block_hash: [7; 32],
            slot: 5,
            proof: ace_runtime::types::finality::ZkProof { data: vec![1] },
            id_com_commitment: [8; 32],
            proof_mode: ace_runtime::types::finality::FinalityProofMode::StarkV1,
            statement_root: [9; 32],
            tx_count: 0,
        };
        let tmp = TempDir::new().unwrap();
        let mut store = RocksDbBlockStore::open(tmp.path().join("blocks")).unwrap();
        store
            .put_block_finality(5, FinalityState::Hard, Some(cert.clone()), Some(vec![5; 9]))
            .unwrap();
        assert_eq!(store.get_finality_state(5), Some(FinalityState::Hard));
        assert_eq!(store.get_finality_cert(5).map(|c| c.block_hash), Some([7; 32]));
        assert_eq!(store.get_commit_certificate(5), Some(vec![5; 9]));

        // The finality certificate cannot be written: the level and the commit certificate are not either.
        Arc::get_mut(&mut store.db)
            .unwrap()
            .drop_cf(CF_FINALITY_CERTS)
            .unwrap();
        let next = FinalityCertificate { slot: 6, ..cert };
        assert!(store
            .put_block_finality(6, FinalityState::Hard, Some(next), Some(vec![6; 9]))
            .is_err());
        assert_eq!(store.get_finality_state(6), None);
        assert_eq!(store.get_commit_certificate(6), None);
    }

    #[test]
    fn test_delete_block() {
        let tmp = TempDir::new().unwrap();
        let mut store = RocksDbBlockStore::open(tmp.path().join("blocks")).unwrap();

        store.put_block(make_test_block(1)).unwrap();
        store.put_block(make_test_block(2)).unwrap();
        assert_eq!(store.latest_slot(), 2);

        let deleted = store.delete_block_by_slot(2).unwrap();
        assert!(deleted.is_some());
        assert_eq!(store.latest_slot(), 1);
        assert!(store.get_block_by_slot(2).is_none());
    }

    #[test]
    fn deleting_block_uses_height_index_for_all_phase_b_domains() {
        fn cert(domain: [u8; 32], height: u64) -> PhaseBFinalityCertificate {
            PhaseBFinalityCertificate {
                ace_chain_id: 1,
                destination_domain: domain,
                epoch: 1,
                height,
                block_hash: [3; 32],
                state_root: [4; 32],
                withdrawals_root: [5; 32],
                scheme: ace_runtime::types::finality::PhaseBSigScheme::Ed25519,
                validators: vec![],
                attestations: vec![],
                deposits_root: [6; 32],
                ace_genesis_hash: [0u8; 32],
                vault_id: [0u8; 32],
                ace_timestamp_ms: 0,
            }
        }

        let tmp = TempDir::new().unwrap();
        let mut store = RocksDbBlockStore::open(tmp.path().join("blocks")).unwrap();
        store.put_block(make_test_block(7)).unwrap();
        store.put_block(make_test_block(8)).unwrap();
        store.put_phase_b_finality_cert(cert([0xA1; 32], 7));
        store.put_phase_b_finality_cert(cert([0xA2; 32], 7));
        store.put_phase_b_finality_cert(cert([0xB1; 32], 8));

        assert!(store.delete_block_by_slot(7).unwrap().is_some());
        assert!(store.get_phase_b_finality_cert(&[0xA1; 32], 7).is_none());
        assert!(store.get_phase_b_finality_cert(&[0xA2; 32], 7).is_none());
        assert!(store.get_phase_b_finality_cert(&[0xB1; 32], 8).is_some());
    }

    #[test]
    fn test_finality_state() {
        let tmp = TempDir::new().unwrap();
        let mut store = RocksDbBlockStore::open(tmp.path().join("blocks")).unwrap();

        store.set_finality_state(5, FinalityState::Soft);
        assert_eq!(store.get_finality_state(5), Some(FinalityState::Soft));

        store.set_finality_state(5, FinalityState::Pending);
        assert_eq!(store.get_finality_state(5), Some(FinalityState::Soft));

        store.set_finality_state(5, FinalityState::Hard);
        assert_eq!(store.get_finality_state(5), Some(FinalityState::Hard));
    }

    #[test]
    fn test_persistence_across_reopen() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("blocks");

        {
            let mut store = RocksDbBlockStore::open(&path).unwrap();
            store.put_block(make_test_block(10)).unwrap();
            store.set_finality_state(10, FinalityState::Hard);
        }

        // Reopen and verify data persisted
        let store = RocksDbBlockStore::open(&path).unwrap();
        assert_eq!(store.latest_slot(), 10);
        assert!(store.get_block_by_slot(10).is_some());
        assert_eq!(store.get_finality_state(10), Some(FinalityState::Hard));
    }

    #[test]
    fn commit_certificate_survives_reopen_and_is_deleted_with_its_block() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("blocks");
        {
            let mut store = RocksDbBlockStore::open(&path).unwrap();
            store.put_block(make_test_block(4)).unwrap();
            store.put_block(make_test_block(5)).unwrap();
            store.put_commit_certificate(4, vec![4; 9]);
            store.put_commit_certificate(5, vec![5; 9]);
        }
        let mut store = RocksDbBlockStore::open(&path).unwrap();
        assert_eq!(store.get_commit_certificate(4), Some(vec![4; 9]));
        assert!(store.delete_block_by_slot(5).unwrap().is_some());
        assert!(store.get_commit_certificate(5).is_none());
        assert_eq!(store.get_commit_certificate(4), Some(vec![4; 9]));
        assert_eq!(store.latest_slot(), 4);
    }

    #[test]
    fn test_empty_store() {
        let tmp = TempDir::new().unwrap();
        let store = RocksDbBlockStore::open(tmp.path().join("blocks")).unwrap();

        assert_eq!(store.latest_slot(), 0);
        assert!(store.get_block_by_slot(0).is_none());
        assert!(store.get_finality_state(0).is_none());
    }

    /// An unreadable block during the backfill leaves the index unmarked, so
    /// the next start runs the backfill again instead of skipping that block.
    #[test]
    fn private_note_backfill_is_not_marked_ready_after_an_unreadable_block() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("blocks");
        {
            let mut store = RocksDbBlockStore::open(&path).unwrap();
            store.put_block(make_test_block(1)).unwrap();
            store.put_block(make_test_block(2)).unwrap();
            let cf_blocks = store.db.cf_handle(CF_BLOCKS).unwrap();
            store
                .db
                .put_cf(&cf_blocks, RocksDbBlockStore::slot_key(1), b"not a block")
                .unwrap();
            let cf_meta = store.db.cf_handle(CF_META).unwrap();
            store.db.delete_cf(&cf_meta, META_PN_INDEX_READY).unwrap();
        }
        let store = RocksDbBlockStore::open(&path).unwrap();
        let cf_meta = store.db.cf_handle(CF_META).unwrap();
        assert!(store.db.get_cf(&cf_meta, META_PN_INDEX_READY).unwrap().is_none());
    }

    #[test]
    fn empty_blocks_are_absent_from_the_private_note_slot_index() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("blocks");
        {
            let mut store = RocksDbBlockStore::open(&path).unwrap();
            for slot in 1..=40u64 {
                store.put_block(make_test_block(slot)).unwrap();
            }
            assert!(
                store.private_note_slots_from(1, usize::MAX).is_empty(),
                "empty-block production must not populate the note index"
            );
        }
        let store = RocksDbBlockStore::open(&path).unwrap();
        assert!(store.private_note_slots_from(1, usize::MAX).is_empty());
    }

    #[test]
    fn first_block_slot_from_skips_missing_slots() {
        let tmp = TempDir::new().unwrap();
        let mut store = RocksDbBlockStore::open(tmp.path().join("blocks")).unwrap();
        store.put_block(make_test_block(3)).unwrap();
        store.put_block(make_test_block(70_000)).unwrap();
        assert_eq!(store.first_block_slot_from(1), Some(3));
        assert_eq!(store.first_block_slot_from(3), Some(3));
        assert_eq!(store.first_block_slot_from(4), Some(70_000));
        assert_eq!(store.first_block_slot_from(70_001), None);
    }

    #[test]
    fn last_block_slot_before_skips_missing_slots() {
        let tmp = TempDir::new().unwrap();
        let mut store = RocksDbBlockStore::open(tmp.path().join("blocks")).unwrap();
        store.put_block(make_test_block(3)).unwrap();
        store.put_block(make_test_block(70_000)).unwrap();
        assert_eq!(store.last_block_slot_before(u64::MAX), Some(70_000));
        assert_eq!(store.last_block_slot_before(70_000), Some(3));
        assert_eq!(store.last_block_slot_before(4), Some(3));
        assert_eq!(store.last_block_slot_before(3), None);
        assert_eq!(store.last_block_slot_before(0), None);
    }

    /// A chain of blocks at `slots` (each the parent of the next) with these `next_committee_root`s.
    fn committee_chain(slots: &[u64], roots: &[u8]) -> Vec<Block> {
        let mut parent = [0u8; 32];
        slots
            .iter()
            .zip(roots)
            .map(|(&slot, &root)| {
                let mut block = make_test_block(slot);
                block.header.parent_hash = parent;
                block.header.next_committee_root = [root; 32];
                parent = block.hash();
                block
            })
            .collect()
    }

    /// The committee-change index is written with each block, survives reopening the
    /// database, counts only blocks whose parent is stored, follows a block written below the tip and
    /// a deleted parent, and is deleted with the block.
    #[test]
    fn committee_change_index_follows_the_stored_blocks_and_survives_reopen() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("blocks");
        let chain = committee_chain(&[1, 2, 3, 5, 6, 7], &[1, 1, 2, 2, 3, 3]);
        {
            let mut store = RocksDbBlockStore::open(&path).unwrap();
            // Block 3 is written first: its parent is not stored, so it is not a provable change.
            store.put_block(chain[2].clone()).unwrap();
            store.put_block(chain[3].clone()).unwrap();
            store.put_block(chain[4].clone()).unwrap();
            assert_eq!(store.committee_change_slots(0, 10).unwrap(), vec![6]);
            // Writing block 2 below the tip makes block 3 a change.
            store.put_block(chain[0].clone()).unwrap();
            store.put_block(chain[1].clone()).unwrap();
            store.put_block(chain[5].clone()).unwrap();
            assert_eq!(store.committee_change_slots(0, 10).unwrap(), vec![3, 6]);
            assert_eq!(store.committee_change_slots(4, 6).unwrap(), vec![6]);
            assert_eq!(store.committee_change_slots(7, 10).unwrap(), Vec::<u64>::new());
        }
        let mut store = RocksDbBlockStore::open(&path).unwrap();
        assert_eq!(store.committee_change_slots(0, u64::MAX).unwrap(), vec![3, 6]);
        // Deleting block 5 leaves block 6 without its parent; deleting 3 drops its own entry.
        store.delete_block_by_slot(5).unwrap();
        store.delete_block_by_slot(3).unwrap();
        assert_eq!(store.committee_change_slots(0, 10).unwrap(), Vec::<u64>::new());
        // The default (scanning) definition agrees with the index.
        let mut memory = crate::block_store::InMemoryBlockStore::new();
        for block in &chain {
            memory.put_block(block.clone()).unwrap();
        }
        assert_eq!(memory.committee_change_slots(0, 10).unwrap(), vec![3, 6]);
    }

    /// `ace_getCommitteeProof` reads headers only: the header decoded from the stored block equals the
    /// block's header, by slot and by hash, for a block with a transaction body.
    #[test]
    fn header_is_read_without_the_block_body() {
        use ace_runtime::crypto::sig_algo::TaggedSignature;
        use ace_runtime::types::attestation::{Attestation, Domain};
        use ace_runtime::types::transaction::Transaction;

        let tmp = TempDir::new().unwrap();
        let mut store = RocksDbBlockStore::open(tmp.path().join("blocks")).unwrap();
        let mut block = make_test_block(4);
        block.header.next_committee_root = [9; 32];
        block.header.tx_count = 1;
        block.transactions.push(Transaction::new(
            vec![0xAB; 4096],
            Attestation {
                obj_hash: [5; 32],
                idcom: [6; 32],
                domain: Domain::new(122_756, 4),
                context_tag: [7; 16],
                credential: TaggedSignature::ed25519([8; 64]),
            },
        ));
        let hash = block.hash();
        store.put_block(block.clone()).unwrap();
        assert_eq!(store.read_header_by_slot(4).unwrap(), Some(block.header.clone()));
        assert_eq!(store.read_header_by_hash(&hash).unwrap(), Some(block.header));
        assert_eq!(store.read_header_by_slot(5).unwrap(), None);
        assert_eq!(store.read_header_by_hash(&[0xEE; 32]).unwrap(), None);
    }

    /// Committees survive reopening the database and are pruned only once replaced
    /// before the cutoff; storing a committee again clears its replacement time.
    #[test]
    fn committee_store_survives_reopen_and_prunes_replaced_committees() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("blocks");
        {
            let store = RocksDbBlockStore::open(&path).unwrap().committee_store();
            store.put_committee(&[1; 32], b"one").unwrap();
            store.put_committee(&[2; 32], b"two").unwrap();
            store.put_committee(&[3; 32], b"three").unwrap();
            store.mark_replaced(&[1; 32], 100).unwrap();
            store.mark_replaced(&[2; 32], 200).unwrap();
            store.mark_replaced(&[9; 32], 1).unwrap();
        }
        let store = RocksDbBlockStore::open(&path).unwrap().committee_store();
        assert_eq!(store.get_committee(&[1; 32]).unwrap(), Some(b"one".to_vec()));
        store.put_committee(&[2; 32], b"two").unwrap();
        store.prune_replaced_before(250).unwrap();
        assert_eq!(store.get_committee(&[1; 32]).unwrap(), None);
        assert_eq!(store.get_committee(&[2; 32]).unwrap(), Some(b"two".to_vec()), "in force again");
        assert_eq!(store.get_committee(&[3; 32]).unwrap(), Some(b"three".to_vec()));
        assert_eq!(store.get_committee(&[9; 32]).unwrap(), None);
    }

    /// Envelope records survive reopening the database; storing one again replaces it, and
    /// pruning deletes only the records of envelopes included before the cutoff.
    #[test]
    fn envelope_records_survive_reopen_and_are_pruned_by_inclusion_time() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("blocks");
        {
            let store = RocksDbBlockStore::open(&path).unwrap().committee_store();
            store.put_envelope_record(&[1; 32], 100, b"included").unwrap();
            store.put_envelope_record(&[2; 32], 300, b"two").unwrap();
            store.put_envelope_record(&[1; 32], 100, b"resolved").unwrap();
        }
        let store = RocksDbBlockStore::open(&path).unwrap().committee_store();
        assert_eq!(store.get_envelope_record(&[1; 32]).unwrap(), Some(b"resolved".to_vec()));
        store.prune_envelope_records_before(200).unwrap();
        assert_eq!(store.get_envelope_record(&[1; 32]).unwrap(), None);
        assert_eq!(store.get_envelope_record(&[2; 32]).unwrap(), Some(b"two".to_vec()));
        store.prune_envelope_records_before(200).unwrap();
        assert_eq!(store.get_envelope_record(&[2; 32]).unwrap(), Some(b"two".to_vec()));
    }

    /// Pruning deletes every per-slot row of the blocks below the target, keeps the rows at and above it, and
    /// raises the history floor in the same write; the floor survives reopening the database.
    #[test]
    fn prune_history_below_deletes_every_row_below_the_target_and_raises_the_floor() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("blocks");
        let domain = [0xD1; 32];
        let hashes: Vec<[u8; 32]> = (1..=5).map(|slot| make_test_block(slot).hash()).collect();
        {
            let mut store = RocksDbBlockStore::open(&path).unwrap();
            for slot in 1..=5u64 {
                store
                    .put_block_with_receipt_summary(make_test_block(slot), vec![slot as u8; 3], Some(vec![slot as u8; 9]))
                    .unwrap();
                let cert = FinalityCertificate {
                    block_hash: hashes[slot as usize - 1],
                    slot,
                    proof: ace_runtime::types::finality::ZkProof { data: vec![1] },
                    id_com_commitment: [8; 32],
                    proof_mode: ace_runtime::types::finality::FinalityProofMode::StarkV1,
                    statement_root: [9; 32],
                    tx_count: 0,
                };
                store.put_block_finality(slot, FinalityState::Hard, Some(cert), None).unwrap();
                store.put_btc_hard_finality_cert(BtcHardFinalityCertificate {
                    chain_id: 1,
                    height: slot,
                    block_hash: hashes[slot as usize - 1],
                    runtime_finality_certificate_hash: [2; 32],
                    validators: vec![],
                    attestations: vec![],
                });
                store.put_phase_b_finality_cert(PhaseBFinalityCertificate {
                    ace_chain_id: 1,
                    destination_domain: domain,
                    epoch: 1,
                    height: slot,
                    block_hash: hashes[slot as usize - 1],
                    state_root: [4; 32],
                    withdrawals_root: [5; 32],
                    scheme: ace_runtime::types::finality::PhaseBSigScheme::Ed25519,
                    validators: vec![],
                    attestations: vec![],
                    deposits_root: [6; 32],
                    ace_genesis_hash: [0u8; 32],
                    vault_id: [0u8; 32],
                    ace_timestamp_ms: 0,
                });
                store.put_phase_b_withdrawals_checkpoint(PhaseBWithdrawalsCheckpoint {
                    height: slot,
                    block_hash: hashes[slot as usize - 1],
                    state_root: [4; 32],
                    roots: vec![(domain, [5; 32], 1)],
                    deposit_roots: vec![],
                    parent_height: None,
                });
                let cf_pn = store.db.cf_handle(CF_PRIVATE_NOTE_SLOTS).unwrap();
                store.db.put_cf(&cf_pn, RocksDbBlockStore::slot_key(slot), []).unwrap();
            }

            // Below the floor nothing changes.
            let budget = std::time::Duration::from_secs(60);
            assert_eq!(store.prune_history_below(0, budget).unwrap(), 0);
            assert_eq!(store.prune_history_below(4, budget).unwrap(), 4);
            assert_eq!(store.prune_history_below(3, budget).unwrap(), 4);
        }
        let store = RocksDbBlockStore::open(&path).unwrap();
        assert_eq!(store.history_floor().unwrap(), 4);
        assert_eq!(store.latest_slot(), 5);
        let cf_pn = store.db.cf_handle(CF_PRIVATE_NOTE_SLOTS).unwrap();
        for slot in 1..=5u64 {
            let held = slot >= 4;
            let hash = hashes[slot as usize - 1];
            assert_eq!(store.get_block_by_slot(slot).is_some(), held, "block {slot}");
            assert_eq!(store.get_block_by_hash(&hash).is_some(), held, "hash index {slot}");
            assert_eq!(store.get_finality_cert(slot).is_some(), held, "finality cert {slot}");
            assert_eq!(store.get_finality_state(slot).is_some(), held, "finality state {slot}");
            assert_eq!(store.get_btc_hard_finality_cert(slot).is_some(), held, "BTC cert {slot}");
            assert_eq!(store.get_commit_certificate(slot).is_some(), held, "commit cert {slot}");
            assert_eq!(store.get_receipt_summary(slot).unwrap().is_some(), held, "receipt summary {slot}");
            assert_eq!(store.get_phase_b_finality_cert(&domain, slot).is_some(), held, "Phase B cert {slot}");
            assert_eq!(
                store.get_phase_b_withdrawals_checkpoint(slot).is_some(),
                held,
                "withdrawals checkpoint {slot}"
            );
            assert_eq!(
                store.db.get_cf(&cf_pn, RocksDbBlockStore::slot_key(slot)).unwrap().is_some(),
                held,
                "private note slot {slot}"
            );
        }
        let cf_index = store.db.cf_handle(CF_PHASE_B_FINALITY_BY_HEIGHT).unwrap();
        let index_rows: Vec<u64> = store
            .db
            .iterator_cf(&cf_index, IteratorMode::Start)
            .map(|item| u64::from_be_bytes(item.unwrap().0[..8].try_into().unwrap()))
            .collect();
        assert_eq!(index_rows, vec![4, 5]);
    }

    /// A pass ends once its time budget has passed (after one block with no budget) and stops the floor at the
    /// first block it keeps, so every block from the floor up is still held.
    #[test]
    fn prune_history_below_stops_the_floor_at_the_first_block_it_keeps() {
        let tmp = TempDir::new().unwrap();
        let mut store = RocksDbBlockStore::open(tmp.path().join("blocks")).unwrap();
        for slot in [2u64, 3, 7, 9] {
            store.put_block(make_test_block(slot)).unwrap();
        }
        let none = std::time::Duration::ZERO;
        assert_eq!(store.prune_history_below(9, none).unwrap(), 3);
        assert!(store.get_block_by_slot(2).is_none());
        assert!(store.get_block_by_slot(3).is_some());
        assert_eq!(store.prune_history_below(9, none).unwrap(), 7);
        assert_eq!(store.prune_history_below(9, std::time::Duration::from_secs(60)).unwrap(), 9);
        assert!(store.get_block_by_slot(7).is_none());
        assert!(store.get_block_by_slot(9).is_some());
        assert_eq!(store.history_floor().unwrap(), 9);
    }
}
