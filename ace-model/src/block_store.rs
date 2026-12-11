//! Block and finality certificate storage.
//!
//! Provides a trait for block persistence and an in-memory implementation
//! for the MVP. The consensus layer writes blocks; the RPC layer reads them.

use std::collections::{BTreeSet, HashMap, VecDeque};
use std::sync::{Arc, Mutex};

use ace_runtime::types::block::{Block, BlockHeader};
use ace_runtime::types::finality::{
    phase_b_finality_storage_key, BtcHardFinalityCertificate, BtcPayoutFinalityCertificate,
    FinalityCertificate, FinalityState, PhaseBFinalityCertificate, PhaseBWithdrawalsCheckpoint,
};

/// Opcode 0x60 (`OP_PRIVATE_NOTE` in ace-engine). Kept here so the block store
/// can index note-bearing slots without depending on ace-engine.
pub const PRIVATE_NOTE_OPCODE: u8 = 0x60;

pub fn block_has_private_note(block: &Block) -> bool {
    block
        .transactions
        .iter()
        .any(|tx| tx.payload.first() == Some(&PRIVATE_NOTE_OPCODE))
}

/// Header fields the consensus loop needs on every wakeup.
///
/// Reading these from the cached tip avoids deserializing the parent block
/// body. That body is a few hundred bytes when empty and several megabytes
/// once a block carries a full PQC proposal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CachedBlockTip {
    pub slot: u64,
    pub timestamp: u64,
    pub state_root: [u8; 32],
    pub hash: [u8; 32],
    /// The header's `next_committee_root`, which tells whether the next block changes the committee.
    pub next_committee_root: [u8; 32],
}

impl CachedBlockTip {
    pub fn from_block(block: &Block) -> Self {
        Self {
            slot: block.header.slot,
            timestamp: block.header.timestamp,
            state_root: block.header.state_root,
            hash: block.hash(),
            next_committee_root: block.header.next_committee_root,
        }
    }
}

/// Encrypted-lane committees by `committee_root`, kept with the
/// blocks so they survive a restart. The node encodes the committees; a committee that is no longer in
/// force is kept until it is pruned with the time it was replaced. The store also keeps the node's
/// record of each envelope of a noted block for `ace_getEncryptedTxStatus`, so the status survives a
/// restart. Methods take `&self`: the node writes committees while other components read the block
/// store.
pub trait CommitteeStore: Send + Sync {
    /// Store `encoded` under `root` as in force, clearing any replacement time.
    fn put_committee(&self, root: &[u8; 32], encoded: &[u8]) -> Result<(), String>;
    /// The committee stored under `root`.
    fn get_committee(&self, root: &[u8; 32]) -> Result<Option<Vec<u8>>, String>;
    /// Record that the committee `root` stopped being in force at `at_ms`.
    fn mark_replaced(&self, root: &[u8; 32], at_ms: u64) -> Result<(), String>;
    /// Delete the committees replaced before `cutoff_ms`.
    fn prune_replaced_before(&self, cutoff_ms: u64) -> Result<(), String>;
    /// Store `encoded` as the record of the envelope `env_hash`, included at `included_ms`; storing
    /// it again replaces the record and must give the same `included_ms`.
    fn put_envelope_record(&self, env_hash: &[u8; 32], included_ms: u64, encoded: &[u8]) -> Result<(), String>;
    /// The record stored for the envelope `env_hash`.
    fn get_envelope_record(&self, env_hash: &[u8; 32]) -> Result<Option<Vec<u8>>, String>;
    /// Delete the records of envelopes included before `cutoff_ms`.
    fn prune_envelope_records_before(&self, cutoff_ms: u64) -> Result<(), String>;
}

/// [`CommitteeStore`] of an [`InMemoryBlockStore`].
#[derive(Default)]
pub struct InMemoryCommitteeStore {
    /// Encoded committee and its replacement time by root.
    committees: Mutex<HashMap<[u8; 32], (Vec<u8>, Option<u64>)>>,
    /// Inclusion time and encoded record by envelope hash.
    envelopes: Mutex<HashMap<[u8; 32], (u64, Vec<u8>)>>,
}

impl CommitteeStore for InMemoryCommitteeStore {
    fn put_committee(&self, root: &[u8; 32], encoded: &[u8]) -> Result<(), String> {
        self.committees
            .lock()
            .map_err(|e| e.to_string())?
            .insert(*root, (encoded.to_vec(), None));
        Ok(())
    }

    fn get_committee(&self, root: &[u8; 32]) -> Result<Option<Vec<u8>>, String> {
        Ok(self
            .committees
            .lock()
            .map_err(|e| e.to_string())?
            .get(root)
            .map(|(encoded, _)| encoded.clone()))
    }

    fn mark_replaced(&self, root: &[u8; 32], at_ms: u64) -> Result<(), String> {
        if let Some(entry) = self.committees.lock().map_err(|e| e.to_string())?.get_mut(root) {
            entry.1 = Some(at_ms);
        }
        Ok(())
    }

    fn prune_replaced_before(&self, cutoff_ms: u64) -> Result<(), String> {
        self.committees
            .lock()
            .map_err(|e| e.to_string())?
            .retain(|_, (_, replaced)| replaced.is_none_or(|at| at >= cutoff_ms));
        Ok(())
    }

    fn put_envelope_record(&self, env_hash: &[u8; 32], included_ms: u64, encoded: &[u8]) -> Result<(), String> {
        self.envelopes
            .lock()
            .map_err(|e| e.to_string())?
            .insert(*env_hash, (included_ms, encoded.to_vec()));
        Ok(())
    }

    fn get_envelope_record(&self, env_hash: &[u8; 32]) -> Result<Option<Vec<u8>>, String> {
        Ok(self
            .envelopes
            .lock()
            .map_err(|e| e.to_string())?
            .get(env_hash)
            .map(|(_, encoded)| encoded.clone()))
    }

    fn prune_envelope_records_before(&self, cutoff_ms: u64) -> Result<(), String> {
        self.envelopes
            .lock()
            .map_err(|e| e.to_string())?
            .retain(|_, (included_ms, _)| *included_ms >= cutoff_ms);
        Ok(())
    }
}

/// Trait for block and finality certificate storage.
///
/// The consensus engine calls `put_block` / `put_finality_cert` / `set_finality_state`
/// on block production. The RPC layer calls the getters to serve queries.
///
/// Returns owned values to support both in-memory and disk-backed implementations.
pub trait BlockStore: Send + Sync {
    fn get_block_by_slot(&self, slot: u64) -> Option<Block>;
    /// The block at `slot` for startup recovery. `Ok(None)` means no block is stored
    /// at that slot; an error means the block could not be read or decoded.
    fn read_block_by_slot(&self, slot: u64) -> Result<Option<Block>, String>;
    fn get_block_by_hash(&self, hash: &[u8; 32]) -> Option<Block>;
    /// The block with `hash` for history queries. `Ok(None)` means no block with
    /// that hash is stored; an error means the hash index or the block could not be read or decoded.
    fn read_block_by_hash(&self, hash: &[u8; 32]) -> Result<Option<Block>, String>;
    /// The header of the block at `slot`, without decoding the block's transactions or envelopes.
    /// `Ok(None)` and errors as for `read_block_by_slot`. This default decodes the whole block; a
    /// store that can decode the header alone overrides it.
    fn read_header_by_slot(&self, slot: u64) -> Result<Option<BlockHeader>, String> {
        Ok(self.read_block_by_slot(slot)?.map(|block| block.header))
    }
    /// The header of the block with `hash`, as for `read_header_by_slot`. `Ok(None)` and errors as
    /// for `read_block_by_hash`.
    fn read_header_by_hash(&self, hash: &[u8; 32]) -> Result<Option<BlockHeader>, String> {
        Ok(self.read_block_by_hash(hash)?.map(|block| block.header))
    }
    /// Latest committed header, if this store kept one in memory.
    ///
    /// The default is a miss so callers fall back to `get_block_by_*`.
    fn cached_tip(&self) -> Option<CachedBlockTip> {
        None
    }
    /// Store a block. An error means the block was not stored; the caller
    /// must not publish it or advance past it.
    fn put_block(&mut self, block: Block) -> Result<(), String>;
    /// Delete the block at `slot`. `Ok(None)` means no block is stored there;
    /// an error means the block could not be read or deleted.
    fn delete_block_by_slot(&mut self, slot: u64) -> Result<Option<Block>, String>;
    /// Delete every block at or above `from` and return them in slot order.
    /// `RocksDbBlockStore` deletes them in one atomic write, so an error there
    /// means none was deleted.
    fn delete_blocks_from_slot(&mut self, from: u64) -> Result<Vec<Block>, String> {
        let latest = self.latest_slot();
        let mut removed = Vec::new();
        if latest >= from {
            for slot in from..=latest {
                removed.extend(self.delete_block_by_slot(slot)?);
            }
        }
        Ok(removed)
    }
    fn latest_slot(&self) -> u64;
    fn get_finality_cert(&self, slot: u64) -> Option<FinalityCertificate>;
    fn put_finality_cert(&mut self, cert: FinalityCertificate);
    /// Commit certificate (signed precommit quorum) of the block at `slot`, as
    /// the bincode encoding of `ace_p2p::messages::CommitCertificate`; this
    /// crate does not depend on ace-p2p. It is removed with the block.
    fn get_commit_certificate(&self, slot: u64) -> Option<Vec<u8>>;
    fn put_commit_certificate(&mut self, slot: u64, encoded: Vec<u8>);
    /// Receipt summary of the block at `slot` as encoded by ace-rpc, recorded
    /// when the block is applied so Ethereum block responses keep the same
    /// values after its receipts are evicted. It is removed with the block.
    /// `Ok(None)` means none is stored; an error means it could not be read.
    fn get_receipt_summary(&self, slot: u64) -> Result<Option<Vec<u8>>, String>;
    /// Store an executed block together with its receipt summary and, when
    /// given, its commit certificate (encoded as for `put_commit_certificate`)
    /// in one write, so the block is never readable without the summary
    /// and a committed block is never stored without the
    /// certificate it was committed with: a restarted validator answers for the
    /// envelopes of its tip only from that stored certificate (MEV-ACE audit
    /// C1). An error means none of them was stored, as for `put_block`.
    /// A durable store syncs this write to disk before returning: the
    /// consensus WAL truncates the committed height right after it.
    fn put_block_with_receipt_summary(
        &mut self,
        block: Block,
        receipt_summary: Vec<u8>,
        commit_certificate: Option<Vec<u8>>,
    ) -> Result<(), String>;
    fn get_btc_hard_finality_cert(&self, slot: u64) -> Option<BtcHardFinalityCertificate>;
    fn put_btc_hard_finality_cert(&mut self, cert: BtcHardFinalityCertificate);
    /// Bitcoin payout-finality certificates are keyed by the attested Bitcoin
    /// payout block hash, not by an ACE slot.
    fn get_btc_payout_finality_cert(
        &self,
        payout_block_hash: &[u8; 32],
    ) -> Option<BtcPayoutFinalityCertificate>;
    fn put_btc_payout_finality_cert(&mut self, cert: BtcPayoutFinalityCertificate);
    fn get_phase_b_finality_cert(
        &self,
        destination_domain: &[u8; 32],
        height: u64,
    ) -> Option<PhaseBFinalityCertificate>;
    fn put_phase_b_finality_cert(&mut self, cert: PhaseBFinalityCertificate);
    /// Withdrawals Merkle roots as-of the post-state of `height`.
    fn get_phase_b_withdrawals_checkpoint(
        &self,
        height: u64,
    ) -> Option<PhaseBWithdrawalsCheckpoint>;
    fn put_phase_b_withdrawals_checkpoint(&mut self, checkpoint: PhaseBWithdrawalsCheckpoint);
    fn get_phase_b_withdrawals_root_at(
        &self,
        destination_domain: &[u8; 32],
        mut height: u64,
    ) -> Option<[u8; 32]> {
        loop {
            let checkpoint = self.get_phase_b_withdrawals_checkpoint(height)?;
            if let Some(root) = checkpoint.root_for(destination_domain) {
                return Some(root);
            }
            height = checkpoint.parent_height?;
        }
    }
    fn get_phase_b_withdrawals_leaf_count_at(
        &self,
        destination_domain: &[u8; 32],
        mut height: u64,
    ) -> Option<u64> {
        loop {
            let checkpoint = self.get_phase_b_withdrawals_checkpoint(height)?;
            if let Some(count) = checkpoint.leaf_count_for(destination_domain) {
                return Some(count);
            }
            height = checkpoint.parent_height?;
        }
    }
    fn get_phase_b_deposits_root_at(
        &self,
        destination_domain: &[u8; 32],
        mut height: u64,
    ) -> Option<[u8; 32]> {
        loop {
            let checkpoint = self.get_phase_b_withdrawals_checkpoint(height)?;
            if let Some(root) = checkpoint.deposit_root_for(destination_domain) {
                return Some(root);
            }
            height = checkpoint.parent_height?;
        }
    }
    fn get_phase_b_deposits_leaf_count_at(
        &self,
        destination_domain: &[u8; 32],
        mut height: u64,
    ) -> Option<u64> {
        loop {
            let checkpoint = self.get_phase_b_withdrawals_checkpoint(height)?;
            if let Some((_, _, count)) = checkpoint
                .deposit_roots
                .iter()
                .find(|(domain, _, _)| domain == destination_domain)
            {
                return Some(*count);
            }
            height = checkpoint.parent_height?;
        }
    }
    fn get_finality_state(&self, slot: u64) -> Option<FinalityState>;
    fn set_finality_state(&mut self, slot: u64, state: FinalityState);
    /// Write the finality state of the block at `slot` together with its finality certificate and its
    /// commit certificate (encoded as for `put_commit_certificate`), when given, in one atomic write, so
    /// a stored level is never left without the certificates written with it. A state that would lower
    /// the stored one is not written, as in `set_finality_state`. An error means nothing was written.
    fn put_block_finality(
        &mut self,
        slot: u64,
        state: FinalityState,
        finality_cert: Option<FinalityCertificate>,
        commit_certificate: Option<Vec<u8>>,
    ) -> Result<(), String>;
    fn latest_hard_finalized_slot(&self) -> Option<u64> {
        (1..=self.latest_slot())
            .rev()
            .find(|slot| self.get_finality_state(*slot) == Some(FinalityState::Hard))
    }

    /// At most `max` slots ≥ `from_slot` that contain at least one
    /// private-note transaction, in ascending order.
    /// Envelope RPC must use this instead of deserializing every empty slot.
    fn private_note_slots_from(&self, from_slot: u64, max: usize) -> Vec<u64>;
    /// The lowest slot at or after `from_slot` that holds a stored block, found without visiting the
    /// empty slots in between.
    fn first_block_slot_from(&self, from_slot: u64) -> Option<u64>;
    /// The highest slot below `slot` that holds a stored block, found without visiting the empty
    /// slots in between.
    fn last_block_slot_before(&self, slot: u64) -> Option<u64>;
    /// The earliest slot from which every block is held: a slot at or above it without a stored block
    /// is an empty slot, while below it blocks may be missing (evicted, or before an installed snapshot).
    /// An error means the floor could not be read.
    fn history_floor(&self) -> Result<u64, String>;
    /// The stored blocks of `from..=to` for history queries, which tell an empty slot from history this
    /// store does not hold and from a block it cannot read. An error means a block
    /// or the floor could not be read or decoded.
    fn history_blocks(&self, from: u64, to: u64) -> Result<HistoryBlocks, String>;
    /// Store the anchor block of an installed snapshot with its commit certificate (encoded as for
    /// `put_commit_certificate`) and raise the history floor above it in one write:
    /// blocks below the anchor may be missing and the anchor was not executed here, so it has no receipts.
    /// An error means none of them was stored, as for `put_block`.
    fn put_snapshot_anchor(&mut self, block: Block, commit_certificate: Vec<u8>) -> Result<(), String>;
    /// Delete stored blocks below `target`, with every per-slot row kept for them, and raise the history floor
    /// past the deleted blocks in the same write. Stops once `budget` has passed after a deleted block (at least one
    /// block is deleted), since a block's size, and so its cost, ranges from a few hundred bytes to megabytes.
    /// Returns the new floor: `target` once no block below it remains, otherwise the slot of the first block still
    /// held. `target` at or below the floor changes nothing. The caller keeps `target` at or below the latest slot.
    fn prune_history_below(&mut self, target: u64, budget: std::time::Duration) -> Result<u64, String>;
    /// Slots in `from..=to`, ascending, of the stored blocks whose parent is stored and whose
    /// `next_committee_root` differs from the parent's: the committee changes that
    /// `ace_getCommitteeProof` can prove. This default
    /// reads the header of every stored block of the range; a store that keeps an index overrides it.
    /// [`InMemoryBlockStore`] keeps the default: it holds at most `max_blocks` blocks, its slot lookups
    /// already visit every stored slot, and a node with a data directory uses `RocksDbBlockStore`.
    fn committee_change_slots(&self, from: u64, to: u64) -> Result<Vec<u64>, String> {
        let mut slots = Vec::new();
        let mut next = from;
        while let Some(slot) = self.first_block_slot_from(next).filter(|slot| *slot <= to) {
            if let Some(header) = self.read_header_by_slot(slot)? {
                if let Some(parent) = self.read_header_by_hash(&header.parent_hash)? {
                    if parent.next_committee_root != header.next_committee_root {
                        slots.push(slot);
                    }
                }
            }
            let Some(after) = slot.checked_add(1) else { break };
            next = after;
        }
        Ok(slots)
    }
    /// The encrypted-lane committees kept with these blocks.
    fn committee_store(&self) -> Arc<dyn CommitteeStore>;
}

/// The blocks a store holds for a slot range (see `BlockStore::history_blocks`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HistoryBlocks {
    /// Every block of the range, in slot order; a slot of the range without one is an empty slot.
    Held { floor: u64, blocks: Vec<Block> },
    /// The range starts below the history floor, so blocks of it may be missing.
    Unavailable { floor: u64 },
}

/// Default maximum number of blocks to retain in memory.
const DEFAULT_MAX_BLOCKS: usize = 10_000;

/// In-memory block store for the MVP.
///
/// Bounded: when the store exceeds `max_blocks`, the oldest blocks (by insertion
/// order) are evicted along with their finality certificates and states.
pub struct InMemoryBlockStore {
    blocks_by_slot: HashMap<u64, Block>,
    blocks_by_hash: HashMap<[u8; 32], u64>,
    finality_certs: HashMap<u64, FinalityCertificate>,
    commit_certificates: HashMap<u64, Vec<u8>>,
    receipt_summaries: HashMap<u64, Vec<u8>>,
    btc_hard_finality_certs: HashMap<u64, BtcHardFinalityCertificate>,
    btc_payout_finality_certs: HashMap<[u8; 32], BtcPayoutFinalityCertificate>,
    btc_payout_finality_order: VecDeque<[u8; 32]>,
    phase_b_finality_certs: HashMap<[u8; 40], PhaseBFinalityCertificate>,
    phase_b_withdrawals_checkpoints: HashMap<u64, PhaseBWithdrawalsCheckpoint>,
    finality_states: HashMap<u64, FinalityState>,
    latest_slot: u64,
    insertion_order: VecDeque<u64>,
    max_blocks: usize,
    private_note_slots: BTreeSet<u64>,
    tip: Option<CachedBlockTip>,
    /// Earliest slot from which every block is held; raised past each evicted block.
    history_floor: u64,
    committees: Arc<InMemoryCommitteeStore>,
}

/// Bound on retained Bitcoin payout-finality certificates. These are not tied
/// to ACE slots, so they need their own eviction budget.
const MAX_BTC_PAYOUT_FINALITY_CERTS: usize = 4_096;

impl InMemoryBlockStore {
    pub fn new() -> Self {
        Self {
            blocks_by_slot: HashMap::new(),
            blocks_by_hash: HashMap::new(),
            finality_certs: HashMap::new(),
            commit_certificates: HashMap::new(),
            receipt_summaries: HashMap::new(),
            btc_hard_finality_certs: HashMap::new(),
            btc_payout_finality_certs: HashMap::new(),
            btc_payout_finality_order: VecDeque::new(),
            phase_b_finality_certs: HashMap::new(),
            phase_b_withdrawals_checkpoints: HashMap::new(),
            finality_states: HashMap::new(),
            latest_slot: 0,
            insertion_order: VecDeque::new(),
            max_blocks: DEFAULT_MAX_BLOCKS,
            private_note_slots: BTreeSet::new(),
            tip: None,
            history_floor: 0,
            committees: Arc::default(),
        }
    }

    /// Create a new store with a custom capacity limit.
    pub fn with_max_blocks(max_blocks: usize) -> Self {
        Self {
            max_blocks,
            ..Self::new()
        }
    }

    fn sync_tip_after_eviction(&mut self) {
        self.tip = self
            .blocks_by_slot
            .get(&self.latest_slot)
            .map(CachedBlockTip::from_block);
    }
}

impl Default for InMemoryBlockStore {
    fn default() -> Self {
        Self::new()
    }
}

impl BlockStore for InMemoryBlockStore {
    fn get_block_by_slot(&self, slot: u64) -> Option<Block> {
        self.blocks_by_slot.get(&slot).cloned()
    }

    fn read_block_by_slot(&self, slot: u64) -> Result<Option<Block>, String> {
        Ok(self.get_block_by_slot(slot))
    }

    fn get_block_by_hash(&self, hash: &[u8; 32]) -> Option<Block> {
        self.blocks_by_hash
            .get(hash)
            .and_then(|slot| self.blocks_by_slot.get(slot))
            .cloned()
    }

    fn read_block_by_hash(&self, hash: &[u8; 32]) -> Result<Option<Block>, String> {
        Ok(self.get_block_by_hash(hash))
    }

    fn read_header_by_slot(&self, slot: u64) -> Result<Option<BlockHeader>, String> {
        Ok(self.blocks_by_slot.get(&slot).map(|block| block.header.clone()))
    }

    fn read_header_by_hash(&self, hash: &[u8; 32]) -> Result<Option<BlockHeader>, String> {
        Ok(self
            .blocks_by_hash
            .get(hash)
            .and_then(|slot| self.blocks_by_slot.get(slot))
            .map(|block| block.header.clone()))
    }

    fn cached_tip(&self) -> Option<CachedBlockTip> {
        self.tip
    }

    fn put_block(&mut self, block: Block) -> Result<(), String> {
        let slot = block.header.slot;
        let hash = block.hash();
        let committed_tip = CachedBlockTip {
            slot,
            timestamp: block.header.timestamp,
            state_root: block.header.state_root,
            hash,
            next_committee_root: block.header.next_committee_root,
        };
        if slot > self.latest_slot {
            self.latest_slot = slot;
        }
        // Remove stale hash index if overwriting a slot
        let is_overwrite = if let Some(old_block) = self.blocks_by_slot.get(&slot) {
            let old_hash = old_block.hash();
            if old_hash != hash {
                self.blocks_by_hash.remove(&old_hash);
            }
            true
        } else {
            false
        };
        self.blocks_by_hash.insert(hash, slot);
        let has_notes = block_has_private_note(&block);
        self.blocks_by_slot.insert(slot, block);
        if has_notes {
            self.private_note_slots.insert(slot);
        } else {
            self.private_note_slots.remove(&slot);
        }

        // Track insertion order (only for genuinely new slots, not overwrites)
        if !is_overwrite {
            self.insertion_order.push_back(slot);
        }

        // Evict oldest blocks if over capacity
        while self.blocks_by_slot.len() > self.max_blocks {
            if let Some(old_slot) = self.insertion_order.pop_front() {
                if let Some(old_block) = self.blocks_by_slot.remove(&old_slot) {
                    self.blocks_by_hash.remove(&old_block.hash());
                }
                self.history_floor = self.history_floor.max(old_slot + 1);
                self.private_note_slots.remove(&old_slot);
                self.finality_certs.remove(&old_slot);
                self.commit_certificates.remove(&old_slot);
                self.receipt_summaries.remove(&old_slot);
                self.btc_hard_finality_certs.remove(&old_slot);
                self.phase_b_finality_certs
                    .retain(|_, cert| cert.height != old_slot);
                self.phase_b_withdrawals_checkpoints.remove(&old_slot);
                self.finality_states.remove(&old_slot);
            } else {
                break;
            }
        }
        if self.blocks_by_slot.contains_key(&slot)
            && self.tip.is_none_or(|tip| slot >= tip.slot)
        {
            self.tip = Some(committed_tip);
        } else if self.tip.is_some_and(|tip| !self.blocks_by_slot.contains_key(&tip.slot)) {
            self.sync_tip_after_eviction();
        }
        Ok(())
    }

    fn delete_block_by_slot(&mut self, slot: u64) -> Result<Option<Block>, String> {
        let Some(removed) = self.blocks_by_slot.remove(&slot) else {
            return Ok(None);
        };
        let removed_hash = removed.hash();
        self.blocks_by_hash.remove(&removed_hash);
        self.private_note_slots.remove(&slot);
        self.finality_certs.remove(&slot);
        self.commit_certificates.remove(&slot);
        self.receipt_summaries.remove(&slot);
        self.btc_hard_finality_certs.remove(&slot);
        self.phase_b_finality_certs
            .retain(|_, cert| cert.height != slot);
        self.phase_b_withdrawals_checkpoints.remove(&slot);
        self.finality_states.remove(&slot);
        self.insertion_order.retain(|&s| s != slot);

        if self.latest_slot == slot {
            self.latest_slot = self.blocks_by_slot.keys().copied().max().unwrap_or(0);
        }
        if self.tip.is_some_and(|tip| tip.slot == slot || tip.hash == removed_hash) {
            self.sync_tip_after_eviction();
        }

        Ok(Some(removed))
    }

    fn latest_slot(&self) -> u64 {
        self.latest_slot
    }

    fn get_finality_cert(&self, slot: u64) -> Option<FinalityCertificate> {
        self.finality_certs.get(&slot).cloned()
    }

    fn put_finality_cert(&mut self, cert: FinalityCertificate) {
        self.finality_certs.insert(cert.slot, cert);
    }

    fn get_commit_certificate(&self, slot: u64) -> Option<Vec<u8>> {
        self.commit_certificates.get(&slot).cloned()
    }

    fn put_commit_certificate(&mut self, slot: u64, encoded: Vec<u8>) {
        self.commit_certificates.insert(slot, encoded);
    }

    fn get_receipt_summary(&self, slot: u64) -> Result<Option<Vec<u8>>, String> {
        Ok(self.receipt_summaries.get(&slot).cloned())
    }

    fn put_block_with_receipt_summary(
        &mut self,
        block: Block,
        receipt_summary: Vec<u8>,
        commit_certificate: Option<Vec<u8>>,
    ) -> Result<(), String> {
        let slot = block.header.slot;
        self.put_block(block)?;
        self.receipt_summaries.insert(slot, receipt_summary);
        if let Some(encoded) = commit_certificate {
            self.put_commit_certificate(slot, encoded);
        }
        Ok(())
    }

    fn get_btc_hard_finality_cert(&self, slot: u64) -> Option<BtcHardFinalityCertificate> {
        self.btc_hard_finality_certs.get(&slot).cloned()
    }

    fn put_btc_hard_finality_cert(&mut self, cert: BtcHardFinalityCertificate) {
        self.btc_hard_finality_certs.insert(cert.height, cert);
    }

    fn get_btc_payout_finality_cert(
        &self,
        payout_block_hash: &[u8; 32],
    ) -> Option<BtcPayoutFinalityCertificate> {
        self.btc_payout_finality_certs
            .get(payout_block_hash)
            .cloned()
    }

    fn put_btc_payout_finality_cert(&mut self, cert: BtcPayoutFinalityCertificate) {
        let key = cert.payout_block_hash;
        if self.btc_payout_finality_certs.insert(key, cert).is_none() {
            self.btc_payout_finality_order.push_back(key);
        }
        while self.btc_payout_finality_certs.len() > MAX_BTC_PAYOUT_FINALITY_CERTS {
            match self.btc_payout_finality_order.pop_front() {
                Some(old) => {
                    self.btc_payout_finality_certs.remove(&old);
                }
                None => break,
            }
        }
    }

    fn get_phase_b_finality_cert(
        &self,
        destination_domain: &[u8; 32],
        height: u64,
    ) -> Option<PhaseBFinalityCertificate> {
        let key = phase_b_finality_storage_key(destination_domain, height);
        self.phase_b_finality_certs.get(&key).cloned()
    }

    fn put_phase_b_finality_cert(&mut self, cert: PhaseBFinalityCertificate) {
        let key = phase_b_finality_storage_key(&cert.destination_domain, cert.height);
        self.phase_b_finality_certs.insert(key, cert);
    }

    fn get_phase_b_withdrawals_checkpoint(
        &self,
        height: u64,
    ) -> Option<PhaseBWithdrawalsCheckpoint> {
        self.phase_b_withdrawals_checkpoints.get(&height).cloned()
    }

    fn put_phase_b_withdrawals_checkpoint(&mut self, checkpoint: PhaseBWithdrawalsCheckpoint) {
        // First-write-wins: commit-time root must not be overwritten by tip races.
        self.phase_b_withdrawals_checkpoints
            .entry(checkpoint.height)
            .or_insert(checkpoint);
    }

    fn get_finality_state(&self, slot: u64) -> Option<FinalityState> {
        self.finality_states.get(&slot).copied()
    }

    fn set_finality_state(&mut self, slot: u64, state: FinalityState) {
        if let Some(current) = self.finality_states.get(&slot) {
            if (*current == FinalityState::Hard && state != FinalityState::Hard)
                || (*current != FinalityState::Pending && state == FinalityState::Pending)
            {
                return;
            }
        }
        self.finality_states.insert(slot, state);
    }

    fn put_block_finality(
        &mut self,
        slot: u64,
        state: FinalityState,
        finality_cert: Option<FinalityCertificate>,
        commit_certificate: Option<Vec<u8>>,
    ) -> Result<(), String> {
        self.set_finality_state(slot, state);
        if let Some(cert) = finality_cert {
            self.put_finality_cert(cert);
        }
        if let Some(encoded) = commit_certificate {
            self.put_commit_certificate(slot, encoded);
        }
        Ok(())
    }

    fn latest_hard_finalized_slot(&self) -> Option<u64> {
        self.finality_states
            .iter()
            .filter_map(|(slot, state)| (*state == FinalityState::Hard).then_some(*slot))
            .max()
    }

    fn private_note_slots_from(&self, from_slot: u64, max: usize) -> Vec<u64> {
        self.private_note_slots.range(from_slot..).take(max).copied().collect()
    }

    fn first_block_slot_from(&self, from_slot: u64) -> Option<u64> {
        self.blocks_by_slot.keys().copied().filter(|slot| *slot >= from_slot).min()
    }

    fn last_block_slot_before(&self, slot: u64) -> Option<u64> {
        self.blocks_by_slot.keys().copied().filter(|stored| *stored < slot).max()
    }

    fn history_floor(&self) -> Result<u64, String> {
        Ok(self.history_floor)
    }

    fn history_blocks(&self, from: u64, to: u64) -> Result<HistoryBlocks, String> {
        let floor = self.history_floor;
        if from < floor {
            return Ok(HistoryBlocks::Unavailable { floor });
        }
        let blocks = (from..=to).filter_map(|slot| self.blocks_by_slot.get(&slot).cloned()).collect();
        Ok(HistoryBlocks::Held { floor, blocks })
    }

    fn put_snapshot_anchor(&mut self, block: Block, commit_certificate: Vec<u8>) -> Result<(), String> {
        let slot = block.header.slot;
        self.put_block(block)?;
        self.put_commit_certificate(slot, commit_certificate);
        self.history_floor = self.history_floor.max(slot + 1);
        Ok(())
    }

    fn prune_history_below(&mut self, target: u64, budget: std::time::Duration) -> Result<u64, String> {
        let started = std::time::Instant::now();
        let mut deleted = false;
        while let Some(slot) = self.first_block_slot_from(self.history_floor).filter(|slot| *slot < target) {
            if deleted && started.elapsed() >= budget {
                self.history_floor = slot;
                return Ok(slot);
            }
            self.delete_block_by_slot(slot)?;
            deleted = true;
        }
        self.history_floor = self.history_floor.max(target);
        Ok(self.history_floor)
    }

    fn committee_store(&self) -> Arc<dyn CommitteeStore> {
        Arc::clone(&self.committees) as Arc<dyn CommitteeStore>
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ace_runtime::types::block::{Block, BlockHeader};

    fn empty_block(slot: u64, timestamp: u64) -> Block {
        Block {
            header: BlockHeader {
                slot,
                parent_hash: [0; 32],
                state_root: [slot as u8; 32],
                tx_merkle_root: [0; 32],
                attest_merkle_root: [0; 32],
                poh_hash: [0; 32],
                leader_idcom: [0; 32],
                timestamp,
                tx_count: 0,
                round: 0,
                next_committee_root: [0u8; 32],
                mev_ace_material_hash: [0; 32],
            },
            transactions: Vec::new(),
            mev_ace: Default::default(),
            encrypted: vec![],
            round_timeouts: Vec::new(),
        }
    }

    #[test]
    fn cached_tip_follows_the_latest_put() {
        let mut store = InMemoryBlockStore::new();
        assert!(store.cached_tip().is_none());
        store.put_block(empty_block(1, 1_000)).unwrap();
        let tip = store.cached_tip().expect("tip");
        assert_eq!(tip.slot, 1);
        assert_eq!(tip.timestamp, 1_000);
        assert_eq!(tip.state_root, [1; 32]);
        store.put_block(empty_block(2, 2_000)).unwrap();
        assert_eq!(store.cached_tip().expect("tip").slot, 2);
        assert_eq!(store.cached_tip().expect("tip").timestamp, 2_000);
    }

    #[test]
    fn pending_sync_record_does_not_downgrade_soft_finality() {
        let mut store = InMemoryBlockStore::new();
        store.set_finality_state(5, FinalityState::Soft);
        store.set_finality_state(5, FinalityState::Pending);
        assert_eq!(store.get_finality_state(5), Some(FinalityState::Soft));
    }

    /// Pruning deletes the blocks below the target in passes bounded by the time budget (one block each with no
    /// budget) and raises the floor to the first block kept, then to the target; a target at or below the floor
    /// changes nothing.
    #[test]
    fn prune_history_below_deletes_blocks_below_the_target_and_raises_the_floor() {
        let mut store = InMemoryBlockStore::new();
        for slot in [2u64, 3, 7, 9] {
            store.put_block(empty_block(slot, slot * 500)).unwrap();
            store.put_commit_certificate(slot, vec![slot as u8]);
        }
        let none = std::time::Duration::ZERO;
        assert_eq!(store.prune_history_below(9, none).unwrap(), 3);
        assert!(store.get_block_by_slot(2).is_none());
        assert!(store.get_commit_certificate(2).is_none());
        assert!(store.get_block_by_slot(3).is_some());
        assert_eq!(store.prune_history_below(9, none).unwrap(), 7);
        assert_eq!(store.prune_history_below(9, std::time::Duration::from_secs(60)).unwrap(), 9);
        assert!(store.get_block_by_slot(7).is_none());
        assert!(store.get_block_by_slot(9).is_some());
        assert_eq!(store.prune_history_below(5, none).unwrap(), 9);
        assert_eq!(store.history_floor().unwrap(), 9);
    }
}
