//! Concurrent transaction mempool.
//!
//! The mempool separates transactions into:
//! - ready: immediately eligible for block production
//! - future: nonce-bearing transactions waiting on earlier sender nonces
//!
//! Under load, admission applies hard backpressure before the mempool is full so
//! consensus can continue building blocks from the ready queue instead of being
//! buried under backlog.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Instant;

use ace_engine::executor::{credential_verify_pubkey, TransactionOp};
use ace_model::account::{Account, AccountId};
use ace_model::sharded_state::ShardedState;
use ace_n_vm::raw_btc::verify_raw_btc_against_state;
use ace_n_vm::raw_evm::{
    canonical_evm_payload_from_raw, decode_raw_evm_nonce,
    verify_raw_evm_recover_signer_and_chain_id,
};
use ace_n_vm::raw_solana::verify_raw_solana_transfer_against_state;
use ace_n_vm::raw_tron::verify_raw_tron_against_state;
use ace_runtime::crypto::{attestation::verify_credential, legacy_idcom_evm};
use ace_runtime::types::block::{
    decode_equivocation_evidence_payload, equivocation_evidence_tx_idcom,
    is_equivocation_evidence_payload, EncryptedEnvelope,
};
use ace_runtime::types::private_note::PrivateNoteOp;
use ace_runtime::types::transaction::{RawChainKind, Transaction};
use metrics::{counter, gauge, histogram};
use parking_lot::RwLock;

use crate::error::MempoolError;
use crate::validator::TransactionValidator;
use crate::zk_authorization::{verify_zk_authorization, StateReplayGuard, ZkReplayGuard};

/// Configuration for the mempool.
#[derive(Debug, Clone)]
pub struct MempoolConfig {
    /// Maximum number of pending transactions.
    pub max_size: usize,
    /// Start rejecting new external traffic at this watermark so consensus
    /// continues draining ready transactions before the pool is saturated.
    pub admission_high_watermark: usize,
    /// After overload mode starts, resume admission only once the pending set
    /// drains to or below this lower watermark.
    pub admission_low_watermark: usize,
    /// Expected chain_id for domain validation (0 = skip check).
    pub chain_id: u32,
    /// Maximum transaction payload size in bytes (0 = no limit).
    pub max_tx_bytes: usize,
    /// Maximum nonce gap accepted per sender for future transactions.
    pub max_future_nonce_gap: u64,
    /// Maximum future-nonce transactions tracked per sender.
    pub max_future_txs_per_sender: usize,
    /// Founder allowed to submit `OP_APPROVE_VALIDATOR`. `None` rejects all 0x0C txs.
    pub founder_id_com: Option<AccountId>,
    /// Cap on concurrently parked anonymous private-note spends (Transfer).
    ///
    /// Proof verification is deferred to execution, so without a bound an
    /// attacker can fill the mempool with free fail-at-execution junk once the
    /// confidential pool is open.
    ///
    /// Known limit, accepted deliberately: an anonymous spend has no sender to
    /// rate-limit against, so this caps what one attacker can cost *the node*
    /// but not what they can deny *other anonymous spenders*. Submissions are
    /// free until execution, so the lane can be held full at near-zero cost.
    /// Closing that needs a cost at admission (a fee-paying wrapper or a proof
    /// of work), which is a protocol change, not a mempool constant.
    pub max_anonymous_private_note_txs: usize,
    /// Aggregate proof-byte budget for anonymous private-note spends.
    pub max_anonymous_private_note_proof_bytes: usize,
}

impl Default for MempoolConfig {
    fn default() -> Self {
        Self {
            max_size: 10_000,
            admission_high_watermark: 8_000,
            admission_low_watermark: 6_000,
            chain_id: 122_766,
            max_tx_bytes: ace_runtime::config::MAX_NATIVE_TX_WIRE_BYTES,
            max_future_nonce_gap: 512,
            max_future_txs_per_sender: 512,
            founder_id_com: None,
            // Tight enough to blunt free fail-at-execution griefing; large
            // enough for honest burst traffic when the pool is open.
            max_anonymous_private_note_txs: 32,
            max_anonymous_private_note_proof_bytes: 16 * 1024 * 1024,
        }
    }
}

/// Maximum transactions per sender in the mempool.
const MAX_TXS_PER_SENDER: usize = 10_000;

#[derive(Debug, Default)]
struct SenderLane {
    onchain_nonce: u64,
    ready: BTreeMap<u64, [u8; 32]>,
    future: BTreeMap<u64, [u8; 32]>,
    unordered: BTreeSet<[u8; 32]>,
    future_only_since_slot: Option<u64>,
    /// Nonces held by this sender's envelopes in the encrypted mempool, by
    /// `env_hash`. Plaintext transactions and envelopes share the account
    /// nonce space.
    encrypted: BTreeMap<u64, [u8; 32]>,
    /// Nonces of this sender's transactions drained into a proposal that is
    /// not committed yet; they leave the pool but still continue the
    /// sender's nonce sequence. Cleared when the next block is
    /// committed: the proposals for that height are finished, and the node
    /// has requeued what it still wants.
    proposed: BTreeSet<u64>,
}

impl SenderLane {
    fn total_count(&self) -> usize {
        self.ready.len() + self.future.len() + self.unordered.len() + self.encrypted.len()
    }

    fn next_expected_nonce(&self) -> u64 {
        let mut expected = self.onchain_nonce;
        while self.ready.contains_key(&expected) || self.encrypted.contains_key(&expected) {
            expected = expected.saturating_add(1);
        }
        expected
    }

    /// The next nonce after the account nonce continued by pending plaintext
    /// transactions, envelopes and transactions drained into an uncommitted
    /// proposal: the nonce an envelope must take and the sender's
    /// pending nonce.
    fn next_sequence_nonce(&self) -> u64 {
        let mut expected = self.onchain_nonce;
        while self.ready.contains_key(&expected)
            || self.future.contains_key(&expected)
            || self.encrypted.contains_key(&expected)
            || self.proposed.contains(&expected)
        {
            expected = expected.saturating_add(1);
        }
        expected
    }

    fn is_empty(&self) -> bool {
        self.ready.is_empty()
            && self.future.is_empty()
            && self.unordered.is_empty()
            && self.encrypted.is_empty()
            && self.proposed.is_empty()
    }
}

/// An envelope waiting in the encrypted mempool.
#[derive(Debug, Clone)]
struct PendingEnvelope {
    envelope: EncryptedEnvelope,
    /// Inclusion fee reserved from the payer's balance.
    fee: u64,
    bytes: usize,
    /// Admission order across the encrypted mempool (`PoolState::next_envelope_seq`).
    seq: u64,
}

/// Encrypted-mempool limits from the genesis group `mev_ace_encrypted`.
#[derive(Debug, Clone, Copy)]
pub struct EnvelopeLimits {
    /// `max_pending_envelopes_per_payer`.
    pub max_pending_per_payer: usize,
    /// `max_encrypted_mempool_bytes`.
    pub max_total_bytes: usize,
}

#[derive(Debug, Default)]
struct PoolState {
    pending: HashMap<[u8; 32], Transaction>,
    tx_states: HashMap<[u8; 32], TxMempoolState>,
    /// Incremental counts of `tx_states` by variant (`pending_total` unused here).
    tx_state_counts: MempoolStateCounts,
    ready_queue: VecDeque<[u8; 32]>,
    ready_members: HashSet<[u8; 32]>,
    senders: HashMap<[u8; 32], SenderLane>,
    /// Count of pending anonymous private-note spends.
    anonymous_private_note_txs: usize,
    /// Sum of proof bytes across pending anonymous private-note spends.
    anonymous_private_note_proof_bytes: usize,
    /// Nullifiers reserved by pending private-note spends (O(1) conflict check).
    reserved_nullifiers: HashSet<[u8; 32]>,
    /// Note commitments reserved by pending private-note spends.
    reserved_commitments: HashSet<[u8; 32]>,
    /// ZK replay commitments reserved by pending transactions. This mirrors
    /// the on-chain replay registry and makes admission O(1).
    pending_zk_replays: HashSet<[u8; 32]>,
    /// Bridge deposit ids reserved by pending transactions. The outer transaction can be re-wrapped with a new
    /// domain slot and hash, so transaction-hash deduplication alone is insufficient.
    pending_bridge_deposits: HashSet<[u8; 32]>,
    /// Deposit id already decoded during admission, keyed by the outer transaction hash for O(1) release.
    pending_bridge_deposit_by_tx: HashMap<[u8; 32], [u8; 32]>,
    /// Count of pending evidence transactions (admitted without a signature check).
    pending_evidence_txs: usize,
    /// Count of pending relay-stripped placeholders (admitted without a signature check).
    pending_stripped_txs: usize,
    /// Slot at which each pending raw transaction of a kind execution does not
    /// hold to the `domain.slot` window (Tron, Solana, Bitcoin) entered this
    /// pool. Their `domain.slot` is not an ACE slot (a hash-derived tag, a
    /// Solana slot), so the slot sweep expires them from this slot instead.
    slot_free_entry_slots: HashMap<[u8; 32], u64>,
    /// Encrypted-mempool envelopes by `env_hash`; each one's nonce is also in
    /// its payer's `SenderLane::encrypted`.
    envelopes: HashMap<[u8; 32], PendingEnvelope>,
    /// Sum of the encoded sizes of `envelopes`.
    envelope_bytes: usize,
    /// Admission sequence number of the next envelope.
    next_envelope_seq: u64,
}

impl PoolState {
    fn set_tx_state(&mut self, hash: [u8; 32], new_state: TxMempoolState) {
        Self::set_tx_state_parts(
            &mut self.tx_states,
            &mut self.tx_state_counts,
            hash,
            new_state,
        );
    }

    fn clear_tx_state(&mut self, hash: &[u8; 32]) {
        Self::clear_tx_state_parts(&mut self.tx_states, &mut self.tx_state_counts, hash);
    }

    /// Same as [`Self::set_tx_state`], but takes field borrows so callers can
    /// update state while holding a mutable `senders` lane.
    fn set_tx_state_parts(
        tx_states: &mut HashMap<[u8; 32], TxMempoolState>,
        tx_state_counts: &mut MempoolStateCounts,
        hash: [u8; 32],
        new_state: TxMempoolState,
    ) {
        match tx_states.insert(hash, new_state) {
            Some(old) if old == new_state => {}
            Some(old) => {
                Self::dec_state_count(tx_state_counts, old);
                Self::inc_state_count(tx_state_counts, new_state);
            }
            None => Self::inc_state_count(tx_state_counts, new_state),
        }
    }

    fn clear_tx_state_parts(
        tx_states: &mut HashMap<[u8; 32], TxMempoolState>,
        tx_state_counts: &mut MempoolStateCounts,
        hash: &[u8; 32],
    ) {
        if let Some(old) = tx_states.remove(hash) {
            Self::dec_state_count(tx_state_counts, old);
        }
    }

    fn inc_state_count(counts: &mut MempoolStateCounts, state: TxMempoolState) {
        match state {
            TxMempoolState::ReadyExecutable => counts.ready_executable += 1,
            TxMempoolState::FutureNonce => counts.future_nonce += 1,
            TxMempoolState::ParkedStrippedCredential => counts.parked_stripped_credential += 1,
            TxMempoolState::ParkedMissingCommitteeCertificate => {
                counts.parked_missing_committee_certificate += 1
            }
            TxMempoolState::UnorderedExecutable => counts.unordered_executable += 1,
        }
    }

    fn dec_state_count(counts: &mut MempoolStateCounts, state: TxMempoolState) {
        match state {
            TxMempoolState::ReadyExecutable => {
                counts.ready_executable = counts.ready_executable.saturating_sub(1)
            }
            TxMempoolState::FutureNonce => {
                counts.future_nonce = counts.future_nonce.saturating_sub(1)
            }
            TxMempoolState::ParkedStrippedCredential => {
                counts.parked_stripped_credential =
                    counts.parked_stripped_credential.saturating_sub(1)
            }
            TxMempoolState::ParkedMissingCommitteeCertificate => {
                counts.parked_missing_committee_certificate = counts
                    .parked_missing_committee_certificate
                    .saturating_sub(1)
            }
            TxMempoolState::UnorderedExecutable => {
                counts.unordered_executable = counts.unordered_executable.saturating_sub(1)
            }
        }
    }
}

/// Protocol-level admission state for a transaction resident in the mempool.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TxMempoolState {
    /// Locally executable and eligible for proposal.
    ReadyExecutable,
    /// Waiting for earlier sender nonces.
    FutureNonce,
    /// Relay-stripped credential is parked until the full credential arrives.
    ParkedStrippedCredential,
    /// Raw n-VM tx is waiting for a committee certificate.
    ParkedMissingCommitteeCertificate,
    /// Nonce-less transaction that can be proposed once selected.
    UnorderedExecutable,
}

/// Reason a drained transaction is parked instead of immediately requeued.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParkedTxReason {
    /// Capability-committee certificate threshold is not available yet.
    MissingCommitteeCertificate,
}

impl ParkedTxReason {
    fn state(self) -> TxMempoolState {
        match self {
            Self::MissingCommitteeCertificate => TxMempoolState::ParkedMissingCommitteeCertificate,
        }
    }
}

/// Proof-byte length for an anonymous private-note spend, if `tx` is one.
fn anonymous_private_note_proof_bytes(tx: &Transaction) -> Option<usize> {
    if !ace_engine::executor::is_self_authorizing_private_note(&tx.payload) {
        return None;
    }
    if tx.attestation.idcom != ace_engine::executor::ANONYMOUS_SPENDER {
        return None;
    }
    match TransactionOp::decode(&tx.payload) {
        Ok(TransactionOp::PrivateNote { op }) => Some(op.proof_byte_len()),
        _ => None,
    }
}

fn private_note_reservations(op: &PrivateNoteOp) -> (Vec<[u8; 32]>, Vec<[u8; 32]>) {
    // Transfers and unshields share one shape, so reservations must be read
    // through the same accessors or the two will drift apart.
    (
        op.spend_inputs()
            .iter()
            .map(|input| input.nullifier.0)
            .collect(),
        op.spend_outputs()
            .iter()
            .map(|output| output.commitment.0)
            .collect(),
    )
}

/// Whether `tx` is a private-note operation that already took effect in
/// `committed`: one of its nullifiers is consumed or one of its output
/// commitments exists.
fn private_note_took_effect(committed: &ShardedState, tx: &Transaction) -> bool {
    let Ok(TransactionOp::PrivateNote { op }) = TransactionOp::decode(&tx.payload) else {
        return false;
    };
    let (nullifiers, commitments) = private_note_reservations(&op);
    nullifiers
        .iter()
        .any(|nullifier| committed.private_note_nullifier_contains(nullifier))
        || commitments
            .iter()
            .any(|commitment| committed.private_note_commitment_contains(commitment))
}

/// Snapshot of mempool protocol states.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MempoolStateCounts {
    pub pending_total: usize,
    pub ready_executable: usize,
    pub future_nonce: usize,
    pub parked_stripped_credential: usize,
    pub parked_missing_committee_certificate: usize,
    pub unordered_executable: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InsertOutcome {
    pub tx_hash: [u8; 32],
    pub became_ready: bool,
}

/// Thread-safe transaction mempool with ready/future sender lanes.
pub struct Mempool {
    config: MempoolConfig,
    state: RwLock<PoolState>,
    /// Current slot for domain.slot validation (shared with consensus).
    current_slot: Arc<AtomicU64>,
    /// Live state view used for sender existence and credential checks.
    state_view: Option<Arc<RwLock<ShardedState>>>,
    /// Exponential moving average of committed block tx counts.
    /// Used to derive dynamic admission watermarks that adapt to the
    /// chain's actual throughput regardless of hardware configuration.
    avg_block_txs: AtomicUsize,
    /// Number of non-empty blocks recorded.  Dynamic watermarks only
    /// activate after MIN_BLOCKS_FOR_DYNAMIC samples so that startup /
    /// low-traffic periods keep the generous static thresholds.
    committed_block_count: AtomicUsize,
    /// Monotonic counter for probabilistic admission rejection entropy.
    admission_counter: AtomicU64,
}

/// Whether `envelope.credential` verifies under the payer account's key for
/// that algorithm. This is the inclusion check (`ace-node` `credential_matches`).
pub fn envelope_credential_matches(account: &Account, envelope: &EncryptedEnvelope) -> bool {
    if !account.has_provisioned_auth_key() {
        return false;
    }
    let key = account
        .auth_key_for_algorithm(envelope.credential.algorithm)
        .unwrap_or(&account.auth_pubkey);
    ace_runtime::crypto::sig_algo::verify_signature(
        key,
        &envelope.envelope.signing_message(),
        &envelope.credential,
    )
}

impl Mempool {
    const FUTURE_ONLY_EVICT_AFTER_SLOTS: u64 = 10;
    /// Maximum senders whose future-only lanes are evicted in a single GC run.
    /// Keep this large enough that a broad nonce-gap backlog clears promptly
    /// after aging out, without requiring many consensus-height sweeps.
    const FUTURE_ONLY_EVICT_PER_RUN: usize = 256;
    /// Native tx domain.slot tolerance enforced during node execution.
    const DOMAIN_SLOT_TOLERANCE: u64 = 100;
    /// Evict native txs before they are close enough to slot expiry that normal
    /// proposal/validation delay could make them fail execution.
    const SLOT_FRESHNESS_GUARD: u64 = 20;
    /// If the proposer has fewer ready txs than this, admit txs that can become
    /// ready immediately even when total pending is in the overload band.
    const READY_STARVATION_BYPASS_BELOW: usize = 64;

    /// Create a new mempool with the given configuration.
    pub fn new(config: MempoolConfig) -> Self {
        let mempool = Self {
            config,
            state: RwLock::new(PoolState::default()),
            current_slot: Arc::new(AtomicU64::new(0)),
            state_view: None,
            avg_block_txs: AtomicUsize::new(0),
            committed_block_count: AtomicUsize::new(0),
            admission_counter: AtomicU64::new(0),
        };
        mempool.update_metrics();
        mempool
    }

    /// Create a new mempool with a shared current_slot counter.
    pub fn with_slot(config: MempoolConfig, current_slot: Arc<AtomicU64>) -> Self {
        let mempool = Self {
            config,
            state: RwLock::new(PoolState::default()),
            current_slot,
            state_view: None,
            avg_block_txs: AtomicUsize::new(0),
            committed_block_count: AtomicUsize::new(0),
            admission_counter: AtomicU64::new(0),
        };
        mempool.update_metrics();
        mempool
    }

    /// Create a new mempool with a shared current_slot and sharded state view.
    pub fn with_slot_and_state(
        config: MempoolConfig,
        current_slot: Arc<AtomicU64>,
        state: Arc<RwLock<ShardedState>>,
    ) -> Self {
        let mempool = Self {
            config,
            state: RwLock::new(PoolState::default()),
            current_slot,
            state_view: Some(state),
            avg_block_txs: AtomicUsize::new(0),
            committed_block_count: AtomicUsize::new(0),
            admission_counter: AtomicU64::new(0),
        };
        mempool.update_metrics();
        mempool
    }

    /// Compute the canonical transaction hash (SHA-256 of serialized tx).
    pub fn tx_hash(tx: &Transaction) -> [u8; 32] {
        tx.tx_hash()
    }

    /// Validate and insert a transaction. Returns the tx hash.
    pub fn insert(&self, tx: Transaction) -> Result<[u8; 32], MempoolError> {
        self.insert_with_ready_transition(tx)
            .map(|outcome| outcome.tx_hash)
    }

    /// Validate and insert a transaction, reporting whether this insert made
    /// the ready queue transition from empty to non-empty.
    pub fn insert_with_ready_transition(
        &self,
        tx: Transaction,
    ) -> Result<InsertOutcome, MempoolError> {
        self.insert_inner(tx, false, None)
    }

    /// Insert without mempool credential verification and without the Phase 2
    /// skip mark. All other validations (format, slot, nonce, pool limits)
    /// still apply.
    ///
    /// Use this for trusted local paths that skip admission crypto but did not
    /// verify against a specific key (system-built txs, compact-block parking).
    /// Callers that actually ran `verify_credential` should use
    /// `insert_preverified_with_key` so Phase 2 can skip the re-verification.
    pub fn insert_preverified(&self, tx: Transaction) -> Result<InsertOutcome, MempoolError> {
        self.insert_inner(tx, true, None)
    }

    /// Insert a transaction whose credential the caller verified against
    /// `verified_key`, so Phase 2 can skip the re-verification.
    ///
    /// Only callers that actually ran `verify_credential` may pass a key:
    /// the mark makes the proposer skip crypto that every other node still
    /// performs, so marking an unverified transaction diverges state roots.
    pub fn insert_preverified_with_key(
        &self,
        tx: Transaction,
        verified_key: ace_runtime::crypto::sig_algo::TaggedPubkey,
    ) -> Result<InsertOutcome, MempoolError> {
        self.insert_inner(tx, true, Some(verified_key))
    }

    /// Insert a transaction received from relay gossip.
    ///
    /// Full-credential transactions are re-validated locally. Relay-stripped
    /// transactions are admitted only as parked placeholders until the full
    /// credential arrives through tx-fetch or direct relay.
    pub fn insert_relay(&self, tx: Transaction) -> Result<InsertOutcome, MempoolError> {
        let skip_credential = tx.is_credential_stripped();
        self.insert_inner(tx, skip_credential, None)
    }

    fn insert_inner(
        &self,
        mut tx: Transaction,
        skip_credential: bool,
        verified_key: Option<ace_runtime::crypto::sig_algo::TaggedPubkey>,
    ) -> Result<InsertOutcome, MempoolError> {
        TransactionValidator::validate(&tx, self.config.chain_id, self.config.max_tx_bytes)?;
        TransactionValidator::validate_approve_validator(&tx, self.config.founder_id_com)?;
        // ACE Liquid (0x0F) carries its nonce at bytes 2..10. A shorter payload
        // has no nonce to consume, so its failure would cost nothing.
        if tx.payload.first() == Some(&0x0F) && tx.payload.len() < 10 {
            return Err(MempoolError::InvalidFormat(
                "ACE Liquid payload is shorter than opcode, sub-opcode and nonce".into(),
            ));
        }
        let is_equivocation_evidence = is_equivocation_evidence_payload(&tx.payload);
        // Evidence transactions report a past offence, so they carry the slot at
        // which they were built rather than one near the current tip.
        //
        // Tron raw-chain txs bind `domain.slot` to a hash-derived tag
        // (`tron_ace_domain_slot`) for replay/domain binding — not to the ACE
        // tip clock — so the ±100 temporal window does not apply.
        let is_tron_raw = matches!(
            tx.raw_chain.as_ref().map(|r| r.kind),
            Some(RawChainKind::Tron)
        );
        if !is_equivocation_evidence && !is_tron_raw {
            TransactionValidator::validate_slot(&tx, self.current_slot.load(Ordering::Acquire))?;
        }

        let hash = Self::tx_hash(&tx);

        if tx.raw_chain.is_some() && tx.zk_auth.is_some() {
            return Err(MempoolError::ValidationError(
                "raw_chain and zk_auth are mutually exclusive".into(),
            ));
        }
        let sender = tx.attestation.idcom;
        let nonce = sender_sequence_nonce(&tx)?;

        let is_bridge_deposit = ace_defi::is_bridge_deposit_payload(&tx.payload);
        let is_withdrawal_completion = ace_defi::is_withdrawal_completion_payload(&tx.payload);

        let mut pending_bridge_deposit_id = None;
        if is_bridge_deposit {
            pending_bridge_deposit_id = Some(self.validate_bridge_deposit_system_tx(&tx)?);
        } else if is_withdrawal_completion {
            self.validate_withdrawal_completion_system_tx(&tx)?;
        } else if is_equivocation_evidence {
            self.validate_equivocation_evidence_system_tx(&tx)?;
        } else if matches!(
            TransactionOp::decode(&tx.payload),
            Ok(TransactionOp::CreateAccount { .. })
        ) {
            self.validate_create_native_account(&tx)?;
        } else if tx.is_zk_auth() {
            self.validate_zk_auth(&tx)?;
        } else if ace_engine::executor::is_self_authorizing_private_note(&tx.payload) {
            // Transfer/Unshield authorize inside the circuit and settle fees in
            // band — there is no transparent sender account to resolve a key
            // from, and requiring one would deanonymize the spender. Admission
            // still must refuse free junk: decode enforces shape/proof size, and
            // builds without the `stark` verifier reject anonymous spends entirely
            // (except `test-utils` harnesses that exercise reservation logic).
            if tx.attestation.idcom != ace_engine::executor::ANONYMOUS_SPENDER {
                return Err(MempoolError::ValidationError(
                    "a confidential spend must not name a sender".into(),
                ));
            }
            let op = ace_engine::executor::TransactionOp::decode(&tx.payload).map_err(|e| {
                MempoolError::ValidationError(format!("private-note spend decode: {e}"))
            })?;
            let ace_engine::executor::TransactionOp::PrivateNote { op } = op else {
                return Err(MempoolError::ValidationError(
                    "expected private-note spend payload".into(),
                ));
            };
            Self::admit_anonymous_private_note_spend(&op)?;
        } else if !skip_credential {
            if let Some(key) = self.validate_sender_credential(&tx)? {
                tx.mark_local_credential_verified(key);
            }
        } else if tx.is_credential_stripped() {
            // Stripped gossip placeholders skip signature verification, but
            // still require a known sender so unauthenticated junk cannot fill
            // parked slots. Compact-block tx-fetch upgrades remain the path
            // to a proposable full credential.
            self.validate_stripped_sender_exists(&tx)?;
            tx.clear_local_credential_verified();
        } else if let Some(key) = verified_key {
            // Only `insert_preverified_with_key` reaches here: the caller
            // verified the credential against this key.
            tx.mark_local_credential_verified(key);
        } else {
            // Trusted preverify without a verified key (system-built txs such
            // as bridge deposits): no mark, Phase 2 decides on its own.
            tx.clear_local_credential_verified();
        }

        // AR-ACE: originating node inserts a full-credential ML-DSA-44 tx into its
        // own mempool.  Other nodes receive the gossip-stripped version.  If the
        // full-credential variant arrives after the stripped one (race), upgrade the
        // entry in-place so the tx can be proposed with the real signature.
        if !tx.is_credential_stripped() {
            // Peek under a read lock first (cheap) before acquiring write lock.
            let is_upgrade = self
                .state
                .read()
                .pending
                .get(&hash)
                .map(|e| e.is_credential_stripped())
                .unwrap_or(false);
            if is_upgrade {
                let mut pool = self.state.write();
                // Re-check under write lock to avoid TOCTOU.
                if let Some(existing) = pool.pending.get(&hash) {
                    if existing.is_credential_stripped() {
                        let nonce_val = nonce;

                        pool.pending.insert(hash, tx);
                        pool.pending_stripped_txs = pool.pending_stripped_txs.saturating_sub(1);
                        pool.set_tx_state(
                            hash,
                            if nonce_val.is_some() {
                                TxMempoolState::ReadyExecutable
                            } else {
                                TxMempoolState::UnorderedExecutable
                            },
                        );

                        // A nonce gap or a stripped predecessor means this tx
                        // is not proposable yet: keep it in `future` until
                        // promotion finds the lane contiguous.
                        if let Some(nonce_val) = nonce_val {
                            let waits = pool.senders.get(&sender).is_some_and(|lane| {
                                lane.future.contains_key(&nonce_val)
                                    || lane.ready.range(..nonce_val).any(|(_, h)| {
                                        pool.pending
                                            .get(h)
                                            .map_or(false, |entry| entry.is_credential_stripped())
                                    })
                            });
                            if waits {
                                if let Some(lane) = pool.senders.get_mut(&sender) {
                                    lane.ready.remove(&nonce_val);
                                    lane.future.insert(nonce_val, hash);
                                }
                                pool.set_tx_state(hash, TxMempoolState::FutureNonce);
                                self.remove_hash_from_ready_queue(&mut pool, &hash);
                                self.promote_future_ready_locked(&mut pool, sender);
                                return Ok(InsertOutcome {
                                    tx_hash: hash,
                                    became_ready: false,
                                });
                            }
                        }

                        // Fix Zombie Upgrade: Re-insert into lane.ready if it was demoted by drain_batch
                        if let Some(nonce_val) = nonce_val {
                            let lane = pool.senders.entry(sender).or_insert_with(|| SenderLane {
                                onchain_nonce: self.sender_onchain_nonce(sender),
                                ..SenderLane::default()
                            });
                            lane.ready.insert(nonce_val, hash);
                            self.promote_future_ready_locked(&mut pool, sender);
                        } else {
                            let lane = pool.senders.entry(sender).or_default();
                            lane.unordered.insert(hash);
                        }

                        // Re-admit to the ready set in case this tx was demoted by
                        // drain_batch while it was still stripped.  enqueue_ready_hash_locked
                        // is idempotent (no-op if already present).
                        self.enqueue_ready_hash_locked(&mut pool, hash);
                        return Ok(InsertOutcome {
                            tx_hash: hash,
                            became_ready: false,
                        });
                    }
                    // Was concurrently upgraded — treat as duplicate.
                    return Err(MempoolError::DuplicateTransaction(hash));
                }
                // Entry was removed (committed) between the read and write lock — fall through.
            }
        }

        let chain_nonce = self.sender_onchain_nonce(sender);

        let mut pool = self.state.write();
        self.sync_sender_lane_to_chain_locked(&mut pool, sender, chain_nonce);
        let was_ready_empty = pool.ready_members.is_empty();

        if let Some(_existing) = pool.pending.get(&hash) {
            return Err(MempoolError::DuplicateTransaction(hash));
        }
        self.validate_pending_private_note_reservations_locked(&pool, &tx)?;
        if pool.pending.len() >= self.config.max_size {
            return Err(MempoolError::PoolFull {
                max: self.config.max_size,
            });
        }
        let lane_next_nonce = pool
            .senders
            .get(&sender)
            .map(SenderLane::next_expected_nonce)
            .unwrap_or(chain_nonce);
        let would_be_ready = nonce.is_some_and(|nonce_val| nonce_val == lane_next_nonce);
        let is_gap_fill = nonce.is_some_and(|nonce_val| {
            pool.senders
                .get(&sender)
                .is_some_and(|lane| lane.ready.is_empty() && !lane.future.is_empty())
                && nonce_val == lane_next_nonce
        });
        let ready_starved = pool.ready_members.len() < Self::READY_STARVATION_BYPASS_BELOW;
        if !(is_gap_fill || (ready_starved && would_be_ready)) {
            if let Some(err) = self.admission_overload_error(pool.pending.len()) {
                return Err(err);
            }
        }

        self.insert_validated_and_reserve_locked(
            &mut pool,
            tx,
            hash,
            sender,
            nonce,
            chain_nonce,
            pending_bridge_deposit_id,
            false,
        )?;

        self.update_metrics_locked(&pool);
        Ok(InsertOutcome {
            tx_hash: hash,
            became_ready: was_ready_empty && !pool.ready_members.is_empty(),
        })
    }

    /// Gate anonymous private-note spends at admission.
    ///
    /// Shape/proof-size checks already ran via decode. Builds without a real
    /// STARK verifier must not park anonymous spends that can only fail (for
    /// free) at execution — that is a mempool griefing vector. `test-utils`
    /// keeps the old reservation-only path for unit tests.
    fn admit_anonymous_private_note_spend(op: &PrivateNoteOp) -> Result<(), MempoolError> {
        #[cfg(feature = "stark")]
        {
            // Proof bytes are present and sized; full STARK verify still happens
            // at execution against the live note root. Per-tx size is enforced
            // by decode; pool-wide anonymous caps are enforced under the write
            // lock in `insert_validated_locked`.
            let _ = op;
            Ok(())
        }
        #[cfg(all(not(feature = "stark"), feature = "test-utils"))]
        {
            let _ = op;
            Ok(())
        }
        #[cfg(all(not(feature = "stark"), not(feature = "test-utils")))]
        {
            let _ = op;
            Err(MempoolError::ValidationError(
                "anonymous private-note spends require a stark-enabled mempool; \
                 refusing free fail-closed junk admission"
                    .into(),
            ))
        }
    }

    fn release_anonymous_private_note_locked(pool: &mut PoolState, tx: &Transaction) {
        let Some(proof_bytes) = anonymous_private_note_proof_bytes(tx) else {
            return;
        };
        pool.anonymous_private_note_txs = pool.anonymous_private_note_txs.saturating_sub(1);
        pool.anonymous_private_note_proof_bytes = pool
            .anonymous_private_note_proof_bytes
            .saturating_sub(proof_bytes);
    }

    fn reserve_private_note_sets(
        reserved_nullifiers: &mut HashSet<[u8; 32]>,
        reserved_commitments: &mut HashSet<[u8; 32]>,
        tx: &Transaction,
    ) {
        let Ok(TransactionOp::PrivateNote { op }) = TransactionOp::decode(&tx.payload) else {
            return;
        };
        let (nullifiers, commitments) = private_note_reservations(&op);
        reserved_nullifiers.extend(nullifiers);
        reserved_commitments.extend(commitments);
    }

    fn release_private_note_reservations_locked(pool: &mut PoolState, tx: &Transaction) {
        let Ok(TransactionOp::PrivateNote { op }) = TransactionOp::decode(&tx.payload) else {
            return;
        };
        let (nullifiers, commitments) = private_note_reservations(&op);
        for nf in nullifiers {
            pool.reserved_nullifiers.remove(&nf);
        }
        for cm in commitments {
            pool.reserved_commitments.remove(&cm);
        }
    }

    fn release_pending_effects_locked(pool: &mut PoolState, hash: &[u8; 32], tx: &Transaction) {
        Self::release_anonymous_private_note_locked(pool, tx);
        Self::release_private_note_reservations_locked(pool, tx);
        if let Some(zk_auth) = tx.zk_auth.as_ref() {
            pool.pending_zk_replays.remove(&zk_auth.rp_com);
        }
        if let Some(deposit_id) = pool.pending_bridge_deposit_by_tx.remove(hash) {
            pool.pending_bridge_deposits.remove(&deposit_id);
        }
        if is_evidence_payload(&tx.payload) {
            pool.pending_evidence_txs = pool.pending_evidence_txs.saturating_sub(1);
        }
        if tx.is_credential_stripped() {
            pool.pending_stripped_txs = pool.pending_stripped_txs.saturating_sub(1);
        }
        pool.slot_free_entry_slots.remove(hash);
    }

    fn bridge_deposit_id(tx: &Transaction) -> Option<[u8; 32]> {
        if !ace_defi::is_bridge_deposit_payload(&tx.payload) {
            return None;
        }
        ace_defi::decode_signed_deposit_payload(&tx.payload)
            .ok()
            .map(|signed| signed.deposit.deposit_id)
    }

    /// Reserve private-note nullifiers and commitments atomically with mempool
    /// insertion.  The caller holds `PoolState`'s write lock, so a conflicting
    /// admission cannot race this check; removal releases the reservation by
    /// dropping the pending side effects.
    fn validate_pending_private_note_reservations_locked(
        &self,
        pool: &PoolState,
        candidate: &Transaction,
    ) -> Result<(), MempoolError> {
        let Ok(TransactionOp::PrivateNote { op: candidate_op }) =
            TransactionOp::decode(&candidate.payload)
        else {
            return Ok(());
        };
        let (candidate_nullifiers, candidate_commitments) =
            private_note_reservations(&candidate_op);
        if candidate_nullifiers.is_empty() && candidate_commitments.is_empty() {
            return Ok(());
        }
        if candidate_nullifiers
            .iter()
            .any(|value| pool.reserved_nullifiers.contains(value))
        {
            return Err(MempoolError::ValidationError(
                "private-note nullifier is already reserved by a pending transaction".into(),
            ));
        }
        if candidate_commitments
            .iter()
            .any(|value| pool.reserved_commitments.contains(value))
        {
            return Err(MempoolError::ValidationError(
                "private-note commitment is already reserved by a pending transaction".into(),
            ));
        }
        Ok(())
    }

    fn validate_sender_credential(
        &self,
        tx: &Transaction,
    ) -> Result<Option<ace_runtime::crypto::sig_algo::TaggedPubkey>, MempoolError> {
        let Some(state) = &self.state_view else {
            #[cfg(feature = "test-utils")]
            return Ok(None);
            #[cfg(not(feature = "test-utils"))]
            return Err(MempoolError::ValidationError(
                "mempool state not configured — cannot validate credentials".into(),
            ));
        };

        if let Some(raw_chain) = &tx.raw_chain {
            let state_guard = state.read();
            let state_tree = state_guard.default_shard();
            match raw_chain.kind {
                RawChainKind::Evm => {
                    let (signer, chain_id) =
                        verify_raw_evm_recover_signer_and_chain_id(&raw_chain.raw_bytes)
                            .map_err(|e| MempoolError::InvalidFormat(e.to_string()))?;
                    if chain_id != tx.attestation.domain.chain_id as u64 {
                        return Err(MempoolError::InvalidChainId {
                            expected: tx.attestation.domain.chain_id,
                            got: chain_id.try_into().unwrap_or(u32::MAX),
                        });
                    }
                    let expected_idcom = legacy_idcom_evm(&signer);
                    if tx.attestation.idcom != expected_idcom {
                        return Err(MempoolError::InvalidCredential(tx.attestation.idcom));
                    }
                    let expected_payload = canonical_evm_payload_from_raw(
                        &raw_chain.raw_bytes,
                        ace_runtime::config::rules_2026_11_20_active(&tx.attestation.domain),
                    )
                        .map_err(|e| MempoolError::InvalidFormat(e.to_string()))?;
                    if tx.payload != expected_payload {
                        return Err(MempoolError::InvalidFormat(
                            "evm raw payload does not match canonical reconstruction".into(),
                        ));
                    }
                }
                RawChainKind::Solana => {
                    let current_slot = self.current_slot.load(Ordering::Relaxed);
                    let verified = verify_raw_solana_transfer_against_state(
                        state_tree,
                        &raw_chain.raw_bytes,
                        self.config.chain_id,
                        current_slot,
                    )
                    .map_err(|e| MempoolError::InvalidFormat(e.to_string()))?;
                    if tx.attestation.idcom != verified.sender_idcom {
                        return Err(MempoolError::InvalidCredential(tx.attestation.idcom));
                    }
                    if tx.payload != verified.canonical_payload {
                        return Err(MempoolError::InvalidFormat(
                            "solana raw payload does not match canonical reconstruction".into(),
                        ));
                    }
                    if tx.attestation.domain.slot as u64 != verified.recent_slot {
                        return Err(MempoolError::InvalidFormat(
                            "solana attestation slot does not match recent blockhash slot".into(),
                        ));
                    }
                }
                RawChainKind::Btc => {
                    let verified = verify_raw_btc_against_state(state_tree, &raw_chain.raw_bytes)
                        .map_err(|e| MempoolError::InvalidFormat(e.to_string()))?;
                    if tx.attestation.idcom != verified.sender_idcom {
                        return Err(MempoolError::InvalidCredential(tx.attestation.idcom));
                    }
                    if tx.payload != verified.payload {
                        return Err(MempoolError::InvalidFormat(
                            "btc raw payload does not match canonical reconstruction".into(),
                        ));
                    }
                }
                RawChainKind::Tron => {
                    let verified = verify_raw_tron_against_state(state_tree, &raw_chain.raw_bytes)
                        .map_err(|e| MempoolError::InvalidFormat(e.to_string()))?;
                    if tx.attestation.idcom != verified.sender_idcom {
                        return Err(MempoolError::InvalidCredential(tx.attestation.idcom));
                    }
                    if tx.payload != verified.canonical_payload {
                        return Err(MempoolError::InvalidFormat(
                            "tron raw payload does not match canonical reconstruction".into(),
                        ));
                    }
                    if tx.attestation.domain.slot != verified.domain_slot {
                        return Err(MempoolError::InvalidFormat(
                            "tron attestation slot does not match canonical ACE domain slot".into(),
                        ));
                    }
                }
            }
            return Ok(None);
        }

        let sender = AccountId::from_bytes(tx.attestation.idcom);
        let state_guard = state.read();

        let auth_pubkey = match (state_guard.get(&sender), TransactionOp::decode(&tx.payload)) {
            (
                Some(account),
                Ok(op @ TransactionOp::SetAuthPubkey { .. })
                | Ok(op @ TransactionOp::AddAuthKey { .. }),
            ) => {
                let sig_alg = tx.attestation.credential.algorithm;
                credential_verify_pubkey(account, sender, &op, sig_alg)
                    .map_err(|_| MempoolError::InvalidCredential(sender.0))?
            }
            (Some(account), Ok(op)) => {
                let sig_alg = tx.attestation.credential.algorithm;
                credential_verify_pubkey(account, sender, &op, sig_alg)
                    .unwrap_or_else(|_| account.auth_pubkey.clone())
            }
            (Some(account), Err(_)) => {
                let sig_alg = tx.attestation.credential.algorithm;
                account
                    .auth_key_for_algorithm(sig_alg)
                    .unwrap_or(&account.auth_pubkey)
                    .clone()
            }
            // No `CreateAccount` bootstrap: an account that does not exist has no
            // balance, so it cannot pay the transaction fee. Admitting it here
            // would let anyone fill the pool — and then permanent state — for
            // free. Accounts come into existence by being funded.
            _ => return Err(MempoolError::UnknownSender(sender.0)),
        };
        // Verify without the state lock: holding a read guard through a
        // post-quantum verify (hundreds of µs) under concurrent RPC admission
        // stalls every writer, including block commit.
        drop(state_guard);

        if !Self::verify_credential_timed(&tx.attestation, &tx.payload, &auth_pubkey) {
            return Err(MempoolError::InvalidCredential(sender.0));
        }
        Ok(Some(auth_pubkey))
    }

    /// Time a successful `verify_credential` (not a cache skip or failed sig).
    /// `stage` is `admit` here; RPC submit and block execution record the same
    /// histogram under their own stage so the three paths stay separable.
    fn verify_credential_timed(
        attestation: &ace_runtime::types::Attestation,
        payload: &[u8],
        auth_pubkey: &ace_runtime::crypto::TaggedPubkey,
    ) -> bool {
        let start = Instant::now();
        let ok = verify_credential(attestation, payload, auth_pubkey);
        if ok {
            let elapsed = start.elapsed();
            let algo = auth_pubkey.algorithm.metric_label();
            counter!("ace_tx_verify_calls_total", "algo" => algo, "stage" => "admit").increment(1);
            counter!("ace_tx_verify_us_total", "algo" => algo, "stage" => "admit")
                .increment(u64::try_from(elapsed.as_micros()).unwrap_or(u64::MAX));
            histogram!("ace_tx_verify_seconds", "algo" => algo, "stage" => "admit")
                .record(elapsed.as_secs_f64());
        }
        ok
    }

    /// Cheap admission gate for gossip-stripped ML-DSA placeholders.
    ///
    /// Signature verification is skipped (the credential is empty by design),
    /// but the sender account must already exist — otherwise anyone can park
    /// unauthenticated junk up to per-sender watermarks.
    fn validate_stripped_sender_exists(&self, tx: &Transaction) -> Result<(), MempoolError> {
        let Some(state) = &self.state_view else {
            #[cfg(feature = "test-utils")]
            return Ok(());
            #[cfg(not(feature = "test-utils"))]
            return Err(MempoolError::ValidationError(
                "mempool state not configured — cannot validate stripped sender".into(),
            ));
        };
        let sender = AccountId::from_bytes(tx.attestation.idcom);
        let state_guard = state.read();
        let Some(account) = state_guard.get(&sender) else {
            return Err(MempoolError::UnknownSender(sender.0));
        };
        // A placeholder for an algorithm the sender holds no key for can never
        // be upgraded to a valid credential. Re-keying ops may introduce one.
        let rekey = matches!(
            TransactionOp::decode(&tx.payload),
            Ok(TransactionOp::SetAuthPubkey { .. }) | Ok(TransactionOp::AddAuthKey { .. })
        );
        if !rekey
            && account
                .auth_key_for_algorithm(tx.attestation.credential.algorithm)
                .is_none()
        {
            return Err(MempoolError::InvalidCredential(sender.0));
        }
        Ok(())
    }

    fn validate_bridge_deposit_system_tx(&self, tx: &Transaction) -> Result<[u8; 32], MempoolError> {
        let Some(state) = &self.state_view else {
            return Err(MempoolError::ValidationError(
                "mempool state not configured — cannot validate bridge deposit".into(),
            ));
        };
        let signed = ace_defi::decode_signed_deposit_payload(&tx.payload)
            .map_err(|e| MempoolError::ValidationError(e.to_string()))?;
        let expected_idcom = ace_defi::bridge_deposit_tx_idcom(&signed);
        if tx.attestation.idcom != expected_idcom {
            return Err(MempoolError::ValidationError(
                "bridge deposit idcom does not match relayer pubkey".into(),
            ));
        }
        let state_guard = state.read();
        // A relayer-signed deposit stays valid forever and the outer transaction carries no credential, so anyone
        // can re-wrap it with a fresh slot. Execution rejects a processed deposit without charging a fee, which
        // would make every replay free. Refuse it here, before signature work and before it takes mempool space.
        if ace_defi::is_deposit_processed(state_guard.default_shard(), &signed.deposit.deposit_id) {
            return Err(MempoolError::ValidationError(format!(
                "bridge deposit {} is already processed",
                hex::encode(signed.deposit.deposit_id)
            )));
        }
        ace_defi::verify_signed_deposit_against_state(state_guard.default_shard(), &signed)
            .map_err(|e| MempoolError::ValidationError(e.to_string()))?;
        Ok(signed.deposit.deposit_id)
    }

    fn validate_withdrawal_completion_system_tx(
        &self,
        tx: &Transaction,
    ) -> Result<(), MempoolError> {
        let Some(state) = &self.state_view else {
            return Err(MempoolError::ValidationError(
                "mempool state not configured — cannot validate withdrawal completion".into(),
            ));
        };
        let completion = ace_defi::decode_withdrawal_completion_payload(&tx.payload)
            .map_err(|e| MempoolError::ValidationError(e.to_string()))?;
        let expected_idcom = ace_defi::withdrawal_completion_tx_idcom(&completion);
        if tx.attestation.idcom != expected_idcom {
            return Err(MempoolError::ValidationError(
                "withdrawal completion idcom does not match relayer pubkey".into(),
            ));
        }
        let state_guard = state.read();
        ace_defi::verify_withdrawal_completion_against_state(
            state_guard.default_shard(),
            &completion,
        )
        .map_err(|e| MempoolError::ValidationError(e.to_string()))
    }

    /// Structural admission check for equivocation evidence.
    ///
    /// Only decodability and the idcom binding are checked here: verifying the
    /// two vote signatures needs the validator set, which the mempool does not
    /// hold, and that check belongs in block execution anyway — that is the
    /// path whose verdict has to be identical on every node.
    fn validate_equivocation_evidence_system_tx(
        &self,
        tx: &Transaction,
    ) -> Result<(), MempoolError> {
        let proof = decode_equivocation_evidence_payload(&tx.payload)
            .map_err(MempoolError::ValidationError)?;
        if self.config.chain_id != 0 && proof.chain_id != self.config.chain_id {
            return Err(MempoolError::ValidationError(
                "equivocation evidence is for a different chain".into(),
            ));
        }
        let expected_idcom = equivocation_evidence_tx_idcom(&proof);
        if tx.attestation.idcom != expected_idcom {
            return Err(MempoolError::ValidationError(
                "equivocation evidence idcom does not match proof".into(),
            ));
        }
        Ok(())
    }

    fn validate_create_native_account(&self, tx: &Transaction) -> Result<(), MempoolError> {
        let op = TransactionOp::decode(&tx.payload)
            .map_err(|e| MempoolError::ValidationError(format!("CreateAccount decode: {e}")))?;
        let TransactionOp::CreateAccount { id_com, .. } = op else {
            return Err(MempoolError::ValidationError(
                "expected CreateAccount payload".into(),
            ));
        };
        self.validate_sender_credential(tx)?;
        let Some(zk_auth) = tx.zk_auth.as_ref() else {
            return Err(MempoolError::ValidationError(
                "CreateAccount requires a ZK-ACE identity proof".into(),
            ));
        };
        let Some(state) = &self.state_view else {
            #[cfg(feature = "test-utils")]
            {
                return Ok(());
            }
            #[cfg(not(feature = "test-utils"))]
            return Err(MempoolError::ValidationError(
                "mempool state not configured — cannot validate CreateAccount".into(),
            ));
        };
        // Pool lock before the state lock, never nested inside it: every other
        // path takes them in that order.
        if self.state.read().pending_zk_replays.contains(&zk_auth.rp_com) {
            return Err(MempoolError::ValidationError(
                "ZK-ACE replay commitment already pending".into(),
            ));
        }
        let state_guard = state.read();
        if state_guard.get(&id_com).is_some() {
            return Err(MempoolError::ValidationError(
                "CreateAccount target already exists".into(),
            ));
        }
        ace_runtime::crypto::verify_zk_auth_for_idcom(tx, zk_auth, id_com.0)
            .map_err(|e| MempoolError::ValidationError(format!("ZK-ACE: {e}")))?;
        let replay_guard = StateReplayGuard::new(state_guard.default_shard());
        replay_guard.check(tx, zk_auth)
    }

    /// Validate a ZK-ACE authorization proof on mempool admission.
    ///
    /// This is the fast path: Circle STARK verification is ~sub-ms and the same
    /// cost regardless of whether the underlying key is Ed25519 or ML-DSA-44.
    fn validate_zk_auth(&self, tx: &Transaction) -> Result<(), MempoolError> {
        let Some(zk_auth) = tx.zk_auth.as_ref() else {
            return Err(MempoolError::ValidationError(
                "tx.is_zk_auth() true but zk_auth field is None".into(),
            ));
        };

        // Keep admission aligned with NVm/executor.  A valid proof is not by
        // itself sufficient: only native operations that consume `rp_com` may
        // use ZK authorization.  Without this check, a peer could park a
        // correctly proved but execution-invalid transaction in the pool.
        let op = TransactionOp::decode(&tx.payload)
            .map_err(|e| MempoolError::ValidationError(format!("ZK-ACE payload decode: {e}")))?;
        if !ace_engine::zk_identity_authorizes(&op) {
            return Err(MempoolError::ValidationError(
                "ZK-ACE authorization is not permitted for this opcode".into(),
            ));
        }

        if self.state.read().pending_zk_replays.contains(&zk_auth.rp_com) {
            return Err(MempoolError::ValidationError(
                "ZK-ACE replay commitment already pending".into(),
            ));
        }

        let Some(state) = &self.state_view else {
            #[cfg(feature = "test-utils")]
            return Ok(());
            #[cfg(not(feature = "test-utils"))]
            return Err(MempoolError::ValidationError(
                "mempool state not configured — cannot validate ZK replay registry".into(),
            ));
        };

        let state_guard = state.read();
        let sender = AccountId::from_bytes(tx.attestation.idcom);
        if state_guard.get(&sender).is_none() {
            // CreateAccount cannot pay its own fee, and all other authorized
            // ZK operations require an account to execute.  Rejecting here
            // prevents P2P peers from occupying the pool with transactions
            // that fee charging will inevitably reject.
            return Err(MempoolError::UnknownSender(sender.0));
        }
        let replay_guard = StateReplayGuard::new(state_guard.default_shard());
        verify_zk_authorization(tx, &replay_guard)
    }

    /// Remove a transaction by hash. Returns the transaction if found.
    pub fn remove(&self, tx_hash: &[u8; 32]) -> Option<Transaction> {
        let mut pool = self.state.write();
        let removed = self.remove_locked(&mut pool, tx_hash);
        if removed.is_some() {
            self.update_metrics_locked(&pool);
        }
        removed
    }

    /// Remove many transactions under one write lock; metrics update once at the end.
    ///
    /// Returns how many hashes were present and removed.
    pub fn remove_many(&self, tx_hashes: &[[u8; 32]]) -> usize {
        if tx_hashes.is_empty() {
            return 0;
        }
        let mut pool = self.state.write();
        let mut removed = 0usize;
        for tx_hash in tx_hashes {
            if self.remove_locked(&mut pool, tx_hash).is_some() {
                removed += 1;
            }
        }
        if removed > 0 {
            self.update_metrics_locked(&pool);
        }
        removed
    }

    fn remove_locked(&self, pool: &mut PoolState, tx_hash: &[u8; 32]) -> Option<Transaction> {
        let removed = pool.pending.remove(tx_hash)?;
        Self::release_pending_effects_locked(pool, tx_hash, &removed);
        pool.clear_tx_state(tx_hash);
        self.remove_from_sender_lane_locked(pool, &removed, tx_hash);
        self.remove_hash_from_ready_queue(pool, tx_hash);
        self.sync_sender_lane_to_chain_locked(
            pool,
            removed.attestation.idcom,
            self.sender_onchain_nonce(removed.attestation.idcom),
        );
        Some(removed)
    }

    /// Check whether a transaction is in the mempool.
    pub fn contains(&self, tx_hash: &[u8; 32]) -> bool {
        self.state.read().pending.contains_key(tx_hash)
    }

    /// Get a transaction by hash.
    pub fn get(&self, tx_hash: &[u8; 32]) -> Option<Transaction> {
        self.state.read().pending.get(tx_hash).cloned()
    }

    /// Snapshot all pending transactions, including future nonces.
    pub fn pending_transactions(&self) -> Vec<Transaction> {
        self.state.read().pending.values().cloned().collect()
    }

    /// Drop every entry and protocol-level reservation after the authoritative
    /// chain state is replaced by state sync. Cached nonce lanes and replay
    /// reservations are derived from the old state and must not survive it.
    pub fn clear_after_state_sync(&self) {
        let mut pool = self.state.write();
        *pool = PoolState::default();
        self.update_metrics_locked(&pool);
    }

    /// Admit an envelope to the encrypted mempool (threshold encryption design
    /// 6). The caller has checked its credential, `committee_root`, size
    /// bucket and entry count and computed its inclusion `fee`;
    /// this checks what depends on the pool: the envelope's nonce is exactly
    /// the payer's next nonce after the account nonce, pending plaintext
    /// transactions, envelopes and transactions drained into an uncommitted
    /// proposal, with no gap, no
    /// pending item holds the same `(payer, nonce)`, the payer's
    /// reserved inclusion fees including this one fit its balance, and
    /// the per-payer and total-byte limits. Returns the `env_hash`.
    pub fn insert_envelope(
        &self,
        envelope: EncryptedEnvelope,
        fee: u64,
        limits: EnvelopeLimits,
    ) -> Result<[u8; 32], MempoolError> {
        let hash = envelope.env_hash();
        let payer = envelope.envelope.header.payer;
        let nonce = envelope.envelope.header.nonce;
        let bytes = envelope.encoded_len();
        let (chain_nonce, balance) = self.sender_nonce_and_balance(payer);

        let mut pool = self.state.write();
        self.sync_sender_lane_to_chain_locked(&mut pool, payer, chain_nonce);
        if pool.envelopes.contains_key(&hash) {
            return Err(MempoolError::DuplicateTransaction(hash));
        }
        // The envelope is authenticated, so it displaces a stripped placeholder on its
        // nonce exactly as a verified plaintext transaction does.
        self.evict_stripped_placeholder_locked(&mut pool, payer, nonce);
        if pool.envelope_bytes.saturating_add(bytes) > limits.max_total_bytes {
            return Err(MempoolError::EncryptedMempoolFull {
                max_bytes: limits.max_total_bytes,
            });
        }
        let (expected, reserved) = match pool.senders.get(&payer) {
            Some(lane) => {
                if lane.encrypted.len() >= limits.max_pending_per_payer {
                    return Err(MempoolError::PayerEnvelopeLimit {
                        payer,
                        max: limits.max_pending_per_payer,
                    });
                }
                if lane.total_count() >= MAX_TXS_PER_SENDER {
                    return Err(MempoolError::PoolFull {
                        max: MAX_TXS_PER_SENDER,
                    });
                }
                if lane.ready.contains_key(&nonce)
                    || lane.future.contains_key(&nonce)
                    || lane.encrypted.contains_key(&nonce)
                {
                    return Err(MempoolError::SenderNonceConflict {
                        sender: payer,
                        nonce,
                    });
                }
                let reserved = lane
                    .encrypted
                    .values()
                    .filter_map(|h| pool.envelopes.get(h))
                    .fold(0u64, |sum, e| sum.saturating_add(e.fee));
                (lane.next_sequence_nonce(), reserved)
            }
            None => (chain_nonce, 0),
        };
        if nonce < expected {
            return Err(MempoolError::StaleNonce {
                sender: payer,
                expected,
                got: nonce,
            });
        }
        if nonce > expected {
            return Err(MempoolError::FutureNonceGap {
                sender: payer,
                expected,
                got: nonce,
                max_gap: 0,
            });
        }
        if reserved.saturating_add(fee) > balance {
            return Err(MempoolError::InsufficientEnvelopeBalance {
                balance,
                reserved,
                fee,
            });
        }
        let lane = pool.senders.entry(payer).or_insert_with(|| SenderLane {
            onchain_nonce: chain_nonce,
            ..SenderLane::default()
        });
        lane.encrypted.insert(nonce, hash);
        let seq = pool.next_envelope_seq;
        pool.next_envelope_seq += 1;
        pool.envelopes.insert(
            hash,
            PendingEnvelope {
                envelope,
                fee,
                bytes,
                seq,
            },
        );
        pool.envelope_bytes += bytes;
        // A plaintext transaction waiting on this nonce can now follow it.
        self.promote_future_ready_locked(&mut pool, payer);
        self.update_metrics_locked(&pool);
        Ok(hash)
    }

    /// Number of envelopes in the encrypted mempool and the sum of their
    /// encoded sizes.
    pub fn envelope_stats(&self) -> (usize, usize) {
        let pool = self.state.read();
        (pool.envelopes.len(), pool.envelope_bytes)
    }

    /// Whether the encrypted mempool holds the envelope with this `env_hash`.
    pub fn contains_envelope(&self, env_hash: &[u8; 32]) -> bool {
        self.state.read().envelopes.contains_key(env_hash)
    }

    /// The envelope with this `env_hash`, for compact-block reconstruction.
    pub fn get_envelope(&self, env_hash: &[u8; 32]) -> Option<EncryptedEnvelope> {
        self.state.read().envelopes.get(env_hash).map(|e| e.envelope.clone())
    }

    /// Snapshot of the encrypted mempool in admission order across payers,
    /// each payer's envelopes in nonce order: an envelope ranks at the latest
    /// admission among its payer's envelopes up to its nonce, so it never
    /// precedes a lower nonce of its payer.
    pub fn pending_envelopes(&self) -> Vec<EncryptedEnvelope> {
        let pool = self.state.read();
        let mut ranked: Vec<(u64, u64, &PendingEnvelope)> = Vec::with_capacity(pool.envelopes.len());
        for lane in pool.senders.values() {
            let mut rank = 0u64;
            for (&nonce, hash) in &lane.encrypted {
                if let Some(entry) = pool.envelopes.get(hash) {
                    rank = rank.max(entry.seq);
                    ranked.push((rank, nonce, entry));
                }
            }
        }
        ranked.sort_by_key(|&(rank, nonce, _)| (rank, nonce));
        ranked.into_iter().map(|(_, _, e)| e.envelope.clone()).collect()
    }

    /// Evict every envelope whose `committee_root` is not `committee_root`,
    /// after the committee changed. Returns the evicted
    /// `env_hash`es; the wallets re-encrypt.
    pub fn evict_envelopes_outside_committee(&self, committee_root: &[u8; 32]) -> Vec<[u8; 32]> {
        let mut pool = self.state.write();
        let stale: Vec<[u8; 32]> = pool
            .envelopes
            .iter()
            .filter(|(_, e)| e.envelope.envelope.header.committee_root != *committee_root)
            .map(|(hash, _)| *hash)
            .collect();
        let mut evicted = Vec::new();
        for hash in stale {
            evicted.extend(self.remove_envelope_locked(&mut pool, &hash));
        }
        self.update_metrics_locked(&pool);
        evicted
    }

    /// After a block: drop envelopes whose nonce the chain consumed, drop
    /// envelopes whose credential no longer matches the payer's account key,
    /// then for each payer evict envelopes from the highest nonce down while
    /// its reserved inclusion fees exceed its balance.
    /// Returns the evicted `env_hash`es. A credential rejection removes that
    /// envelope and every later one of the payer, which can no longer continue
    /// the nonce sequence.
    pub fn reconcile_envelopes(&self) -> Vec<[u8; 32]> {
        let payers: Vec<[u8; 32]> = {
            let pool = self.state.read();
            pool.senders
                .iter()
                .filter(|(_, lane)| !lane.encrypted.is_empty())
                .map(|(payer, _)| *payer)
                .collect()
        };
        let views: Vec<([u8; 32], u64, u64, Vec<[u8; 32]>)> = payers
            .into_iter()
            .map(|payer| {
                let (nonce, balance) = self.sender_nonce_and_balance(payer);
                let rejected = self.envelopes_rejected_by_account_key(payer);
                (payer, nonce, balance, rejected)
            })
            .collect();
        let mut pool = self.state.write();
        let mut evicted = Vec::new();
        for (payer, chain_nonce, balance, rejected) in views {
            self.sync_sender_lane_to_chain_locked(&mut pool, payer, chain_nonce);
            for hash in rejected {
                evicted.extend(self.remove_envelope_locked(&mut pool, &hash));
            }
            loop {
                let Some(lane) = pool.senders.get(&payer) else {
                    break;
                };
                let reserved = lane
                    .encrypted
                    .values()
                    .filter_map(|h| pool.envelopes.get(h))
                    .fold(0u64, |sum, e| sum.saturating_add(e.fee));
                if reserved <= balance {
                    break;
                }
                let Some((_, highest)) = lane.encrypted.last_key_value() else {
                    break;
                };
                let highest = *highest;
                evicted.extend(self.remove_envelope_locked(&mut pool, &highest));
            }
        }
        self.update_metrics_locked(&pool);
        evicted
    }

    /// Envelopes of `payer` whose credential is not the account's current key.
    /// Inclusion skips those (`credential_matches`) and would otherwise leave
    /// them sitting on the nonce after a key rotation. No state view means
    /// the pool cannot see the key, so nothing is rejected here.
    fn envelopes_rejected_by_account_key(&self, payer: [u8; 32]) -> Vec<[u8; 32]> {
        let Some(state_view) = &self.state_view else {
            return Vec::new();
        };
        let account = state_view
            .read()
            .get(&AccountId::from_bytes(payer))
            .cloned();
        let pool = self.state.read();
        let Some(lane) = pool.senders.get(&payer) else {
            return Vec::new();
        };
        lane.encrypted
            .values()
            .filter(|hash| {
                pool.envelopes.get(*hash).is_some_and(|entry| {
                    !account.as_ref().is_some_and(|account| {
                        envelope_credential_matches(account, &entry.envelope)
                    })
                })
            })
            .copied()
            .collect()
    }

    /// Remove an envelope and every later envelope of its payer, which can no
    /// longer be included in nonce order. Plaintext transactions above the
    /// removed nonce wait in `future` until the nonce is filled again.
    fn remove_envelope_locked(&self, pool: &mut PoolState, env_hash: &[u8; 32]) -> Vec<[u8; 32]> {
        let Some(entry) = pool.envelopes.get(env_hash) else {
            return Vec::new();
        };
        let payer = entry.envelope.envelope.header.payer;
        let nonce = entry.envelope.envelope.header.nonce;
        let Some(lane) = pool.senders.get_mut(&payer) else {
            return Vec::new();
        };
        let removed: Vec<[u8; 32]> = lane.encrypted.split_off(&nonce).into_values().collect();
        let demoted_tail = lane.ready.split_off(&nonce);
        let demoted: Vec<[u8; 32]> = demoted_tail.values().copied().collect();
        lane.future.extend(demoted_tail);
        for hash in &removed {
            if let Some(e) = pool.envelopes.remove(hash) {
                pool.envelope_bytes -= e.bytes;
            }
        }
        for hash in &demoted {
            pool.set_tx_state(*hash, TxMempoolState::FutureNonce);
            self.remove_hash_from_ready_queue(pool, hash);
        }
        if pool.senders.get(&payer).is_some_and(SenderLane::is_empty) {
            pool.senders.remove(&payer);
        }
        removed
    }

    fn sender_nonce_and_balance(&self, sender: [u8; 32]) -> (u64, u64) {
        let Some(state) = &self.state_view else {
            return (0, 0);
        };
        state
            .read()
            .get(&AccountId::from_bytes(sender))
            .map_or((0, 0), |account| (account.nonce, account.balance))
    }

    /// Snapshot only the ready transactions visible to block production.
    pub fn ready_transactions(&self) -> Vec<Transaction> {
        let mut pool = self.state.write();
        self.compact_ready_queue_locked(&mut pool);
        self.update_metrics_locked(&pool);
        pool.ready_queue
            .iter()
            .filter(|hash| pool.ready_members.contains(*hash))
            .filter_map(|hash| pool.pending.get(hash).cloned())
            .filter(|tx| !tx.is_credential_stripped())
            .collect()
    }

    /// Evict stale future-only lanes whose gap-filling nonce never arrived.
    ///
    /// Stripped relay placeholders are protocol-level parked entries and are
    /// intentionally not reclaimed here; they remain available for tx-fetch
    /// upgrade or until the nonce advances on chain.
    ///
    /// Called periodically from the consensus loop.  After eviction, sender lanes
    /// are re-synced so any remaining txs resume normal processing immediately.
    pub fn evict_stale_future_txs(&self) {
        let mut pool = self.state.write();
        self.compact_ready_queue_locked(&mut pool);

        let senders: Vec<[u8; 32]> = pool.senders.keys().copied().collect();
        let mut future_only_evict_budget = Self::FUTURE_ONLY_EVICT_PER_RUN;
        let mut evicted = 0usize;

        for sender in senders {
            let Some(lane) = pool.senders.get(&sender) else {
                continue;
            };

            // ── Stale future-only lane ─────────────────────────────────────
            // A future-only lane is healthy briefly: tx N+1 can arrive before tx N
            // under high fan-out or peer delay. It becomes unhealthy once it
            // persists across multiple consensus heights with no ready tx, because
            // the missing gap nonce may never arrive. Keeping those futures resident
            // pins pending_count above admission watermarks while block production
            // has nothing for this sender to drain. Envelopes share the nonce
            // space, but the proposer includes only those contiguous
            // from the account nonce: an envelope there, or behind plaintext
            // pending or in a proposal, is ready; one behind a gap is future
            // like gapped plaintext. Envelopes are admitted only
            // contiguous, but a gap opens later when the plaintext
            // before an envelope leaves the pool without being committed.
            let current_slot = self.current_slot.load(Ordering::Acquire);
            let future_only = |lane: &SenderLane| {
                lane.ready.is_empty()
                    && lane.next_sequence_nonce() == lane.onchain_nonce
                    && (!lane.future.is_empty() || !lane.encrypted.is_empty())
            };
            let evict_future_only = future_only(lane)
                && lane.future_only_since_slot.is_some_and(|since| {
                    current_slot.saturating_sub(since) >= Self::FUTURE_ONLY_EVICT_AFTER_SLOTS
                });

            if evict_future_only && future_only_evict_budget > 0 {
                future_only_evict_budget -= 1;
                let future_hashes: Vec<[u8; 32]> = lane.future.values().copied().collect();
                evicted += future_hashes.len();
                for hash in &future_hashes {
                    if let Some(tx) = pool.pending.remove(hash) {
                        Self::release_pending_effects_locked(&mut pool, hash, &tx);
                        pool.clear_tx_state(hash);
                        pool.ready_members.remove(hash);
                        self.remove_hash_from_ready_queue(&mut pool, hash);
                    }
                }
                if let Some(lane) = pool.senders.get_mut(&sender) {
                    lane.future.clear();
                    lane.future_only_since_slot = None;
                }
                let lowest_envelope = pool
                    .senders
                    .get(&sender)
                    .and_then(|lane| lane.encrypted.first_key_value())
                    .map(|(_, hash)| *hash);
                if let Some(hash) = lowest_envelope {
                    evicted += self.remove_envelope_locked(&mut pool, &hash).len();
                }
                if pool.senders.get(&sender).is_some_and(SenderLane::is_empty) {
                    pool.senders.remove(&sender);
                }
            } else if let Some(lane) = pool.senders.get_mut(&sender) {
                if future_only(lane) {
                    lane.future_only_since_slot.get_or_insert(current_slot);
                } else {
                    lane.future_only_since_slot = None;
                }
            }
            if current_slot > 100 {
                self.evict_stale_slot_txs_locked(&mut pool, sender, current_slot);
            }
        }

        if evicted > 0 {
            self.update_metrics_locked(&pool);
            tracing::warn!(
                evicted,
                pending = pool.pending.len(),
                "mempool GC: evicted stale future-only lanes"
            );
        }
    }

    /// Drain up to `max` ready transactions in FIFO order for block production.
    pub fn drain_batch(&self, max: usize) -> Vec<Transaction> {
        let mut pool = self.state.write();
        self.compact_ready_queue_locked(&mut pool);
        let mut batch = Vec::with_capacity(max.min(pool.ready_members.len()));
        // Txs held back behind a lower nonce that is not proposable (e.g. parked
        // for a committee certificate); they go back to the front of the queue
        // in their order, so they are proposed once the lower nonce is.
        let mut held_back = Vec::new();
        while batch.len() < max {
            let Some(hash) = pool.ready_queue.pop_front() else {
                break;
            };
            if !pool.ready_members.contains(&hash) {
                continue;
            }
            let Some(tx) = pool.pending.get(&hash) else {
                pool.ready_members.remove(&hash);
                continue;
            };
            // Stripped relay placeholders are not locally executable and should
            // not normally reach ready_members. If an old entry is present, park
            // it and leave the nonce lane intact until full credential upgrade.
            if tx.is_credential_stripped() {
                pool.ready_members.remove(&hash);
                pool.set_tx_state(hash, TxMempoolState::ParkedStrippedCredential);
                continue;
            }
            // The queue is FIFO across senders and does not keep one sender's
            // nonce order (a credential upgrade can enqueue N+1 before N, a
            // requeue lands behind a queued N+1). Drain the sender's lowest
            // ready nonce first; the popped hash keeps its queue position.
            let lowest = match sender_sequence_nonce(tx) {
                Ok(Some(nonce)) => pool
                    .senders
                    .get(&tx.attestation.idcom)
                    .and_then(|lane| lane.ready.first_key_value())
                    .filter(|(lowest_nonce, _)| **lowest_nonce < nonce)
                    .map(|(_, lowest_hash)| *lowest_hash),
                _ => None,
            };
            let hash = match lowest {
                None => hash,
                Some(lowest)
                    if pool.ready_members.contains(&lowest)
                        && pool
                            .pending
                            .get(&lowest)
                            .is_some_and(|entry| !entry.is_credential_stripped()) =>
                {
                    pool.ready_queue.push_front(hash);
                    lowest
                }
                // The lower nonce is not proposable: hold this tx back.
                Some(_) => {
                    held_back.push(hash);
                    continue;
                }
            };
            pool.ready_members.remove(&hash);
            let tx = pool.pending.remove(&hash).expect("pending entry present");
            Self::release_pending_effects_locked(&mut pool, &hash, &tx);
            pool.clear_tx_state(&hash);
            if let (Ok(Some(nonce)), Some(lane)) = (
                sender_sequence_nonce(&tx),
                pool.senders.get_mut(&tx.attestation.idcom),
            ) {
                lane.proposed.insert(nonce);
            }
            self.remove_from_sender_lane_locked(&mut pool, &tx, &hash);
            batch.push(tx);
        }
        for hash in held_back.into_iter().rev() {
            pool.ready_queue.push_front(hash);
        }

        self.update_metrics_locked(&pool);
        batch
    }

    /// Requeue transactions back into the mempool (after rollback/defer).
    pub fn requeue(&self, txs: Vec<Transaction>) {
        let mut pool = self.state.write();
        self.compact_ready_queue_locked(&mut pool);

        for tx in txs {
            if pool.pending.len() >= self.config.max_size {
                break;
            }
            let hash = Self::tx_hash(&tx);
            if pool.pending.contains_key(&hash) {
                continue;
            }
            let sender = tx.attestation.idcom;
            let nonce = match sender_sequence_nonce(&tx) {
                Ok(nonce) => nonce,
                Err(_) => continue,
            };
            let chain_nonce = self.sender_onchain_nonce(sender);
            self.sync_sender_lane_to_chain_locked(&mut pool, sender, chain_nonce);
            let pending_bridge_deposit_id = Self::bridge_deposit_id(&tx);
            if self
                .insert_validated_and_reserve_locked(
                    &mut pool,
                    tx,
                    hash,
                    sender,
                    nonce,
                    chain_nonce,
                    pending_bridge_deposit_id,
                    true,
                )
                .is_err()
            {
                continue;
            }
        }

        self.update_metrics_locked(&pool);
    }

    /// Park drained transactions that are known not to be currently proposable.
    pub fn requeue_parked(&self, txs: Vec<Transaction>, reason: ParkedTxReason) {
        let mut pool = self.state.write();
        self.compact_ready_queue_locked(&mut pool);

        for tx in txs {
            if pool.pending.len() >= self.config.max_size {
                break;
            }
            let hash = Self::tx_hash(&tx);
            if pool.pending.contains_key(&hash) {
                pool.set_tx_state(hash, reason.state());
                self.remove_hash_from_ready_queue(&mut pool, &hash);
                continue;
            }
            let sender = tx.attestation.idcom;
            let nonce = match sender_sequence_nonce(&tx) {
                Ok(nonce) => nonce,
                Err(_) => continue,
            };
            let chain_nonce = self.sender_onchain_nonce(sender);
            self.sync_sender_lane_to_chain_locked(&mut pool, sender, chain_nonce);
            let pending_bridge_deposit_id = Self::bridge_deposit_id(&tx);
            if self
                .insert_validated_and_reserve_locked(
                    &mut pool,
                    tx,
                    hash,
                    sender,
                    nonce,
                    chain_nonce,
                    pending_bridge_deposit_id,
                    true,
                )
                .is_err()
            {
                continue;
            }
            pool.set_tx_state(hash, reason.state());
            self.remove_hash_from_ready_queue(&mut pool, &hash);
        }

        self.update_metrics_locked(&pool);
    }

    /// Re-activate a committee-parked transaction after new approval material arrives.
    pub fn promote_parked_committee(&self, tx_hash: &[u8; 32]) -> bool {
        let mut pool = self.state.write();
        if !matches!(
            pool.tx_states.get(tx_hash),
            Some(TxMempoolState::ParkedMissingCommitteeCertificate)
        ) {
            return false;
        }
        let Some(tx) = pool.pending.get(tx_hash) else {
            pool.clear_tx_state(tx_hash);
            return false;
        };
        if tx.is_credential_stripped() {
            pool.set_tx_state(*tx_hash, TxMempoolState::ParkedStrippedCredential);
            return false;
        }
        let sender = tx.attestation.idcom;
        let executable = match sender_sequence_nonce(tx) {
            Ok(Some(nonce)) => pool
                .senders
                .get(&sender)
                .is_some_and(|lane| lane.ready.get(&nonce) == Some(tx_hash)),
            Ok(None) => pool
                .senders
                .get(&sender)
                .is_some_and(|lane| lane.unordered.contains(tx_hash)),
            Err(_) => false,
        };
        if !executable {
            return false;
        }
        pool.set_tx_state(*tx_hash, TxMempoolState::ReadyExecutable);
        self.enqueue_ready_hash_locked(&mut pool, *tx_hash);
        self.update_metrics_locked(&pool);
        true
    }

    /// Number of pending transactions (ready + future).
    pub fn pending_count(&self) -> usize {
        self.state.read().pending.len()
    }

    /// Number of ready transactions currently eligible for proposal.
    pub fn ready_count(&self) -> usize {
        self.state.read().ready_members.len()
    }

    /// Count transactions by protocol admission state.
    pub fn state_counts(&self) -> MempoolStateCounts {
        let pool = self.state.read();
        self.state_counts_locked(&pool)
    }

    /// Return the next nonce a sender should use, accounting for pending
    /// transactions and envelopes in the mempool and transactions drained
    /// into an uncommitted proposal.  Falls back to `None` when the sender has
    /// no lane (caller should use the on-chain nonce instead).
    pub fn pending_nonce(&self, sender: &[u8; 32]) -> Option<u64> {
        let pool = self.state.read();
        pool.senders
            .get(sender)
            .map(|lane| lane.next_sequence_nonce())
    }

    /// Remove the unauthenticated stripped placeholder that holds `(sender, nonce)`,
    /// if any, so an authenticated item, a locally verified transaction or an
    /// envelope whose credential the caller checked, can take that nonce.
    fn evict_stripped_placeholder_locked(
        &self,
        pool: &mut PoolState,
        sender: [u8; 32],
        nonce: u64,
    ) {
        let squatter = pool
            .senders
            .get(&sender)
            .and_then(|lane| lane.ready.get(&nonce).or_else(|| lane.future.get(&nonce)))
            .copied()
            .filter(|existing| {
                pool.pending
                    .get(existing)
                    .is_some_and(|entry| entry.is_credential_stripped())
            });
        if let Some(existing) = squatter {
            if let Some(old) = pool.pending.remove(&existing) {
                Self::release_pending_effects_locked(pool, &existing, &old);
                pool.clear_tx_state(&existing);
                self.remove_hash_from_ready_queue(pool, &existing);
            }
            if let Some(lane) = pool.senders.get_mut(&sender) {
                lane.ready.remove(&nonce);
                lane.future.remove(&nonce);
            }
        }
    }

    fn insert_validated_locked(
        &self,
        pool: &mut PoolState,
        tx: Transaction,
        hash: [u8; 32],
        sender: [u8; 32],
        nonce: Option<u64>,
        chain_nonce: u64,
        bypass_overload: bool,
    ) -> Result<(), MempoolError> {
        // Pool-wide caps are checked before any lane or state mutation so a
        // rejected transaction leaves nothing behind.
        if let Some(proof_bytes) = anonymous_private_note_proof_bytes(&tx) {
            if pool.anonymous_private_note_txs >= self.config.max_anonymous_private_note_txs {
                return Err(MempoolError::ValidationError(format!(
                    "anonymous private-note mempool cap reached ({})",
                    self.config.max_anonymous_private_note_txs
                )));
            }
            if pool
                .anonymous_private_note_proof_bytes
                .saturating_add(proof_bytes)
                > self.config.max_anonymous_private_note_proof_bytes
            {
                return Err(MempoolError::ValidationError(format!(
                    "anonymous private-note proof-byte budget exceeded (have {}, need {}, max {})",
                    pool.anonymous_private_note_proof_bytes,
                    proof_bytes,
                    self.config.max_anonymous_private_note_proof_bytes
                )));
            }
        }
        let is_evidence = is_evidence_payload(&tx.payload);
        if is_evidence && pool.pending_evidence_txs >= MAX_PENDING_EVIDENCE_TXS {
            return Err(MempoolError::PoolFull {
                max: MAX_PENDING_EVIDENCE_TXS,
            });
        }
        if tx.is_credential_stripped() && pool.pending_stripped_txs >= MAX_PENDING_STRIPPED_TXS {
            return Err(MempoolError::PoolFull {
                max: MAX_PENDING_STRIPPED_TXS,
            });
        }
        // A locally verified transaction displaces an unauthenticated stripped
        // placeholder that occupies its nonce under a different hash. Raw-chain
        // txs carry no ACE key mark; unless stripped, their native signature
        // was verified on admission (or is checked at execution for a trusted body).
        let verified = tx.local_verified_auth_key.is_some()
            || (tx.raw_chain.is_some() && !tx.is_credential_stripped());
        if let (Some(nonce), true) = (nonce, verified) {
            self.evict_stripped_placeholder_locked(pool, sender, nonce);
        }
        let lane = pool.senders.entry(sender).or_insert_with(|| SenderLane {
            onchain_nonce: chain_nonce,
            ..SenderLane::default()
        });
        if chain_nonce > lane.onchain_nonce {
            lane.onchain_nonce = chain_nonce;
        }
        if lane.total_count() >= MAX_TXS_PER_SENDER {
            return Err(MempoolError::PoolFull {
                max: MAX_TXS_PER_SENDER,
            });
        }

        match nonce {
            Some(nonce) => {
                if lane.ready.contains_key(&nonce)
                    || lane.future.contains_key(&nonce)
                    || lane.encrypted.contains_key(&nonce)
                {
                    return Err(MempoolError::SenderNonceConflict { sender, nonce });
                }

                let expected = lane.next_expected_nonce();
                if nonce < expected {
                    return Err(MempoolError::StaleNonce {
                        sender,
                        expected,
                        got: nonce,
                    });
                }

                // A full-credential tx behind a stripped predecessor must not be
                // proposable yet; it waits in `future` like a promoted one would.
                let blocked = !tx.is_credential_stripped()
                    && lane.ready.range(lane.onchain_nonce..expected).any(|(_, h)| {
                        pool.pending
                            .get(h)
                            .map_or(false, |entry| entry.is_credential_stripped())
                    });
                if nonce == expected && !blocked {
                    // Insert into pending BEFORE promote so that
                    // promote_future_ready_locked can inspect this tx's
                    // credential (e.g. is_credential_stripped) correctly.
                    let is_stripped = tx.is_credential_stripped();
                    if let Some(proof_bytes) = anonymous_private_note_proof_bytes(&tx) {
                        if pool.anonymous_private_note_txs
                            >= self.config.max_anonymous_private_note_txs
                        {
                            return Err(MempoolError::ValidationError(format!(
                                "anonymous private-note mempool cap reached ({})",
                                self.config.max_anonymous_private_note_txs
                            )));
                        }
                        let next_bytes = pool
                            .anonymous_private_note_proof_bytes
                            .saturating_add(proof_bytes);
                        if next_bytes > self.config.max_anonymous_private_note_proof_bytes {
                            return Err(MempoolError::ValidationError(format!(
                                "anonymous private-note proof-byte budget exceeded (have {}, need {}, max {})",
                                pool.anonymous_private_note_proof_bytes,
                                proof_bytes,
                                self.config.max_anonymous_private_note_proof_bytes
                            )));
                        }
                        pool.anonymous_private_note_txs += 1;
                        pool.anonymous_private_note_proof_bytes = next_bytes;
                    }
                    Self::reserve_private_note_sets(
                        &mut pool.reserved_nullifiers,
                        &mut pool.reserved_commitments,
                        &tx,
                    );
                    if is_evidence {
                        pool.pending_evidence_txs += 1;
                    }
                    if tx.is_credential_stripped() {
                        pool.pending_stripped_txs += 1;
                    }
                    self.record_slot_free_entry(&mut pool.slot_free_entry_slots, hash, &tx);
                    pool.pending.insert(hash, tx);
                    PoolState::set_tx_state_parts(
                        &mut pool.tx_states,
                        &mut pool.tx_state_counts,
                        hash,
                        if is_stripped {
                            TxMempoolState::ParkedStrippedCredential
                        } else {
                            TxMempoolState::ReadyExecutable
                        },
                    );
                    lane.ready.insert(nonce, hash);
                    lane.future_only_since_slot = None;
                    self.enqueue_ready_hash_locked(pool, hash);
                    self.promote_future_ready_locked(pool, sender);
                    return Ok(());
                } else {
                    if lane.future.len() >= self.config.max_future_txs_per_sender {
                        return Err(MempoolError::FutureQueueFull {
                            sender,
                            max_pending_future: self.config.max_future_txs_per_sender,
                        });
                    }
                    if nonce.saturating_sub(expected) > self.config.max_future_nonce_gap {
                        return Err(MempoolError::FutureNonceGap {
                            sender,
                            expected,
                            got: nonce,
                            max_gap: self.config.max_future_nonce_gap,
                        });
                    }
                    lane.future.insert(nonce, hash);
                    PoolState::set_tx_state_parts(
                        &mut pool.tx_states,
                        &mut pool.tx_state_counts,
                        hash,
                        TxMempoolState::FutureNonce,
                    );
                    if lane.ready.is_empty() {
                        let current_slot = self.current_slot.load(Ordering::Acquire);
                        lane.future_only_since_slot.get_or_insert(current_slot);
                    }
                }
            }
            None => {
                if !bypass_overload {
                    if let Some(err) = self.admission_overload_error(pool.pending.len()) {
                        return Err(err);
                    }
                }
                let is_stripped = tx.is_credential_stripped();
                lane.unordered.insert(hash);
                pool.set_tx_state(
                    hash,
                    if is_stripped {
                        TxMempoolState::ParkedStrippedCredential
                    } else {
                        TxMempoolState::UnorderedExecutable
                    },
                );
                if !is_stripped {
                    self.enqueue_ready_hash_locked(pool, hash);
                }
            }
        }

        if let Some(proof_bytes) = anonymous_private_note_proof_bytes(&tx) {
            if pool.anonymous_private_note_txs >= self.config.max_anonymous_private_note_txs {
                return Err(MempoolError::ValidationError(format!(
                    "anonymous private-note mempool cap reached ({})",
                    self.config.max_anonymous_private_note_txs
                )));
            }
            let next_bytes = pool
                .anonymous_private_note_proof_bytes
                .saturating_add(proof_bytes);
            if next_bytes > self.config.max_anonymous_private_note_proof_bytes {
                return Err(MempoolError::ValidationError(format!(
                    "anonymous private-note proof-byte budget exceeded (have {}, need {}, max {})",
                    pool.anonymous_private_note_proof_bytes,
                    proof_bytes,
                    self.config.max_anonymous_private_note_proof_bytes
                )));
            }
            pool.anonymous_private_note_txs += 1;
            pool.anonymous_private_note_proof_bytes = next_bytes;
        }
        Self::reserve_private_note_sets(
            &mut pool.reserved_nullifiers,
            &mut pool.reserved_commitments,
            &tx,
        );
        if is_evidence {
            pool.pending_evidence_txs += 1;
        }
        if tx.is_credential_stripped() {
            pool.pending_stripped_txs += 1;
        }
        self.record_slot_free_entry(&mut pool.slot_free_entry_slots, hash, &tx);
        pool.pending.insert(hash, tx);
        Ok(())
    }

    /// Record the slot at which a raw tx of a kind execution does not hold to
    /// the slot window enters the pool; the slot sweep expires it from there.
    /// A tx drained for a proposal and requeued enters again and starts a new
    /// lifetime on the proposer only.
    fn record_slot_free_entry(
        &self,
        entry_slots: &mut HashMap<[u8; 32], u64>,
        hash: [u8; 32],
        tx: &Transaction,
    ) {
        if tx
            .raw_chain
            .as_ref()
            .is_some_and(|raw| !raw.kind.enforces_domain_slot())
        {
            entry_slots.insert(hash, self.current_slot.load(Ordering::Acquire));
        }
    }

    /// Atomically reserve protocol-level identities whose transaction hash can change across wrappers. The write lock
    /// held by every caller makes the check, insertion and reservation one indivisible mempool operation.
    fn insert_validated_and_reserve_locked(
        &self,
        pool: &mut PoolState,
        tx: Transaction,
        hash: [u8; 32],
        sender: [u8; 32],
        nonce: Option<u64>,
        chain_nonce: u64,
        pending_deposit_id: Option<[u8; 32]>,
        bypass_overload: bool,
    ) -> Result<(), MempoolError> {
        let pending_zk_replay = tx.zk_auth.as_ref().map(|zk| zk.rp_com);
        if pending_zk_replay.is_some_and(|rp_com| pool.pending_zk_replays.contains(&rp_com)) {
            return Err(MempoolError::ValidationError(
                "ZK-ACE replay commitment already pending".into(),
            ));
        }
        if pending_deposit_id.is_some_and(|id| pool.pending_bridge_deposits.contains(&id)) {
            return Err(MempoolError::ValidationError(
                "bridge deposit is already reserved by a pending transaction".into(),
            ));
        }
        // A private-note operation that already took effect (a gossip copy that
        // arrives after its block, a replay, or a drained transaction requeued
        // after another proposer included it) can only fail at execution;
        // letting it back in gets it included again for free and its failed
        // receipt replaces the successful one. Every insertion path, requeue
        // included, passes here; one already pending when its twin commits is
        // removed by `remove_settled_private_notes`.
        if let Some(state) = &self.state_view {
            if private_note_took_effect(&state.read(), &tx) {
                return Err(MempoolError::ValidationError(
                    "private-note operation already took effect on chain".into(),
                ));
            }
        }
        self.insert_validated_locked(
            pool,
            tx,
            hash,
            sender,
            nonce,
            chain_nonce,
            bypass_overload,
        )?;
        if let Some(rp_com) = pending_zk_replay {
            pool.pending_zk_replays.insert(rp_com);
        }
        if let Some(deposit_id) = pending_deposit_id {
            pool.pending_bridge_deposits.insert(deposit_id);
            pool.pending_bridge_deposit_by_tx.insert(hash, deposit_id);
        }
        Ok(())
    }

    /// Remove pending private-note operations that `committed` made take
    /// effect: a second transaction spending the same nullifier or creating the
    /// same commitment under a different hash (re-signed, re-wrapped, or
    /// admitted after its twin was drained) is not removed by hash, and would
    /// otherwise be packed and fail at execution for free.
    pub fn remove_settled_private_notes(&self, committed: &[Transaction]) {
        let Some(state_view) = &self.state_view else {
            return;
        };
        if !committed
            .iter()
            .any(|tx| ace_engine::executor::is_private_note_payload(&tx.payload))
        {
            return;
        }
        let mut pool = self.state.write();
        let settled: Vec<[u8; 32]> = {
            let state = state_view.read();
            pool.pending
                .iter()
                .filter(|(_, tx)| ace_engine::executor::is_private_note_payload(&tx.payload))
                .filter(|(_, tx)| private_note_took_effect(&state, tx))
                .map(|(hash, _)| *hash)
                .collect()
        };
        if settled.is_empty() {
            return;
        }
        for hash in &settled {
            self.remove_locked(&mut pool, hash);
        }
        self.update_metrics_locked(&pool);
    }

    /// Refresh only sender lanes whose nonce may have changed in a committed
    /// block. This replaces the former once-per-slot full sender-map scan.
    /// The block finishes the proposals for its height, so every record of a
    /// transaction drained into a proposal is cleared: an included one is
    /// consumed, and the node has requeued the others it still wants.
    pub fn sync_committed_senders(&self, txs: &[Transaction]) {
        let chain_nonces: Vec<([u8; 32], u64)> = match &self.state_view {
            Some(state_view) => {
                let senders: HashSet<[u8; 32]> =
                    txs.iter().map(|tx| tx.attestation.idcom).collect();
                let state_guard = state_view.read();
                senders
                    .into_iter()
                    .map(|sender| {
                        let nonce = state_guard
                            .get(&AccountId::from_bytes(sender))
                            .map(|account| account.nonce)
                            .unwrap_or(0);
                        (sender, nonce)
                    })
                    .collect()
            }
            None => Vec::new(),
        };
        let mut pool = self.state.write();
        for lane in pool.senders.values_mut() {
            lane.proposed.clear();
        }
        pool.senders.retain(|_, lane| !lane.is_empty());
        for (sender, chain_nonce) in chain_nonces {
            self.sync_sender_lane_to_chain_locked(&mut pool, sender, chain_nonce);
        }
        self.compact_ready_queue_locked(&mut pool);
        self.update_metrics_locked(&pool);
    }

    fn sender_onchain_nonce(&self, sender: [u8; 32]) -> u64 {
        let Some(state) = &self.state_view else {
            return 0;
        };
        state
            .read()
            .get(&AccountId::from_bytes(sender))
            .map(|account| account.nonce)
            .unwrap_or(0)
    }

    fn sync_sender_lane_to_chain_locked(
        &self,
        pool: &mut PoolState,
        sender: [u8; 32],
        chain_nonce: u64,
    ) {
        let Some(current_lane) = pool.senders.get(&sender) else {
            return;
        };
        if chain_nonce < current_lane.onchain_nonce {
            // A rollback lowered the account nonce. The ready entries no longer
            // follow it contiguously, so they wait in `future` until the lane
            // refills from `chain_nonce`.
            let current_slot = self.current_slot.load(Ordering::Acquire);
            let lane = pool
                .senders
                .get_mut(&sender)
                .expect("sender lane must exist");
            lane.onchain_nonce = chain_nonce;
            let demoted = std::mem::take(&mut lane.ready);
            lane.future.extend(demoted.iter().map(|(nonce, hash)| (*nonce, *hash)));
            if !lane.future.is_empty() {
                lane.future_only_since_slot.get_or_insert(current_slot);
            }
            // Drop their queue positions too: when the lane refills, a stale
            // earlier position would drain them ahead of the refilling nonce.
            let demoted: HashSet<[u8; 32]> = demoted.into_values().collect();
            pool.ready_queue.retain(|hash| !demoted.contains(hash));
            for hash in demoted {
                pool.set_tx_state(hash, TxMempoolState::FutureNonce);
                pool.ready_members.remove(&hash);
            }
            return;
        }
        if chain_nonce == current_lane.onchain_nonce {
            return;
        }

        let (stale_ready, stale_future) = {
            let lane = pool
                .senders
                .get_mut(&sender)
                .expect("sender lane must exist");
            let stale_ready: Vec<[u8; 32]> = lane
                .ready
                .iter()
                .filter(|(nonce, _)| **nonce < chain_nonce)
                .map(|(_, hash)| *hash)
                .collect();
            let stale_future: Vec<[u8; 32]> = lane
                .future
                .iter()
                .filter(|(nonce, _)| **nonce < chain_nonce)
                .map(|(_, hash)| *hash)
                .collect();

            lane.ready.retain(|nonce, _| *nonce >= chain_nonce);
            lane.future.retain(|nonce, _| *nonce >= chain_nonce);
            // An envelope whose nonce the chain consumed was included.
            let kept_envelopes = lane.encrypted.split_off(&chain_nonce);
            let consumed_envelopes = std::mem::replace(&mut lane.encrypted, kept_envelopes);
            for hash in consumed_envelopes.values() {
                if let Some(removed) = pool.envelopes.remove(hash) {
                    pool.envelope_bytes -= removed.bytes;
                }
            }
            lane.onchain_nonce = chain_nonce;
            if lane.ready.is_empty() && !lane.future.is_empty() {
                let current_slot = self.current_slot.load(Ordering::Acquire);
                lane.future_only_since_slot.get_or_insert(current_slot);
            } else {
                lane.future_only_since_slot = None;
            }
            (stale_ready, stale_future)
        };

        for hash in stale_ready.into_iter().chain(stale_future) {
            if let Some(tx) = pool.pending.remove(&hash) {
                Self::release_pending_effects_locked(pool, &hash, &tx);
                pool.clear_tx_state(&hash);
                self.remove_hash_from_ready_queue(pool, &hash);
            }
        }

        self.promote_future_ready_locked(pool, sender);
        if pool.senders.get(&sender).is_some_and(SenderLane::is_empty) {
            pool.senders.remove(&sender);
        }
    }

    /// Evict txs whose domain.slot is expired or close enough to expiry that
    /// proposal/validation delay can make them fail execution.  This keeps
    /// near-expired txs out of blocks and avoids repeatedly draining/requeueing
    /// the same tx during proposal selection. Raw txs of the kinds execution
    /// does not hold to the slot window get the same lifetime counted from the
    /// slot they entered this pool, so a tx no proposer includes leaves every
    /// node's pool instead of staying until restart. Evidence txs are exempt
    /// at execution and here (their count is capped).
    fn evict_stale_slot_txs_locked(
        &self,
        pool: &mut PoolState,
        sender: [u8; 32],
        current_slot: u64,
    ) {
        let freshness_cutoff = current_slot
            .saturating_sub(Self::DOMAIN_SLOT_TOLERANCE.saturating_sub(Self::SLOT_FRESHNESS_GUARD));
        let stale_hashes: Vec<[u8; 32]> = {
            let Some(lane) = pool.senders.get(&sender) else {
                return;
            };
            let hashes: Vec<[u8; 32]> = lane
                .ready
                .values()
                .chain(lane.future.values())
                .chain(lane.unordered.iter())
                .copied()
                .collect();
            hashes
                .into_iter()
                .filter(|hash| {
                    pool.pending.get(hash).map_or(false, |tx| {
                        if is_evidence_payload(&tx.payload) {
                            return false;
                        }
                        // Execution holds native and raw EVM txs to the
                        // domain.slot window; the other raw kinds expire from
                        // the slot they entered this pool.
                        let expiry_basis = match &tx.raw_chain {
                            Some(raw) if !raw.kind.enforces_domain_slot() => {
                                pool.slot_free_entry_slots.get(hash).copied()
                            }
                            _ => Some(tx.attestation.domain.slot as u64),
                        };
                        expiry_basis.is_some_and(|slot| slot < freshness_cutoff)
                    })
                })
                .collect()
        };
        if stale_hashes.is_empty() {
            return;
        }
        let demoted: Vec<[u8; 32]> = {
            let lane = pool.senders.get_mut(&sender).expect("lane must exist");
            let first_evicted_ready = lane
                .ready
                .iter()
                .find(|(_, h)| stale_hashes.contains(*h))
                .map(|(nonce, _)| *nonce);
            lane.ready.retain(|_, h| !stale_hashes.contains(h));
            lane.future.retain(|_, h| !stale_hashes.contains(h));
            lane.unordered.retain(|h| !stale_hashes.contains(h));
            // Ready entries above an evicted nonce are no longer contiguous.
            match first_evicted_ready {
                Some(nonce) => {
                    let tail = lane.ready.split_off(&nonce);
                    let hashes = tail.values().copied().collect();
                    lane.future.extend(tail);
                    hashes
                }
                None => Vec::new(),
            }
        };
        for hash in &demoted {
            pool.set_tx_state(*hash, TxMempoolState::FutureNonce);
            self.remove_hash_from_ready_queue(pool, hash);
        }
        for hash in &stale_hashes {
            if let Some(tx) = pool.pending.remove(hash) {
                Self::release_pending_effects_locked(pool, hash, &tx);
                pool.clear_tx_state(hash);
                self.remove_hash_from_ready_queue(pool, hash);
            }
        }
        self.promote_future_ready_locked(pool, sender);
        if pool.senders.get(&sender).is_some_and(SenderLane::is_empty) {
            pool.senders.remove(&sender);
        }
    }

    fn promote_future_ready_locked(&self, pool: &mut PoolState, sender: [u8; 32]) {
        let mut promoted = Vec::new();
        loop {
            let expected = {
                let Some(lane) = pool.senders.get(&sender) else {
                    break;
                };
                let e = lane.next_expected_nonce();
                // Do not promote futures past a stripped tx in lane.ready.
                // Stripped txs block this sender's nonce pipeline until committed
                // by another proposer (the one holding the full credential).
                let blocked = lane.ready.range(lane.onchain_nonce..e).any(|(_, h)| {
                    pool.pending
                        .get(h)
                        .map_or(false, |tx| tx.is_credential_stripped())
                });
                if blocked || !lane.future.contains_key(&e) {
                    break;
                }
                e
            };
            let Some(lane) = pool.senders.get_mut(&sender) else {
                break;
            };
            let Some(hash) = lane.future.remove(&expected) else {
                break;
            };
            lane.ready.insert(expected, hash);
            lane.future_only_since_slot = None;
            pool.set_tx_state(
                hash,
                if pool
                    .pending
                    .get(&hash)
                    .map_or(false, |tx| tx.is_credential_stripped())
                {
                    TxMempoolState::ParkedStrippedCredential
                } else {
                    TxMempoolState::ReadyExecutable
                },
            );
            promoted.push(hash);
        }
        for hash in promoted {
            self.enqueue_ready_hash_locked(pool, hash);
        }
    }

    fn remove_from_sender_lane_locked(
        &self,
        pool: &mut PoolState,
        tx: &Transaction,
        tx_hash: &[u8; 32],
    ) {
        let sender = tx.attestation.idcom;
        let Some(lane) = pool.senders.get_mut(&sender) else {
            return;
        };
        match sender_sequence_nonce(tx) {
            Ok(Some(nonce)) => {
                lane.ready.remove(&nonce);
                lane.future.remove(&nonce);
            }
            _ => {
                lane.unordered.remove(tx_hash);
            }
        }
        if lane.is_empty() {
            pool.senders.remove(&sender);
        }
    }

    fn enqueue_ready_hash_locked(&self, pool: &mut PoolState, tx_hash: [u8; 32]) {
        if pool
            .pending
            .get(&tx_hash)
            .map_or(false, |tx| tx.is_credential_stripped())
        {
            pool.set_tx_state(tx_hash, TxMempoolState::ParkedStrippedCredential);
            return;
        }
        if pool.ready_members.insert(tx_hash) {
            pool.ready_queue.push_back(tx_hash);
        }
    }

    fn remove_hash_from_ready_queue(&self, pool: &mut PoolState, tx_hash: &[u8; 32]) {
        if pool.ready_members.remove(tx_hash)
            && pool.ready_members.is_empty()
            && pool.ready_queue.len() > 64
        {
            pool.ready_queue.clear();
        }
    }

    fn compact_ready_queue_locked(&self, pool: &mut PoolState) {
        let live = pool.ready_members.len();
        let max_queue_len = live.saturating_mul(2).saturating_add(64);
        if pool.ready_queue.len() <= max_queue_len {
            return;
        }
        let ready_members = &pool.ready_members;
        pool.ready_queue.retain(|hash| ready_members.contains(hash));
    }

    fn admission_high_watermark(&self) -> usize {
        self.config
            .admission_high_watermark
            .min(self.config.max_size)
    }

    fn admission_low_watermark(&self) -> usize {
        self.config
            .admission_low_watermark
            .min(self.admission_high_watermark().saturating_sub(1))
    }

    fn update_metrics(&self) {
        let pool = self.state.read();
        self.update_metrics_locked(&pool);
    }

    fn update_metrics_locked(&self, pool: &PoolState) {
        gauge!("ace_mempool_pending").set(pool.pending.len() as f64);
        gauge!("ace_mempool_ready").set(pool.ready_members.len() as f64);
        let counts = self.state_counts_locked(pool);
        gauge!("ace_mempool_ready_executable").set(counts.ready_executable as f64);
        gauge!("ace_mempool_future_nonce").set(counts.future_nonce as f64);
        gauge!("ace_mempool_parked_stripped_credential")
            .set(counts.parked_stripped_credential as f64);
        gauge!("ace_mempool_parked_missing_committee_certificate")
            .set(counts.parked_missing_committee_certificate as f64);
        gauge!("ace_mempool_unordered_executable").set(counts.unordered_executable as f64);
    }

    fn state_counts_locked(&self, pool: &PoolState) -> MempoolStateCounts {
        MempoolStateCounts {
            pending_total: pool.pending.len(),
            ready_executable: pool.tx_state_counts.ready_executable,
            future_nonce: pool.tx_state_counts.future_nonce,
            parked_stripped_credential: pool.tx_state_counts.parked_stripped_credential,
            parked_missing_committee_certificate: pool
                .tx_state_counts
                .parked_missing_committee_certificate,
            unordered_executable: pool.tx_state_counts.unordered_executable,
        }
    }

    /// Record a committed block's effective throughput.  Updates the EMA used
    /// to derive dynamic admission watermarks.
    ///
    /// `tx_ok` is the number of successfully executed transactions; `tx_total`
    /// is the total number of transactions in the block.  Pass both so the
    /// guard can distinguish two cases:
    ///
    /// - `tx_total == 0`: truly empty block (idle period) — skip to avoid
    ///   dragging the average to zero during low-traffic windows.
    /// - `tx_ok == 0` but `tx_total > 0`: bad-execution block (all txs failed
    ///   due to slot expiry, invalid nonce, etc.) — update EMA with 0 so the
    ///   watermark reflects the actual effective throughput and admission
    ///   tightens, helping the mempool recover faster.
    pub fn record_committed_block(&self, tx_ok: usize, tx_total: usize) {
        if tx_total == 0 {
            return; // truly empty block: don't distort the EMA during idle periods
        }
        self.committed_block_count.fetch_add(1, Ordering::Relaxed);
        let old = self.avg_block_txs.load(Ordering::Relaxed);
        let new_avg = if old == 0 {
            tx_ok
        } else {
            // EMA alpha ≈ 0.2: new = old * 4/5 + sample * 1/5
            (old * 4 + tx_ok) / 5
        };
        self.avg_block_txs.store(new_avg, Ordering::Relaxed);
    }

    /// Dynamic admission watermarks derived from recent block throughput.
    /// Returns (high, low) or `None` if no blocks have been committed yet
    /// (falls back to static config).
    /// Minimum dynamic high watermark.  Ensures the mempool always admits
    /// a reasonable burst even when average block size is tiny (e.g. during
    /// account preparation or low-traffic periods).  Set high enough that
    /// non-proposer nodes (which accumulate gossip delay) don't enter the
    /// probabilistic rejection zone during normal operation.
    ///
    /// 8000 matches the static `admission_high_watermark` default so a 1200
    /// tx/block hunt cannot collapse the floor to the old 2000 (which rejected
    /// the start burst at pending ≈ 3000).
    const MIN_DYNAMIC_HIGH: usize = 8_000;

    /// Minimum number of non-empty committed blocks before switching from
    /// static to dynamic watermarks.  Prevents the first few small blocks
    /// (e.g. account preparation during warm-up) from collapsing the
    /// watermarks to MIN_DYNAMIC_HIGH and throttling startup throughput.
    ///
    /// Set to 30 so the EMA spans the full proposal-budget ramp-up period
    /// (~5 blocks to reach MAX_BUDGET from INITIAL_BUDGET) plus a healthy
    /// margin.  With a 3-node round-robin schedule, 30 non-empty blocks
    /// committed ≈ 12 s of real load, at which point the EMA reflects the
    /// chain's true steady-state throughput rather than small startup blocks.
    const MIN_BLOCKS_FOR_DYNAMIC: usize = 30;

    fn dynamic_watermarks(&self) -> Option<(usize, usize)> {
        if self.committed_block_count.load(Ordering::Relaxed) < Self::MIN_BLOCKS_FOR_DYNAMIC {
            // Not enough history yet — fall back to static watermarks.
            return None;
        }
        // avg == 0 no longer means "no data" (that case is handled above);
        // it means the EMA was dragged to zero by consecutive bad-execution
        // blocks (tx_ok=0).  In that state we must NOT fall back to the
        // static high watermark (8000), which would re-open admission and
        // slow recovery.  Instead, clamp to MIN_DYNAMIC_HIGH so the mempool
        // stays tight but doesn't completely reject new txs.
        let avg = self.avg_block_txs.load(Ordering::Relaxed);
        // high = 5× average block size (generous buffer for multi-node
        //        topologies where non-proposer mempools accumulate during
        //        gossip delay), floored at MIN_DYNAMIC_HIGH.
        // low  = 3× average block size (start gradual backpressure),
        //        floored at MIN_DYNAMIC_HIGH / 2.
        let high = (avg * 5)
            .max(Self::MIN_DYNAMIC_HIGH)
            .min(self.config.max_size);
        let low = (avg * 3)
            .max(Self::MIN_DYNAMIC_HIGH / 2)
            .min(high.saturating_sub(1));
        Some((high, low))
    }

    fn admission_overload_error(&self, pending_len: usize) -> Option<MempoolError> {
        // Use dynamic watermarks when available, otherwise static config.
        let (high, low) = self.dynamic_watermarks().unwrap_or_else(|| {
            (
                self.admission_high_watermark(),
                self.admission_low_watermark(),
            )
        });
        // Hard reject above high watermark.
        if pending_len >= high {
            return Some(MempoolError::Overloaded {
                queued: pending_len,
                high_watermark: high,
                low_watermark: low,
            });
        }
        // Probabilistic rejection between low and high watermark.
        // Reject probability grows linearly from 0% at low to 100% at high,
        // giving clients a gradual backpressure signal instead of a cliff.
        if pending_len > low {
            let range = high.saturating_sub(low).max(1);
            let excess = pending_len - low;
            let reject_pct = (excess * 100) / range;
            let seq = self.admission_counter.fetch_add(1, Ordering::Relaxed);
            // splitmix64 finalizer for uniform distribution
            let mut h = seq;
            h ^= h >> 30;
            h = h.wrapping_mul(0xbf58476d1ce4e5b9);
            h ^= h >> 27;
            h = h.wrapping_mul(0x94d049bb133111eb);
            h ^= h >> 31;
            let r = h % 100;
            if (r as usize) < reject_pct {
                return Some(MempoolError::Overloaded {
                    queued: pending_len,
                    high_watermark: high,
                    low_watermark: low,
                });
            }
        }
        None
    }
}

/// Evidence transactions are admitted on structure alone, so they are capped.
const MAX_PENDING_EVIDENCE_TXS: usize = 256;

/// Relay-stripped placeholders are admitted without a signature check, so they
/// are capped too: anyone can make them for any known sender, and uncapped they
/// filled the pool and kept every verified transaction out. One block's
/// worth covers the placeholders an honest relay needs before tx-fetch.
pub const MAX_PENDING_STRIPPED_TXS: usize = ace_runtime::config::PROPOSAL_TX_MAX_BUDGET;

fn is_evidence_payload(payload: &[u8]) -> bool {
    is_equivocation_evidence_payload(payload)
}

/// The account nonce a tx consumes, if it has one. Block execution also uses
/// it to check the nonce before charging the fee.
pub fn sender_sequence_nonce(tx: &Transaction) -> Result<Option<u64>, MempoolError> {
    if let Ok(TransactionOp::CreateAccount { nonce, .. }) = TransactionOp::decode(&tx.payload) {
        return Ok(Some(nonce));
    }
    if tx.is_zk_auth() {
        return Ok(None);
    }

    if let Some(raw_chain) = &tx.raw_chain {
        return match raw_chain.kind {
            RawChainKind::Evm => decode_raw_evm_nonce(&raw_chain.raw_bytes)
                .map(Some)
                .map_err(|e| MempoolError::InvalidFormat(e.to_string())),
            RawChainKind::Solana | RawChainKind::Btc | RawChainKind::Tron => Ok(None),
        };
    }

    // AMM requests share their first opcode byte with SVM ops but are length-framed
    // (`[op][u32 len][bincode]`), so the nonce is the first bincode field at byte 5.
    if ace_defi::is_amm_payload(&tx.payload) {
        let nonce = u64::from_le_bytes(tx.payload[5..13].try_into().unwrap());
        return Ok(Some(nonce));
    }

    if tx.payload.len() >= 9 {
        match tx.payload[0] {
            0x21 | 0x30 | 0x31 | 0x32 | 0x33 | 0x50..=0x5F => {
                let nonce = u64::from_le_bytes(tx.payload[1..9].try_into().unwrap());
                return Ok(Some(nonce));
            }
            // ACE Liquid: `[0x0F][sub][nonce:8 LE]…`. Without it a failed Liquid
            // tx was rolled back with its fee refunded.
            0x0F if tx.payload.len() >= 10 => {
                let nonce = u64::from_le_bytes(tx.payload[2..10].try_into().unwrap());
                return Ok(Some(nonce));
            }
            _ => {}
        }
    }

    match TransactionOp::decode(&tx.payload) {
        Ok(TransactionOp::Transfer { nonce, .. })
        | Ok(TransactionOp::SetAuthPubkey { nonce, .. })
        | Ok(TransactionOp::AddAuthKey { nonce, .. })
        | Ok(TransactionOp::RegisterAddresses { nonce, .. })
        | Ok(TransactionOp::HfiPayCreate { nonce, .. })
        | Ok(TransactionOp::HfiPayFund { nonce, .. })
        | Ok(TransactionOp::HfiPayRefund { nonce, .. })
        | Ok(TransactionOp::HfiPayRegisterRecipient { nonce, .. })
        | Ok(TransactionOp::ReceivePolicyClaimStake { nonce })
        | Ok(TransactionOp::ReceivePolicySetMode { nonce, .. })
        | Ok(TransactionOp::ReceivePolicySetAllowed { nonce, .. })
        | Ok(TransactionOp::ApproveValidator { nonce, .. })
        | Ok(TransactionOp::ExitValidator { nonce, .. })
        | Ok(TransactionOp::RegisterKemKey { nonce, .. })
        // A credential-signed atomic batch consumes the account nonce once; under ZK-ACE it returned None above.
        | Ok(TransactionOp::AtomicBatch { nonce, .. }) => Ok(Some(nonce)),
        // These ops consume the account nonce too. Without it here a failed
        // one was rolled back with its fee refunded, so it cost nothing.
        Ok(TransactionOp::VcRegisterTrustedIssuer { nonce, .. })
        | Ok(TransactionOp::VcRevokeTrustedIssuer { nonce, .. })
        | Ok(TransactionOp::VcSetTrustedIssuerSetRoot { nonce, .. })
        | Ok(TransactionOp::VcSetAssetVcGate { nonce, .. })
        | Ok(TransactionOp::VcRegisterAttestation { nonce, .. })
        | Ok(TransactionOp::VcRevokeAttestation { nonce, .. })
        | Ok(TransactionOp::VcApplyTrustedIssuer { nonce, .. })
        | Ok(TransactionOp::VcApproveIssuerApplication { nonce, .. })
        | Ok(TransactionOp::VcRejectIssuerApplication { nonce, .. })
        | Ok(TransactionOp::PrivateNoteSetControls { nonce, .. })
        | Ok(TransactionOp::PrivateNoteAdmitAsset { nonce, .. })
        | Ok(TransactionOp::PrivateNoteSetAuthority { nonce, .. })
        | Ok(TransactionOp::PrivateNoteSetV9Activation { nonce, .. })
        | Ok(TransactionOp::PrivateNoteScheduleVkRotation { nonce, .. })
        | Ok(TransactionOp::BootstrapAdmit { nonce, .. })
        | Ok(TransactionOp::BootstrapRecycle { nonce, .. })
        | Ok(TransactionOp::GovernancePropose { nonce, .. })
        | Ok(TransactionOp::GovernanceVote { nonce, .. })
        | Ok(TransactionOp::GovernanceExecute { nonce, .. })
        | Ok(TransactionOp::GovernanceCancel { nonce, .. })
            if ace_runtime::config::rules_2026_11_21_active(&tx.attestation.domain) =>
        {
            Ok(Some(nonce))
        }
        Ok(_) => Ok(None),
        Err(_) => Ok(None),
    }
}
