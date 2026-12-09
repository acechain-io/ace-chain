//! Runtime economics and governance state.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use ace_consensus::admission::{AdmissionController, AdmissionDecision};
use ace_consensus::leader_schedule::LeaderSchedule;
use ace_consensus::rewards::{
    EpochTracker, RewardEngine, RewardProfile, AGE_CAP_MONTHS, BLOCKS_PER_EPOCH, BPS_DENOMINATOR,
    PERF_EMA_CUR_BPS, PERF_EMA_PREV_BPS, TX_FEE,
};
use ace_consensus::validator_set::{Validator, ValidatorSet};
use ace_engine::executor::{
    validate_approve_validator_sender, validator_admission_message, CandidateAuthorization,
    ExecutionPolicy,
};
use ace_model::account::{Account, AccountId};
use ace_model::affiliate::AffiliateRegistry;
use ace_model::node_registry::{
    InMemoryNodeRegistry, NodeInfo, NodeRegistry, NodeStatus, DEFAULT_MAX_NODES,
};
use ace_model::sharded_state::ShardedState;
use ace_model::state_tree::StateTree;
use ace_runtime::crypto::{SignatureAlgorithm, TaggedPubkey, TaggedSignature};
use ace_runtime::types::block::RoundTimeoutCertificate;
use ace_runtime::types::RegisterKemKey;
use serde::{Deserialize, Serialize};

use crate::genesis::{
    genesis_capped_supply, genesis_config_hash, validator_bond_account_id, validator_bond_slot,
    GenesisConfig, MevAceEncryptedParams,
};

/// Protocol treasury account (receives slashed funds).
pub const TREASURY_ACCOUNT: AccountId = AccountId([0xFFu8; 32]);

/// Fixed stake assigned to all on-chain approved validators.
pub const APPROVED_VALIDATOR_STAKE: u64 = 100;

/// Epochs between `OP_EXIT_VALIDATOR` and final seat removal (~7 days at 1 epoch/day).
pub const EXIT_UNBONDING_EPOCHS: u64 = 7;

/// Founder-ordered exits (another seat's `OP_EXIT_VALIDATOR`, unexpired Bootstrap seat
/// recycling) allowed per epoch. Self-exits, expired-term recycling and
/// slashing are not counted.
pub const MAX_FOUNDER_EXITS_PER_EPOCH: u32 = 1;

const GOVERNANCE_FILE: &str = "governance.json";
/// Consecutive committed leader-slot misses before downtime slash.
/// Derived only from `BlockProducer` on committed blocks (deterministic).
pub const DOWNTIME_CONSECUTIVE_MISS_SLASH: u32 = 32;
/// Downtime slash takes 1/DOWNTIME_SLASH_DIVISOR of the bond (min one TX_FEE).
const DOWNTIME_SLASH_DIVISOR: u64 = 20;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct GovernanceState {
    epoch_tracker: EpochTracker,
    node_registry: InMemoryNodeRegistry,
    affiliate_registry: AffiliateRegistry,
    /// Dynamic node admission controller (BTC-style load-based quota adjustment).
    #[serde(default)]
    admission_controller: AdmissionController,
    /// Fingerprint of the genesis config that initialized this governance view.
    #[serde(default)]
    genesis_config_hash: Option<String>,
    /// Validators admitted on-chain after genesis. This is the durable source
    /// for rebuilding the consensus full validator set on restart/rollback.
    #[serde(default)]
    approved_validators: Vec<Validator>,
    /// Scheduled exits: target id_com → epoch when final removal is allowed.
    #[serde(default, with = "map_as_pairs")]
    pending_exits: BTreeMap<AccountId, u64>,
    /// Campus Bootstrap seats: id_com → seat metadata.
    #[serde(default, with = "map_as_pairs")]
    bootstrap_seats: BTreeMap<AccountId, BootstrapSeat>,
    /// Bootstrap genesis parameters (copied from genesis; mutable via governance execute).
    #[serde(default)]
    bootstrap_params: Option<crate::genesis::BootstrapParams>,
    /// On-chain governance proposals (scaffolding).
    #[serde(default, with = "map_as_pairs")]
    proposals: BTreeMap<[u8; 32], GovernanceProposal>,
    /// Consecutive committed-height miss streaks for downtime slash.
    /// Must live inside `GovernanceState` so preview `snapshot`/`rollback`
    /// and crash recovery keep every node on the same counter (state-root
    /// safety). Never feed from local timeout observation.
    #[serde(default, with = "map_as_pairs")]
    leader_miss_counts: BTreeMap<AccountId, u32>,
    /// Encrypted-lane ML-KEM-768 key registry: (validator, registered period) → key.
    /// Part of the governance checkpoint, so it is
    /// state-synced and covered by `governance_hash`.
    #[serde(default, with = "map_as_pairs")]
    kem_keys: BTreeMap<(AccountId, u64), KemKey>,
    /// Epoch of `founder_exits_in_epoch`, the founder-ordered exits executed in it
    /// (at most [`MAX_FOUNDER_EXITS_PER_EPOCH`]).
    #[serde(default)]
    founder_exit_epoch: u64,
    #[serde(default)]
    founder_exits_in_epoch: u32,
}

/// A registered ML-KEM-768 encapsulation key, written as hex in the checkpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct KemKey([u8; ace_te::EK_LEN]);

impl Serialize for KemKey {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&hex::encode(self.0))
    }
}

impl<'de> Deserialize<'de> for KemKey {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        let bytes = hex::decode(text).map_err(serde::de::Error::custom)?;
        let ek = bytes
            .try_into()
            .map_err(|_| serde::de::Error::custom("ML-KEM-768 key must be 1184 bytes"))?;
        Ok(Self(ek))
    }
}

/// JSON object keys must be strings, so byte-keyed maps are written as a
/// list of `[key, value]` pairs. `{}` from older checkpoints still loads.
mod map_as_pairs {
    use std::collections::BTreeMap;

    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub fn serialize<K, V, S>(map: &BTreeMap<K, V>, serializer: S) -> Result<S::Ok, S::Error>
    where
        K: Serialize,
        V: Serialize,
        S: Serializer,
    {
        serializer.collect_seq(map.iter())
    }

    pub fn deserialize<'de, K, V, D>(deserializer: D) -> Result<BTreeMap<K, V>, D::Error>
    where
        K: Deserialize<'de> + Ord,
        V: Deserialize<'de>,
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Repr<K: Ord, V> {
            Pairs(Vec<(K, V)>),
            Map(BTreeMap<K, V>),
        }
        Ok(match Repr::deserialize(deserializer)? {
            Repr::Pairs(pairs) => pairs.into_iter().collect(),
            Repr::Map(map) => map,
        })
    }
}

/// Bootstrap seat recorded after `OP_BOOTSTRAP_ADMIT` or genesis.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BootstrapSeat {
    pub tier: u8,
    pub term_end_epoch: Option<u64>,
    pub admitted_epoch: u64,
}

/// Governance proposal record (scaffolding).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GovernanceProposal {
    pub kind: u8,
    pub payload: Vec<u8>,
    pub proposer: AccountId,
    pub yes_votes: BTreeSet<AccountId>,
    pub no_votes: BTreeSet<AccountId>,
    pub status: GovernanceProposalStatus,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GovernanceProposalStatus {
    Pending,
    Passed,
    Executed,
    Cancelled,
    Rejected,
}

/// Cloned governance state ready for background serialize+write.
#[derive(Clone)]
pub struct GovernancePersistSnapshot {
    path: PathBuf,
    state: GovernanceState,
}

impl GovernancePersistSnapshot {
    /// Bytes committed atomically with the state DB (see `load_or_new_with_checkpoint`).
    pub fn checkpoint_bytes(&self) -> anyhow::Result<Vec<u8>> {
        Ok(serde_json::to_vec(&self.state)?)
    }

    pub fn write(self) -> anyhow::Result<()> {
        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let bytes = serde_json::to_vec_pretty(&self.state)?;
        let temp_path = self.path.with_extension("json.tmp");
        std::fs::write(&temp_path, &bytes)?;
        std::fs::rename(&temp_path, &self.path)?;
        Ok(())
    }
}

#[derive(Debug, Default, Clone)]
pub struct EpochSettlement {
    pub completed_epoch: Option<u64>,
    pub rewards: Vec<(AccountId, u64)>,
    pub affiliate_payouts: Vec<(AccountId, AccountId, u64)>,
    /// Admission decision made at this epoch boundary (if any).
    pub admission_decision: Option<AdmissionDecision>,
    /// Standby nodes promoted to Active as a result of admission expansion.
    pub promoted_nodes: Vec<AccountId>,
    /// Validators whose unbonding window ended this epoch (final removal).
    pub finalized_exits: Vec<AccountId>,
}

/// Who produced a committed block, in the round it was committed, and the
/// timeout certificates of earlier rounds it carries.
///
/// Validator performance is derived from committed blocks so every node
/// computes the same counters (and hence the same epoch rewards).
#[derive(Debug, Clone)]
pub struct BlockProducer {
    pub height: u64,
    pub round: u32,
    pub leader: AccountId,
    pub round_timeouts: Vec<RoundTimeoutCertificate>,
}

/// The timeout certificates one block may carry with `validator_count` validators:
/// `ace_te::MAX_COMMITTEE_SIZE / validator_count`, at least one, so a block carries at
/// most `ace_te::MAX_COMMITTEE_SIZE` timeout votes for any committee of up to
/// `ace_te::MAX_COMMITTEE_SIZE` members. The genesis worst-case compact proposal estimate
/// counts these certificates.
pub(crate) fn max_round_timeouts(validator_count: usize) -> usize {
    (ace_te::MAX_COMMITTEE_SIZE / validator_count.max(1)).max(1)
}

pub struct RuntimeGovernance {
    state: GovernanceState,
    snapshots: BTreeMap<u64, GovernanceState>,
    persistence_path: Option<PathBuf>,
    genesis_time_ms: u64,
    pub founder_id_com: Option<AccountId>,
    validator_admission_policy: String,
    /// Leader schedule seed (the genesis hash) used to name failed proposers.
    leader_seed: [u8; 32],
    /// Genesis `mev_ace_encrypted` group; `None` leaves the encrypted lane, the
    /// key registry and its admission requirements off.
    mev_ace_encrypted: Option<MevAceEncryptedParams>,
    /// Genesis `validator_bond`, locked from each admitted validator's account.
    validator_bond: u64,
    /// Genesis chain id, bound into key registrations and the committee root.
    chain_id: u32,
    /// The encrypted-lane resolution verified last, shared with the preview copies.
    verified_resolution: Arc<crate::encrypted_lane::VerifiedResolution>,
}

impl RuntimeGovernance {
    pub fn clone_for_preview(&self) -> Self {
        Self {
            state: self.state.clone(),
            snapshots: BTreeMap::new(),
            persistence_path: None,
            genesis_time_ms: self.genesis_time_ms,
            founder_id_com: self.founder_id_com,
            validator_admission_policy: self.validator_admission_policy.clone(),
            leader_seed: self.leader_seed,
            mev_ace_encrypted: self.mev_ace_encrypted.clone(),
            validator_bond: self.validator_bond,
            chain_id: self.chain_id,
            verified_resolution: self.verified_resolution.clone(),
        }
    }

    /// Set the leader schedule seed (the chain's genesis hash). Key registrations and
    /// the committee root also bind this value as `genesis_hash`.
    pub fn set_leader_seed(&mut self, seed: [u8; 32]) {
        self.leader_seed = seed;
    }

    /// Take the governance effects of executing a block on a preview clone,
    /// keeping this instance's rollback snapshots.
    pub fn adopt_execution_effects(&mut self, preview: Self) {
        self.state = preview.state;
    }

    /// Adopt a governance preview committed for block `slot`.
    ///
    /// The pre-block state is kept as the rollback snapshot for `slot`, and
    /// older snapshots stay: rollback and state-sync attestation for recent
    /// heights both read them. An existing snapshot for `slot` is left in
    /// place — the sync path records it before applying, and overwriting it
    /// with the post-block live state would make historical attestations
    /// sign the wrong checkpoint.
    pub fn replace_from_preview(&mut self, preview: Self, slot: u64) {
        let previous = std::mem::replace(&mut self.state, preview.state);
        self.snapshots.entry(slot).or_insert(previous);
        self.founder_id_com = preview.founder_id_com;
        self.validator_admission_policy = preview.validator_admission_policy;
    }

    pub fn approved_validators(&self) -> Vec<Validator> {
        self.state.approved_validators.clone()
    }

    pub fn load_or_new(
        genesis: &GenesisConfig,
        genesis_time_ms: u64,
        data_dir: Option<&str>,
    ) -> anyhow::Result<Self> {
        Self::load_or_new_with_checkpoint(genesis, genesis_time_ms, data_dir, None)
    }

    /// Like [`Self::load_or_new`], preferring `checkpoint` (committed in the
    /// same state-DB batch as the account state) over `governance.json`,
    /// which can be ahead of or behind the recovered state after a crash.
    pub fn load_or_new_with_checkpoint(
        genesis: &GenesisConfig,
        genesis_time_ms: u64,
        data_dir: Option<&str>,
        checkpoint: Option<Vec<u8>>,
    ) -> anyhow::Result<Self> {
        let persistence_path = data_dir.map(|dir| Path::new(dir).join(GOVERNANCE_FILE));
        let expected_genesis_config_hash = hex::encode(genesis_config_hash(genesis)?);
        let state = if let Some(path) = &persistence_path {
            if checkpoint.is_some() || path.exists() {
                let bytes = match checkpoint {
                    Some(bytes) => bytes,
                    None => std::fs::read(path)?,
                };
                let mut state: GovernanceState = serde_json::from_slice(&bytes)?;
                sync_affiliate_counts(&mut state)?;
                if let Some(found_hash) = &state.genesis_config_hash {
                    if found_hash != &expected_genesis_config_hash {
                        anyhow::bail!(
                            "persisted governance at '{}' was created with a different genesis config; clean the data_dir or restore the matching genesis file",
                            path.display()
                        );
                    }
                } else {
                    let expected_ids = expected_genesis_node_ids(genesis)?;
                    let persisted_ids = state.node_registry.registered_node_ids();
                    if persisted_ids != expected_ids {
                        anyhow::bail!(
                            "persisted governance at '{}' does not match the current genesis validator identities; clean the data_dir or restore the matching genesis file",
                            path.display()
                        );
                    }
                    state.genesis_config_hash = Some(expected_genesis_config_hash.clone());
                }
                state
            } else {
                build_governance_state(genesis, genesis_time_ms)?
            }
        } else {
            build_governance_state(genesis, genesis_time_ms)?
        };

        let founder_id_com = crate::genesis::parse_founder_id_com(genesis)?;
        let validator_admission_policy = genesis.validator_admission_policy.clone();
        validate_admission_policy(&validator_admission_policy)?;

        Ok(Self {
            state,
            snapshots: BTreeMap::new(),
            persistence_path,
            genesis_time_ms,
            founder_id_com,
            validator_admission_policy,
            leader_seed: [0u8; 32],
            mev_ace_encrypted: genesis.mev_ace_encrypted.clone(),
            validator_bond: genesis.validator_bond,
            chain_id: genesis.chain_id,
            verified_resolution: Arc::default(),
        })
    }

    pub fn persist(&self) -> anyhow::Result<()> {
        let Some(path) = &self.persistence_path else {
            return Ok(());
        };
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let bytes = serde_json::to_vec_pretty(&self.state)?;
        let temp_path = path.with_extension("json.tmp");
        std::fs::write(&temp_path, &bytes)?;
        std::fs::rename(&temp_path, path)?;
        Ok(())
    }

    /// Serialize the governance state and return (path, bytes) for off-thread persistence.
    /// Returns None if no persistence path is configured.
    pub fn serialize_for_persist(&self) -> Option<(std::path::PathBuf, Vec<u8>)> {
        let path = self.persistence_path.clone()?;
        let bytes = serde_json::to_vec_pretty(&self.state).ok()?;
        Some((path, bytes))
    }

    /// Clone governance state for background persistence (serialize+write off consensus).
    pub fn clone_for_async_persist(&self) -> Option<GovernancePersistSnapshot> {
        let path = self.persistence_path.clone()?;
        Some(GovernancePersistSnapshot {
            path,
            state: self.state.clone(),
        })
    }

    /// Drop per-slot rollback snapshots older than `cutoff`.
    pub fn prune_snapshots(&mut self, cutoff: u64) {
        self.snapshots.retain(|slot, _| *slot >= cutoff);
    }

    /// Serialized governance state as of the end of block `slot`, if known.
    ///
    /// `snapshot(slot)` records the state *before* applying `slot`, and only
    /// slots that hold a block get one, so the state after `slot` is the
    /// snapshot taken for the next stored block, or the live state when
    /// `slot` is the tip.
    pub fn checkpoint_bytes_after<B: ace_model::block_store::BlockStore + ?Sized>(
        &self,
        slot: u64,
        blocks: &B,
    ) -> Option<Vec<u8>> {
        let state = match blocks.first_block_slot_from(slot.checked_add(1)?) {
            None => &self.state,
            Some(next) => self.snapshots.get(&next)?,
        };
        serde_json::to_vec(state).ok()
    }

    /// Replace governance with a checkpoint verified by snapshot sync.
    pub fn restore_checkpoint(&mut self, bytes: &[u8]) -> anyhow::Result<()> {
        let mut state: GovernanceState = serde_json::from_slice(bytes)?;
        sync_affiliate_counts(&mut state)?;
        self.state = state;
        self.snapshots.clear();
        Ok(())
    }

    /// Governance as it stood just before block `slot` was applied, read from
    /// the rollback snapshot for `slot`; None once that snapshot is pruned.
    pub fn before_slot(&self, slot: u64) -> Option<Self> {
        Some(Self {
            state: self.snapshots.get(&slot)?.clone(),
            snapshots: BTreeMap::new(),
            persistence_path: None,
            genesis_time_ms: self.genesis_time_ms,
            founder_id_com: self.founder_id_com,
            validator_admission_policy: self.validator_admission_policy.clone(),
            leader_seed: self.leader_seed,
            mev_ace_encrypted: self.mev_ace_encrypted.clone(),
            validator_bond: self.validator_bond,
            chain_id: self.chain_id,
            verified_resolution: self.verified_resolution.clone(),
        })
    }

    pub fn snapshot(&mut self, slot: u64) {
        self.snapshots.insert(slot, self.state.clone());
    }

    pub fn rollback(&mut self, slot: u64) {
        if let Some(snapshot) = self.snapshots.get(&slot).cloned() {
            self.state = snapshot;
        }
        self.snapshots.retain(|snap_slot, _| *snap_slot < slot);
    }

    pub fn ensure_validator_active(&self, local_id: &AccountId) -> anyhow::Result<()> {
        let now_ms = current_time_ms();
        let node = self
            .state
            .node_registry
            .get_node(local_id)
            .ok_or_else(|| anyhow::anyhow!("validator {} is not registered", local_id))?;
        if !node.is_consensus_eligible(now_ms) {
            anyhow::bail!("validator {} is not active", local_id);
        }
        Ok(())
    }

    pub fn apply_completed_block(
        &mut self,
        state: &mut ShardedState,
        validator_set: &ValidatorSet,
        charged_tx_count: u64,
        private_note_fees: u64,
        block_timestamp_ms: u64,
        producer: &BlockProducer,
    ) -> anyhow::Result<EpochSettlement> {
        let mut settlement = EpochSettlement::default();
        let downtime_targets = self.note_block_producer(validator_set, producer)?;
        for target in downtime_targets {
            let penalty = self.slash_downtime(state, &target)?;
            tracing::warn!(
                validator = hex::encode(target.0),
                penalty,
                "downtime slash applied from committed BlockProducer"
            );
        }
        // Confidential transfers and encrypted-NFT storage fees never pass
        // through flat TX_FEE accounting, so accrue them before the epoch
        // may roll over.
        self.state.epoch_tracker.accrue_fees(private_note_fees);
        if let Some(completed_epoch) = self.state.epoch_tracker.on_block(charged_tx_count) {
            settlement.completed_epoch = Some(completed_epoch);
            let window_start_ms = self.epoch_start_ms(completed_epoch);
            let window_end_ms = window_start_ms + epoch_duration_ms();
            self.roll_epoch_performance(window_end_ms);

            let reward_profiles = self.reward_profiles(validator_set, window_end_ms);
            if !reward_profiles.is_empty() {
                let fees = self.state.epoch_tracker.take_fees();
                let block_reward = RewardEngine::epoch_reward_pool(
                    completed_epoch,
                    self.state.epoch_tracker.total_minted(),
                    reward_profiles.len() as u64,
                );
                let rewards = RewardEngine::distribute(
                    completed_epoch,
                    self.state.epoch_tracker.total_minted(),
                    fees,
                    &reward_profiles,
                );
                for (validator, amount) in &rewards {
                    if state.get(validator).is_none() {
                        state.insert(Account::new(*validator));
                    }
                    credit_balance(state, validator, *amount)?;
                }
                self.state.epoch_tracker.record_mint(block_reward);
                settlement.rewards = rewards;
            }

            settlement.affiliate_payouts =
                self.settle_affiliate_fees(state, window_start_ms, window_end_ms)?;
            sync_affiliate_counts(&mut self.state)?;

            // ── Admission adjustment (BTC-style dynamic node quota) ──
            let epoch_txs = self.state.epoch_tracker.last_epoch_tx_count();
            let active_count = self.state.node_registry.active_nodes().len() as u32;
            let decision = self.state.admission_controller.on_epoch_boundary(
                completed_epoch,
                epoch_txs,
                active_count,
            );

            if decision.slots_to_release > 0 {
                let now_ms = block_timestamp_ms;
                let promoted = self
                    .state
                    .node_registry
                    .promote_standby(decision.slots_to_release, now_ms);
                settlement.promoted_nodes = promoted;
            }
            settlement.admission_decision = Some(decision);
            settlement.finalized_exits = self.finalize_pending_exits(completed_epoch, state)?;
        }
        Ok(settlement)
    }

    /// Slash an equivocator during block execution, against the execution tree.
    ///
    /// This is the only path that may punish equivocation: it runs inside a
    /// transaction whose evidence every node re-verifies, so all nodes apply the
    /// identical bond change and agree on the resulting state root. The whole
    /// remaining bond goes to the treasury (every slash comes
    /// from the bond, never from the liquid balance), and the validator is suspended,
    /// unless no other validator of `full_validator_set` is Active: then it keeps its
    /// seat, since suspending it would leave the effective validator set empty and halt
    /// the chain.
    pub fn slash_equivocator_in_tree(
        &mut self,
        validator: &AccountId,
        full_validator_set: &ValidatorSet,
        state: &mut StateTree,
    ) -> anyhow::Result<u64> {
        let taken = self.slash_bond(state, validator, equivocation_slash_amount)?;
        let another_active = full_validator_set.validators().iter().any(|v| {
            v.id_com != *validator
                && self
                    .state
                    .node_registry
                    .get_node(&v.id_com)
                    .is_some_and(|n| n.status == NodeStatus::Active)
        });
        if another_active && self.state.node_registry.get_node(validator).is_some() {
            let _ = self
                .state
                .node_registry
                .set_status(validator, NodeStatus::Suspended);
        }
        Ok(taken)
    }

    /// Move `amount(bond)` (capped at the bond) from `validator`'s bond to the
    /// treasury, the penalty of double-sign and downtime. Only double-sign also
    /// suspends the validator.
    fn slash_bond<S: BondLedger>(
        &mut self,
        state: &mut S,
        validator: &AccountId,
        amount: impl FnOnce(u64) -> u64,
    ) -> anyhow::Result<u64> {
        let taken = take_bond(state, validator, amount, &TREASURY_ACCOUNT)?;
        if taken > 0 {
            self.note_validator_failure(validator);
        }
        Ok(taken)
    }

    /// Admit a new validator into the node registry (Active status).
    /// Called by node.rs after a committed block contains an `ApproveValidator` tx.
    /// Returns the `Validator` to insert into `full_validator_set`, or an error
    /// if the validator is already registered.
    ///
    /// With the encrypted lane on, the candidate needs an ML-DSA-44 signing key and
    /// `kem_key`, a registration for any period not after the current period of the
    /// block at `slot`; the key enters the committee with the
    /// admission. The committee may not grow beyond `max_committee_size`.
    ///
    /// Once every check passes, `validator_bond` moves from the candidate's account into
    /// the bond account; an account that cannot post it fails the
    /// admission with no state change.
    ///
    /// The candidate must consent: `authorization` is a signature by an auth
    /// key of the candidate account over [`ace_engine::executor::validator_admission_message`],
    /// and `slot` must not be after its `expires_at_slot`.
    #[allow(clippy::too_many_arguments)]
    pub fn admit_validator(
        &mut self,
        state: &mut ShardedState,
        sender: AccountId,
        candidate_id_com: AccountId,
        authorization: &CandidateAuthorization,
        signing_pubkey_bytes: &[u8],
        kem_key: Option<&RegisterKemKey>,
        full_validator_set: &mut ValidatorSet,
        block_timestamp_ms: u64,
        slot: u64,
    ) -> anyhow::Result<Validator> {
        validate_approve_validator_sender(
            &ExecutionPolicy {
                founder_id_com: self.founder_id_com,
            },
            sender,
        )
        .map_err(|e| anyhow::anyhow!("{e}"))?;
        self.admit_candidate(
            state,
            candidate_id_com,
            authorization,
            signing_pubkey_bytes,
            kem_key,
            full_validator_set,
            block_timestamp_ms,
            slot,
        )
    }

    /// The admission itself, after the founder check.
    #[allow(clippy::too_many_arguments)]
    fn admit_candidate(
        &mut self,
        state: &mut ShardedState,
        candidate_id_com: AccountId,
        authorization: &CandidateAuthorization,
        signing_pubkey_bytes: &[u8],
        kem_key: Option<&RegisterKemKey>,
        full_validator_set: &mut ValidatorSet,
        block_timestamp_ms: u64,
        slot: u64,
    ) -> anyhow::Result<Validator> {
        anyhow::ensure!(
            !is_system_account(&candidate_id_com),
            "validator candidate {} is a system account",
            hex::encode(candidate_id_com.0)
        );
        if self
            .state
            .node_registry
            .get_node(&candidate_id_com)
            .is_some()
        {
            anyhow::bail!(
                "validator {} is already registered",
                hex::encode(candidate_id_com.0)
            );
        }
        if !self.state.node_registry.has_capacity() {
            anyhow::bail!("validator registry is at capacity");
        }
        self.verify_candidate_authorization(
            state,
            &candidate_id_com,
            authorization,
            signing_pubkey_bytes,
            kem_key,
            slot,
        )?;
        let signing_pubkey = parse_signing_pubkey(signing_pubkey_bytes)?;
        match self.validator_admission_policy.as_str() {
            "devnet-derived" => {
                let expected_pubkey = devnet_signing_pubkey(&candidate_id_com.0)?;
                if signing_pubkey != expected_pubkey {
                    anyhow::bail!(
                        "signing_pubkey does not match deterministic devnet key for validator {}",
                        hex::encode(candidate_id_com.0)
                    );
                }
            }
            "founder-provided" => {}
            other => anyhow::bail!("unsupported validator_admission_policy: {other}"),
        }
        if full_validator_set
            .validators()
            .iter()
            .any(|existing| existing.signing_pubkey == signing_pubkey)
        {
            anyhow::bail!("signing_pubkey is already assigned to another validator");
        }
        let admitted_kem_key = match self.mev_ace_encrypted.as_ref() {
            Some(params) => {
                let current = slot / params.kem_period_blocks;
                let registration = kem_key.ok_or_else(|| {
                    anyhow::anyhow!("validator admission requires an ML-KEM key registration")
                })?;
                anyhow::ensure!(
                    registration.validator == candidate_id_com.0,
                    "the ML-KEM key registration names another validator"
                );
                anyhow::ensure!(
                    registration.period <= current,
                    "admission key period {} is after the current period {current}",
                    registration.period
                );
                verify_kem_registration(
                    &signing_pubkey,
                    &self.leader_seed,
                    self.chain_id,
                    registration.period,
                    &candidate_id_com,
                    &registration.ek,
                    registration.signature.as_bytes(),
                )?;
                anyhow::ensure!(
                    self.effective_validator_set(full_validator_set, block_timestamp_ms)
                        .len()
                        < params.max_committee_size as usize,
                    "the committee is at max_committee_size ({})",
                    params.max_committee_size
                );
                Some((registration.period, KemKey(registration.ek)))
            }
            None => None,
        };
        // A fresh index: after a runtime-admitted validator is removed at unbonding,
        // `len()` can name an index still in use.
        let index = full_validator_set
            .validators()
            .iter()
            .map(|existing| existing.index)
            .max()
            .map_or(Ok(0), |max| {
                max.checked_add(1)
                    .ok_or_else(|| anyhow::anyhow!("validator index overflows u32"))
            })?;
        let validator = Validator {
            id_com: candidate_id_com,
            stake: APPROVED_VALIDATOR_STAKE,
            index,
            signing_pubkey,
            capabilities: ace_runtime::types::capability::ValidatorCapabilities {
                evm_core: true,
                btc_payments: false,
                solana_light: false,
            },
        };
        // Every fallible check runs before the first state change, and the bond is
        // locked last, so a failed admission leaves no state change.
        let mut admitted_set = full_validator_set.clone();
        admitted_set
            .add_validator(validator.clone())
            .map_err(|e| anyhow::anyhow!("validator admission failed: {e}"))?;
        let bond = bond_after_lock(state, &candidate_id_com, self.validator_bond)?;

        let node_info = ace_model::node_registry::NodeInfo {
            id_com: candidate_id_com,
            status: NodeStatus::Active,
            registered_at_ms: block_timestamp_ms,
            activated_at_ms: block_timestamp_ms,
            label: String::new(),
            affiliate_count: 0,
            jurisdiction_code: String::new(),
            kyc_status: ace_model::node_registry::KycStatus::Approved,
            kyc_reviewed_at_ms: block_timestamp_ms,
            kyc_expires_at_ms: None,
            natural_person: true,
            standby_rank: None,
            perf_ema_bps: ace_model::node_registry::DEFAULT_PERF_EMA_BPS,
            current_epoch_successes: 0,
            current_epoch_failures: 0,
        };
        self.state.node_registry.register_node(node_info)?;
        *full_validator_set = admitted_set;
        self.state.approved_validators.push(validator.clone());
        if let Some((period, key)) = admitted_kem_key {
            self.state.kem_keys.insert((candidate_id_com, period), key);
        }
        lock_bond(state, &candidate_id_com, self.validator_bond, bond)?;
        Ok(validator)
    }

    /// Check the candidate's consent to its admission.
    fn verify_candidate_authorization(
        &self,
        state: &ShardedState,
        candidate: &AccountId,
        authorization: &CandidateAuthorization,
        signing_pubkey_bytes: &[u8],
        kem_key: Option<&RegisterKemKey>,
        slot: u64,
    ) -> anyhow::Result<()> {
        anyhow::ensure!(
            slot <= authorization.expires_at_slot,
            "candidate authorization expired at slot {}",
            authorization.expires_at_slot
        );
        let key = state
            .get(candidate)
            .and_then(|account| {
                account
                    .auth_key_for_algorithm(authorization.signature.algorithm)
                    .filter(|key| !key.is_zero())
                    .cloned()
            })
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "candidate {} has no auth key for the authorization signature",
                    hex::encode(candidate.0)
                )
            })?;
        let message = validator_admission_message(
            self.chain_id,
            &self.leader_seed,
            candidate,
            signing_pubkey_bytes,
            kem_key,
            authorization.expires_at_slot,
        );
        anyhow::ensure!(
            ace_runtime::crypto::sig_algo::verify_signature(&key, &message, &authorization.signature),
            "candidate authorization signature is invalid"
        );
        Ok(())
    }

    /// The consecutive downtime misses recorded for `validator`, for tests.
    #[cfg(test)]
    pub(crate) fn leader_miss_count(&self, validator: &AccountId) -> u32 {
        self.state.leader_miss_counts.get(validator).copied().unwrap_or(0)
    }

    /// `candidate_key`'s authorization of an admission on this chain, for tests.
    #[cfg(test)]
    pub(crate) fn test_candidate_authorization(
        &self,
        candidate_key: &ace_runtime::crypto::sig_algo::LocalSigningKey,
        candidate: &AccountId,
        signing_pubkey_bytes: &[u8],
        kem_key: Option<&RegisterKemKey>,
        expires_at_slot: u64,
    ) -> CandidateAuthorization {
        CandidateAuthorization {
            expires_at_slot,
            signature: candidate_key.sign(&validator_admission_message(
                self.chain_id,
                &self.leader_seed,
                candidate,
                signing_pubkey_bytes,
                kem_key,
                expires_at_slot,
            )),
        }
    }

    /// Schedule validator exit into the unbonding queue.
    /// Founder may exit any seat; a validator may exit only themselves. A founder-ordered
    /// exit of another seat counts against [`MAX_FOUNDER_EXITS_PER_EPOCH`].
    pub fn exit_validator(
        &mut self,
        sender: AccountId,
        target_id_com: AccountId,
        full_validator_set: &mut ValidatorSet,
    ) -> anyhow::Result<()> {
        let is_founder = self.founder_id_com == Some(sender);
        let is_self = sender == target_id_com;
        if !is_founder && !is_self {
            anyhow::bail!(
                "OP_EXIT_VALIDATOR sender {} is neither target nor founder",
                hex::encode(sender.0)
            );
        }
        if is_self {
            return self.schedule_exit(target_id_com, full_validator_set);
        }
        let epoch = self.state.epoch_tracker.current_epoch();
        let used = if self.state.founder_exit_epoch == epoch {
            self.state.founder_exits_in_epoch
        } else {
            0
        };
        anyhow::ensure!(
            used < MAX_FOUNDER_EXITS_PER_EPOCH,
            "founder-ordered exits reached {MAX_FOUNDER_EXITS_PER_EPOCH} this epoch"
        );
        self.schedule_exit(target_id_com, full_validator_set)?;
        self.state.founder_exit_epoch = epoch;
        self.state.founder_exits_in_epoch = used + 1;
        Ok(())
    }

    /// Immediately marks    /// Schedule validator exit into the unbonding queue.
    /// Immediately marks the node `Exiting` (drops consensus eligibility) but
    /// keeps it in `approved_validators` until `EXIT_UNBONDING_EPOCHS` elapse.
    fn schedule_exit(
        &mut self,
        target_id_com: AccountId,
        full_validator_set: &mut ValidatorSet,
    ) -> anyhow::Result<()> {
        if self.state.pending_exits.contains_key(&target_id_com) {
            anyhow::bail!(
                "validator {} already has a pending exit",
                hex::encode(target_id_com.0)
            );
        }
        let in_set = full_validator_set
            .validators()
            .iter()
            .any(|v| v.id_com == target_id_com)
            || self
                .state
                .approved_validators
                .iter()
                .any(|v| v.id_com == target_id_com)
            || self.state.node_registry.get_node(&target_id_com).is_some();
        if !in_set {
            anyhow::bail!(
                "validator {} is not registered",
                hex::encode(target_id_com.0)
            );
        }
        // Count seats that are still consensus-active (not already Exiting/Removed).
        let remaining_active = full_validator_set
            .validators()
            .iter()
            .filter(|v| {
                if v.id_com == target_id_com {
                    return false;
                }
                match self.state.node_registry.get_node(&v.id_com) {
                    Some(n) => n.status == NodeStatus::Active,
                    // Genesis validators may lack registry rows — treat as active.
                    None => !self.state.pending_exits.contains_key(&v.id_com),
                }
            })
            .count();
        if remaining_active == 0 {
            anyhow::bail!("cannot exit the last active validator");
        }

        let eligible_at = self
            .state
            .epoch_tracker
            .current_epoch()
            .saturating_add(EXIT_UNBONDING_EPOCHS);
        self.state.pending_exits.insert(target_id_com, eligible_at);
        // A seat belongs to a validator in the set, so every exit path releases it.
        self.state.bootstrap_seats.remove(&target_id_com);
        if self.state.node_registry.get_node(&target_id_com).is_some() {
            let _ = self
                .state
                .node_registry
                .set_status(&target_id_com, NodeStatus::Exiting);
        }
        Ok(())
    }

    /// Final-remove validators whose unbonding window ended at or before `epoch`
    /// and return each one's remaining bond to its account. The
    /// bond stays in the ledger until then, so evidence executed during the
    /// unbonding window still slashes it.
    pub fn finalize_pending_exits(
        &mut self,
        epoch: u64,
        state: &mut ShardedState,
    ) -> anyhow::Result<Vec<AccountId>> {
        let due: Vec<AccountId> = self
            .state
            .pending_exits
            .iter()
            .filter(|(_, eligible)| **eligible <= epoch)
            .map(|(id, _)| *id)
            .collect();
        let mut out = Vec::new();
        for id in due {
            take_bond(state, &id, |bond| bond, &id)?;
            self.state.pending_exits.remove(&id);
            self.state.approved_validators.retain(|v| v.id_com != id);
            if self.state.node_registry.get_node(&id).is_some() {
                let _ = self
                    .state
                    .node_registry
                    .set_status(&id, NodeStatus::Removed);
            }
            out.push(id);
        }
        Ok(out)
    }

    pub fn pending_exits(&self) -> &BTreeMap<AccountId, u64> {
        &self.state.pending_exits
    }

    pub fn effective_validator_set(
        &self,
        full_validator_set: &ValidatorSet,
        now_ms: u64,
    ) -> ValidatorSet {
        let active_ids: BTreeSet<AccountId> = self
            .state
            .node_registry
            .active_nodes()
            .into_iter()
            .filter(|node| node.is_consensus_eligible(now_ms))
            .map(|node| node.id_com)
            .collect();
        full_validator_set.filtered(&active_ids)
    }

    /// The validators of `full_validator_set` that double-sign evidence can
    /// slash: every one not Removed. An Exiting or Suspended validator keeps
    /// its bond until its unbonding ends, so its double sign is still slashed.
    pub fn slashable_validator_set(&self, full_validator_set: &ValidatorSet) -> ValidatorSet {
        let slashable: BTreeSet<AccountId> = full_validator_set
            .validators()
            .iter()
            .map(|validator| validator.id_com)
            .filter(|id| {
                self.state
                    .node_registry
                    .get_node(id)
                    .is_none_or(|node| node.status != NodeStatus::Removed)
            })
            .collect();
        full_validator_set.filtered(&slashable)
    }

    /// Genesis `mev_ace_encrypted` group; `None` when the encrypted lane is off.
    pub fn encrypted_params(&self) -> Option<&MevAceEncryptedParams> {
        self.mev_ace_encrypted.as_ref()
    }

    /// The encrypted-lane resolution verified last ([`crate::encrypted_lane::check_resolution`]).
    pub fn verified_resolution(&self) -> &crate::encrypted_lane::VerifiedResolution {
        &self.verified_resolution
    }

    /// Genesis time in Unix ms: the timestamp of the genesis state, which the
    /// encrypted lane uses for the committee of the first block.
    pub fn genesis_time_ms(&self) -> u64 {
        self.genesis_time_ms
    }

    /// Key period of the block at `slot`: `slot / kem_period_blocks`. The
    /// period-switch block is the first block whose period exceeds its parent's, whatever
    /// the slot gap. `None` when the encrypted lane is off.
    pub fn kem_period(&self, slot: u64) -> Option<u64> {
        self.mev_ace_encrypted
            .as_ref()
            .map(|params| slot / params.kem_period_blocks)
    }

    /// Execute `RegisterKemKey` (`0x6A`) in the block at `slot`: `validator`
    /// is in `full_validator_set`, `period` is the next period (G-4: at most one pending
    /// key per validator, so the registry stays bounded), the validator has
    /// no key for `period` yet, `ek` passes the FIPS 203 section 7.2 input check, and the
    /// signature is the validator's ML-DSA-44 signature over the domain-tagged message with
    /// `genesis_hash`, `chain_id` and `period`. Two validators may register the same
    /// key. The key takes effect in the first block of `period`.
    pub fn register_kem_key(
        &mut self,
        registration: &RegisterKemKey,
        full_validator_set: &ValidatorSet,
        slot: u64,
    ) -> anyhow::Result<()> {
        let current = self
            .kem_period(slot)
            .ok_or_else(|| anyhow::anyhow!("RegisterKemKey requires genesis mev_ace_encrypted"))?;
        let validator_id = AccountId(registration.validator);
        let validator = full_validator_set.get_by_id(&validator_id).ok_or_else(|| {
            anyhow::anyhow!(
                "RegisterKemKey: {} is not a validator",
                hex::encode(validator_id.0)
            )
        })?;
        anyhow::ensure!(
            registration.period == current + 1,
            "RegisterKemKey period {} must be the next period {}",
            registration.period,
            current + 1
        );
        anyhow::ensure!(
            !self
                .state
                .kem_keys
                .contains_key(&(validator_id, registration.period)),
            "RegisterKemKey: validator {} already registered a key for period {}",
            hex::encode(validator_id.0),
            registration.period
        );
        verify_kem_registration(
            &validator.signing_pubkey,
            &self.leader_seed,
            self.chain_id,
            registration.period,
            &validator_id,
            &registration.ek,
            registration.signature.as_bytes(),
        )?;
        // Keys older than the one in force can never enter a committee again.
        let superseded: Vec<(AccountId, u64)> = self
            .kem_key_in_force(&validator_id, current)
            .map(|(in_force, _)| {
                self.state
                    .kem_keys
                    .range((validator_id, 0)..(validator_id, in_force))
                    .map(|(key, _)| *key)
                    .collect()
            })
            .unwrap_or_default();
        for key in superseded {
            self.state.kem_keys.remove(&key);
        }
        self.state
            .kem_keys
            .insert((validator_id, registration.period), KemKey(registration.ek));
        Ok(())
    }

    /// Every key the registry holds for `validator`, by registered period, which
    /// the validator's configured ACE-GF roots must derive.
    pub fn kem_keys_of(&self, validator: &AccountId) -> Vec<(u64, [u8; ace_te::EK_LEN])> {
        self.state
            .kem_keys
            .range((*validator, 0)..=(*validator, u64::MAX))
            .map(|((_, period), key)| (*period, key.0))
            .collect()
    }

    /// The latest key `validator` registered for a period not after `period`, with
    /// that registered period.
    fn kem_key_in_force(&self, validator: &AccountId, period: u64) -> Option<(u64, &KemKey)> {
        self.state
            .kem_keys
            .range((*validator, 0)..=(*validator, period))
            .next_back()
            .map(|((_, registered), key)| (*registered, key))
    }

    /// The encrypted-lane committee in force after executing the block at `slot` with
    /// timestamp `block_timestamp_ms`, i.e. for the next block; its `root()` is the
    /// block's `next_committee_root`. Members are the
    /// effective validator set after the block's governance effects, filtered at the
    /// block's own timestamp, ordered by `id_com`, each with its ML-DSA-44 key and
    /// the latest key it registered for a period not after `period(slot)`; a validator
    /// that registered nothing newer keeps its key, so the committee size does not change.
    /// An exit request changes the committee in its own block, the end of the
    /// unbonding window does not. For governance built from genesis, `slot` 0 and
    /// the genesis time give the genesis committee. `None` when the encrypted lane is off.
    pub fn next_committee(
        &self,
        full_validator_set: &ValidatorSet,
        block_timestamp_ms: u64,
        slot: u64,
    ) -> anyhow::Result<Option<ace_te::Committee>> {
        let Some(period) = self.kem_period(slot) else {
            return Ok(None);
        };
        let members = self
            .effective_validator_set(full_validator_set, block_timestamp_ms)
            .validators()
            .iter()
            .map(|validator| {
                let id = hex::encode(validator.id_com.0);
                anyhow::ensure!(
                    validator.signing_pubkey.algorithm == SignatureAlgorithm::MlDsa44,
                    "committee member {id} has no ML-DSA-44 signing key"
                );
                let (key_period, key) = self
                    .kem_key_in_force(&validator.id_com, period)
                    .ok_or_else(|| {
                        anyhow::anyhow!("committee member {id} has no ML-KEM key for period {period}")
                    })?;
                Ok(ace_te::Member {
                    id_com: validator.id_com.0,
                    signing_pubkey: validator.signing_pubkey.bytes.clone(),
                    ek: key.0,
                    key_period,
                })
            })
            .collect::<anyhow::Result<Vec<_>>>()?;
        ace_te::Committee::new(self.leader_seed, self.chain_id, members)
            .map(Some)
            .map_err(|e| anyhow::anyhow!("encrypted-lane committee: {e}"))
    }

    /// Get the current admission controller state (read-only).
    pub fn admission_controller(&self) -> &AdmissionController {
        &self.state.admission_controller
    }

    /// Credit the committing leader and charge the proposers of the earlier
    /// rounds of this height that the block proves ended by timeout, all read from
    /// the committed block.
    ///
    /// Only a round with a valid [`RoundTimeoutCertificate`] counts as missed:
    /// a round left by a 1/3 skip-ahead or a wall-clock alignment has
    /// no honest nil precommits, so a single validator cannot get honest proposers
    /// charged. An invalid certificate makes the block invalid.
    ///
    /// Returns validators that crossed the downtime miss threshold this block
    /// (deterministic slash candidates). Miss streaks advance at most once per
    /// committed height per validator.
    fn note_block_producer(
        &mut self,
        validator_set: &ValidatorSet,
        producer: &BlockProducer,
    ) -> anyhow::Result<Vec<AccountId>> {
        let mut slash_targets = Vec::new();
        let schedule = LeaderSchedule::new(self.leader_seed);
        let mut missed_this_height: BTreeSet<AccountId> = BTreeSet::new();
        let max_certificates = max_round_timeouts(validator_set.len());
        anyhow::ensure!(
            producer.round_timeouts.len() <= max_certificates,
            "block carries {} timeout certificates, limit {max_certificates}",
            producer.round_timeouts.len()
        );
        let mut previous_round: Option<u32> = None;
        for certificate in &producer.round_timeouts {
            anyhow::ensure!(
                previous_round.is_none_or(|previous| certificate.round > previous),
                "timeout certificates are not in strictly increasing round order"
            );
            anyhow::ensure!(
                certificate.round < producer.round,
                "timeout certificate for round {} is not before the block's round {}",
                certificate.round,
                producer.round
            );
            verify_round_timeout(validator_set, self.chain_id, producer.height, certificate)?;
            previous_round = Some(certificate.round);
            let proposer = schedule.proposer_for_height_round(
                producer.height,
                certificate.round,
                validator_set,
            );
            if proposer != producer.leader {
                self.note_validator_failure(&proposer);
                missed_this_height.insert(proposer);
            }
        }
        for proposer in missed_this_height {
            let counter = self.state.leader_miss_counts.entry(proposer).or_insert(0);
            *counter = counter.saturating_add(1);
            if *counter == DOWNTIME_CONSECUTIVE_MISS_SLASH {
                slash_targets.push(proposer);
            }
        }
        self.note_validator_success(&producer.leader);
        Ok(slash_targets)
    }

    fn note_validator_success(&mut self, validator: &AccountId) {
        if let Some(node) = self.state.node_registry.get_node_mut(validator) {
            node.current_epoch_successes = node.current_epoch_successes.saturating_add(1);
        }
        // Reset consecutive miss counters on successful block production.
        self.state.leader_miss_counts.remove(validator);
    }

    pub fn note_validator_failure(&mut self, validator: &AccountId) {
        if let Some(node) = self.state.node_registry.get_node_mut(validator) {
            node.current_epoch_failures = node.current_epoch_failures.saturating_add(1);
        }
    }

    /// Slash for prolonged downtime using committed BlockProducer counters.
    /// The penalty comes from the validator's bond.
    pub fn slash_downtime(
        &mut self,
        state: &mut ShardedState,
        validator: &AccountId,
    ) -> anyhow::Result<u64> {
        let penalty = self.slash_bond(state, validator, downtime_slash_amount)?;
        // Reset miss counter so we do not slash again until another streak.
        self.state.leader_miss_counts.remove(validator);
        Ok(penalty)
    }

    /// Bootstrap seat admit (founder-gated; requires genesis bootstrap.enabled). The seat
    /// is admitted like [`Self::admit_validator`], with the same key requirements.
    #[allow(clippy::too_many_arguments)]
    pub fn bootstrap_admit(
        &mut self,
        state: &mut ShardedState,
        sender: AccountId,
        candidate_id_com: AccountId,
        authorization: &CandidateAuthorization,
        signing_pubkey_bytes: &[u8],
        kem_key: Option<&RegisterKemKey>,
        tier: u8,
        term_epochs: u64,
        full_validator_set: &mut ValidatorSet,
        block_timestamp_ms: u64,
        slot: u64,
    ) -> anyhow::Result<Validator> {
        validate_approve_validator_sender(
            &ExecutionPolicy {
                founder_id_com: self.founder_id_com,
            },
            sender,
        )
        .map_err(|e| anyhow::anyhow!("{e}"))?;
        self.admit_bootstrap_seat(
            state,
            candidate_id_com,
            authorization,
            signing_pubkey_bytes,
            kem_key,
            tier,
            term_epochs,
            full_validator_set,
            block_timestamp_ms,
            slot,
        )
    }

    /// The seat admission itself, after the founder check.
    #[allow(clippy::too_many_arguments)]
    fn admit_bootstrap_seat(
        &mut self,
        state: &mut ShardedState,
        candidate_id_com: AccountId,
        authorization: &CandidateAuthorization,
        signing_pubkey_bytes: &[u8],
        kem_key: Option<&RegisterKemKey>,
        tier: u8,
        term_epochs: u64,
        full_validator_set: &mut ValidatorSet,
        block_timestamp_ms: u64,
        slot: u64,
    ) -> anyhow::Result<Validator> {
        let params = self
            .state
            .bootstrap_params
            .as_ref()
            .filter(|p| p.enabled)
            .ok_or_else(|| anyhow::anyhow!("bootstrap disabled in genesis"))?
            .clone();
        let core_count = self
            .state
            .bootstrap_seats
            .values()
            .filter(|s| s.tier == ace_engine::executor::BOOTSTRAP_TIER_CORE)
            .count() as u32;
        let student_count = self
            .state
            .bootstrap_seats
            .values()
            .filter(|s| s.tier == ace_engine::executor::BOOTSTRAP_TIER_STUDENT)
            .count() as u32;
        match tier {
            ace_engine::executor::BOOTSTRAP_TIER_CORE if core_count >= params.core_seat_cap => {
                anyhow::bail!("bootstrap core seat cap reached ({})", params.core_seat_cap);
            }
            ace_engine::executor::BOOTSTRAP_TIER_STUDENT
                if student_count >= params.student_seat_cap =>
            {
                anyhow::bail!(
                    "bootstrap student seat cap reached ({})",
                    params.student_seat_cap
                );
            }
            ace_engine::executor::BOOTSTRAP_TIER_OPEN => {
                // Open tier is not a Gate M2 product path; refuse until a
                // dedicated cap ships. Keeps messaging honest (no uncapped open).
                anyhow::bail!("bootstrap open tier is disabled");
            }
            ace_engine::executor::BOOTSTRAP_TIER_CORE
            | ace_engine::executor::BOOTSTRAP_TIER_STUDENT => {}
            other => anyhow::bail!("unknown bootstrap tier 0x{other:02x}"),
        }
        let validator = self.admit_candidate(
            state,
            candidate_id_com,
            authorization,
            signing_pubkey_bytes,
            kem_key,
            full_validator_set,
            block_timestamp_ms,
            slot,
        )?;
        let term = if term_epochs == 0 {
            params.student_term_epochs
        } else {
            term_epochs
        };
        let term_end = if tier == ace_engine::executor::BOOTSTRAP_TIER_STUDENT {
            Some(
                self.state
                    .epoch_tracker
                    .current_epoch()
                    .saturating_add(term),
            )
        } else {
            None
        };
        self.state.bootstrap_seats.insert(
            candidate_id_com,
            BootstrapSeat {
                tier,
                term_end_epoch: term_end,
                admitted_epoch: self.state.epoch_tracker.current_epoch(),
            },
        );
        Ok(validator)
    }

    /// Recycle a Bootstrap seat (founder, or any sender once term ended).
    pub fn bootstrap_recycle(
        &mut self,
        sender: AccountId,
        target: AccountId,
        full_validator_set: &mut ValidatorSet,
    ) -> anyhow::Result<()> {
        let params = self
            .state
            .bootstrap_params
            .as_ref()
            .filter(|p| p.enabled)
            .ok_or_else(|| anyhow::anyhow!("bootstrap disabled in genesis"))?;
        let _ = params;
        let seat = self
            .state
            .bootstrap_seats
            .get(&target)
            .ok_or_else(|| anyhow::anyhow!("target is not a bootstrap seat"))?
            .clone();
        let founder = self.founder_id_com;
        let term_expired = seat
            .term_end_epoch
            .is_some_and(|e| self.state.epoch_tracker.current_epoch() >= e);
        let allowed = founder == Some(sender) || term_expired;
        if !allowed {
            anyhow::bail!("bootstrap recycle requires founder or expired term");
        }
        // An expired-term recycle exits as the seat itself, so it does not count against
        // the founder-ordered exit cap.
        let exit_sender = if term_expired { target } else { sender };
        self.exit_validator(exit_sender, target, full_validator_set)?;
        self.state.bootstrap_seats.remove(&target);
        Ok(())
    }

    /// Record a governance proposal (founder-gated at execution; vote is open).
    pub fn governance_propose(
        &mut self,
        sender: AccountId,
        proposal_id: [u8; 32],
        kind: u8,
        payload: Vec<u8>,
    ) -> anyhow::Result<()> {
        validate_approve_validator_sender(
            &ExecutionPolicy {
                founder_id_com: self.founder_id_com,
            },
            sender,
        )
        .map_err(|e| anyhow::anyhow!("{e}"))?;
        if self.state.proposals.contains_key(&proposal_id) {
            anyhow::bail!("proposal already exists");
        }
        self.state.proposals.insert(
            proposal_id,
            GovernanceProposal {
                kind,
                payload,
                proposer: sender,
                yes_votes: BTreeSet::new(),
                no_votes: BTreeSet::new(),
                status: GovernanceProposalStatus::Pending,
            },
        );
        Ok(())
    }

    pub fn governance_vote(
        &mut self,
        sender: AccountId,
        proposal_id: [u8; 32],
        support: bool,
        block_timestamp_ms: u64,
    ) -> anyhow::Result<()> {
        // Only Active (consensus-eligible) seats may cast scaffold votes.
        let Some(node) = self.state.node_registry.get_node(&sender) else {
            anyhow::bail!("governance vote: sender is not a registered node");
        };
        if !node.is_consensus_eligible(block_timestamp_ms) {
            anyhow::bail!("governance vote: sender is not an active validator");
        }
        let proposal = self
            .state
            .proposals
            .get_mut(&proposal_id)
            .ok_or_else(|| anyhow::anyhow!("unknown proposal"))?;
        if proposal.status != GovernanceProposalStatus::Pending {
            anyhow::bail!("proposal is not pending");
        }
        proposal.yes_votes.remove(&sender);
        proposal.no_votes.remove(&sender);
        if support {
            proposal.yes_votes.insert(sender);
        } else {
            proposal.no_votes.insert(sender);
        }
        Ok(())
    }

    pub fn governance_execute(
        &mut self,
        sender: AccountId,
        proposal_id: [u8; 32],
    ) -> anyhow::Result<()> {
        validate_approve_validator_sender(
            &ExecutionPolicy {
                founder_id_com: self.founder_id_com,
            },
            sender,
        )
        .map_err(|e| anyhow::anyhow!("{e}"))?;
        let (kind, payload) = {
            let proposal = self
                .state
                .proposals
                .get(&proposal_id)
                .ok_or_else(|| anyhow::anyhow!("unknown proposal"))?;
            if proposal.status != GovernanceProposalStatus::Pending
                && proposal.status != GovernanceProposalStatus::Passed
            {
                anyhow::bail!(
                    "proposal cannot be executed from status {:?}",
                    proposal.status
                );
            }
            (proposal.kind, proposal.payload.clone())
        };

        // Validate and decode every fallible effect before mutating governance
        // state. A failed execution must leave the proposal retryable.
        let bootstrap_params = if kind == 0x01 {
            Some(
                serde_json::from_slice::<crate::genesis::BootstrapParams>(&payload)
                    .map_err(|e| anyhow::anyhow!("bootstrap params patch: {e}"))?,
            )
        } else {
            None
        };

        if let Some(params) = bootstrap_params {
            self.state.bootstrap_params = Some(params);
        }
        // Scaffold: founder execute is authoritative; quorum math lands with the governance UI.
        self.state
            .proposals
            .get_mut(&proposal_id)
            .expect("proposal existence checked before execution")
            .status = GovernanceProposalStatus::Executed;
        Ok(())
    }

    pub fn governance_cancel(
        &mut self,
        sender: AccountId,
        proposal_id: [u8; 32],
    ) -> anyhow::Result<()> {
        let proposal = self
            .state
            .proposals
            .get_mut(&proposal_id)
            .ok_or_else(|| anyhow::anyhow!("unknown proposal"))?;
        let founder = self.founder_id_com;
        if sender != proposal.proposer && founder != Some(sender) {
            anyhow::bail!("only proposer or founder may cancel");
        }
        if proposal.status != GovernanceProposalStatus::Pending {
            anyhow::bail!("proposal is not pending");
        }
        proposal.status = GovernanceProposalStatus::Cancelled;
        Ok(())
    }

    fn reward_profiles(&self, validator_set: &ValidatorSet, now_ms: u64) -> Vec<RewardProfile> {
        validator_set
            .validators()
            .iter()
            .filter_map(|validator| {
                let node = self.state.node_registry.get_node(&validator.id_com)?;
                if !node.is_consensus_eligible(now_ms) {
                    return None;
                }

                let age_weight = if AGE_CAP_MONTHS == 0 {
                    0
                } else {
                    let capped = node.capped_age_months(now_ms, AGE_CAP_MONTHS);
                    ((capped * BPS_DENOMINATOR) / AGE_CAP_MONTHS) as u16
                };

                Some(RewardProfile {
                    validator: validator.id_com,
                    perf_weight_bps: node.perf_ema_bps,
                    age_weight_bps: age_weight,
                })
            })
            .collect()
    }

    fn roll_epoch_performance(&mut self, now_ms: u64) {
        for node in self
            .state
            .node_registry
            .active_nodes()
            .into_iter()
            .cloned()
            .collect::<Vec<_>>()
        {
            let Some(entry) = self.state.node_registry.get_node_mut(&node.id_com) else {
                continue;
            };

            if entry.kyc_status == ace_model::node_registry::KycStatus::Approved
                && entry
                    .kyc_expires_at_ms
                    .is_some_and(|expiry| expiry != 0 && expiry < now_ms)
            {
                entry.kyc_status = ace_model::node_registry::KycStatus::Expired;
            }

            let attempts = entry
                .current_epoch_successes
                .saturating_add(entry.current_epoch_failures);
            if attempts > 0 {
                let observed_bps = (u64::from(entry.current_epoch_successes) * BPS_DENOMINATOR)
                    / u64::from(attempts);
                let blended = (u64::from(entry.perf_ema_bps) * PERF_EMA_PREV_BPS
                    + observed_bps * PERF_EMA_CUR_BPS)
                    / BPS_DENOMINATOR;
                entry.perf_ema_bps = blended.clamp(
                    u64::from(ace_consensus::rewards::PERF_WEIGHT_FLOOR_BPS),
                    u64::from(ace_consensus::rewards::PERF_WEIGHT_CEIL_BPS),
                ) as u16;
            }

            entry.current_epoch_successes = 0;
            entry.current_epoch_failures = 0;
        }
    }

    fn settle_affiliate_fees(
        &mut self,
        state: &mut ShardedState,
        window_start_ms: u64,
        window_end_ms: u64,
    ) -> anyhow::Result<Vec<(AccountId, AccountId, u64)>> {
        let active_operators: Vec<AccountId> = self
            .state
            .node_registry
            .active_nodes()
            .into_iter()
            .map(|node| node.id_com)
            .collect();

        let mut payouts = Vec::new();
        for operator in active_operators {
            let affiliates = self
                .state
                .affiliate_registry
                .get_affiliates(&operator)
                .into_iter()
                .cloned()
                .collect::<Vec<_>>();

            for affiliate in affiliates {
                let fee_due = self
                    .state
                    .affiliate_registry
                    .calculate_affiliate_fee_for_window(&affiliate, window_start_ms, window_end_ms);
                if fee_due == 0 {
                    continue;
                }

                if state.get(&operator).is_none() || state.get(&affiliate.id_com).is_none() {
                    let _ = self.state.affiliate_registry.deactivate(&affiliate.id_com);
                    continue;
                }

                let available = state
                    .get(&affiliate.id_com)
                    .map(|account| account.balance)
                    .unwrap_or(0);
                let collected = fee_due.min(available);
                if collected > 0 {
                    debit_balance(state, &affiliate.id_com, collected)?;
                    credit_balance(state, &operator, collected)?;
                    payouts.push((affiliate.id_com, operator, collected));
                }

                if collected < fee_due {
                    let _ = self.state.affiliate_registry.deactivate(&affiliate.id_com);
                }
            }
        }

        Ok(payouts)
    }

    fn epoch_start_ms(&self, epoch: u64) -> u64 {
        self.genesis_time_ms + epoch.saturating_mul(epoch_duration_ms())
    }
}

fn build_governance_state(
    genesis: &GenesisConfig,
    genesis_time_ms: u64,
) -> anyhow::Result<GovernanceState> {
    let node_registry = build_node_registry(genesis, genesis_time_ms)?;
    let initial_active = node_registry.active_nodes().len() as u32;
    let affiliate_registry = build_affiliate_registry(genesis, genesis_time_ms, &node_registry)?;
    let mut state = GovernanceState {
        // Rewards are capped against MAX_SUPPLY minus everything minted so far, genesis issuance included.
        epoch_tracker: EpochTracker::with_state(
            0,
            u64::try_from(genesis_capped_supply(genesis)).unwrap_or(u64::MAX),
        ),
        node_registry,
        affiliate_registry,
        admission_controller: AdmissionController::new(initial_active),
        genesis_config_hash: Some(hex::encode(genesis_config_hash(genesis)?)),
        approved_validators: Vec::new(),
        pending_exits: BTreeMap::new(),
        bootstrap_seats: BTreeMap::new(),
        bootstrap_params: genesis.bootstrap.clone(),
        proposals: BTreeMap::new(),
        leader_miss_counts: BTreeMap::new(),
        kem_keys: genesis_kem_registry(genesis)?,
        founder_exit_epoch: 0,
        founder_exits_in_epoch: 0,
    };
    // Seed Bootstrap seats from genesis validator annotations.
    for gv in &genesis.validators {
        let Some(tier_str) = gv.bootstrap_tier.as_deref() else {
            continue;
        };
        let tier = match tier_str {
            "core" => ace_engine::executor::BOOTSTRAP_TIER_CORE,
            "student" => ace_engine::executor::BOOTSTRAP_TIER_STUDENT,
            "open" => anyhow::bail!("bootstrap open tier is disabled in genesis"),
            other => anyhow::bail!("unknown bootstrap_tier '{other}' in genesis"),
        };
        let id = parse_account_id_hex(&gv.id_com, "validator id_com", genesis.chain_id)?;
        state.bootstrap_seats.insert(
            id,
            BootstrapSeat {
                tier,
                term_end_epoch: gv.bootstrap_term_end_epoch,
                admitted_epoch: 0,
            },
        );
    }
    sync_affiliate_counts(&mut state)?;
    Ok(state)
}

/// Period-0 keys of the genesis validators when the encrypted lane is on.
/// `initialize_genesis` has already verified them and their registration signatures.
fn genesis_kem_registry(
    genesis: &GenesisConfig,
) -> anyhow::Result<BTreeMap<(AccountId, u64), KemKey>> {
    let mut registry = BTreeMap::new();
    if genesis.mev_ace_encrypted.is_none() {
        return Ok(registry);
    }
    for gv in &genesis.validators {
        let (ek, _) = crate::genesis::parse_genesis_kem_key(gv)?;
        let id = parse_account_id_hex(&gv.id_com, "validator id_com", genesis.chain_id)?;
        registry.insert((id, 0), KemKey(ek));
    }
    Ok(registry)
}

fn expected_genesis_node_ids(genesis: &GenesisConfig) -> anyhow::Result<BTreeSet<AccountId>> {
    if !genesis.validators.is_empty() {
        return genesis
            .validators
            .iter()
            .map(|validator| {
                parse_account_id_hex(&validator.id_com, "validator id_com", genesis.chain_id)
            })
            .collect();
    }
    genesis
        .accounts
        .iter()
        .map(|account| parse_account_id_hex(&account.id_com, "validator id_com", genesis.chain_id))
        .collect()
}

fn build_node_registry(
    genesis: &GenesisConfig,
    genesis_time_ms: u64,
) -> anyhow::Result<InMemoryNodeRegistry> {
    let mut approved = Vec::new();
    if !genesis.validators.is_empty() {
        for validator in &genesis.validators {
            approved.push(NodeInfo {
                id_com: parse_account_id_hex(
                    &validator.id_com,
                    "validator id_com",
                    genesis.chain_id,
                )?,
                status: NodeStatus::Active,
                registered_at_ms: genesis_time_ms,
                activated_at_ms: genesis_time_ms,
                label: format!("validator-{}", &validator.id_com[..8]),
                affiliate_count: 0,
                jurisdiction_code: String::new(),
                kyc_status: ace_model::node_registry::KycStatus::Approved,
                kyc_reviewed_at_ms: genesis_time_ms,
                kyc_expires_at_ms: None,
                natural_person: true,
                standby_rank: None,
                perf_ema_bps: ace_model::node_registry::DEFAULT_PERF_EMA_BPS,
                current_epoch_successes: 0,
                current_epoch_failures: 0,
            });
        }
    } else {
        for account in &genesis.accounts {
            approved.push(NodeInfo {
                id_com: parse_account_id_hex(
                    &account.id_com,
                    "validator id_com",
                    genesis.chain_id,
                )?,
                status: NodeStatus::Active,
                registered_at_ms: genesis_time_ms,
                activated_at_ms: genesis_time_ms,
                label: format!("validator-{}", &account.id_com[..8]),
                affiliate_count: 0,
                jurisdiction_code: String::new(),
                kyc_status: ace_model::node_registry::KycStatus::Approved,
                kyc_reviewed_at_ms: genesis_time_ms,
                kyc_expires_at_ms: None,
                natural_person: true,
                standby_rank: None,
                perf_ema_bps: ace_model::node_registry::DEFAULT_PERF_EMA_BPS,
                current_epoch_successes: 0,
                current_epoch_failures: 0,
            });
        }
    }

    if approved.len() > DEFAULT_MAX_NODES as usize {
        anyhow::bail!(
            "genesis validator set exceeds registry capacity: {} > {}",
            approved.len(),
            DEFAULT_MAX_NODES
        );
    }

    Ok(InMemoryNodeRegistry::from_genesis(
        approved,
        DEFAULT_MAX_NODES,
    ))
}

fn build_affiliate_registry(
    genesis: &GenesisConfig,
    genesis_time_ms: u64,
    node_registry: &InMemoryNodeRegistry,
) -> anyhow::Result<AffiliateRegistry> {
    let mut registry = AffiliateRegistry::new();
    for affiliate in &genesis.affiliates {
        let affiliate_id =
            parse_account_id_hex(&affiliate.id_com, "affiliate id_com", genesis.chain_id)?;
        let operator_id = parse_account_id_hex(
            &affiliate.operator_id_com,
            "operator id_com",
            genesis.chain_id,
        )?;
        if node_registry.get_node(&operator_id).is_none() {
            anyhow::bail!(
                "affiliate operator {} is not a registered node",
                affiliate.operator_id_com
            );
        }
        let registered_at_ms = if affiliate.registered_at_ms == 0 {
            genesis_time_ms
        } else {
            affiliate.registered_at_ms
        };
        registry.register(affiliate_id, operator_id, registered_at_ms)?;
    }
    Ok(registry)
}

fn sync_affiliate_counts(state: &mut GovernanceState) -> anyhow::Result<()> {
    let active_nodes = state
        .node_registry
        .active_nodes()
        .into_iter()
        .map(|node| node.id_com)
        .collect::<Vec<_>>();
    for node_id in active_nodes {
        let count = state.affiliate_registry.active_affiliate_count(&node_id);
        state
            .node_registry
            .set_affiliate_count(&node_id, count)
            .map_err(|e| anyhow::anyhow!("failed to sync affiliate count: {e}"))?;
    }
    Ok(())
}

fn parse_account_id_hex(value: &str, label: &str, chain_id: u32) -> anyhow::Result<AccountId> {
    crate::genesis::parse_account_id_field(value, chain_id)
        .map_err(|e| anyhow::anyhow!("invalid {label} '{value}': {e}"))
}

fn debit_balance(
    state: &mut ShardedState,
    account_id: &AccountId,
    amount: u64,
) -> anyhow::Result<()> {
    if amount == 0 {
        return Ok(());
    }
    let account = state
        .get_mut(account_id)
        .ok_or_else(|| anyhow::anyhow!("account {} not found", account_id))?;
    if account.balance < amount {
        anyhow::bail!(
            "account {} has insufficient balance: have {}, need {}",
            account_id,
            account.balance,
            amount
        );
    }
    account.balance -= amount;
    Ok(())
}

fn debit_balance_tree(
    state: &mut StateTree,
    account_id: &AccountId,
    amount: u64,
) -> anyhow::Result<()> {
    if amount == 0 {
        return Ok(());
    }
    let account = state
        .get_mut(account_id)
        .ok_or_else(|| anyhow::anyhow!("account {} not found", account_id))?;
    if account.balance < amount {
        anyhow::bail!(
            "account {} has insufficient balance: have {}, need {}",
            account_id,
            account.balance,
            amount
        );
    }
    account.balance -= amount;
    Ok(())
}

fn credit_balance(
    state: &mut ShardedState,
    account_id: &AccountId,
    amount: u64,
) -> anyhow::Result<()> {
    if amount == 0 {
        return Ok(());
    }
    let account = state
        .get_mut(account_id)
        .ok_or_else(|| anyhow::anyhow!("account {} not found", account_id))?;
    account.balance = account
        .balance
        .checked_add(amount)
        .ok_or_else(|| anyhow::anyhow!("balance overflow for account {}", account_id))?;
    Ok(())
}

fn credit_balance_tree(
    state: &mut StateTree,
    account_id: &AccountId,
    amount: u64,
) -> anyhow::Result<()> {
    if amount == 0 {
        return Ok(());
    }
    let account = state
        .get_mut(account_id)
        .ok_or_else(|| anyhow::anyhow!("account {} not found", account_id))?;
    account.balance = account
        .balance
        .checked_add(amount)
        .ok_or_else(|| anyhow::anyhow!("balance overflow for account {}", account_id))?;
    Ok(())
}

/// The state a bond change runs against: the execution tree for evidence
/// transactions, the sharded state for downtime slashing and exit refunds.
trait BondLedger {
    fn bond_word(&self, validator: &AccountId) -> [u8; 32];
    /// Balance of `account`; zero when absent.
    fn balance(&self, account: &AccountId) -> u64;
    fn set_bond_word(&mut self, validator: &AccountId, value: [u8; 32]);
    fn debit(&mut self, account: &AccountId, amount: u64) -> anyhow::Result<()>;
    /// Credit `account`, creating it when absent.
    fn credit(&mut self, account: &AccountId, amount: u64) -> anyhow::Result<()>;
}

impl BondLedger for StateTree {
    fn bond_word(&self, validator: &AccountId) -> [u8; 32] {
        self.get_storage(
            &validator_bond_account_id(),
            &validator_bond_slot(validator),
        )
    }
    fn balance(&self, account: &AccountId) -> u64 {
        self.get(account).map_or(0, |a| a.balance)
    }
    fn set_bond_word(&mut self, validator: &AccountId, value: [u8; 32]) {
        self.set_storage(
            &validator_bond_account_id(),
            validator_bond_slot(validator),
            value,
        );
    }
    fn debit(&mut self, account: &AccountId, amount: u64) -> anyhow::Result<()> {
        debit_balance_tree(self, account, amount)
    }
    fn credit(&mut self, account: &AccountId, amount: u64) -> anyhow::Result<()> {
        if self.get(account).is_none() {
            self.insert(Account::new(*account));
        }
        credit_balance_tree(self, account, amount)
    }
}

impl BondLedger for ShardedState {
    fn bond_word(&self, validator: &AccountId) -> [u8; 32] {
        let escrow = validator_bond_account_id();
        self.shard(self.target_shard(&escrow))
            .map(|tree| tree.bond_word(validator))
            .unwrap_or_default()
    }
    fn balance(&self, account: &AccountId) -> u64 {
        self.get(account).map_or(0, |a| a.balance)
    }
    fn set_bond_word(&mut self, validator: &AccountId, value: [u8; 32]) {
        let escrow = validator_bond_account_id();
        let shard = self.target_shard(&escrow);
        self.shard_mut(shard).set_bond_word(validator, value);
    }
    fn debit(&mut self, account: &AccountId, amount: u64) -> anyhow::Result<()> {
        debit_balance(self, account, amount)
    }
    fn credit(&mut self, account: &AccountId, amount: u64) -> anyhow::Result<()> {
        if self.get(account).is_none() {
            self.insert(Account::new(*account));
        }
        credit_balance(self, account, amount)
    }
}

/// Move `amount(bond)`, capped at the bond, from `validator`'s bond in the
/// bond account (`genesis::validator_bond_account_id`) to `to`. Returns the
/// amount moved. A zero amount changes no state.
fn take_bond<S: BondLedger>(
    state: &mut S,
    validator: &AccountId,
    amount: impl FnOnce(u64) -> u64,
    to: &AccountId,
) -> anyhow::Result<u64> {
    let word = state.bond_word(validator);
    let bond = u64::from_le_bytes(word[..8].try_into().expect("8-byte prefix"));
    let taken = amount(bond).min(bond);
    if taken == 0 {
        return Ok(0);
    }
    let remaining = bond - taken;
    let mut value = [0u8; 32];
    value[..8].copy_from_slice(&remaining.to_le_bytes());
    state.set_bond_word(validator, value);
    state.debit(&validator_bond_account_id(), taken)?;
    state.credit(to, taken)?;
    Ok(taken)
}

/// Check, with no state change, that `validator`'s account can post `amount` into its
/// bond, and return the bond after [`lock_bond`] posts it.
/// Accounts that no key controls and that hold protocol state or funds: none of them can
/// be a validator, whose bond would then move within protocol-held balances.
fn is_system_account(id: &AccountId) -> bool {
    [
        validator_bond_account_id(),
        TREASURY_ACCOUNT,
        crate::encrypted_lane::LaneRecord::account(),
        ace_engine::receive_policy::receive_policy_account_id(),
        ace_engine::vc_issuer_registry::vc_issuer_registry_authority_id(),
        ace_engine::private_note::private_note_authority_id(),
        ace_defi::types::bridge_authority_id(),
        ace_defi::swap::locked_liquidity_owner(),
        ace_liquid::state::ace_liquid_authority_id(),
        ace_n_vm::token_runtime::token_program_account_id(),
        ace_n_vm::nft_runtime::nft_program_account_id(),
    ]
    .contains(id)
}

fn bond_after_lock<S: BondLedger>(
    state: &S,
    validator: &AccountId,
    amount: u64,
) -> anyhow::Result<u64> {
    let word = state.bond_word(validator);
    let bond = u64::from_le_bytes(word[..8].try_into().expect("8-byte prefix"))
        .checked_add(amount)
        .ok_or_else(|| anyhow::anyhow!("validator bond overflows u64"))?;
    let balance = state.balance(validator);
    anyhow::ensure!(
        balance >= amount,
        "cannot post validator_bond {amount}: account {validator} has balance {balance}"
    );
    Ok(bond)
}

/// Move `amount` from `validator`'s account into its bond in the bond account, which
/// becomes `bond` as returned by [`bond_after_lock`].
fn lock_bond<S: BondLedger>(
    state: &mut S,
    validator: &AccountId,
    amount: u64,
    bond: u64,
) -> anyhow::Result<()> {
    state.debit(validator, amount)?;
    state.credit(&validator_bond_account_id(), amount)?;
    let mut value = [0u8; 32];
    value[..8].copy_from_slice(&bond.to_le_bytes());
    state.set_bond_word(validator, value);
    Ok(())
}

/// Lock `amount` as `validator`'s bond, as genesis does (test setup only).
#[cfg(test)]
pub(crate) fn seed_validator_bond(state: &mut StateTree, validator: &AccountId, amount: u64) {
    let escrow = validator_bond_account_id();
    if state.get(&escrow).is_none() {
        state.insert(Account::new(escrow));
    }
    credit_balance_tree(state, &escrow, amount).unwrap();
    let mut value = [0u8; 32];
    value[..8].copy_from_slice(&amount.to_le_bytes());
    state.set_bond_word(validator, value);
}

/// Check that `certificate` proves round `certificate.round` of `height` ended by
/// timeout: nil precommits signed by distinct members of `validator_set` (the
/// height's effective set) holding more than 2/3 of its stake.
fn verify_round_timeout(
    validator_set: &ValidatorSet,
    chain_id: u32,
    height: u64,
    certificate: &RoundTimeoutCertificate,
) -> anyhow::Result<()> {
    let round = certificate.round;
    let mut voters = BTreeSet::new();
    let mut stake = 0u64;
    for vote in &certificate.votes {
        let voter = AccountId(vote.voter);
        anyhow::ensure!(
            voters.insert(voter),
            "timeout certificate for round {round} repeats voter {}",
            hex::encode(vote.voter)
        );
        let validator = validator_set.get_by_id(&voter).ok_or_else(|| {
            anyhow::anyhow!(
                "timeout certificate for round {round} names non-validator {}",
                hex::encode(vote.voter)
            )
        })?;
        let message = ace_p2p::messages::precommit_sign_message(
            height,
            round,
            &ace_consensus::tendermint::NIL_BLOCK_HASH,
            &vote.voter,
            chain_id,
        );
        anyhow::ensure!(
            vote.signature.is_well_formed()
                && ace_runtime::crypto::sig_algo::verify_signature(
                    &validator.signing_pubkey,
                    &message,
                    &vote.signature
                ),
            "timeout certificate for round {round} carries an invalid nil precommit"
        );
        stake = stake.saturating_add(validator.stake);
    }
    anyhow::ensure!(
        ace_runtime::config::has_quorum(stake, validator_set.total_stake()),
        "timeout certificate for round {round} lacks a 2/3 quorum"
    );
    Ok(())
}

/// Equivocation is provably malicious — the whole bond is slashed.
fn equivocation_slash_amount(bond: u64) -> u64 {
    bond
}

fn downtime_slash_amount(bond: u64) -> u64 {
    if bond == 0 {
        return 0;
    }
    (bond / DOWNTIME_SLASH_DIVISOR).max(TX_FEE).min(bond)
}

fn epoch_duration_ms() -> u64 {
    BLOCKS_PER_EPOCH * ace_runtime::config::SLOT_DURATION_MS
}

/// Check a key registration: `ek` passes the FIPS 203 section
/// 7.2 input check, and `signature` is the ML-DSA-44 signature of `signing_pubkey` over
/// `ace_te::kem_register_signing_message(genesis_hash, chain_id, period, validator, ek)`.
pub(crate) fn verify_kem_registration(
    signing_pubkey: &TaggedPubkey,
    genesis_hash: &[u8; 32],
    chain_id: u32,
    period: u64,
    validator: &AccountId,
    ek: &[u8; ace_te::EK_LEN],
    signature: &[u8],
) -> anyhow::Result<()> {
    anyhow::ensure!(
        signing_pubkey.algorithm == SignatureAlgorithm::MlDsa44,
        "the encrypted lane requires an ML-DSA-44 signing key"
    );
    ace_te::check_encapsulation_key(ek)
        .map_err(|_| anyhow::anyhow!("ML-KEM key fails the FIPS 203 input check"))?;
    let message =
        ace_te::kem_register_signing_message(genesis_hash, chain_id, period, &validator.0, ek);
    anyhow::ensure!(
        signature.len() == SignatureAlgorithm::MlDsa44.signature_len()
            && ace_runtime::crypto::sig_algo::verify_signature(
                signing_pubkey,
                &message,
                &TaggedSignature::ml_dsa_44(signature.to_vec()),
            ),
        "ML-KEM key registration signature does not verify"
    );
    Ok(())
}

fn validate_admission_policy(policy: &str) -> anyhow::Result<()> {
    match policy {
        "devnet-derived" | "founder-provided" => Ok(()),
        other => anyhow::bail!("unsupported validator_admission_policy: {other}"),
    }
}

/// Parse signing public key bytes into a `TaggedPubkey`.
/// Accepts Ed25519 (32 bytes) or ML-DSA-44 (1312 bytes).
fn parse_signing_pubkey(bytes: &[u8]) -> anyhow::Result<TaggedPubkey> {
    match bytes.len() {
        0 => Err(anyhow::anyhow!("signing_pubkey must not be empty")),
        32 => {
            let mut pk = [0u8; 32];
            pk.copy_from_slice(bytes);
            Ok(TaggedPubkey::ed25519(pk))
        }
        1312 => Ok(TaggedPubkey::ml_dsa_44(bytes.to_vec())),
        n => anyhow::bail!("signing_pubkey must be 32 or 1312 bytes, got {}", n),
    }
}

/// Derive a devnet ML-DSA-44 signing key from id_com deterministically.
pub fn devnet_signing_pubkey(id_com: &[u8; 32]) -> anyhow::Result<TaggedPubkey> {
    ace_engine::admission::devnet_signing_pubkey(id_com).map_err(|e| anyhow::anyhow!("{e}"))
}

fn current_time_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("system time before Unix epoch")
        .as_millis() as u64
}

#[cfg(test)]
mod tests {
    use super::*;
    use ace_consensus::validator_set::{Validator, ValidatorSet};
    use ace_runtime::crypto::TaggedPubkey;
    use ace_runtime::types::capability::ValidatorCapabilities;
    use tempfile::TempDir;

    fn id(byte: u8) -> String {
        hex::encode([byte; 32])
    }

    fn validator_set() -> ValidatorSet {
        ValidatorSet::new(vec![
            Validator {
                id_com: AccountId([0x01; 32]),
                stake: 100,
                index: 0,
                signing_pubkey: TaggedPubkey::ed25519([0x11; 32]),
                capabilities: ValidatorCapabilities::default(),
            },
            Validator {
                id_com: AccountId([0x02; 32]),
                stake: 100,
                index: 1,
                signing_pubkey: TaggedPubkey::ed25519([0x22; 32]),
                capabilities: ValidatorCapabilities::default(),
            },
        ])
    }

    fn governance() -> RuntimeGovernance {
        governance_with_founder(None)
    }

    fn governance_with_founder(founder: Option<AccountId>) -> RuntimeGovernance {
        RuntimeGovernance::load_or_new(&test_genesis(founder), 1_000, None).unwrap()
    }

    fn test_genesis(founder: Option<AccountId>) -> GenesisConfig {
        let founder_id_com = founder.map(|id| hex::encode(id.0)).unwrap_or_default();
        GenesisConfig {
            accounts: vec![],
            validators: vec![
                crate::genesis::GenesisValidator {
                    id_com: id(0x01),
                    stake: 100,
                    signing_pubkey: String::new(),
                    capabilities: ValidatorCapabilities::default(),

                    bootstrap_tier: None,
                    bootstrap_term_end_epoch: None,
                    kem_key: None,
                },
                crate::genesis::GenesisValidator {
                    id_com: id(0x02),
                    stake: 100,
                    signing_pubkey: String::new(),
                    capabilities: ValidatorCapabilities::default(),

                    bootstrap_tier: None,
                    bootstrap_term_end_epoch: None,
                    kem_key: None,
                },
            ],
            genesis_time_ms: 1_000,
            chain_id: 1,
            native_token: None,
            affiliates: vec![crate::genesis::GenesisAffiliate {
                id_com: id(0x0A),
                operator_id_com: id(0x01),
                registered_at_ms: 1_000,
            }],
            founder_id_com,
            validator_admission_policy: crate::genesis::default_validator_admission_policy(),
            validator_bond: 1,
            protocol_version: crate::genesis::MIN_PROTOCOL_VERSION,
            ace_defi_approved_relayers: vec![],
            canonical_assets: vec![],
            external_chains: vec![],
            phase_b_destination_profiles: vec![],
            oasset_market_quote: None,
            token_verification_authority: None,
            bitcoin_light_client: None,
            bitcoin_vault: None,
            bitcoin_bridge_controls: None,
            private_note_controls: None,
            private_note_admit_native_ace: None,
            private_note_v9_activation_slot: None,
            tvm_tron_namespace: None,
            hfi_claim_relay: None,
            hfi_claim_salt: None,
            hfi_identifier_issuer_pubkey: None,
            enabled_vm_surfaces: None,
            liquid_markets_enabled: None,
            bootstrap: None,
            mev_ace_encrypted: None,
        }
    }

    #[test]
    fn load_or_new_rejects_legacy_governance_with_different_validator_ids() {
        let tmp = TempDir::new().unwrap();
        let data_dir = tmp.path().to_str().unwrap();
        let current_genesis = GenesisConfig {
            accounts: vec![],
            validators: vec![
                crate::genesis::GenesisValidator {
                    id_com: id(0x01),
                    stake: 100,
                    signing_pubkey: String::new(),
                    capabilities: ValidatorCapabilities::default(),

                    bootstrap_tier: None,
                    bootstrap_term_end_epoch: None,
                    kem_key: None,
                },
                crate::genesis::GenesisValidator {
                    id_com: id(0x02),
                    stake: 100,
                    signing_pubkey: String::new(),
                    capabilities: ValidatorCapabilities::default(),

                    bootstrap_tier: None,
                    bootstrap_term_end_epoch: None,
                    kem_key: None,
                },
            ],
            genesis_time_ms: 1_000,
            chain_id: 1,
            native_token: None,
            affiliates: vec![],
            founder_id_com: String::new(),
            validator_admission_policy: crate::genesis::default_validator_admission_policy(),
            validator_bond: 1,
            protocol_version: crate::genesis::MIN_PROTOCOL_VERSION,
            ace_defi_approved_relayers: vec![],
            canonical_assets: vec![],
            external_chains: vec![],
            phase_b_destination_profiles: vec![],
            oasset_market_quote: None,
            token_verification_authority: None,
            bitcoin_light_client: None,
            bitcoin_vault: None,
            bitcoin_bridge_controls: None,
            private_note_controls: None,
            private_note_admit_native_ace: None,
            private_note_v9_activation_slot: None,
            tvm_tron_namespace: None,
            hfi_claim_relay: None,
            hfi_claim_salt: None,
            hfi_identifier_issuer_pubkey: None,
            enabled_vm_surfaces: None,
            liquid_markets_enabled: None,
            bootstrap: None,
            mev_ace_encrypted: None,
        };
        let stale_genesis = GenesisConfig {
            validators: vec![crate::genesis::GenesisValidator {
                id_com: id(0x09),
                stake: 100,
                signing_pubkey: String::new(),
                capabilities: ValidatorCapabilities::default(),

                bootstrap_tier: None,
                bootstrap_term_end_epoch: None,
                kem_key: None,
            }],
            ..current_genesis.clone()
        };
        let mut stale_state = build_governance_state(&stale_genesis, 1_000).unwrap();
        stale_state.genesis_config_hash = None;
        std::fs::write(
            tmp.path().join(GOVERNANCE_FILE),
            serde_json::to_vec_pretty(&stale_state).unwrap(),
        )
        .unwrap();

        match RuntimeGovernance::load_or_new(&current_genesis, 1_000, Some(data_dir)) {
            Ok(_) => panic!("legacy governance with mismatched validator ids must fail"),
            Err(err) => assert!(err.to_string().contains("does not match")),
        }
    }

    /// A state where every account `[i; 32]` holds 1 ACE, so any test candidate can post its
    /// bond, and has the auth key [`candidate_key`] for its admission authorization.
    fn funded_state() -> ShardedState {
        let mut state = ShardedState::new();
        for i in 0..=u8::MAX {
            let id = AccountId([i; 32]);
            state.insert(Account::with_auth(id, 1_000_000_000, candidate_key(id).public_key()));
        }
        state
    }

    /// The test auth key of account `id`: Ed25519 from the seed `id`.
    fn candidate_key(id: AccountId) -> ace_runtime::crypto::sig_algo::LocalSigningKey {
        ace_runtime::crypto::sig_algo::LocalSigningKey::from_seed(&id.0, SignatureAlgorithm::Ed25519)
            .unwrap()
    }

    /// `candidate`'s authorization of its admission with these keys, never expiring.
    fn auth(
        governance: &RuntimeGovernance,
        candidate: AccountId,
        signing_pubkey: &[u8],
        kem_key: Option<&RegisterKemKey>,
    ) -> CandidateAuthorization {
        governance.test_candidate_authorization(
            &candidate_key(candidate),
            &candidate,
            signing_pubkey,
            kem_key,
            u64::MAX,
        )
    }

    fn state() -> ShardedState {
        let mut state = ShardedState::new();
        state.insert(Account::with_balance(AccountId([0x01; 32]), 1_000_000_000));
        state.insert(Account::with_balance(AccountId([0x02; 32]), 1_000_000_000));
        state.insert(Account::with_balance(AccountId([0x0A; 32]), 2_000_000_000));
        state
    }

    /// Validators `[1; 32]` and `[2; 32]` with real Ed25519 consensus keys, and the keys.
    fn signed_validator_set() -> (ValidatorSet, Vec<ace_runtime::crypto::sig_algo::LocalSigningKey>) {
        let keys: Vec<_> = [0x01u8, 0x02]
            .iter()
            .map(|i| candidate_key(AccountId([*i; 32])))
            .collect();
        let set = ValidatorSet::new(
            keys.iter()
                .enumerate()
                .map(|(index, key)| Validator {
                    id_com: AccountId([index as u8 + 1; 32]),
                    stake: 100,
                    index: index as u32,
                    signing_pubkey: key.public_key(),
                    capabilities: ValidatorCapabilities::default(),
                })
                .collect(),
        );
        (set, keys)
    }

    /// A timeout certificate for `round` of `height` signed by `signers` (indices into `keys`).
    fn timeout_certificate(
        keys: &[ace_runtime::crypto::sig_algo::LocalSigningKey],
        signers: &[usize],
        height: u64,
        round: u32,
    ) -> RoundTimeoutCertificate {
        RoundTimeoutCertificate {
            round,
            votes: signers
                .iter()
                .map(|&i| {
                    let voter = [i as u8 + 1; 32];
                    ace_runtime::types::block::RoundTimeoutVote {
                        voter,
                        signature: keys[i].sign(&ace_p2p::messages::precommit_sign_message(
                            height,
                            round,
                            &ace_consensus::tendermint::NIL_BLOCK_HASH,
                            &voter,
                            1,
                        )),
                    }
                })
                .collect(),
        }
    }

    #[test]
    fn performance_counters_come_from_the_committed_block() {
        let (set, keys) = signed_validator_set();
        let seed = [0x42; 32];
        let schedule = LeaderSchedule::new(seed);
        let leader = AccountId([0x01; 32]);
        let expected_failures = (0..3u32)
            .map(|round| schedule.proposer_for_height_round(9, round, &set))
            .filter(|proposer| *proposer != leader)
            .count() as u32;
        let certificates: Vec<_> = (0..3u32)
            .map(|round| timeout_certificate(&keys, &[0, 1], 9, round))
            .collect();

        let run = || {
            let mut governance = governance();
            governance.set_leader_seed(seed);
            let mut state = state();
            governance
                .apply_completed_block(
                    &mut state,
                    &set,
                    1,
                    0,
                    1_000,
                    &BlockProducer {
                        height: 9,
                        round: 3,
                        leader,
                        round_timeouts: certificates.clone(),
                    },
                )
                .unwrap();
            let node = |id: u8| {
                governance
                    .state
                    .node_registry
                    .get_node(&AccountId([id; 32]))
                    .cloned()
                    .unwrap()
            };
            (node(1), node(2))
        };
        let (first, second) = (run(), run());
        assert_eq!(first.0.current_epoch_successes, 1);
        assert_eq!(
            first.0.current_epoch_failures + first.1.current_epoch_failures,
            expected_failures
        );
        // Same committed block, same counters on every node.
        assert_eq!(
            first.0.current_epoch_failures,
            second.0.current_epoch_failures
        );
        assert_eq!(
            first.1.current_epoch_failures,
            second.1.current_epoch_failures
        );
    }

    #[test]
    fn completed_epoch_distributes_rewards_and_affiliate_fees() {
        let mut governance = governance();
        governance.state.epoch_tracker =
            EpochTracker::with_checkpoint(0, 0, TX_FEE, BLOCKS_PER_EPOCH - 1);
        let mut state = state();

        let block_timestamp_ms = 1_000 + epoch_duration_ms();
        let settlement = governance
            .apply_completed_block(
                &mut state,
                &validator_set(),
                1,
                0,
                block_timestamp_ms,
                &BlockProducer {
                    height: 1,
                    round: 0,
                    leader: AccountId([0x01; 32]),
                    round_timeouts: vec![],
                },
            )
            .unwrap();

        assert_eq!(settlement.completed_epoch, Some(0));
        assert_eq!(settlement.rewards.len(), 2);
        assert!(!settlement.affiliate_payouts.is_empty());
        assert!(state.get(&AccountId([0x01; 32])).unwrap().balance > 1_000_000_000 - TX_FEE);
        assert!(state.get(&AccountId([0x0A; 32])).unwrap().balance < 2_000_000_000);
    }

    /// Completes epoch 0 on a chain whose genesis issued `genesis_balance` and returns the minted total.
    fn minted_after_first_epoch(chain_id: u32, genesis_balance: u64) -> u64 {
        let genesis = GenesisConfig {
            chain_id,
            accounts: vec![crate::genesis::GenesisAccount {
                id_com: id(0x0B),
                balance: genesis_balance,
                auth_pubkey: None,
                auth_keys: vec![],
            }],
            ..test_genesis(None)
        };
        let mut governance = RuntimeGovernance::load_or_new(&genesis, 1_000, None).unwrap();
        let minted_at_genesis = governance.state.epoch_tracker.total_minted();
        governance.state.epoch_tracker =
            EpochTracker::with_checkpoint(0, minted_at_genesis, TX_FEE, BLOCKS_PER_EPOCH - 1);
        let mut state = state();
        let settlement = governance
            .apply_completed_block(
                &mut state,
                &validator_set(),
                1,
                0,
                1_000 + epoch_duration_ms(),
                &BlockProducer {
                    height: 1,
                    round: 0,
                    leader: AccountId([0x01; 32]),
                    round_timeouts: vec![],
                },
            )
            .unwrap();
        assert_eq!(settlement.completed_epoch, Some(0));
        governance.state.epoch_tracker.total_minted()
    }

    #[test]
    fn genesis_issuance_counts_against_the_reward_supply_cap() {
        let full_pool = RewardEngine::epoch_reward_pool(0, 0, 2);
        let headroom = full_pool / 2;
        assert!(headroom > 0);
        // Genesis plus one full epoch pool would pass the cap; the reward is held at the cap.
        let minted = minted_after_first_epoch(1, ace_consensus::rewards::MAX_SUPPLY - headroom);
        assert_eq!(minted, ace_consensus::rewards::MAX_SUPPLY);
    }

    /// The testnet (chain id 122766) counts genesis issuance against the cap
    /// exactly as the mainnet does.
    #[test]
    fn testnet_reward_supply_cap_counts_genesis_issuance_like_mainnet() {
        let headroom = RewardEngine::epoch_reward_pool(0, 0, 2) / 2;
        for chain_id in [122_766, 122_776] {
            let minted =
                minted_after_first_epoch(chain_id, ace_consensus::rewards::MAX_SUPPLY - headroom);
            assert_eq!(minted, ace_consensus::rewards::MAX_SUPPLY, "chain {chain_id}");
        }
    }

    #[test]
    fn admit_validator_rejects_non_founder_sender() {
        let founder = AccountId([0xF0; 32]);
        let mut governance = governance_with_founder(Some(founder));
        let mut full_set = validator_set();
        let candidate = AccountId([0xC0; 32]);
        let signing_pubkey = devnet_signing_pubkey(&candidate.0).unwrap();
        let signing_pubkey_bytes = signing_pubkey.bytes;

        let err = governance
            .admit_validator(
                &mut funded_state(),
                AccountId([0x01; 32]),
                candidate,
                &auth(&governance, candidate, &signing_pubkey_bytes, None),
                &signing_pubkey_bytes,
                None,
                &mut full_set,
                2_000,
                0,
            )
            .unwrap_err();
        assert!(err.to_string().contains("not the founder"));
    }

    #[test]
    fn admit_validator_registers_candidate_for_founder() {
        let founder = AccountId([0xF0; 32]);
        let mut governance = governance_with_founder(Some(founder));
        let mut full_set = validator_set();
        let candidate = AccountId([0xC0; 32]);
        let signing_pubkey = devnet_signing_pubkey(&candidate.0).unwrap();
        let signing_pubkey_bytes = signing_pubkey.bytes;

        governance
            .admit_validator(
                &mut funded_state(),
                founder,
                candidate,
                &auth(&governance, candidate, &signing_pubkey_bytes, None),
                &signing_pubkey_bytes,
                None,
                &mut full_set,
                2_000,
                0,
            )
            .unwrap();

        assert_eq!(governance.approved_validators().len(), 1);
        assert!(governance
            .state
            .node_registry
            .get_node(&candidate)
            .is_some());
    }

    #[test]
    fn admit_validator_rollback_restores_registry() {
        let founder = AccountId([0xF0; 32]);
        let mut governance = governance_with_founder(Some(founder));
        let mut full_set = validator_set();
        let candidate = AccountId([0xC0; 32]);
        let signing_pubkey = devnet_signing_pubkey(&candidate.0).unwrap();
        let signing_pubkey_bytes = signing_pubkey.bytes;

        governance.snapshot(100);
        governance
            .admit_validator(
                &mut funded_state(),
                founder,
                candidate,
                &auth(&governance, candidate, &signing_pubkey_bytes, None),
                &signing_pubkey_bytes,
                None,
                &mut full_set,
                2_000,
                0,
            )
            .unwrap();
        assert_eq!(governance.approved_validators().len(), 1);

        governance.rollback(100);
        assert!(governance.approved_validators().is_empty());
        assert!(governance
            .state
            .node_registry
            .get_node(&candidate)
            .is_none());
    }

    #[test]
    fn admit_validator_rejects_duplicate_candidate() {
        let founder = AccountId([0xF0; 32]);
        let mut governance = governance_with_founder(Some(founder));
        let mut full_set = validator_set();
        let candidate = AccountId([0xC0; 32]);
        let signing_pubkey = devnet_signing_pubkey(&candidate.0).unwrap();
        let signing_pubkey_bytes = signing_pubkey.bytes;

        governance
            .admit_validator(
                &mut funded_state(),
                founder,
                candidate,
                &auth(&governance, candidate, &signing_pubkey_bytes, None),
                &signing_pubkey_bytes,
                None,
                &mut full_set,
                2_000,
                0,
            )
            .unwrap();

        let err = governance
            .admit_validator(
                &mut funded_state(),
                founder,
                candidate,
                &auth(&governance, candidate, &signing_pubkey_bytes, None),
                &signing_pubkey_bytes,
                None,
                &mut full_set,
                3_000,
                0,
            )
            .unwrap_err();
        assert!(err.to_string().contains("already registered"));
    }

    #[test]
    fn exit_validator_self_and_founder() {
        let founder = AccountId([0xF0; 32]);
        let mut governance = governance_with_founder(Some(founder));
        let mut full_set = validator_set();
        let before = full_set.len();
        admit_test_validator(&mut governance, founder, 0xC0, &mut full_set);
        admit_test_validator(&mut governance, founder, 0xC1, &mut full_set);
        assert_eq!(full_set.len(), before + 2);

        let target = AccountId([0xC0; 32]);
        governance
            .exit_validator(target, target, &mut full_set)
            .unwrap();
        // Still in approved set during unbonding; status Exiting.
        assert!(governance
            .approved_validators()
            .iter()
            .any(|v| v.id_com == target));
        assert_eq!(
            governance
                .state
                .node_registry
                .get_node(&target)
                .unwrap()
                .status,
            NodeStatus::Exiting
        );
        assert!(governance.pending_exits().contains_key(&target));

        let other = AccountId([0xC1; 32]);
        governance
            .exit_validator(founder, other, &mut full_set)
            .unwrap();
        assert_eq!(
            governance
                .state
                .node_registry
                .get_node(&other)
                .unwrap()
                .status,
            NodeStatus::Exiting
        );
    }

    /// The founder may order at most one exit of another seat per epoch;
    /// self-exits are not counted.
    #[test]
    fn founder_ordered_exits_are_capped_per_epoch() {
        let founder = AccountId([0xF0; 32]);
        let mut governance = governance_with_founder(Some(founder));
        let mut full_set = validator_set();
        for marker in [0xC0, 0xC1, 0xC2] {
            admit_test_validator(&mut governance, founder, marker, &mut full_set);
        }
        governance
            .exit_validator(founder, AccountId([0xC0; 32]), &mut full_set)
            .unwrap();
        let err = governance
            .exit_validator(founder, AccountId([0xC1; 32]), &mut full_set)
            .unwrap_err();
        assert!(err.to_string().contains("founder-ordered exits reached 1"), "{err}");
        assert!(!governance.pending_exits().contains_key(&AccountId([0xC1; 32])));
        let own = AccountId([0xC2; 32]);
        governance.exit_validator(own, own, &mut full_set).unwrap();

        // A later epoch starts a new count.
        governance.state.founder_exit_epoch = governance.state.epoch_tracker.current_epoch() + 1;
        governance
            .exit_validator(founder, AccountId([0xC1; 32]), &mut full_set)
            .unwrap();
    }

    #[test]
    fn exit_validator_refuses_last_seat() {
        let founder = AccountId([0xF0; 32]);
        let mut governance = governance_with_founder(Some(founder));
        let mut full_set = ValidatorSet::new(vec![]);
        let only = AccountId([0xC0; 32]);
        let signing_pubkey = devnet_signing_pubkey(&only.0).unwrap();
        governance
            .admit_validator(&mut funded_state(), founder, only, &auth(&governance, only, &signing_pubkey.bytes, None), &signing_pubkey.bytes, None, &mut full_set, 1_000, 0)
            .unwrap();
        assert_eq!(full_set.len(), 1);
        let err = governance
            .exit_validator(founder, only, &mut full_set)
            .unwrap_err();
        assert!(err.to_string().contains("last active validator"));
    }

    #[test]
    fn exit_unbonding_finalizes_after_epochs() {
        let founder = AccountId([0xF0; 32]);
        let mut governance = governance_with_founder(Some(founder));
        let mut full_set = validator_set();
        admit_test_validator(&mut governance, founder, 0xC0, &mut full_set);
        admit_test_validator(&mut governance, founder, 0xC1, &mut full_set);
        let target = AccountId([0xC0; 32]);
        governance
            .exit_validator(founder, target, &mut full_set)
            .unwrap();
        let eligible = *governance.pending_exits().get(&target).unwrap();
        let finalized = governance
            .finalize_pending_exits(eligible, &mut state())
            .unwrap();
        assert_eq!(finalized, vec![target]);
        assert!(!governance
            .approved_validators()
            .iter()
            .any(|v| v.id_com == target));
        assert_eq!(
            governance
                .state
                .node_registry
                .get_node(&target)
                .unwrap()
                .status,
            NodeStatus::Removed
        );
    }

    fn admit_test_validator(
        governance: &mut RuntimeGovernance,
        founder: AccountId,
        marker: u8,
        full_set: &mut ValidatorSet,
    ) {
        let candidate = AccountId([marker; 32]);
        let signing_pubkey = devnet_signing_pubkey(&candidate.0).unwrap();
        governance
            .admit_validator(&mut funded_state(), founder, candidate, &auth(&governance, candidate, &signing_pubkey.bytes, None), &signing_pubkey.bytes, None, full_set, 2_000, 0)
            .unwrap();
    }

    /// A block store holding minimal blocks at `slots`.
    fn blocks_at(slots: &[u64]) -> ace_model::block_store::InMemoryBlockStore {
        use ace_model::block_store::BlockStore;
        use ace_runtime::types::block::{Block, BlockHeader};
        let mut store = ace_model::block_store::InMemoryBlockStore::new();
        for &slot in slots {
            store
                .put_block(Block {
                    header: BlockHeader {
                        slot,
                        parent_hash: [0u8; 32],
                        state_root: [slot as u8; 32],
                        tx_merkle_root: [0u8; 32],
                        attest_merkle_root: [0u8; 32],
                        poh_hash: [1u8; 32],
                        leader_idcom: [2u8; 32],
                        timestamp: 1000 + slot,
                        tx_count: 0,
                        round: 0,
                        mev_ace_material_hash: [0u8; 32],
                        next_committee_root: [0u8; 32],
                    },
                    transactions: vec![],
                    mev_ace: Default::default(),
                    encrypted: vec![],
                    round_timeouts: Vec::new(),
                })
                .unwrap();
        }
        store
    }

    #[test]
    fn replace_from_preview_keeps_historical_checkpoints() {
        let founder = AccountId([0xF0; 32]);
        let mut live = governance_with_founder(Some(founder));
        let mut full_set = validator_set();
        let genesis = live.checkpoint_bytes_after(0, &blocks_at(&[0])).unwrap();

        let mut preview = live.clone_for_preview();
        admit_test_validator(&mut preview, founder, 0xC0, &mut full_set);
        live.replace_from_preview(preview, 1);
        let blocks = blocks_at(&[0, 1]);
        let after_1 = live.checkpoint_bytes_after(1, &blocks).unwrap();
        assert_ne!(genesis, after_1);
        assert_eq!(
            live.checkpoint_bytes_after(0, &blocks).as_deref(),
            Some(genesis.as_slice())
        );

        let mut preview = live.clone_for_preview();
        admit_test_validator(&mut preview, founder, 0xC1, &mut full_set);
        live.replace_from_preview(preview, 2);
        let blocks = blocks_at(&[0, 1, 2]);

        assert_eq!(
            live.checkpoint_bytes_after(0, &blocks).as_deref(),
            Some(genesis.as_slice())
        );
        assert_eq!(
            live.checkpoint_bytes_after(1, &blocks).as_deref(),
            Some(after_1.as_slice())
        );
        assert_eq!(live.approved_validators().len(), 2);
        assert!(
            live.checkpoint_bytes_after(1, &blocks).unwrap()
                != live.checkpoint_bytes_after(2, &blocks).unwrap()
        );
    }

    #[test]
    fn checkpoint_after_a_block_followed_by_skipped_slots() {
        let founder = AccountId([0xF0; 32]);
        let mut live = governance_with_founder(Some(founder));
        let mut full_set = validator_set();

        let mut preview = live.clone_for_preview();
        admit_test_validator(&mut preview, founder, 0xC0, &mut full_set);
        live.replace_from_preview(preview, 1);
        let after_1 = live.checkpoint_bytes_after(1, &blocks_at(&[0, 1])).unwrap();

        // Slots 2..=4 are skipped; the next block is at slot 5.
        let mut preview = live.clone_for_preview();
        admit_test_validator(&mut preview, founder, 0xC1, &mut full_set);
        live.replace_from_preview(preview, 5);
        let blocks = blocks_at(&[0, 1, 5]);

        assert_eq!(
            live.checkpoint_bytes_after(1, &blocks).as_deref(),
            Some(after_1.as_slice())
        );
        // The snapshot of the next block is pruned: no checkpoint, not a later one.
        live.prune_snapshots(6);
        assert_eq!(live.checkpoint_bytes_after(1, &blocks), None);
    }

    #[test]
    fn replace_from_preview_does_not_clobber_existing_slot_snapshot() {
        let founder = AccountId([0xF0; 32]);
        let mut live = governance_with_founder(Some(founder));
        let mut full_set = validator_set();
        let genesis = live.checkpoint_bytes_after(0, &blocks_at(&[0])).unwrap();

        live.snapshot(1);
        admit_test_validator(&mut live, founder, 0xC0, &mut full_set);
        let preview = live.clone_for_preview();
        live.replace_from_preview(preview, 1);

        assert_eq!(
            live.checkpoint_bytes_after(0, &blocks_at(&[0, 1])).as_deref(),
            Some(genesis.as_slice())
        );
        assert_eq!(live.approved_validators().len(), 1);
    }

    #[test]
    fn adopt_execution_effects_keeps_rollback_snapshots() {
        let founder = AccountId([0xF0; 32]);
        let mut live = governance_with_founder(Some(founder));
        let mut full_set = validator_set();
        let genesis = live.checkpoint_bytes_after(0, &blocks_at(&[0])).unwrap();
        live.snapshot(1);

        let mut preview = live.clone_for_preview();
        admit_test_validator(&mut preview, founder, 0xC0, &mut full_set);
        live.adopt_execution_effects(preview);

        assert_eq!(
            live.checkpoint_bytes_after(0, &blocks_at(&[0, 1])).as_deref(),
            Some(genesis.as_slice())
        );
        assert_eq!(live.approved_validators().len(), 1);
    }

    #[test]
    fn downtime_miss_preview_rollback_does_not_leak_counters() {
        // Critical: preview_prepared_state_root snapshots+rolls back governance.
        // Miss counters must live in GovernanceState or preview leaks fork slash.
        let (set, keys) = signed_validator_set();
        let seed = [0x42; 32];
        let leader = AccountId([0x01; 32]);
        let mut live = governance();
        live.set_leader_seed(seed);
        let mut state = state();
        let certificates: Vec<_> = (0..5u32)
            .map(|round| timeout_certificate(&keys, &[0, 1], 9, round))
            .collect();

        live.snapshot(9);
        live.apply_completed_block(
            &mut state,
            &set,
            1,
            0,
            1_000,
            &BlockProducer {
                height: 9,
                round: 5,
                leader,
                round_timeouts: certificates,
            },
        )
        .unwrap();
        assert!(
            !live.state.leader_miss_counts.is_empty(),
            "preview path should have recorded misses before rollback"
        );
        live.rollback(9);
        assert!(
            live.state.leader_miss_counts.is_empty(),
            "rollback must restore miss counters or state roots diverge"
        );
    }

    #[test]
    fn checkpoint_round_trips_with_byte_keyed_maps() {
        let mut live = governance();
        let id = AccountId([0x07; 32]);
        live.state.leader_miss_counts.insert(id, 3);
        live.state.pending_exits.insert(id, 9);
        live.state.bootstrap_seats.insert(
            id,
            BootstrapSeat {
                tier: 1,
                term_end_epoch: None,
                admitted_epoch: 2,
            },
        );
        live.state.proposals.insert(
            [0x08; 32],
            GovernanceProposal {
                kind: 1,
                payload: vec![1, 2],
                proposer: id,
                yes_votes: BTreeSet::from([id]),
                no_votes: BTreeSet::new(),
                status: GovernanceProposalStatus::Pending,
            },
        );
        let tip = live
            .checkpoint_bytes_after(0, &blocks_at(&[0]))
            .expect("checkpoint must serialize");
        let mut restored = governance();
        restored.restore_checkpoint(&tip).unwrap();
        assert_eq!(restored.state.leader_miss_counts.get(&id), Some(&3));
        assert_eq!(restored.state.pending_exits.get(&id), Some(&9));
        assert!(restored.state.bootstrap_seats.contains_key(&id));
        assert!(restored.state.proposals.contains_key(&[0x08; 32]));
        // Checkpoints written before these maps were populated still load.
        let legacy: GovernanceState = serde_json::from_value({
            let mut v = serde_json::to_value(&governance().state).unwrap();
            for key in [
                "leader_miss_counts",
                "pending_exits",
                "bootstrap_seats",
                "proposals",
            ] {
                v[key] = serde_json::json!({});
            }
            v
        })
        .unwrap();
        assert!(legacy.leader_miss_counts.is_empty());
    }

    #[test]
    fn downtime_miss_advances_at_most_once_per_height() {
        let (set, keys) = signed_validator_set();
        let seed = [0x42; 32];
        let leader = AccountId([0x01; 32]);
        let mut governance = governance();
        governance.set_leader_seed(seed);
        let mut state = state();
        let certificates: Vec<_> = (0..max_round_timeouts(set.len()) as u32)
            .map(|round| timeout_certificate(&keys, &[0, 1], 9, round))
            .collect();
        // As many certified rounds as a block may carry must not grant that
        // many miss increments in a single committed height.
        governance
            .apply_completed_block(
                &mut state,
                &set,
                1,
                0,
                1_000,
                &BlockProducer {
                    height: 9,
                    round: 60,
                    leader,
                    round_timeouts: certificates,
                },
            )
            .unwrap();
        for count in governance.state.leader_miss_counts.values() {
            assert_eq!(*count, 1, "at most +1 miss streak per height");
        }
        assert!(
            governance
                .state
                .leader_miss_counts
                .values()
                .all(|c| *c < DOWNTIME_CONSECUTIVE_MISS_SLASH),
            "one high-round commit must not alone trigger downtime slash"
        );
    }

    /// A high round without timeout certificates (a 1/3 skip-ahead or a wall-clock
    /// alignment) charges no proposer; only certified rounds count as missed.
    #[test]
    fn only_certified_rounds_count_as_missed() {
        let (set, keys) = signed_validator_set();
        let seed = [0x42; 32];
        let schedule = LeaderSchedule::new(seed);
        // Leader 1 commits round 9 of height 5; find an earlier round proposed by 2.
        let leader = AccountId([0x01; 32]);
        let other = AccountId([0x02; 32]);
        let missed_round = (0..9u32)
            .find(|round| schedule.proposer_for_height_round(5, *round, &set) == other)
            .expect("validator 2 proposes one of rounds 0..9");
        let apply = |round_timeouts: Vec<RoundTimeoutCertificate>| {
            let mut governance = governance();
            governance.set_leader_seed(seed);
            let result = governance.apply_completed_block(
                &mut state(),
                &set,
                1,
                0,
                1_000,
                &BlockProducer {
                    height: 5,
                    round: 9,
                    leader,
                    round_timeouts,
                },
            );
            (governance, result)
        };

        let (skipped, result) = apply(vec![]);
        result.unwrap();
        assert!(skipped.state.leader_miss_counts.is_empty());
        let failures = |g: &RuntimeGovernance| {
            g.state.node_registry.get_node(&other).unwrap().current_epoch_failures
        };
        assert_eq!(failures(&skipped), 0);

        let (certified, result) = apply(vec![timeout_certificate(&keys, &[0, 1], 5, missed_round)]);
        result.unwrap();
        assert_eq!(certified.state.leader_miss_counts.get(&other), Some(&1));
        assert_eq!(failures(&certified), 1);

        // Invalid certificates make the block invalid.
        let mut bad_signature = timeout_certificate(&keys, &[0, 1], 5, missed_round);
        bad_signature.votes[1].signature = keys[1].sign(b"not a nil precommit");
        let mut duplicate = timeout_certificate(&keys, &[0, 1], 5, missed_round);
        duplicate.votes[1] = duplicate.votes[0].clone();
        let invalid = [
            (vec![timeout_certificate(&keys, &[0], 5, missed_round)], "2/3 quorum"),
            (vec![timeout_certificate(&keys, &[0, 1], 4, missed_round)], "invalid nil precommit"),
            (vec![bad_signature], "invalid nil precommit"),
            (vec![duplicate], "repeats voter"),
            (vec![timeout_certificate(&keys, &[0, 1], 5, 9)], "not before the block's round"),
            (
                vec![
                    timeout_certificate(&keys, &[0, 1], 5, 2),
                    timeout_certificate(&keys, &[0, 1], 5, 1),
                ],
                "strictly increasing",
            ),
        ];
        for (round_timeouts, expected) in invalid {
            let (_, result) = apply(round_timeouts);
            let err = result.unwrap_err();
            assert!(err.to_string().contains(expected), "{err}");
        }
    }

    #[test]
    fn bootstrap_open_tier_is_refused() {
        let founder = AccountId([0xF0; 32]);
        let mut governance = governance_with_founder(Some(founder));
        governance.state.bootstrap_params = Some(crate::genesis::BootstrapParams {
            enabled: true,
            ..crate::genesis::BootstrapParams::default()
        });
        let mut full_set = validator_set();
        let candidate = AccountId([0xC0; 32]);
        let signing_pubkey = devnet_signing_pubkey(&candidate.0).unwrap();
        let err = governance
            .bootstrap_admit(
                &mut funded_state(),
                founder,
                candidate,
                &auth(&governance, candidate, &signing_pubkey.bytes, None),
                &signing_pubkey.bytes,
                None,
                ace_engine::executor::BOOTSTRAP_TIER_OPEN,
                0,
                &mut full_set,
                1_000,
                0,
            )
            .unwrap_err();
        assert!(err.to_string().contains("open tier is disabled"));
    }

    fn bond_of<S: BondLedger>(state: &S, validator: &AccountId) -> u64 {
        u64::from_le_bytes(state.bond_word(validator)[..8].try_into().unwrap())
    }

    fn status(governance: &RuntimeGovernance, validator: &AccountId) -> NodeStatus {
        governance
            .state
            .node_registry
            .get_node(validator)
            .unwrap()
            .status
    }

    /// Double-sign slashing takes the whole bond, never the
    /// liquid balance, and the change is part of the state root.
    #[test]
    fn equivocation_slash_takes_the_bond_not_the_liquid_balance() {
        let voter = AccountId([0x01; 32]);
        let escrow = validator_bond_account_id();
        let mut governance = governance();
        let mut tree = StateTree::new();
        tree.insert(Account::with_balance(voter, 10_000));
        seed_validator_bond(&mut tree, &voter, 1_000);
        let mut replay = tree.clone();
        let mut replay_governance = governance.clone_for_preview();
        let root_before = tree.compute_root();

        assert_eq!(
            governance
                .slash_equivocator_in_tree(&voter, &validator_set(), &mut tree)
                .unwrap(),
            1_000
        );
        assert_eq!(tree.get(&voter).unwrap().balance, 10_000);
        assert_eq!(bond_of(&tree, &voter), 0);
        assert_eq!(tree.get(&escrow).unwrap().balance, 0);
        assert_eq!(tree.get(&TREASURY_ACCOUNT).unwrap().balance, 1_000);
        assert_eq!(status(&governance, &voter), NodeStatus::Suspended);

        replay_governance
            .slash_equivocator_in_tree(&voter, &validator_set(), &mut replay)
            .unwrap();
        assert_ne!(tree.compute_root(), root_before);
        assert_eq!(tree.compute_root(), replay.compute_root());

        // Without a bond nothing is taken; the seat is still suspended.
        let mut legacy = governance_with_founder(None);
        let mut tree = StateTree::new();
        tree.insert(Account::with_balance(voter, 10_000));
        let root_before = tree.compute_root();
        assert_eq!(
            legacy.slash_equivocator_in_tree(&voter, &validator_set(), &mut tree).unwrap(),
            0
        );
        assert_eq!(tree.compute_root(), root_before);
        assert_eq!(status(&legacy, &voter), NodeStatus::Suspended);
    }

    /// A double sign by the last Active validator takes its
    /// bond but leaves it Active, so the effective validator set never becomes empty.
    #[test]
    fn equivocation_by_the_last_active_validator_slashes_without_suspending() {
        let voter = AccountId([0x01; 32]);
        let mut governance = governance();
        let mut tree = StateTree::new();
        tree.insert(Account::with_balance(voter, 10_000));
        seed_validator_bond(&mut tree, &voter, 1_000);
        let mut full = validator_set();
        governance
            .exit_validator(AccountId([0x02; 32]), AccountId([0x02; 32]), &mut full)
            .unwrap();
        assert_eq!(
            governance
                .slash_equivocator_in_tree(&voter, &full, &mut tree)
                .unwrap(),
            1_000
        );
        assert_eq!(bond_of(&tree, &voter), 0);
        assert_eq!(status(&governance, &voter), NodeStatus::Active);
        assert_eq!(governance.effective_validator_set(&full, 1_000).len(), 1);
    }

    /// Downtime slashing takes a twentieth of the bond, and
    /// It does not suspend the validator.
    #[test]
    fn downtime_slash_takes_a_twentieth_of_the_bond() {
        let validator = AccountId([0x02; 32]);
        let mut governance = governance();
        let mut tree = StateTree::new();
        tree.insert(Account::with_balance(validator, 10_000));
        seed_validator_bond(&mut tree, &validator, 1_000_000);
        let mut state = ShardedState::from_state_tree(tree);

        assert_eq!(
            governance.slash_downtime(&mut state, &validator).unwrap(),
            50_000
        );
        assert_eq!(state.get(&validator).unwrap().balance, 10_000);
        assert_eq!(bond_of(&state, &validator), 950_000);
        assert_eq!(
            state.get(&validator_bond_account_id()).unwrap().balance,
            950_000
        );
        assert_eq!(state.get(&TREASURY_ACCOUNT).unwrap().balance, 50_000);
        // Downtime takes from the bond only; the validator stays active.
        assert_eq!(status(&governance, &validator), NodeStatus::Active);
    }

    /// The bond stays slashable through the unbonding window and
    /// the remainder returns to the validator when the window ends.
    #[test]
    fn exit_returns_the_remaining_bond_after_unbonding_and_slashes_still_apply() {
        let founder = AccountId([0xF0; 32]);
        let mut governance = governance_with_founder(Some(founder));
        let mut full_set = validator_set();
        admit_test_validator(&mut governance, founder, 0xC0, &mut full_set);
        let target = AccountId([0xC0; 32]);
        let mut tree = StateTree::new();
        tree.insert(Account::with_balance(target, 7));
        seed_validator_bond(&mut tree, &target, 1_000_000);
        let mut state = ShardedState::from_state_tree(tree);

        governance
            .exit_validator(founder, target, &mut full_set)
            .unwrap();
        let eligible = *governance.pending_exits().get(&target).unwrap();
        assert!(governance
            .finalize_pending_exits(eligible - 1, &mut state)
            .unwrap()
            .is_empty());
        assert_eq!(bond_of(&state, &target), 1_000_000);
        let taken = governance.slash_downtime(&mut state, &target).unwrap();
        assert_eq!(taken, 50_000);

        let finalized = governance
            .finalize_pending_exits(eligible, &mut state)
            .unwrap();
        assert_eq!(finalized, vec![target]);
        assert_eq!(state.get(&target).unwrap().balance, 7 + 950_000);
        assert_eq!(bond_of(&state, &target), 0);
        assert_eq!(state.get(&validator_bond_account_id()).unwrap().balance, 0);
        assert_eq!(state.get(&TREASURY_ACCOUNT).unwrap().balance, 50_000);
    }

    /// Governance of a chain without the encrypted lane whose genesis `validator_bond` is `bond`.
    fn bonded_governance(founder: AccountId, bond: u64) -> RuntimeGovernance {
        let mut genesis = test_genesis(Some(founder));
        genesis.validator_bond = bond;
        RuntimeGovernance::load_or_new(&genesis, 1_000, None).unwrap()
    }

    fn balance(state: &ShardedState, account: &AccountId) -> u64 {
        state.get(account).map_or(0, |a| a.balance)
    }

    /// Admission locks `validator_bond` from the candidate's account, so an
    /// admitted validator that double-signs loses it to the treasury. This chain has no
    /// encrypted lane; the bond applies on every chain. Supply is conserved throughout.
    #[test]
    fn an_admitted_validator_posts_its_bond_and_loses_it_for_double_signing() {
        let founder = AccountId([0xF0; 32]);
        let candidate = AccountId([0xC0; 32]);
        let escrow = validator_bond_account_id();
        let mut governance = bonded_governance(founder, 1_000);
        assert!(governance.mev_ace_encrypted.is_none());
        let mut full_set = validator_set();
        let mut state = ShardedState::new();
        // Genesis creates the bond account in the default shard, where evidence executes.
        state.default_shard_mut().insert(Account::new(escrow));
        state.insert(Account::with_auth(candidate, 10_000, candidate_key(candidate).public_key()));
        let supply = |s: &ShardedState| {
            balance(s, &candidate) + balance(s, &escrow) + balance(s, &TREASURY_ACCOUNT)
        };

        let signing_pubkey = devnet_signing_pubkey(&candidate.0).unwrap();
        governance
            .admit_validator(
                &mut state,
                founder,
                candidate,
                &auth(&governance, candidate, &signing_pubkey.bytes, None),
                &signing_pubkey.bytes,
                None,
                &mut full_set,
                2_000,
                0,
            )
            .unwrap();
        assert_eq!(balance(&state, &candidate), 9_000);
        assert_eq!(bond_of(&state, &candidate), 1_000);
        assert_eq!(balance(&state, &escrow), 1_000);
        assert_eq!(supply(&state), 10_000);

        let taken = governance
            .slash_equivocator_in_tree(&candidate, &full_set, state.default_shard_mut())
            .unwrap();
        assert_eq!(taken, 1_000);
        assert_eq!(balance(&state, &candidate), 9_000);
        assert_eq!(bond_of(&state, &candidate), 0);
        assert_eq!(balance(&state, &escrow), 0);
        assert_eq!(balance(&state, &TREASURY_ACCOUNT), 1_000);
        assert_eq!(status(&governance, &candidate), NodeStatus::Suspended);
        assert_eq!(supply(&state), 10_000);
    }

    /// A candidate that cannot post `validator_bond` is not admitted, through
    /// `ApproveValidator` or `BootstrapAdmit`, and nothing changes.
    #[test]
    fn admission_without_the_bond_fails_with_no_state_change() {
        let founder = AccountId([0xF0; 32]);
        let candidate = AccountId([0xC0; 32]);
        let signing_pubkey = devnet_signing_pubkey(&candidate.0).unwrap();
        // The candidate account exists with its auth key, so the admission reaches the bond.
        for funded in [Some(0), Some(999)] {
            let mut governance = bonded_governance(founder, 1_000);
            enable_bootstrap(&mut governance);
            let mut full_set = validator_set();
            let mut state = ShardedState::new();
            if let Some(amount) = funded {
                state.insert(Account::with_auth(candidate, amount, candidate_key(candidate).public_key()));
            }
            let root = state.compute_root();
            let err = governance
                .admit_validator(
                    &mut state,
                    founder,
                    candidate,
                    &auth(&governance, candidate, &signing_pubkey.bytes, None),
                    &signing_pubkey.bytes,
                    None,
                    &mut full_set,
                    2_000,
                    0,
                )
                .unwrap_err();
            assert!(err.to_string().contains("validator_bond"), "{err}");
            let err = governance
                .bootstrap_admit(
                    &mut state,
                    founder,
                    candidate,
                    &auth(&governance, candidate, &signing_pubkey.bytes, None),
                    &signing_pubkey.bytes,
                    None,
                    ace_engine::executor::BOOTSTRAP_TIER_CORE,
                    0,
                    &mut full_set,
                    2_000,
                    0,
                )
                .unwrap_err();
            assert!(err.to_string().contains("validator_bond"), "{err}");
            assert_eq!(state.compute_root(), root);
            assert_eq!(bond_of(&state, &candidate), 0);
            assert_eq!(full_set.len(), validator_set().len());
            assert!(governance.approved_validators().is_empty());
            assert!(governance.state.node_registry.get_node(&candidate).is_none());
            assert!(governance.state.bootstrap_seats.is_empty());
        }
    }

    /// An admission whose candidate authorization is signed by another key, covers other
    /// keys, has expired, or belongs to an account without an auth key fails through
    /// `ApproveValidator` and `BootstrapAdmit` with no state change; the candidate's own
    /// authorization locks the bond.
    #[test]
    fn admission_requires_the_candidate_authorization() {
        let founder = AccountId([0xF0; 32]);
        let candidate = AccountId([0xC0; 32]);
        let signing_pubkey = devnet_signing_pubkey(&candidate.0).unwrap();
        let other_pubkey = devnet_signing_pubkey(&[0xC1; 32]).unwrap();
        let reference = bonded_governance(founder, 1_000);
        let at = |expires_at_slot| {
            reference.test_candidate_authorization(
                &candidate_key(candidate),
                &candidate,
                &signing_pubkey.bytes,
                None,
                expires_at_slot,
            )
        };
        let wrong_key = reference.test_candidate_authorization(
            &candidate_key(AccountId([0x77; 32])),
            &candidate,
            &signing_pubkey.bytes,
            None,
            u64::MAX,
        );
        let other_keys = reference.test_candidate_authorization(
            &candidate_key(candidate),
            &candidate,
            &other_pubkey.bytes,
            None,
            u64::MAX,
        );
        let mut forged_expiry = at(9);
        forged_expiry.expires_at_slot = u64::MAX;
        let cases = [
            (wrong_key, true, "signature is invalid"),
            (other_keys, true, "signature is invalid"),
            (forged_expiry, true, "signature is invalid"),
            (at(9), true, "expired"),
            (at(u64::MAX), false, "no auth key"),
        ];
        for (authorization, with_key, expected) in cases {
            let mut governance = bonded_governance(founder, 1_000);
            enable_bootstrap(&mut governance);
            let mut full_set = validator_set();
            let mut state = ShardedState::new();
            state.insert(if with_key {
                Account::with_auth(candidate, 10_000, candidate_key(candidate).public_key())
            } else {
                Account::with_balance(candidate, 10_000)
            });
            let root = state.compute_root();
            let err = governance
                .admit_validator(
                    &mut state,
                    founder,
                    candidate,
                    &authorization,
                    &signing_pubkey.bytes,
                    None,
                    &mut full_set,
                    2_000,
                    10,
                )
                .unwrap_err();
            assert!(err.to_string().contains(expected), "{err}");
            let err = governance
                .bootstrap_admit(
                    &mut state,
                    founder,
                    candidate,
                    &authorization,
                    &signing_pubkey.bytes,
                    None,
                    ace_engine::executor::BOOTSTRAP_TIER_CORE,
                    0,
                    &mut full_set,
                    2_000,
                    10,
                )
                .unwrap_err();
            assert!(err.to_string().contains(expected), "{err}");
            assert_eq!(state.compute_root(), root);
            assert_eq!(bond_of(&state, &candidate), 0);
            assert_eq!(full_set.len(), validator_set().len());
            assert!(governance.approved_validators().is_empty());
            assert!(governance.state.node_registry.get_node(&candidate).is_none());
        }

        // The candidate's own authorization, used at its expiry slot, locks the bond.
        let mut governance = bonded_governance(founder, 1_000);
        let mut full_set = validator_set();
        let mut state = ShardedState::new();
        state.insert(Account::with_auth(candidate, 10_000, candidate_key(candidate).public_key()));
        governance
            .admit_validator(
                &mut state,
                founder,
                candidate,
                &at(10),
                &signing_pubkey.bytes,
                None,
                &mut full_set,
                2_000,
                10,
            )
            .unwrap();
        assert_eq!(bond_of(&state, &candidate), 1_000);
        assert_eq!(balance(&state, &candidate), 9_000);
        assert!(governance.state.node_registry.get_node(&candidate).is_some());
    }

    /// After a runtime-admitted validator is removed at unbonding, the next
    /// admission takes a fresh index (current maximum plus one), not `len()`, which
    /// would duplicate a remaining validator's index.
    #[test]
    fn admission_after_a_removed_validator_takes_a_fresh_index() {
        let founder = AccountId([0xF0; 32]);
        let mut governance = bonded_governance(founder, 1_000);
        let mut full_set = validator_set();
        let mut state = funded_state();
        let admit = |governance: &mut RuntimeGovernance,
                     state: &mut ShardedState,
                     full_set: &mut ValidatorSet,
                     marker: u8| {
            let candidate = AccountId([marker; 32]);
            let signing_pubkey = devnet_signing_pubkey(&candidate.0).unwrap();
            governance.admit_validator(
                state,
                founder,
                candidate,
                &auth(&governance, candidate, &signing_pubkey.bytes, None),
                &signing_pubkey.bytes,
                None,
                full_set,
                2_000,
                0,
            )
        };
        let a = admit(&mut governance, &mut state, &mut full_set, 0xC0).unwrap();
        let b = admit(&mut governance, &mut state, &mut full_set, 0xC1).unwrap();
        assert_eq!((a.index, b.index), (2, 3));
        governance
            .exit_validator(founder, a.id_com, &mut full_set)
            .unwrap();
        let eligible = *governance.pending_exits().get(&a.id_com).unwrap();
        governance
            .finalize_pending_exits(eligible, &mut state)
            .unwrap();
        // The node rebuilds the full set from genesis and `approved_validators`.
        full_set.remove_validator(&a.id_com);

        let c = admit(&mut governance, &mut state, &mut full_set, 0xC2).unwrap();
        assert_eq!(c.index, 4);
        assert_eq!(full_set.get_by_id(&b.id_com).unwrap().index, 3);
        assert_eq!(bond_of(&state, &c.id_com), 1_000);
    }

    /// An admission that fails after the bond checks pass (here the candidate is
    /// already in the full validator set) leaves the candidate's balance, its bond and the
    /// bond account unchanged.
    #[test]
    fn a_failed_admission_leaves_the_bond_unlocked() {
        let founder = AccountId([0xF0; 32]);
        let candidate = AccountId([0xC0; 32]);
        let escrow = validator_bond_account_id();
        let mut governance = bonded_governance(founder, 1_000);
        let signing_pubkey = devnet_signing_pubkey(&candidate.0).unwrap();
        let mut full_set = validator_set();
        full_set
            .add_validator(Validator {
                id_com: candidate,
                stake: APPROVED_VALIDATOR_STAKE,
                index: 9,
                signing_pubkey: TaggedPubkey::ed25519([0x99; 32]),
                capabilities: ValidatorCapabilities::default(),
            })
            .unwrap();
        let mut state = funded_state();
        let root = state.compute_root();
        let err = governance
            .admit_validator(
                &mut state,
                founder,
                candidate,
                &auth(&governance, candidate, &signing_pubkey.bytes, None),
                &signing_pubkey.bytes,
                None,
                &mut full_set,
                2_000,
                0,
            )
            .unwrap_err();
        assert!(err.to_string().contains("duplicate validator id_com"), "{err}");
        assert_eq!(state.compute_root(), root);
        assert_eq!(balance(&state, &candidate), 1_000_000_000);
        assert_eq!(bond_of(&state, &candidate), 0);
        assert_eq!(balance(&state, &escrow), 0);
        assert!(governance.approved_validators().is_empty());
        assert!(governance.state.node_registry.get_node(&candidate).is_none());
    }

    // ── Encrypted-lane key registry and committee ──

    use crate::genesis::encrypted_test_support::{encrypted_genesis, signed_kem_key, signing_key};
    use ace_runtime::types::MevAceSignature;

    /// `kem_period_blocks` of the template group.
    const PERIOD: u64 = 216_000;
    /// A candidate validator outside the genesis set.
    const CANDIDATE: u8 = 7;

    /// Governance and full validator set of `encrypted_genesis(n)`, with the leader seed set
    /// to the genesis hash as the node does at startup.
    fn encrypted_governance(n: u8) -> (RuntimeGovernance, ValidatorSet, [u8; 32], u32) {
        let (genesis, genesis_hash) = encrypted_genesis(n);
        let mut governance =
            RuntimeGovernance::load_or_new(&genesis, genesis.genesis_time_ms, None).unwrap();
        governance.set_leader_seed(genesis_hash);
        let full = ValidatorSet::new(
            (1..=n)
                .map(|i| Validator {
                    id_com: AccountId([i; 32]),
                    stake: APPROVED_VALIDATOR_STAKE,
                    index: u32::from(i - 1),
                    signing_pubkey: signing_key(i).public_key(),
                    capabilities: ValidatorCapabilities::default(),
                })
                .collect(),
        );
        (governance, full, genesis_hash, genesis.chain_id)
    }

    /// Validator `i`'s registration of its ACE-GF key for `period`, signed by `signer`.
    fn registration(
        i: u8,
        signer: u8,
        genesis_hash: &[u8; 32],
        chain_id: u32,
        period: u64,
    ) -> RegisterKemKey {
        let (ek, signature) = signed_kem_key(i, signer, genesis_hash, chain_id, period);
        RegisterKemKey {
            validator: [i; 32],
            period,
            ek,
            signature: MevAceSignature::new(signature).unwrap(),
        }
    }

    /// `(id_com first byte, key_period)` of each member in position order.
    fn members(committee: &ace_te::Committee) -> Vec<(u8, u64)> {
        committee
            .members()
            .iter()
            .map(|m| (m.id_com[0], m.key_period))
            .collect()
    }

    fn committee_after(
        governance: &RuntimeGovernance,
        full: &ValidatorSet,
        slot: u64,
    ) -> ace_te::Committee {
        governance
            .next_committee(full, 1_000 + slot, slot)
            .unwrap()
            .expect("encrypted lane on")
    }

    #[test]
    fn genesis_committee_is_the_genesis_validators_with_their_period_0_keys() {
        let (governance, full, genesis_hash, chain_id) = encrypted_governance(3);
        let committee = committee_after(&governance, &full, 0);
        assert_eq!(members(&committee), vec![(1, 0), (2, 0), (3, 0)]);
        assert_eq!(committee.t(), 3);
        // Built independently from the genesis keys.
        let expected = ace_te::Committee::new(
            genesis_hash,
            chain_id,
            (1..=3u8)
                .map(|i| ace_te::Member {
                    id_com: [i; 32],
                    signing_pubkey: signing_key(i).public_key().bytes,
                    ek: signed_kem_key(i, i, &genesis_hash, chain_id, 0).0,
                    key_period: 0,
                })
                .collect(),
        )
        .unwrap();
        assert_eq!(committee.root(), expected.root());
        // Without the genesis group there is no committee and no registry.
        assert!(governance_with_founder(None)
            .next_committee(&validator_set(), 1_000, 0)
            .unwrap()
            .is_none());
    }

    /// The signature binds the domain tag, `genesis_hash`, `chain_id` and `period`.
    #[test]
    fn register_kem_key_rejects_cross_chain_cross_reset_and_cross_period_replays() {
        let (mut governance, full, genesis_hash, chain_id) = encrypted_governance(3);
        let other_chain = registration(2, 2, &genesis_hash, chain_id + 1, 1);
        let other_reset = registration(2, 2, &[0x5A; 32], chain_id, 1);
        let mut other_period = registration(2, 2, &genesis_hash, chain_id, 2);
        other_period.period = 1;
        let other_signer = registration(2, 3, &genesis_hash, chain_id, 1);
        for replay in [&other_chain, &other_reset, &other_period, &other_signer] {
            let err = governance.register_kem_key(replay, &full, 10).unwrap_err();
            assert!(err.to_string().contains("does not verify"), "{err}");
        }
        // A valid registration of one chain is a replay on a chain reset with another genesis.
        let valid = registration(2, 2, &genesis_hash, chain_id, 1);
        let mut reset = governance.clone_for_preview();
        reset.set_leader_seed([0x5A; 32]);
        assert!(reset.register_kem_key(&valid, &full, 10).is_err());
        governance.register_kem_key(&valid, &full, 10).unwrap();
    }

    /// Only future periods, one registration per validator and period, the
    /// FIPS 203 input check, and no duplicate-key rejection.
    #[test]
    fn register_kem_key_accepts_one_registration_per_future_period() {
        let (mut governance, full, genesis_hash, chain_id) = encrypted_governance(3);
        let slot = PERIOD + 5; // period 1
        let current = registration(2, 2, &genesis_hash, chain_id, 1);
        let err = governance.register_kem_key(&current, &full, slot).unwrap_err();
        assert!(err.to_string().contains("must be the next period"), "{err}");

        let next = registration(2, 2, &genesis_hash, chain_id, 2);
        governance.register_kem_key(&next, &full, slot).unwrap();
        // A second registration for the same period fails, even a fresh valid one.
        let err = governance.register_kem_key(&next, &full, slot).unwrap_err();
        assert!(err.to_string().contains("already registered"), "{err}");
        let mut again = registration(2, 2, &genesis_hash, chain_id, 2);
        again.ek = signed_kem_key(5, 2, &genesis_hash, chain_id, 2).0;
        let message = ace_te::kem_register_signing_message(&genesis_hash, chain_id, 2, &[2; 32], &again.ek);
        again.signature = MevAceSignature::new(signing_key(2).sign(&message).bytes).unwrap();
        let err = governance.register_kem_key(&again, &full, slot).unwrap_err();
        assert!(err.to_string().contains("already registered"), "{err}");
        // G-4: only the next period, so each validator has at most one pending key.
        let err = governance
            .register_kem_key(&registration(1, 1, &genesis_hash, chain_id, 3), &full, slot)
            .unwrap_err();
        assert!(err.to_string().contains("must be the next period"), "{err}");

        // Validator 3 may register validator 2's key: it only hands its share to 2.
        let mut shared = next.clone();
        shared.validator = [3; 32];
        let message = ace_te::kem_register_signing_message(&genesis_hash, chain_id, 2, &[3; 32], &shared.ek);
        shared.signature = MevAceSignature::new(signing_key(3).sign(&message).bytes).unwrap();
        governance.register_kem_key(&shared, &full, slot).unwrap();

        let mut weak = registration(1, 1, &genesis_hash, chain_id, 2);
        weak.ek[0] = 0xFF;
        weak.ek[1] = 0x0F;
        let err = governance.register_kem_key(&weak, &full, slot).unwrap_err();
        assert!(err.to_string().contains("FIPS 203"), "{err}");
        let stranger = registration(9, 9, &genesis_hash, chain_id, 2);
        let err = governance.register_kem_key(&stranger, &full, slot).unwrap_err();
        assert!(err.to_string().contains("not a validator"), "{err}");
        let err = governance_with_founder(None)
            .register_kem_key(&next, &full, slot)
            .unwrap_err();
        assert!(err.to_string().contains("mev_ace_encrypted"), "{err}");
    }

    /// The switch block is the first block whose period exceeds its parent's, even
    /// when slots in between are empty; the new key enters the committee there.
    #[test]
    fn period_switch_happens_in_the_first_block_of_a_larger_period_across_a_slot_gap() {
        let (mut governance, full, genesis_hash, chain_id) = encrypted_governance(3);
        let fresh = registration(1, 1, &genesis_hash, chain_id, 1);
        governance.register_kem_key(&fresh, &full, 5).unwrap();
        assert_eq!(governance.kem_period(PERIOD - 1), Some(0));
        assert_eq!(governance.kem_period(PERIOD), Some(1));
        // Parent at the last slots of period 0, child after a gap of empty slots.
        let parent = committee_after(&governance, &full, PERIOD - 7);
        let child = committee_after(&governance, &full, PERIOD + 333);
        assert_eq!(members(&parent), vec![(1, 0), (2, 0), (3, 0)]);
        assert_eq!(members(&child), vec![(1, 1), (2, 0), (3, 0)]);
        assert_eq!(child.members()[0].ek, fresh.ek);
        assert_ne!(parent.root(), child.root());
        // The registration block itself does not change the committee.
        assert_eq!(committee_after(&governance, &full, 5).root(), parent.root());
    }

    /// A validator that registers nothing for a new period keeps its latest key,
    /// with its old `key_period`, and the committee keeps its size.
    #[test]
    fn missed_registration_keeps_the_latest_key_and_the_committee_size() {
        let (mut governance, full, genesis_hash, chain_id) = encrypted_governance(3);
        governance
            .register_kem_key(&registration(1, 1, &genesis_hash, chain_id, 1), &full, 5)
            .unwrap();
        governance
            .register_kem_key(&registration(1, 1, &genesis_hash, chain_id, 3), &full, 2 * PERIOD + 5)
            .unwrap();
        let in_period_1 = committee_after(&governance, &full, PERIOD + 9);
        let in_period_2 = committee_after(&governance, &full, 2 * PERIOD + 9);
        let in_period_3 = committee_after(&governance, &full, 3 * PERIOD);
        assert_eq!(members(&in_period_1), vec![(1, 1), (2, 0), (3, 0)]);
        assert_eq!(in_period_2.root(), in_period_1.root());
        assert_eq!(members(&in_period_3), vec![(1, 3), (2, 0), (3, 0)]);
        assert_eq!(in_period_3.n(), 3);
        // Registering in period 2 dropped validator 1's period-0 key, which no committee
        // can use again; earlier committees stay in the per-slot snapshots.
        let v1: Vec<u64> = governance
            .state
            .kem_keys
            .keys()
            .filter(|(id, _)| *id == AccountId([1; 32]))
            .map(|(_, period)| *period)
            .collect();
        assert_eq!(v1, vec![1, 3]);
    }

    fn candidate_registration(
        genesis_hash: &[u8; 32],
        chain_id: u32,
        period: u64,
    ) -> RegisterKemKey {
        registration(CANDIDATE, CANDIDATE, genesis_hash, chain_id, period)
    }

    /// A system account, the bond account or the treasury, is never admitted
    /// as a validator, through `ApproveValidator` or `BootstrapAdmit`.
    #[test]
    fn system_accounts_are_not_admitted_as_validators() {
        let founder = AccountId([0xF0; 32]);
        for candidate in [validator_bond_account_id(), TREASURY_ACCOUNT] {
            let mut governance = bonded_governance(founder, 1_000);
            enable_bootstrap(&mut governance);
            let mut full_set = validator_set();
            let mut state = funded_state();
            state.insert(Account::with_auth(
                candidate,
                1_000_000_000,
                candidate_key(candidate).public_key(),
            ));
            let signing_pubkey = devnet_signing_pubkey(&candidate.0).unwrap();
            let err = governance
                .admit_validator(
                    &mut state,
                    founder,
                    candidate,
                    &auth(&governance, candidate, &signing_pubkey.bytes, None),
                    &signing_pubkey.bytes,
                    None,
                    &mut full_set,
                    2_000,
                    0,
                )
                .unwrap_err();
            assert!(err.to_string().contains("system account"), "{err}");
            let err = governance
                .bootstrap_admit(
                    &mut state,
                    founder,
                    candidate,
                    &auth(&governance, candidate, &signing_pubkey.bytes, None),
                    &signing_pubkey.bytes,
                    None,
                    ace_engine::executor::BOOTSTRAP_TIER_CORE,
                    0,
                    &mut full_set,
                    2_000,
                    0,
                )
                .unwrap_err();
            assert!(err.to_string().contains("system account"), "{err}");
            assert!(governance.approved_validators().is_empty());
            assert_eq!(full_set.len(), validator_set().len());
        }
    }

    /// A bootstrap seat whose validator leaves through `OP_EXIT_VALIDATOR` is
    /// released, so the seat cap counts it no longer, and the removed validator is not
    /// put back into the exit queue by a later recycle.
    #[test]
    fn exit_validator_releases_the_bootstrap_seat() {
        let founder = AccountId([0xF0; 32]);
        let mut governance = bonded_governance(founder, 1_000);
        governance.state.bootstrap_params = Some(crate::genesis::BootstrapParams {
            enabled: true,
            core_seat_cap: 1,
            ..crate::genesis::BootstrapParams::default()
        });
        let mut full_set = validator_set();
        let mut state = funded_state();
        let seat = |governance: &mut RuntimeGovernance,
                    state: &mut ShardedState,
                    full_set: &mut ValidatorSet,
                    candidate: AccountId| {
            governance.bootstrap_admit(
                state,
                founder,
                candidate,
                &auth(&governance, candidate, &devnet_signing_pubkey(&candidate.0).unwrap().bytes, None),
                &devnet_signing_pubkey(&candidate.0).unwrap().bytes,
                None,
                ace_engine::executor::BOOTSTRAP_TIER_CORE,
                0,
                full_set,
                2_000,
                0,
            )
        };
        let first = AccountId([0xC0; 32]);
        let second = AccountId([0xC1; 32]);
        seat(&mut governance, &mut state, &mut full_set, first).unwrap();
        let err = seat(&mut governance, &mut state, &mut full_set, second).unwrap_err();
        assert!(err.to_string().contains("seat cap"), "{err}");

        governance
            .exit_validator(first, first, &mut full_set)
            .unwrap();
        assert!(governance.state.bootstrap_seats.is_empty());
        let epoch = governance.state.epoch_tracker.current_epoch() + EXIT_UNBONDING_EPOCHS;
        assert_eq!(
            governance.finalize_pending_exits(epoch, &mut state).unwrap(),
            vec![first]
        );
        let err = governance
            .bootstrap_recycle(founder, first, &mut full_set)
            .unwrap_err();
        assert!(err.to_string().contains("not a bootstrap seat"), "{err}");
        assert!(governance.pending_exits().is_empty());
        seat(&mut governance, &mut state, &mut full_set, second).unwrap();
    }

    fn enable_bootstrap(governance: &mut RuntimeGovernance) {
        governance.state.bootstrap_params = Some(crate::genesis::BootstrapParams {
            enabled: true,
            ..crate::genesis::BootstrapParams::default()
        });
    }

    /// With the encrypted lane on, every admission path, `OP_BOOTSTRAP_ADMIT`
    /// included, needs an ML-DSA-44 key and an ML-KEM key registration.
    #[test]
    fn admission_without_keys_or_with_ed25519_is_rejected_including_bootstrap_admit() {
        let (mut governance, mut full, genesis_hash, chain_id) = encrypted_governance(3);
        enable_bootstrap(&mut governance);
        let founder = AccountId([1; 32]);
        let candidate = AccountId([CANDIDATE; 32]);
        let ml_dsa = signing_key(CANDIDATE).public_key().bytes;
        let ed25519 = [0x77u8; 32];
        let valid = candidate_registration(&genesis_hash, chain_id, 0);
        let mut foreign = valid.clone();
        foreign.validator = [8; 32];
        let future = candidate_registration(&genesis_hash, chain_id, 1);
        let cases: [(&[u8], Option<&RegisterKemKey>, &str); 4] = [
            (&ml_dsa, None, "requires an ML-KEM key registration"),
            (&ed25519, Some(&valid), "ML-DSA-44"),
            (&ml_dsa, Some(&foreign), "names another validator"),
            (&ml_dsa, Some(&future), "after the current period"),
        ];
        for (signing_pubkey, kem_key, expected) in cases {
            let err = governance
                .admit_validator(&mut funded_state(), founder, candidate, &auth(&governance, candidate, signing_pubkey, kem_key), signing_pubkey, kem_key, &mut full, 2_000, 9)
                .unwrap_err();
            assert!(err.to_string().contains(expected), "admit {expected}: {err}");
            let err = governance
                .bootstrap_admit(
                    &mut funded_state(),
                    founder,
                    candidate,
                    &auth(&governance, candidate, signing_pubkey, kem_key),
                    signing_pubkey,
                    kem_key,
                    ace_engine::executor::BOOTSTRAP_TIER_CORE,
                    0,
                    &mut full,
                    2_000,
                    9,
                )
                .unwrap_err();
            assert!(err.to_string().contains(expected), "bootstrap {expected}: {err}");
        }
        assert!(governance.approved_validators().is_empty());
        assert_eq!(full.len(), 3);
        assert!(governance.state.bootstrap_seats.is_empty());
        assert_eq!(committee_after(&governance, &full, 9).n(), 3);
    }

    /// An admission whose key registration names any period not after the current
    /// one succeeds, e.g. signed for period 0 and executed after the boundary.
    #[test]
    fn admission_key_signed_before_a_period_boundary_is_accepted_after_it() {
        let (mut governance, mut full, genesis_hash, chain_id) = encrypted_governance(3);
        let founder = AccountId([1; 32]);
        let candidate = AccountId([CANDIDATE; 32]);
        let signed_in_period_0 = candidate_registration(&genesis_hash, chain_id, 0);
        let slot = PERIOD + 2;
        governance
            .admit_validator(
                &mut funded_state(),
                founder,
                candidate,
                &auth(&governance, candidate, &signing_key(CANDIDATE).public_key().bytes, Some(&signed_in_period_0)),
                &signing_key(CANDIDATE).public_key().bytes,
                Some(&signed_in_period_0),
                &mut full,
                1_000 + slot,
                slot,
            )
            .unwrap();
        // The key enters the committee with the admission, in the same block.
        let committee = committee_after(&governance, &full, slot);
        assert_eq!(members(&committee), vec![(1, 0), (2, 0), (3, 0), (CANDIDATE, 0)]);
        assert_eq!(committee.t(), 2);

        // The same holds for a bootstrap seat with a key of the current period.
        let (mut governance, mut full, genesis_hash, chain_id) = encrypted_governance(3);
        enable_bootstrap(&mut governance);
        let signed_in_period_1 = candidate_registration(&genesis_hash, chain_id, 1);
        governance
            .bootstrap_admit(
                &mut funded_state(),
                founder,
                candidate,
                &auth(&governance, candidate, &signing_key(CANDIDATE).public_key().bytes, Some(&signed_in_period_1)),
                &signing_key(CANDIDATE).public_key().bytes,
                Some(&signed_in_period_1),
                ace_engine::executor::BOOTSTRAP_TIER_CORE,
                0,
                &mut full,
                1_000 + slot,
                slot,
            )
            .unwrap();
        assert_eq!(
            members(&committee_after(&governance, &full, slot)),
            vec![(1, 0), (2, 0), (3, 0), (CANDIDATE, 1)]
        );
    }

    /// The committee is the whole validator set and stays within
    /// `max_committee_size`.
    #[test]
    fn admission_beyond_max_committee_size_is_rejected() {
        let (mut governance, mut full, genesis_hash, chain_id) = encrypted_governance(3);
        governance.mev_ace_encrypted.as_mut().unwrap().max_committee_size = 3;
        let registration = candidate_registration(&genesis_hash, chain_id, 0);
        let err = governance
            .admit_validator(
                &mut funded_state(),
                AccountId([1; 32]),
                AccountId([CANDIDATE; 32]),
                &auth(&governance, AccountId([CANDIDATE; 32]), &signing_key(CANDIDATE).public_key().bytes, Some(&registration)),
                &signing_key(CANDIDATE).public_key().bytes,
                Some(&registration),
                &mut full,
                2_000,
                9,
            )
            .unwrap_err();
        assert!(err.to_string().contains("max_committee_size"), "{err}");
    }

    /// An exit request changes the committee in its own block; the end of the
    /// unbonding window leaves it unchanged.
    #[test]
    fn exit_request_changes_the_committee_at_once_and_finalization_does_not() {
        let (mut governance, mut full, _, _) = encrypted_governance(4);
        let before = committee_after(&governance, &full, 9);
        let target = AccountId([3; 32]);
        governance
            .exit_validator(AccountId([1; 32]), target, &mut full)
            .unwrap();
        let after_request = committee_after(&governance, &full, 9);
        assert_eq!(members(&after_request), vec![(1, 0), (2, 0), (4, 0)]);
        assert_ne!(after_request.root(), before.root());
        let eligible = *governance.pending_exits().get(&target).unwrap();
        assert_eq!(
            governance
                .finalize_pending_exits(eligible, &mut state())
                .unwrap(),
            vec![target]
        );
        assert_eq!(committee_after(&governance, &full, 10).root(), after_request.root());
    }

    /// The registry travels in the governance checkpoint.
    #[test]
    fn kem_registry_is_part_of_the_governance_checkpoint() {
        let (mut governance, full, genesis_hash, chain_id) = encrypted_governance(3);
        governance
            .register_kem_key(&registration(2, 2, &genesis_hash, chain_id, 1), &full, 5)
            .unwrap();
        let bytes = governance.checkpoint_bytes_after(5, &blocks_at(&[5])).unwrap();
        let (mut restored, _, _, _) = encrypted_governance(3);
        let expected = committee_after(&governance, &full, PERIOD);
        assert_ne!(committee_after(&restored, &full, PERIOD).root(), expected.root());
        restored.restore_checkpoint(&bytes).unwrap();
        assert_eq!(committee_after(&restored, &full, PERIOD).root(), expected.root());
    }
}
