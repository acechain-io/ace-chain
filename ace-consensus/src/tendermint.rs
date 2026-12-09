//! Tendermint/CometBFT-style consensus state machine.
//!
//! Height-based consensus with three phases per round:
//! Propose → Prevote → Precommit.
//!
//! Each height may have multiple rounds if the proposer fails.
//! A block is committed when ⅔ precommits are collected (instant finality).
//! No forks, no reorgs — committed blocks are final.

use std::collections::HashMap;

use ace_model::account::AccountId;

use crate::validator_set::ValidatorSet;
use crate::vote::VoteCollector;

/// The current step within a Tendermint round.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RoundStep {
    /// Waiting for the proposer's block proposal.
    Propose,
    /// Collecting prevotes (⅔ needed to advance to Precommit).
    Prevote,
    /// Collecting precommits (⅔ needed to commit).
    Precommit,
    /// Waiting briefly after commit to collect additional precommits.
    CommitWait,
    /// Block has been committed at this height.
    Committed,
}

/// Nil block hash sentinel (all zeros). SHA-256 preimage resistance
/// guarantees this is never a valid block hash.
pub const NIL_BLOCK_HASH: [u8; 32] = [0u8; 32];

/// Future-round vote / skip-ahead window, counted from the current round.
///
/// Tendermint catch-up starts round `r'` on `f+1` messages for `r' > r`.
/// Without a cap, ⅓ stake (one of three equal validators) can jump to
/// `u32::MAX` and freeze the height: timeout is `base + round × delta`.
/// 64 rounds matches the proposal buffer in `ace-node`.
pub const MAX_BUFFERED_FUTURE_ROUNDS: u32 = 64;

/// Wall-clock round for one height, shared by every node.
///
/// `height_start_ms` must be the parent block's wall-clock timestamp, not
/// `genesis + height * slot`. Slot time runs ahead whenever a block is late;
/// every later height then opens already many rounds overdue and the
/// validators chase the clock instead of committing. The parent timestamp
/// resets when a block commits.
///
/// Local timeouts still drift when one validator stalls inside block apply.
/// With three equal stakes that split is fatal: two nodes walk ahead during
/// Propose, before they have voted, and the laggard never lands in the same
/// round. Dividing time since the parent block by one full round keeps them
/// on the same round even if a node was blocked.
pub fn scheduled_round(now_ms: u64, height_start_ms: u64, round_span_ms: u64) -> u32 {
    if round_span_ms == 0 {
        return 0;
    }
    let overdue = now_ms.saturating_sub(height_start_ms);
    (overdue / round_span_ms) as u32
}

/// Actions returned by the Tendermint state machine for the caller to execute.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TendermintAction {
    /// No action needed.
    None,
    /// Caller should build a block and broadcast a proposal.
    ScheduleProposal { height: u64, round: u32 },
    /// Broadcast a prevote for the given block hash (or nil).
    BroadcastPrevote {
        height: u64,
        round: u32,
        block_hash: [u8; 32],
    },
    /// Broadcast a precommit for the given block hash (or nil).
    BroadcastPrecommit {
        height: u64,
        round: u32,
        block_hash: [u8; 32],
    },
    /// Block committed — caller should apply it to state.
    Commit {
        height: u64,
        round: u32,
        block_hash: [u8; 32],
    },
}

/// Tendermint round state machine.
///
/// Implements the core Tendermint algorithm:
/// - Each height starts at round 0
/// - The proposer for (height, round) broadcasts a block proposal
/// - Validators send prevotes (for the proposed block or nil on timeout)
/// - On ⅔ prevotes for a hash → validators send precommits
/// - On ⅔ precommits for a hash → block is committed
/// - On ⅔ precommits for nil or timeout → advance to next round
pub struct TendermintState {
    /// Current height (= slot in BlockHeader).
    pub height: u64,
    /// Current round within the height.
    pub round: u32,
    /// Current step within the round.
    pub step: RoundStep,

    /// The proposed block hash for the current round (if received).
    proposal_hash: Option<[u8; 32]>,
    /// Whether we have received a valid proposal for the current round.
    proposal_received: bool,

    /// Round at which we locked on a block (Tendermint locking rule).
    locked_round: Option<u32>,
    /// Block hash we are locked on.
    locked_hash: Option<[u8; 32]>,

    /// Round at which we saw a valid proposal + ⅔ prevotes.
    valid_round: Option<u32>,
    /// The valid block hash.
    valid_hash: Option<[u8; 32]>,

    /// Prevote collector for (height, round).
    prevotes: VoteCollector,
    /// Precommit collector for (height, round).
    precommits: VoteCollector,

    /// Total stake for quorum checks.
    total_stake: u64,

    /// Whether we have already sent a prevote for this round.
    prevoted: bool,
    /// Whether we have already sent a precommit for this round.
    precommitted: bool,

    /// The block hash that was committed (set when step = Committed).
    committed_hash: Option<[u8; 32]>,

    /// Buffered votes for future rounds at the same height.
    /// Key: round number. Value: Vec of (voter, block_hash, stake, is_precommit).
    future_votes: HashMap<u32, Vec<(AccountId, [u8; 32], u64, bool)>>,

    /// Records rounds at which ⅔ prevotes were observed for a specific block hash.
    /// Key: (round, block_hash). Used to verify `valid_round` in re-proposals.
    past_quorums: HashMap<(u32, [u8; 32]), bool>,
}

impl TendermintState {
    /// Create a new Tendermint state machine starting at the given height.
    pub fn new(height: u64, total_stake: u64) -> Self {
        Self {
            height,
            round: 0,
            step: RoundStep::Propose,
            proposal_hash: None,
            proposal_received: false,
            locked_round: None,
            locked_hash: None,
            valid_round: None,
            valid_hash: None,
            prevotes: VoteCollector::new(height, total_stake),
            precommits: VoteCollector::new(height, total_stake),
            total_stake,
            prevoted: false,
            precommitted: false,
            committed_hash: None,
            future_votes: HashMap::new(),
            past_quorums: HashMap::new(),
        }
    }

    /// Whether a proposal has been received for the current round.
    pub fn has_proposal(&self) -> bool {
        self.proposal_received
    }

    /// Block that previously reached a ⅔ prevote quorum at this height, if any.
    ///
    /// Proposers in later rounds must re-propose this value with `valid_round`
    /// so locked validators can unlock safely (Tendermint POL rule).
    pub fn valid_proposal(&self) -> Option<([u8; 32], u32)> {
        match (self.valid_hash, self.valid_round) {
            (Some(hash), Some(round)) => Some((hash, round)),
            _ => None,
        }
    }

    /// Advance to a new height after a commit.
    pub fn new_height(&mut self, height: u64, total_stake: u64) {
        self.height = height;
        self.round = 0;
        self.step = RoundStep::Propose;
        self.proposal_hash = None;
        self.proposal_received = false;
        self.locked_round = None;
        self.locked_hash = None;
        self.valid_round = None;
        self.valid_hash = None;
        self.prevotes = VoteCollector::new(height, total_stake);
        self.precommits = VoteCollector::new(height, total_stake);
        self.total_stake = total_stake;
        self.prevoted = false;
        self.precommitted = false;
        self.committed_hash = None;
        self.future_votes.clear();
        self.past_quorums.clear();
    }

    /// Advance to the next round (proposer failed or ⅔ nil precommits).
    pub fn new_round(&mut self, round: u32) {
        self.round = round;
        self.step = RoundStep::Propose;
        self.proposal_hash = None;
        self.proposal_received = false;
        self.prune_future_votes();
        // locked_round and locked_hash persist across rounds (Tendermint locking rule)
        self.prevotes = VoteCollector::new(self.height, self.total_stake);
        self.precommits = VoteCollector::new(self.height, self.total_stake);
        self.prevoted = false;
        self.precommitted = false;
    }

    /// Process a proposal from the proposer.
    ///
    /// Returns a prevote action if the proposal is valid.
    pub fn on_proposal(
        &mut self,
        height: u64,
        round: u32,
        block_hash: [u8; 32],
        valid_round: Option<u32>,
    ) -> TendermintAction {
        // Ignore proposals for wrong height/round
        if height != self.height || round != self.round {
            return TendermintAction::None;
        }
        // Ignore if we already have a proposal
        if self.proposal_received {
            return TendermintAction::None;
        }
        // Ignore if we're past the Propose step
        if self.step != RoundStep::Propose {
            return TendermintAction::None;
        }

        self.proposal_hash = Some(block_hash);
        self.proposal_received = true;

        // Tendermint locking rule: if we're locked, only prevote for the locked hash
        // unless the proposal comes with a valid_round > locked_round with ⅔ prevotes
        if let Some(locked_hash) = self.locked_hash {
            if block_hash == locked_hash {
                // Proposal matches our lock — prevote for it
                return self.do_prevote(block_hash);
            }
            if let (Some(vr), Some(lr)) = (valid_round, self.locked_round) {
                if vr >= lr {
                    // Proposal has a valid_round >= our lock. The vr == lr case
                    // means the same round had two blocks each reaching 2/3
                    // prevotes, implying 1/3+ double-signed — impossible under
                    // the BFT assumption, so treating it identically to vr > lr
                    // is safe. We still require past_quorums evidence.
                    if self.past_quorums.contains_key(&(vr, block_hash)) {
                        return self.do_prevote(block_hash);
                    }
                    // No verified quorum at vr — cannot trust the valid_round claim
                    return self.do_prevote(NIL_BLOCK_HASH);
                }
            }
            // Locked on a different block — prevote nil
            return self.do_prevote(NIL_BLOCK_HASH);
        }

        // Not locked — if valid_round is claimed, verify we saw ⅔ prevotes at that round
        if let Some(vr) = valid_round {
            if !self.past_quorums.contains_key(&(vr, block_hash)) {
                return self.do_prevote(NIL_BLOCK_HASH);
            }
        }
        // Emit our prevote first. The caller must broadcast this and feed it back
        // via on_prevote before any precommit can be issued — do NOT shortcut to
        // precommit here, even if ⅔ prevotes are already buffered in the collector.
        // Skipping the BroadcastPrevote action would omit the WAL write, the
        // network broadcast, and the self-feed into the state machine, breaking
        // crash recovery and certificate completeness.
        //
        // The fast-path for already-accumulated prevote quorum is handled in
        // on_prevote: when the caller feeds our own prevote back after broadcasting,
        // on_prevote will detect the existing quorum and emit BroadcastPrecommit
        // immediately without waiting for the prevote timeout.
        self.do_prevote(block_hash)
    }

    /// Process a prevote from a validator.
    pub fn on_prevote(
        &mut self,
        height: u64,
        round: u32,
        block_hash: [u8; 32],
        voter: AccountId,
        stake: u64,
    ) -> TendermintAction {
        if height != self.height {
            return TendermintAction::None;
        }
        if round > self.round {
            return self.buffer_future_vote(round, voter, block_hash, stake, false);
        }
        if round != self.round {
            return TendermintAction::None;
        }
        if self.step == RoundStep::Committed || self.step == RoundStep::CommitWait {
            return TendermintAction::None;
        }

        // Add to prevote collector using internal method
        self.prevotes.add_vote_raw(voter, block_hash, stake);

        // Check if ⅔ prevotes for a specific block hash
        if let Some(quorum_hash) = self.prevotes.quorum_block_hash() {
            if quorum_hash != NIL_BLOCK_HASH {
                // The quorum is evidence for a later re-proposal that claims
                // this valid_round, kept even after this node left Prevote.
                self.record_past_quorum(self.round, quorum_hash);

                // Only with the proposal does this node hold the block body.
                let holds_block = self.proposal_received && self.proposal_hash == Some(quorum_hash);

                // Record validValue at Prevote and at Precommit (Tendermint
                // lines 36-43), also after this node precommitted nil: it then
                // proposes this block again, which a validator locked on it
                // accepts. A new block would be refused in every round until
                // that validator is the proposer.
                if holds_block && matches!(self.step, RoundStep::Prevote | RoundStep::Precommit) {
                    self.valid_round = Some(self.round);
                    self.valid_hash = Some(quorum_hash);
                }

                if self.step == RoundStep::Prevote {
                    self.step = RoundStep::Precommit;
                    // Precommit and lock only with the block; otherwise precommit
                    // nil. The lock is written to the WAL with the precommit, so
                    // a lock taken any other way would not match the WAL after a
                    // restart, and a lock without its body could not be restored.
                    if holds_block {
                        self.locked_round = Some(self.round);
                        self.locked_hash = Some(quorum_hash);
                        return self.do_precommit(quorum_hash);
                    }
                    return self.do_precommit(NIL_BLOCK_HASH);
                }
            } else {
                // ⅔ prevotes for nil
                if self.step == RoundStep::Prevote {
                    self.step = RoundStep::Precommit;
                    return self.do_precommit(NIL_BLOCK_HASH);
                }
            }
        }

        // If we haven't prevoted yet and received a proposal, prevote now
        if self.step == RoundStep::Propose && self.proposal_received && !self.prevoted {
            let hash = self.proposal_hash.unwrap_or(NIL_BLOCK_HASH);
            if let Some(locked_hash) = self.locked_hash {
                if hash != locked_hash {
                    return self.do_prevote(NIL_BLOCK_HASH);
                }
            }
            return self.do_prevote(hash);
        }

        TendermintAction::None
    }

    /// Process a precommit from a validator.
    pub fn on_precommit(
        &mut self,
        height: u64,
        round: u32,
        block_hash: [u8; 32],
        voter: AccountId,
        stake: u64,
    ) -> TendermintAction {
        if height != self.height {
            return TendermintAction::None;
        }
        if round > self.round {
            return self.buffer_future_vote(round, voter, block_hash, stake, true);
        }
        if round != self.round {
            return TendermintAction::None;
        }
        if self.step == RoundStep::Committed || self.step == RoundStep::CommitWait {
            // Still collect precommits during CommitWait for certificate completeness,
            // but don't trigger another Commit action.
            if self.step == RoundStep::CommitWait {
                self.precommits.add_vote_raw(voter, block_hash, stake);
            }
            return TendermintAction::None;
        }

        self.precommits.add_vote_raw(voter, block_hash, stake);

        // Check if ⅔ precommits for a specific block hash
        if let Some(quorum_hash) = self.precommits.quorum_block_hash() {
            if quorum_hash != NIL_BLOCK_HASH {
                // ⅔ precommits for a block → COMMIT (enter CommitWait phase)
                self.step = RoundStep::CommitWait;
                self.committed_hash = Some(quorum_hash);
                return TendermintAction::Commit {
                    height: self.height,
                    round: self.round,
                    block_hash: quorum_hash,
                };
            }
            // ⅔ precommits for nil → advance round (handled by timeout)
        }

        TendermintAction::None
    }

    /// Called when the propose timeout fires.
    ///
    /// If we haven't received a proposal, prevote nil.
    ///
    /// **Timeout attribution:** fires when the proposer did not deliver a block
    /// in time.  Possible causes: proposer crash, network partition, or the
    /// proposer's ML-DSA-44 signing queue stalling block construction.
    pub fn on_propose_timeout(&mut self) -> TendermintAction {
        if self.step != RoundStep::Propose {
            return TendermintAction::None;
        }
        tracing::warn!(
            height = self.height,
            round = self.round,
            timeout_type = "propose",
            cause = "no_proposal_received",
            "consensus timeout: proposer did not deliver block"
        );
        self.do_prevote(NIL_BLOCK_HASH)
    }

    /// Whether more than 2/3 have prevoted in this round, for any values.
    pub fn has_two_thirds_prevotes(&self) -> bool {
        ace_runtime::config::has_quorum(self.prevotes.voted_stake(), self.total_stake)
    }

    /// Called when the prevote timeout fires (⅔ prevotes received but
    /// no ⅔ for any single hash).
    ///
    /// **Timeout attribution:** fires after ⅔ prevotes are seen but no single
    /// hash reaches quorum.  Under PQC load the most likely causes are:
    /// (a) ML-DSA-44 verify latency delaying some validators from casting their
    /// prevote before others; (b) split votes from a transient partition;
    /// (c) mempool admission back-pressure slowing validators' block validation.
    pub fn on_prevote_timeout(&mut self) -> TendermintAction {
        if self.step != RoundStep::Prevote {
            return TendermintAction::None;
        }
        let prevote_stake = self.prevotes.voted_stake();
        let quorum_hash = self.prevotes.quorum_block_hash();
        tracing::warn!(
            height = self.height,
            round = self.round,
            timeout_type = "prevote",
            cause = "no_single_hash_quorum",
            prevote_stake,
            has_any_quorum = quorum_hash.is_some(),
            "consensus timeout: ⅔ prevotes seen but no hash reached quorum \
             (check ML-DSA verify latency and mempool admission)"
        );
        self.step = RoundStep::Precommit;
        self.do_precommit(NIL_BLOCK_HASH)
    }

    /// Called when the precommit timeout fires.
    ///
    /// Advances to the next round (leader rotation).
    ///
    /// **Timeout attribution:** this is the leader-rotation trigger.  Under PQC
    /// load, if the proposer's signing queue is saturated, it may build a block
    /// late enough that prevotes / precommits do not complete before this fires.
    /// Watch for this event correlated with high `ml_dsa_verify_us` in vote logs.
    pub fn on_precommit_timeout(&mut self) -> TendermintAction {
        if self.step == RoundStep::Committed || self.step == RoundStep::CommitWait {
            return TendermintAction::None;
        }
        let Some(new_round) = self.round.checked_add(1) else {
            tracing::error!(
                height = self.height,
                round = self.round,
                "precommit timeout at u32::MAX round; refusing to wrap"
            );
            return TendermintAction::None;
        };
        let precommit_stake = self.precommits.voted_stake();
        tracing::warn!(
            height = self.height,
            old_round = self.round,
            new_round,
            timeout_type = "precommit",
            cause = "leader_rotation",
            precommit_stake,
            "consensus timeout: advancing round — leader rotation triggered \
             (watch ml_dsa_verify_us and signer queue depth)"
        );
        self.new_round(new_round);
        TendermintAction::ScheduleProposal {
            height: self.height,
            round: new_round,
        }
    }

    /// Whether every validator has precommitted in this round, for any values.
    /// A validator precommits once per round, so no more can be collected.
    pub fn has_all_precommits(&self) -> bool {
        self.precommits.voted_stake() >= self.total_stake
    }

    /// Called when the commit-wait timeout expires.
    /// Transitions from CommitWait to Committed.
    pub fn on_commit_wait_timeout(&mut self) -> TendermintAction {
        if self.step == RoundStep::CommitWait {
            self.step = RoundStep::Committed;
        }
        TendermintAction::None
    }

    /// Get the committed block hash, if any.
    pub fn committed_hash(&self) -> Option<[u8; 32]> {
        self.committed_hash
    }

    /// Record that a ⅔ prevote quorum was observed for `block_hash` at `round`.
    ///
    /// Used when a peer's verified `PolCertificate` arrives so this node can
    /// accept later re-proposals that claim `valid_round == round`. It does
    /// not lock: a lock is taken only with this node's precommit for the value.
    pub fn record_past_quorum(&mut self, round: u32, block_hash: [u8; 32]) {
        if block_hash != NIL_BLOCK_HASH {
            self.past_quorums.insert((round, block_hash), true);
        }
    }

    /// Whether a ⅔ prevote quorum was previously observed for this round/hash.
    pub fn has_past_quorum(&self, round: u32, block_hash: [u8; 32]) -> bool {
        self.past_quorums.contains_key(&(round, block_hash))
    }

    /// Force-commit from an externally verified commit certificate.
    ///
    /// Called when a peer's `CommitCertificate` has been verified to contain
    /// 2/3+ valid precommit signatures.  Transitions directly to CommitWait
    /// so the node can apply the block without waiting for individual
    /// precommit messages.
    pub fn force_commit(&mut self, height: u64, round: u32, block_hash: [u8; 32]) {
        if height != self.height {
            return;
        }
        self.round = round;
        self.step = RoundStep::CommitWait;
        self.committed_hash = Some(block_hash);
    }

    /// Restore lock state from WAL recovery (crash recovery).
    pub fn restore_lock(&mut self, round: u32, hash: [u8; 32]) {
        self.locked_round = Some(round);
        self.locked_hash = Some(hash);
    }

    /// Restore Tendermint `validValue` from WAL so proposers can re-propose after a crash.
    pub fn restore_valid(&mut self, round: u32, hash: [u8; 32]) {
        self.valid_round = Some(round);
        self.valid_hash = Some(hash);
    }

    /// Restore local vote-emission state from WAL recovery.
    ///
    /// After a crash we must not emit a conflicting prevote/precommit for the
    /// same height/round. If the recovered vote was for a later round, advance
    /// to that round first so `new_round` cannot clear the restored flags.
    pub fn restore_votes_from_wal(
        &mut self,
        prevoted_round: Option<u32>,
        prevoted_hash: Option<[u8; 32]>,
        precommitted_round: Option<u32>,
        precommitted_hash: Option<[u8; 32]>,
    ) {
        let target_round = prevoted_round
            .into_iter()
            .chain(precommitted_round)
            .max()
            .unwrap_or(self.round);
        if target_round > self.round {
            self.new_round(target_round);
        }
        if prevoted_hash.is_some() && prevoted_round == Some(self.round) {
            self.prevoted = true;
            if self.proposal_hash.is_none() {
                self.proposal_hash = prevoted_hash;
            }
            if self.step == RoundStep::Propose {
                self.step = RoundStep::Prevote;
            }
        }
        if precommitted_hash.is_some() && precommitted_round == Some(self.round) {
            self.precommitted = true;
            if matches!(self.step, RoundStep::Propose | RoundStep::Prevote) {
                self.step = RoundStep::Precommit;
            }
        }
    }

    /// Align Tendermint collectors with a changed effective set.
    ///
    /// Drops votes from removed/suspended validators and refreshes remaining
    /// stakes + `total_stake`. Does not re-verify signatures (Tendermint votes
    /// use network-verified placeholders).
    pub fn reconcile_validator_set(&mut self, validator_set: &ValidatorSet) {
        self.prevotes.retain_validators(validator_set);
        self.precommits.retain_validators(validator_set);
        // Buffered future-round votes replay with their stored stake.
        for votes in self.future_votes.values_mut() {
            votes.retain_mut(|(voter, _, stake, _)| match validator_set.get_by_id(voter) {
                Some(validator) => {
                    *stake = validator.stake;
                    true
                }
                None => false,
            });
        }
        self.total_stake = validator_set.total_stake();
    }

    /// Return all equivocators detected in the current round (prevotes + precommits).
    pub fn equivocators(&self) -> HashMap<AccountId, ([u8; 32], [u8; 32])> {
        let mut all = self.prevotes.equivocators().clone();
        all.extend(self.precommits.equivocators().iter().map(|(k, v)| (*k, *v)));
        all
    }

    /// Jump forward to the wall-clock round when this height is overdue.
    ///
    /// Does not move backward, and does not abandon a round that already has
    /// a non-nil prevote quorum or a commit in progress.
    pub fn align_to_scheduled_round(&mut self, scheduled: u32) -> TendermintAction {
        if scheduled <= self.round {
            return TendermintAction::None;
        }
        if self.step == RoundStep::Committed || self.step == RoundStep::CommitWait {
            return TendermintAction::None;
        }
        if self
            .prevotes
            .quorum_block_hash()
            .is_some_and(|hash| hash != NIL_BLOCK_HASH)
        {
            return TendermintAction::None;
        }
        tracing::warn!(
            height = self.height,
            old_round = self.round,
            new_round = scheduled,
            "aligning to the wall-clock round so a stalled validator cannot split the vote"
        );
        self.new_round(scheduled);
        TendermintAction::ScheduleProposal {
            height: self.height,
            round: scheduled,
        }
    }

    /// Precommit timeout must not walk past the wall-clock round.
    ///
    /// A failed round stays put until the shared clock enters the next bucket.
    /// Advancing on each node's private timer puts the three validators in
    /// different rounds a few hundred milliseconds apart, so their votes never
    /// land on one hash.
    pub fn should_hold_for_schedule(&self, scheduled: u32) -> bool {
        self.step == RoundStep::Precommit
            && self.round.saturating_add(1) > scheduled
            && self.precommits.quorum_block_hash() != Some(NIL_BLOCK_HASH)
    }

    /// Jump to the highest future round that already has +1/3 voting power.
    ///
    /// Tendermint starts round `r'` on `f+1` messages for `r' > r`. With three
    /// equal-stake validators that is exactly one vote (`1/3`, not `> 1/3`).
    /// A strict `>` check never fires here, so a node that lags on block apply
    /// stays one or more rounds behind forever: the leader for its round has
    /// already moved on, prevotes split, and `n=3` never forms a quorum.
    fn maybe_skip_ahead(&mut self) -> TendermintAction {
        if self.step == RoundStep::Committed || self.step == RoundStep::CommitWait {
            return TendermintAction::None;
        }
        let max_round = self.round.saturating_add(MAX_BUFFERED_FUTURE_ROUNDS);
        let mut target: Option<u32> = None;
        for (&round, votes) in &self.future_votes {
            if round <= self.round || round > max_round {
                continue;
            }
            if has_plus_one_third(future_round_unique_stake(votes), self.total_stake) {
                target = Some(target.map_or(round, |best| best.max(round)));
            }
        }
        let Some(round) = target else {
            return TendermintAction::None;
        };
        tracing::warn!(
            height = self.height,
            old_round = self.round,
            new_round = round,
            "skipping to a later round that already has +1/3 votes"
        );
        self.new_round(round);
        TendermintAction::ScheduleProposal {
            height: self.height,
            round,
        }
    }

    /// Buffer a future-round vote, or drop it if it is outside the window or a duplicate.
    ///
    /// One record per `(round, voter, vote_type)` — extra copies from a known
    /// validator must not grow the Vec. Rounds beyond
    /// `current + MAX_BUFFERED_FUTURE_ROUNDS` are ignored so ⅓ stake cannot
    /// skip to `u32::MAX`.
    fn buffer_future_vote(
        &mut self,
        round: u32,
        voter: AccountId,
        block_hash: [u8; 32],
        stake: u64,
        is_precommit: bool,
    ) -> TendermintAction {
        let max_round = self.round.saturating_add(MAX_BUFFERED_FUTURE_ROUNDS);
        if round > max_round {
            return TendermintAction::None;
        }
        let votes = self.future_votes.entry(round).or_default();
        if votes.iter().any(|(existing, _, _, existing_precommit)| {
            *existing == voter && *existing_precommit == is_precommit
        }) {
            return TendermintAction::None;
        }
        votes.push((voter, block_hash, stake, is_precommit));
        self.maybe_skip_ahead()
    }

    fn prune_future_votes(&mut self) {
        let max_round = self.round.saturating_add(MAX_BUFFERED_FUTURE_ROUNDS);
        self.future_votes
            .retain(|&round, _| round >= self.round && round <= max_round);
    }

    /// Drain buffered votes for the current round and replay them.
    ///
    /// Returns all non-None actions produced by replaying the buffered votes.
    pub fn drain_buffered_votes(&mut self) -> Vec<TendermintAction> {
        let votes = self.future_votes.remove(&self.round).unwrap_or_default();
        self.prune_future_votes();
        if votes.is_empty() {
            return Vec::new();
        }

        let mut actions = Vec::new();
        for (voter, block_hash, stake, is_precommit) in votes {
            let action = if is_precommit {
                self.on_precommit(self.height, self.round, block_hash, voter, stake)
            } else {
                self.on_prevote(self.height, self.round, block_hash, voter, stake)
            };
            if action != TendermintAction::None {
                actions.push(action);
            }
        }
        actions
    }

    fn do_prevote(&mut self, block_hash: [u8; 32]) -> TendermintAction {
        if self.prevoted {
            return TendermintAction::None;
        }
        self.prevoted = true;
        if self.step == RoundStep::Propose {
            self.step = RoundStep::Prevote;
        }
        TendermintAction::BroadcastPrevote {
            height: self.height,
            round: self.round,
            block_hash,
        }
    }

    fn do_precommit(&mut self, block_hash: [u8; 32]) -> TendermintAction {
        if self.precommitted {
            return TendermintAction::None;
        }
        self.precommitted = true;
        TendermintAction::BroadcastPrecommit {
            height: self.height,
            round: self.round,
            block_hash,
        }
    }
}

/// `votes / total >= 1/3`. Inclusive so one of three equal validators counts.
fn has_plus_one_third(votes: u64, total_stake: u64) -> bool {
    if total_stake == 0 {
        return false;
    }
    (votes as u128) * 3 >= total_stake as u128
}

/// Prevote and precommit from the same validator count once.
fn future_round_unique_stake(votes: &[(AccountId, [u8; 32], u64, bool)]) -> u64 {
    let mut best: HashMap<AccountId, u64> = HashMap::new();
    for (voter, _, stake, _) in votes {
        let entry = best.entry(*voter).or_insert(0);
        if *stake > *entry {
            *entry = *stake;
        }
    }
    best.values().sum()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_state() -> TendermintState {
        TendermintState::new(1, 300) // 3 validators × 100 stake each
    }

    fn voter(n: u8) -> AccountId {
        AccountId([n; 32])
    }

    #[test]
    fn basic_commit_flow() {
        let mut state = make_state();
        let block_hash = [0xAA; 32];

        // Proposal received
        let action = state.on_proposal(1, 0, block_hash, None);
        assert_eq!(
            action,
            TendermintAction::BroadcastPrevote {
                height: 1,
                round: 0,
                block_hash,
            }
        );

        // Receive >⅔ prevotes (300/300). Exact 200/300 is not quorum.
        let a1 = state.on_prevote(1, 0, block_hash, voter(1), 100);
        assert_eq!(a1, TendermintAction::None);
        let a2 = state.on_prevote(1, 0, block_hash, voter(2), 100);
        assert_eq!(a2, TendermintAction::None);
        let a3 = state.on_prevote(1, 0, block_hash, voter(3), 100);
        assert_eq!(
            a3,
            TendermintAction::BroadcastPrecommit {
                height: 1,
                round: 0,
                block_hash,
            }
        );

        // Receive >⅔ precommits
        let a4 = state.on_precommit(1, 0, block_hash, voter(1), 100);
        assert_eq!(a4, TendermintAction::None);
        let a5 = state.on_precommit(1, 0, block_hash, voter(2), 100);
        assert_eq!(a5, TendermintAction::None);
        let a6 = state.on_precommit(1, 0, block_hash, voter(3), 100);
        assert_eq!(
            a6,
            TendermintAction::Commit {
                height: 1,
                round: 0,
                block_hash,
            }
        );
        assert_eq!(state.step, RoundStep::CommitWait);
    }

    #[test]
    fn propose_timeout_triggers_nil_prevote() {
        let mut state = make_state();
        let action = state.on_propose_timeout();
        assert_eq!(
            action,
            TendermintAction::BroadcastPrevote {
                height: 1,
                round: 0,
                block_hash: NIL_BLOCK_HASH,
            }
        );
    }

    #[test]
    fn nil_precommits_advance_round() {
        let mut state = make_state();

        // Propose timeout → prevote nil
        state.on_propose_timeout();
        // Prevote nil from three voters (>⅔ of 300)
        state.on_prevote(1, 0, NIL_BLOCK_HASH, voter(1), 100);
        state.on_prevote(1, 0, NIL_BLOCK_HASH, voter(2), 100);
        state.on_prevote(1, 0, NIL_BLOCK_HASH, voter(3), 100);
        // Now in precommit step, precommit nil
        state.on_precommit(1, 0, NIL_BLOCK_HASH, voter(1), 100);
        state.on_precommit(1, 0, NIL_BLOCK_HASH, voter(2), 100);
        state.on_precommit(1, 0, NIL_BLOCK_HASH, voter(3), 100);
        // Precommit timeout advances round
        let action = state.on_precommit_timeout();
        match action {
            TendermintAction::ScheduleProposal { height, round } => {
                assert_eq!(height, 1);
                assert_eq!(round, 1);
            }
            _ => panic!("expected ScheduleProposal"),
        }
        assert_eq!(state.round, 1);
        assert_eq!(state.step, RoundStep::Propose);
    }

    #[test]
    fn new_height_resets_state() {
        let mut state = make_state();
        let block_hash = [0xBB; 32];

        // Commit at height 1
        state.on_proposal(1, 0, block_hash, None);
        state.on_prevote(1, 0, block_hash, voter(1), 100);
        state.on_prevote(1, 0, block_hash, voter(2), 100);
        state.on_prevote(1, 0, block_hash, voter(3), 100);
        state.on_precommit(1, 0, block_hash, voter(1), 100);
        state.on_precommit(1, 0, block_hash, voter(2), 100);
        state.on_precommit(1, 0, block_hash, voter(3), 100);
        assert_eq!(state.step, RoundStep::CommitWait);

        // Advance to height 2
        state.new_height(2, 300);
        assert_eq!(state.height, 2);
        assert_eq!(state.round, 0);
        assert_eq!(state.step, RoundStep::Propose);
        assert!(state.locked_hash.is_none());
        assert!(state.committed_hash.is_none());
        assert!(state.future_votes.is_empty());
    }

    #[test]
    fn future_round_votes_are_buffered() {
        // Total stake 1000 so one 100-stake vote is below +1/3 and stays buffered.
        let mut state = TendermintState::new(1, 1000);
        let block_hash = [0xCC; 32];

        // Send prevotes for round 1 while still in round 0
        let a1 = state.on_prevote(1, 1, block_hash, voter(1), 100);
        assert_eq!(a1, TendermintAction::None);
        let a2 = state.on_prevote(1, 1, block_hash, voter(2), 100);
        assert_eq!(a2, TendermintAction::None);

        // Send a precommit for round 1 as well
        let a3 = state.on_precommit(1, 1, block_hash, voter(1), 100);
        assert_eq!(a3, TendermintAction::None);

        // Verify they are buffered
        assert_eq!(state.future_votes.get(&1).unwrap().len(), 3);

        // Votes for wrong height should not be buffered
        let a4 = state.on_prevote(2, 1, block_hash, voter(3), 100);
        assert_eq!(a4, TendermintAction::None);
        assert_eq!(state.future_votes.get(&1).unwrap().len(), 3); // unchanged

        // Advance to round 1 via precommit timeout
        // First go through round 0 steps
        state.on_propose_timeout();
        state.on_prevote(1, 0, NIL_BLOCK_HASH, voter(1), 100);
        state.on_prevote(1, 0, NIL_BLOCK_HASH, voter(2), 100);
        state.on_prevote(1, 0, NIL_BLOCK_HASH, voter(3), 100);
        state.on_precommit(1, 0, NIL_BLOCK_HASH, voter(1), 100);
        state.on_precommit(1, 0, NIL_BLOCK_HASH, voter(2), 100);
        state.on_precommit(1, 0, NIL_BLOCK_HASH, voter(3), 100);
        let action = state.on_precommit_timeout();
        assert!(matches!(
            action,
            TendermintAction::ScheduleProposal {
                height: 1,
                round: 1
            }
        ));
        assert_eq!(state.round, 1);

        // Drain buffered votes — replays 2 prevotes and 1 precommit into collectors.
        // No actions yet because we're in Propose step with no proposal, but
        // the votes are now in the collectors.
        let actions = state.drain_buffered_votes();
        assert!(state.future_votes.get(&1).is_none());
        assert!(
            actions
                .iter()
                .all(|a| !matches!(a, TendermintAction::ScheduleProposal { .. })),
            "draining the current round must not skip again, got: {:?}",
            actions
        );
    }

    #[test]
    fn one_of_three_future_votes_skips_to_that_round() {
        let mut state = make_state();
        let block_hash = [0xEE; 32];

        let action = state.on_prevote(1, 4, block_hash, voter(2), 100);
        assert_eq!(
            action,
            TendermintAction::ScheduleProposal {
                height: 1,
                round: 4,
            }
        );
        assert_eq!(state.round, 4);
        assert_eq!(state.step, RoundStep::Propose);
        // Lock from an earlier quorum must survive the skip.
        state.locked_round = Some(1);
        state.locked_hash = Some([0x11; 32]);
        let later = state.on_precommit(1, 9, NIL_BLOCK_HASH, voter(3), 100);
        assert_eq!(
            later,
            TendermintAction::ScheduleProposal {
                height: 1,
                round: 9,
            }
        );
        assert_eq!(state.locked_hash, Some([0x11; 32]));
        assert_eq!(state.locked_round, Some(1));
    }

    #[test]
    fn far_future_round_vote_does_not_skip_to_u32_max() {
        let mut state = make_state();
        let action = state.on_prevote(1, u32::MAX, [0xEE; 32], voter(1), 100);
        assert_eq!(action, TendermintAction::None);
        assert_eq!(state.round, 0);
        assert!(state.future_votes.is_empty());
    }

    #[test]
    fn future_vote_beyond_buffer_window_is_dropped() {
        let mut state = make_state();
        let too_far = MAX_BUFFERED_FUTURE_ROUNDS + 1;
        assert_eq!(
            state.on_prevote(1, too_far, [0xEE; 32], voter(1), 100),
            TendermintAction::None
        );
        assert!(state.future_votes.is_empty());

        let action = state.on_prevote(1, MAX_BUFFERED_FUTURE_ROUNDS, [0xEE; 32], voter(1), 100);
        assert_eq!(
            action,
            TendermintAction::ScheduleProposal {
                height: 1,
                round: MAX_BUFFERED_FUTURE_ROUNDS,
            }
        );
        assert_eq!(state.round, MAX_BUFFERED_FUTURE_ROUNDS);
    }

    #[test]
    fn future_votes_keep_one_record_per_voter_and_type() {
        // Total stake 1000 so one 100-stake vote stays buffered.
        let mut state = TendermintState::new(1, 1000);
        let hash = [0xCC; 32];
        assert_eq!(
            state.on_prevote(1, 1, hash, voter(1), 100),
            TendermintAction::None
        );
        assert_eq!(
            state.on_prevote(1, 1, [0xDD; 32], voter(1), 100),
            TendermintAction::None
        );
        assert_eq!(
            state.on_precommit(1, 1, hash, voter(1), 100),
            TendermintAction::None
        );
        assert_eq!(state.future_votes.get(&1).unwrap().len(), 2);
    }

    #[test]
    fn precommit_timeout_at_u32_max_does_not_wrap() {
        let mut state = make_state();
        state.round = u32::MAX;
        state.step = RoundStep::Precommit;
        assert_eq!(state.on_precommit_timeout(), TendermintAction::None);
        assert_eq!(state.round, u32::MAX);
    }

    #[test]
    fn wall_clock_round_pulls_a_laggard_forward_without_passing_a_commit() {
        assert_eq!(scheduled_round(1_000, 1_000, 13_000), 0);
        assert_eq!(scheduled_round(13_999, 1_000, 13_000), 0);
        assert_eq!(scheduled_round(14_000, 1_000, 13_000), 1);
        assert_eq!(scheduled_round(40_000, 1_000, 13_000), 3);

        let mut state = make_state();
        state.locked_round = Some(0);
        state.locked_hash = Some([0xAB; 32]);
        let action = state.align_to_scheduled_round(3);
        assert_eq!(
            action,
            TendermintAction::ScheduleProposal {
                height: 1,
                round: 3,
            }
        );
        assert_eq!(state.round, 3);
        assert_eq!(state.locked_hash, Some([0xAB; 32]));
        assert!(!state.should_hold_for_schedule(3));

        state.step = RoundStep::Precommit;
        assert!(state.should_hold_for_schedule(3));
        assert_eq!(state.align_to_scheduled_round(3), TendermintAction::None);

        state.step = RoundStep::CommitWait;
        assert_eq!(state.align_to_scheduled_round(9), TendermintAction::None);
        assert_eq!(state.round, 3);
    }

    #[test]
    fn nil_precommit_quorum_is_not_held_for_the_wall_clock_round() {
        // Four equal validators, one offline proposer: the other three
        // precommit nil. That quorum is shared evidence the round failed.
        let mut state = TendermintState::new(1, 400);
        state.step = RoundStep::Precommit;
        state.on_precommit(1, 0, NIL_BLOCK_HASH, voter(1), 100);
        state.on_precommit(1, 0, NIL_BLOCK_HASH, voter(2), 100);
        assert!(state.should_hold_for_schedule(0));
        state.on_precommit(1, 0, NIL_BLOCK_HASH, voter(3), 100);
        assert!(!state.should_hold_for_schedule(0));
    }

    #[test]
    fn future_round_precommits_produce_commit_on_drain() {
        // 4 validators × 100 stake = 400 total. ⅔ quorum = 267+ stake.
        let mut state = TendermintState::new(1, 400);
        let block_hash = [0xDD; 32];

        // 100/400 is below +1/3. 200/400 crosses it and skips to round 1.
        assert_eq!(
            state.on_precommit(1, 1, block_hash, voter(1), 100),
            TendermintAction::None
        );
        assert!(matches!(
            state.on_precommit(1, 1, block_hash, voter(2), 100),
            TendermintAction::ScheduleProposal { round: 1, .. }
        ));
        assert_eq!(state.round, 1);
        // Third precommit is for the current round, so it enters the collector.
        state.on_precommit(1, 1, block_hash, voter(3), 100);
        assert_eq!(state.future_votes.get(&1).unwrap().len(), 2);

        // Drain — the 3 precommits should produce a Commit action
        let actions = state.drain_buffered_votes();
        assert!(
            actions
                .iter()
                .any(|a| matches!(a, TendermintAction::Commit {
                height: 1,
                round: 1,
                block_hash: bh,
            } if *bh == block_hash)),
            "Expected Commit from ⅔ buffered precommits, got: {:?}",
            actions
        );
    }

    #[test]
    fn record_past_quorum_unlocks_on_proposal_with_valid_round() {
        let block_a = [0xAA; 32];
        let block_b = [0xBB; 32];

        // Lock on block_a in round 0, then advance to round 1.
        let mut locked = make_state();
        locked.on_proposal(1, 0, block_a, None);
        locked.on_prevote(1, 0, block_a, voter(1), 100);
        locked.on_prevote(1, 0, block_a, voter(2), 100);
        locked.on_prevote(1, 0, block_a, voter(3), 100);
        assert_eq!(locked.locked_hash, Some(block_a));
        assert_eq!(locked.locked_round, Some(0));
        locked.new_round(1);

        // Without POL evidence for block_b at valid_round=0, stay locked → nil.
        let without_pol = locked.on_proposal(1, 1, block_b, Some(0));
        assert_eq!(
            without_pol,
            TendermintAction::BroadcastPrevote {
                height: 1,
                round: 1,
                block_hash: NIL_BLOCK_HASH,
            }
        );

        // Same lock, but with an externally recorded POL for block_b at round 0.
        let mut with_pol = make_state();
        with_pol.restore_lock(0, block_a);
        with_pol.new_round(1);
        assert!(!with_pol.has_past_quorum(0, block_b));
        with_pol.record_past_quorum(0, block_b);
        assert!(with_pol.has_past_quorum(0, block_b));
        // Nil must not be recorded.
        with_pol.record_past_quorum(0, NIL_BLOCK_HASH);
        assert!(!with_pol.has_past_quorum(0, NIL_BLOCK_HASH));

        let unlocked = with_pol.on_proposal(1, 1, block_b, Some(0));
        assert_eq!(
            unlocked,
            TendermintAction::BroadcastPrevote {
                height: 1,
                round: 1,
                block_hash: block_b,
            }
        );
        // record_past_quorum must not itself set locked_*.
        assert_eq!(with_pol.locked_hash, Some(block_a));
        assert_eq!(with_pol.locked_round, Some(0));
    }

    /// Without the proposal (and so without its block body) a prevote quorum
    /// yields a nil precommit and no lock, in memory or in the WAL that the
    /// node writes for that precommit (a Lock entry only with a non-nil one).
    #[test]
    fn prevote_quorum_without_the_proposal_precommits_nil() {
        use crate::wal::{ConsensusWal, WalEntry};
        let block = [0xAA; 32];
        let mut state = make_state();

        // The proposal never arrived: this node prevoted nil on timeout.
        state.on_propose_timeout();
        state.on_prevote(1, 0, block, voter(1), 100);
        state.on_prevote(1, 0, block, voter(2), 100);
        let action = state.on_prevote(1, 0, block, voter(3), 100);
        assert_eq!(
            action,
            TendermintAction::BroadcastPrecommit {
                height: 1,
                round: 0,
                block_hash: NIL_BLOCK_HASH,
            }
        );
        assert_eq!(state.locked_hash, None);
        assert_eq!(state.valid_hash, None);
        assert!(state.has_past_quorum(0, block));

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("consensus.wal");
        ConsensusWal::open(&path)
            .unwrap()
            .write_batch(&[WalEntry::Precommit {
                height: 1,
                round: 0,
                block_hash: NIL_BLOCK_HASH,
            }])
            .unwrap();
        let recovery = ConsensusWal::open(&path).unwrap().recover().unwrap();
        assert_eq!(recovery.locked_hash, state.locked_hash);
    }

    /// Four equal validators; validators 1 to 3 prevote a block and validator 4 prevotes nil. Validators 1 and 2 have
    /// 300 of 400, split, so their prevote timeout runs out and they precommit nil before validator 3's prevote
    /// arrives. Validator 3 sees the quorum at Prevote and locks, and refuses any new block. Whichever of the three
    /// proposes next must propose the same block again, or the height waits until validator 3 is the proposer (as in
    /// the 54 s testnet stall of 2026-12-01).
    #[test]
    fn a_nil_precommitter_reproposes_the_block_the_late_quorum_locked_elsewhere() {
        let (block, other) = ([0xAA; 32], [0xBB; 32]);
        let after_round_0 = || {
            let mut states = [1, 2, 3].map(|_| TendermintState::new(1, 400));
            for state in &mut states {
                state.on_proposal(1, 0, block, None);
                state.on_prevote(1, 0, block, voter(1), 100);
                state.on_prevote(1, 0, block, voter(2), 100);
            }
            for state in &mut states[..2] {
                assert!(!state.has_two_thirds_prevotes());
                state.on_prevote(1, 0, NIL_BLOCK_HASH, voter(4), 100);
                assert!(state.has_two_thirds_prevotes());
                state.on_prevote_timeout();
            }
            for (state, locks) in states.iter_mut().zip([false, false, true]) {
                let action = state.on_prevote(1, 0, block, voter(3), 100);
                assert_eq!(action != TendermintAction::None, locks, "a second precommit in round 0");
                assert_eq!(state.locked_hash.is_some(), locks);
                state.new_round(1);
            }
            states
        };

        assert!(matches!(
            after_round_0()[2].on_proposal(1, 1, other, None),
            TendermintAction::BroadcastPrevote { block_hash: NIL_BLOCK_HASH, .. }
        ));
        for proposer in 0..3 {
            let mut states = after_round_0();
            let (value, valid_round) = states[proposer].valid_proposal().expect("no block to propose again");
            assert_eq!((value, valid_round), (block, 0));
            for state in &mut states {
                assert!(matches!(
                    state.on_proposal(1, 1, value, Some(valid_round)),
                    TendermintAction::BroadcastPrevote { block_hash, .. } if block_hash == block
                ));
                for n in 1..=3 {
                    state.on_prevote(1, 1, block, voter(n), 100);
                }
                for n in 1..=3 {
                    state.on_precommit(1, 1, block, voter(n), 100);
                }
                assert_eq!(state.committed_hash(), Some(block));
            }
        }
    }

    #[test]
    fn late_prevote_quorum_after_nil_precommit_records_evidence_without_lock() {
        let block = [0xAA; 32];
        let other = [0xBB; 32];
        let mut state = make_state();

        state.on_proposal(1, 0, block, None);
        let timed_out = state.on_prevote_timeout();
        assert_eq!(
            timed_out,
            TendermintAction::BroadcastPrecommit {
                height: 1,
                round: 0,
                block_hash: NIL_BLOCK_HASH,
            }
        );

        state.on_prevote(1, 0, block, voter(1), 100);
        state.on_prevote(1, 0, block, voter(2), 100);
        let third = state.on_prevote(1, 0, block, voter(3), 100);
        assert_eq!(third, TendermintAction::None);
        // This node precommitted nil, so it takes no lock and does not vote
        // again; the quorum is kept as evidence for a re-proposal that claims
        // valid_round 0, and the block is the validValue this node re-proposes.
        assert_eq!(state.locked_hash, None);
        assert_eq!(state.locked_round, None);
        assert_eq!(state.valid_proposal(), Some((block, 0)));
        assert!(state.has_past_quorum(0, block));

        state.new_round(1);
        let unlocked = state.on_proposal(1, 1, other, None);
        assert_eq!(
            unlocked,
            TendermintAction::BroadcastPrevote {
                height: 1,
                round: 1,
                block_hash: other,
            }
        );
    }
}
