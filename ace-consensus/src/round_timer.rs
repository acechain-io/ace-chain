//! Round-based timeout management for Tendermint consensus.
//!
//! Replaces the slot-based `SlotClock` for consensus timing.
//! Each round step (Propose, Prevote, Precommit) has its own timeout
//! that increases linearly with round number to ensure liveness.

use std::time::{Duration, Instant};

use crate::metrics::{PercentilesReport, PercentilesTracker};
use crate::tendermint::RoundStep;

/// Timeout configuration for Tendermint rounds.
#[derive(Debug, Clone)]
pub struct TimeoutConfig {
    /// Base propose timeout in milliseconds.
    pub propose_ms: u64,
    /// Base prevote timeout in milliseconds.
    pub prevote_ms: u64,
    /// Base precommit timeout in milliseconds.
    pub precommit_ms: u64,
    /// Per-round timeout increase in milliseconds.
    pub delta_ms: u64,
    /// Commit-wait timeout in milliseconds (no round scaling).
    pub commit_wait_ms: u64,
}

impl Default for TimeoutConfig {
    fn default() -> Self {
        Self::from_runtime_defaults()
    }
}

impl TimeoutConfig {
    /// Values from `ace_runtime::config` (respects `devnet` cargo feature).
    pub fn from_runtime_defaults() -> Self {
        Self {
            propose_ms: ace_runtime::config::PROPOSE_TIMEOUT_MS,
            prevote_ms: ace_runtime::config::PREVOTE_TIMEOUT_MS,
            precommit_ms: ace_runtime::config::PRECOMMIT_TIMEOUT_MS,
            delta_ms: ace_runtime::config::TIMEOUT_DELTA_MS,
            commit_wait_ms: ace_runtime::config::COMMIT_WAIT_MS,
        }
    }

    /// Devnet timeout configuration (explicit; prefer `from_runtime_defaults`
    /// when the binary is already built with `--features denset`).
    pub fn devnet() -> Self {
        Self {
            propose_ms: 2000,
            prevote_ms: 1000,
            precommit_ms: 1000,
            delta_ms: 500,
            commit_wait_ms: 200,
        }
    }

    /// Wall-clock bucket used to align validators that were blocked locally.
    ///
    /// Keep this derivation next to the timeout values so callers using a
    /// runtime override cannot accidentally align with compile-time defaults.
    pub fn round_span_ms(&self) -> u64 {
        self.propose_ms
            .saturating_mul(2)
            .saturating_add(self.prevote_ms)
            .saturating_add(self.precommit_ms)
    }
}

/// Manages per-round-step timeouts and collects round-completion latencies.
///
/// The timeout for each step increases with the round number:
/// `timeout(round) = base + round * delta`
///
/// A later round waits longer, so a vote that missed the first 2.5s window
/// can still land before the height gives up.
///
/// Additionally tracks when each height and each round started so that
/// `record_round_commit` can push the round-to-commit duration into a
/// `PercentilesTracker`.  Call `drain_round_durations` at each report
/// interval to get p50/p95/p99 view-change timeline data.
pub struct RoundTimer {
    config: TimeoutConfig,
    /// When the current step's timeout started.
    step_started: Instant,
    /// Prevote only: the timeout has not started, since no more than 2/3 have prevoted yet.
    awaiting_prevotes: bool,
    /// CommitWait only: every precommit is in, so the wait is over.
    commit_wait_over: bool,
    /// Current step being timed.
    current_step: RoundStep,
    /// Current round (for timeout calculation).
    current_round: u32,
    /// When the current height started (reset on `reset()`).
    height_start: Instant,
    /// When the current round's Propose step started.
    round_start: Instant,
    /// Round-to-commit durations in ms (capped at 2000 samples).
    round_duration_tracker: PercentilesTracker,
}

impl RoundTimer {
    /// Create a new round timer with the given configuration.
    pub fn new(config: TimeoutConfig) -> Self {
        let now = Instant::now();
        Self {
            config,
            step_started: now,
            awaiting_prevotes: false,
            commit_wait_over: false,
            current_step: RoundStep::Propose,
            current_round: 0,
            height_start: now,
            round_start: now,
            round_duration_tracker: PercentilesTracker::new(2000),
        }
    }

    /// Start timing a new step. Records `round_start` when step is Propose
    /// (i.e. the beginning of each new round). The Prevote timeout starts
    /// later, at [`Self::prevotes_received`].
    pub fn start_step(&mut self, round: u32, step: RoundStep) {
        let now = Instant::now();
        if step == RoundStep::Propose {
            self.round_start = now;
        }
        self.current_round = round;
        self.current_step = step;
        self.step_started = now;
        self.awaiting_prevotes = step == RoundStep::Prevote;
        self.commit_wait_over = false;
    }

    /// More than 2/3 have prevoted: start the Prevote timeout, the first time only.
    pub fn prevotes_received(&mut self) {
        if self.awaiting_prevotes {
            self.awaiting_prevotes = false;
            self.step_started = Instant::now();
        }
    }

    /// Every validator has precommitted: end the commit wait. Its deadline
    /// becomes the start of the step, which does not move on later calls.
    pub fn precommits_complete(&mut self) {
        self.commit_wait_over = self.current_step == RoundStep::CommitWait;
    }

    /// Reset to round 0, Propose step (called on new height).
    pub fn reset(&mut self) {
        let now = Instant::now();
        self.height_start = now;
        self.round_start = now;
        self.step_started = now;
        self.awaiting_prevotes = false;
        self.commit_wait_over = false;
        self.current_round = 0;
        self.current_step = RoundStep::Propose;
    }

    /// Record that the current round committed. Pushes the elapsed time since
    /// `round_start` into the duration tracker.
    pub fn record_round_commit(&mut self) {
        let elapsed_ms = self.round_start.elapsed().as_millis() as u64;
        self.round_duration_tracker.push(elapsed_ms);
    }

    /// Drain round-completion latency samples and return percentile report (ms).
    pub fn drain_round_durations(&mut self) -> PercentilesReport {
        self.round_duration_tracker.drain_report()
    }

    /// Milliseconds elapsed since this height started.
    pub fn height_elapsed_ms(&self) -> u64 {
        self.height_start.elapsed().as_millis() as u64
    }

    /// Milliseconds elapsed since the current round's Propose step started.
    pub fn round_elapsed_ms(&self) -> u64 {
        self.round_start.elapsed().as_millis() as u64
    }

    /// Get the timeout duration for the current step and round.
    pub fn timeout_duration(&self) -> Duration {
        if self.commit_wait_over {
            return Duration::ZERO;
        }
        self.timeout_for(self.current_round, self.current_step)
    }

    /// Get the timeout duration for a specific round and step.
    pub fn timeout_for(&self, round: u32, step: RoundStep) -> Duration {
        let base_ms = match step {
            RoundStep::Propose => self.config.propose_ms,
            RoundStep::Prevote => self.config.prevote_ms,
            RoundStep::Precommit => self.config.precommit_ms,
            RoundStep::CommitWait => return Duration::from_millis(self.config.commit_wait_ms),
            RoundStep::Committed => u64::MAX / 2, // No timeout in committed state
        };
        let total_ms = base_ms.saturating_add((round as u64).saturating_mul(self.config.delta_ms));
        Duration::from_millis(total_ms)
    }

    /// Check if the current step has timed out.
    pub fn is_timed_out(&self) -> bool {
        !self.awaiting_prevotes && self.step_started.elapsed() >= self.timeout_duration()
    }

    /// Time remaining until the current step times out.
    /// Returns Duration::ZERO if already timed out.
    pub fn time_remaining(&self) -> Duration {
        let timeout = self.timeout_duration();
        let elapsed = self.step_started.elapsed();
        timeout.saturating_sub(elapsed)
    }

    /// The `std::time::Instant` at which the current step will time out.
    ///
    /// Returns `None` while the step has no timeout: at Prevote before more
    /// than 2/3 have prevoted, and at Committed.
    pub fn step_deadline(&self) -> Option<Instant> {
        if self.awaiting_prevotes {
            return None;
        }
        self.step_started.checked_add(self.timeout_duration())
    }

    /// Get the current step being timed.
    pub fn current_step(&self) -> RoundStep {
        self.current_step
    }

    /// Get the current round.
    pub fn current_round(&self) -> u32 {
        self.current_round
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timeout_increases_with_round() {
        let config = TimeoutConfig {
            propose_ms: 1000,
            prevote_ms: 500,
            precommit_ms: 500,
            delta_ms: 200,
            commit_wait_ms: 200,
        };
        let timer = RoundTimer::new(config);

        assert_eq!(
            timer.timeout_for(0, RoundStep::Propose),
            Duration::from_millis(1000)
        );
        assert_eq!(
            timer.timeout_for(1, RoundStep::Propose),
            Duration::from_millis(1200)
        );
        assert_eq!(
            timer.timeout_for(5, RoundStep::Propose),
            Duration::from_millis(2000)
        );
    }

    #[test]
    fn different_step_timeouts() {
        let config = TimeoutConfig {
            propose_ms: 3000,
            prevote_ms: 1000,
            precommit_ms: 1000,
            delta_ms: 200,
            commit_wait_ms: 200,
        };
        let timer = RoundTimer::new(config);

        let propose = timer.timeout_for(0, RoundStep::Propose);
        let prevote = timer.timeout_for(0, RoundStep::Prevote);
        let precommit = timer.timeout_for(0, RoundStep::Precommit);

        assert_eq!(propose, Duration::from_millis(3000));
        assert_eq!(prevote, Duration::from_millis(1000));
        assert_eq!(precommit, Duration::from_millis(1000));
    }

    #[test]
    fn from_runtime_defaults_matches_ace_runtime() {
        let cfg = TimeoutConfig::from_runtime_defaults();
        assert_eq!(cfg.propose_ms, ace_runtime::config::PROPOSE_TIMEOUT_MS);
        assert_eq!(cfg.prevote_ms, ace_runtime::config::PREVOTE_TIMEOUT_MS);
        assert_eq!(cfg.precommit_ms, ace_runtime::config::PRECOMMIT_TIMEOUT_MS);
        assert_eq!(cfg.delta_ms, ace_runtime::config::TIMEOUT_DELTA_MS);
        assert_eq!(cfg.commit_wait_ms, ace_runtime::config::COMMIT_WAIT_MS);
    }
}
