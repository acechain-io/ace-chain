//! Prometheus metrics for the ACE Chain node.
//!
//! All counters/gauges are registered lazily on first use via the `metrics`
//! facade crate.  The exporter is started once in [`init`] and serves a
//! standard `/metrics` HTTP endpoint that Prometheus can scrape.

use metrics::{counter, gauge, histogram};
use metrics_exporter_prometheus::{Matcher, PrometheusBuilder};
use std::net::SocketAddr;
use std::time::Duration;

/// Histogram buckets for a single `verify_credential` wall time (seconds).
/// Ed25519 is tens of µs; ML-DSA-44 is hundreds of µs. Default Prometheus
/// buckets start at 5ms and would collapse both into the first bin.
const TX_VERIFY_SECONDS_BUCKETS: &[f64] = &[
    0.00001, 0.000025, 0.00005, 0.000075, 0.0001, 0.00015, 0.0002, 0.0003, 0.0004, 0.0005, 0.00075,
    0.001, 0.002, 0.005, 0.01,
];

/// Listen address of the exporter: `ACE_METRICS_BIND_ADDR` (for example the
/// host's private address), or `0.0.0.0` when unset. A value that is not an IP
/// address is `None`, so a typo never falls back to every interface.
fn metrics_bind_addr(raw: Option<&str>, port: u16) -> Option<SocketAddr> {
    match raw.map(str::trim) {
        None | Some("") => Some(SocketAddr::from(([0, 0, 0, 0], port))),
        Some(value) => value
            .parse::<std::net::IpAddr>()
            .ok()
            .map(|ip| SocketAddr::new(ip, port)),
    }
}

/// Start the Prometheus HTTP exporter on `port`.  Idempotent — calling this
/// more than once is harmless (the second call is a no-op logged as a warning).
pub fn init(port: u16) {
    let raw = std::env::var("ACE_METRICS_BIND_ADDR").ok();
    let Some(addr) = metrics_bind_addr(raw.as_deref(), port) else {
        tracing::error!(value = ?raw, "ACE_METRICS_BIND_ADDR is not an IP address; metrics endpoint not started");
        return;
    };
    let builder = match PrometheusBuilder::new()
        .with_http_listener(addr)
        .set_buckets_for_metric(
            Matcher::Full("ace_tx_verify_seconds".to_string()),
            TX_VERIFY_SECONDS_BUCKETS,
        ) {
        Ok(b) => b,
        Err(e) => {
            tracing::warn!(%e, "tx-verify histogram buckets rejected; using exporter defaults");
            PrometheusBuilder::new().with_http_listener(addr)
        }
    };
    match builder.install() {
        Ok(()) => tracing::info!(%addr, "Prometheus metrics endpoint started"),
        Err(e) => tracing::warn!(%e, "Failed to start Prometheus exporter (already running?)"),
    }
}

// ── Phase B (bridge finality) metrics ────────────────────────────────

/// One valid attestation from `voter` was accepted toward a certificate. Compare per-validator rates to see
/// which validator is not signing; `validator` is the first 8 bytes of its ACE id in hex.
pub fn record_phase_b_attestation(destination: &str, voter: &[u8; 32]) {
    counter!(
        "ace_phase_b_attestations_total",
        "destination" => destination.to_string(),
        "validator" => hex::encode(&voter[..8])
    )
    .increment(1);
}

/// A quorum certificate was assembled and stored.
pub fn record_phase_b_certificate(destination: &str, height: u64) {
    counter!("ace_phase_b_certificates_total", "destination" => destination.to_string()).increment(1);
    gauge!("ace_phase_b_latest_certificate_height", "destination" => destination.to_string())
        .set(height as f64);
}

// ── Block commit metrics ─────────────────────────────────────────────

/// Increment after a block is finalized by consensus.
pub fn record_block_committed(tx_total: u32, tx_success: u32, height: u64) {
    counter!("ace_blocks_committed_total").increment(1);
    counter!("ace_txs_committed_total").increment(tx_total as u64);
    counter!("ace_txs_success_total").increment(tx_success as u64);
    counter!("ace_txs_failed_total").increment((tx_total - tx_success) as u64);
    gauge!("ace_latest_slot").set(height as f64);
    histogram!("ace_block_tx_count").record(tx_total as f64);
}

/// Increment per-algorithm success counter for TPS chart algo split.
/// `algo` should be a stable lowercase string, e.g. "ed25519" or "ml-dsa-44".
pub fn record_txs_success_by_algo(algo: &'static str, count: u32) {
    if count > 0 {
        counter!("ace_txs_success_by_algo_total", "algo" => algo).increment(count as u64);
    }
}

// ── Proposal build metrics ───────────────────────────────────────────

/// Record proposal build timing after a block is proposed.
pub fn record_proposal_build(build_ms: u64, budget: usize, tx_count: usize) {
    histogram!("ace_proposal_build_ms").record(build_ms as f64);
    gauge!("ace_proposal_budget").set(budget as f64);
    histogram!("ace_proposal_tx_count").record(tx_count as f64);
}

// ── Mempool metrics ──────────────────────────────────────────────────

/// A transaction was accepted into the mempool.
pub fn record_mempool_accepted() {
    counter!("ace_mempool_accepted_total").increment(1);
}

/// A transaction was rejected by the mempool.
pub fn record_mempool_rejected(reason: &str) {
    counter!("ace_mempool_rejected_total", "reason" => reason.to_string()).increment(1);
}

/// Update the current mempool size gauge.
pub fn set_mempool_size(pending: usize, ready: usize) {
    gauge!("ace_mempool_pending").set(pending as f64);
    gauge!("ace_mempool_ready").set(ready as f64);
}

// ── Consensus round metrics ──────────────────────────────────────────

/// Record the consensus round that produced the committed block.
pub fn record_consensus_round(round: u32) {
    histogram!("ace_consensus_round").record(round as f64);
}

/// Publish round-0 commit rate (0.0–1.0) after each commit.
pub fn set_round0_rate(rate: f64) {
    gauge!("ace_consensus_round0_rate").set(rate.clamp(0.0, 1.0));
}

/// Vote / proposal arrival delay since the current round's Propose start (ms).
///
/// `kind` is `prevote`, `precommit`, or `proposal`. Values are wall-clock on
/// this node — useful for WAN soak distributions, not a cross-node clock sync.
pub fn record_vote_arrival_ms(kind: &'static str, elapsed_ms: u64) {
    histogram!("ace_consensus_vote_arrival_ms", "kind" => kind).record(elapsed_ms as f64);
}

/// Soft or Hard finality transition observed locally.
pub fn record_finality_transition(state: &'static str) {
    counter!("ace_finality_transitions_total", "state" => state).increment(1);
}

/// Soft / hard finality latency since block wall time (ms), for WAN soak.
pub fn record_finality_latency_ms(state: &'static str, elapsed_ms: u64) {
    histogram!("ace_finality_latency_ms", "state" => state).record(elapsed_ms as f64);
}

/// Compact-proposal TxFetch outcome (`ok`, `abandoned`, `busy`).
pub fn record_tx_fetch(outcome: &'static str) {
    counter!("ace_tx_fetch_total", "outcome" => outcome).increment(1);
}

/// Compact proposal mempool hit-rate EWMA (0.0–1.0) for WAN soak.
pub fn set_compact_hit_rate(ewma: f64) {
    gauge!("ace_compact_hit_rate").set(ewma.clamp(0.0, 1.0));
}

/// Export configured consensus / WAN timing so operators can diff nodes.
pub fn set_consensus_timing_config(
    propose_ms: u64,
    prevote_ms: u64,
    precommit_ms: u64,
    delta_ms: u64,
    commit_wait_ms: u64,
    block_interval_ms: u64,
    tx_fetch_attempt_ms: u64,
    tx_fetch_budget_ms: u64,
    proposal_tx_max: usize,
    proposal_tx_initial: usize,
) {
    gauge!("ace_config_propose_timeout_ms").set(propose_ms as f64);
    gauge!("ace_config_prevote_timeout_ms").set(prevote_ms as f64);
    gauge!("ace_config_precommit_timeout_ms").set(precommit_ms as f64);
    gauge!("ace_config_timeout_delta_ms").set(delta_ms as f64);
    gauge!("ace_config_commit_wait_ms").set(commit_wait_ms as f64);
    gauge!("ace_config_block_interval_ms").set(block_interval_ms as f64);
    gauge!("ace_config_tx_fetch_attempt_ms").set(tx_fetch_attempt_ms as f64);
    gauge!("ace_config_tx_fetch_budget_ms").set(tx_fetch_budget_ms as f64);
    gauge!("ace_config_proposal_tx_max").set(proposal_tx_max as f64);
    gauge!("ace_config_proposal_tx_initial").set(proposal_tx_initial as f64);
}

/// Record a dropped consensus outbound message (channel full).
pub fn record_consensus_outbound_drop(what: &'static str) {
    counter!("ace_consensus_outbound_drop_total", "what" => what).increment(1);
}

/// Wall time of one user-transaction `verify_credential` on this validator.
///
/// `algo` is a stable label (`ed25519`, `ml-dsa-44`, …). `stage` names the path
/// that paid the CPU (`rpc`, `admit`, `execute`) — the same transaction is
/// verified at most once per stage, so mixing them without the label would
/// blend populations. Do not record cache skips (`local_verified_auth_key`) or
/// failed verifies — the histogram is successful verify wall time, not
/// reject-flood CPU.
pub fn record_tx_verify(algo: &'static str, stage: &'static str, elapsed: Duration) {
    // Counters scrape the same way as `ace_txs_success_by_algo_total`. The
    // histogram may be rendered as a rolling summary (no `_bucket` series);
    // the load-test mail reads these counters for the mean and the call count.
    counter!("ace_tx_verify_calls_total", "algo" => algo, "stage" => stage).increment(1);
    counter!("ace_tx_verify_us_total", "algo" => algo, "stage" => stage)
        .increment(u64::try_from(elapsed.as_micros()).unwrap_or(u64::MAX));
    histogram!("ace_tx_verify_seconds", "algo" => algo, "stage" => stage)
        .record(elapsed.as_secs_f64());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metrics_bind_addr_from_env_value() {
        assert_eq!(
            metrics_bind_addr(None, 9101),
            Some(SocketAddr::from(([0, 0, 0, 0], 9101)))
        );
        assert_eq!(
            metrics_bind_addr(Some("10.0.0.3"), 9101),
            Some(SocketAddr::from(([10, 0, 0, 3], 9101)))
        );
        assert_eq!(metrics_bind_addr(Some("10.0.0.300"), 9101), None);
    }
}
