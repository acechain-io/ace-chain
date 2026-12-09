//! Operational health for the relayer: a small in-process registry plus a dependency-free HTTP endpoint.
//!
//! `GET /health` returns JSON, `GET /metrics` returns Prometheus text. Nothing here holds keys or
//! user data; the payer is reported only as a balance.

use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tracing::{error, info};

#[derive(Default, Clone)]
struct Registry {
    started_at: u64,
    poll_interval_secs: u64,
    expected_tasks: BTreeSet<String>,
    last_tick_at: BTreeMap<String, u64>,
    last_tick_error: BTreeMap<String, String>,
    last_commit_at: u64,
    last_commit_sig: String,
    last_commit_height: u64,
    commits_total: u64,
    commits_skipped_total: u64,
    pooled_total: u64,
    submitted_total: u64,
    minted_total: u64,
    errors_by_kind: BTreeMap<String, u64>,
    payer_lamports: Option<u64>,
    commitment: String,
}

fn registry() -> &'static Mutex<Registry> {
    static R: OnceLock<Mutex<Registry>> = OnceLock::new();
    R.get_or_init(|| Mutex::new(Registry { started_at: now(), ..Default::default() }))
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn with<F: FnOnce(&mut Registry)>(f: F) {
    if let Ok(mut r) = registry().lock() {
        f(&mut r);
    }
}

pub fn set_poll_interval(secs: u64) {
    with(|r| r.poll_interval_secs = secs);
}

pub fn set_commitment(commitment: &str) {
    with(|r| r.commitment = commitment.to_string());
}

/// Register a monitoring task when it starts; `/health` stays unhealthy until it reports a round.
pub fn expect_task(chain: &str) {
    with(|r| {
        r.expected_tasks.insert(chain.to_string());
    });
}

pub fn tick_ok(chain: &str) {
    with(|r| {
        r.last_tick_at.insert(chain.to_string(), now());
        r.last_tick_error.remove(chain);
    });
}

pub fn tick_failed(chain: &str, kind: &str, message: &str) {
    with(|r| {
        r.last_tick_at.insert(chain.to_string(), now());
        r.last_tick_error.insert(chain.to_string(), message.chars().take(200).collect());
        *r.errors_by_kind.entry(kind.to_string()).or_insert(0) += 1;
    });
}

/// The result of one ingress or egress step. `Pending` waits for a confirmation that has not
/// arrived yet and is not a failure; only `Failed` is a real error for the round.
#[derive(Debug)]
pub enum Step<T = ()> {
    Pending,
    Done(T),
    Failed(crate::error::RelayerError),
}

/// The real errors of one ingress or egress round. Each step records its own failures and the round carries on with
/// the work that does not depend on them; the loop persists its cursor within the same round and then reports the round once,
/// so `/health` reflects every failure of the round.
pub struct Round {
    task: String,
    errors: Vec<String>,
}

impl Round {
    pub fn new(task: &str) -> Self {
        Self { task: task.to_string(), errors: Vec::new() }
    }

    /// Record a failed step.
    pub fn fail(&mut self, step: &str, error: impl std::fmt::Display) {
        error!(task = self.task, "{step} failed: {error}");
        self.errors.push(format!("{step}: {error}"));
    }

    /// Record `result` when it is an error; the value of a step that succeeded is returned.
    pub fn check<T, E: std::fmt::Display>(&mut self, step: &str, result: std::result::Result<T, E>) -> Option<T> {
        result.map_err(|e| self.fail(step, e)).ok()
    }

    /// Record `outcome` when it failed; the value of a step that is done is returned, and a pending step is neither.
    pub fn step<T>(&mut self, step: &str, outcome: Step<T>) -> Option<T> {
        match outcome {
            Step::Done(value) => Some(value),
            Step::Pending => None,
            Step::Failed(e) => {
                self.fail(step, e);
                None
            }
        }
    }

    pub fn errors(&self) -> &[String] {
        &self.errors
    }

    /// Report the round to `/health`: healthy only when no step failed.
    pub fn report(self) {
        if self.errors.is_empty() {
            tick_ok(&self.task);
        } else {
            tick_failed(&self.task, "tick", &self.errors.join("; "));
        }
    }
}

pub fn error_kind(kind: &str) {
    with(|r| *r.errors_by_kind.entry(kind.to_string()).or_insert(0) += 1);
}

pub fn commit_done(sig: &str, height: u64) {
    with(|r| {
        r.last_commit_at = now();
        r.last_commit_sig = sig.to_string();
        r.last_commit_height = height;
        r.commits_total += 1;
    });
}

pub fn commit_skipped() {
    with(|r| r.commits_skipped_total += 1);
}

pub fn pooled() {
    with(|r| r.pooled_total += 1);
}

pub fn submitted() {
    with(|r| r.submitted_total += 1);
}

pub fn minted() {
    with(|r| r.minted_total += 1);
}

pub fn payer_balance(lamports: u64) {
    with(|r| r.payer_lamports = Some(lamports));
}

fn snapshot() -> Registry {
    registry().lock().map(|r| r.clone()).unwrap_or_default()
}

/// Whether `chain` has ticked and its last tick succeeded.
#[cfg(test)]
pub(crate) fn ticked_ok(chain: &str) -> bool {
    let r = snapshot();
    r.last_tick_at.contains_key(chain) && !r.last_tick_error.contains_key(chain)
}

/// Healthy when every expected task has ticked, every chain ticked within three poll intervals and none
/// reports an error.
fn is_healthy(r: &Registry, at: u64) -> bool {
    let window = r.poll_interval_secs.max(1) * 3;
    !r.last_tick_at.is_empty()
        && r.expected_tasks.iter().all(|t| r.last_tick_at.contains_key(t))
        && r.last_tick_error.is_empty()
        && r.last_tick_at.values().all(|t| at.saturating_sub(*t) <= window)
}

fn health_json(r: &Registry, at: u64) -> Value {
    json!({
        "ok": is_healthy(r, at),
        "uptimeSec": at.saturating_sub(r.started_at),
        "lastTickAgeSec": r.last_tick_at.values().map(|t| at.saturating_sub(*t)).max(),
        "lastTickError": r.last_tick_error,
        "lastCommitAgeSec": if r.last_commit_at == 0 { Value::Null } else { json!(at.saturating_sub(r.last_commit_at)) },
        "lastCommitSig": r.last_commit_sig,
        "lastCommitHeight": r.last_commit_height,
        "commitsTotal": r.commits_total,
        "commitsSkippedTotal": r.commits_skipped_total,
        "pooledTotal": r.pooled_total,
        "submittedTotal": r.submitted_total,
        "mintedTotal": r.minted_total,
        "errorsByKind": r.errors_by_kind,
        "payerLamports": r.payer_lamports,
        "commitment": r.commitment,
    })
}

fn metrics_text(r: &Registry, at: u64) -> String {
    let mut out = String::new();
    let mut line = |name: &str, help: &str, kind: &str, value: String| {
        out.push_str(&format!("# HELP {name} {help}\n# TYPE {name} {kind}\n{name} {value}\n"));
    };
    line("ace_relayer_up", "1 when every chain ticked recently without error", "gauge", (is_healthy(r, at) as u8).to_string());
    line("ace_relayer_uptime_seconds", "Process uptime", "gauge", at.saturating_sub(r.started_at).to_string());
    line("ace_relayer_commits_total", "Vault commits sent", "counter", r.commits_total.to_string());
    line("ace_relayer_commits_skipped_total", "Commits skipped because nothing needed one", "counter", r.commits_skipped_total.to_string());
    line("ace_relayer_deposits_pooled_total", "Deposits pooled", "counter", r.pooled_total.to_string());
    line("ace_relayer_deposits_submitted_total", "Deposits submitted to ACE", "counter", r.submitted_total.to_string());
    line("ace_relayer_deposits_minted_total", "Deposits marked minted on the vault", "counter", r.minted_total.to_string());
    if r.last_commit_at != 0 {
        line("ace_relayer_last_commit_age_seconds", "Seconds since the last vault commit", "gauge", at.saturating_sub(r.last_commit_at).to_string());
        line("ace_relayer_last_commit_height", "ACE height of the last commit", "gauge", r.last_commit_height.to_string());
    }
    if let Some(lamports) = r.payer_lamports {
        line("ace_relayer_payer_lamports", "Solana payer balance in lamports", "gauge", lamports.to_string());
    }
    out.push_str("# HELP ace_relayer_errors_total Errors by kind\n# TYPE ace_relayer_errors_total counter\n");
    for (kind, n) in &r.errors_by_kind {
        out.push_str(&format!("ace_relayer_errors_total{{kind=\"{kind}\"}} {n}\n"));
    }
    out.push_str("# HELP ace_relayer_last_tick_age_seconds Seconds since each chain last ticked\n# TYPE ace_relayer_last_tick_age_seconds gauge\n");
    for (chain, t) in &r.last_tick_at {
        out.push_str(&format!("ace_relayer_last_tick_age_seconds{{chain=\"{chain}\"}} {}\n", at.saturating_sub(*t)));
    }
    out
}

/// Serve `/health` and `/metrics` on `bind` (e.g. `0.0.0.0:9101`). Returns when the listener fails.
pub async fn serve(bind: String) {
    let listener = match TcpListener::bind(&bind).await {
        Ok(l) => l,
        Err(e) => {
            error!("health endpoint could not bind {bind}: {e}");
            return;
        }
    };
    info!("health endpoint listening on {bind}");
    loop {
        let Ok((mut socket, _)) = listener.accept().await else { continue };
        tokio::spawn(async move {
            let mut buf = [0u8; 1024];
            // A client that never sends its request must not hold a task open forever.
            let n = tokio::time::timeout(std::time::Duration::from_secs(5), socket.read(&mut buf))
                .await
                .ok()
                .and_then(|r| r.ok())
                .unwrap_or(0);
            if n == 0 {
                return;
            }
            let request = String::from_utf8_lossy(&buf[..n]);
            let path = request.split_whitespace().nth(1).unwrap_or("/");
            let (status, content_type, body) = match path {
                "/health" => {
                    let at = now();
                    let r = snapshot();
                    (if is_healthy(&r, at) { "200 OK" } else { "503 Service Unavailable" }, "application/json", health_json(&r, at).to_string())
                }
                "/metrics" => ("200 OK", "text/plain; version=0.0.4", metrics_text(&snapshot(), now())),
                _ => ("404 Not Found", "text/plain", "not found".to_string()),
            };
            let response = format!("HTTP/1.1 {status}\r\ncontent-type: {content_type}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}", body.len());
            let _ = socket.write_all(response.as_bytes()).await;
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unhealthy_until_a_tick_and_after_an_error() {
        let mut r = Registry { poll_interval_secs: 10, ..Default::default() };
        assert!(!is_healthy(&r, 100));
        r.last_tick_at.insert("solana".into(), 95);
        assert!(is_healthy(&r, 100));
        assert!(!is_healthy(&r, 200));
        r.last_tick_at.insert("solana".into(), 199);
        r.last_tick_error.insert("solana".into(), "rpc down".into());
        assert!(!is_healthy(&r, 200));
    }

    #[test]
    fn healthy_egress_does_not_hide_a_silent_or_failing_ingress() {
        let mut r = Registry { poll_interval_secs: 10, ..Default::default() };
        r.expected_tasks.insert("egress".into());
        r.expected_tasks.insert("ethereum".into());
        r.last_tick_at.insert("egress".into(), 95);
        assert!(!is_healthy(&r, 100), "an expected ingress task that never reported");
        r.last_tick_at.insert("ethereum".into(), 96);
        r.last_tick_error.insert("ethereum".into(), "scan failed".into());
        assert!(!is_healthy(&r, 100), "an expected ingress task whose last round failed");
        r.last_tick_error.remove("ethereum");
        assert!(is_healthy(&r, 100));
    }

    #[test]
    fn metrics_expose_balance_and_error_kinds() {
        let mut r = Registry { poll_interval_secs: 10, started_at: 0, ..Default::default() };
        r.payer_lamports = Some(42);
        r.errors_by_kind.insert("commit".into(), 3);
        let text = metrics_text(&r, 10);
        assert!(text.contains("ace_relayer_payer_lamports 42"));
        assert!(text.contains("ace_relayer_errors_total{kind=\"commit\"} 3"));
    }
}
