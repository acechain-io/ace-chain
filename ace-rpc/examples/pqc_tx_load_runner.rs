/// PQC (ML-DSA-44) transaction load runner for ACE Chain devnet.
///
/// Rust-native replacement for JMeter — signs every transaction with ML-DSA-44
/// to exercise the full post-quantum attestation path. Reads the sender catalog
/// produced by `prepare_pqc_tx_load_accounts`.
///
/// Sends at a fixed TPS rate specified via --fixed-tps.
use std::fs::File;
use std::io::{BufWriter, Write as _};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ace_engine::executor::TransactionOp;
use ace_model::account::AccountId;
use ace_runtime::crypto::attestation::make_credential_for_algorithm;
use ace_runtime::crypto::SignatureAlgorithm;
use ace_runtime::types::attestation::Domain;
use reqwest::Client;
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use tokio::sync::Semaphore;
use tokio::time::sleep;

/// Runner-level algorithm selector.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RunnerAlgo {
    Ed25519,
    MlDsa44,
}

type DynError = Box<dyn std::error::Error + Send + Sync>;

const DEFAULT_REPORT_INTERVAL_SEC: u64 = 3;

#[derive(Debug, Clone, Deserialize)]
struct SenderRecord {
    #[allow(dead_code)]
    index: usize,
    #[allow(dead_code)]
    xid_hex: String,
    idcom_hex: String,
    auth_seed_hex: String,
    /// Ed25519 pubkey — present in "both" format files.
    #[serde(default)]
    ed25519_pubkey_hex: Option<String>,
    /// ML-DSA-44 pubkey — present in "both" format files.
    #[serde(default)]
    pqc_pubkey_hex: Option<String>,
    /// Legacy single-algorithm pubkey; fallback for old-format files.
    #[serde(default)]
    auth_pubkey_hex: Option<String>,
    #[allow(dead_code)]
    algorithm: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct SenderCatalog {
    chain_id: u32,
    #[allow(dead_code)]
    algorithm: Option<String>,
    senders: Vec<SenderRecord>,
}

#[derive(Debug, Deserialize)]
struct RpcEnvelope<T> {
    result: Option<T>,
    #[allow(dead_code)]
    error: Option<RpcErrorObj>,
}

#[derive(Debug, Deserialize)]
struct RpcErrorObj {
    #[allow(dead_code)]
    code: i64,
    #[allow(dead_code)]
    message: String,
}

#[derive(Debug, Deserialize)]
struct RpcAccount {
    #[allow(dead_code)]
    #[serde(deserialize_with = "ace_rpc::types::deserialize_u64_dec_or_number")]
    balance: u64,
    nonce: u64,
    pending_nonce: Option<u64>,
}

#[derive(Debug, Deserialize)]
struct RpcNetworkStatus {
    current_slot: u64,
    latest_block_slot: u64,
    #[allow(dead_code)]
    state_root: String,
    #[allow(dead_code)]
    block_count: u64,
}

#[derive(Debug, Deserialize)]
struct RpcRecentBlock {
    #[allow(dead_code)]
    slot: u64,
    tx_count: u64,
    #[allow(dead_code)]
    hash: String,
    #[allow(dead_code)]
    timestamp: u64,
    #[allow(dead_code)]
    leader_idcom: String,
}

#[derive(Debug, Deserialize)]
struct RpcMempoolInfo {
    pending_count: u64,
    ready_count: u64,
}

struct SenderState {
    idcom_hex: String,
    idcom: [u8; 32],
    auth_seed: [u8; 32],
    pubkey_hex: String,
    /// Fixed RPC node index for this sender (sender_index % rpc_urls.len()).
    /// Both nonce query and tx submission use this node so pending_nonce is
    /// interpreted against the same mempool view that first accepts the tx.
    rpc_node_idx: usize,
    /// Locally reserved nonce for Ed25519 / ML-DSA-44 load generation.
    next_nonce: AtomicU64,
    /// Serializes nonce reservation per sender to prevent races.
    /// Held across tx construction + submit so each sender has one in-flight tx.
    nonce_lock: tokio::sync::Mutex<()>,
}

struct SharedState {
    senders: Vec<SenderState>,
    rpc_urls: Vec<String>,
    chain_id: u32,
    http: Client,
    interval_ok: AtomicU64,
    interval_err: AtomicU64,
    total_ok: AtomicU64,
    total_err: AtomicU64,
    tx_seq: AtomicU64,
    sender_cursor: AtomicU64,
    latest_slot: AtomicI64,
    /// Fixed TPS rate.
    tps: u64,
    stop: AtomicBool,
    jtl_writer: Option<std::sync::Mutex<BufWriter<File>>>,
    /// Mempool pending count (updated by slot poller).
    mempool_pending: AtomicU64,
    /// Mempool ready count (updated by slot poller).
    mempool_ready: AtomicU64,
    /// Observed chain TPS (blocks/sec × avg tx/block), updated by poller.
    chain_tps: AtomicU64,
    /// Cumulative RPC round-trip latency in ms for the current interval.
    interval_latency_ms: AtomicU64,
    /// Algorithm to use for authorizing transactions.
    algo: RunnerAlgo,
    /// Bounds best-effort background fan-out to the remaining RPC nodes.
    fanout_sem: Arc<Semaphore>,

    // ── Observability: p99 signer latency (Meter.io suggestion 1) ──────────
    /// ML-DSA-44 / Ed25519 sign latency samples in µs, drained each interval.
    sign_samples: std::sync::Mutex<Vec<u64>>,
    /// RPC round-trip latency samples in µs, drained each interval.
    rpc_samples: std::sync::Mutex<Vec<u64>>,

    // ── Chaos: simulate leader unavailability (Meter.io suggestion 4) ──────
    /// Unix epoch ms until which `blackout_node` refuses new submissions.
    /// 0 = no active blackout.
    blackout_until_ms: AtomicI64,
    /// Which RPC node index is currently blacked out.
    blackout_node: std::sync::atomic::AtomicUsize,
}

fn hex_to_bytes_32(hex: &str) -> [u8; 32] {
    let bytes = hex::decode(hex).expect("invalid hex");
    assert!(
        bytes.len() >= 32,
        "hex field too short: expected 32 bytes, got {}",
        bytes.len()
    );
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes[..32]);
    out
}

#[tokio::main]
async fn main() -> Result<(), DynError> {
    let (config, catalog) = parse_args_and_load()?;

    let http = Client::builder()
        .timeout(Duration::from_secs(10))
        .pool_max_idle_per_host(config.threads)
        .build()?;

    // Prefer latest_block_slot (committed tip) for domain.slot — mempool checks
    // against committed height. Fall back to current_slot-1 when the tip atomic
    // was not seeded (legacy nodes after soft restart reported tip=0).
    let initial_slot = query_network_status(&http, &config.rpc_urls[0])
        .await
        .map(|s| {
            if s.latest_block_slot > 0 {
                s.latest_block_slot
            } else {
                s.current_slot.saturating_sub(1)
            }
        })
        .unwrap_or_else(|_| 0);
    println!(
        "[pqc-load] Starting: {} senders, {} threads, initial_slot={}, algo={:?}, tps={}",
        catalog.senders.len(),
        config.threads,
        initial_slot,
        config.algo,
        config.tps,
    );

    // Seed each signed sender's nonce once, then reserve subsequent nonces locally.
    let rpc_count = config.rpc_urls.len().max(1);
    let mut senders = Vec::with_capacity(catalog.senders.len());
    for (i, s) in catalog.senders.iter().enumerate() {
        let rpc_node_idx = i % rpc_count;
        let nonce = query_nonce(&http, &config.rpc_urls[rpc_node_idx], &s.idcom_hex).await?;
        senders.push(SenderState {
            idcom_hex: s.idcom_hex.clone(),
            idcom: hex_to_bytes_32(&s.idcom_hex),
            auth_seed: hex_to_bytes_32(&s.auth_seed_hex),
            pubkey_hex: match config.algo {
                RunnerAlgo::Ed25519 => s
                    .ed25519_pubkey_hex
                    .clone()
                    .or_else(|| s.auth_pubkey_hex.clone())
                    .unwrap_or_default(),
                RunnerAlgo::MlDsa44 => s
                    .pqc_pubkey_hex
                    .clone()
                    .or_else(|| s.auth_pubkey_hex.clone())
                    .unwrap_or_default(),
            },
            rpc_node_idx,
            next_nonce: AtomicU64::new(nonce),
            nonce_lock: tokio::sync::Mutex::new(()),
        });
    }

    let jtl_writer = config.output_file.as_ref().map(|path| {
        let file = File::create(path).expect("failed to create JTL output file");
        let mut writer = BufWriter::new(file);
        writeln!(writer, "timeStamp,elapsed,label,responseCode,responseMessage,threadName,dataType,success,failureMessage,bytes,sentBytes,grpThreads,allThreads,URL,Latency,IdleTime,Connect").unwrap();
        std::sync::Mutex::new(writer)
    });

    let state = Arc::new(SharedState {
        senders,
        rpc_urls: config.rpc_urls,
        chain_id: catalog.chain_id,
        http,
        interval_ok: AtomicU64::new(0),
        interval_err: AtomicU64::new(0),
        total_ok: AtomicU64::new(0),
        total_err: AtomicU64::new(0),
        tx_seq: AtomicU64::new(0),
        sender_cursor: AtomicU64::new(0),
        latest_slot: AtomicI64::new(initial_slot as i64),
        tps: config.tps,
        stop: AtomicBool::new(false),
        jtl_writer,
        mempool_pending: AtomicU64::new(0),
        mempool_ready: AtomicU64::new(0),
        chain_tps: AtomicU64::new(0),
        interval_latency_ms: AtomicU64::new(0),
        algo: config.algo,
        fanout_sem: Arc::new(Semaphore::new(512)),
        sign_samples: std::sync::Mutex::new(Vec::with_capacity(4096)),
        rpc_samples: std::sync::Mutex::new(Vec::with_capacity(4096)),
        blackout_until_ms: AtomicI64::new(0),
        blackout_node: std::sync::atomic::AtomicUsize::new(0),
    });

    // Spawn reporter
    let reporter_state = Arc::clone(&state);
    let report_interval = Duration::from_secs(config.report_interval_sec);
    let reporter = tokio::spawn(async move {
        reporter_loop(reporter_state, report_interval).await;
    });

    // Spawn slot + mempool poller
    let poller_state = Arc::clone(&state);
    let poller = tokio::spawn(async move {
        slot_poller_loop(poller_state).await;
    });

    // Spawn chaos task (leader blackout simulation) if configured
    let chaos_handle = if let Some(chaos) = config.chaos {
        println!(
            "[pqc-load] chaos enabled: blackout node {} for {}ms every {}s",
            chaos.node_idx, chaos.blackout_ms, chaos.interval_secs
        );
        let chaos_state = Arc::clone(&state);
        Some(tokio::spawn(async move {
            chaos_loop(
                chaos_state,
                chaos.node_idx,
                chaos.blackout_ms,
                chaos.interval_secs,
            )
            .await;
        }))
    } else {
        None
    };

    // Spawn worker tasks
    let semaphore = Arc::new(Semaphore::new(config.threads));
    let start = Instant::now();
    let duration = Duration::from_secs(config.duration_sec);
    // Absolute pacing avoids adding signing/RPC time and Tokio's sleep
    // granularity to every inter-arrival interval (which capped offered load).
    let period = Duration::from_nanos((1_000_000_000 / state.tps.max(1)).max(1));
    let mut arrivals = tokio::time::interval(period);

    while !state.stop.load(Ordering::Relaxed) && start.elapsed() < duration {
        arrivals.tick().await;
        let permit = semaphore.clone().acquire_owned().await.unwrap();
        let st = Arc::clone(&state);
        tokio::spawn(async move {
            submit_one_tx(&st).await;
            drop(permit);
        });
    }

    // Complete accepted work before flushing the report and exiting.
    let _drained = semaphore
        .clone()
        .acquire_many_owned(config.threads as u32)
        .await?;
    state.stop.store(true, Ordering::Relaxed);
    reporter.abort();
    poller.abort();
    if let Some(h) = chaos_handle {
        h.abort();
    }

    // Flush JTL output
    if let Some(ref writer) = state.jtl_writer {
        if let Ok(mut w) = writer.lock() {
            let _ = w.flush();
        }
    }

    let total = state.total_ok.load(Ordering::Relaxed) + state.total_err.load(Ordering::Relaxed);
    let ok = state.total_ok.load(Ordering::Relaxed);
    let err = state.total_err.load(Ordering::Relaxed);
    let elapsed = start.elapsed().as_secs_f64();
    println!(
        "\n[pqc-load] Done. total={} ok={} err={} elapsed={:.1}s avg_tps={:.1}",
        total,
        ok,
        err,
        elapsed,
        ok as f64 / elapsed,
    );

    Ok(())
}

/// Drain latency samples, return (p50, p95, p99) in the same unit as stored.
/// Returns (0, 0, 0) if no samples. Clears the Vec.
fn drain_percentiles(samples: &std::sync::Mutex<Vec<u64>>) -> (u64, u64, u64) {
    let mut v = match samples.lock() {
        Ok(g) => g,
        Err(_) => return (0, 0, 0),
    };
    if v.is_empty() {
        return (0, 0, 0);
    }
    v.sort_unstable();
    let n = v.len();
    let pct = |p: f64| -> u64 {
        let idx = ((n as f64 * p / 100.0).ceil() as usize)
            .saturating_sub(1)
            .min(n - 1);
        v[idx]
    };
    let result = (pct(50.0), pct(95.0), pct(99.0));
    v.clear();
    result
}

/// Periodically blackout a node to simulate leader unavailability.
///
/// During the blackout window `submit_one_tx` redirects away from
/// `node_idx`, so the targeted validator's proposer does not receive
/// transactions.  This exercises the propose-timeout → leader-rotation
/// path and stresses the PQC signing queue under the new leader.
async fn chaos_loop(
    state: Arc<SharedState>,
    node_idx: usize,
    blackout_ms: u64,
    interval_secs: u64,
) {
    loop {
        sleep(Duration::from_secs(interval_secs)).await;
        if state.stop.load(Ordering::Relaxed) {
            return;
        }
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as i64;
        let until_ms = now_ms + blackout_ms as i64;
        state.blackout_node.store(node_idx, Ordering::Relaxed);
        state.blackout_until_ms.store(until_ms, Ordering::Relaxed);
        println!(
            "[pqc-load] chaos: blacking out node {} for {}ms \
             — watching for propose-timeout + leader-rotation in consensus logs",
            node_idx, blackout_ms
        );
    }
}

fn write_jtl_line(state: &SharedState, elapsed_ms: u64, success: bool, msg: &str) {
    if let Some(ref writer) = state.jtl_writer {
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        let code = if success { 200 } else { 500 };
        let line = format!(
            "{},{},Submit Signed Self-Transfer,{},{},PQC Worker,text,{},,0,0,0,0,null,0,0,0",
            ts, elapsed_ms, code, msg, success,
        );
        if let Ok(mut w) = writer.lock() {
            let _ = writeln!(w, "{}", line);
        }
    }
}

/// Return the effective RPC node index, redirecting away from a blacked-out node.
fn effective_node_idx(state: &SharedState, preferred: usize) -> usize {
    let until = state.blackout_until_ms.load(Ordering::Relaxed);
    if until <= 0 {
        return preferred;
    }
    let blacked_out = state.blackout_node.load(Ordering::Relaxed);
    if preferred != blacked_out {
        return preferred;
    }
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64;
    if until > now_ms {
        // Redirect to the next available node so the blacked-out node's
        // proposer does not receive transactions, triggering propose timeouts.
        (preferred + 1) % state.rpc_urls.len()
    } else {
        preferred
    }
}

async fn submit_one_tx(state: &SharedState) {
    let seq = state.tx_seq.fetch_add(1, Ordering::Relaxed);
    let sender_idx =
        (state.sender_cursor.fetch_add(1, Ordering::Relaxed) as usize) % state.senders.len();
    let sender = &state.senders[sender_idx];
    // Resolve effective node (may be redirected during chaos blackout).
    // Both nonce query and tx submission use the same effective node so
    // pending_nonce is internally consistent.
    let node_idx = effective_node_idx(state, sender.rpc_node_idx);
    let rpc_url = &state.rpc_urls[node_idx];
    let slot = state.latest_slot.load(Ordering::Relaxed).max(0) as u32;

    // Hold the per-sender lock for the entire submit cycle so locally reserved
    // nonces cannot race for the same sender.
    let _guard = sender.nonce_lock.lock().await;

    let nonce = sender.next_nonce.load(Ordering::Relaxed);

    let payload = TransactionOp::Transfer {
        nonce,
        to: AccountId::from_bytes(sender.idcom),
        amount: 1,
    }
    .encode();

    // ── Ed25519 / ML-DSA-44 signed path ──
    let sig_algo = match state.algo {
        RunnerAlgo::Ed25519 => SignatureAlgorithm::Ed25519,
        RunnerAlgo::MlDsa44 => SignatureAlgorithm::MlDsa44,
    };
    // Both Ed25519 (~21µs) and ML-DSA-44 (~330µs) sign via spawn_blocking.
    // Although Ed25519 is fast enough to run inline, spawn_blocking introduces
    // thread-pool scheduling jitter that staggers task completions across time.
    // Without jitter, all 200 tasks complete in near-lockstep, releasing permits
    // simultaneously and causing bursty block fill (2, 89, 3, 73, ...).
    // The ~10-30µs spawn_blocking overhead is negligible at network RTT ~100ms.
    //
    // sign_start..sign_end measures just the signing path (includes spawn_blocking
    // scheduling overhead, ~10–30µs).  This is the metric Meter.io asked for:
    // p99 signer latency isolates the PQC crypto cost from network RTT.
    let sign_start = std::time::Instant::now();
    let signature_hex = {
        let (idcom, auth_seed, chain_id) = (sender.idcom, sender.auth_seed, state.chain_id);
        let payload_for_sign = payload.clone();
        tokio::task::spawn_blocking(move || {
            sign_payload(
                &payload_for_sign,
                &idcom,
                &auth_seed,
                chain_id,
                slot,
                sig_algo,
            )
        })
        .await
        .expect("sign_payload panicked")
    };
    let sign_us = sign_start.elapsed().as_micros() as u64;
    if let Ok(mut s) = state.sign_samples.try_lock() {
        if s.len() < 50_000 {
            s.push(sign_us);
        }
    }

    let request_body = json!({
        "jsonrpc": "2.0",
        "method": "ace_submitSignedTransfer",
        "params": [
            sender.idcom_hex,
            hex::encode(&payload),
            signature_hex,
            sender.pubkey_hex,
            state.chain_id,
            slot,
            null
        ],
        "id": seq
    });

    let submit_start = Instant::now();
    let result = state.http.post(rpc_url).json(&request_body).send().await;

    let elapsed_ms = submit_start.elapsed().as_millis() as u64;
    let rpc_us = submit_start.elapsed().as_micros() as u64;
    state
        .interval_latency_ms
        .fetch_add(elapsed_ms, Ordering::Relaxed);
    if let Ok(mut s) = state.rpc_samples.try_lock() {
        if s.len() < 50_000 {
            s.push(rpc_us);
        }
    }
    match result {
        Ok(resp) => {
            if let Ok(body) = resp.text().await {
                if body.contains("\"result\"") {
                    sender.next_nonce.fetch_add(1, Ordering::Relaxed);
                    state.interval_ok.fetch_add(1, Ordering::Relaxed);
                    state.total_ok.fetch_add(1, Ordering::Relaxed);
                    write_jtl_line(state, elapsed_ms, true, "signed transfer submitted");
                    // Best-effort background fan-out: do not hold a load-generator
                    // worker permit while the remaining nodes acknowledge the tx.
                    if state.rpc_urls.len() > 1 {
                        for (i, url) in state.rpc_urls.iter().enumerate() {
                            if i == node_idx {
                                continue;
                            }
                            let http = state.http.clone();
                            let url = url.clone();
                            let body = request_body.clone();
                            if let Ok(permit) = state.fanout_sem.clone().try_acquire_owned() {
                                tokio::spawn(async move {
                                    let _permit = permit;
                                    let _ = http.post(&url).json(&body).send().await;
                                });
                            }
                        }
                    }
                    return;
                }
                handle_tx_error(state, sender, &body);
            }
            state.interval_err.fetch_add(1, Ordering::Relaxed);
            state.total_err.fetch_add(1, Ordering::Relaxed);
            write_jtl_line(state, elapsed_ms, false, "signed transfer rejected");
        }
        Err(_) => {
            state.interval_err.fetch_add(1, Ordering::Relaxed);
            state.total_err.fetch_add(1, Ordering::Relaxed);
            write_jtl_line(state, elapsed_ms, false, "network error");
        }
    }
    // Lock released here — next task for this sender can proceed.
}

fn handle_tx_error(state: &SharedState, sender: &SenderState, body: &str) {
    let total_err = state.total_err.load(Ordering::Relaxed);
    if total_err < 5 {
        eprintln!(
            "[pqc-load] tx error (sender={}): {}",
            &sender.idcom_hex[..8],
            body
        );
    }
    if body.contains("pending transaction for nonce") || body.contains("duplicate transaction") {
        sender.next_nonce.fetch_add(1, Ordering::Relaxed);
    }
    if body.contains("stale nonce") {
        if let Some(idx) = body.find("expected at least ") {
            let after = &body[idx + 18..];
            let end = after
                .find(|c: char| !c.is_ascii_digit())
                .unwrap_or(after.len());
            if let Ok(expected) = after[..end].parse::<u64>() {
                let local = sender.next_nonce.load(Ordering::Relaxed);
                if expected > local {
                    sender.next_nonce.store(expected, Ordering::Relaxed);
                }
            }
        }
    }
}

fn sign_payload(
    payload: &[u8],
    signer_idcom: &[u8; 32],
    signer_seed: &[u8; 32],
    chain_id: u32,
    domain_slot: u32,
    algo: SignatureAlgorithm,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(payload);
    let mut obj_hash = [0u8; 32];
    obj_hash.copy_from_slice(&hasher.finalize());
    let credential = make_credential_for_algorithm(
        signer_seed,
        &obj_hash,
        signer_idcom,
        &Domain::new(chain_id, domain_slot),
        &[0u8; 16],
        algo,
    )
    .expect("make_credential_for_algorithm failed");
    hex::encode(credential.bytes)
}

async fn reporter_loop(state: Arc<SharedState>, report_interval: Duration) {
    let start = Instant::now();
    let mut last_report = Instant::now();

    loop {
        sleep(report_interval).await;
        if state.stop.load(Ordering::Relaxed) {
            return;
        }

        let elapsed_interval = last_report.elapsed().as_secs_f64();
        last_report = Instant::now();

        let ok = state.interval_ok.swap(0, Ordering::Relaxed);
        let err = state.interval_err.swap(0, Ordering::Relaxed);
        let latency_total = state.interval_latency_ms.swap(0, Ordering::Relaxed);
        let total = ok + err;
        let total_ok = state.total_ok.load(Ordering::Relaxed);
        let total_err = state.total_err.load(Ordering::Relaxed);
        let measured_tps = ok as f64 / elapsed_interval;
        let err_pct = if total > 0 {
            (err as f64 / total as f64) * 100.0
        } else {
            0.0
        };
        let avg_latency = if total > 0 { latency_total / total } else { 0 };
        let elapsed_total = start.elapsed().as_secs_f64();
        let avg_tps = total_ok as f64 / elapsed_total;

        let current_slot = state.latest_slot.load(Ordering::Relaxed);
        let chain_tps = state.chain_tps.load(Ordering::Relaxed);
        let pending = state.mempool_pending.load(Ordering::Relaxed);
        let ready = state.mempool_ready.load(Ordering::Relaxed);

        // ── p99 signer latency (Meter.io suggestion 1) ──────────────────
        let (sign_p50, sign_p95, sign_p99) = drain_percentiles(&state.sign_samples);
        let (rpc_p50, rpc_p95, rpc_p99) = drain_percentiles(&state.rpc_samples);

        // Chaos blackout status
        let blackout_active = {
            let until = state.blackout_until_ms.load(Ordering::Relaxed);
            if until > 0 {
                let now_ms = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_millis() as i64;
                until > now_ms
            } else {
                false
            }
        };

        println!(
            "summary + {:>6} in {:>10} = {:>6.1}/s Err: {:>5} ({:.2}%) fixed_tps={} slot={} chain_tps={} pending={} ready={} rpc_avg={}ms | sign_µs p50={} p95={} p99={} | rpc_µs p50={} p95={} p99={}{}",
            total,
            format!("{:02}:{:02}:{:02}", elapsed_interval as u64 / 3600, (elapsed_interval as u64 % 3600) / 60, elapsed_interval as u64 % 60),
            measured_tps,
            err,
            err_pct,
            state.tps,
            current_slot,
            chain_tps,
            pending,
            ready,
            avg_latency,
            sign_p50, sign_p95, sign_p99,
            rpc_p50, rpc_p95, rpc_p99,
            if blackout_active { " [CHAOS: leader blackout active]" } else { "" },
        );
        let _ = (avg_tps, total_err); // suppress unused warnings
    }
}

async fn slot_poller_loop(state: Arc<SharedState>) {
    let mut prev_slot: u64 = 0;
    let mut prev_time = Instant::now();
    let mut recent_tx_counts: Vec<u64> = Vec::new();

    loop {
        sleep(Duration::from_secs(2)).await;
        if state.stop.load(Ordering::Relaxed) {
            return;
        }

        let rpc_url = &state.rpc_urls[0];

        if let Ok(status) = query_network_status(&state.http, rpc_url).await {
            let tip = if status.latest_block_slot > 0 {
                status.latest_block_slot
            } else {
                status.current_slot.saturating_sub(1)
            };
            if tip > 0 {
                state.latest_slot.store(tip as i64, Ordering::Relaxed);
            }
            let now = Instant::now();
            let dt = now.duration_since(prev_time).as_secs_f64();

            if dt > 0.5 && prev_slot > 0 && tip > prev_slot {
                let blocks_produced = tip - prev_slot;
                let blocks_per_sec = blocks_produced as f64 / dt;

                if let Ok(blocks) = query_recent_blocks(&state.http, rpc_url, 10).await {
                    recent_tx_counts.clear();
                    for b in &blocks {
                        recent_tx_counts.push(b.tx_count);
                    }
                }

                let avg_tx_per_block = if !recent_tx_counts.is_empty() {
                    recent_tx_counts.iter().sum::<u64>() as f64 / recent_tx_counts.len() as f64
                } else {
                    0.0
                };

                let estimated_tps = (blocks_per_sec * avg_tx_per_block) as u64;
                state.chain_tps.store(estimated_tps, Ordering::Relaxed);
            }
            prev_slot = tip;
            prev_time = now;
        }

        if let Ok(info) = query_mempool_info(&state.http, rpc_url).await {
            state
                .mempool_pending
                .store(info.pending_count, Ordering::Relaxed);
            state
                .mempool_ready
                .store(info.ready_count, Ordering::Relaxed);
        }
    }
}

async fn query_network_status(http: &Client, rpc_url: &str) -> Result<RpcNetworkStatus, DynError> {
    let resp = http
        .post(rpc_url)
        .json(&json!({
            "jsonrpc": "2.0",
            "method": "ace_getNetworkStatus",
            "params": [],
            "id": 1
        }))
        .send()
        .await?;
    let body = resp.text().await?;
    let envelope: RpcEnvelope<RpcNetworkStatus> = serde_json::from_str(&body)?;
    envelope
        .result
        .ok_or_else(|| "ace_getNetworkStatus returned no result".into())
}

async fn query_recent_blocks(
    http: &Client,
    rpc_url: &str,
    count: u64,
) -> Result<Vec<RpcRecentBlock>, DynError> {
    let resp = http
        .post(rpc_url)
        .json(&json!({
            "jsonrpc": "2.0",
            "method": "ace_getRecentBlocks",
            "params": [count],
            "id": 1
        }))
        .send()
        .await?;
    let body = resp.text().await?;
    let envelope: RpcEnvelope<Vec<RpcRecentBlock>> = serde_json::from_str(&body)?;
    Ok(envelope.result.unwrap_or_default())
}

async fn query_mempool_info(http: &Client, rpc_url: &str) -> Result<RpcMempoolInfo, DynError> {
    let resp = http
        .post(rpc_url)
        .json(&json!({
            "jsonrpc": "2.0",
            "method": "ace_getMempoolInfo",
            "params": [],
            "id": 1
        }))
        .send()
        .await?;
    let body = resp.text().await?;
    let envelope: RpcEnvelope<RpcMempoolInfo> = serde_json::from_str(&body)?;
    Ok(envelope.result.unwrap_or(RpcMempoolInfo {
        pending_count: 0,
        ready_count: 0,
    }))
}

async fn query_nonce(http: &Client, rpc_url: &str, idcom_hex: &str) -> Result<u64, DynError> {
    let resp = http
        .post(rpc_url)
        .json(&json!({
            "jsonrpc": "2.0",
            "method": "ace_getAccount",
            "params": [idcom_hex],
            "id": 1
        }))
        .send()
        .await?;
    let body = resp.text().await?;
    let envelope: RpcEnvelope<RpcAccount> = serde_json::from_str(&body)?;
    Ok(envelope
        .result
        .map(|a| a.pending_nonce.unwrap_or(a.nonce))
        .unwrap_or(0))
}

struct ChaosConfig {
    node_idx: usize,
    blackout_ms: u64,
    interval_secs: u64,
}

struct Config {
    rpc_urls: Vec<String>,
    threads: usize,
    duration_sec: u64,
    tps: u64,
    report_interval_sec: u64,
    output_file: Option<PathBuf>,
    algo: RunnerAlgo,
    /// If Some, periodically blackout this node to stress leader rotation.
    chaos: Option<ChaosConfig>,
}

fn parse_args_and_load() -> Result<(Config, SenderCatalog), DynError> {
    let mut rpc_urls = vec![
        "http://127.0.0.1:18545".to_string(),
        "http://127.0.0.1:18546".to_string(),
        "http://127.0.0.1:18547".to_string(),
    ];
    let mut threads = 50;
    let mut duration_sec = 999_999u64;
    let mut tps: Option<u64> = None;
    let mut report_interval_sec = DEFAULT_REPORT_INTERVAL_SEC;
    let mut output_file: Option<PathBuf> = None;
    let mut senders_file = PathBuf::from("deploy/local/generated/pqc-senders.json");
    let mut algo = RunnerAlgo::MlDsa44;
    let mut chaos_node: Option<usize> = None;
    let mut chaos_blackout_ms: u64 = 5_000;
    let mut chaos_interval_secs: u64 = 60;

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--rpc-urls" => {
                rpc_urls = args
                    .next()
                    .ok_or("missing value for --rpc-urls")?
                    .split(',')
                    .map(String::from)
                    .collect();
            }
            "--threads" => threads = args.next().ok_or("missing value for --threads")?.parse()?,
            "--duration" => {
                duration_sec = args.next().ok_or("missing value for --duration")?.parse()?
            }
            "--fixed-tps" => {
                tps = Some(
                    args.next()
                        .ok_or("missing value for --fixed-tps")?
                        .parse()?,
                );
            }
            "--report-interval" => {
                report_interval_sec = args
                    .next()
                    .ok_or("missing value for --report-interval")?
                    .parse::<u64>()?
                    .max(1);
            }
            "--senders" => {
                senders_file = PathBuf::from(args.next().ok_or("missing value for --senders")?);
            }
            "--output" | "-l" => {
                output_file = Some(PathBuf::from(
                    args.next().ok_or("missing value for --output")?,
                ));
            }
            "--algo" => {
                let val = args.next().ok_or("missing value for --algo")?;
                algo = match val.to_lowercase().as_str() {
                    "ed25519" => RunnerAlgo::Ed25519,
                    "ml-dsa-44" | "mldsa44" | "pqc" => RunnerAlgo::MlDsa44,
                    other => {
                        return Err(format!(
                            "unknown algo: {other} (use ed25519 or ml-dsa-44)"
                        )
                        .into())
                    }
                };
            }
            // ── Chaos: leader rotation stress test (Meter.io suggestion 4) ──
            // Periodically black out one RPC node so its validator does not
            // receive transactions, triggering propose-timeout + leader rotation.
            // Correlate the [CHAOS] reporter line with consensus log events:
            //   - "consensus timeout: proposer did not deliver block"
            //   - "consensus timeout: advancing round — leader rotation triggered"
            // to measure round-0 rate degradation and p99 view-change latency
            // under leader stress.
            "--chaos-node" => {
                chaos_node = Some(
                    args.next()
                        .ok_or("missing value for --chaos-node")?
                        .parse()?,
                );
            }
            "--chaos-blackout-ms" => {
                chaos_blackout_ms = args
                    .next()
                    .ok_or("missing value for --chaos-blackout-ms")?
                    .parse()?;
            }
            "--chaos-interval-secs" => {
                chaos_interval_secs = args
                    .next()
                    .ok_or("missing value for --chaos-interval-secs")?
                    .parse()?;
            }
            "--help" | "-h" => {
                println!(
                    "Usage: pqc_tx_load_runner \\\n  --fixed-tps 200 \\\n  [--rpc-urls http://127.0.0.1:18545,...] \\\n  [--threads 50] [--duration 999999] \\\n  [--report-interval 3] [--senders path/to/senders.json] \\\n  [--algo ml-dsa-44|ed25519] \\\n  [--chaos-node 0] [--chaos-blackout-ms 5000] [--chaos-interval-secs 60]"
                );
                std::process::exit(0);
            }
            other => return Err(format!("unknown argument: {other}").into()),
        }
    }

    let tps = tps.ok_or("--fixed-tps is required")?;
    let chaos = chaos_node.map(|node_idx| ChaosConfig {
        node_idx,
        blackout_ms: chaos_blackout_ms,
        interval_secs: chaos_interval_secs,
    });

    if let Some(ref chaos) = chaos {
        if rpc_urls.len() < 2 {
            return Err("--chaos-node requires at least two RPC URLs".into());
        }
        if chaos.node_idx >= rpc_urls.len() {
            return Err(format!(
                "--chaos-node {} out of range for {} RPC URLs",
                chaos.node_idx,
                rpc_urls.len()
            )
            .into());
        }
        if chaos.blackout_ms == 0 {
            return Err("--chaos-blackout-ms must be greater than 0".into());
        }
        if chaos.interval_secs == 0 {
            return Err("--chaos-interval-secs must be greater than 0".into());
        }
    }

    let content = std::fs::read_to_string(&senders_file)
        .map_err(|e| format!("failed to read {}: {}", senders_file.display(), e))?;
    let catalog: SenderCatalog = serde_json::from_str(&content)?;
    println!(
        "[pqc-load] Loaded {} senders from {}",
        catalog.senders.len(),
        senders_file.display()
    );
    println!("[pqc-load] Fixed-rate mode: {} TPS", tps);

    Ok((
        Config {
            rpc_urls,
            threads,
            duration_sec,
            tps,
            report_interval_sec,
            output_file,
            algo,
            chaos,
        },
        catalog,
    ))
}
