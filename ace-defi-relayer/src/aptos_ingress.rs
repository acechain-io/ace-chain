//! Aptos ingress: `ace_aptos_vault` → ACE.
//!
//! Mirrors `solana_ingress`:
//! 1. read `DepositEvent`s and `pool` each lock;
//! 2. read `PooledEvent`s and submit them to ACE, which mints only after `Pooled`;
//! 3. `commit` the latest ACE certificate and `mark_minted` the deposits ACE has included.
//!
//! Aptos commits are final, so events are read as soon as the node reports them. The two event streams
//! have their own sequence numbers: `ChainCheckpoint::last_scanned_block` is the next `deposit_events`
//! sequence number and `pooled_cursor` the next `pooled_events` one.

use ed25519_dalek::SigningKey;
use tracing::info;

use crate::aptos_vault::{
    abort_code, account_address, address_hex, commit_call, is_settled_abort, mark_minted_call, parse_address,
    pool_call, select_attestations, AptosCertificate, AptosVaultClient, LockEvent, EVENT_PAGE,
};
use crate::error::{RelayerError, Result};
use crate::health::Round;
use crate::ingress::{
    drive_pooled_deposit, fetch_deposit_mint_proof, fetch_phase_b_certificate, parse_deposit_id_bytes,
    skip_rejected_deposit, DepositSubmitter,
};
use crate::storage::{ChainCheckpoint, CheckpointStore};
use crate::types::DepositEvent;

const CHAIN: &str = "aptos";

/// The relayer's view of an Aptos lock as an ACE deposit.
pub fn deposit_event(event: &LockEvent, vault: &[u8; 32], version: u64) -> DepositEvent {
    let h = |b: &[u8; 32]| format!("0x{}", hex::encode(b));
    DepositEvent {
        deposit_id: h(&event.deposit_id),
        intent_id: h(&event.intent_id),
        source_chain: CHAIN.to_string(),
        token: h(&event.token),
        amount: event.amount as u128,
        recipient: h(&event.ace_recipient),
        source_sender: h(&event.user),
        source_chain_id: 0,
        source_contract: h(vault),
        source_nonce: event.nonce,
        block_number: version,
        tx_hash: String::new(),
        timestamp: event.timestamp,
    }
}

pub(crate) fn signing_key_from_env() -> Result<SigningKey> {
    let raw = std::env::var("ACE_DEFI_EGRESS_PRIVATE_KEY_APTOS")
        .or_else(|_| std::env::var("ACE_DEFI_APTOS_KEY"))
        .map_err(|_| {
            RelayerError::ConfigError(
                "Aptos L2 needs ACE_DEFI_EGRESS_PRIVATE_KEY_APTOS (hex Ed25519 seed) to pay for transactions".into(),
            )
        })?;
    let bytes = hex::decode(raw.trim().trim_start_matches("0x"))
        .map_err(|e| RelayerError::ConfigError(format!("Aptos key is not hex: {e}")))?;
    let seed: [u8; 32] = bytes
        .try_into()
        .map_err(|_| RelayerError::ConfigError("Aptos key must be a 32-byte seed".into()))?;
    Ok(SigningKey::from_bytes(&seed))
}

/// Whether a failed call means "nothing left to do for this deposit" rather than "retry".
fn is_settled_error(message: &str) -> bool {
    abort_code(message).is_some_and(is_settled_abort)
}

#[allow(clippy::too_many_arguments)]
pub async fn monitor_aptos_vault_ingress(
    rpc_url: String,
    bridge_contract: String,
    ace_rpc_url: String,
    relayer_private_key: String,
    relayer_id: String,
    max_deposit_per_tx: u128,
    poll_interval_secs: u64,
) -> Result<()> {
    let vault = parse_address(&bridge_contract)
        .ok_or_else(|| RelayerError::ConfigError(format!("invalid Aptos vault address {bridge_contract:?}")))?;
    let client = AptosVaultClient::new(rpc_url, vault);
    let payer = signing_key_from_env()?;
    let submitter = DepositSubmitter::new(ace_rpc_url.clone(), relayer_private_key, relayer_id, max_deposit_per_tx);
    let checkpoint_path = std::env::var("ACE_DEFI_RELAYER_CHECKPOINT_FILE")
        .unwrap_or_else(|_| "ace-defi-relayer-checkpoints.json".to_string());
    let mut store = CheckpointStore::load(checkpoint_path)?;
    let mut checkpoint = store.chain(CHAIN);

    info!(
        vault = address_hex(&vault),
        payer = address_hex(&account_address(&payer.verifying_key().to_bytes())),
        "Started Aptos L2 ingress against ace_aptos_vault"
    );
    loop {
        run_round(&client, &payer, &submitter, &ace_rpc_url, &mut store, &mut checkpoint).await.report();
        tokio::time::sleep(std::time::Duration::from_secs(poll_interval_secs)).await;
    }
}

/// One ingress round. Every step runs and records its real failures, and the cursor is written before the round is
/// reported.
async fn run_round(
    client: &AptosVaultClient,
    payer: &SigningKey,
    submitter: &DepositSubmitter,
    ace_rpc_url: &str,
    store: &mut CheckpointStore,
    checkpoint: &mut ChainCheckpoint,
) -> Round {
    let mut round = Round::new(CHAIN);
    let events = drive_events(client, payer, submitter, checkpoint, &mut round).await;
    round.check("deposit events", events);
    round.check("commit", commit_latest(client, payer, ace_rpc_url).await);
    let minted = mark_minted_pending(client, payer, ace_rpc_url, checkpoint, &mut round).await;
    round.check("mark_minted", minted);
    round.check("checkpoint write", store.set_chain(CHAIN, checkpoint.clone()));
    round
}

/// Pool new locks and submit pooled ones to ACE, advancing each cursor only past events that are done.
pub(crate) async fn drive_events(
    client: &AptosVaultClient,
    payer: &SigningKey,
    submitter: &DepositSubmitter,
    checkpoint: &mut ChainCheckpoint,
    round: &mut Round,
) -> Result<()> {
    // A failed pool holds the deposit cursor and fails the round; the pooled deposits are still driven this round.
    // Each page is handled before the next one is read, so a long backlog is never held in memory first.
    'deposits: loop {
        let page = client.events("deposit_events", checkpoint.last_scanned_block, EVENT_PAGE).await?;
        let full = page.len() as u64 == EVENT_PAGE;
        for event in page {
            let Some(lock) = LockEvent::parse(&event.data) else {
                return Err(RelayerError::RpcError(format!("unreadable DepositEvent #{}", event.sequence_number)));
            };
            let deposit = deposit_event(&lock, &client.vault, event.version);
            let pool_key = format!("pool:{}", deposit.deposit_id);
            let done = checkpoint.processed_deposits.contains(&pool_key)
                || checkpoint.processed_deposits.contains(&deposit.deposit_id)
                || skip_rejected_deposit(submitter, &deposit, checkpoint);
            if !done {
                match client.send(payer, &pool_call(&client.vault, &lock.deposit_id)).await {
                    Ok(tx) => {
                        info!(deposit_id = deposit.deposit_id, tx = address_hex(&tx), "Pooled Aptos deposit (ACE will mint only after this)");
                        checkpoint.processed_deposits.insert(pool_key);
                    }
                    Err(e) if is_settled_error(&e.to_string()) => {
                        info!(deposit_id = deposit.deposit_id, "pool skipped: {e}");
                        checkpoint.processed_deposits.insert(pool_key);
                    }
                    Err(e) => {
                        round.fail(&format!("pool {}", deposit.deposit_id), e);
                        break 'deposits;
                    }
                }
            }
            checkpoint.last_scanned_block = event.sequence_number + 1;
        }
        if !full {
            break;
        }
    }

    // Every pooled deposit is driven each round, so one awaiting its mint does not hold back the ones after it; the
    // cursor stays at the first deposit that is not done.
    let mut done_so_far = true;
    let mut next = checkpoint.pooled_cursor;
    loop {
        let page = client.events("pooled_events", next, EVENT_PAGE).await?;
        let full = page.len() as u64 == EVENT_PAGE;
        for event in page {
            next = event.sequence_number + 1;
            let Some(lock) = LockEvent::parse(&event.data) else {
                return Err(RelayerError::RpcError(format!("unreadable PooledEvent #{}", event.sequence_number)));
            };
            let deposit = deposit_event(&lock, &client.vault, event.version);
            let done = checkpoint.processed_deposits.contains(&deposit.deposit_id)
                || skip_rejected_deposit(submitter, &deposit, checkpoint)
                || {
                    let driven = drive_pooled_deposit(submitter, &deposit, client.vault_state().await?.unbond_delay, checkpoint).await;
                    round.step(&format!("pooled deposit {}", deposit.deposit_id), driven).is_some()
                };
            done_so_far &= done;
            if done_so_far {
                checkpoint.pooled_cursor = event.sequence_number + 1;
            }
        }
        if !full {
            break;
        }
    }
    Ok(())
}

/// Commit the newest ACE certificate for destination `aptos`, if the vault is live and the certificate is newer.
async fn commit_latest(client: &AptosVaultClient, payer: &SigningKey, ace_rpc_url: &str) -> Result<()> {
    let state = client.vault_state().await?;
    if state.frozen(client.chain_time().await?) {
        info!(chain = CHAIN, "ace_aptos_vault is frozen; skipping commit (escape path is live)");
        return Ok(());
    }
    let Some(cert) = fetch_phase_b_certificate(ace_rpc_url, CHAIN).await? else {
        return Ok(());
    };
    if state.last_commit_at != 0 && cert.height <= state.last_commit_height {
        return Ok(());
    }
    commit_certificate(client, payer, &state, &cert).await
}

/// Commit an ACE certificate, signed by a quorum picked from its attestations.
pub(crate) async fn commit_certificate(
    client: &AptosVaultClient,
    payer: &SigningKey,
    state: &crate::aptos_vault::VaultState,
    cert: &ace_runtime::types::finality::PhaseBFinalityCertificate,
) -> Result<()> {
    let aptos_cert = AptosCertificate {
        epoch: cert.epoch,
        height: cert.height,
        block_hash: cert.block_hash,
        state_root: cert.state_root,
        withdrawals_root: cert.withdrawals_root,
        deposits_root: cert.deposits_root,
        ace_timestamp_ms: cert.ace_timestamp_ms,
    };
    let votes: Vec<([u8; 32], [u8; 64])> = cert
        .attestations
        .iter()
        .filter_map(|a| Some((a.voter, <[u8; 64]>::try_from(a.signature.as_slice()).ok()?)))
        .collect();
    let attestations = select_attestations(state, &client.vault_id().await?, &aptos_cert, &votes)?;
    let tx = client.send(payer, &commit_call(&client.vault, &aptos_cert, &attestations)).await?;
    info!(tx = address_hex(&tx), height = cert.height, signatures = attestations.len(), "Committed ace_aptos_vault header");
    Ok(())
}

async fn mark_minted_pending(
    client: &AptosVaultClient,
    payer: &SigningKey,
    ace_rpc_url: &str,
    checkpoint: &mut ChainCheckpoint,
    round: &mut Round,
) -> Result<()> {
    let state = client.vault_state().await?;
    if state.last_commit_at == 0 {
        return Ok(());
    }
    let root = format!("0x{}", hex::encode(state.last_deposits_root));
    let pending: Vec<String> = checkpoint
        .processed_deposits
        .iter()
        .filter(|id| !id.starts_with("pool:") && !id.starts_with("minted:") && !id.starts_with("skip:"))
        .cloned()
        .collect();
    for deposit_id in pending {
        let minted_key = format!("minted:{deposit_id}");
        if checkpoint.processed_deposits.contains(&minted_key) {
            continue;
        }
        let Some(proof) = fetch_deposit_mint_proof(ace_rpc_url, &deposit_id, Some(&root)).await? else {
            continue;
        };
        let id = parse_deposit_id_bytes(&deposit_id)?;
        let siblings = proof
            .deposit
            .proof
            .iter()
            .map(|node| crate::phase_b::parse_bytes32(node))
            .collect::<Result<Vec<[u8; 32]>>>()?;
        match client.send(payer, &mark_minted_call(&client.vault, &id, &siblings)).await {
            Ok(tx) => {
                info!(deposit_id, tx = address_hex(&tx), "mark_minted closed the Aptos unbond window");
                checkpoint.processed_deposits.insert(minted_key);
            }
            Err(e) if is_settled_error(&e.to_string()) => {
                checkpoint.processed_deposits.insert(minted_key);
            }
            Err(e) => round.fail(&format!("mark_minted {deposit_id}"), e),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn an_aptos_lock_maps_to_a_32_byte_ace_deposit() {
        let vault = [9u8; 32];
        let event = LockEvent {
            deposit_id: [1; 32],
            intent_id: [2; 32],
            user: [3; 32],
            token: [4; 32],
            amount: 5_000_000,
            ace_recipient: [6; 32],
            timestamp: 10,
            nonce: 3,
        };
        let deposit = deposit_event(&event, &vault, 77);
        assert_eq!(deposit.source_chain, "aptos");
        assert_eq!(deposit.token, format!("0x{}", "04".repeat(32)));
        assert_eq!(deposit.source_sender, format!("0x{}", "03".repeat(32)));
        assert_eq!(deposit.source_contract, format!("0x{}", "09".repeat(32)));
        // The 32-byte Aptos addresses pass the local ACE deposit check.
        crate::signing::validate_deposit_event(&deposit).unwrap();
    }

    /// Serves the Aptos REST calls and the ACE JSON-RPC calls `drive_events` makes, answering by path and method so
    /// the answers do not depend on call order; returns the URL and the ACE methods called.
    fn aptos_and_ace_stub(deposits: serde_json::Value, pooled: serde_json::Value, vault: serde_json::Value) -> (String, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
        aptos_and_ace_stub_with(deposits, pooled, vault, json!({}))
    }

    /// As `aptos_and_ace_stub`, with `ace` mapping further ACE methods to their results; a result of the form
    /// `{"error": ...}` is answered as that JSON-RPC error.
    fn aptos_and_ace_stub_with(
        deposits: serde_json::Value,
        pooled: serde_json::Value,
        vault: serde_json::Value,
        ace: serde_json::Value,
    ) -> (String, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let methods = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen = methods.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let mut stream = stream.unwrap();
                let mut request = vec![];
                let mut buf = [0; 8192];
                let body = loop {
                    let n = stream.read(&mut buf).unwrap();
                    request.extend_from_slice(&buf[..n]);
                    let Some(end) = request.windows(4).position(|x| x == b"\r\n\r\n") else { continue };
                    let head = String::from_utf8_lossy(&request[..end]).to_ascii_lowercase();
                    let len: usize = head
                        .lines()
                        .find_map(|line| line.strip_prefix("content-length:").map(|v| v.trim().parse().unwrap()))
                        .unwrap_or(0);
                    if request.len() >= end + 4 + len {
                        break request[end + 4..end + 4 + len].to_vec();
                    }
                };
                let line = String::from_utf8_lossy(&request).lines().next().unwrap_or("").to_string();
                let path = line.split_whitespace().nth(1).unwrap_or("");
                let answer = if line.starts_with("GET") && path == "/" {
                    json!({"ledger_timestamp": "1000000000"})
                } else if path.contains("/deposit_events") {
                    seen.lock().unwrap().push(path.to_string());
                    deposits.clone()
                } else if path.contains("/pooled_events") {
                    pooled.clone()
                } else if path.contains("/resource/") {
                    json!({"data": vault})
                } else {
                    let call: serde_json::Value = serde_json::from_slice(&body).unwrap();
                    let method = call["method"].as_str().unwrap_or("").to_string();
                    seen.lock().unwrap().push(method.clone());
                    let result = match (ace.get(&method), method.as_str()) {
                        (Some(result), _) => result.clone(),
                        (None, "eth_chainId") => json!(format!("{:#x}", 122_766)),
                        (None, "ace_submitDeposit") => json!("0xace"),
                        (None, _) => serde_json::Value::Null,
                    };
                    match result.as_object().filter(|o| o.len() == 1).and_then(|o| o.get("error")) {
                        Some(error) => json!({"jsonrpc": "2.0", "id": 1, "error": error}),
                        None => json!({"jsonrpc": "2.0", "id": 1, "result": result}),
                    }
                }
                .to_string();
                let _ = write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    answer.len(),
                    answer
                );
            }
        });
        (url, methods)
    }

    /// A vault with no commit yet whose escape delay has passed, so a round commits nothing.
    fn vault_resource() -> serde_json::Value {
        json!({
            "ace_chain_id": "122766", "ace_genesis_hash": format!("0x{}", "6e".repeat(32)),
            "destination_domain": format!("0x{}", "11".repeat(32)),
            "unbond_delay": "7200", "escape_delay": "86400", "deployed_at": "1000", "epoch": "1", "quorum_bps": "6667",
            "total_stake": "10",
            "validators": [{"ace_id": format!("0x{}", "a0".repeat(32)), "attestor": format!("0x{}", "b0".repeat(32)), "stake": "10"}],
            "last_commit_at": "0", "last_commit_height": "0",
            "last_withdrawals_root": format!("0x{}", "00".repeat(32)), "last_deposits_root": format!("0x{}", "00".repeat(32)),
        })
    }

    /// Only the Solana loop reported to /health, so a relayer serving Aptos alone was never healthy.
    #[tokio::test]
    async fn the_aptos_loop_reports_its_rounds_to_health() {
        let (url, _) = aptos_and_ace_stub(json!([]), json!([]), vault_resource());
        let dir = std::env::temp_dir().join(format!("aptos-ingress-health-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::env::set_var("ACE_DEFI_RELAYER_CHECKPOINT_FILE", dir.join("checkpoints.json"));
        std::env::set_var("ACE_DEFI_EGRESS_PRIVATE_KEY_APTOS", hex::encode([5u8; 32]));
        let task = tokio::spawn(monitor_aptos_vault_ingress(
            url.clone(),
            format!("0x{}", "09".repeat(32)),
            url,
            hex::encode([7u8; 32]),
            "relayer".into(),
            u128::MAX,
            3600,
        ));
        let mut reported = false;
        for _ in 0..100 {
            if crate::health::ticked_ok(CHAIN) {
                reported = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        task.abort();
        let _ = std::fs::remove_dir_all(&dir);
        assert!(reported, "an Aptos round that succeeded is reported as a healthy tick");
    }

    /// A pooled deposit still waiting for its ACE mint used to end the round, so the deposits pooled after it
    /// were first submitted one per round at best.
    #[tokio::test]
    async fn every_pooled_deposit_is_driven_and_the_cursor_stops_at_the_first_not_done() {
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
        let lock = |id: u8| {
            json!({
                "deposit_id": format!("0x{}", hex::encode([id; 32])), "intent_id": format!("0x{}", "02".repeat(32)),
                "user": "0xd1", "token": format!("0x{}", "47".repeat(32)), "amount": "25000000",
                "ace_recipient": format!("0x{}", "ac".repeat(32)), "timestamp": now.to_string(), "nonce": id.to_string(),
            })
        };
        let pooled = json!([
            {"sequence_number": "0", "version": "10", "data": lock(1)},
            {"sequence_number": "1", "version": "11", "data": lock(2)},
            {"sequence_number": "2", "version": "12", "data": lock(3)},
        ]);
        let (url, methods) = aptos_and_ace_stub(json!([]), pooled, vault_resource());
        let client = AptosVaultClient::new(url.clone(), [9; 32]);
        let submitter = DepositSubmitter::new(url, hex::encode([7u8; 32]), "relayer".into(), u128::MAX);
        // Pooled deposits are submitted, which signs for the ACE chain id.
        submitter.ace_chain_id.set(122_766).unwrap();
        let mut checkpoint = ChainCheckpoint::default();
        checkpoint.processed_deposits.insert(format!("0x{}", hex::encode([1u8; 32])));

        let mut round = Round::new(CHAIN);
        drive_events(&client, &SigningKey::from_bytes(&[5; 32]), &submitter, &mut checkpoint, &mut round).await.unwrap();
        assert!(round.errors().is_empty());

        let lookups = methods.lock().unwrap().iter().filter(|m| *m == "ace_getPhaseBDepositProof").count();
        assert_eq!(lookups, 2, "both deposits awaiting a mint are driven this round");
        assert_eq!(checkpoint.pooled_cursor, 1, "the cursor passes the minted deposit and stops at the first pending one");
    }

    /// A pool that keeps failing used to end the round as a success, so /health stayed green while
    /// deposits stalled. The cursor still holds and the pooled deposits are still driven, but the round fails.
    #[tokio::test]
    async fn a_failed_pool_fails_the_round_after_driving_the_pooled_deposits() {
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
        let lock = |id: u8| {
            json!({
                "deposit_id": format!("0x{}", hex::encode([id; 32])), "intent_id": format!("0x{}", "02".repeat(32)),
                "user": "0xd1", "token": format!("0x{}", "47".repeat(32)), "amount": "25000000",
                "ace_recipient": format!("0x{}", "ac".repeat(32)), "timestamp": now.to_string(), "nonce": id.to_string(),
            })
        };
        // The stub's ledger info has no chain id or sequence number, so sending the pool call fails.
        let deposits = json!([{"sequence_number": "0", "version": "9", "data": lock(4)}]);
        let pooled = json!([{"sequence_number": "0", "version": "10", "data": lock(5)}]);
        let (url, methods) = aptos_and_ace_stub(deposits, pooled, vault_resource());
        let client = AptosVaultClient::new(url.clone(), [9; 32]);
        let submitter = DepositSubmitter::new(url, hex::encode([7u8; 32]), "relayer".into(), u128::MAX);
        // Pooled deposits are submitted, which signs for the ACE chain id.
        submitter.ace_chain_id.set(122_766).unwrap();
        let mut checkpoint = ChainCheckpoint::default();

        let mut round = Round::new(CHAIN);
        drive_events(&client, &SigningKey::from_bytes(&[5; 32]), &submitter, &mut checkpoint, &mut round).await.unwrap();

        assert_eq!(round.errors().len(), 1, "the failed pool is reported");
        assert_eq!(checkpoint.last_scanned_block, 0, "the deposit cursor holds at the failed pool");
        let lookups = methods.lock().unwrap().iter().filter(|m| *m == "ace_getPhaseBDepositProof").count();
        assert_eq!(lookups, 1, "the pooled deposit is still driven this round");
    }

    /// The deposit stream used to be read to its end before the first deposit was handled, so a long backlog
    /// was fetched and held in full every round. Now a page is handled before the next one is read: here the first
    /// deposit's pool fails, so the round reads no further page.
    #[tokio::test]
    async fn a_deposit_page_is_handled_before_the_next_page_is_read() {
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
        let lock = |id: u8| {
            json!({
                "deposit_id": format!("0x{}", hex::encode([id; 32])), "intent_id": format!("0x{}", "02".repeat(32)),
                "user": "0xd1", "token": format!("0x{}", "47".repeat(32)), "amount": "25000000",
                "ace_recipient": format!("0x{}", "ac".repeat(32)), "timestamp": now.to_string(), "nonce": id.to_string(),
            })
        };
        // A full page; the stub would answer a second read with the same rows, which is not the next page.
        let deposits: Vec<_> = (0..EVENT_PAGE)
            .map(|i| json!({"sequence_number": i.to_string(), "version": (100 + i).to_string(), "data": lock(i as u8 + 1)}))
            .collect();
        let pooled = json!([{"sequence_number": "0", "version": "300", "data": lock(200)}]);
        let (url, methods) = aptos_and_ace_stub(json!(deposits), pooled, vault_resource());
        let client = AptosVaultClient::new(url.clone(), [9; 32]);
        let submitter = DepositSubmitter::new(url, hex::encode([7u8; 32]), "relayer".into(), u128::MAX);
        let mut checkpoint = ChainCheckpoint::default();

        let mut round = Round::new(CHAIN);
        drive_events(&client, &SigningKey::from_bytes(&[5; 32]), &submitter, &mut checkpoint, &mut round).await.unwrap();

        assert!(round.errors()[0].contains("ledger"), "the round fails on the pool, not on a page read");
        let seen = methods.lock().unwrap().clone();
        assert_eq!(seen.iter().filter(|m| m.contains("/deposit_events")).count(), 1, "one deposit page is read");
        assert_eq!(seen.iter().filter(|m| *m == "ace_getPhaseBDepositProof").count(), 1, "the pooled deposit is driven");
    }

    /// Runs one round against `url` with the checkpoint store at `path`.
    async fn one_round(url: &str, path: std::path::PathBuf, checkpoint: &mut ChainCheckpoint) -> Round {
        let client = AptosVaultClient::new(url.to_string(), [9; 32]);
        let submitter = DepositSubmitter::new(url.to_string(), hex::encode([7u8; 32]), "relayer".into(), u128::MAX);
        let mut store = CheckpointStore::load(path).unwrap();
        run_round(&client, &SigningKey::from_bytes(&[5; 32]), &submitter, url, &mut store, checkpoint).await
    }

    fn round_dir(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("aptos-round-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// A failed first certificate commit was only logged, and with no certificate on the vault the
    /// mark_minted step returned early, so the round reported success. The stub's ledger info has no chain id, so
    /// the commit fails.
    #[tokio::test]
    async fn a_failed_first_commit_fails_the_round() {
        let validator = SigningKey::from_bytes(&[0xA1; 32]);
        let mut vault = vault_resource();
        vault["validators"][0]["attestor"] = json!(format!("0x{}", hex::encode(validator.verifying_key().to_bytes())));
        let state = crate::aptos_vault::VaultState::parse(&vault).unwrap();
        let header = ace_defi::phase_b_egress::phase_b_header_digest_for_destination(
            state.ace_chain_id, &state.destination_domain, 1, 5, &[1; 32], &[2; 32], &[3; 32], &[4; 32],
            &ace_defi::PhaseBVaultBinding::default(),
        );
        let voter = [0xa0u8; 32];
        let signature = ed25519_dalek::Signer::sign(&validator, &ace_defi::phase_b_egress::phase_b_attestation_digest(&header, &voter));
        let cert = ace_runtime::types::finality::PhaseBFinalityCertificate {
            ace_chain_id: state.ace_chain_id,
            destination_domain: state.destination_domain,
            epoch: 1,
            height: 5,
            block_hash: [1; 32],
            state_root: [2; 32],
            withdrawals_root: [3; 32],
            scheme: ace_runtime::types::finality::PhaseBSigScheme::Ed25519,
            validators: vec![],
            attestations: vec![ace_runtime::types::finality::PhaseBFinalityAttestation {
                voter,
                signature: signature.to_bytes().to_vec(),
            }],
            deposits_root: [4; 32],
            ace_genesis_hash: [0u8; 32],
            vault_id: [0u8; 32],
            ace_timestamp_ms: 0,
        };
        let ace = json!({"ace_getPhaseBFinalityCertificate": serde_json::to_value(&cert).unwrap()});
        let (url, _) = aptos_and_ace_stub_with(json!([]), json!([]), vault, ace);
        let dir = round_dir("commit");

        let round = one_round(&url, dir.join("checkpoints.json"), &mut ChainCheckpoint::default()).await;

        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(round.errors().len(), 1, "{:?}", round.errors());
        assert!(round.errors()[0].starts_with("commit: ") && round.errors()[0].contains("chain id"), "{:?}", round.errors());
    }

    /// A mark_minted that could not be sent was only logged, so the round reported success.
    #[tokio::test]
    async fn a_failed_mark_minted_fails_the_round() {
        let mut vault = vault_resource();
        vault["last_commit_at"] = json!("900");
        let proof = json!({
            "statement": {
                "aceChainId": 122766, "destination": "aptos", "destinationDomain": "0x", "height": 5, "blockHash": "0x",
                "stateRoot": "0x", "withdrawalsRoot": "0x", "leafCount": 0, "finality": "final",
            },
            "deposit": {
                "depositId": format!("0x{}", "01".repeat(32)), "destination": "aptos", "destinationDomain": "0x",
                "token": "0x", "depositor": "0x", "aceRecipient": "0x", "amount": "1", "leaf": "0x", "proof": [],
                "depositsRoot": "0x", "treeDepth": 0,
            },
        });
        let (url, _) = aptos_and_ace_stub_with(json!([]), json!([]), vault, json!({"ace_getPhaseBDepositProof": proof}));
        let dir = round_dir("mark-minted");
        let mut checkpoint = ChainCheckpoint::default();
        checkpoint.processed_deposits.insert(format!("0x{}", "01".repeat(32)));

        let round = one_round(&url, dir.join("checkpoints.json"), &mut checkpoint).await;

        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(round.errors().len(), 1, "{:?}", round.errors());
        assert!(round.errors()[0].starts_with("mark_minted 0x01"), "{:?}", round.errors());
        assert!(!checkpoint.processed_deposits.contains(&format!("minted:0x{}", "01".repeat(32))));
    }

    /// The cursor was written after the heartbeat and a failed write was only logged. The write is now
    /// part of the round, and the next round whose write succeeds is healthy again.
    #[tokio::test]
    async fn a_failed_cursor_write_fails_the_round() {
        let (url, _) = aptos_and_ace_stub(json!([]), json!([]), vault_resource());
        let dir = round_dir("cursor");
        // The store's parent directory is a regular file, so the write fails.
        let blocker = dir.join("not-a-directory");
        std::fs::write(&blocker, b"").unwrap();
        let mut checkpoint = ChainCheckpoint::default();

        let failed = one_round(&url, blocker.join("checkpoints.json"), &mut checkpoint).await;
        let recovered = one_round(&url, dir.join("checkpoints.json"), &mut checkpoint).await;

        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(failed.errors().len(), 1, "{:?}", failed.errors());
        assert!(failed.errors()[0].starts_with("checkpoint write: "), "{:?}", failed.errors());
        assert!(recovered.errors().is_empty(), "{:?}", recovered.errors());
    }

    /// A failed proof lookup or ACE submission for a pooled deposit was only logged and the round
    /// reported healthy. Several routes run their rounds together: the route whose proof lookup fails reports the
    /// failure, while a route whose resubmission ACE refuses as a duplicate still in its mempool is only waiting and
    /// a route whose deposit is minted report healthy rounds.
    #[tokio::test]
    async fn one_route_failure_is_reported_while_the_other_routes_stay_healthy() {
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
        let pooled = json!([{"sequence_number": "0", "version": "10", "data": {
            "deposit_id": format!("0x{}", hex::encode([1u8; 32])), "intent_id": format!("0x{}", "02".repeat(32)),
            "user": "0xd1", "token": format!("0x{}", "47".repeat(32)), "amount": "25000000",
            "ace_recipient": format!("0x{}", "ac".repeat(32)), "timestamp": now.to_string(), "nonce": "1",
        }}]);
        let proof = json!({
            "statement": {
                "aceChainId": 122766, "destination": "aptos", "destinationDomain": "0x", "height": 5, "blockHash": "0x",
                "stateRoot": "0x", "withdrawalsRoot": "0x", "leafCount": 0, "finality": "final",
            },
            "deposit": {
                "depositId": format!("0x{}", "01".repeat(32)), "destination": "aptos", "destinationDomain": "0x",
                "token": "0x", "depositor": "0x", "aceRecipient": "0x", "amount": "1", "leaf": "0x", "proof": [],
                "depositsRoot": "0x", "treeDepth": 0,
            },
        });
        let route = |name: &'static str, ace: serde_json::Value| {
            let (url, _) = aptos_and_ace_stub_with(json!([]), pooled.clone(), vault_resource(), ace);
            async move {
                let client = AptosVaultClient::new(url.clone(), [9; 32]);
                let submitter = DepositSubmitter::new(url, hex::encode([7u8; 32]), "relayer".into(), u128::MAX);
                // Pooled deposits are submitted, which signs for the ACE chain id.
                submitter.ace_chain_id.set(122_766).unwrap();
                let mut checkpoint = ChainCheckpoint::default();
                let mut round = Round::new(name);
                drive_events(&client, &SigningKey::from_bytes(&[5; 32]), &submitter, &mut checkpoint, &mut round).await.unwrap();
                (round, checkpoint)
            }
        };
        let ((failing, failing_cp), (waiting, waiting_cp), (minted, minted_cp)) = tokio::join!(
            route("route-112-proof-lookup-fails", json!({"ace_getPhaseBDepositProof": {"error": {"code": -32603, "message": "state unavailable"}}})),
            route("route-112-duplicate-submission", json!({"ace_submitDeposit": {"error": {"code": -32602, "message": "invalid parameter: duplicate transaction: 00"}}})),
            route("route-112-minted", json!({"ace_getPhaseBDepositProof": proof})),
        );

        assert_eq!(failing.errors().len(), 1, "{:?}", failing.errors());
        assert!(failing.errors()[0].starts_with("pooled deposit 0x01") && failing.errors()[0].contains("state unavailable"), "{:?}", failing.errors());
        assert!(waiting.errors().is_empty(), "a duplicate submission is waiting, not a failure: {:?}", waiting.errors());
        assert!(minted.errors().is_empty(), "{:?}", minted.errors());
        assert_eq!((failing_cp.pooled_cursor, waiting_cp.pooled_cursor, minted_cp.pooled_cursor), (0, 0, 1));
        for round in [failing, waiting, minted] {
            round.report();
        }
        assert!(!crate::health::ticked_ok("route-112-proof-lookup-fails"));
        assert!(crate::health::ticked_ok("route-112-duplicate-submission"));
        assert!(crate::health::ticked_ok("route-112-minted"));
    }

    #[test]
    fn settled_errors_are_recognised_by_abort_code() {
        assert!(is_settled_error("transaction would fail: Move abort in 0xcafe::ace_aptos_vault: E_HATCH_OPEN(0x11): x"));
        assert!(!is_settled_error("transaction would fail: Move abort in 0xcafe::ace_aptos_vault: E_BAD_QUORUM(0x1a): x"));
        assert!(!is_settled_error("connection refused"));
    }
}
