//! Ingress monitoring: External chains → ACE Chain
//!
//! This module monitors external chains for deposit events and submits
//! signed attestations to ACE Chain for minting wrapped tokens.

use crate::error::Result;
use crate::health::{Round, Step};
use crate::signing::sign_ace_deposit;
use crate::storage::{ChainCheckpoint, CheckpointStore};
use crate::types::DepositEvent;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use tracing::{debug, error, info, warn};

const DEPOSIT_EVENT_TOPIC: &str =
    "0x5f6a399085038de872c0b08617dbc6d54bb35693a302ec9209c89607de5bc2d5";

/// Monitors a single external chain for deposit events
pub struct ChainMonitor {
    pub chain_name: String,
    pub rpc_url: String,
    pub finality_blocks: u64,
    pub block_time_secs: u64,
    pub last_scanned_block: u64,
    pub processed_deposits: HashMap<String, bool>,
}

pub struct DepositScan {
    pub deposits: Vec<DepositEvent>,
    pub finalized_block: u64,
}

impl ChainMonitor {
    pub fn new(
        chain_name: String,
        rpc_url: String,
        finality_blocks: u64,
        block_time_secs: u64,
    ) -> Self {
        Self {
            chain_name,
            rpc_url,
            finality_blocks,
            block_time_secs,
            last_scanned_block: 0,
            processed_deposits: HashMap::new(),
        }
    }

    /// Scan for new deposits since last checkpoint
    pub async fn scan_for_deposits(&self, bridge_contract: &str) -> Result<DepositScan> {
        info!(
            "Scanning {} from block {} for deposits",
            self.chain_name, self.last_scanned_block
        );

        // Get current block number
        let current_block = self.get_current_block().await?;
        debug!("Current block on {}: {}", self.chain_name, current_block);

        // Calculate finalized block (current - finality_blocks)
        let finalized_block = if current_block > self.finality_blocks {
            current_block - self.finality_blocks
        } else {
            0
        };

        info!(
            "Finalized block on {}: {}",
            self.chain_name, finalized_block
        );

        // Only process blocks that have reached finality
        if self.last_scanned_block >= finalized_block {
            debug!("No new finalized blocks to scan on {}", self.chain_name);
            return Ok(DepositScan {
                deposits: vec![],
                finalized_block,
            });
        }

        let from_block = self.last_scanned_block.saturating_add(1);
        let deposits = if self.chain_name.eq_ignore_ascii_case("tron") {
            return Err(crate::error::RelayerError::ConfigError(
                "Tron L2 ingress must use monitor_tron_ingress, not eth_getLogs".into(),
            ));
        } else {
            self.fetch_deposit_events(bridge_contract, from_block, finalized_block)
                .await?
        };

        Ok(DepositScan {
            deposits,
            finalized_block,
        })
    }

    /// Fetch EVM-compatible deposit events via `eth_getLogs`.
    async fn fetch_deposit_events(
        &self,
        bridge_contract: &str,
        from_block: u64,
        to_block: u64,
    ) -> Result<Vec<DepositEvent>> {
        let params = json!([{
            "address": bridge_contract,
            "fromBlock": hex_quantity(from_block),
            "toBlock": hex_quantity(to_block),
            "topics": [DEPOSIT_EVENT_TOPIC],
        }]);
        let logs = self
            .json_rpc("eth_getLogs", params)
            .await?
            .as_array()
            .cloned()
            .ok_or_else(|| {
                crate::error::RelayerError::RpcError("eth_getLogs returned non-array".into())
            })?;

        logs.into_iter()
            .map(|log| self.decode_deposit_log(log))
            .collect()
    }

    /// Get current block number from RPC
    async fn get_current_block(&self) -> Result<u64> {
        if std::env::var("ACE_DEFI_RELAYER_ALLOW_MOCK_RPC").as_deref() == Ok("1") {
            return match self.chain_name.as_str() {
                "ethereum" => Ok(19_000_000),
                "bsc" => Ok(35_000_000),
                _ => Ok(0),
            };
        }

        let value = self.json_rpc("eth_blockNumber", json!([])).await?;
        let block_hex = value.as_str().ok_or_else(|| {
            crate::error::RelayerError::RpcError("eth_blockNumber returned non-string".into())
        })?;
        parse_hex_u64(block_hex, "block number")
    }

    /// Mark a deposit as processed (idempotency)
    pub fn mark_processed(&mut self, deposit_id: &str) {
        self.processed_deposits.insert(deposit_id.to_string(), true);
        debug!(
            "Marked deposit {} as processed on {}",
            deposit_id, self.chain_name
        );
    }

    /// Check if deposit was already processed
    pub fn is_processed(&self, deposit_id: &str) -> bool {
        self.processed_deposits.contains_key(deposit_id)
    }

    pub fn advance_checkpoint(&mut self, finalized_block: u64) {
        self.last_scanned_block = self.last_scanned_block.max(finalized_block);
    }

    pub fn restore_checkpoint(&mut self, checkpoint: ChainCheckpoint) {
        self.last_scanned_block = checkpoint.last_scanned_block;
        self.processed_deposits = checkpoint
            .processed_deposits
            .into_iter()
            .map(|deposit_id| (deposit_id, true))
            .collect();
    }

    pub fn checkpoint(&self) -> ChainCheckpoint {
        ChainCheckpoint {
            last_scanned_block: self.last_scanned_block,
            processed_deposits: self.processed_deposits.keys().cloned().collect(),
            last_tron_deposits_root: None,
            pooled_cursor: 0,
            awaiting_mint: Default::default(),
        }
    }

    async fn json_rpc(&self, method: &str, params: Value) -> Result<Value> {
        let response = crate::http_client()
            .post(&self.rpc_url)
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 1u64,
                "method": method,
                "params": params,
            }))
            .send()
            .await
            .map_err(|e| crate::error::RelayerError::RpcError(e.to_string()))?;

        let value: Value = response
            .json()
            .await
            .map_err(|e| crate::error::RelayerError::RpcError(e.to_string()))?;
        if let Some(error) = value.get("error") {
            return Err(crate::error::RelayerError::RpcError(format!(
                "{method} failed: {error}"
            )));
        }
        value.get("result").cloned().ok_or_else(|| {
            crate::error::RelayerError::RpcError(format!("{method} response missing result"))
        })
    }

    fn decode_deposit_log(&self, log: Value) -> Result<DepositEvent> {
        let topics = log
            .get("topics")
            .and_then(Value::as_array)
            .ok_or_else(|| crate::error::RelayerError::RpcError("log missing topics".into()))?;
        if topics.len() < 4 {
            return Err(crate::error::RelayerError::RpcError(
                "Deposit log has fewer than 4 topics".into(),
            ));
        }

        let deposit_id = topics[1]
            .as_str()
            .ok_or_else(|| crate::error::RelayerError::RpcError("missing depositId topic".into()))?
            .to_string();
        let intent_id = topics[2]
            .as_str()
            .ok_or_else(|| crate::error::RelayerError::RpcError("missing intentId topic".into()))?
            .to_string();

        let data = log
            .get("data")
            .and_then(Value::as_str)
            .ok_or_else(|| crate::error::RelayerError::RpcError("log missing data".into()))?;
        let words = decode_words(data, 4)?;
        let token = format!("0x{}", hex::encode(&words[0][12..32]));
        let amount = word_to_u128(&words[1], "amount")?;
        let recipient = format!("0x{}", hex::encode(words[2]));
        let timestamp = word_to_u128(&words[3], "timestamp")?;

        let block_number = log
            .get("blockNumber")
            .and_then(Value::as_str)
            .map(|s| parse_hex_u64(s, "log blockNumber"))
            .transpose()?
            .unwrap_or_default();
        let tx_hash = log
            .get("transactionHash")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();

        Ok(DepositEvent {
            deposit_id,
            intent_id,
            source_chain: self.chain_name.clone(),
            token,
            amount,
            recipient,
            source_sender: topics
                .get(3)
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string(),
            source_chain_id: 0,
            source_contract: String::new(),
            source_nonce: 0,
            block_number,
            tx_hash,
            timestamp: u64::try_from(timestamp).map_err(|_| {
                crate::error::RelayerError::RpcError("timestamp exceeds u64".into())
            })?,
        })
    }
}

fn hex_quantity(value: u64) -> String {
    format!("0x{value:x}")
}

fn parse_hex_u64(value: &str, field: &str) -> Result<u64> {
    let trimmed = value.strip_prefix("0x").unwrap_or(value);
    u64::from_str_radix(trimmed, 16).map_err(|e| {
        crate::error::RelayerError::RpcError(format!("invalid {field} hex quantity: {e}"))
    })
}

fn decode_words(data: &str, expected_words: usize) -> Result<Vec<[u8; 32]>> {
    let bytes = hex::decode(data.strip_prefix("0x").unwrap_or(data))
        .map_err(|e| crate::error::RelayerError::RpcError(format!("invalid log data: {e}")))?;
    if bytes.len() < expected_words * 32 {
        return Err(crate::error::RelayerError::RpcError(format!(
            "log data too short: got {} bytes, need {}",
            bytes.len(),
            expected_words * 32
        )));
    }
    Ok(bytes
        .chunks_exact(32)
        .take(expected_words)
        .map(|chunk| {
            let mut word = [0u8; 32];
            word.copy_from_slice(chunk);
            word
        })
        .collect())
}

fn word_to_u128(word: &[u8; 32], field: &str) -> Result<u128> {
    if word[..16].iter().any(|b| *b != 0) {
        return Err(crate::error::RelayerError::RpcError(format!(
            "{field} exceeds u128"
        )));
    }
    let mut buf = [0u8; 16];
    buf.copy_from_slice(&word[16..32]);
    Ok(u128::from_be_bytes(buf))
}

/// Submitter for signed deposits to ACE Chain
pub struct DepositSubmitter {
    pub ace_rpc_url: String,
    pub relayer_private_key: String,
    pub relayer_id: String,
    pub max_deposit_per_tx: u128,
    /// The configured ACE network chain id, cached after the RPC consistency check.
    pub(crate) ace_chain_id: tokio::sync::OnceCell<u64>,
}

impl DepositSubmitter {
    pub fn new(
        ace_rpc_url: String,
        relayer_private_key: String,
        relayer_id: String,
        max_deposit_per_tx: u128,
    ) -> Self {
        Self {
            ace_rpc_url,
            relayer_private_key,
            relayer_id,
            max_deposit_per_tx,
            ace_chain_id: tokio::sync::OnceCell::new(),
        }
    }

    /// Trusted chain id of the ACE network this relayer submits to. The local
    /// configuration is authoritative; `eth_chainId` only proves that the RPC
    /// endpoint is connected to the intended network.
    async fn ace_chain_id(&self) -> Result<u64> {
        self.ace_chain_id
            .get_or_try_init(|| async {
                let configured = std::env::var("ACE_CHAIN_ID")
                    .map_err(|_| {
                        crate::error::RelayerError::ConfigError(
                            "Missing ACE_CHAIN_ID for deposit signature domain".into(),
                        )
                    })?
                    .parse::<u64>()
                    .map_err(|e| {
                        crate::error::RelayerError::ConfigError(format!(
                            "invalid ACE_CHAIN_ID: {e}"
                        ))
                    })?;
                if configured == 0 || configured > u64::from(u32::MAX) {
                    return Err(crate::error::RelayerError::ConfigError(
                        "ACE_CHAIN_ID must be in 1..=4294967295".into(),
                    ));
                }
                if std::env::var("ACE_DEFI_RELAYER_ALLOW_MOCK_RPC").as_deref() == Ok("1") {
                    return Ok(configured);
                }
                let response = crate::http_client()
                    .post(&self.ace_rpc_url)
                    .json(&json!({"jsonrpc": "2.0", "id": 1u64, "method": "eth_chainId", "params": []}))
                    .send()
                    .await
                    .map_err(|e| crate::error::RelayerError::AceError(e.to_string()))?;
                let value: Value = response
                    .json()
                    .await
                    .map_err(|e| crate::error::RelayerError::AceError(e.to_string()))?;
                let hex = value
                    .get("result")
                    .and_then(Value::as_str)
                    .ok_or_else(|| crate::error::RelayerError::AceError("eth_chainId returned no result".into()))?;
                let reported = u64::from_str_radix(hex.trim_start_matches("0x"), 16)
                    .map_err(|e| crate::error::RelayerError::AceError(format!("invalid eth_chainId: {e}")))?;
                if reported != configured {
                    return Err(crate::error::RelayerError::ConfigError(format!(
                        "ACE RPC chain id {reported} does not match configured ACE_CHAIN_ID {configured}"
                    )));
                }
                Ok(configured)
            })
            .await
            .copied()
    }

    /// Sign and submit a deposit to ACE Chain; ACE refuses to mint it after `mint_deadline` (unix seconds, 0 for none).
    /// Done once ACE admitted it; pending when ACE refuses it as a duplicate of a submission still in its mempool.
    pub async fn submit_deposit(&self, deposit: &DepositEvent, mint_deadline: u64) -> Step<String> {
        info!("Submitting deposit {} to ACE Chain", deposit.deposit_id);
        if let Err(e) = self.validate(deposit) {
            return Step::Failed(e);
        }

        // Sign using the exact ACE-side canonical deposit record format.
        let signed = match self.ace_chain_id().await.and_then(|chain_id| {
            sign_ace_deposit(deposit, &self.relayer_private_key, chain_id, mint_deadline)
        }) {
            Ok(signed) => signed,
            Err(e) => return Step::Failed(e),
        };
        debug!(
            deposit_id = hex::encode(signed.deposit.deposit_id),
            relayer = hex::encode(signed.relayer_pubkey),
            "Signed ACE deposit record"
        );

        // Submit to ACE Chain via RPC
        match self.send_to_ace(&signed).await {
            Ok(tx_hash) => {
                info!(
                    "Deposit {} submitted to ACE with tx {}",
                    deposit.deposit_id, tx_hash
                );
                Step::Done(tx_hash)
            }
            // The ACE mempool's `DuplicateTransaction` refusal: the same submission is already waiting there.
            Err(e) if e.to_string().contains("duplicate transaction") => Step::Pending,
            Err(e) => Step::Failed(e),
        }
    }

    /// Deterministic per-deposit checks: a deposit failing them fails every retry.
    pub fn validate(&self, deposit: &DepositEvent) -> Result<()> {
        if deposit.amount > self.max_deposit_per_tx {
            return Err(crate::error::RelayerError::DepositError(format!(
                "deposit {} exceeds max_deposit_per_tx {}",
                deposit.amount, self.max_deposit_per_tx
            )));
        }
        crate::signing::validate_deposit_event(deposit)
    }

    /// Send signed deposit to ACE Chain.
    async fn send_to_ace(&self, signed: &ace_defi::types::SignedDepositRecord) -> Result<String> {
        if std::env::var("ACE_DEFI_RELAYER_ALLOW_MOCK_RPC").as_deref() == Ok("1") {
            let mut hasher = Sha256::new();
            hasher.update(b"ace-defi-relayer:mock-submit:v1");
            hasher.update(signed.deposit.deposit_id);
            hasher.update(signed.relayer_pubkey);
            hasher.update(signed.relayer_signature);
            return Ok(format!("0x{}", hex::encode(hasher.finalize())));
        }

        let response = crate::http_client()
            .post(&self.ace_rpc_url)
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 1u64,
                "method": "ace_submitDeposit",
                "params": [signed],
            }))
            .send()
            .await
            .map_err(|e| crate::error::RelayerError::AceError(e.to_string()))?;
        let value: Value = response
            .json()
            .await
            .map_err(|e| crate::error::RelayerError::AceError(e.to_string()))?;
        if let Some(error) = value.get("error") {
            return Err(crate::error::RelayerError::AceError(format!(
                "ace_submitDeposit failed: {error}"
            )));
        }
        value
            .get("result")
            .and_then(Value::as_str)
            .map(str::to_string)
            .ok_or_else(|| {
                crate::error::RelayerError::AceError(
                    "ace_submitDeposit response missing string result".into(),
                )
            })
    }
}

/// Leave a vault deposit that fails [`DepositSubmitter::validate`] to the
/// depositor's `reclaim` (never pooled) or `unbond` (pooled) instead of holding
/// the scan cursor on it forever. Returns true when the deposit is skipped.
pub(crate) fn skip_rejected_deposit(
    submitter: &DepositSubmitter,
    deposit: &DepositEvent,
    checkpoint: &mut ChainCheckpoint,
) -> bool {
    let skip_key = format!("skip:{}", deposit.deposit_id);
    if checkpoint.processed_deposits.contains(&skip_key) {
        return true;
    }
    match submitter.validate(deposit) {
        Ok(()) => false,
        Err(e) => {
            warn!(
                deposit_id = deposit.deposit_id,
                "Skipping vault deposit ACE will never mint (depositor can reclaim/unbond): {e}"
            );
            checkpoint.processed_deposits.insert(skip_key);
            true
        }
    }
}

/// Drive one `Pooled` vault deposit (its event `timestamp` is the vault's `pooledAt`) to its ACE mint. Done when the
/// relayer is done with it: ACE has minted it (recorded for `markMinted`), or its signed mint deadline has passed, so
/// ACE will refuse it and the depositor can `unbond`. Otherwise it is (re)submitted and pending, and the caller holds
/// its cursor: mempool admission is not a mint, and a mint that fails on ACE is retried until the deadline. A failed
/// proof lookup or submission is a failure of the round.
pub(crate) async fn drive_pooled_deposit(
    submitter: &DepositSubmitter,
    deposit: &DepositEvent,
    unbond_delay: u64,
    checkpoint: &mut ChainCheckpoint,
) -> Step {
    match fetch_deposit_mint_proof(&submitter.ace_rpc_url, &deposit.deposit_id, None).await {
        Ok(Some(_)) => {
            checkpoint.processed_deposits.insert(deposit.deposit_id.clone());
            return Step::Done(());
        }
        Ok(None) => {}
        Err(e) => return Step::Failed(e),
    }
    // Half way to the vault's `unbond` time: the rest of the delay covers clock skew and a commit covering the mint.
    // `AceEvmVault.mintDeadline` uses the same value: its `unbond` requires an ACE block later than it.
    let deadline = deposit.timestamp.saturating_add(unbond_delay / 2);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    if now > deadline {
        error!(deposit_id = deposit.deposit_id, deadline, "ACE did not mint this pooled deposit by its deadline; the depositor can unbond it");
        return Step::Done(());
    }
    match submitter.submit_deposit(deposit, deadline).await {
        Step::Done(tx) => {
            info!(deposit_id = deposit.deposit_id, ace_tx = tx, deadline, "Submitted pooled vault deposit to ACE");
            crate::health::submitted();
            Step::Pending
        }
        Step::Pending => Step::Pending,
        Step::Failed(e) => Step::Failed(e),
    }
}

/// Record the scanned `Pooled` deposits that still need their ACE mint in the checkpoint's awaiting set, so the scan
/// cursor can move past them; [`drive_awaiting_mints`] drives them every round.
pub(crate) fn await_mints(pooled: Vec<DepositEvent>, submitter: &DepositSubmitter, checkpoint: &mut ChainCheckpoint) {
    for deposit in pooled {
        if checkpoint.processed_deposits.contains(&deposit.deposit_id)
            || skip_rejected_deposit(submitter, &deposit, checkpoint)
        {
            continue;
        }
        checkpoint.awaiting_mint.entry(deposit.deposit_id.clone()).or_insert(deposit);
    }
}

/// Drive every deposit in the checkpoint's awaiting set to its mint; a deposit leaves the set once
/// [`drive_pooled_deposit`] is done with it (minted, or past its mint deadline).
pub(crate) async fn drive_awaiting_mints(
    submitter: &DepositSubmitter,
    unbond_delay: u64,
    checkpoint: &mut ChainCheckpoint,
    round: &mut Round,
) {
    let awaiting: Vec<DepositEvent> = checkpoint.awaiting_mint.values().cloned().collect();
    for deposit in awaiting {
        let driven = drive_pooled_deposit(submitter, &deposit, unbond_delay, checkpoint).await;
        if round.step(&format!("pooled deposit {}", deposit.deposit_id), driven).is_some() {
            checkpoint.awaiting_mint.remove(&deposit.deposit_id);
        }
    }
}

/// Main ingress monitoring loop
pub async fn monitor_ingress(
    chain_name: String,
    rpc_url: String,
    bridge_contract: String,
    finality_blocks: u64,
    block_time_secs: u64,
    ace_rpc_url: String,
    relayer_private_key: String,
    relayer_id: String,
    max_deposit_per_tx: u128,
    poll_interval_secs: u64,
) -> Result<()> {
    if chain_name.eq_ignore_ascii_case("tron") {
        return monitor_tron_ingress(
            rpc_url,
            bridge_contract,
            finality_blocks,
            ace_rpc_url,
            relayer_private_key,
            relayer_id,
            max_deposit_per_tx,
            poll_interval_secs,
        )
        .await;
    }
    if chain_name.eq_ignore_ascii_case("aptos") {
        return crate::aptos_ingress::monitor_aptos_vault_ingress(
            rpc_url,
            bridge_contract,
            ace_rpc_url,
            relayer_private_key,
            relayer_id,
            max_deposit_per_tx,
            poll_interval_secs,
        )
        .await;
    }
    if chain_name.eq_ignore_ascii_case("solana") {
        return crate::solana_ingress::monitor_solana_vault_ingress(
            rpc_url,
            bridge_contract,
            ace_rpc_url,
            relayer_private_key,
            relayer_id,
            max_deposit_per_tx,
            poll_interval_secs,
        )
        .await;
    }
    if crate::evm_vault::evm_l2_vault_enabled(&chain_name) {
        return monitor_evm_vault_ingress(
            chain_name.to_ascii_lowercase(),
            rpc_url,
            bridge_contract,
            finality_blocks,
            ace_rpc_url,
            relayer_private_key,
            relayer_id,
            max_deposit_per_tx,
            poll_interval_secs,
        )
        .await;
    }
    let mut monitor = ChainMonitor::new(
        chain_name.clone(),
        rpc_url,
        finality_blocks,
        block_time_secs,
    );
    let checkpoint_path = std::env::var("ACE_DEFI_RELAYER_CHECKPOINT_FILE")
        .unwrap_or_else(|_| "ace-defi-relayer-checkpoints.json".to_string());
    let mut checkpoint_store = CheckpointStore::load(checkpoint_path)?;
    monitor.restore_checkpoint(checkpoint_store.chain(&chain_name));
    let submitter = DepositSubmitter::new(
        ace_rpc_url,
        relayer_private_key,
        relayer_id,
        max_deposit_per_tx,
    );

    info!("Started ingress monitoring for {}", chain_name);

    // One round per poll: every step records its real failures, and the cursor is written before the round is
    // reported.
    loop {
        let mut round = Round::new(&chain_name.to_ascii_lowercase());
        if let Some(scan) = round.check("deposit scan", monitor.scan_for_deposits(&bridge_contract).await) {
            let mut all_submitted = true;
            for deposit in scan.deposits {
                if !monitor.is_processed(&deposit.deposit_id) {
                    let submitted = submitter.submit_deposit(&deposit, 0).await;
                    if round.step(&format!("submit deposit {}", deposit.deposit_id), submitted).is_some() {
                        monitor.mark_processed(&deposit.deposit_id);
                        round.check("checkpoint write", checkpoint_store.set_chain(&chain_name, monitor.checkpoint()));
                    } else {
                        // Continue to next deposit; will retry next iteration
                        all_submitted = false;
                    }
                }
            }
            if all_submitted {
                monitor.advance_checkpoint(scan.finalized_block);
            }
        }
        round.check("checkpoint write", checkpoint_store.set_chain(&chain_name, monitor.checkpoint()));
        round.report();

        tokio::time::sleep(tokio::time::Duration::from_secs(poll_interval_secs)).await;
    }
}

/// Tron L2 portal: pool pending locks, mint on ACE only after `Pooled`, then
/// periodically `commit` and `markMinted` so hatch/unbond close against ACE state.
pub async fn monitor_tron_ingress(
    rpc_url: String,
    bridge_contract: String,
    finality_blocks: u64,
    ace_rpc_url: String,
    relayer_private_key: String,
    relayer_id: String,
    max_deposit_per_tx: u128,
    poll_interval_secs: u64,
) -> Result<()> {
    let chain_id = crate::tron::tron_chain_id()?;
    let vault = crate::tron::parse_tron_address(&bridge_contract)?;
    let client = crate::tron::TronHttpClient::new(rpc_url);
    let checkpoint_path = std::env::var("ACE_DEFI_RELAYER_CHECKPOINT_FILE")
        .unwrap_or_else(|_| "ace-defi-relayer-checkpoints.json".to_string());
    let mut checkpoint_store = CheckpointStore::load(checkpoint_path)?;
    let mut chain_checkpoint = checkpoint_store.chain("tron");
    let mut last_scanned_block = chain_checkpoint.last_scanned_block;
    // A fresh checkpoint starts at `TRON_VAULT_START_BLOCK` when set; scanning from block 1 costs one
    // HTTP call per block and per transaction.
    if last_scanned_block == 0 {
        match std::env::var("TRON_VAULT_START_BLOCK")
            .ok()
            .and_then(|value| value.trim().parse::<u64>().ok())
        {
            Some(block) => last_scanned_block = block.saturating_sub(1),
            None => warn!("Tron L2 ingress has no checkpoint and no TRON_VAULT_START_BLOCK; scanning from block 1"),
        }
    }
    // Blocks per poll (`TRON_SCAN_BLOCK_RANGE`, default 200), so the cursor is saved per window and
    // commit/markMinted still run while a backlog drains.
    let scan_range = std::env::var("TRON_SCAN_BLOCK_RANGE")
        .ok()
        .and_then(|value| value.trim().parse::<u64>().ok())
        .filter(|range| *range > 0)
        .unwrap_or(200);
    let submitter = DepositSubmitter::new(
        ace_rpc_url.clone(),
        relayer_private_key,
        relayer_id,
        max_deposit_per_tx,
    );
    let egress_key_hex = std::env::var("ACE_DEFI_EGRESS_PRIVATE_KEY_TRON")
        .or_else(|_| std::env::var("ACE_DEFI_EGRESS_PRIVATE_KEY"))
        .map_err(|_| {
            crate::error::RelayerError::ConfigError(
                "Tron L2 needs ACE_DEFI_EGRESS_PRIVATE_KEY_TRON or ACE_DEFI_EGRESS_PRIVATE_KEY to pool/commit/markMinted".into(),
            )
        })?;
    let signing_key = crate::egress::evm_signing_key_from_hex(&egress_key_hex)?;
    let owner = crate::egress::evm_address_from_signing_key(&signing_key);

    info!("Started Tron L2 ingress against AceTronVault");

    // One round per poll: every step records its real failures, and the cursor is written before the round is
    // reported.
    loop {
        let mut round = Round::new("tron");
        match client.current_block().await {
            Ok(current_block) => {
                let finalized = current_block.saturating_sub(finality_blocks);
                if last_scanned_block < finalized {
                    let from = last_scanned_block.saturating_add(1);
                    let to = finalized.min(from.saturating_add(scan_range - 1));
                    match scan_and_drive_tron(
                        &client,
                        &vault,
                        owner,
                        &signing_key,
                        &submitter,
                        chain_id,
                        from,
                        to,
                        &mut chain_checkpoint,
                        &mut round,
                    )
                    .await
                    {
                        Ok(true) => {
                            last_scanned_block = to;
                            chain_checkpoint.last_scanned_block = to;
                        }
                        Ok(false) => {
                            info!("Tron L2 ingress has deposits not yet pooled or minted; holding the scan cursor");
                        }
                        Err(e) => round.fail("deposit scan", e),
                    }
                    round.check("checkpoint write", checkpoint_store.set_chain("tron", chain_checkpoint.clone()));
                }
            }
            Err(e) => round.fail("getnowblock", e),
        }
        if !chain_checkpoint.awaiting_mint.is_empty() {
            match client.unbond_delay(vault).await {
                Ok(unbond_delay) => drive_awaiting_mints(&submitter, unbond_delay, &mut chain_checkpoint, &mut round).await,
                Err(e) => round.fail("unbondDelay", e),
            }
        }

        let closed = commit_and_close_hatch(
            &client,
            &vault,
            owner,
            &signing_key,
            &ace_rpc_url,
            &mut chain_checkpoint,
            &mut round,
        )
        .await;
        round.check("commit/markMinted", closed);
        round.check("checkpoint write", checkpoint_store.set_chain("tron", chain_checkpoint.clone()));
        round.report();

        tokio::time::sleep(tokio::time::Duration::from_secs(poll_interval_secs)).await;
    }
}

static LAST_COMMIT_SENT: std::sync::Mutex<Option<HashMap<String, std::time::Instant>>> =
    std::sync::Mutex::new(None);

/// Commit only when it does something: a deposit is waiting for a root the vault has not seen, or the
/// keepalive is due (`ACE_DEFI_COMMIT_KEEPALIVE_SEC`, default 3600; always due once after a restart).
/// Committing every poll pays for a quorum verification each time and races the egress nonce.
fn commit_due(chain: &str, checkpoint: &ChainCheckpoint, deposits_root: &[u8; 32]) -> bool {
    let keepalive = std::env::var("ACE_DEFI_COMMIT_KEEPALIVE_SEC")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|v| *v > 0)
        .unwrap_or(3600);
    let keepalive_due = LAST_COMMIT_SENT
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .as_ref()
        .and_then(|sent| sent.get(chain))
        .map_or(true, |at| at.elapsed().as_secs() >= keepalive);
    let new_root = checkpoint.last_tron_deposits_root.as_deref()
        != Some(format!("0x{}", hex::encode(deposits_root)).as_str());
    keepalive_due || (new_root && crate::solana_ingress::pending_mint_count(checkpoint) > 0)
}

fn commit_confirmed(chain: &str) {
    LAST_COMMIT_SENT
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get_or_insert_with(HashMap::new)
        .insert(chain.to_string(), std::time::Instant::now());
}

/// Whether a failed `pool()` can never succeed. The vault reverts it once the deposit has left Pending,
/// and also while it is still Pending but its refund window opened at or before `finalized_time`: block
/// time only moves forward, so the deposit now waits for the depositor's `reclaim`, not for the relayer.
fn pool_is_terminal(status: u8, refund_after: u64, finalized_time: u64) -> bool {
    matches!(status, 2 | 3 | 4) || (status == 1 && finalized_time >= refund_after)
}

#[allow(clippy::too_many_arguments)]
async fn scan_and_drive_tron(
    client: &crate::tron::TronHttpClient,
    vault: &[u8; 20],
    owner: [u8; 20],
    signing_key: &k256::ecdsa::SigningKey,
    submitter: &DepositSubmitter,
    chain_id: u64,
    from_block: u64,
    to_block: u64,
    checkpoint: &mut crate::storage::ChainCheckpoint,
    round: &mut Round,
) -> Result<bool> {
    let mut all_ok = true;
    let (deposits, pooled) = client
        .scan_lock_events(vault, from_block, to_block, chain_id)
        .await?;
    for deposit in deposits {
        let pool_key = format!("pool:{}", deposit.deposit_id);
        if checkpoint.processed_deposits.contains(&pool_key)
            || checkpoint.processed_deposits.contains(&deposit.deposit_id)
        {
            continue;
        }
        if skip_rejected_deposit(submitter, &deposit, checkpoint) {
            continue;
        }
        let deposit_id = parse_deposit_id_bytes(&deposit.deposit_id)?;
        // A broadcast alone does not pool the deposit: wait for finalized execution.
        // A revert is not a terminal classification; read the vault state below.
        let sent = match client
            .pool_deposit(signing_key, owner, *vault, &deposit_id)
            .await
        {
            Ok(txid) => match client.wait_for_success(&txid).await {
                Ok(_) => Ok(txid),
                Err(e) => Err(e),
            },
            Err(e) => Err(e),
        };
        match sent {
            Ok(txid) => {
                info!(
                    deposit_id = deposit.deposit_id,
                    txid, "Pooled Tron L2 deposit (ACE will mint only after this)"
                );
                checkpoint.processed_deposits.insert(pool_key);
            }
            Err(e) => {
                let state = async {
                    let (status, _, refund_after) = client.deposit_state(*vault, &deposit_id).await?;
                    Ok::<_, crate::error::RelayerError>((status, refund_after, client.solidified_block_timestamp().await?))
                }
                .await;
                match state {
                    Ok((status, refund_after, now)) if pool_is_terminal(status, refund_after, now) => {
                        info!(deposit_id = deposit.deposit_id, status, refund_after, "pool() can no longer succeed: the deposit left Pending or its refund window is open");
                        checkpoint.processed_deposits.insert(pool_key);
                    }
                    Ok((status, _, _)) => {
                        all_ok = false;
                        round.fail(&format!("pool {} (status {status}, retryable)", deposit.deposit_id), e);
                    }
                    Err(state_error) => {
                        all_ok = false;
                        round.fail(&format!("pool {}", deposit.deposit_id), format!("{e}; vault state lookup also failed: {state_error}"));
                    }
                }
            }
        }
    }

    await_mints(pooled, submitter, checkpoint);
    Ok(all_ok)
}

async fn commit_and_close_hatch(
    client: &crate::tron::TronHttpClient,
    vault: &[u8; 20],
    owner: [u8; 20],
    signing_key: &k256::ecdsa::SigningKey,
    ace_rpc_url: &str,
    checkpoint: &mut crate::storage::ChainCheckpoint,
    round: &mut Round,
) -> Result<()> {
    if client.frozen(owner, *vault).await? {
        info!("AceTronVault is frozen; skipping commit (escape path is live)");
        return mark_minted_pending(client, vault, owner, signing_key, ace_rpc_url, checkpoint, round)
            .await;
    }
    if let Some(cert) = fetch_tron_certificate(ace_rpc_url)
        .await?
        .filter(|cert| commit_due("tron", checkpoint, &cert.deposits_root))
    {
        let committee = crate::phase_b::PhaseBCommittee::from_env("tron")?;
        let ace_genesis_hash = client.ace_genesis_hash(owner, *vault).await?;
        let vault_id = crate::phase_b::evm_vault_id(crate::tron::tron_chain_id()?, vault);
        match crate::phase_b::attestations_from_certificate(&cert, &committee, &ace_genesis_hash, &vault_id) {
            Ok(attestations) => {
                let header = crate::tron::certificate_header_release(&cert);
                let sent = match client
                    .commit(signing_key, owner, *vault, &header, &attestations)
                    .await
                {
                    Ok(txid) => client.wait_for_success(&txid).await.map(|_| txid),
                    Err(e) => Err(e),
                };
                match sent {
                    Ok(txid) => {
                        commit_confirmed("tron");
                        info!(txid, height = cert.height, "Committed Tron L2 vault header");
                        checkpoint.last_tron_deposits_root =
                            Some(format!("0x{}", hex::encode(cert.deposits_root)));
                    }
                    Err(e) => round.fail("AceTronVault.commit", e),
                }
            }
            Err(e) => round.fail("Tron L2 certificate attestations", e),
        }
    }
    mark_minted_pending(client, vault, owner, signing_key, ace_rpc_url, checkpoint, round).await
}

async fn mark_minted_pending(
    client: &crate::tron::TronHttpClient,
    vault: &[u8; 20],
    owner: [u8; 20],
    signing_key: &k256::ecdsa::SigningKey,
    ace_rpc_url: &str,
    checkpoint: &mut crate::storage::ChainCheckpoint,
    round: &mut Round,
) -> Result<()> {
    let pending: Vec<String> = checkpoint
        .processed_deposits
        .iter()
        .filter(|id| {
            !id.starts_with("pool:") && !id.starts_with("minted:") && !id.starts_with("skip:")
        })
        .cloned()
        .collect();
    for deposit_id in pending {
        let minted_key = format!("minted:{deposit_id}");
        if checkpoint.processed_deposits.contains(&minted_key) {
            continue;
        }
        let id = parse_deposit_id_bytes(&deposit_id)?;
        if client.deposit_state(*vault, &id).await?.1 {
            checkpoint.processed_deposits.insert(minted_key);
            continue;
        }
        let Some(proof) = fetch_deposit_mint_proof(
            ace_rpc_url,
            &deposit_id,
            checkpoint.last_tron_deposits_root.as_deref(),
        )
        .await?
        else {
            continue;
        };
        let siblings: Result<Vec<[u8; 32]>> = proof
            .deposit
            .proof
            .iter()
            .map(|node| crate::phase_b::parse_bytes32(node))
            .collect();
        let siblings = siblings?;
        match client
            .mark_minted(signing_key, owner, *vault, &id, &siblings)
            .await
        {
            Ok(txid) => match client.wait_for_success(&txid).await {
                Ok(_) => {
                    if client.deposit_state(*vault, &id).await?.1 {
                        info!(deposit_id, txid, "markMinted closed Tron L2 unbond window");
                        checkpoint.processed_deposits.insert(minted_key);
                    } else {
                        round.fail(&format!("markMinted {deposit_id}"), format!("{txid} finalized without setting minted state"));
                    }
                }
                Err(e) => round.fail(&format!("markMinted {deposit_id}"), format!("{txid} was not finalized successfully: {e}")),
            }
            Err(e) => round.fail(&format!("markMinted {deposit_id}"), e),
        }
    }
    Ok(())
}

async fn fetch_tron_certificate(
    ace_rpc_url: &str,
) -> Result<Option<ace_runtime::types::finality::PhaseBFinalityCertificate>> {
    if std::env::var("ACE_DEFI_RELAYER_ALLOW_MOCK_RPC").as_deref() == Ok("1") {
        return Ok(None);
    }
    let response = crate::http_client()
        .post(ace_rpc_url)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 1u64,
            "method": "ace_getPhaseBFinalityCertificate",
            "params": ["tron", serde_json::Value::Null],
        }))
        .send()
        .await
        .map_err(|e| crate::error::RelayerError::AceError(e.to_string()))?;
    let value: Value = response
        .json()
        .await
        .map_err(|e| crate::error::RelayerError::AceError(e.to_string()))?;
    if let Some(error) = value.get("error") {
        return Err(crate::error::RelayerError::AceError(format!(
            "ace_getPhaseBFinalityCertificate failed: {error}"
        )));
    }
    let result = value.get("result").cloned().unwrap_or(Value::Null);
    if result.is_null() {
        return Ok(None);
    }
    serde_json::from_value(result).map(Some).map_err(|e| {
        crate::error::RelayerError::AceError(format!("invalid Tron Phase B certificate: {e}"))
    })
}

pub(crate) async fn fetch_deposit_mint_proof(
    ace_rpc_url: &str,
    deposit_id: &str,
    deposits_root: Option<&str>,
) -> Result<Option<ace_defi::PhaseBDepositMintProof>> {
    if std::env::var("ACE_DEFI_RELAYER_ALLOW_MOCK_RPC").as_deref() == Ok("1") {
        return Ok(None);
    }
    let params = match deposits_root {
        Some(root) => json!([deposit_id, root]),
        None => json!([deposit_id]),
    };
    let response = crate::http_client()
        .post(ace_rpc_url)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 1u64,
            "method": "ace_getPhaseBDepositProof",
            "params": params,
        }))
        .send()
        .await
        .map_err(|e| crate::error::RelayerError::AceError(e.to_string()))?;
    let value: Value = response
        .json()
        .await
        .map_err(|e| crate::error::RelayerError::AceError(e.to_string()))?;
    if let Some(error) = value.get("error") {
        return Err(crate::error::RelayerError::AceError(format!(
            "ace_getPhaseBDepositProof failed: {error}"
        )));
    }
    let result = value.get("result").cloned().unwrap_or(Value::Null);
    if result.is_null() {
        return Ok(None);
    }
    serde_json::from_value(result).map(Some).map_err(|e| {
        crate::error::RelayerError::AceError(format!("invalid Tron deposit proof: {e}"))
    })
}

pub(crate) fn parse_deposit_id_bytes(value: &str) -> Result<[u8; 32]> {
    crate::phase_b::parse_bytes32(value).map_err(|e| {
        crate::error::RelayerError::DepositError(format!("invalid Tron deposit id: {e}"))
    })
}

/// EVM L2 portal (Ethereum, BSC): pool pending locks, mint on ACE only after
/// `Pooled`, then periodically `commit` and `markMinted` so hatch/unbond close
/// against ACE state.
pub async fn monitor_evm_vault_ingress(
    chain: String,
    rpc_url: String,
    bridge_contract: String,
    finality_blocks: u64,
    ace_rpc_url: String,
    relayer_private_key: String,
    relayer_id: String,
    max_deposit_per_tx: u128,
    poll_interval_secs: u64,
) -> Result<()> {
    let vault = crate::evm_vault::parse_evm_address(&bridge_contract)?;
    let client = crate::evm_vault::EvmVaultClient::new(rpc_url, chain.clone());
    let checkpoint_path = std::env::var("ACE_DEFI_RELAYER_CHECKPOINT_FILE")
        .unwrap_or_else(|_| "ace-defi-relayer-checkpoints.json".to_string());
    let mut checkpoint_store = CheckpointStore::load(checkpoint_path)?;
    let mut chain_checkpoint = checkpoint_store.chain(&chain);
    let mut last_scanned_block = chain_checkpoint.last_scanned_block;
    // A fresh checkpoint starts at the vault's deployment block rather than
    // genesis; `{ETH,BSC}_VAULT_START_BLOCK` only overrides the lookup.
    let mut start_resolved = last_scanned_block != 0;
    let log_range = crate::evm_vault::log_block_range(&chain);
    let submitter = DepositSubmitter::new(
        ace_rpc_url.clone(),
        relayer_private_key,
        relayer_id,
        max_deposit_per_tx,
    );
    let chain_key = crate::registry::env_key(&chain);
    let egress_key_hex = std::env::var(format!("ACE_DEFI_EGRESS_PRIVATE_KEY_{chain_key}"))
        .or_else(|_| std::env::var("ACE_DEFI_EGRESS_PRIVATE_KEY"))
        .map_err(|_| {
            crate::error::RelayerError::ConfigError(format!(
                "{chain} L2 needs ACE_DEFI_EGRESS_PRIVATE_KEY_{chain_key} or ACE_DEFI_EGRESS_PRIVATE_KEY to pool/commit/markMinted"
            ))
        })?;
    let signing_key = crate::egress::evm_signing_key_from_hex(&egress_key_hex)?;
    let owner = crate::egress::evm_address_from_signing_key(&signing_key);

    info!(chain, "Started EVM L2 ingress against AceEvmVault");

    // One round per poll: every step records its real failures, and the cursor is written before the round is
    // reported.
    loop {
        let mut round = Round::new(&chain);
        if !start_resolved {
            let start = match crate::evm_vault::vault_start_block(&chain) {
                Some(block) => Ok(block),
                None => client.deployment_block(vault).await,
            };
            match start {
                Ok(block) => {
                    info!(
                        chain,
                        block, "EVM L2 ingress starts scanning at the vault start block"
                    );
                    last_scanned_block = block.saturating_sub(1);
                    chain_checkpoint.last_scanned_block = last_scanned_block;
                    start_resolved = true;
                }
                Err(e) => round.fail("vault start block lookup", e),
            }
        }
        match client.finalized_block(finality_blocks).await {
            Ok(_) if !start_resolved => {}
            Ok(finalized) => {
                // Drain every finalized window now; one window per poll would
                // take days to catch up on a long chain.
                while last_scanned_block < finalized {
                    let from = last_scanned_block.saturating_add(1);
                    let to = finalized.min(from.saturating_add(log_range - 1));
                    let drained = match scan_and_drive_evm_vault(
                        &client,
                        vault,
                        owner,
                        &signing_key,
                        &submitter,
                        finality_blocks,
                        from,
                        to,
                        &mut chain_checkpoint,
                        &mut round,
                    )
                    .await
                    {
                        Ok(true) => {
                            last_scanned_block = to;
                            chain_checkpoint.last_scanned_block = to;
                            true
                        }
                        Ok(false) => {
                            info!(chain, "EVM L2 ingress has deposits not yet pooled or minted; holding the scan cursor");
                            false
                        }
                        Err(e) => {
                            round.fail("deposit scan", e);
                            false
                        }
                    };
                    round.check("checkpoint write", checkpoint_store.set_chain(&chain, chain_checkpoint.clone()));
                    if !drained {
                        break;
                    }
                }
            }
            Err(e) => round.fail("finalized block", e),
        }
        if !chain_checkpoint.awaiting_mint.is_empty() {
            match client.unbond_delay(vault).await {
                Ok(unbond_delay) => drive_awaiting_mints(&submitter, unbond_delay, &mut chain_checkpoint, &mut round).await,
                Err(e) => round.fail("unbondDelay", e),
            }
        }

        let closed = commit_and_close_evm_hatch(
            &client,
            vault,
            owner,
            &signing_key,
            &ace_rpc_url,
            finality_blocks,
            &mut chain_checkpoint,
            &mut round,
        )
        .await;
        round.check("commit/markMinted", closed);
        round.check("checkpoint write", checkpoint_store.set_chain(&chain, chain_checkpoint.clone()));
        round.report();

        tokio::time::sleep(tokio::time::Duration::from_secs(poll_interval_secs)).await;
    }
}

/// Progress of one AceEvmVault call under confirmation-depth polling.
enum VaultCallProgress {
    Done(String),
    Pending,
    Failed(crate::error::RelayerError),
}

/// Send (or resume) an AceEvmVault call and check confirmation depth once. A successful
/// receipt below depth stays `Pending` with its hash in `checkpoint` so the next round
/// does not re-broadcast.
#[allow(clippy::too_many_arguments)]
async fn drive_evm_vault_call(
    client: &crate::evm_vault::EvmVaultClient,
    signing_key: &k256::ecdsa::SigningKey,
    owner: [u8; 20],
    vault: [u8; 20],
    calldata: Vec<u8>,
    finality_blocks: u64,
    pending_prefix: &str,
    checkpoint: &mut crate::storage::ChainCheckpoint,
) -> VaultCallProgress {
    let clear_pending = |checkpoint: &mut crate::storage::ChainCheckpoint| {
        checkpoint
            .processed_deposits
            .retain(|key| !key.starts_with(pending_prefix));
    };
    let pending_txid = checkpoint
        .processed_deposits
        .iter()
        .find(|key| key.starts_with(pending_prefix))
        .map(|key| key[pending_prefix.len()..].to_string());

    let txid = if let Some(txid) = pending_txid {
        txid
    } else {
        match client.send_call(signing_key, owner, vault, calldata).await {
            Ok(txid) => {
                checkpoint
                    .processed_deposits
                    .insert(format!("{pending_prefix}{txid}"));
                txid
            }
            Err(e) => return VaultCallProgress::Failed(e),
        }
    };

    match client.poll_finalized_success(&txid, finality_blocks).await {
        Ok(Some(true)) => {
            clear_pending(checkpoint);
            VaultCallProgress::Done(txid)
        }
        Ok(Some(false)) => {
            clear_pending(checkpoint);
            VaultCallProgress::Failed(crate::error::RelayerError::RpcError(format!(
                "vault tx {txid} reverted"
            )))
        }
        Ok(None) => {
            info!(
                txid,
                chain = client.chain_name,
                "AceEvmVault call awaiting confirmation depth"
            );
            VaultCallProgress::Pending
        }
        Err(e) => VaultCallProgress::Failed(e),
    }
}

#[allow(clippy::too_many_arguments)]
async fn scan_and_drive_evm_vault(
    client: &crate::evm_vault::EvmVaultClient,
    vault: [u8; 20],
    owner: [u8; 20],
    signing_key: &k256::ecdsa::SigningKey,
    submitter: &DepositSubmitter,
    finality_blocks: u64,
    from_block: u64,
    to_block: u64,
    checkpoint: &mut crate::storage::ChainCheckpoint,
    round: &mut Round,
) -> Result<bool> {
    let mut all_ok = true;
    let chain_id = client.chain_id().await?;
    let deposits = client
        .scan_deposit_events(vault, from_block, to_block, chain_id)
        .await?;
    for deposit in deposits {
        let pool_key = format!("pool:{}", deposit.deposit_id);
        if checkpoint.processed_deposits.contains(&pool_key)
            || checkpoint.processed_deposits.contains(&deposit.deposit_id)
        {
            continue;
        }
        if skip_rejected_deposit(submitter, &deposit, checkpoint) {
            continue;
        }
        let deposit_id = parse_deposit_id_bytes(&deposit.deposit_id)?;
        let calldata = crate::evm_vault::pool_calldata(&deposit_id);
        // A broadcast alone does not pool the deposit. Confirmation depth is checked once per
        // round; a successful receipt below depth is pending, not a failure.
        let pending_prefix = format!("pool_pending:{}:", deposit.deposit_id);
        let sent = match drive_evm_vault_call(
            client,
            signing_key,
            owner,
            vault,
            calldata,
            finality_blocks,
            &pending_prefix,
            checkpoint,
        )
        .await
        {
            VaultCallProgress::Done(txid) => Ok(txid),
            // Not pooled yet: hold the cursor so the deposit is scanned again (L2, 2026-11-27).
            VaultCallProgress::Pending => {
                all_ok = false;
                continue;
            }
            VaultCallProgress::Failed(e) => Err(e),
        };
        match sent {
            Ok(txid) => {
                info!(
                    deposit_id = deposit.deposit_id,
                    txid,
                    chain = client.chain_name,
                    "Pooled EVM L2 deposit (ACE will mint only after this)"
                );
                checkpoint.processed_deposits.insert(pool_key);
            }
            Err(e) => {
                let state = async {
                    let finalized = client.finalized_block(finality_blocks).await?;
                    let (status, _, refund_after) = client.deposit_state(vault, &deposit_id, finalized).await?;
                    Ok::<_, crate::error::RelayerError>((status, refund_after, client.block_timestamp(finalized).await?))
                }
                .await;
                match state {
                    Ok((status, refund_after, now)) if pool_is_terminal(status, refund_after, now) => {
                        info!(deposit_id = deposit.deposit_id, status, refund_after, "pool() can no longer succeed: the deposit left Pending or its refund window is open");
                        checkpoint.processed_deposits.insert(pool_key);
                    }
                    Ok((status, _, _)) => {
                        all_ok = false;
                        round.fail(&format!("pool {} (status {status}, retryable)", deposit.deposit_id), e);
                    }
                    Err(state_error) => {
                        all_ok = false;
                        round.fail(&format!("pool {}", deposit.deposit_id), format!("{e}; vault state lookup also failed: {state_error}"));
                    }
                }
            }
        }
    }

    let pooled = client
        .scan_pooled_events(vault, from_block, to_block, chain_id)
        .await?;
    await_mints(pooled, submitter, checkpoint);
    Ok(all_ok)
}

async fn commit_and_close_evm_hatch(
    client: &crate::evm_vault::EvmVaultClient,
    vault: [u8; 20],
    owner: [u8; 20],
    signing_key: &k256::ecdsa::SigningKey,
    ace_rpc_url: &str,
    finality_blocks: u64,
    checkpoint: &mut crate::storage::ChainCheckpoint,
    round: &mut Round,
) -> Result<()> {
    if client.frozen(vault).await? {
        info!(
            chain = client.chain_name,
            "AceEvmVault is frozen; skipping commit (escape path is live)"
        );
        return mark_minted_pending_evm(
            client,
            vault,
            owner,
            signing_key,
            ace_rpc_url,
            finality_blocks,
            checkpoint,
            round,
        )
        .await;
    }
    if let Some(cert) = fetch_phase_b_certificate(ace_rpc_url, &client.chain_name)
        .await?
        .filter(|cert| commit_due(&client.chain_name, checkpoint, &cert.deposits_root))
    {
        let committee = crate::phase_b::PhaseBCommittee::from_env(&client.chain_name)?;
        let ace_genesis_hash = client.ace_genesis_hash(vault).await?;
        let vault_id = crate::phase_b::evm_vault_id(client.chain_id().await?, &vault);
        match crate::phase_b::attestations_from_certificate(&cert, &committee, &ace_genesis_hash, &vault_id) {
            Ok(attestations) => {
                let header = crate::tron::certificate_header_release(&cert);
                let calldata = crate::evm_vault::commit_calldata(&header, &attestations);
                let pending_prefix = format!("commit_pending:{}:", client.chain_name);
                match drive_evm_vault_call(
                    client,
                    signing_key,
                    owner,
                    vault,
                    calldata,
                    finality_blocks,
                    &pending_prefix,
                    checkpoint,
                )
                .await
                {
                    VaultCallProgress::Done(txid) => {
                        commit_confirmed(&client.chain_name);
                        info!(
                            txid,
                            height = cert.height,
                            chain = client.chain_name,
                            "Committed EVM L2 vault header"
                        );
                        checkpoint.last_tron_deposits_root =
                            Some(format!("0x{}", hex::encode(cert.deposits_root)));
                    }
                    VaultCallProgress::Pending => {}
                    VaultCallProgress::Failed(e) => round.fail("AceEvmVault.commit", e),
                }
            }
            Err(e) => round.fail("EVM L2 certificate attestations", e),
        }
    }
    mark_minted_pending_evm(
        client,
        vault,
        owner,
        signing_key,
        ace_rpc_url,
        finality_blocks,
        checkpoint,
        round,
    )
    .await
}

async fn mark_minted_pending_evm(
    client: &crate::evm_vault::EvmVaultClient,
    vault: [u8; 20],
    owner: [u8; 20],
    signing_key: &k256::ecdsa::SigningKey,
    ace_rpc_url: &str,
    finality_blocks: u64,
    checkpoint: &mut crate::storage::ChainCheckpoint,
    round: &mut Round,
) -> Result<()> {
    // Deposit ids are bare hex; every other entry is a marker with a prefix, including the
    // `pool_pending:`/`commit_pending:`/`minted_pending:` progress of vault calls (drive_evm_vault_call).
    let pending: Vec<String> = checkpoint
        .processed_deposits
        .iter()
        .filter(|id| !id.contains(':'))
        .cloned()
        .collect();
    for deposit_id in pending {
        let minted_key = format!("minted:{deposit_id}");
        if checkpoint.processed_deposits.contains(&minted_key) {
            continue;
        }
        let id = parse_deposit_id_bytes(&deposit_id)?;
        let finalized = client.finalized_block(finality_blocks).await?;
        if client.deposit_state(vault, &id, finalized).await?.1 {
            checkpoint.processed_deposits.insert(minted_key);
            continue;
        }
        let Some(proof) = fetch_deposit_mint_proof(
            ace_rpc_url,
            &deposit_id,
            checkpoint.last_tron_deposits_root.as_deref(),
        )
        .await?
        else {
            continue;
        };
        let siblings: Result<Vec<[u8; 32]>> = proof
            .deposit
            .proof
            .iter()
            .map(|node| crate::phase_b::parse_bytes32(node))
            .collect();
        let siblings = siblings?;
        let calldata = crate::evm_vault::mark_minted_calldata(&id, &siblings);
        let pending_prefix = format!("minted_pending:{deposit_id}:");
        match drive_evm_vault_call(
            client,
            signing_key,
            owner,
            vault,
            calldata,
            finality_blocks,
            &pending_prefix,
            checkpoint,
        )
        .await
        {
            VaultCallProgress::Done(txid) => {
                let finalized = client.finalized_block(finality_blocks).await?;
                if client.deposit_state(vault, &id, finalized).await?.1 {
                    info!(
                        deposit_id,
                        txid,
                        chain = client.chain_name,
                        "markMinted closed EVM L2 unbond window"
                    );
                    checkpoint.processed_deposits.insert(minted_key);
                } else {
                    round.fail(
                        &format!("markMinted {deposit_id}"),
                        format!("{txid} finalized without setting minted state"),
                    );
                }
            }
            VaultCallProgress::Pending => {}
            VaultCallProgress::Failed(e) => round.fail(&format!("markMinted {deposit_id}"), e),
        }
    }
    Ok(())
}

pub(crate) async fn fetch_phase_b_certificate(
    ace_rpc_url: &str,
    destination: &str,
) -> Result<Option<ace_runtime::types::finality::PhaseBFinalityCertificate>> {
    if std::env::var("ACE_DEFI_RELAYER_ALLOW_MOCK_RPC").as_deref() == Ok("1") {
        return Ok(None);
    }
    let response = crate::http_client()
        .post(ace_rpc_url)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 1u64,
            "method": "ace_getPhaseBFinalityCertificate",
            "params": [destination, serde_json::Value::Null],
        }))
        .send()
        .await
        .map_err(|e| crate::error::RelayerError::AceError(e.to_string()))?;
    let value: Value = response
        .json()
        .await
        .map_err(|e| crate::error::RelayerError::AceError(e.to_string()))?;
    if let Some(error) = value.get("error") {
        return Err(crate::error::RelayerError::AceError(format!(
            "ace_getPhaseBFinalityCertificate failed: {error}"
        )));
    }
    let result = value.get("result").cloned().unwrap_or(Value::Null);
    if result.is_null() {
        return Ok(None);
    }
    serde_json::from_value(result).map(Some).map_err(|e| {
        crate::error::RelayerError::AceError(format!(
            "invalid {destination} Phase B certificate: {e}"
        ))
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// One-shot JSON-RPC stub: answers each request with the next `results` entry and returns the requests.
    pub(crate) fn ace_stub(results: Vec<Value>) -> (String, std::thread::JoinHandle<Vec<Value>>) {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let handle = std::thread::spawn(move || {
            let mut requests = vec![];
            for result in results {
                let (mut stream, _) = listener.accept().unwrap();
                let mut body = vec![];
                let mut buf = [0; 8192];
                loop {
                    let n = stream.read(&mut buf).unwrap();
                    body.extend_from_slice(&buf[..n]);
                    let Some(end) = body.windows(4).position(|x| x == b"\r\n\r\n") else { continue };
                    let headers = String::from_utf8_lossy(&body[..end]).to_ascii_lowercase();
                    let len: usize = headers
                        .lines()
                        .find_map(|line| line.strip_prefix("content-length:").map(|v| v.trim().parse().unwrap()))
                        .unwrap_or(0);
                    if body.len() >= end + 4 + len {
                        requests.push(serde_json::from_slice::<Value>(&body[end + 4..end + 4 + len]).unwrap());
                        break;
                    }
                }
                let payload = json!({"jsonrpc": "2.0", "id": 1, "result": result}).to_string();
                write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    payload.len(),
                    payload
                )
                .unwrap();
            }
            requests
        });
        (url, handle)
    }

    /// A pooled deposit that ACE only admitted to its mempool is not recorded as
    /// done (a failed mint is resubmitted), its record carries a mint deadline before the vault's unbond time, and
    /// after that deadline the relayer signs nothing more.
    #[tokio::test]
    async fn pooled_deposit_is_done_only_once_minted_or_past_its_deadline() {
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
        let deposit = DepositEvent {
            deposit_id: format!("0x{}", hex::encode([0x11u8; 32])),
            intent_id: format!("0x{}", hex::encode([0x33u8; 32])),
            source_chain: "ethereum".to_string(),
            token: "native".to_string(),
            amount: 1_000,
            recipient: format!("0x{}", hex::encode([0x22u8; 32])),
            source_sender: format!("0x{}", hex::encode([0xAAu8; 20])),
            source_chain_id: 0,
            source_contract: String::new(),
            source_nonce: 0,
            block_number: 1,
            tx_hash: "0xabc".to_string(),
            timestamp: now,
        };
        let submitter = |url: String| {
            let submitter = DepositSubmitter::new(url, hex::encode([7u8; 32]), "relayer".into(), u128::MAX);
            submitter.ace_chain_id.set(122_766).unwrap();
            submitter
        };
        let mut checkpoint = ChainCheckpoint::default();

        let (url, ace) = ace_stub(vec![Value::Null, json!("0xace")]);
        assert!(matches!(drive_pooled_deposit(&submitter(url), &deposit, 7_200, &mut checkpoint).await, Step::Pending));
        assert!(!checkpoint.processed_deposits.contains(&deposit.deposit_id));
        let requests = ace.join().unwrap();
        assert_eq!(requests[1]["method"], "ace_submitDeposit");
        assert_eq!(requests[1]["params"][0]["mint_deadline"], now + 3_600);

        let expired = DepositEvent { timestamp: now - 3_601, ..deposit };
        let (url, ace) = ace_stub(vec![Value::Null]);
        assert!(matches!(drive_pooled_deposit(&submitter(url), &expired, 7_200, &mut checkpoint).await, Step::Done(())));
        assert!(checkpoint.processed_deposits.is_empty());
        assert_eq!(ace.join().unwrap().len(), 1, "nothing is signed after the deadline");
    }

    /// A Pending deposit whose refund window opened at or before a finalized block can never be pooled, so
    /// it no longer holds the scan cursor; one whose window is still closed stays retryable.
    #[tokio::test]
    async fn an_expired_pending_deposit_does_not_hold_the_evm_scan_cursor() {
        let vault = [0x55u8; 20];
        let deposit_id = [0xAAu8; 32];
        // Locked data: token (native), amount 1, ACE recipient, timestamp, nonce.
        let mut data = vec![0u8; 2 * 32];
        data[2 * 32 - 1] = 1;
        data.extend_from_slice(&[0x11; 32]);
        data.extend_from_slice(&[0u8; 2 * 32]);
        let log = json!({
            "address": format!("0x{}", hex::encode(vault)),
            "topics": [
                format!("0x{}", hex::encode(crate::tron::deposit_event_topic())),
                format!("0x{}", hex::encode(deposit_id)),
                format!("0x{}", hex::encode([0xBB; 32])),
                format!("0x{}{}", "00".repeat(12), hex::encode([0x22; 20])),
            ],
            "data": format!("0x{}", hex::encode(&data)),
            "blockNumber": "0x10",
        });
        let deposits_entry = |refund_after: u8| {
            let mut words = vec![0u8; 10 * 32];
            words[6 * 32 - 1] = refund_after;
            words[9 * 32 - 1] = 1; // Pending
            format!("0x{}", hex::encode(words))
        };
        let key = k256::ecdsa::SigningKey::from_slice(&[1u8; 32]).unwrap();
        let submitter = DepositSubmitter::new(String::new(), String::new(), String::new(), u128::MAX);

        for (refund_after, drained) in [(200u8, true), (201u8, false)] {
            let (url, rpc) = ace_stub(vec![
                json!("0x61"),
                json!([log.clone()]),
                Value::Null, // pool(): eth_chainId fails, so the call is never sent
                json!("0x64"),
                json!(deposits_entry(refund_after)),
                json!({"timestamp": "0xc8"}), // the finalized block's time: 200
                json!([]),
            ]);
            let client = crate::evm_vault::EvmVaultClient::new(url, "bsc");
            let mut checkpoint = ChainCheckpoint::default();
            let result =
                scan_and_drive_evm_vault(&client, vault, [0x77; 20], &key, &submitter, 10, 1, 0x10, &mut checkpoint, &mut Round::new("bsc"))
                    .await
                    .unwrap();
            assert_eq!(result, drained);
            assert_eq!(
                checkpoint.processed_deposits.contains(&format!("pool:0x{}", hex::encode(deposit_id))),
                drained
            );
            let requests = rpc.join().unwrap();
            assert_eq!(requests[4]["params"][1], "0x5a", "the vault state is read at the finalized block");
            assert_eq!(requests[5]["method"], "eth_getBlockByNumber");
        }
    }

    fn vault_lock_log(vault: [u8; 20], topic0: [u8; 32], deposit_id: [u8; 32]) -> Value {
        // Locked data: token (native), amount 1, ACE recipient, timestamp, nonce.
        let mut data = vec![0u8; 2 * 32];
        data[2 * 32 - 1] = 1;
        data.extend_from_slice(&[0x11; 32]);
        data.extend_from_slice(&[0u8; 2 * 32]);
        json!({
            "address": format!("0x{}", hex::encode(vault)),
            "topics": [
                format!("0x{}", hex::encode(topic0)),
                format!("0x{}", hex::encode(deposit_id)),
                format!("0x{}", hex::encode([0xBB; 32])),
                format!("0x{}{}", "00".repeat(12), hex::encode([0x22; 20])),
            ],
            "data": format!("0x{}", hex::encode(&data)),
            "blockNumber": "0x10",
        })
    }

    /// A pooled deposit ACE had not minted (one it deterministically rejects stays so until
    /// its deadline) held the EVM scan cursor, so later deposits missed their pool window. The scan now records it in
    /// the awaiting set and moves on, without driving the mint inside the scan.
    #[tokio::test]
    async fn a_pooled_deposit_awaiting_its_mint_does_not_hold_the_scan_cursor() {
        let vault = [0x55u8; 20];
        let deposit_id = [0xAAu8; 32];
        let pooled = vault_lock_log(vault, crate::tron::pooled_event_topic(), deposit_id);
        let (url, rpc) = ace_stub(vec![json!("0x61"), json!([]), json!([pooled])]);
        let client = crate::evm_vault::EvmVaultClient::new(url, "bsc");
        let key = k256::ecdsa::SigningKey::from_slice(&[1u8; 32]).unwrap();
        let submitter = DepositSubmitter::new(String::new(), String::new(), String::new(), u128::MAX);
        let mut checkpoint = ChainCheckpoint::default();

        let drained =
            scan_and_drive_evm_vault(&client, vault, [0x77; 20], &key, &submitter, 10, 1, 0x10, &mut checkpoint, &mut Round::new("bsc"))
                .await
                .unwrap();

        assert!(drained, "the cursor moves past a deposit that only awaits its mint");
        assert!(checkpoint.awaiting_mint.contains_key(&format!("0x{}", hex::encode(deposit_id))));
        assert_eq!(rpc.join().unwrap().len(), 3, "no mint is driven inside the scan");
    }

    /// The awaiting set is driven every round, and a deposit leaves it only once `drive_pooled_deposit` is done.
    #[tokio::test]
    async fn awaiting_mints_are_driven_until_done() {
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
        let deposit = |id: u8, timestamp: u64| DepositEvent {
            deposit_id: format!("0x{}", hex::encode([id; 32])),
            intent_id: format!("0x{}", hex::encode([0x33u8; 32])),
            source_chain: "ethereum".to_string(),
            token: "native".to_string(),
            amount: 1_000,
            recipient: format!("0x{}", hex::encode([0x22u8; 32])),
            source_sender: format!("0x{}", hex::encode([0xAAu8; 20])),
            source_chain_id: 0,
            source_contract: String::new(),
            source_nonce: 0,
            block_number: 1,
            tx_hash: "0xabc".to_string(),
            timestamp,
        };
        let fresh = deposit(0x11, now);
        let expired = deposit(0x44, now - 3_601);
        let mut checkpoint = ChainCheckpoint::default();
        for d in [&fresh, &expired] {
            checkpoint.awaiting_mint.insert(d.deposit_id.clone(), d.clone());
        }
        // In key order: the fresh deposit has no mint proof and is (re)submitted; the expired one has none either.
        let (url, ace) = ace_stub(vec![Value::Null, json!("0xace"), Value::Null]);
        let submitter = DepositSubmitter::new(url, hex::encode([7u8; 32]), "relayer".into(), u128::MAX);
        submitter.ace_chain_id.set(122_766).unwrap();

        drive_awaiting_mints(&submitter, 7_200, &mut checkpoint, &mut Round::new("bsc")).await;

        assert!(checkpoint.awaiting_mint.contains_key(&fresh.deposit_id), "submitted but not minted: still awaited");
        assert!(!checkpoint.awaiting_mint.contains_key(&expired.deposit_id), "past its deadline: done");
        assert_eq!(ace.join().unwrap()[1]["method"], "ace_submitDeposit");
    }

    /// A pool transaction below the confirmation depth was skipped with `continue` while the scan
    /// still reported the window drained, so the cursor moved past a deposit that was never recorded as pooled.
    #[tokio::test]
    async fn a_pool_below_confirmation_depth_holds_the_scan_cursor() {
        let vault = [0x55u8; 20];
        let deposit_id = [0xAAu8; 32];
        let log = vault_lock_log(vault, crate::tron::deposit_event_topic(), deposit_id);
        let (url, _rpc) = ace_stub(vec![
            json!("0x61"),
            json!([log]),
            json!({"status": "0x1", "blockNumber": "0x10"}), // the pool receipt
            json!("0x11"),                                     // one block on top: below the depth of 10
            json!([]),
        ]);
        let client = crate::evm_vault::EvmVaultClient::new(url, "bsc");
        let key = k256::ecdsa::SigningKey::from_slice(&[1u8; 32]).unwrap();
        let submitter = DepositSubmitter::new(String::new(), String::new(), String::new(), u128::MAX);
        let mut checkpoint = ChainCheckpoint::default();
        checkpoint
            .processed_deposits
            .insert(format!("pool_pending:0x{}:0xfeed", hex::encode(deposit_id)));

        let drained =
            scan_and_drive_evm_vault(&client, vault, [0x77; 20], &key, &submitter, 10, 1, 0x10, &mut checkpoint, &mut Round::new("bsc"))
                .await
                .unwrap();

        assert!(!drained);
        assert!(!checkpoint.processed_deposits.contains(&format!("pool:0x{}", hex::encode(deposit_id))));
    }

    /// The minted flag was read at `latest`, so a markMinted that only reached the tip was recorded as done and
    /// never resent if a reorg dropped it. The flag must be read at the block at the configured finality depth.
    #[tokio::test]
    async fn evm_minted_flag_is_read_at_the_finalized_block() {
        let deposit_id = format!("0x{}", hex::encode([0xAAu8; 32]));
        let mut minted = vec![0u8; 10 * 32];
        minted[10 * 32 - 1] = 1;
        let (url, rpc) = ace_stub(vec![json!("0x64"), json!(format!("0x{}", hex::encode(minted)))]);
        let client = crate::evm_vault::EvmVaultClient::new(url, "bsc");
        let mut checkpoint = ChainCheckpoint::default();
        checkpoint.processed_deposits.insert(deposit_id.clone());
        // 2026-11-21 simulated mainnet: a vault call awaiting confirmation is kept as a marker next to the deposit
        // ids; reading it as a deposit id failed every round on the Base relayer.
        checkpoint.processed_deposits.insert(format!("commit_pending:bsc:0x{}", hex::encode([0xBBu8; 32])));
        let key = k256::ecdsa::SigningKey::from_slice(&[1u8; 32]).unwrap();

        mark_minted_pending_evm(&client, [0x55; 20], [0x77; 20], &key, "", 10, &mut checkpoint, &mut Round::new("bsc"))
            .await
            .unwrap();

        let requests = rpc.join().unwrap();
        assert_eq!(requests[1]["method"], "eth_call");
        assert_eq!(requests[1]["params"][1], "0x5a");
        assert!(checkpoint.processed_deposits.contains(&format!("minted:{deposit_id}")));
    }

    #[test]
    fn test_chain_monitor_creation() {
        let monitor = ChainMonitor::new(
            "ethereum".to_string(),
            "https://eth.example.com".to_string(),
            12,
            12,
        );

        assert_eq!(monitor.chain_name, "ethereum");
        assert_eq!(monitor.finality_blocks, 12);
    }

    #[test]
    fn vault_deposits_failing_local_checks_are_skipped_not_retried() {
        let submitter = DepositSubmitter::new(String::new(), String::new(), String::new(), 1_000);
        let deposit = |amount: u128| DepositEvent {
            deposit_id: format!("0x{}", "11".repeat(32)),
            intent_id: format!("0x{}", "22".repeat(32)),
            source_chain: "bsc".into(),
            token: format!("0x{}", "00".repeat(20)),
            amount,
            recipient: format!("0x{}", "33".repeat(32)),
            source_sender: format!("0x{}", "44".repeat(20)),
            source_chain_id: 97,
            source_contract: format!("0x{}", "55".repeat(20)),
            source_nonce: 0,
            block_number: 1,
            tx_hash: String::new(),
            timestamp: 0,
        };
        let mut checkpoint = ChainCheckpoint::default();

        assert!(!skip_rejected_deposit(
            &submitter,
            &deposit(1_000),
            &mut checkpoint
        ));
        assert!(checkpoint.processed_deposits.is_empty());

        let oversized = deposit(1_001);
        assert!(skip_rejected_deposit(
            &submitter,
            &oversized,
            &mut checkpoint
        ));
        assert!(checkpoint
            .processed_deposits
            .contains(&format!("skip:{}", oversized.deposit_id)));
        // Once recorded, the skip holds without re-validating.
        assert!(skip_rejected_deposit(
            &submitter,
            &oversized,
            &mut checkpoint
        ));
    }

    #[test]
    fn test_deposit_processing_idempotency() {
        let mut monitor = ChainMonitor::new(
            "ethereum".to_string(),
            "https://eth.example.com".to_string(),
            12,
            12,
        );

        let deposit_id = "test-deposit-123";

        assert!(!monitor.is_processed(deposit_id));
        monitor.mark_processed(deposit_id);
        assert!(monitor.is_processed(deposit_id));
    }

    #[test]
    fn checkpoint_advances_only_when_explicitly_committed() {
        let mut monitor = ChainMonitor::new(
            "ethereum".to_string(),
            "https://eth.example.com".to_string(),
            12,
            12,
        );

        assert_eq!(monitor.checkpoint().last_scanned_block, 0);
        monitor.advance_checkpoint(100);
        assert_eq!(monitor.checkpoint().last_scanned_block, 100);
        monitor.advance_checkpoint(50);
        assert_eq!(monitor.checkpoint().last_scanned_block, 100);
    }

    /// Tron full-node stub for `scan_and_drive_tron`: block 1 holds two transactions, the second emits the vault's
    /// `Pooled`. `receipts` is its answer for the whole block. Counts every request.
    fn tron_block_stub(vault: [u8; 20], deposit_id: [u8; 32], receipts: Value) -> (String, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
        use std::io::{Read, Write};
        let mut data = vec![0u8; 5 * 32];
        data[2 * 32 - 1] = 100;
        data[2 * 32..3 * 32].fill(3);
        data[5 * 32 - 1] = 7;
        let log = json!([{
            "address": hex::encode(vault),
            "topics": [
                hex::encode(crate::tron::pooled_event_topic()),
                hex::encode(deposit_id),
                hex::encode([2u8; 32]),
                format!("{}{}", "00".repeat(12), "33".repeat(20)),
            ],
            "data": hex::encode(data),
        }]);
        let receipts = if receipts.is_null() { json!([{"id": "aa"}, {"id": "bb", "log": log}]) } else { receipts };
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let count = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let seen = count.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let mut stream = stream.unwrap();
                let mut request = vec![];
                let mut buf = [0; 4096];
                while !String::from_utf8_lossy(&request).ends_with('}') {
                    let n = stream.read(&mut buf).unwrap();
                    if n == 0 { break; }
                    request.extend_from_slice(&buf[..n]);
                }
                seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let request = String::from_utf8_lossy(&request).into_owned();
                let payload = if request.contains("/getblockbynum") {
                    json!({"block_header": {"raw_data": {"number": 1}}, "transactions": [{"txID": "aa"}, {"txID": "bb"}]})
                } else if request.contains("/gettransactioninfobyblocknum") {
                    receipts.clone()
                } else if request.contains("\"bb\"") {
                    json!({"id": "bb", "log": log})
                } else {
                    json!({"id": "aa"})
                }
                .to_string();
                write!(stream, "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}", payload.len()).unwrap();
            }
        });
        (url, count)
    }

    async fn scan_tron_stub(receipts: Value) -> (Result<bool>, crate::storage::ChainCheckpoint, usize, String) {
        let (vault, deposit_id) = ([0x22u8; 20], [0x11u8; 32]);
        let (url, requests) = tron_block_stub(vault, deposit_id, receipts);
        let submitter = DepositSubmitter::new(String::new(), String::new(), String::new(), u128::MAX);
        let key = k256::ecdsa::SigningKey::from_slice(&[1u8; 32]).unwrap();
        let mut checkpoint = crate::storage::ChainCheckpoint::default();
        let mut round = Round::new("tron");
        let scanned = scan_and_drive_tron(
            &crate::tron::TronHttpClient::new(url), &vault, [0x33; 20], &key, &submitter, 3448148188, 1, 1,
            &mut checkpoint, &mut round,
        )
        .await;
        (scanned, checkpoint, requests.load(std::sync::atomic::Ordering::SeqCst), format!("0x{}", hex::encode(deposit_id)))
    }

    /// One scan reads each block once, with one request for all its receipts, and still finds the vault's events.
    #[tokio::test]
    async fn tron_scan_reads_each_block_once() {
        let (scanned, checkpoint, requests, id) = scan_tron_stub(Value::Null).await;
        assert!(scanned.unwrap());
        assert!(
            checkpoint.awaiting_mint.contains_key(&id) || checkpoint.processed_deposits.contains(&format!("skip:{id}")),
            "the Pooled event was not found"
        );
        assert_eq!(requests, 2, "one request for the block and one for its receipts");
    }

    /// A node that does not have a block's receipts answers with an empty or partial list. The scan must fail, so the
    /// cursor stays and the block is read again, instead of passing over a deposit.
    #[tokio::test]
    async fn tron_scan_fails_when_a_receipt_is_missing() {
        for receipts in [json!([]), json!([{"id": "aa"}])] {
            let (scanned, ..) = scan_tron_stub(receipts.clone()).await;
            assert!(scanned.is_err(), "accepted incomplete receipts {receipts}");
        }
    }
}
