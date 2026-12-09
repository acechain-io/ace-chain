//! AceEvmVault helpers (Ethereum, BSC, Base) — same hatch/pool/commit/release ABI as AceTronVault.
//!
//! When `ACE_DEFI_{ETH,BSC,BASE}_L2_VAULT` is enabled (default), that chain's
//! ingress/egress drive AceEvmVault like Tron drives AceTronVault. Set it to
//! `0` to keep BridgeDeposit + ProofVerifiedRelease for that chain.

use crate::error::{RelayerError, Result};
use crate::phase_b::{PhaseBAttestation, PhaseBRelease};
use crate::tron::{
    deposit_event_topic, mark_minted_parameter, pool_parameter, pooled_event_topic,
    tron_commit_calldata, tron_escape_release_parameter, TRON_ESCAPE_RELEASE_SELECTOR_STR,
};
use crate::types::DepositEvent;
use serde_json::{json, Value};
use tiny_keccak::{Hasher, Keccak};

/// Env-var prefix for an AceEvmVault chain (`ETH_RPC_URL`, `BSC_RPC_URL`, `BASE_RPC_URL`).
pub fn env_prefix(chain_name: &str) -> Option<String> {
    match chain_name.to_ascii_lowercase().as_str() {
        "ethereum" => Some("ETH".to_string()),
        "bsc" => Some("BSC".to_string()),
        "base" => Some("BASE".to_string()),
        // A chain registered in the chain registry as an AceEvmVault chain is configured under its own name.
        name => crate::registry::registered_evm(name).map(|record| crate::registry::env_key(&record.name)),
    }
}

/// AceEvmVault closed loop for `chain_name`. Default **on** for every chain in
/// [`ace_defi::EVM_L2_VAULT_CHAINS`]. Set `ACE_DEFI_{ETH,BSC,BASE}_L2_VAULT=0` for
/// legacy BridgeDeposit / ProofVerifiedRelease on that chain.
pub fn evm_l2_vault_enabled(chain_name: &str) -> bool {
    let Some(prefix) = env_prefix(chain_name) else {
        return false;
    };
    let var = format!("ACE_DEFI_{prefix}_L2_VAULT");
    match std::env::var(&var) {
        Err(_) => true,
        Ok(value) => match value.trim().to_ascii_lowercase().as_str() {
            "" | "1" | "true" | "yes" | "on" => true,
            "0" | "false" | "no" | "off" => false,
            other => {
                tracing::warn!("unknown {var}={other:?}; treating as enabled");
                true
            }
        },
    }
}

/// Optional override for the first block to scan when no checkpoint exists
/// (`{ETH,BSC,BASE}_VAULT_START_BLOCK`). Unset, ingress finds the deployment block.
pub fn vault_start_block(chain_name: &str) -> Option<u64> {
    env_prefix(chain_name)
        .and_then(|prefix| std::env::var(format!("{prefix}_VAULT_START_BLOCK")).ok())
        .and_then(|value| value.trim().parse().ok())
}

/// Lowest block in `0..=latest` whose timestamp is at or after `target`
/// (`latest` when none is). Block timestamps never decrease, so this is a
/// binary search over headers and needs no archive node.
pub async fn first_block_at_or_after<F, Fut>(
    latest: u64,
    target: u64,
    mut timestamp: F,
) -> Result<u64>
where
    F: FnMut(u64) -> Fut,
    Fut: std::future::Future<Output = Result<u64>>,
{
    let (mut lo, mut hi) = (0u64, latest);
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        if timestamp(mid).await? >= target {
            hi = mid;
        } else {
            lo = mid + 1;
        }
    }
    Ok(lo)
}

/// Max blocks per `eth_getLogs` window (`{ETH,BSC}_LOG_BLOCK_RANGE`, default
/// 5000). Public BSC endpoints reject unbounded ranges.
pub fn log_block_range(chain_name: &str) -> u64 {
    env_prefix(chain_name)
        .and_then(|prefix| std::env::var(format!("{prefix}_LOG_BLOCK_RANGE")).ok())
        .and_then(|value| value.trim().parse().ok())
        .filter(|range| *range > 0)
        .unwrap_or(5_000)
}

pub fn pool_selector() -> [u8; 4] {
    selector(b"pool(bytes32)")
}

pub fn mark_minted_selector() -> [u8; 4] {
    selector(b"markMinted(bytes32,bytes32[])")
}

pub fn deployed_at_selector() -> [u8; 4] {
    selector(b"deployedAt()")
}

pub fn frozen_selector() -> [u8; 4] {
    selector(b"frozen()")
}

pub fn deposits_selector() -> [u8; 4] {
    selector(b"deposits(bytes32)")
}

fn selector(signature: &[u8]) -> [u8; 4] {
    let mut hash = [0u8; 32];
    let mut hasher = Keccak::v256();
    hasher.update(signature);
    hasher.finalize(&mut hash);
    let mut out = [0u8; 4];
    out.copy_from_slice(&hash[..4]);
    out
}

pub fn pool_calldata(deposit_id: &[u8; 32]) -> Vec<u8> {
    let mut data = pool_selector().to_vec();
    data.extend_from_slice(&pool_parameter(deposit_id));
    data
}

pub fn mark_minted_calldata(deposit_id: &[u8; 32], proof: &[[u8; 32]]) -> Vec<u8> {
    let mut data = mark_minted_selector().to_vec();
    data.extend_from_slice(&mark_minted_parameter(deposit_id, proof));
    data
}

pub fn commit_calldata(release: &PhaseBRelease, attestations: &[PhaseBAttestation]) -> Vec<u8> {
    tron_commit_calldata(release, attestations)
}

pub fn escape_release_calldata(release: &PhaseBRelease) -> Vec<u8> {
    let mut data = selector(TRON_ESCAPE_RELEASE_SELECTOR_STR.as_bytes()).to_vec();
    data.extend_from_slice(&tron_escape_release_parameter(release));
    data
}

/// Minimal EVM JSON-RPC client for AceEvmVault drive loops.
pub struct EvmVaultClient {
    pub rpc_url: String,
    /// ACE destination name stamped on decoded deposits (`ethereum`, `bsc`, `base`).
    pub chain_name: String,
}

impl EvmVaultClient {
    pub fn new(rpc_url: impl Into<String>, chain_name: impl Into<String>) -> Self {
        Self {
            rpc_url: rpc_url.into(),
            chain_name: chain_name.into(),
        }
    }

    pub async fn json_rpc(&self, method: &str, params: Value) -> Result<Value> {
        if std::env::var("ACE_DEFI_RELAYER_ALLOW_MOCK_RPC").as_deref() == Ok("1") {
            return mock_rpc(method);
        }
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
            .map_err(|e| RelayerError::RpcError(e.to_string()))?;
        let value: Value = response
            .json()
            .await
            .map_err(|e| RelayerError::RpcError(e.to_string()))?;
        if let Some(error) = value.get("error") {
            return Err(RelayerError::RpcError(format!("{method} failed: {error}")));
        }
        value
            .get("result")
            .cloned()
            .ok_or_else(|| RelayerError::RpcError(format!("{method} missing result")))
    }

    pub async fn current_block(&self) -> Result<u64> {
        let value = self.json_rpc("eth_blockNumber", json!([])).await?;
        parse_quantity_str(value.as_str().unwrap_or_default(), "eth_blockNumber")
    }

    /// The newest block treated as final. Ethereum and Base (OP Stack) answer the `finalized`
    /// tag: the latest block on Base is the sequencer's and not yet on L1, and either chain's tip can reorg. Other
    /// chains count `finality_blocks` below the latest block.
    pub async fn finalized_block(&self, finality_blocks: u64) -> Result<u64> {
        if !uses_finalized_tag(&self.chain_name) {
            return Ok(self.current_block().await?.saturating_sub(finality_blocks));
        }
        let block = self.json_rpc("eth_getBlockByNumber", json!(["finalized", false])).await?;
        parse_quantity_str(block.get("number").and_then(Value::as_str).unwrap_or_default(), "finalized block number")
    }

    pub async fn chain_id(&self) -> Result<u64> {
        let value = self.json_rpc("eth_chainId", json!([])).await?;
        parse_quantity_str(value.as_str().unwrap_or_default(), "eth_chainId")
    }

    pub async fn block_timestamp(&self, number: u64) -> Result<u64> {
        let block = self
            .json_rpc(
                "eth_getBlockByNumber",
                json!([format!("0x{number:x}"), false]),
            )
            .await?;
        parse_quantity_str(
            block
                .get("timestamp")
                .and_then(Value::as_str)
                .unwrap_or_default(),
            "block timestamp",
        )
    }

    /// Block the vault was deployed in: the first block at or after `deployedAt()`.
    pub async fn deployment_block(&self, vault: [u8; 20]) -> Result<u64> {
        if std::env::var("ACE_DEFI_RELAYER_ALLOW_MOCK_RPC").as_deref() == Ok("1") {
            return Ok(0);
        }
        let result = self
            .json_rpc(
                "eth_call",
                json!([{
                    "to": format!("0x{}", hex::encode(vault)),
                    "data": format!("0x{}", hex::encode(deployed_at_selector())),
                }, "latest"]),
            )
            .await?;
        let bytes = hex::decode(result.as_str().unwrap_or_default().trim_start_matches("0x"))
            .map_err(|e| RelayerError::RpcError(format!("deployedAt() result is not hex: {e}")))?;
        let word: [u8; 32] = bytes.as_slice().try_into().map_err(|_| {
            RelayerError::RpcError(format!("deployedAt() returned {} bytes", bytes.len()))
        })?;
        if word[..24].iter().any(|byte| *byte != 0) {
            return Err(RelayerError::RpcError("deployedAt() exceeds u64".into()));
        }
        let mut seconds = [0u8; 8];
        seconds.copy_from_slice(&word[24..]);
        let deployed_at = u64::from_be_bytes(seconds);
        let latest = self.current_block().await?;
        first_block_at_or_after(latest, deployed_at, |number| self.block_timestamp(number)).await
    }

    pub async fn frozen(&self, vault: [u8; 20]) -> Result<bool> {
        if std::env::var("ACE_DEFI_RELAYER_ALLOW_MOCK_RPC").as_deref() == Ok("1") {
            return Ok(false);
        }
        let data = format!("0x{}", hex::encode(frozen_selector()));
        let result = self
            .json_rpc(
                "eth_call",
                json!([{
                    "to": format!("0x{}", hex::encode(vault)),
                    "data": data,
                }, "latest"]),
            )
            .await?;
        let hex_str = result.as_str().unwrap_or_default();
        let bytes = hex::decode(hex_str.trim_start_matches("0x"))
            .map_err(|e| RelayerError::RpcError(format!("frozen() result is not hex: {e}")))?;
        Ok(bytes.last().copied().unwrap_or(0) != 0)
    }

    /// The vault's `lastCommitHeight()`: the ACE height of the root `releaseFromLastCommit` pays against.
    pub async fn last_commit_height(&self, vault: [u8; 20]) -> Result<u64> {
        let result = self
            .json_rpc(
                "eth_call",
                json!([{
                    "to": format!("0x{}", hex::encode(vault)),
                    "data": format!("0x{}", hex::encode(selector(b"lastCommitHeight()"))),
                }, "latest"]),
            )
            .await?;
        let words = decode_words(result.as_str().unwrap_or_default(), 1)?;
        u64::try_from(word_to_u128(&words[0])?)
            .map_err(|_| RelayerError::RpcError("lastCommitHeight() exceeds u64".into()))
    }

    /// The vault's `aceGenesisHash()`: the ACE genesis its Phase B digests are bound to.
    pub async fn ace_genesis_hash(&self, vault: [u8; 20]) -> Result<[u8; 32]> {
        let result = self
            .json_rpc(
                "eth_call",
                json!([{
                    "to": format!("0x{}", hex::encode(vault)),
                    "data": format!("0x{}", hex::encode(selector(b"aceGenesisHash()"))),
                }, "latest"]),
            )
            .await?;
        Ok(decode_words(result.as_str().unwrap_or_default(), 1)?[0])
    }

    /// The vault's `unbondDelay()` in seconds.
    pub async fn unbond_delay(&self, vault: [u8; 20]) -> Result<u64> {
        let result = self
            .json_rpc(
                "eth_call",
                json!([{
                    "to": format!("0x{}", hex::encode(vault)),
                    "data": format!("0x{}", hex::encode(selector(b"unbondDelay()"))),
                }, "latest"]),
            )
            .await?;
        let words = decode_words(result.as_str().unwrap_or_default(), 1)?;
        u64::try_from(word_to_u128(&words[0])?)
            .map_err(|_| RelayerError::RpcError("unbondDelay() exceeds u64".into()))
    }

    /// Return `(status, minted, refundAfter)` from the vault's public `deposits` mapping as of `block`. Callers pass
    /// a block at the configured finality depth, so a pool or markMinted seen only near the tip is not recorded.
    pub async fn deposit_state(
        &self,
        vault: [u8; 20],
        deposit_id: &[u8; 32],
        block: u64,
    ) -> Result<(u8, bool, u64)> {
        if std::env::var("ACE_DEFI_RELAYER_ALLOW_MOCK_RPC").as_deref() == Ok("1") {
            return Ok((1, false, u64::MAX));
        }
        let mut calldata = deposits_selector().to_vec();
        calldata.extend_from_slice(deposit_id);
        let result = self
            .json_rpc(
                "eth_call",
                json!([{
                    "to": format!("0x{}", hex::encode(vault)),
                    "data": format!("0x{}", hex::encode(calldata)),
                }, format!("0x{block:x}")]),
            )
            .await?;
        let words = decode_words(result.as_str().unwrap_or_default(), 10)?;
        if words[8][..31].iter().any(|byte| *byte != 0) {
            return Err(RelayerError::RpcError("vault deposit status exceeds u8".into()));
        }
        let refund_after = u64::try_from(word_to_u128(&words[5])?).unwrap_or(u64::MAX);
        Ok((words[8][31], words[9].iter().any(|byte| *byte != 0), refund_after))
    }

    /// The transaction that paid withdrawal `key`, when the vault's `released(key)` is set: the hash on the
    /// vault's `Released` log for that key, searched from the vault start block in `log_block_range` windows.
    /// `None` when the vault has not paid it. The caller must still confirm and check that transaction's receipt.
    pub async fn released_tx_hash(&self, vault: [u8; 20], key: &[u8; 32]) -> Result<Option<String>> {
        let mut calldata = selector(b"released(bytes32)").to_vec();
        calldata.extend_from_slice(key);
        let result = self
            .json_rpc(
                "eth_call",
                json!([{
                    "to": format!("0x{}", hex::encode(vault)),
                    "data": format!("0x{}", hex::encode(calldata)),
                }, "latest"]),
            )
            .await?;
        match word_to_u128(&decode_words(result.as_str().unwrap_or_default(), 1)?[0])? {
            0 => return Ok(None),
            1 => {}
            _ => return Err(RelayerError::RpcError("released(bytes32) returned an invalid ABI bool".into())),
        }
        let mut from = match vault_start_block(&self.chain_name) {
            Some(block) => block,
            None => self.deployment_block(vault).await?,
        };
        let latest = self.current_block().await?;
        let range = log_block_range(&self.chain_name);
        while from <= latest {
            let to = latest.min(from.saturating_add(range - 1));
            let logs = self
                .json_rpc(
                    "eth_getLogs",
                    json!([{
                        "address": format!("0x{}", hex::encode(vault)),
                        "fromBlock": format!("0x{from:x}"),
                        "toBlock": format!("0x{to:x}"),
                        "topics": [
                            format!("0x{}", hex::encode(crate::tron::released_event_topic())),
                            format!("0x{}", hex::encode(key)),
                        ],
                    }]),
                )
                .await?;
            let logs = logs
                .as_array()
                .ok_or_else(|| RelayerError::RpcError("eth_getLogs returned non-array".into()))?;
            if let Some(log) = logs.first() {
                let hash = log.get("transactionHash").and_then(Value::as_str).ok_or_else(|| {
                    RelayerError::RpcError("Released log is missing transactionHash".into())
                })?;
                return Ok(Some(hash.to_owned()));
            }
            from = to + 1;
        }
        Err(RelayerError::WithdrawalError(
            "AceEvmVault reports released; its Released log is not visible yet".into(),
        ))
    }

    pub async fn scan_lock_events(
        &self,
        vault: [u8; 20],
        from_block: u64,
        to_block: u64,
        topic0: [u8; 32],
        chain_id: u64,
    ) -> Result<Vec<DepositEvent>> {
        let logs = self
            .json_rpc(
                "eth_getLogs",
                json!([{
                    "address": format!("0x{}", hex::encode(vault)),
                    "fromBlock": format!("0x{from_block:x}"),
                    "toBlock": format!("0x{to_block:x}"),
                    "topics": [format!("0x{}", hex::encode(topic0))],
                }]),
            )
            .await?;
        let logs = logs
            .as_array()
            .cloned()
            .ok_or_else(|| RelayerError::RpcError("eth_getLogs returned non-array".into()))?;
        let mut events = Vec::new();
        for log in logs {
            if let Some(event) =
                decode_vault_lock_log(&log, &vault, topic0, chain_id, &self.chain_name)?
            {
                events.push(event);
            }
        }
        Ok(events)
    }

    pub async fn scan_deposit_events(
        &self,
        vault: [u8; 20],
        from_block: u64,
        to_block: u64,
        chain_id: u64,
    ) -> Result<Vec<DepositEvent>> {
        self.scan_lock_events(vault, from_block, to_block, deposit_event_topic(), chain_id)
            .await
    }

    pub async fn scan_pooled_events(
        &self,
        vault: [u8; 20],
        from_block: u64,
        to_block: u64,
        chain_id: u64,
    ) -> Result<Vec<DepositEvent>> {
        self.scan_lock_events(vault, from_block, to_block, pooled_event_topic(), chain_id)
            .await
    }

    /// Sign and broadcast a contract call against the AceEvmVault.
    pub async fn send_call(
        &self,
        signing_key: &k256::ecdsa::SigningKey,
        from: [u8; 20],
        vault: [u8; 20],
        data: Vec<u8>,
    ) -> Result<String> {
        let from_hex = format!("0x{}", hex::encode(from));
        let chain_id = self
            .json_rpc("eth_chainId", json!([]))
            .await?
            .as_str()
            .and_then(crate::egress::parse_quantity)
            .ok_or_else(|| RelayerError::RpcError("invalid eth_chainId".into()))?;
        let nonce = self
            .json_rpc("eth_getTransactionCount", json!([from_hex, "pending"]))
            .await?
            .as_str()
            .and_then(crate::egress::parse_quantity)
            .ok_or_else(|| RelayerError::RpcError("invalid eth_getTransactionCount".into()))?;
        let gas_price = self
            .json_rpc("eth_gasPrice", json!([]))
            .await?
            .as_str()
            .and_then(crate::egress::parse_quantity)
            .unwrap_or(1_000_000_000);
        let gas_limit = 500_000u64;
        let (raw_tx, _tx_hash) = crate::egress::sign_legacy_eip155_transaction(
            signing_key,
            chain_id,
            nonce,
            gas_price,
            gas_limit,
            vault,
            0,
            &data,
        )?;
        let sent = self
            .json_rpc("eth_sendRawTransaction", json!([raw_tx]))
            .await?
            .as_str()
            .map(str::to_string)
            .ok_or_else(|| RelayerError::RpcError("eth_sendRawTransaction non-string".into()))?;
        Ok(sent)
    }

    /// Wait until `tx_hash` is included; `true` when it succeeded, `false` when it reverted.
    pub async fn wait_for_success(&self, tx_hash: &str) -> Result<bool> {
        let started = std::time::Instant::now();
        loop {
            match self.poll_finalized_success(tx_hash, 0).await? {
                Some(result) => return Ok(result),
                None => {
                    if started.elapsed().as_secs() > 900 {
                        return Err(RelayerError::RpcError(format!(
                            "timed out waiting for vault call receipt {tx_hash}"
                        )));
                    }
                    tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                }
            }
        }
    }

    /// One check of confirmation depth. `None` means waiting: no receipt
    /// yet, or a successful receipt not yet buried under `confirmations`. The ingress round must
    /// store the tx hash and continue next round instead of blocking the heartbeat.
    pub async fn poll_finalized_success(
        &self,
        tx_hash: &str,
        confirmations: u64,
    ) -> Result<Option<bool>> {
        if std::env::var("ACE_DEFI_RELAYER_ALLOW_MOCK_RPC").as_deref() == Ok("1") {
            return Ok(Some(true));
        }
        let receipt = self
            .json_rpc("eth_getTransactionReceipt", json!([tx_hash]))
            .await?;
        if receipt.is_null() {
            return Ok(None);
        }
        if receipt.get("status").and_then(Value::as_str) != Some("0x1") {
            return Ok(Some(false));
        }
        let included = parse_quantity_str(
            receipt
                .get("blockNumber")
                .and_then(Value::as_str)
                .unwrap_or_default(),
            "receipt blockNumber",
        )?;
        if self.finalized_block(confirmations).await? >= included {
            return Ok(Some(true));
        }
        Ok(None)
    }
}

fn decode_vault_lock_log(
    log: &Value,
    vault: &[u8; 20],
    topic0: [u8; 32],
    chain_id: u64,
    source_chain: &str,
) -> Result<Option<DepositEvent>> {
    let address = log
        .get("address")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let log_address = parse_evm_address(address)?;
    if &log_address != vault {
        return Ok(None);
    }
    let topics = log
        .get("topics")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if topics.len() < 4 {
        return Ok(None);
    }
    let got0 = parse_topic32(topics[0].as_str().unwrap_or_default())?;
    if got0 != topic0 {
        return Ok(None);
    }
    let deposit_id = format!("0x{}", strip_hex(topics[1].as_str().unwrap_or_default()));
    let intent_id = format!("0x{}", strip_hex(topics[2].as_str().unwrap_or_default()));
    let user_topic = strip_hex(topics[3].as_str().unwrap_or_default());
    let user = format!(
        "0x{}",
        user_topic
            .get(24..)
            .ok_or_else(|| RelayerError::RpcError("vault log user topic is too short".into()))?
    );
    let data = log.get("data").and_then(Value::as_str).unwrap_or_default();
    let words = decode_words(data, 5)?;
    let token = format!("0x{}", hex::encode(&words[0][12..]));
    let amount = word_to_u128(&words[1])?;
    let recipient = format!("0x{}", hex::encode(words[2]));
    let timestamp = u64::try_from(word_to_u128(&words[3])?).unwrap_or(0);
    let source_nonce = u64::try_from(word_to_u128(&words[4])?)
        .map_err(|_| RelayerError::RpcError("deposit nonce exceeds u64".into()))?;
    let block_number = log
        .get("blockNumber")
        .and_then(Value::as_str)
        .map(|s| parse_quantity_str(s, "blockNumber"))
        .transpose()?
        .unwrap_or(0);
    let tx_hash = log
        .get("transactionHash")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    Ok(Some(DepositEvent {
        deposit_id,
        intent_id,
        source_chain: source_chain.to_string(),
        token,
        amount,
        recipient,
        source_sender: user,
        source_chain_id: chain_id,
        source_contract: format!("0x{}", hex::encode(vault)),
        source_nonce,
        block_number,
        tx_hash,
        timestamp,
    }))
}

pub fn parse_evm_address(value: &str) -> Result<[u8; 20]> {
    let bytes = hex::decode(strip_hex(value))
        .map_err(|e| RelayerError::ConfigError(format!("invalid EVM address: {e}")))?;
    bytes.try_into().map_err(|bytes: Vec<u8>| {
        RelayerError::ConfigError(format!("EVM address must be 20 bytes, got {}", bytes.len()))
    })
}

fn parse_topic32(value: &str) -> Result<[u8; 32]> {
    let bytes = hex::decode(strip_hex(value))
        .map_err(|e| RelayerError::RpcError(format!("invalid log topic: {e}")))?;
    bytes.try_into().map_err(|bytes: Vec<u8>| {
        RelayerError::RpcError(format!("topic must be 32 bytes, got {}", bytes.len()))
    })
}

fn decode_words(data: &str, expected: usize) -> Result<Vec<[u8; 32]>> {
    let bytes = hex::decode(strip_hex(data))
        .map_err(|e| RelayerError::RpcError(format!("invalid log data: {e}")))?;
    if bytes.len() < expected * 32 {
        return Err(RelayerError::RpcError("log data too short".into()));
    }
    Ok(bytes
        .chunks_exact(32)
        .take(expected)
        .map(|chunk| {
            let mut word = [0u8; 32];
            word.copy_from_slice(chunk);
            word
        })
        .collect())
}

fn word_to_u128(word: &[u8; 32]) -> Result<u128> {
    if word[..16].iter().any(|b| *b != 0) {
        return Err(RelayerError::RpcError("word exceeds u128".into()));
    }
    let mut buf = [0u8; 16];
    buf.copy_from_slice(&word[16..]);
    Ok(u128::from_be_bytes(buf))
}

fn parse_quantity_str(value: &str, field: &str) -> Result<u64> {
    let trimmed = value.trim_start_matches("0x");
    if trimmed.is_empty() {
        return Ok(0);
    }
    u64::from_str_radix(trimmed, 16)
        .map_err(|e| RelayerError::RpcError(format!("invalid {field} hex quantity: {e}")))
}

fn strip_hex(value: &str) -> String {
    value.trim_start_matches("0x").to_ascii_lowercase()
}

/// Chains whose finality is read from the `finalized` block tag rather than a block depth.
pub fn uses_finalized_tag(chain_name: &str) -> bool {
    matches!(chain_name.to_ascii_lowercase().as_str(), "ethereum" | "base")
}

fn mock_rpc(method: &str) -> Result<Value> {
    match method {
        "eth_blockNumber" => Ok(json!("0x100")),
        "eth_getBlockByNumber" => Ok(json!({"number": "0x100"})),
        "eth_chainId" => Ok(json!("0x7a69")),
        "eth_getLogs" => Ok(json!([])),
        "eth_call" => Ok(json!(format!("0x{}", hex::encode([0u8; 32])))),
        _ => Ok(Value::Null),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evm_l2_vault_defaults_enabled_per_chain() {
        std::env::remove_var("ACE_DEFI_ETH_L2_VAULT");
        std::env::remove_var("ACE_DEFI_BSC_L2_VAULT");
        assert!(evm_l2_vault_enabled("ethereum"));
        assert!(evm_l2_vault_enabled("bsc"));
        assert!(!evm_l2_vault_enabled("tron"));
        std::env::set_var("ACE_DEFI_BSC_L2_VAULT", "0");
        assert!(!evm_l2_vault_enabled("bsc"));
        assert!(evm_l2_vault_enabled("ethereum"));
        std::env::set_var("ACE_DEFI_BSC_L2_VAULT", "1");
        assert!(evm_l2_vault_enabled("bsc"));
        std::env::remove_var("ACE_DEFI_BSC_L2_VAULT");
    }

    /// Base counted 20 blocks below the sequencer's latest block, which is not yet on L1. Ethereum
    /// and Base read the `finalized` tag; BSC keeps its configured depth.
    #[tokio::test]
    async fn finalized_block_uses_the_finalized_tag_on_ethereum_and_base() {
        for chain in ["ethereum", "base"] {
            let (url, rpc) = crate::ingress::tests::ace_stub(vec![json!({"number": "0x64"})]);
            assert_eq!(EvmVaultClient::new(url, chain).finalized_block(20).await.unwrap(), 0x64);
            let requests = rpc.join().unwrap();
            assert_eq!(requests[0]["method"], "eth_getBlockByNumber", "{chain}");
            assert_eq!(requests[0]["params"][0], "finalized", "{chain}");
        }
        let (url, rpc) = crate::ingress::tests::ace_stub(vec![json!("0x64")]);
        assert_eq!(EvmVaultClient::new(url, "bsc").finalized_block(15).await.unwrap(), 0x64 - 15);
        assert_eq!(rpc.join().unwrap()[0]["method"], "eth_blockNumber");
    }

    #[tokio::test]
    async fn deployment_search_finds_the_first_block_at_the_timestamp() {
        // Block n has timestamp 3 * (n / 2): equal timestamps come in pairs.
        let timestamp = |number: u64| async move { Ok(3 * (number / 2)) };
        assert_eq!(
            first_block_at_or_after(1_000, 0, timestamp).await.unwrap(),
            0
        );
        assert_eq!(
            first_block_at_or_after(1_000, 30, timestamp).await.unwrap(),
            20
        );
        assert_eq!(
            first_block_at_or_after(1_000, 31, timestamp).await.unwrap(),
            22
        );
        assert_eq!(
            first_block_at_or_after(1_000, u64::MAX, timestamp)
                .await
                .unwrap(),
            1_000
        );
        assert_eq!(first_block_at_or_after(0, 5, timestamp).await.unwrap(), 0);
    }

    #[test]
    fn decoded_vault_deposits_carry_the_client_chain() {
        let vault = [0x55u8; 20];
        let topic0 = deposit_event_topic();
        let mut data = Vec::new();
        for word in [
            [0u8; 32],
            {
                let mut amount = [0u8; 32];
                amount[16..].copy_from_slice(&(3u128 << 70).to_be_bytes());
                amount
            },
            [0x11; 32],
            [0u8; 32],
            [0u8; 32],
        ] {
            data.extend_from_slice(&word);
        }
        let log = json!({
            "address": format!("0x{}", hex::encode(vault)),
            "topics": [
                format!("0x{}", hex::encode(topic0)),
                format!("0x{}", hex::encode([0xAA; 32])),
                format!("0x{}", hex::encode([0xBB; 32])),
                format!("0x{}{}", "00".repeat(12), hex::encode([0x22; 20])),
            ],
            "data": format!("0x{}", hex::encode(data)),
            "blockNumber": "0x10",
        });
        let event = decode_vault_lock_log(&log, &vault, topic0, 97, "bsc")
            .unwrap()
            .unwrap();
        assert_eq!(event.source_chain, "bsc");
        assert_eq!(event.source_chain_id, 97);
        assert_eq!(event.amount, 3u128 << 70);
    }

    #[test]
    fn pool_calldata_is_selector_plus_deposit_id() {
        let id = [0xABu8; 32];
        let data = pool_calldata(&id);
        assert_eq!(&data[..4], &pool_selector());
        assert_eq!(&data[4..], &id);
    }
}
