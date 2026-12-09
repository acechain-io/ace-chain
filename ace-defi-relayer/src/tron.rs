//! Tron full-node HTTP client and AceTronVault calldata.
//!
//! Tron is not Ethereum JSON-RPC. Ingress, pool, commit, markMinted and
//! Phase B release all go through `/wallet/*` on a Tron full node or TronGrid.

use crate::error::{RelayerError, Result};
use crate::phase_b::{PhaseBAttestation, PhaseBCommittee, PhaseBRelease, ATTESTATION_SIZE};
use crate::types::DepositEvent;
use ace_defi::phase_b_egress::{
    is_l2_vault_destination, is_tron_l2_destination, phase_b_header_digest_for_destination,
    phase_b_merkle_root,
};
use k256::ecdsa::SigningKey as EvmSigningKey;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tiny_keccak::{Hasher, Keccak};

/// `Pooled(bytes32,bytes32,address,address,uint256,bytes32,uint256,uint256)`
pub fn pooled_event_topic() -> [u8; 32] {
    keccak(b"Pooled(bytes32,bytes32,address,address,uint256,bytes32,uint256,uint256)")
}

/// `Deposit(bytes32,bytes32,address,address,uint256,bytes32,uint256,uint256)`
pub fn deposit_event_topic() -> [u8; 32] {
    keccak(b"Deposit(bytes32,bytes32,address,address,uint256,bytes32,uint256,uint256)")
}

/// `Released(bytes32,address,address,uint256,uint64,uint64,bytes32,bytes32)`
pub fn released_event_topic() -> [u8; 32] {
    keccak(b"Released(bytes32,address,address,uint256,uint64,uint64,bytes32,bytes32)")
}

fn keccak(data: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut hasher = Keccak::v256();
    hasher.update(data);
    hasher.finalize(&mut out);
    out
}

fn selector(signature: &[u8]) -> [u8; 4] {
    let hash = keccak(signature);
    let mut out = [0u8; 4];
    out.copy_from_slice(&hash[..4]);
    out
}

/// Tron HTTP uses 21-byte addresses: `0x41 || 20-byte TVM address`.
pub fn address_to_tron_hex(address: &[u8; 20]) -> String {
    let mut out = Vec::with_capacity(21);
    out.push(0x41);
    out.extend_from_slice(address);
    hex::encode(out)
}

pub fn parse_tron_address(value: &str) -> Result<[u8; 20]> {
    let trimmed = value.trim();
    if trimmed.starts_with('T') {
        let decoded = bs58::decode(trimmed)
            .into_vec()
            .map_err(|e| RelayerError::RpcError(format!("invalid Tron base58 address: {e}")))?;
        if decoded.len() != 25 || decoded[0] != 0x41 {
            return Err(RelayerError::RpcError(
                "Tron base58 address must decode to 0x41 || 20 bytes || checksum".into(),
            ));
        }
        let checksum = &Sha256::digest(Sha256::digest(&decoded[..21]))[..4];
        if checksum != &decoded[21..] {
            return Err(RelayerError::RpcError(
                "Tron base58 checksum mismatch".into(),
            ));
        }
        return decoded[1..21]
            .try_into()
            .map_err(|_| RelayerError::RpcError("Tron base58 payload is not 20 bytes".into()));
    }
    let bytes = hex::decode(trimmed.strip_prefix("0x").unwrap_or(trimmed))
        .map_err(|e| RelayerError::RpcError(format!("invalid Tron address hex: {e}")))?;
    match bytes.len() {
        20 => bytes
            .try_into()
            .map_err(|_| RelayerError::RpcError("Tron address must be 20 bytes".into())),
        21 if bytes[0] == 0x41 => bytes[1..]
            .try_into()
            .map_err(|_| RelayerError::RpcError("Tron address must be 20 bytes after 0x41".into())),
        other => Err(RelayerError::RpcError(format!(
            "Tron address must be 20 or 21 bytes, got {other}"
        ))),
    }
}

/// Wait before each scan request, at most 10 requests per second. Public Tron APIs limit how fast one address may
/// call them: from a server next to the Nile API, an unspaced scan got HTTP 429 on its 33rd request (2026-12-01).
const SCAN_REQUEST_INTERVAL: std::time::Duration = std::time::Duration::from_millis(100);

pub struct TronHttpClient {
    pub base_url: String,
}

impl TronHttpClient {
    pub fn new(base_url: impl Into<String>) -> Self {
        Self {
            base_url: base_url.into().trim_end_matches('/').to_string(),
        }
    }

    async fn post(&self, path: &str, body: Value) -> Result<Value> {
        let url = format!("{}{path}", self.base_url);
        let response = crate::http_client()
            .post(&url)
            .json(&body)
            .send()
            .await
            .map_err(|e| RelayerError::RpcError(format!("Tron {path}: {e}")))?;
        let value: Value = response
            .json()
            .await
            .map_err(|e| RelayerError::RpcError(format!("Tron {path} json: {e}")))?;
        if value.get("Error").is_some() {
            return Err(RelayerError::RpcError(format!(
                "Tron {path} failed: {value}"
            )));
        }
        Ok(value)
    }

    pub async fn current_block(&self) -> Result<u64> {
        if std::env::var("ACE_DEFI_RELAYER_ALLOW_MOCK_RPC").as_deref() == Ok("1") {
            return Ok(50_000_000);
        }
        let value = self.post("/wallet/getnowblock", json!({})).await?;
        value
            .pointer("/block_header/raw_data/number")
            .and_then(Value::as_u64)
            .ok_or_else(|| RelayerError::RpcError("getnowblock missing number".into()))
    }

    /// The vault's `(deposit, pooled)` events. Each block is read once, with one request for all its receipts.
    /// Every request waits [`SCAN_REQUEST_INTERVAL`] first.
    pub async fn scan_lock_events(
        &self,
        vault: &[u8; 20],
        from_block: u64,
        to_block: u64,
        chain_id: u64,
    ) -> Result<(Vec<DepositEvent>, Vec<DepositEvent>)> {
        if std::env::var("ACE_DEFI_RELAYER_ALLOW_MOCK_RPC").as_deref() == Ok("1") {
            return Ok((Vec::new(), Vec::new()));
        }
        let mut deposits = Vec::new();
        let mut pooled = Vec::new();
        for number in from_block..=to_block {
            tokio::time::sleep(SCAN_REQUEST_INTERVAL).await;
            let block = self
                .post(
                    "/wallet/getblockbynum",
                    json!({ "num": number, "visible": false }),
                )
                .await?;
            // `{}` (a node that does not have the block) or an error reply is not an empty block: read it again.
            if block.pointer("/block_header/raw_data/number").and_then(Value::as_u64) != Some(number) {
                return Err(RelayerError::RpcError(format!("Tron block {number}: the node did not return it")));
            }
            let Some(txs) = block.get("transactions").and_then(Value::as_array).filter(|txs| !txs.is_empty()) else {
                continue;
            };
            tokio::time::sleep(SCAN_REQUEST_INTERVAL).await;
            let receipts = self
                .post("/wallet/gettransactioninfobyblocknum", json!({ "num": number }))
                .await?;
            let receipts: std::collections::HashMap<&str, &Value> = receipts
                .as_array()
                .ok_or_else(|| RelayerError::RpcError(format!("Tron block {number}: expected a list of receipts")))?
                .iter()
                .filter_map(|receipt| Some((receipt.get("id")?.as_str()?, receipt)))
                .collect();
            for tx in txs {
                let Some(txid) = tx.get("txID").and_then(Value::as_str) else {
                    continue;
                };
                // A node without the block's receipts answers with an empty list: the block must be read again.
                let info = receipts
                    .get(txid)
                    .ok_or_else(|| RelayerError::RpcError(format!("Tron block {number}: no receipt for {txid}")))?;
                let Some(logs) = info.get("log").and_then(Value::as_array) else {
                    continue;
                };
                for log in logs {
                    for (topic0, events) in
                        [(deposit_event_topic(), &mut deposits), (pooled_event_topic(), &mut pooled)]
                    {
                        if let Some(event) = decode_lock_log(log, vault, topic0, "tron", chain_id, number, txid)? {
                            events.push(event);
                        }
                    }
                }
            }
        }
        Ok((deposits, pooled))
    }

    pub async fn trigger_and_broadcast(
        &self,
        signing_key: &EvmSigningKey,
        owner: [u8; 20],
        vault: [u8; 20],
        selector: &str,
        parameter: &[u8],
        call_value: u64,
    ) -> Result<String> {
        if std::env::var("ACE_DEFI_RELAYER_ALLOW_MOCK_RPC").as_deref() == Ok("1") {
            let mut hasher = Sha256::new();
            hasher.update(selector.as_bytes());
            hasher.update(parameter);
            return Ok(hex::encode(hasher.finalize()));
        }
        let unsigned = self
            .post(
                "/wallet/triggersmartcontract",
                json!({
                    "owner_address": address_to_tron_hex(&owner),
                    "contract_address": address_to_tron_hex(&vault),
                    "function_selector": selector,
                    "parameter": hex::encode(parameter),
                    "call_value": call_value,
                    "fee_limit": 1_000_000_000u64,
                }),
            )
            .await?;
        let mut tx = unsigned.get("transaction").cloned().ok_or_else(|| {
            RelayerError::RpcError("triggersmartcontract missing transaction".into())
        })?;
        let raw_hex = tx
            .get("raw_data_hex")
            .and_then(Value::as_str)
            .ok_or_else(|| RelayerError::RpcError("transaction missing raw_data_hex".into()))?;
        assert_triggered_tx_matches(owner, vault, selector, parameter, call_value, raw_hex)?;
        let raw = hex::decode(raw_hex)
            .map_err(|e| RelayerError::RpcError(format!("invalid raw_data_hex: {e}")))?;
        let digest = Sha256::digest(&raw);
        let (signature, recovery_id) = signing_key
            .sign_prehash_recoverable(&digest)
            .map_err(|e| RelayerError::SigningError(format!("Tron tx sign failed: {e}")))?;
        let mut sig = Vec::with_capacity(65);
        sig.extend_from_slice(&signature.to_bytes());
        sig.push(recovery_id.to_byte());
        tx.as_object_mut()
            .ok_or_else(|| RelayerError::RpcError("transaction is not an object".into()))?
            .insert("signature".into(), json!([hex::encode(sig)]));
        let broadcast = self.post("/wallet/broadcasttransaction", tx).await?;
        if broadcast.get("result").and_then(Value::as_bool) != Some(true) {
            return Err(RelayerError::RpcError(format!(
                "broadcasttransaction rejected: {broadcast}"
            )));
        }
        let txid = hex::encode(digest);
        if broadcast.get("txid").and_then(Value::as_str)
            .is_some_and(|returned| !returned.trim_start_matches("0x").eq_ignore_ascii_case(&txid)) {
            return Err(RelayerError::RpcError("broadcast returned a different signed transaction id".into()));
        }
        Ok(txid)
    }

    pub async fn wait_for_success(&self, txid: &str) -> Result<Value> {
        if std::env::var("ACE_DEFI_RELAYER_ALLOW_MOCK_RPC").as_deref() == Ok("1") {
            return Ok(json!({ "id": txid, "receipt": { "result": "SUCCESS" } }));
        }
        let timeout_secs = std::env::var("ACE_DEFI_EGRESS_RECEIPT_TIMEOUT_SECS")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(300);
        let started = std::time::Instant::now();
        let hex_id = txid.trim_start_matches("0x");
        loop {
            if started.elapsed().as_secs() > timeout_secs {
                return Err(RelayerError::RpcError(format!(
                    "timed out waiting for Tron tx {txid}"
                )));
            }
            if let Some(receipt) = self.finalized_receipt(hex_id).await? {
                return Ok(receipt);
            }
            tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
        }
    }

    pub(crate) async fn finalized_receipt(&self, txid: &str) -> Result<Option<Value>> {
        let id = txid.trim_start_matches("0x");
        let info = self.post("/walletsolidity/gettransactioninfobyid", json!({ "value": id })).await?;
        let Some(actual) = info["id"].as_str() else { return Ok(None) };
        if !actual.trim_start_matches("0x").eq_ignore_ascii_case(id) {
            return Err(RelayerError::RpcError("Tron returned a receipt for a different transaction".into()));
        }
        match info.pointer("/receipt/result").and_then(Value::as_str) {
            Some(result) if result.eq_ignore_ascii_case("SUCCESS") => Ok(Some(info)),
            Some(result) if !result.is_empty() => Err(RelayerError::PayoutReverted(format!("Tron tx {txid} failed: {result}"))),
            _ => Ok(None),
        }
    }

    /// The vault's `unbondDelay()` in seconds.
    pub async fn unbond_delay(&self, vault: [u8; 20]) -> Result<u64> {
        let value = self
            .post(
                "/walletsolidity/triggerconstantcontract",
                json!({
                    "owner_address": address_to_tron_hex(&vault),
                    "contract_address": address_to_tron_hex(&vault),
                    "function_selector": "unbondDelay()",
                    "parameter": "",
                }),
            )
            .await?;
        let bytes = value
            .get("constant_result")
            .and_then(Value::as_array)
            .and_then(|values| values.first())
            .and_then(Value::as_str)
            .and_then(|result| hex::decode(result).ok())
            .ok_or_else(|| RelayerError::RpcError("unbondDelay() returned no result".into()))?;
        if bytes.len() != 32 || bytes[..24].iter().any(|byte| *byte != 0) {
            return Err(RelayerError::RpcError("unbondDelay() is not a u64 word".into()));
        }
        Ok(u64::from_be_bytes(bytes[24..].try_into().expect("8 bytes")))
    }

    /// Return `(status, minted, refundAfter)` from the finalized vault `deposits` mapping.
    pub async fn deposit_state(&self, vault: [u8; 20], deposit_id: &[u8; 32]) -> Result<(u8, bool, u64)> {
        if std::env::var("ACE_DEFI_RELAYER_ALLOW_MOCK_RPC").as_deref() == Ok("1") {
            return Ok((1, false, u64::MAX));
        }
        let value = self
            .post(
                "/walletsolidity/triggerconstantcontract",
                json!({
                    "owner_address": address_to_tron_hex(&vault),
                    "contract_address": address_to_tron_hex(&vault),
                    "function_selector": "deposits(bytes32)",
                    "parameter": hex::encode(deposit_id),
                }),
            )
            .await?;
        let result = value
            .get("constant_result")
            .and_then(Value::as_array)
            .and_then(|values| values.first())
            .and_then(Value::as_str)
            .ok_or_else(|| RelayerError::RpcError("deposits() missing constant_result".into()))?;
        let bytes = hex::decode(result)
            .map_err(|e| RelayerError::RpcError(format!("deposits() result is not hex: {e}")))?;
        if bytes.len() < 10 * 32 {
            return Err(RelayerError::RpcError(format!(
                "deposits() returned {} bytes, expected at least 320",
                bytes.len()
            )));
        }
        let status_word = &bytes[8 * 32..9 * 32];
        if status_word[..31].iter().any(|byte| *byte != 0) {
            return Err(RelayerError::RpcError("vault deposit status exceeds u8".into()));
        }
        let minted = bytes[9 * 32..10 * 32].iter().any(|byte| *byte != 0);
        let refund_word: [u8; 32] = bytes[5 * 32..6 * 32].try_into().expect("32 bytes");
        let refund_after = u64::try_from(word_to_u128(&refund_word)?).unwrap_or(u64::MAX);
        Ok((status_word[31], minted, refund_after))
    }

    /// Timestamp, in seconds, of the latest solidified block: chain time that no fork can take back.
    pub async fn solidified_block_timestamp(&self) -> Result<u64> {
        let value = self.post("/walletsolidity/getnowblock", json!({})).await?;
        value
            .pointer("/block_header/raw_data/timestamp")
            .and_then(Value::as_u64)
            .map(|millis| millis / 1000)
            .ok_or_else(|| RelayerError::RpcError("solidified getnowblock missing timestamp".into()))
    }

    pub async fn frozen(&self, owner: [u8; 20], vault: [u8; 20]) -> Result<bool> {
        if std::env::var("ACE_DEFI_RELAYER_ALLOW_MOCK_RPC").as_deref() == Ok("1") {
            return Ok(false);
        }
        let word = self.vault_word(owner, vault, "frozen()").await?;
        match word {
            w if w == [0; 32] => Ok(false),
            w if w == u256_word(1) => Ok(true),
            _ => Err(RelayerError::RpcError("frozen() returned an invalid ABI bool".into())),
        }
    }

    pub(crate) async fn last_withdrawal_commit(
        &self,
        owner: [u8; 20],
        vault: [u8; 20],
    ) -> Result<(u64, [u8; 32])> {
        let height = self.vault_word(owner, vault, "lastCommitHeight()").await?;
        if height[..24] != [0; 24] {
            return Err(RelayerError::RpcError("lastCommitHeight() exceeds u64".into()));
        }
        let root = self.vault_word(owner, vault, "lastWithdrawalsRoot()").await?;
        if root == [0; 32] {
            return Err(RelayerError::WithdrawalError(
                "frozen Tron vault has no committed withdrawals root".into(),
            ));
        }
        Ok((u64::from_be_bytes(height[24..].try_into().expect("8 bytes")), root))
    }

    /// The vault's `aceGenesisHash()`: the ACE genesis its Phase B digests are bound to.
    pub(crate) async fn ace_genesis_hash(&self, owner: [u8; 20], vault: [u8; 20]) -> Result<[u8; 32]> {
        self.vault_word(owner, vault, "aceGenesisHash()").await
    }

    async fn vault_word(
        &self,
        owner: [u8; 20],
        vault: [u8; 20],
        selector: &str,
    ) -> Result<[u8; 32]> {
        self.vault_view_word("/wallet/triggerconstantcontract", owner, vault, selector, "").await?
            .ok_or_else(|| RelayerError::RpcError(format!("{selector} missing constant_result")))
    }

    async fn vault_view_word(
        &self, path: &str, owner: [u8; 20], vault: [u8; 20], selector: &str, parameter: &str,
    ) -> Result<Option<[u8; 32]>> {
        let value = self
            .post(
                path,
                json!({
                    "owner_address": address_to_tron_hex(&owner),
                    "contract_address": address_to_tron_hex(&vault),
                    "function_selector": selector,
                    "parameter": parameter,
                }),
            )
            .await?;
        if value.pointer("/result/result").and_then(Value::as_bool) == Some(false)
            || value.pointer("/result/code").and_then(Value::as_str) == Some("CONTRACT_EXE_ERROR")
        {
            return Ok(None);
        }
        let Some(result) = value
            .get("constant_result")
            .and_then(Value::as_array)
            .and_then(|arr| arr.first())
            .and_then(Value::as_str).filter(|s| !s.is_empty())
        else { return Ok(None) };
        let bytes = hex::decode(result)
            .map_err(|e| RelayerError::RpcError(format!("{selector} result is not hex: {e}")))?;
        bytes.try_into().map(Some)
            .map_err(|_| RelayerError::RpcError(format!("{selector} must return one ABI word")))
    }

    /// Confirmed receipts that may contain this withdrawal. A head-state release without a
    /// solidified receipt remains pending and must not trigger another payout.
    pub(crate) async fn released_receipts(&self, vault: [u8; 20], key: &[u8; 32]) -> Result<Option<Vec<Value>>> {
        if std::env::var("ACE_DEFI_RELAYER_ALLOW_MOCK_RPC").as_deref() == Ok("1") {
            return Ok(None);
        }
        let key = hex::encode(key);
        let paid = self.vault_view_word("/wallet/triggerconstantcontract", vault, vault, "released(bytes32)", &key).await?;
        if paid == Some([0; 32]) { return Ok(None); }
        if paid != Some(u256_word(1)) {
            return Err(RelayerError::RpcError("released(bytes32) returned an invalid ABI bool".into()));
        }
        let height = self.vault_view_word("/walletsolidity/triggerconstantcontract", vault, vault, "releasedAtBlock(bytes32)", &key).await?;
        if let Some(height) = height {
            if height[..24] != [0; 24] { return Err(RelayerError::RpcError("releasedAtBlock exceeds u64".into())); }
            let height = u64::from_be_bytes(height[24..].try_into().expect("8 bytes"));
            if height == 0 { return Ok(Some(vec![])); }
            let receipts = self.post("/walletsolidity/gettransactioninfobyblocknum", json!({"num":height})).await?;
            let receipts = receipts.as_array().ok_or_else(|| RelayerError::RpcError("expected a list of solidified receipts".into()))?;
            return Ok(Some(receipts.iter().filter(|r| r["blockNumber"].as_u64() == Some(height)).cloned().collect()));
        }
        // Older vaults have only the released flag. The event index locates a candidate,
        // but payment is acknowledged only from the independently fetched solidified receipt.
        let url = format!("{}/v1/contracts/{}/events", self.base_url, address_to_tron_hex(&vault));
        let mut cursor = String::new();
        let mut seen = std::collections::HashSet::new();
        loop {
            let mut request = crate::http_client().get(&url).query(&[
                ("event_name", "Released"), ("only_confirmed", "true"), ("limit", "200"),
            ]);
            if !cursor.is_empty() { request = request.query(&[("fingerprint", &cursor)]); }
            let page: Value = request.send().await.and_then(|r| r.error_for_status())
                .map_err(|e| RelayerError::RpcError(format!("Tron event index: {e}")))?
                .json().await.map_err(|e| RelayerError::RpcError(format!("Tron event index: {e}")))?;
            let events = page["data"].as_array().ok_or_else(|| RelayerError::RpcError("Tron event index missing data".into()))?;
            for event in events {
                let event_key = event.pointer("/result/withdrawalId").or_else(|| event.pointer("/result/0"));
                if event_key.and_then(Value::as_str).is_some_and(|s| s.trim_start_matches("0x").eq_ignore_ascii_case(&key)) {
                    let id = event["transaction_id"].as_str().ok_or_else(|| RelayerError::RpcError("Tron release event missing txid".into()))?;
                    return Ok(Some(self.finalized_receipt(id).await?.into_iter().collect()));
                }
            }
            let Some(next) = page.pointer("/meta/fingerprint").and_then(Value::as_str).filter(|s| !s.is_empty()) else {
                return Ok(Some(vec![]));
            };
            if !seen.insert(next.to_owned()) { return Err(RelayerError::RpcError("Tron event index repeated its cursor".into())); }
            cursor = next.to_owned();
        }
    }

    pub async fn pool_deposit(
        &self,
        signing_key: &EvmSigningKey,
        owner: [u8; 20],
        vault: [u8; 20],
        deposit_id: &[u8; 32],
    ) -> Result<String> {
        self.trigger_and_broadcast(
            signing_key,
            owner,
            vault,
            POOL_SELECTOR,
            &pool_parameter(deposit_id),
            0,
        )
        .await
    }

    pub async fn mark_minted(
        &self,
        signing_key: &EvmSigningKey,
        owner: [u8; 20],
        vault: [u8; 20],
        deposit_id: &[u8; 32],
        proof: &[[u8; 32]],
    ) -> Result<String> {
        self.trigger_and_broadcast(
            signing_key,
            owner,
            vault,
            MARK_MINTED_SELECTOR,
            &mark_minted_parameter(deposit_id, proof),
            0,
        )
        .await
    }

    pub async fn commit(
        &self,
        signing_key: &EvmSigningKey,
        owner: [u8; 20],
        vault: [u8; 20],
        release: &PhaseBRelease,
        attestations: &[PhaseBAttestation],
    ) -> Result<String> {
        self.trigger_and_broadcast(
            signing_key,
            owner,
            vault,
            TRON_COMMIT_SELECTOR_STR,
            &tron_commit_parameter(release, attestations),
            0,
        )
        .await
    }

    pub async fn release(
        &self,
        signing_key: &EvmSigningKey,
        owner: [u8; 20],
        vault: [u8; 20],
        committee: &PhaseBCommittee,
        release: &PhaseBRelease,
        attestations: &[PhaseBAttestation],
        from_last_commit: bool,
    ) -> Result<String> {
        if from_last_commit {
            return self
                .trigger_and_broadcast(
                    signing_key,
                    owner,
                    vault,
                    TRON_ESCAPE_RELEASE_SELECTOR_STR,
                    &tron_escape_release_parameter(release),
                    0,
                )
                .await;
        }
        let parameter = tron_release_parameter(release, committee, attestations)?;
        self.trigger_and_broadcast(
            signing_key,
            owner,
            vault,
            TRON_RELEASE_SELECTOR_STR,
            &parameter,
            0,
        )
        .await
    }
}

/// The vault chain's `block.chainid` from `TRON_CHAIN_ID` (Tron mainnet 728126428, Nile 3448148188).
/// AceTronVault binds it into every deposit id, so there is no default: a wrong value makes ACE reject
/// every deposit.
pub fn tron_chain_id() -> Result<u64> {
    let value = std::env::var("TRON_CHAIN_ID").map_err(|_| {
        RelayerError::ConfigError(
            "TRON_CHAIN_ID is required for Tron L2 ingress (Tron mainnet 728126428, Nile 3448148188)".into(),
        )
    })?;
    value.trim().parse().map_err(|_| {
        RelayerError::ConfigError(format!("TRON_CHAIN_ID must be a decimal chain id, got {value:?}"))
    })
}

fn assert_triggered_tx_matches(
    owner: [u8; 20],
    vault: [u8; 20],
    selector: &str,
    parameter: &[u8],
    call_value: u64,
    raw_hex: &str,
) -> Result<()> {
    let raw = hex::decode(raw_hex.trim_start_matches("0x"))
        .map_err(|e| RelayerError::RpcError(format!("invalid raw_data_hex: {e}")))?;
    let expected_data = {
        let mut data = selector_bytes(selector).to_vec();
        data.extend_from_slice(parameter);
        data
    };
    let parsed = parse_trigger_smart_contract_raw(&raw)
        .map_err(|e| RelayerError::RpcError(format!("raw_data_hex protobuf: {e}")))?;
    if parsed.owner != owner {
        return Err(RelayerError::RpcError(
            "raw_data_hex owner_address does not match the relayer".into(),
        ));
    }
    if parsed.contract != vault {
        return Err(RelayerError::RpcError(
            "raw_data_hex contract_address does not match the vault".into(),
        ));
    }
    if parsed.data != expected_data {
        return Err(RelayerError::RpcError(
            "raw_data_hex TriggerSmartContract data is not selector||parameter".into(),
        ));
    }
    if parsed.call_value != call_value {
        return Err(RelayerError::RpcError(format!(
            "raw_data_hex call_value {} does not match requested {call_value}",
            parsed.call_value
        )));
    }
    Ok(())
}

const TRON_CONTRACT_TYPE_TRIGGER_SMART: u64 = 31;

struct ParsedTrigger {
    owner: [u8; 20],
    contract: [u8; 20],
    call_value: u64,
    data: Vec<u8>,
}

fn parse_trigger_smart_contract_raw(raw: &[u8]) -> Result<ParsedTrigger> {
    let mut contracts = Vec::new();
    for_each_protobuf_field(raw, |field, wire, payload| {
        if field == 11 && wire == 2 {
            contracts.push(parse_transaction_contract(payload)?);
        }
        Ok(())
    })?;
    if contracts.len() != 1 {
        return Err(RelayerError::RpcError(format!(
            "raw_data_hex must contain exactly one contract, got {}",
            contracts.len()
        )));
    }
    Ok(contracts.remove(0))
}

fn parse_transaction_contract(buf: &[u8]) -> Result<ParsedTrigger> {
    let mut contract_type = None;
    let mut parameter = None;
    for_each_protobuf_field(buf, |field, wire, payload| {
        match (field, wire) {
            (1, 0) => contract_type = Some(decode_varint_bytes(payload)?),
            (2, 2) => parameter = Some(payload.to_vec()),
            _ => {}
        }
        Ok(())
    })?;
    if contract_type != Some(TRON_CONTRACT_TYPE_TRIGGER_SMART) {
        return Err(RelayerError::RpcError(format!(
            "raw_data_hex contract type is {:?}, expected TriggerSmartContract (31)",
            contract_type
        )));
    }
    let any = parameter.ok_or_else(|| {
        RelayerError::RpcError("raw_data_hex contract missing Any parameter".into())
    })?;
    let mut trigger_bytes = None;
    for_each_protobuf_field(&any, |field, wire, payload| {
        if field == 2 && wire == 2 {
            trigger_bytes = Some(payload.to_vec());
        }
        Ok(())
    })?;
    let trigger = trigger_bytes.ok_or_else(|| {
        RelayerError::RpcError("raw_data_hex Any missing TriggerSmartContract value".into())
    })?;
    parse_trigger_smart_contract(&trigger)
}

fn parse_trigger_smart_contract(buf: &[u8]) -> Result<ParsedTrigger> {
    let mut owner = None;
    let mut contract = None;
    let mut call_value = 0u64;
    let mut data = None;
    for_each_protobuf_field(buf, |field, wire, payload| {
        match (field, wire) {
            (1, 2) => owner = Some(tron_address20(payload)?),
            (2, 2) => contract = Some(tron_address20(payload)?),
            (3, 0) => call_value = decode_varint_bytes(payload)?,
            (4, 2) => data = Some(payload.to_vec()),
            (5, 0) => {
                if decode_varint_bytes(payload)? != 0 {
                    return Err(RelayerError::RpcError(
                        "raw_data_hex TriggerSmartContract has unexpected call_token_value".into(),
                    ));
                }
            }
            _ => {}
        }
        Ok(())
    })?;
    Ok(ParsedTrigger {
        owner: owner
            .ok_or_else(|| RelayerError::RpcError("raw_data_hex missing owner_address".into()))?,
        contract: contract.ok_or_else(|| {
            RelayerError::RpcError("raw_data_hex missing contract_address".into())
        })?,
        call_value,
        data: data.ok_or_else(|| {
            RelayerError::RpcError("raw_data_hex missing TriggerSmartContract data".into())
        })?,
    })
}

fn tron_address20(bytes: &[u8]) -> Result<[u8; 20]> {
    match bytes.len() {
        20 => bytes
            .try_into()
            .map_err(|_| RelayerError::RpcError("raw_data_hex address was not 20 bytes".into())),
        21 if bytes[0] == 0x41 => bytes[1..].try_into().map_err(|_| {
            RelayerError::RpcError("raw_data_hex 21-byte address was malformed".into())
        }),
        other => Err(RelayerError::RpcError(format!(
            "raw_data_hex address must be 20 or 21 bytes, got {other}"
        ))),
    }
}

fn for_each_protobuf_field(
    buf: &[u8],
    mut on_field: impl FnMut(u32, u32, &[u8]) -> Result<()>,
) -> Result<()> {
    let mut i = 0usize;
    while i < buf.len() {
        let key = read_varint(buf, &mut i)?;
        let field = (key >> 3) as u32;
        let wire = (key & 7) as u32;
        match wire {
            0 => {
                let start = i;
                let _ = read_varint(buf, &mut i)?;
                on_field(field, wire, &buf[start..i])?;
            }
            1 => {
                let end = i.checked_add(8).ok_or_else(|| {
                    RelayerError::RpcError("raw_data_hex protobuf fixed64 overflow".into())
                })?;
                if end > buf.len() {
                    return Err(RelayerError::RpcError(
                        "raw_data_hex protobuf truncated fixed64".into(),
                    ));
                }
                on_field(field, wire, &buf[i..end])?;
                i = end;
            }
            2 => {
                let n = read_varint(buf, &mut i)? as usize;
                let end = i.checked_add(n).ok_or_else(|| {
                    RelayerError::RpcError("raw_data_hex protobuf length overflow".into())
                })?;
                if end > buf.len() {
                    return Err(RelayerError::RpcError(
                        "raw_data_hex protobuf truncated length-delimited field".into(),
                    ));
                }
                on_field(field, wire, &buf[i..end])?;
                i = end;
            }
            5 => {
                let end = i.checked_add(4).ok_or_else(|| {
                    RelayerError::RpcError("raw_data_hex protobuf fixed32 overflow".into())
                })?;
                if end > buf.len() {
                    return Err(RelayerError::RpcError(
                        "raw_data_hex protobuf truncated fixed32".into(),
                    ));
                }
                on_field(field, wire, &buf[i..end])?;
                i = end;
            }
            other => {
                return Err(RelayerError::RpcError(format!(
                    "raw_data_hex protobuf unsupported wire type {other}"
                )));
            }
        }
    }
    Ok(())
}

fn read_varint(buf: &[u8], i: &mut usize) -> Result<u64> {
    let mut result = 0u64;
    let mut shift = 0;
    loop {
        if *i >= buf.len() {
            return Err(RelayerError::RpcError(
                "raw_data_hex protobuf truncated varint".into(),
            ));
        }
        let byte = buf[*i];
        *i += 1;
        result |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return Ok(result);
        }
        shift += 7;
        if shift > 63 {
            return Err(RelayerError::RpcError(
                "raw_data_hex protobuf varint overflow".into(),
            ));
        }
    }
}

fn decode_varint_bytes(buf: &[u8]) -> Result<u64> {
    let mut i = 0usize;
    let value = read_varint(buf, &mut i)?;
    if i != buf.len() {
        return Err(RelayerError::RpcError(
            "raw_data_hex protobuf trailing bytes in varint field".into(),
        ));
    }
    Ok(value)
}

fn proto_put_varint(buf: &mut Vec<u8>, mut value: u64) {
    loop {
        let mut byte = (value & 0x7f) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        buf.push(byte);
        if value == 0 {
            break;
        }
    }
}

fn proto_put_key(buf: &mut Vec<u8>, field: u32, wire: u32) {
    proto_put_varint(buf, u64::from((field << 3) | wire));
}

fn proto_put_bytes(buf: &mut Vec<u8>, field: u32, data: &[u8]) {
    proto_put_key(buf, field, 2);
    proto_put_varint(buf, data.len() as u64);
    buf.extend_from_slice(data);
}

fn proto_put_varint_field(buf: &mut Vec<u8>, field: u32, value: u64) {
    proto_put_key(buf, field, 0);
    proto_put_varint(buf, value);
}

fn tron21(addr: &[u8; 20]) -> [u8; 21] {
    let mut out = [0u8; 21];
    out[0] = 0x41;
    out[1..].copy_from_slice(addr);
    out
}

/// Encode a `Transaction.raw` that contains a single `TriggerSmartContract`.
pub fn encode_trigger_smart_contract_raw(
    owner: &[u8; 20],
    vault: &[u8; 20],
    data: &[u8],
    call_value: u64,
) -> Vec<u8> {
    let mut trigger = Vec::new();
    proto_put_bytes(&mut trigger, 1, &tron21(owner));
    proto_put_bytes(&mut trigger, 2, &tron21(vault));
    if call_value != 0 {
        proto_put_varint_field(&mut trigger, 3, call_value);
    }
    proto_put_bytes(&mut trigger, 4, data);

    let mut any = Vec::new();
    proto_put_bytes(
        &mut any,
        1,
        b"type.googleapis.com/protocol.TriggerSmartContract",
    );
    proto_put_bytes(&mut any, 2, &trigger);

    let mut contract = Vec::new();
    proto_put_varint_field(&mut contract, 1, TRON_CONTRACT_TYPE_TRIGGER_SMART);
    proto_put_bytes(&mut contract, 2, &any);

    let mut raw = Vec::new();
    proto_put_bytes(&mut raw, 11, &contract);
    raw
}

fn selector_bytes(signature: &str) -> [u8; 4] {
    selector(signature.as_bytes())
}

fn decode_lock_log(
    log: &Value,
    vault: &[u8; 20],
    topic0: [u8; 32],
    source_chain: &str,
    chain_id: u64,
    block_number: u64,
    tx_hash: &str,
) -> Result<Option<DepositEvent>> {
    let address = log
        .get("address")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let Ok(log_address) = parse_tron_address(address) else {
        return Ok(None);
    };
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
    let got0 = parse_topic(&topics[0])?;
    if got0 != topic0 {
        return Ok(None);
    }
    let deposit_id = format!("0x{}", strip_hex(topics[1].as_str().unwrap_or_default()));
    let intent_id = format!("0x{}", strip_hex(topics[2].as_str().unwrap_or_default()));
    let user = format!("0x{}", strip_hex(topics[3].as_str().unwrap_or_default()));
    let data = log.get("data").and_then(Value::as_str).unwrap_or_default();
    let words = decode_words(data, 5)?;
    let token = format!("0x{}", hex::encode(&words[0][12..]));
    let amount = word_to_u128(&words[1])?;
    let recipient = format!("0x{}", hex::encode(words[2]));
    let timestamp = u64::try_from(word_to_u128(&words[3])?).unwrap_or(0);
    let source_nonce = u64::try_from(word_to_u128(&words[4])?)
        .map_err(|_| RelayerError::RpcError("deposit nonce exceeds u64".into()))?;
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
        tx_hash: format!("0x{}", strip_hex(tx_hash)),
        timestamp,
    }))
}

fn strip_hex(value: &str) -> String {
    value.trim_start_matches("0x").to_ascii_lowercase()
}

fn parse_topic(value: &Value) -> Result<[u8; 32]> {
    let hex_str = value.as_str().unwrap_or_default();
    let bytes = hex::decode(strip_hex(hex_str))
        .map_err(|e| RelayerError::RpcError(format!("invalid Tron log topic: {e}")))?;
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

fn u256_word(value: u128) -> [u8; 32] {
    let mut word = [0u8; 32];
    word[16..].copy_from_slice(&value.to_be_bytes());
    word
}

fn address_word(address: &[u8; 20]) -> [u8; 32] {
    let mut word = [0u8; 32];
    word[12..].copy_from_slice(address);
    word
}

pub fn pool_parameter(deposit_id: &[u8; 32]) -> Vec<u8> {
    deposit_id.to_vec()
}

/// `pool(bytes32)`
pub const POOL_SELECTOR: &str = "pool(bytes32)";

/// `markMinted(bytes32,bytes32[])`
pub const MARK_MINTED_SELECTOR: &str = "markMinted(bytes32,bytes32[])";

/// `release((bytes32,address,address,uint256),(uint64,uint64,bytes32,bytes32,bytes32,bytes32,uint64),bytes,bytes32[],uint256)`
pub const TRON_RELEASE_SELECTOR_STR: &str =
    "release((bytes32,address,address,uint256),(uint64,uint64,bytes32,bytes32,bytes32,bytes32,uint64),bytes,bytes32[],uint256)";

/// `commit((uint64,uint64,bytes32,bytes32,bytes32,bytes32,uint64),bytes)`
pub const TRON_COMMIT_SELECTOR_STR: &str =
    "commit((uint64,uint64,bytes32,bytes32,bytes32,bytes32,uint64),bytes)";

/// `releaseFromLastCommit((bytes32,address,address,uint256),bytes32[],uint256)`
pub const TRON_ESCAPE_RELEASE_SELECTOR_STR: &str =
    "releaseFromLastCommit((bytes32,address,address,uint256),bytes32[],uint256)";

pub fn mark_minted_parameter(deposit_id: &[u8; 32], proof: &[[u8; 32]]) -> Vec<u8> {
    // head: bytes32 + offset = 2 words, so proof offset is 64.
    let mut data = Vec::new();
    data.extend_from_slice(deposit_id);
    data.extend_from_slice(&u256_word(64));
    data.extend_from_slice(&u256_word(proof.len() as u128));
    for sibling in proof {
        data.extend_from_slice(sibling);
    }
    data
}

pub fn tron_release_selector() -> [u8; 4] {
    selector(TRON_RELEASE_SELECTOR_STR.as_bytes())
}

pub fn tron_commit_selector() -> [u8; 4] {
    selector(TRON_COMMIT_SELECTOR_STR.as_bytes())
}

pub fn l2_vault_release_parameter(
    release: &PhaseBRelease,
    committee: &PhaseBCommittee,
    attestations: &[PhaseBAttestation],
) -> Result<Vec<u8>> {
    if !is_l2_vault_destination(&release.destination_domain) {
        return Err(RelayerError::WithdrawalError(
            "l2_vault_release_parameter requires a Tron/Ethereum L2 vault destination domain"
                .into(),
        ));
    }
    release.validate()?;
    if release.epoch != committee.epoch {
        return Err(RelayerError::WithdrawalError(format!(
            "Phase B release is for epoch {}, committee is epoch {}",
            release.epoch, committee.epoch
        )));
    }
    let _ = phase_b_header_digest_for_destination(
        release.ace_chain_id,
        &release.destination_domain,
        release.epoch,
        release.ace_height,
        &release.ace_block_hash,
        &release.ace_state_root,
        &release.withdrawals_root,
        &release.deposits_root,
        &release.binding,
    );
    if phase_b_merkle_root(release.leaf(), &release.proof, release.proof_index)
        != release.withdrawals_root
    {
        return Err(RelayerError::WithdrawalError(
            "Tron release leaf is not included under the attested withdrawals root".into(),
        ));
    }
    let head_words = 14usize;
    let attestation_bytes = attestations.len() * ATTESTATION_SIZE;
    let attestation_padded = attestation_bytes.div_ceil(32) * 32;
    let attestations_offset = (head_words * 32) as u64;
    let proof_offset = attestations_offset + 32 + attestation_padded as u64;

    let mut data = Vec::new();
    data.extend_from_slice(&release.withdrawal_id);
    data.extend_from_slice(&address_word(&release.token));
    data.extend_from_slice(&address_word(&release.recipient));
    data.extend_from_slice(&u256_word(release.amount));
    data.extend_from_slice(&u256_word(u128::from(release.epoch)));
    data.extend_from_slice(&u256_word(u128::from(release.ace_height)));
    data.extend_from_slice(&release.ace_block_hash);
    data.extend_from_slice(&release.ace_state_root);
    data.extend_from_slice(&release.withdrawals_root);
    data.extend_from_slice(&release.deposits_root);
    data.extend_from_slice(&u256_word(u128::from(release.binding.ace_timestamp_ms)));
    data.extend_from_slice(&u256_word(u128::from(attestations_offset)));
    data.extend_from_slice(&u256_word(u128::from(proof_offset)));
    data.extend_from_slice(&u256_word(u128::from(release.proof_index)));
    data.extend_from_slice(&u256_word(attestation_bytes as u128));
    for attestation in attestations {
        data.extend_from_slice(&attestation.voter);
        data.extend_from_slice(&attestation.signature);
    }
    data.resize(head_words * 32 + 32 + attestation_padded, 0);
    data.extend_from_slice(&u256_word(release.proof.len() as u128));
    for sibling in &release.proof {
        data.extend_from_slice(sibling);
    }
    Ok(data)
}

pub fn tron_release_parameter(
    release: &PhaseBRelease,
    committee: &PhaseBCommittee,
    attestations: &[PhaseBAttestation],
) -> Result<Vec<u8>> {
    if !is_tron_l2_destination(&release.destination_domain) {
        return Err(RelayerError::WithdrawalError(
            "tron_release_parameter requires the Tron L2 destination domain".into(),
        ));
    }
    l2_vault_release_parameter(release, committee, attestations)
}

pub fn tron_release_calldata(
    release: &PhaseBRelease,
    committee: &PhaseBCommittee,
    attestations: &[PhaseBAttestation],
) -> Result<Vec<u8>> {
    let mut data = tron_release_selector().to_vec();
    data.extend_from_slice(&tron_release_parameter(release, committee, attestations)?);
    Ok(data)
}

/// AceEvmVault `release` calldata — identical ABI to AceTronVault, EVM (Ethereum/BSC) destination domain.
pub fn eth_vault_release_calldata(
    release: &PhaseBRelease,
    committee: &PhaseBCommittee,
    attestations: &[PhaseBAttestation],
) -> Result<Vec<u8>> {
    use ace_defi::phase_b_egress::is_evm_l2_destination;
    if !is_evm_l2_destination(&release.destination_domain) {
        return Err(RelayerError::WithdrawalError(
            "eth_vault_release_calldata requires an EVM L2 destination domain".into(),
        ));
    }
    if release.deposits_root == [0; 32] {
        return Err(RelayerError::WithdrawalError(
            "AceEvmVault release requires a non-zero deposits root".into(),
        ));
    }
    let mut data = tron_release_selector().to_vec();
    data.extend_from_slice(&l2_vault_release_parameter(
        release,
        committee,
        attestations,
    )?);
    Ok(data)
}

pub fn tron_commit_parameter(
    release: &PhaseBRelease,
    attestations: &[PhaseBAttestation],
) -> Vec<u8> {
    // Certificate is 7 static fields + one bytes offset = 8 head words.
    let head_words = 8usize;
    let attestation_bytes = attestations.len() * ATTESTATION_SIZE;
    let attestation_padded = attestation_bytes.div_ceil(32) * 32;
    let attestations_offset = (head_words * 32) as u64;
    let mut data = Vec::new();
    data.extend_from_slice(&u256_word(u128::from(release.epoch)));
    data.extend_from_slice(&u256_word(u128::from(release.ace_height)));
    data.extend_from_slice(&release.ace_block_hash);
    data.extend_from_slice(&release.ace_state_root);
    data.extend_from_slice(&release.withdrawals_root);
    data.extend_from_slice(&release.deposits_root);
    data.extend_from_slice(&u256_word(u128::from(release.binding.ace_timestamp_ms)));
    data.extend_from_slice(&u256_word(u128::from(attestations_offset)));
    data.extend_from_slice(&u256_word(attestation_bytes as u128));
    for attestation in attestations {
        data.extend_from_slice(&attestation.voter);
        data.extend_from_slice(&attestation.signature);
    }
    data.resize(head_words * 32 + 32 + attestation_padded, 0);
    data
}

pub fn tron_commit_calldata(
    release: &PhaseBRelease,
    attestations: &[PhaseBAttestation],
) -> Vec<u8> {
    let mut data = tron_commit_selector().to_vec();
    data.extend_from_slice(&tron_commit_parameter(release, attestations));
    data
}

pub fn tron_escape_release_parameter(release: &PhaseBRelease) -> Vec<u8> {
    // Release tuple 4 words + proof offset + proofIndex = 6 head words.
    let head_words = 6usize;
    let mut data = Vec::new();
    data.extend_from_slice(&release.withdrawal_id);
    data.extend_from_slice(&address_word(&release.token));
    data.extend_from_slice(&address_word(&release.recipient));
    data.extend_from_slice(&u256_word(release.amount));
    data.extend_from_slice(&u256_word((head_words * 32) as u128));
    data.extend_from_slice(&u256_word(u128::from(release.proof_index)));
    data.extend_from_slice(&u256_word(release.proof.len() as u128));
    for sibling in &release.proof {
        data.extend_from_slice(sibling);
    }
    data
}

pub fn certificate_header_release(
    cert: &ace_runtime::types::finality::PhaseBFinalityCertificate,
) -> PhaseBRelease {
    PhaseBRelease {
        ace_chain_id: cert.ace_chain_id,
        destination_domain: cert.destination_domain,
        epoch: cert.epoch,
        withdrawal_id: [0; 32],
        token: [0; 20],
        recipient: [0; 20],
        amount: 1,
        ace_height: cert.height,
        ace_block_hash: cert.block_hash,
        ace_state_root: cert.state_root,
        withdrawals_root: cert.withdrawals_root,
        deposits_root: cert.deposits_root,
        binding: ace_defi::phase_b_certificate_binding(cert),
        proof: Vec::new(),
        proof_index: 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tron_hex_address_inserts_41_prefix() {
        let addr = [0x11u8; 20];
        let hex_addr = address_to_tron_hex(&addr);
        assert!(hex_addr.starts_with("41"));
        assert_eq!(parse_tron_address(&hex_addr).unwrap(), addr);
        assert_eq!(parse_tron_address(&hex::encode(addr)).unwrap(), addr);
    }

    #[test]
    fn pooled_topic_is_stable() {
        assert_eq!(
            hex::encode(pooled_event_topic()),
            hex::encode(keccak(
                b"Pooled(bytes32,bytes32,address,address,uint256,bytes32,uint256,uint256)"
            ))
        );
    }

    #[test]
    fn pool_parameter_is_the_deposit_id() {
        let id = [0xABu8; 32];
        assert_eq!(pool_parameter(&id), id);
    }

    #[test]
    fn mark_minted_parameter_uses_two_head_words() {
        let id = [0x11u8; 32];
        let proof = [[0x22u8; 32], [0x33u8; 32]];
        let data = mark_minted_parameter(&id, &proof);
        assert_eq!(&data[..32], &id);
        assert_eq!(&data[32..64], &u256_word(64));
        assert_eq!(&data[64..96], &u256_word(2));
        assert_eq!(&data[96..128], &proof[0]);
        assert_eq!(&data[128..160], &proof[1]);
    }

    #[test]
    fn commit_parameter_uses_eight_head_words() {
        let release = PhaseBRelease {
            ace_chain_id: 1,
            destination_domain: ace_defi::phase_b_egress::phase_b_destination_domain("tron"),
            epoch: 5,
            withdrawal_id: [0; 32],
            token: [0; 20],
            recipient: [0; 20],
            amount: 1,
            ace_height: 9,
            ace_block_hash: [0x44; 32],
            ace_state_root: [0x55; 32],
            withdrawals_root: [0x66; 32],
            deposits_root: [0x77; 32],
            binding: ace_defi::PhaseBVaultBinding { ace_timestamp_ms: 0x88, ..Default::default() },
            proof: Vec::new(),
            proof_index: 0,
        };
        let attestations = vec![PhaseBAttestation {
            voter: [0x01; 32],
            signature: [0x02; 65],
        }];
        let data = tron_commit_parameter(&release, &attestations);
        let offset = u128::from_be_bytes(data[7 * 32 + 16..8 * 32].try_into().unwrap());
        assert_eq!(offset, 8 * 32);
        assert_eq!(&data[..32], &u256_word(5));
        assert_eq!(&data[32..64], &u256_word(9));
        assert_eq!(&data[5 * 32..6 * 32], &[0x77u8; 32]);
        assert_eq!(&data[6 * 32..7 * 32], &u256_word(0x88));
        let length = u128::from_be_bytes(data[8 * 32 + 16..9 * 32].try_into().unwrap());
        assert_eq!(length, ATTESTATION_SIZE as u128);
    }

    #[test]
    fn nile_deposit_log_recomputes_to_its_deposit_id() {
        let fixture: Value =
            serde_json::from_str(include_str!("../tests/fixtures/tron_nile_deposit.fixture.json")).unwrap();
        let chain_id = fixture["chain_id"].as_u64().unwrap();
        let vault = parse_tron_address(fixture["vault"].as_str().unwrap()).unwrap();
        let event = decode_lock_log(
            &fixture["log"],
            &vault,
            deposit_event_topic(),
            "tron",
            chain_id,
            fixture["block_number"].as_u64().unwrap(),
            fixture["txid"].as_str().unwrap(),
        )
        .unwrap()
        .expect("Nile Deposit log decodes");
        assert_eq!(event.deposit_id, fixture["deposit_id"].as_str().unwrap());
        assert_eq!(event.source_chain_id, 3448148188);
        let bytes32 = |value: &str| -> [u8; 32] { hex::decode(strip_hex(value)).unwrap().try_into().unwrap() };
        let address = |value: &str| -> [u8; 20] {
            let raw = hex::decode(strip_hex(value)).unwrap();
            raw[raw.len() - 20..].try_into().unwrap()
        };
        let recomputed = ace_defi::types::ace_defi_deposit_id_v1(
            &bytes32(&event.intent_id),
            event.source_chain_id,
            &vault,
            event.source_nonce,
            &address(&event.source_sender),
            &address(&event.token),
            event.amount,
            &bytes32(&event.recipient),
        );
        assert_eq!(format!("0x{}", hex::encode(recomputed)), event.deposit_id);
    }

    #[test]
    fn tron_base58_round_trips_checksum() {
        let addr = [0x88u8; 20];
        let mut payload = vec![0x41];
        payload.extend_from_slice(&addr);
        let checksum = Sha256::digest(Sha256::digest(&payload));
        payload.extend_from_slice(&checksum[..4]);
        let encoded = bs58::encode(&payload).into_string();
        assert!(encoded.starts_with('T'));
        assert_eq!(parse_tron_address(&encoded).unwrap(), addr);
    }

    #[test]
    fn protobuf_raw_must_be_the_requested_trigger() {
        let owner = [2u8; 20];
        let vault = [3u8; 20];
        let parameter = [4u8; 32];
        let mut data = selector_bytes("pool(bytes32)").to_vec();
        data.extend_from_slice(&parameter);
        let honest = encode_trigger_smart_contract_raw(&owner, &vault, &data, 0);
        assert_triggered_tx_matches(
            owner,
            vault,
            "pool(bytes32)",
            &parameter,
            0,
            &hex::encode(&honest),
        )
        .unwrap();

        let other_vault = [9u8; 20];
        let swapped = encode_trigger_smart_contract_raw(&owner, &other_vault, &data, 0);
        assert!(assert_triggered_tx_matches(
            owner,
            vault,
            "pool(bytes32)",
            &parameter,
            0,
            &hex::encode(&swapped),
        )
        .is_err());

        let mut other_data = selector_bytes("pool(bytes32)").to_vec();
        other_data.extend_from_slice(&[5u8; 32]);
        let mut split = encode_trigger_smart_contract_raw(&owner, &vault, &other_data, 0);
        split.extend_from_slice(&parameter);
        assert!(assert_triggered_tx_matches(
            owner,
            vault,
            "pool(bytes32)",
            &parameter,
            0,
            &hex::encode(&split),
        )
        .is_err());
    }
}
