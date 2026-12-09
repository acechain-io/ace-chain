//! Operator-run Bitcoin payout observer (BitVM2 exit developer preview).
//!
//! A validator only signs `ACE-BITVM-BTC-PAYOUT-FINALITY-V2` for a Bitcoin
//! payout block that its *own* Bitcoin node confirms is canonical and buried
//! at least [`MIN_BTC_PAYOUT_CONFIRMATIONS`] deep. Nodes without an observer
//! configured never sign such attestations; they can still relay and aggregate
//! attestations produced by others.
//!
//! The attested anchor is deliberately not "my current tip": it is the block
//! at `payout_height + MIN_BTC_PAYOUT_CONFIRMATIONS - 1` on the local best
//! chain. Independent observers therefore sign an identical message and their
//! signatures aggregate into one certificate.
//!
//! Scope warning: this observer establishes what a validator *claims* to see
//! on Bitcoin. It is not a proof-of-work verifier, and a colluding >2/3 stake
//! majority can still attest a burial Bitcoin never produced. See
//! `docs/btc-L2-bitvm2.md`.

use std::path::{Path, PathBuf};
use std::time::Duration;

use ace_runtime::types::finality::MIN_BTC_PAYOUT_CONFIRMATIONS;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::sync::mpsc;

use crate::node::BtcPayoutObservation;

/// One operator payout the local node should attest once it is buried.
///
/// Hashes use Bitcoin's display (big-endian) hex, exactly as `bitcoin-cli`
/// prints them. They are byte-reversed into consensus/internal order before
/// entering an attestation.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PayoutCandidate {
    pub payout_block_hash: String,
    pub payout_block_height: u32,
}

/// Configuration for the optional Bitcoin payout observer.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BtcPayoutObserverConfig {
    /// bitcoind JSON-RPC endpoint, e.g. `http://127.0.0.1:38332`.
    pub rpc_url: String,
    #[serde(default)]
    pub rpc_user: Option<String>,
    #[serde(default)]
    pub rpc_password: Option<String>,
    /// Bitcoin network byte bound into the attestation (must match the graph).
    pub bitcoin_network: u8,
    /// JSON file holding a `Vec<PayoutCandidate>`, re-read every poll.
    pub candidates_path: String,
    #[serde(default = "default_poll_interval_secs")]
    pub poll_interval_secs: u64,
}

fn default_poll_interval_secs() -> u64 {
    60
}

fn decode_display_hash(hex_hash: &str) -> Option<[u8; 32]> {
    let mut bytes: [u8; 32] = hex::decode(hex_hash).ok()?.try_into().ok()?;
    bytes.reverse();
    Some(bytes)
}

/// Read payout candidates. Returns an empty list when the file is missing so a
/// misconfigured path degrades to "attest nothing" instead of panicking.
pub fn read_candidates(path: &Path) -> Vec<PayoutCandidate> {
    let Ok(bytes) = std::fs::read(path) else {
        return Vec::new();
    };
    match serde_json::from_slice::<Vec<PayoutCandidate>>(&bytes) {
        Ok(candidates) => candidates,
        Err(error) => {
            tracing::warn!(%error, path = %path.display(), "invalid BTC payout candidate file");
            Vec::new()
        }
    }
}

/// Minimal bitcoind JSON-RPC client: only `getblockhash` is needed.
#[derive(Clone)]
pub struct BitcoindClient {
    client: reqwest::Client,
    url: String,
    user: Option<String>,
    password: Option<String>,
}

impl BitcoindClient {
    pub fn new(config: &BtcPayoutObserverConfig) -> Self {
        Self {
            client: reqwest::Client::new(),
            url: config.rpc_url.clone(),
            user: config.rpc_user.clone(),
            password: config.rpc_password.clone(),
        }
    }

    async fn call(&self, method: &str, params: Value) -> anyhow::Result<Value> {
        let mut request = self.client.post(&self.url).json(&json!({
            "jsonrpc": "1.0",
            "id": "ace-node",
            "method": method,
            "params": params,
        }));
        if let Some(user) = &self.user {
            request = request.basic_auth(user, self.password.clone());
        }
        let response: Value = request.send().await?.json().await?;
        if let Some(error) = response.get("error") {
            if !error.is_null() {
                anyhow::bail!("bitcoind {method} failed: {error}");
            }
        }
        response
            .get("result")
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("bitcoind {method} returned no result"))
    }

    /// Display-hex block hash of the best-chain block at `height`.
    pub async fn block_hash_at_height(&self, height: u32) -> anyhow::Result<String> {
        let result = self.call("getblockhash", json!([height])).await?;
        result
            .as_str()
            .map(str::to_owned)
            .ok_or_else(|| anyhow::anyhow!("getblockhash returned a non-string result"))
    }
}

/// Confirm one candidate against the local Bitcoin view and build the
/// canonical-anchor observation. Returns `None` when the candidate is not on
/// the observer's best chain at the claimed height, or not yet buried deeply
/// enough — both fail-closed.
pub async fn observe_candidate(
    client: &BitcoindClient,
    candidate: &PayoutCandidate,
) -> Option<BtcPayoutObservation> {
    let payout_block_hash = decode_display_hash(&candidate.payout_block_hash)?;
    let at_height = client
        .block_hash_at_height(candidate.payout_block_height)
        .await
        .ok()?;
    if !at_height.eq_ignore_ascii_case(&candidate.payout_block_hash) {
        tracing::warn!(
            height = candidate.payout_block_height,
            "payout block is not canonical at the claimed height; refusing to attest"
        );
        return None;
    }
    let anchor_height = candidate
        .payout_block_height
        .checked_add(MIN_BTC_PAYOUT_CONFIRMATIONS.checked_sub(1)?)?;
    let anchor = client.block_hash_at_height(anchor_height).await.ok()?;
    Some(BtcPayoutObservation {
        payout_block_hash,
        payout_block_height: candidate.payout_block_height,
        observed_tip_hash: decode_display_hash(&anchor)?,
        observed_tip_height: anchor_height,
    })
}

/// Spawn the observer loop, forwarding confirmed observations to the consensus
/// loop. Returns the receiving end; callers that pass `None` get a receiver
/// that never yields, which is the default (attestation-disabled) behaviour.
pub fn spawn(config: Option<BtcPayoutObserverConfig>) -> mpsc::Receiver<BtcPayoutObservation> {
    let (tx, rx) = mpsc::channel(64);
    let Some(config) = config else {
        return rx;
    };
    let candidates_path = PathBuf::from(&config.candidates_path);
    let interval = Duration::from_secs(config.poll_interval_secs.max(1));
    let client = BitcoindClient::new(&config);
    tokio::spawn(async move {
        loop {
            for candidate in read_candidates(&candidates_path) {
                if let Some(observation) = observe_candidate(&client, &candidate).await {
                    if tx.send(observation).await.is_err() {
                        return;
                    }
                }
            }
            tokio::time::sleep(interval).await;
        }
    });
    rx
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_hashes_are_reversed_into_consensus_order() {
        let display = "00".repeat(31) + "ff";
        let internal = decode_display_hash(&display).unwrap();
        assert_eq!(internal[0], 0xff);
        assert_eq!(internal[31], 0x00);
    }

    #[test]
    fn missing_candidate_file_attests_nothing() {
        assert!(read_candidates(Path::new("/nonexistent/ace-btc-candidates.json")).is_empty());
    }
}
