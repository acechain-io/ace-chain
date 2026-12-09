//! Egress execution: ACE Chain → External chains
//!
//! This module monitors ACE Chain for withdrawal records and executes
//! transfers on external chains.

use crate::error::{RelayerError, Result};
use crate::health::{Round, Step};
use crate::phase_b::{
    attestations_from_certificate, release_calldata as phase_b_release_calldata, PhaseBAttestation,
    PhaseBCommittee, PhaseBRelease,
};
use crate::phase_b_ed25519::{
    attestations_from_certificate as ed25519_attestations_from_certificate, phase_b_sig_is_ed25519,
    release_calldata as phase_b_ed25519_release_calldata, PhaseBEd25519Attestation,
    PhaseBEd25519Committee,
};
use crate::signing::sign_withdrawal_completion;
use crate::storage::{CheckpointStore, EgressCheckpoint};
use crate::types::{ChainConfig, WithdrawalExecutionResult, WithdrawalRecord};
use ace_defi::{ExternalAsset, ExternalChain};
use k256::ecdsa::SigningKey as EvmSigningKey;
use rlp::RlpStream;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use tiny_keccak::{Hasher, Keccak};
use tracing::{debug, error, info};

/// Which egress path token releases take.
///
/// Phase A stays the default: Phase B needs an attesting committee configured
/// on both sides, and a half-configured Phase B must not silently fall back to
/// a weaker path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum EgressMode {
    /// Signature-only gateway release. The committee signs the payout itself,
    /// making no statement about ACE state.
    #[default]
    PhaseA,
    /// Proof-verified release: an ACE finality certificate plus Merkle
    /// inclusion of the withdrawal leaf under the canonical withdrawals root.
    PhaseB,
}

impl EgressMode {
    /// Read `ACE_DEFI_EGRESS_MODE_<CHAIN>`, then `ACE_DEFI_EGRESS_MODE`.
    ///
    /// An unrecognized value is an error rather than a silent Phase A
    /// fallback: a typo must not downgrade the trust model.
    pub fn from_env(chain_name: &str) -> Result<Self> {
        if chain_name.eq_ignore_ascii_case("tron") {
            return match std::env::var("ACE_DEFI_EGRESS_MODE_TRON") {
                Err(_) => Ok(Self::PhaseB),
                Ok(value) => match value.trim().to_ascii_lowercase().as_str() {
                    "" | "phase_b" | "phase-b" | "b" => Ok(Self::PhaseB),
                    "phase_a" | "phase-a" | "a" => Err(RelayerError::ConfigError(
                        "Tron L2 is Phase B only: AceTronVault has no hot-wallet Phase A payouts"
                            .into(),
                    )),
                    other => Err(RelayerError::ConfigError(format!(
                        "unknown ACE_DEFI_EGRESS_MODE_TRON {other:?}, expected phase_b"
                    ))),
                },
            };
        }
        if crate::evm_vault::evm_l2_vault_enabled(chain_name) {
            let var = format!(
                "ACE_DEFI_EGRESS_MODE_{}",
                crate::registry::env_key(&chain_name)
            );
            return match std::env::var(&var) {
                Err(_) => Ok(Self::PhaseB),
                Ok(value) => match value.trim().to_ascii_lowercase().as_str() {
                    "" | "phase_b" | "phase-b" | "b" => Ok(Self::PhaseB),
                    "phase_a" | "phase-a" | "a" => Err(RelayerError::ConfigError(format!(
                        "{chain_name} L2 vault is Phase B only: AceEvmVault has no hot-wallet Phase A payouts"
                    ))),
                    other => Err(RelayerError::ConfigError(format!(
                        "unknown {var} {other:?}, expected phase_b"
                    ))),
                },
            };
        }
        let raw = std::env::var(format!(
            "ACE_DEFI_EGRESS_MODE_{}",
            crate::registry::env_key(&chain_name)
        ))
        .or_else(|_| std::env::var("ACE_DEFI_EGRESS_MODE"));
        let mode = match raw {
            Err(_) => Self::PhaseA,
            Ok(value) => match value.trim().to_ascii_lowercase().as_str() {
                "" | "phase_a" | "phase-a" | "a" => Self::PhaseA,
                "phase_b" | "phase-b" | "b" => Self::PhaseB,
                other => {
                    return Err(RelayerError::ConfigError(format!(
                        "unknown ACE_DEFI_EGRESS_MODE {other:?}, expected phase_a or phase_b"
                    )))
                }
            },
        };
        // ACE attests the vault header (binding `depositsRoot`) for every
        // AceEvmVault destination, which ProofVerifiedRelease cannot verify.
        if mode == Self::PhaseB
            && ace_defi::EVM_L2_VAULT_CHAINS
                .iter()
                .any(|name| chain_name.eq_ignore_ascii_case(name))
        {
            return Err(RelayerError::ConfigError(format!(
                "{chain_name} Phase B releases only through AceEvmVault; enable its L2 vault or use phase_a"
            )));
        }
        Ok(mode)
    }
}

/// The on-chain effect a release transaction must have produced.
enum ExpectedRelease {
    PhaseA {
        gateway: [u8; 20],
        withdrawal_id: u64,
        token: [u8; 20],
        recipient: [u8; 20],
        amount: u128,
    },
    PhaseB {
        gateway: [u8; 20],
        withdrawal_key: [u8; 32],
        token: [u8; 20],
        recipient: [u8; 20],
        amount: u128,
    },
}

#[derive(Debug, Clone)]
pub struct PreparedPayout {
    pub tx_hash: String,
    pub raw_tx: Option<String>,
}

impl PreparedPayout {
    pub(crate) fn hash_only(tx_hash: String) -> Self {
        Self {
            tx_hash,
            raw_tx: None,
        }
    }
}

/// JSON-RPC response of `ace_getPendingWithdrawalsPage`.
#[derive(serde::Deserialize)]
struct PendingWithdrawalsResponse {
    result: Option<ace_defi::PendingWithdrawalsPage>,
    error: Option<Value>,
}

/// Monitors ACE Chain for withdrawal records
pub struct WithdrawalMonitor {
    pub ace_rpc_url: String,
    pub last_checked_slot: u64,
    pub processed_withdrawals: HashMap<u64, bool>,
    pub external_tx_hashes: HashMap<u64, String>,
    pub external_raw_txs: HashMap<u64, String>,
    /// Index of the first page that still had an unpaid withdrawal in the last round; the next round starts there.
    /// Kept in memory only, so a restarted relayer reads from index 0 once.
    pub scan_start: u64,
}

impl WithdrawalMonitor {
    pub fn new(ace_rpc_url: String) -> Self {
        Self {
            ace_rpc_url,
            last_checked_slot: 0,
            processed_withdrawals: HashMap::new(),
            external_tx_hashes: HashMap::new(),
            external_raw_txs: HashMap::new(),
            scan_start: 0,
        }
    }

    /// Query ACE Chain for every pending withdrawal, from index 0.
    pub async fn fetch_pending_withdrawals(&mut self) -> Result<Vec<WithdrawalRecord>> {
        let mut withdrawals = Vec::new();
        let mut start_index = 0u64;
        loop {
            let page = self.fetch_pending_page(start_index).await?;
            withdrawals.extend(page.withdrawals);
            if page.next_index >= page.total_indexed {
                break;
            }
            start_index = page.next_index;
        }
        Ok(withdrawals)
    }

    /// Query ACE Chain for one page of pending withdrawals from `start_index`.
    pub async fn fetch_pending_page(&mut self, start_index: u64) -> Result<ace_defi::PendingWithdrawalsPage> {
        info!(
            "Querying ACE for pending withdrawals from index {} (since slot {})",
            start_index, self.last_checked_slot
        );

        if std::env::var("ACE_DEFI_RELAYER_ALLOW_MOCK_ACE_WITHDRAWALS").as_deref() == Ok("1") {
            return Ok(ace_defi::PendingWithdrawalsPage {
                withdrawals: vec![],
                next_index: start_index,
                total_indexed: start_index,
            });
        }

        let response = crate::http_client()
            .post(&self.ace_rpc_url)
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 1u64,
                "method": "ace_getPendingWithdrawalsPage",
                "params": [start_index, 1000u64],
            }))
            .send()
            .await
            .map_err(|e| RelayerError::AceError(e.to_string()))?;
        // Decode the body straight into the typed page: `amount` is a u128 in the external asset's smallest
        // unit and can exceed u64, which a `serde_json::Value` holds only as a lossy f64.
        let body = response
            .bytes()
            .await
            .map_err(|e| RelayerError::AceError(e.to_string()))?;
        let value: PendingWithdrawalsResponse = serde_json::from_slice(&body)?;
        if let Some(error) = value.error {
            return Err(RelayerError::AceError(format!(
                "ace_getPendingWithdrawalsPage failed: {error}"
            )));
        }
        let page = value
            .result
            .ok_or_else(|| RelayerError::AceError("missing withdrawal result".into()))?;
        if let Some(max_slot) = page.withdrawals.iter().map(|w| w.requested_at).max() {
            self.last_checked_slot = self.last_checked_slot.max(max_slot.saturating_add(1));
        }
        Ok(page)
    }

    /// Mark a withdrawal as processed
    pub fn mark_processed(&mut self, withdrawal_id: u64) {
        self.processed_withdrawals.insert(withdrawal_id, true);
        debug!("Marked withdrawal {} as processed", withdrawal_id);
    }

    /// Check if withdrawal was already processed
    pub fn is_processed(&self, withdrawal_id: u64) -> bool {
        self.processed_withdrawals.contains_key(&withdrawal_id)
    }

    pub fn external_tx_hash(&self, withdrawal_id: u64) -> Option<&str> {
        self.external_tx_hashes
            .get(&withdrawal_id)
            .map(String::as_str)
    }

    pub fn record_external_tx(&mut self, withdrawal_id: u64, payout: PreparedPayout) {
        self.external_tx_hashes
            .insert(withdrawal_id, payout.tx_hash);
        // The signed bytes belong to the recorded hash only; an adopted hash replaces both.
        match payout.raw_tx {
            Some(raw_tx) => self.external_raw_txs.insert(withdrawal_id, raw_tx),
            None => self.external_raw_txs.remove(&withdrawal_id),
        };
    }

    /// Forget a payout that was included and failed, so the next poll builds a new one.
    pub fn clear_external_tx(&mut self, withdrawal_id: u64) {
        self.external_tx_hashes.remove(&withdrawal_id);
        self.external_raw_txs.remove(&withdrawal_id);
    }

    pub fn external_raw_tx(&self, withdrawal_id: u64) -> Option<&str> {
        self.external_raw_txs
            .get(&withdrawal_id)
            .map(String::as_str)
    }

    pub fn restore_checkpoint(&mut self, checkpoint: EgressCheckpoint) {
        self.last_checked_slot = checkpoint.last_checked_slot;
        self.processed_withdrawals = checkpoint
            .processed_withdrawals
            .into_iter()
            .map(|withdrawal_id| (withdrawal_id, true))
            .collect();
        self.external_tx_hashes = checkpoint.external_tx_hashes;
        self.external_raw_txs = checkpoint.external_raw_txs;
    }

    /// Unmark every restored withdrawal that ACE still lists as pending. Earlier relayers marked a
    /// withdrawal processed once its completion entered the mempool, so a checkpoint can hold withdrawals that
    /// never completed on ACE. The stored payout record is kept, so the main loop resubmits only the completion.
    /// A record with no stored payout stays marked: the older direct payout path may have paid it without a
    /// withdrawal-id guard, so reprocessing could pay twice. It is logged for manual reconciliation.
    pub async fn unmark_withdrawals_pending_on_ace(&mut self) -> Result<()> {
        for withdrawal in self.fetch_pending_withdrawals().await? {
            let id = withdrawal.withdrawal_id;
            if !self.is_processed(id) {
                continue;
            }
            if self.external_tx_hash(id).is_none() {
                error!(
                    "Withdrawal {} is marked processed in the checkpoint and still pending on ACE, but has no stored external payout; keeping it marked for manual reconciliation",
                    id
                );
                continue;
            }
            self.processed_withdrawals.remove(&id);
            tracing::warn!(
                "Withdrawal {} is marked processed in the checkpoint but still pending on ACE; reprocessing it",
                id
            );
        }
        Ok(())
    }

    pub fn checkpoint(&self) -> EgressCheckpoint {
        EgressCheckpoint {
            last_checked_slot: self.last_checked_slot,
            processed_withdrawals: self.processed_withdrawals.keys().copied().collect(),
            external_tx_hashes: self.external_tx_hashes.clone(),
            external_raw_txs: self.external_raw_txs.clone(),
        }
    }
}

/// Executes withdrawals on external chains
pub struct WithdrawalExecutor {
    pub chain_executors: HashMap<String, ChainExecutor>,
}

impl WithdrawalExecutor {
    pub fn new(chains: &HashMap<String, ChainConfig>) -> Self {
        Self::with_ace_rpc(chains, String::new())
    }

    /// Build executors that can also read ACE state, which Phase B needs to
    /// fetch the canonical withdrawals proof.
    pub fn with_ace_rpc(chains: &HashMap<String, ChainConfig>, ace_rpc_url: String) -> Self {
        let mut executors = HashMap::new();

        for (name, config) in chains {
            executors.insert(
                name.clone(),
                ChainExecutor::new(name, &config.rpc_url, config.bridge_contract.clone())
                    .with_ace_rpc(ace_rpc_url.clone())
                    .with_finality_blocks(config.finality_blocks),
            );
        }

        Self {
            chain_executors: executors,
        }
    }

    /// Execute a withdrawal on the destination chain; see `ChainExecutor::execute` for the outcome.
    pub async fn execute_withdrawal<'a>(
        &self,
        withdrawal: &WithdrawalRecord,
        mut on_prepared: impl FnMut(PreparedPayout) -> Result<()> + Send + 'a,
    ) -> Step<WithdrawalExecutionResult> {
        info!(
            "Executing withdrawal {} to {} chain",
            withdrawal.withdrawal_id,
            withdrawal.asset.chain()
        );

        // Get the appropriate executor for this chain
        // Executors are keyed by the chain's name. This build resolves names for the built-in chains; a chain
        // registered in the chain registry needs its name from `ace_getExternalChains`.
        let Some(destination_chain) = crate::registry::name_of(withdrawal.asset.chain()) else {
            return Step::Failed(RelayerError::WithdrawalError(format!(
                "chain {} is not in the chain registry this relayer read; check ace_getExternalChains",
                withdrawal.asset.chain()
            )));
        };
        let Some(executor) = self.chain_executors.get(&destination_chain) else {
            return Step::Failed(RelayerError::WithdrawalError(format!(
                "No executor for chain {}",
                destination_chain
            )));
        };

        // Execute the transfer
        executor.execute(withdrawal, &mut on_prepared).await
    }

    /// The payout hash is recorded before it is broadcast, so a stored hash alone does not prove payment.
    /// On EVM chains require a successful, confirmed receipt before the withdrawal is completed on ACE;
    /// other chains keep their previous behaviour.
    pub async fn confirm_stored_payout(
        &self,
        withdrawal: &WithdrawalRecord,
        tx_hash: &str,
        raw_tx: Option<&str>,
    ) -> Step {
        match self.confirmed_payout(withdrawal, tx_hash, raw_tx).await {
            Step::Done(_) => Step::Done(()),
            Step::Pending => Step::Pending,
            Step::Failed(e) => Step::Failed(e),
        }
    }

    /// Confirm a stored payout: done with the transaction that paid it, pending while its confirmation has not
    /// arrived, and failed on a real error.
    async fn confirmed_payout(
        &self,
        withdrawal: &WithdrawalRecord,
        tx_hash: &str,
        raw_tx: Option<&str>,
    ) -> Step<(String, Vec<u8>)> {
        if std::env::var("ACE_DEFI_RELAYER_ALLOW_MOCK_EGRESS").as_deref() == Ok("1") {
            return Step::Done((tx_hash.to_owned(), Vec::new()));
        }
        let chain = withdrawal.asset.chain();
        let Some(name) = crate::registry::name_of(chain) else {
            return Step::Failed(RelayerError::WithdrawalError(format!("chain {chain} is not in the chain registry")));
        };
        let is_evm = matches!(
            chain,
            ExternalChain::Ethereum | ExternalChain::Bsc | ExternalChain::Base
        ) || crate::evm_vault::evm_l2_vault_enabled(&name);
        if !is_evm && chain != ExternalChain::Tron {
            return Step::Done((tx_hash.to_owned(), Vec::new()));
        }
        let Some(executor) = self.chain_executors.get(&name) else {
            return Step::Failed(RelayerError::WithdrawalError(format!("No executor for chain {name}")));
        };
        if chain == ExternalChain::Tron {
            return executor.confirm_stored_tron_payout(withdrawal, tx_hash).await;
        }
        let confirmed = async {
            if let Some(raw_tx) = raw_tx {
                // It is safe to submit the same signed bytes repeatedly. Nodes may
                // answer "already known" once accepted; receipt polling below is
                // the source of truth.
                if let Ok(result) = executor
                    .json_rpc("eth_sendRawTransaction", json!([raw_tx]))
                    .await
                {
                    if let Some(rebroadcast_hash) = result.as_str() {
                        if !rebroadcast_hash.eq_ignore_ascii_case(tx_hash) {
                            return Err(RelayerError::WithdrawalError(format!(
                                "rebroadcast hash {rebroadcast_hash} does not match stored hash {tx_hash}"
                            )));
                        }
                    }
                }
            }
            let tx_hash = match raw_tx {
                Some(raw_tx) if crate::evm_vault::evm_l2_vault_enabled(&name) => {
                    executor.evm_vault_payout_tx(withdrawal, tx_hash, raw_tx).await?
                }
                _ => tx_hash.to_owned(),
            };
            let Some(receipt) = executor.confirmed_receipt(&tx_hash).await? else {
                return Ok(None);
            };
            executor.validate_stored_receipt(withdrawal, &receipt).await?;
            Ok::<_, RelayerError>(Some((tx_hash, Vec::new())))
        }
        .await;
        match confirmed {
            Ok(Some(confirmed)) => Step::Done(confirmed),
            Ok(None) => Step::Pending,
            Err(e) => Step::Failed(e),
        }
    }
}

impl Default for WithdrawalExecutor {
    fn default() -> Self {
        Self::new(&HashMap::new())
    }
}

/// Chain-specific withdrawal executor
pub struct ChainExecutor {
    pub chain_name: String,
    pub rpc_url: String,
    pub bridge_contract: Option<String>,
    /// ACE RPC endpoint, needed by Phase B to fetch the canonical proof.
    pub ace_rpc_url: String,
    /// The chain's configured finality depth, the same one its ingress uses (L1, 2026-11-27).
    pub finality_blocks: u64,
}

fn certificate_matches_release(
    cert: &ace_runtime::types::finality::PhaseBFinalityCertificate,
    release: &PhaseBRelease,
) -> bool {
    cert.ace_chain_id == release.ace_chain_id
        && cert.destination_domain == release.destination_domain
        && cert.epoch == release.epoch
        && cert.height == release.ace_height
        && cert.block_hash == release.ace_block_hash
        && cert.state_root == release.ace_state_root
        && cert.withdrawals_root == release.withdrawals_root
        && cert.deposits_root == release.deposits_root
}

impl ChainExecutor {
    pub fn new(chain_name: &str, rpc_url: &str, bridge_contract: Option<String>) -> Self {
        Self {
            chain_name: chain_name.to_string(),
            rpc_url: rpc_url.to_string(),
            bridge_contract,
            ace_rpc_url: String::new(),
            finality_blocks: 1,
        }
    }

    pub fn with_ace_rpc(mut self, ace_rpc_url: String) -> Self {
        self.ace_rpc_url = ace_rpc_url;
        self
    }

    pub fn with_finality_blocks(mut self, finality_blocks: u64) -> Self {
        self.finality_blocks = finality_blocks;
        self
    }

    /// The newest block whose transactions count as confirmed: the chain's finalized block, as its ingress reads it.
    /// A payout is reported to ACE only once final, not after a single confirmation (L1, 2026-11-27).
    async fn finalized_block(&self) -> Result<u64> {
        crate::evm_vault::EvmVaultClient::new(&self.rpc_url, &self.chain_name)
            .finalized_block(self.finality_blocks)
            .await
    }

    /// Execute transfer on this chain: done with the payout, pending while a Tron vault release awaits its solidified
    /// receipt or an EVM payout's successful receipt is below the confirmation depth, and failed on a real error.
    pub async fn execute<'a>(
        &self,
        withdrawal: &WithdrawalRecord,
        on_prepared: &mut (dyn FnMut(PreparedPayout) -> Result<()> + Send + 'a),
    ) -> Step<WithdrawalExecutionResult> {
        if std::env::var("ACE_DEFI_RELAYER_ALLOW_MOCK_EGRESS").as_deref() == Ok("1") {
            let mut hasher = Sha256::new();
            hasher.update(format!("{:?}", withdrawal).as_bytes());
            let tx_hash = format!("0x{}", hex::encode(hasher.finalize()));
            if let Err(e) = on_prepared(PreparedPayout::hash_only(tx_hash.clone())) {
                return Step::Failed(e);
            }
            return Step::Done(WithdrawalExecutionResult {
                withdrawal_id: withdrawal.withdrawal_id,
                destination_chain: withdrawal.asset.chain().to_string(),
                tx_hash,
                gateway_address: vec![],
                success: true,
                error: None,
                timestamp: chrono::Utc::now().timestamp() as u64,
            });
        }

        let destination_chain = withdrawal.asset.chain();
        if crate::registry::name_of(destination_chain).as_deref() != Some(self.chain_name.as_str()) {
            return Step::Failed(RelayerError::WithdrawalError(format!(
                "withdrawal is for {}, executor is {}",
                destination_chain, self.chain_name
            )));
        }

        if destination_chain == ExternalChain::Tron {
            return self.execute_tron(withdrawal, on_prepared).await.unwrap_or_else(Step::Failed);
        }
        self.execute_transfer(withdrawal, on_prepared).await.unwrap_or_else(Step::Failed)
    }

    /// The other chains; an EVM payout is pending while its successful receipt is below the confirmation depth.
    async fn execute_transfer<'a>(
        &self,
        withdrawal: &WithdrawalRecord,
        on_prepared: &mut (dyn FnMut(PreparedPayout) -> Result<()> + Send + 'a),
    ) -> Result<Step<WithdrawalExecutionResult>> {
        let destination_chain = withdrawal.asset.chain();

        if destination_chain == ExternalChain::Aptos {
            return crate::aptos_egress::execute_aptos_withdrawal(
                &self.rpc_url,
                self.bridge_contract.as_deref(),
                &self.ace_rpc_url,
                withdrawal,
                on_prepared,
            )
            .await
            .map(Step::Done);
        }

        if destination_chain == ExternalChain::Solana {
            return crate::solana_egress::execute_solana_withdrawal(
                &self.rpc_url,
                self.bridge_contract.as_deref(),
                &self.ace_rpc_url,
                withdrawal,
                on_prepared,
            )
            .await
            .map(Step::Done);
        }

        if crate::evm_vault::evm_l2_vault_enabled(
            &crate::registry::name_of(destination_chain).unwrap_or_default(),
        ) {
            return self.execute_evm_vault(withdrawal, on_prepared).await;
        }

        if destination_chain != ExternalChain::Ethereum
            && destination_chain != ExternalChain::Bsc
            && destination_chain != ExternalChain::Base
        {
            return Err(RelayerError::WithdrawalError(format!(
                "real {} egress is not implemented yet",
                destination_chain
            )));
        }

        let egress_private_key = std::env::var(format!(
            "ACE_DEFI_EGRESS_PRIVATE_KEY_{}",
            crate::registry::env_key(&self.chain_name)
        ))
        .or_else(|_| std::env::var("ACE_DEFI_EGRESS_PRIVATE_KEY"))
        .map_err(|_| {
            RelayerError::ConfigError(format!(
                "missing ACE_DEFI_EGRESS_PRIVATE_KEY_{} or ACE_DEFI_EGRESS_PRIVATE_KEY",
                crate::registry::env_key(&self.chain_name)
            ))
        })?;
        let signing_key = evm_signing_key_from_hex(&egress_private_key)?;
        let from = evm_address_from_signing_key(&signing_key);
        let to = normalize_external_dest(&withdrawal.external_dest)?;
        let chain_id = self
            .json_rpc("eth_chainId", json!([]))
            .await?
            .as_str()
            .and_then(parse_quantity)
            .ok_or_else(|| RelayerError::WithdrawalError("invalid eth_chainId".into()))?;

        let mode = EgressMode::from_env(&self.chain_name)?;
        let mut completion_gateway_address = Vec::new();
        let mut expected_release: Option<ExpectedRelease> = None;
        let (tx_to, value, data) = match &withdrawal.asset {
            ExternalAsset::Native(ExternalChain::Ethereum)
            | ExternalAsset::Native(ExternalChain::Bsc)
            | ExternalAsset::Native(ExternalChain::Base) => {
                if mode == EgressMode::PhaseB {
                    // ProofVerifiedRelease pays out with IERC20.safeTransfer,
                    // so ACE never accumulates a leaf for a native withdrawal.
                    return Err(RelayerError::WithdrawalError(format!(
                        "Phase B cannot release native {} withdrawals",
                        self.chain_name
                    )));
                }
                (parse_evm_address(&to)?, withdrawal.amount, Vec::new())
            }
            ExternalAsset::Erc20(token) | ExternalAsset::Bep20(token) => {
                if let Some(gateway) = &self.bridge_contract {
                    let gateway_address = parse_evm_address(gateway)?;
                    completion_gateway_address = gateway_address.to_vec();
                    let recipient_address = parse_evm_address(&to)?;

                    if mode == EgressMode::PhaseB {
                        let vault_id = crate::phase_b::evm_vault_id(chain_id, &gateway_address);
                        let mut release = self
                            .phase_b_release(withdrawal, token, recipient_address, &vault_id)
                            .await?;
                        let ace_genesis_hash = crate::evm_vault::EvmVaultClient::new(&self.rpc_url, &self.chain_name)
                            .ace_genesis_hash(gateway_address)
                            .await?;
                        let calldata = self.phase_b_calldata(&mut release, &ace_genesis_hash).await?;
                        expected_release = Some(ExpectedRelease::PhaseB {
                            gateway: gateway_address,
                            withdrawal_key: release.withdrawal_id,
                            token: *token,
                            recipient: recipient_address,
                            amount: release.amount,
                        });
                        return self
                            .send_and_confirm(
                                &signing_key,
                                from,
                                gateway_address,
                                0,
                                calldata,
                                on_prepared,
                                expected_release,
                                completion_gateway_address,
                                withdrawal,
                            )
                            .await;
                    }

                    let signatures = gateway_release_signatures(
                        &release_signing_keys(&self.chain_name)?,
                        chain_id,
                        gateway_address,
                        withdrawal.withdrawal_id,
                        token,
                        &to,
                        withdrawal.amount,
                    )?;
                    let calldata = omni_gateway_release_calldata(
                        withdrawal.withdrawal_id,
                        token,
                        &to,
                        withdrawal.amount,
                        &signatures,
                    )?;
                    expected_release = Some(ExpectedRelease::PhaseA {
                        gateway: gateway_address,
                        withdrawal_id: withdrawal.withdrawal_id,
                        token: *token,
                        recipient: recipient_address,
                        amount: withdrawal.amount,
                    });
                    (gateway_address, 0, calldata)
                } else if mode == EgressMode::PhaseB {
                    return Err(RelayerError::ConfigError(format!(
                        "Phase B egress on {} needs a ProofVerifiedRelease address configured",
                        self.chain_name
                    )));
                } else {
                    let calldata =
                        parse_hex_bytes(&erc20_transfer_calldata(&to, withdrawal.amount)?)?;
                    (*token, 0, calldata)
                }
            }
            other => {
                return Err(RelayerError::WithdrawalError(format!(
                    "real egress is not implemented for asset {other:?}"
                )));
            }
        };

        self.send_and_confirm(
            &signing_key,
            from,
            tx_to,
            value,
            data,
            on_prepared,
            expected_release,
            completion_gateway_address,
            withdrawal,
        )
        .await
    }

    async fn execute_tron<'a>(
        &self,
        withdrawal: &WithdrawalRecord,
        on_prepared: &mut (dyn FnMut(PreparedPayout) -> Result<()> + Send + 'a),
    ) -> Result<Step<WithdrawalExecutionResult>> {
        if EgressMode::from_env("tron")? != EgressMode::PhaseB {
            return Err(RelayerError::ConfigError(
                "Tron L2 egress is Phase B only".into(),
            ));
        }
        let payout = self.tron_payout(withdrawal)?;
        let client = crate::tron::TronHttpClient::new(&self.rpc_url);
        let recovered = match payout.recovered_hash(&client).await {
            Step::Done(recovered) => recovered,
            Step::Pending => return Ok(Step::Pending),
            Step::Failed(e) => return Err(e),
        };
        let tx_hash = if let Some(tx_hash) = recovered {
            on_prepared(PreparedPayout::hash_only(tx_hash.clone()))?;
            tx_hash
        } else {
            let private_key = std::env::var("ACE_DEFI_EGRESS_PRIVATE_KEY_TRON")
                .or_else(|_| std::env::var("ACE_DEFI_EGRESS_PRIVATE_KEY"))
                .map_err(|_| RelayerError::ConfigError("missing Tron egress transaction signing key".into()))?;
            let signing_key = evm_signing_key_from_hex(&private_key)?;
            let from = evm_address_from_signing_key(&signing_key);
            let (_, selector, parameter) = self.tron_vault_release(
                &client, from, payout.vault, withdrawal, &payout.token, payout.recipient,
            ).await?;
            let tx_hash = client.trigger_and_broadcast(
                &signing_key, from, payout.vault, selector, &parameter, 0,
            ).await?;
            on_prepared(PreparedPayout::hash_only(tx_hash.clone()))?;
            // Solidification is confirmed next round via recovered_hash.
            // Waiting here would block the egress heartbeat for up to the receipt timeout.
            return Ok(Step::Pending);
        };
        Ok(Step::Done(WithdrawalExecutionResult {
            withdrawal_id: withdrawal.withdrawal_id,
            destination_chain: "tron".into(),
            tx_hash,
            gateway_address: payout.vault.to_vec(),
            success: true,
            error: None,
            timestamp: chrono::Utc::now().timestamp() as u64,
        }))
    }

    async fn tron_vault_release(
        &self,
        client: &crate::tron::TronHttpClient,
        owner: [u8; 20],
        vault: [u8; 20],
        withdrawal: &WithdrawalRecord,
        token: &[u8; 20],
        recipient: [u8; 20],
    ) -> Result<(PhaseBRelease, &'static str, Vec<u8>)> {
        let frozen_commit = if client.frozen(owner, vault).await? {
            Some(client.last_withdrawal_commit(owner, vault).await?)
        } else {
            None
        };
        // Escape calldata contains only the payout and Merkle path. A live certificate supplies its epoch below.
        let vault_id = crate::phase_b::evm_vault_id(crate::tron::tron_chain_id()?, &vault);
        let mut release = self
            .phase_b_release_at(withdrawal, token, recipient, frozen_commit.map(|(h, _)| h), 0, &vault_id)
            .await?;
        if let Some((height, root)) = frozen_commit {
            if release.ace_height != height || release.withdrawals_root != root {
                return Err(RelayerError::WithdrawalError(format!(
                    "ACE proof does not match the frozen Tron vault's commit at height {height}"
                )));
            }
            let parameter = crate::tron::tron_escape_release_parameter(&release);
            return Ok((release, crate::tron::TRON_ESCAPE_RELEASE_SELECTOR_STR, parameter));
        }
        let committee = PhaseBCommittee::from_env("tron")?;
        release.epoch = committee.epoch;
        let ace_genesis_hash = client.ace_genesis_hash(owner, vault).await?;
        let attestations = self.phase_b_attestations(&mut release, &committee, &ace_genesis_hash).await?;
        let parameter = crate::tron::tron_release_parameter(&release, &committee, &attestations)?;
        Ok((release, crate::tron::TRON_RELEASE_SELECTOR_STR, parameter))
    }

    fn tron_payout(&self, withdrawal: &WithdrawalRecord) -> Result<TronPayout> {
        let vault_hex = self.bridge_contract.as_ref().ok_or_else(|| {
            RelayerError::ConfigError(
                "Tron L2 egress needs TRON_BRIDGE_CONTRACT (AceTronVault address)".into(),
            )
        })?;
        let vault = crate::tron::parse_tron_address(vault_hex)?;
        let recipient: [u8; 20] = withdrawal
            .external_dest
            .as_slice()
            .try_into()
            .map_err(|_| {
                RelayerError::WithdrawalError(format!(
                    "Tron withdrawal {} destination must be 20 bytes",
                    withdrawal.withdrawal_id
                ))
            })?;
        let token = match &withdrawal.asset {
            ExternalAsset::Native(ExternalChain::Tron) => [0u8; 20],
            ExternalAsset::Trc20(token) => *token,
            other => {
                return Err(RelayerError::WithdrawalError(format!(
                    "Tron executor cannot release {other:?}"
                )))
            }
        };
        let vault_id = crate::phase_b::evm_vault_id(crate::tron::tron_chain_id()?, &vault);
        Ok(TronPayout { vault, token, recipient, key: tron_withdrawal_key(&vault_id, withdrawal.withdrawal_id), amount: u128::from(withdrawal.amount) })
    }

    /// Pending while neither the stored payout nor the vault's own release has a solidified receipt.
    async fn confirm_stored_tron_payout(&self, withdrawal: &WithdrawalRecord, tx_hash: &str) -> Step<(String, Vec<u8>)> {
        let payout = match self.tron_payout(withdrawal) {
            Ok(payout) => payout,
            Err(e) => return Step::Failed(e),
        };
        let client = crate::tron::TronHttpClient::new(&self.rpc_url);
        let original = match crate::phase_b::parse_bytes32(tx_hash) {
            Ok(_) => client.finalized_receipt(tx_hash).await,
            Err(_) => Ok(None),
        };
        // `None` while the stored payout is awaiting its solidified receipt.
        let original_error = match original {
            Ok(Some(receipt)) => match payout.check_receipt(&receipt) {
                Ok(()) => return Step::Done((tx_hash.to_owned(), payout.vault.to_vec())),
                Err(err) => Some(err),
            },
            Ok(None) => None,
            Err(err @ RelayerError::PayoutReverted(_)) => Some(err),
            Err(err) => return Step::Failed(err),
        };
        match payout.recovered_hash(&client).await {
            Step::Done(Some(paid)) => Step::Done((paid, payout.vault.to_vec())),
            Step::Done(None) => original_error.map_or(Step::Pending, Step::Failed),
            Step::Pending => Step::Pending,
            Step::Failed(e) => Step::Failed(e),
        }
    }

    /// The transaction to confirm for a stored EVM vault payout. Ingress and egress share the
    /// payer account, so another transaction can take the stored payout's nonce, and the stored payout then never gets
    /// a receipt. Once its nonce is used at the confirmation depth and it has no receipt, the vault decides: a released
    /// withdrawal adopts the vault's own release transaction, and an unreleased one is `PayoutReverted`, so the caller
    /// clears the record and the next round builds a new payout. Otherwise the stored payout is kept.
    async fn evm_vault_payout_tx(&self, withdrawal: &WithdrawalRecord, tx_hash: &str, raw_tx: &str) -> Result<String> {
        if !self.json_rpc("eth_getTransactionReceipt", json!([tx_hash])).await?.is_null() {
            return Ok(tx_hash.to_owned());
        }
        let raw = hex::decode(raw_tx.trim_start_matches("0x"))
            .map_err(|e| RelayerError::WithdrawalError(format!("stored payout {tx_hash} is not hex: {e}")))?;
        // The payer is the account that signed the stored bytes, not the currently configured egress key, which may
        // have been rotated since the payout was prepared.
        let (nonce, payer) = legacy_eip155_nonce_and_sender(&raw).map_err(|e| {
            RelayerError::WithdrawalError(format!("stored payout {tx_hash} is not a signed legacy transaction: {e}"))
        })?;
        // The newest block whose transactions `confirmed_receipt` counts as confirmed.
        let depth_block = self.finalized_block().await?;
        let used = self
            .json_rpc(
                "eth_getTransactionCount",
                json!([format!("0x{}", hex::encode(payer)), format!("0x{depth_block:x}")]),
            )
            .await?
            .as_str()
            .and_then(parse_quantity)
            .ok_or_else(|| RelayerError::WithdrawalError("invalid eth_getTransactionCount".into()))?;
        if nonce >= used {
            return Ok(tx_hash.to_owned());
        }
        let vault = parse_evm_address(self.bridge_contract.as_ref().ok_or_else(|| {
            RelayerError::ConfigError(format!("{} L2 vault address is missing", self.chain_name))
        })?)?;
        let client = crate::evm_vault::EvmVaultClient::new(&self.rpc_url, &self.chain_name);
        let key = {
            use ace_defi::phase_b_egress::{phase_b_destination_domain, phase_b_withdrawal_key};
            let vault_id = crate::phase_b::evm_vault_id(client.chain_id().await?, &vault);
            phase_b_withdrawal_key(&phase_b_destination_domain(&self.chain_name), &vault_id, withdrawal.withdrawal_id)
        };
        match client.released_tx_hash(vault, &key).await? {
            Some(paid) => Ok(paid),
            None => Err(RelayerError::PayoutReverted(format!(
                "payout {tx_hash} lost nonce {nonce} to another transaction and the vault has not released withdrawal {}",
                withdrawal.withdrawal_id
            ))),
        }
    }

    async fn execute_evm_vault<'a>(
        &self,
        withdrawal: &WithdrawalRecord,
        on_prepared: &mut (dyn FnMut(PreparedPayout) -> Result<()> + Send + 'a),
    ) -> Result<Step<WithdrawalExecutionResult>> {
        let chain = self.chain_name.as_str();
        let chain_key = crate::registry::env_key(&chain);
        if EgressMode::from_env(chain)? != EgressMode::PhaseB {
            return Err(RelayerError::ConfigError(format!(
                "{chain} L2 vault egress is Phase B only"
            )));
        }
        let vault_hex = self.bridge_contract.as_ref().ok_or_else(|| {
            RelayerError::ConfigError(format!(
                "{chain} L2 vault egress needs {}_BRIDGE_CONTRACT (AceEvmVault address)",
                crate::evm_vault::env_prefix(chain).unwrap_or_else(|| chain_key.clone())
            ))
        })?;
        let vault = parse_evm_address(vault_hex)?;
        let egress_private_key = std::env::var(format!("ACE_DEFI_EGRESS_PRIVATE_KEY_{chain_key}"))
            .or_else(|_| std::env::var("ACE_DEFI_EGRESS_PRIVATE_KEY"))
            .map_err(|_| {
                RelayerError::ConfigError(format!(
                    "missing ACE_DEFI_EGRESS_PRIVATE_KEY_{chain_key} or ACE_DEFI_EGRESS_PRIVATE_KEY"
                ))
            })?;
        let signing_key = evm_signing_key_from_hex(&egress_private_key)?;
        let from = evm_address_from_signing_key(&signing_key);
        let recipient = normalize_external_dest(&withdrawal.external_dest)?;
        let recipient = parse_evm_address(&recipient)?;
        let token = match &withdrawal.asset {
            ExternalAsset::Native(
                ExternalChain::Ethereum | ExternalChain::Bsc | ExternalChain::Base,
            ) => [0u8; 20],
            ExternalAsset::Erc20(token) | ExternalAsset::Bep20(token) => *token,
            ExternalAsset::Native(ExternalChain::Registered(_)) => [0u8; 20],
            ExternalAsset::Registered { id, .. } if id.len() == 20 => {
                id.as_slice().try_into().expect("20 bytes")
            }
            other => {
                return Err(RelayerError::WithdrawalError(format!(
                    "{chain} L2 vault executor cannot release {other:?}"
                )))
            }
        };
        let client = crate::evm_vault::EvmVaultClient::new(&self.rpc_url, chain);
        let vault_id = crate::phase_b::evm_vault_id(client.chain_id().await?, &vault);
        let key = {
            use ace_defi::phase_b_egress::{phase_b_destination_domain, phase_b_withdrawal_key};
            phase_b_withdrawal_key(&phase_b_destination_domain(chain), &vault_id, withdrawal.withdrawal_id)
        };
        // The vault may already have paid this withdrawal (a permissionless `releaseFromLastCommit`, or a
        // payout whose hash this relayer lost). Adopt that transaction once its receipt matches the payout.
        let tx_hash = if let Some(tx_hash) = client.released_tx_hash(vault, &key).await? {
            let Some(receipt) = self.confirmed_receipt(&tx_hash).await? else {
                return Ok(Step::Pending);
            };
            validate_phase_b_release_receipt(
                &receipt,
                vault,
                &key,
                token,
                recipient,
                u128::from(withdrawal.amount),
            )?;
            on_prepared(PreparedPayout::hash_only(tx_hash.clone()))?;
            tx_hash
        } else {
            let (release, calldata) = self
                .evm_vault_release(&client, vault, &vault_id, withdrawal, &token, recipient)
                .await?;
            let tx_hash = self
                .send_signed_evm_transfer(&signing_key, from, vault, 0, calldata, on_prepared)
                .await?;
            // The payout is recorded before it is broadcast, so a pending payout is confirmed next round.
            let Some(receipt) = self.confirmed_receipt(&tx_hash).await? else {
                return Ok(Step::Pending);
            };
            validate_phase_b_release_receipt(
                &receipt,
                vault,
                &release.withdrawal_id,
                token,
                recipient,
                release.amount,
            )?;
            tx_hash
        };
        Ok(Step::Done(WithdrawalExecutionResult {
            withdrawal_id: withdrawal.withdrawal_id,
            destination_chain: chain.into(),
            tx_hash,
            gateway_address: vault.to_vec(),
            success: true,
            error: None,
            timestamp: chrono::Utc::now().timestamp() as u64,
        }))
    }

    /// Send the release, pending until its receipt is at the confirmation depth, and refuse to report success
    /// unless the receipt carries the release event we asked for.
    #[allow(clippy::too_many_arguments)]
    async fn send_and_confirm<'a>(
        &self,
        signing_key: &EvmSigningKey,
        from: [u8; 20],
        to: [u8; 20],
        value: u128,
        data: Vec<u8>,
        on_prepared: &mut (dyn FnMut(PreparedPayout) -> Result<()> + Send + 'a),
        expected_release: Option<ExpectedRelease>,
        completion_gateway_address: Vec<u8>,
        withdrawal: &WithdrawalRecord,
    ) -> Result<Step<WithdrawalExecutionResult>> {
        let tx_hash = self
            .send_signed_evm_transfer(signing_key, from, to, value, data, on_prepared)
            .await?;

        // The payout is recorded before it is broadcast, so a pending payout is confirmed next round.
        let Some(receipt) = self.confirmed_receipt(&tx_hash).await? else {
            return Ok(Step::Pending);
        };
        match expected_release {
            Some(ExpectedRelease::PhaseA {
                gateway,
                withdrawal_id,
                token,
                recipient,
                amount,
            }) => validate_gateway_release_receipt(
                &receipt,
                gateway,
                withdrawal_id,
                token,
                recipient,
                amount,
            )?,
            Some(ExpectedRelease::PhaseB {
                gateway,
                withdrawal_key,
                token,
                recipient,
                amount,
            }) => validate_phase_b_release_receipt(
                &receipt,
                gateway,
                &withdrawal_key,
                token,
                recipient,
                amount,
            )?,
            None => {}
        }

        info!(
            "Withdrawal {} executed on {} with tx {}",
            withdrawal.withdrawal_id, self.chain_name, tx_hash
        );

        Ok(Step::Done(WithdrawalExecutionResult {
            withdrawal_id: withdrawal.withdrawal_id,
            destination_chain: self.chain_name.clone(),
            tx_hash,
            gateway_address: completion_gateway_address,
            success: true,
            error: None,
            timestamp: chrono::Utc::now().timestamp() as u64,
        }))
    }

    /// The release and its calldata for an `AceEvmVault`. A frozen vault pays only against the root it last
    /// committed (`releaseFromLastCommit`), so the proof is built at the vault's `lastCommitHeight` and no
    /// committee signatures are needed; otherwise the proof is at the latest hard-final root with attestations.
    async fn evm_vault_release(
        &self,
        client: &crate::evm_vault::EvmVaultClient,
        vault: [u8; 20],
        vault_id: &[u8; 32],
        withdrawal: &WithdrawalRecord,
        token: &[u8; 20],
        recipient: [u8; 20],
    ) -> Result<(PhaseBRelease, Vec<u8>)> {
        if client.frozen(vault).await? {
            let height = client.last_commit_height(vault).await?;
            info!(
                withdrawal_id = withdrawal.withdrawal_id,
                height, "AceEvmVault is frozen; submitting releaseFromLastCommit against its last commit"
            );
            let release = self
                .phase_b_release_at(withdrawal, token, recipient, Some(height), 0, vault_id)
                .await?;
            let calldata = crate::evm_vault::escape_release_calldata(&release);
            return Ok((release, calldata));
        }
        let mut release = self.phase_b_release(withdrawal, token, recipient, vault_id).await?;
        let committee = PhaseBCommittee::from_env(&self.chain_name)?;
        let ace_genesis_hash = client.ace_genesis_hash(vault).await?;
        let attestations = self.phase_b_attestations(&mut release, &committee, &ace_genesis_hash).await?;
        let calldata = crate::tron::eth_vault_release_calldata(&release, &committee, &attestations)?;
        Ok((release, calldata))
    }

    /// Fetch the canonical Phase B proof from ACE and check it really is the
    /// withdrawal we are about to pay out.
    async fn phase_b_release(
        &self,
        withdrawal: &WithdrawalRecord,
        token: &[u8; 20],
        recipient: [u8; 20],
        vault_id: &[u8; 32],
    ) -> Result<PhaseBRelease> {
        let epoch = PhaseBCommittee::from_env(&self.chain_name)?.epoch;
        self.phase_b_release_at(withdrawal, token, recipient, None, epoch, vault_id).await
    }

    /// As [`Self::phase_b_release`], with the proof built against the Phase B root at `height` when given.
    async fn phase_b_release_at(
        &self,
        withdrawal: &WithdrawalRecord,
        token: &[u8; 20],
        recipient: [u8; 20],
        height: Option<u64>,
        epoch: u64,
        vault_id: &[u8; 32],
    ) -> Result<PhaseBRelease> {
        if self.ace_rpc_url.is_empty() {
            return Err(RelayerError::ConfigError(
                "Phase B egress needs an ACE RPC endpoint to fetch the withdrawals proof".into(),
            ));
        }
        let response = crate::http_client()
            .post(&self.ace_rpc_url)
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 1u64,
                "method": "ace_getPhaseBWithdrawalProof",
                "params": match height {
                    Some(height) => json!([withdrawal.withdrawal_id, height]),
                    None => json!([withdrawal.withdrawal_id]),
                },
            }))
            .send()
            .await
            .map_err(|e| RelayerError::AceError(e.to_string()))?;
        let value: Value = response
            .json()
            .await
            .map_err(|e| RelayerError::AceError(e.to_string()))?;
        if let Some(error) = value.get("error") {
            return Err(RelayerError::AceError(format!(
                "ace_getPhaseBWithdrawalProof failed: {error}"
            )));
        }
        let proof: ace_defi::PhaseBReleaseProof = serde_json::from_value(
            value
                .get("result")
                .filter(|result| !result.is_null())
                .cloned()
                .ok_or_else(|| {
                    RelayerError::AceError(format!(
                        "ACE has no Phase B withdrawal proof for withdrawal {}",
                        withdrawal.withdrawal_id
                    ))
                })?,
        )?;

        phase_b_release_from_proof(
            &proof,
            withdrawal,
            token,
            recipient,
            &self.chain_name,
            vault_id,
            epoch,
        )
    }

    async fn phase_b_calldata(&self, release: &mut PhaseBRelease, ace_genesis_hash: &[u8; 32]) -> Result<Vec<u8>> {
        if phase_b_sig_is_ed25519(&self.chain_name)? {
            let committee = PhaseBEd25519Committee::from_env(&self.chain_name)?;
            let attestations = self
                .phase_b_ed25519_attestations(release, &committee, ace_genesis_hash)
                .await?;
            return phase_b_ed25519_release_calldata(release, &committee, &attestations);
        }
        let committee = PhaseBCommittee::from_env(&self.chain_name)?;
        let attestations = self.phase_b_attestations(release, &committee, ace_genesis_hash).await?;
        phase_b_release_calldata(release, &committee, &attestations)
    }

    async fn phase_b_ed25519_attestations(
        &self,
        release: &mut PhaseBRelease,
        committee: &PhaseBEd25519Committee,
        ace_genesis_hash: &[u8; 32],
    ) -> Result<Vec<PhaseBEd25519Attestation>> {
        let cert = self.fetch_phase_b_finality_certificate(release).await?;
        if !certificate_matches_release(&cert, release) {
            return Err(RelayerError::WithdrawalError(format!(
                "Phase B certificate at height {} does not match the release",
                cert.height
            )));
        }
        let vault_id = release.binding.vault_id;
        let attestations = ed25519_attestations_from_certificate(&cert, committee, ace_genesis_hash, &vault_id)?;
        release.binding = crate::phase_b::own_certificate_binding(&cert, ace_genesis_hash, &vault_id);
        Ok(attestations)
    }

    /// The validators' gossip-aggregated attestations from ACE RPC. There is no local-key fallback: without a
    /// certificate that matches the release nothing is signed or sent, and the withdrawal is retried next round.
    async fn phase_b_attestations(
        &self,
        release: &mut PhaseBRelease,
        committee: &PhaseBCommittee,
        ace_genesis_hash: &[u8; 32],
    ) -> Result<Vec<PhaseBAttestation>> {
        let cert = self.fetch_phase_b_finality_certificate(release).await?;
        if !certificate_matches_release(&cert, release) {
            return Err(RelayerError::WithdrawalError(format!(
                "Phase B certificate at height {} does not match the release",
                cert.height
            )));
        }
        let vault_id = release.binding.vault_id;
        let attestations = attestations_from_certificate(&cert, committee, ace_genesis_hash, &vault_id)?;
        release.binding = crate::phase_b::own_certificate_binding(&cert, ace_genesis_hash, &vault_id);
        Ok(attestations)
    }

    async fn fetch_phase_b_finality_certificate(
        &self,
        release: &PhaseBRelease,
    ) -> Result<ace_runtime::types::finality::PhaseBFinalityCertificate> {
        let response = crate::http_client()
            .post(&self.ace_rpc_url)
            .json(&serde_json::json!({
                "jsonrpc": "2.0",
                "id": 1u64,
                "method": "ace_getPhaseBFinalityCertificate",
                "params": [
                    self.chain_name,
                    release.ace_height,
                ],
            }))
            .send()
            .await
            .map_err(|e| RelayerError::AceError(e.to_string()))?;
        let value: serde_json::Value = response
            .json()
            .await
            .map_err(|e| RelayerError::AceError(e.to_string()))?;
        if let Some(error) = value.get("error") {
            return Err(RelayerError::AceError(format!(
                "ace_getPhaseBFinalityCertificate failed: {error}"
            )));
        }
        serde_json::from_value(
            value
                .get("result")
                .filter(|result| !result.is_null())
                .cloned()
                .ok_or_else(|| {
                    RelayerError::AceError(format!(
                        "ACE has no Phase B finality certificate at height {}",
                        release.ace_height
                    ))
                })?,
        )
        .map_err(|e| RelayerError::AceError(format!("invalid Phase B finality certificate: {e}")))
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
            .map_err(|e| RelayerError::WithdrawalError(e.to_string()))?;
        let value: Value = response
            .json()
            .await
            .map_err(|e| RelayerError::WithdrawalError(e.to_string()))?;
        if let Some(error) = value.get("error") {
            return Err(RelayerError::WithdrawalError(format!(
                "{method} failed: {error}"
            )));
        }
        value.get("result").cloned().ok_or_else(|| {
            RelayerError::WithdrawalError(format!("{method} response missing result"))
        })
    }

    async fn send_signed_evm_transfer<'a>(
        &self,
        signing_key: &EvmSigningKey,
        from: [u8; 20],
        to: [u8; 20],
        value: u128,
        data: Vec<u8>,
        on_prepared: &mut (dyn FnMut(PreparedPayout) -> Result<()> + Send),
    ) -> Result<String> {
        let from_hex = format!("0x{}", hex::encode(from));
        let to_hex = format!("0x{}", hex::encode(to));
        let chain_id = self
            .json_rpc("eth_chainId", json!([]))
            .await?
            .as_str()
            .and_then(parse_quantity)
            .ok_or_else(|| RelayerError::WithdrawalError("invalid eth_chainId".into()))?;
        let nonce = self
            .json_rpc("eth_getTransactionCount", json!([from_hex, "pending"]))
            .await?
            .as_str()
            .and_then(parse_quantity)
            .ok_or_else(|| {
                RelayerError::WithdrawalError("invalid eth_getTransactionCount".into())
            })?;
        let gas_price = self
            .json_rpc("eth_gasPrice", json!([]))
            .await?
            .as_str()
            .and_then(parse_quantity)
            .ok_or_else(|| RelayerError::WithdrawalError("invalid eth_gasPrice".into()))?;
        let tx_for_estimate = json!({
            "from": format!("0x{}", hex::encode(from)),
            "to": to_hex,
            "value": u128_to_quantity(value),
            "data": format!("0x{}", hex::encode(&data)),
        });
        let gas_limit = match self
            .json_rpc("eth_estimateGas", json!([tx_for_estimate]))
            .await
        {
            Ok(value) => value.as_str().and_then(parse_quantity).unwrap_or_else(|| {
                if data.is_empty() {
                    21_000
                } else {
                    100_000
                }
            }),
            // A transaction whose estimate fails would revert or run out of gas; do not sign it.
            Err(error) => return Err(error),
        };
        let (raw_tx, tx_hash) = sign_legacy_eip155_transaction(
            signing_key,
            chain_id,
            nonce,
            gas_price,
            gas_limit,
            to,
            value,
            &data,
        )?;

        on_prepared(PreparedPayout {
            tx_hash: tx_hash.clone(),
            raw_tx: Some(raw_tx.clone()),
        })?;

        let sent_hash = self
            .json_rpc("eth_sendRawTransaction", json!([raw_tx]))
            .await?
            .as_str()
            .map(str::to_string)
            .ok_or_else(|| {
                RelayerError::WithdrawalError("eth_sendRawTransaction returned non-string".into())
            })?;

        Ok(sent_hash)
    }

    async fn validate_stored_receipt(
        &self,
        withdrawal: &WithdrawalRecord,
        receipt: &Value,
    ) -> Result<()> {
        let recipient = normalize_external_dest(&withdrawal.external_dest)?;
        let recipient = parse_evm_address(&recipient)?;

        if crate::evm_vault::evm_l2_vault_enabled(&self.chain_name) {
            let vault = parse_evm_address(self.bridge_contract.as_ref().ok_or_else(|| {
                RelayerError::ConfigError(format!(
                    "{} L2 vault address is missing while validating stored payout",
                    self.chain_name
                ))
            })?)?;
            let token = match &withdrawal.asset {
                ExternalAsset::Native(_) => [0u8; 20],
                ExternalAsset::Erc20(token) | ExternalAsset::Bep20(token) => *token,
                ExternalAsset::Registered { id, .. } if id.len() == 20 => {
                    id.as_slice().try_into().expect("20-byte asset id")
                }
                other => {
                    return Err(RelayerError::WithdrawalError(format!(
                        "cannot validate stored EVM-vault payout for {other:?}"
                    )))
                }
            };
            let vault_id = crate::phase_b::evm_vault_id(
                crate::evm_vault::EvmVaultClient::new(&self.rpc_url, &self.chain_name).chain_id().await?,
                &vault,
            );
            let release = self.phase_b_release(withdrawal, &token, recipient, &vault_id).await?;
            return validate_phase_b_release_receipt(
                receipt,
                vault,
                &release.withdrawal_id,
                token,
                recipient,
                release.amount,
            );
        }

        let token = match &withdrawal.asset {
            ExternalAsset::Erc20(token) | ExternalAsset::Bep20(token) => *token,
            // Direct native transfers have no contract event. Receipt success
            // and the stable signed transaction hash are the complete proof.
            ExternalAsset::Native(_) => return Ok(()),
            other => {
                return Err(RelayerError::WithdrawalError(format!(
                    "cannot validate stored EVM payout for {other:?}"
                )))
            }
        };
        let Some(gateway_hex) = self.bridge_contract.as_ref() else {
            // A direct ERC-20 transfer has no gateway release event.
            return Ok(());
        };
        let gateway = parse_evm_address(gateway_hex)?;
        match EgressMode::from_env(&self.chain_name)? {
            EgressMode::PhaseA => validate_gateway_release_receipt(
                receipt,
                gateway,
                withdrawal.withdrawal_id,
                token,
                recipient,
                withdrawal.amount,
            ),
            EgressMode::PhaseB => {
                let vault_id = crate::phase_b::evm_vault_id(
                    crate::evm_vault::EvmVaultClient::new(&self.rpc_url, &self.chain_name).chain_id().await?,
                    &gateway,
                );
                let release = self.phase_b_release(withdrawal, &token, recipient, &vault_id).await?;
                validate_phase_b_release_receipt(
                    receipt,
                    gateway,
                    &release.withdrawal_id,
                    token,
                    recipient,
                    release.amount,
                )
            }
        }
    }

    /// The successful receipt of `tx_hash` once it is at the confirmation depth. The receipt timeout applies only
    /// while there is no receipt; a successful receipt below the depth is checked once and returns `None`, so the
    /// round does not wait for the depth and the caller continues next round.
    async fn confirmed_receipt(&self, tx_hash: &str) -> Result<Option<Value>> {
        let timeout_secs = std::env::var("ACE_DEFI_EGRESS_RECEIPT_TIMEOUT_SECS")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(300);
        let started = std::time::Instant::now();

        loop {
            if started.elapsed().as_secs() > timeout_secs {
                return Err(RelayerError::WithdrawalError(format!(
                    "timed out waiting for receipt confirmation for {tx_hash}"
                )));
            }

            let receipt = self
                .json_rpc("eth_getTransactionReceipt", json!([tx_hash]))
                .await?;
            if !receipt.is_null() {
                let status = receipt
                    .get("status")
                    .and_then(Value::as_str)
                    .unwrap_or("0x0");
                if status != "0x1" {
                    return Err(RelayerError::PayoutReverted(format!(
                        "external tx {tx_hash} failed with status {status}"
                    )));
                }
                let receipt_block = receipt
                    .get("blockNumber")
                    .and_then(Value::as_str)
                    .and_then(parse_quantity)
                    .ok_or_else(|| {
                        RelayerError::WithdrawalError(
                            "receipt missing confirmed blockNumber".into(),
                        )
                    })?;
                if self.finalized_block().await? >= receipt_block {
                    return Ok(Some(receipt));
                }
                return Ok(None);
            }

            tokio::time::sleep(tokio::time::Duration::from_secs(2)).await;
        }
    }
}

fn validate_gateway_release_receipt(
    receipt: &Value,
    gateway: [u8; 20],
    withdrawal_id: u64,
    token: [u8; 20],
    recipient: [u8; 20],
    amount: u128,
) -> Result<()> {
    let logs = receipt
        .get("logs")
        .and_then(Value::as_array)
        .ok_or_else(|| RelayerError::WithdrawalError("receipt missing logs".into()))?;
    let topic0 = event_topic("Release(bytes32,address,address,uint256)");
    let withdrawal_topic = withdrawal_id_topic(withdrawal_id);
    let token_topic = address_topic(token);
    let recipient_topic = address_topic(recipient);
    let gateway_hex = format!("0x{}", hex::encode(gateway));
    let amount_word = format!("0x{:064x}", amount);

    let matched = logs.iter().any(|log| {
        let address_matches = log
            .get("address")
            .and_then(Value::as_str)
            .map(|address| address.eq_ignore_ascii_case(&gateway_hex))
            .unwrap_or(false);
        let topics = log.get("topics").and_then(Value::as_array);
        let data_matches = log
            .get("data")
            .and_then(Value::as_str)
            .map(|data| data.eq_ignore_ascii_case(&amount_word))
            .unwrap_or(false);
        address_matches
            && data_matches
            && topics
                .map(|topics| {
                    topics.get(0).and_then(Value::as_str) == Some(topic0.as_str())
                        && topics.get(1).and_then(Value::as_str) == Some(withdrawal_topic.as_str())
                        && topics.get(2).and_then(Value::as_str) == Some(token_topic.as_str())
                        && topics.get(3).and_then(Value::as_str) == Some(recipient_topic.as_str())
                })
                .unwrap_or(false)
    });
    if !matched {
        return Err(RelayerError::WithdrawalError(format!(
            "external tx receipt does not contain matching gateway Release event for withdrawal {withdrawal_id}"
        )));
    }
    Ok(())
}

/// Turn ACE's canonical proof into a release, refusing anything that does not
/// describe the withdrawal this relayer is paying out.
///
/// ACE's answer is convenience, not authority: every field that decides who
/// gets paid is checked against the local withdrawal record first.
pub fn phase_b_release_from_proof(
    proof: &ace_defi::PhaseBReleaseProof,
    withdrawal: &WithdrawalRecord,
    token: &[u8; 20],
    recipient: [u8; 20],
    chain_name: &str,
    vault_id: &[u8; 32],
    epoch: u64,
) -> Result<PhaseBRelease> {
    let statement = &proof.statement;
    let leaf = &proof.withdrawal;

    if statement.destination != chain_name || leaf.destination != chain_name {
        return Err(RelayerError::WithdrawalError(format!(
            "ACE returned a Phase B proof for {}, not {chain_name}",
            statement.destination
        )));
    }
    if leaf.withdrawal_id != withdrawal.withdrawal_id {
        return Err(RelayerError::WithdrawalError(format!(
            "ACE returned a proof for withdrawal {}, not {}",
            leaf.withdrawal_id, withdrawal.withdrawal_id
        )));
    }
    if parse_evm_address(&leaf.token)? != *token {
        return Err(RelayerError::WithdrawalError(format!(
            "Phase B proof for withdrawal {} names another token",
            withdrawal.withdrawal_id
        )));
    }
    if parse_evm_address(&leaf.recipient)? != recipient {
        return Err(RelayerError::WithdrawalError(format!(
            "Phase B proof for withdrawal {} names another recipient",
            withdrawal.withdrawal_id
        )));
    }
    let amount: u128 = leaf.amount.parse().map_err(|e| {
        RelayerError::WithdrawalError(format!("Phase B proof has an unparseable amount: {e}"))
    })?;
    if amount != u128::from(withdrawal.amount) {
        return Err(RelayerError::WithdrawalError(format!(
            "Phase B proof for withdrawal {} names amount {amount}, record says {}",
            withdrawal.withdrawal_id, withdrawal.amount
        )));
    }
    if statement.withdrawals_root != leaf.withdrawals_root {
        return Err(RelayerError::WithdrawalError(
            "Phase B statement and leaf proof disagree on the withdrawals root".into(),
        ));
    }
    if statement.finality != "Hard" {
        return Err(RelayerError::WithdrawalError(format!(
            "Phase B statement for withdrawal {} is at height {} with finality {}; hard finality is required",
            withdrawal.withdrawal_id, statement.height, statement.finality
        )));
    }

    // The relayer pays only leaves keyed to its own vault: ACE records each withdrawal under
    // the vault identity its registry holds, and a leaf keyed to another vault is not this vault's to pay.
    let destination_domain = crate::phase_b::parse_bytes32(&statement.destination_domain)?;
    let withdrawal_key = crate::phase_b::parse_bytes32(&leaf.withdrawal_key)?;
    if withdrawal_key
        != ace_defi::phase_b_egress::phase_b_withdrawal_key(&destination_domain, vault_id, withdrawal.withdrawal_id)
    {
        return Err(RelayerError::WithdrawalError(format!(
            "Phase B proof for withdrawal {} is keyed to another vault",
            withdrawal.withdrawal_id
        )));
    }

    let release = PhaseBRelease {
        ace_chain_id: statement.ace_chain_id,
        destination_domain,
        epoch,
        withdrawal_id: withdrawal_key,
        token: *token,
        recipient,
        amount,
        ace_height: statement.height,
        ace_block_hash: crate::phase_b::parse_bytes32(&statement.block_hash)?,
        ace_state_root: crate::phase_b::parse_bytes32(&statement.state_root)?,
        withdrawals_root: crate::phase_b::parse_bytes32(&statement.withdrawals_root)?,
        deposits_root: if statement.deposits_root.is_empty() {
            [0; 32]
        } else {
            crate::phase_b::parse_bytes32(&statement.deposits_root)?
        },
        binding: ace_defi::PhaseBVaultBinding { vault_id: *vault_id, ..Default::default() },
        proof: leaf
            .proof
            .iter()
            .map(|node| crate::phase_b::parse_bytes32(node))
            .collect::<Result<Vec<_>>>()?,
        proof_index: leaf.leaf_index,
    };
    // Recomputes the root locally, so a proof that does not reproduce the
    // attested root never reaches the chain.
    release.validate()?;
    Ok(release)
}

fn validate_phase_b_release_receipt(
    receipt: &Value,
    gateway: [u8; 20],
    withdrawal_key: &[u8; 32],
    token: [u8; 20],
    recipient: [u8; 20],
    amount: u128,
) -> Result<()> {
    let logs = receipt
        .get("logs")
        .and_then(Value::as_array)
        .ok_or_else(|| RelayerError::WithdrawalError("receipt missing logs".into()))?;
    let topic0 =
        event_topic("Released(bytes32,address,address,uint256,uint64,uint64,bytes32,bytes32)");
    let withdrawal_topic = format!("0x{}", hex::encode(withdrawal_key));
    let token_topic = address_topic(token);
    let recipient_topic = address_topic(recipient);
    let gateway_hex = format!("0x{}", hex::encode(gateway));
    let amount_word = format!("{amount:064x}");

    let matched = logs.iter().any(|log| {
        let address_matches = log
            .get("address")
            .and_then(Value::as_str)
            .map(|address| address.eq_ignore_ascii_case(&gateway_hex))
            .unwrap_or(false);
        // The non-indexed tail is amount, epoch, height, stateRoot,
        // withdrawalsRoot; only the amount decides who was paid what.
        let amount_matches = log
            .get("data")
            .and_then(Value::as_str)
            .map(|data| {
                data.trim_start_matches("0x")
                    .get(..64)
                    .map(|word| word.eq_ignore_ascii_case(&amount_word))
                    .unwrap_or(false)
            })
            .unwrap_or(false);
        address_matches
            && amount_matches
            && log
                .get("topics")
                .and_then(Value::as_array)
                .map(|topics| {
                    topics.first().and_then(Value::as_str) == Some(topic0.as_str())
                        && topics
                            .get(1)
                            .and_then(Value::as_str)
                            .map(|value| value.eq_ignore_ascii_case(&withdrawal_topic))
                            .unwrap_or(false)
                        && topics.get(2).and_then(Value::as_str) == Some(token_topic.as_str())
                        && topics.get(3).and_then(Value::as_str) == Some(recipient_topic.as_str())
                })
                .unwrap_or(false)
    });
    if !matched {
        return Err(RelayerError::WithdrawalError(format!(
            "external tx receipt does not contain a matching Phase B Released event for withdrawal key {withdrawal_topic}"
        )));
    }
    Ok(())
}

fn tron_withdrawal_key(vault_id: &[u8; 32], id: u64) -> [u8; 32] {
    use ace_defi::phase_b_egress::{phase_b_destination_domain, phase_b_withdrawal_key};
    phase_b_withdrawal_key(&phase_b_destination_domain("tron"), vault_id, id)
}

struct TronPayout {
    vault: [u8; 20],
    key: [u8; 32],
    token: [u8; 20],
    recipient: [u8; 20],
    amount: u128,
}

impl TronPayout {
    fn check_receipt(&self, receipt: &Value) -> Result<()> {
        validate_tron_release_receipt(receipt, self.vault, &self.key, self.token, self.recipient, self.amount)
    }

    /// The vault's own release of this payout: done with its transaction, done with `None` when the vault has not
    /// released it, and pending while the release has no successful solidified receipt yet. Solidified receipts of
    /// which none matches the payout are a failure.
    async fn recovered_hash(&self, client: &crate::tron::TronHttpClient) -> Step<Option<String>> {
        let receipts = match client.released_receipts(self.vault, &self.key).await {
            Ok(Some(receipts)) => receipts,
            Ok(None) => return Step::Done(None),
            Err(e) => return Step::Failed(e),
        };
        if receipts.is_empty() {
            return Step::Pending;
        }
        for receipt in receipts {
            if self.check_receipt(&receipt).is_ok() {
                let Some(id) = receipt["id"].as_str() else {
                    return Step::Failed(RelayerError::RpcError("Tron payout receipt missing txid".into()));
                };
                return match crate::phase_b::parse_bytes32(id) {
                    Ok(id) => Step::Done(Some(hex::encode(id))),
                    Err(e) => Step::Failed(e),
                };
            }
        }
        Step::Failed(RelayerError::WithdrawalError("Tron vault reports released, but no solidified receipt matches the payout".into()))
    }
}

fn validate_tron_release_receipt(
    receipt: &Value,
    vault: [u8; 20],
    withdrawal_key: &[u8; 32],
    token: [u8; 20],
    recipient: [u8; 20],
    amount: u128,
) -> Result<()> {
    if std::env::var("ACE_DEFI_RELAYER_ALLOW_MOCK_RPC").as_deref() == Ok("1") {
        return Ok(());
    }
    if !receipt.pointer("/receipt/result").and_then(Value::as_str).is_some_and(|s| s.eq_ignore_ascii_case("SUCCESS")) {
        return Err(RelayerError::WithdrawalError("Tron payout receipt is unsuccessful".into()));
    }
    let logs = receipt
        .get("log")
        .and_then(Value::as_array)
        .ok_or_else(|| RelayerError::WithdrawalError("Tron receipt missing logs".into()))?;
    let expected_topics = [
        hex::encode(crate::tron::released_event_topic()),
        hex::encode(withdrawal_key),
        address_topic(token),
        address_topic(recipient),
    ];
    let vault_hex = hex::encode(vault);
    let amount_word = format!("{amount:064x}");
    let matched = logs.iter().any(|log| {
        let address = log
            .get("address")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .trim_start_matches("0x");
        let address = match address.len() {
            42 => address.strip_prefix("41").unwrap_or(address),
            _ => address,
        };
        if !address.eq_ignore_ascii_case(&vault_hex) {
            return false;
        }
        let Some(topics) = log.get("topics").and_then(Value::as_array) else {
            return false;
        };
        if topics.len() != expected_topics.len()
            || !topics.iter().zip(&expected_topics).all(|(topic, expected)| {
                topic.as_str().is_some_and(|actual| {
                    actual.trim_start_matches("0x").eq_ignore_ascii_case(expected.trim_start_matches("0x"))
                })
            })
        {
            return false;
        }
        let data = log
            .get("data")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .trim_start_matches("0x");
        data.len() == 5 * 64 && data.bytes().all(|c| c.is_ascii_hexdigit())
            && data[..64].eq_ignore_ascii_case(&amount_word)
    });
    if !matched {
        return Err(RelayerError::WithdrawalError(format!(
            "Tron receipt does not contain Released for 0x{}",
            hex::encode(withdrawal_key)
        )));
    }
    Ok(())
}

fn event_topic(signature: &str) -> String {
    let mut hash = [0u8; 32];
    let mut hasher = Keccak::v256();
    hasher.update(signature.as_bytes());
    hasher.finalize(&mut hash);
    format!("0x{}", hex::encode(hash))
}

fn withdrawal_id_topic(withdrawal_id: u64) -> String {
    format!("0x{:064x}", withdrawal_id)
}

fn address_topic(address: [u8; 20]) -> String {
    format!("0x{}{}", "00".repeat(12), hex::encode(address))
}

/// Main egress monitoring loop
pub async fn monitor_egress(
    ace_rpc_url: String,
    ace_chain_id: u64,
    chains: HashMap<String, ChainConfig>,
    relayer_private_key: String,
    poll_interval_secs: u64,
) -> Result<()> {
    let mut monitor = WithdrawalMonitor::new(ace_rpc_url);
    let checkpoint_path = std::env::var("ACE_DEFI_RELAYER_CHECKPOINT_FILE")
        .unwrap_or_else(|_| "ace-defi-relayer-checkpoints.json".to_string());
    let mut checkpoint_store = CheckpointStore::load(checkpoint_path)?;
    checkpoint_store.bind_egress(crate::storage::EgressOwner {
        ace_chain_id,
        vaults: chains
            .iter()
            .map(|(name, chain)| (name.clone(), chain.bridge_contract.clone()))
            .collect(),
    })?;
    monitor.restore_checkpoint(checkpoint_store.egress());
    monitor.unmark_withdrawals_pending_on_ace().await?;
    checkpoint_store.set_egress(monitor.checkpoint())?;
    let executor = WithdrawalExecutor::with_ace_rpc(&chains, monitor.ace_rpc_url.clone());

    for chain_name in chains.keys() {
        check_phase_b_egress(chain_name)?;
    }

    info!("Started egress monitoring for ACE Chain");

    loop {
        egress_round(&mut monitor, &executor, &mut checkpoint_store, &relayer_private_key, ace_chain_id).await?.report();

        tokio::time::sleep(tokio::time::Duration::from_secs(poll_interval_secs)).await;
    }
}

/// One egress round. It starts at the first page that still had an unpaid withdrawal in the previous round and
/// processes each page as it is read, so a round neither rereads the whole history nor waits for every page before
/// paying. Returns the round with its real errors; a payout still awaiting its confirmation is
/// not one.
async fn egress_round(
    monitor: &mut WithdrawalMonitor,
    executor: &WithdrawalExecutor,
    checkpoint_store: &mut CheckpointStore,
    relayer_private_key: &str,
    ace_chain_id: u64,
) -> Result<Round> {
    let mut round = Round::new("egress");
    let mut start_index = monitor.scan_start;
    let mut first_unpaid_page = None;
    loop {
        let page = match monitor.fetch_pending_page(start_index).await {
            Ok(page) => page,
            Err(e) => {
                round.fail("pending withdrawals query", e);
                break;
            }
        };
        let ids: Vec<u64> = page.withdrawals.iter().map(|w| w.withdrawal_id).collect();
        for withdrawal in page.withdrawals {
            if !monitor.is_processed(withdrawal.withdrawal_id) {
                let (tx_hash, gateway_address) = match monitor
                    .external_tx_hash(withdrawal.withdrawal_id)
                {
                    Some(existing) => {
                        let existing = existing.to_string();
                        let raw_tx = monitor
                            .external_raw_tx(withdrawal.withdrawal_id)
                            .map(str::to_owned);
                        match executor
                            .confirmed_payout(
                                &withdrawal,
                                &existing,
                                raw_tx.as_deref(),
                            )
                            .await
                        {
                            Step::Done((hash, gateway)) => {
                                if hash != existing {
                                    monitor.record_external_tx(withdrawal.withdrawal_id, PreparedPayout::hash_only(hash.clone()));
                                    checkpoint_store.set_egress(monitor.checkpoint())?;
                                }
                                (hash, gateway)
                            }
                            Step::Pending => {
                                info!(
                                    "Withdrawal {}: payout {} is awaiting its confirmation on the destination chain",
                                    withdrawal.withdrawal_id, existing
                                );
                                continue;
                            }
                            Step::Failed(e) => {
                                // Tron returns PayoutReverted only after a solidified failure and an unpaid vault lookup; an EVM
                                // vault payout also returns it once another transaction used its nonce and the vault is unpaid.
                                if matches!(e, RelayerError::PayoutReverted(_)) {
                                    monitor.clear_external_tx(withdrawal.withdrawal_id);
                                    checkpoint_store.set_egress(monitor.checkpoint())?;
                                }
                                round.fail(&format!("withdrawal {}: stored payout {existing}", withdrawal.withdrawal_id), e);
                                continue;
                            }
                        }
                    }
                    None => match executor
                        .execute_withdrawal(&withdrawal, |payout| {
                            monitor.record_external_tx(withdrawal.withdrawal_id, payout);
                            checkpoint_store.set_egress(monitor.checkpoint())
                        })
                        .await
                    {
                        Step::Done(result) if result.success => {
                            (result.tx_hash, result.gateway_address)
                        }
                        Step::Done(result) => {
                            round.fail(&format!("withdrawal {}", withdrawal.withdrawal_id), result.error.unwrap_or_default());
                            continue;
                        }
                        Step::Pending => {
                            info!(
                                "Withdrawal {}: the payout is awaiting its confirmation on the destination chain",
                                withdrawal.withdrawal_id
                            );
                            continue;
                        }
                        Step::Failed(e) => {
                            round.fail(&format!("withdrawal {}", withdrawal.withdrawal_id), e);
                            continue;
                        }
                    },
                };

                match submit_withdrawal_completion(
                    &monitor.ace_rpc_url,
                    &withdrawal,
                    &tx_hash,
                    gateway_address,
                    &relayer_private_key,
                    ace_chain_id,
                )
                .await
                {
                    Ok(ace_tx_hash) => {
                        monitor.mark_processed(withdrawal.withdrawal_id);
                        checkpoint_store.set_egress(monitor.checkpoint())?;
                        info!(
                            "Withdrawal {} completed on ACE with tx {}",
                            withdrawal.withdrawal_id, ace_tx_hash
                        );
                    }
                    Err(e) => round.fail(
                        &format!("withdrawal {}: external tx {tx_hash} confirmed, but ACE completion", withdrawal.withdrawal_id),
                        e,
                    ),
                }
            }
        }
        if first_unpaid_page.is_none() && ids.iter().any(|id| !monitor.is_processed(*id)) {
            first_unpaid_page = Some(start_index);
        }
        start_index = page.next_index;
        if page.next_index >= page.total_indexed {
            break;
        }
    }
    // A page that failed to load is read again next round, as is every page after it.
    monitor.scan_start = first_unpaid_page.unwrap_or(start_index);
    Ok(round)
}

async fn submit_withdrawal_completion(
    ace_rpc_url: &str,
    withdrawal: &WithdrawalRecord,
    external_tx_hash: &str,
    gateway_address: Vec<u8>,
    relayer_private_key: &str,
    ace_chain_id: u64,
) -> Result<String> {
    let completion = sign_withdrawal_completion(
        withdrawal,
        external_tx_hash,
        gateway_address,
        relayer_private_key,
        ace_chain_id,
    )?;
    let response = crate::http_client()
        .post(ace_rpc_url)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 1u64,
            "method": "ace_markWithdrawalCompleted",
            "params": [completion],
        }))
        .send()
        .await
        .map_err(|e| RelayerError::AceError(e.to_string()))?;
    let value: Value = response
        .json()
        .await
        .map_err(|e| RelayerError::AceError(e.to_string()))?;
    if let Some(error) = value.get("error") {
        return Err(RelayerError::AceError(format!(
            "ace_markWithdrawalCompleted failed: {error}"
        )));
    }
    let ace_tx_hash = value
        .get("result")
        .and_then(Value::as_str)
        .map(str::to_string)
        .ok_or_else(|| RelayerError::AceError("missing completion tx hash".into()))?;
    wait_ace_receipt(ace_rpc_url, &ace_tx_hash).await?;
    Ok(ace_tx_hash)
}

/// Wait until ACE has executed `tx_hash` successfully. Mempool admission is not completion: the
/// transaction can still be evicted or fail, and the caller marks the withdrawal processed only
/// after this returns. The external payout stays recorded, so a retry resubmits only the completion.
async fn wait_ace_receipt(ace_rpc_url: &str, tx_hash: &str) -> Result<()> {
    let hash = tx_hash.strip_prefix("0x").unwrap_or(tx_hash);
    for _ in 0..120 {
        let value: Value = crate::http_client()
            .post(ace_rpc_url)
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 1u64,
                "method": "ace_getTransactionReceipt",
                "params": [hash],
            }))
            .send()
            .await
            .map_err(|e| RelayerError::AceError(e.to_string()))?
            .json()
            .await
            .map_err(|e| RelayerError::AceError(e.to_string()))?;
        if let Some(error) = value.get("error") {
            return Err(RelayerError::AceError(format!(
                "ace_getTransactionReceipt failed: {error}"
            )));
        }
        match value.get("result") {
            Some(receipt) if !receipt.is_null() => {
                if receipt.get("status").and_then(Value::as_bool) == Some(true) {
                    return Ok(());
                }
                return Err(RelayerError::AceError(format!(
                    "ACE completion transaction {tx_hash} failed: {}",
                    receipt.get("error").and_then(Value::as_str).unwrap_or("no error text")
                )));
            }
            _ => tokio::time::sleep(tokio::time::Duration::from_secs(2)).await,
        }
    }
    Err(RelayerError::AceError(format!(
        "ACE completion transaction {tx_hash} has no receipt yet"
    )))
}

fn normalize_external_dest(value: &[u8]) -> Result<String> {
    if value.len() != 20 {
        return Err(RelayerError::WithdrawalError(format!(
            "address must be 20 bytes, got {}",
            value.len()
        )));
    }
    Ok(format!("0x{}", hex::encode(value)))
}

pub(crate) fn u128_to_quantity(value: u128) -> String {
    format!("0x{value:x}")
}

pub(crate) fn parse_quantity(value: &str) -> Option<u64> {
    u64::from_str_radix(value.strip_prefix("0x").unwrap_or(value), 16).ok()
}

pub(crate) fn evm_signing_key_from_hex(private_key_hex: &str) -> Result<EvmSigningKey> {
    let bytes = parse_hex_bytes(private_key_hex)?;
    let key_bytes: [u8; 32] = bytes.try_into().map_err(|bytes: Vec<u8>| {
        RelayerError::ConfigError(format!(
            "EVM egress private key must be 32 bytes, got {}",
            bytes.len()
        ))
    })?;
    EvmSigningKey::from_bytes((&key_bytes).into())
        .map_err(|e| RelayerError::ConfigError(format!("invalid EVM egress private key: {e}")))
}

pub(crate) fn evm_address_from_signing_key(signing_key: &EvmSigningKey) -> [u8; 20] {
    let verifying_key = signing_key.verifying_key();
    let encoded = verifying_key.to_encoded_point(false);
    let mut hasher = Keccak::v256();
    let mut hash = [0u8; 32];
    hasher.update(&encoded.as_bytes()[1..]);
    hasher.finalize(&mut hash);
    let mut address = [0u8; 20];
    address.copy_from_slice(&hash[12..]);
    address
}

pub(crate) fn sign_legacy_eip155_transaction(
    signing_key: &EvmSigningKey,
    chain_id: u64,
    nonce: u64,
    gas_price: u64,
    gas_limit: u64,
    to: [u8; 20],
    value: u128,
    data: &[u8],
) -> Result<(String, String)> {
    let mut unsigned = RlpStream::new_list(9);
    unsigned.append(&nonce);
    unsigned.append(&gas_price);
    unsigned.append(&gas_limit);
    unsigned.append(&to.as_slice());
    unsigned.append(&value);
    unsigned.append(&data);
    unsigned.append(&chain_id);
    unsigned.append(&0u8);
    unsigned.append(&0u8);

    let mut hasher = Keccak::v256();
    let mut sighash = [0u8; 32];
    hasher.update(&unsigned.out());
    hasher.finalize(&mut sighash);

    let (signature, recovery_id) = signing_key
        .sign_prehash_recoverable(&sighash)
        .map_err(|e| RelayerError::WithdrawalError(format!("EVM tx signing failed: {e}")))?;
    let sig_bytes = signature.to_bytes();
    let r = trim_leading_zeroes(&sig_bytes[..32]);
    let s = trim_leading_zeroes(&sig_bytes[32..]);
    let v = chain_id
        .checked_mul(2)
        .and_then(|v| v.checked_add(35))
        .and_then(|v| v.checked_add(recovery_id.to_byte() as u64))
        .ok_or(RelayerError::WithdrawalError(
            "EIP-155 recovery id overflow".into(),
        ))?;

    let mut signed = RlpStream::new_list(9);
    signed.append(&nonce);
    signed.append(&gas_price);
    signed.append(&gas_limit);
    signed.append(&to.as_slice());
    signed.append(&value);
    signed.append(&data);
    signed.append(&v);
    signed.append(&r);
    signed.append(&s);

    let signed_bytes = signed.out();
    let mut tx_hasher = Keccak::v256();
    let mut tx_hash_bytes = [0u8; 32];
    tx_hasher.update(&signed_bytes);
    tx_hasher.finalize(&mut tx_hash_bytes);

    Ok((
        format!("0x{}", hex::encode(signed_bytes)),
        format!("0x{}", hex::encode(tx_hash_bytes)),
    ))
}

/// The nonce and the sender address of a signed legacy EIP-155 transaction, as built by
/// `sign_legacy_eip155_transaction`. The sender is recovered from the signature.
fn legacy_eip155_nonce_and_sender(raw: &[u8]) -> std::result::Result<(u64, [u8; 20]), String> {
    let tx = rlp::Rlp::new(raw);
    if tx.item_count().map_err(|e| e.to_string())? != 9 {
        return Err("expected 9 fields".into());
    }
    let nonce: u64 = tx.val_at(0).map_err(|e| e.to_string())?;
    let v: u64 = tx.val_at(6).map_err(|e| e.to_string())?;
    let r: Vec<u8> = tx.val_at(7).map_err(|e| e.to_string())?;
    let s: Vec<u8> = tx.val_at(8).map_err(|e| e.to_string())?;
    let parity = v.checked_sub(35).ok_or("v is not EIP-155")?;
    let mut unsigned = RlpStream::new_list(9);
    for i in 0..6 {
        unsigned.append_raw(tx.at(i).map_err(|e| e.to_string())?.as_raw(), 1);
    }
    unsigned.append(&(parity / 2));
    unsigned.append(&0u8);
    unsigned.append(&0u8);
    let mut sighash = [0u8; 32];
    let mut hasher = Keccak::v256();
    hasher.update(&unsigned.out());
    hasher.finalize(&mut sighash);
    if r.len() > 32 || s.len() > 32 {
        return Err("r or s is longer than 32 bytes".into());
    }
    let mut rs = [0u8; 64];
    rs[32 - r.len()..32].copy_from_slice(&r);
    rs[64 - s.len()..].copy_from_slice(&s);
    let signature = k256::ecdsa::Signature::from_slice(&rs).map_err(|e| e.to_string())?;
    let recovery = k256::ecdsa::RecoveryId::from_byte((parity % 2) as u8).ok_or("invalid recovery id")?;
    let key = k256::ecdsa::VerifyingKey::recover_from_prehash(&sighash, &signature, recovery)
        .map_err(|e| e.to_string())?;
    let encoded = key.to_encoded_point(false);
    let mut hash = [0u8; 32];
    let mut hasher = Keccak::v256();
    hasher.update(&encoded.as_bytes()[1..]);
    hasher.finalize(&mut hash);
    let mut address = [0u8; 20];
    address.copy_from_slice(&hash[12..]);
    Ok((nonce, address))
}

fn trim_leading_zeroes(bytes: &[u8]) -> Vec<u8> {
    let first_non_zero = bytes
        .iter()
        .position(|b| *b != 0)
        .unwrap_or(bytes.len() - 1);
    bytes[first_non_zero..].to_vec()
}

pub(crate) fn parse_evm_address(value: &str) -> Result<[u8; 20]> {
    let bytes = parse_hex_bytes(value)?;
    bytes.try_into().map_err(|bytes: Vec<u8>| {
        RelayerError::WithdrawalError(format!("EVM address must be 20 bytes, got {}", bytes.len()))
    })
}

fn parse_hex_bytes(value: &str) -> Result<Vec<u8>> {
    hex::decode(value.strip_prefix("0x").unwrap_or(value))
        .map_err(|e| RelayerError::WithdrawalError(format!("invalid hex value: {e}")))
}

fn erc20_transfer_calldata(to: &str, amount: u128) -> Result<String> {
    let mut data = Vec::with_capacity(4 + 32 + 32);
    data.extend_from_slice(&[0xa9, 0x05, 0x9c, 0xbb]);
    let address = hex::decode(to.strip_prefix("0x").unwrap_or(to))
        .map_err(|e| RelayerError::WithdrawalError(format!("invalid transfer recipient: {e}")))?;
    if address.len() != 20 {
        return Err(RelayerError::WithdrawalError(
            "transfer recipient must be 20 bytes".into(),
        ));
    }
    data.extend_from_slice(&[0u8; 12]);
    data.extend_from_slice(&address);
    data.extend_from_slice(&[0u8; 16]);
    data.extend_from_slice(&amount.to_be_bytes());
    Ok(format!("0x{}", hex::encode(data)))
}

fn omni_gateway_release_calldata(
    withdrawal_id: u64,
    token: &[u8; 20],
    recipient: &str,
    amount: u128,
    signatures: &[[u8; 65]],
) -> Result<Vec<u8>> {
    let mut selector_hash = [0u8; 32];
    let mut hasher = Keccak::v256();
    hasher.update(b"releaseWithSignatures(bytes32,address,address,uint256,bytes[])");
    hasher.finalize(&mut selector_hash);

    let recipient = parse_evm_address(recipient)?;
    let mut data = Vec::with_capacity(4 + 32 * (6 + signatures.len() * 4));
    data.extend_from_slice(&selector_hash[0..4]);

    let mut withdrawal_id_word = [0u8; 32];
    withdrawal_id_word[24..32].copy_from_slice(&withdrawal_id.to_be_bytes());
    data.extend_from_slice(&withdrawal_id_word);

    data.extend_from_slice(&[0u8; 12]);
    data.extend_from_slice(token);

    data.extend_from_slice(&[0u8; 12]);
    data.extend_from_slice(&recipient);

    data.extend_from_slice(&[0u8; 16]);
    data.extend_from_slice(&amount.to_be_bytes());

    data.extend_from_slice(&[0u8; 24]);
    data.extend_from_slice(&(32u64 * 5).to_be_bytes());

    data.extend_from_slice(&[0u8; 24]);
    data.extend_from_slice(&(signatures.len() as u64).to_be_bytes());
    for idx in 0..signatures.len() {
        let offset = 32u64
            .checked_mul(signatures.len() as u64 + 1)
            .and_then(|v| v.checked_add((idx as u64) * 128))
            .ok_or_else(|| RelayerError::WithdrawalError("signature ABI offset overflow".into()))?;
        data.extend_from_slice(&[0u8; 24]);
        data.extend_from_slice(&offset.to_be_bytes());
    }
    for signature in signatures {
        data.extend_from_slice(&[0u8; 24]);
        data.extend_from_slice(&(signature.len() as u64).to_be_bytes());
        data.extend_from_slice(signature);
        data.extend_from_slice(&[0u8; 31]);
    }
    Ok(data)
}

fn release_signing_keys(chain_name: &str) -> Result<Vec<EvmSigningKey>> {
    let raw = std::env::var(format!(
        "ACE_DEFI_EGRESS_RELEASE_PRIVATE_KEYS_{}",
        crate::registry::env_key(&chain_name)
    ))
    .or_else(|_| std::env::var("ACE_DEFI_EGRESS_RELEASE_PRIVATE_KEYS"))
    .or_else(|_| std::env::var("ACE_DEFI_EGRESS_PRIVATE_KEY"))
    .map_err(|_| {
        RelayerError::ConfigError(format!(
            "missing ACE_DEFI_EGRESS_RELEASE_PRIVATE_KEYS_{} or ACE_DEFI_EGRESS_RELEASE_PRIVATE_KEYS",
            crate::registry::env_key(&chain_name)
        ))
    })?;
    let keys = raw
        .split(',')
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(evm_signing_key_from_hex)
        .collect::<Result<Vec<_>>>()?;
    if keys.is_empty() {
        return Err(RelayerError::ConfigError(
            "at least one release signing key is required".into(),
        ));
    }
    Ok(keys)
}

fn gateway_release_signatures(
    signing_keys: &[EvmSigningKey],
    chain_id: u64,
    gateway: [u8; 20],
    withdrawal_id: u64,
    token: &[u8; 20],
    recipient: &str,
    amount: u128,
) -> Result<Vec<[u8; 65]>> {
    let mut signatures = Vec::with_capacity(signing_keys.len());
    for signing_key in signing_keys {
        signatures.push((
            evm_address_from_signing_key(signing_key),
            gateway_release_signature(
                signing_key,
                chain_id,
                gateway,
                withdrawal_id,
                token,
                recipient,
                amount,
            )?,
        ));
    }
    signatures.sort_by_key(|(address, _)| *address);
    Ok(signatures
        .into_iter()
        .map(|(_, signature)| signature)
        .collect())
}

fn gateway_release_signature(
    signing_key: &EvmSigningKey,
    chain_id: u64,
    gateway: [u8; 20],
    withdrawal_id: u64,
    token: &[u8; 20],
    recipient: &str,
    amount: u128,
) -> Result<[u8; 65]> {
    let recipient = parse_evm_address(recipient)?;
    let mut typehash = [0u8; 32];
    let mut hasher = Keccak::v256();
    hasher.update(b"OMNILIQUID_EVM_RELEASE_V1");
    hasher.finalize(&mut typehash);

    let mut encoded = Vec::with_capacity(32 * 7);
    encoded.extend_from_slice(&typehash);
    encoded.extend_from_slice(&[0u8; 24]);
    encoded.extend_from_slice(&chain_id.to_be_bytes());
    encoded.extend_from_slice(&[0u8; 12]);
    encoded.extend_from_slice(&gateway);
    let mut withdrawal_id_word = [0u8; 32];
    withdrawal_id_word[24..32].copy_from_slice(&withdrawal_id.to_be_bytes());
    encoded.extend_from_slice(&withdrawal_id_word);
    encoded.extend_from_slice(&[0u8; 12]);
    encoded.extend_from_slice(token);
    encoded.extend_from_slice(&[0u8; 12]);
    encoded.extend_from_slice(&recipient);
    encoded.extend_from_slice(&[0u8; 16]);
    encoded.extend_from_slice(&amount.to_be_bytes());

    let mut message_hash = [0u8; 32];
    let mut message_hasher = Keccak::v256();
    message_hasher.update(&encoded);
    message_hasher.finalize(&mut message_hash);

    let mut digest = [0u8; 32];
    let mut digest_hasher = Keccak::v256();
    digest_hasher.update(b"\x19Ethereum Signed Message:\n32");
    digest_hasher.update(&message_hash);
    digest_hasher.finalize(&mut digest);

    let (signature, recovery_id) = signing_key.sign_prehash_recoverable(&digest).map_err(|e| {
        RelayerError::WithdrawalError(format!("Gateway release signing failed: {e}"))
    })?;
    let sig_bytes = signature.to_bytes();
    let mut out = [0u8; 65];
    out[..64].copy_from_slice(&sig_bytes);
    out[64] = recovery_id.to_byte() + 27;
    Ok(out)
}

/// Fail at startup, not on the first withdrawal, if a chain is configured for Phase B without the committee it needs.
/// Attesting keys are not required (2026-11-18): the committee's signatures come from the validators' certificate
/// (`ace_getPhaseBFinalityCertificate`); keys in the environment are only a fallback when none is available.
fn check_phase_b_egress(chain_name: &str) -> Result<()> {
    // Tron always validates the committee before a live release. A frozen vault or recovery of
    // a previous payment needs only on-chain state and must remain usable with the committee offline.
    // Aptos and Solana releases never read this EVM-format committee: their executors take it from their own vault.
    let checked_at_release = ["tron", "aptos", "solana"]
        .iter()
        .any(|chain| chain_name.eq_ignore_ascii_case(chain));
    if EgressMode::from_env(chain_name)? == EgressMode::PhaseB && !checked_at_release {
        let committee = PhaseBCommittee::from_env(chain_name)?;
        info!(
            "Egress for {chain_name} is Phase B: epoch {}, {} validators, {} bps quorum",
            committee.epoch,
            committee.validators.len(),
            committee.quorum_threshold_bps
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    /// 2026-11-18: the signed payout was hex-encoded a second time before `eth_sendRawTransaction`, so Base answered
    /// "failed to decode signed transaction" and withdrawal 2 was never paid. The sent bytes must be the signed RLP.
    #[tokio::test]
    async fn evm_payout_sends_the_signed_transaction_bytes() {
        let (url, requests) = crate::ingress::tests::ace_stub(vec![
            json!("0x14a34"),
            json!("0x0"),
            json!("0x3b9aca00"),
            json!("0x186a0"),
            json!("0x01"),
        ]);
        let executor = ChainExecutor::new("base", &url, None);
        let key = EvmSigningKey::from_bytes(&[7u8; 32].into()).unwrap();
        let mut prepared = None;
        executor
            .send_signed_evm_transfer(&key, [1u8; 20], [2u8; 20], 0, vec![0xab], &mut |p| {
                prepared = Some(p);
                Ok(())
            })
            .await
            .ok();
        let requests = requests.join().unwrap();
        let sent = requests[4]["params"][0].as_str().unwrap().to_string();
        let bytes = hex::decode(sent.strip_prefix("0x").unwrap()).unwrap();
        assert!(bytes[0] >= 0xc0, "a legacy transaction is an RLP list");
        assert_eq!(prepared.unwrap().raw_tx.as_deref(), Some(sent.as_str()));
    }

    /// 2026-11-18: Phase B egress refused to start without attesting keys, although the committee's signatures come
    /// from the validators' certificate; the Base relayer then never committed or released.
    #[test]
    fn phase_b_egress_starts_without_attesting_keys() {
        std::env::set_var("ACE_DEFI_EGRESS_MODE_KEYLESSTEST", "phase_b");
        std::env::set_var(
            "ACE_DEFI_PHASE_B_VALIDATORS_KEYLESSTEST",
            "0xd6c2162d1f212f30158dfd29d45074bbd486ed690deed237d22873d2df941617:0x40688F75de9e7214f452F24013587d6e693B567e:100",
        );
        assert!(super::check_phase_b_egress("keylesstest").is_ok());
    }

    /// With Phase B selected for Aptos, the startup preflight demanded the EVM-format committee, which the
    /// Aptos executor never reads, so the shared egress task exited although Aptos was correctly configured.
    #[test]
    fn aptos_phase_b_egress_starts_without_an_evm_committee() {
        std::env::set_var("ACE_DEFI_EGRESS_MODE_APTOS", "phase_b");
        assert!(std::env::var("ACE_DEFI_PHASE_B_VALIDATORS_APTOS").is_err());
        assert!(std::env::var("ACE_DEFI_PHASE_B_VALIDATORS").is_err());
        let preflight = super::check_phase_b_egress("aptos");
        std::env::remove_var("ACE_DEFI_EGRESS_MODE_APTOS");
        assert!(preflight.is_ok(), "{preflight:?}");
    }

    use super::*;
    use ace_model::account::AccountId;

    /// The withdrawal was marked processed as soon as `ace_markWithdrawalCompleted` entered the
    /// mempool. A completion that then fails on ACE must return an error so the withdrawal stays
    /// unprocessed, and only a successful receipt counts as completed.
    #[tokio::test]
    async fn withdrawal_completion_waits_for_a_successful_ace_receipt() {
        let key = hex::encode([9u8; 32]);
        let payout = format!("0x{}", "ab".repeat(32));
        let ace_tx = format!("0x{}", "cd".repeat(32));

        let (url, requests) = crate::ingress::tests::ace_stub(vec![
            json!(ace_tx),
            json!({"status": false, "error": "withdrawal already completed"}),
        ]);
        let failed =
            submit_withdrawal_completion(&url, &evm_withdrawal(5), &payout, Vec::new(), &key, 1)
                .await;
        assert!(failed.is_err(), "a failed ACE receipt must not count as completion");
        let requests = requests.join().unwrap();
        assert_eq!(requests[1]["method"], "ace_getTransactionReceipt");
        assert_eq!(requests[1]["params"][0], "cd".repeat(32));

        let (url, requests) = crate::ingress::tests::ace_stub(vec![
            json!(ace_tx),
            json!({"status": true}),
        ]);
        let completed =
            submit_withdrawal_completion(&url, &evm_withdrawal(5), &payout, Vec::new(), &key, 1)
                .await
                .unwrap();
        assert_eq!(completed, ace_tx);
        requests.join().unwrap();
    }

    /// An amount above u64 (about 18.4 units of an 18-decimal asset) made the whole page undecodable, because
    /// the response went through `serde_json::Value`, which keeps such an integer only as an f64. Every withdrawal on
    /// the page must be returned with its exact amount.
    #[tokio::test]
    async fn pending_withdrawals_page_keeps_amounts_above_u64() {
        use std::io::{Read, Write};
        let large = evm_withdrawal(u64::MAX as u128 + 1);
        let mut small = evm_withdrawal(5);
        small.withdrawal_id = 8;
        let page = ace_defi::PendingWithdrawalsPage {
            withdrawals: vec![large.clone(), small.clone()],
            next_index: 2,
            total_indexed: 2,
        };
        // Written as text: `json!` cannot hold an integer above u64 either.
        let payload = format!(
            r#"{{"jsonrpc":"2.0","id":1,"result":{}}}"#,
            serde_json::to_string(&page).unwrap()
        );
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = vec![];
            let mut buf = [0; 8192];
            while !String::from_utf8_lossy(&request).contains("ace_getPendingWithdrawalsPage") {
                let n = stream.read(&mut buf).unwrap();
                request.extend_from_slice(&buf[..n]);
            }
            write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                payload.len(),
                payload
            )
            .unwrap();
        });

        let withdrawals = WithdrawalMonitor::new(url).fetch_pending_withdrawals().await.unwrap();

        assert_eq!(withdrawals, vec![large, small]);
        server.join().unwrap();
    }

    /// Every round read the pending list from index 0 and fetched every page before paying anything. A round now
    /// starts at the first page that still had an unpaid withdrawal and moves past pages whose withdrawals are done.
    #[tokio::test]
    async fn an_egress_round_starts_at_the_first_page_with_an_unpaid_withdrawal() {
        let withdrawal = |id: u64| {
            let mut w = evm_withdrawal(5);
            w.withdrawal_id = id;
            w
        };
        let page = |ids: &[u64], next_index: u64| {
            json!(ace_defi::PendingWithdrawalsPage {
                withdrawals: ids.iter().map(|id| withdrawal(*id)).collect(),
                next_index,
                total_indexed: 6,
            })
        };
        let (url, requests) = crate::ingress::tests::ace_stub(vec![
            page(&[1], 2),
            page(&[2], 4),
            page(&[3], 6),
            page(&[2], 4),
            page(&[3], 6),
            page(&[2], 4),
            page(&[3], 6),
            page(&[], 6),
        ]);
        let mut monitor = WithdrawalMonitor::new(url);
        monitor.mark_processed(1);
        monitor.mark_processed(3);
        // No executor for the withdrawal's chain, so withdrawal 2 stays unpaid.
        let executor = WithdrawalExecutor::new(&HashMap::new());
        let dir = std::env::temp_dir().join(format!("egress-round-{}", std::process::id()));
        let mut store = CheckpointStore::load(dir.join("checkpoints.json")).unwrap();

        let first = egress_round(&mut monitor, &executor, &mut store, "", 1).await.unwrap();
        assert!(!first.errors().is_empty(), "the unpaid withdrawal is reported");
        assert_eq!(monitor.scan_start, 2, "the next round starts at the page holding withdrawal 2");
        egress_round(&mut monitor, &executor, &mut store, "", 1).await.unwrap();
        assert_eq!(monitor.scan_start, 2, "the page with withdrawal 2 is read again, the pages before it are not");
        monitor.mark_processed(2);
        egress_round(&mut monitor, &executor, &mut store, "", 1).await.unwrap();
        assert_eq!(monitor.scan_start, 6, "every page is done, so the next round starts after the last one");
        egress_round(&mut monitor, &executor, &mut store, "", 1).await.unwrap();

        let starts: Vec<u64> = requests.join().unwrap().iter().map(|r| r["params"][0].as_u64().unwrap()).collect();
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(starts, vec![0, 2, 4, 2, 4, 2, 4, 6]);
    }

    /// A checkpoint written before the fix can mark a withdrawal processed although ACE never completed it.
    /// At startup that withdrawal must be unmarked while its stored payout is kept, so the main loop confirms the
    /// existing payout and resubmits only the completion instead of paying again. A withdrawal with no stored payout
    /// may have been paid by the older direct path, so it stays marked and is logged for manual reconciliation.
    #[tokio::test]
    async fn checkpoint_processed_withdrawal_pending_on_ace_is_reprocessed_without_a_second_payout() {
        let withdrawal = evm_withdrawal(5);
        let mut unpaid = evm_withdrawal(5);
        unpaid.withdrawal_id = 9;
        let payout = format!("0x{}", "ab".repeat(32));
        let (url, requests) = crate::ingress::tests::ace_stub(vec![json!({
            "withdrawals": [withdrawal.clone(), unpaid.clone()],
            "next_index": 2,
            "total_indexed": 2,
        })]);
        let logs = std::sync::Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
        let writer = logs.clone();
        let _subscriber = tracing::subscriber::set_default(
            tracing_subscriber::fmt()
                .with_ansi(false)
                .with_writer(move || LogWriter(writer.clone()))
                .finish(),
        );
        let mut monitor = WithdrawalMonitor::new(url);
        monitor.restore_checkpoint(EgressCheckpoint {
            last_checked_slot: 0,
            processed_withdrawals: vec![withdrawal.withdrawal_id, 8, 9].into_iter().collect(),
            external_tx_hashes: [(withdrawal.withdrawal_id, payout.clone())].into_iter().collect(),
            external_raw_txs: Default::default(),
        });

        monitor.unmark_withdrawals_pending_on_ace().await.unwrap();

        assert!(!monitor.is_processed(withdrawal.withdrawal_id));
        assert_eq!(monitor.external_tx_hash(withdrawal.withdrawal_id), Some(payout.as_str()));
        assert!(monitor.is_processed(8), "a withdrawal ACE no longer lists stays processed");
        assert!(monitor.is_processed(9), "a withdrawal without a stored payout stays processed");
        let logs = String::from_utf8(logs.lock().unwrap().clone()).unwrap();
        assert!(logs.contains(
            "Withdrawal 9 is marked processed in the checkpoint and still pending on ACE, but has no stored external payout"
        ));
        assert_eq!(requests.join().unwrap()[0]["method"], "ace_getPendingWithdrawalsPage");
    }

    struct LogWriter(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

    impl std::io::Write for LogWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// With the vault frozen, the relayer still fetched the latest hard-final proof and the committee's
    /// signatures, while `releaseFromLastCommit` checks the vault's last committed root. A frozen vault must get a
    /// proof at its `lastCommitHeight` and escape calldata, with no attestation request.
    #[tokio::test]
    async fn frozen_evm_vault_releases_against_its_last_commit() {
        std::env::set_var(
            "ACE_DEFI_PHASE_B_VALIDATORS_ETHEREUM",
            "0xd6c2162d1f212f30158dfd29d45074bbd486ed690deed237d22873d2df941617:0x40688F75de9e7214f452F24013587d6e693B567e:100",
        );
        let token = [0x44; 20];
        let recipient = [0x33; 20];
        let withdrawal = evm_withdrawal(5);
        let word = |value: u64| json!(format!("0x{value:064x}"));
        let (evm_url, evm_requests) = crate::ingress::tests::ace_stub(vec![word(1), word(4_242)]);
        let (ace_url, ace_requests) = crate::ingress::tests::ace_stub(vec![
            serde_json::to_value(phase_b_proof(&withdrawal, token, recipient)).unwrap(),
        ]);
        let executor = ChainExecutor::new("ethereum", &evm_url, None).with_ace_rpc(ace_url);
        let client = crate::evm_vault::EvmVaultClient::new(&evm_url, "ethereum");

        let (release, calldata) = executor
            .evm_vault_release(&client, [0x99; 20], &test_vault_id(&withdrawal), &withdrawal, &token, recipient)
            .await
            .unwrap();

        assert_eq!(calldata, crate::evm_vault::escape_release_calldata(&release));
        let evm_requests = evm_requests.join().unwrap();
        assert_eq!(
            evm_requests[1]["params"][0]["data"],
            event_topic("lastCommitHeight()")[..10]
        );
        let ace_requests = ace_requests.join().unwrap();
        assert_eq!(ace_requests.len(), 1, "no attestation or certificate request");
        assert_eq!(ace_requests[0]["method"], "ace_getPhaseBWithdrawalProof");
        assert_eq!(ace_requests[0]["params"], json!([withdrawal.withdrawal_id, 4_242]));
    }

    /// A withdrawal the AceEvmVault already paid (someone else's `releaseFromLastCommit`, or a payout
    /// hash the relayer lost) made every retry revert with `AlreadyReleased`, so ACE was never told it was paid.
    /// The relayer must find the vault's `Released` log, adopt that transaction only when its receipt matches,
    /// and send nothing.
    #[tokio::test]
    async fn evm_vault_adopts_the_release_it_did_not_send() {
        std::env::set_var("ACE_DEFI_EGRESS_PRIVATE_KEY_BASE", hex::encode([7u8; 32]));
        std::env::set_var("BASE_VAULT_START_BLOCK", "100");
        std::env::set_var("BASE_LOG_BLOCK_RANGE", "100");
        let withdrawal = evm_withdrawal(5);
        let vault = [0x99; 20];
        let key = ace_defi::phase_b_egress::phase_b_withdrawal_key(
            &ace_defi::phase_b_egress::phase_b_destination_domain("base"),
            &crate::phase_b::evm_vault_id(8453, &vault),
            withdrawal.withdrawal_id,
        );
        let paid = format!("0x{}", "ab".repeat(32));
        let receipt = json!({
            "status": "0x1",
            "blockNumber": "0x10e",
            "logs": [{
                "address": format!("0x{}", hex::encode(vault)),
                "topics": [
                    event_topic("Released(bytes32,address,address,uint256,uint64,uint64,bytes32,bytes32)"),
                    format!("0x{}", hex::encode(key)),
                    address_topic([0x44; 20]),
                    address_topic([0x33; 20])
                ],
                "data": format!("0x{:064x}{}", withdrawal.amount, "00".repeat(128))
            }]
        });
        let mut wrong_recipient = receipt.clone();
        wrong_recipient["logs"][0]["topics"][3] = json!(address_topic([0xaa; 20]));
        let word = |value: u64| json!(format!("0x{value:064x}"));
        let found = |receipt: Value| {
            vec![
                json!("0x2105"),
                word(1),
                json!("0x12c"),
                json!([]),
                json!([{"transactionHash": paid}]),
                receipt,
                json!({"number": "0x12c"}),
            ]
        };
        let (url, requests) =
            crate::ingress::tests::ace_stub([found(receipt), found(wrong_recipient)].concat());
        let executor = ChainExecutor::new("base", &url, Some(format!("0x{}", hex::encode(vault))));

        let mut recorded = None;
        let Step::Done(result) = executor
            .execute_evm_vault(&withdrawal, &mut |p| {
                recorded = Some(p.tx_hash);
                Ok(())
            })
            .await
            .unwrap()
        else {
            panic!("adopted")
        };
        assert_eq!(result.tx_hash, paid);
        assert_eq!(recorded.as_ref(), Some(&paid));

        let mut recorded = None;
        assert!(executor
            .execute_evm_vault(&withdrawal, &mut |p| {
                recorded = Some(p.tx_hash);
                Ok(())
            })
            .await
            .is_err());
        assert!(recorded.is_none());

        let requests = requests.join().unwrap();
        assert_eq!(requests[0]["method"], "eth_chainId");
        assert_eq!(requests[1]["method"], "eth_call");
        assert_eq!(
            requests[1]["params"][0]["data"],
            format!("{}{}", &event_topic("released(bytes32)")[..10], hex::encode(key))
        );
        assert_eq!(requests[3]["params"][0]["fromBlock"], "0x64");
        assert_eq!(requests[3]["params"][0]["toBlock"], "0xc7");
        assert_eq!(requests[4]["params"][0]["fromBlock"], "0xc8");
        assert_eq!(requests[4]["params"][0]["topics"][1], format!("0x{}", hex::encode(key)));
        assert_eq!(requests[5]["params"], json!([paid]));
        assert!(requests.iter().all(|r| r["method"] != "eth_sendRawTransaction"));
    }

    /// Ingress and egress share the payer account, so another transaction could take the nonce of a stored vault
    /// payout, which then never got a receipt; every retry rebroadcast it and waited for that receipt forever. Once the
    /// nonce is used at the confirmation depth, a released withdrawal adopts the vault's release transaction and an
    /// unreleased one is cleared for a new payout. A payout whose nonce is still free is kept. The nonce is read for the
    /// account that signed the stored payout, even after the configured egress key was rotated to another account.
    #[tokio::test]
    async fn evm_vault_payout_whose_nonce_was_taken_follows_the_vault() {
        std::env::set_var("ACE_DEFI_EGRESS_PRIVATE_KEY_BASE", hex::encode([7u8; 32]));
        std::env::set_var("BASE_VAULT_START_BLOCK", "100");
        std::env::set_var("BASE_LOG_BLOCK_RANGE", "100");
        let withdrawal = evm_withdrawal(5);
        let vault = [0x99; 20];
        // Signed by a key other than the configured one, as after a payout-key rotation.
        let signing_key = evm_signing_key_from_hex(&hex::encode([9u8; 32])).unwrap();
        let payer = evm_address_from_signing_key(&signing_key);
        let (raw_tx, stored) =
            sign_legacy_eip155_transaction(&signing_key, 8453, 5, 1, 100_000, vault, 0, &[1, 2, 3]).unwrap();
        let paid = format!("0x{}", "ab".repeat(32));
        let word = |value: u64| json!(format!("0x{value:064x}"));
        let (url, requests) = crate::ingress::tests::ace_stub(vec![
            // Nonce 5 is still free at the confirmation depth: keep waiting for the stored payout.
            Value::Null,
            json!({"number": "0x12c"}),
            json!("0x5"),
            // Nonce 5 was used and the vault has not released: the record is cleared.
            Value::Null,
            json!({"number": "0x12c"}),
            json!("0x6"),
            json!("0x2105"),
            word(0),
            // Nonce 5 was used and the vault has released: adopt the vault's release transaction.
            Value::Null,
            json!({"number": "0x12c"}),
            json!("0x6"),
            json!("0x2105"),
            word(1),
            json!("0x12c"),
            json!([]),
            json!([{"transactionHash": paid}]),
        ]);
        let executor = ChainExecutor::new("base", &url, Some(format!("0x{}", hex::encode(vault))));

        let kept = executor.evm_vault_payout_tx(&withdrawal, &stored, &raw_tx).await.unwrap();
        let unpaid = executor.evm_vault_payout_tx(&withdrawal, &stored, &raw_tx).await.unwrap_err();
        let adopted = executor.evm_vault_payout_tx(&withdrawal, &stored, &raw_tx).await.unwrap();

        assert_eq!(kept, stored);
        assert!(matches!(unpaid, RelayerError::PayoutReverted(_)), "{unpaid}");
        assert_eq!(adopted, paid);
        let requests = requests.join().unwrap();
        assert_eq!(requests[0]["params"], json!([stored]));
        assert_eq!(
            requests[2]["params"],
            json!([format!("0x{}", hex::encode(payer)), "0x12c"]),
            "the signer's nonce is read at the confirmation depth"
        );
        assert_eq!(requests[6]["method"], "eth_chainId");
        assert_eq!(requests[7]["method"], "eth_call");
        assert!(requests.iter().all(|r| r["method"] != "eth_sendRawTransaction"));
    }

    fn tron_http_stub(responses: Vec<Value>) -> (String, std::thread::JoinHandle<Vec<Value>>) {
        use std::io::{BufRead, BufReader, Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let worker = std::thread::spawn(move || {
            let mut requests = Vec::new();
            for response in responses {
                let (mut stream, _) = listener.accept().unwrap();
                let mut reader = BufReader::new(&stream);
                let mut request_line = String::new();
                reader.read_line(&mut request_line).unwrap();
                let mut length = None;
                for line in reader.by_ref().lines() {
                    let line = line.unwrap();
                    if line.is_empty() {
                        break;
                    }
                    if let Some((key, value)) = line.split_once(':') {
                        if key.eq_ignore_ascii_case("Content-Length") {
                            length = Some(value.trim().parse::<usize>().unwrap());
                        }
                    }
                }
                let mut body = vec![0; length.unwrap_or(0)];
                reader.read_exact(&mut body).unwrap();
                requests.push(if body.is_empty() { json!(request_line.trim()) } else { serde_json::from_slice(&body).unwrap() });
                let payload = response.to_string();
                write!(stream, "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", payload.len(), payload).unwrap();
            }
            requests
        });
        (url, worker)
    }

    /// Nile's chain id, which the Tron tests configure.
    const TEST_TRON_CHAIN_ID: u64 = 3_448_148_188;

    /// The withdrawal key ACE records for a Tron vault at `vault`.
    fn tron_key(vault: [u8; 20], id: u64) -> [u8; 32] {
        tron_withdrawal_key(&crate::phase_b::evm_vault_id(TEST_TRON_CHAIN_ID, &vault), id)
    }

    fn tron_test_withdrawal() -> WithdrawalRecord {
        std::env::set_var("TRON_CHAIN_ID", TEST_TRON_CHAIN_ID.to_string());
        WithdrawalRecord {
            asset: ExternalAsset::Trc20([0x44; 20]),
            ..evm_withdrawal(5)
        }
    }

    fn frozen_tron_views(height: u64, root: &str) -> (String, std::thread::JoinHandle<Vec<Value>>) {
        tron_http_stub(vec![
            json!({"constant_result": [format!("{:064x}", 1)]}),
            json!({"constant_result": [format!("{height:064x}")]}),
            json!({"constant_result": [root.trim_start_matches("0x")]}),
        ])
    }

    #[tokio::test]
    async fn tron_vault_frozen_release_uses_only_the_committed_height_and_root() {
        // Isolate both the chain-specific and fallback settings from concurrent tests and the host.
        const CHILD: &str = "ACE_TRON_FROZEN_TEST_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "egress::tests::tron_vault_frozen_release_uses_only_the_committed_height_and_root"])
                .env_clear().env(CHILD, "1").status().unwrap();
            assert!(status.success());
            return;
        }
        let withdrawal = tron_test_withdrawal();
        let token = [0x44; 20];
        let recipient = [0x33; 20];
        let proof = phase_b_proof(&withdrawal, token, recipient);
        let height = proof.statement.height;
        let (tron, tron_requests) = frozen_tron_views(height, &proof.statement.withdrawals_root);
        let (ace, ace_requests) = crate::ingress::tests::ace_stub(vec![json!(proof), json!(proof)]);
        std::env::set_var("TRON_RPC_URL", &tron);
        std::env::set_var("ACE_RPC_URL", &ace);
        std::env::set_var("ACE_CHAIN_ID", "7");
        std::env::set_var("RELAYER_PRIVATE_KEY", hex::encode([7; 32]));
        let config = crate::config::RelayerConfig::from_env().unwrap();
        let executors = WithdrawalExecutor::with_ace_rpc(&config.chains, config.ace_rpc_url);
        for name in config.chains.keys() {
            check_phase_b_egress(name).unwrap();
        }
        let executor = &executors.chain_executors["tron"];
        let client = crate::tron::TronHttpClient::new(tron);
        let (release, selector, parameter) = executor
            .tron_vault_release(&client, [8; 20], [9; 20], &withdrawal, &token, recipient)
            .await
            .unwrap();
        assert_eq!(selector, crate::tron::TRON_ESCAPE_RELEASE_SELECTOR_STR);
        assert_eq!(parameter, crate::tron::tron_escape_release_parameter(&release));
        let tron_requests = tron_requests.join().unwrap();
        let views: Vec<_> = tron_requests.iter().map(|r| r["function_selector"].as_str().unwrap()).collect();
        assert_eq!(views, ["frozen()", "lastCommitHeight()", "lastWithdrawalsRoot()"]);
        let (live, _) = tron_http_stub(vec![json!({"constant_result": [format!("{:064x}", 0)]})]);
        let err = executor.tron_vault_release(&crate::tron::TronHttpClient::new(live),
            [8; 20], [9; 20], &withdrawal, &token, recipient).await.unwrap_err();
        assert!(err.to_string().contains("missing ACE_DEFI_PHASE_B_VALIDATORS_TRON"));
        let requests = ace_requests.join().unwrap();
        assert_eq!(requests.len(), 2);
        assert_eq!(requests[0]["method"], "ace_getPhaseBWithdrawalProof");
        assert_eq!(requests[0]["params"], json!([withdrawal.withdrawal_id, height]));
    }

    #[tokio::test]
    async fn tron_vault_frozen_release_rejects_wrong_height_or_root() {
        let withdrawal = tron_test_withdrawal();
        let token = [0x44; 20];
        let recipient = [0x33; 20];
        let proof = phase_b_proof(&withdrawal, token, recipient);
        let height = proof.statement.height;
        for (vault_height, vault_root) in [
            (height + 1, proof.statement.withdrawals_root.clone()),
            (height, hex::encode([0x77; 32])),
        ] {
            let (tron, _) = frozen_tron_views(vault_height, &vault_root);
            let (ace, _) = crate::ingress::tests::ace_stub(vec![json!(proof)]);
            let executor = ChainExecutor::new("tron", &tron, None).with_ace_rpc(ace);
            let client = crate::tron::TronHttpClient::new(tron);
            let error = executor
                .tron_vault_release(&client, [8; 20], [9; 20], &withdrawal, &token, recipient)
                .await
                .unwrap_err();
            assert!(error.to_string().contains("does not match the frozen Tron vault"));
        }
    }

    #[tokio::test]
    async fn tron_vault_live_release_uses_latest_proof_and_signed_certificate() {
        let key = EvmSigningKey::from_slice(&[7; 32]).unwrap();
        std::env::set_var("ACE_DEFI_PHASE_B_VALIDATORS_TRON", format!(
            "{}:{}:100", hex::encode([1; 32]), hex::encode(evm_address_from_signing_key(&key)),
        ));
        let withdrawal = tron_test_withdrawal();
        let token = [0x44; 20];
        let recipient = [0x33; 20];
        let proof = phase_b_proof(&withdrawal, token, recipient);
        let committee = PhaseBCommittee::from_env("tron").unwrap();
        let mut release = phase_b_release_from_proof(
            &proof, &withdrawal, &token, recipient, "tron", &test_vault_id(&withdrawal), committee.epoch,
        ).unwrap();
        // The genesis comes from the vault's `aceGenesisHash()`, the block time from the certificate.
        release.binding.ace_genesis_hash = [0x5e; 32];
        release.binding.ace_timestamp_ms = 1_700_000_000_000;
        let vote = crate::phase_b::sign_attestation(&key, &[1; 32], &release).unwrap();
        let certificate = ace_runtime::types::finality::PhaseBFinalityCertificate {
            ace_chain_id: release.ace_chain_id,
            destination_domain: release.destination_domain,
            epoch: release.epoch,
            height: release.ace_height,
            block_hash: release.ace_block_hash,
            state_root: release.ace_state_root,
            withdrawals_root: release.withdrawals_root,
            deposits_root: release.deposits_root,
            ace_genesis_hash: release.binding.ace_genesis_hash,
            vault_id: release.binding.vault_id,
            ace_timestamp_ms: release.binding.ace_timestamp_ms,
            scheme: ace_runtime::types::finality::PhaseBSigScheme::Secp256k1,
            validators: vec![ace_runtime::types::finality::PhaseBFinalityValidator {
                ace_id: vote.voter,
                attestor: evm_address_from_signing_key(&key),
                stake: 100,
                scheme: ace_runtime::types::finality::PhaseBSigScheme::Secp256k1,
                ed25519_pubkey: [0; 32],
            }],
            attestations: vec![ace_runtime::types::finality::PhaseBFinalityAttestation {
                voter: vote.voter,
                signature: vote.signature.to_vec(),
            }],
        };
        let (tron, tron_requests) = tron_http_stub(vec![
            json!({"constant_result": [format!("{:064x}", 0)]}),
            json!({"constant_result": [hex::encode([0x5e; 32])]}),
        ]);
        let (ace, ace_requests) = crate::ingress::tests::ace_stub(vec![json!(proof), json!(certificate)]);
        let executor = ChainExecutor::new("tron", &tron, None).with_ace_rpc(ace);
        let client = crate::tron::TronHttpClient::new(tron);
        let (_, selector, parameter) = executor
            .tron_vault_release(&client, [8; 20], [9; 20], &withdrawal, &token, recipient)
            .await
            .unwrap();
        assert_eq!(selector, crate::tron::TRON_RELEASE_SELECTOR_STR);
        assert_eq!(parameter, crate::tron::tron_release_parameter(&release, &committee, &[vote]).unwrap());
        let tron_requests = tron_requests.join().unwrap();
        assert_eq!(tron_requests[0]["function_selector"], "frozen()");
        assert_eq!(tron_requests[1]["function_selector"], "aceGenesisHash()");
        let requests = ace_requests.join().unwrap();
        assert_eq!(requests[0]["params"], json!([withdrawal.withdrawal_id]));
        assert_eq!(requests[1]["method"], "ace_getPhaseBFinalityCertificate");
        assert_eq!(requests[1]["params"], json!(["tron", release.ace_height]));
    }

    /// A certificate whose single attestation is signed over `release` as given.
    fn signed_certificate(
        key: &EvmSigningKey,
        release: &PhaseBRelease,
    ) -> ace_runtime::types::finality::PhaseBFinalityCertificate {
        let vote = crate::phase_b::sign_attestation(key, &[1; 32], release).unwrap();
        ace_runtime::types::finality::PhaseBFinalityCertificate {
            ace_chain_id: release.ace_chain_id,
            destination_domain: release.destination_domain,
            epoch: release.epoch,
            height: release.ace_height,
            block_hash: release.ace_block_hash,
            state_root: release.ace_state_root,
            withdrawals_root: release.withdrawals_root,
            deposits_root: release.deposits_root,
            ace_genesis_hash: release.binding.ace_genesis_hash,
            vault_id: release.binding.vault_id,
            ace_timestamp_ms: release.binding.ace_timestamp_ms,
            scheme: ace_runtime::types::finality::PhaseBSigScheme::Secp256k1,
            validators: vec![ace_runtime::types::finality::PhaseBFinalityValidator {
                ace_id: vote.voter,
                attestor: evm_address_from_signing_key(key),
                stake: 100,
                scheme: ace_runtime::types::finality::PhaseBSigScheme::Secp256k1,
                ed25519_pubkey: [0; 32],
            }],
            attestations: vec![ace_runtime::types::finality::PhaseBFinalityAttestation {
                voter: vote.voter,
                signature: vote.signature.to_vec(),
            }],
        }
    }

    /// Review item 4 and second-round item 1 (2026-11-27): on the EVM and the Tron path the relayer recomputes the
    /// digest with the genesis its vault contract returns from `aceGenesisHash()`. A certificate signed for another
    /// vault on the same chain, or for another ACE genesis, is refused at signature selection; one for this vault
    /// and the contract's genesis passes.
    #[tokio::test]
    async fn certificate_for_another_vault_or_genesis_is_refused_on_evm_and_tron() {
        // The committee comes from the environment; isolate it from concurrent tests in a child process.
        const CHILD: &str = "ACE_CERTIFICATE_BINDING_TEST_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "egress::tests::certificate_for_another_vault_or_genesis_is_refused_on_evm_and_tron"])
                .env_clear().env(CHILD, "1").status().unwrap();
            assert!(status.success());
            return;
        }
        let key = EvmSigningKey::from_slice(&[7; 32]).unwrap();
        let validators = format!("{}:{}:100", hex::encode([1; 32]), hex::encode(evm_address_from_signing_key(&key)));
        std::env::set_var("ACE_DEFI_PHASE_B_VALIDATORS_ETHEREUM", &validators);
        std::env::set_var("ACE_DEFI_PHASE_B_VALIDATORS_TRON", &validators);
        let contract_genesis = [0x5e; 32];
        let genesis_word = hex::encode(contract_genesis);
        let token = [0x44; 20];
        let recipient = [0x33; 20];
        for (chain, withdrawal, chain_id) in [
            ("ethereum", evm_withdrawal(5), 1),
            ("tron", tron_test_withdrawal(), TEST_TRON_CHAIN_ID),
        ] {
            let mut proof = phase_b_proof(&withdrawal, token, recipient);
            // An `AceEvmVault` release carries the deposits root as well.
            proof.statement.deposits_root = format!("0x{}", hex::encode([0x53; 32]));
            let own = phase_b_release_from_proof(
                &proof, &withdrawal, &token, recipient, chain, &test_vault_id(&withdrawal), 0,
            )
            .unwrap();
            let mut own_signed = own.clone();
            own_signed.binding.ace_genesis_hash = contract_genesis;
            own_signed.binding.ace_timestamp_ms = 1_700_000_000_000;
            let mut other_vault = own_signed.clone();
            other_vault.binding.vault_id = crate::phase_b::evm_vault_id(chain_id, &[0x98; 20]);
            let mut other_genesis = own_signed.clone();
            other_genesis.binding.ace_genesis_hash = [0x5f; 32];
            for (signed, accepted) in [(&other_vault, false), (&other_genesis, false), (&own_signed, true)] {
                let (ace, _) = crate::ingress::tests::ace_stub(vec![
                    json!(proof),
                    json!(signed_certificate(&key, signed)),
                ]);
                let (result, genesis_view) = if chain == "tron" {
                    let (tron, tron_requests) = tron_http_stub(vec![
                        json!({"constant_result": [format!("{:064x}", 0)]}),
                        json!({"constant_result": [genesis_word.clone()]}),
                    ]);
                    let executor = ChainExecutor::new(chain, &tron, None).with_ace_rpc(ace);
                    let result = executor
                        .tron_vault_release(&crate::tron::TronHttpClient::new(tron), [8; 20], [9; 20], &withdrawal, &token, recipient)
                        .await
                        .map(|(release, _, _)| release);
                    (result, tron_requests.join().unwrap()[1]["function_selector"].clone())
                } else {
                    let (evm, evm_requests) = crate::ingress::tests::ace_stub(vec![
                        json!(format!("0x{:064x}", 0)),
                        json!(format!("0x{genesis_word}")),
                    ]);
                    let executor = ChainExecutor::new(chain, &evm, None).with_ace_rpc(ace);
                    let client = crate::evm_vault::EvmVaultClient::new(&evm, chain);
                    let result = executor
                        .evm_vault_release(&client, [0x99; 20], &test_vault_id(&withdrawal), &withdrawal, &token, recipient)
                        .await
                        .map(|(release, _)| release);
                    (result, evm_requests.join().unwrap()[1]["params"][0]["data"].clone())
                };
                let expected_view = if chain == "tron" {
                    json!("aceGenesisHash()")
                } else {
                    json!(event_topic("aceGenesisHash()")[..10])
                };
                assert_eq!(genesis_view, expected_view, "{chain}: the genesis is read from the vault contract");
                assert_eq!(result.is_ok(), accepted, "{chain}: {:?}", result.as_ref().err());
                if let Ok(release) = result {
                    assert_eq!(release.binding, own_signed.binding);
                }
            }
        }
    }

    #[test]
    fn test_withdrawal_monitor_creation() {
        let monitor = WithdrawalMonitor::new("http://localhost:18545".to_string());
        assert_eq!(monitor.last_checked_slot, 0);
    }

    #[tokio::test]
    async fn tron_vault_retry_confirms_only_the_matching_payout_without_an_ace_proof() {
        let withdrawal = tron_test_withdrawal();
        let vault = [0x99; 20];
        let tx_hash = "ab".repeat(32);
        let receipt = json!({
            "id": tx_hash,
            "receipt": {"result": "SUCCESS"},
            "log": [{
                "address": hex::encode(vault),
                "topics": [
                    hex::encode(crate::tron::released_event_topic()),
                    hex::encode(tron_key(vault, withdrawal.withdrawal_id)),
                    address_topic([0x44; 20]),
                    address_topic([0x33; 20])
                ],
                "data": format!("{:064x}{}", withdrawal.amount, "00".repeat(128))
            }]
        });
        let mut wrong_recipient = receipt.clone();
        wrong_recipient["log"][0]["topics"][3] = json!(address_topic([0xaa; 20]));
        let (url, requests) = tron_http_stub(vec![receipt, wrong_recipient]);
        let executor = ChainExecutor::new("tron", &url, Some(hex::encode(vault)));
        assert!(matches!(executor.confirm_stored_tron_payout(&withdrawal, &tx_hash).await, Step::Done(_)));
        assert!(matches!(executor.confirm_stored_tron_payout(&withdrawal, &tx_hash).await, Step::Failed(_)));
        assert_eq!(requests.join().unwrap(), vec![json!({"value": tx_hash}); 2]);
    }

    fn tron_release_receipt(vault: [u8; 20], withdrawal: &WithdrawalRecord, id: &str) -> Value {
        json!({
            "id": id, "blockNumber": 42, "receipt": {"result":"SUCCESS"},
            "log": [{"address": hex::encode(vault), "topics": [
                hex::encode(crate::tron::released_event_topic()),
                hex::encode(tron_key(vault, withdrawal.withdrawal_id)),
                address_topic([0x44; 20]), address_topic([0x33; 20])
            ], "data": format!("{:064x}{}",withdrawal.amount,"00".repeat(128))}]
        })
    }

    #[tokio::test]
    async fn tron_vault_adopts_only_the_finalized_release_without_a_valid_checkpoint() {
        let withdrawal = tron_test_withdrawal();
        let vault = [0x99; 20];
        let paid = "ab".repeat(32);
        let failed = "cd".repeat(32);
        let receipt = tron_release_receipt(vault, &withdrawal, &paid);
        let mut wrong = receipt.clone();
        wrong["id"] = json!("ff".repeat(32));
        wrong["log"][0]["address"] = json!(hex::encode([0x77;20]));
        let mut reverted = receipt.clone();
        reverted["id"] = json!(failed);
        reverted["receipt"]["result"] = json!("REVERT");
        let paid_flag = json!({"constant_result":[format!("{:064x}",1)]});
        let paid_at = json!({"constant_result":[format!("{:064x}",42)]});
        let block = json!([wrong, reverted, receipt]);
        let (url, requests) = tron_http_stub(vec![
            paid_flag.clone(), paid_at.clone(), block.clone(),
            reverted.clone(), paid_flag.clone(), paid_at.clone(), block,
            json!({}), paid_flag, json!({"constant_result":[format!("{:064x}",0)]}),
            reverted, json!({"constant_result":[format!("{:064x}",0)]}),
        ]);
        let executor = ChainExecutor::new("tron", &url, Some(hex::encode(vault)));
        let mut recorded = None;
        let Step::Done(payout) = executor.execute_tron(&withdrawal, &mut |p| { recorded = Some(p.tx_hash); Ok(()) }).await.unwrap() else { panic!("paid") };
        assert_eq!(recorded.as_ref(), Some(&paid));
        assert_eq!(payout.tx_hash, paid);
        let Step::Done(recovered) = executor.confirm_stored_tron_payout(&withdrawal, &failed).await else { panic!("recovered") };
        assert_eq!(recovered, (paid.clone(),vault.to_vec()));
        let pending = executor.confirm_stored_tron_payout(&withdrawal, &failed).await;
        assert!(matches!(pending, Step::Pending), "{pending:?}");
        let unpaid = executor.confirm_stored_tron_payout(&withdrawal, &failed).await;
        assert!(matches!(unpaid, Step::Failed(RelayerError::PayoutReverted(_))), "{unpaid:?}");
        let requests = requests.join().unwrap();
        assert_eq!(requests[0]["function_selector"], "released(bytes32)");
        assert_eq!(requests[0]["parameter"], hex::encode(tron_key(vault, withdrawal.withdrawal_id)));
        assert_eq!(requests[1]["function_selector"], "releasedAtBlock(bytes32)");
        assert_eq!(requests[2], json!({"num":42}));
    }

    /// A stored payout that could not be confirmed was only logged, so a failing confirmation never reached
    /// /health. A payout still awaiting its solidified receipt is waiting and the round stays healthy; a failed vault
    /// lookup fails the egress round.
    #[tokio::test]
    async fn a_stored_payout_awaiting_its_receipt_is_waiting_and_a_failed_lookup_fails_the_round() {
        let withdrawal = tron_test_withdrawal();
        let page = json!({"withdrawals": [withdrawal.clone()], "next_index": 1, "total_indexed": 1});
        let (ace_url, _) = crate::ingress::tests::ace_stub(vec![page.clone(), page]);
        let word = |v: u64| json!({"constant_result": [format!("{v:064x}")]});
        let (tron_url, _) = tron_http_stub(vec![
            // Waiting: no solidified receipt for the payout, and the vault's release is not solidified yet.
            json!({}), word(1), word(0),
            // Failing: the vault's released flag is not an ABI bool.
            json!({}), word(2),
        ]);
        let vault = [0x99; 20];
        let executor = WithdrawalExecutor {
            chain_executors: [("tron".to_string(), ChainExecutor::new("tron", &tron_url, Some(hex::encode(vault))))].into(),
        };
        let mut monitor = WithdrawalMonitor::new(ace_url);
        let payout = "ab".repeat(32);
        monitor.record_external_tx(withdrawal.withdrawal_id, PreparedPayout::hash_only(payout.clone()));
        let dir = std::env::temp_dir().join(format!("egress-stored-payout-{}", std::process::id()));
        let mut store = CheckpointStore::load(dir.join("checkpoints.json")).unwrap();

        let waiting = egress_round(&mut monitor, &executor, &mut store, "", 1).await.unwrap();
        let failing = egress_round(&mut monitor, &executor, &mut store, "", 1).await.unwrap();

        let _ = std::fs::remove_dir_all(&dir);
        assert!(waiting.errors().is_empty(), "{:?}", waiting.errors());
        assert_eq!(failing.errors().len(), 1, "{:?}", failing.errors());
        assert!(failing.errors()[0].starts_with(&format!("withdrawal 7: stored payout {payout}")), "{:?}", failing.errors());
        assert_eq!(monitor.external_tx_hash(withdrawal.withdrawal_id), Some(payout.as_str()), "the stored payout is kept");
        assert!(!monitor.is_processed(withdrawal.withdrawal_id));
    }

    /// Without a local payout hash, a vault release awaiting its solidified receipt was turned into an error
    /// by `execute_tron` and failed the egress round. It is waiting and the round stays healthy; a failed vault lookup
    /// still fails the round.
    #[tokio::test]
    async fn a_released_payout_awaiting_its_receipt_without_a_local_hash_is_waiting() {
        let withdrawal = tron_test_withdrawal();
        let page = json!({"withdrawals": [withdrawal.clone()], "next_index": 1, "total_indexed": 1});
        let (ace_url, _) = crate::ingress::tests::ace_stub(vec![page.clone(), page]);
        let word = |v: u64| json!({"constant_result": [format!("{v:064x}")]});
        let (tron_url, _) = tron_http_stub(vec![
            // Waiting: the vault reports released, and its release is not solidified yet.
            word(1), word(0),
            // Failing: the vault's released flag is not an ABI bool.
            word(2),
        ]);
        let executor = WithdrawalExecutor {
            chain_executors: [("tron".to_string(), ChainExecutor::new("tron", &tron_url, Some(hex::encode([0x99; 20]))))].into(),
        };
        let mut monitor = WithdrawalMonitor::new(ace_url);
        let dir = std::env::temp_dir().join(format!("egress-released-payout-{}", std::process::id()));
        let mut store = CheckpointStore::load(dir.join("checkpoints.json")).unwrap();

        let waiting = egress_round(&mut monitor, &executor, &mut store, "", 1).await.unwrap();
        let failing = egress_round(&mut monitor, &executor, &mut store, "", 1).await.unwrap();

        let _ = std::fs::remove_dir_all(&dir);
        assert!(waiting.errors().is_empty(), "{:?}", waiting.errors());
        assert_eq!(failing.errors().len(), 1, "{:?}", failing.errors());
        assert!(failing.errors()[0].starts_with(&format!("withdrawal {}:", withdrawal.withdrawal_id)), "{:?}", failing.errors());
        assert_eq!(monitor.external_tx_hash(withdrawal.withdrawal_id), None);
        assert!(!monitor.is_processed(withdrawal.withdrawal_id));
    }

    /// An EVM payout waited in-line for its confirmation depth, so a successful receipt below the depth failed
    /// the round once the wait passed ACE_DEFI_EGRESS_RECEIPT_TIMEOUT_SECS, and the round held the heartbeat meanwhile.
    /// Below the depth the round returns at once with the payout waiting and the route healthy; a missing receipt past
    /// the timeout and a reverted receipt still fail the round.
    #[tokio::test]
    async fn an_evm_receipt_below_the_depth_is_waiting_and_the_round_does_not_block() {
        // The settings are process-wide, so run in a child process with only these set.
        const CHILD: &str = "ACE_EVM_DEPTH_TEST_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "egress::tests::an_evm_receipt_below_the_depth_is_waiting_and_the_round_does_not_block"])
                .env_clear()
                .env(CHILD, "1")
                .env("ACE_DEFI_EGRESS_RECEIPT_TIMEOUT_SECS", "0")
                .status()
                .unwrap();
            assert!(status.success());
            return;
        }
        let withdrawal = WithdrawalRecord { asset: ExternalAsset::Native(ExternalChain::Base), ..evm_withdrawal(5) };
        let page = json!({"withdrawals": [withdrawal.clone()], "next_index": 1, "total_indexed": 1});
        let (ace_url, _) = crate::ingress::tests::ace_stub(vec![page.clone(), page.clone(), page]);
        let (base_url, base_requests) = crate::ingress::tests::ace_stub(vec![
            // Waiting: a successful receipt at block 0x100 while Base's finalized block is 0xff (L1, 2026-11-27: one
            // confirmation used to be enough).
            json!({"status": "0x1", "blockNumber": "0x100", "logs": []}),
            json!({"number": "0xff"}),
            // Failing: no receipt past the timeout.
            Value::Null,
            // Failing: a reverted receipt.
            json!({"status": "0x0", "blockNumber": "0x100", "logs": []}),
        ]);
        let executor = WithdrawalExecutor {
            chain_executors: [("base".to_string(), ChainExecutor::new("base", &base_url, Some(hex::encode([0x99; 20]))))].into(),
        };
        let mut monitor = WithdrawalMonitor::new(ace_url);
        let payout = format!("0x{}", "ab".repeat(32));
        monitor.record_external_tx(withdrawal.withdrawal_id, PreparedPayout::hash_only(payout.clone()));
        let dir = std::env::temp_dir().join(format!("egress-evm-depth-{}", std::process::id()));
        let mut store = CheckpointStore::load(dir.join("checkpoints.json")).unwrap();

        let waiting = egress_round(&mut monitor, &executor, &mut store, "", 1).await.unwrap();
        assert!(waiting.errors().is_empty(), "{:?}", waiting.errors());
        waiting.report();
        assert!(crate::health::ticked_ok("egress"));
        assert_eq!(monitor.external_tx_hash(withdrawal.withdrawal_id), Some(payout.as_str()));

        let missing = egress_round(&mut monitor, &executor, &mut store, "", 1).await.unwrap();
        assert_eq!(missing.errors().len(), 1, "{:?}", missing.errors());
        assert!(missing.errors()[0].contains("timed out waiting for receipt"), "{:?}", missing.errors());
        assert_eq!(monitor.external_tx_hash(withdrawal.withdrawal_id), Some(payout.as_str()));

        let reverted = egress_round(&mut monitor, &executor, &mut store, "", 1).await.unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(reverted.errors().len(), 1, "{:?}", reverted.errors());
        assert!(reverted.errors()[0].contains("failed with status 0x0"), "{:?}", reverted.errors());
        assert_eq!(monitor.external_tx_hash(withdrawal.withdrawal_id), None, "a reverted payout is cleared");
        assert!(!monitor.is_processed(withdrawal.withdrawal_id));
        // The waiting round checked the receipt and the depth once and did not poll again.
        let methods: Vec<_> = base_requests.join().unwrap().iter().map(|r| r["method"].clone()).collect();
        assert_eq!(
            methods,
            ["eth_getTransactionReceipt", "eth_getBlockByNumber", "eth_getTransactionReceipt", "eth_getTransactionReceipt"]
        );
    }

    #[tokio::test]
    async fn tron_vault_legacy_index_paginates_and_checks_the_solidified_receipt() {
        let withdrawal = tron_test_withdrawal();
        let vault = [0x99;20];
        let paid = "ab".repeat(32);
        let (url, requests) = tron_http_stub(vec![
            json!({"constant_result":[format!("{:064x}",1)]}), json!({"constant_result":[]}),
            json!({"data":[{"result":{"withdrawalId":"other"}}],"meta":{"fingerprint":"page2"}}),
            json!({"data":[{"transaction_id":paid,"result":{"withdrawalId":hex::encode(tron_key(vault, withdrawal.withdrawal_id))}}]}),
            tron_release_receipt(vault,&withdrawal,&paid),
        ]);
        let executor = ChainExecutor::new("tron", &url, Some(hex::encode(vault)));
        let Step::Done(payout) = executor.execute_tron(&withdrawal, &mut |_| Ok(())).await.unwrap() else { panic!("paid") };
        assert_eq!(payout.tx_hash, paid);
        let requests = requests.join().unwrap();
        assert!(requests[2].as_str().unwrap().contains("only_confirmed=true"));
        assert!(requests[3].as_str().unwrap().contains("fingerprint=page2"));
        assert_eq!(requests[4],json!({"value":paid}));
    }

    #[test]
    fn test_withdrawal_idempotency() {
        let mut monitor = WithdrawalMonitor::new("http://localhost:18545".to_string());

        let withdrawal_id = 123u64;
        assert!(!monitor.is_processed(withdrawal_id));
        monitor.mark_processed(withdrawal_id);
        assert!(monitor.is_processed(withdrawal_id));
    }

    #[test]
    fn test_chain_executor_creation() {
        let executor = ChainExecutor::new("ethereum", "http://localhost:8545", None);
        assert_eq!(executor.chain_name, "ethereum");
    }

    #[test]
    fn test_withdrawal_executor_has_all_chains() {
        let mut chains = HashMap::new();
        for chain in ["ethereum", "bsc", "base", "tron", "solana"] {
            chains.insert(
                chain.to_string(),
                ChainConfig {
                    name: chain.to_string(),
                    rpc_url: "http://localhost:8545".to_string(),
                    finality_blocks: 1,
                    block_time_secs: 1,
                    bridge_contract: None,
                },
            );
        }
        let executor = WithdrawalExecutor::new(&chains);
        assert!(executor.chain_executors.contains_key("ethereum"));
        assert!(executor.chain_executors.contains_key("bsc"));
        assert!(executor.chain_executors.contains_key("base"));
        assert!(executor.chain_executors.contains_key("tron"));
        assert!(executor.chain_executors.contains_key("solana"));
    }

    #[tokio::test]
    async fn test_chain_executor_fails_closed_without_mock_flag() {
        std::env::remove_var("ACE_DEFI_RELAYER_ALLOW_MOCK_EGRESS");
        let executor = ChainExecutor::new("ethereum", "http://localhost:8545", None);
        let withdrawal = WithdrawalRecord {
            withdrawal_id: 1,
            intent_id: [0x11; 32],
            asset: ExternalAsset::Native(ExternalChain::Ethereum),
            amount: 100,
            sender: AccountId::from_bytes([0x22; 32]),
            external_dest: vec![0x01; 20],
            requested_at: 1,
            completed: false,
        };

        let result = executor.execute(&withdrawal, &mut |_| Ok(())).await;
        assert!(matches!(result, Step::Failed(_)));
    }

    #[test]
    fn erc20_transfer_calldata_is_abi_encoded() {
        let to = "0x00000000000000000000000000000000000000aa";
        let calldata = erc20_transfer_calldata(to, 500).unwrap();

        assert_eq!(calldata.len(), 2 + (4 + 32 + 32) * 2);
        assert!(calldata.starts_with("0xa9059cbb"));
        assert!(
            calldata.contains("00000000000000000000000000000000000000000000000000000000000000aa")
        );
        assert!(
            calldata.ends_with("00000000000000000000000000000000000000000000000000000000000001f4")
        );
    }

    #[test]
    fn omni_gateway_release_calldata_is_abi_encoded() {
        let token = [0x11u8; 20];
        let recipient = "0x00000000000000000000000000000000000000aa";
        let signature = [0x99u8; 65];
        let calldata =
            omni_gateway_release_calldata(7, &token, recipient, 500, &[signature]).unwrap();

        assert_eq!(calldata.len(), 4 + 32 * 11);
        assert_eq!(hex::encode(&calldata[4 + 24..4 + 32]), "0000000000000007");
        assert_eq!(
            hex::encode(&calldata[4 + 32 + 12..4 + 64]),
            hex::encode(token)
        );
        assert_eq!(
            hex::encode(&calldata[4 + 64 + 12..4 + 96]),
            "00000000000000000000000000000000000000aa"
        );
        assert_eq!(
            hex::encode(&calldata[4 + 96..4 + 128]),
            "00000000000000000000000000000000000000000000000000000000000001f4"
        );
        assert_eq!(
            hex::encode(&calldata[4 + 128..4 + 160]),
            "00000000000000000000000000000000000000000000000000000000000000a0"
        );
        assert_eq!(
            hex::encode(&calldata[4 + 160..4 + 192]),
            "0000000000000000000000000000000000000000000000000000000000000001"
        );
        assert_eq!(
            hex::encode(&calldata[4 + 192..4 + 224]),
            "0000000000000000000000000000000000000000000000000000000000000040"
        );
        assert_eq!(
            hex::encode(&calldata[4 + 224..4 + 256]),
            "0000000000000000000000000000000000000000000000000000000000000041"
        );
        assert_eq!(&calldata[4 + 256..4 + 321], &signature);
    }

    /// Without an ACE certificate the relayer signed the release with locally held attesting keys.
    /// It must refuse instead: nothing is signed, and the only request is the certificate lookup on ACE.
    #[tokio::test]
    async fn phase_b_egress_without_a_certificate_signs_nothing() {
        std::env::set_var(
            "ACE_DEFI_PHASE_B_ATTESTING_KEYS",
            format!("0x{}:0x{}", "11".repeat(32), "22".repeat(32)),
        );
        let (ace_url, ace) = crate::ingress::tests::ace_stub(vec![Value::Null]);
        let executor = ChainExecutor::new("ethereum", "http://127.0.0.1:1", None).with_ace_rpc(ace_url);
        let mut release = PhaseBRelease {
            ace_chain_id: 122_766,
            destination_domain: ace_defi::phase_b_egress::phase_b_destination_domain("ethereum"),
            epoch: 1,
            withdrawal_id: [1; 32],
            token: [2; 20],
            recipient: [3; 20],
            amount: 5,
            ace_height: 9,
            ace_block_hash: [4; 32],
            ace_state_root: [5; 32],
            withdrawals_root: [6; 32],
            deposits_root: [0; 32],
            binding: Default::default(),
            proof: Vec::new(),
            proof_index: 0,
        };
        let committee = PhaseBCommittee { epoch: 1, validators: Vec::new(), quorum_threshold_bps: 6_667 };

        let result = executor.phase_b_attestations(&mut release, &committee, &[0x5e; 32]).await;

        assert!(result.is_err(), "no certificate, no attestations");
        let requests = ace.join().unwrap();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0]["method"], "ace_getPhaseBFinalityCertificate");
        std::env::remove_var("ACE_DEFI_PHASE_B_ATTESTING_KEYS");
    }

    fn evm_withdrawal(amount: u128) -> WithdrawalRecord {
        WithdrawalRecord {
            withdrawal_id: 7,
            intent_id: [0x11; 32],
            asset: ExternalAsset::Erc20([0x44; 20]),
            amount,
            sender: AccountId::from_bytes([0x22; 32]),
            external_dest: vec![0x33; 20],
            requested_at: 1,
            completed: false,
        }
    }

    /// The vault the Phase B proof tests pay from: `[9; 20]` on Nile for Tron, `[0x99; 20]` on chain 1 otherwise.
    fn test_vault_id(withdrawal: &WithdrawalRecord) -> [u8; 32] {
        if withdrawal.asset.chain() == ExternalChain::Tron {
            crate::phase_b::evm_vault_id(TEST_TRON_CHAIN_ID, &[9; 20])
        } else {
            crate::phase_b::evm_vault_id(1, &[0x99; 20])
        }
    }

    /// The proof ACE would return for the first leaf in an empty tree.
    fn phase_b_proof(
        withdrawal: &WithdrawalRecord,
        token: [u8; 20],
        recipient: [u8; 20],
    ) -> ace_defi::PhaseBReleaseProof {
        use ace_defi::phase_b_accumulator::{phase_b_zero_hashes, PHASE_B_TREE_DEPTH};
        use ace_defi::phase_b_egress::{
            phase_b_destination_domain, phase_b_merkle_root, phase_b_withdrawal_key,
            phase_b_withdrawal_leaf,
        };

        let chain = withdrawal.asset.chain();
        let destination = chain.builtin_name().unwrap();
        let domain = phase_b_destination_domain(destination);
        let key = phase_b_withdrawal_key(&domain, &test_vault_id(withdrawal), withdrawal.withdrawal_id);
        let leaf = phase_b_withdrawal_leaf(&key, &token, &recipient, u128::from(withdrawal.amount));
        let zeros = phase_b_zero_hashes();
        let siblings: Vec<[u8; 32]> = (0..PHASE_B_TREE_DEPTH).map(|level| zeros[level]).collect();
        let root = phase_b_merkle_root(leaf, &siblings, 0);
        let hex0x = |bytes: &[u8]| format!("0x{}", hex::encode(bytes));

        ace_defi::PhaseBReleaseProof {
            statement: ace_defi::PhaseBEgressStatement {
                ace_chain_id: 9,
                destination: destination.into(),
                destination_domain: hex0x(&domain),
                height: 4_242,
                block_hash: hex0x(&[0x51; 32]),
                state_root: hex0x(&[0x52; 32]),
                withdrawals_root: hex0x(&root),
                deposits_root: if chain == ExternalChain::Tron {
                    hex0x(&[0x53; 32])
                } else {
                    String::new()
                },
                deposit_leaf_count: 0,
                leaf_count: 1,
                finality: "Hard".to_string(),
            },
            withdrawal: ace_defi::PhaseBWithdrawalProof {
                withdrawal_id: withdrawal.withdrawal_id,
                destination: destination.into(),
                destination_domain: hex0x(&domain),
                withdrawal_key: hex0x(&key),
                token: hex0x(&token),
                recipient: hex0x(&recipient),
                amount: withdrawal.amount.to_string(),
                leaf: hex0x(&leaf),
                leaf_index: 0,
                proof: siblings.iter().map(|node| hex0x(node)).collect(),
                withdrawals_root: hex0x(&root),
                tree_depth: PHASE_B_TREE_DEPTH as u32,
                completed: false,
            },
        }
    }

    #[test]
    fn egress_mode_defaults_to_phase_a_and_rejects_unknown_values() {
        std::env::remove_var("ACE_DEFI_EGRESS_MODE_MODETESTA");
        assert_eq!(
            EgressMode::from_env("modetesta").unwrap(),
            EgressMode::PhaseA
        );

        std::env::set_var("ACE_DEFI_EGRESS_MODE_MODETESTA", "phase_b");
        assert_eq!(
            EgressMode::from_env("modetesta").unwrap(),
            EgressMode::PhaseB
        );

        std::env::set_var("ACE_DEFI_EGRESS_MODE_MODETESTA", "phase_a");
        assert_eq!(
            EgressMode::from_env("modetesta").unwrap(),
            EgressMode::PhaseA
        );

        // A typo must not quietly downgrade the trust model.
        std::env::set_var("ACE_DEFI_EGRESS_MODE_MODETESTA", "phaseb");
        assert!(EgressMode::from_env("modetesta").is_err());
        std::env::remove_var("ACE_DEFI_EGRESS_MODE_MODETESTA");
    }

    #[test]
    fn tron_egress_is_phase_b_only() {
        std::env::remove_var("ACE_DEFI_EGRESS_MODE_TRON");
        std::env::set_var("ACE_DEFI_EGRESS_MODE", "phase_a");
        assert_eq!(EgressMode::from_env("tron").unwrap(), EgressMode::PhaseB);
        std::env::set_var("ACE_DEFI_EGRESS_MODE_TRON", "phase_a");
        assert!(EgressMode::from_env("tron").is_err());
        std::env::remove_var("ACE_DEFI_EGRESS_MODE_TRON");
        std::env::remove_var("ACE_DEFI_EGRESS_MODE");
    }

    #[test]
    fn eth_l2_vault_egress_is_phase_b_only_when_enabled() {
        std::env::set_var("ACE_DEFI_ETH_L2_VAULT", "1");
        std::env::remove_var("ACE_DEFI_EGRESS_MODE_ETHEREUM");
        std::env::set_var("ACE_DEFI_EGRESS_MODE", "phase_a");
        assert_eq!(
            EgressMode::from_env("ethereum").unwrap(),
            EgressMode::PhaseB
        );
        std::env::set_var("ACE_DEFI_EGRESS_MODE_ETHEREUM", "phase_a");
        assert!(EgressMode::from_env("ethereum").is_err());
        std::env::remove_var("ACE_DEFI_EGRESS_MODE_ETHEREUM");

        std::env::remove_var("ACE_DEFI_BSC_L2_VAULT");
        assert_eq!(EgressMode::from_env("bsc").unwrap(), EgressMode::PhaseB);
        std::env::set_var("ACE_DEFI_EGRESS_MODE_BSC", "phase_a");
        assert!(EgressMode::from_env("bsc").is_err());
        std::env::remove_var("ACE_DEFI_EGRESS_MODE_BSC");

        // With the vault off, only Phase A remains: ACE's attested BSC header
        // binds depositsRoot, which ProofVerifiedRelease cannot verify.
        std::env::set_var("ACE_DEFI_BSC_L2_VAULT", "0");
        assert_eq!(EgressMode::from_env("bsc").unwrap(), EgressMode::PhaseA);
        std::env::set_var("ACE_DEFI_EGRESS_MODE_BSC", "phase_b");
        assert!(EgressMode::from_env("bsc").is_err());
        std::env::remove_var("ACE_DEFI_EGRESS_MODE_BSC");
        std::env::remove_var("ACE_DEFI_BSC_L2_VAULT");
        std::env::remove_var("ACE_DEFI_EGRESS_MODE");
        std::env::remove_var("ACE_DEFI_ETH_L2_VAULT");
    }

    #[test]
    fn a_phase_b_proof_builds_a_release_that_reproduces_the_attested_root() {
        let withdrawal = evm_withdrawal(1_000);
        let token = [0x44u8; 20];
        let recipient = [0x33u8; 20];
        let proof = phase_b_proof(&withdrawal, token, recipient);

        let release =
            phase_b_release_from_proof(&proof, &withdrawal, &token, recipient, "ethereum", &test_vault_id(&withdrawal), 3)
                .unwrap();
        assert_eq!(release.epoch, 3);
        assert_eq!(release.amount, 1_000);
        assert_eq!(release.proof.len(), ace_defi::PHASE_B_TREE_DEPTH);
        release.validate().unwrap();
    }

    #[test]
    fn phase_b_release_refuses_non_hard_final_statements() {
        let withdrawal = evm_withdrawal(1_000);
        let token = [0x44u8; 20];
        let recipient = [0x33u8; 20];
        let mut proof = phase_b_proof(&withdrawal, token, recipient);
        proof.statement.finality = "Soft".to_string();
        assert!(
            phase_b_release_from_proof(&proof, &withdrawal, &token, recipient, "ethereum", &test_vault_id(&withdrawal), 3,)
                .is_err()
        );
    }

    #[test]
    fn a_phase_b_proof_for_another_payout_is_refused() {
        let withdrawal = evm_withdrawal(1_000);
        let token = [0x44u8; 20];
        let recipient = [0x33u8; 20];
        let build = |proof: &ace_defi::PhaseBReleaseProof, record: &WithdrawalRecord| {
            phase_b_release_from_proof(proof, record, &token, recipient, "ethereum", &test_vault_id(&withdrawal), 3)
        };

        // Another chain's tree.
        let mut wrong_chain = phase_b_proof(&withdrawal, token, recipient);
        wrong_chain.statement.destination = "bsc".to_string();
        assert!(build(&wrong_chain, &withdrawal).is_err());

        // Another withdrawal's leaf.
        let mut wrong_id = phase_b_proof(&withdrawal, token, recipient);
        wrong_id.withdrawal.withdrawal_id += 1;
        assert!(build(&wrong_id, &withdrawal).is_err());

        // An amount ACE never recorded.
        let mut inflated = phase_b_proof(&withdrawal, token, recipient);
        inflated.withdrawal.amount = "1000000".to_string();
        assert!(build(&inflated, &withdrawal).is_err());

        // Another recipient, and another token.
        assert!(build(&phase_b_proof(&withdrawal, token, [0x99; 20]), &withdrawal).is_err());
        assert!(build(
            &phase_b_proof(&withdrawal, [0x99; 20], recipient),
            &withdrawal
        )
        .is_err());

        // A root the supplied siblings do not reproduce.
        let mut forged_root = phase_b_proof(&withdrawal, token, recipient);
        forged_root.statement.withdrawals_root = format!("0x{}", hex::encode([0x88u8; 32]));
        forged_root.withdrawal.withdrawals_root = forged_root.statement.withdrawals_root.clone();
        assert!(build(&forged_root, &withdrawal).is_err());
    }

    /// ACE keys each withdrawal to the vault its registry holds for the destination, and a leaf keyed
    /// to another vault (a second vault on the same chain, or a redeployed one) is not this relayer's to pay.
    #[test]
    fn a_phase_b_proof_keyed_to_another_vault_is_refused() {
        let withdrawal = evm_withdrawal(1_000);
        let token = [0x44u8; 20];
        let recipient = [0x33u8; 20];
        let proof = phase_b_proof(&withdrawal, token, recipient);
        let other_vault = crate::phase_b::evm_vault_id(1, &[0x98; 20]);
        let error =
            phase_b_release_from_proof(&proof, &withdrawal, &token, recipient, "ethereum", &other_vault, 3)
                .unwrap_err();
        assert!(error.to_string().contains("keyed to another vault"), "{error}");
        let release =
            phase_b_release_from_proof(&proof, &withdrawal, &token, recipient, "ethereum", &test_vault_id(&withdrawal), 3)
                .unwrap();
        assert_eq!(release.binding.vault_id, test_vault_id(&withdrawal));
    }

    #[test]
    fn phase_b_receipt_must_carry_the_matching_release_event() {
        let gateway = [0xAAu8; 20];
        let key = [0x77u8; 32];
        let token = [0x11u8; 20];
        let recipient = [0x22u8; 20];
        let amount = 500u128;
        let receipt = json!({
            "logs": [{
                "address": format!("0x{}", hex::encode(gateway)),
                "topics": [
                    event_topic("Released(bytes32,address,address,uint256,uint64,uint64,bytes32,bytes32)"),
                    format!("0x{}", hex::encode(key)),
                    address_topic(token),
                    address_topic(recipient)
                ],
                // amount, epoch, height, stateRoot, withdrawalsRoot
                "data": format!("0x{:064x}{:064x}{:064x}{}{}", amount, 3, 4242,
                    hex::encode([0x52u8; 32]), hex::encode([0x53u8; 32]))
            }]
        });

        assert!(validate_phase_b_release_receipt(
            &receipt, gateway, &key, token, recipient, amount
        )
        .is_ok());
        assert!(validate_phase_b_release_receipt(
            &receipt,
            gateway,
            &key,
            token,
            recipient,
            amount + 1
        )
        .is_err());
        assert!(validate_phase_b_release_receipt(
            &receipt,
            gateway,
            &[0x66; 32],
            token,
            recipient,
            amount
        )
        .is_err());
        // A Phase A release event must not satisfy a Phase B expectation.
        let phase_a = json!({
            "logs": [{
                "address": format!("0x{}", hex::encode(gateway)),
                "topics": [
                    event_topic("Release(bytes32,address,address,uint256)"),
                    format!("0x{}", hex::encode(key)),
                    address_topic(token),
                    address_topic(recipient)
                ],
                "data": format!("0x{amount:064x}")
            }]
        });
        assert!(validate_phase_b_release_receipt(
            &phase_a, gateway, &key, token, recipient, amount
        )
        .is_err());
    }

    #[test]
    fn gateway_release_receipt_must_match_expected_event() {
        let gateway = [0xAAu8; 20];
        let token = [0x11u8; 20];
        let recipient = [0x22u8; 20];
        let amount = 500u128;
        let withdrawal_id = 7u64;
        let receipt = json!({
            "logs": [{
                "address": format!("0x{}", hex::encode(gateway)),
                "topics": [
                    event_topic("Release(bytes32,address,address,uint256)"),
                    withdrawal_id_topic(withdrawal_id),
                    address_topic(token),
                    address_topic(recipient)
                ],
                "data": format!("0x{:064x}", amount)
            }]
        });

        assert!(validate_gateway_release_receipt(
            &receipt,
            gateway,
            withdrawal_id,
            token,
            recipient,
            amount
        )
        .is_ok());
        assert!(validate_gateway_release_receipt(
            &receipt,
            gateway,
            withdrawal_id,
            token,
            recipient,
            amount + 1
        )
        .is_err());
    }
}
