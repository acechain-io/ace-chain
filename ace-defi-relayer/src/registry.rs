//! The relayer's view of the chain registry (`ace_getExternalChains`).
//!
//! A chain registered on ACE needs no relayer code: this process reads the records, builds the chain's
//! configuration from `<KEY>_RPC_URL`, `<KEY>_BRIDGE_CONTRACT` (and optionally `<KEY>_FINALITY_BLOCKS`,
//! `<KEY>_BLOCK_TIME_SECS`), where `KEY` is the chain name upper-cased with `-` as `_`, and then drives it with the
//! same AceEvmVault code as Ethereum, BSC and Base. The registry is read at start-up and refreshed periodically;
//! a chain registered later is picked up by restarting the relayer with its environment set.
//!
//! The store is process-local relayer state, not consensus state: it only tells the relayer which header statement a
//! registered vault verifies and which names map to which chain ids.

use std::collections::HashMap;
use std::sync::RwLock;

use ace_defi::{ChainFamily, ChainId, ChainRecord, DynamicDestinations, ExternalChain};
use serde_json::{json, Value};

use crate::error::{RelayerError, Result};
use crate::types::ChainConfig;

static RECORDS: RwLock<Vec<ChainRecord>> = RwLock::new(Vec::new());

/// Replace the registered chains this process knows about. Built-in records are dropped: they live in code.
pub fn install(records: Vec<ChainRecord>) {
    let dynamic: Vec<ChainRecord> = records.into_iter().filter(|record| !record.builtin).collect();
    if let Ok(mut guard) = RECORDS.write() {
        *guard = dynamic;
    }
}

pub fn records() -> Vec<ChainRecord> {
    RECORDS.read().map(|guard| guard.clone()).unwrap_or_default()
}

/// The registered chains' Phase B parameters, for digest and validation code.
pub fn dynamic_destinations() -> DynamicDestinations {
    DynamicDestinations::from_records(&records())
}

/// A registered (non-built-in) chain by name.
pub fn by_name(name: &str) -> Option<ChainRecord> {
    let name = name.to_ascii_lowercase();
    records().into_iter().find(|record| record.name == name)
}

/// A registered AceEvmVault chain by name.
pub fn registered_evm(name: &str) -> Option<ChainRecord> {
    by_name(name).filter(|record| record.family == ChainFamily::Evm20)
}

/// True when `domain` is the Phase B destination domain of a registered AceEvmVault chain.
pub fn is_registered_evm_domain(domain: &[u8; 32]) -> bool {
    records()
        .iter()
        .any(|record| record.family == ChainFamily::Evm20 && &record.destination_domain() == domain)
}

/// The name a chain is configured and logged under: the built-in name, or the registered one.
pub fn name_of(chain: ExternalChain) -> Option<String> {
    if let Some(name) = chain.builtin_name() {
        return Some(name.to_string());
    }
    let ExternalChain::Registered(ChainId(id)) = chain else {
        return None;
    };
    records().into_iter().find(|record| record.id.0 == id).map(|record| record.name)
}

/// The chain id of a registered chain.
pub fn id_of(name: &str) -> Option<ChainId> {
    by_name(name).map(|record| record.id)
}

/// Environment key of a chain name: upper case, `-` as `_` (identical to upper-casing for the built-in names).
pub fn env_key(name: &str) -> String {
    name.to_ascii_uppercase().replace('-', "_")
}

/// Configuration of every registered AceEvmVault chain whose `<KEY>_RPC_URL` is set.
pub fn chain_configs(records: &[ChainRecord]) -> HashMap<String, ChainConfig> {
    let mut chains = HashMap::new();
    for record in records.iter().filter(|r| !r.builtin && r.family == ChainFamily::Evm20) {
        let key = env_key(&record.name);
        let Ok(rpc_url) = std::env::var(format!("{key}_RPC_URL")) else {
            tracing::warn!(chain = %record.name, "chain is registered but {key}_RPC_URL is not set; relayer will not serve it");
            continue;
        };
        let number = |suffix: &str, default: u64| {
            std::env::var(format!("{key}_{suffix}")).ok().and_then(|v| v.trim().parse().ok()).unwrap_or(default)
        };
        chains.insert(
            record.name.clone(),
            ChainConfig {
                name: record.name.clone(),
                rpc_url,
                finality_blocks: number("FINALITY_BLOCKS", 64),
                block_time_secs: number("BLOCK_TIME_SECS", 12),
                bridge_contract: std::env::var(format!("{key}_BRIDGE_CONTRACT")).ok(),
            },
        );
    }
    chains
}

/// Read the registry from an ACE node.
pub async fn fetch(ace_rpc_url: &str) -> Result<Vec<ChainRecord>> {
    let response = crate::http_client()
        .post(ace_rpc_url)
        .json(&json!({"jsonrpc": "2.0", "id": 1, "method": "ace_getExternalChains", "params": []}))
        .send()
        .await
        .map_err(|e| RelayerError::AceError(e.to_string()))?;
    let value: Value = response.json().await.map_err(|e| RelayerError::AceError(e.to_string()))?;
    if let Some(error) = value.get("error") {
        return Err(RelayerError::AceError(format!("ace_getExternalChains failed: {error}")));
    }
    let result = value
        .get("result")
        .cloned()
        .ok_or_else(|| RelayerError::AceError("ace_getExternalChains returned no result".into()))?;
    Ok(serde_json::from_value(result)?)
}

/// Fetch and install once. An old node without the method leaves the registry empty, which is today's behaviour.
pub async fn refresh(ace_rpc_url: &str) -> Result<Vec<ChainRecord>> {
    let records = fetch(ace_rpc_url).await?;
    install(records.clone());
    Ok(records)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ace_defi::{AssetKindSpec, PhaseBSpec};

    fn arbitrum() -> ChainRecord {
        ChainRecord {
            id: ChainId(100),
            name: "arbitrum-one".into(),
            family: ChainFamily::Evm20,
            address_len: 20,
            asset_kinds: vec![AssetKindSpec {
                kind: 0,
                label: "native".into(),
                id_len: 0,
                native_decimals: Some(18),
                legacy: false,
            }],
            phase_b: Some(PhaseBSpec {
                leaf_scheme: 1,
                statement_domain: ace_defi::chain_registry::evm_statement_domain(),
                sig_scheme: 0,
                tx_hash_scheme: 1,
                deposit_tree: true,
            }),
            deposit_paused: false,
            withdraw_paused: false,
            registered_slot: 5,
            builtin: false,
        }
    }

    #[test]
    fn env_key_matches_upper_case_for_builtins_and_handles_hyphens() {
        assert_eq!(env_key("ethereum"), "ETHEREUM");
        assert_eq!(env_key("arbitrum-one"), "ARBITRUM_ONE");
    }

    /// The installed records are process-global; the tests that install them take turns.
    static INSTALL: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn registered_chain_resolves_by_name_id_and_domain() {
        let _turn = INSTALL.lock().unwrap_or_else(|e| e.into_inner());
        install(vec![arbitrum()]);
        assert_eq!(id_of("arbitrum-one"), Some(ChainId(100)));
        assert_eq!(name_of(ExternalChain::Registered(ChainId(100))).as_deref(), Some("arbitrum-one"));
        assert_eq!(name_of(ExternalChain::Ethereum).as_deref(), Some("ethereum"));
        assert!(registered_evm("arbitrum-one").is_some());
        assert!(is_registered_evm_domain(&arbitrum().destination_domain()));
        assert!(dynamic_destinations().find(&arbitrum().destination_domain()).is_some());
        // The executor configured under the registry name accepts withdrawals to that chain.
        let withdrawal = ace_defi::types::WithdrawalRecord {
            withdrawal_id: 1,
            intent_id: [0; 32],
            asset: ace_defi::ExternalAsset::Native(ExternalChain::Registered(ChainId(100))),
            amount: 1,
            sender: ace_model::account::AccountId::from_bytes([1; 32]),
            external_dest: vec![2; 20],
            requested_at: 0,
            completed: false,
        };
        let executor = crate::egress::ChainExecutor::new("arbitrum-one", "http://127.0.0.1:1", None);
        let result = tokio::runtime::Runtime::new()
            .unwrap()
            .block_on(executor.execute(&withdrawal, &mut |_| Ok(())));
        if let crate::health::Step::Failed(e) = result {
            assert!(!e.to_string().contains("executor is"));
        }
        install(vec![]);
        assert!(by_name("arbitrum-one").is_none());
    }

    #[test]
    fn a_registered_vault_is_attested_with_the_l2_statement() {
        use crate::phase_b::PhaseBRelease;
        let _turn = INSTALL.lock().unwrap_or_else(|e| e.into_inner());
        let chain = arbitrum();
        install(vec![chain.clone()]);
        let release = PhaseBRelease {
            ace_chain_id: 122766,
            destination_domain: chain.destination_domain(),
            epoch: 1,
            withdrawal_id: [1; 32],
            token: [0; 20],
            recipient: [2; 20],
            amount: 1,
            ace_height: 9,
            ace_block_hash: [3; 32],
            ace_state_root: [4; 32],
            withdrawals_root: [5; 32],
            deposits_root: [6; 32],
            binding: Default::default(),
            proof: vec![],
            proof_index: 0,
        };
        let known = ace_defi::phase_b_header_digest_for_destination_with(
            &DynamicDestinations::from_records(&[chain.clone()]),
            122766, &release.destination_domain, 1, 9, &[3; 32], &[4; 32], &[5; 32], &[6; 32],
            &release.binding,
        );
        assert_eq!(release.header_digest(), known);
        let unknown = ace_defi::phase_b_header_digest_for_destination(
            122766, &release.destination_domain, 1, 9, &[3; 32], &[4; 32], &[5; 32], &[6; 32],
            &release.binding,
        );
        assert_ne!(known, unknown, "a registered vault binds depositsRoot; the plain function would not");

        let mut native = release.clone();
        native.deposits_root = [0; 32];
        assert!(native.validate().is_err(), "a native release needs the committed deposits root");
        install(vec![]);
    }
}
