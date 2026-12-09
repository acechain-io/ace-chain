//! ACE DeFi Relayer - Main entry point
//!
//! Runs ingress and egress monitoring loops concurrently

use ace_defi_relayer::{config::RelayerConfig, egress::monitor_egress, ingress::monitor_ingress};
use std::env;
use tracing::{error, info, warn};

#[tokio::main]
async fn main() {
    // Initialize logging
    if env::var("RUST_LOG").is_err() {
        env::set_var("RUST_LOG", "ace_defi_relayer=debug,info");
    }
    tracing_subscriber::fmt::init();

    info!("=== ACE DeFi Relayer Starting ===");

    // Load configuration
    let config = match RelayerConfig::from_env() {
        Ok(cfg) => {
            info!("Configuration loaded successfully");
            cfg
        }
        Err(e) => {
            error!("Failed to load configuration: {}", e);
            error!("Required environment variables:");
            error!("  - ACE_RPC_URL: ACE Chain RPC endpoint");
            error!("  - RELAYER_PRIVATE_KEY: Ed25519 private key (hex)");
            error!("Optional environment variables:");
            error!("  - ETH_RPC_URL: Ethereum RPC endpoint");
            error!("  - ETH_BRIDGE_CONTRACT: Ethereum bridge contract address");
            error!("  - BSC_RPC_URL: BSC RPC endpoint");
            error!("  - BSC_BRIDGE_CONTRACT: BSC bridge contract address");
            error!("  - BASE_RPC_URL: Base RPC endpoint");
            error!("  - BASE_BRIDGE_CONTRACT: Base AceEvmVault address");
            error!("  - TRON_RPC_URL: Tron full-node HTTP endpoint (not Ethereum JSON-RPC)");
            error!("  - TRON_BRIDGE_CONTRACT: AceTronVault address (hex or T-address)");
            error!("  - TRON_CHAIN_ID: Tron block.chainid, required with TRON_RPC_URL (mainnet 728126428, Nile 3448148188)");
            error!("  - SOLANA_RPC_URL: Solana JSON-RPC endpoint");
            error!("  - SOLANA_BRIDGE_CONTRACT: ace-sol-vault program id (base58)");
            error!("  - ACE_DEFI_EGRESS_PRIVATE_KEY_SOLANA: hex Ed25519 seed that pays for pool/commit/mark_minted");
            error!("  - APTOS_RPC_URL: Aptos node REST endpoint, including /v1");
            error!("  - APTOS_BRIDGE_CONTRACT: address the ace_aptos_vault module is published at");
            error!("  - ACE_DEFI_EGRESS_PRIVATE_KEY_APTOS: hex Ed25519 seed that pays for pool/commit/mark_minted/release");
            error!("  - POLL_INTERVAL: Polling interval in seconds (default: 10)");
            error!("  - MAX_DEPOSIT: Maximum deposit amount (default: 1e18)");
            error!("  - ORACLE_TYPE: Oracle type - 'mock' or 'coingecko' (default: mock)");
            std::process::exit(1);
        }
    };

    // Chains registered on ACE are served from the same binary: read the registry, add each chain whose
    // `<NAME>_RPC_URL` is set, and keep the registry fresh for digests and name lookups.
    let mut config = config;
    match ace_defi_relayer::registry::refresh(&config.ace_rpc_url).await {
        Ok(records) => {
            for (name, chain) in ace_defi_relayer::registry::chain_configs(&records) {
                config.chains.entry(name).or_insert(chain);
            }
        }
        Err(e) => warn!("could not read the chain registry ({e}); serving the built-in chains only"),
    }
    {
        let ace_rpc_url = config.ace_rpc_url.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(60)).await;
                if let Err(e) = ace_defi_relayer::registry::refresh(&ace_rpc_url).await {
                    warn!("chain registry refresh failed: {e}");
                }
            }
        });
    }

    info!("Relayer configuration:");
    info!("  - ACE RPC: {}", config.ace_rpc_url);
    info!("  - Poll interval: {} seconds", config.poll_interval_secs);
    info!(
        "  - Supported chains: {:?}",
        config.chains.keys().collect::<Vec<_>>()
    );

    ace_defi_relayer::health::set_poll_interval(config.poll_interval_secs);
    // `RELAYER_HEALTH_BIND=off` disables the endpoint.
    let health_bind = env::var("RELAYER_HEALTH_BIND").unwrap_or_else(|_| "127.0.0.1:9102".to_string());
    if health_bind != "off" {
        tokio::spawn(ace_defi_relayer::health::serve(health_bind));
    }

    // Spawn monitoring tasks for each configured chain
    let mut ingress_tasks = vec![];

    for (chain_name, chain_config) in &config.chains {
        if let Some(bridge_contract) = &chain_config.bridge_contract {
            // Every ingress loop reports under the lowercase chain name.
            ace_defi_relayer::health::expect_task(&chain_name.to_ascii_lowercase());
            let task = tokio::spawn({
                let chain_name = chain_name.clone();
                let rpc_url = chain_config.rpc_url.clone();
                let bridge_contract = bridge_contract.clone();
                let finality_blocks = chain_config.finality_blocks;
                let block_time_secs = chain_config.block_time_secs;
                let ace_rpc_url = config.ace_rpc_url.clone();
                let relayer_private_key = config.relayer_private_key.clone();
                let relayer_id = format!("relayer-{}", chrono::Utc::now().timestamp());
                let max_deposit_per_tx = config.max_deposit_per_tx;
                let poll_interval_secs = config.poll_interval_secs;

                async move {
                    if let Err(e) = monitor_ingress(
                        chain_name.clone(),
                        rpc_url,
                        bridge_contract,
                        finality_blocks,
                        block_time_secs,
                        ace_rpc_url,
                        relayer_private_key,
                        relayer_id,
                        max_deposit_per_tx,
                        poll_interval_secs,
                    )
                    .await
                    {
                        error!("Ingress monitoring error: {}", e);
                        // The task is gone: report it, since a task that stops ticking before its first tick is
                        // otherwise invisible to /health.
                        ace_defi_relayer::health::tick_failed(&chain_name, "exit", &e.to_string());
                    }
                }
            });

            ingress_tasks.push(task);
        }
    }

    // Spawn egress monitoring task
    let ace_rpc_url = config.ace_rpc_url.clone();
    let ace_chain_id = config.ace_chain_id;
    let chains = config.chains.clone();
    let relayer_private_key = config.relayer_private_key.clone();
    let poll_interval_secs = config.poll_interval_secs;
    ace_defi_relayer::health::expect_task("egress");
    let egress_task = tokio::spawn(async move {
        if let Err(e) =
            monitor_egress(ace_rpc_url, ace_chain_id, chains, relayer_private_key, poll_interval_secs).await
        {
            error!("Egress monitoring error: {}", e);
            ace_defi_relayer::health::tick_failed("egress", "exit", &e.to_string());
        }
    });

    info!("All monitoring tasks started");

    // Wait for all tasks (they run forever)
    for task in ingress_tasks {
        let _ = task.await;
    }

    let _ = egress_task.await;

    error!("All monitoring tasks exited unexpectedly!");
}
