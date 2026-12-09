//! ACE DeFi Relayer - Cross-chain deposit and withdrawal orchestration
//!
//! This service monitors supported external chains for deposit events and
//! executes ACE-authorized withdrawals on supported external chains.
//!
//! # Architecture
//!
//! ## Ingress (External → ACE)
//! - Monitor Ethereum/BSC bridge contracts via `eth_getLogs`
//! - Monitor Tron AceTronVault via `/wallet/getblockbynum` + logs, mint only after `Pooled`
//! - Monitor the Solana `ace-sol-vault` program at the finalized (rooted) commitment
//! - Monitor the Aptos `ace_aptos_vault` module through its REST event streams (Aptos commits are final)
//! - Wait for configured confirmation depth before accepting events
//! - Sign the canonical ACE `SignedDepositRecord`
//! - Submit the signed record to ACE Chain RPC
//!
//! ## Egress (ACE → External)
//! - Release Solana withdrawals from `ace-sol-vault` against the committed withdrawals root
//! - Monitor ACE Chain RPC for pending withdrawal records
//! - Execute native or ERC20-compatible transfers on Ethereum/BSC
//! - Record local checkpoints so retries survive process restarts
//!
//! ### Phase A vs Phase B egress
//!
//! Phase A (`egress`) is the signature-only gateway path used by the running
//! relayer loop: the committee signs a release tuple and the contract trusts
//! it. Phase B (`phase_b`) is the proof-verified path against
//! `ProofVerifiedRelease.sol`, which additionally requires an attested ACE
//! header and Merkle inclusion of the withdrawal leaf. Phase B builders are
//! available for deployment and integration testing but are not yet wired into
//! the automatic loop, and its committee is frozen (no rotation). See
//! `docs/OMNILIQUID_OASSET_LIQUIDITY.md`.

pub mod aptos_egress;
pub mod aptos_ingress;
pub mod aptos_vault;
pub mod bitcoin;
pub mod bitvm;
pub mod claim;
pub mod config;
pub mod egress;
pub mod error;
pub mod evm_vault;
pub mod health;
pub mod ingress;
pub mod oracle;
pub mod phase_b;
pub mod phase_b_ed25519;
pub mod registry;
pub mod signing;
pub mod solana_egress;
pub mod solana_ingress;
pub mod solana_vault;
pub mod storage;
pub mod tron;
pub mod types;

pub use config::RelayerConfig;
pub use error::{RelayerError, Result};
pub use types::*;

/// HTTP client for every RPC call, built once: each new client sets up TLS and its trusted certificates again and
/// shares no connections. A request without a timeout can stall its task forever on a hung peer.
pub(crate) fn http_client() -> reqwest::Client {
    static CLIENT: std::sync::OnceLock<reqwest::Client> = std::sync::OnceLock::new();
    CLIENT
        .get_or_init(|| {
            reqwest::Client::builder()
                .timeout(std::time::Duration::from_secs(30))
                .build()
                .unwrap_or_default()
        })
        .clone()
}

#[derive(Clone)]
pub struct RelayerService {
    pub config: RelayerConfig,
    pub private_key: Vec<u8>,
    pub relayer_id: String,
}

impl std::fmt::Debug for RelayerService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RelayerService")
            .field("config", &self.config)
            .field("private_key", &"<redacted>")
            .field("relayer_id", &self.relayer_id)
            .finish()
    }
}

impl RelayerService {
    pub fn new(config: RelayerConfig, private_key: Vec<u8>) -> Self {
        Self {
            relayer_id: format!("relayer-{}", chrono::Utc::now().timestamp()),
            config,
            private_key,
        }
    }
}
