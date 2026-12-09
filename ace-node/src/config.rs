//! Node configuration.

use serde::{Deserialize, Serialize};

use crate::genesis::GenesisConfig;

pub const DEFAULT_CHAIN_ID: u32 = 122_766;

/// Tendermint round timeouts (must be identical on every validator).
///
/// When omitted, the node uses `ace_runtime::config` compile-time constants
/// (`devnet` feature selects the denset set).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ConsensusTimeoutConfig {
    pub propose_ms: u64,
    pub prevote_ms: u64,
    pub precommit_ms: u64,
    pub delta_ms: u64,
    pub commit_wait_ms: u64,
}

impl ConsensusTimeoutConfig {
    pub fn validate(&self) -> anyhow::Result<()> {
        for (name, value) in [
            ("propose_ms", self.propose_ms),
            ("prevote_ms", self.prevote_ms),
            ("precommit_ms", self.precommit_ms),
            ("delta_ms", self.delta_ms),
            ("commit_wait_ms", self.commit_wait_ms),
        ] {
            if value == 0 {
                anyhow::bail!("consensus_timeouts.{name} must be > 0");
            }
            if value > 120_000 {
                anyhow::bail!("consensus_timeouts.{name}={value} exceeds 120s hard cap");
            }
        }
        Ok(())
    }

    pub fn to_timeout_config(&self) -> ace_consensus::TimeoutConfig {
        ace_consensus::TimeoutConfig {
            propose_ms: self.propose_ms,
            prevote_ms: self.prevote_ms,
            precommit_ms: self.precommit_ms,
            delta_ms: self.delta_ms,
            commit_wait_ms: self.commit_wait_ms,
        }
    }
}

/// Weak subjectivity checkpoint for new node sync safety.
///
/// When a new node joins the network it must trust some recent finalized state
/// to avoid being tricked into following a long-range fork.  Setting a checkpoint
/// causes the node to verify that the block at the given slot matches the
/// expected hash before accepting the chain.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct WeakSubjectivityCheckpoint {
    /// Block hash at the checkpoint slot (hex-encoded).
    pub block_hash: Option<String>,
    /// Slot number of the checkpoint.
    pub slot: u64,
    /// State root hash at the checkpoint (hex-encoded).
    pub state_root: Option<String>,
}

impl WeakSubjectivityCheckpoint {
    /// Returns `true` when a checkpoint has been configured (non-default).
    pub fn is_active(&self) -> bool {
        self.block_hash.is_some() || self.state_root.is_some()
    }

    /// Validate a block against this checkpoint.
    ///
    /// Returns `Ok(())` if the block at the checkpoint slot matches the
    /// configured hashes, or if we have not yet reached the checkpoint slot.
    /// Returns `Err` when the block at the checkpoint slot does not match.
    pub fn verify(
        &self,
        slot: u64,
        block_hash_hex: &str,
        state_root_hex: &str,
    ) -> Result<(), String> {
        if !self.is_active() || slot != self.slot {
            return Ok(());
        }
        if let Some(ref expected) = self.block_hash {
            if expected != block_hash_hex {
                return Err(format!(
                    "weak subjectivity checkpoint failed at slot {}: expected block_hash {}, got {}",
                    self.slot, expected, block_hash_hex,
                ));
            }
        }
        if let Some(ref expected) = self.state_root {
            if expected != state_root_hex {
                return Err(format!(
                    "weak subjectivity checkpoint failed at slot {}: expected state_root {}, got {}",
                    self.slot, expected, state_root_hex,
                ));
            }
        }
        Ok(())
    }
}

/// The BitVM2 validator snapshot a deployment's peg-out graph was set up
/// against.
///
/// A BitVM2 peg-out claim verifies ACE finality certificates against the
/// validator-set commitment frozen into its graph, so certificates a node
/// aggregates under a later live set are unusable — the remedy is a new setup
/// with a new vault version, not a re-signature. Operators running a vault
/// therefore pin the snapshot here, and the node refuses to sign, aggregate or
/// store BTC finality certificates under any other set.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BtcBitvmValidatorPin {
    /// Rotation epoch this snapshot belongs to. Must equal the epoch a claim's
    /// `ValidatorSetEpoch` declares.
    pub epoch: u64,
    /// Vault version (BitVM2 setup generation) the snapshot was frozen with.
    pub vault_version: u32,
    /// Hex `ace/bitvm2/validator-set/v1` commitment, as printed by
    /// `ace-bitvm-exit validator-epoch`.
    pub validator_set_commitment: String,
}

impl BtcBitvmValidatorPin {
    /// Decode the pinned commitment. A malformed pin is an error rather than a
    /// silently ignored field: an operator who meant to pin must not end up
    /// running unpinned.
    pub fn commitment(&self) -> Result<[u8; 32], String> {
        let bytes = hex::decode(self.validator_set_commitment.trim_start_matches("0x"))
            .map_err(|error| format!("btc_bitvm_validator_pin commitment is not hex: {error}"))?;
        bytes
            .try_into()
            .map_err(|_| "btc_bitvm_validator_pin commitment must be 32 bytes of hex".to_string())
    }
}

/// Node configuration loaded from file or defaults.
///
/// Best practice: use a config file (e.g. `ace-node.json`) and optionally
/// a separate `genesis.json`. If `genesis_path` is set, it overrides inline `genesis`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeConfig {
    /// Chain identifier.
    pub chain_id: u32,
    /// RPC server port.
    pub rpc_port: u16,
    /// RPC server bind address. Defaults to "127.0.0.1" (loopback-only).
    /// Set to "0.0.0.0" when a reverse proxy on another host needs to reach this node.
    /// In that topology, set `ACE_RPC_TRUSTED_PROXY_IPS` to the proxy's exact IP
    /// so per-client admission control can safely use its `X-Real-IP` header.
    #[serde(default = "default_rpc_bind_addr")]
    pub rpc_bind_addr: String,
    /// P2P listen port.
    pub p2p_port: u16,
    /// When true, also listen on `/ip4/0.0.0.0/udp/{p2p_port}/quic-v1`.
    /// TCP remains primary; peers without QUIC keep working.
    #[serde(default = "default_enable_quic")]
    pub enable_quic: bool,
    /// Enable libp2p identify (listen/observed addr exchange). Default true.
    #[serde(default = "default_true")]
    pub enable_identify: bool,
    /// Enable gossipsub peer scoring. Default true.
    #[serde(default = "default_true")]
    pub enable_gossipsub_peer_score: bool,
    /// Enable libp2p ping RTT probes for WAN soak. Default true.
    #[serde(default = "default_true")]
    pub enable_ping: bool,
    /// Enable libp2p Autonat reachability probes. Default true.
    #[serde(default = "default_true")]
    pub enable_autonat: bool,
    /// Enable Kademlia DHT peer discovery. Default true.
    #[serde(default = "default_true")]
    pub enable_kademlia: bool,
    /// Optional map of validator id_com (hex or acet1…) → region label (`eu`/`na`/`ap`).
    /// When non-empty, DirectVote overlay ring groups by region (V>8).
    #[serde(default)]
    pub validator_regions: std::collections::HashMap<String, String>,
    /// Prometheus metrics HTTP port. 0 disables the metrics endpoint.
    #[serde(default)]
    pub metrics_port: u16,
    /// Bootstrap peer addresses.
    pub bootnodes: Vec<String>,
    /// Additional bootstrap peer addresses for fixed devnet topologies.
    ///
    /// These may omit `/p2p/<peer-id>` and are intended for controlled LAN
    /// benchmarks where deterministic peering matters more than authenticated
    /// bootstrap.
    #[serde(default)]
    pub bootstrap_peers: Vec<String>,
    /// Portal registry endpoint for public full-node registration.
    #[serde(default)]
    pub public_node_registry_url: Option<String>,
    /// Optional explicit public P2P multiaddr. If omitted, the registry may infer
    /// the public IP from the registration request and use `p2p_port`.
    #[serde(default)]
    pub public_node_multiaddr: Option<String>,
    /// Public node role reported to the off-chain registry.
    #[serde(default = "default_public_node_role")]
    pub public_node_role: String,
    /// Non-consensus public contribution roles advertised by this node.
    ///
    /// Supported values are descriptive service roles, not consensus privileges:
    /// `rpc`, `relay`, `archive`, `light`, `indexer`.
    #[serde(default)]
    pub public_node_roles: Vec<String>,
    /// Validator/full-node RPC URLs used to pull public peers at startup/runtime.
    #[serde(default)]
    pub peer_discovery_rpc_urls: Vec<String>,
    /// How often to refresh public peers from RPC discovery endpoints.
    #[serde(default = "default_peer_discovery_interval_secs")]
    pub peer_discovery_interval_secs: u64,
    /// Maximum public peer addresses dialed per discovery round.
    #[serde(default = "default_peer_discovery_max_dial_per_round")]
    pub peer_discovery_max_dial_per_round: usize,
    /// Max connected peers whose idcom is in the known validator set.
    #[serde(default = "default_max_validator_peers")]
    pub max_validator_peers: usize,
    /// Max connected non-validator (fullnode / unknown) peers.
    #[serde(default = "default_max_fullnode_peers")]
    pub max_fullnode_peers: usize,
    /// Whether this node produces blocks.
    pub validator: bool,
    /// Validator identity (hex id_com). If None, uses first genesis account.
    #[serde(default)]
    pub validator_key: Option<String>,
    /// Ed25519 signing seed for consensus votes (32-byte hex).
    ///
    /// Required when the validator's genesis `signing_pubkey` is not the
    /// default devnet key derived from `validator_key`.
    #[serde(default)]
    pub validator_signing_seed: Option<String>,
    /// ACE-GF REV32 identity root of the validator's ML-KEM keys for the
    /// encrypted lane (32-byte hex).
    /// Generated independently of `validator_signing_seed` and kept the
    /// same way. A validator needs it when genesis has `mev_ace_encrypted`.
    #[serde(default)]
    pub validator_kem_root: Option<String>,
    /// The ACE-GF identity root of the keys registered for the key periods
    /// from `validator_kem_root_next_period` on: a validator
    /// rotating its root configures it with the next period's registration,
    /// and the committee entry's `key_period` selects the root, so the switch
    /// needs no restart. Set together with `validator_kem_root_next_period`;
    /// kept like `validator_kem_root`.
    #[serde(default)]
    pub validator_kem_root_next: Option<String>,
    /// First key period `validator_kem_root_next` serves.
    #[serde(default)]
    pub validator_kem_root_next_period: Option<u64>,
    /// Proof mode: `production` (STARK) or `dev-mock` (devnet builds only).
    #[serde(default = "default_proof_mode")]
    pub proof_mode: String,
    /// Path to genesis JSON file. If set and file exists, overrides inline `genesis`.
    #[serde(default)]
    pub genesis_path: Option<String>,
    /// Inline genesis config. Used when `genesis_path` is not set.
    #[serde(default)]
    pub genesis: Option<GenesisConfig>,
    /// Data directory for persistent storage.
    /// If None, uses in-memory storage.
    #[serde(default)]
    pub data_dir: Option<String>,
    /// Weak subjectivity checkpoint for sync safety.
    ///
    /// When set, the node verifies that the block at the checkpoint slot
    /// matches the configured hash before accepting the chain during sync.
    #[serde(default)]
    pub weak_subjectivity_checkpoint: Option<WeakSubjectivityCheckpoint>,
    /// When true (default for non-validator public nodes), every
    /// `bootstrap_peers` / `bootnodes` entry must include `/p2p/<peer-id>`.
    /// LAN/devnet templates may set this to false.
    #[serde(default = "default_require_authenticated_bootstrap")]
    pub require_authenticated_bootstrap: bool,
    /// Optional Bitcoin payout observer for the isolated BitVM2 exit preview.
    ///
    /// Absent by default: without it the node never signs a Bitcoin
    /// payout-finality attestation, it only relays and aggregates others'.
    #[serde(default)]
    pub btc_payout_observer: Option<crate::btc_payout_observer::BtcPayoutObserverConfig>,
    /// Graph-pinned BitVM2 validator snapshot for BTC finality certificates.
    ///
    /// Absent by default, which keeps the developer-preview behaviour of
    /// following the live validator set. A deployment with a live vault must
    /// set it: see `docs/btc-L2-bitvm2.md`.
    #[serde(default)]
    pub btc_bitvm_validator_pin: Option<BtcBitvmValidatorPin>,
    /// Optional Phase B attester for one destination chain.
    ///
    /// When set, the validator signs hard-final header statements with its
    /// registered secp256k1 attesting key and gossips them for aggregation.
    #[serde(default)]
    pub phase_b_attestor: Option<crate::phase_b_attestor::PhaseBAttestorConfig>,
    /// Additional Phase B attesters, one per destination chain (e.g. tron,
    /// ethereum, bsc). Combined with `phase_b_attestor`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub phase_b_attestors: Vec<crate::phase_b_attestor::PhaseBAttestorConfig>,
    /// Confidential-pool controls applied at startup when state has none yet.
    ///
    /// Prefer setting this in genesis for new chains. On persisted chains this
    /// only seeds controls when the pool record is still uninitialized.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub private_note_controls: Option<ace_engine::private_note::PrivateNoteControls>,
    /// Admit native ACE when `private_note_controls` enables the pool.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub private_note_admit_native_ace: Option<bool>,
    /// Optional Tendermint timeouts. `None` → runtime compile-time defaults.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consensus_timeouts: Option<ConsensusTimeoutConfig>,
    /// Optional post-commit block interval (ms). `None` → `BLOCK_INTERVAL_MS`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub block_interval_ms: Option<u64>,
    /// Optional TxFetch per-attempt timeout (ms). `None` → runtime default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tx_fetch_per_attempt_timeout_ms: Option<u64>,
    /// Optional absolute compact-reconstruct budget (ms). `None` → runtime default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tx_fetch_reconstruct_budget_ms: Option<u64>,
    /// Optional adaptive proposal budget ceiling. `None` → `PROPOSAL_TX_MAX_BUDGET`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proposal_tx_max_budget: Option<usize>,
    /// Optional adaptive proposal budget start. `None` → `PROPOSAL_TX_INITIAL_BUDGET`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proposal_tx_initial_budget: Option<usize>,
}

impl NodeConfig {
    /// Every configured Phase B attester (`phase_b_attestor` then `phase_b_attestors`).
    pub fn phase_b_attestor_configs(
        &self,
    ) -> impl Iterator<Item = &crate::phase_b_attestor::PhaseBAttestorConfig> {
        self.phase_b_attestor
            .iter()
            .chain(self.phase_b_attestors.iter())
    }

    /// Resolved Tendermint timeouts (validated when overridden).
    pub fn resolved_timeout_config(&self) -> anyhow::Result<ace_consensus::TimeoutConfig> {
        match &self.consensus_timeouts {
            Some(cfg) => {
                cfg.validate()?;
                Ok(cfg.to_timeout_config())
            }
            None => Ok(ace_consensus::TimeoutConfig::from_runtime_defaults()),
        }
    }

    /// Resolved block interval for propose pacing.
    pub fn resolved_block_interval_ms(&self) -> anyhow::Result<u64> {
        match self.block_interval_ms {
            Some(0) => anyhow::bail!("block_interval_ms must be > 0"),
            Some(ms) if ms > 120_000 => {
                anyhow::bail!("block_interval_ms={ms} exceeds 120s hard cap")
            }
            Some(ms) => Ok(ms),
            None => Ok(ace_runtime::config::BLOCK_INTERVAL_MS),
        }
    }

    pub fn resolved_tx_fetch_per_attempt_timeout_ms(&self) -> anyhow::Result<u64> {
        match self.tx_fetch_per_attempt_timeout_ms {
            Some(0) => anyhow::bail!("tx_fetch_per_attempt_timeout_ms must be > 0"),
            Some(ms) if ms > 120_000 => {
                anyhow::bail!("tx_fetch_per_attempt_timeout_ms={ms} exceeds 120s hard cap")
            }
            Some(ms) => Ok(ms),
            None => Ok(ace_runtime::config::TX_FETCH_PER_ATTEMPT_TIMEOUT_MS),
        }
    }

    pub fn resolved_tx_fetch_reconstruct_budget_ms(&self) -> anyhow::Result<u64> {
        match self.tx_fetch_reconstruct_budget_ms {
            Some(0) => anyhow::bail!("tx_fetch_reconstruct_budget_ms must be > 0"),
            Some(ms) if ms > 120_000 => {
                anyhow::bail!("tx_fetch_reconstruct_budget_ms={ms} exceeds 120s hard cap")
            }
            Some(ms) => Ok(ms),
            None => Ok(ace_runtime::config::TX_FETCH_RECONSTRUCT_BUDGET_MS),
        }
    }

    pub fn resolved_proposal_tx_max_budget(&self) -> anyhow::Result<usize> {
        match self.proposal_tx_max_budget {
            Some(0) => anyhow::bail!("proposal_tx_max_budget must be > 0"),
            Some(n) if n > ace_runtime::config::MAX_CONSENSUS_EXECUTION_TXS => {
                anyhow::bail!(
                    "proposal_tx_max_budget={n} exceeds consensus execution cap {}",
                    ace_runtime::config::MAX_CONSENSUS_EXECUTION_TXS
                )
            }
            Some(n) => Ok(n),
            None => Ok(ace_runtime::config::PROPOSAL_TX_MAX_BUDGET),
        }
    }

    pub fn resolved_proposal_tx_initial_budget(&self) -> anyhow::Result<usize> {
        let max = self.resolved_proposal_tx_max_budget()?;
        match self.proposal_tx_initial_budget {
            Some(0) => anyhow::bail!("proposal_tx_initial_budget must be > 0"),
            Some(n) if n > max => {
                anyhow::bail!("proposal_tx_initial_budget={n} exceeds proposal_tx_max_budget={max}")
            }
            Some(n) => Ok(n),
            None => Ok(ace_runtime::config::PROPOSAL_TX_INITIAL_BUDGET.min(max)),
        }
    }

    /// Validate WAN / timing overrides once at startup.
    pub fn validate_wan_overrides(&self) -> anyhow::Result<()> {
        let _ = self.resolved_timeout_config()?;
        let _ = self.resolved_block_interval_ms()?;
        let attempt = self.resolved_tx_fetch_per_attempt_timeout_ms()?;
        let budget = self.resolved_tx_fetch_reconstruct_budget_ms()?;
        let _ = self.resolved_proposal_tx_initial_budget()?;
        if attempt > budget.saturating_mul(3) {
            tracing::warn!(
                attempt,
                budget,
                "tx_fetch_per_attempt_timeout_ms is much larger than reconstruct budget; node deadline still wins"
            );
        }
        Ok(())
    }
}

impl Default for NodeConfig {
    fn default() -> Self {
        Self {
            chain_id: DEFAULT_CHAIN_ID,
            rpc_port: 8545,
            rpc_bind_addr: default_rpc_bind_addr(),
            p2p_port: 30333,
            enable_quic: default_enable_quic(),
            enable_identify: true,
            enable_gossipsub_peer_score: true,
            enable_ping: true,
            enable_autonat: true,
            enable_kademlia: true,
            validator_regions: std::collections::HashMap::new(),
            metrics_port: 0,
            bootnodes: Vec::new(),
            bootstrap_peers: Vec::new(),
            public_node_registry_url: None,
            public_node_multiaddr: None,
            public_node_role: default_public_node_role(),
            public_node_roles: Vec::new(),
            peer_discovery_rpc_urls: Vec::new(),
            peer_discovery_interval_secs: default_peer_discovery_interval_secs(),
            peer_discovery_max_dial_per_round: default_peer_discovery_max_dial_per_round(),
            max_validator_peers: default_max_validator_peers(),
            max_fullnode_peers: default_max_fullnode_peers(),
            validator: true,
            validator_key: None,
            validator_signing_seed: None,
            validator_kem_root: None,
            validator_kem_root_next: None,
            validator_kem_root_next_period: None,
            proof_mode: default_proof_mode(),
            genesis_path: None,
            genesis: None,
            data_dir: None,
            weak_subjectivity_checkpoint: None,
            require_authenticated_bootstrap: default_require_authenticated_bootstrap(),
            btc_payout_observer: None,
            btc_bitvm_validator_pin: None,
            phase_b_attestor: None,
            phase_b_attestors: Vec::new(),
            private_note_controls: None,
            private_note_admit_native_ace: None,
            consensus_timeouts: None,
            block_interval_ms: None,
            tx_fetch_per_attempt_timeout_ms: None,
            tx_fetch_reconstruct_budget_ms: None,
            proposal_tx_max_budget: None,
            proposal_tx_initial_budget: None,
        }
    }
}

fn default_rpc_bind_addr() -> String {
    "127.0.0.1".to_string()
}

fn default_enable_quic() -> bool {
    // Prefer dual-stack for WAN; operators can set enable_quic=false.
    true
}

fn default_true() -> bool {
    true
}

fn default_public_node_role() -> String {
    "fullnode".to_string()
}

fn default_peer_discovery_interval_secs() -> u64 {
    60
}

fn default_peer_discovery_max_dial_per_round() -> usize {
    16
}

fn default_max_validator_peers() -> usize {
    ace_p2p::config::DEFAULT_MAX_VALIDATOR_PEERS
}

fn default_max_fullnode_peers() -> usize {
    ace_p2p::config::DEFAULT_MAX_FULLNODE_PEERS
}

fn default_proof_mode() -> String {
    "production".to_string()
}

fn default_require_authenticated_bootstrap() -> bool {
    // Prefer authenticated multiaddrs for public/testnet safety. Devnet
    // templates that rely on bare /ip4/.../tcp/... peers must set
    // `require_authenticated_bootstrap: false` explicitly.
    true
}

/// Validate bootstrap peer multiaddrs for testnet/public safety.
pub fn validate_bootstrap_peers(config: &NodeConfig) -> anyhow::Result<()> {
    if !config.require_authenticated_bootstrap {
        return Ok(());
    }
    for (label, peers) in [
        ("bootnodes", &config.bootnodes),
        ("bootstrap_peers", &config.bootstrap_peers),
    ] {
        for peer in peers {
            if !peer.contains("/p2p/") {
                anyhow::bail!(
                    "{label} entry '{peer}' is missing /p2p/<peer-id>; \
                     authenticated bootstrap is required for testnet/public nodes \
                     (set require_authenticated_bootstrap=false only for controlled LAN)"
                );
            }
        }
    }
    Ok(())
}

/// Resolve effective genesis config: from file if genesis_path set, else inline, else default.
///
/// When `genesis_path` is explicitly configured, it must exist. Failing open
/// to inline/default genesis would silently put the node on the wrong chain.
pub fn resolve_genesis(config: &NodeConfig) -> anyhow::Result<GenesisConfig> {
    use crate::genesis::MIN_PROTOCOL_VERSION;

    let genesis = if let Some(ref path) = config.genesis_path {
        if !std::path::Path::new(path).exists() {
            anyhow::bail!("configured genesis_path '{}' does not exist", path);
        }
        let data = std::fs::read_to_string(path)?;
        serde_json::from_str::<GenesisConfig>(&data)
            .map_err(|e| anyhow::anyhow!("invalid genesis file: {}", e))?
    } else if let Some(ref g) = config.genesis {
        if !g.accounts.is_empty() {
            g.clone()
        } else {
            let mut g = GenesisConfig::default();
            g.chain_id = config.chain_id;
            g
        }
    } else {
        let mut g = GenesisConfig::default();
        g.chain_id = config.chain_id;
        g
    };

    if genesis.protocol_version < MIN_PROTOCOL_VERSION {
        anyhow::bail!(
            "genesis protocol_version {} is below the minimum required version {} — \
             this genesis file was created for an older binary. \
             Update the genesis file or use a compatible binary.",
            genesis.protocol_version,
            MIN_PROTOCOL_VERSION
        );
    }

    Ok(genesis)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_genesis_errors_when_explicit_path_is_missing() {
        let config = NodeConfig {
            genesis_path: Some("/definitely/missing/genesis.json".into()),
            genesis: Some(GenesisConfig::default()),
            ..NodeConfig::default()
        };

        let err = resolve_genesis(&config).expect_err("missing explicit genesis_path must fail");
        assert!(err.to_string().contains("does not exist"));
    }

    #[test]
    fn authenticated_bootstrap_rejects_bare_multiaddr() {
        let config = NodeConfig {
            bootstrap_peers: vec!["/dns4/bootnode.testnet.acechain.io/tcp/31333".into()],
            require_authenticated_bootstrap: true,
            ..NodeConfig::default()
        };
        let err = validate_bootstrap_peers(&config).expect_err("bare multiaddr must fail");
        assert!(err.to_string().contains("/p2p/"));
    }

    #[test]
    fn authenticated_bootstrap_accepts_peer_id_suffix() {
        let config = NodeConfig {
            bootstrap_peers: vec![
                "/dns4/bootnode.testnet.acechain.io/tcp/31333/p2p/12D3KooWBootnodePeerIdPlaceholder0001"
                    .into(),
            ],
            require_authenticated_bootstrap: true,
            ..NodeConfig::default()
        };
        validate_bootstrap_peers(&config).expect("peer-id multiaddr ok");
    }

    #[test]
    fn phase_b_attestor_configs_combine_single_and_list() {
        let attestor = |destination: &str| {
            serde_json::from_value::<crate::phase_b_attestor::PhaseBAttestorConfig>(
                serde_json::json!({"destination": destination, "epoch": 1, "validators": []}),
            )
            .expect("attestor config parses")
        };
        let config = NodeConfig {
            phase_b_attestor: Some(attestor("tron")),
            phase_b_attestors: vec![attestor("ethereum"), attestor("bsc")],
            ..NodeConfig::default()
        };
        let destinations: Vec<_> = config
            .phase_b_attestor_configs()
            .map(|attestor| attestor.destination.as_str())
            .collect();
        assert_eq!(destinations, ["tron", "ethereum", "bsc"]);
        assert_eq!(NodeConfig::default().phase_b_attestor_configs().count(), 0);
    }

    #[test]
    fn bitvm_validator_pin_decodes_or_refuses() {
        let pin = |commitment: &str| BtcBitvmValidatorPin {
            epoch: 1,
            vault_version: 1,
            validator_set_commitment: commitment.to_string(),
        };
        assert_eq!(pin(&"ab".repeat(32)).commitment(), Ok([0xab; 32]));
        assert_eq!(
            pin(&format!("0x{}", "ab".repeat(32))).commitment(),
            Ok([0xab; 32])
        );
        assert!(pin("ab").commitment().is_err(), "short pins are refused");
        assert!(pin("zz").commitment().is_err(), "non-hex pins are refused");
    }

    #[test]
    fn consensus_timeouts_override_parses_and_validates() {
        let json = r#"{
            "chain_id": 1,
            "rpc_port": 18545,
            "p2p_port": 31333,
            "bootnodes": [],
            "validator": true,
            "consensus_timeouts": {
                "propose_ms": 5000,
                "prevote_ms": 2500,
                "precommit_ms": 2500,
                "delta_ms": 500,
                "commit_wait_ms": 500
            },
            "block_interval_ms": 1000
        }"#;
        let config: NodeConfig = serde_json::from_str(json).expect("parse");
        let timeouts = config.resolved_timeout_config().unwrap();
        assert_eq!(timeouts.propose_ms, 5000);
        assert_eq!(timeouts.prevote_ms, 2500);
        assert_eq!(config.resolved_block_interval_ms().unwrap(), 1000);

        let bad = NodeConfig {
            consensus_timeouts: Some(ConsensusTimeoutConfig {
                propose_ms: 0,
                prevote_ms: 1,
                precommit_ms: 1,
                delta_ms: 1,
                commit_wait_ms: 1,
            }),
            ..NodeConfig::default()
        };
        assert!(bad.resolved_timeout_config().is_err());
    }

    #[test]
    fn wan_budget_overrides_parse_and_validate() {
        let json = r#"{
            "chain_id": 1,
            "rpc_port": 18545,
            "p2p_port": 31333,
            "bootnodes": [],
            "validator": true,
            "tx_fetch_per_attempt_timeout_ms": 3000,
            "tx_fetch_reconstruct_budget_ms": 5000,
            "proposal_tx_max_budget": 1000,
            "proposal_tx_initial_budget": 400
        }"#;
        let config: NodeConfig = serde_json::from_str(json).expect("parse");
        assert_eq!(
            config.resolved_tx_fetch_per_attempt_timeout_ms().unwrap(),
            3000
        );
        assert_eq!(
            config.resolved_tx_fetch_reconstruct_budget_ms().unwrap(),
            5000
        );
        assert_eq!(config.resolved_proposal_tx_max_budget().unwrap(), 1000);
        assert_eq!(config.resolved_proposal_tx_initial_budget().unwrap(), 400);
        config.validate_wan_overrides().unwrap();

        let bad = NodeConfig {
            proposal_tx_max_budget: Some(100),
            proposal_tx_initial_budget: Some(200),
            ..NodeConfig::default()
        };
        assert!(bad.resolved_proposal_tx_initial_budget().is_err());
    }
}
