//! Network configuration.

use std::collections::HashMap;

/// Default cap on connected peers that map to active validators (idcom).
///
/// Equal-weight V≈77 needs ≥52 validator links for quorum fanout; leave
/// headroom above that for churn and overlapping meshes.
pub const DEFAULT_MAX_VALIDATOR_PEERS: usize = 128;
/// Default cap on connected non-validator (fullnode / unknown) peers.
pub const DEFAULT_MAX_FULLNODE_PEERS: usize = 32;

/// P2P network configuration.
#[derive(Debug, Clone)]
pub struct NetworkConfig {
    /// Chain identifier — used to scope gossipsub topics so that nodes
    /// on the same LAN but different chains don't interfere.
    pub chain_id: u32,
    /// Address to listen on (e.g., "/ip4/0.0.0.0/tcp/30333").
    pub listen_addr: String,
    /// Optional QUIC listen multiaddr (e.g. `/ip4/0.0.0.0/udp/30333/quic-v1`).
    /// When set, the swarm also listens for QUIC.
    pub quic_listen_addr: Option<String>,
    /// Bootstrap node addresses.
    pub bootnodes: Vec<String>,
    /// Additional bootstrap peer addresses that may omit peer IDs.
    pub bootstrap_peers: Vec<String>,
    /// Human-readable node name.
    pub node_name: String,
    /// Maximum connected peers whose idcom is in the known validator set.
    pub max_validator_peers: usize,
    /// Maximum connected peers that are not (yet) known validators.
    pub max_fullnode_peers: usize,
    /// Enable mDNS peer discovery. Should be false for production.
    pub enable_mdns: bool,
    /// Enable libp2p identify (listen / observed addr exchange). Default true.
    pub enable_identify: bool,
    /// Enable gossipsub peer scoring. Default true.
    pub enable_gossipsub_peer_score: bool,
    /// Enable libp2p ping RTT probes (WAN soak). Default true.
    pub enable_ping: bool,
    /// Enable libp2p Autonat reachability probes. Default true (WAN / NAT).
    pub enable_autonat: bool,
    /// Enable Kademlia DHT peer discovery. Default true; static bootnode
    /// inventories may disable for Phase 1.
    pub enable_kademlia: bool,
    /// Optional region label per validator idcom. Empty = byte-order ring.
    pub validator_regions: HashMap<[u8; 32], String>,
    /// Directory for persisting P2P state (keypair, etc.).
    pub data_dir: Option<std::path::PathBuf>,
    /// Per-attempt TxFetch request-response timeout (ms).
    pub tx_fetch_per_attempt_timeout_ms: u64,
}

impl NetworkConfig {
    /// Total connection budget: validators + fullnodes.
    pub fn max_peers(&self) -> usize {
        self.max_validator_peers
            .saturating_add(self.max_fullnode_peers)
    }
}

impl Default for NetworkConfig {
    fn default() -> Self {
        Self {
            chain_id: 0,
            listen_addr: "/ip4/0.0.0.0/tcp/30333".to_string(),
            quic_listen_addr: None,
            bootnodes: Vec::new(),
            bootstrap_peers: Vec::new(),
            node_name: "ace-node".to_string(),
            max_validator_peers: DEFAULT_MAX_VALIDATOR_PEERS,
            max_fullnode_peers: DEFAULT_MAX_FULLNODE_PEERS,
            enable_mdns: false,
            enable_identify: true,
            enable_gossipsub_peer_score: true,
            enable_ping: true,
            enable_autonat: true,
            enable_kademlia: true,
            validator_regions: HashMap::new(),
            data_dir: None,
            tx_fetch_per_attempt_timeout_ms: ace_runtime::config::TX_FETCH_PER_ATTEMPT_TIMEOUT_MS,
        }
    }
}

/// Validate that bootnode multiaddrs include peer IDs for authenticated connections.
///
/// Bootnode addresses must use the format `/ip4/1.2.3.4/tcp/9000/p2p/12D3KooW...`
/// so libp2p verifies the remote peer's identity during the handshake.
pub fn validate_bootnodes(bootnodes: &[String]) -> Result<(), String> {
    for addr_str in bootnodes {
        let addr: libp2p::Multiaddr = addr_str
            .parse()
            .map_err(|e| format!("invalid bootnode addr '{addr_str}': {e}"))?;
        let has_peer_id = addr
            .iter()
            .any(|p| matches!(p, libp2p::multiaddr::Protocol::P2p(_)));
        if !has_peer_id {
            return Err(format!(
                "bootnode address '{addr_str}' must include /p2p/<peer-id> for authenticated bootstrap"
            ));
        }
    }
    Ok(())
}

/// Base gossipsub topic names for ACE Chain.
///
/// The actual topic strings include the chain_id to isolate networks:
/// e.g., `ace/<chain_id>/txs/1`.  Use [`topic_name`] to generate the full
/// topic string at runtime.
pub const TOPIC_TRANSACTIONS: &str = "txs";
pub const TOPIC_COMMITTEE: &str = "committee";
pub const TOPIC_BLOCKS: &str = "blocks";
pub const TOPIC_FINALITY: &str = "finality";
pub const TOPIC_SYNC: &str = "sync";
pub const TOPIC_TAKEOVER: &str = "takeover";
pub const TOPIC_IDENTITY: &str = "identity";
pub const TOPIC_PROPOSALS: &str = "proposals";
pub const TOPIC_PREVOTES: &str = "prevotes";
pub const TOPIC_PRECOMMITS: &str = "precommits";
pub const TOPIC_MEV_ACE: &str = "mev-ace";
pub const TOPIC_VADAR: &str = "vadar";

/// Generate a chain_id-scoped topic name: `ace/{chain_id}/{base}/{version}`.
///
/// Different chain_ids produce different gossipsub topics, preventing
/// nodes on the same LAN from receiving messages from unrelated networks.
pub fn topic_name(chain_id: u32, base: &str) -> String {
    // Bump version to /2 for transactions due to wire layout change in NewTransaction.
    // Other topics stay on /1 for now, but we use a unified versioning helper.
    let version = if base == TOPIC_TRANSACTIONS { 2 } else { 1 };
    format!("ace/{chain_id}/{base}/{version}")
}
