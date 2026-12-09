//! Custom network behaviour combining gossipsub, identify, ping, autonat, kad,
//! mDNS, and request-response.

use libp2p::autonat;
use libp2p::gossipsub;
use libp2p::identify;
use libp2p::kad;
use libp2p::mdns;
use libp2p::ping;
use libp2p::request_response;
use libp2p::swarm::behaviour::toggle::Toggle;
use libp2p::swarm::NetworkBehaviour;

use crate::consensus_votes_protocol::ConsensusVotesCodec;
use crate::state_sync_protocol::StateSyncCodec;
use crate::sync_protocol::SyncCodec;
use crate::tx_fetch_protocol::TxFetchCodec;

/// Combined network behaviour for ACE Chain.
///
/// - **Gossipsub**: Broadcast propagation for txs, blocks, votes, finality certs
/// - **Identify**: Exchange listen / observed addresses (WAN / NAT diagnostics)
/// - **Ping**: RTT probes for WAN soak (`ace_peer_rtt_ms`)
/// - **Autonat**: Reachability probes (optional; static-IP Phase 1 may disable)
/// - **Kademlia**: DHT peer discovery (optional; bootnode inventory may suffice)
/// - **mDNS**: Local peer discovery for development/testing (disabled by default)
/// - **BlockSync / TxFetch / ConsensusVotes / StateSync**: request-response
///
/// mDNS / identify / autonat / kad use `Toggle` so operators can disable them
/// via config without changing the swarm type.
#[derive(NetworkBehaviour)]
pub struct AceBehaviour {
    pub gossipsub: gossipsub::Behaviour,
    pub identify: Toggle<identify::Behaviour>,
    pub ping: ping::Behaviour,
    pub autonat: Toggle<autonat::Behaviour>,
    pub kad: Toggle<kad::Behaviour<kad::store::MemoryStore>>,
    pub mdns: Toggle<mdns::tokio::Behaviour>,
    pub block_sync: request_response::Behaviour<SyncCodec>,
    pub tx_fetch: request_response::Behaviour<TxFetchCodec>,
    pub consensus_votes: request_response::Behaviour<ConsensusVotesCodec>,
    pub state_sync: request_response::Behaviour<StateSyncCodec>,
}
