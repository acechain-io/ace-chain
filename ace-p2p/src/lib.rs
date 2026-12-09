//! # ace-p2p — P2P Networking for ACE Chain
//!
//! Uses libp2p with gossipsub for message propagation.
//! Supports 5 topics: transactions, blocks, votes, finality certificates,
//! and identity takeover.
//!
//! ## Module Structure
//!
//! - [`config`]: Network configuration
//! - [`messages`]: Network message types
//! - [`service`]: libp2p swarm and gossipsub service
//! - [`peer_manager`]: Connected peer tracking
//! - [`behaviour`]: Custom network behaviour definition
//! - [`error`]: Networking error types

pub mod behaviour;
pub mod config;
pub mod consensus_votes_protocol;
pub mod error;
pub mod messages;
pub mod peer_manager;
pub mod service;
pub mod state_sync;
pub mod state_sync_protocol;
pub mod sync_protocol;
pub mod takeover;
pub mod takeover_store;
pub mod tx_fetch_protocol;
pub mod public_node;
pub mod vote_relay;

pub use config::{NetworkConfig, DEFAULT_MAX_FULLNODE_PEERS, DEFAULT_MAX_VALIDATOR_PEERS};
pub use consensus_votes_protocol::MAX_CONSENSUS_MSG_BYTES;
pub use error::NetworkError;
pub use messages::{
    CompactNetworkProposal, EncryptedNetworkEnvelope, IdentityAnnouncement, NetworkMessage,
    TxFetchFailure, TxFetchRequest, TxFetchResponse,
};
pub use peer_manager::PeerSnapshot;
pub use service::{
    partition_block_sync_ranges, persistent_local_keypair, persistent_local_peer_id, NetworkService,
    TxFetchCommand, TxFetchInboundRequest, TxFetchResponseCommand,
};
pub use state_sync::{
    StateSyncWireV1, StateSyncWireV2, FAST_SYNC_BATCH_LIMIT, STATE_SYNC_MAX_BYTES,
    STATE_SYNC_THRESHOLD, STATE_SYNC_WIRE_VERSION,
};
pub use takeover::{IdentityTakeoverMsg, TakeoverManager};
pub use tx_fetch_protocol::{MAX_TX_FETCH_RESPONSE_BYTES, TX_FETCH_RESPONSE_PAYLOAD_BUDGET};
