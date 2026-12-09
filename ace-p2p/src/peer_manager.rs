//! Connected peer tracking.

use libp2p::PeerId;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, PoisonError, RwLock, RwLockReadGuard};
use std::time::Instant;

use crate::config::{DEFAULT_MAX_FULLNODE_PEERS, DEFAULT_MAX_VALIDATOR_PEERS};

/// Per-peer gossip receive budget (tx / identity / non-consensus topics).
///
/// Must stay ≥ outbound tx gossip (~1500 tx/s per node, at most 1800 in one second).
/// Consensus DirectVote traffic uses a separate counter so votes are not
/// starved when a peer floods NewTransaction gossip.
const MAX_GOSSIP_MESSAGES_PER_SECOND: u32 = 2000;
/// Per-peer budget for consensus-shaped messages that still arrive on
/// gossipsub (legacy / encrypted envelopes). DirectVote RR does not use this.
const MAX_CONSENSUS_MESSAGES_PER_SECOND: u32 = 500;
/// Per-peer budget for the authenticated DirectVote request-response path.
/// This is intentionally lower than the legacy consensus-gossip allowance:
/// DirectVote messages can carry quorum certificates and trigger PQC work.
const MAX_DIRECT_VOTES_PER_SECOND: u32 = 128;
const MAX_BLOCK_SYNC_REQUESTS_PER_SECOND: u32 = 8;
/// TxFetch requests (compact reconstruction and credential prefetch). A
/// credential prefetch asks for up to 64 transactions. A node's loop queues at
/// most one for a peer every 5 ms (CREDENTIAL_PREFETCH_INTERVAL_MS), so about
/// 200/s on average; compact reconstruction adds its own requests.
const MAX_TX_FETCH_REQUESTS_PER_SECOND: u32 = 1000;
const MAX_STATE_SYNC_REQUESTS_PER_PERIOD: u32 = 1;
const STATE_SYNC_RATE_PERIOD: std::time::Duration = std::time::Duration::from_secs(10);
/// VA-DAR gossip is unauthenticated ~4KB payloads with Ed25519 verify on
/// the apply path. Far below the general cap.
const MAX_VADAR_MESSAGES_PER_SECOND: u32 = 8;

/// Tracks connected peers and their metadata.
pub struct PeerManager {
    peers: HashMap<PeerId, PeerInfo>,
    max_validator_peers: usize,
    max_fullnode_peers: usize,
    /// Active validator idcoms, shared with the node, which rewrites the set
    /// on every validator set change. Peers whose announced idcom is in this
    /// set count as validator peers.
    known_validator_idcoms: Arc<RwLock<HashSet<[u8; 32]>>>,
    /// Optional region label per validator idcom.
    validator_regions: HashMap<[u8; 32], String>,
    /// Per-peer gossip rate limiting: (window start, message count in current window).
    gossip_rate_limits: HashMap<PeerId, (Instant, u32)>,
    /// Per-peer consensus-topic rate limiting (separate from gossip budget).
    consensus_rate_limits: HashMap<PeerId, (Instant, u32)>,
    /// Per-peer DirectVote request-response rate limiting.
    direct_vote_rate_limits: HashMap<PeerId, (Instant, u32)>,
    block_sync_rate_limits: HashMap<PeerId, (Instant, u32)>,
    tx_fetch_rate_limits: HashMap<PeerId, (Instant, u32)>,
    state_sync_rate_limits: HashMap<PeerId, (Instant, u32)>,
    vadar_rate_limits: HashMap<PeerId, (Instant, u32)>,
}

/// Information about a connected peer.
pub struct PeerInfo {
    /// When the peer connected.
    pub connected_at: Instant,
    /// Number of currently established connections for this peer.
    pub connections: usize,
    /// Number of messages received from this peer.
    pub messages_received: u64,
    /// The peer's advertised x25519 for transport E2EE.
    pub x25519: Option<String>,
    /// Optional chain identity commitment associated with the peer.
    pub idcom: Option<[u8; 32]>,
    /// Validator idcom this peer proved with that validator's consensus key
    /// (`validator_signature` of its identity announcement). Only this idcom
    /// classifies the peer as a validator; a wallet-signed idcom never does.
    pub validator_idcom: Option<[u8; 32]>,
    /// Remote multiaddr observed by libp2p for the active connection.
    pub remote_addr: String,
    /// Connection direction from the local node's perspective.
    pub direction: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerSnapshot {
    pub peer_id: String,
    pub remote_addr: String,
    pub direction: String,
    pub connected_secs: u64,
    pub messages_received: u64,
    /// True when this peer's idcom is in the known validator set.
    pub is_validator: bool,
}

impl PeerManager {
    pub fn new(
        max_validator_peers: usize,
        max_fullnode_peers: usize,
        known_validator_idcoms: Arc<RwLock<HashSet<[u8; 32]>>>,
    ) -> Self {
        Self {
            peers: HashMap::new(),
            max_validator_peers,
            max_fullnode_peers,
            known_validator_idcoms,
            validator_regions: HashMap::new(),
            gossip_rate_limits: HashMap::new(),
            consensus_rate_limits: HashMap::new(),
            direct_vote_rate_limits: HashMap::new(),
            block_sync_rate_limits: HashMap::new(),
            tx_fetch_rate_limits: HashMap::new(),
            state_sync_rate_limits: HashMap::new(),
            vadar_rate_limits: HashMap::new(),
        }
    }

    /// Total connection budget.
    pub fn max_peers(&self) -> usize {
        self.max_validator_peers
            .saturating_add(self.max_fullnode_peers)
    }

    /// Replace the shared known validator idcom set (tests stand in for the node).
    #[cfg(test)]
    pub fn set_known_validator_idcoms(&mut self, idcoms: HashSet<[u8; 32]>) {
        *self
            .known_validator_idcoms
            .write()
            .unwrap_or_else(PoisonError::into_inner) = idcoms;
    }

    /// Read guard on the shared known validator set. Callers drop it before
    /// taking it again, so a node writer waiting on the lock cannot deadlock.
    fn known_validator_idcoms(&self) -> RwLockReadGuard<'_, HashSet<[u8; 32]>> {
        self.known_validator_idcoms
            .read()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Optional region labels for overlay ring order.
    pub fn set_validator_regions(&mut self, regions: HashMap<[u8; 32], String>) {
        self.validator_regions = regions;
    }

    /// Whether `idcom` is currently treated as a validator identity.
    pub fn is_known_validator_idcom(&self, idcom: &[u8; 32]) -> bool {
        self.known_validator_idcoms().contains(idcom)
    }

    fn is_validator_info(&self, info: &PeerInfo) -> bool {
        info.validator_idcom
            .as_ref()
            .is_some_and(|id| self.known_validator_idcoms().contains(id))
    }

    /// Record a new peer connection.
    ///
    /// New peers are admitted against the fullnode budget until their
    /// identity announcement classifies them as a validator. This keeps
    /// validator slots reserved for peers that can participate in quorum.
    /// Admit a new peer connection.
    ///
    /// Returns `(admitted, evict_peer)`. New peers consume fullnode budget until
    /// identity classification. If that budget is full but validator slots remain,
    /// the oldest fullnode is preempted so a reconnecting validator can complete
    /// its identity handshake.
    pub fn on_connected(
        &mut self,
        peer_id: PeerId,
        num_established: u32,
        remote_addr: String,
        direction: String,
    ) -> (bool, Option<PeerId>) {
        if let Some(info) = self.peers.get_mut(&peer_id) {
            info.connections = (num_established as usize).max(1);
            info.remote_addr = remote_addr;
            info.direction = direction;
            return (true, None);
        }

        let mut evict = None;
        if self.fullnode_peer_count() >= self.max_fullnode_peers {
            // Preempt an existing fullnode when validator budget still has room.
            if self.validator_peer_count() < self.max_validator_peers {
                if let Some(victim) = self.oldest_fullnode_peer() {
                    self.peers.remove(&victim);
                    self.gossip_rate_limits.remove(&victim);
                    self.consensus_rate_limits.remove(&victim);
                    self.direct_vote_rate_limits.remove(&victim);
                    self.block_sync_rate_limits.remove(&victim);
                    self.tx_fetch_rate_limits.remove(&victim);
                    self.state_sync_rate_limits.remove(&victim);
                    self.vadar_rate_limits.remove(&victim);
                    evict = Some(victim);
                } else {
                    return (false, None);
                }
            } else {
                return (false, None);
            }
        }

        self.peers.insert(
            peer_id,
            PeerInfo {
                connected_at: Instant::now(),
                connections: (num_established as usize).max(1),
                messages_received: 0,
                x25519: None,
                idcom: None,
                validator_idcom: None,
                remote_addr,
                direction,
            },
        );
        (true, evict)
    }

    /// Oldest connected peer that is not classified as a validator.
    fn oldest_fullnode_peer(&self) -> Option<PeerId> {
        // Prefer the newest inbound peer: a flood of fresh inbound connections
        // then evicts itself instead of long-lived or dialed (bootstrap) peers.
        self.peers
            .iter()
            .filter(|(_, info)| !self.is_validator_info(info) && info.direction == "incoming")
            .max_by_key(|(_, info)| info.connected_at)
            .or_else(|| {
                self.peers
                    .iter()
                    .filter(|(_, info)| !self.is_validator_info(info))
                    .min_by_key(|(_, info)| info.connected_at)
            })
            .map(|(peer_id, _)| *peer_id)
    }

    /// Record a peer disconnection.
    pub fn on_disconnected(&mut self, peer_id: &PeerId, remaining_established: u32) {
        if remaining_established > 0 {
            if let Some(info) = self.peers.get_mut(peer_id) {
                info.connections = remaining_established as usize;
            }
            return;
        }

        self.peers.remove(peer_id);
        self.gossip_rate_limits.remove(peer_id);
        self.consensus_rate_limits.remove(peer_id);
        self.direct_vote_rate_limits.remove(peer_id);
        self.block_sync_rate_limits.remove(peer_id);
        self.tx_fetch_rate_limits.remove(peer_id);
        self.state_sync_rate_limits.remove(peer_id);
        self.vadar_rate_limits.remove(peer_id);
    }

    fn allow_within_window(
        table: &mut HashMap<PeerId, (Instant, u32)>,
        peer_id: &PeerId,
        max_per_second: u32,
    ) -> bool {
        Self::allow_within_period(
            table,
            peer_id,
            max_per_second,
            std::time::Duration::from_secs(1),
        )
    }

    fn allow_within_period(
        table: &mut HashMap<PeerId, (Instant, u32)>,
        peer_id: &PeerId,
        max_messages: u32,
        period: std::time::Duration,
    ) -> bool {
        let now = Instant::now();
        let entry = table.entry(*peer_id).or_insert((now, 0));
        if now.duration_since(entry.0) >= period {
            *entry = (now, 1);
            true
        } else {
            entry.1 = entry.1.saturating_add(1);
            entry.1 <= max_messages
        }
    }

    /// Record a gossipsub message from a peer against the **gossip** budget.
    ///
    /// Consensus DirectVote / request-response paths must not call this —
    /// use [`Self::on_consensus_message`] only for consensus-shaped gossip
    /// leftovers so those messages never consume the tx-gossip allowance.
    pub fn on_message(&mut self, peer_id: &PeerId) -> bool {
        if let Some(info) = self.peers.get_mut(peer_id) {
            info.messages_received += 1;
        }
        Self::allow_within_window(
            &mut self.gossip_rate_limits,
            peer_id,
            MAX_GOSSIP_MESSAGES_PER_SECOND,
        )
    }

    /// Record a consensus-topic gossip message. Separate from gossip budget
    /// so ~1500 tx/s from a peer cannot starve votes/certs on the same link.
    pub fn on_consensus_message(&mut self, peer_id: &PeerId) -> bool {
        if let Some(info) = self.peers.get_mut(peer_id) {
            info.messages_received += 1;
        }
        Self::allow_within_window(
            &mut self.consensus_rate_limits,
            peer_id,
            MAX_CONSENSUS_MESSAGES_PER_SECOND,
        )
    }

    /// Record an authenticated DirectVote request against its own budget.
    pub fn on_direct_vote(&mut self, peer_id: &PeerId) -> bool {
        if let Some(info) = self.peers.get_mut(peer_id) {
            info.messages_received += 1;
        }
        Self::allow_within_window(
            &mut self.direct_vote_rate_limits,
            peer_id,
            MAX_DIRECT_VOTES_PER_SECOND,
        )
    }

    pub fn on_block_sync_request(&mut self, peer_id: &PeerId) -> bool {
        Self::allow_within_window(
            &mut self.block_sync_rate_limits,
            peer_id,
            MAX_BLOCK_SYNC_REQUESTS_PER_SECOND,
        )
    }

    pub fn on_tx_fetch_request(&mut self, peer_id: &PeerId) -> bool {
        Self::allow_within_window(
            &mut self.tx_fetch_rate_limits,
            peer_id,
            MAX_TX_FETCH_REQUESTS_PER_SECOND,
        )
    }

    pub fn on_state_sync_request(&mut self, peer_id: &PeerId) -> bool {
        Self::allow_within_period(
            &mut self.state_sync_rate_limits,
            peer_id,
            MAX_STATE_SYNC_REQUESTS_PER_PERIOD,
            STATE_SYNC_RATE_PERIOD,
        )
    }

    /// Per-peer cap for `VadarReplication` / `VadarFetch` (unauthenticated topic).
    pub fn on_vadar_message(&mut self, peer_id: &PeerId) -> bool {
        Self::allow_within_window(
            &mut self.vadar_rate_limits,
            peer_id,
            MAX_VADAR_MESSAGES_PER_SECOND,
        )
    }

    /// Number of connected peers.
    pub fn peer_count(&self) -> usize {
        self.peers.len()
    }

    /// Connected peers whose idcom is in the known validator set.
    pub fn validator_peer_count(&self) -> usize {
        self.peers
            .values()
            .filter(|info| self.is_validator_info(info))
            .count()
    }

    /// Connected peers that are not classified as validators.
    pub fn fullnode_peer_count(&self) -> usize {
        self.peer_count()
            .saturating_sub(self.validator_peer_count())
    }

    /// Get all connected peer IDs.
    pub fn connected_peers(&self) -> Vec<PeerId> {
        self.peers.keys().copied().collect()
    }

    /// Connected peers classified as validators via idcom mapping.
    pub fn validator_peers(&self) -> Vec<PeerId> {
        self.peers
            .iter()
            .filter(|(_, info)| self.is_validator_info(info))
            .map(|(peer_id, _)| *peer_id)
            .collect()
    }

    /// Connected validator peers with their idcoms.
    pub fn validator_peer_idcoms(&self) -> Vec<(PeerId, [u8; 32])> {
        self.peers
            .iter()
            .filter(|(_, info)| self.is_validator_info(info))
            .filter_map(|(peer_id, info)| info.validator_idcom.map(|idcom| (*peer_id, idcom)))
            .collect()
    }

    /// Validator idcom a connected peer proved with its consensus key, if any.
    pub fn idcom_of(&self, peer_id: &PeerId) -> Option<[u8; 32]> {
        self.peers.get(peer_id).and_then(|info| info.validator_idcom)
    }

    /// Sorted known validator idcoms (overlay ring order; region-aware when set).
    pub fn known_validator_idcoms_sorted(&self) -> Vec<[u8; 32]> {
        let known = self.known_validator_idcoms();
        if self.validator_regions.is_empty() {
            return crate::vote_relay::sorted_idcoms(known.iter().copied());
        }
        crate::vote_relay::sorted_idcoms_with_regions(known.iter().map(
            |id| {
                (
                    *id,
                    self.validator_regions.get(id).cloned(),
                )
            },
        ))
    }

    /// Connected peer that proved validator `idcom`, if any.
    pub fn peer_id_of_idcom(&self, idcom: &[u8; 32]) -> Option<PeerId> {
        self.peers.iter().find_map(|(peer_id, info)| {
            (info.validator_idcom.as_ref() == Some(idcom)).then_some(*peer_id)
        })
    }

    /// Connected overlay first-hop peers for origin DirectVote from `local_idcom`.
    pub fn overlay_vote_fanout_peers(&self, local_idcom: [u8; 32]) -> Vec<PeerId> {
        crate::vote_relay::overlay_origin_idcoms(local_idcom, &self.known_validator_idcoms_sorted())
            .into_iter()
            .filter_map(|idcom| self.peer_id_of_idcom(&idcom))
            .collect()
    }

    /// Peers that should receive consensus fanout (certs / overlay fallback).
    ///
    /// Prefer validator peers when any are known+connected; otherwise fall
    /// back to all connected peers (devnet / pre-identity mesh). Unclassified
    /// peers are included only while fewer than two validators are classified,
    /// so identity lag cannot partition a cold mesh.
    pub fn consensus_fanout_peers(&self) -> Vec<PeerId> {
        let validators = self.validator_peers();
        if validators.is_empty() {
            return self.connected_peers();
        }
        // Two classified validators used to drop everyone else. On a 3-validator
        // network the third peer is often still finishing its identity handshake,
        // so the proposal never reaches it and the height cannot get 3 votes.
        let known_count = self.known_validator_idcoms().len();
        let missing_validator = known_count > self.validator_peer_count();
        if self.validator_peer_count() >= 2 && !missing_validator {
            return validators;
        }
        let mut out = validators;
        out.extend(self.unclassified_peers());
        out
    }

    /// Connected peers that have not announced an idcom yet.
    pub fn unclassified_peers(&self) -> Vec<PeerId> {
        self.peers
            .iter()
            .filter(|(_, info)| info.idcom.is_none())
            .map(|(peer_id, _)| *peer_id)
            .collect()
    }

    pub fn snapshots(&self) -> Vec<PeerSnapshot> {
        self.peers
            .iter()
            .map(|(peer_id, info)| PeerSnapshot {
                peer_id: peer_id.to_string(),
                remote_addr: info.remote_addr.clone(),
                direction: info.direction.clone(),
                connected_secs: info.connected_at.elapsed().as_secs(),
                messages_received: info.messages_received,
                is_validator: self.is_validator_info(info),
            })
            .collect()
    }

    /// Set peer's x25519 and optionally update its idcoms.
    /// When `idcom` is `None`, the existing idcom is left unchanged (used when announcement was not verified).
    /// `validator_idcom` is the idcom proven with the validator's consensus key; `None`
    /// leaves the existing proven idcom unchanged.
    /// An empty `x25519` (consensus-key-only validator announcement) leaves the existing x25519 unchanged.
    ///
    /// Returns `false` if classifying the peer as a validator would exceed
    /// `max_validator_peers` (caller should disconnect). Returns `true` otherwise.
    pub fn set_identity(
        &mut self,
        peer_id: &PeerId,
        x25519: String,
        idcom: Option<[u8; 32]>,
        validator_idcom: Option<[u8; 32]>,
    ) -> bool {
        let Some(info) = self.peers.get(peer_id) else {
            return true;
        };
        let was_validator = self.is_validator_info(info);
        let next_idcom = validator_idcom.or(info.validator_idcom);
        let would_be_validator = next_idcom
            .as_ref()
            .is_some_and(|id| self.known_validator_idcoms().contains(id));

        if would_be_validator && !was_validator {
            let other_validators = self.validator_peer_count();
            if other_validators >= self.max_validator_peers {
                // Still record x25519 for E2EE, but refuse the validator idcom.
                if let Some(info) = self.peers.get_mut(peer_id) {
                    if !x25519.is_empty() {
                        info.x25519 = Some(x25519);
                    }
                }
                return false;
            }
        }

        if let Some(info) = self.peers.get_mut(peer_id) {
            if !x25519.is_empty() {
                info.x25519 = Some(x25519);
            }
            if let Some(idcom) = idcom {
                info.idcom = Some(idcom);
            }
            if let Some(validator_idcom) = validator_idcom {
                info.validator_idcom = Some(validator_idcom);
            }
        }
        true
    }

    pub fn connected_peer_xidentities(&self) -> Vec<(PeerId, String)> {
        self.peers
            .iter()
            .filter_map(|(peer_id, info)| info.x25519.clone().map(|x25519| (*peer_id, x25519)))
            .collect()
    }

    /// Check if a peer is connected.
    pub fn is_connected(&self, peer_id: &PeerId) -> bool {
        self.peers.contains_key(peer_id)
    }
}

impl Default for PeerManager {
    fn default() -> Self {
        Self::new(
            DEFAULT_MAX_VALIDATOR_PEERS,
            DEFAULT_MAX_FULLNODE_PEERS,
            Arc::default(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peer() -> PeerId {
        PeerId::random()
    }

    #[test]
    fn vadar_per_peer_rate_limit_trips_after_cap() {
        let mut pm = PeerManager::new(8, 8, Arc::default());
        let a = peer();
        let b = peer();
        assert!(
            pm.on_connected(a, 1, "/ip4/127.0.0.1/tcp/1".into(), "incoming".into())
                .0
        );
        assert!(
            pm.on_connected(b, 1, "/ip4/127.0.0.1/tcp/2".into(), "incoming".into())
                .0
        );
        for _ in 0..MAX_VADAR_MESSAGES_PER_SECOND {
            assert!(pm.on_vadar_message(&a));
        }
        assert!(!pm.on_vadar_message(&a));
        assert!(pm.on_vadar_message(&b));
    }

    #[test]
    fn tx_fetch_per_peer_rate_limit_trips_after_cap() {
        let mut pm = PeerManager::new(8, 8, Arc::default());
        let (a, b) = (peer(), peer());
        for _ in 0..MAX_TX_FETCH_REQUESTS_PER_SECOND {
            assert!(pm.on_tx_fetch_request(&a));
        }
        assert!(!pm.on_tx_fetch_request(&a));
        assert!(pm.on_tx_fetch_request(&b));
    }

    /// A wallet-signed idcom recorded before the node admits that idcom as a
    /// validator must not classify the peer once the admission lands: only an
    /// idcom proven with the validator's consensus key does (squatting).
    #[test]
    fn wallet_idcom_never_classifies_a_peer_as_validator() {
        let mut pm = PeerManager::new(8, 8, Arc::default());
        let pending = [5u8; 32];
        let squatter = peer();
        let validator = peer();
        pm.on_connected(squatter, 1, "/ip4/127.0.0.1/tcp/1".into(), "incoming".into());
        pm.on_connected(validator, 1, "/ip4/127.0.0.1/tcp/2".into(), "incoming".into());
        assert!(pm.set_identity(&squatter, "xs".into(), Some(pending), None));
        pm.set_known_validator_idcoms(HashSet::from([pending]));
        assert_eq!(pm.validator_peer_count(), 0);
        assert_eq!(pm.idcom_of(&squatter), None);
        assert_eq!(pm.peer_id_of_idcom(&pending), None);
        assert!(pm.set_identity(&validator, String::new(), Some(pending), Some(pending)));
        assert_eq!(pm.validator_peers(), vec![validator]);
        assert_eq!(pm.peer_id_of_idcom(&pending), Some(validator));
    }

    #[test]
    fn classifies_validator_peers_by_idcom() {
        let mut pm = PeerManager::new(8, 4, Arc::default());
        let v_id = [1u8; 32];
        let other_id = [2u8; 32];
        pm.set_known_validator_idcoms(HashSet::from([v_id]));

        let validator = peer();
        let fullnode = peer();
        assert!(
            pm.on_connected(
                validator,
                1,
                "/ip4/127.0.0.1/tcp/1".into(),
                "incoming".into()
            )
            .0
        );
        assert!(
            pm.on_connected(
                fullnode,
                1,
                "/ip4/127.0.0.1/tcp/2".into(),
                "incoming".into()
            )
            .0
        );
        assert!(pm.set_identity(&validator, "xv".into(), Some(v_id), Some(v_id)));
        assert!(pm.set_identity(&fullnode, "xf".into(), Some(other_id), Some(other_id)));

        let validators = pm.validator_peers();
        assert_eq!(validators, vec![validator]);
        assert_eq!(pm.validator_peer_count(), 1);
        assert_eq!(pm.fullnode_peer_count(), 1);
        assert_eq!(pm.consensus_fanout_peers(), vec![validator]);
    }

    #[test]
    fn consensus_fanout_falls_back_when_no_validators_classified() {
        let mut pm = PeerManager::new(8, 4, Arc::default());
        pm.set_known_validator_idcoms(HashSet::from([[9u8; 32]]));
        let a = peer();
        let b = peer();
        assert!(
            pm.on_connected(a, 1, "/ip4/127.0.0.1/tcp/1".into(), "incoming".into())
                .0
        );
        assert!(
            pm.on_connected(b, 1, "/ip4/127.0.0.1/tcp/2".into(), "incoming".into())
                .0
        );
        // No identity yet → empty validator set → fanout to all connected.
        let mut fanout = pm.consensus_fanout_peers();
        fanout.sort();
        let mut expected = vec![a, b];
        expected.sort();
        assert_eq!(fanout, expected);
    }

    #[test]
    fn fullnode_budget_rejects_excess_unknown_peers() {
        // No validator slots remaining → cannot preempt; reject excess fullnodes.
        let mut pm = PeerManager::new(0, 1, Arc::default());
        let a = peer();
        let b = peer();
        assert!(
            pm.on_connected(a, 1, "/ip4/127.0.0.1/tcp/1".into(), "incoming".into())
                .0
        );
        assert!(
            !pm.on_connected(b, 1, "/ip4/127.0.0.1/tcp/2".into(), "incoming".into())
                .0
        );
        assert_eq!(pm.peer_count(), 1);
    }

    #[test]
    fn promoting_to_validator_respects_validator_budget() {
        let mut pm = PeerManager::new(1, 4, Arc::default());
        let v_id = [7u8; 32];
        let v2_id = [8u8; 32];
        pm.set_known_validator_idcoms(HashSet::from([v_id, v2_id]));
        let a = peer();
        let b = peer();
        assert!(
            pm.on_connected(a, 1, "/ip4/127.0.0.1/tcp/1".into(), "incoming".into())
                .0
        );
        assert!(
            pm.on_connected(b, 1, "/ip4/127.0.0.1/tcp/2".into(), "incoming".into())
                .0
        );
        assert!(pm.set_identity(&a, "xa".into(), Some(v_id), Some(v_id)));
        assert!(!pm.set_identity(&b, "xb".into(), Some(v2_id), Some(v2_id)));
        assert_eq!(pm.validator_peer_count(), 1);
    }

    #[test]
    fn gossip_and_consensus_rate_limits_are_independent() {
        let mut pm = PeerManager::new(8, 8, Arc::default());
        let a = peer();
        assert!(
            pm.on_connected(a, 1, "/ip4/127.0.0.1/tcp/1".into(), "incoming".into())
                .0
        );
        for _ in 0..MAX_GOSSIP_MESSAGES_PER_SECOND {
            assert!(pm.on_message(&a));
        }
        assert!(!pm.on_message(&a));
        // Exhausting gossip must not block consensus-budget messages.
        for _ in 0..MAX_CONSENSUS_MESSAGES_PER_SECOND {
            assert!(pm.on_consensus_message(&a));
        }
        assert!(!pm.on_consensus_message(&a));
    }

    #[test]
    fn fullnode_budget_preempts_oldest_when_validator_slots_remain() {
        let mut pm = PeerManager::new(8, 1, Arc::default());
        let a = peer();
        let b = peer();
        assert!(
            pm.on_connected(a, 1, "/ip4/127.0.0.1/tcp/1".into(), "incoming".into())
                .0
        );
        let (admitted, evict) =
            pm.on_connected(b, 1, "/ip4/127.0.0.1/tcp/2".into(), "incoming".into());
        assert!(admitted);
        assert_eq!(evict, Some(a));
        assert!(pm.connected_peers().contains(&b));
        assert!(!pm.connected_peers().contains(&a));
    }

    #[test]
    fn fullnode_preemption_prefers_newest_inbound_peer() {
        let mut pm = PeerManager::new(8, 2, Arc::default());
        let (a, b, c) = (peer(), peer(), peer());
        pm.on_connected(a, 1, "/ip4/127.0.0.1/tcp/1".into(), "outgoing".into());
        pm.on_connected(b, 1, "/ip4/127.0.0.1/tcp/2".into(), "incoming".into());
        let (admitted, evict) =
            pm.on_connected(c, 1, "/ip4/127.0.0.1/tcp/3".into(), "incoming".into());
        assert!(admitted);
        assert_eq!(evict, Some(b));
        assert!(pm.connected_peers().contains(&a));
    }

    #[test]
    fn consensus_fanout_includes_unclassified_alongside_validators() {
        let mut pm = PeerManager::new(8, 4, Arc::default());
        let v_id = [1u8; 32];
        pm.set_known_validator_idcoms(HashSet::from([v_id]));
        let validator = peer();
        let unknown = peer();
        assert!(
            pm.on_connected(
                validator,
                1,
                "/ip4/127.0.0.1/tcp/1".into(),
                "incoming".into()
            )
            .0
        );
        assert!(
            pm.on_connected(unknown, 1, "/ip4/127.0.0.1/tcp/2".into(), "incoming".into())
                .0
        );
        assert!(pm.set_identity(&validator, "xv".into(), Some(v_id), Some(v_id)));
        // unknown has no idcom yet; a single classified validator is a cold mesh.
        let mut fanout = pm.consensus_fanout_peers();
        fanout.sort();
        let mut expected = vec![validator, unknown];
        expected.sort();
        assert_eq!(fanout, expected);
    }

    #[test]
    fn consensus_fanout_drops_unclassified_when_mesh_is_warm() {
        let mut pm = PeerManager::new(8, 4, Arc::default());
        let v1 = [1u8; 32];
        let v2 = [2u8; 32];
        pm.set_known_validator_idcoms(HashSet::from([v1, v2]));
        let a = peer();
        let b = peer();
        let unknown = peer();
        assert!(
            pm.on_connected(a, 1, "/ip4/127.0.0.1/tcp/1".into(), "incoming".into())
                .0
        );
        assert!(
            pm.on_connected(b, 1, "/ip4/127.0.0.1/tcp/2".into(), "incoming".into())
                .0
        );
        assert!(
            pm.on_connected(unknown, 1, "/ip4/127.0.0.1/tcp/3".into(), "incoming".into())
                .0
        );
        assert!(pm.set_identity(&a, "xa".into(), Some(v1), Some(v1)));
        assert!(pm.set_identity(&b, "xb".into(), Some(v2), Some(v2)));
        let mut fanout = pm.consensus_fanout_peers();
        fanout.sort();
        let mut expected = vec![a, b];
        expected.sort();
        assert_eq!(fanout, expected);
        assert!(!fanout.contains(&unknown));
    }

    #[test]
    fn consensus_fanout_keeps_unclassified_while_a_validator_is_missing() {
        let mut pm = PeerManager::new(8, 4, Arc::default());
        let v1 = [1u8; 32];
        let v2 = [2u8; 32];
        let v3 = [3u8; 32];
        pm.set_known_validator_idcoms(HashSet::from([v1, v2, v3]));
        let a = peer();
        let b = peer();
        let pending = peer();
        assert!(
            pm.on_connected(a, 1, "/ip4/127.0.0.1/tcp/1".into(), "incoming".into())
                .0
        );
        assert!(
            pm.on_connected(b, 1, "/ip4/127.0.0.1/tcp/2".into(), "incoming".into())
                .0
        );
        assert!(
            pm.on_connected(pending, 1, "/ip4/127.0.0.1/tcp/3".into(), "incoming".into())
                .0
        );
        assert!(pm.set_identity(&a, "xa".into(), Some(v1), Some(v1)));
        assert!(pm.set_identity(&b, "xb".into(), Some(v2), Some(v2)));
        let mut fanout = pm.consensus_fanout_peers();
        fanout.sort();
        let mut expected = vec![a, b, pending];
        expected.sort();
        assert_eq!(fanout, expected);
    }

    #[test]
    fn overlay_vote_fanout_follows_sorted_idcom_ring() {
        let mut pm = PeerManager::new(8, 4, Arc::default());
        let local = [1u8; 32];
        let a_id = [2u8; 32];
        let b_id = [3u8; 32];
        pm.set_known_validator_idcoms(HashSet::from([local, a_id, b_id]));
        let a = peer();
        let b = peer();
        assert!(
            pm.on_connected(a, 1, "/ip4/127.0.0.1/tcp/1".into(), "incoming".into())
                .0
        );
        assert!(
            pm.on_connected(b, 1, "/ip4/127.0.0.1/tcp/2".into(), "incoming".into())
                .0
        );
        assert!(pm.set_identity(&a, "xa".into(), Some(a_id), Some(a_id)));
        assert!(pm.set_identity(&b, "xb".into(), Some(b_id), Some(b_id)));
        let mut fanout = pm.overlay_vote_fanout_peers(local);
        fanout.sort();
        let mut expected = vec![a, b];
        expected.sort();
        assert_eq!(fanout, expected);
    }

    #[test]
    fn gossip_budget_absorbs_outbound_tx_gossip() {
        let mut pm = PeerManager::new(8, 8, Arc::default());
        let a = peer();
        assert!(
            pm.on_connected(a, 1, "/ip4/127.0.0.1/tcp/1".into(), "incoming".into())
                .0
        );
        // Outbound send allows 300 tx per 200 ms, at most 1800 in one second; receive budget must be ≥ that.
        for _ in 0..1800 {
            assert!(pm.on_message(&a));
        }
        assert!(MAX_GOSSIP_MESSAGES_PER_SECOND >= 1800);
    }
}
