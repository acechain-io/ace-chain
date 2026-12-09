//! libp2p swarm and gossipsub networking service.
//!
//! `NetworkService` manages the libp2p swarm and communicates with the
//! rest of the node via tokio mpsc channels.

use std::collections::{HashMap, HashSet, VecDeque};
use std::io::Write;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use libp2p::autonat;
use libp2p::futures::StreamExt;
use libp2p::gossipsub::{
    self, IdentTopic, MessageAuthenticity, PeerScoreParams, PeerScoreThresholds, TopicScoreParams,
};
use libp2p::identify;
use libp2p::identity::Keypair;
use libp2p::kad::{self, store::MemoryStore};
use libp2p::mdns;
use libp2p::ping;
use libp2p::request_response::{self, ProtocolSupport};
use libp2p::swarm::dial_opts::{DialOpts, PeerCondition};
use libp2p::swarm::SwarmEvent;
use libp2p::{Multiaddr, PeerId, SwarmBuilder};
use tokio::sync::mpsc;
use tracing::{debug, info, warn};

use ace_runtime::crypto::sig_algo;
use ace_runtime::crypto::TaggedSignature;

use crate::behaviour::{AceBehaviour, AceBehaviourEvent};
use crate::config::{
    topic_name, validate_bootnodes, NetworkConfig, TOPIC_BLOCKS, TOPIC_COMMITTEE, TOPIC_FINALITY,
    TOPIC_IDENTITY, TOPIC_MEV_ACE, TOPIC_PRECOMMITS, TOPIC_PREVOTES, TOPIC_PROPOSALS,
    TOPIC_TAKEOVER, TOPIC_TRANSACTIONS, TOPIC_VADAR,
};
use crate::error::NetworkError;
use crate::messages::{
    identity_announcement_message, EncryptedNetworkEnvelope, IdentityAnnouncement, NetworkMessage,
    TxFetchFailure, ValidatorAnnounceKeys, MAX_MESSAGE_BYTES,
};
use crate::peer_manager::{PeerManager, PeerSnapshot};
use crate::sync_protocol::SYNC_PROTOCOL;
use crate::tx_fetch_protocol::TX_FETCH_PROTOCOL;

const MAX_PENDING_BLOCK_SYNC_CHANNELS: usize = 256;
/// A single peer must not monopolize the node-wide block-sync response pool.
const MAX_PENDING_BLOCK_SYNC_CHANNELS_PER_PEER: usize = 4;

/// Load a P2P identity keypair from disk, or generate a new one and persist it.
///
/// The keypair is stored using libp2p's protobuf encoding at `<data_dir>/p2p_identity.key`.
/// If no `data_dir` is configured, a fresh ephemeral keypair is generated each time.
fn write_private_key_file(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::fs::OpenOptions;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

        let mut file = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .mode(0o600)
            .open(path)?;
        file.write_all(bytes)?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
        Ok(())
    }

    #[cfg(not(unix))]
    {
        std::fs::write(path, bytes)
    }
}

fn load_or_generate_keypair(data_dir: Option<&std::path::Path>) -> Keypair {
    if let Some(dir) = data_dir {
        let key_path = dir.join("p2p_identity.key");
        // Try loading existing keypair
        if let Ok(bytes) = std::fs::read(&key_path) {
            match Keypair::from_protobuf_encoding(&bytes) {
                Ok(keypair) => {
                    info!("Loaded P2P identity from {}", key_path.display());
                    return keypair;
                }
                Err(e) => {
                    warn!(
                        error = %e,
                        path = %key_path.display(),
                        "Failed to decode saved P2P keypair — generating new one"
                    );
                }
            }
        }

        // Generate new keypair and persist
        let keypair = Keypair::generate_ed25519();
        if let Ok(encoded) = keypair.to_protobuf_encoding() {
            if let Err(e) = std::fs::create_dir_all(dir) {
                warn!(error = %e, "Failed to create data dir for P2P identity");
            } else if let Err(e) = write_private_key_file(&key_path, &encoded) {
                warn!(error = %e, path = %key_path.display(), "Failed to save P2P identity");
            } else {
                info!(
                    "Generated and saved new P2P identity to {}",
                    key_path.display()
                );
            }
        }
        keypair
    } else {
        info!("No data_dir configured — using ephemeral P2P identity");
        Keypair::generate_ed25519()
    }
}

pub fn persistent_local_peer_id(data_dir: Option<&std::path::Path>) -> Option<PeerId> {
    persistent_local_keypair(data_dir).map(|keypair| keypair.public().to_peer_id())
}

pub fn persistent_local_keypair(data_dir: Option<&std::path::Path>) -> Option<Keypair> {
    data_dir.map(|dir| load_or_generate_keypair(Some(dir)))
}

fn route_inbound_message(
    consensus_tx: &Option<mpsc::Sender<NetworkMessage>>,
    inbound_tx: &mpsc::Sender<NetworkMessage>,
    pending_consensus: &mut PendingConsensusQueue,
    msg: NetworkMessage,
) {
    if msg.is_consensus() {
        if let Some(tx) = consensus_tx {
            match tx.try_send(msg) {
                Ok(()) => {}
                Err(tokio::sync::mpsc::error::TrySendError::Full(msg)) => {
                    push_pending_consensus(pending_consensus, msg);
                }
                Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {
                    debug!("Dropping consensus message: receiver closed");
                }
            }
        } else if let Err(e) = inbound_tx.try_send(msg) {
            debug!(%e, "Dropping consensus message on fallback inbound queue");
        }
        return;
    }

    if let Err(e) = inbound_tx.try_send(msg) {
        debug!(%e, "Dropping non-consensus inbound message: queue full");
    }
}

/// Bound on the spillover queue used when `consensus_tx` is full.
///
/// Drop policy (oldest-first among non-critical): prefer dropping
/// `TxFetchResponse` / `TxFetchFailure` / `MevAce` before votes, proposals,
/// or certificates. Votes and certs are retained so quorum formation is not
/// starved by compact-reconstruction traffic.
const PENDING_CONSENSUS_MAX: usize = 4_096;
const PENDING_CONSENSUS_PRIORITIES: usize = 6;
const PENDING_CONSENSUS_WEIGHTS: [usize; PENDING_CONSENSUS_PRIORITIES] = [8, 4, 4, 2, 1, 1];

/// Bounded per-priority spillover queues. Admission, eviction and dequeue are
/// all O(1) in the fixed number of priorities, avoiding a full 4,096-entry
/// scan and middle `VecDeque::remove` for every message during overload.
#[derive(Default)]
struct PendingConsensusQueue {
    queues: [VecDeque<NetworkMessage>; PENDING_CONSENSUS_PRIORITIES],
    len: usize,
    schedule_priority: usize,
    schedule_remaining: usize,
}

impl PendingConsensusQueue {
    fn len(&self) -> usize {
        self.len
    }

    fn push_back(&mut self, msg: NetworkMessage) {
        let priority = pending_consensus_priority(&msg) as usize;
        self.queues[priority].push_back(msg);
        self.len += 1;
    }

    fn push_front(&mut self, msg: NetworkMessage) {
        let priority = pending_consensus_priority(&msg) as usize;
        self.queues[priority].push_front(msg);
        self.len += 1;
    }

    fn pop_front(&mut self) -> Option<NetworkMessage> {
        if self.len == 0 {
            return None;
        }
        // Weighted round-robin keeps votes favored without allowing a
        // continuously non-empty vote queue to starve proposals or
        // certificates. Empty classes are skipped in O(priority-count).
        for _ in 0..PENDING_CONSENSUS_PRIORITIES * 2 {
            if self.schedule_remaining == 0 {
                self.schedule_remaining = PENDING_CONSENSUS_WEIGHTS[self.schedule_priority];
            }
            if let Some(msg) = self.queues[self.schedule_priority].pop_front() {
                self.len -= 1;
                self.schedule_remaining -= 1;
                if self.schedule_remaining == 0 {
                    self.schedule_priority =
                        (self.schedule_priority + 1) % PENDING_CONSENSUS_PRIORITIES;
                }
                return Some(msg);
            }
            self.schedule_priority = (self.schedule_priority + 1) % PENDING_CONSENSUS_PRIORITIES;
            self.schedule_remaining = 0;
        }
        debug_assert_eq!(self.len, 0, "pending consensus queue length drifted");
        None
    }

    fn pop_lowest_priority(&mut self) -> Option<NetworkMessage> {
        for queue in self.queues.iter_mut().rev() {
            if let Some(msg) = queue.pop_front() {
                self.len -= 1;
                return Some(msg);
            }
        }
        None
    }

    #[cfg(test)]
    fn iter(&self) -> impl Iterator<Item = &NetworkMessage> {
        self.queues.iter().flat_map(|queue| queue.iter())
    }
}

/// Upper bound for one gossiped transaction message.
const MAX_TX_GOSSIP_BYTES: usize = ace_runtime::config::MAX_NATIVE_TX_WIRE_BYTES + 4096;

/// Request-response and internal variants are never published on gossipsub;
/// a gossiped copy is forged.
fn gossip_deliverable(msg: &NetworkMessage) -> bool {
    !matches!(
        msg,
        NetworkMessage::TxFetchResponse(_)
            | NetworkMessage::TxFetchFailure(_)
            | NetworkMessage::DialPeer { .. }
            | NetworkMessage::BlockSyncRequest(_)
            | NetworkMessage::BlockSyncResponse(_)
            | NetworkMessage::StateSyncRequest(_)
            | NetworkMessage::StateSyncResponse(_)
    )
}

fn pending_consensus_priority(msg: &NetworkMessage) -> u8 {
    match msg {
        NetworkMessage::Prevote(_) | NetworkMessage::Precommit(_) => 0,
        NetworkMessage::Proposal(_) | NetworkMessage::CompactProposal(_) => 1,
        NetworkMessage::CommitCertificate(_) | NetworkMessage::PolCertificate(_) => 2,
        NetworkMessage::TxFetchResponse(_) | NetworkMessage::TxFetchFailure(_) => 4,
        NetworkMessage::MevAce(_) => 3,
        _ => 5,
    }
}

fn push_pending_consensus(pending: &mut PendingConsensusQueue, msg: NetworkMessage) {
    if pending.len() < PENDING_CONSENSUS_MAX {
        pending.push_back(msg);
        return;
    }
    let incoming_pri = pending_consensus_priority(&msg) as usize;
    let victim_pri = pending
        .queues
        .iter()
        .rposition(|queue| !queue.is_empty())
        .unwrap_or(0);
    if incoming_pri <= victim_pri {
        if let Some(dropped) = pending.pop_lowest_priority() {
            warn!(
                dropped = ?dropped.topic(),
                incoming = ?msg.topic(),
                pending = pending.len(),
                "pending_consensus full: dropped oldest non-critical"
            );
        }
        pending.push_back(msg);
    } else {
        warn!(
            dropped = ?msg.topic(),
            pending = pending.len(),
            "pending_consensus full: rejected incoming non-critical"
        );
    }
}

/// Partition a block-sync request across up to `max_peers` connected peers.
///
/// Each peer gets a disjoint `[start, start+limit)` height range. One extra
/// "backup" peer (when available) is assigned the same range as peer 0 with
/// a delayed start handled by the caller via timeout/retry.
pub fn partition_block_sync_ranges(
    start_slot: u64,
    total_limit: u16,
    peer_count: usize,
    max_peers: usize,
) -> Vec<(
    usize, /*peer_index*/
    u64,   /*start*/
    u16,   /*limit*/
)> {
    if peer_count == 0 || total_limit == 0 {
        return Vec::new();
    }
    let n = peer_count.min(max_peers).max(1);
    let per = (total_limit as usize).div_ceil(n).max(1) as u16;
    let mut out = Vec::with_capacity(n);
    let mut offset = 0u16;
    for i in 0..n {
        if offset >= total_limit {
            break;
        }
        let rem = total_limit - offset;
        let lim = per.min(rem);
        out.push((i, start_slot.saturating_add(u64::from(offset)), lim));
        offset = offset.saturating_add(lim);
    }
    out
}

/// Votes and proposals use the √V overlay; certificates keep full validator fanout.
fn uses_vote_overlay(msg: &crate::consensus_votes_protocol::DirectVote) -> bool {
    use crate::consensus_votes_protocol::DirectVote;
    matches!(
        msg,
        DirectVote::Prevote(_)
            | DirectVote::Precommit(_)
            | DirectVote::Proposal(_)
            | DirectVote::CompactProposal(_)
    )
}

/// Dial bootstrap peers that are currently disconnected, at most one in-flight
/// dial per peer. Addresses without a `/p2p/` id are only retried when no
/// peer is connected at all.
fn redial_bootstrap_peers(
    swarm: &mut libp2p::Swarm<AceBehaviour>,
    bootstrap_addrs: &[Multiaddr],
    peer_manager: &PeerManager,
) {
    let mut by_peer: HashMap<PeerId, Vec<Multiaddr>> = HashMap::new();
    let mut anonymous = Vec::new();
    for addr in bootstrap_addrs {
        let peer = addr.iter().find_map(|p| match p {
            libp2p::multiaddr::Protocol::P2p(peer) => Some(peer),
            _ => None,
        });
        match peer {
            Some(peer) => by_peer.entry(peer).or_default().push(addr.clone()),
            None => anonymous.push(addr.clone()),
        }
    }
    for (peer, addrs) in by_peer {
        if swarm.is_connected(&peer) || peer_manager.is_connected(&peer) {
            continue;
        }
        let opts = DialOpts::peer_id(peer)
            .addresses(addrs)
            .condition(PeerCondition::DisconnectedAndNotDialing)
            .build();
        let _ = swarm.dial(opts);
    }
    if peer_manager.peer_count() == 0 {
        for addr in anonymous {
            let _ = swarm.dial(addr);
        }
    }
}

/// Origin DirectVote destinations: overlay first-hop when the local mesh is
/// warm enough, otherwise the existing consensus fanout.
fn origin_direct_vote_peers(
    peer_manager: &PeerManager,
    local_idcom: Option<[u8; 32]>,
    msg: &crate::consensus_votes_protocol::DirectVote,
) -> Vec<PeerId> {
    if !uses_vote_overlay(msg) {
        return peer_manager.consensus_fanout_peers();
    }
    let Some(local) = local_idcom else {
        return peer_manager.consensus_fanout_peers();
    };
    let overlay = peer_manager.overlay_vote_fanout_peers(local);
    let degree =
        crate::vote_relay::overlay_degree(peer_manager.known_validator_idcoms_sorted().len());
    // Half a first-hop is not enough: with 3 validators, one identified peer
    // satisfies degree/2 and the other connected validator never gets the vote.
    if degree > 0 && overlay.len() >= degree {
        overlay
    } else {
        peer_manager.consensus_fanout_peers()
    }
}

/// Encrypted-lane committees by block height: for each height whose
/// decryption responses this node takes, the members' ML-DSA-44 keys (the
/// validators' consensus keys) in committee position order, position `p` at
/// index `p - 1`. The node keeps it equal to the lane's committed committee
/// and the committee in force for the next block; gossip acceptance verifies
/// every `DecryptionResponse` against the entry for its height. Empty when the
/// encrypted lane is off.
pub type ResponseCommittees =
    Arc<std::sync::RwLock<HashMap<u64, Vec<ace_runtime::crypto::TaggedPubkey>>>>;

/// Upper bound for one identity announcement (JSON with at most a validator
/// set's worth of neighbour idcoms).
const MAX_IDENTITY_GOSSIP_BYTES: usize = 64 * 1024;

/// Upper bound for one takeover envelope: a single `IdentityTakeover`, whose
/// largest credential is an SLH-DSA-SHA2-128s signature (7,856 bytes), plus
/// the per-recipient encryption and peer ids.
const MAX_TAKEOVER_GOSSIP_BYTES: usize = 16 * 1024;

/// How far an identity announcement's timestamp may be from the local clock.
const IDENTITY_ANNOUNCEMENT_MAX_AGE_MS: u64 = 300_000;

/// Inputs of the gossip application checks that do not change per message.
struct GossipCheck<'a> {
    chain_id: u32,
    announce_keys: &'a std::sync::RwLock<ValidatorAnnounceKeys>,
    response_committees: &'a std::sync::RwLock<HashMap<u64, Vec<ace_runtime::crypto::TaggedPubkey>>>,
    local_peer_id: PeerId,
    local_identity: Option<&'a ace_identity::LoadedIdentity>,
}

/// A verified identity announcement, attributed to its gossip publisher.
struct IdentityUpdate {
    publisher: PeerId,
    x25519: String,
    /// The announced idcom, signed by the wallet key or proven below.
    idcom: Option<[u8; 32]>,
    /// The idcom proven with that validator's consensus key.
    validator_idcom: Option<[u8; 32]>,
    validator_neighbors: Vec<[u8; 32]>,
}

/// What an accepted gossipsub message delivers locally.
enum GossipDelivery {
    Identity(IdentityUpdate),
    Message(NetworkMessage),
    /// An encrypted envelope for another peer: forwarded, nothing delivered.
    RelayOnly,
}

/// Gossipsub message id: SHA-256 of the topic and the payload. The default id
/// (publisher and sequence number) let anyone republish a signed vote under a
/// fresh sequence number and have every peer take it as a new message.
fn gossip_message_id(message: &gossipsub::Message) -> gossipsub::MessageId {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(message.topic.as_str().as_bytes());
    hasher.update(&message.data);
    gossipsub::MessageId::from(hasher.finalize().to_vec())
}

fn topic_hash(chain_id: u32, base: &str) -> gossipsub::TopicHash {
    IdentTopic::new(topic_name(chain_id, base)).hash()
}

/// Application checks of a received gossipsub message, all run before the
/// validation result is reported (validation mode is on, so gossipsub
/// forwards nothing before that). `Err` is the result to report: `Reject`
/// for a message that is invalid in itself (it is not forwarded and counts
/// against the propagating peer's score), `Ignore` for one that is valid but
/// not wanted now (untracked or rate-limited peer, unknown signer, stale
/// announcement), which is dropped without a penalty. `Ok` is accepted and
/// forwarded, with what it delivers locally.
fn check_gossip_message(
    check: &GossipCheck<'_>,
    peer_manager: &mut PeerManager,
    propagation_source: &PeerId,
    message: &gossipsub::Message,
) -> Result<GossipDelivery, gossipsub::MessageAcceptance> {
    use gossipsub::MessageAcceptance::{Ignore, Reject};
    let chain_id = check.chain_id;
    if !peer_manager.is_connected(propagation_source) {
        return Err(Ignore);
    }
    if message.topic == topic_hash(chain_id, TOPIC_IDENTITY) {
        if message.data.len() > MAX_IDENTITY_GOSSIP_BYTES {
            return Err(Reject);
        }
        if !peer_manager.on_message(propagation_source) {
            return Err(Ignore);
        }
        let keys = check
            .announce_keys
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        return check_identity_announcement(
            &keys,
            &check.local_peer_id,
            message.source.as_ref(),
            &message.data,
            now_ms,
        )
        .map(GossipDelivery::Identity);
    }
    // The transaction topic never carries more than one tx.
    if message.topic == topic_hash(chain_id, TOPIC_TRANSACTIONS)
        && message.data.len() > MAX_TX_GOSSIP_BYTES
    {
        return Err(Reject);
    }
    // The takeover topic never carries more than one takeover envelope.
    if message.topic == topic_hash(chain_id, TOPIC_TAKEOVER)
        && message.data.len() > MAX_TAKEOVER_GOSSIP_BYTES
    {
        return Err(Reject);
    }
    // Private messages travel as per-recipient envelopes on their own topic.
    let msg = match (message.topic == topic_hash(chain_id, TOPIC_TAKEOVER))
        .then(|| EncryptedNetworkEnvelope::from_bytes(&message.data).ok())
        .flatten()
    {
        Some(envelope) => {
            if envelope.recipient_peer_id != check.local_peer_id.to_string() {
                return if peer_manager.on_message(propagation_source) {
                    Ok(GossipDelivery::RelayOnly)
                } else {
                    Err(Ignore)
                };
            }
            let Some(identity) = check.local_identity else {
                return Err(Ignore);
            };
            let plaintext = identity.decrypt_payload(&envelope.payload).map_err(|_| Reject)?;
            NetworkMessage::from_bytes(&plaintext).map_err(|_| Reject)?
        }
        None => NetworkMessage::from_bytes(&message.data).map_err(|_| Reject)?,
    };
    if !gossip_deliverable(&msg) || message.topic != topic_hash(chain_id, msg.topic()) {
        return Err(Reject);
    }
    let allowed = if matches!(
        msg,
        NetworkMessage::VadarReplication { .. } | NetworkMessage::VadarFetch { .. }
    ) {
        peer_manager.on_vadar_message(propagation_source)
    } else if msg.is_consensus() {
        peer_manager.on_consensus_message(propagation_source)
    } else {
        peer_manager.on_message(propagation_source)
    };
    if !allowed {
        return Err(Ignore);
    }
    let keys = check
        .announce_keys
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let verdict = match &msg {
        NetworkMessage::Prevote(v) => signer_acceptance(
            &keys,
            &v.voter,
            &crate::messages::prevote_sign_message(v.height, v.round, &v.block_hash, &v.voter, v.chain_id),
            &v.signature,
        ),
        NetworkMessage::Precommit(v) => signer_acceptance(
            &keys,
            &v.voter,
            &crate::messages::precommit_sign_message(v.height, v.round, &v.block_hash, &v.voter, v.chain_id),
            &v.signature,
        ),
        NetworkMessage::CommitCertificate(cert) => commit_certificate_acceptance(&keys, chain_id, cert),
        NetworkMessage::PolCertificate(cert) => pol_certificate_acceptance(&keys, chain_id, cert),
        NetworkMessage::MevAce(crate::messages::MevAceNetworkMessage::DecryptionResponse(response)) => {
            let committees = check
                .response_committees
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            decryption_response_acceptance(&committees, chain_id, response)
        }
        _ => Ok(()),
    };
    verdict.map(|()| GossipDelivery::Message(msg))
}

/// A message signed by validator `signer`: `Ignore` for a signer missing from
/// `keys` (peers can briefly differ on the newest admission), `Reject` for a
/// bad signature.
fn signer_acceptance(
    keys: &ValidatorAnnounceKeys,
    signer: &[u8; 32],
    sign_message: &[u8],
    signature: &TaggedSignature,
) -> Result<(), gossipsub::MessageAcceptance> {
    match keys.pubkeys.get(signer) {
        None => Err(gossipsub::MessageAcceptance::Ignore),
        Some(pubkey) if sig_algo::verify_signature(pubkey, sign_message, signature) => Ok(()),
        Some(_) => Err(gossipsub::MessageAcceptance::Reject),
    }
}

/// A gossiped commit certificate carries at most one precommit per known
/// validator, each naming the certificate's height, round, block and chain,
/// from a distinct voter and validly signed by that voter's consensus key.
/// The stake-weighted quorum is the node's check: the P2P table carries no
/// stakes. A forged precommit is rejected, so it never reaches consensus.
fn commit_certificate_acceptance(
    keys: &ValidatorAnnounceKeys,
    chain_id: u32,
    cert: &crate::messages::CommitCertificate,
) -> Result<(), gossipsub::MessageAcceptance> {
    use gossipsub::MessageAcceptance::Reject;
    if cert.chain_id != chain_id
        || cert.precommits.is_empty()
        || cert.precommits.len() > keys.pubkeys.len()
    {
        return Err(Reject);
    }
    let mut voters = HashSet::with_capacity(cert.precommits.len());
    for precommit in &cert.precommits {
        if precommit.height != cert.height
            || precommit.round != cert.round
            || precommit.block_hash != cert.block_hash
            || precommit.chain_id != cert.chain_id
            || !voters.insert(precommit.voter)
        {
            return Err(Reject);
        }
    }
    for precommit in &cert.precommits {
        signer_acceptance(
            keys,
            &precommit.voter,
            &crate::messages::precommit_sign_message(
                precommit.height,
                precommit.round,
                &precommit.block_hash,
                &precommit.voter,
                precommit.chain_id,
            ),
            &precommit.signature,
        )?;
    }
    Ok(())
}

/// A gossiped proof-of-lock certificate is checked as a commit certificate
/// is, over its prevotes: at most one per known validator, each naming the
/// certificate's height, round, block and chain, from a distinct voter and
/// validly signed by that voter's consensus key. The stake-weighted quorum
/// is the node's check.
fn pol_certificate_acceptance(
    keys: &ValidatorAnnounceKeys,
    chain_id: u32,
    cert: &crate::messages::PolCertificate,
) -> Result<(), gossipsub::MessageAcceptance> {
    use gossipsub::MessageAcceptance::Reject;
    if cert.chain_id != chain_id
        || cert.prevotes.is_empty()
        || cert.prevotes.len() > keys.pubkeys.len()
    {
        return Err(Reject);
    }
    let mut voters = HashSet::with_capacity(cert.prevotes.len());
    for prevote in &cert.prevotes {
        if prevote.height != cert.height
            || prevote.round != cert.round
            || prevote.block_hash != cert.block_hash
            || prevote.chain_id != cert.chain_id
            || !voters.insert(prevote.voter)
        {
            return Err(Reject);
        }
    }
    for prevote in &cert.prevotes {
        signer_acceptance(
            keys,
            &prevote.voter,
            &crate::messages::prevote_sign_message(
                prevote.height,
                prevote.round,
                &prevote.block_hash,
                &prevote.voter,
                prevote.chain_id,
            ),
            &prevote.signature,
        )?;
    }
    Ok(())
}

/// A decryption response is signed by the member at its position of the
/// committee for its height in `committees`. `Ignore` for a height without a
/// committee there (the lane takes no response for it), `Reject` for a wrong
/// chain, a position outside the committee or a bad signature.
fn decryption_response_acceptance(
    committees: &HashMap<u64, Vec<ace_runtime::crypto::TaggedPubkey>>,
    chain_id: u32,
    response: &ace_runtime::types::block::DecryptionResponse,
) -> Result<(), gossipsub::MessageAcceptance> {
    use gossipsub::MessageAcceptance::{Ignore, Reject};
    if response.chain_id != chain_id {
        return Err(Reject);
    }
    let committee = committees.get(&response.height).ok_or(Ignore)?;
    let member = usize::from(response.position)
        .checked_sub(1)
        .and_then(|index| committee.get(index))
        .ok_or(Reject)?;
    let signature = TaggedSignature {
        algorithm: member.algorithm,
        bytes: response.signature.as_bytes().to_vec(),
    };
    if sig_algo::verify_signature(member, &response.signing_message(), &signature) {
        Ok(())
    } else {
        Err(Reject)
    }
}

/// Identity announcement checks. The announcement is attributed to the signed
/// gossip publisher, never to the neighbour that relayed it, and must be bound
/// to that publisher. A wallet-signed announcement records its x25519 and
/// idcom; the idcom classifies the peer as a validator only when
/// `validator_signature` verifies with that validator's consensus key in
/// `keys`. An announcement without a wallet signature is a validator's
/// consensus-key-only announcement and needs that proof.
fn check_identity_announcement(
    keys: &ValidatorAnnounceKeys,
    local_peer_id: &PeerId,
    source: Option<&PeerId>,
    data: &[u8],
    now_ms: u64,
) -> Result<IdentityUpdate, gossipsub::MessageAcceptance> {
    use gossipsub::MessageAcceptance::{Ignore, Reject};
    let announcement = IdentityAnnouncement::from_bytes(data).map_err(|_| Reject)?;
    let publisher = *source.ok_or(Reject)?;
    if publisher == *local_peer_id {
        return Err(Ignore);
    }
    if announcement.timestamp_ms > now_ms.saturating_add(IDENTITY_ANNOUNCEMENT_MAX_AGE_MS)
        || announcement.timestamp_ms.saturating_add(IDENTITY_ANNOUNCEMENT_MAX_AGE_MS) < now_ms
    {
        return Err(Ignore);
    }
    let publisher_str = publisher.to_string();
    if announcement
        .peer_id
        .as_deref()
        .is_some_and(|claimed| claimed != publisher_str)
    {
        return Err(Reject);
    }
    let idcom = announcement.idcom.ok_or(Reject)?;
    let message = identity_announcement_message(
        announcement.peer_id.as_deref(),
        &announcement.x25519,
        &idcom,
        announcement.timestamp_ms,
    );
    let wallet_signed = match (&announcement.auth_pubkey, &announcement.signature) {
        (Some(pubkey), Some(sig_bytes)) => {
            let signature = TaggedSignature {
                algorithm: pubkey.algorithm,
                bytes: sig_bytes.clone(),
            };
            if !sig_algo::verify_signature(pubkey, &message, &signature) {
                return Err(Reject);
            }
            true
        }
        (None, None) if announcement.x25519.is_empty() => false,
        _ => return Err(Reject),
    };
    let proof = match (&announcement.peer_id, &announcement.validator_signature) {
        (Some(_), Some(sig_bytes)) => keys.pubkeys.get(&idcom).map(|pubkey| {
            sig_algo::verify_signature(
                pubkey,
                &message,
                &TaggedSignature {
                    algorithm: pubkey.algorithm,
                    bytes: sig_bytes.clone(),
                },
            )
        }),
        _ => Some(false),
    };
    let validator_idcom = match proof {
        Some(true) => Some(idcom),
        // The consensus-key-only announcement has no other authentication.
        None if !wallet_signed => return Err(Ignore),
        Some(false) if !wallet_signed => return Err(Reject),
        _ => None,
    };
    Ok(IdentityUpdate {
        publisher,
        x25519: announcement.x25519,
        idcom: Some(idcom),
        validator_idcom,
        validator_neighbors: announcement.validator_neighbors,
    })
}

/// Peer to ask for the missing transactions of a directly delivered compact proposal: its proposer, or the peer that
/// relayed it when the proposer is not connected. The proposer field is not checked here; the node checks it and the
/// proposal's signature before it fetches anything.
fn tx_fetch_source(peers: &PeerManager, proposer: &[u8; 32], delivered_by: PeerId) -> PeerId {
    peers.peer_id_of_idcom(proposer).unwrap_or(delivered_by)
}

/// Forward a first-seen, signature-checked vote or proposal from its origin to
/// overlay second-hop neighbours and any missing validator links (see
/// [`crate::vote_relay`]).
fn relay_consensus_message(
    relay: &mut crate::vote_relay::VoteRelay,
    peer_manager: &PeerManager,
    announce_keys: &std::sync::RwLock<ValidatorAnnounceKeys>,
    swarm: &mut libp2p::Swarm<AceBehaviour>,
    local: [u8; 32],
    from_peer: PeerId,
    msg: &NetworkMessage,
) {
    use crate::consensus_votes_protocol::DirectVote;
    use crate::vote_relay::RelayKind;
    if !peer_manager.is_known_validator_idcom(&local) {
        return;
    }
    let (kind, height, round, origin, block_hash, chain_id, signature) = match msg {
        NetworkMessage::Prevote(v) => (
            RelayKind::Prevote,
            v.height,
            v.round,
            v.voter,
            v.block_hash,
            v.chain_id,
            &v.signature,
        ),
        NetworkMessage::Precommit(v) => (
            RelayKind::Precommit,
            v.height,
            v.round,
            v.voter,
            v.block_hash,
            v.chain_id,
            &v.signature,
        ),
        NetworkMessage::CompactProposal(p) => (
            RelayKind::Proposal,
            p.height,
            p.round,
            p.proposer,
            p.header.hash(),
            p.chain_id,
            &p.signature,
        ),
        NetworkMessage::Proposal(p) => (
            RelayKind::Proposal,
            p.height,
            p.round,
            p.proposer,
            p.block.hash(),
            p.chain_id,
            &p.signature,
        ),
        _ => return,
    };
    let validators = peer_manager.validator_peer_idcoms();
    let idcoms: Vec<[u8; 32]> = validators.iter().map(|(_, idcom)| *idcom).collect();
    let key = (kind, height, round, origin, block_hash);
    if !relay.is_fresh(&key) {
        return;
    }
    // Relays spend our bandwidth on another validator's behalf: only forward
    // what verifies against that validator's consensus key.
    let sign_message = match msg {
        NetworkMessage::Prevote(_) => {
            crate::messages::prevote_sign_message(height, round, &block_hash, &origin, chain_id)
        }
        NetworkMessage::Precommit(_) => {
            crate::messages::precommit_sign_message(height, round, &block_hash, &origin, chain_id)
        }
        NetworkMessage::CompactProposal(p) => crate::messages::proposal_sign_message(
            height,
            round,
            &block_hash,
            &origin,
            chain_id,
            p.valid_round,
            &p.tx_hashes,
        ),
        NetworkMessage::Proposal(p) => crate::messages::proposal_sign_message(
            height,
            round,
            &block_hash,
            &origin,
            chain_id,
            p.valid_round,
            &p.block.transactions.iter().map(|tx| tx.tx_hash()).collect::<Vec<_>>(),
        ),
        _ => return,
    };
    let verified = announce_keys.read().ok().is_some_and(|keys| {
        keys.pubkeys
            .get(&origin)
            .is_some_and(|pubkey| sig_algo::verify_signature(pubkey, &sign_message, signature))
    });
    if !verified {
        debug!(peer = %from_peer, "Not relaying consensus message with unverifiable signature");
        return;
    }
    // Only a verified message may advance the relay's height window.
    if !relay.mark_seen(key) {
        return;
    }
    let from_idcom = peer_manager.idcom_of(&from_peer);
    let missing = relay.missing_link_targets(origin, local, from_idcom, &idcoms);
    let overlay = if from_idcom == Some(origin) {
        crate::vote_relay::overlay_relay_idcoms(
            local,
            origin,
            &peer_manager.known_validator_idcoms_sorted(),
        )
    } else {
        Vec::new()
    };
    if missing.is_empty() && overlay.is_empty() {
        return;
    }
    let direct = match msg {
        NetworkMessage::Prevote(v) => DirectVote::Prevote(v.clone()),
        NetworkMessage::Precommit(v) => DirectVote::Precommit(v.clone()),
        NetworkMessage::CompactProposal(p) => DirectVote::CompactProposal(p.clone()),
        NetworkMessage::Proposal(p) => DirectVote::Proposal(p.clone()),
        _ => return,
    };
    let Ok(direct) = crate::consensus_votes_protocol::DirectVoteFrame::encode(&direct) else {
        return;
    };
    let mut send_peers: HashSet<PeerId> = HashSet::new();
    for index in missing {
        send_peers.insert(validators[index].0);
    }
    for idcom in overlay {
        if let Some(peer) = peer_manager.peer_id_of_idcom(&idcom) {
            if peer != from_peer {
                send_peers.insert(peer);
            }
        }
    }
    for target_peer in send_peers {
        swarm
            .behaviour_mut()
            .consensus_votes
            .send_request(&target_peer, direct.clone());
    }
}

fn flush_pending_consensus(
    consensus_tx: &Option<mpsc::Sender<NetworkMessage>>,
    inbound_tx: &mpsc::Sender<NetworkMessage>,
    pending_consensus: &mut PendingConsensusQueue,
) {
    loop {
        let Some(msg) = pending_consensus.pop_front() else {
            break;
        };
        if let Some(tx) = consensus_tx {
            match tx.try_send(msg) {
                Ok(()) => {}
                Err(tokio::sync::mpsc::error::TrySendError::Full(msg)) => {
                    pending_consensus.push_front(msg);
                    break;
                }
                Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => break,
            }
        } else if let Err(tokio::sync::mpsc::error::TrySendError::Full(msg)) =
            inbound_tx.try_send(msg)
        {
            pending_consensus.push_front(msg);
            break;
        }
    }
}

/// P2P network service.
///
/// Runs the libp2p swarm and bridges between gossipsub and the node's
/// internal channel-based communication.
/// Outbound sync request: the node wants to send a BlockSyncRequest to a
/// specific peer (point-to-point via request-response, NOT gossipsub).
pub struct SyncRequestCommand {
    pub peer_id: PeerId,
    pub request: crate::messages::BlockSyncRequest,
}

/// Outbound tx-fetch request: the node wants to fetch missing transactions
/// from a specific peer (the proposer) for compact block reconstruction.
/// Uses String for peer_id so callers don't need libp2p as a dependency.
pub struct TxFetchCommand {
    pub peer_id: String,
    pub request: crate::messages::TxFetchRequest,
}

/// Inbound tx-fetch request: a peer is asking us (the proposer) for
/// transactions they are missing from our compact proposal.
pub struct TxFetchInboundRequest {
    pub peer_id: PeerId,
    pub request: crate::messages::TxFetchRequest,
    pub channel_id: u64,
}

/// Outbound tx-fetch response: the node is responding to an inbound fetch request.
pub struct TxFetchResponseCommand {
    pub channel_id: u64,
    pub response: crate::messages::TxFetchResponse,
}

pub struct NetworkService {
    config: NetworkConfig,
    local_identity: Option<Arc<ace_identity::LoadedIdentity>>,
    peer_count: Arc<AtomicU64>,
    /// Connected peers classified as validators via idcom mapping.
    validator_peer_count: Arc<AtomicU64>,
    /// Shared validator idcom set maintained by the node (genesis + set changes).
    known_validator_idcoms: Arc<std::sync::RwLock<std::collections::HashSet<[u8; 32]>>>,
    /// Consensus keys proving announced validator idcoms (and the local signer).
    validator_announce_keys: Arc<std::sync::RwLock<ValidatorAnnounceKeys>>,
    /// Encrypted-lane committees that sign decryption responses, kept by the node.
    response_committees: ResponseCommittees,
    peer_snapshot: Arc<std::sync::RwLock<Vec<PeerSnapshot>>>,
    /// Channel for sending inbound messages to the node.
    inbound_tx: mpsc::Sender<NetworkMessage>,
    /// High-priority channel for consensus messages (Proposal, Prevote, Precommit).
    consensus_tx: Option<mpsc::Sender<NetworkMessage>>,
    /// Dedicated outbound queue for consensus-critical messages.
    consensus_outbound_rx: mpsc::Receiver<NetworkMessage>,
    /// Channel for receiving outbound messages from the node.
    outbound_rx: mpsc::Receiver<NetworkMessage>,
    /// Channel for receiving point-to-point sync requests from the node.
    sync_cmd_rx: mpsc::Receiver<SyncRequestCommand>,
    /// Channel for receiving tx-fetch commands from the node.
    tx_fetch_cmd_rx: mpsc::Receiver<TxFetchCommand>,
    /// Channel for sending inbound tx-fetch requests to the node (proposer side).
    tx_fetch_inbound_tx: mpsc::Sender<TxFetchInboundRequest>,
    /// Channel for receiving tx-fetch responses from the node (proposer side).
    tx_fetch_response_rx: mpsc::Receiver<TxFetchResponseCommand>,
}

impl NetworkService {
    /// Create a new network service.
    ///
    /// Returns the service and channel endpoints for the node:
    /// - `consensus_rx`: high-priority consensus messages (Proposal, Prevote, Precommit)
    /// - `inbound_rx`: all other messages (transactions, sync, finality, etc.)
    /// - `outbound_tx`: sends messages to the network
    pub fn new(
        config: NetworkConfig,
        local_identity: Option<Arc<ace_identity::LoadedIdentity>>,
        peer_count: Arc<AtomicU64>,
        validator_peer_count: Arc<AtomicU64>,
        known_validator_idcoms: Arc<std::sync::RwLock<std::collections::HashSet<[u8; 32]>>>,
        validator_announce_keys: Arc<std::sync::RwLock<ValidatorAnnounceKeys>>,
        peer_snapshot: Arc<std::sync::RwLock<Vec<PeerSnapshot>>>,
    ) -> (
        Self,
        mpsc::Receiver<NetworkMessage>,
        mpsc::Receiver<NetworkMessage>,
        mpsc::Sender<NetworkMessage>,
        mpsc::Sender<NetworkMessage>,
        mpsc::Sender<SyncRequestCommand>,
        mpsc::Sender<TxFetchCommand>,
        mpsc::Receiver<TxFetchInboundRequest>,
        mpsc::Sender<TxFetchResponseCommand>,
    ) {
        let (inbound_tx, inbound_rx) = mpsc::channel(10_000);
        let (consensus_tx, consensus_rx) = mpsc::channel(1_000);
        let (consensus_outbound_tx, consensus_outbound_rx) = mpsc::channel(2_048);
        let (outbound_tx, outbound_rx) = mpsc::channel(10_000);
        let (sync_cmd_tx, sync_cmd_rx) = mpsc::channel(256);
        // Compact reconstruction + credential prefetch share this queue.
        // 256 overflowed under 3-node PQC load and the node used to drop the
        // compact proposal; keep it large enough for a 2000-tx miss burst.
        let (tx_fetch_cmd_tx, tx_fetch_cmd_rx) = mpsc::channel(2_048);
        let (tx_fetch_inbound_tx, tx_fetch_inbound_rx) = mpsc::channel(2_048);
        let (tx_fetch_response_tx, tx_fetch_response_rx) = mpsc::channel(2_048);

        let service = Self {
            config,
            local_identity,
            peer_count,
            validator_peer_count,
            known_validator_idcoms,
            validator_announce_keys,
            response_committees: ResponseCommittees::default(),
            peer_snapshot,
            inbound_tx,
            consensus_tx: Some(consensus_tx),
            consensus_outbound_rx,
            outbound_rx,
            sync_cmd_rx,
            tx_fetch_cmd_rx,
            tx_fetch_inbound_tx,
            tx_fetch_response_rx,
        };

        (
            service,
            consensus_rx,
            inbound_rx,
            outbound_tx,
            consensus_outbound_tx,
            sync_cmd_tx,
            tx_fetch_cmd_tx,
            tx_fetch_inbound_rx,
            tx_fetch_response_tx,
        )
    }

    /// The table the node keeps equal to the encrypted lane's committees (see
    /// [`ResponseCommittees`]); gossip acceptance reads it.
    pub fn response_committees(&self) -> ResponseCommittees {
        Arc::clone(&self.response_committees)
    }

    /// Run the network service (blocking async loop).
    pub async fn run(mut self) -> Result<(), NetworkError> {
        // Validate bootnode addresses include peer IDs for authenticated connections
        if let Err(e) = validate_bootnodes(&self.config.bootnodes) {
            return Err(NetworkError::Transport(e));
        }

        let local_key = load_or_generate_keypair(self.config.data_dir.as_deref());
        let local_peer_id = local_key.public().to_peer_id();
        let local_peer_id_str = local_peer_id.to_string();
        info!(%local_peer_id, name = %self.config.node_name, "Starting P2P service");

        // Configure gossipsub heartbeat well below the slot/block interval so
        // mesh maintenance and IHAVE/IWANT exchanges happen fast enough for
        // consensus messages to propagate within a single round.
        let heartbeat_interval =
            Duration::from_millis((ace_runtime::config::SLOT_DURATION_MS / 4).max(100));
        // Application validation: each received message is forwarded only
        // after `check_gossip_message` accepts it.
        let gossipsub_config = gossipsub::ConfigBuilder::default()
            .heartbeat_interval(heartbeat_interval)
            .validation_mode(gossipsub::ValidationMode::Strict)
            .validate_messages()
            .message_id_fn(gossip_message_id)
            .max_transmit_size(MAX_MESSAGE_BYTES)
            .build()
            .map_err(|e| NetworkError::Transport(e.to_string()))?;

        let mut gossipsub = gossipsub::Behaviour::new(
            MessageAuthenticity::Signed(local_key.clone()),
            gossipsub_config,
        )
        .map_err(|e| NetworkError::Transport(e.to_string()))?;

        if self.config.enable_gossipsub_peer_score {
            let mut score_params = PeerScoreParams::default();
            // Local/colocated validators share public IPs behind NAT or cloud LB;
            // disable IP-colocation penalty so mesh does not self-evict.
            score_params.ip_colocation_factor_weight = 0.0;
            match gossipsub.with_peer_score(score_params, PeerScoreThresholds::default()) {
                Ok(()) => {
                    info!("gossipsub peer scoring enabled");
                    // Mild topic params so scoring has a signal without being aggressive.
                    let topic_params = TopicScoreParams::default();
                    for base in [
                        TOPIC_TRANSACTIONS,
                        TOPIC_COMMITTEE,
                        TOPIC_BLOCKS,
                        TOPIC_FINALITY,
                        TOPIC_TAKEOVER,
                        TOPIC_IDENTITY,
                        TOPIC_PROPOSALS,
                        TOPIC_PREVOTES,
                        TOPIC_PRECOMMITS,
                        TOPIC_MEV_ACE,
                        TOPIC_VADAR,
                    ] {
                        let topic = IdentTopic::new(topic_name(self.config.chain_id, base));
                        let _ = gossipsub.set_topic_params(topic, topic_params.clone());
                    }
                }
                Err(e) => {
                    warn!(%e, "gossipsub peer scoring rejected; continuing without scores");
                }
            }
        }

        let identify_behaviour = if self.config.enable_identify {
            let cfg = identify::Config::new(
                format!("/ace/{}/1.0.0", self.config.chain_id),
                local_key.public(),
            )
            .with_agent_version(format!("ace-node/{}", self.config.node_name));
            info!("libp2p identify enabled");
            Some(identify::Behaviour::new(cfg))
        } else {
            info!("libp2p identify disabled");
            None
        };

        // Ping RTT every 15s (WAN soak: ace_peer_rtt_ms). Keep always-on Behaviour;
        // Config interval is the knob (disable by setting a very long interval only if needed).
        let ping_behaviour = if self.config.enable_ping {
            info!("libp2p ping RTT enabled");
            ping::Behaviour::new(ping::Config::new().with_interval(Duration::from_secs(15)))
        } else {
            // Still construct Behaviour (NetworkBehaviour field is not Toggle) with
            // a long interval so the swarm stays type-stable when operators disable.
            info!("libp2p ping RTT disabled (idle interval)");
            ping::Behaviour::new(ping::Config::new().with_interval(Duration::from_secs(3600)))
        };

        let autonat_behaviour = if self.config.enable_autonat {
            info!("libp2p autonat enabled");
            Some(autonat::Behaviour::new(
                local_peer_id,
                autonat::Config::default(),
            ))
        } else {
            info!("libp2p autonat disabled");
            None
        };

        let kad_behaviour = if self.config.enable_kademlia {
            let store = MemoryStore::new(local_peer_id);
            let mut kad = kad::Behaviour::new(local_peer_id, store);
            // Server mode so validators answer DHT queries; Client-only would
            // hide us from discovery behind strict NATs.
            kad.set_mode(Some(kad::Mode::Server));
            info!("libp2p kademlia enabled");
            Some(kad)
        } else {
            info!("libp2p kademlia disabled");
            None
        };

        let mdns_behaviour = if self.config.enable_mdns {
            info!("mDNS peer discovery enabled (development mode)");
            Some(
                mdns::tokio::Behaviour::new(mdns::Config::default(), local_peer_id)
                    .map_err(|e| NetworkError::Transport(e.to_string()))?,
            )
        } else {
            info!("mDNS peer discovery disabled");
            None
        };

        // Block sync: point-to-point request-response protocol (replaces gossipsub TOPIC_SYNC).
        // 30 s timeout: the responding node loop may have up to ~1024 RocksDB block reads
        // queued before it can build and enqueue the response, so 10 s was too tight.
        let block_sync = request_response::Behaviour::new(
            [(SYNC_PROTOCOL, ProtocolSupport::Full)],
            request_response::Config::default().with_request_timeout(Duration::from_secs(30)),
        );

        // Tx fetch: per-attempt timeout from NetworkConfig (node.json overrideable).
        let tx_fetch_per_attempt =
            Duration::from_millis(self.config.tx_fetch_per_attempt_timeout_ms.max(1));
        let tx_fetch = request_response::Behaviour::new(
            [(TX_FETCH_PROTOCOL, ProtocolSupport::Full)],
            request_response::Config::default().with_request_timeout(tx_fetch_per_attempt),
        );

        // Consensus votes: direct peer-to-peer delivery of prevotes/precommits.
        // Bypasses gossipsub to eliminate yamux head-of-line blocking.
        let consensus_votes = request_response::Behaviour::new(
            [(
                crate::consensus_votes_protocol::CONSENSUS_VOTES_PROTOCOL,
                ProtocolSupport::Full,
            )],
            request_response::Config::default().with_request_timeout(Duration::from_secs(3)),
        );

        // State snapshots: point-to-point, up to snapshot cap + a block.
        let state_sync = request_response::Behaviour::new(
            [(
                crate::state_sync_protocol::STATE_SYNC_PROTOCOL,
                ProtocolSupport::Full,
            )],
            request_response::Config::default().with_request_timeout(Duration::from_secs(120)),
        );

        let behaviour = AceBehaviour {
            gossipsub,
            identify: identify_behaviour.into(),
            ping: ping_behaviour,
            autonat: autonat_behaviour.into(),
            kad: kad_behaviour.into(),
            mdns: mdns_behaviour.into(),
            block_sync,
            tx_fetch,
            consensus_votes,
            state_sync,
        };

        let mut swarm = SwarmBuilder::with_existing_identity(local_key)
            .with_tokio()
            .with_tcp(
                libp2p::tcp::Config::default(),
                libp2p::noise::Config::new,
                // libp2p-yamux 0.48 removed the fixed per-stream receive
                // window; yamux 0.14 auto-tunes it from the measured RTT.
                libp2p::yamux::Config::default,
            )
            .map_err(|e| NetworkError::Transport(e.to_string()))?
            .with_quic()
            .with_dns()
            .map_err(|e| NetworkError::Transport(e.to_string()))?
            .with_behaviour(|_| behaviour)
            .map_err(|e| NetworkError::Transport(e.to_string()))?
            .build();

        // Subscribe to all topics (scoped by chain_id to isolate networks).
        // Block sync now uses request-response, not gossipsub TOPIC_SYNC.
        let chain_id = self.config.chain_id;
        let topic_bases = [
            TOPIC_TRANSACTIONS,
            TOPIC_COMMITTEE,
            TOPIC_BLOCKS,
            TOPIC_FINALITY,
            TOPIC_TAKEOVER,
            TOPIC_IDENTITY,
            TOPIC_PROPOSALS,
            TOPIC_PREVOTES,
            TOPIC_PRECOMMITS,
            TOPIC_MEV_ACE,
            TOPIC_VADAR,
        ];
        for base in topic_bases {
            let topic = IdentTopic::new(topic_name(chain_id, base));
            swarm
                .behaviour_mut()
                .gossipsub
                .subscribe(&topic)
                .map_err(|e| NetworkError::Publish(e.to_string()))?;
        }

        // Listen on configured address (TCP).
        let listen_addr: Multiaddr = self
            .config
            .listen_addr
            .parse()
            .map_err(|e: libp2p::multiaddr::Error| NetworkError::Transport(e.to_string()))?;
        swarm
            .listen_on(listen_addr)
            .map_err(|e| NetworkError::Transport(e.to_string()))?;

        // Optional QUIC listen. Peers without QUIC keep using TCP.
        if let Some(ref quic_addr) = self.config.quic_listen_addr {
            match quic_addr.parse::<Multiaddr>() {
                Ok(addr) => {
                    if let Err(e) = swarm.listen_on(addr) {
                        warn!(%quic_addr, %e, "QUIC listen failed; continuing with TCP only");
                    } else {
                        info!(%quic_addr, "QUIC listen enabled");
                    }
                }
                Err(e) => {
                    warn!(%quic_addr, %e, "invalid quic_listen_addr; continuing with TCP only");
                }
            }
        }

        // Connect to bootnodes
        for bootnode in &self.config.bootnodes {
            if let Ok(addr) = bootnode.parse::<Multiaddr>() {
                // Seed Kademlia with authenticated bootnode peer ids when present.
                if self.config.enable_kademlia {
                    if let Some(peer_id) = addr.iter().find_map(|p| match p {
                        libp2p::multiaddr::Protocol::P2p(peer) => Some(peer),
                        _ => None,
                    }) {
                        if let Some(kad) = swarm.behaviour_mut().kad.as_mut() {
                            kad.add_address(&peer_id, addr.clone());
                        }
                    }
                }
                let _ = swarm.dial(addr);
            }
        }
        for bootstrap_peer in &self.config.bootstrap_peers {
            match bootstrap_peer.parse::<Multiaddr>() {
                Ok(addr) => {
                    let _ = swarm.dial(addr);
                }
                Err(e) => {
                    warn!(
                        peer = bootstrap_peer,
                        error = %e,
                        "Ignoring invalid bootstrap peer address"
                    );
                }
            }
        }

        // Collect all bootstrap addresses for reconnect on disconnection.
        let bootstrap_addrs: Vec<Multiaddr> = self
            .config
            .bootnodes
            .iter()
            .chain(self.config.bootstrap_peers.iter())
            .filter_map(|s| s.parse::<Multiaddr>().ok())
            .collect();
        // Explicit bootstrap peer ids are operator-authenticated by the
        // configured libp2p identity. Validator deployments do not always
        // have a wallet-backed `local_identity`; their consensus-key-only
        // announcement classifies them a few seconds after connecting. Keep their direct consensus
        // channel usable instead of misclassifying every vote as coming from
        // a non-validator; consensus still verifies the embedded signatures.
        let bootstrap_peer_ids: HashSet<PeerId> = bootstrap_addrs
            .iter()
            .filter_map(|addr| {
                addr.iter().find_map(|protocol| match protocol {
                    libp2p::multiaddr::Protocol::P2p(peer) => Some(peer),
                    _ => None,
                })
            })
            .collect();
        // A dial to a bootstrap peer that is not listening yet (validators
        // started together) fails with OutgoingConnectionError. That failure
        // schedules one redial after a doubling backoff, so the node keeps
        // retrying until the peer is up instead of waiting for Kademlia's
        // periodic bootstrap. Redialing inside the error handler would spin
        // against a refused port, hence the deadline.
        const BOOTSTRAP_REDIAL_MIN: Duration = Duration::from_secs(1);
        const BOOTSTRAP_REDIAL_MAX: Duration = Duration::from_secs(30);
        let mut bootstrap_redial_at: Option<tokio::time::Instant> = None;
        let mut bootstrap_redial_backoff = BOOTSTRAP_REDIAL_MIN;

        let mut peer_manager = PeerManager::new(
            self.config.max_validator_peers,
            self.config.max_fullnode_peers,
            Arc::clone(&self.known_validator_idcoms),
        );
        peer_manager.set_validator_regions(self.config.validator_regions.clone());
        self.peer_count
            .store(peer_manager.peer_count() as u64, Ordering::Relaxed);
        self.validator_peer_count.store(
            peer_manager.validator_peer_count() as u64,
            Ordering::Relaxed,
        );
        // Pending request-response channels: when a peer sends us a BlockSyncRequest,
        // we forward it to the node and store the response channel here. When the node
        // sends back a BlockSyncResponse via outbound_tx, we route it through the channel.
        // The InboundRequestId is stored so we can evict the entry on InboundFailure (timeout),
        // preventing stale entries from blocking future responses for the same start_slot.
        let mut pending_sync_channels: VecDeque<(
            PeerId,
            u64,
            request_response::ResponseChannel<crate::messages::BlockSyncResponse>,
            request_response::InboundRequestId,
        )> = VecDeque::new();
        let mut pending_block_sync_requests: HashMap<
            request_response::OutboundRequestId,
            (PeerId, u64),
        > = HashMap::new();
        // Backups for a primary range request, sent only if the primary is
        // still outstanding after BLOCK_SYNC_BACKUP_DELAY (not immediately,
        // which would download the same window twice).
        let mut delayed_block_sync_backups: VecDeque<(
            tokio::time::Instant,
            request_response::OutboundRequestId,
            PeerId,
            crate::messages::BlockSyncRequest,
        )> = VecDeque::new();
        const BLOCK_SYNC_BACKUP_DELAY: Duration = Duration::from_secs(5);
        // State sync: inbound response channels awaiting the node, and the one
        // outbound full-snapshot request allowed at a time.
        let mut pending_state_sync_channels: VecDeque<(
            PeerId,
            bool,
            request_response::ResponseChannel<crate::messages::StateSyncResponse>,
            request_response::InboundRequestId,
        )> = VecDeque::new();
        const MAX_PENDING_STATE_SYNC_CHANNELS: usize = 32;
        const MAX_PENDING_STATE_SYNC_CHANNELS_PER_PEER: usize = 1;
        let mut pending_full_state_sync: Option<request_response::OutboundRequestId> = None;
        let mut state_sync_rotation: usize = 0;
        // Rotates which connected peers serve sync so one sorted prefix of
        // peers is not always chosen.
        let mut block_sync_rotation: usize = 0;
        // Pending tx-fetch response channels: keyed by auto-incrementing ID.
        // Each entry stores the insertion time alongside the ResponseChannel so
        // a periodic sweep can drop stale entries (node side failed to send back
        // the response command) before the map reaches MAX_PENDING_TX_FETCH.
        // Dropped ResponseChannels cause libp2p to emit InboundFailure on the
        // requester side, which is the correct failure signal — the validator
        // will retry or nil-prevote as appropriate.
        let mut pending_tx_fetch_channels: std::collections::HashMap<
            u64,
            (
                std::time::Instant,
                request_response::ResponseChannel<crate::messages::TxFetchResponse>,
                PeerId,
            ),
        > = std::collections::HashMap::new();
        let mut tx_fetch_channel_counter: u64 = 0;
        // How long a pending tx-fetch channel is kept before being evicted.
        // Matches TX_FETCH_RECONSTRUCT_BUDGET_MS so the cleanup fires no later
        // than the node's own reconstruction deadline.
        let tx_fetch_channel_ttl =
            std::time::Duration::from_millis(ace_runtime::config::TX_FETCH_RECONSTRUCT_BUDGET_MS);
        // Independent interval for sweeping stale pending_tx_fetch_channels.
        // Half the TTL so entries are checked at least once per TTL window,
        // bounding worst-case residence to TTL + sweep_period ≈ 1.5 × TTL
        // (an entry inserted just after a sweep lives until the next, then
        // may survive one more if its age is just under TTL at that point).
        let mut tx_fetch_sweep_interval = tokio::time::interval(tx_fetch_channel_ttl / 2);
        let mut pending_tx_fetch_requests: std::collections::HashMap<
            request_response::OutboundRequestId,
            ([u8; 32], PeerId),
        > = std::collections::HashMap::new();
        let mut pending_consensus_inbound = PendingConsensusQueue::default();
        // Direct consensus sends awaiting ACK: (peer, message, retried). A lost
        // vote or proposal is resent once while the peer is still connected.
        let mut pending_direct_votes: HashMap<
            request_response::OutboundRequestId,
            (
                PeerId,
                Arc<crate::consensus_votes_protocol::DirectVoteFrame>,
                bool,
            ),
        > = HashMap::new();
        const MAX_PENDING_DIRECT_VOTES: usize = 4096;
        // Forwards votes/proposals across missing validator links.
        let mut vote_relay = crate::vote_relay::VoteRelay::default();
        let transport_idcom = self
            .local_identity
            .as_ref()
            .map(|id| id.chain_identity().idcom);
        // Time-based rate limiter for tx gossip: allow at most
        // TX_GOSSIP_WINDOW_MAX tx publishes per TX_GOSSIP_WINDOW. A tx that
        // gossipsub does not send, because it already has that message, does not count.
        // This prevents tx gossip from saturating the yamux transport
        // and starving consensus messages sharing the same TCP connections.
        const TX_GOSSIP_WINDOW: Duration = Duration::from_millis(200);
        // Allow up to 300 tx gossips per 200 ms = ~1500 tx/s. 200 was too low for 1200 TPS sent to one node
        // (2026-12-01). A second overlaps at most 6 windows, so a peer is normally sent at most 1800 of this node's
        // transactions in it, below the 2000 it accepts from one peer (MAX_GOSSIP_MESSAGES_PER_SECOND).
        // Previously 48 (~240 tx/s) which was below the 400+ TPS PQC load;
        // the shortfall caused validators to miss >40% of txs, making compact
        // proposal reconstruction hit rates drop to 1-40% and triggering the
        // Node-1 sync-loop stall pattern seen under PQC load.
        // At 1500 tx/s × 3 KB/tx (PQC) × 2 peers = 9 MB/s outbound gossip,
        // well within Hetzner's 1 Gbps internal link (125 MB/s).
        const TX_GOSSIP_WINDOW_MAX: usize = 300; // ~1500 tx/s
                                                 // Pause tx gossip while DirectVote ACKs are backed up so votes keep
                                                 // the shared yamux rather than competing with compact-tx floods.
        const DIRECT_VOTE_TX_GOSSIP_PAUSE: usize = 256;
        let mut tx_gossip_window_start = tokio::time::Instant::now();
        let mut tx_gossip_window_count: usize = 0;
        // Absorb short bursts without silently discarding every tx over the
        // current window. Bound memory and let consensus keep its own channel.
        let mut deferred_tx_gossip: std::collections::VecDeque<NetworkMessage> =
            std::collections::VecDeque::new();
        const MAX_DEFERRED_TX_GOSSIP: usize = 2048;
        let mut announce_interval = tokio::time::interval(Duration::from_secs(5));
        let local_identity_ref = self.local_identity.clone();

        // Build a signed identity announcement closure that refreshes the timestamp each tick.
        let make_announcement = {
            let identity = local_identity_ref.clone();
            let validator_keys = Arc::clone(&self.validator_announce_keys);
            let local_peer = local_peer_id.to_string();
            move || -> Option<IdentityAnnouncement> {
                let Some(identity) = identity.as_ref() else {
                    // A validator without a wallet-backed identity proves its
                    // validator idcom with its consensus key alone, so peers that
                    // do not list it as a bootstrap peer (a validator admitted at
                    // runtime) still classify it and accept its direct votes.
                    let (idcom, signer) = validator_keys
                        .read()
                        .ok()
                        .and_then(|keys| Some((keys.local_idcom?, keys.local_signer.clone()?)))?;
                    let timestamp_ms = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_millis() as u64;
                    let msg =
                        identity_announcement_message(Some(&local_peer), "", &idcom, timestamp_ms);
                    return Some(IdentityAnnouncement {
                        x25519: String::new(),
                        idcom: Some(idcom),
                        auth_pubkey: None,
                        timestamp_ms,
                        signature: None,
                        peer_id: Some(local_peer.clone()),
                        validator_signature: Some(signer.sign(&msg).bytes),
                        validator_neighbors: Vec::new(),
                    });
                };
                let auth_pubkey_bytes = identity.auth_pubkey();
                let tagged_pubkey = ace_runtime::crypto::TaggedPubkey::ed25519(auth_pubkey_bytes);
                let transport_idcom = identity.chain_identity().idcom;
                let (idcom, validator_signer) = validator_keys
                    .read()
                    .ok()
                    .map(|keys| {
                        (
                            keys.local_idcom.unwrap_or(transport_idcom),
                            keys.local_signer.clone(),
                        )
                    })
                    .unwrap_or((transport_idcom, None));
                let timestamp_ms = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_millis() as u64;

                // V2 binds the publishing peer so relays cannot adopt the identity.
                let x25519 = identity.x25519().to_string();
                let msg =
                    identity_announcement_message(Some(&local_peer), &x25519, &idcom, timestamp_ms);
                let sig_bytes = identity.sign_identity_message(&msg);
                let validator_signature = validator_signer.map(|signer| signer.sign(&msg).bytes);

                Some(IdentityAnnouncement {
                    x25519,
                    idcom: Some(idcom),
                    auth_pubkey: Some(tagged_pubkey),
                    timestamp_ms,
                    signature: Some(sig_bytes.to_vec()),
                    peer_id: Some(local_peer.clone()),
                    validator_signature,
                    validator_neighbors: Vec::new(),
                })
            }
        };

        info!("P2P service running");

        loop {
            flush_pending_consensus(
                &self.consensus_tx,
                &self.inbound_tx,
                &mut pending_consensus_inbound,
            );
            tokio::select! {
                // ALL consensus messages go via point-to-point request-response.
                // Gossipsub is unreliable under high tx load (yamux contention
                // drops proposals AND votes), so we bypass it entirely for
                // consensus-critical traffic.
                Some(msg) = self.consensus_outbound_rx.recv() => {
                    use crate::consensus_votes_protocol::DirectVote;
                    let direct_msg = match &msg {
                        NetworkMessage::Prevote(v) => DirectVote::Prevote(v.clone()),
                        NetworkMessage::Precommit(v) => DirectVote::Precommit(v.clone()),
                        NetworkMessage::CommitCertificate(c) => DirectVote::CommitCertificate(c.clone()),
                        NetworkMessage::PolCertificate(c) => DirectVote::PolCertificate(c.clone()),
                        NetworkMessage::Proposal(p) => DirectVote::Proposal(p.clone()),
                        NetworkMessage::CompactProposal(cp) => DirectVote::CompactProposal(cp.clone()),
                        other => {
                            warn!("Unexpected consensus outbound message type: {:?}", other.topic());
                            continue;
                        }
                    };
                    let frame = match crate::consensus_votes_protocol::DirectVoteFrame::encode(&direct_msg) {
                        Ok(frame) => Arc::new(frame),
                        Err(error) => {
                            warn!(%error, "Failed to serialize direct consensus message");
                            continue;
                        }
                    };
                    let local_idcom = self
                        .validator_announce_keys
                        .read()
                        .ok()
                        .and_then(|keys| keys.local_idcom)
                        .or(transport_idcom);
                    for peer_id in origin_direct_vote_peers(&peer_manager, local_idcom, &direct_msg)
                    {
                        if peer_id != local_peer_id {
                            let request_id = swarm.behaviour_mut().consensus_votes.send_request(
                                &peer_id,
                                (*frame).clone(),
                            );
                            if pending_direct_votes.len() < MAX_PENDING_DIRECT_VOTES {
                                pending_direct_votes.insert(request_id, (peer_id, Arc::clone(&frame), false));
                            }
                        }
                    }
                    // Small validator sets are latency-sensitive and cheap to
                    // fully fan out. Publish a redundant gossipsub copy so a
                    // backed-up request-response stream cannot delay a proposal
                    // or vote beyond the Tendermint step timeout. Receivers
                    // already authenticate and deduplicate consensus messages.
                    // Commit certificates take no copy here: the node publishes
                    // their gossip copy, which public RPC nodes outside the
                    // direct fanout depend on, through the gossip outbound
                    // queue from the first designated issuer only.
                    let validator_count = peer_manager.known_validator_idcoms_sorted().len();
                    if (2..=8).contains(&validator_count)
                        && !matches!(msg, NetworkMessage::CommitCertificate(_))
                    {
                        let topic = IdentTopic::new(topic_name(chain_id, msg.topic()));
                        match msg.to_bytes() {
                            Ok(data) => {
                                if let Err(error) =
                                    swarm.behaviour_mut().gossipsub.publish(topic, data)
                                {
                                    debug!(%error, "Failed to publish redundant consensus gossip");
                                }
                            }
                            Err(error) => {
                                warn!(%error, "Failed to serialize redundant consensus gossip");
                            }
                        }
                    }
                }

                _ = announce_interval.tick() => {
                    if let Some(mut announcement) = make_announcement() {
                        announcement.validator_neighbors = peer_manager
                            .validator_peer_idcoms()
                            .into_iter()
                            .map(|(_, idcom)| idcom)
                            .collect();
                        let topic = IdentTopic::new(topic_name(chain_id, TOPIC_IDENTITY));
                        match announcement.to_bytes() {
                            Ok(data) => {
                                if let Err(e) = swarm.behaviour_mut().gossipsub.publish(topic, data) {
                                    debug!(%e, "Failed to publish identity announcement");
                                }
                            }
                            Err(e) => {
                                warn!(%e, "Failed to serialize identity announcement");
                            }
                        }
                    }
                }

                // Handle swarm events
                event = swarm.select_next_some() => {
                    match event {
                        SwarmEvent::Behaviour(AceBehaviourEvent::Gossipsub(
                            gossipsub::Event::Message { propagation_source, message_id, message }
                        )) => {
                            let check = GossipCheck {
                                chain_id,
                                announce_keys: &self.validator_announce_keys,
                                response_committees: &self.response_committees,
                                local_peer_id,
                                local_identity: self.local_identity.as_deref(),
                            };
                            let checked = check_gossip_message(
                                &check,
                                &mut peer_manager,
                                &propagation_source,
                                &message,
                            );
                            let (acceptance, delivery) = match checked {
                                Ok(delivery) => (gossipsub::MessageAcceptance::Accept, Some(delivery)),
                                Err(acceptance) => {
                                    debug!(peer = %propagation_source, ?acceptance, topic = %message.topic, "Gossip message failed validation");
                                    (acceptance, None)
                                }
                            };
                            let _ = swarm.behaviour_mut().gossipsub.report_message_validation_result(
                                &message_id,
                                &propagation_source,
                                acceptance,
                            );
                            match delivery {
                                None | Some(GossipDelivery::RelayOnly) => {}
                                Some(GossipDelivery::Identity(update)) => {
                                    if let Some(validator) = update
                                        .validator_idcom
                                        .filter(|id| peer_manager.is_known_validator_idcom(id))
                                    {
                                        vote_relay.set_neighbors(
                                            validator,
                                            update
                                                .validator_neighbors
                                                .iter()
                                                .copied()
                                                .filter(|id| peer_manager.is_known_validator_idcom(id)),
                                        );
                                    }
                                    if !peer_manager.set_identity(
                                        &update.publisher,
                                        update.x25519,
                                        update.idcom,
                                        update.validator_idcom,
                                    ) {
                                        warn!(
                                            peer = %update.publisher,
                                            max_validator_peers = self.config.max_validator_peers,
                                            "Validator peer budget full; disconnecting excess validator"
                                        );
                                        let _ = swarm.disconnect_peer_id(update.publisher);
                                    }
                                    self.peer_count
                                        .store(peer_manager.peer_count() as u64, Ordering::Relaxed);
                                    self.validator_peer_count.store(
                                        peer_manager.validator_peer_count() as u64,
                                        Ordering::Relaxed,
                                    );
                                }
                                Some(GossipDelivery::Message(mut msg)) => {
                                    // Inject the authenticated gossipsub author so the node
                                    // can fetch missing txs from the original proposer rather
                                    // than the last relay hop.
                                    let source_peer = message.source.as_ref().map(ToString::to_string);
                                    if let NetworkMessage::CompactProposal(ref mut cp) = msg {
                                        cp.proposer_peer_id = source_peer.clone();
                                    }
                                    // Inject source peer for PQC stripped txs so the node
                                    // can prefetch the full credential immediately.
                                    if let NetworkMessage::NewTransaction { ref mut source_peer_id, .. } = msg {
                                        *source_peer_id = source_peer;
                                    }
                                    debug!(?msg, "Received network message");
                                    route_inbound_message(
                                        &self.consensus_tx,
                                        &self.inbound_tx,
                                        &mut pending_consensus_inbound,
                                        msg,
                                    );
                                }
                            }
                        }
                        SwarmEvent::ConnectionEstablished {
                            peer_id,
                            endpoint,
                            num_established,
                            ..
                        } => {
                            if bootstrap_peer_ids.contains(&peer_id) {
                                bootstrap_redial_backoff = BOOTSTRAP_REDIAL_MIN;
                            }
                            let direction = if endpoint.is_listener() { "incoming" } else { "outgoing" };
                            let remote_addr = endpoint.get_remote_address().to_string();
                                                        let (admitted, evict) = peer_manager.on_connected(
                                peer_id,
                                num_established.get(),
                                remote_addr,
                                direction.to_string(),
                            );
                            if let Some(victim) = evict {
                                warn!(
                                    %victim,
                                    %peer_id,
                                    "Preempting fullnode peer to admit potential validator"
                                );
                                let _ = swarm.disconnect_peer_id(victim);
                            }
                            if !admitted {
                                warn!(
                                    %peer_id,
                                    max_validator_peers = self.config.max_validator_peers,
                                    max_fullnode_peers = self.config.max_fullnode_peers,
                                    "Peer limit reached; disconnecting excess peer"
                                );
                                let _ = swarm.disconnect_peer_id(peer_id);
                            } else {
                                self.peer_count
                                    .store(peer_manager.peer_count() as u64, Ordering::Relaxed);
                                metrics::gauge!("ace_p2p_connected_peers").set(peer_manager.peer_count() as f64);
                                self.validator_peer_count.store(
                                    peer_manager.validator_peer_count() as u64,
                                    Ordering::Relaxed,
                                );
                                if let Ok(mut snapshot) = self.peer_snapshot.write() {
                                    *snapshot = peer_manager.snapshots();
                                }
                                // The peer joins the gossipsub mesh through grafting: below
                                // `mesh_n_low` peers every heartbeat grafts all subscribed
                                // peers. Explicit peering is not used: gossipsub forwards every
                                // message to every explicit peer outside the mesh, never
                                // removes one on disconnect, and redials it on each check.
                                // Do NOT dial back using endpoint.get_remote_address() — that
                                // returns the ephemeral source port, not the listen port, so
                                // the dial always fails.  More importantly, dialing back on a
                                // simultaneous-open causes libp2p to drop one of the two
                                // in-progress connections, leaving nodes with fewer peers than
                                // expected after startup.
                                info!(%peer_id, direction, "Peer connected");
                            }
                        }
                        SwarmEvent::ConnectionClosed {
                            peer_id,
                            num_established,
                            ..
                        } => {
                            peer_manager.on_disconnected(&peer_id, num_established);
                            pending_block_sync_requests.retain(|_, (pending_peer, _)| {
                                *pending_peer != peer_id
                            });
                            self.peer_count
                                .store(peer_manager.peer_count() as u64, Ordering::Relaxed);
                            metrics::gauge!("ace_p2p_connected_peers").set(peer_manager.peer_count() as f64);
                            self.validator_peer_count.store(
                                peer_manager.validator_peer_count() as u64,
                                Ordering::Relaxed,
                            );
                            if let Ok(mut snapshot) = self.peer_snapshot.write() {
                                *snapshot = peer_manager.snapshots();
                            }
                            // Re-dial bootstrap peers that are no longer connected. This
                            // recovers from simultaneous-dial collisions at startup and from
                            // transient disconnections. Plain `dial(addr)` does NOT dedupe
                            // against live connections, and with TCP+QUIC there are more
                            // bootstrap addrs than peers, so every short-lived close (autonat,
                            // duplicate links) used to fan out into more dials: a storm of
                            // thousands of connections that starved consensus of CPU.
                            if num_established == 0 {
                                redial_bootstrap_peers(&mut swarm, &bootstrap_addrs, &peer_manager);
                            }
                        }
                        SwarmEvent::OutgoingConnectionError {
                            peer_id: Some(peer_id),
                            error,
                            ..
                        } if bootstrap_peer_ids.contains(&peer_id)
                            && !swarm.is_connected(&peer_id) =>
                        {
                            if bootstrap_redial_at.is_none() {
                                debug!(
                                    %peer_id,
                                    %error,
                                    retry_in_ms = bootstrap_redial_backoff.as_millis() as u64,
                                    "Bootstrap peer dial failed; scheduling redial"
                                );
                                bootstrap_redial_at =
                                    Some(tokio::time::Instant::now() + bootstrap_redial_backoff);
                                bootstrap_redial_backoff =
                                    (bootstrap_redial_backoff * 2).min(BOOTSTRAP_REDIAL_MAX);
                            }
                        }
                        SwarmEvent::Behaviour(AceBehaviourEvent::Identify(event)) => {
                            match event {
                                identify::Event::Received { peer_id, info, .. } => {
                                    debug!(
                                        %peer_id,
                                        agent = %info.agent_version,
                                        listen = ?info.listen_addrs,
                                        observed = %info.observed_addr,
                                        "identify received"
                                    );
                                    // Dial advertised listen addrs we do not yet know
                                    // (helps static-IP validators learn alternate QUIC/TCP paths).
                                    if !peer_manager.is_connected(&peer_id) {
                                        let opts = DialOpts::peer_id(peer_id)
                                            .addresses(info.listen_addrs)
                                            .condition(PeerCondition::DisconnectedAndNotDialing)
                                            .build();
                                        let _ = swarm.dial(opts);
                                    }
                                }
                                identify::Event::Sent { peer_id, .. } => {
                                    debug!(%peer_id, "identify sent");
                                }
                                identify::Event::Pushed { peer_id, .. } => {
                                    debug!(%peer_id, "identify pushed");
                                }
                                identify::Event::Error { peer_id, error, .. } => {
                                    debug!(%peer_id, %error, "identify error");
                                }
                            }
                        }
                        SwarmEvent::Behaviour(AceBehaviourEvent::Ping(event)) => {
                            if self.config.enable_ping {
                                match event.result {
                                    Ok(rtt) => {
                                        let ms = rtt.as_secs_f64() * 1000.0;
                                        metrics::gauge!(
                                            "ace_peer_rtt_ms",
                                            "peer" => event.peer.to_string()
                                        )
                                        .set(ms);
                                        debug!(peer = %event.peer, rtt_ms = ms, "ping rtt");
                                    }
                                    Err(e) => {
                                        debug!(peer = %event.peer, %e, "ping failed");
                                    }
                                }
                            }
                        }
                        SwarmEvent::Behaviour(AceBehaviourEvent::Autonat(event)) => {
                            if self.config.enable_autonat {
                                match event {
                                    autonat::Event::StatusChanged { old, new } => {
                                        info!(?old, ?new, "autonat reachability status changed");
                                        let reachable = matches!(
                                            new,
                                            autonat::NatStatus::Public(_)
                                        );
                                        metrics::gauge!("ace_autonat_public").set(
                                            if reachable { 1.0 } else { 0.0 },
                                        );
                                    }
                                    other => {
                                        debug!(?other, "autonat event");
                                    }
                                }
                            }
                        }
                        SwarmEvent::Behaviour(AceBehaviourEvent::Kad(event)) => {
                            if self.config.enable_kademlia {
                                match event {
                                    kad::Event::RoutingUpdated {
                                        peer, is_new_peer, ..
                                    } => {
                                        if is_new_peer {
                                            debug!(%peer, "kademlia routing updated (new peer)");
                                        }
                                    }
                                    kad::Event::OutboundQueryProgressed { result, .. } => {
                                        debug!(?result, "kademlia query progressed");
                                    }
                                    other => {
                                        debug!(?other, "kademlia event");
                                    }
                                }
                            }
                        }
                        SwarmEvent::Behaviour(AceBehaviourEvent::Mdns(
                            mdns::Event::Discovered(peers)
                        )) => {
                            if self.config.enable_mdns {
                                for (peer_id, addr) in peers {
                                    debug!(%peer_id, %addr, "mDNS discovered peer");
                                    swarm.behaviour_mut().gossipsub.add_explicit_peer(&peer_id);
                                    if !peer_manager.is_connected(&peer_id) {
                                        info!(%peer_id, %addr, "mDNS discovered peer — dialing immediately");
                                        let _ = swarm.dial(addr.clone());
                                    }
                                }
                            }
                        }
                        SwarmEvent::Behaviour(AceBehaviourEvent::Mdns(
                            mdns::Event::Expired(peers)
                        )) => {
                            if self.config.enable_mdns {
                                for (peer_id, _) in peers {
                                    debug!(%peer_id, "mDNS peer expired");
                                    swarm.behaviour_mut().gossipsub.remove_explicit_peer(&peer_id);
                                }
                            }
                        }
                        SwarmEvent::NewListenAddr { address, .. } => {
                            info!(%address, "Listening on");
                        }
                        // Handle block sync request-response events
                        SwarmEvent::Behaviour(AceBehaviourEvent::BlockSync(event)) => {
                            match event {
                                request_response::Event::Message { peer, message, .. } => {
                                    match message {
                                        request_response::Message::Request { mut request, channel, request_id } => {
                                            debug!(%peer, start_slot = request.start_slot, "Received block sync request (P2P)");
                                            if !peer_manager.on_block_sync_request(&peer) {
                                                warn!(%peer, "Dropping rate-limited block sync request");
                                                continue;
                                            }
                                            let peer_pending = pending_sync_channels
                                                .iter()
                                                .filter(|(pending_peer, _, _, _)| *pending_peer == peer)
                                                .count();
                                            if peer_pending >= MAX_PENDING_BLOCK_SYNC_CHANNELS_PER_PEER {
                                                warn!(
                                                    %peer,
                                                    start_slot = request.start_slot,
                                                    peer_pending,
                                                    "Dropping block sync request: per-peer pending limit reached"
                                                );
                                                continue;
                                            }
                                            if pending_sync_channels.len() >= MAX_PENDING_BLOCK_SYNC_CHANNELS {
                                                warn!(
                                                    %peer,
                                                    start_slot = request.start_slot,
                                                    pending = pending_sync_channels.len(),
                                                    "Dropping block sync request: pending response channels at capacity"
                                                );
                                                continue;
                                            }
                                            let start_slot = request.start_slot;
                                            // Stamp the requester peer_id so the node can echo it back
                                            // and the network layer can match by (peer_id, start_slot).
                                            request.requester_peer_id = Some(peer.to_string());
                                            // Forward to node via inbound channel; the node will build and send the response.
                                            match self.inbound_tx.try_send(NetworkMessage::BlockSyncRequest(request)) {
                                                Ok(()) => {
                                                    // Store the channel (with its request_id for failure cleanup) so we can
                                                    // route the response when the node sends back a BlockSyncResponse.
                                                    pending_sync_channels.push_back((peer, start_slot, channel, request_id));
                                                }
                                                Err(e) => {
                                                    warn!(
                                                        %peer,
                                                        start_slot,
                                                        %e,
                                                        "Dropping block sync request: node inbound queue unavailable"
                                                    );
                                                }
                                            }
                                        }
                                        request_response::Message::Response { request_id, response } => {
                                            debug!(%peer, records = response.records.len(), "Received block sync response (P2P)");
                                            pending_block_sync_requests.remove(&request_id);
                                            let _ = self.inbound_tx.try_send(
                                                NetworkMessage::BlockSyncResponse(response)
                                            );
                                        }
                                    }
                                }
                                request_response::Event::OutboundFailure { peer, request_id, error, .. } => {
                                    pending_block_sync_requests.remove(&request_id);
                                    debug!(%peer, %error, "Block sync outbound failure");
                                }
                                request_response::Event::InboundFailure { peer, request_id, error, .. } => {
                                    debug!(%peer, %error, "Block sync inbound failure");
                                    // The response channel for this request has timed out / failed.
                                    // Remove it from pending_sync_channels so it cannot block
                                    // future responses for the same start_slot.
                                    pending_sync_channels.retain(|(_, _, _, rid)| *rid != request_id);
                                }
                                request_response::Event::ResponseSent { .. } => {}
                            }
                        }
                        SwarmEvent::Behaviour(AceBehaviourEvent::StateSync(event)) => {
                            match event {
                                request_response::Event::Message { peer, message, .. } => match message {
                                    request_response::Message::Request { mut request, channel, request_id } => {
                                        if !peer_manager.on_state_sync_request(&peer) {
                                            debug!(%peer, "Dropping rate-limited state sync request");
                                            continue;
                                        }
                                        let peer_pending = pending_state_sync_channels
                                            .iter()
                                            .filter(|(pending_peer, _, _, _)| *pending_peer == peer)
                                            .count();
                                        if peer_pending >= MAX_PENDING_STATE_SYNC_CHANNELS_PER_PEER {
                                            debug!(%peer, peer_pending, "Dropping state sync request: per-peer pending limit reached");
                                            continue;
                                        }
                                        if pending_state_sync_channels.len() >= MAX_PENDING_STATE_SYNC_CHANNELS {
                                            debug!(%peer, "Dropping state sync request: pending channels at capacity");
                                            continue;
                                        }
                                        request.requester_peer_id = Some(peer.to_string());
                                        let attest_only = request.attest_only;
                                        if self.inbound_tx.try_send(NetworkMessage::StateSyncRequest(request)).is_ok() {
                                            pending_state_sync_channels.push_back((peer, attest_only, channel, request_id));
                                        }
                                    }
                                    request_response::Message::Response { request_id, response } => {
                                        if pending_full_state_sync == Some(request_id) {
                                            pending_full_state_sync = None;
                                        }
                                        let _ = self.inbound_tx.try_send(NetworkMessage::StateSyncResponse(response));
                                    }
                                },
                                request_response::Event::OutboundFailure { peer, request_id, error, .. } => {
                                    if pending_full_state_sync == Some(request_id) {
                                        pending_full_state_sync = None;
                                    }
                                    debug!(%peer, %error, "State sync outbound failure");
                                }
                                request_response::Event::InboundFailure { peer, request_id, error, .. } => {
                                    debug!(%peer, %error, "State sync inbound failure");
                                    pending_state_sync_channels.retain(|(_, _, _, rid)| *rid != request_id);
                                }
                                request_response::Event::ResponseSent { .. } => {}
                            }
                        }
                        // Handle tx-fetch request-response events (compact block reconstruction)
                        SwarmEvent::Behaviour(AceBehaviourEvent::TxFetch(event)) => {
                            match event {
                                request_response::Event::Message { peer, message, .. } => {
                                    match message {
                                        request_response::Message::Request { request, channel, .. } => {
                                            debug!(target: "ace_p2p::txfetch", %peer, channel_id = tx_fetch_channel_counter, missing = request.tx_hashes().len(), "Received tx-fetch request");
                                            if !peer_manager.on_tx_fetch_request(&peer) {
                                                debug!(target: "ace_p2p::txfetch", %peer, "Dropping rate-limited tx-fetch request");
                                                continue;
                                            }
                                            const MAX_PENDING_TX_FETCH: usize = 1000;
                                            if pending_tx_fetch_channels.len() >= MAX_PENDING_TX_FETCH {
                                                warn!(%peer, "pending_tx_fetch_channels at capacity; dropping new tx-fetch request");
                                                continue;
                                            }
                                            // One peer may hold at most a quarter of the table.
                                            if pending_tx_fetch_channels
                                                .values()
                                                .filter(|(_, _, pending_peer)| *pending_peer == peer)
                                                .count()
                                                >= MAX_PENDING_TX_FETCH / 4
                                            {
                                                debug!(target: "ace_p2p::txfetch", %peer, "Dropping tx-fetch request: per-peer pending limit reached");
                                                continue;
                                            }
                                            let channel_id = tx_fetch_channel_counter;
                                            tx_fetch_channel_counter += 1;
                                            pending_tx_fetch_channels.insert(channel_id, (std::time::Instant::now(), channel, peer));
                                            if let Err(e) = self.tx_fetch_inbound_tx.try_send(TxFetchInboundRequest {
                                                peer_id: peer,
                                                request,
                                                channel_id,
                                            }) {
                                                // Node-side channel is full or closed.  Remove the
                                                // pending entry immediately — dropping the
                                                // ResponseChannel causes libp2p to send an
                                                // InboundFailure to the requesting peer, which is
                                                // the correct signal for it to retry or nil-prevote.
                                                pending_tx_fetch_channels.remove(&channel_id);
                                                warn!(%peer, %e, "tx-fetch inbound channel full; dropped pending response channel");
                                            }
                                        }
                                        request_response::Message::Response { request_id, response } => {
                                            debug!(target: "ace_p2p::txfetch", %peer, ?request_id, txs = response.transactions_wire().len(), "Received tx-fetch response");
                                            pending_tx_fetch_requests.remove(&request_id);
                                            // Route to consensus channel as a special message
                                            route_inbound_message(
                                                &self.consensus_tx,
                                                &self.inbound_tx,
                                                &mut pending_consensus_inbound,
                                                NetworkMessage::TxFetchResponse(response),
                                            );
                                        }
                                    }
                                }
                                request_response::Event::OutboundFailure { peer, request_id, error, .. } => {
                                    debug!(target: "ace_p2p::txfetch", %peer, ?request_id, %error, "Tx-fetch outbound failure");
                                    if let Some((block_hash, requested_peer)) =
                                        pending_tx_fetch_requests.remove(&request_id)
                                    {
                                        route_inbound_message(
                                            &self.consensus_tx,
                                            &self.inbound_tx,
                                            &mut pending_consensus_inbound,
                                            NetworkMessage::TxFetchFailure(TxFetchFailure {
                                                block_hash,
                                                peer_id: requested_peer.to_string(),
                                                error: error.to_string(),
                                            }),
                                        );
                                    }
                                }
                                request_response::Event::InboundFailure { peer, error, .. } => {
                                    debug!(target: "ace_p2p::txfetch", %peer, %error, "Tx-fetch inbound failure");
                                }
                                request_response::Event::ResponseSent { .. } => {}
                            }
                        }
                        // Handle direct consensus message delivery (point-to-point)
                        SwarmEvent::Behaviour(AceBehaviourEvent::ConsensusVotes(event)) => {
                            match event {
                                request_response::Event::Message { peer, message, .. } => {
                                    match message {
                                        request_response::Message::Request { request, channel, .. } => {
                                            use crate::consensus_votes_protocol::DirectVote;
                                            let authenticated_validator = peer_manager
                                                .idcom_of(&peer)
                                                .is_some_and(|idcom| {
                                                    peer_manager.is_known_validator_idcom(&idcom)
                                                })
                                                || bootstrap_peer_ids.contains(&peer);
                                            if !authenticated_validator {
                                                warn!(%peer, "Dropping DirectVote from non-validator peer");
                                                continue;
                                            }
                                            if !peer_manager.on_direct_vote(&peer) {
                                                warn!(%peer, "Dropping rate-limited DirectVote");
                                                continue;
                                            }
                                            let request = match request.decode() {
                                                Ok(request) => request,
                                                Err(error) => {
                                                    warn!(%peer, %error, "Dropping undecodable DirectVote");
                                                    continue;
                                                }
                                            };
                                            let mut net_msg = match request {
                                                DirectVote::Prevote(v) => NetworkMessage::Prevote(v),
                                                DirectVote::Precommit(v) => NetworkMessage::Precommit(v),
                                                DirectVote::CommitCertificate(c) => NetworkMessage::CommitCertificate(c),
                                                DirectVote::PolCertificate(c) => NetworkMessage::PolCertificate(c),
                                                DirectVote::Proposal(p) => NetworkMessage::Proposal(p),
                                                DirectVote::CompactProposal(cp) => NetworkMessage::CompactProposal(cp),
                                            };
                                            // Forward across missing validator links before the
                                            // proposer_peer_id stamp (it is local routing metadata).
                                            let local_idcom = self
                                                .validator_announce_keys
                                                .read()
                                                .ok()
                                                .and_then(|keys| keys.local_idcom)
                                                .or(transport_idcom);
                                            if let Some(local) = local_idcom {
                                                relay_consensus_message(
                                                    &mut vote_relay,
                                                    &peer_manager,
                                                    &self.validator_announce_keys,
                                                    &mut swarm,
                                                    local,
                                                    peer,
                                                    &net_msg,
                                                );
                                            }
                                            // Stamp proposer_peer_id so tx-fetch knows where to request missing txs.
                                            if let NetworkMessage::CompactProposal(ref mut cp) = net_msg {
                                                cp.proposer_peer_id = Some(
                                                    tx_fetch_source(&peer_manager, &cp.proposer, peer).to_string(),
                                                );
                                            }
                                            route_inbound_message(
                                                &self.consensus_tx,
                                                &self.inbound_tx,
                                                &mut pending_consensus_inbound,
                                                net_msg,
                                            );
                                            // Send ACK
                                            let _ = swarm.behaviour_mut().consensus_votes.send_response(
                                                channel,
                                                crate::consensus_votes_protocol::VoteAck,
                                            );
                                        }
                                        request_response::Message::Response { request_id, .. } => {
                                            pending_direct_votes.remove(&request_id);
                                        }
                                    }
                                }
                                request_response::Event::OutboundFailure { peer, error, request_id, .. } => {
                                    debug!(target: "ace_p2p::direct", %peer, ?request_id, %error, "Direct vote delivery failed");
                                    if let Some((target, message, retried)) = pending_direct_votes.remove(&request_id) {
                                        let transient = !matches!(
                                            error,
                                            request_response::OutboundFailure::UnsupportedProtocols
                                        );
                                        if !retried && transient && peer_manager.is_connected(&target) {
                                            let retry_id = swarm
                                                .behaviour_mut()
                                                .consensus_votes
                                                .send_request(&target, (*message).clone());
                                            pending_direct_votes.insert(retry_id, (target, message, true));
                                        }
                                    }
                                }
                                request_response::Event::InboundFailure { peer, error, .. } => {
                                    debug!(target: "ace_p2p::direct", %peer, %error, "Direct vote inbound failure");
                                }
                                request_response::Event::ResponseSent { .. } => {}
                            }
                        }
                        _ => {}
                    }
                }

                // Redial bootstrap peers after a failed dial (see bootstrap_redial_at).
                _ = tokio::time::sleep_until(
                    bootstrap_redial_at
                        .unwrap_or_else(|| tokio::time::Instant::now() + Duration::from_secs(3600)),
                ), if bootstrap_redial_at.is_some() => {
                    bootstrap_redial_at = None;
                    redial_bootstrap_peers(&mut swarm, &bootstrap_addrs, &peer_manager);
                }

                // Send queued block-sync backups whose primary is still outstanding.
                _ = tokio::time::sleep_until(
                    delayed_block_sync_backups
                        .front()
                        .map(|(due, ..)| *due)
                        .unwrap_or_else(|| tokio::time::Instant::now() + Duration::from_secs(3600)),
                ), if !delayed_block_sync_backups.is_empty() => {
                    let now = tokio::time::Instant::now();
                    while delayed_block_sync_backups.front().is_some_and(|(due, ..)| *due <= now) {
                        let Some((_, primary_id, backup_peer, backup)) = delayed_block_sync_backups.pop_front() else {
                            break;
                        };
                        if !pending_block_sync_requests.contains_key(&primary_id)
                            || !peer_manager.is_connected(&backup_peer)
                            || pending_block_sync_requests
                                .values()
                                .any(|(pending_peer, _)| *pending_peer == backup_peer)
                        {
                            continue;
                        }
                        debug!(
                            peer = %backup_peer,
                            start_slot = backup.start_slot,
                            limit = backup.limit,
                            "Sending delayed backup block sync request (P2P)"
                        );
                        let start_slot = backup.start_slot;
                        let request_id = swarm
                            .behaviour_mut()
                            .block_sync
                            .send_request(&backup_peer, backup);
                        pending_block_sync_requests.insert(request_id, (backup_peer, start_slot));
                    }
                }

                // Handle point-to-point sync request commands from the node
                Some(cmd) = self.sync_cmd_rx.recv() => {
                    debug!(peer = %cmd.peer_id, start_slot = cmd.request.start_slot, "Sending P2P sync request");
                    swarm.behaviour_mut().block_sync.send_request(&cmd.peer_id, cmd.request);
                }

                // Handle tx-fetch outbound requests from the node (receiver side)
                Some(cmd) = self.tx_fetch_cmd_rx.recv() => {
                    match cmd.peer_id.parse::<PeerId>() {
                        Ok(peer_id) => {
                            let missing = cmd.request.tx_hashes().len();
                            // For routing failure messages, extract block_hash if CompactBlock.
                            let block_hash_for_failure = match &cmd.request {
                                crate::messages::TxFetchRequest::CompactBlock { block_hash, .. } => *block_hash,
                                crate::messages::TxFetchRequest::Mempool { .. } => [0u8; 32],
                            };
                            let request_id =
                                swarm.behaviour_mut().tx_fetch.send_request(&peer_id, cmd.request);
                            debug!(target: "ace_p2p::txfetch", peer = %peer_id, ?request_id, hash = hex::encode(&block_hash_for_failure[..8]), missing, "Sending tx-fetch request");
                            pending_tx_fetch_requests.insert(request_id, (block_hash_for_failure, peer_id));
                        }
                        Err(e) => {
                            debug!(peer = %cmd.peer_id, %e, "Invalid PeerId in tx-fetch command");
                            let block_hash_for_failure = match &cmd.request {
                                crate::messages::TxFetchRequest::CompactBlock { block_hash, .. } => *block_hash,
                                crate::messages::TxFetchRequest::Mempool { .. } => [0u8; 32],
                            };
                            route_inbound_message(
                                &self.consensus_tx,
                                &self.inbound_tx,
                                &mut pending_consensus_inbound,
                                NetworkMessage::TxFetchFailure(TxFetchFailure {
                                    block_hash: block_hash_for_failure,
                                    peer_id: cmd.peer_id,
                                    error: format!("invalid proposer peer id: {e}"),
                                }),
                            );
                        }
                    }
                }

                // Handle tx-fetch responses from the node (proposer side)
                Some(cmd) = self.tx_fetch_response_rx.recv() => {
                    if let Some((inserted_at, channel, peer)) = pending_tx_fetch_channels.remove(&cmd.channel_id) {
                        debug!(target: "ace_p2p::txfetch", %peer, channel_id = cmd.channel_id, waited_ms = inserted_at.elapsed().as_millis() as u64, "Handing tx-fetch response to the swarm");
                        if let Err(_resp) = swarm.behaviour_mut().tx_fetch.send_response(channel, cmd.response) {
                            debug!(target: "ace_p2p::txfetch", channel_id = cmd.channel_id, "Failed to send tx-fetch response (channel closed)");
                        }
                    } else {
                        debug!(target: "ace_p2p::txfetch", channel_id = cmd.channel_id, "No pending tx-fetch channel for response");
                    }
                }

                // Independent TTL sweep for pending_tx_fetch_channels.
                // Runs regardless of whether the response path is active, so
                // stale channels are evicted even when the node side is stuck
                // or the response_rx has no traffic.
                _ = tx_fetch_sweep_interval.tick() => {
                    let now = std::time::Instant::now();
                    let before = pending_tx_fetch_channels.len();
                    pending_tx_fetch_channels.retain(|_, (inserted_at, _, _)| {
                        now.duration_since(*inserted_at) < tx_fetch_channel_ttl
                    });
                    let evicted = before - pending_tx_fetch_channels.len();
                    if evicted > 0 {
                        warn!(evicted, "Evicted stale pending tx-fetch channels (node response timed out)");
                    }
                }

                // Handle outbound messages from the node.
                // Drain pending outbound messages, but rate-limit transaction
                // gossip to avoid saturating the yamux transport and starving
                // consensus messages at the TCP layer.
                Some(first_msg) = async {
                    if deferred_tx_gossip.is_empty() {
                        self.outbound_rx.recv().await
                    } else if tx_gossip_window_count < TX_GOSSIP_WINDOW_MAX
                        && pending_direct_votes.len() < DIRECT_VOTE_TX_GOSSIP_PAUSE
                    {
                        deferred_tx_gossip.pop_front()
                    } else {
                        tokio::select! {
                            msg = self.outbound_rx.recv() => msg,
                            _ = tokio::time::sleep_until(tx_gossip_window_start + TX_GOSSIP_WINDOW) => deferred_tx_gossip.pop_front(),
                        }
                    }
                } => {
                    let mut batch = vec![first_msg];
                    const MAX_OUTBOUND_DRAIN: usize = 64;
                    for _ in 0..MAX_OUTBOUND_DRAIN {
                        match self.outbound_rx.try_recv() {
                            Ok(m) => batch.push(m),
                            Err(_) => break,
                        }
                    }
                    // Partition: non-tx messages always published; tx messages
                    // at the tail so short bursts are deferred under the rate limit.
                    batch.sort_by_key(|m| match m {
                        _ if m.is_consensus() => 0u8,
                        NetworkMessage::NewTransaction { .. } => 2,
                        _ => 1,
                    });
                    // Reset the time-based window if enough time has elapsed.
                    let now = tokio::time::Instant::now();
                    if now.duration_since(tx_gossip_window_start) >= TX_GOSSIP_WINDOW {
                        tx_gossip_window_start = now;
                        tx_gossip_window_count = 0;
                    }
                    for msg in batch {
                    if matches!(&msg, NetworkMessage::NewTransaction { .. }) {
                        let pause_for_votes = pending_direct_votes.len() >= DIRECT_VOTE_TX_GOSSIP_PAUSE;
                        if pause_for_votes || tx_gossip_window_count >= TX_GOSSIP_WINDOW_MAX {
                            if deferred_tx_gossip.len() < MAX_DEFERRED_TX_GOSSIP {
                                deferred_tx_gossip.push_back(msg);
                            } else {
                                debug!("Transaction gossip backlog full; tx remains available via TxFetch");
                            }
                            continue;
                        }
                    }
                    if let NetworkMessage::DialPeer { addr } = &msg {
                        match addr.parse::<Multiaddr>() {
                            Ok(addr) => {
                                debug!(%addr, "Dialing discovered public peer");
                                let _ = swarm.dial(addr);
                            }
                            Err(e) => {
                                warn!(peer = addr, error = %e, "Ignoring invalid discovered peer address");
                            }
                        }
                        continue;
                    }
                    if let NetworkMessage::StateSyncRequest(request) = &msg {
                        let mut peers: Vec<PeerId> =
                            peer_manager.validator_peer_idcoms().into_iter().map(|(peer, _)| peer).collect();
                        if peers.is_empty() {
                            peers = peer_manager.connected_peers();
                        }
                        peers.sort_by_key(|p| p.to_bytes());
                        if request.attest_only {
                            // Ask every connected validator peer (at most DEFAULT_MAX_VALIDATOR_PEERS): each
                            // snapshot is attested once and a reply is one signature, while a fixed subset
                            // can hold less than the weight the snapshot needs.
                            for peer in peers {
                                swarm.behaviour_mut().state_sync.send_request(&peer, request.clone());
                            }
                        } else if pending_full_state_sync.is_none() && !peers.is_empty() {
                            let peer = peers[state_sync_rotation % peers.len()];
                            state_sync_rotation = state_sync_rotation.wrapping_add(1);
                            debug!(%peer, "Requesting state snapshot (P2P)");
                            pending_full_state_sync =
                                Some(swarm.behaviour_mut().state_sync.send_request(&peer, request.clone()));
                        }
                        continue;
                    }
                    if let NetworkMessage::StateSyncResponse(response) = &msg {
                        let position = pending_state_sync_channels.iter().position(|(peer, attest, _, _)| {
                            *attest == response.attest_only
                                && response.requester_peer_id.as_deref() == Some(peer.to_string().as_str())
                        });
                        if let Some(position) = position {
                            let (peer, _, channel, _) =
                                pending_state_sync_channels.remove(position).expect("position exists");
                            if swarm.behaviour_mut().state_sync.send_response(channel, response.clone()).is_err() {
                                debug!(%peer, "Failed to send state sync response (channel closed)");
                            }
                        }
                        continue;
                    }
                    if let NetworkMessage::BlockSyncRequest(request) = &msg {
                        // Prefer validator peers for sync (they have blocks); fall
                        // back to all connected peers on a sparse mesh.
                        let mut peers = peer_manager.consensus_fanout_peers();
                        if peers.is_empty() {
                            peers = peer_manager.connected_peers();
                        }
                        peers.sort_by_key(|p| p.to_bytes());
                        if !peers.is_empty() {
                            let len = peers.len();
                            peers.rotate_left(block_sync_rotation % len);
                            block_sync_rotation = block_sync_rotation.wrapping_add(1);
                        }
                        if peers.is_empty() {
                            debug!(
                                start_slot = request.start_slot,
                                "Dropping block sync request: no connected peers"
                            );
                        } else {
                            // Disjoint height ranges across 2–4 peers so we do
                            // not ask every peer for the same window.
                            const MAX_SYNC_PEERS: usize = 4;
                            let assignments = partition_block_sync_ranges(
                                request.start_slot,
                                request.limit,
                                peers.len(),
                                MAX_SYNC_PEERS,
                            );
                            let mut primary_request = None;
                            for (peer_idx, range_start, range_limit) in &assignments {
                                let Some(peer_id) = peers.get(*peer_idx).copied() else {
                                    continue;
                                };
                                if pending_block_sync_requests
                                    .values()
                                    .any(|(pending_peer, _)| *pending_peer == peer_id)
                                {
                                    debug!(
                                        peer = %peer_id,
                                        start_slot = range_start,
                                        "Skipping block sync request: peer already has an in-flight request"
                                    );
                                    continue;
                                }
                                let partitioned = crate::messages::BlockSyncRequest {
                                    start_slot: *range_start,
                                    limit: *range_limit,
                                    requester_peer_id: request.requester_peer_id.clone(),
                                };
                                debug!(
                                    peer = %peer_id,
                                    start_slot = range_start,
                                    limit = range_limit,
                                    "Sending partitioned block sync request (P2P)"
                                );
                                let request_id = swarm
                                    .behaviour_mut()
                                    .block_sync
                                    .send_request(&peer_id, partitioned);
                                pending_block_sync_requests
                                    .insert(request_id, (peer_id, *range_start));
                                if *peer_idx == 0 {
                                    primary_request = Some(request_id);
                                }
                            }
                            // Delayed backup: if we have spare peers beyond the
                            // primary assignment set, queue the same range as
                            // peer 0 for a spare peer, sent only if peer 0 has
                            // not answered by then.
                            if peers.len() > assignments.len() {
                                if let (Some((_, backup_start, backup_limit)), Some(primary_id)) =
                                    (assignments.first(), primary_request)
                                {
                                    let backup_peer = peers[assignments.len()];
                                    delayed_block_sync_backups.push_back((
                                        tokio::time::Instant::now() + BLOCK_SYNC_BACKUP_DELAY,
                                        primary_id,
                                        backup_peer,
                                        crate::messages::BlockSyncRequest {
                                            start_slot: *backup_start,
                                            limit: *backup_limit,
                                            requester_peer_id: request.requester_peer_id.clone(),
                                        },
                                    ));
                                    while delayed_block_sync_backups.len() > 64 {
                                        delayed_block_sync_backups.pop_front();
                                    }
                                }
                            }
                        }
                        continue;
                    }

                    // Intercept BlockSyncResponse: send via pending request-response channel.
                    // Match by (peer_id, start_slot) to avoid responding to the wrong peer
                    // when multiple peers request the same start_slot concurrently.
                    if let NetworkMessage::BlockSyncResponse(response) = &msg {
                        // response.peer_id identifies which peer's request this answers.
                        let position = if let Some(ref resp_peer_id) = response.peer_id {
                            pending_sync_channels
                                .iter()
                                .position(|(peer, start_slot, _, _)| {
                                    *start_slot == response.start_slot
                                        && peer.to_string() == *resp_peer_id
                                })
                        } else {
                            // Fallback: match by start_slot only (older callers).
                            pending_sync_channels
                                .iter()
                                .position(|(_, start_slot, _, _)| *start_slot == response.start_slot)
                        };
                        if let Some(position) = position {
                            let (peer, start_slot, channel, _) =
                                pending_sync_channels.remove(position).expect("position exists");
                            if let Err(resp) = swarm
                                .behaviour_mut()
                                .block_sync
                                .send_response(channel, response.clone())
                            {
                                debug!(
                                    %peer,
                                    start_slot,
                                    records = resp.records.len(),
                                    "Failed to send sync response (channel closed)"
                                );
                            }
                        } else {
                            debug!(
                                start_slot = response.start_slot,
                                records = response.records.len(),
                                "Dropping sync response: no pending request channel"
                            );
                        }
                        continue;
                    }

                    let topic_str = topic_name(chain_id, msg.topic());
                    let plaintext = match msg.to_bytes() {
                        Ok(data) => data,
                        Err(e) => {
                            warn!(%e, "Failed to serialize outbound message");
                            continue;
                        }
                    };

                    // Private messages (e.g. IdentityTakeover) are encrypted
                    // per-peer.  Public messages (txs, blocks, finality certs,
                    // consensus votes, committee approvals) are broadcast once
                    // in plaintext — O(1) instead of O(n) encryption + publish.
                    if let Some(identity) = &self.local_identity {
                        if !msg.is_public() {
                        let recipients = peer_manager.connected_peer_xidentities();
                        let sender_idcom = Some(identity.chain_identity().idcom);
                        for (peer_id, x25519) in recipients {
                            if peer_id.to_string() == local_peer_id_str {
                                continue;
                            }
                            match identity.encrypt_for_recipient(&x25519, &plaintext) {
                                Ok(payload) => {
                                    let envelope = EncryptedNetworkEnvelope {
                                        recipient_peer_id: peer_id.to_string(),
                                        sender_peer_id: local_peer_id_str.clone(),
                                        sender_idcom,
                                        payload,
                                    };
                                    let topic = IdentTopic::new(topic_str.clone());
                                    match envelope.to_bytes() {
                                        Ok(data) => {
                                            if let Err(e) = swarm.behaviour_mut().gossipsub.publish(topic, data) {
                                                debug!(%e, recipient = %peer_id, "Failed to publish encrypted message");
                                            }
                                        }
                                        Err(e) => {
                                            warn!(%e, recipient = %peer_id, "Failed to serialize encrypted message");
                                        }
                                    }
                                }
                                Err(e) => {
                                    warn!(error = %e, recipient = %peer_id, "Failed to encrypt message for peer");
                                }
                            }
                        }
                        continue;
                    }
                    }

                    let topic = IdentTopic::new(topic_str);
                    match swarm.behaviour_mut().gossipsub.publish(topic, plaintext) {
                        Ok(_) if matches!(&msg, NetworkMessage::NewTransaction { .. }) => {
                            tx_gossip_window_count += 1;
                        }
                        Ok(_) => {}
                        Err(e) => debug!(%e, "Failed to publish message (may have no peers)"),
                    }
                    } // end for msg in batch
                }
            }
        }

        #[allow(unreachable_code)]
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::messages::{NetworkPrecommit, NetworkPrevote, TxFetchFailure};
    use ace_runtime::crypto::sig_algo::{SignatureAlgorithm, TaggedSignature};

    fn dummy_prevote() -> NetworkMessage {
        NetworkMessage::Prevote(NetworkPrevote {
            height: 1,
            round: 0,
            block_hash: [0u8; 32],
            voter: [1u8; 32],
            voter_stake: 1,
            signature: TaggedSignature {
                algorithm: SignatureAlgorithm::Ed25519,
                bytes: vec![0u8; 64],
            },
            chain_id: 1,
        })
    }

    /// Missing transactions are asked of the proposer, which holds the block, also when another validator relayed the
    /// proposal. The relay may not have the block yet, and drops the request without a reply.
    #[test]
    fn transactions_of_a_relayed_proposal_are_fetched_from_its_proposer() {
        let (proposer, relay) = (PeerId::random(), PeerId::random());
        let mut peers = PeerManager::new(8, 4, Arc::default());
        peers.set_known_validator_idcoms(HashSet::from([[1u8; 32], [2u8; 32]]));
        for (peer, idcom) in [(proposer, [1u8; 32]), (relay, [2u8; 32])] {
            assert!(peers.on_connected(peer, 1, "/ip4/127.0.0.1/tcp/1".into(), "incoming".into()).0);
            assert!(peers.set_identity(&peer, "x".into(), Some(idcom), Some(idcom)));
        }
        assert_eq!(tx_fetch_source(&peers, &[1u8; 32], relay), proposer);
        // Without a connection to the proposer, the peer that delivered the proposal is the best one to ask.
        assert_eq!(tx_fetch_source(&peers, &[9u8; 32], relay), relay);
    }

    fn dummy_tx_fetch_failure() -> NetworkMessage {
        NetworkMessage::TxFetchFailure(TxFetchFailure {
            block_hash: [2u8; 32],
            peer_id: "peer".into(),
            error: "timeout".into(),
        })
    }

    /// Runs the gossip application checks for one message from `from`.
    struct GossipHarness {
        chain_id: u32,
        keys: std::sync::RwLock<ValidatorAnnounceKeys>,
        committees: std::sync::RwLock<HashMap<u64, Vec<ace_runtime::crypto::TaggedPubkey>>>,
        local: PeerId,
        peer_manager: PeerManager,
        from: PeerId,
    }

    impl GossipHarness {
        fn new() -> Self {
            let mut peer_manager = PeerManager::new(8, 8, Arc::default());
            let from = PeerId::random();
            peer_manager.on_connected(from, 1, "/ip4/127.0.0.1/tcp/1".into(), "incoming".into());
            Self {
                chain_id: 7,
                keys: std::sync::RwLock::new(ValidatorAnnounceKeys::default()),
                committees: std::sync::RwLock::default(),
                local: PeerId::random(),
                peer_manager,
                from,
            }
        }

        fn check_raw(
            &mut self,
            base: &str,
            data: Vec<u8>,
            source: Option<PeerId>,
        ) -> Result<GossipDelivery, gossipsub::MessageAcceptance> {
            let check = GossipCheck {
                chain_id: self.chain_id,
                announce_keys: &self.keys,
                response_committees: &self.committees,
                local_peer_id: self.local,
                local_identity: None,
            };
            let message = gossipsub::Message {
                source,
                data,
                sequence_number: Some(1),
                topic: topic_hash(self.chain_id, base),
            };
            let from = self.from;
            check_gossip_message(&check, &mut self.peer_manager, &from, &message)
        }

        fn check(&mut self, msg: &NetworkMessage) -> Result<GossipDelivery, gossipsub::MessageAcceptance> {
            self.check_raw(msg.topic(), msg.to_bytes().unwrap(), Some(self.from))
        }
    }

    fn is_accept(result: &Result<GossipDelivery, gossipsub::MessageAcceptance>) -> bool {
        result.is_ok()
    }

    fn is_reject(result: &Result<GossipDelivery, gossipsub::MessageAcceptance>) -> bool {
        matches!(result, Err(gossipsub::MessageAcceptance::Reject))
    }

    fn is_ignore(result: &Result<GossipDelivery, gossipsub::MessageAcceptance>) -> bool {
        matches!(result, Err(gossipsub::MessageAcceptance::Ignore))
    }

    fn signed_precommit(
        chain_id: u32,
        height: u64,
        block_hash: [u8; 32],
        voter: [u8; 32],
        signer: &ace_runtime::crypto::sig_algo::LocalSigningKey,
    ) -> NetworkPrecommit {
        NetworkPrecommit {
            height,
            round: 0,
            block_hash,
            voter,
            voter_stake: 100,
            signature: signer.sign(&crate::messages::precommit_sign_message(
                height, 0, &block_hash, &voter, chain_id,
            )),
            chain_id,
        }
    }

    /// With gossipsub validation on, a forged vote is neither forwarded nor
    /// delivered: a bad signature from a known validator is rejected (and
    /// penalised), an unknown voter is ignored, a correct vote is accepted.
    /// Before validation was enabled, gossipsub forwarded all of them.
    #[test]
    fn gossip_votes_are_validated_before_forwarding() {
        use ace_runtime::crypto::sig_algo::LocalSigningKey;
        let mut h = GossipHarness::new();
        let chain_id = h.chain_id;
        let voter = [1u8; 32];
        let key = LocalSigningKey::from_seed(&[0x31; 32], SignatureAlgorithm::Ed25519).unwrap();
        let other = LocalSigningKey::from_seed(&[0x32; 32], SignatureAlgorithm::Ed25519).unwrap();
        h.keys.write().unwrap().pubkeys.insert(voter, key.public_key());
        let prevote = |voter: [u8; 32], signer: &LocalSigningKey| {
            NetworkMessage::Prevote(NetworkPrevote {
                height: 3,
                round: 0,
                block_hash: [0x44; 32],
                voter,
                voter_stake: 100,
                signature: signer.sign(&crate::messages::prevote_sign_message(
                    3,
                    0,
                    &[0x44; 32],
                    &voter,
                    chain_id,
                )),
                chain_id,
            })
        };
        assert!(is_accept(&h.check(&prevote(voter, &key))));
        assert!(is_reject(&h.check(&prevote(voter, &other))));
        assert!(is_ignore(&h.check(&prevote([2u8; 32], &other))));
    }

    /// Every non-vote topic was accepted, and so
    /// relayed network-wide, before any application check; the checks that
    /// followed only skipped local delivery. Junk, a variant on the wrong
    /// topic, an internal variant and an oversized transaction are now
    /// rejected; a rate-limited or untracked peer's message is ignored.
    #[test]
    fn gossip_application_checks_run_before_forwarding() {
        let mut h = GossipHarness::new();
        assert!(is_reject(&h.check_raw(TOPIC_BLOCKS, vec![0xEE; 4096], Some(h.from))));
        assert!(is_reject(&h.check_raw(TOPIC_IDENTITY, vec![0xEE; 64], Some(h.from))));
        // A VA-DAR message published on the blocks topic.
        let vadar_bytes = NetworkMessage::VadarFetch { discovery_id: [0; 32] }.to_bytes().unwrap();
        assert!(is_reject(&h.check_raw(TOPIC_BLOCKS, vadar_bytes, Some(h.from))));
        // An internal request-response variant is never gossiped.
        assert!(is_reject(&h.check(&dummy_tx_fetch_failure())));
        assert!(is_reject(&h.check_raw(
            TOPIC_TRANSACTIONS,
            vec![0; MAX_TX_GOSSIP_BYTES + 1],
            Some(h.from)
        )));
        let vadar = NetworkMessage::VadarFetch { discovery_id: [1; 32] };
        let mut accepted = 0;
        while is_accept(&h.check(&vadar)) {
            accepted += 1;
        }
        assert!(accepted > 0);
        assert!(is_ignore(&h.check(&vadar)), "rate-limited peer is ignored");
        h.from = PeerId::random();
        assert!(is_ignore(&h.check(&vadar)), "untracked peer is ignored");
    }

    /// A gossiped commit certificate was
    /// relayed unchecked and verified only on the consensus thread. A forged
    /// precommit, a mismatched or duplicate one, or more precommits than
    /// validators are now rejected at acceptance.
    #[test]
    fn gossip_commit_certificate_is_verified_at_acceptance() {
        use crate::messages::CommitCertificate;
        use ace_runtime::crypto::sig_algo::LocalSigningKey;
        let mut h = GossipHarness::new();
        let chain_id = h.chain_id;
        let (a, b) = ([0xA1u8; 32], [0xB2u8; 32]);
        let a_key = LocalSigningKey::from_seed(&[0x61; 32], SignatureAlgorithm::Ed25519).unwrap();
        let b_key = LocalSigningKey::from_seed(&[0x62; 32], SignatureAlgorithm::Ed25519).unwrap();
        {
            let mut keys = h.keys.write().unwrap();
            keys.pubkeys.insert(a, a_key.public_key());
            keys.pubkeys.insert(b, b_key.public_key());
        }
        let block = [0x55; 32];
        let cert = |precommits: Vec<NetworkPrecommit>| {
            NetworkMessage::CommitCertificate(CommitCertificate {
                height: 9,
                round: 0,
                block_hash: block,
                chain_id,
                precommits,
            })
        };
        let pa = signed_precommit(chain_id, 9, block, a, &a_key);
        let pb = signed_precommit(chain_id, 9, block, b, &b_key);
        assert!(is_accept(&h.check(&cert(vec![pa.clone(), pb.clone()]))));
        let forged = signed_precommit(chain_id, 9, block, b, &a_key);
        assert!(is_reject(&h.check(&cert(vec![pa.clone(), forged]))));
        let other_block = signed_precommit(chain_id, 9, [0x66; 32], b, &b_key);
        assert!(is_reject(&h.check(&cert(vec![pa.clone(), other_block]))));
        assert!(is_reject(&h.check(&cert(vec![pa.clone(), pa.clone()]))));
        assert!(is_reject(&h.check(&cert(vec![pa.clone(), pb.clone(), pa.clone()]))));
        assert!(is_reject(&h.check(&cert(Vec::new()))));
        let unknown = signed_precommit(chain_id, 9, block, [0xC3; 32], &b_key);
        assert!(is_ignore(&h.check(&cert(vec![pa, unknown]))));
    }

    /// A gossiped proof-of-lock certificate was
    /// accepted and relayed without checking its prevotes, which were verified
    /// only on the consensus thread. A forged, mismatched or duplicate prevote,
    /// or more prevotes than validators, is now rejected at acceptance.
    #[test]
    fn gossip_pol_certificate_is_verified_at_acceptance() {
        use crate::messages::PolCertificate;
        use ace_runtime::crypto::sig_algo::LocalSigningKey;
        let mut h = GossipHarness::new();
        let chain_id = h.chain_id;
        let (a, b) = ([0xA1u8; 32], [0xB2u8; 32]);
        let a_key = LocalSigningKey::from_seed(&[0x61; 32], SignatureAlgorithm::Ed25519).unwrap();
        let b_key = LocalSigningKey::from_seed(&[0x62; 32], SignatureAlgorithm::Ed25519).unwrap();
        {
            let mut keys = h.keys.write().unwrap();
            keys.pubkeys.insert(a, a_key.public_key());
            keys.pubkeys.insert(b, b_key.public_key());
        }
        let block = [0x55; 32];
        let prevote = |block_hash: [u8; 32], voter: [u8; 32], signer: &LocalSigningKey| NetworkPrevote {
            height: 9,
            round: 1,
            block_hash,
            voter,
            voter_stake: 100,
            signature: signer.sign(&crate::messages::prevote_sign_message(9, 1, &block_hash, &voter, chain_id)),
            chain_id,
        };
        let cert = |prevotes: Vec<NetworkPrevote>| {
            NetworkMessage::PolCertificate(PolCertificate {
                height: 9,
                round: 1,
                block_hash: block,
                chain_id,
                prevotes,
            })
        };
        let pa = prevote(block, a, &a_key);
        let pb = prevote(block, b, &b_key);
        assert!(is_accept(&h.check(&cert(vec![pa.clone(), pb.clone()]))));
        let forged = prevote(block, b, &a_key);
        assert!(is_reject(&h.check(&cert(vec![pa.clone(), forged]))));
        let other_block = prevote([0x66; 32], b, &b_key);
        assert!(is_reject(&h.check(&cert(vec![pa.clone(), other_block]))));
        assert!(is_reject(&h.check(&cert(vec![pa.clone(), pa.clone()]))));
        assert!(is_reject(&h.check(&cert(vec![pa.clone(), pb.clone(), pa.clone()]))));
        assert!(is_reject(&h.check(&cert(Vec::new()))));
        let unknown = prevote(block, [0xC3; 32], &b_key);
        assert!(is_ignore(&h.check(&cert(vec![pa, unknown]))));
    }

    /// The takeover topic had no size bound, so an
    /// envelope addressed to another peer of up to the 40 MiB message limit
    /// was accepted and relayed. A takeover envelope above
    /// `MAX_TAKEOVER_GOSSIP_BYTES` is now rejected; the largest real one
    /// (SLH-DSA credential) is still relayed.
    #[test]
    fn gossip_takeover_envelope_is_bounded_by_size() {
        use crate::takeover::IdentityTakeoverMsg;
        use ace_identity::{LoadedIdentity, ACEGF};
        let mut h = GossipHarness::new();
        let generated = ACEGF::generate_wallet("passphrase", None).unwrap();
        let recipient = LoadedIdentity::open(&generated.mnemonic, "passphrase", None, 1, b"").unwrap();
        let takeover = NetworkMessage::IdentityTakeover(IdentityTakeoverMsg {
            idcom: [1; 32],
            credential: TaggedSignature {
                algorithm: SignatureAlgorithm::SlhDsaSha2128s,
                bytes: vec![0; SignatureAlgorithm::SlhDsaSha2128s.signature_len()],
            },
            nonce: u64::MAX,
            timestamp_ms: u64::MAX,
            chain_id: h.chain_id,
        });
        let plaintext = takeover.to_bytes().unwrap();
        let mut envelope = EncryptedNetworkEnvelope {
            recipient_peer_id: PeerId::random().to_string(),
            sender_peer_id: PeerId::random().to_string(),
            sender_idcom: Some([2; 32]),
            payload: recipient.encrypt_for_recipient(recipient.x25519(), &plaintext).unwrap(),
        };
        let largest = envelope.to_bytes().unwrap();
        assert!(largest.len() <= MAX_TAKEOVER_GOSSIP_BYTES);
        let from = h.from;
        assert!(matches!(
            h.check_raw(TOPIC_TAKEOVER, largest, Some(from)),
            Ok(GossipDelivery::RelayOnly)
        ));
        envelope.payload.ciphertext = vec![0; MAX_TAKEOVER_GOSSIP_BYTES];
        assert!(is_reject(&h.check_raw(TOPIC_TAKEOVER, envelope.to_bytes().unwrap(), Some(from))));
    }

    /// A forged decryption response was
    /// relayed and verified only on the consensus thread. It is now verified
    /// at acceptance against the committee the node publishes for its height.
    #[test]
    fn gossip_decryption_response_is_verified_at_acceptance() {
        use crate::messages::MevAceNetworkMessage;
        use ace_runtime::crypto::sig_algo::LocalSigningKey;
        use ace_runtime::types::block::{DecryptionResponse, MevAceSignature};
        let mut h = GossipHarness::new();
        let chain_id = h.chain_id;
        let m1 = LocalSigningKey::from_seed(&[0x71; 32], SignatureAlgorithm::MlDsa44).unwrap();
        let m2 = LocalSigningKey::from_seed(&[0x72; 32], SignatureAlgorithm::MlDsa44).unwrap();
        h.committees
            .write()
            .unwrap()
            .insert(12, vec![m1.public_key(), m2.public_key()]);
        let response = |height: u64, position: u8, signer: &LocalSigningKey| {
            let mut response = DecryptionResponse {
                chain_id,
                height,
                block_hash: [0x12; 32],
                position,
                items: Vec::new(),
                signature: MevAceSignature::new(vec![1]).unwrap(),
            };
            response.signature =
                MevAceSignature::new(signer.sign(&response.signing_message()).bytes).unwrap();
            NetworkMessage::MevAce(MevAceNetworkMessage::DecryptionResponse(response))
        };
        assert!(is_accept(&h.check(&response(12, 2, &m2))));
        assert!(is_reject(&h.check(&response(12, 1, &m2))), "signed by another member");
        assert!(is_reject(&h.check(&response(12, 3, &m2))), "position outside the committee");
        assert!(is_reject(&h.check(&response(12, 0, &m1))));
        assert!(is_ignore(&h.check(&response(13, 1, &m1))), "no committee for the height");
    }

    /// A wallet-signed announcement of an idcom
    /// that is not yet a validator was recorded and turned the peer into that
    /// validator once the node admitted it. Only the consensus-key proof sets
    /// the validator idcom.
    #[test]
    fn identity_announcement_proves_validator_idcom_only_with_consensus_key() {
        use ace_runtime::crypto::sig_algo::LocalSigningKey;
        let keys_with = |idcom: [u8; 32], key: &LocalSigningKey| {
            let mut keys = ValidatorAnnounceKeys::default();
            keys.pubkeys.insert(idcom, key.public_key());
            keys
        };
        let idcom = [0x0Du8; 32];
        let consensus = LocalSigningKey::from_seed(&[0x21; 32], SignatureAlgorithm::Ed25519).unwrap();
        let wallet = LocalSigningKey::from_seed(&[0x22; 32], SignatureAlgorithm::Ed25519).unwrap();
        let local = PeerId::random();
        let publisher = PeerId::random();
        let now_ms = 1_000_000;
        let announcement = |x25519: &str, wallet_signed: bool, proof: Option<&LocalSigningKey>| {
            let peer = publisher.to_string();
            let msg = identity_announcement_message(Some(&peer), x25519, &idcom, now_ms);
            IdentityAnnouncement {
                x25519: x25519.into(),
                idcom: Some(idcom),
                auth_pubkey: wallet_signed.then(|| wallet.public_key()),
                timestamp_ms: now_ms,
                signature: wallet_signed.then(|| wallet.sign(&msg).bytes),
                peer_id: Some(peer),
                validator_signature: proof.map(|key| key.sign(&msg).bytes),
                validator_neighbors: Vec::new(),
            }
            .to_bytes()
            .unwrap()
        };
        let check = |keys: &ValidatorAnnounceKeys, data: Vec<u8>| {
            check_identity_announcement(keys, &local, Some(&publisher), &data, now_ms)
        };
        // Not yet a validator: the wallet-signed idcom is recorded, unproven.
        let update = check(&ValidatorAnnounceKeys::default(), announcement("x", true, None)).unwrap();
        assert_eq!(update.idcom, Some(idcom));
        assert_eq!(update.validator_idcom, None);
        // A validator: a wallet signature alone proves nothing.
        let keys = keys_with(idcom, &consensus);
        assert_eq!(check(&keys, announcement("x", true, None)).unwrap().validator_idcom, None);
        assert_eq!(
            check(&keys, announcement("x", true, Some(&wallet))).unwrap().validator_idcom,
            None
        );
        assert_eq!(
            check(&keys, announcement("x", true, Some(&consensus))).unwrap().validator_idcom,
            Some(idcom)
        );
        assert_eq!(
            check(&keys, announcement("", false, Some(&consensus))).unwrap().validator_idcom,
            Some(idcom)
        );
        assert!(matches!(
            check(&keys, announcement("", false, Some(&wallet))),
            Err(gossipsub::MessageAcceptance::Reject)
        ));
    }

    /// The default message id (publisher and
    /// sequence number) let a signed vote be republished as a new message.
    #[test]
    fn gossip_message_id_depends_on_content_only() {
        let topic = topic_hash(7, TOPIC_PREVOTES);
        let message = |source: PeerId, sequence_number: u64, data: Vec<u8>| gossipsub::Message {
            source: Some(source),
            data,
            sequence_number: Some(sequence_number),
            topic: topic.clone(),
        };
        let vote = dummy_prevote().to_bytes().unwrap();
        assert_eq!(
            gossip_message_id(&message(PeerId::random(), 1, vote.clone())),
            gossip_message_id(&message(PeerId::random(), 99, vote.clone()))
        );
        assert_ne!(
            gossip_message_id(&message(PeerId::random(), 1, vote)),
            gossip_message_id(&message(PeerId::random(), 1, vec![0]))
        );
    }

    /// The DirectVote codec decoded every frame
    /// before the service knew whether the sender was a validator. It now
    /// returns the frame; decoding is the service's step after that check.
    #[test]
    fn direct_vote_frame_is_decoded_after_reading() {
        use crate::consensus_votes_protocol::{DirectVote, DirectVoteFrame};
        let NetworkMessage::Prevote(vote) = dummy_prevote() else { unreachable!() };
        let frame = DirectVoteFrame::encode(&DirectVote::Prevote(vote)).unwrap();
        assert!(matches!(frame.decode(), Ok(DirectVote::Prevote(v)) if v.height == 1));
    }

    #[test]
    fn partition_block_sync_ranges_are_disjoint() {
        let parts = partition_block_sync_ranges(100, 128, 4, 4);
        assert_eq!(parts.len(), 4);
        let mut covered = 0u16;
        let mut prev_end = 100u64;
        for (i, (peer_idx, start, lim)) in parts.iter().enumerate() {
            assert_eq!(*peer_idx, i);
            assert_eq!(*start, prev_end);
            covered = covered.saturating_add(*lim);
            prev_end = start.saturating_add(u64::from(*lim));
        }
        assert_eq!(covered, 128);
    }

    #[test]
    fn partition_block_sync_caps_peer_count() {
        let parts = partition_block_sync_ranges(0, 64, 10, 3);
        assert_eq!(parts.len(), 3);
        let total: u16 = parts.iter().map(|(_, _, l)| *l).sum();
        assert_eq!(total, 64);
    }

    #[test]
    fn pending_consensus_prefers_votes_over_tx_fetch() {
        let mut q = PendingConsensusQueue::default();
        for _ in 0..PENDING_CONSENSUS_MAX {
            push_pending_consensus(&mut q, dummy_tx_fetch_failure());
        }
        assert_eq!(q.len(), PENDING_CONSENSUS_MAX);
        push_pending_consensus(&mut q, dummy_prevote());
        assert_eq!(q.len(), PENDING_CONSENSUS_MAX);
        assert!(q.iter().any(|m| matches!(m, NetworkMessage::Prevote(_))));
        // One TxFetchFailure should have been dropped to make room.
        assert!(
            q.iter()
                .filter(|m| matches!(m, NetworkMessage::TxFetchFailure(_)))
                .count()
                < PENDING_CONSENSUS_MAX
        );
    }

    #[test]
    fn pending_consensus_weighted_schedule_prevents_starvation() {
        let mut q = PendingConsensusQueue::default();
        for _ in 0..32 {
            q.push_back(dummy_prevote());
        }
        q.push_back(dummy_tx_fetch_failure());

        let served = (0..=PENDING_CONSENSUS_WEIGHTS[0])
            .filter_map(|_| q.pop_front())
            .any(|msg| matches!(msg, NetworkMessage::TxFetchFailure(_)));
        assert!(
            served,
            "a lower-priority class must receive bounded service"
        );
    }

    #[test]
    fn votes_use_overlay_but_certificates_keep_full_fanout() {
        use crate::consensus_votes_protocol::DirectVote;
        use crate::messages::CommitCertificate;
        use std::collections::HashSet;

        let mut pm = PeerManager::new(16, 4, Arc::default());
        let local = [1u8; 32];
        let mut ids = vec![local];
        let mut peers = Vec::new();
        for i in 2u8..=10 {
            ids.push([i; 32]);
        }
        pm.set_known_validator_idcoms(HashSet::from_iter(ids.iter().copied()));
        for (i, id) in ids.iter().enumerate().skip(1) {
            let peer = PeerId::random();
            assert!(
                pm.on_connected(
                    peer,
                    1,
                    format!("/ip4/127.0.0.1/tcp/{i}"),
                    "incoming".into()
                )
                .0
            );
            assert!(pm.set_identity(&peer, format!("x{i}"), Some(*id), Some(*id)));
            peers.push(peer);
        }
        // n=10, degree=8: overlay origin from local should be 8 connected peers,
        // not the full 9 validator peers.
        let prevote = DirectVote::Prevote(NetworkPrevote {
            height: 1,
            round: 0,
            block_hash: [0u8; 32],
            voter: local,
            voter_stake: 1,
            signature: TaggedSignature {
                algorithm: SignatureAlgorithm::Ed25519,
                bytes: vec![0u8; 64],
            },
            chain_id: 1,
        });
        let vote_dests = origin_direct_vote_peers(&pm, Some(local), &prevote);
        assert_eq!(vote_dests.len(), crate::vote_relay::overlay_degree(10));
        assert!(vote_dests.len() < peers.len());

        let cert = DirectVote::CommitCertificate(CommitCertificate {
            height: 1,
            round: 0,
            block_hash: [0u8; 32],
            chain_id: 1,
            precommits: Vec::new(),
        });
        let cert_dests = origin_direct_vote_peers(&pm, Some(local), &cert);
        assert_eq!(cert_dests.len(), peers.len());
        assert!(uses_vote_overlay(&prevote));
        assert!(!uses_vote_overlay(&cert));
    }
}

#[cfg(test)]
mod bootstrap_redial_tests {
    use super::*;

    fn test_config(listen_addr: String, data_dir: &std::path::Path) -> NetworkConfig {
        NetworkConfig {
            listen_addr,
            enable_autonat: false,
            enable_kademlia: false,
            data_dir: Some(data_dir.to_path_buf()),
            ..NetworkConfig::default()
        }
    }

    /// Validators started together: the first dial to a bootstrap peer that
    /// is not listening yet is refused. The node must keep redialing and
    /// connect once the peer comes up, without waiting for Kademlia.
    #[tokio::test]
    async fn bootstrap_peer_that_listens_late_is_redialed() {
        let late_dir = tempfile::tempdir().unwrap();
        let late_peer = load_or_generate_keypair(Some(late_dir.path()))
            .public()
            .to_peer_id();
        let late_port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();

        let node_dir = tempfile::tempdir().unwrap();
        let mut node_config = test_config("/ip4/127.0.0.1/tcp/0".into(), node_dir.path());
        node_config.bootstrap_peers =
            vec![format!("/ip4/127.0.0.1/tcp/{late_port}/p2p/{late_peer}")];
        let node_peers = Arc::new(AtomicU64::new(0));
        // The bound endpoints keep each service's channels open for the whole test.
        let (node, _n1, _n2, _n3, _n4, _n5, _n6, _n7, _n8) = NetworkService::new(
            node_config,
            None,
            Arc::clone(&node_peers),
            Arc::new(AtomicU64::new(0)),
            Arc::default(),
            Arc::default(),
            Arc::default(),
        );
        tokio::spawn(node.run());

        // The node's startup dial reaches a closed port and fails.
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert_eq!(node_peers.load(Ordering::Relaxed), 0);

        let (late, _l1, _l2, _l3, _l4, _l5, _l6, _l7, _l8) = NetworkService::new(
            test_config(format!("/ip4/127.0.0.1/tcp/{late_port}"), late_dir.path()),
            None,
            Arc::new(AtomicU64::new(0)),
            Arc::new(AtomicU64::new(0)),
            Arc::default(),
            Arc::default(),
            Arc::default(),
        );
        tokio::spawn(late.run());

        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while node_peers.load(Ordering::Relaxed) == 0 && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert_eq!(
            node_peers.load(Ordering::Relaxed),
            1,
            "node did not redial the bootstrap peer after its first dial failed"
        );
    }
}

#[cfg(test)]
mod two_node_tests {
    use super::*;
    use crate::messages::{BlockSyncRequest, BlockSyncResponse};

    fn test_config(listen_addr: String, data_dir: &std::path::Path) -> NetworkConfig {
        NetworkConfig {
            listen_addr,
            enable_autonat: false,
            enable_kademlia: false,
            data_dir: Some(data_dir.to_path_buf()),
            ..NetworkConfig::default()
        }
    }

    async fn next_block_sync_request(
        inbound: &mut mpsc::Receiver<NetworkMessage>,
    ) -> BlockSyncRequest {
        loop {
            match inbound.recv().await.expect("inbound channel open") {
                NetworkMessage::BlockSyncRequest(request) => return request,
                _ => continue,
            }
        }
    }

    async fn next_block_sync_response(
        inbound: &mut mpsc::Receiver<NetworkMessage>,
    ) -> BlockSyncResponse {
        loop {
            match inbound.recv().await.expect("inbound channel open") {
                NetworkMessage::BlockSyncResponse(response) => return response,
                _ => continue,
            }
        }
    }

    /// 2026-11-21 mainnet rehearsal: a peer asked for slots above its tip answers with an empty response.
    /// The requester delivers it to the node and ends the in-flight request on it, so its next request goes
    /// to that peer at once instead of being skipped until the 30 s request timeout.
    #[tokio::test]
    async fn empty_block_sync_response_ends_the_in_flight_request() {
        let responder_dir = tempfile::tempdir().unwrap();
        let responder_peer = load_or_generate_keypair(Some(responder_dir.path()))
            .public()
            .to_peer_id();
        let responder_port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let (responder, _r1, mut responder_inbound, responder_outbound, _r4, _r5, _r6, _r7, _r8) =
            NetworkService::new(
                test_config(format!("/ip4/127.0.0.1/tcp/{responder_port}"), responder_dir.path()),
                None,
                Arc::new(AtomicU64::new(0)),
                Arc::new(AtomicU64::new(0)),
                Arc::default(),
                Arc::default(),
                Arc::default(),
            );
        tokio::spawn(responder.run());

        let requester_dir = tempfile::tempdir().unwrap();
        let mut requester_config =
            test_config("/ip4/127.0.0.1/tcp/0".into(), requester_dir.path());
        requester_config.bootstrap_peers =
            vec![format!("/ip4/127.0.0.1/tcp/{responder_port}/p2p/{responder_peer}")];
        let requester_peers = Arc::new(AtomicU64::new(0));
        let (requester, _q1, mut requester_inbound, requester_outbound, _q4, _q5, _q6, _q7, _q8) =
            NetworkService::new(
                requester_config,
                None,
                Arc::clone(&requester_peers),
                Arc::new(AtomicU64::new(0)),
                Arc::default(),
                Arc::default(),
                Arc::default(),
            );
        tokio::spawn(requester.run());

        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while requester_peers.load(Ordering::Relaxed) == 0 && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert_eq!(requester_peers.load(Ordering::Relaxed), 1);

        let wait = Duration::from_secs(5);
        for start_slot in [100u64, 200] {
            requester_outbound
                .send(NetworkMessage::BlockSyncRequest(BlockSyncRequest {
                    start_slot,
                    limit: 32,
                    requester_peer_id: None,
                }))
                .await
                .unwrap();
            let request = tokio::time::timeout(wait, next_block_sync_request(&mut responder_inbound))
                .await
                .expect("the request reaches the responder; the previous one is no longer in flight");
            assert_eq!(request.start_slot, start_slot);
            responder_outbound
                .send(NetworkMessage::BlockSyncResponse(BlockSyncResponse {
                    start_slot: request.start_slot,
                    latest_slot: 7,
                    records: Vec::new(),
                    peer_id: request.requester_peer_id.clone(),
                }))
                .await
                .unwrap();
            let response =
                tokio::time::timeout(wait, next_block_sync_response(&mut requester_inbound))
                    .await
                    .expect("the empty response reaches the requester");
            assert_eq!(response.start_slot, start_slot);
            assert_eq!(response.latest_slot, 7);
            assert!(response.records.is_empty());
        }
    }

    fn new_transaction(n: u64) -> NetworkMessage {
        use ace_runtime::types::attestation::{Attestation, Domain};
        NetworkMessage::NewTransaction {
            tx: ace_runtime::types::transaction::Transaction::new(
                n.to_le_bytes().to_vec(),
                Attestation {
                    obj_hash: [0xAA; 32],
                    idcom: [0xBB; 32],
                    domain: Domain::new(1, 0),
                    context_tag: [0; 16],
                    credential: ace_runtime::crypto::TaggedSignature::ed25519([0xCC; 64]),
                },
            ),
            credential_commitment: None,
            source_peer_id: None,
        }
    }

    /// Wait until `inbound` delivers transaction `n`.
    async fn receive_transaction(inbound: &mut mpsc::Receiver<NetworkMessage>, n: u64) {
        loop {
            if let NetworkMessage::NewTransaction { tx, .. } = inbound.recv().await.expect("inbound channel open") {
                if tx.payload == n.to_le_bytes() {
                    return;
                }
            }
        }
    }

    /// Only a transaction that is really sent uses the gossip budget. A node offers the copy of a transaction that a
    /// client sent it, often after it received the same message from another node. Gossipsub does not send it again,
    /// but it used the budget, so new transactions waited behind a load test's copies (2026-12-01).
    #[tokio::test]
    async fn repeated_transactions_do_not_delay_a_new_one() {
        let receiver_dir = tempfile::tempdir().unwrap();
        let receiver_peer = load_or_generate_keypair(Some(receiver_dir.path())).public().to_peer_id();
        let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let (receiver, _r1, mut inbound, _r3, _r4, _r5, _r6, _r7, _r8) = NetworkService::new(
            test_config(format!("/ip4/127.0.0.1/tcp/{port}"), receiver_dir.path()),
            None,
            Arc::default(),
            Arc::default(),
            Arc::default(),
            Arc::default(),
            Arc::default(),
        );
        tokio::spawn(receiver.run());
        let sender_dir = tempfile::tempdir().unwrap();
        let mut config = test_config("/ip4/127.0.0.1/tcp/0".into(), sender_dir.path());
        config.bootstrap_peers = vec![format!("/ip4/127.0.0.1/tcp/{port}/p2p/{receiver_peer}")];
        let (sender, _s1, _s2, outbound, _s4, _s5, _s6, _s7, _s8) = NetworkService::new(
            config,
            None,
            Arc::default(),
            Arc::default(),
            Arc::default(),
            Arc::default(),
            Arc::default(),
        );
        tokio::spawn(sender.run());

        // Retry with new transactions until the two nodes gossip.
        let mut first = 0;
        tokio::time::timeout(Duration::from_secs(20), async {
            loop {
                first += 1;
                outbound.send(new_transaction(first)).await.unwrap();
                let arrived = receive_transaction(&mut inbound, first);
                if tokio::time::timeout(Duration::from_millis(250), arrived).await.is_ok() {
                    break;
                }
            }
        })
        .await
        .expect("the two nodes gossip");

        // At 300 per 200 ms, 2000 repeats would hold the new transaction back for about 1.2 s.
        for _ in 0..2_000 {
            outbound.send(new_transaction(first)).await.unwrap();
        }
        let started = tokio::time::Instant::now();
        outbound.send(new_transaction(u64::MAX)).await.unwrap();
        tokio::time::timeout(Duration::from_secs(10), receive_transaction(&mut inbound, u64::MAX))
            .await
            .expect("the new transaction arrives");
        let waited = started.elapsed();
        println!("the new transaction arrived after {waited:?}");
        assert!(waited < Duration::from_millis(500), "the new transaction waited {waited:?}");
    }

    /// One node gossips 1200 new transactions a second without a growing queue. At about 1000 a second, the rest
    /// waited or were dropped, so the other validators lacked them when a proposal arrived (2026-12-01).
    #[tokio::test]
    async fn one_node_gossips_1200_new_transactions_a_second() {
        let receiver_dir = tempfile::tempdir().unwrap();
        let receiver_peer = load_or_generate_keypair(Some(receiver_dir.path())).public().to_peer_id();
        let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let (receiver, _r1, mut inbound, _r3, _r4, _r5, _r6, _r7, _r8) = NetworkService::new(
            test_config(format!("/ip4/127.0.0.1/tcp/{port}"), receiver_dir.path()),
            None,
            Arc::default(),
            Arc::default(),
            Arc::default(),
            Arc::default(),
            Arc::default(),
        );
        tokio::spawn(receiver.run());
        let sender_dir = tempfile::tempdir().unwrap();
        let mut config = test_config("/ip4/127.0.0.1/tcp/0".into(), sender_dir.path());
        config.bootstrap_peers = vec![format!("/ip4/127.0.0.1/tcp/{port}/p2p/{receiver_peer}")];
        let (sender, _s1, _s2, outbound, _s4, _s5, _s6, _s7, _s8) = NetworkService::new(
            config,
            None,
            Arc::default(),
            Arc::default(),
            Arc::default(),
            Arc::default(),
            Arc::default(),
        );
        tokio::spawn(sender.run());

        // Retry with new transactions until the two nodes gossip.
        let mut first = 0;
        tokio::time::timeout(Duration::from_secs(20), async {
            loop {
                first += 1;
                outbound.send(new_transaction(first)).await.unwrap();
                let arrived = receive_transaction(&mut inbound, first);
                if tokio::time::timeout(Duration::from_millis(250), arrived).await.is_ok() {
                    break;
                }
            }
        })
        .await
        .expect("the two nodes gossip");

        // 12 every 10 ms for 5 s. At 1000 a second, about 1000 transactions, or 1 s, are still queued at the end.
        const COUNT: u64 = 6_000;
        let feeder = tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_millis(10));
            for n in 0..COUNT {
                if n % 12 == 0 {
                    tick.tick().await;
                }
                outbound.send(new_transaction(1_000_000 + n)).await.unwrap();
            }
            (tokio::time::Instant::now(), outbound)
        });
        let mut arrived = 0;
        while arrived < COUNT {
            let msg = tokio::time::timeout(Duration::from_secs(10), inbound.recv()).await;
            let Ok(Some(msg)) = msg else { panic!("only {arrived} of {COUNT} transactions arrived") };
            if let NetworkMessage::NewTransaction { tx, .. } = msg {
                let n = u64::from_le_bytes(tx.payload[..].try_into().unwrap());
                arrived += u64::from(n >= 1_000_000);
            }
        }
        let finished = tokio::time::Instant::now();
        let waited = finished.duration_since(feeder.await.unwrap().0);
        println!("the last transaction arrived {waited:?} after it was sent");
        assert!(waited < Duration::from_millis(500), "the last transaction waited {waited:?}");
    }
}

#[cfg(test)]
mod runtime_admitted_validator_tests {
    use super::*;
    use crate::messages::NetworkPrevote;
    use ace_runtime::crypto::sig_algo::LocalSigningKey;
    use ace_runtime::crypto::SignatureAlgorithm;

    fn test_config(listen_addr: String, data_dir: &std::path::Path) -> NetworkConfig {
        NetworkConfig {
            listen_addr,
            enable_autonat: false,
            enable_kademlia: false,
            data_dir: Some(data_dir.to_path_buf()),
            ..NetworkConfig::default()
        }
    }

    fn prevote(height: u64, voter: [u8; 32], key: &LocalSigningKey, chain_id: u32) -> NetworkMessage {
        NetworkMessage::Prevote(NetworkPrevote {
            height,
            round: 0,
            block_hash: [0x44; 32],
            voter,
            voter_stake: 100,
            signature: key.sign(&crate::messages::prevote_sign_message(
                height,
                0,
                &[0x44; 32],
                &voter,
                chain_id,
            )),
            chain_id,
        })
    }

    /// 2026-11-28 devnet: a validator admitted at runtime has no wallet-backed
    /// identity and is not in the other validators' bootstrap lists. It
    /// published no identity announcement, so the others never mapped its peer
    /// to its idcom and dropped every DirectVote it sent as coming from a
    /// non-validator, also after it reconnected. Its consensus key must
    /// classify it once its admission is known, without a reconnect.
    #[tokio::test]
    async fn runtime_admitted_validator_without_wallet_identity_has_direct_votes_accepted() {
        assert!(
            runtime_admitted_joiner_votes_reach_receiver(true).await,
            "receiver kept dropping the runtime-admitted validator's DirectVotes"
        );
    }

    /// A public RPC node never sends consensus messages.
    /// It must still learn a validator admitted at runtime from the node's
    /// shared validator set alone, accept that validator's identity
    /// announcement and deliver its votes.
    #[tokio::test]
    async fn receiver_that_sends_no_consensus_messages_accepts_runtime_admitted_validator() {
        assert!(
            runtime_admitted_joiner_votes_reach_receiver(false).await,
            "receiver that sends no consensus messages kept rejecting the runtime-admitted validator"
        );
    }

    /// With more than 8 validators no redundant gossip
    /// copy was published, and once a validator peer is classified the direct
    /// fanout skips peers that announced a non-validator identity, so a public
    /// RPC node stopped receiving commit certificates. The sender sends the
    /// certificate as the first designated issuer's node does:
    /// directly, and its gossip copy through the gossip outbound queue.
    #[tokio::test]
    async fn non_validator_peer_receives_commit_certificate_with_more_than_eight_validators() {
        use crate::messages::CommitCertificate;
        use ace_identity::{LoadedIdentity, ACEGF};

        let chain_id = NetworkConfig::default().chain_id;
        let s_id = [0x1au8; 32];
        let v_id = [0x1bu8; 32];
        let s_key = Arc::new(
            LocalSigningKey::from_seed(&[0x51; 32], SignatureAlgorithm::Ed25519).unwrap(),
        );
        let v_key = Arc::new(
            LocalSigningKey::from_seed(&[0x52; 32], SignatureAlgorithm::Ed25519).unwrap(),
        );
        let mut validators = HashSet::from([s_id, v_id]);
        validators.extend((0x20u8..0x27).map(|b| [b; 32]));
        assert_eq!(validators.len(), 9);
        let keys_for = |local: Option<([u8; 32], &Arc<LocalSigningKey>)>| {
            let mut keys = ValidatorAnnounceKeys::default();
            keys.pubkeys.insert(s_id, s_key.public_key());
            keys.pubkeys.insert(v_id, v_key.public_key());
            if let Some((idcom, key)) = local {
                keys.local_idcom = Some(idcom);
                keys.local_signer = Some(Arc::clone(key));
            }
            Arc::new(std::sync::RwLock::new(keys))
        };

        // Sender: a validator both other nodes dial.
        let s_dir = tempfile::tempdir().unwrap();
        let s_peer = load_or_generate_keypair(Some(s_dir.path())).public().to_peer_id();
        let s_port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let s_peers = Arc::new(AtomicU64::new(0));
        let s_validator_peers = Arc::new(AtomicU64::new(0));
        let (s_service, _s1, _s2, s_outbound_tx, s_consensus_tx, _s5, _s6, _s7, _s8) = NetworkService::new(
            test_config(format!("/ip4/127.0.0.1/tcp/{s_port}"), s_dir.path()),
            None,
            Arc::clone(&s_peers),
            Arc::clone(&s_validator_peers),
            Arc::new(std::sync::RwLock::new(validators.clone())),
            keys_for(Some((s_id, &s_key))),
            Arc::default(),
        );
        tokio::spawn(s_service.run());
        let bootstrap = vec![format!("/ip4/127.0.0.1/tcp/{s_port}/p2p/{s_peer}")];

        // A second validator, so the sender classifies a validator peer.
        let v_dir = tempfile::tempdir().unwrap();
        let mut v_config = test_config("/ip4/127.0.0.1/tcp/0".into(), v_dir.path());
        v_config.bootstrap_peers = bootstrap.clone();
        let (v_service, _v1, _v2, _v3, _v4, _v5, _v6, _v7, _v8) = NetworkService::new(
            v_config,
            None,
            Arc::new(AtomicU64::new(0)),
            Arc::new(AtomicU64::new(0)),
            Arc::new(std::sync::RwLock::new(validators.clone())),
            keys_for(Some((v_id, &v_key))),
            Arc::default(),
        );
        tokio::spawn(v_service.run());

        // Public RPC node: a wallet identity whose idcom is not a validator.
        let generated = ACEGF::generate_wallet("passphrase", None).unwrap();
        let identity =
            LoadedIdentity::open(&generated.mnemonic, "passphrase", None, 1, b"").unwrap();
        let r_dir = tempfile::tempdir().unwrap();
        let mut r_config = test_config("/ip4/127.0.0.1/tcp/0".into(), r_dir.path());
        r_config.bootstrap_peers = bootstrap;
        let (r_service, mut r_consensus_rx, _r2, _r3, _r4, _r5, _r6, _r7, _r8) =
            NetworkService::new(
                r_config,
                Some(Arc::new(identity)),
                Arc::new(AtomicU64::new(0)),
                Arc::new(AtomicU64::new(0)),
                Arc::new(std::sync::RwLock::new(validators)),
                keys_for(None),
                Arc::default(),
            );
        tokio::spawn(r_service.run());

        let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
        while (s_peers.load(Ordering::Relaxed) < 2 || s_validator_peers.load(Ordering::Relaxed) < 1)
            && tokio::time::Instant::now() < deadline
        {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert_eq!(s_peers.load(Ordering::Relaxed), 2, "both peers connect to the sender");
        assert_eq!(
            s_validator_peers.load(Ordering::Relaxed),
            1,
            "the sender classifies the second validator"
        );
        // Identity announcements go out every 5 s; let the sender classify the
        // RPC node's non-validator identity, which takes it out of the fanout.
        tokio::time::sleep(Duration::from_secs(12)).await;

        while r_consensus_rx.try_recv().is_ok() {}
        let height = 77;
        // Gossip acceptance verifies every precommit of the certificate.
        let precommit = |voter: [u8; 32], key: &LocalSigningKey| crate::messages::NetworkPrecommit {
            height,
            round: 0,
            block_hash: [0x55; 32],
            voter,
            voter_stake: 100,
            signature: key.sign(&crate::messages::precommit_sign_message(
                height,
                0,
                &[0x55; 32],
                &voter,
                chain_id,
            )),
            chain_id,
        };
        let cert = NetworkMessage::CommitCertificate(CommitCertificate {
            height,
            round: 0,
            block_hash: [0x55; 32],
            chain_id,
            precommits: vec![precommit(s_id, &s_key), precommit(v_id, &v_key)],
        });
        s_consensus_tx.send(cert.clone()).await.unwrap();
        s_outbound_tx.send(cert).await.unwrap();
        let received = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                match r_consensus_rx.recv().await {
                    Some(NetworkMessage::CommitCertificate(c)) if c.height == height => break,
                    Some(_) => continue,
                    None => panic!("consensus channel closed"),
                }
            }
        })
        .await;
        assert!(
            received.is_ok(),
            "the public RPC node did not receive the commit certificate"
        );
    }

    /// Connects a joiner validator (no wallet identity, not a bootstrap peer of
    /// the receiver) to a receiver, admits the joiner in the receiver's shared
    /// validator set after the connection exists, and reports whether the
    /// joiner's prevotes reach the receiver's node within 20 s.
    async fn runtime_admitted_joiner_votes_reach_receiver(receiver_votes: bool) -> bool {
        let chain_id = NetworkConfig::default().chain_id;
        let r_id = [0x0au8; 32];
        let j_id = [0x0bu8; 32];
        let r_key = LocalSigningKey::from_seed(&[0x41; 32], SignatureAlgorithm::Ed25519).unwrap();
        let j_key = Arc::new(
            LocalSigningKey::from_seed(&[0x42; 32], SignatureAlgorithm::Ed25519).unwrap(),
        );

        // Receiver: an existing validator that does not list the joiner as a bootstrap peer.
        let r_dir = tempfile::tempdir().unwrap();
        let r_peer = load_or_generate_keypair(Some(r_dir.path())).public().to_peer_id();
        let r_port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let r_known = Arc::new(std::sync::RwLock::new(HashSet::from([r_id])));
        let r_keys = Arc::new(std::sync::RwLock::new(ValidatorAnnounceKeys::default()));
        r_keys.write().unwrap().pubkeys.insert(r_id, r_key.public_key());
        let r_peers = Arc::new(AtomicU64::new(0));
        let (r_service, mut r_consensus_rx, _r2, _r3, r_consensus_tx, _r5, _r6, _r7, _r8) =
            NetworkService::new(
                test_config(format!("/ip4/127.0.0.1/tcp/{r_port}"), r_dir.path()),
                None,
                Arc::clone(&r_peers),
                Arc::new(AtomicU64::new(0)),
                Arc::clone(&r_known),
                Arc::clone(&r_keys),
                Arc::default(),
            );
        tokio::spawn(r_service.run());

        // Joiner: validator keys, no wallet identity, the receiver as bootstrap peer.
        let j_dir = tempfile::tempdir().unwrap();
        let mut j_config = test_config("/ip4/127.0.0.1/tcp/0".into(), j_dir.path());
        j_config.bootstrap_peers = vec![format!("/ip4/127.0.0.1/tcp/{r_port}/p2p/{r_peer}")];
        let j_keys = Arc::new(std::sync::RwLock::new(ValidatorAnnounceKeys::default()));
        {
            let mut keys = j_keys.write().unwrap();
            keys.pubkeys.insert(j_id, j_key.public_key());
            keys.local_idcom = Some(j_id);
            keys.local_signer = Some(Arc::clone(&j_key));
        }
        let (j_service, _j1, _j2, _j3, j_consensus_tx, _j5, _j6, _j7, _j8) = NetworkService::new(
            j_config,
            None,
            Arc::new(AtomicU64::new(0)),
            Arc::new(AtomicU64::new(0)),
            Arc::new(std::sync::RwLock::new(HashSet::from([j_id]))),
            Arc::clone(&j_keys),
            Arc::default(),
        );
        tokio::spawn(j_service.run());

        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while r_peers.load(Ordering::Relaxed) == 0 && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert_eq!(r_peers.load(Ordering::Relaxed), 1, "joiner did not connect");

        // The joiner is admitted after it connected: the receiver's node publishes the new set.
        r_known.write().unwrap().insert(j_id);
        r_keys.write().unwrap().pubkeys.insert(j_id, j_key.public_key());

        let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
        let mut height = 1;
        loop {
            if tokio::time::Instant::now() >= deadline {
                break false;
            }
            if receiver_votes {
                r_consensus_tx.send(prevote(height, r_id, &r_key, chain_id)).await.unwrap();
            }
            j_consensus_tx.send(prevote(height, j_id, &j_key, chain_id)).await.unwrap();
            height += 1;
            let wait = tokio::time::sleep(Duration::from_millis(500));
            tokio::pin!(wait);
            let mut got = false;
            loop {
                tokio::select! {
                    _ = &mut wait => break,
                    Some(msg) = r_consensus_rx.recv() => {
                        if matches!(&msg, NetworkMessage::Prevote(v) if v.voter == j_id) {
                            got = true;
                            break;
                        }
                    }
                }
            }
            if got {
                break true;
            }
        }
    }
}
