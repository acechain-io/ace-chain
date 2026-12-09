//! Deterministic Bitcoin header-chain verification persisted in ACE state.

use ace_model::state_tree::StateTree;
use bitcoin::block::Header;
use bitcoin::consensus::{deserialize, serialize, Params};
use bitcoin::hashes::Hash as _;
use bitcoin::pow::{CompactTarget, Target, Work};
use bitcoin::Network;
use serde::{Deserialize, Serialize};

use crate::canonical::{delete_record, domain_slot, get_record, put_record};
use crate::error::BridgeError;

const CONFIG_DOMAIN: &[u8] = b"btc:light-client:config:v1";
const TIP_DOMAIN: &[u8] = b"btc:light-client:tip:v1";
const HEADER_DOMAIN: &[u8] = b"btc:light-client:header:v1:";
/// Height -> hash for the finalized canonical chain. Entries are only
/// written once a height is final, so they are immutable and make
/// finality checks O(1) instead of walking the parent chain.
const CANONICAL_DOMAIN: &[u8] = b"btc:light-client:canonical:v1:";
// Headers may be at most six hours ahead of the ACE block time, wider than Bitcoin
// Core's two hours on purpose (commit 68aef1d6): Bitcoin tip timestamps and
// peer-adjusted times can sit near wall clock+2h, while ACE validates against
// deterministic slot_time_ms(genesis, height) which permanently lags wall clock
// after downtime.
const MAX_FUTURE_SECONDS: u32 = 6 * 60 * 60;
const MEDIAN_TIME_SPAN: usize = 11;
/// BIP94 `MAX_TIMEWARP`.
const MAX_TIMEWARP_SECONDS: u32 = 600;
pub const MAX_HEADERS_PER_SUBMISSION: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BitcoinNetwork {
    Mainnet,
    Testnet3,
    Testnet4,
    Signet,
    Regtest,
}

impl BitcoinNetwork {
    fn network(self) -> Network {
        match self {
            Self::Mainnet => Network::Bitcoin,
            Self::Testnet3 => Network::Testnet,
            Self::Testnet4 => Network::Testnet4,
            Self::Signet => Network::Signet,
            Self::Regtest => Network::Regtest,
        }
    }

    fn params(self) -> Params {
        Params::new(self.network())
    }
}

/// Trusted starting point for a light client that does not replay a network
/// from its genesis block.
///
/// The chain is anchored at `headers.last()`. Everything at or below that
/// header is treated as final: inclusion can never be proven for a block below
/// the anchor, and no reorg may rewrite it.
///
/// `headers` must carry exactly [`MEDIAN_TIME_SPAN`] consecutive headers so
/// median-time-past is exact for the very first submitted header, and the
/// anchor must sit on a difficulty retarget boundary so the first retarget
/// after the checkpoint can be validated against a stored epoch start.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BitcoinCheckpoint {
    /// Consecutive 80-byte headers, oldest first, ending at the anchor.
    #[serde(with = "hex_headers")]
    pub headers: Vec<Vec<u8>>,
    /// Height of the last header in `headers`.
    pub height: u32,
    /// Cumulative chainwork of the chain ending at the FIRST header in
    /// `headers`, inclusive of that header's own work, big-endian.
    pub base_chainwork: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BitcoinLightClientConfig {
    pub network: BitcoinNetwork,
    /// Number of blocks after the included block, plus the block itself.
    pub confirmation_depth: u32,
    /// Additional fail-closed bound even before a finalized checkpoint moves.
    pub max_reorg_depth: u32,
    /// Trusted anchor. When absent the chain starts at the network genesis
    /// block, which is only practical for regtest and short signet histories.
    ///
    /// `skip_serializing_if` must never be added here: this config is stored
    /// with bincode, which is not self-describing, so an omitted field makes
    /// the record undecodable.
    #[serde(default)]
    pub checkpoint: Option<BitcoinCheckpoint>,
}

impl BitcoinLightClientConfig {
    pub fn validate(&self) -> Result<(), BridgeError> {
        if self.confirmation_depth == 0 {
            return Err(light_client_error("confirmation_depth must be non-zero"));
        }
        if self.max_reorg_depth == 0 {
            return Err(light_client_error("max_reorg_depth must be non-zero"));
        }
        if let Some(checkpoint) = &self.checkpoint {
            if checkpoint.headers.len() != MEDIAN_TIME_SPAN {
                return Err(light_client_error(format!(
                    "checkpoint must carry exactly {MEDIAN_TIME_SPAN} consecutive headers"
                )));
            }
            let span = MEDIAN_TIME_SPAN as u32 - 1;
            if checkpoint.height < span {
                return Err(light_client_error(
                    "checkpoint height is below the required header span",
                ));
            }
            let params = self.network.params();
            if !params.no_pow_retargeting {
                let interval = u32::try_from(params.difficulty_adjustment_interval())
                    .map_err(|_| light_client_error("difficulty interval exceeds u32"))?;
                if checkpoint.height % interval != 0 {
                    return Err(light_client_error(
                        "checkpoint anchor must sit on a difficulty retarget boundary",
                    ));
                }
            }
        }
        Ok(())
    }

    /// Lowest height for which a header is stored. Walking below it is an error.
    pub fn base_height(&self) -> u32 {
        self.checkpoint
            .as_ref()
            .map(|checkpoint| {
                checkpoint
                    .height
                    .saturating_sub(MEDIAN_TIME_SPAN as u32 - 1)
            })
            .unwrap_or(0)
    }

    /// Heights at or below this are final by construction and never reorg.
    fn finalized_floor(&self) -> u32 {
        self.checkpoint
            .as_ref()
            .map(|checkpoint| checkpoint.height)
            .unwrap_or(0)
    }
}

/// Hex strings in human-readable formats (genesis JSON), raw bytes otherwise
/// (bincode state encoding).
mod hex_headers {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub fn serialize<S: Serializer>(headers: &[Vec<u8>], serializer: S) -> Result<S::Ok, S::Error> {
        if serializer.is_human_readable() {
            let encoded: Vec<String> = headers.iter().map(hex::encode).collect();
            encoded.serialize(serializer)
        } else {
            headers.serialize(serializer)
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Vec<Vec<u8>>, D::Error> {
        if deserializer.is_human_readable() {
            let encoded = Vec::<String>::deserialize(deserializer)?;
            encoded
                .iter()
                .map(|value| hex::decode(value.trim()).map_err(serde::de::Error::custom))
                .collect()
        } else {
            Vec::<Vec<u8>>::deserialize(deserializer)
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredHeader {
    pub hash: [u8; 32],
    pub parent: [u8; 32],
    pub header: Vec<u8>,
    pub height: u32,
    pub chainwork: [u8; 32],
}

impl StoredHeader {
    fn parsed_header(&self) -> Result<Header, BridgeError> {
        deserialize(&self.header)
            .map_err(|error| light_client_error(format!("stored header is corrupt: {error}")))
    }

    fn work(&self) -> Work {
        Work::from_be_bytes(self.chainwork)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BitcoinTip {
    pub hash: [u8; 32],
    pub height: u32,
    pub chainwork: [u8; 32],
    pub finalized_hash: [u8; 32],
    pub finalized_height: u32,
}

pub struct BitcoinLightClient;

impl BitcoinLightClient {
    pub fn initialize(
        state: &mut StateTree,
        config: BitcoinLightClientConfig,
    ) -> Result<BitcoinTip, BridgeError> {
        config.validate()?;
        if let Some(existing) = Self::config(state)? {
            if existing != config {
                return Err(light_client_error(
                    "light client is already initialized with different parameters",
                ));
            }
            return Self::tip(state)?.ok_or_else(|| light_client_error("missing initialized tip"));
        }

        let anchor = match config.checkpoint.clone() {
            None => {
                let genesis = bitcoin::constants::genesis_block(config.network.network()).header;
                genesis.validate_pow(genesis.target()).map_err(|error| {
                    light_client_error(format!("invalid network genesis: {error}"))
                })?;
                let node = stored_header(genesis, 0, genesis.work());
                put_record(state, &header_key(&node.hash), &node)?;
                put_canonical(state, 0, &node.hash)?;
                node
            }
            Some(checkpoint) => Self::install_checkpoint(state, &config, &checkpoint)?,
        };

        let tip = BitcoinTip {
            hash: anchor.hash,
            height: anchor.height,
            chainwork: anchor.chainwork,
            finalized_hash: anchor.hash,
            finalized_height: anchor.height,
        };
        put_record(state, &config_key(), &config)?;
        put_record(state, &tip_key(), &tip)?;
        Ok(tip)
    }

    /// Validate and store the checkpoint header span, returning the anchor.
    ///
    /// Every supplied header is fully proof-of-work checked and chain-linked.
    /// Only the cumulative work preceding the span is trusted input; it cannot
    /// be recomputed without the omitted history.
    fn install_checkpoint(
        state: &mut StateTree,
        config: &BitcoinLightClientConfig,
        checkpoint: &BitcoinCheckpoint,
    ) -> Result<StoredHeader, BridgeError> {
        let params = config.network.params();
        let base_height = config.base_height();
        let mut cumulative = Work::from_be_bytes(checkpoint.base_chainwork);
        let mut previous: Option<StoredHeader> = None;

        for (offset, bytes) in checkpoint.headers.iter().enumerate() {
            if bytes.len() != 80 {
                return Err(light_client_error(format!(
                    "checkpoint header must be 80 bytes, got {}",
                    bytes.len()
                )));
            }
            let header: Header = deserialize(bytes).map_err(|error| {
                light_client_error(format!("invalid checkpoint header encoding: {error}"))
            })?;
            let target = Target::from_compact(header.bits);
            if target == Target::ZERO
                || target > params.max_attainable_target
                || target.to_compact_lossy() != header.bits
            {
                return Err(light_client_error(
                    "checkpoint header has an invalid or non-canonical target",
                ));
            }
            header.validate_pow(target).map_err(|error| {
                light_client_error(format!("invalid checkpoint proof of work: {error}"))
            })?;

            let height = base_height
                .checked_add(offset as u32)
                .ok_or_else(|| light_client_error("checkpoint height overflow"))?;
            match &previous {
                None => {
                    // The first header's cumulative work must at least cover
                    // its own work; the rest of the prefix is trusted.
                    if Work::from_be_bytes(checkpoint.base_chainwork) < target.to_work() {
                        return Err(light_client_error(
                            "checkpoint base_chainwork is below the anchor prefix work",
                        ));
                    }
                }
                Some(parent) => {
                    if header.prev_blockhash.to_byte_array() != parent.hash {
                        return Err(light_client_error("checkpoint headers are not consecutive"));
                    }
                    cumulative = cumulative + target.to_work();
                }
            }
            let node = stored_header(header, height, cumulative);
            put_record(state, &header_key(&node.hash), &node)?;
            put_canonical(state, height, &node.hash)?;
            previous = Some(node);
        }

        let anchor = previous.ok_or_else(|| light_client_error("checkpoint has no headers"))?;
        if anchor.height != checkpoint.height {
            return Err(light_client_error(
                "checkpoint height does not match the supplied header span",
            ));
        }
        Ok(anchor)
    }

    pub fn config(state: &StateTree) -> Result<Option<BitcoinLightClientConfig>, BridgeError> {
        get_record(state, &config_key())
    }

    pub fn tip(state: &StateTree) -> Result<Option<BitcoinTip>, BridgeError> {
        get_record(state, &tip_key())
    }

    pub fn header(state: &StateTree, hash: &[u8; 32]) -> Result<Option<StoredHeader>, BridgeError> {
        get_record(state, &header_key(hash))
    }

    pub fn submit_headers(
        state: &mut StateTree,
        encoded_headers: &[Vec<u8>],
        current_time: u64,
    ) -> Result<BitcoinTip, BridgeError> {
        if encoded_headers.is_empty() || encoded_headers.len() > MAX_HEADERS_PER_SUBMISSION {
            return Err(light_client_error(format!(
                "header count must be between 1 and {MAX_HEADERS_PER_SUBMISSION}"
            )));
        }
        let snapshot = state.snapshot();
        match Self::submit_headers_inner(state, encoded_headers, current_time) {
            Ok(tip) => Ok(tip),
            Err(error) => {
                state.rollback(snapshot);
                Err(error)
            }
        }
    }

    fn submit_headers_inner(
        state: &mut StateTree,
        encoded_headers: &[Vec<u8>],
        current_time: u64,
    ) -> Result<BitcoinTip, BridgeError> {
        let config = Self::config(state)?
            .ok_or_else(|| light_client_error("light client is not initialized"))?;
        let mut tip =
            Self::tip(state)?.ok_or_else(|| light_client_error("light client tip is missing"))?;
        let current_time = u32::try_from(current_time)
            .map_err(|_| light_client_error("current_time exceeds Bitcoin u32 range"))?;

        for bytes in encoded_headers {
            if bytes.len() != 80 {
                return Err(light_client_error(format!(
                    "Bitcoin header must be 80 bytes, got {}",
                    bytes.len()
                )));
            }
            let header: Header = deserialize(bytes)
                .map_err(|error| light_client_error(format!("invalid header encoding: {error}")))?;
            let hash = header.block_hash().to_byte_array();
            if Self::header(state, &hash)?.is_some() {
                continue;
            }
            if header.time > current_time.saturating_add(MAX_FUTURE_SECONDS) {
                return Err(light_client_error(
                    "header time is more than six hours in the future",
                ));
            }
            let parent_hash = header.prev_blockhash.to_byte_array();
            let parent = Self::header(state, &parent_hash)?
                .ok_or_else(|| light_client_error("header parent is unknown"))?;
            let height = parent
                .height
                .checked_add(1)
                .ok_or_else(|| light_client_error("Bitcoin height overflow"))?;
            let median_time = median_time_past(state, &parent, config.base_height())?;
            if header.time <= median_time {
                return Err(light_client_error(format!(
                    "header time {} is not above median-time-past {median_time}",
                    header.time
                )));
            }
            check_timewarp(config.network, height, header.time, parent.parsed_header()?.time)?;
            let required_bits = required_bits(state, &config, &parent, height, header.time)?;
            if header.bits != required_bits {
                return Err(light_client_error(format!(
                    "unexpected difficulty bits {:08x}, required {:08x}",
                    header.bits.to_consensus(),
                    required_bits.to_consensus()
                )));
            }
            let target = Target::from_compact(header.bits);
            if target == Target::ZERO
                || target > config.network.params().max_attainable_target
                || target.to_compact_lossy() != header.bits
            {
                return Err(light_client_error(
                    "invalid or non-canonical proof-of-work target",
                ));
            }
            header
                .validate_pow(target)
                .map_err(|error| light_client_error(format!("invalid proof of work: {error}")))?;
            let chainwork = parent.work() + target.to_work();
            let node = stored_header(header, height, chainwork);
            put_record(state, &header_key(&hash), &node)?;

            if better_tip(&node, &tip) {
                enforce_reorg_bounds(state, &config, &tip, &node)?;
                tip = advance_tip(state, &config, &tip, &node)?;
                put_record(state, &tip_key(), &tip)?;
            }
        }
        Ok(tip)
    }

    pub fn confirmations(state: &StateTree, hash: &[u8; 32]) -> Result<Option<u32>, BridgeError> {
        let Some(node) = Self::header(state, hash)? else {
            return Ok(None);
        };
        let Some(tip) = Self::tip(state)? else {
            return Ok(None);
        };
        let Some(config) = Self::config(state)? else {
            return Ok(None);
        };
        if node.height > tip.height {
            return Ok(Some(0));
        }
        // Finalized heights resolve through the immutable canonical index.
        // Only the unfinalized suffix is walked, which is bounded by the
        // configured confirmation depth.
        let on_canonical_chain = if node.height <= tip.finalized_height {
            canonical_at(state, node.height)? == Some(node.hash)
        } else {
            ancestor_at(state, tip.hash, node.height, config.base_height())?.hash == node.hash
        };
        if !on_canonical_chain {
            return Ok(Some(0));
        }
        Ok(Some(tip.height - node.height + 1))
    }

    /// Constant-time finality check.
    ///
    /// Walking the parent chain here would let any permissionless proof
    /// submission force work proportional to the age of the referenced block.
    pub fn is_finalized(state: &StateTree, hash: &[u8; 32]) -> Result<bool, BridgeError> {
        let Some(node) = Self::header(state, hash)? else {
            return Ok(false);
        };
        let Some(tip) = Self::tip(state)? else {
            return Ok(false);
        };
        if node.height > tip.finalized_height {
            return Ok(false);
        }
        Ok(canonical_at(state, node.height)? == Some(node.hash))
    }

    /// Move the finalized checkpoint back to an earlier finalized block.
    ///
    /// Recovery after a Bitcoin reorg deeper than `confirmation_depth`.
    /// Only
    /// finality moves: no header is written, and the chain that wins afterwards
    /// is still chosen by proof of work under the usual reorg bounds.
    pub fn rewind_finality(
        state: &mut StateTree,
        height: u32,
        hash: &[u8; 32],
    ) -> Result<BitcoinTip, BridgeError> {
        let config = Self::config(state)?
            .ok_or_else(|| light_client_error("light client is not initialized"))?;
        let mut tip =
            Self::tip(state)?.ok_or_else(|| light_client_error("light client tip is missing"))?;
        if height >= tip.finalized_height || height < config.finalized_floor() {
            return Err(light_client_error(
                "rewind height must be below the finalized height and not below the checkpoint",
            ));
        }
        // Measured from the tip, like `enforce_reorg_bounds`, so repeated
        // rewinds cannot walk finality further back than one deep reorg.
        if tip.height - height > config.max_reorg_depth {
            return Err(light_client_error(format!(
                "rewind depth {} below the tip exceeds configured maximum {}",
                tip.height - height,
                config.max_reorg_depth
            )));
        }
        if canonical_at(state, height)? != Some(*hash) {
            return Err(light_client_error(
                "rewind hash is not the finalized block at that height",
            ));
        }
        // The finality index is no longer final above `height`. Backfill stops
        // at the first matching entry, so a stale entry left here could match a
        // later chain and leave another chain's blocks indexed below it.
        for stale in height + 1..=tip.finalized_height {
            delete_record(state, &canonical_key(stale));
        }
        tip.finalized_height = height;
        tip.finalized_hash = *hash;
        put_record(state, &tip_key(), &tip)?;
        Ok(tip)
    }
}

fn stored_header(header: Header, height: u32, chainwork: Work) -> StoredHeader {
    StoredHeader {
        hash: header.block_hash().to_byte_array(),
        parent: header.prev_blockhash.to_byte_array(),
        header: serialize(&header),
        height,
        chainwork: chainwork.to_be_bytes(),
    }
}

fn better_tip(candidate: &StoredHeader, tip: &BitcoinTip) -> bool {
    let candidate_work = candidate.work();
    let tip_work = Work::from_be_bytes(tip.chainwork);
    candidate_work > tip_work || (candidate_work == tip_work && candidate.hash < tip.hash)
}

fn advance_tip(
    state: &mut StateTree,
    config: &BitcoinLightClientConfig,
    old_tip: &BitcoinTip,
    node: &StoredHeader,
) -> Result<BitcoinTip, BridgeError> {
    // A checkpointed chain can never finalize below its trusted anchor, and
    // a heavier but shorter chain never lowers finality: only
    // `rewind_finality` moves it back.
    let floor = config.finalized_floor().max(old_tip.finalized_height);
    // Count confirmations down from the tip, skipping min-difficulty blocks.
    let params = config.network.params();
    let mut counted = 0;
    let mut cursor = node.clone();
    let finalized = loop {
        if cursor.height <= floor {
            break cursor;
        }
        let parent = parent_of(state, &cursor, config.base_height())?;
        if !is_min_difficulty_exception(&params, &cursor, &parent)? {
            counted += 1;
            if counted == config.confirmation_depth {
                break cursor;
            }
        }
        cursor = parent;
    };
    let finalized_height = finalized.height;
    record_canonical_finalized(state, config, &finalized)?;
    Ok(BitcoinTip {
        hash: node.hash,
        height: node.height,
        chainwork: node.chainwork,
        finalized_hash: finalized.hash,
        finalized_height,
    })
}

/// Extend the height -> hash index up to the newly finalized block.
///
/// The index holds finalized heights only, and the new chain contains the
/// previous finalized block, so the walk ends at the previous finalized
/// height. Its length is the finality advance, which every indexed height
/// needs anyway.
fn record_canonical_finalized(
    state: &mut StateTree,
    config: &BitcoinLightClientConfig,
    finalized: &StoredHeader,
) -> Result<(), BridgeError> {
    let base_height = config.base_height();
    let mut node = finalized.clone();
    while canonical_at(state, node.height)? != Some(node.hash) {
        put_canonical(state, node.height, &node.hash)?;
        if node.height == base_height {
            return Ok(());
        }
        node = parent_of(state, &node, base_height)?;
    }
    Ok(())
}

fn enforce_reorg_bounds(
    state: &StateTree,
    config: &BitcoinLightClientConfig,
    old_tip: &BitcoinTip,
    candidate: &StoredHeader,
) -> Result<(), BridgeError> {
    let candidate_finalized_ancestor = ancestor_at(
        state,
        candidate.hash,
        old_tip.finalized_height,
        config.base_height(),
    )?;
    if candidate_finalized_ancestor.hash != old_tip.finalized_hash {
        return Err(light_client_error(
            "candidate chain conflicts with finalized checkpoint",
        ));
    }
    let fork = common_ancestor(state, old_tip.hash, candidate.hash, config.base_height())?;
    let reorg_depth = old_tip.height - fork.height;
    if reorg_depth > config.max_reorg_depth {
        return Err(light_client_error(format!(
            "reorg depth {reorg_depth} exceeds configured maximum {}",
            config.max_reorg_depth
        )));
    }
    Ok(())
}

fn common_ancestor(
    state: &StateTree,
    first_hash: [u8; 32],
    second_hash: [u8; 32],
    base_height: u32,
) -> Result<StoredHeader, BridgeError> {
    let mut first = BitcoinLightClient::header(state, &first_hash)?
        .ok_or_else(|| light_client_error("first reorg tip is missing"))?;
    let mut second = BitcoinLightClient::header(state, &second_hash)?
        .ok_or_else(|| light_client_error("second reorg tip is missing"))?;
    while first.height > second.height {
        first = parent_of(state, &first, base_height)?;
    }
    while second.height > first.height {
        second = parent_of(state, &second, base_height)?;
    }
    while first.hash != second.hash {
        first = parent_of(state, &first, base_height)?;
        second = parent_of(state, &second, base_height)?;
    }
    Ok(first)
}

fn ancestor_at(
    state: &StateTree,
    hash: [u8; 32],
    height: u32,
    base_height: u32,
) -> Result<StoredHeader, BridgeError> {
    let mut node = BitcoinLightClient::header(state, &hash)?
        .ok_or_else(|| light_client_error("header is missing"))?;
    if height > node.height {
        return Err(light_client_error("requested ancestor is above header"));
    }
    if height < base_height {
        return Err(light_client_error(
            "requested ancestor is below the light client base height",
        ));
    }
    while node.height > height {
        node = parent_of(state, &node, base_height)?;
    }
    Ok(node)
}

fn parent_of(
    state: &StateTree,
    node: &StoredHeader,
    base_height: u32,
) -> Result<StoredHeader, BridgeError> {
    if node.height == 0 {
        return Err(light_client_error("genesis header has no parent"));
    }
    if node.height <= base_height {
        return Err(light_client_error(
            "no header is stored below the light client base height",
        ));
    }
    BitcoinLightClient::header(state, &node.parent)?
        .ok_or_else(|| light_client_error("stored parent header is missing"))
}

fn median_time_past(
    state: &StateTree,
    parent: &StoredHeader,
    base_height: u32,
) -> Result<u32, BridgeError> {
    let mut times = Vec::with_capacity(MEDIAN_TIME_SPAN);
    let mut node = parent.clone();
    loop {
        times.push(node.parsed_header()?.time);
        if times.len() == MEDIAN_TIME_SPAN || node.height == 0 || node.height == base_height {
            break;
        }
        node = parent_of(state, &node, base_height)?;
    }
    times.sort_unstable();
    Ok(times[times.len() / 2])
}

fn canonical_key(height: u32) -> [u8; 32] {
    domain_slot(CANONICAL_DOMAIN, &height.to_le_bytes())
}

fn canonical_at(state: &StateTree, height: u32) -> Result<Option<[u8; 32]>, BridgeError> {
    get_record(state, &canonical_key(height))
}

fn put_canonical(state: &mut StateTree, height: u32, hash: &[u8; 32]) -> Result<(), BridgeError> {
    put_record(state, &canonical_key(height), hash)
}

fn required_bits(
    state: &StateTree,
    config: &BitcoinLightClientConfig,
    parent: &StoredHeader,
    next_height: u32,
    next_time: u32,
) -> Result<CompactTarget, BridgeError> {
    let params = config.network.params();
    let parent_header = parent.parsed_header()?;
    if params.no_pow_retargeting {
        return Ok(parent_header.bits);
    }
    let interval = u32::try_from(params.difficulty_adjustment_interval())
        .map_err(|_| light_client_error("difficulty interval exceeds u32"))?;
    if next_height % interval == 0 {
        let epoch_start = ancestor_at(
            state,
            parent.hash,
            next_height - interval,
            config.base_height(),
        )?;
        return Ok(retarget_bits(
            config.network,
            &epoch_start.parsed_header()?,
            &parent_header,
            &params,
        ));
    }
    if !params.allow_min_difficulty_blocks {
        return Ok(parent_header.bits);
    }
    if u64::from(next_time)
        > u64::from(parent_header.time).saturating_add(params.pow_target_spacing * 2)
    {
        return Ok(params.max_attainable_target.to_compact_lossy());
    }

    let pow_limit = params.max_attainable_target.to_compact_lossy();
    let mut cursor = parent.clone();
    let mut cursor_header = parent_header;
    // The checkpoint anchor sits on a retarget boundary, so this walk always
    // terminates at or above the light client base height.
    while cursor.height % interval != 0 && cursor_header.bits == pow_limit {
        cursor = parent_of(state, &cursor, config.base_height())?;
        cursor_header = cursor.parsed_header()?;
    }
    Ok(cursor_header.bits)
}

/// BIP94 (Testnet4): the first block of a difficulty epoch may not be more
/// than `MAX_TIMEWARP_SECONDS` earlier than its parent, as in Core's
/// `ContextualCheckBlockHeader` with `enforce_BIP94`.
fn check_timewarp(
    network: BitcoinNetwork,
    height: u32,
    time: u32,
    parent_time: u32,
) -> Result<(), BridgeError> {
    if network != BitcoinNetwork::Testnet4
        || u64::from(height) % network.params().difficulty_adjustment_interval() != 0
        || time >= parent_time.saturating_sub(MAX_TIMEWARP_SECONDS)
    {
        return Ok(());
    }
    Err(light_client_error(format!(
        "retarget block time {time} is more than {MAX_TIMEWARP_SECONDS} seconds before its parent's {parent_time}"
    )))
}

/// Whether `node` took the min-difficulty branch of `required_bits`: allowed
/// after two block intervals without a block, off a retarget boundary.
fn is_min_difficulty_exception(
    params: &Params,
    node: &StoredHeader,
    parent: &StoredHeader,
) -> Result<bool, BridgeError> {
    if params.no_pow_retargeting || !params.allow_min_difficulty_blocks {
        return Ok(false);
    }
    let interval = u32::try_from(params.difficulty_adjustment_interval())
        .map_err(|_| light_client_error("difficulty interval exceeds u32"))?;
    if node.height % interval == 0 {
        return Ok(false);
    }
    Ok(u64::from(node.parsed_header()?.time)
        > u64::from(parent.parsed_header()?.time).saturating_add(params.pow_target_spacing * 2))
}

/// Core's CalculateNextWorkRequired. BIP94 (Testnet4) scales the bits of the
/// epoch's first block; other networks scale the bits of its last block. A
/// backwards timespan clamps instead of wrapping.
fn retarget_bits(
    network: BitcoinNetwork,
    epoch_first: &Header,
    epoch_last: &Header,
    params: &Params,
) -> CompactTarget {
    let base = if network == BitcoinNetwork::Testnet4 {
        epoch_first.bits
    } else {
        epoch_last.bits
    };
    let timespan = epoch_last.time.saturating_sub(epoch_first.time);
    CompactTarget::from_next_work_required(base, u64::from(timespan), params)
}

fn header_key(hash: &[u8; 32]) -> [u8; 32] {
    domain_slot(HEADER_DOMAIN, hash)
}

fn config_key() -> [u8; 32] {
    domain_slot(CONFIG_DOMAIN, &[])
}

fn tip_key() -> [u8; 32] {
    domain_slot(TIP_DOMAIN, &[])
}

fn light_client_error(message: impl Into<String>) -> BridgeError {
    BridgeError::BitcoinLightClient(message.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::block::Version;
    use bitcoin::hash_types::TxMerkleNode;

    fn config() -> BitcoinLightClientConfig {
        BitcoinLightClientConfig {
            network: BitcoinNetwork::Regtest,
            confirmation_depth: 3,
            max_reorg_depth: 3,
            checkpoint: None,
        }
    }

    fn mine(parent: &Header, time: u32, salt: u8) -> Header {
        let mut header = Header {
            version: Version::ONE,
            prev_blockhash: parent.block_hash(),
            merkle_root: TxMerkleNode::from_byte_array([salt; 32]),
            time,
            bits: parent.bits,
            nonce: 0,
        };
        while header.validate_pow(header.target()).is_err() {
            header.nonce = header.nonce.checked_add(1).expect("regtest nonce space");
        }
        header
    }

    #[test]
    fn initializes_with_network_genesis() {
        let mut state = StateTree::new();
        let tip = BitcoinLightClient::initialize(&mut state, config()).unwrap();
        assert_eq!(tip.height, 0);
        assert_eq!(tip.finalized_height, 0);
        assert!(BitcoinLightClient::is_finalized(&state, &tip.hash).unwrap());
    }

    /// BIP94 was not enforced, so a Testnet4 epoch's
    /// first block could predate its parent and warp the next retarget.
    #[test]
    fn testnet4_retarget_block_cannot_predate_its_parent_by_more_than_600_seconds() {
        let parent_time = 1_800_000_000;
        assert!(check_timewarp(BitcoinNetwork::Testnet4, 4032, parent_time - 601, parent_time).is_err());
        check_timewarp(BitcoinNetwork::Testnet4, 4032, parent_time - 600, parent_time).unwrap();
        // Off a retarget boundary, and on networks without BIP94, only median-time-past applies.
        check_timewarp(BitcoinNetwork::Testnet4, 4033, parent_time - 601, parent_time).unwrap();
        check_timewarp(BitcoinNetwork::Mainnet, 4032, parent_time - 601, parent_time).unwrap();
    }

    #[test]
    fn accepts_valid_headers_and_advances_finality() {
        let mut state = StateTree::new();
        BitcoinLightClient::initialize(&mut state, config()).unwrap();
        let genesis = bitcoin::constants::genesis_block(Network::Regtest).header;
        let first = mine(&genesis, genesis.time + 1, 1);
        let second = mine(&first, first.time + 1, 2);
        let third = mine(&second, second.time + 1, 3);
        let tip = BitcoinLightClient::submit_headers(
            &mut state,
            &[serialize(&first), serialize(&second), serialize(&third)],
            u64::from(third.time),
        )
        .unwrap();

        assert_eq!(tip.height, 3);
        assert_eq!(tip.finalized_height, 1);
        assert_eq!(
            BitcoinLightClient::confirmations(&state, &first.block_hash().to_byte_array()).unwrap(),
            Some(3)
        );
        assert!(
            BitcoinLightClient::is_finalized(&state, &first.block_hash().to_byte_array()).unwrap()
        );
        assert!(
            !BitcoinLightClient::is_finalized(&state, &second.block_hash().to_byte_array())
                .unwrap()
        );
    }

    #[test]
    fn rejects_bad_pow_and_rolls_back_batch() {
        let mut state = StateTree::new();
        let initial = BitcoinLightClient::initialize(&mut state, config()).unwrap();
        let genesis = bitcoin::constants::genesis_block(Network::Regtest).header;
        let valid = mine(&genesis, genesis.time + 1, 1);
        let mut invalid = mine(&valid, valid.time + 1, 2);
        invalid.nonce = invalid.nonce.wrapping_add(1);
        while invalid.validate_pow(invalid.target()).is_ok() {
            invalid.nonce = invalid.nonce.wrapping_add(1);
        }

        assert!(BitcoinLightClient::submit_headers(
            &mut state,
            &[serialize(&valid), serialize(&invalid)],
            u64::from(invalid.time),
        )
        .is_err());
        assert_eq!(BitcoinLightClient::tip(&state).unwrap(), Some(initial));
        assert!(
            BitcoinLightClient::header(&state, &valid.block_hash().to_byte_array())
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn rejects_unknown_parent_and_future_time() {
        let mut state = StateTree::new();
        BitcoinLightClient::initialize(&mut state, config()).unwrap();
        let genesis = bitcoin::constants::genesis_block(Network::Regtest).header;
        let orphan_parent = mine(&genesis, genesis.time + 1, 7);
        let orphan = mine(&orphan_parent, orphan_parent.time + 1, 8);
        assert!(BitcoinLightClient::submit_headers(
            &mut state,
            &[serialize(&orphan)],
            u64::from(orphan.time),
        )
        .is_err());

        // The error named two hours while the limit is six.
        let future = mine(&genesis, genesis.time + MAX_FUTURE_SECONDS + 1, 9);
        let error = BitcoinLightClient::submit_headers(
            &mut state,
            &[serialize(&future)],
            u64::from(genesis.time),
        )
        .unwrap_err();
        assert!(error.to_string().contains("six hours"), "{error}");
    }

    #[test]
    fn finalized_checkpoint_rejects_deep_competing_chain() {
        let mut state = StateTree::new();
        BitcoinLightClient::initialize(&mut state, config()).unwrap();
        let genesis = bitcoin::constants::genesis_block(Network::Regtest).header;
        let a1 = mine(&genesis, genesis.time + 1, 1);
        let a2 = mine(&a1, a1.time + 1, 2);
        let a3 = mine(&a2, a2.time + 1, 3);
        BitcoinLightClient::submit_headers(
            &mut state,
            &[serialize(&a1), serialize(&a2), serialize(&a3)],
            u64::from(a3.time),
        )
        .unwrap();

        let b1 = mine(&genesis, genesis.time + 2, 11);
        let b2 = mine(&b1, b1.time + 1, 12);
        let b3 = mine(&b2, b2.time + 1, 13);
        let b4 = mine(&b3, b3.time + 1, 14);
        assert!(BitcoinLightClient::submit_headers(
            &mut state,
            &[
                serialize(&b1),
                serialize(&b2),
                serialize(&b3),
                serialize(&b4)
            ],
            u64::from(b4.time),
        )
        .is_err());
        assert_eq!(
            BitcoinLightClient::tip(&state).unwrap().unwrap().hash,
            a3.block_hash().to_byte_array()
        );
    }

    #[test]
    fn rewinding_finality_recovers_from_a_reorg_deeper_than_finality() {
        let config = BitcoinLightClientConfig {
            max_reorg_depth: 6,
            ..config()
        };
        let mut state = StateTree::new();
        BitcoinLightClient::initialize(&mut state, config).unwrap();
        let genesis = bitcoin::constants::genesis_block(Network::Regtest).header;
        let a1 = mine(&genesis, genesis.time + 1, 1);
        let a2 = mine(&a1, a1.time + 1, 2);
        let a3 = mine(&a2, a2.time + 1, 3);
        let a4 = mine(&a3, a3.time + 1, 4);
        BitcoinLightClient::submit_headers(
            &mut state,
            &[serialize(&a1), serialize(&a2), serialize(&a3), serialize(&a4)],
            u64::from(a4.time),
        )
        .unwrap();
        // The heavier chain forks after a1, below the finalized a2: rejected.
        let b2 = mine(&a1, a1.time + 2, 12);
        let b3 = mine(&b2, b2.time + 1, 13);
        let b4 = mine(&b3, b3.time + 1, 14);
        let b5 = mine(&b4, b4.time + 1, 15);
        let branch = [serialize(&b2), serialize(&b3), serialize(&b4), serialize(&b5)];
        assert!(
            BitcoinLightClient::submit_headers(&mut state, &branch, u64::from(b5.time)).is_err()
        );

        let a1_hash = a1.block_hash().to_byte_array();
        // Only a block already recorded as final at that height is accepted.
        assert!(BitcoinLightClient::rewind_finality(
            &mut state,
            1,
            &b2.block_hash().to_byte_array()
        )
        .is_err());
        let tip = BitcoinLightClient::rewind_finality(&mut state, 1, &a1_hash).unwrap();
        assert_eq!((tip.finalized_height, tip.finalized_hash), (1, a1_hash));
        // Finality only moves back.
        assert!(BitcoinLightClient::rewind_finality(&mut state, 1, &a1_hash).is_err());
        // The index above the new finalized height is cleared: backfill stops at
        // the first matching entry, so a stale a2 could later shadow another chain.
        assert_eq!(canonical_at(&state, 2).unwrap(), None);

        let tip = BitcoinLightClient::submit_headers(&mut state, &branch, u64::from(b5.time))
            .unwrap();
        assert_eq!(tip.hash, b5.block_hash().to_byte_array());
        assert_eq!(tip.finalized_height, 3);
        assert!(
            BitcoinLightClient::is_finalized(&state, &b3.block_hash().to_byte_array()).unwrap()
        );
        assert!(
            !BitcoinLightClient::is_finalized(&state, &a2.block_hash().to_byte_array()).unwrap()
        );
    }

    #[test]
    fn rewinding_finality_is_bounded_by_max_reorg_depth() {
        let mut state = StateTree::new();
        BitcoinLightClient::initialize(&mut state, config()).unwrap();
        let genesis = bitcoin::constants::genesis_block(Network::Regtest).header;
        let mut headers = Vec::new();
        let mut parent = genesis;
        for salt in 1..=7u8 {
            let next = mine(&parent, parent.time + 1, salt);
            headers.push(serialize(&next));
            parent = next;
        }
        let tip = BitcoinLightClient::submit_headers(&mut state, &headers, u64::from(parent.time))
            .unwrap();
        assert_eq!(tip.finalized_height, 5);
        let genesis_hash = genesis.block_hash().to_byte_array();
        // Depth is measured from the tip (7), so repeated rewinds cannot add up:
        // height 4 is 3 below the tip and allowed, height 3 is 4 below and refused.
        let four = canonical_at(&state, 4).unwrap().unwrap();
        let three = canonical_at(&state, 3).unwrap().unwrap();
        let error = BitcoinLightClient::rewind_finality(&mut state, 3, &three).unwrap_err();
        assert!(error.to_string().contains("exceeds configured maximum"), "{error}");
        BitcoinLightClient::rewind_finality(&mut state, 4, &four).unwrap();
        assert!(BitcoinLightClient::rewind_finality(&mut state, 3, &three).is_err());
        assert!(BitcoinLightClient::rewind_finality(&mut state, 0, &genesis_hash).is_err());
    }

    /// Submits `count` headers on top of genesis and returns them with the tip.
    fn regtest_headers(state: &mut StateTree, count: u8) -> (Vec<Header>, BitcoinTip) {
        let genesis = bitcoin::constants::genesis_block(Network::Regtest).header;
        let mut chain = Vec::new();
        let mut parent = genesis;
        for salt in 1..=count {
            let next = mine(&parent, parent.time + 1, salt);
            chain.push(next);
            parent = next;
        }
        let encoded: Vec<_> = chain.iter().map(serialize).collect();
        let tip = BitcoinLightClient::submit_headers(state, &encoded, u64::from(parent.time))
            .unwrap();
        (chain, tip)
    }

    // Regtest has one difficulty, so a heavier chain is always longer; the
    // tests below switch the tip through `advance_tip` to model Testnet4,
    // where difficulty differs between blocks.

    #[test]
    fn a_heavier_shorter_chain_does_not_lower_finality() {
        let mut state = StateTree::new();
        BitcoinLightClient::initialize(&mut state, config()).unwrap();
        let (chain, tip) = regtest_headers(&mut state, 7);
        assert_eq!(tip.finalized_height, 5);
        // A heavier chain with its tip at height 5 would finalize only height 3;
        // finality stays at 5, so a later chain forking below 5 stays rejected.
        let shorter = BitcoinLightClient::header(&state, &chain[4].block_hash().to_byte_array())
            .unwrap()
            .unwrap();
        let next = advance_tip(&mut state, &config(), &tip, &shorter).unwrap();
        assert_eq!(
            (next.finalized_height, next.finalized_hash),
            (5, chain[4].block_hash().to_byte_array())
        );
    }

    #[test]
    fn min_difficulty_blocks_do_not_count_toward_finality() {
        let config = BitcoinLightClientConfig {
            network: BitcoinNetwork::Testnet4,
            ..config()
        };
        let mut state = StateTree::new();
        let genesis_tip = BitcoinLightClient::initialize(&mut state, config.clone()).unwrap();
        let genesis = bitcoin::constants::genesis_block(Network::Testnet4).header;
        // Proof of work is not checked past `submit_headers`, so the headers
        // are stored directly. A gap above 20 minutes marks a min-difficulty block.
        let mut parent = genesis;
        let mut store = |gap: u32, height: u32| {
            let header = Header {
                version: Version::ONE,
                prev_blockhash: parent.block_hash(),
                merkle_root: TxMerkleNode::from_byte_array([height as u8; 32]),
                time: parent.time + gap,
                bits: parent.bits,
                nonce: 0,
            };
            let stored = stored_header(header, height, Work::from_be_bytes([0; 32]));
            put_record(&mut state, &header_key(&stored.hash), &stored).unwrap();
            parent = header;
            stored
        };
        let real1 = store(600, 1);
        store(1201, 2);
        store(1201, 3);
        let min4 = store(1201, 4);
        let real5 = store(600, 5);
        let real6 = store(600, 6);

        // Three min-difficulty blocks on one real block: height-based finality
        // would reach height 2, but only one confirmation counts.
        let tip = advance_tip(&mut state, &config, &genesis_tip, &min4).unwrap();
        assert_eq!(tip.finalized_height, 0);
        // Two more real blocks complete three counted confirmations at height 1.
        advance_tip(&mut state, &config, &tip, &real5).unwrap();
        let tip = advance_tip(&mut state, &config, &tip, &real6).unwrap();
        assert_eq!((tip.finalized_height, tip.finalized_hash), (1, real1.hash));
    }

    #[test]
    fn finality_advances_across_any_gap_after_a_rewind() {
        let mut state = StateTree::new();
        BitcoinLightClient::initialize(&mut state, config()).unwrap();
        let (chain, _) = regtest_headers(&mut state, 7);
        let four = chain[3].block_hash().to_byte_array();
        let tip = BitcoinLightClient::rewind_finality(&mut state, 4, &four).unwrap();
        // The tip moves from 7 to 14 in one step, as when a longer but lighter
        // fork overtakes it, finalizing height 12: eight heights above the rewind.
        let mut parent = chain[6];
        let mut node = None;
        for (height, salt) in (8..=14u32).zip(8u8..) {
            let next = mine(&parent, parent.time + 1, salt);
            let stored = stored_header(next, height, Work::from_be_bytes([0; 32]));
            put_record(&mut state, &header_key(&stored.hash), &stored).unwrap();
            node = Some(stored);
            parent = next;
        }
        let advanced = advance_tip(&mut state, &config(), &tip, &node.unwrap()).unwrap();
        assert_eq!(advanced.finalized_height, 12);
        assert_eq!(canonical_at(&state, 12).unwrap(), Some(advanced.finalized_hash));
        assert_eq!(canonical_at(&state, 5).unwrap(), Some(chain[4].block_hash().to_byte_array()));
    }

    #[test]
    fn duplicate_submission_is_idempotent() {
        let mut state = StateTree::new();
        BitcoinLightClient::initialize(&mut state, config()).unwrap();
        let genesis = bitcoin::constants::genesis_block(Network::Regtest).header;
        let first = mine(&genesis, genesis.time + 1, 1);
        let encoded = serialize(&first);
        let first_tip = BitcoinLightClient::submit_headers(
            &mut state,
            std::slice::from_ref(&encoded),
            u64::from(first.time),
        )
        .unwrap();
        let second_tip =
            BitcoinLightClient::submit_headers(&mut state, &[encoded], u64::from(first.time))
                .unwrap();
        assert_eq!(first_tip, second_tip);
    }

    #[test]
    fn equal_work_forks_choose_tip_deterministically() {
        let mut left_state = StateTree::new();
        BitcoinLightClient::initialize(&mut left_state, config()).unwrap();
        let mut right_state = left_state.clone();
        let genesis = bitcoin::constants::genesis_block(Network::Regtest).header;
        let a = mine(&genesis, genesis.time + 1, 21);
        let b = mine(&genesis, genesis.time + 1, 22);

        BitcoinLightClient::submit_headers(
            &mut left_state,
            &[serialize(&a), serialize(&b)],
            u64::from(a.time),
        )
        .unwrap();
        BitcoinLightClient::submit_headers(
            &mut right_state,
            &[serialize(&b), serialize(&a)],
            u64::from(a.time),
        )
        .unwrap();
        assert_eq!(
            BitcoinLightClient::tip(&left_state).unwrap(),
            BitcoinLightClient::tip(&right_state).unwrap()
        );
    }

    #[test]
    fn rejects_wrong_bits_and_median_time_past() {
        let mut state = StateTree::new();
        BitcoinLightClient::initialize(&mut state, config()).unwrap();
        let genesis = bitcoin::constants::genesis_block(Network::Regtest).header;
        let mut wrong_bits = mine(&genesis, genesis.time + 1, 31);
        wrong_bits.bits = CompactTarget::from_consensus(wrong_bits.bits.to_consensus() - 1);
        assert!(BitcoinLightClient::submit_headers(
            &mut state,
            &[serialize(&wrong_bits)],
            u64::from(wrong_bits.time),
        )
        .is_err());

        let mut parent = genesis;
        let mut headers = Vec::new();
        for salt in 1..=11 {
            parent = mine(&parent, parent.time + 1, salt);
            headers.push(serialize(&parent));
        }
        BitcoinLightClient::submit_headers(&mut state, &headers, u64::from(parent.time)).unwrap();
        let median = median_time_past(
            &state,
            &BitcoinLightClient::header(&state, &parent.block_hash().to_byte_array())
                .unwrap()
                .unwrap(),
            0,
        )
        .unwrap();
        let invalid = mine(&parent, median, 99);
        assert!(BitcoinLightClient::submit_headers(
            &mut state,
            &[serialize(&invalid)],
            u64::from(parent.time),
        )
        .is_err());
    }

    // ── checkpoint start ──────────────────────────────────────────────────

    fn regtest_chain(len: usize) -> Vec<Header> {
        let genesis = bitcoin::constants::genesis_block(Network::Regtest).header;
        let mut chain = vec![genesis];
        for index in 1..=len {
            let parent = chain[index - 1];
            chain.push(mine(&parent, parent.time + 600, index as u8));
        }
        chain
    }

    fn cumulative_work(chain: &[Header], upto: usize) -> Work {
        let mut work = chain[0].target().to_work();
        for header in &chain[1..=upto] {
            work = work + header.target().to_work();
        }
        work
    }

    fn checkpoint_config(chain: &[Header], anchor_height: u32) -> BitcoinLightClientConfig {
        let span = MEDIAN_TIME_SPAN as u32 - 1;
        let first = (anchor_height - span) as usize;
        let headers = (first..=anchor_height as usize)
            .map(|index| serialize(&chain[index]))
            .collect();
        BitcoinLightClientConfig {
            checkpoint: Some(BitcoinCheckpoint {
                headers,
                height: anchor_height,
                base_chainwork: cumulative_work(chain, first).to_be_bytes(),
            }),
            ..config()
        }
    }

    #[test]
    fn checkpoint_anchors_the_chain_without_replaying_history() {
        let chain = regtest_chain(25);
        let mut state = StateTree::new();
        let tip =
            BitcoinLightClient::initialize(&mut state, checkpoint_config(&chain, 20)).unwrap();

        assert_eq!(tip.height, 20);
        // The anchor is final by construction; nothing below it may reorg.
        assert_eq!(tip.finalized_height, 20);
        assert_eq!(tip.hash, chain[20].block_hash().to_byte_array());
        assert_eq!(
            Work::from_be_bytes(tip.chainwork),
            cumulative_work(&chain, 20)
        );

        let headers: Vec<Vec<u8>> = (21..=25).map(|i| serialize(&chain[i])).collect();
        let tip =
            BitcoinLightClient::submit_headers(&mut state, &headers, u64::from(chain[25].time))
                .unwrap();
        assert_eq!(tip.height, 25);
        assert_eq!(tip.finalized_height, 23);

        for height in [15usize, 20, 23] {
            assert!(
                BitcoinLightClient::is_finalized(
                    &state,
                    &chain[height].block_hash().to_byte_array()
                )
                .unwrap(),
                "height {height} should be finalized"
            );
        }
        assert!(
            !BitcoinLightClient::is_finalized(&state, &chain[24].block_hash().to_byte_array())
                .unwrap()
        );
    }

    #[test]
    fn blocks_below_the_checkpoint_base_are_not_provable() {
        let chain = regtest_chain(25);
        let mut state = StateTree::new();
        BitcoinLightClient::initialize(&mut state, checkpoint_config(&chain, 20)).unwrap();

        // Height 5 is below the stored span, so no inclusion proof can be
        // anchored to it and no walk can descend into it.
        let below = chain[5].block_hash().to_byte_array();
        assert!(BitcoinLightClient::header(&state, &below)
            .unwrap()
            .is_none());
        assert!(!BitcoinLightClient::is_finalized(&state, &below).unwrap());
        assert_eq!(
            BitcoinLightClient::confirmations(&state, &below).unwrap(),
            None
        );
    }

    #[test]
    fn checkpoint_span_and_linkage_are_enforced() {
        let chain = regtest_chain(25);

        let mut short = checkpoint_config(&chain, 20);
        short.checkpoint.as_mut().unwrap().headers.pop();
        assert!(short.validate().is_err());

        let mut low = checkpoint_config(&chain, 20);
        low.checkpoint.as_mut().unwrap().height = 3;
        assert!(low.validate().is_err());

        // Replace an interior header with an unrelated one: the span no longer
        // chains, so the anchor cannot be trusted.
        let mut broken = checkpoint_config(&chain, 20);
        broken.checkpoint.as_mut().unwrap().headers[5] = serialize(&chain[24]);
        let mut state = StateTree::new();
        assert!(BitcoinLightClient::initialize(&mut state, broken).is_err());

        let mut bad_work = checkpoint_config(&chain, 20);
        bad_work.checkpoint.as_mut().unwrap().base_chainwork = [0; 32];
        let mut state = StateTree::new();
        assert!(BitcoinLightClient::initialize(&mut state, bad_work).is_err());

        let mut truncated = checkpoint_config(&chain, 20);
        truncated.checkpoint.as_mut().unwrap().headers[2].truncate(79);
        let mut state = StateTree::new();
        assert!(BitcoinLightClient::initialize(&mut state, truncated).is_err());
    }

    #[test]
    fn retargeting_networks_require_an_epoch_boundary_anchor() {
        let interval = u32::try_from(
            BitcoinNetwork::Signet
                .params()
                .difficulty_adjustment_interval(),
        )
        .unwrap();
        let signet = |height: u32| BitcoinLightClientConfig {
            network: BitcoinNetwork::Signet,
            confirmation_depth: 6,
            max_reorg_depth: 6,
            checkpoint: Some(BitcoinCheckpoint {
                headers: vec![vec![0u8; 80]; MEDIAN_TIME_SPAN],
                height,
                base_chainwork: [1; 32],
            }),
        };
        // Without an epoch-start header the first retarget cannot be checked.
        assert!(signet(interval * 3 + 7).validate().is_err());
        assert!(signet(interval * 3).validate().is_ok());
        // Regtest never retargets, so any anchor height is acceptable.
        let mut regtest = config();
        regtest.checkpoint = signet(interval * 3 + 7).checkpoint;
        assert!(regtest.validate().is_ok());
    }

    #[test]
    fn checkpoint_config_round_trips_through_both_encodings() {
        let chain = regtest_chain(25);
        let config = checkpoint_config(&chain, 20);

        // Consensus state uses bincode; genesis files use JSON hex.
        let bytes = bincode::serialize(&config).unwrap();
        assert_eq!(
            bincode::deserialize::<BitcoinLightClientConfig>(&bytes).unwrap(),
            config
        );
        let json = serde_json::to_string(&config).unwrap();
        assert!(json.contains(&hex::encode(serialize(&chain[20]))));
        assert_eq!(
            serde_json::from_str::<BitcoinLightClientConfig>(&json).unwrap(),
            config
        );

        let without = config_without_checkpoint_round_trip();
        assert_eq!(without.checkpoint, None);
    }

    fn config_without_checkpoint_round_trip() -> BitcoinLightClientConfig {
        let bytes = bincode::serialize(&config()).unwrap();
        bincode::deserialize(&bytes).unwrap()
    }

    #[test]
    fn testnet4_retarget_scales_the_epoch_first_bits() {
        // On Testnet4 the last block of an epoch is often a
        // 20-minute minimum-difficulty block; Core (BIP94) still retargets
        // from the epoch's first block.
        let params = BitcoinNetwork::Testnet4.params();
        let header = |time: u32, bits: CompactTarget| Header {
            version: Version::ONE,
            prev_blockhash: bitcoin::BlockHash::all_zeros(),
            merkle_root: TxMerkleNode::all_zeros(),
            time,
            bits,
            nonce: 0,
        };
        let full = CompactTarget::from_consensus(0x1903_3d69);
        let first = header(1_700_000_000, full);
        let timespan = u32::try_from(params.pow_target_timespan).unwrap();
        let last = header(first.time + timespan, params.max_attainable_target.to_compact_lossy());
        assert_eq!(
            retarget_bits(BitcoinNetwork::Testnet4, &first, &last, &params),
            full
        );
        // A backwards epoch clamps instead of wrapping.
        let backwards = header(first.time - 1, full);
        assert_eq!(
            retarget_bits(BitcoinNetwork::Testnet4, &first, &backwards, &params),
            CompactTarget::from_next_work_required(full, 0, &params)
        );
    }
}
