//! RPC method implementations.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::time::Instant;

use ace_runtime::crypto::{encode_native_address, network_for_chain_id, parse_account_id_loose, TaggedSignature};
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine as _;

use jsonrpsee::core::RpcResult;
use jsonrpsee::proc_macros::rpc;
use parking_lot::RwLock;

use ace_mempool::pool::Mempool;
use ace_model::account::AccountId;
use ace_model::block_store::BlockStore;
use ace_model::sharded_state::ShardedState;
use ace_n_vm::nft_runtime;
use ace_n_vm::raw_btc::verify_raw_btc_against_state;
use ace_n_vm::raw_solana::{
    derive_ace_solana_blockhash, extract_first_solana_signature,
    verify_raw_solana_transfer_against_state,
};
use ace_n_vm::raw_tron::verify_raw_tron_against_state;
use ace_n_vm::token_runtime;
use ace_n_vm::NVm;
use ace_p2p::messages::NetworkMessage;

use crate::error::RpcError;
use crate::eth_rpc::maybe_publish_pending_evm_tx;
use ace_runtime::config::{MAX_NATIVE_TX_WIRE_BYTES, SLOT_DURATION_MS};
use ace_runtime::types::attestation::{Attestation, Domain};
use ace_runtime::types::private_note::{
    PrivateNoteOp, PrivateOutput, PRIVATE_NOTE_MAX_INPUTS, PRIVATE_NOTE_MAX_OUTPUTS,
    PRIVATE_NOTE_MERKLE_DEPTH, PRIVATE_NOTE_VERSION,
};
use ace_runtime::types::transaction::{RawChainKind, Transaction};
use sha2::Digest;

use crate::raw_tx::{
    decode_evm_auto, detect_format, validate_chain,
    RawTxFormat,
};
use crate::types::{
    EthLog, NativeTokenInfo, RpcAccount, RpcBlock, RpcCanonicalAsset, RpcCapabilities,
    RpcFinalityStatus, RpcMempoolInfo, RpcNetworkStatus, RpcNodeContribution, RpcOwnedToken, RpcIntent,
    RpcPeerInfo, RpcPrivateNoteCommitment, RpcReceivePolicy, RpcPrivateNoteEnvelope, RpcPrivateNoteMerklePath,
    RpcPrivateNoteMerklePathItem, RpcPrivateNoteNullifier, RpcPrivateNotePage,
    RpcPrivateNoteRecord,
    RpcPrivateNoteRoot, RpcPrivateNoteSimulation, RpcPrivateNoteSimulationChecks,
    RpcPrivateNoteStatus, RpcStateChange, RpcTransaction,
    RpcTransactionByHash, RpcTransactionReceipt, RpcU64, RpcValidatorCandidateCheck,
    RpcValidatorOnboarding,
};
use ace_runtime::crypto::{legacy_idcom_evm, legacy_idcom_solana};
use ace_runtime::types::finality::FinalityState;
use ace_runtime::types::finality::{
    BtcHardFinalityCertificate, BtcPayoutFinalityCertificate, PhaseBFinalityCertificate,
};

/// Maximum decoded transaction size (bytes) for RPC submission.
const MAX_RPC_TX_BYTES: usize = MAX_NATIVE_TX_WIRE_BYTES;
/// Maximum hex string length for raw/tx payload (2 hex chars per byte).
const MAX_RPC_TX_HEX_LEN: usize = MAX_RPC_TX_BYTES * 2;
const MAX_TOKEN_SYMBOL_LEN: usize = 32;
const MAX_TOKEN_NAME_LEN: usize = 96;
const MAX_TOKEN_URI_LEN: usize = 256;

/// Serialize node-signed `ace_faucet` submits so concurrent RPCs cannot both
/// stamp the committed nonce (Register subsidy vs `/faucet` page).
#[cfg(feature = "faucet")]
static FAUCET_SUBMIT: std::sync::Mutex<()> = std::sync::Mutex::new(());

const DEFAULT_LIST_PAGE: u64 = 100;
const MAX_LIST_PAGE: u64 = 100;

fn parse_list_page(start: Option<u64>, limit: Option<u64>) -> Result<(u64, u64), RpcError> {
    if limit == Some(0) {
        return Err(RpcError::InvalidParameter(
            "limit must be at least 1".into(),
        ));
    }
    Ok((start.unwrap_or(0), limit.unwrap_or(DEFAULT_LIST_PAGE).min(MAX_LIST_PAGE)))
}

pub(crate) fn parse_hex32(hex_str: &str, field: &str) -> Result<[u8; 32], RpcError> {
    let trimmed = hex_str.trim();
    let hex = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    hex::decode(hex)
        .map_err(|e| RpcError::InvalidParameter(format!("invalid {field} hex: {e}")))?
        .try_into()
        .map_err(|_| RpcError::InvalidParameter(format!("{field} must be 32 bytes")))
}

/// Time a successful `verify_credential` on the RPC submit path.
///
/// This is where load-runner traffic actually pays the signature CPU: the
/// handler then inserts the transaction as preverified, so neither the mempool
/// (`stage=admit`) nor block execution (`stage=execute`) verifies it again.
/// Failed verifies are not recorded — the histogram is successful verify wall
/// time, not reject-flood CPU.
fn verify_credential_timed(
    attestation: &Attestation,
    payload: &[u8],
    verify_key: &ace_runtime::crypto::TaggedPubkey,
) -> bool {
    let start = Instant::now();
    let ok = ace_runtime::crypto::attestation::verify_credential(attestation, payload, verify_key);
    if ok {
        let elapsed = start.elapsed();
        let algo = verify_key.algorithm.metric_label();
        metrics::counter!("ace_tx_verify_calls_total", "algo" => algo, "stage" => "rpc")
            .increment(1);
        metrics::counter!("ace_tx_verify_us_total", "algo" => algo, "stage" => "rpc")
            .increment(u64::try_from(elapsed.as_micros()).unwrap_or(u64::MAX));
        metrics::histogram!("ace_tx_verify_seconds", "algo" => algo, "stage" => "rpc")
            .record(elapsed.as_secs_f64());
    }
    ok
}

fn parse_u128_decimal(value: &str, field: &str) -> Result<u128, RpcError> {
    value
        .trim()
        .parse::<u128>()
        .map_err(|e| RpcError::InvalidParameter(format!("invalid {field}: {e}")))
}

fn parse_hex_bytes_limited(
    hex_str: &str,
    field: &str,
    max_len: usize,
) -> Result<Vec<u8>, RpcError> {
    let bytes = hex::decode(hex_str.trim().trim_start_matches("0x"))
        .map_err(|e| RpcError::InvalidParameter(format!("invalid {field} hex: {e}")))?;
    if bytes.len() > max_len {
        return Err(RpcError::InvalidParameter(format!(
            "{field} exceeds {max_len} bytes"
        )));
    }
    Ok(bytes)
}

/// Constant-time equality for short secrets (faucet tokens, ops tokens).
#[cfg_attr(not(feature = "faucet"), allow(dead_code))]
pub(crate) fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn parse_bitcoin_block_hash(value: &str) -> Result<[u8; 32], RpcError> {
    use bitcoin::hashes::Hash as _;
    value
        .trim_start_matches("0x")
        .parse::<bitcoin::BlockHash>()
        .map(|hash| hash.to_byte_array())
        .map_err(|e| RpcError::InvalidParameter(format!("invalid Bitcoin block hash: {e}")))
}

fn parse_bitcoin_txid(value: &str) -> Result<[u8; 32], RpcError> {
    use bitcoin::hashes::Hash as _;
    value
        .trim_start_matches("0x")
        .parse::<bitcoin::Txid>()
        .map(|txid| txid.to_byte_array())
        .map_err(|e| RpcError::InvalidParameter(format!("invalid Bitcoin txid: {e}")))
}

fn parse_hex20(hex_str: &str, field: &str) -> Result<[u8; 20], RpcError> {
    hex::decode(hex_str.trim().trim_start_matches("0x"))
        .map_err(|e| RpcError::InvalidParameter(format!("invalid {field} hex: {e}")))?
        .try_into()
        .map_err(|_| RpcError::InvalidParameter(format!("{field} must be 20 bytes")))
}

fn validate_token_metadata_input(symbol: &str, name: &str, uri: &str) -> Result<(), RpcError> {
    fn validate_field(field: &str, value: &str, max_len: usize) -> Result<String, RpcError> {
        let value = value.trim().to_string();
        if value.len() > max_len {
            return Err(RpcError::InvalidParameter(format!(
                "{field} exceeds {max_len} bytes"
            )));
        }
        if value.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return Err(RpcError::InvalidParameter(format!(
                "{field} contains control characters"
            )));
        }
        Ok(value)
    }

    let symbol = validate_field("symbol", symbol, MAX_TOKEN_SYMBOL_LEN)?;
    if symbol.is_empty() {
        return Err(RpcError::InvalidParameter("symbol is empty".into()));
    }
    validate_field("name", name, MAX_TOKEN_NAME_LEN)?;
    validate_field("uri", uri, MAX_TOKEN_URI_LEN)?;
    Ok(())
}

pub(crate) fn check_tx_hex_len(hex_str: &str) -> Result<(), RpcError> {
    if hex_str.len() > MAX_RPC_TX_HEX_LEN {
        return Err(RpcError::InvalidParameter(format!(
            "raw/tx hex length {} exceeds maximum {}",
            hex_str.len(),
            MAX_RPC_TX_HEX_LEN
        )));
    }
    Ok(())
}

pub(crate) fn check_tx_decoded_len(decoded_len: usize) -> Result<(), RpcError> {
    if decoded_len > MAX_RPC_TX_BYTES {
        return Err(RpcError::InvalidParameter(format!(
            "decoded transaction size {} exceeds maximum {} bytes",
            decoded_len, MAX_RPC_TX_BYTES
        )));
    }
    Ok(())
}

pub(crate) fn reject_unsupported_evm_tx_type(tx_type: u8) -> Result<(), RpcError> {
    match tx_type {
        0x03 => Err(RpcError::InvalidParameter(
            "EIP-4844 blob transactions are not yet supported for ACE execution semantics".into(),
        )),
        0x04 => Err(RpcError::InvalidParameter(
            "EIP-7702 transactions are not yet supported for ACE execution semantics".into(),
        )),
        _ => Ok(()),
    }
}

fn is_public_peer_addr(addr: &str) -> bool {
    if addr.contains("/dns4/localhost") || addr.contains("/dns6/localhost") {
        return false;
    }

    let ip4 = addr
        .strip_prefix("/ip4/")
        .or_else(|| addr.strip_prefix("ip4/"))
        .unwrap_or(addr)
        .split('/')
        .next()
        .unwrap_or("");
    let octets = ip4
        .split('.')
        .map(str::parse::<u8>)
        .collect::<Result<Vec<_>, _>>();
    if let Ok(octets) = octets {
        if octets.len() == 4 {
            let first = octets[0];
            let second = octets[1];
            if first == 10 || first == 127 {
                return false;
            }
            if first == 172 && (16..=31).contains(&second) {
                return false;
            }
            if first == 192 && second == 168 {
                return false;
            }
            if first == 169 && second == 254 {
                return false;
            }
            return true;
        }
    }

    let ip6 = addr
        .strip_prefix("/ip6/")
        .or_else(|| addr.strip_prefix("ip6/"))
        .unwrap_or(addr)
        .split('/')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    if ip6.contains(':') {
        return !(ip6 == "::1"
            || ip6.starts_with("fc")
            || ip6.starts_with("fd")
            || ip6.starts_with("fe80:"));
    }

    addr.contains("/dns4/") || addr.contains("/dns6/")
}

fn normalized_public_node_roles(roles: &[String]) -> Vec<String> {
    let mut normalized = Vec::new();
    for role in roles {
        let role = role.trim().to_ascii_lowercase();
        let canonical = match role.as_str() {
            "rpc" | "relay" | "archive" | "light" | "indexer" => role,
            "fullnode" | "full-node" | "full_node" => "relay".to_string(),
            _ => continue,
        };
        if !normalized.contains(&canonical) {
            normalized.push(canonical);
        }
    }
    normalized
}

/// ACE Chain JSON-RPC API trait.
#[rpc(server)]
pub trait AceRpc {
    /// Get the balance of an account by identity commitment (hex).
    #[method(name = "ace_getBalance")]
    fn get_balance(&self, id_com_hex: String) -> RpcResult<String>;

    /// Resolve a display ticker (`BTC`, `ETH`) or mint symbol (`oBTC`, `oETH`)
    /// to the canonical oAsset mint registered at genesis.
    #[method(name = "ace_getCanonicalAsset")]
    fn get_canonical_asset(&self, symbol: String) -> RpcResult<RpcCanonicalAsset>;

    /// Token-runtime balance at `(id_com, mint)` — not the derived BTC/ETH address.
    /// Wire encoding is a decimal string (`RpcU64`) so 18-decimal amounts fit.
    #[method(name = "ace_getTokenBalance")]
    fn get_token_balance(&self, id_com_hex: String, mint_hex: String) -> RpcResult<RpcU64>;

    /// State of a cross-chain conversion intent and its keyless escrow account: whether it is registered,
    /// whether `SettleIntent` or `RefundIntent` would be accepted now, and the withdrawal it produced.
    #[method(name = "ace_getIntent")]
    fn get_intent(&self, intent_id_hex: String) -> RpcResult<RpcIntent>;

    /// oAssets this `id_com` currently holds (`balance_of(mint, id_com) > 0`).
    /// Does not list every registered mint on the chain.
    #[method(name = "ace_getOwnedTokens")]
    fn get_owned_tokens(&self, id_com_hex: String) -> RpcResult<Vec<RpcOwnedToken>>;

    /// Get full account information by identity commitment (hex).
    #[method(name = "ace_getAccount")]
    fn get_account(&self, id_com_hex: String) -> RpcResult<RpcAccount>;

    /// An account's inbound policy: mode, locked deposit and the slot the deposit becomes claimable.
    #[method(name = "ace_getReceivePolicy")]
    fn get_receive_policy(&self, id_com_hex: String) -> RpcResult<RpcReceivePolicy>;

    /// Whether `sender` may credit `owner` now, by the rule execution applies (`receive_policy::check_credit`).
    #[method(name = "ace_isSenderAllowed")]
    fn is_sender_allowed(&self, owner_id_com_hex: String, sender_id_com_hex: String) -> RpcResult<bool>;

    /// Resolve any address type to an account.
    ///
    /// `address_type`: "evm", "tron", "solana", "btc", "xid", "xaddress"
    /// `address_hex`: hex-encoded address bytes
    #[method(name = "ace_resolveAddress")]
    fn resolve_address(&self, address_type: String, address_hex: String) -> RpcResult<RpcAccount>;

    /// Submit a transaction (hex-encoded serialized bytes).
    /// Returns the canonical transaction hash (hex).
    #[method(name = "ace_sendTransaction", blocking)]
    fn send_transaction(&self, tx_hex: String) -> RpcResult<String>;

    /// Submit a raw signed transaction from any supported chain format.
    /// Detects format (EVM EIP-155 RLP / Solana / Bitcoin), validates chain_id
    /// (EVM: tx chain_id must match this node's chain_id), verifies the raw
    /// transaction according to its native rules, then maps it into an ACE
    /// transaction for local execution and broadcast.
    #[method(name = "ace_sendRawTransaction", blocking)]
    fn send_raw_transaction(&self, raw_hex: String) -> RpcResult<String>;

    /// Get private-note protocol capabilities. Does not expose plaintext note data.
    #[method(name = "ace_getPrivateNoteStatus")]
    fn get_private_note_status(&self) -> RpcResult<RpcPrivateNoteStatus>;

    /// Get the current private-note commitment Merkle root.
    #[method(name = "ace_getPrivateNoteRoot")]
    fn get_private_note_root(&self) -> RpcResult<RpcPrivateNoteRoot>;

    /// Check whether a private-note commitment exists.
    #[method(name = "ace_getPrivateNoteCommitment")]
    fn get_private_note_commitment(
        &self,
        commitment_hex: String,
    ) -> RpcResult<RpcPrivateNoteCommitment>;

    /// Check whether a private-note nullifier has been consumed.
    #[method(name = "ace_getPrivateNoteNullifierStatus")]
    fn get_private_note_nullifier_status(
        &self,
        nullifier_hex: String,
    ) -> RpcResult<RpcPrivateNoteNullifier>;

    /// Get a Merkle path for a private-note commitment position.
    #[method(name = "ace_getPrivateNoteMerklePath")]
    fn get_private_note_merkle_path(
        &self,
        position: u64,
    ) -> RpcResult<Option<RpcPrivateNoteMerklePath>>;

    /// Scan recent blocks for encrypted note envelopes matching a recipient hint.
    #[method(name = "ace_getPrivateNotesByHint", blocking)]
    fn get_private_notes_by_hint(
        &self,
        recipient_hint_hex: String,
        from_slot: Option<u64>,
        limit: Option<u64>,
        from_index: Option<u64>,
    ) -> RpcResult<RpcPrivateNotePage>;

    /// Every private-note envelope in a slot range, unfiltered.
    ///
    /// v2 envelopes carry a per-note detection tag derived from an ECDH shared
    /// secret, so a recipient cannot pre-compute one hint to filter on — and
    /// that is the point: a static hint let anyone group a recipient's notes.
    /// Wallets fetch the range and trial-decrypt locally, which also stops the
    /// node learning which notes belong to whom.
    /// `from_index` resumes inside `from_slot`, skipping that many of its
    /// records. A slot may hold up to `MAX_TXS_PER_BLOCK` transactions, so a
    /// page that refused to split a slot would have no bounded size; splitting
    /// one is only lossless because the caller can say where to resume.
    /// Each page also reads a bounded number of indexed slots, so callers
    /// continue from `next_slot`/`next_index` until `complete` is true; an
    /// empty page is not the end of the feed.
    #[method(name = "ace_getPrivateNoteEnvelopes", blocking)]
    fn get_private_note_envelopes(
        &self,
        from_slot: Option<u64>,
        limit: Option<u64>,
        from_index: Option<u64>,
    ) -> RpcResult<RpcPrivateNotePage>;

    /// Public-state preflight for a private-note transaction.
    #[method(name = "ace_simulatePrivateNote")]
    fn simulate_private_note(&self, tx_hex: String) -> RpcResult<RpcPrivateNoteSimulation>;

    /// Submit a private-note transaction after private-note-specific preflight.
    #[method(name = "ace_sendPrivateNoteTransaction", blocking)]
    fn send_private_note_transaction(&self, tx_hex: String) -> RpcResult<String>;

    /// Submit a client-proven private-note opcode payload (`0x60 || bincode`).
    /// The payload must not contain REV.
    #[method(name = "ace_sendPrivateNoteOp", blocking)]
    fn send_private_note_op(&self, payload_hex: String) -> RpcResult<String>;

    /// The encrypted-lane committee for the block after the latest stored block.
    #[method(name = "ace_getEncryptionCommittee", blocking)]
    fn get_encryption_committee(&self) -> RpcResult<crate::encrypted_lane::RpcEncryptionCommittee>;

    /// Committee-changing block headers, their parents and commit certificates from
    /// `from_height` to a certified head.
    #[method(name = "ace_getCommitteeProof", blocking)]
    fn get_committee_proof(&self, from_height: u64) -> RpcResult<crate::encrypted_lane::RpcCommitteeProof>;

    /// Submit an `EncryptedEnvelope` (canonical bytes as hex) to the encrypted mempool.
    /// Returns its `env_hash`.
    #[method(name = "ace_sendEncryptedTransaction", blocking)]
    fn send_encrypted_transaction(&self, envelope_hex: String) -> RpcResult<String>;

    /// Lifecycle of an envelope by `env_hash`.
    #[method(name = "ace_getEncryptedTxStatus")]
    fn get_encrypted_tx_status(&self, env_hash_hex: String) -> RpcResult<crate::encrypted_lane::EncryptedTxStatus>;

    /// The genesis size buckets of the encrypted lane.
    #[method(name = "ace_getEncryptedLaneParams")]
    fn get_encrypted_lane_params(&self) -> RpcResult<crate::encrypted_lane::RpcEncryptedLaneParams>;

    /// Get a block by slot number.
    #[method(name = "ace_getBlock")]
    fn get_block(&self, slot: u64) -> RpcResult<Option<RpcBlock>>;

    /// Get a block by hash (hex).
    #[method(name = "ace_getBlockByHash")]
    fn get_block_by_hash(&self, hash_hex: String) -> RpcResult<Option<RpcBlock>>;

    /// Get the current slot number.
    #[method(name = "ace_getSlot")]
    fn get_slot(&self) -> RpcResult<u64>;

    /// Get the current state root (hex).
    #[method(name = "ace_getStateRoot")]
    fn get_state_root(&self) -> RpcResult<String>;

    /// Get shard information: shard count, per-shard account counts, and state roots.
    #[method(name = "ace_getShardInfo")]
    fn get_shard_info(&self) -> RpcResult<crate::types::RpcShardInfo>;

    /// Get the finality status for a given slot.
    #[method(name = "ace_getFinalityStatus")]
    fn get_finality_status(&self, slot: u64) -> RpcResult<RpcFinalityStatus>;

    /// Get the >2/3 post-Hard-finality certificate used by BTC exit proofs.
    #[method(name = "ace_getBtcHardFinalityCertificate")]
    fn get_btc_hard_finality_certificate(
        &self,
        slot: u64,
    ) -> RpcResult<Option<BtcHardFinalityCertificate>>;

    /// Get the >2/3 Bitcoin payout-finality certificate for a payout block.
    ///
    /// `payout_block_hash` is display (big-endian) hex, as printed by
    /// `bitcoin-cli`. Returns `None` on nodes that do not participate in the
    /// BitVM2 payout-finality path.
    #[method(name = "ace_getBtcPayoutFinalityCertificate")]
    fn get_btc_payout_finality_certificate(
        &self,
        payout_block_hash: String,
    ) -> RpcResult<Option<BtcPayoutFinalityCertificate>>;

    // ── Explorer methods ──

    /// Get recent blocks (up to `count`, max 50, from latest downward).
    #[method(name = "ace_getRecentBlocks")]
    fn get_recent_blocks(&self, count: u64) -> RpcResult<Vec<RpcBlock>>;

    /// Get transactions inside a block by slot.
    #[method(name = "ace_getBlockTransactions")]
    fn get_block_transactions(&self, slot: u64) -> RpcResult<Vec<RpcTransaction>>;

    /// Get network status summary.
    #[method(name = "ace_getNetworkStatus")]
    fn get_network_status(&self) -> RpcResult<RpcNetworkStatus>;

    /// Advertise which RPC surfaces this node actually supports.
    ///
    /// Clients must not infer Move/Aptos/Sui or full Solana compatibility from
    /// the presence of a few named methods — read this first.
    #[method(name = "ace_getRpcCapabilities")]
    fn get_rpc_capabilities(&self) -> RpcResult<RpcCapabilities>;

    /// Get currently connected P2P peers observed by this node.
    #[method(name = "ace_getPeers")]
    fn get_peers(&self) -> RpcResult<Vec<RpcPeerInfo>>;

    /// Get connected peers with public routable addresses only.
    #[method(name = "ace_getPublicPeers")]
    fn get_public_peers(&self) -> RpcResult<Vec<RpcPeerInfo>>;

    /// Get validator onboarding policy and safety boundaries.
    #[method(name = "ace_getValidatorOnboarding")]
    fn get_validator_onboarding(&self) -> RpcResult<RpcValidatorOnboarding>;

    /// Preflight a validator candidate against the current admission policy.
    #[method(name = "ace_checkValidatorCandidate")]
    fn check_validator_candidate(
        &self,
        candidate_idcom_hex: String,
        signing_pubkey_hex: String,
    ) -> RpcResult<RpcValidatorCandidateCheck>;

    /// Get this node's advertised non-consensus contribution capabilities.
    #[method(name = "ace_getNodeContribution")]
    fn get_node_contribution(&self) -> RpcResult<RpcNodeContribution>;

    /// Get rolling TPS history (up to 120 samples, ~1 per block).
    #[method(name = "ace_getTpsHistory")]
    fn get_tps_history(&self) -> RpcResult<Vec<crate::types::RpcTpsSample>>;

    /// Get mempool status (pending and ready counts, and the encrypted mempool's envelope count and bytes).
    #[method(name = "ace_getMempoolInfo")]
    fn get_mempool_info(&self) -> RpcResult<RpcMempoolInfo>;

    /// Get native token metadata (symbol and decimals) for display.
    #[method(name = "ace_getNativeToken")]
    fn get_native_token(&self) -> RpcResult<Option<NativeTokenInfo>>;

    /// Get runtime token metadata by 32-byte mint id or synthetic ERC-20 address.
    #[method(name = "ace_getTokenMint")]
    fn get_token_mint(
        &self,
        mint_or_evm_address_hex: String,
    ) -> RpcResult<Option<serde_json::Value>>;

    /// Fetch a native NFT collection by 32-byte `collection_id` hex.
    #[method(name = "ace_getNftCollection")]
    fn get_nft_collection(&self, collection_id_hex: String)
        -> RpcResult<Option<serde_json::Value>>;

    /// Fetch a native NFT item by collection + token_id (decimal string).
    #[method(name = "ace_getNft")]
    fn get_nft(
        &self,
        collection_id_hex: String,
        token_id: String,
    ) -> RpcResult<Option<serde_json::Value>>;

    /// Fetch on-chain encrypted payload (envelope hex) for an NFT item.
    #[method(name = "ace_getNftPayload")]
    fn get_nft_payload(
        &self,
        collection_id_hex: String,
        token_id: String,
    ) -> RpcResult<Option<serde_json::Value>>;

    /// Fetch the VA-DAR SA2 recovery envelope for a DiscoveryID.
    ///
    /// SA2 is a passphrase-sealed mnemonic. `ace_getNftPayload` refuses to serve
    /// it, because the collection id is reachable from a public `id_com` and
    /// that would hand anyone an unlimited offline oracle against the user's
    /// passphrase. Reading it requires the DiscoveryID itself, which is
    /// `HMAC(Kidx, Norm(email))` — i.e. proof of the passphrase + email.
    /// Pass the owner-bound `collection_id_hex` derived from the Collection
    /// authority and the DiscoveryID.
    #[method(name = "ace_getVadarSa2Payload")]
    fn get_vadar_sa2_payload(
        &self,
        discovery_id_hex: String,
        collection_id_hex: String,
    ) -> RpcResult<Option<serde_json::Value>>;

    /// List one page of NFT ownership index entries for an `owner_idcom`.
    #[method(name = "ace_getNftsByOwner")]
    fn get_nfts_by_owner(
        &self,
        owner_idcom_hex: String,
        start: Option<u64>,
        limit: Option<u64>,
    ) -> RpcResult<serde_json::Value>;

    /// Fetch a graph document by 32-byte `doc_id` hex.
    #[method(name = "ace_getGraphDocument")]
    fn get_graph_document(&self, doc_id_hex: String) -> RpcResult<Option<serde_json::Value>>;

    /// Fetch a graph document by its composite identity.
    #[method(name = "ace_getGraphDocumentByIdentity")]
    fn get_graph_document_by_identity(
        &self,
        issuer_idcom_hex: String,
        legal_id: String,
        doc_number: String,
        currency: String,
    ) -> RpcResult<Option<serde_json::Value>>;

    /// Fetch a graph edge by 32-byte `edge_id` hex.
    #[method(name = "ace_getGraphEdge")]
    fn get_graph_edge(&self, edge_id_hex: String) -> RpcResult<Option<serde_json::Value>>;

    /// List one page of edges whose `parent` endpoint is `doc_id`.
    #[method(name = "ace_getGraphEdgesByParent")]
    fn get_graph_edges_by_parent(
        &self,
        doc_id_hex: String,
        start: Option<u64>,
        limit: Option<u64>,
    ) -> RpcResult<serde_json::Value>;

    /// List one page of edges whose `child` endpoint is `doc_id`.
    #[method(name = "ace_getGraphEdgesByChild")]
    fn get_graph_edges_by_child(
        &self,
        doc_id_hex: String,
        start: Option<u64>,
        limit: Option<u64>,
    ) -> RpcResult<serde_json::Value>;

    /// List one page of edges carrying a 32-byte `relation_id`.
    #[method(name = "ace_getGraphEdgesByRelation")]
    fn get_graph_edges_by_relation(
        &self,
        relation_id_hex: String,
        start: Option<u64>,
        limit: Option<u64>,
    ) -> RpcResult<serde_json::Value>;

    /// List one page of documents issued by an `issuer_idcom`.
    #[method(name = "ace_getGraphDocumentsByIssuer")]
    fn get_graph_documents_by_issuer(
        &self,
        issuer_idcom_hex: String,
        start: Option<u64>,
        limit: Option<u64>,
    ) -> RpcResult<serde_json::Value>;

    /// List one page of documents whose `subject` is `subject_idcom`.
    #[method(name = "ace_getGraphDocumentsBySubject")]
    fn get_graph_documents_by_subject(
        &self,
        subject_idcom_hex: String,
        start: Option<u64>,
        limit: Option<u64>,
    ) -> RpcResult<serde_json::Value>;

    /// Fetch a graph schema (built-in `ace.*` or registered third-party).
    #[method(name = "ace_getGraphSchema")]
    fn get_graph_schema(&self, schema_id_hex: String) -> RpcResult<Option<serde_json::Value>>;

    /// List one page of built-in and registered graph schemas.
    #[method(name = "ace_getGraphSchemas")]
    fn get_graph_schemas(
        &self,
        start: Option<u64>,
        limit: Option<u64>,
    ) -> RpcResult<serde_json::Value>;

    /// Fetch the financing exposure of a document (base + outstanding pledged amount).
    #[method(name = "ace_getGraphExposure")]
    fn get_graph_exposure(&self, doc_id_hex: String) -> RpcResult<Option<serde_json::Value>>;

    /// Get transaction by hash. Returns None if not yet in a block.
    #[method(name = "ace_getTransactionByHash")]
    fn get_transaction_by_hash(
        &self,
        tx_hash_hex: String,
    ) -> RpcResult<Option<RpcTransactionByHash>>;

    /// Get transaction receipt by hash. Returns None if not yet in a block.
    #[method(name = "ace_getTransactionReceipt")]
    fn get_transaction_receipt(
        &self,
        tx_hash_hex: String,
    ) -> RpcResult<Option<RpcTransactionReceipt>>;

    /// Get transaction history for an account (by idcom hex). Returns recent receipts.
    #[method(name = "ace_getTransactionsByAccount")]
    fn get_transactions_by_account(
        &self,
        idcom_hex: String,
        limit: Option<u64>,
    ) -> RpcResult<Vec<RpcTransactionReceipt>>;

    /// Submit a signed deposit record for bridge processing.
    ///
    /// Direct bridge state mutation from RPC is disabled until deposit inclusion
    /// runs through a consensus-backed transaction path.
    #[method(name = "ace_submitDeposit")]
    fn submit_deposit(&self, signed_deposit_json: serde_json::Value) -> RpcResult<String>;

    /// Submit a relayer-signed withdrawal completion record.
    #[method(name = "ace_markWithdrawalCompleted")]
    fn mark_withdrawal_completed(&self, completion_json: serde_json::Value) -> RpcResult<String>;

    /// Get pending ACE DeFi withdrawals since a slot.
    ///
    /// Returns canonical `ace_defi::WithdrawalRecord` values.
    #[method(name = "ace_getPendingWithdrawals")]
    fn get_pending_withdrawals(
        &self,
        since_slot: u64,
    ) -> RpcResult<Vec<ace_defi::WithdrawalRecord>>;

    /// Get pending ACE DeFi withdrawals by index page.
    #[method(name = "ace_getPendingWithdrawalsPage")]
    fn get_pending_withdrawals_page(
        &self,
        start_index: u64,
        limit: u64,
    ) -> RpcResult<ace_defi::PendingWithdrawalsPage>;

    /// Every external chain ACE bridges to: the seven built-in chains, then those registered by the founder.
    /// Applications read the chain list from here instead of hard-coding it. Changes no state.
    #[method(name = "ace_getExternalChains")]
    fn get_external_chains(&self) -> RpcResult<Vec<ace_defi::ChainRecord>>;

    /// One external chain by name (aliases such as `eth` work) or numeric id; `None` when not registered.
    #[method(name = "ace_getExternalChain")]
    fn get_external_chain(&self, name_or_id: String) -> RpcResult<Option<ace_defi::ChainRecord>>;

    /// Read-only reserve accounting for the given external assets (operators' reconciliation).
    ///
    /// Takes serde-encoded `ExternalAsset` values (for example `{"Erc20":[..20 bytes..]}`) and returns each
    /// mapped asset's position plus the canonical supply, backing and liability they roll up into.
    /// Changes no state.
    #[method(name = "ace_getBridgeReserves")]
    fn get_bridge_reserves(
        &self,
        external_assets: Vec<ace_defi::ExternalAsset>,
    ) -> RpcResult<ace_defi::BridgeReservesReport>;

    /// Merkle proof of a withdrawal under the canonical Phase B withdrawals root.
    ///
    /// The root is consensus state, not an operator-chosen value: releases on
    /// `ProofVerifiedRelease` must prove inclusion under it. Returns `None`
    /// when the withdrawal is unknown or its destination is not an EVM ERC-20
    /// payout, which Phase B cannot release.
    ///
    /// `height` selects the root of that block's Phase B checkpoint instead of
    /// the latest hard-final one, e.g. the root a frozen vault last committed
    /// (`releaseFromLastCommit`). Returns `None` when the withdrawal was not yet
    /// in the tree at that height.
    #[method(name = "ace_getPhaseBWithdrawalProof")]
    fn get_phase_b_withdrawal_proof(
        &self,
        withdrawal_id: u64,
        height: Option<u64>,
    ) -> RpcResult<Option<ace_defi::PhaseBReleaseProof>>;

    /// Inclusion proof that ACE minted an L2 vault deposit (`AceTronVault` / `AceEvmVault.markMinted`).
    #[method(name = "ace_getPhaseBDepositProof")]
    fn get_phase_b_deposit_proof(
        &self,
        deposit_id_hex: String,
        deposits_root_hex: Option<String>,
    ) -> RpcResult<Option<ace_defi::PhaseBDepositMintProof>>;

    /// Empty-leaf proof that an L2 vault deposit is absent from a deposits
    /// tree. Refund callers can bind the witness to the vault destination and the hard-final
    /// certificate height. When supplied, `deposits_root_hex` must match that checkpoint.
    #[method(name = "ace_getPhaseBDepositExclusionProof")]
    fn get_phase_b_deposit_exclusion_proof(
        &self,
        deposit_id_hex: String,
        deposits_root_hex: Option<String>,
        destination: Option<String>,
        height: Option<u64>,
    ) -> RpcResult<Option<ace_defi::PhaseBDepositMintProof>>;

    /// Canonical Phase B withdrawals root for one destination chain name.
    #[method(name = "ace_getPhaseBWithdrawalsRoot")]
    fn get_phase_b_withdrawals_root(
        &self,
        destination: String,
    ) -> RpcResult<ace_defi::PhaseBEgressStatement>;

    /// Aggregated >2/3 Phase B finality certificate for one destination chain.
    ///
    /// When `height` is omitted, returns the certificate for the latest
    /// hard-final block if one exists.
    #[method(name = "ace_getPhaseBFinalityCertificate")]
    fn get_phase_b_finality_certificate(
        &self,
        destination: String,
        height: Option<u64>,
    ) -> RpcResult<Option<PhaseBFinalityCertificate>>;

    /// Best Bitcoin header accepted by ACE consensus.
    #[method(name = "ace_getBitcoinTip")]
    fn get_bitcoin_tip(&self) -> RpcResult<Option<ace_defi::bitcoin::BitcoinTip>>;

    /// Consensus-stored Bitcoin header metadata by internal byte-order hash.
    #[method(name = "ace_getBitcoinHeader")]
    fn get_bitcoin_header(
        &self,
        block_hash_hex: String,
    ) -> RpcResult<Option<ace_defi::bitcoin::StoredHeader>>;

    /// Confirmations on the selected best Bitcoin chain; None means unknown or orphaned.
    #[method(name = "ace_getBitcoinConfirmations")]
    fn get_bitcoin_confirmations(&self, block_hash_hex: String) -> RpcResult<Option<u32>>;

    #[method(name = "ace_isBitcoinDepositClaimed")]
    fn is_bitcoin_deposit_claimed(&self, txid_hex: String, vout: u32) -> RpcResult<bool>;

    /// Active threshold-vault descriptor and its explicit trust parameters.
    #[method(name = "ace_getBitcoinVault")]
    fn get_bitcoin_vault(&self) -> RpcResult<Option<ace_defi::bitcoin::BitcoinVaultDescriptor>>;

    /// Vault UTXOs whose spend Bitcoin has not confirmed, including those reserved by a batch.
    #[method(name = "ace_getBitcoinVaultUtxos")]
    fn get_bitcoin_vault_utxos(&self) -> RpcResult<Vec<ace_defi::bitcoin::VaultUtxo>>;

    /// The conditions a hatch sweep is checked against before it spends a peg-in.
    #[method(name = "ace_getBitcoinHatchClaimability")]
    fn get_bitcoin_hatch_claimability(
        &self,
        vault_version: u32,
        recipient_idcom_hex: String,
    ) -> RpcResult<ace_defi::bitcoin::BitcoinHatchClaimability>;

    #[method(name = "ace_getBitcoinWithdrawal")]
    fn get_bitcoin_withdrawal(
        &self,
        withdrawal_id: u64,
    ) -> RpcResult<Option<ace_defi::bitcoin::BitcoinWithdrawal>>;

    #[method(name = "ace_getBitcoinWithdrawalBatch")]
    fn get_bitcoin_withdrawal_batch(
        &self,
        txid_hex: String,
    ) -> RpcResult<Option<ace_defi::bitcoin::BitcoinWithdrawalBatch>>;

    /// oBTC product surface: mint, ERC-20 alias, supply, peg/BVM views.
    #[method(name = "ace_getObtcProduct")]
    fn get_obtc_product(&self) -> RpcResult<ace_defi::ObtcProductView>;

    /// Unified oBTC balances for an ACE account (token + BVM).
    #[method(name = "ace_getObtcBalances")]
    fn get_obtc_balances(&self, owner_idcom_hex: String) -> RpcResult<ace_defi::ObtcOwnerBalances>;

    /// List on-chain AMM pools (state-persisted).
    #[method(name = "ace_listAmmPools")]
    fn list_amm_pools(&self) -> RpcResult<Vec<serde_json::Value>>;

    /// Quote an AMM swap without mutating state.
    #[method(name = "ace_quoteAmmSwap")]
    fn quote_amm_swap(
        &self,
        token_in_hex: String,
        token_out_hex: String,
        amount_in: u64,
    ) -> RpcResult<u64>;

    /// oBTC supply currently represented as synthetic BVM UTXOs.
    #[method(name = "ace_getObtcBvmRepresentation")]
    fn get_obtc_bvm_representation(&self, canonical_asset_hex: String) -> RpcResult<u64>;

    /// Live BVM outputs of an ACE account, one page at a time over the account's output index in
    /// creation order: `start` (default 0) and `limit` (default and maximum 100). Spent entries count
    /// toward `limit`, so a page may hold fewer outputs; continue from `next_start` until it is null.
    #[method(name = "ace_getBvmUtxos")]
    fn get_bvm_utxos(
        &self,
        owner_idcom_hex: String,
        start: Option<u64>,
        limit: Option<u64>,
    ) -> RpcResult<serde_json::Value>;

    /// Latest Bitcoin-confirmed ACE commitment. This is an anchor, not Bitcoin
    /// validation of ACE state transitions.
    #[method(name = "ace_getLatestBitcoinAnchor")]
    fn get_latest_bitcoin_anchor(&self) -> RpcResult<Option<ace_defi::bitcoin::ConfirmedAnchor>>;

    #[method(name = "ace_getBitcoinBridgeControls")]
    fn get_bitcoin_bridge_controls(
        &self,
    ) -> RpcResult<Option<ace_defi::bitcoin::BitcoinBridgeControls>>;

    /// Base-like unified BTC balance (account oBTC + BVM oBTC) for an ACE account.
    #[method(name = "ace_getBitcoinBalances")]
    fn get_bitcoin_balances(
        &self,
        owner_idcom_hex: String,
    ) -> RpcResult<ace_btc_wallet::BitcoinUxBalances>;

    /// Plan a Bitcoin L1 → ACE deposit (vault + OP_RETURN commitment outputs).
    /// Hatch vaults require the peg-in sender's x-only refund key; pooled
    /// vaults must omit it.
    #[method(name = "ace_planBitcoinDeposit")]
    fn plan_bitcoin_deposit(
        &self,
        recipient_idcom_hex: String,
        amount_sats: u64,
        max_fee_sats: u64,
        intent_hex: Option<String>,
        refund_xonly_hex: Option<String>,
    ) -> RpcResult<ace_btc_wallet::DepositPlan>;

    /// Plan an ACE-side BTC transfer signed like a normal Bitcoin transaction.
    #[method(name = "ace_planBitcoinAceTransfer")]
    fn plan_bitcoin_ace_transfer(
        &self,
        owner_idcom_hex: String,
        recipient_address_or_script_hex: String,
        change_address_or_script_hex: String,
        amount_sats: u64,
    ) -> RpcResult<ace_btc_wallet::AceTransferPlan>;

    /// Plan oBTC account → BVM UTXO activation (makes funds spendable via Bitcoin-style txs).
    #[method(name = "ace_planBitcoinActivateBvm")]
    fn plan_bitcoin_activate_bvm(
        &self,
        owner_idcom_hex: String,
        amount_sats: u64,
        script_pubkey_or_address: String,
        nonce: u64,
        conversion_id_hex: Option<String>,
    ) -> RpcResult<ace_btc_wallet::ActivateBvmPlan>;

    /// Verify a proposed P2SH/P2WSH preimage and build a signed-account registration payload.
    #[method(name = "ace_planBitcoinBvmScriptRegistration")]
    fn plan_bitcoin_bvm_script_registration(
        &self,
        address_or_script_hex: String,
        nonce: u64,
        redeem_script_hex: Option<String>,
        witness_script_hex: Option<String>,
    ) -> RpcResult<ace_btc_wallet::BvmScriptRegistrationPlan>;

    /// Plan a BVM oBTC redemption. Use display-order txid. Sign the returned
    /// Bitcoin template, call again with the finalized raw hex, then submit
    /// payload_hex with the named ACE recipient's credential and nonce.
    #[method(name = "ace_planBitcoinRedeemBvm")]
    fn plan_bitcoin_redeem_bvm(
        &self,
        recipient_idcom_hex: String,
        txid_hex: String,
        vout: u32,
        nonce: u64,
        signed_transaction_hex: Option<String>,
    ) -> RpcResult<ace_btc_wallet::RedeemBvmPlan>;

    /// Plan a permissionless Bitcoin SPV deposit claim (`0x16`) from a raw block.
    #[method(name = "ace_planBitcoinClaim")]
    fn plan_bitcoin_claim(
        &self,
        raw_block_hex: String,
        txid_hex: String,
        vout: u32,
        nonce: u64,
        recipient_idcom_hex: String,
        intent_hex: Option<String>,
    ) -> RpcResult<ace_btc_wallet::ClaimPlan>;

    /// Preview a hatch claim using compact Bitcoin Core proofs for the peg-in and sweep.
    #[method(name = "ace_planBitcoinHatchClaim")]
    fn plan_bitcoin_hatch_claim(
        &self,
        deposit: ace_btc_wallet::ux::BitcoinCoreTxProof,
        sweep: ace_btc_wallet::ux::BitcoinCoreTxProof,
        vault_version: u32,
        vout: u32,
        refund_xonly_hex: String,
        intent_hex: String,
        recipient_idcom_hex: String,
        nonce: u64,
    ) -> RpcResult<ace_btc_wallet::ClaimPlan>;

    /// Plan an ACE → Bitcoin L1 withdrawal request payload.
    #[method(name = "ace_planBitcoinWithdraw")]
    fn plan_bitcoin_withdraw(
        &self,
        owner_idcom_hex: String,
        amount_sats: u64,
        fee_budget_sats: u64,
        destination_address_or_script_hex: String,
        nonce: u64,
        intent_id_hex: Option<String>,
    ) -> RpcResult<ace_btc_wallet::WithdrawPlan>;

    // ── ACE Liquid (order book) read methods ──
    //
    // Writes (create market / place / cancel order) are authenticated user
    // transactions: build the `0x0F` payload with `ace_liquid::build_*_payload`,
    // sign it, and submit via `ace_submitSignedPayload`.

    /// ACE Liquid: market metadata by market id (32-byte hex).
    #[method(name = "ace_liquidGetMarket")]
    fn liquid_get_market(&self, market_id_hex: String) -> RpcResult<Option<serde_json::Value>>;

    /// ACE Liquid: best bid and best ask prices for a market.
    #[method(name = "ace_liquidBestBidAsk")]
    fn liquid_best_bid_ask(&self, market_id_hex: String) -> RpcResult<serde_json::Value>;

    /// ACE Liquid: order by market id (32-byte hex) and order id.
    #[method(name = "ace_liquidGetOrder")]
    fn liquid_get_order(
        &self,
        market_id_hex: String,
        order_id: u64,
    ) -> RpcResult<Option<serde_json::Value>>;

    /// ACE Liquid: a user's in-market free collateral. `asset`: 0=base, 1=quote.
    #[method(name = "ace_liquidGetBalance")]
    fn liquid_get_balance(
        &self,
        market_id_hex: String,
        user_idcom_hex: String,
        asset: u8,
    ) -> RpcResult<u64>;

    // ── OTP / faucet (operator builds with `faucet` feature only) ──

    /// Send an OTP code for identifier verification.
    /// Disabled on nodes: identifier ownership requires out-of-band delivery.
    #[method(name = "ace_sendOtp")]
    fn send_otp(&self, identifier: String, purpose: String) -> RpcResult<serde_json::Value>;

    /// Verify an OTP code and return a verification token.
    #[method(name = "ace_verifyOtp")]
    fn verify_otp(
        &self,
        identifier: String,
        code: String,
        purpose: String,
    ) -> RpcResult<serde_json::Value>;

    /// Operator faucet: credit native ACE to a Poseidon identity.
    ///
    /// Existing keyed accounts receive `OP_TRANSFER`. A missing identity is
    /// born via sponsored `CreateAccount` and requires `auth_pubkey_hex` plus
    /// a ZK-ACE envelope (`zk_proof_hex`, `zk_target_hex`, `zk_rp_com_hex`,
    /// `zk_nonce`, `zk_domain_slot`, `zk_payload_nonce`) bound to
    /// `Transaction::zk_bound_hash` of that payload. Slot and payload nonce
    /// must be the values `native_authorize` proved; the node does not rewrite
    /// them to `current_slot` (that would fail DEEP-ALI).
    ///
    /// Requires the `faucet` cargo feature plus a configured `ACE_FAUCET_TOKEN`
    /// that must match `faucet_token`. Public full-node builds omit the feature.
    /// The first argument is the 32-byte Poseidon `id_com`. `recipient_kind`
    /// must be `"id_com"` (the default). XID is not a spendable account id.
    #[method(name = "ace_faucet", blocking)]
    fn faucet(
        &self,
        xid_hex: String,
        amount: u64,
        auth_pubkey_hex: Option<String>,
        faucet_token: Option<String>,
        recipient_kind: Option<String>,
        zk_proof_hex: Option<String>,
        zk_target_hex: Option<String>,
        zk_rp_com_hex: Option<String>,
        zk_nonce: Option<u64>,
        zk_domain_slot: Option<u32>,
        zk_payload_nonce: Option<u64>,
    ) -> RpcResult<serde_json::Value>;

    /// Operator faucet: mint a canonical oAsset to `(id_com, mint)`.
    ///
    /// Same `ACE_FAUCET_TOKEN` gate as `ace_faucet`. Submits an SVM `MintToOwner`
    /// transaction (opcode `0x20`) signed as the bridge authority — no direct
    /// state mutation. `amount` is a decimal string (or JSON number for small
    /// values).
    #[method(name = "ace_faucetToken", blocking)]
    fn faucet_token(
        &self,
        id_com_hex: String,
        mint_hex: String,
        amount: RpcU64,
        faucet_token: Option<String>,
    ) -> RpcResult<serde_json::Value>;

    // ── Validator admission ──

    /// Submit an on-chain ApproveValidator transaction (OP_APPROVE_VALIDATOR = 0x0C).
    ///
    /// The transaction is signed by the caller (founder) and broadcast to all nodes.
    /// Every node executes it identically when the block is committed — no local state,
    /// no channel, no fork risk.
    ///
    /// Parameters:
    /// - `sender_idcom_hex`: founder's identity commitment (32 bytes hex)
    /// - `candidate_idcom_hex`: new validator's identity commitment (32 bytes hex)
    /// - `signing_pubkey_hex`: new validator's Ed25519 (32 bytes) or ML-DSA-44 (1312 bytes) pubkey hex
    /// - `nonce`: founder account nonce used in the signed payload
    /// - `credential_hex`: founder's TaggedSignature over the payload (hex)
    /// - `pubkey_hex`: founder's TaggedPubkey (hex)
    /// - `domain_chain_id` / `domain_slot`: domain binding
    /// - `expires_at_slot` / `candidate_signature_hex`: the candidate's consent:
    ///   a `TaggedSignature` (wire hex: `alg ‖ len(2 LE) ‖ sig`) by an auth key of the
    ///   candidate account over `ace_engine::executor::validator_admission_message`, valid
    ///   while the admitting block's slot is at most `expires_at_slot`
    /// - `kem_registration_hex`: the candidate's ML-KEM key registration as the
    ///   `RegisterKemKey` payload encoding (`0x6A ‖ validator ‖ period ‖ ek ‖
    ///   u32(len) ‖ signature`), required when the encrypted lane is on;
    ///   only with a 1312-byte ML-DSA-44 `signing_pubkey`
    #[method(name = "ace_approveValidator", blocking)]
    fn approve_validator(
        &self,
        sender_idcom_hex: String,
        candidate_idcom_hex: String,
        signing_pubkey_hex: String,
        nonce: u64,
        credential_hex: String,
        pubkey_hex: String,
        domain_chain_id: u32,
        domain_slot: u32,
        expires_at_slot: u64,
        candidate_signature_hex: String,
        kem_registration_hex: Option<String>,
    ) -> RpcResult<serde_json::Value>;

    /// Build the unsigned `RegisterKemKey` payload (opcode `0x6A`):
    /// `0x6A ‖ nonce (8 bytes LE) ‖ validator ‖ u64(period) ‖ ek ‖ u32(len) ‖
    /// signature`. `signature_hex` is the validator's ML-DSA-44 consensus
    /// signature over the registration signing message. Returns
    /// `{ "payload_hex" }`; the validator account signs and submits it with
    /// `ace_submitSignedPayload`.
    #[method(name = "ace_buildRegisterKemKey")]
    fn build_register_kem_key(
        &self,
        nonce: u64,
        validator_idcom_hex: String,
        period: u64,
        ek_hex: String,
        signature_hex: String,
    ) -> RpcResult<serde_json::Value>;

    /// Whether `issuer_pubkey_hex` (32-byte Ed25519) is an active trusted VC issuer at `at_slot`.
    #[method(name = "ace_isTrustedIssuer")]
    fn is_trusted_issuer(
        &self,
        issuer_pubkey_hex: String,
        at_slot: u64,
    ) -> RpcResult<serde_json::Value>;

    /// Current trusted-issuer set root (hex), or null if unpublished.
    #[method(name = "ace_getTrustedIssuerSetRoot")]
    fn get_trusted_issuer_set_root(&self) -> RpcResult<serde_json::Value>;

    /// List historically registered trusted issuer pubkeys (append-only index). `active` says whether the key is
    /// trusted at the current slot: registered, not revoked and within its validity.
    #[method(name = "ace_listTrustedIssuers")]
    fn list_trusted_issuers(&self) -> RpcResult<serde_json::Value>;

    /// List on-chain trusted-issuer applications (pending / approved / rejected), one page
    /// at a time in filing order: `start` (default 0) and `limit` (default and maximum 100).
    #[method(name = "ace_listIssuerApplications")]
    fn list_issuer_applications(
        &self,
        start: Option<u64>,
        limit: Option<u64>,
    ) -> RpcResult<serde_json::Value>;

    /// Whether a Poseidon VC attestation leaf is registered and valid at `at_slot`.
    #[method(name = "ace_isVcAttestationValid")]
    fn is_vc_attestation_valid(
        &self,
        policy_pseudonym_hex: String,
        attribute_gate_hex: String,
        policy_epoch: u64,
        operation_class: u32,
        at_slot: u64,
    ) -> RpcResult<serde_json::Value>;

    /// Submit `OP_VC_TRUSTED_ISSUER` register (founder-gated), same signing style as approveValidator.
    #[method(name = "ace_registerTrustedIssuer", blocking)]
    fn register_trusted_issuer(
        &self,
        sender_idcom_hex: String,
        issuer_pubkey_hex: String,
        valid_from_slot: u64,
        valid_until_slot: u64,
        nonce: u64,
        credential_hex: String,
        pubkey_hex: String,
        domain_chain_id: u32,
        domain_slot: u32,
    ) -> RpcResult<serde_json::Value>;

    /// Anyone: file a trusted-issuer application (0x61 / apply).
    #[method(name = "ace_applyTrustedIssuer", blocking)]
    fn apply_trusted_issuer(
        &self,
        sender_idcom_hex: String,
        issuer_pubkey_hex: String,
        nonce: u64,
        credential_hex: String,
        pubkey_hex: String,
        domain_chain_id: u32,
        domain_slot: u32,
        possession_signature_hex: Option<String>,
    ) -> RpcResult<serde_json::Value>;

    /// Founder: approve a pending issuer application (0x61 / approve).
    #[method(name = "ace_approveIssuerApplication", blocking)]
    fn approve_issuer_application(
        &self,
        sender_idcom_hex: String,
        issuer_pubkey_hex: String,
        valid_from_slot: u64,
        valid_until_slot: u64,
        nonce: u64,
        credential_hex: String,
        pubkey_hex: String,
        domain_chain_id: u32,
        domain_slot: u32,
    ) -> RpcResult<serde_json::Value>;

    /// Founder: reject a pending issuer application (0x61 / reject).
    #[method(name = "ace_rejectIssuerApplication", blocking)]
    fn reject_issuer_application(
        &self,
        sender_idcom_hex: String,
        issuer_pubkey_hex: String,
        nonce: u64,
        credential_hex: String,
        pubkey_hex: String,
        domain_chain_id: u32,
        domain_slot: u32,
    ) -> RpcResult<serde_json::Value>;

    /// Submit `OP_VC_TRUSTED_ISSUER` revoke (founder-gated).
    #[method(name = "ace_revokeTrustedIssuer", blocking)]
    fn revoke_trusted_issuer(
        &self,
        sender_idcom_hex: String,
        issuer_pubkey_hex: String,
        nonce: u64,
        credential_hex: String,
        pubkey_hex: String,
        domain_chain_id: u32,
        domain_slot: u32,
    ) -> RpcResult<serde_json::Value>;

    /// Submit `OP_PRIVATE_NOTE_CTRL` set_controls (founder-gated).
    #[method(name = "ace_setPrivateNoteControls", blocking)]
    fn set_private_note_controls(
        &self,
        sender_idcom_hex: String,
        enabled: bool,
        shield_paused: bool,
        transfer_paused: bool,
        unshield_paused: bool,
        nonce: u64,
        credential_hex: String,
        pubkey_hex: String,
        domain_chain_id: u32,
        domain_slot: u32,
    ) -> RpcResult<serde_json::Value>;

    /// Submit `OP_PRIVATE_NOTE_CTRL` admit_asset (founder-gated).
    #[method(name = "ace_admitPrivateAsset", blocking)]
    fn admit_private_asset(
        &self,
        sender_idcom_hex: String,
        asset_id_hex: String,
        admitted: bool,
        nonce: u64,
        credential_hex: String,
        pubkey_hex: String,
        domain_chain_id: u32,
        domain_slot: u32,
    ) -> RpcResult<serde_json::Value>;

    /// Submit `OP_PRIVATE_NOTE_CTRL` schedule_vk (founder or published authority).
    ///
    /// Schedules a circuit/VK rotation. A new chain registers the PNS11 circuit id
    /// (`504e530b` + 28 zero bytes) with an activation slot no earlier
    /// than the executing block. Rotations are append-only along [PNS10, PNS11]: a
    /// new rotation must name a later circuit from a slot no earlier than the latest
    /// one's, and a recorded rotation cannot be moved, cancelled or replaced.
    #[method(name = "ace_schedulePrivateNoteVk", blocking)]
    fn schedule_private_note_vk(
        &self,
        sender_idcom_hex: String,
        circuit_id_hex: String,
        activation_slot: u64,
        nonce: u64,
        credential_hex: String,
        pubkey_hex: String,
        domain_chain_id: u32,
        domain_slot: u32,
    ) -> RpcResult<serde_json::Value>;

    /// Submit a pre-signed native ACE transfer transaction.
    /// The caller builds the OP_TRANSFER payload and signs the attestation client-side.
    /// Parameters: sender_idcom_hex, payload_hex, credential_hex, pubkey_hex, domain_chain_id, domain_slot
    #[method(name = "ace_submitSignedTransfer", blocking)]
    fn submit_signed_transfer(
        &self,
        sender_idcom_hex: String,
        payload_hex: String,
        credential_hex: String,
        pubkey_hex: String,
        domain_chain_id: u32,
        domain_slot: u32,
        context_tag_hex: Option<String>,
    ) -> RpcResult<String>;

    /// Submit a pre-signed transaction for any n-VM opcode (native, EVM, SVM, BVM, TVM).
    ///
    /// This is the PQC-Shielded Cross-VM Execution entry point: callers can use
    /// ML-DSA-44 (or any TaggedSignature algorithm) to authorize transactions on
    /// any VM engine.  The authorization layer verifies the signature and passes
    /// the authenticated sender identity to the execution layer, which is
    /// algorithm-agnostic.
    ///
    /// `pubkey_hex` and `credential_hex` use the TaggedPubkey / TaggedSignature
    /// wire format (tag + length + bytes) so the algorithm is unambiguous.
    /// Raw-bytes format (length-based detection) is also accepted for
    /// backward compatibility.
    #[method(name = "ace_submitSignedPayload", blocking)]
    fn submit_signed_payload(
        &self,
        sender_idcom_hex: String,
        payload_hex: String,
        credential_hex: String,
        pubkey_hex: String,
        domain_chain_id: u32,
        domain_slot: u32,
        context_tag_hex: Option<String>,
    ) -> RpcResult<String>;

    /// Build an unsigned token-issuance payload (SVM `CreateMint`, opcode 0x20).
    ///
    /// Returns `{ "payload_hex", "mint_id_hex" }`. `issuer_idcom_hex` must sign
    /// the submitted transaction and becomes the mint authority. The client
    /// picks any 32-byte `seed_hex`; the token's id is
    /// `mint_id_hex = SHA256("ace-user-mint:v1" || issuer || seed)`. Sign the
    /// attestation over `payload_hex` and submit via `ace_submitSignedPayload`.
    /// This method only encodes the wire payload; it does not touch chain state.
    #[method(name = "ace_buildTokenCreate")]
    fn build_token_create(
        &self,
        seed_hex: String,
        decimals: u8,
        issuer_idcom_hex: String,
    ) -> RpcResult<serde_json::Value>;

    /// Build an unsigned mint-to payload (SVM `MintToOwner`, opcode 0x20).
    ///
    /// Returns `{ "payload_hex" }`. Only the mint authority's signature is
    /// accepted by the executor. Sign the attestation over `payload_hex` and
    /// submit via `ace_submitSignedPayload`.
    #[method(name = "ace_buildTokenMint")]
    fn build_token_mint(
        &self,
        mint_id_hex: String,
        owner_idcom_hex: String,
        amount: u64,
    ) -> RpcResult<serde_json::Value>;

    /// Build an unsigned set-authority payload (SVM `SetAuthority`, opcode 0x20).
    ///
    /// Returns `{ "payload_hex" }`. Only the current mint authority's signature
    /// is accepted. Omit `new_authority_hex` (or pass the all-zero value) to
    /// **renounce** the authority and permanently freeze supply — enforcing a
    /// fixed supply on-chain. Sign and submit via `ace_submitSignedPayload`.
    #[method(name = "ace_buildTokenSetAuthority")]
    fn build_token_set_authority(
        &self,
        mint_id_hex: String,
        new_authority_hex: Option<String>,
    ) -> RpcResult<serde_json::Value>;

    /// Build an unsigned token metadata payload (SVM `SetMetadata`, opcode 0x20).
    ///
    /// Public metadata updates cannot mark a token as verified; verification is
    /// reserved for governance/registry authority so issuers cannot self-certify.
    #[method(name = "ace_buildTokenSetMetadata")]
    fn build_token_set_metadata(
        &self,
        mint_id_hex: String,
        update_authority_hex: String,
        symbol: String,
        name: String,
        uri: String,
    ) -> RpcResult<serde_json::Value>;

    /// Build an unsigned set-verified payload (SVM `SetVerified`, opcode 0x20).
    ///
    /// Returns `{ "payload_hex" }`. Only the governance-configured token
    /// verification authority's signature is accepted by the executor; token
    /// issuers cannot self-certify. Sign and submit via `ace_submitSignedPayload`.
    #[method(name = "ace_buildTokenSetVerified")]
    fn build_token_set_verified(
        &self,
        mint_id_hex: String,
        verified: bool,
    ) -> RpcResult<serde_json::Value>;

    /// Build unsigned `CreateCollection` payload (NFT program under SVM `0x20`). The collection id must be
    /// SHA-256("ace-nft-collection-v1:" || signer id_com || seed), or a Vadar SA2 id with the DiscoveryID as seed.
    #[method(name = "ace_buildNftCreateCollection")]
    fn build_nft_create_collection(
        &self,
        collection_id_hex: String,
        seed_hex: String,
        flags: u16,
        name: String,
        symbol: String,
        base_uri: String,
    ) -> RpcResult<serde_json::Value>;

    /// Build unsigned `MintUnique` payload.
    #[method(name = "ace_buildNftMintUnique")]
    fn build_nft_mint_unique(
        &self,
        collection_id_hex: String,
        to_idcom_hex: String,
        item_flags: u8,
        uri: String,
        content_commitment_hex: String,
        kind: String,
    ) -> RpcResult<serde_json::Value>;

    /// Build unsigned `MintUniqueEncrypted` payload (hybrid v3 envelope hex).
    #[method(name = "ace_buildNftMintUniqueEncrypted")]
    fn build_nft_mint_unique_encrypted(
        &self,
        collection_id_hex: String,
        to_idcom_hex: String,
        item_flags: u8,
        uri: String,
        content_commitment_hex: String,
        commitment_binds: u8,
        kind: String,
        envelope_hex: String,
    ) -> RpcResult<serde_json::Value>;

    /// Build unsigned `MintUnique` VA-DAR SA2 blob payload (passphrase-sealed mnemonic).
    #[method(name = "ace_buildNftMintUniqueVadarSa2")]
    fn build_nft_mint_unique_vadar_sa2(
        &self,
        collection_id_hex: String,
        to_idcom_hex: String,
        item_flags: u8,
        uri: String,
        content_commitment_hex: String,
        kind: String,
        envelope_hex: String,
    ) -> RpcResult<serde_json::Value>;

    /// Build unsigned NFT `Transfer` payload.
    #[method(name = "ace_buildNftTransfer")]
    fn build_nft_transfer(
        &self,
        collection_id_hex: String,
        to_idcom_hex: String,
        token_id: String,
    ) -> RpcResult<serde_json::Value>;

    /// Build unsigned NFT `Burn` payload.
    ///
    /// Reads the item and writes its stored envelope length into the payload.
    /// Burning pays the storage fee for those bytes and is rejected before any
    /// deletion when the length does not match. Does not change chain state.
    #[method(name = "ace_buildNftBurn")]
    fn build_nft_burn(
        &self,
        collection_id_hex: String,
        token_id: String,
    ) -> RpcResult<serde_json::Value>;

    /// Build unsigned graph `RegisterSchema` payload (SVM program `0x04`).
    ///
    /// Namespace `ace` is reserved for built-in schemas. A non-zero,
    /// non-`ace` namespace registers a permissionless third-party schema;
    /// `validator_id_hex` may be empty for no validator binding.
    #[method(name = "ace_buildGraphRegisterSchema")]
    fn build_graph_register_schema(
        &self,
        namespace: String,
        name: String,
        schema_version: u32,
        definition: String,
        validator_id_hex: String,
    ) -> RpcResult<serde_json::Value>;

    /// Build unsigned graph `CreateDocument` payload.
    ///
    /// The issuer must be the transaction signer; `doc_id` is derived from
    /// `issuer_idcom, legal_id, doc_number, issued_at, currency`.
    #[allow(clippy::too_many_arguments)]
    #[method(name = "ace_buildGraphCreateDocument")]
    fn build_graph_create_document(
        &self,
        issuer_idcom_hex: String,
        schema_id_hex: String,
        subject_idcom_hex: String,
        doc_type: String,
        legal_id: String,
        doc_number: String,
        currency: String,
        face_amount: String,
        financing_base: String,
        issued_at: u64,
        due_at: u64,
        payload_hash_hex: String,
        payload_uri: String,
    ) -> RpcResult<serde_json::Value>;

    /// Build unsigned graph `UpdateDocumentStatus` payload.
    #[method(name = "ace_buildGraphUpdateDocumentStatus")]
    fn build_graph_update_document_status(
        &self,
        doc_id_hex: String,
        new_status: u8,
        reason_hash_hex: String,
    ) -> RpcResult<serde_json::Value>;

    /// Build unsigned graph `CreateEdge` payload.
    ///
    /// `ace.finance.pledge` and `ace.invoice.credit-note-of` are managed by
    /// `ace_buildGraphPledge` / `ace_buildGraphApplyCredit` and are rejected here.
    #[allow(clippy::too_many_arguments)]
    #[method(name = "ace_buildGraphCreateEdge")]
    fn build_graph_create_edge(
        &self,
        parent_id_hex: String,
        child_id_hex: String,
        relation_namespace: String,
        relation_name: String,
        relation_version: u32,
        schema_id_hex: String,
        amount: String,
        currency: String,
        payload_hash_hex: String,
        salt_hex: String,
    ) -> RpcResult<serde_json::Value>;

    /// Build unsigned graph `RevokeEdge` payload.
    #[method(name = "ace_buildGraphRevokeEdge")]
    fn build_graph_revoke_edge(
        &self,
        edge_id_hex: String,
        reason_hash_hex: String,
    ) -> RpcResult<serde_json::Value>;

    /// Build unsigned graph `Pledge` payload (consensus-checked anti-double-financing).
    #[method(name = "ace_buildGraphPledge")]
    fn build_graph_pledge(
        &self,
        doc_id_hex: String,
        financing_doc_id_hex: String,
        amount: String,
        currency: String,
        salt_hex: String,
    ) -> RpcResult<serde_json::Value>;

    /// Build unsigned graph `ReleasePledge` payload.
    #[method(name = "ace_buildGraphReleasePledge")]
    fn build_graph_release_pledge(
        &self,
        doc_id_hex: String,
        edge_id_hex: String,
    ) -> RpcResult<serde_json::Value>;

    /// Build unsigned graph `ApplyCredit` payload (reduces the financing base).
    #[method(name = "ace_buildGraphApplyCredit")]
    fn build_graph_apply_credit(
        &self,
        invoice_id_hex: String,
        credit_id_hex: String,
        amount: String,
        currency: String,
        salt_hex: String,
    ) -> RpcResult<serde_json::Value>;

    /// Store a one-time encrypted contact handoff blob (testnet bootstrap).
    ///
    /// `ciphertext_hex` is AES-GCM ciphertext; the handoff key stays in the QR
    /// (not on the server). Returns `{ token, expires_unix, ttl_secs }`.
    #[method(name = "ace_putContactHandoff")]
    fn put_contact_handoff(
        &self,
        ciphertext_hex: String,
        content_type: Option<String>,
        ttl_secs: Option<u64>,
    ) -> RpcResult<serde_json::Value>;

    /// Consume a one-time contact handoff (single fetch).
    #[method(name = "ace_takeContactHandoff")]
    fn take_contact_handoff(&self, token: String) -> RpcResult<serde_json::Value>;

    /// Submit a ZK-ACE authorized transaction.
    ///
    /// Replaces the raw ML-DSA-44 signature with a Circle STARK proof that proves
    /// knowledge of the REV behind the identity commitment.  Used for Transfer
    /// and for first-key install (`SetAuthPubkey` / `AddAuthKey`) on a funded
    /// Poseidon `id_com`. Verification cost is sub-ms.
    ///
    /// Parameters:
    /// - `idcom_hex`: sender identity commitment (32 bytes hex, Poseidon2-based)
    /// - `payload_hex`: transaction payload bytes (hex)
    /// - `proof_hex`: Circle STARK proof bytes (hex)
    /// - `target_hex`: derivation-target hash, 32 bytes hex
    /// - `rp_com_hex`: replay-prevention commitment, 32 bytes hex
    /// - `nonce`: nonce value matching `rp_com`
    /// - `domain_chain_id`: chain ID for domain binding
    /// - `domain_slot`: slot for domain binding
    #[method(name = "ace_submitZkTransfer", blocking)]
    fn submit_zk_transfer(
        &self,
        idcom_hex: String,
        payload_hex: String,
        proof_hex: String,
        target_hex: String,
        rp_com_hex: String,
        nonce: u64,
        domain_chain_id: u32,
        domain_slot: u32,
    ) -> RpcResult<String>;

    /// Submit N ZK-ACE transfers authorized by one ACBP batch proof.
    ///
    /// `proof_hex` must be an ACBP Circle STARK covering every transfer's
    /// public inputs. Each resulting transaction carries the same proof bytes;
    /// verifiers accept the batch when the tx PI is among the embedded sets.
    #[method(name = "ace_submitZkBatch", blocking)]
    fn submit_zk_batch(
        &self,
        proof_hex: String,
        transfers: Vec<ZkBatchTransferItem>,
    ) -> RpcResult<Vec<String>>;
}

/// Minimal Solana-compatible JSON-RPC surface for Phantom/native transfers.
#[rpc(server)]
pub trait SolanaRpc {
    #[method(name = "getLatestBlockhash")]
    fn sol_get_latest_blockhash(&self) -> RpcResult<serde_json::Value>;

    #[method(name = "sendTransaction", blocking)]
    fn sol_send_transaction(
        &self,
        encoded_tx: String,
        config: Option<serde_json::Value>,
    ) -> RpcResult<String>;

    #[method(name = "sendRawTransaction", blocking)]
    fn sol_send_raw_transaction(
        &self,
        encoded_tx: String,
        config: Option<serde_json::Value>,
    ) -> RpcResult<String>;

    #[method(name = "getBalance")]
    fn sol_get_balance(&self, pubkey: String) -> RpcResult<serde_json::Value>;

    #[method(name = "getAccountInfo")]
    fn sol_get_account_info(
        &self,
        pubkey: String,
        config: Option<serde_json::Value>,
    ) -> RpcResult<serde_json::Value>;

    #[method(name = "simulateTransaction", blocking)]
    fn sol_simulate_transaction(
        &self,
        encoded_tx: String,
        config: Option<serde_json::Value>,
    ) -> RpcResult<serde_json::Value>;

    #[method(name = "getSignatureStatuses", blocking)]
    fn sol_get_signature_statuses(&self, signatures: Vec<String>) -> RpcResult<serde_json::Value>;
}

/// One transfer inside [`AceRpcServer::submit_zk_batch`].
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ZkBatchTransferItem {
    pub idcom_hex: String,
    pub payload_hex: String,
    pub target_hex: String,
    pub rp_com_hex: String,
    pub nonce: u64,
    pub domain_chain_id: u32,
    pub domain_slot: u32,
}

/// Default maximum number of receipts to retain in memory.
const DEFAULT_MAX_RECEIPTS: usize = 20_000;

/// In-memory store for transaction hash -> (slot, index) and (slot, index) -> receipt.
/// Written when blocks are applied; read by getTransactionByHash / getTransactionReceipt.
///
/// Bounded: when the store exceeds `max_receipts`, the receipts of the lowest
/// heights are evicted, a whole height at a time. The highest height held is
/// never evicted, so the store holds at most
/// max(`max_receipts`, `MAX_TXS_PER_BLOCK`) receipts (20,000 and 80,000 by
/// default).
type ReceiptKey = (u64, u32);
/// Order of the inclusions of one hash: an inclusion that took effect before
/// a failed one, then the earliest.
type HashRank = (bool, ReceiptKey);

fn hash_rank(receipt: &RpcTransactionReceipt, key: ReceiptKey) -> HashRank {
    (!receipt.status, key)
}

pub struct TxReceiptStore {
    /// Hash → its earliest inclusion still held that took effect, or its
    /// earliest inclusion when none did. A transaction can be included again
    /// after an inclusion that failed without consuming its nonce (and then
    /// take effect), or after one that took effect (and then fail).
    by_hash: HashMap<[u8; 32], HashRank>,
    /// Other inclusions of a hash already in `by_hash`, used only when one is
    /// removed; empty unless a transaction was included more than once.
    later_by_hash: HashMap<[u8; 32], BTreeSet<HashRank>>,
    /// Shared so a disk snapshot can capture receipts without deep clones.
    receipts: HashMap<ReceiptKey, Arc<RpcTransactionReceipt>>,
    receipts_by_slot: BTreeMap<u64, Vec<u32>>,
    /// Lowercased idcom → receipt keys (from + state-change accounts); iterate
    /// in reverse for newest-first. Ordered sets keep hot accounts O(log n).
    by_account: HashMap<String, BTreeSet<ReceiptKey>>,
    /// Lowercased token balance slot → receipt keys; reverse is newest-first.
    by_token_slot: HashMap<String, BTreeSet<ReceiptKey>>,
    max_receipts: usize,
    /// Heights whose receipts changed since the node last took them for the
    /// state database, which stores them in the same batch as the state.
    unpersisted_slots: BTreeSet<u64>,
    /// Earliest height from which every receipt is held; raised past each
    /// evicted receipt.
    history_floor: u64,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct TxReceiptStoreSnapshot {
    by_hash: Vec<(String, (u64, u32))>,
    receipts: Vec<(u64, u32, RpcTransactionReceipt)>,
    insertion_order: Vec<String>,
    max_receipts: usize,
}

impl Default for TxReceiptStore {
    fn default() -> Self {
        Self {
            by_hash: HashMap::new(),
            later_by_hash: HashMap::new(),
            receipts: HashMap::new(),
            receipts_by_slot: BTreeMap::new(),
            by_account: HashMap::new(),
            by_token_slot: HashMap::new(),
            max_receipts: DEFAULT_MAX_RECEIPTS,
            unpersisted_slots: BTreeSet::new(),
            history_floor: 0,
        }
    }
}

impl TxReceiptStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Create a new store with a custom capacity limit.
    pub fn with_max_receipts(max_receipts: usize) -> Self {
        Self {
            max_receipts,
            ..Self::default()
        }
    }

    /// Load the receipt snapshot file the node wrote before receipts moved into
    /// its state database.
    pub fn from_snapshot_file<P: AsRef<Path>>(
        path: P,
        max_receipts: usize,
    ) -> Result<Self, RpcError> {
        let bytes = fs::read(path.as_ref())
            .map_err(|e| RpcError::ServerError(format!("failed to read receipt snapshot: {e}")))?;
        let snapshot: TxReceiptStoreSnapshot = serde_json::from_slice(&bytes).map_err(|e| {
            RpcError::ServerError(format!("failed to decode receipt snapshot: {e}"))
        })?;
        let mut store = Self {
            by_hash: HashMap::new(),
            later_by_hash: HashMap::new(),
            receipts: snapshot
                .receipts
                .into_iter()
                .map(|(slot, index, receipt)| ((slot, index), Arc::new(receipt)))
                .collect(),
            receipts_by_slot: BTreeMap::new(),
            by_account: HashMap::new(),
            by_token_slot: HashMap::new(),
            max_receipts,
            unpersisted_slots: BTreeSet::new(),
            history_floor: 0,
        };
        store.rebuild_indexes();
        store.trim_to_capacity();
        Ok(store)
    }

    /// Store receipts for a block. Each receipt must have block_slot, block_hash, transaction_index set.
    ///
    /// When the store exceeds `max_receipts`, the receipts of the lowest heights are evicted.
    pub fn put_receipts(&mut self, receipts: Vec<RpcTransactionReceipt>) {
        for r in receipts {
            let slot = r.block_slot;
            let index = r.transaction_index;
            let key = (slot, index);
            if let Some(existing) = self.receipts.remove(&key) {
                remove_receipt_aliases(&mut self.by_hash, &mut self.later_by_hash, &existing, key);
                self.unindex_receipt_accounts(&existing, key);
            } else {
                self.index_receipt_position(slot, index);
            }
            self.unpersisted_slots.insert(slot);
            let rank = hash_rank(&r, key);
            index_receipt_hash(&mut self.by_hash, &mut self.later_by_hash, &r.transaction_hash, rank);
            if let Some(external_hash) = &r.external_transaction_hash {
                index_receipt_hash(&mut self.by_hash, &mut self.later_by_hash, external_hash, rank);
            }
            self.index_receipt_accounts(&r, key);
            self.receipts.insert(key, Arc::new(r));
        }

        self.trim_to_capacity();
    }

    pub fn get_location(&self, tx_hash: &[u8; 32]) -> Option<(u64, u32)> {
        self.by_hash.get(tx_hash).map(|(_, key)| *key)
    }

    pub fn get_receipt(&self, slot: u64, index: u32) -> Option<RpcTransactionReceipt> {
        self.receipts
            .get(&(slot, index))
            .map(|r| RpcTransactionReceipt::clone(r))
    }

    pub fn all_receipts(&self) -> Vec<RpcTransactionReceipt> {
        self.receipt_keys_in_range(None, None)
            .into_iter()
            .filter_map(|key| {
                self.receipts
                    .get(&key)
                    .map(|r| RpcTransactionReceipt::clone(r))
            })
            .collect()
    }

    /// Newest-first receipts touching `idcom` (from or any account state change).
    pub fn receipts_for_account(
        &self,
        idcom_hex: &str,
        limit: usize,
    ) -> Vec<RpcTransactionReceipt> {
        if limit == 0 {
            return Vec::new();
        }
        let needle = canonical_account_hex(idcom_hex);
        self.by_account
            .get(&needle)
            .into_iter()
            .flat_map(|keys| keys.iter().rev())
            .filter_map(|key| {
                self.receipts
                    .get(key)
                    .map(|r| RpcTransactionReceipt::clone(r))
            })
            .take(limit)
            .collect()
    }

    /// Newest-first receipts that wrote any of the given TokenProgram balance slots.
    pub fn receipts_for_token_slots(
        &self,
        slots: &BTreeSet<String>,
        limit: usize,
    ) -> Vec<RpcTransactionReceipt> {
        if limit == 0 || slots.is_empty() {
            return Vec::new();
        }
        // Each index is ordered, so the newest `limit` overall come from each
        // slot's newest `limit`; no need to collect whole hot-slot histories.
        let mut keys = BTreeSet::new();
        for slot in slots {
            if let Some(queue) = self.by_token_slot.get(slot) {
                keys.extend(queue.iter().rev().take(limit).copied());
            }
        }
        keys.into_iter()
            .rev()
            .filter_map(|key| {
                self.receipts
                    .get(&key)
                    .map(|r| RpcTransactionReceipt::clone(r))
            })
            .take(limit)
            .collect()
    }

    /// Receipts of every height changed since the last call, in height order;
    /// an empty list means the height no longer has receipts.
    pub fn take_unpersisted_slots(&mut self) -> Vec<(u64, Vec<RpcTransactionReceipt>)> {
        std::mem::take(&mut self.unpersisted_slots)
            .into_iter()
            .map(|slot| (slot, self.get_receipts_for_slot(slot)))
            .collect()
    }

    /// Receipts of every height held, in height order.
    pub fn receipts_by_height(&self) -> Vec<(u64, Vec<RpcTransactionReceipt>)> {
        self.receipts_by_slot
            .keys()
            .map(|slot| (*slot, self.get_receipts_for_slot(*slot)))
            .collect()
    }

    /// The earliest height from which every receipt is held. Below it, receipts
    /// may have been evicted.
    pub fn history_floor(&self) -> u64 {
        self.history_floor
    }

    /// Raise the history floor to `slot`, for receipts loaded without the ones
    /// evicted before; a lower value leaves it unchanged.
    pub fn raise_history_floor(&mut self, slot: u64) {
        self.history_floor = self.history_floor.max(slot);
        metrics::gauge!("ace_receipt_history_floor_slot").set(self.history_floor as f64);
    }

    /// The lowest height that still has receipts.
    pub fn oldest_slot(&self) -> Option<u64> {
        self.receipts_by_slot.keys().next().copied()
    }

    pub fn get_receipts_for_slot(&self, slot: u64) -> Vec<RpcTransactionReceipt> {
        self.receipts_by_slot
            .get(&slot)
            .into_iter()
            .flat_map(|indices| indices.iter())
            .filter_map(|index| {
                self.receipts
                    .get(&(slot, *index))
                    .map(|r| RpcTransactionReceipt::clone(r))
            })
            .collect()
    }

    pub fn collect_matching_logs<F>(
        &self,
        from_slot: Option<u64>,
        to_slot: Option<u64>,
        max_logs: usize,
        mut matches: F,
    ) -> Vec<EthLog>
    where
        F: FnMut(&EthLog) -> bool,
    {
        let mut logs = Vec::new();
        for key in self.receipt_keys_in_range(from_slot, to_slot) {
            let Some(receipt) = self.receipts.get(&key) else {
                continue;
            };
            for log in &receipt.evm_logs {
                if matches(log) {
                    logs.push(log.clone());
                    if logs.len() >= max_logs {
                        return logs;
                    }
                }
            }
        }
        logs
    }

    /// Remove all receipt/index entries for a block slot.
    pub fn remove_receipts_for_slot(&mut self, slot: u64) {
        let Some(indices) = self.receipts_by_slot.remove(&slot) else {
            return;
        };
        self.unpersisted_slots.insert(slot);

        for index in indices {
            let key = (slot, index);
            if let Some(receipt) = self.receipts.remove(&key) {
                remove_receipt_aliases(&mut self.by_hash, &mut self.later_by_hash, &receipt, key);
                self.unindex_receipt_accounts(&receipt, key);
            }
        }
    }

    fn rebuild_indexes(&mut self) {
        self.by_hash.clear();
        self.later_by_hash.clear();
        self.receipts_by_slot.clear();
        self.by_account.clear();
        self.by_token_slot.clear();

        let mut receipts: Vec<_> = self.receipts.values().cloned().collect();
        receipts.sort_by_key(|receipt| (receipt.block_slot, receipt.transaction_index));
        for receipt in receipts {
            let key = (receipt.block_slot, receipt.transaction_index);
            self.index_receipt_position(receipt.block_slot, receipt.transaction_index);
            let rank = hash_rank(&receipt, key);
            index_receipt_hash(&mut self.by_hash, &mut self.later_by_hash, &receipt.transaction_hash, rank);
            if let Some(external_hash) = &receipt.external_transaction_hash {
                index_receipt_hash(&mut self.by_hash, &mut self.later_by_hash, external_hash, rank);
            }
            self.index_receipt_accounts(&receipt, key);
        }
    }

    /// Evict whole heights, lowest first, while over capacity. The history
    /// floor and the stored rows are per height, so a height is held either
    /// completely or not at all; the highest height held is always kept, even
    /// when it alone exceeds the capacity (a block may hold more transactions).
    fn trim_to_capacity(&mut self) {
        while self.receipts.len() > self.max_receipts && self.receipts_by_slot.len() > 1 {
            let Some(&slot) = self.receipts_by_slot.keys().next() else {
                break;
            };
            // Also lists the height, so the next persist deletes its row.
            self.remove_receipts_for_slot(slot);
            self.history_floor = self.history_floor.max(slot + 1);
            metrics::gauge!("ace_receipt_history_floor_slot").set(self.history_floor as f64);
        }
    }

    fn receipt_keys_in_range(
        &self,
        from_slot: Option<u64>,
        to_slot: Option<u64>,
    ) -> Vec<ReceiptKey> {
        let start = from_slot.unwrap_or(u64::MIN);
        let end = to_slot.unwrap_or(u64::MAX);
        if start > end {
            return Vec::new();
        }
        self.receipts_by_slot
            .range(start..=end)
            .flat_map(|(&slot, indices)| indices.iter().copied().map(move |index| (slot, index)))
            .collect()
    }

    fn index_receipt_position(&mut self, slot: u64, index: u32) {
        let indices = self.receipts_by_slot.entry(slot).or_default();
        match indices.binary_search(&index) {
            Ok(_) => {}
            Err(pos) => indices.insert(pos, index),
        }
    }

    fn index_receipt_accounts(&mut self, receipt: &RpcTransactionReceipt, key: ReceiptKey) {
        for account in receipt_account_index_keys(receipt) {
            self.by_account.entry(account).or_default().insert(key);
        }
        for slot in receipt_token_slot_index_keys(receipt) {
            self.by_token_slot.entry(slot).or_default().insert(key);
        }
    }

    fn unindex_receipt_accounts(&mut self, receipt: &RpcTransactionReceipt, key: ReceiptKey) {
        for account in receipt_account_index_keys(receipt) {
            if let Some(queue) = self.by_account.get_mut(&account) {
                queue.remove(&key);
                if queue.is_empty() {
                    self.by_account.remove(&account);
                }
            }
        }
        for slot in receipt_token_slot_index_keys(receipt) {
            if let Some(queue) = self.by_token_slot.get_mut(&slot) {
                queue.remove(&key);
                if queue.is_empty() {
                    self.by_token_slot.remove(&slot);
                }
            }
        }
    }
}

fn receipt_account_index_keys(receipt: &RpcTransactionReceipt) -> BTreeSet<String> {
    let mut keys = BTreeSet::new();
    if !receipt.from.is_empty() {
        keys.insert(canonical_account_hex(&receipt.from));
    }
    for sc in &receipt.state_changes {
        if let Some(account) = state_change_account(sc) {
            keys.insert(canonical_account_hex(account));
        }
    }
    keys
}

fn receipt_token_slot_index_keys(receipt: &RpcTransactionReceipt) -> BTreeSet<String> {
    let program_hex = hex::encode(token_runtime::token_program_account_id().0);
    let mut slots = BTreeSet::new();
    for sc in &receipt.state_changes {
        if let RpcStateChange::StorageChange { account, slot, .. } = sc {
            if account.eq_ignore_ascii_case(&program_hex) {
                slots.insert(slot.to_lowercase());
            }
        }
    }
    slots
}

fn state_change_account(sc: &RpcStateChange) -> Option<&str> {
    match sc {
        RpcStateChange::BalanceChange { account, .. }
        | RpcStateChange::NonceIncrement { account, .. }
        | RpcStateChange::AccountCreated { account }
        | RpcStateChange::StorageChange { account, .. }
        | RpcStateChange::CodeDeployed { account, .. }
        | RpcStateChange::AddressBound { account, .. }
        | RpcStateChange::AuthKeyUpdated { account, .. }
        | RpcStateChange::ZkReplayConsumed { account, .. } => Some(account),
        RpcStateChange::Fee { .. }
        | RpcStateChange::IntentChange { .. }
        | RpcStateChange::PrivateNoteCommitmentCreated { .. }
        | RpcStateChange::PrivateNoteNullifierConsumed { .. } => None,
    }
}

/// Index `hash` at `key`, keeping the best-ranked inclusion in `by_hash` and
/// any other in `later`.
fn index_receipt_hash(
    by_hash: &mut HashMap<[u8; 32], HashRank>,
    later: &mut HashMap<[u8; 32], BTreeSet<HashRank>>,
    hash_hex: &str,
    key: HashRank,
) {
    let Some(h) = decode_receipt_hash(hash_hex) else {
        return;
    };
    match by_hash.get(&h).copied() {
        None => {
            by_hash.insert(h, key);
        }
        Some(first) if first == key => {}
        Some(first) if key < first => {
            by_hash.insert(h, key);
            later.entry(h).or_default().insert(first);
        }
        Some(_) => {
            later.entry(h).or_default().insert(key);
        }
    }
}

/// Drop the inclusion of `hash` at `key`; if it was the best-ranked, the next
/// one still held takes its place.
fn remove_receipt_hash(
    by_hash: &mut HashMap<[u8; 32], HashRank>,
    later: &mut HashMap<[u8; 32], BTreeSet<HashRank>>,
    hash_hex: &str,
    key: HashRank,
) {
    let Some(h) = decode_receipt_hash(hash_hex) else {
        return;
    };
    if by_hash.get(&h) == Some(&key) {
        by_hash.remove(&h);
        if let Some(rest) = later.get_mut(&h) {
            if let Some(next) = rest.pop_first() {
                by_hash.insert(h, next);
            }
            if rest.is_empty() {
                later.remove(&h);
            }
        }
    } else if let Some(rest) = later.get_mut(&h) {
        rest.remove(&key);
        if rest.is_empty() {
            later.remove(&h);
        }
    }
}

fn remove_receipt_aliases(
    by_hash: &mut HashMap<[u8; 32], HashRank>,
    later: &mut HashMap<[u8; 32], BTreeSet<HashRank>>,
    receipt: &RpcTransactionReceipt,
    key: ReceiptKey,
) {
    let rank = hash_rank(receipt, key);
    remove_receipt_hash(by_hash, later, &receipt.transaction_hash, rank);
    if let Some(external_hash) = &receipt.external_transaction_hash {
        remove_receipt_hash(by_hash, later, external_hash, rank);
    }
}

fn decode_receipt_hash(hash_hex: &str) -> Option<[u8; 32]> {
    let bytes = hex::decode(hash_hex).ok()?;
    if bytes.len() != 32 {
        return None;
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Some(out)
}

/// Shared node state accessible to RPC handlers.
pub struct RpcState<B: BlockStore> {
    pub state: Arc<RwLock<ShardedState>>,
    pub block_store: Arc<RwLock<B>>,
    pub mempool: Arc<Mempool>,
    pub mempool_notify: Option<Arc<tokio::sync::Notify>>,
    pub current_slot: Arc<std::sync::atomic::AtomicU64>,
    /// Current connected P2P peers.
    pub peer_count: Arc<std::sync::atomic::AtomicU64>,
    /// Current connected P2P peer snapshots.
    pub peer_snapshot: Arc<std::sync::RwLock<Vec<ace_p2p::PeerSnapshot>>>,
    /// Chain identifier for this network.
    pub chain_id: u32,
    /// Genesis timestamp in milliseconds since Unix epoch.
    pub genesis_time_ms: u64,
    /// Native token metadata (from genesis). None = use default ACE/9 in responses.
    pub native_token: Option<NativeTokenInfo>,
    /// Transaction index and receipts (written when blocks are applied).
    pub tx_receipt_store: Arc<RwLock<TxReceiptStore>>,
    /// Live Ethereum-style heads / pending tx / logs event hub for filters and subscriptions.
    pub eth_events: Arc<crate::eth_rpc::EthEventHub>,
    /// Optional network outbound channel used to gossip locally submitted transactions.
    pub outbound_tx: Option<tokio::sync::mpsc::Sender<NetworkMessage>>,
    /// In-memory OTP store for devnet (identifier+purpose → code).
    pub otp_store: Arc<parking_lot::RwLock<std::collections::HashMap<String, String>>>,
    /// Rolling TPS samples: each entry is (timestamp_ms, tps).
    /// Maintained by the consensus loop via `record_block_tps`.
    pub tps_samples: Arc<parking_lot::RwLock<VecDeque<crate::types::RpcTpsSample>>>,
    /// Genesis validator admission policy (`devnet-derived` or `founder-provided`).
    pub validator_admission_policy: String,
    /// Founder identity allowed to approve new validators. None means disabled.
    pub founder_id_com: Option<String>,
    /// Number of validators in the current configured set at startup.
    pub validator_count: usize,
    /// Whether this node is configured as a consensus validator.
    pub validator: bool,
    /// Non-consensus public contribution roles advertised by this node.
    pub public_node_roles: Vec<String>,
    /// Whether this node considers its RPC endpoint public.
    pub public_rpc: bool,
    /// Node-side committees, encrypted mempool and envelope status for the encrypted-lane
    /// methods. None: those methods return an error.
    pub encrypted_lane: Option<Arc<dyn crate::encrypted_lane::EncryptedLaneProvider>>,
}

impl<B: BlockStore> RpcState<B> {
    /// Insert into mempool, notify the consensus proposer when the ready queue
    /// transitions from empty to non-empty, and gossip the transaction.
    pub fn submit_transaction_to_mempool(&self, tx: Transaction) -> Result<[u8; 32], RpcError> {
        // Slashing evidence is built by validators and checked against the
        // validator set on gossip; RPC cannot check it, and unchecked junk
        // would fill the mempool's evidence cap.
        if ace_runtime::types::block::is_equivocation_evidence_payload(&tx.payload) {
            return Err(RpcError::InvalidParameter(
                "slashing evidence is not accepted over RPC".into(),
            ));
        }
        let outcome = self
            .mempool
            .insert_with_ready_transition(tx.clone())
            .map_err(RpcError::from_mempool_error)?;
        if outcome.became_ready {
            if let Some(ref notify) = self.mempool_notify {
                notify.notify_one();
            }
        }
        self.broadcast_transaction(tx);
        Ok(outcome.tx_hash)
    }

    /// Next nonce for `account`, including in-flight mempool txs from this sender.
    /// Faucet and other node-signed paths must use this instead of the committed
    /// account nonce, or overlapping drips collide on `SenderNonceConflict`.
    pub fn next_sender_nonce(&self, account_id: &AccountId) -> u64 {
        let onchain = self
            .state
            .read()
            .get(account_id)
            .map(|a| a.nonce)
            .unwrap_or(0);
        self.mempool
            .pending_nonce(&account_id.0)
            .map(|pn| pn.max(onchain))
            .unwrap_or(onchain)
    }

    fn submit_anonymous_private_note_payload(&self, payload: Vec<u8>) -> Result<String, RpcError> {
        if payload.first() != Some(&ace_engine::executor::OP_PRIVATE_NOTE) {
            return Err(RpcError::InvalidParameter(
                "payload is not OP_PRIVATE_NOTE".into(),
            ));
        }
        let op = match ace_engine::TransactionOp::decode(&payload) {
            Ok(ace_engine::TransactionOp::PrivateNote { op }) => op,
            Ok(_) => {
                return Err(RpcError::InvalidParameter(
                    "payload is not OP_PRIVATE_NOTE".into(),
                ))
            }
            Err(error) => {
                return Err(RpcError::InvalidParameter(format!(
                    "failed to decode private-note payload: {error}"
                )))
            }
        };
        {
            let state = self.state.read();
            ace_engine::private_note::check_private_note_enabled(state.default_shard(), &op)
                .map_err(|error| RpcError::InvalidParameter(error.to_string()))?;
            ace_engine::private_note::check_private_note_circuit(
                state.default_shard(), &op, self.current_slot.load(std::sync::atomic::Ordering::Relaxed),
            ).map_err(|error| RpcError::InvalidParameter(error.to_string()))?;
        }
        let obj_hash = {
            let digest = sha2::Sha256::digest(&payload);
            let mut hash = [0u8; 32];
            hash.copy_from_slice(&digest);
            hash
        };
        let current_slot = self.current_slot.load(std::sync::atomic::Ordering::Relaxed) as u32;
        let tx = Transaction::new(
            payload,
            Attestation {
                obj_hash,
                idcom: ace_engine::executor::ANONYMOUS_SPENDER,
                domain: Domain::new(self.chain_id, current_slot),
                context_tag: [0u8; 16],
                credential: TaggedSignature::ed25519([0u8; 64]),
            },
        );
        Ok(hex::encode(self.submit_transaction_to_mempool(tx)?))
    }

    /// Faucet retries reuse the same payload and `domain.slot`, so the mempool
    /// already holds the first submit (`DuplicateTransaction`). Return that
    /// hash as success so the client can wait on the in-flight mint.
    pub fn submit_transaction_to_mempool_or_existing(
        &self,
        tx: Transaction,
    ) -> Result<[u8; 32], RpcError> {
        let hash = tx.tx_hash();
        match self.submit_transaction_to_mempool(tx) {
            Ok(h) => Ok(h),
            Err(RpcError::InvalidParameter(msg)) if msg.contains("duplicate transaction") => {
                tracing::debug!(
                    tx_hash = %hex::encode(hash),
                    "mempool already holds this faucet transaction"
                );
                Ok(hash)
            }
            Err(e) => Err(e),
        }
    }

    /// Insert a transaction whose credential was already verified by the RPC
    /// handler (e.g. `submit_signed_payload_inner`).  Skips the expensive
    /// ML-DSA-44 re-verification inside the mempool to avoid double-verifying
    /// (~1 ms each).
    ///
    /// `verified_key` must be `Some` only when this handler ran
    /// `verify_credential` against that key; it lets Phase 2 skip the
    /// re-verification. System-built transactions (bridge deposits,
    /// withdrawal completions) carry no real signature and pass `None`.
    pub fn submit_preverified_to_mempool(
        &self,
        tx: Transaction,
        verified_key: Option<ace_runtime::crypto::sig_algo::TaggedPubkey>,
    ) -> Result<[u8; 32], RpcError> {
        let outcome = match verified_key {
            Some(key) => self.mempool.insert_preverified_with_key(tx.clone(), key),
            None => self.mempool.insert_preverified(tx.clone()),
        }
        .map_err(RpcError::from_mempool_error)?;
        if outcome.became_ready {
            if let Some(ref notify) = self.mempool_notify {
                notify.notify_one();
            }
        }
        self.broadcast_transaction(tx);
        Ok(outcome.tx_hash)
    }

    fn broadcast_transaction(&self, tx: Transaction) {
        maybe_publish_pending_evm_tx(&self.eth_events, &tx);
        if let Some(outbound_tx) = &self.outbound_tx {
            // Back-pressure: skip gossip when the outbound channel is heavily
            // loaded.  Threshold raised from 256 to 2000 (20% of the 10 000
            // capacity) so that momentary bursts don't immediately drop all
            // gossip.  The P2P service's TX_GOSSIP_WINDOW_MAX rate limiter
            // (~1500 tx/s) is the primary guard; this pre-filter only kicks in
            // under sustained extreme backlog to protect non-tx messages.
            let queued = outbound_tx.max_capacity() - outbound_tx.capacity();
            if queued > 2000 {
                tracing::debug!(queued, "skipping tx gossip: outbound back-pressure");
                return;
            }
            // AR-ACE relay path: strip the ML-DSA-44 auth credential before
            // gossiping.  For PQC txs, include a CredentialCommitment so
            // receivers can prefetch the full credential asynchronously
            // (before a compact proposal arrives), keeping compact-proposal
            // hit rate at 100% without carrying the 2,420-byte signature in
            // gossip.  Ed25519/Secp256k1 credentials are left unchanged.
            use ace_runtime::crypto::sig_algo::SignatureAlgorithm;
            use sha2::{Digest, Sha256};
            if tx.attestation.credential.algorithm.is_ar_ace_stripable()
                && !tx.is_credential_stripped()
            {
                let credential_bytes = &tx.attestation.credential.bytes;
                let credential_hash: [u8; 32] = Sha256::digest(credential_bytes).into();
                let commitment = ace_p2p::messages::CredentialCommitment {
                    algorithm: tx.attestation.credential.algorithm,
                    credential_len: credential_bytes.len() as u16,
                    credential_hash,
                };
                let gossip_tx = tx.stripped_for_gossip();
                if let Err(e) = outbound_tx.try_send(NetworkMessage::NewTransaction {
                    tx: gossip_tx,
                    credential_commitment: Some(commitment),
                    source_peer_id: None,
                }) {
                    tracing::warn!("failed to broadcast PQC transaction: channel full ({e})");
                }
            } else {
                let gossip_tx = tx.stripped_for_gossip();
                if let Err(e) = outbound_tx.try_send(NetworkMessage::NewTransaction {
                    tx: gossip_tx,
                    credential_commitment: None,
                    source_peer_id: None,
                }) {
                    tracing::warn!("failed to broadcast transaction: channel full ({e})");
                }
            }
        }
    }

}

/// Indexed slots one private-note page may read. The record limit alone does
/// not bound the work: a hint filter that rarely matches would otherwise read
/// every indexed block from `from_slot` to the tip to fill one page.
const PRIVATE_NOTE_SLOTS_PER_PAGE: usize = 256;

/// Walk private-note outputs using the slot index, not the empty chain.
///
/// `recipient_hint` filters to one legacy v1 tag; `None` returns every envelope
/// so a wallet can trial-decrypt v2 notes locally. The index is slot-level, not
/// recipient-level — the tag remains a filter here, never a grouping key.
///
/// A page stops at `limit` records or after `PRIVATE_NOTE_SLOTS_PER_PAGE`
/// indexed slots, whichever comes first, and names where the next page starts.
fn collect_private_note_records<B: BlockStore + Send + Sync + 'static>(
    shared: &Arc<RpcState<B>>,
    recipient_hint: Option<[u8; 32]>,
    from_slot: Option<u64>,
    limit: Option<u64>,
    from_index: Option<u64>,
) -> RpcResult<RpcPrivateNotePage> {
    let limit = limit.unwrap_or(100).min(500) as usize;
    let start = from_slot.unwrap_or(1).max(1);
    let from_index = from_index.unwrap_or(0);
    let mut records = Vec::new();

    // Records to skip inside `start`, so a page that had to stop in the middle
    // of a slot can be resumed exactly. Without it the only resumption rule is
    // "continue at the next slot", which drops the rest of a truncated slot,
    // and "continue at the same slot" cannot make progress. A slot may hold up
    // to MAX_TXS_PER_BLOCK transactions, so a page that refused to split a slot
    // would have no bounded size at all.
    let mut to_skip = from_index as usize;

    let slots = {
        let store = shared.block_store.read();
        crate::eth_rpc::require_block_history(&*store, start)?;
        store.private_note_slots_from(start, PRIVATE_NOTE_SLOTS_PER_PAGE)
    };
    // Fewer slots than the budget means the index has nothing further.
    let complete = slots.len() < PRIVATE_NOTE_SLOTS_PER_PAGE;
    let (mut next_slot, mut next_index) = (start, from_index);

    for slot in slots {
        if records.len() >= limit {
            return Ok(RpcPrivateNotePage {
                records,
                next_slot,
                next_index,
                complete: false,
            });
        }
        // Unless this page stops inside the slot, the next one starts after it.
        next_slot = slot + 1;
        next_index = 0;
        // Records served from this slot by this page, after any skip.
        let mut served_here = 0u64;
        // The skip belongs to the slot the caller resumed into. Letting it run
        // on would silently eat the leading records of later slots whenever
        // `from_index` exceeded that slot's own count — notes lost with nothing
        // to indicate it.
        if slot > start {
            to_skip = 0;
        }
        let block = {
            let store = shared.block_store.read();
            store.get_block_by_slot(slot)
        };
        let Some(block) = block else {
            continue;
        };
        let decrypted = crate::encrypted_lane::decrypted_tx_count(&block);
        for (tx_index, tx) in block.transactions.iter().enumerate() {
            // Check the opcode byte before decoding. This walk covers every
            // transaction in every block of the requested range, and a full
            // decode allocates and re-runs shape validation — which for a
            // shield recomputes a Poseidon note commitment. Doing that for
            // transfers, EVM calls and everything else turned one cheap
            // unauthenticated request into a re-validation of the chain.
            if tx.payload.first() != Some(&ace_engine::executor::OP_PRIVATE_NOTE) {
                continue;
            }
            let Ok(ace_engine::TransactionOp::PrivateNote { op }) =
                ace_engine::TransactionOp::decode(&tx.payload)
            else {
                continue;
            };
            let receipt_failed = shared
                .tx_receipt_store
                .read()
                .get_receipt(slot, (decrypted + tx_index) as u32)
                .is_some_and(|receipt| !receipt.status);
            if receipt_failed {
                continue;
            }
            for output in private_note_outputs(&op) {
                let encrypted_notes: Vec<RpcPrivateNoteEnvelope> = output
                    .encrypted_notes
                    .iter()
                    .filter(|note| recipient_hint.is_none_or(|hint| note.recipient_hint == hint))
                    .map(|note| RpcPrivateNoteEnvelope {
                        recipient_hint: hex::encode(note.recipient_hint),
                        envelope_version: note.envelope_version,
                        envelope: hex::encode(&note.envelope),
                    })
                    .collect();
                if encrypted_notes.is_empty() {
                    continue;
                }
                let commitment = output.commitment.0;
                let position = {
                    let state = shared.state.read();
                    state.private_note_commitment_position(&commitment)
                };
                // Failed spends still carry decryptable envelopes. Only
                // commitments that actually entered the tree are notes.
                if position.is_none() {
                    continue;
                }
                // Applies only to the slot the caller resumed into; every later
                // slot starts from its first record.
                if to_skip > 0 {
                    to_skip -= 1;
                    continue;
                }
                records.push(RpcPrivateNoteRecord {
                    commitment: hex::encode(commitment),
                    position,
                    encrypted_notes,
                    slot,
                    tx_hash: hex::encode(tx.tx_hash()),
                    op: private_note_op_name(&op).to_string(),
                });
                served_here += 1;
                if records.len() >= limit {
                    // Resume inside this slot, past what was skipped on the way
                    // in and what this page served.
                    let skipped = if slot == start { from_index } else { 0 };
                    return Ok(RpcPrivateNotePage {
                        records,
                        next_slot: slot,
                        next_index: skipped + served_here,
                        complete: false,
                    });
                }
            }
        }
    }

    Ok(RpcPrivateNotePage {
        records,
        next_slot,
        next_index,
        complete,
    })
}

/// A `RegisterKemKey` from its payload encoding as hex.
fn parse_kem_registration(hex_str: &str) -> Result<ace_runtime::types::RegisterKemKey, RpcError> {
    let bytes = hex::decode(hex_str.strip_prefix("0x").unwrap_or(hex_str))
        .map_err(|e| RpcError::InvalidHex(format!("kem_registration_hex: {e}")))?;
    ace_runtime::types::RegisterKemKey::decode_payload(&bytes)
        .map_err(|e| RpcError::InvalidParameter(format!("kem_registration_hex: {e}")))
}

/// A `RegisterKemKey` from its fields; the signature and FIPS 203 key checks are execution checks.
fn register_kem_key_from_parts(
    validator_idcom_hex: &str,
    period: u64,
    ek_hex: &str,
    signature_hex: &str,
) -> Result<ace_runtime::types::RegisterKemKey, RpcError> {
    let validator = parse_id_com(validator_idcom_hex)?.0;
    let ek = hex::decode(ek_hex.strip_prefix("0x").unwrap_or(ek_hex))
        .map_err(|e| RpcError::InvalidHex(format!("ek_hex: {e}")))?
        .try_into()
        .map_err(|b: Vec<u8>| {
            RpcError::InvalidParameter(format!("ek is {} bytes, expected {}", b.len(), ace_te::EK_LEN))
        })?;
    let signature = hex::decode(signature_hex.strip_prefix("0x").unwrap_or(signature_hex))
        .map_err(|e| RpcError::InvalidHex(format!("signature_hex: {e}")))?;
    let signature = ace_runtime::types::MevAceSignature::new(signature)
        .map_err(|e| RpcError::InvalidParameter(format!("signature_hex: {e}")))?;
    Ok(ace_runtime::types::RegisterKemKey { validator, period, ek, signature })
}

pub struct AceRpcImpl<B: BlockStore> {
    pub shared: Arc<RpcState<B>>,
}

impl<B: BlockStore + Send + Sync + 'static> AceRpcServer for AceRpcImpl<B> {
    fn get_balance(&self, id_com_hex: String) -> RpcResult<String> {
        let id = parse_id_com(&id_com_hex)?;
        let state = self.shared.state.read();
        match state.get(&id) {
            // Decimal string: balances exceed JavaScript's exact integer range.
            Some(account) => Ok(account.balance.to_string()),
            None => Err(RpcError::AccountNotFound(id_com_hex).into()),
        }
    }

    fn get_canonical_asset(&self, symbol: String) -> RpcResult<RpcCanonicalAsset> {
        let (internal, decimals, display) = resolve_canonical_symbol(&symbol)?;
        let id = ace_defi::canonical_asset_id(internal, decimals).map_err(|e| {
            RpcError::InvalidParameter(format!("invalid canonical symbol '{internal}': {e}"))
        })?;
        let state = self.shared.state.read();
        let asset =
            ace_defi::CanonicalAssetRegistry::get_canonical_asset(state.default_shard(), &id)
                .map_err(|e| RpcError::ServerError(e.to_string()))?
                .ok_or_else(|| {
                    RpcError::InvalidParameter(format!(
                        "canonical asset {internal} is not registered on this chain"
                    ))
                })?;
        Ok(RpcCanonicalAsset {
            mint_hex: hex::encode(asset.mint.as_bytes()),
            symbol: asset.symbol,
            display_symbol: display.to_string(),
            decimals: asset.decimals,
        })
    }

    fn get_token_balance(&self, id_com_hex: String, mint_hex: String) -> RpcResult<RpcU64> {
        let owner = parse_id_com(&id_com_hex)?;
        let mint = parse_hex32(&mint_hex, "mint")?;
        let state = self.shared.state.read();
        let shard = state.default_shard();
        if token_runtime::get_mint_meta(shard, &mint).is_none() {
            return Err(RpcError::InvalidParameter("mint does not exist".into()).into());
        }
        Ok(RpcU64(token_runtime::balance_of(shard, &mint, &owner)))
    }

    fn get_intent(&self, intent_id_hex: String) -> RpcResult<RpcIntent> {
        let intent_id = parse_hex32(&intent_id_hex, "intent_id")?;
        let slot = self.shared.current_slot.load(std::sync::atomic::Ordering::Relaxed);
        let state = self.shared.state.read();
        let view = ace_defi::intent_view(state.default_shard(), &intent_id, slot)
            .map_err(|error| RpcError::InvalidParameter(error.to_string()))?;
        let (status, source_amount, expiry_slot, withdrawal_id) = match &view.record {
            None => ("unregistered", 0, 0, None),
            Some(record) => {
                let (status, withdrawal_id) = match &record.status {
                    ace_defi::IntentStatus::Registered => ("registered", None),
                    ace_defi::IntentStatus::Settled { withdrawal_id, .. } => ("settled", Some(*withdrawal_id)),
                    ace_defi::IntentStatus::Refunded { withdrawal_id, .. } => ("refunded", Some(*withdrawal_id)),
                };
                (status, record.intent.source_amount, record.intent.expiry_slot, withdrawal_id)
            }
        };
        Ok(RpcIntent {
            intent_id: hex::encode(intent_id),
            registered: view.record.is_some(),
            status: status.into(),
            escrow_id: hex::encode(view.escrow.as_bytes()),
            escrow_balance: view.escrow_balance.to_string(),
            source_amount: source_amount.to_string(),
            expiry_slot: expiry_slot.to_string(),
            current_slot: view.current_slot,
            settleable: view.settleable,
            refundable: view.refundable,
            withdrawal_id,
        })
    }

    fn get_owned_tokens(&self, id_com_hex: String) -> RpcResult<Vec<RpcOwnedToken>> {
        let owner = parse_id_com(&id_com_hex)?;
        let state = self.shared.state.read();
        let shard = state.default_shard();
        Ok(collect_owned_tokens(shard, &owner))
    }

    fn get_receive_policy(&self, id_com_hex: String) -> RpcResult<RpcReceivePolicy> {
        use ace_engine::receive_policy as policy;
        let id = parse_id_com(&id_com_hex)?;
        let state = self.shared.state.read();
        let shard = state.default_shard();
        let mode = match policy::mode_of(shard, &id) {
            policy::MODE_OPEN => "open",
            policy::MODE_ALLOWLIST_ONLY => "allowlist_only",
            _ => "deny_all",
        };
        Ok(RpcReceivePolicy {
            mode: mode.into(),
            stake: policy::stake_of(shard, &id),
            unlock_slot: policy::unlock_slot_of(shard, &id),
        })
    }

    fn is_sender_allowed(&self, owner_id_com_hex: String, sender_id_com_hex: String) -> RpcResult<bool> {
        let owner = parse_id_com(&owner_id_com_hex)?;
        let sender = parse_id_com(&sender_id_com_hex)?;
        let state = self.shared.state.read();
        Ok(ace_engine::receive_policy::check_credit(state.default_shard(), &sender, &owner).is_ok())
    }

    fn get_account(&self, id_com_hex: String) -> RpcResult<RpcAccount> {
        let id = parse_id_com(&id_com_hex)?;
        let state = self.shared.state.read();
        match state.get(&id) {
            Some(account) => {
                let pending_nonce = self
                    .shared
                    .mempool
                    .pending_nonce(&account.id_com.0)
                    .map(|pn| pn.max(account.nonce))
                    .unwrap_or(account.nonce);
                let auth_keys: Vec<_> = account
                    .all_auth_keys()
                    .into_iter()
                    .filter(|k| !k.is_zero())
                    .collect();
                let auth_algorithms: Vec<String> = auth_keys
                    .iter()
                    .map(|k| match k.algorithm {
                        ace_runtime::crypto::sig_algo::SignatureAlgorithm::Ed25519 => {
                            "ed25519".into()
                        }
                        ace_runtime::crypto::sig_algo::SignatureAlgorithm::MlDsa44 => {
                            "ml-dsa-44".into()
                        }
                        ace_runtime::crypto::sig_algo::SignatureAlgorithm::Secp256k1 => {
                            "secp256k1".into()
                        }
                        ace_runtime::crypto::sig_algo::SignatureAlgorithm::HmacSha256 => {
                            "hmac-sha256".into()
                        }
                        ace_runtime::crypto::sig_algo::SignatureAlgorithm::SlhDsaSha2128s => {
                            "slh-dsa-sha2-128s".into()
                        }
                    })
                    .collect();
                let auth_pubkeys_hex = auth_keys
                    .iter()
                    .map(|key| hex::encode(&key.bytes))
                    .collect();
                Ok(RpcAccount {
                    id_com: encode_native_address(
                        &account.id_com.0,
                        network_for_chain_id(self.shared.chain_id),
                    ),
                    balance: account.balance,
                    nonce: account.nonce,
                    pending_nonce,
                    has_auth_pubkey: !account.auth_pubkey.is_zero(),
                    auth_algorithms,
                    auth_pubkeys_hex,
                    code_hash: account.code_hash.map(hex::encode),
                    storage_root: hex::encode(account.storage_root),
                    xid: account.xid.map(hex::encode),
                    xaddress: account.xaddress.map(hex::encode),
                    evm_address: account.evm_address.map(hex::encode),
                    tron_address: account.tron_address.map(hex::encode),
                    solana_address: account.solana_address.map(hex::encode),
                    btc_address: account.btc_address.as_ref().map(|b| hex::encode(b)),
                })
            }
            None => Err(RpcError::AccountNotFound(id_com_hex).into()),
        }
    }

    fn resolve_address(&self, address_type: String, address_hex: String) -> RpcResult<RpcAccount> {
        let addr_bytes =
            hex::decode(&address_hex).map_err(|e| RpcError::InvalidHex(e.to_string()))?;
        let state = self.shared.state.read();
        let account_id = match address_type.as_str() {
            "evm" => {
                let addr: [u8; 20] = addr_bytes.as_slice().try_into().map_err(|_| {
                    RpcError::InvalidParameter("EVM address must be 20 bytes".into())
                })?;
                state.resolve_evm_account_id(&addr)
            }
            "tron" => {
                let addr: [u8; 20] = addr_bytes.as_slice().try_into().map_err(|_| {
                    RpcError::InvalidParameter("TRON address must be 20 bytes".into())
                })?;
                state.resolve_tron_account_id(&addr)
            }
            "solana" => {
                let pk: [u8; 32] = addr_bytes.as_slice().try_into().map_err(|_| {
                    RpcError::InvalidParameter("Solana address must be 32 bytes".into())
                })?;
                state.resolve_solana_account_id(&pk)
            }
            "btc" => state.resolve_btc_account_id(&addr_bytes),
            "xid" => {
                let xid: [u8; 32] = addr_bytes
                    .as_slice()
                    .try_into()
                    .map_err(|_| RpcError::InvalidParameter("XID must be 32 bytes".into()))?;
                state.resolve_xid_account_id(&xid)
            }
            "xaddress" => {
                let xa: [u8; 32] = addr_bytes
                    .as_slice()
                    .try_into()
                    .map_err(|_| RpcError::InvalidParameter("xaddress must be 32 bytes".into()))?;
                state.resolve_xaddress_account_id(&xa)
            }
            other => {
                return Err(
                    RpcError::InvalidParameter(format!("unknown address type: {other}")).into(),
                );
            }
        };
        match account_id {
            Some(id) => {
                let id_com_hex = hex::encode(id.0);
                drop(state);
                self.get_account(id_com_hex)
            }
            None => Err(RpcError::AccountNotFound(address_hex).into()),
        }
    }

    fn send_transaction(&self, tx_hex: String) -> RpcResult<String> {
        check_tx_hex_len(&tx_hex)?;
        let tx_bytes = hex::decode(&tx_hex).map_err(|e| RpcError::InvalidHex(e.to_string()))?;
        check_tx_decoded_len(tx_bytes.len())?;
        let tx = ace_runtime::types::transaction::Transaction::from_bytes(&tx_bytes)
            .map_err(|e| RpcError::InvalidParameter(e.to_string()))?;

        Ok(hex::encode(self.submit_transaction_to_mempool(tx)?))
    }

    fn send_raw_transaction(&self, raw_hex: String) -> RpcResult<String> {
        check_tx_hex_len(&raw_hex)?;
        let raw_bytes = hex::decode(&raw_hex).map_err(|e| RpcError::InvalidHex(e.to_string()))?;
        check_tx_decoded_len(raw_bytes.len())?;
        let format = detect_format(&raw_bytes);

        match format {
            RawTxFormat::AceNative => {
                let tx = ace_runtime::types::transaction::Transaction::from_bytes(&raw_bytes)
                    .map_err(|e| RpcError::InvalidParameter(e.to_string()))?;
                Ok(hex::encode(self.submit_transaction_to_mempool(tx)?))
            }
            RawTxFormat::Evm => {
                // Unified decode: handles legacy EIP-155, EIP-2930 (Type 1), EIP-1559 (Type 2)
                let decoded = decode_evm_auto(&raw_bytes)?;
                reject_unsupported_evm_tx_type(decoded.tx_type)?;
                validate_chain(format, self.shared.chain_id, Some(&decoded.parsed))?;

                let current_slot = u32::try_from(
                    self.shared
                        .current_slot
                        .load(std::sync::atomic::Ordering::Relaxed),
                )
                .unwrap_or(u32::MAX);

                // The payload consensus rebuilds from the signed envelope, under the rules for the slot it is signed in.
                let payload = ace_n_vm::raw_evm::canonical_evm_payload_from_raw(
                    &raw_bytes,
                    ace_runtime::config::rules_2026_11_20_active(
                        &ace_runtime::types::attestation::Domain::new(self.shared.chain_id, current_slot),
                    ),
                )
                .map_err(|e| RpcError::InvalidParameter(e.to_string()))?;

                let tx = self.build_raw_chain_tx(
                    &payload,
                    &legacy_idcom_evm(&decoded.parsed.signer),
                    current_slot,
                    RawChainKind::Evm,
                    raw_bytes,
                    [0u8; 16],
                );
                Ok(hex::encode(self.submit_transaction_to_mempool(tx)?))
            }
            RawTxFormat::Solana => {
                validate_chain(format, self.shared.chain_id, None)?;
                let (tx, _sig) = self.build_solana_raw_chain_tx(raw_bytes)?;
                Ok(hex::encode(self.submit_transaction_to_mempool(tx)?))
            }
            RawTxFormat::Bitcoin => {
                validate_chain(format, self.shared.chain_id, None)?;
                let current_slot = u32::try_from(
                    self.shared
                        .current_slot
                        .load(std::sync::atomic::Ordering::Relaxed),
                )
                .unwrap_or(u32::MAX);
                let verified = {
                    let state = self.shared.state.read();
                    verify_raw_btc_against_state(state.default_shard(), &raw_bytes)
                        .map_err(|e| RpcError::InvalidParameter(e.to_string()))?
                };
                let tx = self.build_raw_chain_tx(
                    &verified.payload,
                    &verified.sender_idcom,
                    current_slot,
                    RawChainKind::Btc,
                    raw_bytes,
                    [0u8; 16],
                );
                Ok(hex::encode(self.submit_transaction_to_mempool(tx)?))
            }
            RawTxFormat::Tron => {
                validate_chain(format, self.shared.chain_id, None)?;
                let verified = {
                    let state = self.shared.state.read();
                    verify_raw_tron_against_state(state.default_shard(), &raw_bytes)
                        .map_err(|e| RpcError::InvalidParameter(e.to_string()))?
                };
                let tx = self.build_raw_chain_tx(
                    &verified.canonical_payload,
                    &verified.sender_idcom,
                    verified.domain_slot,
                    RawChainKind::Tron,
                    raw_bytes,
                    [0u8; 16],
                );
                Ok(hex::encode(self.submit_transaction_to_mempool(tx)?))
            }
            RawTxFormat::Unknown => Err(RpcError::InvalidParameter(
                "unknown raw transaction format (not EVM RLP, Solana, Bitcoin, Tron, or ACE native)"
                    .into(),
            )
            .into()),
        }
    }

    fn get_private_note_status(&self) -> RpcResult<RpcPrivateNoteStatus> {
        let state = self.shared.state.read();
        Ok(rpc_private_note_status_from_state(
            state.default_shard(), self.shared.current_slot.load(std::sync::atomic::Ordering::Relaxed),
        ))
    }

    fn get_private_note_root(&self) -> RpcResult<RpcPrivateNoteRoot> {
        let state = self.shared.state.read();
        Ok(RpcPrivateNoteRoot {
            root: hex::encode(state.private_note_root()),
            commitment_count: state.private_note_commitment_count(),
            slot: self
                .shared
                .current_slot
                .load(std::sync::atomic::Ordering::Relaxed),
        })
    }

    fn get_private_note_commitment(
        &self,
        commitment_hex: String,
    ) -> RpcResult<RpcPrivateNoteCommitment> {
        let commitment = parse_hex32(&commitment_hex, "commitment")?;
        let state = self.shared.state.read();
        Ok(RpcPrivateNoteCommitment {
            exists: state.private_note_commitment_contains(&commitment),
            position: state.private_note_commitment_position(&commitment),
        })
    }

    fn get_private_note_nullifier_status(
        &self,
        nullifier_hex: String,
    ) -> RpcResult<RpcPrivateNoteNullifier> {
        let nullifier = parse_hex32(&nullifier_hex, "nullifier")?;
        let state = self.shared.state.read();
        Ok(RpcPrivateNoteNullifier {
            spent: state.private_note_nullifier_contains(&nullifier),
        })
    }

    fn get_private_note_merkle_path(
        &self,
        position: u64,
    ) -> RpcResult<Option<RpcPrivateNoteMerklePath>> {
        let state = self.shared.state.read();
        let Some(path) = state.private_note_merkle_path(position) else {
            return Ok(None);
        };
        Ok(Some(RpcPrivateNoteMerklePath {
            position,
            root: hex::encode(state.private_note_root()),
            path: path
                .into_iter()
                .map(|(sibling, is_right)| RpcPrivateNoteMerklePathItem {
                    sibling: hex::encode(sibling),
                    is_right,
                })
                .collect(),
        }))
    }

    fn get_private_notes_by_hint(
        &self,
        recipient_hint_hex: String,
        from_slot: Option<u64>,
        limit: Option<u64>,
        from_index: Option<u64>,
    ) -> RpcResult<RpcPrivateNotePage> {
        let recipient_hint = parse_hex32(&recipient_hint_hex, "recipient_hint")?;
        collect_private_note_records(
            &self.shared,
            Some(recipient_hint),
            from_slot,
            limit,
            from_index,
        )
    }

    fn get_private_note_envelopes(
        &self,
        from_slot: Option<u64>,
        limit: Option<u64>,
        from_index: Option<u64>,
    ) -> RpcResult<RpcPrivateNotePage> {
        collect_private_note_records(&self.shared, None, from_slot, limit, from_index)
    }

    fn simulate_private_note(&self, tx_hex: String) -> RpcResult<RpcPrivateNoteSimulation> {
        let tx = decode_rpc_transaction_hex(&tx_hex)?;
        Ok(self.simulate_private_note_tx(&tx))
    }

    fn send_private_note_transaction(&self, tx_hex: String) -> RpcResult<String> {
        let tx = decode_rpc_transaction_hex(&tx_hex)?;
        let op = match ace_engine::TransactionOp::decode(&tx.payload) {
            Ok(ace_engine::TransactionOp::PrivateNote { op }) => op,
            Ok(_) => {
                return Err(RpcError::InvalidParameter(
                    "transaction payload is not OP_PRIVATE_NOTE".into(),
                )
                .into());
            }
            Err(error) => {
                return Err(RpcError::InvalidParameter(format!(
                    "failed to decode private-note transaction: {error}"
                ))
                .into());
            }
        };
        {
            let state = self.shared.state.read();
            ace_engine::private_note::check_private_note_enabled(state.default_shard(), &op)
                .map_err(|error| RpcError::InvalidParameter(error.to_string()))?;
            ace_engine::private_note::check_private_note_circuit(
                state.default_shard(), &op, self.shared.current_slot.load(std::sync::atomic::Ordering::Relaxed),
            ).map_err(|error| RpcError::InvalidParameter(error.to_string()))?;
        }
        Ok(hex::encode(self.submit_transaction_to_mempool(tx)?))
    }

    fn send_private_note_op(&self, payload_hex: String) -> RpcResult<String> {
        let payload = hex::decode(payload_hex.trim().trim_start_matches("0x"))
            .map_err(|e| RpcError::InvalidHex(e.to_string()))?;
        self.shared
            .submit_anonymous_private_note_payload(payload)
            .map_err(Into::into)
    }

    fn get_encryption_committee(&self) -> RpcResult<crate::encrypted_lane::RpcEncryptionCommittee> {
        crate::encrypted_lane::encryption_committee(
            &*self.shared.block_store.read(),
            self.shared.encrypted_lane.as_deref(),
        )
        .map_err(Into::into)
    }

    fn get_committee_proof(&self, from_height: u64) -> RpcResult<crate::encrypted_lane::RpcCommitteeProof> {
        crate::encrypted_lane::committee_proof(
            &self.shared.block_store,
            self.shared.encrypted_lane.as_deref(),
            from_height,
        )
        .map_err(Into::into)
    }

    fn send_encrypted_transaction(&self, envelope_hex: String) -> RpcResult<String> {
        crate::encrypted_lane::send_encrypted_transaction(self.shared.encrypted_lane.as_deref(), &envelope_hex)
            .map_err(Into::into)
    }

    fn get_encrypted_tx_status(&self, env_hash_hex: String) -> RpcResult<crate::encrypted_lane::EncryptedTxStatus> {
        crate::encrypted_lane::encrypted_tx_status(self.shared.encrypted_lane.as_deref(), &env_hash_hex)
            .map_err(Into::into)
    }

    fn get_encrypted_lane_params(&self) -> RpcResult<crate::encrypted_lane::RpcEncryptedLaneParams> {
        crate::encrypted_lane::encrypted_lane_params(self.shared.encrypted_lane.as_deref()).map_err(Into::into)
    }

    fn get_block(&self, slot: u64) -> RpcResult<Option<RpcBlock>> {
        let store = self.shared.block_store.read();
        Ok(store
            .read_block_by_slot(slot)
            .map_err(RpcError::ServerError)?
            .map(|b| RpcBlock::from_block(&b, self.shared.chain_id)))
    }

    fn get_block_by_hash(&self, hash_hex: String) -> RpcResult<Option<RpcBlock>> {
        let hash_bytes = hex::decode(&hash_hex).map_err(|e| RpcError::InvalidHex(e.to_string()))?;
        if hash_bytes.len() != 32 {
            return Err(RpcError::InvalidParameter("hash must be 32 bytes".into()).into());
        }
        let mut hash = [0u8; 32];
        hash.copy_from_slice(&hash_bytes);

        let store = self.shared.block_store.read();
        Ok(store
            .read_block_by_hash(&hash)
            .map_err(RpcError::ServerError)?
            .map(|b| RpcBlock::from_block(&b, self.shared.chain_id)))
    }

    fn get_slot(&self) -> RpcResult<u64> {
        Ok(self
            .shared
            .current_slot
            .load(std::sync::atomic::Ordering::Relaxed))
    }

    fn get_state_root(&self) -> RpcResult<String> {
        let state = self.shared.state.read();
        Ok(hex::encode(state.compute_root()))
    }

    fn get_shard_info(&self) -> RpcResult<crate::types::RpcShardInfo> {
        let state = self.shared.state.read();
        let mut shards = Vec::new();
        for (shard_id, shard_tree) in state.iter_shards() {
            shards.push(crate::types::RpcShardDetail {
                shard_id: shard_id.0,
                account_count: shard_tree.account_count(),
                state_root: hex::encode(shard_tree.compute_root()),
            });
        }
        Ok(crate::types::RpcShardInfo {
            shard_count: state.shard_count(),
            total_accounts: state.total_account_count(),
            state_root: hex::encode(state.compute_root()),
            shards,
        })
    }

    fn get_finality_status(&self, slot: u64) -> RpcResult<RpcFinalityStatus> {
        let store = self.shared.block_store.read();
        let state_str = match store.get_finality_state(slot) {
            Some(fs) => format!("{:?}", fs),
            None => "unknown".to_string(),
        };
        Ok(RpcFinalityStatus {
            slot,
            state: state_str,
        })
    }

    fn get_btc_hard_finality_certificate(
        &self,
        slot: u64,
    ) -> RpcResult<Option<BtcHardFinalityCertificate>> {
        let store = self.shared.block_store.read();
        crate::eth_rpc::require_block_history(&*store, slot)?;
        Ok(store.get_btc_hard_finality_cert(slot))
    }

    fn get_btc_payout_finality_certificate(
        &self,
        payout_block_hash: String,
    ) -> RpcResult<Option<BtcPayoutFinalityCertificate>> {
        let trimmed = payout_block_hash.trim_start_matches("0x");
        let Ok(decoded) = hex::decode(trimmed) else {
            return Ok(None);
        };
        let Ok(mut key) = <[u8; 32]>::try_from(decoded.as_slice()) else {
            return Ok(None);
        };
        // Display order in, consensus/internal order out.
        key.reverse();
        Ok(self
            .shared
            .block_store
            .read()
            .get_btc_payout_finality_cert(&key))
    }

    fn get_recent_blocks(&self, count: u64) -> RpcResult<Vec<RpcBlock>> {
        let count = count.min(50) as usize;
        // Use try_read to avoid blocking when consensus holds the write lock.
        let store = match self.shared.block_store.try_read() {
            Some(guard) => guard,
            None => {
                // Consensus is writing; return empty rather than blocking.
                return Ok(Vec::new());
            }
        };
        let latest = store.latest_slot();
        let mut blocks = Vec::with_capacity(count);
        let start = latest.saturating_sub(count as u64);
        for slot in (start..=latest).rev() {
            if let Some(b) = store.get_block_by_slot(slot) {
                blocks.push(RpcBlock::from_block(&b, self.shared.chain_id));
            }
            if blocks.len() >= count {
                break;
            }
        }
        Ok(blocks)
    }

    fn get_block_transactions(&self, slot: u64) -> RpcResult<Vec<RpcTransaction>> {
        let store = self.shared.block_store.read();
        match store.get_block_by_slot(slot) {
            // The block's own transaction `i` is at receipt position `decrypted_tx_count + i`,
            // the index its receipt and ace_getTransactionByHash report.
            Some(block) => {
                let first = crate::encrypted_lane::decrypted_tx_count(&block) as u32;
                Ok(block
                    .transactions
                    .iter()
                    .enumerate()
                    .map(|(i, tx)| RpcTransaction::from_tx(tx, first + i as u32))
                    .collect())
            }
            None => Err(RpcError::BlockNotFound.into()),
        }
    }

    fn get_network_status(&self) -> RpcResult<RpcNetworkStatus> {
        let current_slot = self
            .shared
            .current_slot
            .load(std::sync::atomic::Ordering::Relaxed);
        // The committed tip as the block store holds it, whichever path (local
        // commit or sync) stored it. Its header carries the post-block state
        // root, so the state lock is needed only before the first block.
        let tip = self.shared.block_store.read().cached_tip();
        let (latest_block_slot, state_root) = match tip {
            Some(tip) => (tip.slot, hex::encode(tip.state_root)),
            None => (0, hex::encode(self.shared.state.read().compute_root())),
        };
        let block_count = latest_block_slot + 1;
        let peer_count = self
            .shared
            .peer_count
            .load(std::sync::atomic::Ordering::Relaxed);
        Ok(RpcNetworkStatus {
            current_slot,
            latest_block_slot,
            genesis_time_ms: self.shared.genesis_time_ms,
            state_root,
            block_count,
            peer_count,
            slot_duration_ms: SLOT_DURATION_MS,
        })
    }

    fn get_rpc_capabilities(&self) -> RpcResult<RpcCapabilities> {
        Ok(RpcCapabilities {
            ace_native: true,
            evm_eth_jsonrpc: true,
            solana_named_subset: true,
            move_aptos_sui_rpc: false,
            private_notes_pool_default_closed: false,
            bitvm_production_allowed: false,
            native_nft: true,
            native_graph: true,
            pq_sealed_nft: true,
            notes: "ACE native + EVM eth_* ready. Solana-named methods are a thin subset \
                    (not full solana-web3.js). Move/Aptos/Sui JSON-RPC namespaces are absent \
                    — use ace_submitSignedPayload / Move opcodes. Private-note pool stays \
                    closed unless genesis/config opens it. BitVM production_allowed=false. \
                    Native NFT Phase 1: Unique721 + on-chain PQ envelopes ≤512KiB \
                    (acegf-hybrid-kem-v3 only; no UriPointer large-blob mint). \
                    Native graph: documents + typed edges with consensus-checked \
                    financing exposure."
                .into(),
        })
    }

    fn get_peers(&self) -> RpcResult<Vec<RpcPeerInfo>> {
        let peers = self
            .shared
            .peer_snapshot
            .read()
            .map(|snapshot| {
                snapshot
                    .iter()
                    .map(|peer| RpcPeerInfo {
                        peer_id: peer.peer_id.clone(),
                        remote_addr: peer.remote_addr.clone(),
                        direction: peer.direction.clone(),
                        connected_secs: peer.connected_secs,
                        messages_received: peer.messages_received,
                    })
                    .collect()
            })
            .unwrap_or_default();
        Ok(peers)
    }

    fn get_public_peers(&self) -> RpcResult<Vec<RpcPeerInfo>> {
        let peers = self
            .shared
            .peer_snapshot
            .read()
            .map(|snapshot| {
                snapshot
                    .iter()
                    .filter(|peer| is_public_peer_addr(&peer.remote_addr))
                    .map(|peer| RpcPeerInfo {
                        peer_id: peer.peer_id.clone(),
                        remote_addr: peer.remote_addr.clone(),
                        direction: peer.direction.clone(),
                        connected_secs: peer.connected_secs,
                        messages_received: peer.messages_received,
                    })
                    .collect()
            })
            .unwrap_or_default();
        Ok(peers)
    }

    fn get_validator_onboarding(&self) -> RpcResult<RpcValidatorOnboarding> {
        Ok(RpcValidatorOnboarding {
            enabled: self.shared.founder_id_com.is_some(),
            admission_policy: self.shared.validator_admission_policy.clone(),
            requires_founder_approval: self.shared.founder_id_com.is_some(),
            founder_idcom: self.shared.founder_id_com.clone(),
            current_validator_count: self.shared.validator_count,
            activation: "committed OP_APPROVE_VALIDATOR transaction".to_string(),
            safety_model: vec![
                "full nodes never join consensus automatically".to_string(),
                "validator voting power changes only through on-chain approval".to_string(),
                "candidate signing keys are checked against the configured admission policy"
                    .to_string(),
            ],
        })
    }

    fn check_validator_candidate(
        &self,
        candidate_idcom_hex: String,
        signing_pubkey_hex: String,
    ) -> RpcResult<RpcValidatorCandidateCheck> {
        let candidate_bytes = parse_id_com(&candidate_idcom_hex)?.0;
        let supplied = signing_pubkey_hex.trim();
        let supplied_normalized = supplied.to_ascii_lowercase();
        let supplied_signing_pubkey =
            (!supplied_normalized.is_empty()).then(|| supplied_normalized.clone());
        let mut errors = Vec::new();
        let mut expected_signing_pubkey = None;

        if self.shared.founder_id_com.is_none() {
            errors.push(
                "validator admission is disabled because no founder approval identity is configured"
                    .to_string(),
            );
        }

        match self.shared.validator_admission_policy.as_str() {
            "devnet-derived" => {
                let expected = ace_engine::admission::devnet_signing_pubkey(&candidate_bytes)
                    .map_err(|e| RpcError::ServerError(e.to_string()))?;
                let expected_hex = hex::encode(expected.bytes);
                expected_signing_pubkey = Some(expected_hex.clone());
                if !supplied_normalized.is_empty() && supplied_normalized != expected_hex {
                    errors.push(
                        "supplied signing_pubkey_hex does not match deterministic devnet key"
                            .to_string(),
                    );
                }
            }
            "founder-provided" => {
                if supplied_normalized.is_empty() {
                    errors.push(
                        "signing_pubkey_hex is required by founder-provided admission policy"
                            .to_string(),
                    );
                } else if hex::decode(&supplied_normalized)
                    .map_or(true, |bytes| bytes.len() != 32 && bytes.len() != 1312)
                {
                    errors.push(
                        "signing_pubkey_hex must decode to 32 bytes (Ed25519) or 1312 bytes (ML-DSA-44)"
                            .to_string(),
                    );
                }
            }
            other => errors.push(format!("unsupported validator_admission_policy: {other}")),
        }

        let eligible = errors.is_empty();
        Ok(RpcValidatorCandidateCheck {
            candidate_idcom: encode_native_address(
                &candidate_bytes,
                network_for_chain_id(self.shared.chain_id),
            ),
            admission_policy: self.shared.validator_admission_policy.clone(),
            eligible,
            expected_signing_pubkey,
            supplied_signing_pubkey,
            errors,
            next_step: if eligible {
                "submit ace_approveValidator from the configured founder identity".to_string()
            } else {
                "fix the reported candidate metadata before submitting approval".to_string()
            },
            safety_model: vec![
                "candidate preflight does not add the validator to consensus".to_string(),
                "only a committed OP_APPROVE_VALIDATOR transaction can activate admission"
                    .to_string(),
                "full nodes remain non-consensus participants until explicitly approved"
                    .to_string(),
            ],
        })
    }

    fn get_node_contribution(&self) -> RpcResult<RpcNodeContribution> {
        let roles = normalized_public_node_roles(&self.shared.public_node_roles);
        Ok(RpcNodeContribution {
            public_rpc: self.shared.public_rpc || roles.iter().any(|role| role == "rpc"),
            tx_relay: !self.shared.validator || roles.iter().any(|role| role == "relay"),
            block_relay: !self.shared.validator || roles.iter().any(|role| role == "relay"),
            archive: roles.iter().any(|role| role == "archive"),
            light_client_provider: roles.iter().any(|role| role == "light"),
            indexer_backend: roles.iter().any(|role| role == "indexer"),
            consensus_participant: self.shared.validator,
            roles,
            safety_model: vec![
                "public contribution roles do not grant consensus voting power".to_string(),
                "validators re-validate relayed transactions before block inclusion".to_string(),
                "archive/indexer/light roles are service capabilities, not consensus privileges"
                    .to_string(),
            ],
        })
    }

    fn get_tps_history(&self) -> RpcResult<Vec<crate::types::RpcTpsSample>> {
        Ok(self.shared.tps_samples.read().iter().cloned().collect())
    }

    fn get_mempool_info(&self) -> RpcResult<RpcMempoolInfo> {
        let mempool = &self.shared.mempool;
        let (envelope_count, envelope_bytes) = mempool.envelope_stats();
        Ok(RpcMempoolInfo {
            pending_count: mempool.pending_count(),
            ready_count: mempool.ready_count(),
            envelope_count,
            envelope_bytes,
        })
    }

    fn get_native_token(&self) -> RpcResult<Option<NativeTokenInfo>> {
        Ok(self.shared.native_token.clone())
    }

    fn get_token_mint(
        &self,
        mint_or_evm_address_hex: String,
    ) -> RpcResult<Option<serde_json::Value>> {
        let input = mint_or_evm_address_hex.trim().trim_start_matches("0x");
        let state = self.shared.state.read();
        let state = state.default_shard();
        let mint_id = match input.len() {
            64 => parse_hex32(input, "mint_id")?,
            40 => {
                let address = parse_hex20(input, "evm_contract_address")?;
                match token_runtime::mint_for_runtime_erc20_address(state, &address) {
                    Some(mint) => mint,
                    None => return Ok(None),
                }
            }
            _ => {
                return Err(RpcError::InvalidParameter(
                    "token mint lookup expects 32-byte mint_id or 20-byte EVM contract address"
                        .to_string(),
                )
                .into());
            }
        };
        let Some(meta) = token_runtime::get_mint_meta(state, &mint_id) else {
            return Ok(None);
        };
        let metadata = token_runtime::get_token_metadata(state, &mint_id);
        let evm_address = token_runtime::runtime_erc20_address_for_mint(&mint_id);
        Ok(Some(serde_json::json!({
            "mint_id_hex": hex::encode(mint_id),
            "evm_contract_address": format!("0x{}", hex::encode(evm_address)),
            "decimals": meta.decimals,
            "supply": meta.supply.to_string(),
            "authority": native_account_str(&meta.authority, self.shared.chain_id),
            "renounced": meta.authority == token_runtime::RENOUNCED_AUTHORITY,
            "metadata": metadata.as_ref().map(|m| serde_json::json!({
                "symbol": &m.symbol,
                "name": &m.name,
                "uri": &m.uri,
                "update_authority": native_account_str(&m.update_authority, self.shared.chain_id),
                "immutable": m.update_authority == token_runtime::RENOUNCED_AUTHORITY,
                "verified": m.verified,
            })),
            "verified": metadata.as_ref().map(|m| m.verified).unwrap_or(false),
        })))
    }

    fn get_nft_collection(
        &self,
        collection_id_hex: String,
    ) -> RpcResult<Option<serde_json::Value>> {
        let collection_id = parse_hex32(&collection_id_hex, "collection_id")?;
        let state = self.shared.state.read();
        let Some(col) = nft_runtime::get_collection(state.default_shard(), &collection_id) else {
            return Ok(None);
        };
        Ok(Some(serde_json::json!({
            "collection_id_hex": hex::encode(col.collection_id),
            "authority": native_account_str(&col.authority, self.shared.chain_id),
            "name": col.name,
            "symbol": col.symbol,
            "base_uri": col.base_uri,
            "standard": col.standard,
            "flags": col.flags,
            "transferable": col.flags & nft_runtime::COL_FLAG_TRANSFERABLE != 0,
            "burnable": col.flags & nft_runtime::COL_FLAG_BURNABLE != 0,
            "encrypted_payload_allowed": col.flags & nft_runtime::COL_FLAG_ENCRYPTED_ALLOWED != 0,
            "paused": col.flags & nft_runtime::COL_FLAG_PAUSED != 0,
            "verified": col.verified,
            "next_token_id": col.next_token_id.to_string(),
            "total_minted": col.total_minted.to_string(),
            "total_burned": col.total_burned.to_string(),
        })))
    }

    fn get_nft(
        &self,
        collection_id_hex: String,
        token_id: String,
    ) -> RpcResult<Option<serde_json::Value>> {
        let collection_id = parse_hex32(&collection_id_hex, "collection_id")?;
        let token_id = parse_u128_decimal(&token_id, "token_id")?;
        let state = self.shared.state.read();
        let Some(item) = nft_runtime::get_item(state.default_shard(), &collection_id, token_id)
        else {
            return Ok(None);
        };
        Ok(Some(serde_json::json!({
            "collection_id_hex": hex::encode(item.collection_id),
            "token_id": item.token_id.to_string(),
            "owner_idcom": native_account_str(&item.owner_idcom, self.shared.chain_id),
            // The item record is the authority on ownership. The owner index is
            // advisory and stops growing at `MAX_OWNER_NFTS`, so a membership
            // check must read this rather than walk `ace_getNftsByOwner`.
            "owner_idcom_hex": hex::encode(item.owner_idcom),
            "uri": item.uri,
            "content_commitment": hex::encode(item.content_commitment),
            "payload_mode": item.payload_mode,
            "encryption": item.encryption,
            "encryption_label": nft_runtime::encryption_label(item.encryption),
            "flags": item.flags,
            "soulbound": item.flags & nft_runtime::ITEM_FLAG_SOULBOUND != 0,
            "burned": item.flags & nft_runtime::ITEM_FLAG_BURNED != 0,
            "has_payload": item.flags & nft_runtime::ITEM_FLAG_HAS_PAYLOAD != 0,
            "kind": item.kind,
            "content_type": ace_n_vm::nft_content_types::infer_content_type(&item.kind, &item.uri),
            "content_type_label": ace_n_vm::nft_content_types::content_type_label(
                ace_n_vm::nft_content_types::infer_content_type(&item.kind, &item.uri),
            ),
            "commitment_binds": item.commitment_binds,
        })))
    }

    fn get_nft_payload(
        &self,
        collection_id_hex: String,
        token_id: String,
    ) -> RpcResult<Option<serde_json::Value>> {
        let collection_id = parse_hex32(&collection_id_hex, "collection_id")?;
        let token_id = parse_u128_decimal(&token_id, "token_id")?;
        let state = self.shared.state.read();
        let Some(payload) =
            nft_runtime::get_payload(state.default_shard(), &collection_id, token_id)
        else {
            return Ok(None);
        };
        // A VA-DAR SA2 envelope is a passphrase-sealed mnemonic. Its collection
        // id is reachable from a public `id_com` via `ace_getNftsByOwner`, so
        // serving it here would let anyone grind any user's passphrase offline.
        if payload.encryption == nft_runtime::ENCRYPTION_VADAR_SA2 {
            return Err(RpcError::InvalidParameter(
                "VA-DAR SA2 envelopes are not served by ace_getNftPayload; use ace_getVadarSa2Payload with the DiscoveryID and owner-bound collection id"
                    .into(),
            )
            .into());
        }
        Ok(Some(serde_json::json!({
            "encryption": payload.encryption,
            "encryption_label": nft_runtime::encryption_label(payload.encryption),
            "commitment_binds": payload.commitment_binds,
            "content_commitment": hex::encode(payload.content_commitment),
            "envelope_len": payload.envelope.len(),
            "envelope_hex": hex::encode(payload.envelope),
        })))
    }

    fn get_vadar_sa2_payload(
        &self,
        discovery_id_hex: String,
        collection_id_hex: String,
    ) -> RpcResult<Option<serde_json::Value>> {
        let discovery_id = parse_hex32(&discovery_id_hex, "discovery_id")?;
        let collection_id = parse_hex32(&collection_id_hex, "collection_id")?;
        let state = self.shared.state.read();
        let shard = state.default_shard();
        let Some(col) = nft_runtime::get_collection(shard, &collection_id) else {
            return Err(RpcError::InvalidParameter(
                "collection does not exist for this DiscoveryID".into(),
            )
            .into());
        };
        if nft_runtime::vadar_sa2_collection_id(&col.authority, &discovery_id) != collection_id {
            return Err(RpcError::InvalidParameter(
                "collection id is not the owner-bound VA-DAR SA2 collection for this DiscoveryID"
                    .into(),
            )
            .into());
        }
        let Some(payload) = nft_runtime::get_payload(
            shard,
            &collection_id,
            nft_runtime::VADAR_SA2_TOKEN_ID,
        ) else {
            return Ok(None);
        };
        if payload.encryption != nft_runtime::ENCRYPTION_VADAR_SA2 {
            return Ok(None);
        }
        Ok(Some(serde_json::json!({
            "collection_id_hex": hex::encode(collection_id),
            "encryption": payload.encryption,
            "encryption_label": nft_runtime::encryption_label(payload.encryption),
            "commitment_binds": payload.commitment_binds,
            "content_commitment": hex::encode(payload.content_commitment),
            "envelope_len": payload.envelope.len(),
            "envelope_hex": hex::encode(payload.envelope),
        })))
    }

    fn get_nfts_by_owner(
        &self,
        owner_idcom_hex: String,
        start: Option<u64>,
        limit: Option<u64>,
    ) -> RpcResult<serde_json::Value> {
        let owner = parse_id_com(&owner_idcom_hex)?.0;
        let (start, limit) = parse_list_page(start, limit)?;
        let state = self.shared.state.read();
        let shard = state.default_shard();
        let (entries, total, next_start) =
            nft_runtime::list_nfts_by_owner_page(shard, &owner, start, limit);
        let items: Vec<serde_json::Value> = entries
            .into_iter()
            // Recovery blobs are not user-facing storage, and listing them
            // links a public `id_com` to the collection holding that user's
            // sealed mnemonic. Wallets read them through the DiscoveryID.
            .filter(|e| {
                nft_runtime::get_item(shard, &e.collection_id, e.token_id)
                    .is_none_or(|item| item.encryption != nft_runtime::ENCRYPTION_VADAR_SA2)
            })
            .map(|e| {
                serde_json::json!({
                    "collection_id_hex": hex::encode(e.collection_id),
                    "token_id": e.token_id.to_string(),
                })
            })
            .collect();
        Ok(serde_json::json!({
            "owner_idcom": native_account_str(&owner, self.shared.chain_id),
            "count": items.len(),
            "total": total,
            "next_start": next_start,
            "items": items,
        }))
    }

    fn get_graph_document(&self, doc_id_hex: String) -> RpcResult<Option<serde_json::Value>> {
        let doc_id = parse_hex32(&doc_id_hex, "doc_id")?;
        let state = self.shared.state.read();
        Ok(ace_n_vm::graph::get_document(state.default_shard(), &doc_id)
            .map(|doc| graph_document_json(&doc, self.shared.chain_id)))
    }

    fn get_graph_document_by_identity(
        &self,
        issuer_idcom_hex: String,
        legal_id: String,
        doc_number: String,
        currency: String,
    ) -> RpcResult<Option<serde_json::Value>> {
        let issuer = parse_id_com(&issuer_idcom_hex)?.0;
        let state = self.shared.state.read();
        Ok(ace_n_vm::graph::get_document_by_identity(
            state.default_shard(),
            &issuer,
            &legal_id,
            &doc_number,
            &currency,
        )
        .map(|doc| graph_document_json(&doc, self.shared.chain_id)))
    }

    fn get_graph_edge(&self, edge_id_hex: String) -> RpcResult<Option<serde_json::Value>> {
        let edge_id = parse_hex32(&edge_id_hex, "edge_id")?;
        let state = self.shared.state.read();
        Ok(ace_n_vm::graph::get_edge(state.default_shard(), &edge_id)
            .map(|edge| graph_edge_json(&edge, self.shared.chain_id)))
    }

    fn get_graph_edges_by_parent(
        &self,
        doc_id_hex: String,
        start: Option<u64>,
        limit: Option<u64>,
    ) -> RpcResult<serde_json::Value> {
        let doc_id = parse_hex32(&doc_id_hex, "parent")?;
        let (start, limit) = parse_list_page(start, limit)?;
        let state = self.shared.state.read();
        let (edges, total, next_start) =
            ace_n_vm::graph::list_edges_by_parent_page(state.default_shard(), &doc_id, start, limit);
        let items: Vec<serde_json::Value> = edges
            .iter()
            .map(|edge| graph_edge_json(edge, self.shared.chain_id))
            .collect();
        Ok(serde_json::json!({
            "count": items.len(),
            "total": total,
            "next_start": next_start,
            "items": items,
        }))
    }

    fn get_graph_edges_by_child(
        &self,
        doc_id_hex: String,
        start: Option<u64>,
        limit: Option<u64>,
    ) -> RpcResult<serde_json::Value> {
        let doc_id = parse_hex32(&doc_id_hex, "child")?;
        let (start, limit) = parse_list_page(start, limit)?;
        let state = self.shared.state.read();
        let (edges, total, next_start) =
            ace_n_vm::graph::list_edges_by_child_page(state.default_shard(), &doc_id, start, limit);
        let items: Vec<serde_json::Value> = edges
            .iter()
            .map(|edge| graph_edge_json(edge, self.shared.chain_id))
            .collect();
        Ok(serde_json::json!({
            "count": items.len(),
            "total": total,
            "next_start": next_start,
            "items": items,
        }))
    }

    fn get_graph_edges_by_relation(
        &self,
        relation_id_hex: String,
        start: Option<u64>,
        limit: Option<u64>,
    ) -> RpcResult<serde_json::Value> {
        let relation_id = parse_hex32(&relation_id_hex, "relation_id")?;
        let (start, limit) = parse_list_page(start, limit)?;
        let state = self.shared.state.read();
        let (edges, total, next_start) = ace_n_vm::graph::list_edges_by_relation_page(
            state.default_shard(),
            &relation_id,
            start,
            limit,
        );
        let items: Vec<serde_json::Value> = edges
            .iter()
            .map(|edge| graph_edge_json(edge, self.shared.chain_id))
            .collect();
        Ok(serde_json::json!({
            "count": items.len(),
            "total": total,
            "next_start": next_start,
            "items": items,
        }))
    }

    fn get_graph_documents_by_issuer(
        &self,
        issuer_idcom_hex: String,
        start: Option<u64>,
        limit: Option<u64>,
    ) -> RpcResult<serde_json::Value> {
        let issuer = parse_id_com(&issuer_idcom_hex)?.0;
        let (start, limit) = parse_list_page(start, limit)?;
        let state = self.shared.state.read();
        let (docs, total, next_start) = ace_n_vm::graph::list_documents_by_issuer_page(
            state.default_shard(),
            &issuer,
            start,
            limit,
        );
        let items: Vec<serde_json::Value> = docs
            .iter()
            .map(|doc| graph_document_json(doc, self.shared.chain_id))
            .collect();
        Ok(serde_json::json!({
            "count": items.len(),
            "total": total,
            "next_start": next_start,
            "items": items,
        }))
    }

    fn get_graph_documents_by_subject(
        &self,
        subject_idcom_hex: String,
        start: Option<u64>,
        limit: Option<u64>,
    ) -> RpcResult<serde_json::Value> {
        let subject = parse_id_com(&subject_idcom_hex)?.0;
        let (start, limit) = parse_list_page(start, limit)?;
        let state = self.shared.state.read();
        let (docs, total, next_start) = ace_n_vm::graph::list_documents_by_subject_page(
            state.default_shard(),
            &subject,
            start,
            limit,
        );
        let items: Vec<serde_json::Value> = docs
            .iter()
            .map(|doc| graph_document_json(doc, self.shared.chain_id))
            .collect();
        Ok(serde_json::json!({
            "count": items.len(),
            "total": total,
            "next_start": next_start,
            "items": items,
        }))
    }

    fn get_graph_schema(&self, schema_id_hex: String) -> RpcResult<Option<serde_json::Value>> {
        let schema_id = parse_hex32(&schema_id_hex, "schema_id")?;
        let state = self.shared.state.read();
        Ok(ace_n_vm::graph::get_schema(state.default_shard(), &schema_id)
            .map(|schema| graph_schema_json(&schema, self.shared.chain_id)))
    }

    fn get_graph_schemas(
        &self,
        start: Option<u64>,
        limit: Option<u64>,
    ) -> RpcResult<serde_json::Value> {
        let (start, limit) = parse_list_page(start, limit)?;
        let state = self.shared.state.read();
        let (schemas, total, next_start) =
            ace_n_vm::graph::list_schemas_page(state.default_shard(), start, limit);
        let items: Vec<serde_json::Value> = schemas
            .iter()
            .map(|schema| graph_schema_json(schema, self.shared.chain_id))
            .collect();
        Ok(serde_json::json!({
            "count": items.len(),
            "total": total,
            "next_start": next_start,
            "items": items,
        }))
    }

    fn get_graph_exposure(&self, doc_id_hex: String) -> RpcResult<Option<serde_json::Value>> {
        let doc_id = parse_hex32(&doc_id_hex, "doc_id")?;
        let state = self.shared.state.read();
        Ok(ace_n_vm::graph::get_exposure(state.default_shard(), &doc_id)
            .map(|exposure| {
                serde_json::json!({
                    "doc_id_hex": hex::encode(doc_id),
                    "financing_base": exposure.financing_base.to_string(),
                    "financed_amount": exposure.financed_amount.to_string(),
                    "available": (exposure.financing_base.saturating_sub(exposure.financed_amount))
                        .to_string(),
                })
            }))
    }

    fn get_transaction_by_hash(
        &self,
        tx_hash_hex: String,
    ) -> RpcResult<Option<RpcTransactionByHash>> {
        let tx_hash = parse_tx_hash(&tx_hash_hex)?;
        let (slot, index, receipt) = {
            let store = self.shared.tx_receipt_store.read();
            match store.get_location(&tx_hash) {
                Some((slot, index)) => (slot, index, store.get_receipt(slot, index)),
                None => return Ok(None),
            }
        };
        let block_store = self.shared.block_store.read();
        let block = match block_store.get_block_by_slot(slot) {
            Some(b) => b,
            None => return Ok(None),
        };
        // A decrypted inner transaction is found under its env_hash from its receipt, as
        // eth_getTransactionByHash finds it.
        let transaction = match receipt.as_ref().and_then(|r| Some((r, r.encrypted_inner.as_ref()?))) {
            Some((receipt, inner)) => RpcTransaction::from_decrypted(receipt, inner, self.shared.chain_id),
            None => match crate::encrypted_lane::own_transaction_at(&block, index) {
                Some(tx) => RpcTransaction::from_tx(tx, index),
                None => return Ok(None),
            },
        };
        Ok(Some(RpcTransactionByHash {
            block_slot: slot,
            block_hash: hex::encode(block.hash()),
            transaction_index: index,
            transaction_hash: tx_hash_hex,
            transaction,
        }))
    }

    fn get_transaction_receipt(
        &self,
        tx_hash_hex: String,
    ) -> RpcResult<Option<RpcTransactionReceipt>> {
        let tx_hash = parse_tx_hash(&tx_hash_hex)?;
        let (slot, _index, receipt) = {
            let store = self.shared.tx_receipt_store.read();
            let (slot, index) = match store.get_location(&tx_hash) {
                Some(loc) => loc,
                None => return Ok(None),
            };
            (slot, index, store.get_receipt(slot, index))
        };
        let block_store = self.shared.block_store.read();
        let Some(block) = block_store.get_block_by_slot(slot) else {
            return Ok(None);
        };
        let mut receipt = receipt;
        if let Some(receipt) = receipt.as_mut() {
            redact_vadar_sa2_receipt(receipt, Some(&block));
        }
        Ok(receipt)
    }

    fn get_transactions_by_account(
        &self,
        idcom_hex: String,
        limit: Option<u64>,
    ) -> RpcResult<Vec<RpcTransactionReceipt>> {
        let limit = limit.unwrap_or(50).min(100) as usize;
        let token_slots = match parse_id_com(&idcom_hex) {
            Ok(owner) => {
                let state = self.shared.state.read();
                token_balance_slots_for_owner(state.default_shard(), &owner)
            }
            Err(_) => BTreeSet::new(),
        };
        let store = self.shared.tx_receipt_store.read();
        // Native hits: sender or this account in a state change.
        // Token hits: TokenProgram StorageChange on this owner's (mint, owner)
        // balance slot — faucet/receive txs have `from` = faucet and
        // `account` = the program, so they are invisible to the native match.
        // Token hits are kept separately so ACE spam cannot crowd them out.
        // Indexes are newest-first; plain accounts no longer scan all receipts
        // waiting for a token cap that will never fill.
        const TOKEN_HISTORY_CAP: usize = 100;
        let token_hits = store.receipts_for_token_slots(&token_slots, TOKEN_HISTORY_CAP);
        let account_hits = store.receipts_for_account(&canonical_account_hex(&idcom_hex), limit);
        let mut seen = BTreeSet::new();
        let mut out = Vec::new();
        for r in token_hits.into_iter().chain(account_hits) {
            if seen.insert(r.transaction_hash.clone()) {
                out.push(r);
            }
        }
        out.sort_by(|a, b| {
            b.block_slot
                .cmp(&a.block_slot)
                .then(b.transaction_index.cmp(&a.transaction_index))
        });
        drop(store);
        let nft_program = hex::encode(nft_runtime::nft_program_account_id().as_bytes());
        for receipt in &mut out {
            let touches_nft_storage = receipt.state_changes.iter().any(|change| {
                matches!(change, RpcStateChange::StorageChange { account, .. } if *account == nft_program)
            });
            if !touches_nft_storage && receipt.encrypted_inner.is_none() {
                continue;
            }
            let block = self
                .shared
                .block_store
                .read()
                .get_block_by_slot(receipt.block_slot);
            redact_vadar_sa2_receipt(receipt, block.as_ref());
        }
        Ok(out)
    }

    fn submit_deposit(&self, signed_deposit_json: serde_json::Value) -> RpcResult<String> {
        let signed: ace_defi::SignedDepositRecord = serde_json::from_value(signed_deposit_json)
            .map_err(|e| RpcError::InvalidParameter(format!("invalid SignedDepositRecord: {e}")))?;
        {
            let state = self.shared.state.read();
            ace_defi::verify_signed_deposit_against_state(state.default_shard(), &signed)
                .map_err(|e| RpcError::InvalidParameter(e.to_string()))?;
        }
        let payload = ace_defi::encode_signed_deposit_payload(&signed)
            .map_err(|e| RpcError::InvalidParameter(e.to_string()))?;
        let obj_hash = {
            let digest = sha2::Sha256::digest(&payload);
            let mut hash = [0u8; 32];
            hash.copy_from_slice(&digest);
            hash
        };
        let current_slot = self
            .shared
            .current_slot
            .load(std::sync::atomic::Ordering::Relaxed) as u32;
        let attestation = Attestation {
            obj_hash,
            idcom: ace_defi::bridge_deposit_tx_idcom(&signed),
            domain: Domain::new(self.shared.chain_id, current_slot),
            context_tag: [0u8; 16],
            credential: TaggedSignature::ed25519([0u8; 64]),
        };
        let tx = Transaction::new(payload, attestation);
        let hash = self.shared.submit_preverified_to_mempool(tx, None)?;
        Ok(format!("0x{}", hex::encode(hash)))
    }

    fn mark_withdrawal_completed(&self, completion_json: serde_json::Value) -> RpcResult<String> {
        let completion: ace_defi::WithdrawalCompletionRecord =
            serde_json::from_value(completion_json).map_err(|e| {
                RpcError::InvalidParameter(format!("invalid WithdrawalCompletionRecord: {e}"))
            })?;
        {
            let state = self.shared.state.read();
            ace_defi::verify_withdrawal_completion_against_state(
                state.default_shard(),
                &completion,
            )
            .map_err(|e| RpcError::InvalidParameter(e.to_string()))?;
        }
        let payload = ace_defi::encode_withdrawal_completion_payload(&completion)
            .map_err(|e| RpcError::InvalidParameter(e.to_string()))?;
        let obj_hash = {
            let digest = sha2::Sha256::digest(&payload);
            let mut hash = [0u8; 32];
            hash.copy_from_slice(&digest);
            hash
        };
        let current_slot = self
            .shared
            .current_slot
            .load(std::sync::atomic::Ordering::Relaxed) as u32;
        let attestation = Attestation {
            obj_hash,
            idcom: ace_defi::withdrawal_completion_tx_idcom(&completion),
            domain: Domain::new(self.shared.chain_id, current_slot),
            context_tag: [0u8; 16],
            credential: TaggedSignature::ed25519([0u8; 64]),
        };
        let tx = Transaction::new(payload, attestation);
        let hash = self.shared.submit_preverified_to_mempool(tx, None)?;
        Ok(format!("0x{}", hex::encode(hash)))
    }

    fn get_pending_withdrawals(
        &self,
        since_slot: u64,
    ) -> RpcResult<Vec<ace_defi::WithdrawalRecord>> {
        let state = self.shared.state.read().default_shard().clone();
        ace_defi::list_pending_withdrawals(&state, since_slot)
            .map_err(|e| RpcError::ServerError(e.to_string()).into())
    }

    fn get_pending_withdrawals_page(
        &self,
        start_index: u64,
        limit: u64,
    ) -> RpcResult<ace_defi::PendingWithdrawalsPage> {
        let state = self.shared.state.read().default_shard().clone();
        ace_defi::list_pending_withdrawals_page(&state, start_index, limit)
            .map_err(|e| RpcError::ServerError(e.to_string()).into())
    }

    fn get_external_chains(&self) -> RpcResult<Vec<ace_defi::ChainRecord>> {
        // StateTree is structurally shared, so this clone is O(1). Registry decoding can then run without holding the
        // global state lock while a public client asks for up to MAX_DYNAMIC_CHAINS records.
        let state = self.shared.state.read().default_shard().clone();
        ace_defi::ChainRegistry::list(&state)
            .map_err(|e| RpcError::ServerError(e.to_string()).into())
    }

    fn get_external_chain(&self, name_or_id: String) -> RpcResult<Option<ace_defi::ChainRecord>> {
        let state = self.shared.state.read();
        let shard = state.default_shard();
        let found = match name_or_id.trim().parse::<u32>() {
            Ok(id) => ace_defi::ChainRegistry::get(shard, ace_defi::ChainId(id)),
            Err(_) => ace_defi::ChainRegistry::get_by_name(shard, &name_or_id),
        };
        found.map_err(|e| RpcError::ServerError(e.to_string()).into())
    }

    fn get_bridge_reserves(
        &self,
        external_assets: Vec<ace_defi::ExternalAsset>,
    ) -> RpcResult<ace_defi::BridgeReservesReport> {
        if external_assets.len() > 64 {
            return Err(RpcError::InvalidParameter("at most 64 external assets per call".into()).into());
        }
        let state = self.shared.state.read();
        ace_defi::ReserveAccounting::report(state.default_shard(), &external_assets)
            .map_err(|e| RpcError::ServerError(e.to_string()).into())
    }

    fn get_phase_b_withdrawal_proof(
        &self,
        withdrawal_id: u64,
        height: Option<u64>,
    ) -> RpcResult<Option<ace_defi::PhaseBReleaseProof>> {
        let _permit = acquire_phase_b_proof_permit()?;
        let state = self.shared.state.read().default_shard().clone();
        let Some((destination, destination_domain)) =
            ace_defi::withdrawal_proof_destination(&state, withdrawal_id)
                .map_err(|e| RpcError::ServerError(e.to_string()))?
        else {
            return Ok(None);
        };
        let statement = self.phase_b_statement(
            &destination,
            destination_domain,
            "",
            height,
        )?;
        let checkpoint_root = parse_optional_root_hex(Some(&statement.withdrawals_root))?
            .ok_or_else(|| RpcError::ServerError("missing withdrawals root".into()))?;
        let withdrawal = ace_defi::phase_b_withdrawal_proof_at(
            &state,
            withdrawal_id,
            Some(checkpoint_root),
            Some(statement.leaf_count),
        )
        .map_err(|e| RpcError::ServerError(e.to_string()))?;
        let Some(withdrawal) = withdrawal else {
            return Ok(None);
        };
        Ok(Some(ace_defi::PhaseBReleaseProof {
            statement,
            withdrawal,
        }))
    }

    fn get_phase_b_deposit_proof(
        &self,
        deposit_id_hex: String,
        deposits_root_hex: Option<String>,
    ) -> RpcResult<Option<ace_defi::PhaseBDepositMintProof>> {
        let _permit = acquire_phase_b_proof_permit()?;
        let deposit_id = parse_deposit_id_hex(&deposit_id_hex)?;
        let requested_root = parse_optional_root_hex(deposits_root_hex.as_deref())?;
        self.phase_b_deposit_mint_proof(deposit_id, requested_root, false, None, None)
    }

    fn get_phase_b_deposit_exclusion_proof(
        &self,
        deposit_id_hex: String,
        deposits_root_hex: Option<String>,
        destination: Option<String>,
        height: Option<u64>,
    ) -> RpcResult<Option<ace_defi::PhaseBDepositMintProof>> {
        let _permit = acquire_phase_b_proof_permit()?;
        let deposit_id = parse_deposit_id_hex(&deposit_id_hex)?;
        let requested_root = parse_optional_root_hex(deposits_root_hex.as_deref())?;
        self.phase_b_deposit_mint_proof(deposit_id, requested_root, true, destination.as_deref(), height)
    }

    fn get_phase_b_withdrawals_root(
        &self,
        destination: String,
    ) -> RpcResult<ace_defi::PhaseBEgressStatement> {
        let domain = self.phase_b_destination_domain(&destination)?;
        let root = {
            let state = self.shared.state.read();
            ace_defi::phase_b_withdrawals_root(state.default_shard(), &domain)
        };
        self.phase_b_statement(
            &destination,
            domain,
            &format!("0x{}", hex::encode(root)),
            None,
        )
    }

    fn get_phase_b_finality_certificate(
        &self,
        destination: String,
        height: Option<u64>,
    ) -> RpcResult<Option<PhaseBFinalityCertificate>> {
        let domain = self.phase_b_destination_domain(&destination)?;
        let store = self.shared.block_store.read();
        let height = match height {
            Some(height) => {
                crate::eth_rpc::require_block_history(&*store, height)?;
                height
            }
            None => phase_b_hard_final_attest_height(&*store)?,
        };
        Ok(store.get_phase_b_finality_cert(&domain, height))
    }

    fn get_bitcoin_tip(&self) -> RpcResult<Option<ace_defi::bitcoin::BitcoinTip>> {
        let state = self.shared.state.read();
        ace_defi::bitcoin::BitcoinLightClient::tip(state.default_shard())
            .map_err(|e| RpcError::ServerError(e.to_string()).into())
    }

    fn get_bitcoin_header(
        &self,
        block_hash_hex: String,
    ) -> RpcResult<Option<ace_defi::bitcoin::StoredHeader>> {
        let hash = parse_bitcoin_block_hash(&block_hash_hex)?;
        let state = self.shared.state.read();
        ace_defi::bitcoin::BitcoinLightClient::header(state.default_shard(), &hash)
            .map_err(|e| RpcError::ServerError(e.to_string()).into())
    }

    fn get_bitcoin_confirmations(&self, block_hash_hex: String) -> RpcResult<Option<u32>> {
        let hash = parse_bitcoin_block_hash(&block_hash_hex)?;
        let state = self.shared.state.read();
        ace_defi::bitcoin::BitcoinLightClient::confirmations(state.default_shard(), &hash)
            .map_err(|e| RpcError::ServerError(e.to_string()).into())
    }

    fn is_bitcoin_deposit_claimed(&self, txid_hex: String, vout: u32) -> RpcResult<bool> {
        let txid = parse_bitcoin_txid(&txid_hex)?;
        let state = self.shared.state.read();
        Ok(ace_defi::bitcoin::is_deposit_claimed(
            state.default_shard(),
            txid,
            vout,
        ))
    }

    fn get_bitcoin_vault(&self) -> RpcResult<Option<ace_defi::bitcoin::BitcoinVaultDescriptor>> {
        let state = self.shared.state.read();
        ace_defi::bitcoin::active_vault(state.default_shard())
            .map_err(|e| RpcError::ServerError(e.to_string()).into())
    }

    fn get_bitcoin_vault_utxos(&self) -> RpcResult<Vec<ace_defi::bitcoin::VaultUtxo>> {
        const MAX_RPC_VAULT_UTXOS: u64 = 10_000;
        let state = self.shared.state.read().default_shard().clone();
        ace_defi::bitcoin::live_vault_utxos_limited(&state, MAX_RPC_VAULT_UTXOS)
            .map_err(|e| RpcError::ServerError(e.to_string()).into())
    }

    fn get_bitcoin_hatch_claimability(
        &self,
        vault_version: u32,
        recipient_idcom_hex: String,
    ) -> RpcResult<ace_defi::bitcoin::BitcoinHatchClaimability> {
        let recipient = parse_id_com(&recipient_idcom_hex)?;
        let state = self.shared.state.read();
        ace_defi::bitcoin::BitcoinHatchClaimability::read(state.default_shard(), vault_version, &recipient)
            .map_err(|e| RpcError::ServerError(e.to_string()).into())
    }

    fn get_bitcoin_withdrawal(
        &self,
        withdrawal_id: u64,
    ) -> RpcResult<Option<ace_defi::bitcoin::BitcoinWithdrawal>> {
        let state = self.shared.state.read();
        ace_defi::bitcoin::bitcoin_withdrawal(state.default_shard(), withdrawal_id)
            .map_err(|e| RpcError::ServerError(e.to_string()).into())
    }

    fn get_bitcoin_withdrawal_batch(
        &self,
        txid_hex: String,
    ) -> RpcResult<Option<ace_defi::bitcoin::BitcoinWithdrawalBatch>> {
        let txid = parse_bitcoin_txid(&txid_hex)?;
        let state = self.shared.state.read();
        ace_defi::bitcoin::bitcoin_withdrawal_batch(state.default_shard(), txid)
            .map_err(|e| RpcError::ServerError(e.to_string()).into())
    }

    fn get_obtc_product(&self) -> RpcResult<ace_defi::ObtcProductView> {
        let state = self.shared.state.read();
        ace_defi::obtc_product_view(state.default_shard())
            .map_err(|e| RpcError::ServerError(e.to_string()).into())
    }

    fn get_obtc_balances(&self, owner_idcom_hex: String) -> RpcResult<ace_defi::ObtcOwnerBalances> {
        let owner = parse_id_com(&owner_idcom_hex)?;
        let state = self.shared.state.read();
        ace_defi::owner_balances(state.default_shard(), &owner)
            .map_err(|e| RpcError::ServerError(e.to_string()).into())
    }

    fn list_amm_pools(&self) -> RpcResult<Vec<serde_json::Value>> {
        const MAX_RPC_AMM_POOLS: u64 = 10_000;
        let state = self.shared.state.read().default_shard().clone();
        let pools = ace_defi::list_pools_limited(&state, MAX_RPC_AMM_POOLS)
            .map_err(|e| RpcError::ServerError(e.to_string()))?;
        Ok(pools
            .into_iter()
            .map(|p| {
                serde_json::json!({
                    "pool_id": hex::encode(p.pool_id.as_bytes()),
                    "token_a": hex::encode(p.token_a.as_bytes()),
                    "token_b": hex::encode(p.token_b.as_bytes()),
                    "reserve_a": p.reserve_a,
                    "reserve_b": p.reserve_b,
                    "lp_mint": hex::encode(p.lp_mint.as_bytes()),
                    "lp_supply": p.lp_supply,
                    "created_slot": p.created_slot,
                })
            })
            .collect())
    }

    fn quote_amm_swap(
        &self,
        token_in_hex: String,
        token_out_hex: String,
        amount_in: u64,
    ) -> RpcResult<u64> {
        let token_in = AccountId(parse_hex32(&token_in_hex, "token_in")?);
        let token_out = AccountId(parse_hex32(&token_out_hex, "token_out")?);
        let state = self.shared.state.read();
        ace_defi::quote(state.default_shard(), &token_in, &token_out, amount_in)
            .map_err(|e| RpcError::ServerError(e.to_string()).into())
    }

    fn get_obtc_bvm_representation(&self, canonical_asset_hex: String) -> RpcResult<u64> {
        let asset =
            ace_defi::CanonicalAssetId(parse_hex32(&canonical_asset_hex, "canonical asset id")?);
        let state = self.shared.state.read();
        ace_defi::bitcoin::represented_balance(state.default_shard(), &asset)
            .map_err(|e| RpcError::ServerError(e.to_string()).into())
    }

    fn get_bvm_utxos(
        &self,
        owner_idcom_hex: String,
        start: Option<u64>,
        limit: Option<u64>,
    ) -> RpcResult<serde_json::Value> {
        // An account's output index grows with every output it ever received, so it is read one bounded page at a time.
        const MAX_PAGE: u64 = 100;
        let owner = parse_id_com(&owner_idcom_hex)?;
        // A zero page would echo `start` as `next_start`; every non-final page must advance the cursor.
        if limit == Some(0) {
            return Err(RpcError::InvalidParameter("limit must be at least 1".into()).into());
        }
        let limit = limit.unwrap_or(MAX_PAGE).min(MAX_PAGE);
        let (utxos, next_start) = {
            let state = self.shared.state.read();
            ace_n_vm::bvm::utxo::UtxoState::list_utxos_page(
                state.default_shard(),
                &owner,
                start.unwrap_or(0),
                limit,
            )
        };
        Ok(serde_json::json!({ "utxos": utxos, "next_start": next_start }))
    }

    fn get_latest_bitcoin_anchor(&self) -> RpcResult<Option<ace_defi::bitcoin::ConfirmedAnchor>> {
        let state = self.shared.state.read();
        ace_defi::bitcoin::latest_anchor(state.default_shard())
            .map_err(|e| RpcError::ServerError(e.to_string()).into())
    }

    fn get_bitcoin_bridge_controls(
        &self,
    ) -> RpcResult<Option<ace_defi::bitcoin::BitcoinBridgeControls>> {
        let state = self.shared.state.read();
        ace_defi::bitcoin::bridge_controls(state.default_shard())
            .map_err(|e| RpcError::ServerError(e.to_string()).into())
    }

    fn get_bitcoin_balances(
        &self,
        owner_idcom_hex: String,
    ) -> RpcResult<ace_btc_wallet::BitcoinUxBalances> {
        let owner = parse_id_com(&owner_idcom_hex)?;
        let state = self.shared.state.read();
        ace_btc_wallet::compute_balances(state.default_shard(), &owner)
            .map_err(|e| RpcError::ServerError(e.to_string()).into())
    }

    fn plan_bitcoin_deposit(
        &self,
        recipient_idcom_hex: String,
        amount_sats: u64,
        max_fee_sats: u64,
        intent_hex: Option<String>,
        refund_xonly_hex: Option<String>,
    ) -> RpcResult<ace_btc_wallet::DepositPlan> {
        let recipient = parse_id_com(&recipient_idcom_hex)?;
        let intent = match intent_hex {
            Some(value) => Some(parse_hex32(&value, "deposit intent")?),
            None => None,
        };
        let refund_xonly = match refund_xonly_hex {
            Some(value) => Some(parse_hex32(&value, "refund x-only pubkey")?),
            None => None,
        };
        let state = self.shared.state.read();
        ace_btc_wallet::plan_deposit(
            state.default_shard(),
            amount_sats,
            max_fee_sats,
            recipient,
            intent,
            refund_xonly,
        )
        .map(|(plan, _)| plan)
        .map_err(|e| RpcError::ServerError(e.to_string()).into())
    }

    fn plan_bitcoin_ace_transfer(
        &self,
        owner_idcom_hex: String,
        recipient_address_or_script_hex: String,
        change_address_or_script_hex: String,
        amount_sats: u64,
    ) -> RpcResult<ace_btc_wallet::AceTransferPlan> {
        let owner = parse_id_com(&owner_idcom_hex)?;
        let state = self.shared.state.read();
        let network = bitcoin_ux_network_optional(state.default_shard())?;
        let recipient = parse_bitcoin_script_or_address(&recipient_address_or_script_hex, network)?;
        let change = parse_bitcoin_script_or_address(&change_address_or_script_hex, network)?;
        ace_btc_wallet::plan_ace_transfer(
            state.default_shard(),
            &owner,
            &recipient,
            &change,
            amount_sats,
        )
        .map_err(|e| RpcError::ServerError(e.to_string()).into())
    }

    fn plan_bitcoin_activate_bvm(
        &self,
        owner_idcom_hex: String,
        amount_sats: u64,
        script_pubkey_or_address: String,
        nonce: u64,
        conversion_id_hex: Option<String>,
    ) -> RpcResult<ace_btc_wallet::ActivateBvmPlan> {
        let owner = parse_id_com(&owner_idcom_hex)?;
        let conversion_id = match conversion_id_hex {
            Some(value) => Some(parse_hex32(&value, "conversion id")?),
            None => None,
        };
        let state = self.shared.state.read();
        let network = bitcoin_ux_network_optional(state.default_shard())?;
        let script = if script_pubkey_or_address == "ace-account" {
            ace_n_vm::raw_btc::bvm_account_lock(&owner)
        } else {
            parse_bitcoin_script_or_address(&script_pubkey_or_address, network)?
        };
        ace_btc_wallet::plan_activate_bvm(
            state.default_shard(),
            &owner,
            amount_sats,
            &script,
            nonce,
            conversion_id,
        )
        .map_err(|e| RpcError::ServerError(e.to_string()).into())
    }

    fn plan_bitcoin_bvm_script_registration(
        &self,
        address_or_script_hex: String,
        nonce: u64,
        redeem_script_hex: Option<String>,
        witness_script_hex: Option<String>,
    ) -> RpcResult<ace_btc_wallet::BvmScriptRegistrationPlan> {
        let state = self.shared.state.read();
        let shard = state.default_shard();
        let network = bitcoin_ux_network_optional(shard)?;
        let script = parse_bitcoin_script_or_address(&address_or_script_hex, network)?;
        let redeem = parse_hex_bytes_limited(redeem_script_hex.as_deref().unwrap_or(""), "redeem script", 520)?;
        let witness = parse_hex_bytes_limited(
            witness_script_hex.as_deref().unwrap_or(""), "witness script",
            ace_n_vm::raw_btc::MAX_BVM_WITNESS_SCRIPT,
        )?;
        ace_btc_wallet::plan_bvm_script_registration(shard, &script, &redeem, &witness, nonce)
            .map_err(|error| RpcError::InvalidParameter(error.to_string()).into())
    }

    fn plan_bitcoin_redeem_bvm(
        &self,
        recipient_idcom_hex: String,
        txid_hex: String,
        vout: u32,
        nonce: u64,
        signed_transaction_hex: Option<String>,
    ) -> RpcResult<ace_btc_wallet::RedeemBvmPlan> {
        let recipient = parse_id_com(&recipient_idcom_hex)?;
        let txid = parse_bitcoin_txid(&txid_hex)?;
        let raw = signed_transaction_hex.as_deref().map(|value| {
            let encoded = value.trim_start_matches("0x");
            if encoded.len() > 2 * ace_defi::wire::MAX_BITCOIN_DEPOSIT_PROOF_BYTES {
                return Err(RpcError::InvalidParameter("redemption transaction too long".into()));
            }
            hex::decode(encoded).map_err(|e| RpcError::InvalidHex(e.to_string()))
        }).transpose()?;
        let state = self.shared.state.read();
        ace_btc_wallet::plan_redeem_bvm(
            state.default_shard(),
            &recipient,
            self.shared.chain_id,
            txid,
            vout,
            nonce,
            raw.as_deref(),
        )
        .map_err(|e| RpcError::ServerError(e.to_string()).into())
    }

    fn plan_bitcoin_claim(
        &self,
        raw_block_hex: String,
        txid_hex: String,
        vout: u32,
        nonce: u64,
        recipient_idcom_hex: String,
        intent_hex: Option<String>,
    ) -> RpcResult<ace_btc_wallet::ClaimPlan> {
        use bitcoin::hashes::Hash as _;
        let raw = hex::decode(raw_block_hex.trim().trim_start_matches("0x"))
            .map_err(|e| RpcError::InvalidParameter(format!("raw_block_hex: {e}")))?;
        let txid_bytes = parse_bitcoin_txid(&txid_hex)?;
        let txid = bitcoin::Txid::from_byte_array(txid_bytes);
        let recipient = parse_id_com(&recipient_idcom_hex)?;
        let intent = match intent_hex {
            Some(value) => parse_hex32(&value, "deposit intent")?,
            None => {
                let mut h = sha2::Sha256::new();
                h.update(b"ace-btc-ux-claim-intent:v1:");
                h.update(recipient.as_bytes());
                h.update(txid.to_byte_array());
                h.update(vout.to_le_bytes());
                h.finalize().into()
            }
        };
        let state = self.shared.state.read();
        ace_btc_wallet::plan_claim(
            state.default_shard(),
            &raw,
            &txid,
            vout,
            nonce,
            intent,
            recipient,
        )
        .map_err(|e| RpcError::ServerError(e.to_string()).into())
    }

    fn plan_bitcoin_hatch_claim(
        &self,
        deposit: ace_btc_wallet::ux::BitcoinCoreTxProof,
        sweep: ace_btc_wallet::ux::BitcoinCoreTxProof,
        vault_version: u32,
        vout: u32,
        refund_xonly_hex: String,
        intent_hex: String,
        recipient_idcom_hex: String,
        nonce: u64,
    ) -> RpcResult<ace_btc_wallet::ClaimPlan> {
        let refund_key = parse_hex32(&refund_xonly_hex, "refund x-only pubkey")?;
        let intent = parse_hex32(&intent_hex, "deposit intent")?;
        let recipient = parse_id_com(&recipient_idcom_hex)?;
        let slot = self.shared.current_slot.load(std::sync::atomic::Ordering::Relaxed);
        let state = self.shared.state.read().default_shard().clone();
        ace_btc_wallet::ux::plan_hatch_claim(
            &state, &deposit, &sweep, vault_version, vout, refund_key, intent, recipient, nonce, slot,
        )
        .map_err(|e| RpcError::InvalidParameter(e.to_string()).into())
    }

    fn plan_bitcoin_withdraw(
        &self,
        owner_idcom_hex: String,
        amount_sats: u64,
        fee_budget_sats: u64,
        destination_address_or_script_hex: String,
        nonce: u64,
        intent_id_hex: Option<String>,
    ) -> RpcResult<ace_btc_wallet::WithdrawPlan> {
        let owner = parse_id_com(&owner_idcom_hex)?;
        let intent_id = match intent_id_hex {
            Some(value) => Some(parse_hex32(&value, "withdraw intent")?),
            None => None,
        };
        let state = self.shared.state.read();
        let network = bitcoin_ux_network(state.default_shard())?;
        let destination =
            parse_bitcoin_script_or_address(&destination_address_or_script_hex, Some(network))?;
        ace_btc_wallet::plan_withdraw(
            state.default_shard(),
            &owner,
            amount_sats,
            fee_budget_sats,
            &destination,
            nonce,
            intent_id,
        )
        .map_err(|e| RpcError::ServerError(e.to_string()).into())
    }

    fn liquid_get_market(&self, market_id_hex: String) -> RpcResult<Option<serde_json::Value>> {
        let id = ace_liquid::MarketId(parse_hex32(&market_id_hex, "market_id")?);
        let state = self.shared.state.read();
        let market = ace_liquid::state::get_market(state.default_shard(), &id)
            .map_err(|e| RpcError::ServerError(e.to_string()))?;
        Ok(market.map(|m| serde_json::to_value(m).unwrap_or(serde_json::Value::Null)))
    }

    fn liquid_best_bid_ask(&self, market_id_hex: String) -> RpcResult<serde_json::Value> {
        let id = ace_liquid::MarketId(parse_hex32(&market_id_hex, "market_id")?);
        let state = self.shared.state.read();
        let shard = state.default_shard();
        let best_bid = ace_liquid::state::best_price(shard, &id, ace_liquid::OrderSide::Buy)
            .map_err(|e| RpcError::ServerError(e.to_string()))?;
        let best_ask = ace_liquid::state::best_price(shard, &id, ace_liquid::OrderSide::Sell)
            .map_err(|e| RpcError::ServerError(e.to_string()))?;
        Ok(serde_json::json!({ "best_bid": best_bid, "best_ask": best_ask }))
    }

    fn liquid_get_order(
        &self,
        market_id_hex: String,
        order_id: u64,
    ) -> RpcResult<Option<serde_json::Value>> {
        let id = ace_liquid::MarketId(parse_hex32(&market_id_hex, "market_id")?);
        let state = self.shared.state.read();
        let order =
            ace_liquid::state::get_order(state.default_shard(), &id, ace_liquid::OrderId(order_id))
                .map_err(|e| RpcError::ServerError(e.to_string()))?;
        Ok(order.map(|o| serde_json::to_value(o).unwrap_or(serde_json::Value::Null)))
    }

    fn liquid_get_balance(
        &self,
        market_id_hex: String,
        user_idcom_hex: String,
        asset: u8,
    ) -> RpcResult<u64> {
        let id = ace_liquid::MarketId(parse_hex32(&market_id_hex, "market_id")?);
        let user = parse_id_com(&user_idcom_hex)?;
        let state = self.shared.state.read();
        Ok(ace_liquid::state::free_balance(
            state.default_shard(),
            &id,
            &user,
            asset,
        ))
    }

    fn send_otp(&self, _identifier: String, _purpose: String) -> RpcResult<serde_json::Value> {
        Err(RpcError::ServerError(
            "node OTP issuance is disabled; use the Portal delivery service".into(),
        )
        .into())
    }

    fn verify_otp(
        &self,
        _identifier: String,
        _code: String,
        _purpose: String,
    ) -> RpcResult<serde_json::Value> {
        Err(RpcError::ServerError(
            "node OTP verification is disabled; use the Portal delivery service".into(),
        )
        .into())
    }

    #[allow(unused_variables)]
    fn faucet(
        &self,
        xid_hex: String,
        amount: u64,
        auth_pubkey_hex: Option<String>,
        faucet_token: Option<String>,
        recipient_kind: Option<String>,
        zk_proof_hex: Option<String>,
        zk_target_hex: Option<String>,
        zk_rp_com_hex: Option<String>,
        zk_nonce: Option<u64>,
        zk_domain_slot: Option<u32>,
        zk_payload_nonce: Option<u64>,
    ) -> RpcResult<serde_json::Value> {
        #[cfg(not(feature = "faucet"))]
        {
            let _ = (
                xid_hex,
                amount,
                auth_pubkey_hex,
                faucet_token,
                recipient_kind,
                zk_proof_hex,
                zk_target_hex,
                zk_rp_com_hex,
                zk_nonce,
                zk_domain_slot,
                zk_payload_nonce,
            );
            return Err(RpcError::ServerError(
                "faucet is only available in faucet-enabled operator builds".into(),
            )
            .into());
        }

        #[cfg(feature = "faucet")]
        {
            use ace_engine::executor::TransactionOp;
            use ace_runtime::crypto::attestation::make_credential_for_algorithm;
            use ace_runtime::crypto::sig_algo::TaggedPubkey;
            use ace_runtime::types::attestation::{Attestation, Domain};
            use ace_runtime::types::transaction::{Transaction, ZkAuth};
            use sha2::{Digest, Sha256};

            let required = std::env::var("ACE_FAUCET_TOKEN").unwrap_or_default();
            if required.is_empty() {
                return Err(RpcError::ServerError(
                    "faucet disabled: ACE_FAUCET_TOKEN is not configured".into(),
                )
                .into());
            }
            let provided = faucet_token.unwrap_or_default();
            if provided.is_empty() || !constant_time_eq(required.as_bytes(), provided.as_bytes()) {
                return Err(RpcError::InvalidParameter("invalid faucet token".into()).into());
            }

            let recipient_bytes: [u8; 32] = hex::decode(xid_hex.trim())
                .map_err(|e| RpcError::InvalidParameter(format!("invalid recipient hex: {e}")))?
                .try_into()
                .map_err(|_| RpcError::InvalidParameter("recipient must be 32 bytes".into()))?;
            let as_id_com = recipient_kind
                .as_deref()
                .map(|k| k.eq_ignore_ascii_case("id_com") || k.eq_ignore_ascii_case("idcom"))
                .unwrap_or(true);
            if !as_id_com {
                return Err(RpcError::InvalidParameter(
                    "ace_faucet credits the Poseidon id_com only; pass recipient_kind=id_com. \
                     XID is not a spendable account id — the wallet must submit id_com = Poseidon2(REV, ACE_NATIVE_ID_DOMAIN, chain_id)"
                        .into(),
                )
                .into());
            }
            let recipient_id = ace_model::AccountId::from_bytes(recipient_bytes);

            let faucet_idcom = {
                let mut h = Sha256::new();
                h.update(b"ace-devnet-faucet");
                let mut out = [0u8; 32];
                out.copy_from_slice(&h.finalize());
                out
            };
            let faucet_account_id = ace_model::AccountId::from_bytes(faucet_idcom);

            let _faucet_guard = FAUCET_SUBMIT.lock().unwrap_or_else(|e| e.into_inner());
            let recipient_exists = self.shared.state.read().contains(&recipient_id);
            let faucet_nonce = self.shared.next_sender_nonce(&faucet_account_id);
            let nonce = if recipient_exists {
                faucet_nonce
            } else {
                match zk_payload_nonce {
                    Some(n) if n == faucet_nonce => n,
                    Some(n) => {
                        return Err(RpcError::InvalidParameter(format!(
                            "CreateAccount proved faucet nonce {n} but the faucet account needs {faucet_nonce}"
                        ))
                        .into());
                    }
                    None => {
                        return Err(RpcError::InvalidParameter(
                            "new accounts require zk_payload_nonce matching the CreateAccount payload nonce"
                                .into(),
                        )
                        .into());
                    }
                }
            };

            let current_slot = self
                .shared
                .current_slot
                .load(std::sync::atomic::Ordering::Relaxed);
            const SLOT_TOLERANCE: u64 = 100;
            let domain_slot = if recipient_exists {
                current_slot as u32
            } else {
                let proven = zk_domain_slot.ok_or_else(|| {
                    RpcError::InvalidParameter(
                        "new accounts require zk_domain_slot matching the slot native_authorize used"
                            .into(),
                    )
                })?;
                let proven_u64 = proven as u64;
                let lo = current_slot.saturating_sub(SLOT_TOLERANCE);
                let hi = current_slot.saturating_add(SLOT_TOLERANCE);
                if proven_u64 < lo || proven_u64 > hi {
                    return Err(RpcError::InvalidParameter(format!(
                        "zk_domain_slot {proven} is outside [{lo}..{hi}] of current_slot {current_slot}"
                    ))
                    .into());
                }
                proven
            };
            let domain = Domain::new(self.shared.chain_id, domain_slot);

            let auth_seed = faucet_signing_seed("ACE_FAUCET_SEED", &faucet_idcom);

            let algorithm = self
                .shared
                .state
                .read()
                .get(&faucet_account_id)
                .map(|a| a.auth_pubkey.algorithm)
                .unwrap_or(ace_runtime::crypto::sig_algo::SignatureAlgorithm::MlDsa44);

            let (payload, zk_auth, kind) = if recipient_exists {
                let mut payload = Vec::with_capacity(49);
                payload.push(0x01);
                payload.extend_from_slice(&nonce.to_le_bytes());
                payload.extend_from_slice(&recipient_id.0);
                payload.extend_from_slice(&amount.to_le_bytes());
                (payload, None, "transfer")
            } else {
                let auth_hex = auth_pubkey_hex
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        RpcError::InvalidParameter(
                            "new accounts require auth_pubkey_hex and a ZK-ACE CreateAccount proof"
                                .into(),
                        )
                    })?;
                let pk_bytes = hex::decode(auth_hex.trim_start_matches("0x")).map_err(|e| {
                    RpcError::InvalidParameter(format!("invalid auth_pubkey hex: {e}"))
                })?;
                let (auth_pubkey, consumed) = TaggedPubkey::from_wire_bytes(&pk_bytes)
                    .map_err(|e| RpcError::InvalidParameter(format!("auth_pubkey: {e}")))?;
                if consumed != pk_bytes.len() {
                    return Err(RpcError::InvalidParameter(
                        "auth_pubkey has trailing bytes".into(),
                    )
                    .into());
                }
                let proof_hex = zk_proof_hex
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                let target_hex = zk_target_hex
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                let rp_hex = zk_rp_com_hex
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                let (Some(proof_hex), Some(target_hex), Some(rp_hex), Some(zk_nonce)) =
                    (proof_hex, target_hex, rp_hex, zk_nonce)
                else {
                    return Err(RpcError::InvalidParameter(
                            "new accounts require a ZK-ACE proof (zk_proof, zk_target, zk_rp_com, zk_nonce, zk_domain_slot)"
                                .into(),
                    )
                    .into());
                };
                let proof = hex::decode(proof_hex.trim_start_matches("0x")).map_err(|e| {
                    RpcError::InvalidParameter(format!("invalid zk_proof hex: {e}"))
                })?;
                let target = parse_hex32(target_hex, "zk_target")?;
                let rp_com = parse_hex32(rp_hex, "zk_rp_com")?;
                let payload = TransactionOp::CreateAccount {
                    nonce,
                    id_com: recipient_id,
                    initial_credit: amount,
                    auth_pubkey,
                }
                .encode();
                (
                    payload,
                    Some(ZkAuth {
                        proof,
                        target,
                        rp_com,
                        nonce: zk_nonce,
                    }),
                    "create",
                )
            };

            let obj_hash = {
                let mut h = Sha256::new();
                h.update(&payload);
                let mut out = [0u8; 32];
                out.copy_from_slice(&h.finalize());
                out
            };

            let credential = make_credential_for_algorithm(
                &auth_seed,
                &obj_hash,
                &faucet_idcom,
                &domain,
                &[0u8; 16],
                algorithm,
            )
            .map_err(|e| RpcError::ServerError(e.to_string()))?;

            let mut tx = Transaction::new(
                payload,
                Attestation {
                    obj_hash,
                    idcom: faucet_idcom,
                    domain,
                    context_tag: [0u8; 16],
                    credential,
                },
            );
            tx.zk_auth = zk_auth;

            let tx_hash = hex::encode(tx.tx_hash());
            self.submit_transaction_to_mempool_or_existing(tx)?;

            tracing::info!(
                id_com = hex::encode(recipient_id.0),
                amount,
                tx_hash = %tx_hash,
                kind,
                "Faucet: transaction submitted"
            );

            let new_balance = self
                .shared
                .state
                .read()
                .get(&recipient_id)
                .map(|a| a.balance)
                .unwrap_or(0)
                .saturating_add(amount);

            Ok(serde_json::json!({
                "id_com": encode_native_address(
                    &recipient_id.0,
                    network_for_chain_id(self.shared.chain_id),
                ),
                "amount": amount.to_string(),
                "new_balance": new_balance.to_string(),
                "tx_hash": tx_hash,
                "kind": kind,
            }))
        }
    }

    fn faucet_token(
        &self,
        id_com_hex: String,
        mint_hex: String,
        amount: RpcU64,
        faucet_token: Option<String>,
    ) -> RpcResult<serde_json::Value> {
        #[cfg(not(feature = "faucet"))]
        {
            let _ = (id_com_hex, mint_hex, amount, faucet_token);
            return Err(RpcError::ServerError(
                "faucet is only available in faucet-enabled operator builds".into(),
            )
            .into());
        }

        #[cfg(feature = "faucet")]
        {
            use ace_runtime::crypto::attestation::make_credential_for_algorithm;
            use ace_runtime::types::attestation::{Attestation, Domain};
            use ace_runtime::types::transaction::Transaction;
            use sha2::{Digest, Sha256};

            let amount = amount.0;
            let required = std::env::var("ACE_FAUCET_TOKEN").unwrap_or_default();
            if required.is_empty() {
                return Err(RpcError::ServerError(
                    "faucet disabled: ACE_FAUCET_TOKEN is not configured".into(),
                )
                .into());
            }
            let provided = faucet_token.unwrap_or_default();
            if provided.is_empty() || !constant_time_eq(required.as_bytes(), provided.as_bytes()) {
                return Err(RpcError::InvalidParameter("invalid faucet token".into()).into());
            }
            if amount == 0 {
                return Err(RpcError::InvalidParameter("amount must be > 0".into()).into());
            }

            let recipient_id = parse_id_com(&id_com_hex)?;
            if !self.shared.state.read().contains(&recipient_id) {
                return Err(RpcError::InvalidParameter(
                    "token faucet requires an existing native account; CreateAccount first".into(),
                )
                .into());
            }
            let mint = parse_hex32(&mint_hex, "mint")?;
            let authority = ace_defi::bridge_authority_id();
            // The faucet can only sign as the bridge authority when genesis
            // installed the deterministic devnet key. Derive the seed once and
            // reuse it for both the pre-flight check and the credential below.
            let auth_seed =
                faucet_signing_seed("ACE_BRIDGE_AUTHORITY_SEED", authority.as_bytes());

            let (current_balance, algorithm) = {
                let state = self.shared.state.read();
                let shard = state.default_shard();
                let decimals = require_canonical_oasset_mint(shard, &mint)?;
                let cap = faucet_token_max_amount(decimals);
                if amount > cap {
                    return Err(RpcError::InvalidParameter(format!(
                        "amount exceeds per-asset faucet cap {cap} (decimals={decimals})"
                    ))
                    .into());
                }
                let current_balance = token_runtime::balance_of(shard, &mint, &recipient_id);
                let algorithm = state
                    .get(&authority)
                    .map(|a| a.auth_pubkey.algorithm)
                    .unwrap_or(ace_runtime::crypto::sig_algo::SignatureAlgorithm::MlDsa44);
                // A non-zero key is not enough: the faucet signs with the
                // devnet-derived seed, so any other key means the credential
                // will fail verification and the tx will be dropped after this
                // call already returned a tx_hash. Fail here instead.
                let expected_pk =
                    ace_runtime::crypto::attestation::auth_public_key_from_ml_dsa_44_seed(
                        &auth_seed,
                    );
                match state.get(&authority).map(|a| a.auth_pubkey.clone()) {
                    Some(ref pk) if *pk == expected_pk => {}
                    _ => {
                        return Err(RpcError::ServerError(
                            "bridge authority is not signable by this faucet; token mint goes through mempool and needs a devnet genesis that installs ACE-DEVNET-AUTH-SIGN on the bridge account"
                                .into(),
                        )
                        .into());
                    }
                }
                (current_balance, algorithm)
            };

            // No direct state mutation — SVM MintToOwner signed as the mint authority.
            let payload = ace_n_vm::svm::programs::build_mint_to_payload(
                &mint,
                recipient_id.as_bytes(),
                amount,
            );
            let obj_hash = {
                let mut h = Sha256::new();
                h.update(&payload);
                let mut out = [0u8; 32];
                out.copy_from_slice(&h.finalize());
                out
            };
            let current_slot = self
                .shared
                .current_slot
                .load(std::sync::atomic::Ordering::Relaxed);
            let domain = Domain::new(self.shared.chain_id, current_slot as u32);
            let credential = make_credential_for_algorithm(
                &auth_seed,
                &obj_hash,
                authority.as_bytes(),
                &domain,
                &[0u8; 16],
                algorithm,
            )
            .map_err(|e| RpcError::ServerError(e.to_string()))?;

            let tx = Transaction::new(
                payload,
                Attestation {
                    obj_hash,
                    idcom: *authority.as_bytes(),
                    domain,
                    context_tag: [0u8; 16],
                    credential,
                },
            );
            let tx_hash = hex::encode(tx.tx_hash());
            self.submit_transaction_to_mempool_or_existing(tx)?;

            let new_balance = current_balance.saturating_add(amount);
            tracing::info!(
                id_com = %id_com_hex.trim(),
                mint = %mint_hex.trim(),
                amount,
                new_balance,
                tx_hash = %tx_hash,
                "Faucet: token mint transaction submitted"
            );

            Ok(serde_json::json!({
                "id_com": encode_native_address(
                    recipient_id.as_bytes(),
                    network_for_chain_id(self.shared.chain_id),
                ),
                "mint_hex": hex::encode(mint),
                "amount": amount.to_string(),
                "new_balance": new_balance.to_string(),
                "tx_hash": tx_hash,
            }))
        }
    }

    fn approve_validator(
        &self,
        sender_idcom_hex: String,
        candidate_idcom_hex: String,
        signing_pubkey_hex: String,
        nonce: u64,
        credential_hex: String,
        pubkey_hex: String,
        domain_chain_id: u32,
        domain_slot: u32,
        expires_at_slot: u64,
        candidate_signature_hex: String,
        kem_registration_hex: Option<String>,
    ) -> RpcResult<serde_json::Value> {
        use ace_engine::executor::{CandidateAuthorization, TransactionOp};
        use ace_model::AccountId;

        let candidate_bytes = parse_id_com(&candidate_idcom_hex)?.0;
        let candidate_id = AccountId::from_bytes(candidate_bytes);

        let signing_pubkey_bytes = if signing_pubkey_hex.trim().is_empty() {
            match self.shared.validator_admission_policy.as_str() {
                "devnet-derived" => {
                    ace_engine::admission::devnet_signing_pubkey(&candidate_id.0)
                        .map_err(|e| RpcError::InvalidParameter(e.to_string()))?
                        .bytes
                }
                "founder-provided" => {
                    return Err(RpcError::InvalidParameter(
                        "signing_pubkey_hex is required when validator_admission_policy is founder-provided"
                            .into(),
                    )
                    .into());
                }
                other => {
                    return Err(RpcError::InvalidParameter(format!(
                        "unsupported validator_admission_policy: {other}"
                    ))
                    .into());
                }
            }
        } else {
            let bytes = hex::decode(signing_pubkey_hex.trim()).map_err(|e| {
                RpcError::InvalidParameter(format!("invalid signing_pubkey_hex: {e}"))
            })?;
            if bytes.len() != 32 && bytes.len() != 1312 {
                return Err(RpcError::InvalidParameter(
                    "signing_pubkey must be 32 bytes (Ed25519) or 1312 bytes (ML-DSA-44)".into(),
                )
                .into());
            }
            bytes
        };

        let kem_key = kem_registration_hex
            .as_deref()
            .map(str::trim)
            .filter(|h| !h.is_empty())
            .map(parse_kem_registration)
            .transpose()?;
        // The payload carries the registration only after a 1312-byte key
        // (`decode_approve_validator`); after a 32-byte key it would not decode.
        if kem_key.is_some() && signing_pubkey_bytes.len() != 1312 {
            return Err(RpcError::InvalidParameter(
                "kem_registration_hex requires a 1312-byte ML-DSA-44 signing_pubkey".into(),
            )
            .into());
        }

        let signature_bytes = hex::decode(candidate_signature_hex.trim()).map_err(|e| {
            RpcError::InvalidParameter(format!("invalid candidate_signature_hex: {e}"))
        })?;
        let (signature, used) =
            ace_runtime::crypto::sig_algo::TaggedSignature::from_wire_bytes(&signature_bytes)
                .map_err(|e| {
                    RpcError::InvalidParameter(format!("invalid candidate_signature_hex: {e}"))
                })?;
        if used != signature_bytes.len() {
            return Err(RpcError::InvalidParameter(
                "candidate_signature_hex has trailing bytes".into(),
            )
            .into());
        }

        let payload = TransactionOp::ApproveValidator {
            nonce,
            candidate_id_com: candidate_id,
            authorization: CandidateAuthorization {
                expires_at_slot,
                signature,
            },
            signing_pubkey: signing_pubkey_bytes,
            kem_key,
        }
        .encode();

        self.submit_signed_payload_inner(
            sender_idcom_hex,
            hex::encode(&payload),
            credential_hex,
            pubkey_hex,
            domain_chain_id,
            domain_slot,
            None,
        )
        .map(|tx_hash| serde_json::json!({ "tx_hash": tx_hash, "status": "submitted" }))
        .map_err(Into::into)
    }

    fn is_trusted_issuer(
        &self,
        issuer_pubkey_hex: String,
        at_slot: u64,
    ) -> RpcResult<serde_json::Value> {
        let bytes = hex::decode(issuer_pubkey_hex.trim())
            .map_err(|e| RpcError::InvalidParameter(format!("invalid issuer_pubkey_hex: {e}")))?;
        let issuer: [u8; 32] = bytes
            .try_into()
            .map_err(|_| RpcError::InvalidParameter("issuer_pubkey must be 32 bytes".into()))?;
        let state = self.shared.state.read();
        let trusted = ace_engine::is_trusted_issuer(&*state, &issuer, at_slot);
        let record = ace_engine::get_trusted_issuer(&*state, &issuer);
        Ok(serde_json::json!({
            "trusted": trusted,
            "active": record.map(|r| r.active).unwrap_or(false),
            "valid_from_slot": record.map(|r| r.valid_from_slot).unwrap_or(0),
            "valid_until_slot": record.map(|r| r.valid_until_slot).unwrap_or(0),
            "issuer_pubkey_hex": hex::encode(issuer),
        }))
    }

    fn get_trusted_issuer_set_root(&self) -> RpcResult<serde_json::Value> {
        let state = self.shared.state.read();
        match ace_engine::trusted_issuer_set_root(&*state) {
            Some(root) => Ok(serde_json::json!({ "root_hex": hex::encode(root) })),
            None => Ok(serde_json::json!({ "root_hex": serde_json::Value::Null })),
        }
    }

    fn list_trusted_issuers(&self) -> RpcResult<serde_json::Value> {
        let slot = self.shared.current_slot.load(std::sync::atomic::Ordering::Relaxed);
        let state = self.shared.state.read();
        let issuers = ace_engine::list_trusted_issuers(&*state);
        let entries: Vec<serde_json::Value> = issuers
            .into_iter()
            .map(|pk| {
                let record = ace_engine::get_trusted_issuer(&*state, &pk);
                let application = ace_engine::get_issuer_application(&*state, &pk);
                serde_json::json!({
                    "issuer_pubkey_hex": hex::encode(pk),
                    // Trusted now, as execution decides it: registered, not revoked and within its validity. Wallets
                    // read this flag as "trusted", so an expired key must not show as active.
                    "active": ace_engine::is_trusted_issuer(&*state, &pk, slot),
                    "valid_from_slot": record.map(|r| r.valid_from_slot).unwrap_or(0),
                    "valid_until_slot": record.map(|r| r.valid_until_slot).unwrap_or(0),
                    "applicant_idcom_hex": application
                        .as_ref()
                        .map(|app| native_account_str(&app.applicant, self.shared.chain_id)),
                    "profile": application
                        .map(|app| String::from_utf8_lossy(&app.profile).into_owned()),
                })
            })
            .collect();
        Ok(serde_json::json!({ "issuers": entries }))
    }

    fn list_issuer_applications(
        &self,
        start: Option<u64>,
        limit: Option<u64>,
    ) -> RpcResult<serde_json::Value> {
        // Anyone can file an application, so the index is read one bounded page at a time.
        const MAX_PAGE: u64 = 100;
        let start = start.unwrap_or(0);
        // A zero page would echo `start` as `next_start`; every non-final page must advance the cursor.
        if limit == Some(0) {
            return Err(RpcError::InvalidParameter("limit must be at least 1".into()).into());
        }
        let limit = limit.unwrap_or(MAX_PAGE).min(MAX_PAGE);
        let (apps, total) = {
            let state = self.shared.state.read();
            ace_engine::list_issuer_applications(&*state, start, limit)
        };
        let next_start = start.saturating_add(limit);
        let entries: Vec<serde_json::Value> = apps
            .into_iter()
            .map(|app| {
                serde_json::json!({
                    "issuer_pubkey_hex": hex::encode(app.issuer_pubkey),
                    "applicant_idcom_hex": native_account_str(&app.applicant, self.shared.chain_id),
                    "status": app.status.as_str(),
                    "profile": String::from_utf8_lossy(&app.profile),
                })
            })
            .collect();
        Ok(serde_json::json!({
            "applications": entries,
            "total": total,
            "next_start": (next_start < total).then_some(next_start),
        }))
    }

    fn is_vc_attestation_valid(
        &self,
        policy_pseudonym_hex: String,
        attribute_gate_hex: String,
        policy_epoch: u64,
        operation_class: u32,
        at_slot: u64,
    ) -> RpcResult<serde_json::Value> {
        let parse32 = |hex: &str, label: &str| -> Result<[u8; 32], RpcError> {
            let bytes = hex::decode(hex.trim().trim_start_matches("0x"))
                .map_err(|e| RpcError::InvalidParameter(format!("invalid {label}: {e}")))?;
            bytes
                .try_into()
                .map_err(|_| RpcError::InvalidParameter(format!("{label} must be 32 bytes")))
        };
        let policy_pseudonym = parse32(&policy_pseudonym_hex, "policy_pseudonym_hex")?;
        let attribute_gate = parse32(&attribute_gate_hex, "attribute_gate_hex")?;
        let leaf = ace_engine::compute_vc_attestation_leaf(
            policy_pseudonym,
            attribute_gate,
            policy_epoch,
            operation_class,
        );
        let state = self.shared.state.read();
        let valid = ace_engine::vc_attestation_valid_at(&*state, &leaf, at_slot);
        Ok(serde_json::json!({
            "valid": valid,
            "leaf_hex": hex::encode(leaf),
        }))
    }

    fn register_trusted_issuer(
        &self,
        sender_idcom_hex: String,
        issuer_pubkey_hex: String,
        valid_from_slot: u64,
        valid_until_slot: u64,
        nonce: u64,
        credential_hex: String,
        pubkey_hex: String,
        domain_chain_id: u32,
        domain_slot: u32,
    ) -> RpcResult<serde_json::Value> {
        use ace_engine::executor::TransactionOp;

        let bytes = hex::decode(issuer_pubkey_hex.trim())
            .map_err(|e| RpcError::InvalidParameter(format!("invalid issuer_pubkey_hex: {e}")))?;
        let issuer_pubkey: [u8; 32] = bytes
            .try_into()
            .map_err(|_| RpcError::InvalidParameter("issuer_pubkey must be 32 bytes".into()))?;
        let payload = TransactionOp::VcRegisterTrustedIssuer {
            nonce,
            issuer_pubkey,
            valid_from_slot,
            valid_until_slot,
        }
        .encode();
        self.submit_signed_payload_inner(
            sender_idcom_hex,
            hex::encode(&payload),
            credential_hex,
            pubkey_hex,
            domain_chain_id,
            domain_slot,
            None,
        )
        .map(|tx_hash| serde_json::json!({ "tx_hash": tx_hash, "status": "submitted" }))
        .map_err(Into::into)
    }

    fn apply_trusted_issuer(
        &self,
        sender_idcom_hex: String,
        issuer_pubkey_hex: String,
        nonce: u64,
        credential_hex: String,
        pubkey_hex: String,
        domain_chain_id: u32,
        domain_slot: u32,
        possession_signature_hex: Option<String>,
    ) -> RpcResult<serde_json::Value> {
        use ace_engine::executor::TransactionOp;

        let bytes = hex::decode(issuer_pubkey_hex.trim())
            .map_err(|e| RpcError::InvalidParameter(format!("invalid issuer_pubkey_hex: {e}")))?;
        let issuer_pubkey: [u8; 32] = bytes
            .try_into()
            .map_err(|_| RpcError::InvalidParameter("issuer_pubkey must be 32 bytes".into()))?;
        let possession_signature = possession_signature_hex
            .map(|sig_hex| {
                let bytes = hex::decode(sig_hex.trim()).map_err(|e| {
                    RpcError::InvalidParameter(format!("invalid possession_signature_hex: {e}"))
                })?;
                <[u8; 64]>::try_from(bytes).map_err(|_| {
                    RpcError::InvalidParameter("possession_signature must be 64 bytes".into())
                })
            })
            .transpose()?;
        let payload = TransactionOp::VcApplyTrustedIssuer {
            nonce,
            issuer_pubkey,
            profile: Vec::new(),
            possession_signature,
        }
        .encode();
        self.submit_signed_payload_inner(
            sender_idcom_hex,
            hex::encode(&payload),
            credential_hex,
            pubkey_hex,
            domain_chain_id,
            domain_slot,
            None,
        )
        .map(|tx_hash| serde_json::json!({ "tx_hash": tx_hash, "status": "submitted" }))
        .map_err(Into::into)
    }

    fn approve_issuer_application(
        &self,
        sender_idcom_hex: String,
        issuer_pubkey_hex: String,
        valid_from_slot: u64,
        valid_until_slot: u64,
        nonce: u64,
        credential_hex: String,
        pubkey_hex: String,
        domain_chain_id: u32,
        domain_slot: u32,
    ) -> RpcResult<serde_json::Value> {
        use ace_engine::executor::TransactionOp;

        let bytes = hex::decode(issuer_pubkey_hex.trim())
            .map_err(|e| RpcError::InvalidParameter(format!("invalid issuer_pubkey_hex: {e}")))?;
        let issuer_pubkey: [u8; 32] = bytes
            .try_into()
            .map_err(|_| RpcError::InvalidParameter("issuer_pubkey must be 32 bytes".into()))?;
        let payload = TransactionOp::VcApproveIssuerApplication {
            nonce,
            issuer_pubkey,
            valid_from_slot,
            valid_until_slot,
        }
        .encode();
        self.submit_signed_payload_inner(
            sender_idcom_hex,
            hex::encode(&payload),
            credential_hex,
            pubkey_hex,
            domain_chain_id,
            domain_slot,
            None,
        )
        .map(|tx_hash| serde_json::json!({ "tx_hash": tx_hash, "status": "submitted" }))
        .map_err(Into::into)
    }

    fn reject_issuer_application(
        &self,
        sender_idcom_hex: String,
        issuer_pubkey_hex: String,
        nonce: u64,
        credential_hex: String,
        pubkey_hex: String,
        domain_chain_id: u32,
        domain_slot: u32,
    ) -> RpcResult<serde_json::Value> {
        use ace_engine::executor::TransactionOp;

        let bytes = hex::decode(issuer_pubkey_hex.trim())
            .map_err(|e| RpcError::InvalidParameter(format!("invalid issuer_pubkey_hex: {e}")))?;
        let issuer_pubkey: [u8; 32] = bytes
            .try_into()
            .map_err(|_| RpcError::InvalidParameter("issuer_pubkey must be 32 bytes".into()))?;
        let payload = TransactionOp::VcRejectIssuerApplication {
            nonce,
            issuer_pubkey,
        }
        .encode();
        self.submit_signed_payload_inner(
            sender_idcom_hex,
            hex::encode(&payload),
            credential_hex,
            pubkey_hex,
            domain_chain_id,
            domain_slot,
            None,
        )
        .map(|tx_hash| serde_json::json!({ "tx_hash": tx_hash, "status": "submitted" }))
        .map_err(Into::into)
    }

    fn revoke_trusted_issuer(
        &self,
        sender_idcom_hex: String,
        issuer_pubkey_hex: String,
        nonce: u64,
        credential_hex: String,
        pubkey_hex: String,
        domain_chain_id: u32,
        domain_slot: u32,
    ) -> RpcResult<serde_json::Value> {
        use ace_engine::executor::TransactionOp;

        let bytes = hex::decode(issuer_pubkey_hex.trim())
            .map_err(|e| RpcError::InvalidParameter(format!("invalid issuer_pubkey_hex: {e}")))?;
        let issuer_pubkey: [u8; 32] = bytes
            .try_into()
            .map_err(|_| RpcError::InvalidParameter("issuer_pubkey must be 32 bytes".into()))?;
        let payload = TransactionOp::VcRevokeTrustedIssuer {
            nonce,
            issuer_pubkey,
        }
        .encode();
        self.submit_signed_payload_inner(
            sender_idcom_hex,
            hex::encode(&payload),
            credential_hex,
            pubkey_hex,
            domain_chain_id,
            domain_slot,
            None,
        )
        .map(|tx_hash| serde_json::json!({ "tx_hash": tx_hash, "status": "submitted" }))
        .map_err(Into::into)
    }

    fn set_private_note_controls(
        &self,
        sender_idcom_hex: String,
        enabled: bool,
        shield_paused: bool,
        transfer_paused: bool,
        unshield_paused: bool,
        nonce: u64,
        credential_hex: String,
        pubkey_hex: String,
        domain_chain_id: u32,
        domain_slot: u32,
    ) -> RpcResult<serde_json::Value> {
        use ace_engine::executor::TransactionOp;

        let payload = TransactionOp::PrivateNoteSetControls {
            nonce,
            enabled,
            shield_paused,
            transfer_paused,
            unshield_paused,
        }
        .encode();
        self.submit_signed_payload_inner(
            sender_idcom_hex,
            hex::encode(&payload),
            credential_hex,
            pubkey_hex,
            domain_chain_id,
            domain_slot,
            None,
        )
        .map(|tx_hash| serde_json::json!({ "tx_hash": tx_hash, "status": "submitted" }))
        .map_err(Into::into)
    }

    fn admit_private_asset(
        &self,
        sender_idcom_hex: String,
        asset_id_hex: String,
        admitted: bool,
        nonce: u64,
        credential_hex: String,
        pubkey_hex: String,
        domain_chain_id: u32,
        domain_slot: u32,
    ) -> RpcResult<serde_json::Value> {
        use ace_engine::executor::TransactionOp;

        let bytes = hex::decode(asset_id_hex.trim())
            .map_err(|e| RpcError::InvalidParameter(format!("invalid asset_id_hex: {e}")))?;
        let asset: [u8; 32] = bytes
            .try_into()
            .map_err(|_| RpcError::InvalidParameter("asset_id must be 32 bytes".into()))?;
        let payload = TransactionOp::PrivateNoteAdmitAsset {
            nonce,
            asset,
            admitted,
        }
        .encode();
        self.submit_signed_payload_inner(
            sender_idcom_hex,
            hex::encode(&payload),
            credential_hex,
            pubkey_hex,
            domain_chain_id,
            domain_slot,
            None,
        )
        .map(|tx_hash| serde_json::json!({ "tx_hash": tx_hash, "status": "submitted" }))
        .map_err(Into::into)
    }

    fn schedule_private_note_vk(
        &self,
        sender_idcom_hex: String,
        circuit_id_hex: String,
        activation_slot: u64,
        nonce: u64,
        credential_hex: String,
        pubkey_hex: String,
        domain_chain_id: u32,
        domain_slot: u32,
    ) -> RpcResult<serde_json::Value> {
        use ace_engine::executor::TransactionOp;

        let bytes = hex::decode(circuit_id_hex.trim().trim_start_matches("0x"))
            .map_err(|e| RpcError::InvalidParameter(format!("invalid circuit_id_hex: {e}")))?;
        let circuit_id: [u8; 32] = bytes
            .try_into()
            .map_err(|_| RpcError::InvalidParameter("circuit_id must be 32 bytes".into()))?;
        let payload = TransactionOp::PrivateNoteScheduleVkRotation {
            nonce,
            circuit_id,
            activation_slot,
        }
        .encode();
        self.submit_signed_payload_inner(
            sender_idcom_hex,
            hex::encode(&payload),
            credential_hex,
            pubkey_hex,
            domain_chain_id,
            domain_slot,
            None,
        )
        .map(|tx_hash| {
            serde_json::json!({
                "tx_hash": tx_hash,
                "status": "submitted",
                "circuit_id_hex": hex::encode(circuit_id),
                "activation_slot": activation_slot,
            })
        })
        .map_err(Into::into)
    }

    fn submit_signed_transfer(
        &self,
        sender_idcom_hex: String,
        payload_hex: String,
        credential_hex: String,
        pubkey_hex: String,
        domain_chain_id: u32,
        domain_slot: u32,
        context_tag_hex: Option<String>,
    ) -> RpcResult<String> {
        self.submit_signed_payload_inner(
            sender_idcom_hex,
            payload_hex,
            credential_hex,
            pubkey_hex,
            domain_chain_id,
            domain_slot,
            context_tag_hex,
        )
    }

    fn submit_signed_payload(
        &self,
        sender_idcom_hex: String,
        payload_hex: String,
        credential_hex: String,
        pubkey_hex: String,
        domain_chain_id: u32,
        domain_slot: u32,
        context_tag_hex: Option<String>,
    ) -> RpcResult<String> {
        self.submit_signed_payload_inner(
            sender_idcom_hex,
            payload_hex,
            credential_hex,
            pubkey_hex,
            domain_chain_id,
            domain_slot,
            context_tag_hex,
        )
    }

    fn build_token_create(
        &self,
        seed_hex: String,
        decimals: u8,
        issuer_idcom_hex: String,
    ) -> RpcResult<serde_json::Value> {
        let seed = parse_hex32(&seed_hex, "seed")?;
        let issuer = parse_id_com(&issuer_idcom_hex)?.0;
        let (mint_id, payload) =
            ace_n_vm::svm::programs::build_create_mint_payload(&issuer, &seed, decimals);
        Ok(serde_json::json!({
            "payload_hex": hex::encode(payload),
            "mint_id_hex": hex::encode(mint_id),
        }))
    }

    fn build_token_mint(
        &self,
        mint_id_hex: String,
        owner_idcom_hex: String,
        amount: u64,
    ) -> RpcResult<serde_json::Value> {
        let mint_id = parse_hex32(&mint_id_hex, "mint_id")?;
        let owner = parse_id_com(&owner_idcom_hex)?.0;
        let payload = ace_n_vm::svm::programs::build_mint_to_payload(&mint_id, &owner, amount);
        Ok(serde_json::json!({
            "payload_hex": hex::encode(payload),
        }))
    }

    fn build_token_set_authority(
        &self,
        mint_id_hex: String,
        new_authority_hex: Option<String>,
    ) -> RpcResult<serde_json::Value> {
        let mint_id = parse_hex32(&mint_id_hex, "mint_id")?;
        let new_authority = match new_authority_hex {
            Some(h) => parse_id_com(&h)?.0,
            None => ace_n_vm::token_runtime::RENOUNCED_AUTHORITY,
        };
        let payload =
            ace_n_vm::svm::programs::build_set_authority_payload(&mint_id, &new_authority);
        Ok(serde_json::json!({
            "payload_hex": hex::encode(payload),
            "renounced": new_authority == ace_n_vm::token_runtime::RENOUNCED_AUTHORITY,
        }))
    }

    fn build_token_set_metadata(
        &self,
        mint_id_hex: String,
        update_authority_hex: String,
        symbol: String,
        name: String,
        uri: String,
    ) -> RpcResult<serde_json::Value> {
        let mint_id = parse_hex32(&mint_id_hex, "mint_id")?;
        let update_authority = parse_id_com(&update_authority_hex)?.0;
        validate_token_metadata_input(&symbol, &name, &uri)?;
        let payload = ace_n_vm::svm::programs::build_set_metadata_payload(
            &mint_id,
            &update_authority,
            &symbol,
            &name,
            &uri,
        );
        Ok(serde_json::json!({
            "payload_hex": hex::encode(payload),
            "verified": false,
        }))
    }

    fn build_register_kem_key(
        &self,
        nonce: u64,
        validator_idcom_hex: String,
        period: u64,
        ek_hex: String,
        signature_hex: String,
    ) -> RpcResult<serde_json::Value> {
        let registration = register_kem_key_from_parts(
            &validator_idcom_hex,
            period,
            &ek_hex,
            &signature_hex,
        )?;
        let payload = ace_engine::executor::TransactionOp::RegisterKemKey { nonce, registration }.encode();
        Ok(serde_json::json!({ "payload_hex": hex::encode(payload) }))
    }

    fn build_token_set_verified(
        &self,
        mint_id_hex: String,
        verified: bool,
    ) -> RpcResult<serde_json::Value> {
        let mint_id = parse_hex32(&mint_id_hex, "mint_id")?;
        let payload = ace_n_vm::svm::programs::build_set_verified_payload(&mint_id, verified);
        Ok(serde_json::json!({
            "payload_hex": hex::encode(payload),
            "verified": verified,
        }))
    }

    fn build_nft_create_collection(
        &self,
        collection_id_hex: String,
        seed_hex: String,
        flags: u16,
        name: String,
        symbol: String,
        base_uri: String,
    ) -> RpcResult<serde_json::Value> {
        let collection_id = parse_hex32(&collection_id_hex, "collection_id")?;
        let seed = parse_hex32(&seed_hex, "seed")?;
        if name.len() > nft_runtime::MAX_NAME_LEN
            || symbol.len() > nft_runtime::MAX_SYMBOL_LEN
            || base_uri.len() > nft_runtime::MAX_BASE_URI_LEN
        {
            return Err(
                RpcError::InvalidParameter("nft collection metadata too long".into()).into(),
            );
        }
        let payload = ace_n_vm::svm::programs::build_nft_create_collection_payload(
            &collection_id,
            &seed,
            nft_runtime::STANDARD_UNIQUE721,
            flags,
            &name,
            &symbol,
            &base_uri,
        );
        let storage_fee =
            ace_n_vm::svm::programs::native_storage_surcharge_fee_for_payload(&payload);
        Ok(serde_json::json!({
            "storage_fee": storage_fee,
            "payload_hex": hex::encode(payload),
            "collection_id_hex": hex::encode(collection_id),
            "standard": nft_runtime::STANDARD_UNIQUE721,
        }))
    }

    fn build_nft_mint_unique(
        &self,
        collection_id_hex: String,
        to_idcom_hex: String,
        item_flags: u8,
        uri: String,
        content_commitment_hex: String,
        kind: String,
    ) -> RpcResult<serde_json::Value> {
        let collection_id = parse_hex32(&collection_id_hex, "collection_id")?;
        let to_idcom = parse_id_com(&to_idcom_hex)?.0;
        let commitment = parse_hex32(&content_commitment_hex, "content_commitment")?;
        if uri.len() > nft_runtime::MAX_ITEM_URI_LEN || kind.len() > nft_runtime::MAX_KIND_LEN {
            return Err(RpcError::InvalidParameter("nft mint uri/kind too long".into()).into());
        }
        let payload = ace_n_vm::svm::programs::build_nft_mint_unique_payload(
            &collection_id,
            &to_idcom,
            item_flags,
            &uri,
            &commitment,
            &kind,
        );
        let storage_fee =
            ace_n_vm::svm::programs::native_storage_surcharge_fee_for_payload(&payload);
        Ok(serde_json::json!({
            "storage_fee": storage_fee,
            "payload_hex": hex::encode(payload),
        }))
    }

    fn build_nft_mint_unique_encrypted(
        &self,
        collection_id_hex: String,
        to_idcom_hex: String,
        item_flags: u8,
        uri: String,
        content_commitment_hex: String,
        commitment_binds: u8,
        kind: String,
        envelope_hex: String,
    ) -> RpcResult<serde_json::Value> {
        let collection_id = parse_hex32(&collection_id_hex, "collection_id")?;
        let to_idcom = parse_id_com(&to_idcom_hex)?.0;
        let commitment = parse_hex32(&content_commitment_hex, "content_commitment")?;
        let envelope = parse_hex_bytes_limited(
            &envelope_hex,
            "envelope",
            nft_runtime::MAX_ONCHAIN_ENVELOPE_BYTES,
        )?;
        if uri.len() > nft_runtime::MAX_ITEM_URI_LEN || kind.len() > nft_runtime::MAX_KIND_LEN {
            return Err(RpcError::InvalidParameter("nft mint uri/kind too long".into()).into());
        }
        if commitment_binds != nft_runtime::COMMITMENT_BINDS_PLAINTEXT
            && commitment_binds != nft_runtime::COMMITMENT_BINDS_ENVELOPE
        {
            return Err(RpcError::InvalidParameter("invalid commitment_binds".into()).into());
        }
        let payload = ace_n_vm::svm::programs::build_nft_mint_unique_encrypted_payload(
            &collection_id,
            &to_idcom,
            item_flags,
            &uri,
            &commitment,
            commitment_binds,
            &kind,
            &envelope,
        );
        let storage_fee =
            ace_n_vm::svm::programs::native_storage_surcharge_fee_for_payload(&payload);
        Ok(serde_json::json!({
            "payload_hex": hex::encode(payload),
            "encryption": "acegf-hybrid-kem-v3",
            "envelope_len": envelope.len(),
            "storage_fee": storage_fee,
            "max_onchain_envelope_bytes": nft_runtime::MAX_ONCHAIN_ENVELOPE_BYTES,
        }))
    }

    fn build_nft_mint_unique_vadar_sa2(
        &self,
        collection_id_hex: String,
        to_idcom_hex: String,
        item_flags: u8,
        uri: String,
        content_commitment_hex: String,
        kind: String,
        envelope_hex: String,
    ) -> RpcResult<serde_json::Value> {
        let collection_id = parse_hex32(&collection_id_hex, "collection_id")?;
        let to_idcom = parse_id_com(&to_idcom_hex)?.0;
        let commitment = parse_hex32(&content_commitment_hex, "content_commitment")?;
        let envelope = parse_hex_bytes_limited(
            &envelope_hex,
            "envelope",
            nft_runtime::MAX_VADAR_SA2_ENVELOPE_BYTES,
        )?;
        if uri.len() > nft_runtime::MAX_ITEM_URI_LEN || kind.len() > nft_runtime::MAX_KIND_LEN {
            return Err(RpcError::InvalidParameter("nft mint uri/kind too long".into()).into());
        }
        let payload = ace_n_vm::svm::programs::build_nft_mint_unique_vadar_sa2_payload(
            &collection_id,
            &to_idcom,
            item_flags,
            &uri,
            &commitment,
            &kind,
            &envelope,
        );
        let storage_fee =
            ace_n_vm::svm::programs::native_storage_surcharge_fee_for_payload(&payload);
        Ok(serde_json::json!({
            "payload_hex": hex::encode(payload),
            "encryption": "vadar-sa2",
            "envelope_len": envelope.len(),
            "storage_fee": storage_fee,
            "max_onchain_envelope_bytes": nft_runtime::MAX_VADAR_SA2_ENVELOPE_BYTES,
        }))
    }

    fn build_nft_transfer(
        &self,
        collection_id_hex: String,
        to_idcom_hex: String,
        token_id: String,
    ) -> RpcResult<serde_json::Value> {
        let collection_id = parse_hex32(&collection_id_hex, "collection_id")?;
        let to_idcom = parse_id_com(&to_idcom_hex)?.0;
        let token_id = parse_u128_decimal(&token_id, "token_id")?;
        let payload = ace_n_vm::svm::programs::build_nft_transfer_payload(
            &collection_id,
            &to_idcom,
            token_id,
        );
        Ok(serde_json::json!({
            "payload_hex": hex::encode(payload),
        }))
    }

    fn build_nft_burn(
        &self,
        collection_id_hex: String,
        token_id: String,
    ) -> RpcResult<serde_json::Value> {
        let collection_id = parse_hex32(&collection_id_hex, "collection_id")?;
        let token_id = parse_u128_decimal(&token_id, "token_id")?;
        let state = self.shared.state.read();
        let cleared = nft_runtime::stored_envelope_len(
            state.default_shard(),
            &collection_id,
            token_id,
        );
        let payload = ace_n_vm::svm::programs::build_nft_burn_payload(
            &collection_id,
            token_id,
            cleared as u32,
        );
        let storage_fee =
            ace_n_vm::svm::programs::native_storage_surcharge_fee_for_payload(&payload);
        Ok(serde_json::json!({
            "payload_hex": hex::encode(payload),
            "storage_fee": storage_fee,
        }))
    }

    fn build_graph_register_schema(
        &self,
        namespace: String,
        name: String,
        schema_version: u32,
        definition: String,
        validator_id_hex: String,
    ) -> RpcResult<serde_json::Value> {
        if namespace.trim().is_empty() || name.trim().is_empty() || schema_version == 0 {
            return Err(RpcError::InvalidParameter(
                "namespace, name and a non-zero schema_version are required".into(),
            )
            .into());
        }
        if definition.is_empty()
            || definition.len() > ace_n_vm::graph::MAX_SCHEMA_DEFINITION_BYTES
        {
            return Err(RpcError::InvalidParameter(format!(
                "schema definition must be 1..={} bytes",
                ace_n_vm::graph::MAX_SCHEMA_DEFINITION_BYTES
            ))
            .into());
        }
        let validator_id = if validator_id_hex.trim().is_empty() {
            [0u8; 32]
        } else {
            parse_hex32(&validator_id_hex, "validator_id")?
        };
        let (schema_id, payload) = ace_n_vm::graph::build_register_schema_payload(
            namespace.trim(),
            name.trim(),
            schema_version,
            &definition,
            &validator_id,
        );
        let storage_fee =
            ace_n_vm::svm::programs::native_storage_surcharge_fee_for_payload(&payload);
        Ok(serde_json::json!({
            "storage_fee": storage_fee,
            "payload_hex": hex::encode(payload),
            "schema_id_hex": hex::encode(schema_id),
        }))
    }

    fn build_graph_create_document(
        &self,
        issuer_idcom_hex: String,
        schema_id_hex: String,
        subject_idcom_hex: String,
        doc_type: String,
        legal_id: String,
        doc_number: String,
        currency: String,
        face_amount: String,
        financing_base: String,
        issued_at: u64,
        due_at: u64,
        payload_hash_hex: String,
        payload_uri: String,
    ) -> RpcResult<serde_json::Value> {
        let issuer = parse_id_com(&issuer_idcom_hex)?.0;
        let subject = parse_id_com(&subject_idcom_hex)?.0;
        let schema_id = parse_hex32(&schema_id_hex, "schema_id")?;
        let face_amount = parse_u128_decimal(&face_amount, "face_amount")?;
        let financing_base = parse_u128_decimal(&financing_base, "financing_base")?;
        if financing_base > face_amount {
            return Err(RpcError::InvalidParameter(
                "financing_base exceeds face_amount".into(),
            )
            .into());
        }
        if due_at != 0 && due_at < issued_at {
            return Err(RpcError::InvalidParameter("due_at precedes issued_at".into()).into());
        }
        let payload_hash = parse_hex32(&payload_hash_hex, "payload_hash")?;
        let (schema_version, schema_hash, schema_name) = {
            let state = self.shared.state.read();
            let schema = ace_n_vm::graph::get_schema(state.default_shard(), &schema_id)
                .ok_or_else(|| RpcError::InvalidParameter("unknown graph schema".into()))?;
            (schema.schema_version, schema.schema_hash, schema.name)
        };
        let (doc_id, payload) = ace_n_vm::graph::build_create_document_payload(
            &schema_id,
            schema_version,
            &schema_hash,
            &issuer,
            &subject,
            &doc_type,
            &legal_id,
            &doc_number,
            &currency,
            face_amount,
            financing_base,
            issued_at,
            due_at,
            &payload_hash,
            &payload_uri,
        );
        let storage_fee =
            ace_n_vm::svm::programs::native_storage_surcharge_fee_for_payload(&payload);
        Ok(serde_json::json!({
            "storage_fee": storage_fee,
            "payload_hex": hex::encode(payload),
            "doc_id_hex": hex::encode(doc_id),
            "schema_id_hex": hex::encode(schema_id),
            "schema_name": schema_name,
            "schema_version": schema_version,
            "schema_hash": hex::encode(schema_hash),
        }))
    }

    fn build_graph_update_document_status(
        &self,
        doc_id_hex: String,
        new_status: u8,
        reason_hash_hex: String,
    ) -> RpcResult<serde_json::Value> {
        if new_status > ace_n_vm::graph::DOC_STATUS_VOIDED {
            return Err(RpcError::InvalidParameter("unknown document status".into()).into());
        }
        let doc_id = parse_hex32(&doc_id_hex, "doc_id")?;
        let reason_hash = parse_optional_hex32(&reason_hash_hex, "reason_hash")?;
        let payload = ace_n_vm::graph::build_update_document_status_payload(
            &doc_id,
            new_status,
            &reason_hash,
        );
        Ok(serde_json::json!({
            "payload_hex": hex::encode(payload),
            "doc_id_hex": hex::encode(doc_id),
        }))
    }

    fn build_graph_create_edge(
        &self,
        parent_id_hex: String,
        child_id_hex: String,
        relation_namespace: String,
        relation_name: String,
        relation_version: u32,
        schema_id_hex: String,
        amount: String,
        currency: String,
        payload_hash_hex: String,
        salt_hex: String,
    ) -> RpcResult<serde_json::Value> {
        let parent = parse_hex32(&parent_id_hex, "parent")?;
        let child = parse_hex32(&child_id_hex, "child")?;
        if parent == child {
            return Err(RpcError::InvalidParameter(
                "an edge cannot point a document at itself".into(),
            )
            .into());
        }
        let amount = parse_u128_decimal(&amount, "amount")?;
        if amount != 0 {
            return Err(RpcError::InvalidParameter(
                "CreateEdge cannot carry an amount; use Pledge or ApplyCredit".into(),
            )
            .into());
        }
        let payload_hash = parse_hex32(&payload_hash_hex, "payload_hash")?;
        let salt = parse_hex32(&salt_hex, "salt")?;
        let relation = ace_n_vm::graph::relation_id(
            relation_namespace.trim(),
            relation_name.trim(),
            relation_version,
        );
        let pledge = ace_n_vm::graph::relation_id(
            ace_n_vm::graph::REL_FINANCE_PLEDGE.0,
            ace_n_vm::graph::REL_FINANCE_PLEDGE.1,
            ace_n_vm::graph::REL_FINANCE_PLEDGE.2,
        );
        let credit = ace_n_vm::graph::relation_id(
            ace_n_vm::graph::REL_INVOICE_CREDIT_NOTE.0,
            ace_n_vm::graph::REL_INVOICE_CREDIT_NOTE.1,
            ace_n_vm::graph::REL_INVOICE_CREDIT_NOTE.2,
        );
        if relation == pledge || relation == credit {
            return Err(RpcError::InvalidParameter(
                "managed relation: use ace_buildGraphPledge or ace_buildGraphApplyCredit".into(),
            )
            .into());
        }
        let schema_id = parse_hex32(&schema_id_hex, "schema_id")?;
        let (schema_version, schema_hash) = {
            let state = self.shared.state.read();
            let schema = ace_n_vm::graph::get_schema(state.default_shard(), &schema_id)
                .ok_or_else(|| RpcError::InvalidParameter("unknown graph schema".into()))?;
            (schema.schema_version, schema.schema_hash)
        };
        let (edge_id, payload) = ace_n_vm::graph::build_create_edge_payload(
            &parent,
            &child,
            &relation,
            relation_namespace.trim(),
            relation_name.trim(),
            relation_version,
            &schema_id,
            schema_version,
            &schema_hash,
            amount,
            &currency,
            &payload_hash,
            &salt,
        );
        let storage_fee =
            ace_n_vm::svm::programs::native_storage_surcharge_fee_for_payload(&payload);
        Ok(serde_json::json!({
            "storage_fee": storage_fee,
            "payload_hex": hex::encode(payload),
            "edge_id_hex": hex::encode(edge_id),
            "relation_id_hex": hex::encode(relation),
        }))
    }

    fn build_graph_revoke_edge(
        &self,
        edge_id_hex: String,
        reason_hash_hex: String,
    ) -> RpcResult<serde_json::Value> {
        let edge_id = parse_hex32(&edge_id_hex, "edge_id")?;
        let reason_hash = parse_optional_hex32(&reason_hash_hex, "reason_hash")?;
        let payload =
            ace_n_vm::graph::build_revoke_edge_payload(&edge_id, &reason_hash);
        Ok(serde_json::json!({
            "payload_hex": hex::encode(payload),
            "edge_id_hex": hex::encode(edge_id),
        }))
    }

    fn build_graph_pledge(
        &self,
        doc_id_hex: String,
        financing_doc_id_hex: String,
        amount: String,
        currency: String,
        salt_hex: String,
    ) -> RpcResult<serde_json::Value> {
        let doc_id = parse_hex32(&doc_id_hex, "doc_id")?;
        let financing_doc_id = parse_hex32(&financing_doc_id_hex, "financing_doc_id")?;
        if doc_id == financing_doc_id {
            return Err(RpcError::InvalidParameter(
                "a pledge must point at a separate financing document".into(),
            )
            .into());
        }
        let amount = parse_u128_decimal(&amount, "amount")?;
        let salt = parse_hex32(&salt_hex, "salt")?;
        let (edge_id, payload) = ace_n_vm::graph::build_pledge_payload(
            &doc_id,
            &financing_doc_id,
            amount,
            &currency,
            &salt,
        );
        let storage_fee =
            ace_n_vm::svm::programs::native_storage_surcharge_fee_for_payload(&payload);
        Ok(serde_json::json!({
            "storage_fee": storage_fee,
            "payload_hex": hex::encode(payload),
            "edge_id_hex": hex::encode(edge_id),
        }))
    }

    fn build_graph_release_pledge(
        &self,
        doc_id_hex: String,
        edge_id_hex: String,
    ) -> RpcResult<serde_json::Value> {
        let doc_id = parse_hex32(&doc_id_hex, "doc_id")?;
        let edge_id = parse_hex32(&edge_id_hex, "edge_id")?;
        let payload = ace_n_vm::graph::build_release_pledge_payload(&doc_id, &edge_id);
        Ok(serde_json::json!({
            "payload_hex": hex::encode(payload),
            "doc_id_hex": hex::encode(doc_id),
            "edge_id_hex": hex::encode(edge_id),
        }))
    }

    fn build_graph_apply_credit(
        &self,
        invoice_id_hex: String,
        credit_id_hex: String,
        amount: String,
        currency: String,
        salt_hex: String,
    ) -> RpcResult<serde_json::Value> {
        let invoice_id = parse_hex32(&invoice_id_hex, "invoice_id")?;
        let credit_id = parse_hex32(&credit_id_hex, "credit_id")?;
        if invoice_id == credit_id {
            return Err(RpcError::InvalidParameter(
                "a credit note must be a separate document".into(),
            )
            .into());
        }
        let amount = parse_u128_decimal(&amount, "amount")?;
        let salt = parse_hex32(&salt_hex, "salt")?;
        let (edge_id, payload) = ace_n_vm::graph::build_apply_credit_payload(
            &invoice_id,
            &credit_id,
            amount,
            &currency,
            &salt,
        );
        let storage_fee =
            ace_n_vm::svm::programs::native_storage_surcharge_fee_for_payload(&payload);
        Ok(serde_json::json!({
            "storage_fee": storage_fee,
            "payload_hex": hex::encode(payload),
            "edge_id_hex": hex::encode(edge_id),
        }))
    }

    fn put_contact_handoff(
        &self,
        ciphertext_hex: String,
        content_type: Option<String>,
        ttl_secs: Option<u64>,
    ) -> RpcResult<serde_json::Value> {
        let ciphertext = parse_hex_bytes_limited(&ciphertext_hex, "ciphertext", 256 * 1024)?;
        let content_type = content_type
            .unwrap_or_else(|| "contact".into())
            .trim()
            .to_ascii_lowercase();
        let (token, expires_unix) =
            crate::contact_handoff::put_handoff(ciphertext, content_type.clone(), ttl_secs)
                .map_err(|e| RpcError::InvalidParameter(e))?;
        Ok(serde_json::json!({
            "token": token,
            "expires_unix": expires_unix,
            "content_type": content_type,
        }))
    }

    fn take_contact_handoff(&self, token: String) -> RpcResult<serde_json::Value> {
        let (ciphertext, content_type) = crate::contact_handoff::take_handoff(&token)
            .map_err(|e| RpcError::InvalidParameter(e))?;
        Ok(serde_json::json!({
            "ciphertext_hex": hex::encode(ciphertext),
            "content_type": content_type,
        }))
    }

    fn submit_zk_transfer(
        &self,
        idcom_hex: String,
        payload_hex: String,
        proof_hex: String,
        target_hex: String,
        rp_com_hex: String,
        nonce: u64,
        domain_chain_id: u32,
        domain_slot: u32,
    ) -> RpcResult<String> {
        self.submit_zk_transfer_inner(
            idcom_hex,
            payload_hex,
            proof_hex,
            target_hex,
            rp_com_hex,
            nonce,
            domain_chain_id,
            domain_slot,
        )
    }

    fn submit_zk_batch(
        &self,
        proof_hex: String,
        transfers: Vec<ZkBatchTransferItem>,
    ) -> RpcResult<Vec<String>> {
        if transfers.is_empty() {
            return Err(RpcError::InvalidParameter(
                "zk batch must contain at least one transfer".into(),
            )
            .into());
        }
        let max = ace_runtime::crypto::zk_auth::MAX_ZK_AUTH_BATCH_TXS;
        if transfers.len() > max {
            return Err(RpcError::InvalidParameter(format!(
                "zk batch exceeds maximum of {max} transfers"
            ))
            .into());
        }
        let mut hashes = Vec::with_capacity(transfers.len());
        for item in transfers {
            let hash = self.submit_zk_transfer_inner(
                item.idcom_hex,
                item.payload_hex,
                proof_hex.clone(),
                item.target_hex,
                item.rp_com_hex,
                item.nonce,
                item.domain_chain_id,
                item.domain_slot,
            )?;
            hashes.push(hash);
        }
        Ok(hashes)
    }
}

fn parse_deposit_id_hex(deposit_id_hex: &str) -> RpcResult<[u8; 32]> {
    let bytes = hex::decode(deposit_id_hex.strip_prefix("0x").unwrap_or(deposit_id_hex))
        .map_err(|e| RpcError::InvalidParameter(format!("invalid deposit id hex: {e}")))?;
    Ok(bytes.try_into().map_err(|bytes: Vec<u8>| {
        RpcError::InvalidParameter(format!("deposit id must be 32 bytes, got {}", bytes.len()))
    })?)
}

fn parse_optional_root_hex(value: Option<&str>) -> RpcResult<Option<[u8; 32]>> {
    let Some(value) = value.filter(|v| !v.is_empty()) else {
        return Ok(None);
    };
    let bytes = hex::decode(value.strip_prefix("0x").unwrap_or(value))
        .map_err(|e| RpcError::InvalidParameter(format!("invalid deposits root hex: {e}")))?;
    let root: [u8; 32] = bytes.try_into().map_err(|bytes: Vec<u8>| {
        RpcError::InvalidParameter(format!(
            "deposits root must be 32 bytes, got {}",
            bytes.len()
        ))
    })?;
    Ok(Some(root))
}

struct PhaseBProofPermit;

impl Drop for PhaseBProofPermit {
    fn drop(&mut self) {
        PHASE_B_PROOFS_IN_FLIGHT.fetch_sub(1, std::sync::atomic::Ordering::Release);
    }
}

static PHASE_B_PROOFS_IN_FLIGHT: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);
const MAX_PHASE_B_PROOFS_IN_FLIGHT: usize = 4;

fn acquire_phase_b_proof_permit() -> RpcResult<PhaseBProofPermit> {
    PHASE_B_PROOFS_IN_FLIGHT
        .fetch_update(
            std::sync::atomic::Ordering::AcqRel,
            std::sync::atomic::Ordering::Acquire,
            |current| (current < MAX_PHASE_B_PROOFS_IN_FLIGHT).then_some(current + 1),
        )
        .map_err(|_| RpcError::ServerError("Phase B proof service is busy".into()))?;
    Ok(PhaseBProofPermit)
}

impl<B: BlockStore + Send + Sync + 'static> AceRpcImpl<B> {
    fn phase_b_deposit_mint_proof(
        &self,
        deposit_id: [u8; 32],
        requested_root: Option<[u8; 32]>,
        exclusion: bool,
        requested_destination: Option<&str>,
        height: Option<u64>,
    ) -> RpcResult<Option<ace_defi::PhaseBDepositMintProof>> {
        let state = self.shared.state.read().default_shard().clone();
        let (destination, domain) = match requested_destination {
            Some(name) => (name.to_owned(), self.phase_b_destination_domain(name)?),
            None => match ace_defi::deposit_proof_destination(&state, deposit_id, requested_root) {
                Some(pair) => pair,
                None => return Ok(None),
            },
        };
        let statement = self.phase_b_statement(
            &destination,
            domain,
            "",
            height,
        )?;
        if statement.finality != "Hard" {
            return Err(RpcError::InvalidParameter("a hard-final deposit checkpoint is required".into()).into());
        }
        let checkpoint_root = parse_optional_root_hex(Some(&statement.deposits_root))?
            .ok_or_else(|| RpcError::ServerError("missing deposits root".into()))?;
        if requested_root.is_some_and(|requested| requested != checkpoint_root) {
            return Err(RpcError::InvalidParameter(
                "requested deposits root does not match the selected hard-final checkpoint".into(),
            )
            .into());
        }
        let checkpoint_deposit = if exclusion {
            ace_defi::phase_b_accumulator::deposit_exclusion_proof_for_destination(
                &state,
                deposit_id,
                &destination,
                checkpoint_root,
            )
        } else {
            ace_defi::phase_b_deposit_proof_at(&state, deposit_id, checkpoint_root)
        }
        .map_err(|e| RpcError::ServerError(e.to_string()))?;
        let Some(deposit) = checkpoint_deposit else {
            return Ok(None);
        };
        if deposit.destination != statement.destination
            || deposit.destination_domain != statement.destination_domain
            || deposit.deposits_root != statement.deposits_root
        {
            return Err(RpcError::ServerError(
                "Phase B deposit proof does not match the hard-final statement".into(),
            )
            .into());
        }
        Ok(Some(ace_defi::PhaseBDepositMintProof {
            statement,
            deposit,
        }))
    }

    /// Pair the canonical roots with the most recent hard-final checkpoint.
    fn phase_b_destination_domain(&self, destination: &str) -> RpcResult<[u8; 32]> {
        if let Some(domain) = ace_defi::destination_domain_by_name(destination) {
            return Ok(domain);
        }
        let state = self.shared.state.read();
        let dynamic = ace_defi::phase_b_dynamic_destinations(state.default_shard())
            .map_err(|e| RpcError::ServerError(e.to_string()))?;
        let domain = dynamic
            .iter()
            .find(|registered| registered.name == destination)
            .map(|registered| registered.domain)
            .ok_or_else(|| {
                RpcError::ServerError(format!("unknown destination chain {destination}"))
            })?;
        Ok(domain)
    }

    fn phase_b_statement(
        &self,
        destination: &str,
        domain: [u8; 32],
        _withdrawals_root: &str,
        height: Option<u64>,
    ) -> RpcResult<ace_defi::PhaseBEgressStatement> {
        let store = self.shared.block_store.read();
        let height = match height {
            Some(height) => height,
            None => phase_b_hard_final_attest_height(&*store)?,
        };
        let checkpoint = store.get_phase_b_withdrawals_checkpoint(height).ok_or_else(|| {
            RpcError::ServerError(format!(
                "ACE hard-final block {height} has no Phase B checkpoint"
            ))
        })?;
        let checkpoint_root = store.get_phase_b_withdrawals_root_at(&domain, height).ok_or_else(|| {
            RpcError::ServerError(format!(
                "ACE hard-final block {height} has no Phase B root for {destination}"
            ))
        })?;
        let leaf_count = store.get_phase_b_withdrawals_leaf_count_at(&domain, height).ok_or_else(|| {
            RpcError::ServerError(format!(
                "ACE hard-final block {height} has no Phase B leaf count for {destination}"
            ))
        })?;
        let (deposits_root, deposit_leaf_count) = store
            .get_phase_b_deposits_root_at(&domain, height)
            .zip(store.get_phase_b_deposits_leaf_count_at(&domain, height))
            .map(|(root, count)| (format!("0x{}", hex::encode(root)), count))
            .unwrap_or_else(|| (String::new(), 0));
        let block = store
            .get_block_by_slot(height)
            .ok_or_else(|| RpcError::ServerError(format!("ACE block {height} is unavailable")))?;
        let block_hash = block.hash();
        if checkpoint.block_hash != block_hash || checkpoint.state_root != block.header.state_root {
            return Err(RpcError::ServerError(format!("Phase B checkpoint does not match ACE block {height}")).into());
        }
        let finality = store
            .get_finality_state(height)
            .map(|state| format!("{state:?}"))
            .unwrap_or_else(|| "unknown".to_string());

        Ok(ace_defi::PhaseBEgressStatement {
            ace_chain_id: u64::from(self.shared.chain_id),
            destination: destination.to_string(),
            destination_domain: format!("0x{}", hex::encode(domain)),
            height,
            block_hash: format!("0x{}", hex::encode(block_hash)),
            state_root: format!("0x{}", hex::encode(block.header.state_root)),
            withdrawals_root: format!("0x{}", hex::encode(checkpoint_root)),
            deposits_root,
            deposit_leaf_count,
            leaf_count,
            finality,
        })
    }

    /// Shared implementation for `ace_submitSignedTransfer` and
    /// `ace_submitSignedPayload`.
    ///
    /// Accepts any n-VM opcode (native 0x01–0x0F, EVM 0x10–0x1F,
    /// SVM 0x20–0x2F, BVM 0x30–0x3F, TVM 0x40–0x4F) and any
    /// TaggedSignature algorithm (Ed25519, Secp256k1, ML-DSA-44).
    ///
    /// This is the PQC-Shielded Cross-VM Execution path: a user can sign an
    /// EVM contract call with ML-DSA-44 and submit it here.  The authorization
    /// layer verifies the post-quantum signature; the execution layer routes
    /// the already-authenticated sender identity to the target VM engine.
    pub(crate) fn submit_signed_payload_inner(
        &self,
        sender_idcom_hex: String,
        payload_hex: String,
        credential_hex: String,
        pubkey_hex: String,
        domain_chain_id: u32,
        domain_slot: u32,
        context_tag_hex: Option<String>,
    ) -> RpcResult<String> {
        use ace_runtime::crypto::sig_algo::{TaggedPubkey, TaggedSignature};
        use ace_runtime::types::attestation::{Attestation, Domain};
        use ace_runtime::types::transaction::Transaction;
        use sha2::{Digest, Sha256};

        // Parse inputs
        let sender_idcom = parse_id_com(&sender_idcom_hex)?.0;

        let payload = hex::decode(&payload_hex)
            .map_err(|e| RpcError::InvalidParameter(format!("invalid payload hex: {e}")))?;

        let credential_bytes = hex::decode(&credential_hex)
            .map_err(|e| RpcError::InvalidParameter(format!("invalid credential hex: {e}")))?;

        let pubkey_bytes = hex::decode(&pubkey_hex)
            .map_err(|e| RpcError::InvalidParameter(format!("invalid pubkey hex: {e}")))?;

        // Parsed for input validation only. The credential is verified against
        // the key the account actually holds on chain, never against a key the
        // caller supplies; `pubkey_hex` stays in the signature for compatibility.
        let _caller_pubkey = match TaggedPubkey::from_wire_bytes(&pubkey_bytes) {
            Ok((pk, _len)) => pk,
            Err(_) => match pubkey_bytes.len() {
                32 => {
                    let mut pk = [0u8; 32];
                    pk.copy_from_slice(&pubkey_bytes);
                    TaggedPubkey::ed25519(pk)
                }
                33 => {
                    let mut pk = [0u8; 33];
                    pk.copy_from_slice(&pubkey_bytes);
                    TaggedPubkey::secp256k1(pk)
                }
                1312 => TaggedPubkey::ml_dsa_44(pubkey_bytes),
                other => {
                    return Err(RpcError::InvalidParameter(format!(
                        "unsupported pubkey length {other}; expected 32 (Ed25519), \
                         33 (Secp256k1), 1312 (ML-DSA-44), or wire-format tagged bytes"
                    ))
                    .into());
                }
            },
        };

        // Build TaggedSignature: try wire format first, fall back to
        // length-based detection.
        let credential = match TaggedSignature::from_wire_bytes(&credential_bytes) {
            Ok((sig, _len)) => sig,
            Err(_) => match credential_bytes.len() {
                64 => {
                    let mut sig = [0u8; 64];
                    sig.copy_from_slice(&credential_bytes);
                    TaggedSignature::ed25519(sig)
                }
                2420 => TaggedSignature::ml_dsa_44(credential_bytes),
                other => {
                    return Err(RpcError::InvalidParameter(format!(
                        "unsupported signature length {other}; expected 64 (Ed25519/Secp256k1), \
                         2420 (ML-DSA-44), or wire-format tagged bytes"
                    ))
                    .into())
                }
            },
        };

        // Compute obj_hash
        let obj_hash = {
            let mut h = Sha256::new();
            h.update(&payload);
            let mut out = [0u8; 32];
            out.copy_from_slice(&h.finalize());
            out
        };

        let domain = Domain::new(domain_chain_id, domain_slot);

        let context_tag = match &context_tag_hex {
            Some(hex_str) => {
                let bytes = hex::decode(hex_str).map_err(|e| {
                    RpcError::InvalidParameter(format!("invalid context_tag hex: {e}"))
                })?;
                if bytes.len() != 16 {
                    return Err(RpcError::InvalidParameter(format!(
                        "context_tag must be 16 bytes, got {}",
                        bytes.len()
                    ))
                    .into());
                }
                let mut tag = [0u8; 16];
                tag.copy_from_slice(&bytes);
                tag
            }
            None => [0u8; 16],
        };

        let tx = Transaction::new(
            payload,
            Attestation {
                obj_hash,
                idcom: sender_idcom,
                domain,
                context_tag,
                credential,
            },
        );

        let tx_hash = hex::encode(tx.tx_hash());

        // Verify credential before submitting.
        let sender_id = ace_model::AccountId::from_bytes(sender_idcom);
        let verified_key = {
            let state = self.shared.state.read();
            if let Some(account) = state.get(&sender_id) {
                let verify_key = match ace_engine::executor::TransactionOp::decode(&tx.payload) {
                    Ok(op) => ace_engine::credential_verify_pubkey(
                        account,
                        sender_id,
                        &op,
                        tx.attestation.credential.algorithm,
                    )
                    .map_err(|_| {
                        RpcError::ServerError(
                            "auth-key update requires ZK-ACE identity proof or an already provisioned account key"
                                .into(),
                        )
                    })?,
                    _ => {
                        let sig_alg = tx.attestation.credential.algorithm;
                        account
                            .auth_key_for_algorithm(sig_alg)
                            .unwrap_or(&account.auth_pubkey)
                            .clone()
                    }
                };
                if !verify_credential_timed(&tx.attestation, &tx.payload, &verify_key) {
                    return Err(
                        RpcError::ServerError("Invalid attestation signature".into()).into(),
                    );
                }
                verify_key
            } else {
                // No on-chain account means no balance. The account is created
                // by being funded; the recipient then installs its first key
                // with a ZK-ACE identity proof (`SetAuthPubkey` + `zk_auth`).
                return Err(RpcError::ServerError(
                    "sender account not found on chain; fund the Poseidon id_com first, then provision its key with ZK-ACE SetAuthPubkey"
                        .into(),
                )
                .into());
            }
        };

        let opcode = tx.payload.first().copied().unwrap_or(0);
        let alg = tx.attestation.credential.algorithm;

        // Submit to mempool — credential already verified above, skip re-verification
        self.shared
            .submit_preverified_to_mempool(tx, Some(verified_key))?;
        tracing::info!(
            sender = sender_idcom_hex.get(..16).unwrap_or(""),
            tx_hash = %tx_hash,
            opcode = format!("0x{opcode:02x}"),
            algorithm = ?alg,
            "Signed payload submitted to mempool"
        );

        Ok(tx_hash)
    }

    /// ZK-ACE submit implementation: verifies the STARK proof and inserts
    /// the transaction as preverified (no re-verify in mempool).
    fn submit_zk_transfer_inner(
        &self,
        idcom_hex: String,
        payload_hex: String,
        proof_hex: String,
        target_hex: String,
        rp_com_hex: String,
        nonce: u64,
        domain_chain_id: u32,
        domain_slot: u32,
    ) -> RpcResult<String> {
        use ace_runtime::crypto::sig_algo::TaggedSignature;
        use ace_runtime::types::attestation::{Attestation, Domain};
        use ace_runtime::types::transaction::{Transaction, ZkAuth};
        use sha2::{Digest, Sha256};

        let idcom = parse_id_com(&idcom_hex)?.0;

        let payload = hex::decode(&payload_hex)
            .map_err(|e| RpcError::InvalidParameter(format!("invalid payload hex: {e}")))?;
        let op = ace_engine::TransactionOp::decode(&payload)
            .map_err(|e| RpcError::InvalidParameter(format!("invalid payload: {e}")))?;
        if !ace_engine::zk_identity_authorizes(&op) {
            return Err(RpcError::InvalidParameter(
                "ZK-ACE authorization is only permitted for Transfer, CreateAccount, SetAuthPubkey, AddAuthKey, and AtomicBatch"
                    .into(),
            )
            .into());
        }

        let proof = hex::decode(&proof_hex)
            .map_err(|e| RpcError::InvalidParameter(format!("invalid proof hex: {e}")))?;

        let target: [u8; 32] = hex::decode(&target_hex)
            .map_err(|e| RpcError::InvalidParameter(format!("invalid target hex: {e}")))?
            .try_into()
            .map_err(|_| RpcError::InvalidParameter("target must be 32 bytes".into()))?;

        let rp_com: [u8; 32] = hex::decode(&rp_com_hex)
            .map_err(|e| RpcError::InvalidParameter(format!("invalid rp_com hex: {e}")))?
            .try_into()
            .map_err(|_| RpcError::InvalidParameter("rp_com must be 32 bytes".into()))?;

        let obj_hash = {
            let mut h = Sha256::new();
            h.update(&payload);
            let mut out = [0u8; 32];
            out.copy_from_slice(&h.finalize());
            out
        };

        let domain = Domain::new(domain_chain_id, domain_slot);

        // Build tx with ZkAuth and an empty credential placeholder.
        // The credential bytes are intentionally empty — ZK proof is the real auth.
        let mut tx = Transaction::new(
            payload,
            Attestation {
                obj_hash,
                idcom,
                domain,
                context_tag: [0u8; 16],
                credential: TaggedSignature::ed25519([0u8; 64]),
            },
        );
        tx.zk_auth = Some(ZkAuth {
            proof,
            target,
            rp_com,
            nonce,
        });

        let tx_hash = hex::encode(tx.tx_hash());

        // Verify the ZK proof before submitting.
        let zk_auth = tx.zk_auth.as_ref().unwrap();
        ace_runtime::crypto::verify_zk_auth(&tx, zk_auth)
            .map_err(|e| RpcError::ServerError(format!("ZK-ACE proof invalid: {e}")))?;

        self.shared.submit_preverified_to_mempool(tx, None)?;
        tracing::info!(
            sender = &idcom_hex[..16.min(idcom_hex.len())],
            tx_hash = %tx_hash,
            nonce,
            "ZK-ACE transfer submitted to mempool"
        );

        Ok(tx_hash)
    }
}

impl<B: BlockStore + Send + Sync + 'static> SolanaRpcServer for AceRpcImpl<B> {
    fn sol_get_latest_blockhash(&self) -> RpcResult<serde_json::Value> {
        let slot = self
            .shared
            .current_slot
            .load(std::sync::atomic::Ordering::Relaxed);
        let blockhash =
            bs58::encode(derive_ace_solana_blockhash(self.shared.chain_id, slot)).into_string();
        Ok(serde_json::json!({
            "context": { "slot": slot },
            "value": {
                "blockhash": blockhash,
                "lastValidBlockHeight": slot + ace_n_vm::raw_solana::SOLANA_RECENT_BLOCKHASH_WINDOW
            }
        }))
    }

    fn sol_send_transaction(
        &self,
        encoded_tx: String,
        config: Option<serde_json::Value>,
    ) -> RpcResult<String> {
        let raw_bytes = decode_solana_rpc_wire_tx(&encoded_tx, config.as_ref())?;
        let (tx, first_signature) = self.build_solana_raw_chain_tx(raw_bytes)?;
        self.submit_transaction_to_mempool(tx)?;
        Ok(bs58::encode(first_signature).into_string())
    }

    fn sol_send_raw_transaction(
        &self,
        encoded_tx: String,
        config: Option<serde_json::Value>,
    ) -> RpcResult<String> {
        self.sol_send_transaction(encoded_tx, config)
    }

    fn sol_get_balance(&self, pubkey: String) -> RpcResult<serde_json::Value> {
        let pubkey = parse_solana_pubkey(&pubkey)?;
        let id = AccountId(legacy_idcom_solana(&pubkey));
        let balance = self
            .shared
            .state
            .read()
            .get(&id)
            .map(|account| account.balance)
            .unwrap_or(0);
        let slot = self
            .shared
            .current_slot
            .load(std::sync::atomic::Ordering::Relaxed);
        Ok(serde_json::json!({
            "context": { "slot": slot },
            "value": balance
        }))
    }

    fn sol_get_account_info(
        &self,
        pubkey: String,
        config: Option<serde_json::Value>,
    ) -> RpcResult<serde_json::Value> {
        let pubkey = parse_solana_pubkey(&pubkey)?;
        let encoding = config
            .as_ref()
            .and_then(|cfg| cfg.get("encoding"))
            .and_then(|v| v.as_str())
            .unwrap_or("base64");
        let slot = self
            .shared
            .current_slot
            .load(std::sync::atomic::Ordering::Relaxed);
        let state = self.shared.state.read();
        let value = build_solana_account_info(&state, &pubkey, encoding)?;
        Ok(serde_json::json!({
            "context": { "slot": slot },
            "value": value
        }))
    }

    fn sol_simulate_transaction(
        &self,
        encoded_tx: String,
        config: Option<serde_json::Value>,
    ) -> RpcResult<serde_json::Value> {
        let raw_bytes = decode_solana_rpc_wire_tx(&encoded_tx, config.as_ref())?;
        let (tx, _sig) = self.build_solana_raw_chain_tx(raw_bytes)?;
        // Simulate on a structurally shared clone so live consensus state is
        // never write-locked or mutated by an unauthenticated call.
        let mut state = self.shared.state.read().default_shard().clone();
        let vm = NVm::with_defaults();
        let slot = self
            .shared
            .current_slot
            .load(std::sync::atomic::Ordering::Relaxed);
        // The VMs read the block height from the state; simulate as if in the block at the current slot.
        state.set_block_storage_rules(self.shared.chain_id, slot);
        let result = vm.execute_transaction(
            &mut state,
            &tx,
            slot,
            crate::eth_rpc::latest_block_time_ms(&self.shared),
        );
        let (err, logs) = match result {
            Ok(receipt) => (
                if receipt.success {
                    serde_json::Value::Null
                } else {
                    serde_json::Value::String(
                        receipt.error.unwrap_or_else(|| "transaction failed".into()),
                    )
                },
                vec![format!(
                    "ACE simulation: success={}, changes={}",
                    receipt.success,
                    receipt.state_changes.len()
                )],
            ),
            Err(err) => (
                serde_json::Value::String(err.to_string()),
                vec![format!("ACE simulation error: {err}")],
            ),
        };
        Ok(serde_json::json!({
            "context": { "slot": slot },
            "value": {
                "err": err,
                "logs": logs,
                "unitsConsumed": 0,
            }
        }))
    }

    fn sol_get_signature_statuses(&self, signatures: Vec<String>) -> RpcResult<serde_json::Value> {
        let slot = self
            .shared
            .current_slot
            .load(std::sync::atomic::Ordering::Relaxed);
        if signatures.len() > MAX_SIGNATURE_STATUS_QUERY {
            return Err(RpcError::InvalidParameter(format!(
                "too many signatures (max {MAX_SIGNATURE_STATUS_QUERY})"
            ))
            .into());
        }
        let mut values = Vec::with_capacity(signatures.len());
        for signature in signatures {
            let sig_bytes = parse_solana_signature(&signature)?;
            values.push(lookup_solana_signature_status(&self.shared, &sig_bytes));
        }
        Ok(serde_json::json!({
            "context": { "slot": slot },
            "value": values
        }))
    }
}

impl<B: BlockStore + Send + Sync + 'static> AceRpcImpl<B> {
    fn submit_transaction_to_mempool(&self, tx: Transaction) -> Result<[u8; 32], RpcError> {
        self.shared.submit_transaction_to_mempool(tx)
    }

    fn submit_transaction_to_mempool_or_existing(
        &self,
        tx: Transaction,
    ) -> Result<[u8; 32], RpcError> {
        self.shared.submit_transaction_to_mempool_or_existing(tx)
    }

    fn simulate_private_note_tx(&self, tx: &Transaction) -> RpcPrivateNoteSimulation {
        let mut checks = RpcPrivateNoteSimulationChecks::default();
        let mut errors = Vec::new();
        let op = match ace_engine::TransactionOp::decode(&tx.payload) {
            Ok(ace_engine::TransactionOp::PrivateNote { op }) => {
                checks.is_private_note = true;
                op
            }
            Ok(_) => {
                errors.push("transaction payload is not OP_PRIVATE_NOTE".into());
                return RpcPrivateNoteSimulation {
                    ok: false,
                    op: "unknown".into(),
                    checks,
                    errors,
                };
            }
            Err(e) => {
                errors.push(format!("failed to decode transaction payload: {e}"));
                return RpcPrivateNoteSimulation {
                    ok: false,
                    op: "unknown".into(),
                    checks,
                    errors,
                };
            }
        };

        checks.proof_shape_valid = op.validate_shape().is_ok();
        if !checks.proof_shape_valid {
            errors.push("private-note proof or envelope shape is invalid".into());
        }

        let state = self.shared.state.read();
        let mut output_commitments = BTreeSet::new();
        // Consensus accepts any anchor still inside the window, so the preflight
        // has to ask the same question. Comparing against the live root would
        // tell a wallet its transaction is doomed whenever anyone else's note
        // landed since it built the proof — which is the normal case, and
        // exactly what the window exists to allow.
        let mut root_current = true;
        let mut nullifiers_unspent = true;
        let mut commitments_unique = true;

        match &op {
            PrivateNoteOp::Shield(shield) => {
                commitments_unique = output_commitments.insert(shield.output.commitment.0)
                    && !state.private_note_commitment_contains(&shield.output.commitment.0);
            }
            PrivateNoteOp::Transfer(transfer)
            | PrivateNoteOp::Settlement(transfer)
            | PrivateNoteOp::Issue(transfer) => {
                for input in &transfer.inputs {
                    if !ace_engine::private_note::is_recognized_note_anchor(
                        state.default_shard(),
                        &input.merkle_root,
                    ) {
                        root_current = false;
                    }
                    if state.private_note_nullifier_contains(&input.nullifier.0) {
                        nullifiers_unspent = false;
                    }
                }
                for output in &transfer.outputs {
                    if !output_commitments.insert(output.commitment.0)
                        || state.private_note_commitment_contains(&output.commitment.0)
                    {
                        commitments_unique = false;
                    }
                }
            }
            PrivateNoteOp::Unshield(unshield) => {
                for input in &unshield.inputs {
                    if !ace_engine::private_note::is_recognized_note_anchor(
                        state.default_shard(),
                        &input.merkle_root,
                    ) {
                        root_current = false;
                    }
                    if state.private_note_nullifier_contains(&input.nullifier.0) {
                        nullifiers_unspent = false;
                    }
                }
                for output in &unshield.outputs {
                    if !output_commitments.insert(output.commitment.0)
                        || state.private_note_commitment_contains(&output.commitment.0)
                    {
                        commitments_unique = false;
                    }
                }
            }
        }

        checks.root_current = root_current;
        checks.nullifiers_unspent = nullifiers_unspent;
        checks.commitments_unique = commitments_unique;

        if !root_current {
            errors.push("private-note input root is not an anchor consensus still accepts".into());
        }
        if !nullifiers_unspent {
            errors.push("one or more private-note nullifiers are already spent".into());
        }
        if !commitments_unique {
            errors
                .push("one or more private-note output commitments already exist or repeat".into());
        }

        RpcPrivateNoteSimulation {
            ok: checks.is_private_note
                && checks.root_current
                && checks.nullifiers_unspent
                && checks.commitments_unique
                && checks.proof_shape_valid,
            op: private_note_op_name(&op).into(),
            checks,
            errors,
        }
    }

    /// Build an ACE Transaction from a raw chain payload with zero-credential attestation.
    ///
    /// Used for EVM/Solana/BTC raw chain transactions where the original chain's
    /// signature is preserved in raw_bytes and the attestation credential is all-zero
    /// (verification happens via raw chain signature recovery in the dispatcher).
    fn build_raw_chain_tx(
        &self,
        payload: &[u8],
        idcom: &[u8; 32],
        current_slot: u32,
        raw_kind: RawChainKind,
        raw_bytes: Vec<u8>,
        context_tag: [u8; 16],
    ) -> Transaction {
        let obj_hash = {
            let mut h = [0u8; 32];
            let digest = sha2::Sha256::digest(payload);
            h.copy_from_slice(&digest);
            h
        };
        let domain = Domain::new(self.shared.chain_id, current_slot);
        let attestation = Attestation {
            obj_hash,
            idcom: *idcom,
            domain,
            context_tag,
            credential: TaggedSignature::ed25519([0u8; 64]),
        };
        Transaction::with_raw_chain(payload.to_vec(), attestation, raw_kind, raw_bytes)
    }

    fn build_solana_raw_chain_tx(
        &self,
        raw_bytes: Vec<u8>,
    ) -> Result<(Transaction, [u8; 64]), RpcError> {
        let current_slot = self
            .shared
            .current_slot
            .load(std::sync::atomic::Ordering::Relaxed);
        let verified = {
            let state = self.shared.state.read();
            verify_raw_solana_transfer_against_state(
                state.default_shard(),
                &raw_bytes,
                self.shared.chain_id,
                current_slot,
            )
            .map_err(|e| RpcError::InvalidParameter(e.to_string()))?
        };
        let tx = self.build_raw_chain_tx(
            &verified.canonical_payload,
            &verified.sender_idcom,
            verified.recent_slot as u32,
            RawChainKind::Solana,
            raw_bytes,
            [0u8; 16],
        );
        Ok((tx, verified.first_signature))
    }
}

/// Parse 32-byte tx hash from hex.
fn parse_tx_hash(hex_str: &str) -> Result<[u8; 32], RpcError> {
    let bytes = hex::decode(hex_str).map_err(|e| RpcError::InvalidHex(e.to_string()))?;
    if bytes.len() != 32 {
        return Err(RpcError::InvalidParameter(
            "transaction hash must be 32 bytes (64 hex chars)".into(),
        ));
    }
    let mut h = [0u8; 32];
    h.copy_from_slice(&bytes);
    Ok(h)
}

fn rpc_private_note_status_from_state(
    state: &ace_model::state_tree::StateTree,
    slot: u64,
) -> RpcPrivateNoteStatus {
    let controls = ace_engine::private_note::private_note_controls(state);
    let runtime_open = {
        #[cfg(all(feature = "devnet", not(test)))]
        {
            std::env::var("ACE_PRIVATE_NOTE_OPEN_FOR_TEST").as_deref() == Ok("1")
                && std::env::var("ACE_PUBLIC_NETWORK").as_deref() != Ok("1")
        }
        #[cfg(not(all(feature = "devnet", not(test))))]
        {
            false
        }
    };
    let (enabled, shield_paused, transfer_paused, unshield_paused) = if runtime_open {
        (true, false, false, false)
    } else {
        match controls {
            None => (false, true, true, true),
            Some(controls) => (
                controls.enabled,
                controls.shield_paused,
                controls.transfer_paused,
                controls.unshield_paused,
            ),
        }
    };
    let available = ace_engine::private_note::private_note_proofs_available();
    RpcPrivateNoteStatus {
        enabled: enabled && available,
        shield_paused: shield_paused || !available,
        transfer_paused: transfer_paused || !available,
        unshield_paused: unshield_paused || !available,
        version: PRIVATE_NOTE_VERSION,
        max_inputs: PRIVATE_NOTE_MAX_INPUTS,
        max_outputs: PRIVATE_NOTE_MAX_OUTPUTS,
        merkle_depth: PRIVATE_NOTE_MERKLE_DEPTH,
        supported_proof_systems: if available { vec!["stark".into()] } else { vec![] },
        // Batch verification runs parallel independent STARK checks per spend, not one
        // aggregated recursive proof. `batch_id.is_some()` remains unsupported.
        supports_batch_verification: available,
        supports_enterprise_encrypted_notes: true,
        circuit_id_hex: hex::encode(
            ace_engine::private_note::private_note_circuit_at(state, slot),
        ),
        verifier_configured: available,
    }
}

fn phase_b_hard_final_attest_height<B: BlockStore>(store: &B) -> Result<u64, RpcError> {
    store.latest_hard_finalized_slot().ok_or_else(|| {
        RpcError::ServerError(
            "ACE has no retained hard-final block; Phase B statements are withheld until hard finality is available"
                .into(),
        )
    })
}

fn decode_rpc_transaction_hex(tx_hex: &str) -> Result<Transaction, RpcError> {
    let tx_hex = tx_hex.trim().trim_start_matches("0x");
    check_tx_hex_len(tx_hex)?;
    let tx_bytes = hex::decode(tx_hex).map_err(|e| RpcError::InvalidHex(e.to_string()))?;
    check_tx_decoded_len(tx_bytes.len())?;
    Transaction::from_bytes(&tx_bytes).map_err(|e| RpcError::InvalidParameter(e.to_string()))
}

fn private_note_outputs(op: &PrivateNoteOp) -> Vec<&PrivateOutput> {
    op.spend_outputs().iter().collect()
}

fn private_note_op_name(op: &PrivateNoteOp) -> &'static str {
    match op {
        PrivateNoteOp::Shield(_) => "shield",
        PrivateNoteOp::Transfer(_) => "transfer",
        PrivateNoteOp::Unshield(_) => "unshield",
        PrivateNoteOp::Settlement(_) => "settlement",
        PrivateNoteOp::Issue(_) => "issue",
    }
}

fn parse_id_com(raw: &str) -> Result<AccountId, RpcError> {
    parse_account_id_loose(raw)
        .map(AccountId)
        .map_err(|e| RpcError::InvalidParameter(e.to_string()))
}

fn parse_optional_hex32(raw: &str, field: &str) -> Result<[u8; 32], RpcError> {
    if raw.trim().is_empty() {
        Ok([0u8; 32])
    } else {
        parse_hex32(raw, field)
    }
}

fn graph_schema_json(schema: &ace_n_vm::graph::GraphSchema, chain_id: u32) -> serde_json::Value {
    serde_json::json!({
        "schema_id_hex": hex::encode(schema.schema_id),
        "namespace": schema.namespace,
        "name": schema.name,
        "schema_version": schema.schema_version,
        "schema_hash": hex::encode(schema.schema_hash),
        "owner": optional_account_str(&schema.owner, chain_id),
        "validator_id": optional_account_str(&schema.validator_id, chain_id),
        "definition": schema.definition,
        "created_at": schema.created_at,
    })
}

fn graph_document_json(
    doc: &ace_n_vm::graph::GraphDocument,
    chain_id: u32,
) -> serde_json::Value {
    serde_json::json!({
        "doc_id_hex": hex::encode(doc.doc_id),
        "schema_id_hex": hex::encode(doc.schema_id),
        "schema_version": doc.schema_version,
        "schema_hash": hex::encode(doc.schema_hash),
        "doc_type": doc.doc_type,
        "issuer_idcom": native_account_str(&doc.issuer, chain_id),
        "subject_idcom": optional_account_str(&doc.subject, chain_id),
        "legal_id": doc.legal_id,
        "doc_number": doc.doc_number,
        "currency": doc.currency,
        "face_amount": doc.face_amount.to_string(),
        "financing_base": doc.financing_base.to_string(),
        "financed_amount": doc.financed_amount.to_string(),
        "credited_amount": doc.credited_amount.to_string(),
        "issued_at": doc.issued_at,
        "due_at": doc.due_at,
        "status": doc.status,
        "payload_hash": hex::encode(doc.payload_hash),
        "payload_uri": doc.payload_uri,
        "created_at": doc.created_at,
        "dag_depth": doc.dag_depth,
        "accepted": doc.accepted,
    })
}

fn graph_edge_json(edge: &ace_n_vm::graph::GraphEdge, chain_id: u32) -> serde_json::Value {
    serde_json::json!({
        "edge_id_hex": hex::encode(edge.edge_id),
        "parent_hex": hex::encode(edge.parent),
        "child_hex": hex::encode(edge.child),
        "relation_id_hex": hex::encode(edge.relation_id),
        "relation_namespace": edge.relation_namespace,
        "relation_name": edge.relation_name,
        "relation_version": edge.relation_version,
        "schema_id_hex": hex::encode(edge.schema_id),
        "schema_version": edge.schema_version,
        "schema_hash": hex::encode(edge.schema_hash),
        "amount": edge.amount.to_string(),
        "currency": edge.currency,
        "status": edge.status,
        "creator_idcom": native_account_str(&edge.creator, chain_id),
        "payload_hash": hex::encode(edge.payload_hash),
        "salt": hex::encode(edge.salt),
        "created_at": edge.created_at,
    })
}

fn native_account_str(id: &[u8; 32], chain_id: u32) -> String {
    encode_native_address(id, network_for_chain_id(chain_id))
}

fn optional_account_str(id: &[u8; 32], chain_id: u32) -> Option<String> {
    (*id != [0u8; 32]).then(|| native_account_str(id, chain_id))
}

/// Index / lookup key for native accounts: lowercase 32-byte hex, whether the
/// wire form was hex or Bech32m.
/// Signing seed for a faucet-operated account. A 32-byte hex secret in `env`
/// wins (set it after rotating the account's on-chain key away from the
/// devnet one); otherwise the publicly derivable devnet seed
/// SHA-256("ACE-DEVNET-AUTH-SIGN" || id) installed by faucet/devnet genesis.
#[cfg(feature = "faucet")]
fn faucet_signing_seed(env: &str, id: &[u8]) -> [u8; 32] {
    if let Ok(raw) = std::env::var(env) {
        if let Ok(bytes) = hex::decode(raw.trim().trim_start_matches("0x")) {
            if let Ok(seed) = <[u8; 32]>::try_from(bytes.as_slice()) {
                return seed;
            }
        }
        tracing::warn!(env, "faucet seed override must be 32-byte hex; ignoring it");
    }
    let mut h = sha2::Sha256::new();
    h.update(b"ACE-DEVNET-AUTH-SIGN");
    h.update(id);
    let mut s = [0u8; 32];
    s.copy_from_slice(&h.finalize());
    s
}

/// A VA-DAR SA2 mint writes its passphrase-sealed envelope as NFT-program
/// storage changes. Other endpoints refuse to serve it; blank it in receipts too,
/// for the block's own transactions and for decrypted inner transactions, whose
/// receipts also carry the inner payload (blanked as well).
fn redact_vadar_sa2_receipt(
    receipt: &mut RpcTransactionReceipt,
    block: Option<&ace_runtime::types::block::Block>,
) {
    let is_sa2_mint = match (&receipt.encrypted_inner, block) {
        (Some(inner), _) => inner.is_vadar_sa2_mint(),
        (None, Some(block)) => crate::encrypted_lane::own_transaction_at(block, receipt.transaction_index)
            .is_some_and(|tx| ace_n_vm::svm::programs::is_vadar_sa2_mint_payload(&tx.payload)),
        // Without its block the transaction cannot be read, so it may be a mint: redact.
        (None, None) => true,
    };
    if !is_sa2_mint {
        return;
    }
    if let Some(inner) = receipt.encrypted_inner.as_mut() {
        inner.payload.clear();
    }
    let nft_program = hex::encode(nft_runtime::nft_program_account_id().as_bytes());
    for change in &mut receipt.state_changes {
        if let RpcStateChange::StorageChange {
            account,
            old_value,
            new_value,
            ..
        } = change
        {
            if *account == nft_program {
                *old_value = hex::encode([0u8; 32]);
                *new_value = hex::encode([0u8; 32]);
            }
        }
    }
}

fn canonical_account_hex(raw: &str) -> String {
    parse_account_id_loose(raw)
        .map(hex::encode)
        .unwrap_or_else(|_| raw.trim().to_ascii_lowercase())
}

/// Genesis-default oAsset tickers used only to *probe* this account's balances
/// (legacy holdings that predate the per-owner mint index). Zero-balance mints
/// are never returned to the wallet.
const CANONICAL_PROBE_ASSETS: &[(&str, u8, &str)] = &[
    ("oBTC", 8, "BTC"),
    ("oETH", 9, "ETH"),
    ("oSOL", 9, "SOL"),
    ("oTRX", 6, "TRX"),
    ("oBNB", 9, "BNB"),
    ("oWBTC", 8, "WBTC"),
    ("oUSDT", 6, "USDT"),
    ("oUSDC", 6, "USDC"),
];

/// Per-request faucet cap in base units. ~10× the portal demo drip.
#[cfg(feature = "faucet")]
fn faucet_token_max_amount(decimals: u8) -> u64 {
    match decimals {
        18 => 10_000_000_000_000_000, // 0.01
        9 => 100 * 1_000_000_000,     // 100
        8 => 10 * 100_000_000,        // 10
        6 => 10_000 * 1_000_000,      // 10_000
        d => 1_000u64.saturating_mul(10u64.saturating_pow(u32::from(d.min(12)))),
    }
}

/// Only genesis canonical oAsset mints — not wrapped reserve mints that happen
/// to share `bridge_authority_id`.
#[cfg(feature = "faucet")]
fn require_canonical_oasset_mint(
    state: &ace_model::state_tree::StateTree,
    mint: &[u8; 32],
) -> Result<u8, RpcError> {
    let meta = token_runtime::get_mint_meta(state, mint)
        .ok_or_else(|| RpcError::InvalidParameter("mint does not exist".into()))?;
    for (internal, decimals, _) in CANONICAL_PROBE_ASSETS {
        if *decimals != meta.decimals {
            continue;
        }
        let Ok(id) = ace_defi::canonical_asset_id(internal, *decimals) else {
            continue;
        };
        if ace_defi::oasset_mint_id(&id).as_bytes() != mint {
            continue;
        }
        let registered = ace_defi::CanonicalAssetRegistry::get_canonical_asset(state, &id)
            .map_err(|e| RpcError::ServerError(e.to_string()))?
            .is_some();
        if registered {
            return Ok(meta.decimals);
        }
    }
    Err(RpcError::InvalidParameter(
        "faucet only mints registered canonical oAssets".into(),
    ))
}

/// Map wallet tickers (`BTC`) and mint symbols (`oBTC`) onto genesis defaults.
fn resolve_canonical_symbol(symbol: &str) -> Result<(&'static str, u8, &'static str), RpcError> {
    let trimmed = symbol.trim();
    if trimmed.starts_with("0x") || trimmed.starts_with("0X") {
        return Err(RpcError::InvalidParameter(
            "ace_getCanonicalAsset expects a ticker (BTC, oBTC), not a mint hex".into(),
        ));
    }
    for (internal, decimals, display) in CANONICAL_PROBE_ASSETS {
        if trimmed.eq_ignore_ascii_case(internal) || trimmed.eq_ignore_ascii_case(display) {
            return Ok((*internal, *decimals, *display));
        }
    }
    Err(RpcError::InvalidParameter(format!(
        "unknown canonical asset '{trimmed}'"
    )))
}

#[allow(dead_code)] // retained for unit tests of match semantics; RPC uses indexes
fn receipt_matches_account(r: &RpcTransactionReceipt, needle: &str) -> bool {
    let needle = canonical_account_hex(needle);
    if canonical_account_hex(&r.from) == needle {
        return true;
    }
    r.state_changes.iter().any(|sc| match sc {
        RpcStateChange::BalanceChange { account, .. }
        | RpcStateChange::NonceIncrement { account, .. }
        | RpcStateChange::AccountCreated { account }
        | RpcStateChange::StorageChange { account, .. }
        | RpcStateChange::CodeDeployed { account, .. }
        | RpcStateChange::AddressBound { account, .. }
        | RpcStateChange::AuthKeyUpdated { account, .. }
        | RpcStateChange::ZkReplayConsumed { account, .. } => {
            canonical_account_hex(account) == needle
        }
        RpcStateChange::Fee { .. }
        | RpcStateChange::IntentChange { .. }
        | RpcStateChange::PrivateNoteCommitmentCreated { .. }
        | RpcStateChange::PrivateNoteNullifierConsumed { .. } => false,
    })
}

#[allow(dead_code)] // retained for unit tests of match semantics; RPC uses indexes
fn receipt_matches_token_slots(
    r: &RpcTransactionReceipt,
    program_hex: &str,
    slots: &BTreeSet<String>,
) -> bool {
    if slots.is_empty() {
        return false;
    }
    r.state_changes.iter().any(|sc| match sc {
        RpcStateChange::StorageChange { account, slot, .. } => {
            account.eq_ignore_ascii_case(program_hex) && slots.contains(&slot.to_lowercase())
        }
        _ => false,
    })
}

/// Balance slots for mints this owner holds, plus genesis canonical oAssets
/// (so faucet history still matches after a balance is spent down to zero).
fn token_balance_slots_for_owner(
    state: &ace_model::state_tree::StateTree,
    owner: &AccountId,
) -> BTreeSet<String> {
    let mut mints: BTreeSet<[u8; 32]> = token_runtime::owned_mints(state, owner)
        .into_iter()
        .collect();
    for (internal, decimals, _) in CANONICAL_PROBE_ASSETS {
        if let Ok(id) = ace_defi::canonical_asset_id(internal, *decimals) {
            if ace_defi::CanonicalAssetRegistry::get_canonical_asset(state, &id)
                .ok()
                .flatten()
                .is_some()
            {
                mints.insert(*ace_defi::oasset_mint_id(&id).as_bytes());
            }
        }
    }
    mints
        .into_iter()
        .map(|mint| hex::encode(token_runtime::token_balance_slot(&mint, owner)))
        .collect()
}

fn collect_owned_tokens(
    state: &ace_model::state_tree::StateTree,
    owner: &AccountId,
) -> Vec<RpcOwnedToken> {
    let mut mints: BTreeSet<[u8; 32]> = token_runtime::owned_mints(state, owner)
        .into_iter()
        .collect();
    for (internal, decimals, _) in CANONICAL_PROBE_ASSETS {
        if let Ok(id) = ace_defi::canonical_asset_id(internal, *decimals) {
            if ace_defi::CanonicalAssetRegistry::get_canonical_asset(state, &id)
                .ok()
                .flatten()
                .is_some()
            {
                mints.insert(*ace_defi::oasset_mint_id(&id).as_bytes());
            }
        }
    }

    let mut out = Vec::new();
    for mint in mints {
        let balance = token_runtime::balance_of(state, &mint, owner);
        if balance == 0 {
            continue;
        }
        let decimals = token_runtime::get_mint_meta(state, &mint)
            .map(|meta| meta.decimals)
            .unwrap_or(0);
        let (symbol, display_symbol) = resolve_owned_token_labels(state, &mint);
        out.push(RpcOwnedToken {
            mint_hex: hex::encode(mint),
            symbol,
            display_symbol,
            decimals,
            balance,
        });
    }
    out.sort_by(|a, b| {
        a.display_symbol
            .cmp(&b.display_symbol)
            .then_with(|| a.mint_hex.cmp(&b.mint_hex))
    });
    out
}

/// Resolve wallet labels for a mint.
///
/// Genesis canonical assets win, and are matched by mint id rather than by the
/// symbol string. `CreateMint` is permissionless and mint metadata is written
/// by whoever created the mint, so a spam token can name itself `ACE` or `oBTC`;
/// trusting metadata first let it impersonate a real asset in the wallet's
/// picker. Non-canonical mints get their own symbol only if it does not collide
/// with a canonical ticker, and otherwise fall back to a truncated mint id.
fn resolve_owned_token_labels(
    state: &ace_model::state_tree::StateTree,
    mint: &[u8; 32],
) -> (String, String) {
    // `canonical_asset_id` already folds decimals into the id, so comparing the
    // derived mint is both necessary and sufficient.
    for (internal, dec, display) in CANONICAL_PROBE_ASSETS {
        if let Ok(id) = ace_defi::canonical_asset_id(internal, *dec) {
            if ace_defi::oasset_mint_id(&id).as_bytes() == mint {
                return ((*internal).to_string(), (*display).to_string());
            }
        }
    }
    let hex_mint = hex::encode(mint);
    let short = format!("0x{}…", &hex_mint[..8.min(hex_mint.len())]);
    if let Some(metadata) = token_runtime::get_token_metadata(state, mint) {
        if !collides_with_canonical_ticker(&metadata.symbol) {
            let display = display_ticker_from_internal(&metadata.symbol);
            return (metadata.symbol, display);
        }
        tracing::debug!(
            mint = %hex_mint,
            symbol = %metadata.symbol,
            "non-canonical mint claims a reserved ticker; showing the mint id instead"
        );
    }
    (short.clone(), short)
}

/// True when `symbol` reads as the native token or a genesis canonical asset,
/// under either its mint ticker (`oBTC`) or its wallet ticker (`BTC`).
fn collides_with_canonical_ticker(symbol: &str) -> bool {
    let trimmed = symbol.trim();
    if trimmed.eq_ignore_ascii_case("ACE") {
        return true;
    }
    CANONICAL_PROBE_ASSETS.iter().any(|(internal, _, display)| {
        trimmed.eq_ignore_ascii_case(internal) || trimmed.eq_ignore_ascii_case(display)
    })
}

fn display_ticker_from_internal(internal: &str) -> String {
    let trimmed = internal.trim();
    if let Some((_, _, display)) = CANONICAL_PROBE_ASSETS.iter().find(|(sym, _, disp)| {
        trimmed.eq_ignore_ascii_case(sym) || trimmed.eq_ignore_ascii_case(disp)
    }) {
        return (*display).to_string();
    }
    if trimmed.len() > 1 && trimmed.as_bytes()[0].eq_ignore_ascii_case(&b'o') {
        return trimmed[1..].to_ascii_uppercase();
    }
    trimmed.to_ascii_uppercase()
}

fn bitcoin_ux_network(
    state: &ace_model::state_tree::StateTree,
) -> Result<ace_defi::bitcoin::BitcoinNetwork, RpcError> {
    let vault = ace_defi::bitcoin::active_vault(state)
        .map_err(|e| RpcError::ServerError(e.to_string()))?
        .ok_or_else(|| RpcError::ServerError("no active Bitcoin vault".into()))?;
    Ok(vault.network)
}

fn bitcoin_ux_network_optional(
    state: &ace_model::state_tree::StateTree,
) -> Result<Option<ace_defi::bitcoin::BitcoinNetwork>, RpcError> {
    Ok(ace_defi::bitcoin::active_vault(state)
        .map_err(|e| RpcError::ServerError(e.to_string()))?
        .map(|vault| vault.network))
}

fn parse_bitcoin_script_or_address(
    value: &str,
    network: Option<ace_defi::bitcoin::BitcoinNetwork>,
) -> Result<Vec<u8>, RpcError> {
    let trimmed = value.trim();
    if trimmed.chars().all(|c| c.is_ascii_hexdigit())
        && trimmed.len() % 2 == 0
        && trimmed.len() >= 34
    {
        let bytes = hex::decode(trimmed).map_err(|e| RpcError::InvalidHex(e.to_string()))?;
        return Ok(bytes);
    }
    let network = network.ok_or_else(|| {
        RpcError::InvalidParameter(
            "Bitcoin address requires an active vault network; pass scriptPubKey hex instead"
                .into(),
        )
    })?;
    ace_btc_wallet::script_from_address(trimmed, network)
        .map_err(|e| RpcError::InvalidParameter(e.to_string()))
}

fn decode_solana_rpc_wire_tx(
    encoded_tx: &str,
    config: Option<&serde_json::Value>,
) -> Result<Vec<u8>, RpcError> {
    let encoding = config
        .and_then(|cfg| cfg.get("encoding"))
        .and_then(|v| v.as_str())
        .unwrap_or("base64");
    let bytes = match encoding {
        "base58" => bs58::decode(encoded_tx)
            .into_vec()
            .map_err(|e| RpcError::InvalidParameter(format!("invalid base58 tx: {e}")))?,
        "base64" => BASE64_STANDARD
            .decode(encoded_tx)
            .or_else(|_| {
                bs58::decode(encoded_tx)
                    .into_vec()
                    .map_err(|_| base64::DecodeError::InvalidByte(0, 0))
            })
            .map_err(|e| RpcError::InvalidParameter(format!("invalid base64 tx: {e}")))?,
        other => {
            return Err(RpcError::InvalidParameter(format!(
                "unsupported Solana encoding: {other}"
            )));
        }
    };
    check_tx_decoded_len(bytes.len())?;
    Ok(bytes)
}

fn parse_solana_pubkey(encoded: &str) -> Result<[u8; 32], RpcError> {
    let bytes = bs58::decode(encoded)
        .into_vec()
        .map_err(|e| RpcError::InvalidParameter(format!("invalid Solana pubkey: {e}")))?;
    if bytes.len() != 32 {
        return Err(RpcError::InvalidParameter(
            "Solana pubkey must decode to 32 bytes".into(),
        ));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

fn parse_solana_signature(encoded: &str) -> Result<[u8; 64], RpcError> {
    let bytes = bs58::decode(encoded)
        .into_vec()
        .map_err(|e| RpcError::InvalidParameter(format!("invalid Solana signature: {e}")))?;
    if bytes.len() != 64 {
        return Err(RpcError::InvalidParameter(
            "Solana signature must decode to 64 bytes".into(),
        ));
    }
    let mut out = [0u8; 64];
    out.copy_from_slice(&bytes);
    Ok(out)
}

fn build_solana_account_info(
    state: &ShardedState,
    pubkey: &[u8; 32],
    encoding: &str,
) -> Result<serde_json::Value, RpcError> {
    let state = state.default_shard();
    if let Some(meta) = token_runtime::get_token_account_meta(state, pubkey) {
        let mint_meta = token_runtime::get_mint_meta(state, &meta.mint).ok_or_else(|| {
            RpcError::InvalidParameter("token account references unknown mint".into())
        })?;
        let amount = token_runtime::token_account_balance(state, pubkey).unwrap_or(0);
        return Ok(match encoding {
            "jsonParsed" => serde_json::json!({
                "data": {
                    "program": "spl-token",
                    "parsed": {
                        "type": "account",
                        "info": {
                            "mint": bs58::encode(meta.mint).into_string(),
                            "owner": bs58::encode(meta.owner_sol_pubkey).into_string(),
                            "state": "initialized",
                            "tokenAmount": {
                                "amount": amount.to_string(),
                                "decimals": mint_meta.decimals,
                                "uiAmount": amount as f64 / 10f64.powi(mint_meta.decimals as i32),
                                "uiAmountString": format_token_amount(amount, mint_meta.decimals),
                            },
                            "isNative": false,
                            "delegatedAmount": {
                                "amount": "0",
                                "decimals": mint_meta.decimals,
                                "uiAmount": 0.0,
                                "uiAmountString": "0",
                            }
                        }
                    },
                    "space": 165
                },
                "executable": false,
                "lamports": 0,
                "owner": bs58::encode(token_runtime::spl_token_program_id()).into_string(),
                "rentEpoch": 0,
                "space": 165
            }),
            "base64" => serde_json::json!({
                "data": [
                    BASE64_STANDARD.encode(token_runtime::encode_spl_token_account_data(meta, amount)),
                    "base64"
                ],
                "executable": false,
                "lamports": 0,
                "owner": bs58::encode(token_runtime::spl_token_program_id()).into_string(),
                "rentEpoch": 0,
                "space": 165
            }),
            other => {
                return Err(RpcError::InvalidParameter(format!(
                    "unsupported getAccountInfo encoding: {other}"
                )));
            }
        });
    }

    if let Some(meta) = token_runtime::get_mint_meta(state, pubkey) {
        return Ok(match encoding {
            "jsonParsed" => serde_json::json!({
                "data": {
                    "program": "spl-token",
                    "parsed": {
                        "type": "mint",
                        "info": {
                            "decimals": meta.decimals,
                            "isInitialized": true,
                            "mintAuthority": serde_json::Value::Null,
                            "freezeAuthority": serde_json::Value::Null,
                            "supply": meta.supply.to_string(),
                        }
                    },
                    "space": 82
                },
                "executable": false,
                "lamports": 0,
                "owner": bs58::encode(token_runtime::spl_token_program_id()).into_string(),
                "rentEpoch": 0,
                "space": 82
            }),
            "base64" => serde_json::json!({
                "data": [
                    BASE64_STANDARD.encode(token_runtime::encode_spl_mint_data(meta)),
                    "base64"
                ],
                "executable": false,
                "lamports": 0,
                "owner": bs58::encode(token_runtime::spl_token_program_id()).into_string(),
                "rentEpoch": 0,
                "space": 82
            }),
            other => {
                return Err(RpcError::InvalidParameter(format!(
                    "unsupported getAccountInfo encoding: {other}"
                )));
            }
        });
    }

    let id = AccountId(legacy_idcom_solana(pubkey));
    if let Some(account) = state.get(&id) {
        return Ok(serde_json::json!({
            "data": match encoding {
                "jsonParsed" => serde_json::Value::Array(vec![
                    serde_json::Value::String(String::new()),
                    serde_json::Value::String("base64".into()),
                ]),
                "base64" => serde_json::Value::Array(vec![
                    serde_json::Value::String(String::new()),
                    serde_json::Value::String("base64".into()),
                ]),
                other => {
                    return Err(RpcError::InvalidParameter(format!(
                        "unsupported getAccountInfo encoding: {other}"
                    )))
                }
            },
            "executable": false,
            "lamports": account.balance,
            "owner": bs58::encode([0u8; 32]).into_string(),
            "rentEpoch": 0,
            "space": 0
        }));
    }

    Ok(serde_json::Value::Null)
}

fn format_token_amount(amount: u64, decimals: u8) -> String {
    if decimals == 0 {
        return amount.to_string();
    }
    let scale = 10u64.saturating_pow(decimals as u32);
    let whole = amount / scale;
    let frac = amount % scale;
    format!("{whole}.{:0width$}", frac, width = decimals as usize)
}

/// Solana caps `getSignatureStatuses` at 256 signatures per call.
const MAX_SIGNATURE_STATUS_QUERY: usize = 256;
/// Recent-slot window scanned per signature; older signatures report `null`
/// (Solana's status cache is likewise recent-only).
const SIGNATURE_STATUS_SCAN_SLOTS: u64 = 4096;

fn lookup_solana_signature_status<B: BlockStore + Send + Sync + 'static>(
    shared: &Arc<RpcState<B>>,
    signature: &[u8; 64],
) -> Option<serde_json::Value> {
    let store = shared.block_store.read();
    let latest_slot = store.latest_slot();
    let oldest_slot = latest_slot.saturating_sub(SIGNATURE_STATUS_SCAN_SLOTS);
    for slot in (oldest_slot..=latest_slot).rev() {
        let Some(block) = store.get_block_by_slot(slot) else {
            continue;
        };
        for tx in &block.transactions {
            let Some(raw_chain) = &tx.raw_chain else {
                continue;
            };
            if raw_chain.kind != RawChainKind::Solana {
                continue;
            }
            let Ok(candidate) = extract_first_solana_signature(&raw_chain.raw_bytes) else {
                continue;
            };
            if &candidate != signature {
                continue;
            }
            let confirmation_status = match store.get_finality_state(slot) {
                Some(FinalityState::Hard) => "finalized",
                Some(state) if state.is_confirmed() => "confirmed",
                _ => "processed",
            };
            return Some(serde_json::json!({
                "slot": slot,
                "confirmations": serde_json::Value::Null,
                "err": serde_json::Value::Null,
                "confirmationStatus": confirmation_status
            }));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::{is_public_peer_addr, AceRpcImpl, AceRpcServer, RpcState, TxReceiptStore};
    use crate::eth_rpc::EthEventHub;
    use crate::types::{RpcStateChange, RpcTransactionReceipt};
    use ace_engine::executor::TransactionOp;
    use ace_mempool::{Mempool, MempoolConfig};
    use ace_model::account::{Account, AccountId};
    use ace_model::block_store::{BlockStore as _, InMemoryBlockStore};
    use ace_model::sharded_state::ShardedState;
    use ace_n_vm::token_runtime;
    use ace_runtime::crypto::attestation::{auth_public_key_from_seed, make_credential};
    use ace_runtime::types::attestation::{Attestation, Domain};
    use ace_runtime::types::finality::BtcPayoutFinalityCertificate;
    use ace_runtime::types::transaction::Transaction;
    use parking_lot::RwLock;
    use sha2::{Digest, Sha256};
    use std::collections::{BTreeSet, HashMap, VecDeque};
    use std::sync::atomic::AtomicU64;
    use std::sync::Arc;
    use std::time::Duration;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn public_peer_filter_rejects_private_ranges() {
        assert!(!is_public_peer_addr("/ip4/10.0.0.4/tcp/31333"));
        assert!(!is_public_peer_addr("/ip4/172.16.1.8/tcp/31333"));
        assert!(!is_public_peer_addr("/ip4/192.168.1.8/tcp/31333"));
        assert!(!is_public_peer_addr("/ip4/127.0.0.1/tcp/31333"));
        assert!(!is_public_peer_addr("/ip4/169.254.1.1/tcp/31333"));
        assert!(!is_public_peer_addr("/ip6/::1/tcp/31333"));
        assert!(!is_public_peer_addr("/ip6/fd00::1/tcp/31333"));
    }

    #[test]
    fn token_faucet_receipt_matches_owner_balance_slot_not_native_account() {
        use super::{receipt_matches_account, receipt_matches_token_slots};
        use crate::types::RpcStateChange;

        let owner = AccountId::from_bytes([0x02; 32]);
        let mint = [0x01u8; 32];
        let slot = hex::encode(ace_n_vm::token_runtime::token_balance_slot(&mint, &owner));
        let program = hex::encode(ace_n_vm::token_runtime::token_program_account_id().0);
        let receipt = RpcTransactionReceipt {
            transaction_hash: "aa".repeat(32),
            external_transaction_hash: None,
            block_slot: 1,
            block_hash: "bb".repeat(32),
            transaction_index: 0,
            from: "cc".repeat(32),
            status: true,
            error: None,
            state_changes: vec![RpcStateChange::StorageChange {
                account: program.clone(),
                slot: slot.clone(),
                old_value: "00".repeat(32),
                new_value: format!("{}{}", "0a", "00".repeat(31)),
            }],
            gas_used: None,
            contract_address: None,
            evm_logs: vec![],
            encrypted_inner: None,
        };
        let mut slots = std::collections::BTreeSet::new();
        slots.insert(slot);
        assert!(receipt_matches_token_slots(&receipt, &program, &slots));
        assert!(!receipt_matches_account(&receipt, &hex::encode(owner.0)));
    }

    #[test]
    fn public_peer_filter_accepts_public_addresses() {
        assert!(is_public_peer_addr("/ip4/203.0.113.10/tcp/31333"));
        assert!(is_public_peer_addr(
            "/dns4/bootnode.testnet.acechain.io/tcp/31333"
        ));
        assert!(is_public_peer_addr("/ip6/2606:4700:4700::1111/tcp/31333"));
    }

    #[test]
    fn validator_onboarding_status_reports_founder_gate() {
        let shared = Arc::new(RpcState {
            state: Arc::new(RwLock::new(ShardedState::new())),
            block_store: Arc::new(RwLock::new(InMemoryBlockStore::new())),
            mempool: Arc::new(Mempool::new(MempoolConfig::default())),
            mempool_notify: None,
            current_slot: Arc::new(AtomicU64::new(0)),
            peer_count: Arc::new(AtomicU64::new(0)),
            peer_snapshot: Arc::new(std::sync::RwLock::new(Vec::new())),
            chain_id: 122_766,
            genesis_time_ms: 0,
            native_token: None,
            tx_receipt_store: Arc::new(RwLock::new(TxReceiptStore::new())),
            eth_events: Arc::new(EthEventHub::new(16)),
            outbound_tx: None,
            otp_store: Arc::new(parking_lot::RwLock::new(HashMap::new())),
            tps_samples: Arc::new(parking_lot::RwLock::new(VecDeque::new())),
            validator_admission_policy: "devnet-derived".into(),
            founder_id_com: Some(hex::encode([0xA5; 32])),
            validator_count: 3,
            validator: false,
            public_node_roles: vec!["rpc".into(), "archive".into()],
            public_rpc: true,
            encrypted_lane: None,
        });
        let rpc = AceRpcImpl { shared };
        let status = rpc.get_validator_onboarding().unwrap();

        assert!(status.enabled);
        assert!(status.requires_founder_approval);
        assert_eq!(status.admission_policy, "devnet-derived");
        assert_eq!(status.current_validator_count, 3);
    }

    /// 101 applications, the first 100 decided and the 101st pending. Pages hold at
    /// most 100, the cursor strictly advances and ends with null, and limit 0 is refused.
    #[test]
    fn issuer_application_pages_reach_the_101st_and_refuse_a_zero_limit() {
        let mut state = ShardedState::new();
        {
            let shard = state.default_shard_mut();
            for i in 0..101u32 {
                let mut pk = [0u8; 32];
                pk[..4].copy_from_slice(&(i + 1).to_le_bytes());
                ace_engine::apply_issuer_application(shard, [0xAA; 32], pk, b"").unwrap();
                if i < 100 {
                    ace_engine::reject_issuer_application(shard, pk).unwrap();
                }
            }
        }
        let shared = Arc::new(RpcState {
            state: Arc::new(RwLock::new(state)),
            block_store: Arc::new(RwLock::new(InMemoryBlockStore::new())),
            mempool: Arc::new(Mempool::new(MempoolConfig::default())),
            mempool_notify: None,
            current_slot: Arc::new(AtomicU64::new(0)),
            peer_count: Arc::new(AtomicU64::new(0)),
            peer_snapshot: Arc::new(std::sync::RwLock::new(Vec::new())),
            chain_id: 122_776,
            genesis_time_ms: 0,
            native_token: None,
            tx_receipt_store: Arc::new(RwLock::new(TxReceiptStore::new())),
            eth_events: Arc::new(EthEventHub::new(16)),
            outbound_tx: None,
            otp_store: Arc::new(parking_lot::RwLock::new(HashMap::new())),
            tps_samples: Arc::new(parking_lot::RwLock::new(VecDeque::new())),
            validator_admission_policy: "devnet-derived".into(),
            founder_id_com: None,
            validator_count: 4,
            validator: false,
            public_node_roles: vec!["rpc".into()],
            public_rpc: true,
            encrypted_lane: None,
        });
        let rpc = AceRpcImpl { shared };

        let first = rpc.list_issuer_applications(None, None).unwrap();
        assert_eq!(first["applications"].as_array().unwrap().len(), 100);
        assert_eq!(first["total"], 101);
        assert_eq!(first["next_start"], 100);
        let second = rpc.list_issuer_applications(Some(100), None).unwrap();
        let rows = second["applications"].as_array().unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["status"], "pending");
        assert!(second["next_start"].is_null());
        assert!(rpc.list_issuer_applications(Some(0), Some(0)).is_err());
    }

    /// An issuer key past its `valid_until_slot` is listed as inactive: wallets read `active` as "trusted".
    #[test]
    fn listed_issuer_is_inactive_once_its_validity_ends() {
        let mut state = ShardedState::new();
        ace_engine::register_trusted_issuer(state.default_shard_mut(), [0x11; 32], 0, 50).unwrap();
        ace_engine::register_trusted_issuer(state.default_shard_mut(), [0x22; 32], 0, 0).unwrap();
        let shared = Arc::new(RpcState {
            state: Arc::new(RwLock::new(state)),
            block_store: Arc::new(RwLock::new(InMemoryBlockStore::new())),
            mempool: Arc::new(Mempool::new(MempoolConfig::default())),
            mempool_notify: None,
            current_slot: Arc::new(AtomicU64::new(50)),
            peer_count: Arc::new(AtomicU64::new(0)),
            peer_snapshot: Arc::new(std::sync::RwLock::new(Vec::new())),
            chain_id: 122_776,
            genesis_time_ms: 0,
            native_token: None,
            tx_receipt_store: Arc::new(RwLock::new(TxReceiptStore::new())),
            eth_events: Arc::new(EthEventHub::new(16)),
            outbound_tx: None,
            otp_store: Arc::new(parking_lot::RwLock::new(HashMap::new())),
            tps_samples: Arc::new(parking_lot::RwLock::new(VecDeque::new())),
            validator_admission_policy: "devnet-derived".into(),
            founder_id_com: None,
            validator_count: 4,
            validator: false,
            public_node_roles: vec!["rpc".into()],
            public_rpc: true,
            encrypted_lane: None,
        });
        let rpc = AceRpcImpl {
            shared: shared.clone(),
        };
        let active = || -> Vec<bool> {
            let listed = rpc.list_trusted_issuers().unwrap();
            let rows = listed["issuers"].as_array().unwrap().clone();
            rows.iter().map(|r| r["active"].as_bool().unwrap()).collect()
        };
        assert_eq!(active(), [true, true]);
        shared
            .current_slot
            .store(51, std::sync::atomic::Ordering::Relaxed);
        assert_eq!(active(), [false, true]);
    }

    /// The receive-policy queries report what execution enforces.
    #[test]
    fn receive_policy_queries_follow_the_stored_policy() {
        use ace_engine::receive_policy::{self, StakeParams};
        let owner = AccountId::from_bytes([0x71; 32]);
        let friend = AccountId::from_bytes([0x72; 32]);
        let stranger = AccountId::from_bytes([0x73; 32]);
        let mut state = ShardedState::new();
        {
            let shard = state.default_shard_mut();
            shard.insert(Account::with_balance(owner, 1_000));
            let params = StakeParams { stake: 400, unbond_slots: 10 };
            receive_policy::set_mode(shard, &owner, receive_policy::MODE_ALLOWLIST_ONLY, 5, &params).unwrap();
            receive_policy::set_allowed(shard, &owner, &friend, true).unwrap();
        }
        let shared = Arc::new(RpcState {
            state: Arc::new(RwLock::new(state)),
            block_store: Arc::new(RwLock::new(InMemoryBlockStore::new())),
            mempool: Arc::new(Mempool::new(MempoolConfig::default())),
            mempool_notify: None,
            current_slot: Arc::new(AtomicU64::new(0)),
            peer_count: Arc::new(AtomicU64::new(0)),
            peer_snapshot: Arc::new(std::sync::RwLock::new(Vec::new())),
            chain_id: 122_766,
            genesis_time_ms: 0,
            native_token: None,
            tx_receipt_store: Arc::new(RwLock::new(TxReceiptStore::new())),
            eth_events: Arc::new(EthEventHub::new(16)),
            outbound_tx: None,
            otp_store: Arc::new(parking_lot::RwLock::new(HashMap::new())),
            tps_samples: Arc::new(parking_lot::RwLock::new(VecDeque::new())),
            validator_admission_policy: "devnet-derived".into(),
            founder_id_com: None,
            validator_count: 4,
            validator: false,
            public_node_roles: vec!["rpc".into()],
            public_rpc: true,
            encrypted_lane: None,
        });
        let rpc = AceRpcImpl { shared };
        let hex_of = |id: &AccountId| hex::encode(id.0);

        let policy = rpc.get_receive_policy(hex_of(&owner)).unwrap();
        assert_eq!(policy.mode, "allowlist_only");
        assert_eq!(policy.stake, 400);
        assert_eq!(policy.unlock_slot, 0);
        assert_eq!(rpc.get_receive_policy(hex_of(&stranger)).unwrap().mode, "open");

        assert!(rpc.is_sender_allowed(hex_of(&owner), hex_of(&friend)).unwrap());
        assert!(!rpc.is_sender_allowed(hex_of(&owner), hex_of(&stranger)).unwrap());
        assert!(rpc.is_sender_allowed(hex_of(&owner), hex_of(&owner)).unwrap());
    }

    /// A node that only syncs (a public RPC node) stores blocks without a local
    /// commit; the status must still follow the stored tip.
    #[test]
    fn network_status_follows_the_stored_tip() {
        let block_store = Arc::new(RwLock::new(InMemoryBlockStore::new()));
        let shared = Arc::new(RpcState {
            state: Arc::new(RwLock::new(ShardedState::new())),
            block_store: Arc::clone(&block_store),
            mempool: Arc::new(Mempool::new(MempoolConfig::default())),
            mempool_notify: None,
            current_slot: Arc::new(AtomicU64::new(0)),
            peer_count: Arc::new(AtomicU64::new(0)),
            peer_snapshot: Arc::new(std::sync::RwLock::new(Vec::new())),
            chain_id: 122_766,
            genesis_time_ms: 0,
            native_token: None,
            tx_receipt_store: Arc::new(RwLock::new(TxReceiptStore::new())),
            eth_events: Arc::new(EthEventHub::new(16)),
            outbound_tx: None,
            otp_store: Arc::new(parking_lot::RwLock::new(HashMap::new())),
            tps_samples: Arc::new(parking_lot::RwLock::new(VecDeque::new())),
            validator_admission_policy: "devnet-derived".into(),
            founder_id_com: None,
            validator_count: 4,
            validator: false,
            public_node_roles: vec!["rpc".into()],
            public_rpc: true,
            encrypted_lane: None,
        });
        let rpc = AceRpcImpl { shared: Arc::clone(&shared) };

        let before = rpc.get_network_status().unwrap();
        assert_eq!(before.latest_block_slot, 0);
        assert_eq!(
            before.state_root,
            hex::encode(shared.state.read().compute_root())
        );

        let mut block = make_test_block(13_000);
        block.header.state_root = [9u8; 32];
        block_store.write().put_block(block).unwrap();

        let after = rpc.get_network_status().unwrap();
        assert_eq!(after.latest_block_slot, 13_000);
        assert_eq!(after.block_count, 13_001);
        assert_eq!(after.state_root, hex::encode([9u8; 32]));
    }

    #[test]
    fn bvm_script_registration_rpc_signs_submits_and_enables_funding() {
        use ace_n_vm::bvm::engine::BvmEngine;
        use ace_n_vm::bvm::utxo::{Utxo, UtxoState};
        use ace_n_vm::vm::VmEngine;
        use bitcoin::hashes::Hash as _;
        let owner = AccountId([21; 32]);
        let seed = [57; 32];
        let pubkey = auth_public_key_from_seed(&seed);
        let mut state = ShardedState::new();
        state.insert(Account::with_auth(owner, 1_000_000, pubkey.clone()));
        let shard = state.default_shard_mut();
        let canonical = ace_defi::CanonicalAssetRegistry::register_canonical_asset(
            shard, "oBTC", 8, ace_defi::risk::RiskTier::Tier1,
        ).unwrap();
        token_runtime::mint_to_owner(shard, canonical.mint.as_bytes(), owner.as_bytes(), 4000,
            &ace_defi::types::bridge_authority_id()).unwrap();
        let change = bitcoin::ScriptBuf::new_p2wpkh(&bitcoin::WPubkeyHash::from_byte_array([8; 20]));
        UtxoState::add_utxo(shard, &owner, &Utxo {
            txid: [6; 32], vout: 0, value: 4000, script_pubkey: change.to_bytes(), asset: Some(canonical.id.0),
        }, true).unwrap();
        let key = bitcoin::PublicKey::from_slice(&hex::decode(
            "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
        ).unwrap()).unwrap();
        let witness = bitcoin::script::Builder::new().push_int(1).push_key(&key).push_int(1)
            .push_opcode(bitcoin::opcodes::all::OP_CHECKMULTISIG).into_script();
        let dest = hex::encode(witness.to_p2wsh().as_bytes());
        let change = hex::encode(change.as_bytes());
        let rpc = private_note_rpc_harness(Arc::new(RwLock::new(state)), InMemoryBlockStore::new());
        let activate = || rpc.plan_bitcoin_activate_bvm(hex::encode(owner.0), 2000, dest.clone(), 1, None);
        let transfer = |to: &str, back: &str| rpc.plan_bitcoin_ace_transfer(hex::encode(owner.0), to.to_owned(), back.to_owned(), 2000);
        assert!(activate().is_err());
        assert!(transfer(&dest, &change).is_err());
        assert!(transfer(&change, &dest).is_err());
        assert!(rpc.plan_bitcoin_bvm_script_registration(dest.clone(), 0, None, Some("51".into())).is_err());
        let plan = rpc.plan_bitcoin_bvm_script_registration(
            dest.clone(), 0, None, Some(hex::encode(witness.as_bytes())),
        ).unwrap();
        assert!(!plan.already_registered);
        let payload = hex::decode(&plan.payload_hex).unwrap();
        let domain = Domain::new(rpc.shared.chain_id, 0);
        let signature = make_credential(&seed, &Sha256::digest(&payload).into(), &owner.0, &domain, &[0; 16]);
        let hash = rpc.submit_signed_payload(
            hex::encode(owner.0), plan.payload_hex, hex::encode(signature.to_wire_bytes()),
            hex::encode(pubkey.to_wire_bytes()), domain.chain_id, 0, None,
        ).unwrap();
        let tx = rpc.shared.mempool.get(&hex::decode(hash).unwrap().try_into().unwrap()).unwrap();
        assert_eq!(ace_mempool::pool::sender_sequence_nonce(&tx).unwrap(), Some(0));
        BvmEngine.execute(rpc.shared.state.write().default_shard_mut(), &tx, 0).unwrap();
        assert!(activate().is_ok());
        assert!(transfer(&dest, &change).is_ok());
        assert!(transfer(&change, &dest).is_ok());
        assert!(rpc.plan_bitcoin_bvm_script_registration(
            dest, 1, None, Some(hex::encode(witness.as_bytes())),
        ).unwrap().already_registered);
    }

    /// The BVM output list is paged (at most 100 index entries per page, limit 0 refused,
    /// `next_start` null after the last page), so 101 outputs take two pages.
    #[test]
    fn bvm_utxo_list_is_paged() {
        use ace_n_vm::bvm::utxo::{Utxo, UtxoState};
        let owner = AccountId([21; 32]);
        let mut sharded = ShardedState::new();
        for i in 0..101u32 {
            let utxo = Utxo { txid: [7; 32], vout: i, value: 600, script_pubkey: vec![0x51], asset: None };
            UtxoState::add_utxo(sharded.default_shard_mut(), &owner, &utxo, true).unwrap();
        }
        let rpc = private_note_rpc_harness(Arc::new(RwLock::new(sharded)), InMemoryBlockStore::new());
        let owner_hex = hex::encode(owner.0);

        let first = rpc.get_bvm_utxos(owner_hex.clone(), None, None).unwrap();
        assert_eq!(first["utxos"].as_array().unwrap().len(), 100);
        assert_eq!(first["next_start"], 100);
        let second = rpc.get_bvm_utxos(owner_hex.clone(), Some(100), Some(1000)).unwrap();
        let rows = second["utxos"].as_array().unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["vout"], 100);
        assert!(second["next_start"].is_null());
        assert!(rpc.get_bvm_utxos(owner_hex, Some(0), Some(0)).is_err());
    }

    #[test]
    fn bvm_redemption_rpc_resolves_display_txid_and_uses_local_chain() {
        use ace_n_vm::bvm::utxo::{Utxo, UtxoState};
        use bitcoin::hashes::Hash as _;
        let owner = AccountId([21; 32]);
        let mut sharded = ShardedState::new();
        let state = sharded.default_shard_mut();
        let canonical = ace_defi::CanonicalAssetRegistry::register_canonical_asset(
            state, "oBTC", 8, ace_defi::risk::RiskTier::Tier1,
        ).unwrap();
        let mut txid = [17; 32];
        txid[0] = 18;
        let utxo = Utxo {
            txid, vout: 7, value: 700, asset: Some(canonical.id.0),
            script_pubkey: bitcoin::ScriptBuf::new_p2wpkh(
                &bitcoin::WPubkeyHash::from_byte_array([8; 20]),
            ).into_bytes(),
        };
        UtxoState::add_utxo(state, &owner, &utxo, true).unwrap();
        let rpc = private_note_rpc_harness(Arc::new(RwLock::new(sharded)), InMemoryBlockStore::new());
        let display = bitcoin::Txid::from_byte_array(txid).to_string();
        let plan = rpc.plan_bitcoin_redeem_bvm(hex::encode(owner.0), display.clone(), 7, 0, None).unwrap();
        assert_eq!(plan.chain_id, rpc.shared.chain_id);
        assert_eq!(plan.prevout.txid_hex, display);
        assert!(plan.psbt_hex.is_some());
        assert!(plan.payload_hex.is_none());
        assert!(rpc.plan_bitcoin_redeem_bvm(hex::encode(owner.0), hex::encode(txid), 7, 0, None).is_err());
    }

    #[test]
    fn btc_payout_finality_certificate_is_served_by_display_hash() {
        let block_store = Arc::new(RwLock::new(InMemoryBlockStore::new()));
        // Consensus/internal order, as it appears inside an attestation.
        let mut internal = [0u8; 32];
        internal[0] = 0xff;
        internal[31] = 0x11;
        let cert = BtcPayoutFinalityCertificate {
            ace_chain_id: 122_766,
            bitcoin_network: 3,
            payout_block_hash: internal,
            payout_block_height: 100,
            observed_tip_hash: [0x52; 32],
            observed_tip_height: 105,
            validators: Vec::new(),
            attestations: Vec::new(),
        };
        block_store
            .write()
            .put_btc_payout_finality_cert(cert.clone());

        let shared = Arc::new(RpcState {
            state: Arc::new(RwLock::new(ShardedState::new())),
            block_store,
            mempool: Arc::new(Mempool::new(MempoolConfig::default())),
            mempool_notify: None,
            current_slot: Arc::new(AtomicU64::new(0)),
            peer_count: Arc::new(AtomicU64::new(0)),
            peer_snapshot: Arc::new(std::sync::RwLock::new(Vec::new())),
            chain_id: 122_766,
            genesis_time_ms: 0,
            native_token: None,
            tx_receipt_store: Arc::new(RwLock::new(TxReceiptStore::new())),
            eth_events: Arc::new(EthEventHub::new(16)),
            outbound_tx: None,
            otp_store: Arc::new(parking_lot::RwLock::new(HashMap::new())),
            tps_samples: Arc::new(parking_lot::RwLock::new(VecDeque::new())),
            validator_admission_policy: "devnet-derived".into(),
            founder_id_com: None,
            validator_count: 1,
            validator: false,
            public_node_roles: vec!["rpc".into()],
            public_rpc: true,
            encrypted_lane: None,
        });
        let rpc = AceRpcImpl { shared };

        // Callers pass the hash the way `bitcoin-cli` prints it: byte-reversed.
        let mut display = internal;
        display.reverse();
        assert_eq!(
            rpc.get_btc_payout_finality_certificate(hex::encode(display))
                .unwrap(),
            Some(cert)
        );
        assert_eq!(
            rpc.get_btc_payout_finality_certificate(format!("0x{}", hex::encode(display)))
                .unwrap()
                .map(|found| found.payout_block_height),
            Some(100)
        );

        // Internal order, malformed hex and wrong-length input all miss rather
        // than returning some other block's certificate.
        assert!(rpc
            .get_btc_payout_finality_certificate(hex::encode(internal))
            .unwrap()
            .is_none());
        assert!(rpc
            .get_btc_payout_finality_certificate("not-hex".into())
            .unwrap()
            .is_none());
        assert!(rpc
            .get_btc_payout_finality_certificate("ff11".into())
            .unwrap()
            .is_none());
    }

    #[test]
    fn node_contribution_reports_non_consensus_roles() {
        let shared = Arc::new(RpcState {
            state: Arc::new(RwLock::new(ShardedState::new())),
            block_store: Arc::new(RwLock::new(InMemoryBlockStore::new())),
            mempool: Arc::new(Mempool::new(MempoolConfig::default())),
            mempool_notify: None,
            current_slot: Arc::new(AtomicU64::new(0)),
            peer_count: Arc::new(AtomicU64::new(0)),
            peer_snapshot: Arc::new(std::sync::RwLock::new(Vec::new())),
            chain_id: 122_766,
            genesis_time_ms: 0,
            native_token: None,
            tx_receipt_store: Arc::new(RwLock::new(TxReceiptStore::new())),
            eth_events: Arc::new(EthEventHub::new(16)),
            outbound_tx: None,
            otp_store: Arc::new(parking_lot::RwLock::new(HashMap::new())),
            tps_samples: Arc::new(parking_lot::RwLock::new(VecDeque::new())),
            validator_admission_policy: "devnet-derived".into(),
            founder_id_com: None,
            validator_count: 3,
            validator: false,
            public_node_roles: vec!["rpc".into(), "archive".into(), "fullnode".into()],
            public_rpc: false,
            encrypted_lane: None,
        });
        let rpc = AceRpcImpl { shared };
        let contribution = rpc.get_node_contribution().unwrap();

        assert!(contribution.public_rpc);
        assert!(contribution.tx_relay);
        assert!(contribution.block_relay);
        assert!(contribution.archive);
        assert!(!contribution.consensus_participant);
        assert_eq!(contribution.roles, vec!["rpc", "archive", "relay"]);
    }

    #[test]
    fn validator_candidate_check_reports_expected_devnet_key() {
        let candidate = [0x44; 32];
        let shared = Arc::new(RpcState {
            state: Arc::new(RwLock::new(ShardedState::new())),
            block_store: Arc::new(RwLock::new(InMemoryBlockStore::new())),
            mempool: Arc::new(Mempool::new(MempoolConfig::default())),
            mempool_notify: None,
            current_slot: Arc::new(AtomicU64::new(0)),
            peer_count: Arc::new(AtomicU64::new(0)),
            peer_snapshot: Arc::new(std::sync::RwLock::new(Vec::new())),
            chain_id: 122_766,
            genesis_time_ms: 0,
            native_token: None,
            tx_receipt_store: Arc::new(RwLock::new(TxReceiptStore::new())),
            eth_events: Arc::new(EthEventHub::new(16)),
            outbound_tx: None,
            otp_store: Arc::new(parking_lot::RwLock::new(HashMap::new())),
            tps_samples: Arc::new(parking_lot::RwLock::new(VecDeque::new())),
            validator_admission_policy: "devnet-derived".into(),
            founder_id_com: Some(hex::encode([0xA5; 32])),
            validator_count: 3,
            validator: false,
            public_node_roles: Vec::new(),
            public_rpc: false,
            encrypted_lane: None,
        });
        let rpc = AceRpcImpl { shared };
        let check = rpc
            .check_validator_candidate(hex::encode(candidate), String::new())
            .unwrap();

        assert!(check.eligible);
        assert_eq!(check.admission_policy, "devnet-derived");
        assert!(check.expected_signing_pubkey.is_some());
        assert!(check.errors.is_empty());
    }

    /// Under founder-provided admission the precheck accepts the key lengths
    /// `ace_approveValidator` accepts: Ed25519 (32 bytes) and ML-DSA-44 (1312 bytes).
    #[test]
    fn founder_provided_candidate_check_accepts_ed25519_and_ml_dsa_44_keys() {
        let shared = Arc::new(RpcState {
            state: Arc::new(RwLock::new(ShardedState::new())),
            block_store: Arc::new(RwLock::new(InMemoryBlockStore::new())),
            mempool: Arc::new(Mempool::new(MempoolConfig::default())),
            mempool_notify: None,
            current_slot: Arc::new(AtomicU64::new(0)),
            peer_count: Arc::new(AtomicU64::new(0)),
            peer_snapshot: Arc::new(std::sync::RwLock::new(Vec::new())),
            chain_id: 122_766,
            genesis_time_ms: 0,
            native_token: None,
            tx_receipt_store: Arc::new(RwLock::new(TxReceiptStore::new())),
            eth_events: Arc::new(EthEventHub::new(16)),
            outbound_tx: None,
            otp_store: Arc::new(parking_lot::RwLock::new(HashMap::new())),
            tps_samples: Arc::new(parking_lot::RwLock::new(VecDeque::new())),
            validator_admission_policy: "founder-provided".into(),
            founder_id_com: Some(hex::encode([0xA5; 32])),
            validator_count: 3,
            validator: false,
            public_node_roles: Vec::new(),
            public_rpc: false,
            encrypted_lane: None,
        });
        let rpc = AceRpcImpl { shared };
        let check = |len: usize| {
            rpc.check_validator_candidate(hex::encode([0x44; 32]), hex::encode(vec![7u8; len]))
                .unwrap()
                .eligible
        };
        assert!(check(32));
        assert!(check(1312));
        assert!(!check(33));
    }

    /// Block N+1 executes its parent's decrypted inner transactions before its own, so a
    /// receipt's position is not its transaction's index in `block.transactions`.
    /// The SA2 redaction and the native lookup find the block's own transaction behind them.
    #[test]
    fn receipt_positions_after_decrypted_transactions_map_to_the_block_transactions() {
        use ace_runtime::types::block::{Block, BlockHeader, EncryptedLaneResolution, EnvelopeVerdict};

        let mut mint_payload = vec![ace_n_vm::svm::OP_SVM_INVOKE];
        mint_payload.extend_from_slice(&ace_n_vm::svm::programs::NFT_PROGRAM_ID);
        mint_payload.extend_from_slice(&[0x00, 0x12]);
        assert!(ace_n_vm::svm::programs::is_vadar_sa2_mint_payload(&mint_payload));
        let mint = Transaction::new(
            mint_payload,
            Attestation {
                obj_hash: [7u8; 32],
                idcom: [1u8; 32],
                domain: Domain::new(1, 6),
                context_tag: [0u8; 16],
                credential: ace_runtime::crypto::TaggedSignature::ed25519([0u8; 64]),
            },
        );
        let block = Block {
            header: BlockHeader {
                slot: 6,
                parent_hash: [5u8; 32],
                state_root: [1u8; 32],
                tx_merkle_root: [2u8; 32],
                attest_merkle_root: [2u8; 32],
                poh_hash: [4u8; 32],
                leader_idcom: [3u8; 32],
                timestamp: 3400,
                tx_count: 1,
                round: 0,
                next_committee_root: [0u8; 32],
                mev_ace_material_hash: [0u8; 32],
            },
            transactions: vec![mint.clone()],
            mev_ace: EncryptedLaneResolution {
                verdicts: vec![EnvelopeVerdict::Valid { k: [1u8; 32] }],
                responses: vec![],
            },
            encrypted: vec![],
            round_timeouts: Vec::new(),
        };
        assert!(crate::encrypted_lane::own_transaction_at(&block, 0).is_none());
        assert_eq!(crate::encrypted_lane::own_transaction_at(&block, 1), Some(&mint));

        // The mint's receipt is at position 1, after the decrypted transaction's.
        let nft_program = hex::encode(ace_n_vm::nft_runtime::nft_program_account_id().as_bytes());
        let mut receipt = make_receipt(6, 1, 0x31);
        receipt.state_changes = vec![RpcStateChange::StorageChange {
            account: nft_program,
            slot: hex::encode([0u8; 32]),
            old_value: hex::encode([0u8; 32]),
            new_value: hex::encode([0x5au8; 32]),
        }];
        super::redact_vadar_sa2_receipt(&mut receipt, Some(&block));
        let RpcStateChange::StorageChange { new_value, .. } = &receipt.state_changes[0] else {
            panic!("storage change expected");
        };
        assert_eq!(*new_value, hex::encode([0u8; 32]));
    }

    /// ace_getBlockTransactions numbers the block's own
    /// transactions after its decrypted ones, ace_getTransactionByHash finds a decrypted inner
    /// transaction under its env_hash, and a receipt whose block is not stored is redacted.
    #[test]
    fn ace_lookups_place_decrypted_transactions_and_redact_without_the_block() {
        use ace_runtime::types::block::{Block, BlockHeader, EncryptedLaneResolution, EnvelopeVerdict};
        use ace_model::block_store::BlockStore as _;

        let own = Transaction::new(
            vec![0x01, 7],
            Attestation {
                obj_hash: [7u8; 32],
                idcom: [1u8; 32],
                domain: Domain::new(1, 6),
                context_tag: [0u8; 16],
                credential: ace_runtime::crypto::TaggedSignature::ed25519([0u8; 64]),
            },
        );
        let block = Block {
            header: BlockHeader {
                slot: 6,
                parent_hash: [5u8; 32],
                state_root: [1u8; 32],
                tx_merkle_root: [2u8; 32],
                attest_merkle_root: [2u8; 32],
                poh_hash: [4u8; 32],
                leader_idcom: [3u8; 32],
                timestamp: 3400,
                tx_count: 1,
                round: 0,
                next_committee_root: [0u8; 32],
                mev_ace_material_hash: [0u8; 32],
            },
            transactions: vec![own.clone()],
            mev_ace: EncryptedLaneResolution {
                verdicts: vec![EnvelopeVerdict::Valid { k: [1u8; 32] }],
                responses: vec![],
            },
            encrypted: vec![],
            round_timeouts: Vec::new(),
        };
        let mut decrypted = make_receipt(6, 0, 0xe1);
        decrypted.encrypted_inner = Some(crate::types::RpcEncryptedInner {
            payload: "12".to_string() + &"22".repeat(20),
            nonce: 4,
            evm_from: hex::encode([8u8; 20]),
        });
        let mut own_receipt = make_receipt(6, 1, 0);
        own_receipt.transaction_hash = hex::encode(own.tx_hash());
        let shared = Arc::new(RpcState {
            state: Arc::new(RwLock::new(ShardedState::new())),
            block_store: Arc::new(RwLock::new(InMemoryBlockStore::new())),
            mempool: Arc::new(Mempool::new(MempoolConfig::default())),
            mempool_notify: None,
            current_slot: Arc::new(AtomicU64::new(0)),
            peer_count: Arc::new(AtomicU64::new(0)),
            peer_snapshot: Arc::new(std::sync::RwLock::new(Vec::new())),
            chain_id: 122_766,
            genesis_time_ms: 0,
            native_token: None,
            tx_receipt_store: Arc::new(RwLock::new(TxReceiptStore::new())),
            eth_events: Arc::new(EthEventHub::new(16)),
            outbound_tx: None,
            otp_store: Arc::new(parking_lot::RwLock::new(HashMap::new())),
            tps_samples: Arc::new(parking_lot::RwLock::new(VecDeque::new())),
            validator_admission_policy: "devnet-derived".into(),
            founder_id_com: None,
            validator_count: 3,
            validator: false,
            public_node_roles: Vec::new(),
            public_rpc: false,
            encrypted_lane: None,
        });
        shared.block_store.write().put_block(block.clone()).unwrap();
        shared.tx_receipt_store.write().put_receipts(vec![decrypted.clone(), own_receipt]);
        let rpc = AceRpcImpl { shared };

        let listed = rpc.get_block_transactions(6).unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].index, 1, "after the decrypted transaction at position 0");
        let by_own = rpc.get_transaction_by_hash(hex::encode(own.tx_hash())).unwrap().unwrap();
        assert_eq!((by_own.transaction_index, by_own.transaction.index), (1, 1));

        let by_env = rpc.get_transaction_by_hash(hex::encode([0xe1u8; 32])).unwrap().unwrap();
        assert_eq!(by_env.transaction_index, 0);
        assert_eq!(by_env.transaction.tx_hash, hex::encode([0xe1u8; 32]));
        assert_eq!((by_env.transaction.vm_type.as_str(), by_env.transaction.op_name.as_str()), ("EVM", "Transfer"));
        assert_eq!(by_env.transaction.sig_algorithm, "none");

        // No block: the transaction cannot be read, so the NFT-program storage change is blanked.
        let nft_program = hex::encode(ace_n_vm::nft_runtime::nft_program_account_id().as_bytes());
        let mut orphan = make_receipt(9, 0, 0x31);
        orphan.state_changes = vec![RpcStateChange::StorageChange {
            account: nft_program,
            slot: hex::encode([0u8; 32]),
            old_value: hex::encode([0x11u8; 32]),
            new_value: hex::encode([0x5au8; 32]),
        }];
        super::redact_vadar_sa2_receipt(&mut orphan, None);
        let RpcStateChange::StorageChange { old_value, new_value, .. } = &orphan.state_changes[0] else {
            panic!("storage change expected");
        };
        assert_eq!((old_value.as_str(), new_value.as_str()), (hex::encode([0u8; 32]).as_str(), hex::encode([0u8; 32]).as_str()));
    }

    /// An SA2 mint inside an atomic batch is redacted, both as a block's own
    /// plaintext batch and as a decrypted inner batch, whose receipt also loses its inner payload.
    #[test]
    fn sa2_mints_inside_atomic_batches_are_redacted_in_receipts() {
        use ace_runtime::types::block::{Block, BlockHeader, EncryptedLaneResolution, EnvelopeVerdict};

        let mut mint_payload = vec![ace_n_vm::svm::OP_SVM_INVOKE];
        mint_payload.extend_from_slice(&ace_n_vm::svm::programs::NFT_PROGRAM_ID);
        mint_payload.extend_from_slice(&[0x00, 0x12]);
        // Another SVM invoke first: only the second call is the SA2 mint.
        let mut other_call = vec![ace_n_vm::svm::OP_SVM_INVOKE];
        other_call.extend_from_slice(&[0x44; 32]);
        other_call.push(0x00);
        let batch = TransactionOp::AtomicBatch { nonce: 2, calls: vec![other_call, mint_payload] }.encode();
        assert!(ace_engine::TransactionOp::decode(&batch).is_ok());
        let own_batch = Transaction::new(
            batch.clone(),
            Attestation {
                obj_hash: [7u8; 32],
                idcom: [1u8; 32],
                domain: Domain::new(1, 6),
                context_tag: [0u8; 16],
                credential: ace_runtime::crypto::TaggedSignature::ed25519([0u8; 64]),
            },
        );
        let block = Block {
            header: BlockHeader {
                slot: 6,
                parent_hash: [5u8; 32],
                state_root: [1u8; 32],
                tx_merkle_root: [2u8; 32],
                attest_merkle_root: [2u8; 32],
                poh_hash: [4u8; 32],
                leader_idcom: [3u8; 32],
                timestamp: 3400,
                tx_count: 1,
                round: 0,
                next_committee_root: [0u8; 32],
                mev_ace_material_hash: [0u8; 32],
            },
            transactions: vec![own_batch],
            mev_ace: EncryptedLaneResolution {
                verdicts: vec![EnvelopeVerdict::Valid { k: [1u8; 32] }],
                responses: vec![],
            },
            encrypted: vec![],
            round_timeouts: Vec::new(),
        };
        let nft_program = hex::encode(ace_n_vm::nft_runtime::nft_program_account_id().as_bytes());
        let sealed_change = || RpcStateChange::StorageChange {
            account: nft_program.clone(),
            slot: hex::encode([0u8; 32]),
            old_value: hex::encode([0u8; 32]),
            new_value: hex::encode([0x5au8; 32]),
        };
        let blanked = |receipt: &RpcTransactionReceipt| {
            matches!(&receipt.state_changes[0], RpcStateChange::StorageChange { new_value, .. } if *new_value == hex::encode([0u8; 32]))
        };

        let mut own = make_receipt(6, 1, 0x31);
        own.state_changes = vec![sealed_change()];
        super::redact_vadar_sa2_receipt(&mut own, Some(&block));
        assert!(blanked(&own));

        let mut decrypted = make_receipt(6, 0, 0x32);
        decrypted.state_changes = vec![sealed_change()];
        decrypted.encrypted_inner = Some(crate::types::RpcEncryptedInner {
            payload: hex::encode(&batch),
            nonce: 9,
            evm_from: hex::encode([8u8; 20]),
        });
        super::redact_vadar_sa2_receipt(&mut decrypted, Some(&block));
        assert!(blanked(&decrypted));
        assert_eq!(decrypted.encrypted_inner.unwrap().payload, "");
    }

    fn make_receipt(slot: u64, index: u32, fill: u8) -> RpcTransactionReceipt {
        RpcTransactionReceipt {
            transaction_hash: hex::encode([fill; 32]),
            external_transaction_hash: None,
            block_slot: slot,
            block_hash: hex::encode([slot as u8; 32]),
            transaction_index: index,
            from: hex::encode([9u8; 32]),
            status: true,
            error: None,
            state_changes: vec![],
            gas_used: None,
            contract_address: None,
            evm_logs: vec![],
            encrypted_inner: None,
        }
    }

    fn make_signed_transfer_tx(
        sender_seed: [u8; 32],
        sender: AccountId,
        nonce: u64,
        recipient: AccountId,
        amount: u64,
    ) -> Transaction {
        let payload = TransactionOp::Transfer {
            nonce,
            to: recipient,
            amount,
        }
        .encode();
        let mut obj_hash = [0u8; 32];
        obj_hash.copy_from_slice(&Sha256::digest(&payload));
        let domain = Domain::new(122_766, 0);
        Transaction::new(
            payload,
            Attestation {
                obj_hash,
                idcom: sender.0,
                domain,
                context_tag: [0u8; 16],
                credential: make_credential(
                    &sender_seed,
                    &obj_hash,
                    &sender.0,
                    &domain,
                    &[0u8; 16],
                ),
            },
        )
    }

    /// Regression: a block that included an already-committed transaction again
    /// (its execution then failed) replaced the first, successful receipt under
    /// the same hash. The hash index keeps the first committed inclusion; the
    /// later one stays listed under its own block only.
    #[test]
    fn a_later_inclusion_of_the_same_tx_hash_keeps_the_first_receipt() {
        let mut store = TxReceiptStore::new();
        let first = make_receipt(4781, 0, 0x2b);
        let mut again = make_receipt(4783, 0, 0x2b);
        again.status = false;
        again.error = Some("PrivateNote nullifier already consumed".into());
        let hash: [u8; 32] = [0x2b; 32];

        store.put_receipts(vec![first.clone()]);
        store.put_receipts(vec![again.clone()]);
        assert_eq!(store.get_location(&hash), Some((4781, 0)));
        assert!(store.get_receipt(4781, 0).unwrap().status);
        // The later inclusion is still a receipt of its own block.
        assert_eq!(store.get_receipts_for_slot(4783).len(), 1);

        // Removing the later block (for example a rollback) leaves the first.
        store.remove_receipts_for_slot(4783);
        assert_eq!(store.get_location(&hash), Some((4781, 0)));

        // Once the first inclusion is gone, the index moves to the next one
        // still held, as rebuilding the index from the receipts would.
        store.put_receipts(vec![again.clone()]);
        store.remove_receipts_for_slot(4781);
        assert_eq!(store.get_location(&hash), Some((4783, 0)));
        store.rebuild_indexes();
        assert_eq!(store.get_location(&hash), Some((4783, 0)));

        // Arrival order does not matter: the earliest inclusion wins.
        let mut reversed = TxReceiptStore::new();
        reversed.put_receipts(vec![again]);
        reversed.put_receipts(vec![first]);
        assert_eq!(reversed.get_location(&hash), Some((4781, 0)));
    }

    /// Regression: a transaction whose first inclusion failed without
    /// consuming its nonce (for example a nonce ahead of the account) can be
    /// included again and take effect; the hash index answered with the failed
    /// first receipt. It now answers with the earliest inclusion that took
    /// effect, and with the earliest inclusion when none did.
    #[test]
    fn a_receipt_hash_answers_with_the_inclusion_that_took_effect() {
        let hash: [u8; 32] = [0x2c; 32];
        let mut failed = make_receipt(4781, 0, 0x2c);
        failed.status = false;
        failed.error = Some("invalid nonce".into());
        let succeeded = make_receipt(4783, 0, 0x2c);
        let mut failed_again = make_receipt(4785, 0, 0x2c);
        failed_again.status = false;

        let mut store = TxReceiptStore::new();
        store.put_receipts(vec![failed.clone()]);
        assert_eq!(store.get_location(&hash), Some((4781, 0)));
        store.put_receipts(vec![succeeded.clone()]);
        store.put_receipts(vec![failed_again.clone()]);
        assert_eq!(store.get_location(&hash), Some((4783, 0)));
        store.rebuild_indexes();
        assert_eq!(store.get_location(&hash), Some((4783, 0)));

        // Without the inclusion that took effect, the earliest one answers.
        store.remove_receipts_for_slot(4783);
        assert_eq!(store.get_location(&hash), Some((4781, 0)));

        // Arrival order does not matter.
        let mut reversed = TxReceiptStore::new();
        reversed.put_receipts(vec![failed_again]);
        reversed.put_receipts(vec![succeeded]);
        reversed.put_receipts(vec![failed]);
        assert_eq!(reversed.get_location(&hash), Some((4783, 0)));
    }

    /// Regression: the eviction queue recorded tx hashes, so the entry of a
    /// receipt removed by a rollback resolved to that hash's next receipt and
    /// evicted it early, raising the history floor past receipts still held.
    #[test]
    fn a_stale_queue_entry_after_rollback_evicts_nothing() {
        let mut store = TxReceiptStore::with_max_receipts(2);
        store.put_receipts(vec![make_receipt(10, 0, 0x48)]);
        store.put_receipts(vec![make_receipt(11, 0, 0x58)]);
        store.remove_receipts_for_slot(10);
        // The same transaction commits again at a later height.
        store.put_receipts(vec![make_receipt(20, 0, 0x48)]);
        store.put_receipts(vec![make_receipt(21, 0, 0x43)]);

        // Over capacity by one: the oldest receipt held (slot 11) goes.
        assert_eq!(store.get_receipt(11, 0), None);
        assert!(store.get_receipt(20, 0).is_some());
        assert!(store.get_receipt(21, 0).is_some());
        assert_eq!(store.history_floor(), 12);
        // The next persist keeps every receipt still held.
        assert!(store.history_floor() <= store.oldest_slot().unwrap());
    }

    /// Regression: rewriting a receipt position (same hash) left a second queue
    /// entry for that hash, which later evicted the hash's next inclusion early.
    #[test]
    fn a_rewritten_receipt_position_leaves_no_stale_eviction() {
        let mut store = TxReceiptStore::with_max_receipts(2);
        store.put_receipts(vec![make_receipt(10, 0, 0x48)]);
        store.put_receipts(vec![make_receipt(10, 0, 0x48)]);
        store.put_receipts(vec![make_receipt(11, 0, 0x58)]);
        store.put_receipts(vec![make_receipt(20, 0, 0x48)]);
        // Capacity 2: slot 10 went first.
        assert_eq!(store.get_receipt(10, 0), None);
        assert_eq!(store.history_floor(), 11);

        store.put_receipts(vec![make_receipt(21, 0, 0x43)]);
        assert_eq!(store.get_receipt(11, 0), None, "slot 11 is now the oldest held");
        assert!(store.get_receipt(20, 0).is_some(), "the later inclusion of the hash stays");
        assert_eq!(store.get_location(&[0x48; 32]), Some((20, 0)));
        assert_eq!(store.history_floor(), 12);
        assert!(store.history_floor() <= store.oldest_slot().unwrap());
    }

    /// Regression: eviction followed write order while the history floor
    /// assumed slot order, so a lower slot written later (or rewritten) stayed
    /// held below the floor and the next persist deleted its row.
    #[test]
    fn receipts_written_out_of_slot_order_evict_the_lowest_slot() {
        let mut store = TxReceiptStore::with_max_receipts(1);
        store.put_receipts(vec![make_receipt(11, 0, 0x58)]);
        store.put_receipts(vec![make_receipt(10, 0, 0x48)]);
        assert_eq!(store.get_receipt(10, 0), None);
        assert!(store.get_receipt(11, 0).is_some());
        assert_eq!(store.history_floor(), 11);

        let mut rewritten = TxReceiptStore::with_max_receipts(2);
        rewritten.put_receipts(vec![make_receipt(10, 0, 0x48)]);
        rewritten.put_receipts(vec![make_receipt(11, 0, 0x58)]);
        rewritten.put_receipts(vec![make_receipt(10, 0, 0x48)]);
        rewritten.put_receipts(vec![make_receipt(12, 0, 0x43)]);
        assert_eq!(rewritten.get_receipt(10, 0), None);
        assert!(rewritten.get_receipt(11, 0).is_some());
        assert_eq!(rewritten.history_floor(), 11);
        assert!(rewritten.history_floor() <= rewritten.oldest_slot().unwrap());
    }

    #[test]
    fn remove_receipts_for_slot_prunes_receipt_and_hash_index() {
        let mut store = TxReceiptStore::new();
        let keep = make_receipt(10, 0, 1);
        let remove = make_receipt(11, 0, 2);
        let keep_hash: [u8; 32] = hex::decode(&keep.transaction_hash)
            .unwrap()
            .try_into()
            .unwrap();
        let remove_hash: [u8; 32] = hex::decode(&remove.transaction_hash)
            .unwrap()
            .try_into()
            .unwrap();

        store.put_receipts(vec![keep.clone(), remove.clone()]);
        store.remove_receipts_for_slot(11);

        assert_eq!(store.get_location(&keep_hash), Some((10, 0)));
        assert_eq!(store.get_receipt(10, 0), Some(keep));
        assert_eq!(store.get_location(&remove_hash), None);
        assert_eq!(store.get_receipt(11, 0), None);
    }

    #[test]
    fn account_and_token_indexes_return_newest_first_without_full_scan() {
        let account_a = hex::encode([0xAAu8; 32]);
        let account_b = hex::encode([0xBBu8; 32]);
        let program = hex::encode(token_runtime::token_program_account_id().0);
        let slot_a = hex::encode([0x11u8; 32]);
        let slot_b = hex::encode([0x22u8; 32]);

        let mut unrelated = make_receipt(1, 0, 1);
        unrelated.from = account_b.clone();

        let mut older = make_receipt(2, 0, 2);
        older.from = account_a.clone();
        older.state_changes = vec![RpcStateChange::BalanceChange {
            account: account_a.clone(),
            old: 0,
            new: 1,
        }];

        let mut newer = make_receipt(3, 0, 3);
        newer.from = hex::encode([0xFFu8; 32]);
        newer.state_changes = vec![RpcStateChange::StorageChange {
            account: program.clone(),
            slot: slot_a.clone(),
            old_value: hex::encode([0u8; 32]),
            new_value: hex::encode([1u8; 32]),
        }];

        let mut also_token = make_receipt(4, 0, 4);
        also_token.from = account_a.clone();
        also_token.state_changes = vec![
            RpcStateChange::BalanceChange {
                account: account_a.clone(),
                old: 1,
                new: 2,
            },
            RpcStateChange::StorageChange {
                account: program,
                slot: slot_b.clone(),
                old_value: hex::encode([0u8; 32]),
                new_value: hex::encode([2u8; 32]),
            },
        ];

        let mut store = TxReceiptStore::new();
        store.put_receipts(vec![
            unrelated,
            older.clone(),
            newer.clone(),
            also_token.clone(),
        ]);

        let account_hits = store.receipts_for_account(&account_a, 10);
        assert_eq!(
            account_hits
                .iter()
                .map(|r| r.transaction_hash.clone())
                .collect::<Vec<_>>(),
            vec![
                also_token.transaction_hash.clone(),
                older.transaction_hash.clone()
            ]
        );

        // Bech32m query must hit receipts indexed from hex (and the reverse).
        let account_a_bech32 = ace_runtime::crypto::encode_native_address(
            &[0xAAu8; 32],
            ace_runtime::crypto::network_for_chain_id(122_766),
        );
        let bech32_hits = store.receipts_for_account(&account_a_bech32, 10);
        assert_eq!(
            bech32_hits
                .iter()
                .map(|r| r.transaction_hash.clone())
                .collect::<Vec<_>>(),
            vec![
                also_token.transaction_hash.clone(),
                older.transaction_hash.clone()
            ]
        );

        let mut slots = BTreeSet::new();
        slots.insert(slot_a.to_lowercase());
        slots.insert(slot_b.to_lowercase());
        let token_hits = store.receipts_for_token_slots(&slots, 10);
        assert_eq!(
            token_hits
                .iter()
                .map(|r| r.transaction_hash.clone())
                .collect::<Vec<_>>(),
            vec![
                also_token.transaction_hash.clone(),
                newer.transaction_hash.clone()
            ]
        );

        // Eviction must drop secondary indexes too.
        let mut tiny = TxReceiptStore::with_max_receipts(1);
        tiny.put_receipts(vec![older.clone()]);
        tiny.put_receipts(vec![also_token.clone()]);
        assert!(tiny
            .receipts_for_account(&account_a, 10)
            .iter()
            .all(|r| { r.transaction_hash == also_token.transaction_hash }));
        assert_eq!(tiny.get_receipt(2, 0), None);
    }

    #[test]
    fn external_hash_aliases_resolve_to_same_receipt() {
        let mut store = TxReceiptStore::new();
        let mut receipt = make_receipt(12, 3, 7);
        receipt.external_transaction_hash = Some(hex::encode([8u8; 32]));

        let internal_hash: [u8; 32] = hex::decode(&receipt.transaction_hash)
            .unwrap()
            .try_into()
            .unwrap();
        let external_hash: [u8; 32] =
            hex::decode(receipt.external_transaction_hash.as_ref().unwrap())
                .unwrap()
                .try_into()
                .unwrap();

        store.put_receipts(vec![receipt.clone()]);

        assert_eq!(store.get_location(&internal_hash), Some((12, 3)));
        assert_eq!(store.get_location(&external_hash), Some((12, 3)));
        assert_eq!(store.get_receipt(12, 3), Some(receipt));
    }

    #[test]
    fn snapshot_file_loads() {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!("ace-rpc-receipts-{unique}.bin"));
        let receipt = make_receipt(13, 1, 9);
        let tx_hash: [u8; 32] = hex::decode(&receipt.transaction_hash)
            .unwrap()
            .try_into()
            .unwrap();
        let snapshot = super::TxReceiptStoreSnapshot {
            by_hash: vec![(receipt.transaction_hash.clone(), (13, 1))],
            receipts: vec![(13, 1, receipt.clone())],
            insertion_order: vec![receipt.transaction_hash.clone()],
            max_receipts: 32,
        };
        std::fs::write(&path, serde_json::to_vec(&snapshot).unwrap()).unwrap();

        let reopened = TxReceiptStore::from_snapshot_file(&path, 32).unwrap();
        assert_eq!(reopened.get_location(&tx_hash), Some((13, 1)));
        assert_eq!(reopened.get_receipt(13, 1), Some(receipt));

        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn eviction_removes_all_hash_aliases_for_old_receipt() {
        let mut store = TxReceiptStore::with_max_receipts(1);
        let mut first = make_receipt(20, 0, 1);
        first.external_transaction_hash = Some(hex::encode([2u8; 32]));
        let mut second = make_receipt(21, 0, 3);
        second.external_transaction_hash = Some(hex::encode([4u8; 32]));

        let first_internal: [u8; 32] = hex::decode(&first.transaction_hash)
            .unwrap()
            .try_into()
            .unwrap();
        let first_external: [u8; 32] =
            hex::decode(first.external_transaction_hash.as_ref().unwrap())
                .unwrap()
                .try_into()
                .unwrap();
        let second_internal: [u8; 32] = hex::decode(&second.transaction_hash)
            .unwrap()
            .try_into()
            .unwrap();
        let second_external: [u8; 32] =
            hex::decode(second.external_transaction_hash.as_ref().unwrap())
                .unwrap()
                .try_into()
                .unwrap();

        store.put_receipts(vec![first]);
        store.put_receipts(vec![second.clone()]);

        assert_eq!(store.get_location(&first_internal), None);
        assert_eq!(store.get_location(&first_external), None);
        assert_eq!(store.get_location(&second_internal), Some((21, 0)));
        assert_eq!(store.get_location(&second_external), Some((21, 0)));
        assert_eq!(store.get_receipt(21, 0), Some(second));
    }

    #[test]
    fn evicted_receipt_height_is_listed_for_the_next_persist() {
        let mut store = TxReceiptStore::with_max_receipts(1);
        store.put_receipts(vec![make_receipt(20, 0, 1)]);
        store.take_unpersisted_slots();
        let second = make_receipt(21, 0, 3);
        store.put_receipts(vec![second.clone()]);

        assert_eq!(store.history_floor(), 21);
        assert_eq!(
            store.take_unpersisted_slots(),
            vec![(20, Vec::new()), (21, vec![second])]
        );
    }

    /// Regression: eviction took single receipts, so a height could be held
    /// in part while the history floor had already passed it; the next persist
    /// deleted that height's row, and after a restart its remaining receipts
    /// no longer answered hash lookups. Eviction now takes whole heights.
    #[cfg(feature = "persistence")]
    #[test]
    fn receipt_eviction_inside_a_height_answers_the_same_lookups_after_a_restart() {
        use ace_model::{ReceiptRows, RocksDbStateDB};
        let tmp = tempfile::TempDir::new().unwrap();
        let mut db = RocksDbStateDB::open(tmp.path().join("state")).unwrap();
        let persist = |store: &mut TxReceiptStore, db: &mut RocksDbStateDB| {
            let rows = store
                .take_unpersisted_slots()
                .into_iter()
                .map(|(height, receipts)| {
                    let bytes = if receipts.is_empty() {
                        Vec::new()
                    } else {
                        serde_json::to_vec(&receipts).unwrap()
                    };
                    (height, bytes)
                })
                .collect();
            db.persist_receipt_rows(&ReceiptRows {
                replace_all: false,
                keep_from: store.history_floor(),
                rows,
            })
            .unwrap();
        };

        let mut store = TxReceiptStore::with_max_receipts(3);
        store.put_receipts(vec![make_receipt(10, 0, 0x10), make_receipt(10, 1, 0x11)]);
        persist(&mut store, &mut db);
        // Four receipts against a capacity of three: height 10 goes as a whole.
        store.put_receipts(vec![make_receipt(11, 0, 0x20), make_receipt(11, 1, 0x21)]);
        persist(&mut store, &mut db);

        let mut reloaded = TxReceiptStore::with_max_receipts(3);
        for (_, bytes) in db.receipt_rows().unwrap() {
            reloaded.put_receipts(serde_json::from_slice(&bytes).unwrap());
        }
        reloaded.raise_history_floor(db.receipt_history_floor().unwrap().unwrap_or(0));
        for fill in [0x10u8, 0x11, 0x20, 0x21] {
            assert_eq!(
                store.get_location(&[fill; 32]),
                reloaded.get_location(&[fill; 32]),
                "hash {fill:#x} answers the same before and after the restart"
            );
        }
        assert_eq!(store.history_floor(), reloaded.history_floor());
        assert_eq!(store.history_floor(), 11);
        assert!(store.get_receipts_for_slot(10).is_empty());
    }

    /// Eviction removes a height with many receipts in one pass and keeps the
    /// highest height even when it alone exceeds the capacity.
    #[test]
    fn receipt_eviction_takes_whole_heights_and_keeps_the_highest() {
        let mut store = TxReceiptStore::with_max_receipts(2);
        store.put_receipts((0..3).map(|i| make_receipt(5, i, 0x30 + i as u8)).collect());
        assert_eq!(store.get_receipts_for_slot(5).len(), 3);
        assert_eq!(store.history_floor(), 0);

        store.put_receipts(vec![make_receipt(6, 0, 0x40)]);
        assert!(store.get_receipts_for_slot(5).is_empty());
        assert_eq!(store.get_location(&[0x30; 32]), None);
        assert_eq!(store.get_location(&[0x40; 32]), Some((6, 0)));
        assert_eq!(store.history_floor(), 6);
    }

    #[test]
    fn replacing_receipt_cleans_old_hash_aliases() {
        let mut store = TxReceiptStore::new();
        let mut first = make_receipt(30, 0, 5);
        first.external_transaction_hash = Some(hex::encode([6u8; 32]));
        let mut replacement = make_receipt(30, 0, 7);
        replacement.external_transaction_hash = Some(hex::encode([8u8; 32]));

        let first_internal: [u8; 32] = hex::decode(&first.transaction_hash)
            .unwrap()
            .try_into()
            .unwrap();
        let first_external: [u8; 32] =
            hex::decode(first.external_transaction_hash.as_ref().unwrap())
                .unwrap()
                .try_into()
                .unwrap();
        let replacement_internal: [u8; 32] = hex::decode(&replacement.transaction_hash)
            .unwrap()
            .try_into()
            .unwrap();
        let replacement_external: [u8; 32] =
            hex::decode(replacement.external_transaction_hash.as_ref().unwrap())
                .unwrap()
                .try_into()
                .unwrap();

        store.put_receipts(vec![first]);
        store.put_receipts(vec![replacement.clone()]);

        assert_eq!(store.get_location(&first_internal), None);
        assert_eq!(store.get_location(&first_external), None);
        assert_eq!(store.get_location(&replacement_internal), Some((30, 0)));
        assert_eq!(store.get_location(&replacement_external), Some((30, 0)));
        assert_eq!(store.get_receipt(30, 0), Some(replacement));
    }

    #[test]
    fn collect_matching_logs_respects_slot_range() {
        let mut store = TxReceiptStore::new();
        let mut first = make_receipt(40, 0, 1);
        first.evm_logs.push(crate::types::EthLog {
            address: "0x1111111111111111111111111111111111111111".into(),
            topics: vec![],
            data: "0x".into(),
            block_number: "0x28".into(),
            transaction_hash: "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                .into(),
            transaction_index: "0x0".into(),
            block_hash: "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".into(),
            log_index: "0x0".into(),
            removed: false,
        });
        let mut second = make_receipt(41, 0, 2);
        second.evm_logs.push(crate::types::EthLog {
            address: "0x2222222222222222222222222222222222222222".into(),
            topics: vec![],
            data: "0x".into(),
            block_number: "0x29".into(),
            transaction_hash: "0xcccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
                .into(),
            transaction_index: "0x0".into(),
            block_hash: "0xdddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd".into(),
            log_index: "0x0".into(),
            removed: false,
        });

        store.put_receipts(vec![first, second]);

        let logs = store.collect_matching_logs(Some(41), Some(41), 10, |_| true);
        assert_eq!(logs.len(), 1);
        assert_eq!(
            logs[0].address,
            "0x2222222222222222222222222222222222222222"
        );
    }

    #[tokio::test]
    async fn rpc_gap_fill_wakes_proposer_after_future_backlog() {
        let sender_seed = [0x31; 32];
        let sender = AccountId([0x41; 32]);
        let recipient = AccountId([0x42; 32]);

        let mut state = ShardedState::new();
        state.insert(Account::with_auth(
            sender,
            1_000,
            auth_public_key_from_seed(&sender_seed),
        ));
        let mempool = Arc::new(Mempool::with_slot_and_state(
            MempoolConfig::default(),
            Arc::new(AtomicU64::new(0)),
            Arc::new(RwLock::new(state)),
        ));
        let notify = Arc::new(tokio::sync::Notify::new());
        let shared = RpcState {
            state: Arc::new(RwLock::new(ShardedState::new())),
            block_store: Arc::new(RwLock::new(InMemoryBlockStore::new())),
            mempool: Arc::clone(&mempool),
            mempool_notify: Some(Arc::clone(&notify)),
            current_slot: Arc::new(AtomicU64::new(0)),
            peer_count: Arc::new(AtomicU64::new(0)),
            peer_snapshot: Arc::new(std::sync::RwLock::new(Vec::new())),
            chain_id: 122_766,
            genesis_time_ms: 0,
            native_token: None,
            tx_receipt_store: Arc::new(RwLock::new(TxReceiptStore::new())),
            eth_events: Arc::new(EthEventHub::new(16)),
            outbound_tx: None,
            otp_store: Arc::new(parking_lot::RwLock::new(HashMap::new())),
            tps_samples: Arc::new(parking_lot::RwLock::new(VecDeque::new())),
            validator_admission_policy: "devnet-derived".into(),
            founder_id_com: None,
            validator_count: 0,
            validator: false,
            public_node_roles: Vec::new(),
            public_rpc: false,
            encrypted_lane: None,
        };

        for nonce in 1..=3 {
            let tx = make_signed_transfer_tx(sender_seed, sender, nonce, recipient, 1);
            shared
                .submit_transaction_to_mempool(tx)
                .expect("future backlog tx should be accepted");
        }

        assert_eq!(mempool.pending_count(), 3);
        assert_eq!(mempool.ready_count(), 0);
        assert!(
            tokio::time::timeout(Duration::from_millis(50), notify.notified())
                .await
                .is_err(),
            "future-only backlog should not wake the proposer",
        );

        let gap_fill_tx = make_signed_transfer_tx(sender_seed, sender, 0, recipient, 1);
        shared
            .submit_transaction_to_mempool(gap_fill_tx)
            .expect("gap-filling tx should be accepted");

        tokio::time::timeout(Duration::from_millis(200), notify.notified())
            .await
            .expect("gap-fill should wake the proposer");
        assert_eq!(mempool.pending_count(), 4);
        assert_eq!(mempool.ready_count(), 4);
    }

    fn make_test_block(slot: u64) -> ace_runtime::types::block::Block {
        ace_runtime::types::block::Block {
            header: ace_runtime::types::block::BlockHeader {
                slot,
                parent_hash: [0u8; 32],
                state_root: [1u8; 32],
                tx_merkle_root: [2u8; 32],
                attest_merkle_root: [2u8; 32],
                poh_hash: [4u8; 32],
                leader_idcom: [3u8; 32],
                timestamp: 1000 + slot * 400,
                tx_count: 0,
                round: 0,
                next_committee_root: [0u8; 32],
                mev_ace_material_hash: [0u8; 32],
            },
            transactions: vec![],
            mev_ace: Default::default(),
            encrypted: vec![],
            round_timeouts: Vec::new(),
        }
    }

    #[test]
    fn private_note_status_reflects_consensus_controls() {
        let state = Arc::new(RwLock::new(ShardedState::new()));
        {
            let mut state_guard = state.write();
            let shard = state_guard.default_shard_mut();
            ace_engine::private_note::set_private_note_controls(
                shard,
                &ace_engine::private_note::PrivateNoteControls {
                    enabled: true,
                    shield_paused: false,
                    transfer_paused: true,
                    unshield_paused: false,
                    ..Default::default()
                },
            );
        }
        let shared = Arc::new(RpcState {
            state,
            block_store: Arc::new(RwLock::new(InMemoryBlockStore::new())),
            mempool: Arc::new(Mempool::new(MempoolConfig::default())),
            mempool_notify: None,
            current_slot: Arc::new(AtomicU64::new(0)),
            peer_count: Arc::new(AtomicU64::new(0)),
            peer_snapshot: Arc::new(std::sync::RwLock::new(Vec::new())),
            chain_id: 122_766,
            genesis_time_ms: 0,
            native_token: None,
            tx_receipt_store: Arc::new(RwLock::new(TxReceiptStore::new())),
            eth_events: Arc::new(EthEventHub::new(16)),
            outbound_tx: None,
            otp_store: Arc::new(parking_lot::RwLock::new(HashMap::new())),
            tps_samples: Arc::new(parking_lot::RwLock::new(VecDeque::new())),
            validator_admission_policy: "devnet-derived".into(),
            founder_id_com: None,
            validator_count: 1,
            validator: false,
            public_node_roles: vec!["rpc".into()],
            public_rpc: true,
            encrypted_lane: None,
        });
        let rpc = AceRpcImpl { shared };
        let status = rpc.get_private_note_status().unwrap();
        let available = ace_engine::private_note::private_note_proofs_available();
        assert_eq!(status.enabled, available);
        assert_eq!(status.shield_paused, !available);
        assert!(status.transfer_paused);
        assert_eq!(status.unshield_paused, !available);
        assert_eq!(status.supports_batch_verification, available);
        assert_eq!(status.verifier_configured, available);
    }

    /// Build a block whose slot carries `count` shielded outputs, each with a
    /// decryptable envelope and a commitment already in the note tree.
    fn make_private_note_block(
        slot: u64,
        count: usize,
        state: &Arc<RwLock<ShardedState>>,
    ) -> ace_runtime::types::block::Block {
        use ace_runtime::types::private_note::{
            compute_note_commitment, EncryptedNote, PrivateAssetId, PrivateNoteOp, PrivateOutput,
            Shield,
        };

        let mut block = make_test_block(slot);
        for index in 0..count {
            // A shield's commitment must open to the amount it debits, so it is
            // derived rather than chosen; varying rho is what keeps each record
            // distinct.
            let mut rho = [4u8; 32];
            rho[0] = slot as u8;
            rho[1] = index as u8;
            rho[2] = (slot >> 8) as u8;
            let owner_commitment = [3u8; 32];
            let rseed = [5u8; 32];
            let asset_id = PrivateAssetId::NATIVE_ACE;
            let public_amount = 1_000u64;
            let commitment =
                compute_note_commitment(asset_id, public_amount, owner_commitment, rho, rseed);
            state
                .write()
                .default_shard_mut()
                .private_note_commitment_append(commitment.0)
                .expect("fresh commitment");

            let op = PrivateNoteOp::Shield(Shield {
                from_idcom: [7u8; 32],
                asset_id,
                public_amount,
                output: PrivateOutput {
                    commitment,
                    encrypted_notes: vec![EncryptedNote {
                        recipient_hint: [9u8; 32],
                        envelope_version: ace_runtime::types::private_note::PRIVATE_NOTE_VERSION,
                        envelope: vec![2u8; 64],
                    }],
                },
                owner_commitment,
                rho,
                rseed,
            });
            let payload = TransactionOp::PrivateNote { op }.encode();
            let mut obj_hash = [0u8; 32];
            obj_hash.copy_from_slice(&Sha256::digest(&payload));
            let domain = Domain::new(122_766, 0);
            let seed = [11u8; 32];
            let idcom = [7u8; 32];
            block.transactions.push(Transaction::new(
                payload,
                Attestation {
                    obj_hash,
                    idcom,
                    domain,
                    context_tag: [0u8; 16],
                    credential: make_credential(&seed, &obj_hash, &idcom, &domain, &[0u8; 16]),
                },
            ));
        }
        block.header.tx_count = block.transactions.len() as u32;
        block
    }

    fn private_note_rpc_harness(
        state: Arc<RwLock<ShardedState>>,
        store: InMemoryBlockStore,
    ) -> AceRpcImpl<InMemoryBlockStore> {
        AceRpcImpl {
            shared: Arc::new(RpcState {
                state,
                block_store: Arc::new(RwLock::new(store)),
                mempool: Arc::new(Mempool::new(MempoolConfig::default())),
                mempool_notify: None,
                current_slot: Arc::new(AtomicU64::new(0)),
                peer_count: Arc::new(AtomicU64::new(0)),
                peer_snapshot: Arc::new(std::sync::RwLock::new(Vec::new())),
                chain_id: 122_766,
                genesis_time_ms: 0,
                native_token: None,
                tx_receipt_store: Arc::new(RwLock::new(TxReceiptStore::new())),
                eth_events: Arc::new(EthEventHub::new(16)),
                outbound_tx: None,
                otp_store: Arc::new(parking_lot::RwLock::new(HashMap::new())),
                tps_samples: Arc::new(parking_lot::RwLock::new(VecDeque::new())),
                validator_admission_policy: "devnet-derived".into(),
                founder_id_com: None,
                validator_count: 1,
                validator: false,
                public_node_roles: vec!["rpc".into()],
                public_rpc: true,
                encrypted_lane: None,
            }),
        }
    }

    #[test]
    fn node_otp_cannot_issue_tokens_even_with_faucet_enabled() {
        let rpc = private_note_rpc_harness(
            Arc::new(RwLock::new(ShardedState::new())),
            InMemoryBlockStore::new(),
        );
        assert!(rpc
            .send_otp("victim@example.com".into(), "register".into())
            .is_err());
        rpc.shared
            .otp_store
            .write()
            .insert("victim@example.com:register".into(), "123456".into());
        assert!(rpc
            .verify_otp(
                "victim@example.com".into(),
                "123456".into(),
                "register".into()
            )
            .is_err());
    }

    #[test]
    fn private_note_envelope_pages_resume_exactly_where_they_stopped() {
        use ace_model::block_store::BlockStore as _;

        // A wallet pages this feed to the end, so the resumption rule has to be
        // lossless. Slot alignment is not available as one: a slot may hold up
        // to MAX_TXS_PER_BLOCK transactions, so refusing to split a slot leaves
        // the page unbounded. Pages therefore split mid-slot, and `from_index`
        // is what makes that safe — without it the only choices are dropping
        // the rest of a truncated slot or never making progress.
        let state = Arc::new(RwLock::new(ShardedState::new()));
        let mut store = InMemoryBlockStore::new();
        for slot in 1..=3u64 {
            store.put_block(make_private_note_block(slot, 2, &state)).unwrap();
        }
        let rpc = private_note_rpc_harness(state, store);

        // A budget of 3 stops inside slot 2, which holds records 3 and 4.
        let page = rpc
            .get_private_note_envelopes(Some(1), Some(3), None)
            .unwrap()
            .records;
        assert_eq!(
            page.iter().map(|r| r.slot).collect::<Vec<_>>(),
            vec![1, 1, 2],
            "the budget is a hard cap, so the response stays bounded"
        );

        // Resume inside that slot: one of its records has been served.
        let rest = rpc
            .get_private_note_envelopes(Some(2), Some(3), Some(1))
            .unwrap()
            .records;
        assert_eq!(
            rest.iter().map(|r| r.slot).collect::<Vec<_>>(),
            vec![2, 3, 3]
        );

        let seen: Vec<&String> = page
            .iter()
            .chain(rest.iter())
            .map(|record| &record.commitment)
            .collect();
        let unique: std::collections::BTreeSet<&&String> = seen.iter().collect();
        assert_eq!(seen.len(), 6, "every record is served exactly once");
        assert_eq!(unique.len(), 6, "and none is served twice");
    }

    #[test]
    fn private_note_envelope_skip_applies_only_to_the_slot_resumed_into() {
        use ace_model::block_store::BlockStore as _;

        // `from_index` means "records already served from `from_slot`". If it
        // leaked into later slots it would silently swallow their first records
        // — a wallet that pages would lose one note per page boundary and never
        // be told.
        let state = Arc::new(RwLock::new(ShardedState::new()));
        let mut store = InMemoryBlockStore::new();
        for slot in 1..=3u64 {
            store.put_block(make_private_note_block(slot, 2, &state)).unwrap();
        }
        let rpc = private_note_rpc_harness(state, store);

        let page = rpc
            .get_private_note_envelopes(Some(1), Some(100), Some(1))
            .unwrap()
            .records;

        assert_eq!(
            page.iter().map(|r| r.slot).collect::<Vec<_>>(),
            vec![1, 2, 2, 3, 3],
            "one record skipped in slot 1, and both kept in every later slot"
        );

        // And an index past the end of the slot it names consumes that slot
        // only. A skip that ran on would eat the front of slot 2 and then
        // slot 3, losing notes with nothing to show for it.
        let over = rpc
            .get_private_note_envelopes(Some(1), Some(100), Some(99))
            .unwrap()
            .records;

        assert_eq!(
            over.iter().map(|r| r.slot).collect::<Vec<_>>(),
            vec![2, 2, 3, 3],
            "an over-long skip empties its own slot and stops there"
        );
    }

    #[test]
    fn private_note_envelope_limit_is_clamped() {
        use ace_model::block_store::BlockStore as _;

        // An unbounded limit would let one call ask the node to serialize every
        // envelope in the pool.
        let state = Arc::new(RwLock::new(ShardedState::new()));
        let mut store = InMemoryBlockStore::new();
        for slot in 1..=4u64 {
            store.put_block(make_private_note_block(slot, 200, &state)).unwrap();
        }
        let rpc = private_note_rpc_harness(state, store);

        let page = rpc
            .get_private_note_envelopes(Some(1), Some(u64::MAX), None)
            .unwrap()
            .records;

        assert_eq!(page.len(), 500, "the server clamp, not the caller, decides");
    }

    #[test]
    fn the_envelope_scan_skips_foreign_transactions_without_decoding_them() {
        use ace_model::block_store::BlockStore as _;

        // This walk covers every transaction in every block of the requested
        // range, and it is reachable unauthenticated. Decoding each one
        // allocates and re-runs shape validation, which for a shield recomputes
        // a Poseidon commitment — so decoding foreign traffic turned one cheap
        // request into a re-validation of the chain. The opcode byte settles it
        // first.
        //
        // Asserted through behaviour rather than a counter: a block of
        // transactions whose payloads would panic or error if decoded must
        // still scan cleanly and return only the real private-note records.
        let state = Arc::new(RwLock::new(ShardedState::new()));
        let mut store = InMemoryBlockStore::new();

        let mut block = make_private_note_block(1, 2, &state);
        // Payloads that are not private notes, including malformed ones: a
        // decode-everything scan would spend real work rejecting these.
        for opcode in [0x01u8, 0x02, 0x20, 0xFE] {
            let payload = vec![opcode; 512];
            let mut obj_hash = [0u8; 32];
            obj_hash.copy_from_slice(&Sha256::digest(&payload));
            let domain = Domain::new(122_766, 0);
            let seed = [11u8; 32];
            let idcom = [7u8; 32];
            block.transactions.push(Transaction::new(
                payload,
                Attestation {
                    obj_hash,
                    idcom,
                    domain,
                    context_tag: [0u8; 16],
                    credential: make_credential(&seed, &obj_hash, &idcom, &domain, &[0u8; 16]),
                },
            ));
        }
        block.header.tx_count = block.transactions.len() as u32;
        store.put_block(block).unwrap();
        let rpc = private_note_rpc_harness(state, store);

        let page = rpc
            .get_private_note_envelopes(Some(1), Some(100), None)
            .unwrap()
            .records;

        assert_eq!(
            page.len(),
            2,
            "only the private-note transactions may produce records"
        );
        assert!(page.iter().all(|record| record.slot == 1));
    }

    /// Queries by height below the history floor used to answer as if nothing existed there (no certificate, no
    /// note); after pruning they must say the history is not held.
    #[test]
    fn queries_below_the_history_floor_are_refused() {
        use ace_model::block_store::BlockStore as _;
        let state = Arc::new(RwLock::new(ShardedState::new()));
        let mut store = InMemoryBlockStore::new();
        for slot in 1..=5u64 {
            store.put_block(make_test_block(slot)).unwrap();
        }
        assert_eq!(store.prune_history_below(4, std::time::Duration::from_secs(60)).unwrap(), 4);
        let rpc = private_note_rpc_harness(state, store);

        let refused = |error: jsonrpsee::types::ErrorObjectOwned| error.message().contains("history floor: block 4");
        assert!(refused(rpc.get_btc_hard_finality_certificate(3).unwrap_err()));
        assert!(rpc.get_btc_hard_finality_certificate(4).unwrap().is_none());
        assert!(refused(rpc.get_private_note_envelopes(Some(1), Some(100), None).unwrap_err()));
        assert!(rpc.get_private_note_envelopes(Some(4), Some(100), None).is_ok());
    }

    #[test]
    fn private_note_envelope_scan_does_not_walk_empty_slots() {
        use ace_model::block_store::BlockStore as _;
        // Soft-timings produce ~2 empty blocks per second. Walking start..=tip
        // under the block-store lock made one unauthenticated envelope RPC
        // stall consensus. The slot index must skip those empty heights.
        let state = Arc::new(RwLock::new(ShardedState::new()));
        let mut store = InMemoryBlockStore::new();
        for slot in 1..=200u64 {
            store.put_block(make_test_block(slot)).unwrap();
        }
        store.put_block(make_private_note_block(201, 1, &state)).unwrap();
        for slot in 202..=400u64 {
            store.put_block(make_test_block(slot)).unwrap();
        }
        let rpc = private_note_rpc_harness(state, store);

        let page = rpc
            .get_private_note_envelopes(Some(1), Some(100), None)
            .unwrap()
            .records;

        assert_eq!(page.len(), 1);
        assert_eq!(page[0].slot, 201);
        assert_eq!(
            rpc.shared.block_store.read().private_note_slots_from(1, usize::MAX),
            vec![201]
        );
    }

    #[test]
    fn paging_the_whole_feed_the_way_a_wallet_does_loses_nothing() {
        use ace_model::block_store::BlockStore as _;

        // End to end over the real collector, driving it with exactly the cursor
        // rule the wallet implements. The two halves have to agree or a wallet
        // silently under-reports its balance, so the rule is exercised here
        // rather than only asserted on each side separately.
        //
        // Slot 2 deliberately holds more records than a page, so the walk is
        // forced through a mid-slot cut and out the other side.
        let state = Arc::new(RwLock::new(ShardedState::new()));
        let mut store = InMemoryBlockStore::new();
        store.put_block(make_private_note_block(1, 3, &state)).unwrap();
        store.put_block(make_private_note_block(2, 12, &state)).unwrap();
        store.put_block(make_private_note_block(3, 4, &state)).unwrap();
        let rpc = private_note_rpc_harness(state, store);

        let limit = 5u64;
        let mut seen: Vec<String> = Vec::new();
        let mut slot = 1u64;
        let mut index = 0u64;

        for _ in 0..100 {
            let page = rpc
                .get_private_note_envelopes(Some(slot), Some(limit), Some(index))
                .unwrap();
            seen.extend(page.records.iter().map(|record| record.commitment.clone()));
            if page.complete {
                break;
            }
            slot = page.next_slot;
            index = page.next_index;
        }

        assert_eq!(seen.len(), 19, "every record is served exactly once");
        let unique: std::collections::BTreeSet<&String> = seen.iter().collect();
        assert_eq!(unique.len(), 19, "and none is served twice");
    }

    #[test]
    fn a_private_note_page_reads_a_bounded_number_of_slots() {
        use ace_model::block_store::BlockStore as _;

        // A hint that matches nothing used to read every indexed block from
        // `from_slot` to the tip before answering, because only the record
        // count stopped the walk. The slot budget stops it, and the cursor
        // keeps an empty page distinguishable from the end of the feed.
        let state = Arc::new(RwLock::new(ShardedState::new()));
        let mut store = InMemoryBlockStore::new();
        let slots = super::PRIVATE_NOTE_SLOTS_PER_PAGE as u64 + 10;
        for slot in 1..=slots {
            store.put_block(make_private_note_block(slot, 1, &state)).unwrap();
        }
        let rpc = private_note_rpc_harness(state, store);
        let unmatched = hex::encode([8u8; 32]);

        let first = rpc
            .get_private_notes_by_hint(unmatched.clone(), Some(1), Some(100), None)
            .unwrap();
        assert!(first.records.is_empty());
        assert!(!first.complete, "an empty page within the budget is not the end");
        assert_eq!(
            (first.next_slot, first.next_index),
            (super::PRIVATE_NOTE_SLOTS_PER_PAGE as u64 + 1, 0)
        );

        let last = rpc
            .get_private_notes_by_hint(
                unmatched,
                Some(first.next_slot),
                Some(100),
                Some(first.next_index),
            )
            .unwrap();
        assert!(last.records.is_empty());
        assert!(last.complete);
        assert_eq!(last.next_slot, slots + 1);

        // The unfiltered feed obeys the same budget even when the record
        // limit is not reached.
        let page = rpc
            .get_private_note_envelopes(Some(1), Some(500), None)
            .unwrap();
        assert_eq!(page.records.len(), super::PRIVATE_NOTE_SLOTS_PER_PAGE);
        assert!(!page.complete);
    }

    /// A frozen vault pays only against the root it last committed, but the proof RPC always used the
    /// latest hard-final root. With `height`, the proof is built against that block's checkpoint root.
    #[test]
    fn phase_b_withdrawal_proof_at_a_historical_height_matches_that_root() {
        use ace_runtime::types::finality::{FinalityState, PhaseBWithdrawalsCheckpoint};

        let asset = ace_defi::ExternalAsset::Erc20([0x44; 20]);
        let domain = ace_defi::phase_b_destination(&asset).unwrap().domain;
        let withdrawal = |id: u64| ace_defi::WithdrawalRecord {
            withdrawal_id: id,
            intent_id: [0x11; 32],
            asset: asset.clone(),
            amount: 1_000 + u128::from(id),
            sender: AccountId::from_bytes([0x22; 32]),
            external_dest: vec![0x30 + id as u8; 20],
            requested_at: 1,
            completed: false,
        };
        let state = Arc::new(RwLock::new(ShardedState::new()));
        let mut store = InMemoryBlockStore::new();
        let mut roots = Vec::new();
        for height in 1..=2u64 {
            let shard = &mut *state.write();
            let shard = shard.default_shard_mut();
            ace_defi::wire::index_withdrawal_record(shard, &withdrawal(height - 1)).unwrap();
            let root = ace_defi::phase_b_withdrawals_root(shard, &domain);
            let count = ace_defi::phase_b_leaf_count(shard, &domain);
            let block = make_test_block(height);
            store.put_phase_b_withdrawals_checkpoint(PhaseBWithdrawalsCheckpoint {
                height,
                block_hash: block.hash(),
                state_root: block.header.state_root,
                roots: vec![(domain, root, count)],
                deposit_roots: vec![],
                parent_height: None,
            });
            store.put_block(block).unwrap();
            store.set_finality_state(height, FinalityState::Hard);
            roots.push(root);
        }
        assert_ne!(roots[0], roots[1]);
        let rpc = private_note_rpc_harness(state, store);

        let historical = rpc.get_phase_b_withdrawal_proof(0, Some(1)).unwrap().unwrap();
        assert_eq!(historical.statement.height, 1);
        assert_eq!(historical.statement.withdrawals_root, format!("0x{}", hex::encode(roots[0])));
        let parse = |value: &str| -> [u8; 32] {
            hex::decode(value.trim_start_matches("0x")).unwrap().try_into().unwrap()
        };
        let proof: Vec<[u8; 32]> = historical.withdrawal.proof.iter().map(|p| parse(p)).collect();
        assert_eq!(
            ace_defi::phase_b_egress::phase_b_merkle_root(
                parse(&historical.withdrawal.leaf),
                &proof,
                historical.withdrawal.leaf_index,
            ),
            roots[0]
        );

        let latest = rpc.get_phase_b_withdrawal_proof(0, None).unwrap().unwrap();
        assert_eq!(latest.statement.height, 2);
        assert_eq!(latest.statement.withdrawals_root, format!("0x{}", hex::encode(roots[1])));
        assert!(
            rpc.get_phase_b_withdrawal_proof(1, Some(1)).unwrap().is_none(),
            "a withdrawal recorded after the height has no proof under its root"
        );
    }

    #[test]
    fn refund_exclusion_proof_binds_the_destination_and_hard_final_height() {
        use ace_defi::destination::{DestinationProfile, DestinationRegistry, LEAF_SCHEME_WORD32, SIG_SCHEME_ED25519, TX_HASH_SCHEME_RAW};
        use ace_runtime::types::finality::{FinalityState, PhaseBWithdrawalsCheckpoint};

        let state = Arc::new(RwLock::new(ShardedState::new()));
        DestinationRegistry::register(state.write().default_shard_mut(), &DestinationProfile {
            chain_name: "aptos".into(), address_len: 32, leaf_scheme: LEAF_SCHEME_WORD32,
            statement_domain: ace_defi::destination::statement_domain_for("aptos").unwrap(),
            sig_scheme: SIG_SCHEME_ED25519, tx_hash_scheme: TX_HASH_SCHEME_RAW, deposit_tree: true,
        }).unwrap();
        let mut store = InMemoryBlockStore::new();
        let tron = ace_defi::phase_b_egress::phase_b_destination_domain("tron");
        let ethereum = ace_defi::phase_b_egress::phase_b_destination_domain("ethereum");
        let aptos = ace_defi::phase_b_egress::phase_b_destination_domain("aptos");
        let empty = ace_defi::phase_b_deposit_empty_root();
        for height in 1..=4 {
            let block = make_test_block(height);
            let root = if height == 1 { empty } else { [0x77; 32] };
            store.put_phase_b_withdrawals_checkpoint(PhaseBWithdrawalsCheckpoint {
                height,
                block_hash: if height == 4 { [0xDD; 32] } else { block.hash() },
                state_root: block.header.state_root,
                roots: vec![(tron, [2; 32], 0), (ethereum, [3; 32], 0), (aptos, [4; 32], 0)],
                deposit_roots: vec![(tron, root, u64::from(height != 1)), (ethereum, empty, 0), (aptos, empty, 0)],
                parent_height: None,
            });
            store.put_block(block).unwrap();
            store.set_finality_state(height, if height == 3 { FinalityState::Soft } else { FinalityState::Hard });
        }
        let rpc = private_note_rpc_harness(state, store);
        let query = |domain: &str, height, root| rpc.get_phase_b_deposit_exclusion_proof(
            hex::encode([9; 32]), Some(hex::encode(root)), Some(domain.to_owned()), Some(height),
        );
        for destination in ["tron", "ethereum", "aptos"] {
            let proof = query(destination, 1, empty).unwrap().unwrap();
            assert_eq!(proof.statement.height, 1);
            assert_eq!(proof.deposit.destination, destination);
            assert!(!proof.deposit.occupied);
            assert_eq!(proof.deposit.deposits_root, format!("0x{}", hex::encode(empty)));
        }
        assert!(query("tron", 2, empty).is_err());
        assert!(query("tron", 3, [0x77; 32]).is_err());
        assert!(query("ethereum", 4, empty).is_err());
        assert!(query("tron", 5, empty).is_err());
    }

    #[test]
    fn phase_b_hard_final_attest_height_uses_latest_hard_checkpoint() {
        use ace_model::block_store::BlockStore as _;
        use ace_runtime::types::finality::FinalityState;

        let store = InMemoryBlockStore::new();
        assert!(super::phase_b_hard_final_attest_height(&store).is_err());

        let mut store = InMemoryBlockStore::new();
        store.put_block(make_test_block(1)).unwrap();
        store.set_finality_state(1, FinalityState::Soft);
        assert!(super::phase_b_hard_final_attest_height(&store).is_err());

        store.set_finality_state(1, FinalityState::Hard);
        assert_eq!(super::phase_b_hard_final_attest_height(&store).unwrap(), 1);

        store.put_block(make_test_block(2)).unwrap();
        store.set_finality_state(2, FinalityState::Soft);
        assert_eq!(super::phase_b_hard_final_attest_height(&store).unwrap(), 1);

        // A late sync record must not downgrade an already hard-final slot.
        store.set_finality_state(1, FinalityState::Soft);
        assert_eq!(store.get_finality_state(1), Some(FinalityState::Hard));
    }

    /// The RegisterKemKey builder and the approval's registration parameter produce the
    /// payloads ace-engine decodes (opcode 0x6A, and the suffix after a 1312-byte key).
    #[test]
    fn kem_registration_payloads_decode_in_the_engine() {
        use ace_engine::executor::TransactionOp;
        let ek = hex::encode([3u8; ace_te::EK_LEN]);
        let sig = hex::encode([4u8; 2420]);
        let validator = hex::encode([5u8; 32]);
        let registration = super::register_kem_key_from_parts(&validator, 9, &ek, &sig).unwrap();
        let payload = TransactionOp::RegisterKemKey { nonce: 11, registration: registration.clone() }.encode();
        assert_eq!(payload[0], 0x6A);
        assert_eq!(&payload[1..9], &11u64.to_le_bytes());
        match TransactionOp::decode(&payload).unwrap() {
            TransactionOp::RegisterKemKey { nonce, registration: decoded } => {
                assert_eq!(nonce, 11);
                assert_eq!(decoded, registration);
            }
            other => panic!("{other:?}"),
        }

        let parsed = super::parse_kem_registration(&hex::encode(registration.encode_payload())).unwrap();
        assert_eq!(parsed, registration);
        let approve = TransactionOp::ApproveValidator {
            nonce: 1,
            candidate_id_com: AccountId([5; 32]),
            authorization: ace_engine::executor::CandidateAuthorization {
                expires_at_slot: 9,
                signature: ace_runtime::crypto::sig_algo::TaggedSignature::ed25519([7; 64]),
            },
            signing_pubkey: vec![6; 1312],
            kem_key: Some(parsed),
        }
        .encode();
        assert!(matches!(
            TransactionOp::decode(&approve).unwrap(),
            TransactionOp::ApproveValidator { kem_key: Some(k), .. } if k == registration
        ));

        assert!(super::register_kem_key_from_parts(&validator, 9, &ek[2..], &sig).is_err());
        assert!(super::register_kem_key_from_parts(&validator, 9, &ek, "").is_err());
        assert!(super::register_kem_key_from_parts(&validator, 9, "zz", &sig).is_err());
        assert!(super::parse_kem_registration("6a00").is_err());
        assert!(super::parse_kem_registration("zz").is_err());
    }
}
