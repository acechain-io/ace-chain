//! RPC request/response types.

use ace_runtime::crypto::{encode_native_address, network_for_chain_id};
use serde::{de, Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;

/// Account information returned by RPC.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RpcAccount {
    /// Native account as Bech32m `ace1q…` / `acet1q…` / `aced1q…`.
    pub id_com: String,
    /// Account balance, as a decimal string on the wire (see `serialize_u64_dec_string`).
    #[serde(
        serialize_with = "serialize_u64_dec_string",
        deserialize_with = "deserialize_u64_dec_or_number"
    )]
    pub balance: u64,
    /// Transaction nonce (confirmed on-chain).
    pub nonce: u64,
    /// Next nonce to use, accounting for pending mempool transactions.
    pub pending_nonce: u64,
    /// Whether the account has a registered auth public key.
    pub has_auth_pubkey: bool,
    /// Registered auth key algorithms (e.g., ["ed25519", "ml-dsa-44"]).
    pub auth_algorithms: Vec<String>,
    /// Registered public authentication keys as raw lowercase hex, in the same
    /// order as `auth_algorithms`. These are public verification material and
    /// allow external services to bind a challenge signature to this account.
    #[serde(default)]
    pub auth_pubkeys_hex: Vec<String>,
    /// Optional code hash as hex string.
    pub code_hash: Option<String>,
    /// Storage root as hex string.
    pub storage_root: String,
    /// XID (ACE-GF wallet fingerprint) as hex string.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub xid: Option<String>,
    /// PQC xaddress fingerprint as hex string.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub xaddress: Option<String>,
    /// EVM address as hex string.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evm_address: Option<String>,
    /// TRON address as hex string.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tron_address: Option<String>,
    /// Solana Ed25519 pubkey as hex string.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub solana_address: Option<String>,
    /// Bitcoin script pubkey as hex string.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub btc_address: Option<String>,
}

/// Block information returned by RPC.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RpcBlock {
    /// Slot number.
    pub slot: u64,
    /// Parent block hash as hex string.
    pub parent_hash: String,
    /// State root as hex string.
    pub state_root: String,
    /// Transaction Merkle root as hex string.
    pub tx_merkle_root: String,
    /// Attestation Merkle root as hex string.
    pub attest_merkle_root: String,
    /// PoH hash as hex string.
    pub poh_hash: String,
    /// Leader native account (Bech32m).
    pub leader_idcom: String,
    /// Block timestamp.
    pub timestamp: u64,
    /// Number of transactions.
    pub tx_count: u32,
    /// Tendermint round number.
    pub round: u32,
    /// Committee root for the next block as hex string.
    pub next_committee_root: String,
    /// MEV-ACE material commitment as hex string. With the fields above it is the full header preimage of
    /// `hash`, which `AceEvmVault.unbond` needs to read an attested block's time.
    pub mev_ace_material_hash: String,
    /// Block hash as hex string.
    pub hash: String,
}

/// Finality status returned by RPC.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RpcFinalityStatus {
    /// Slot number.
    pub slot: u64,
    /// Finality state: "pending", "soft", "hard", "backup_wait", "rolled_back".
    pub state: String,
}

/// Transaction information returned by RPC.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RpcTransaction {
    /// Index within the block.
    pub index: u32,
    /// Canonical transaction hash (SHA-256 of the serialized transaction) as hex string.
    pub tx_hash: String,
    /// Sender native account (Bech32m).
    pub sender_idcom: String,
    /// Payload size in bytes.
    pub payload_size: usize,
    /// Domain chain_id.
    pub chain_id: u32,
    /// Domain slot.
    pub domain_slot: u32,
    /// Total wire size in bytes.
    pub wire_size: usize,
    /// First byte of payload (opcode).
    pub opcode: Option<u8>,
    /// VM type: "Native", "EVM", "SVM", or "Unknown".
    pub vm_type: String,
    /// Human-readable operation name.
    pub op_name: String,
    /// Signature algorithm: "Ed25519", "Secp256k1", "ML-DSA-44", or "HMAC-SHA256".
    pub sig_algorithm: String,
    /// Signature size in bytes.
    pub sig_size: usize,
    /// Credential (algorithm-tagged signature) as hex string.
    pub credential_hex: String,
    /// Governance payload bytes for operations whose off-chain workflow must
    /// verify the exact committed parameters. Omitted for all other opcodes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub governance_payload_hex: Option<String>,
}

/// A single TPS sample: timestamp (ms) + transactions-per-second.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RpcTpsSample {
    /// Unix timestamp in milliseconds.
    pub time: u64,
    /// Transactions per second at this sample point.
    pub tps: f64,
}

/// Network status summary.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RpcNetworkStatus {
    /// Current slot number.
    pub current_slot: u64,
    /// Latest block slot in store.
    pub latest_block_slot: u64,
    /// Genesis timestamp in milliseconds since Unix epoch.
    pub genesis_time_ms: u64,
    /// State root as hex string.
    pub state_root: String,
    /// Total blocks stored.
    pub block_count: u64,
    /// Currently connected P2P peers.
    pub peer_count: u64,
    /// Wall-clock slot step in ms (`ace_runtime::config::SLOT_DURATION_MS`); for clients computing
    /// time ↔ slot (e.g. HFI `expiry_slots`).
    pub slot_duration_ms: u64,
}

/// Honest capability advertisement for wallets and explorers.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RpcCapabilities {
    pub ace_native: bool,
    pub evm_eth_jsonrpc: bool,
    pub solana_named_subset: bool,
    pub move_aptos_sui_rpc: bool,
    pub private_notes_pool_default_closed: bool,
    pub bitvm_production_allowed: bool,
    /// Native Unique721 NFT program (Phase 1 on-chain envelopes).
    pub native_nft: bool,
    /// Native thin-graph document/edge program (`0x04`): schemas, documents,
    /// relations, pledge exposure.
    pub native_graph: bool,
    /// Encrypted NFT path requires acegf-hybrid-kem-v3 (X25519 + ML-KEM-768).
    pub pq_sealed_nft: bool,
    pub notes: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RpcPeerInfo {
    pub peer_id: String,
    pub remote_addr: String,
    pub direction: String,
    pub connected_secs: u64,
    pub messages_received: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RpcValidatorOnboarding {
    pub enabled: bool,
    pub admission_policy: String,
    pub requires_founder_approval: bool,
    pub founder_idcom: Option<String>,
    pub current_validator_count: usize,
    pub activation: String,
    pub safety_model: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RpcValidatorCandidateCheck {
    pub candidate_idcom: String,
    pub admission_policy: String,
    pub eligible: bool,
    pub expected_signing_pubkey: Option<String>,
    pub supplied_signing_pubkey: Option<String>,
    pub errors: Vec<String>,
    pub next_step: String,
    pub safety_model: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RpcNodeContribution {
    pub roles: Vec<String>,
    pub public_rpc: bool,
    pub tx_relay: bool,
    pub block_relay: bool,
    pub archive: bool,
    pub light_client_provider: bool,
    pub indexer_backend: bool,
    pub consensus_participant: bool,
    pub safety_model: Vec<String>,
}

/// Mempool status information.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RpcMempoolInfo {
    /// Total transactions tracked (ready + future).
    pub pending_count: usize,
    /// Transactions ready for block inclusion.
    pub ready_count: usize,
    /// Envelopes in the encrypted mempool.
    pub envelope_count: usize,
    /// Sum of the encoded sizes of the envelopes in the encrypted mempool.
    pub envelope_bytes: usize,
}

/// Shard information returned by RPC.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RpcShardInfo {
    /// Number of active shards.
    pub shard_count: usize,
    /// Total accounts across all shards.
    pub total_accounts: usize,
    /// Global state root (hex).
    pub state_root: String,
    /// Per-shard details, ordered by shard ID.
    pub shards: Vec<RpcShardDetail>,
}

/// Per-shard detail.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RpcShardDetail {
    /// Shard identifier.
    pub shard_id: u64,
    /// Number of accounts in this shard.
    pub account_count: usize,
    /// Shard-local state root (hex).
    pub state_root: String,
}

/// Native token metadata (symbol and decimals) for display.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NativeTokenInfo {
    pub symbol: String,
    pub decimals: u8,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RpcPrivateNoteStatus {
    pub enabled: bool,
    #[serde(default)]
    pub shield_paused: bool,
    #[serde(default = "default_true")]
    pub transfer_paused: bool,
    #[serde(default = "default_true")]
    pub unshield_paused: bool,
    pub version: u8,
    pub max_inputs: usize,
    pub max_outputs: usize,
    pub merkle_depth: u8,
    pub supported_proof_systems: Vec<String>,
    pub supports_batch_verification: bool,
    pub supports_enterprise_encrypted_notes: bool,
    /// Pinned Circle STARK circuit id (hex).
    #[serde(default)]
    pub circuit_id_hex: String,
    /// True when this node can verify and redeem private spends with a confidentiality-safe backend.
    #[serde(default)]
    pub verifier_configured: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RpcPrivateNoteRoot {
    pub root: String,
    pub commitment_count: u64,
    pub slot: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RpcPrivateNoteCommitment {
    pub exists: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub position: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RpcPrivateNoteNullifier {
    pub spent: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RpcPrivateNoteMerklePath {
    pub position: u64,
    pub root: String,
    pub path: Vec<RpcPrivateNoteMerklePathItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RpcPrivateNoteMerklePathItem {
    pub sibling: String,
    pub is_right: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RpcPrivateNoteEnvelope {
    pub recipient_hint: String,
    pub envelope_version: u8,
    pub envelope: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RpcPrivateNoteRecord {
    pub commitment: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub position: Option<u64>,
    pub encrypted_notes: Vec<RpcPrivateNoteEnvelope>,
    pub slot: u64,
    pub tx_hash: String,
    /// `shield`, `transfer`, or `unshield`.
    #[serde(default)]
    pub op: String,
}

/// One bounded page of private-note records and where the next page starts.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RpcPrivateNotePage {
    pub records: Vec<RpcPrivateNoteRecord>,
    /// `from_slot` for the next call.
    pub next_slot: u64,
    /// `from_index` for the next call.
    pub next_index: u64,
    /// True when the page reached the end of the indexed slots. A page can be
    /// empty and still not complete: it spent its slot budget without a match.
    pub complete: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RpcPrivateNoteSimulation {
    pub ok: bool,
    pub op: String,
    pub checks: RpcPrivateNoteSimulationChecks,
    pub errors: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct RpcPrivateNoteSimulationChecks {
    pub is_private_note: bool,
    /// Whether every input names a note root consensus still accepts as an
    /// anchor — not whether it equals the live root, which moves whenever
    /// anyone appends a note.
    pub root_current: bool,
    pub nullifiers_unspent: bool,
    pub commitments_unique: bool,
    pub proof_shape_valid: bool,
}

/// Transaction receipt for RPC (industry-standard getTransactionReceipt).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RpcTransactionReceipt {
    /// Transaction hash (hex).
    pub transaction_hash: String,
    /// Optional external transaction hash (hex), e.g. canonical Ethereum tx hash.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_transaction_hash: Option<String>,
    /// Block slot.
    pub block_slot: u64,
    /// Block hash (hex).
    pub block_hash: String,
    /// Index in block.
    pub transaction_index: u32,
    /// Sender native account (Bech32m). Storage/program accounts in
    /// `state_changes` stay 32-byte hex.
    pub from: String,
    /// Success flag.
    pub status: bool,
    /// Error message if failed.
    pub error: Option<String>,
    /// State changes applied (for inspection).
    pub state_changes: Vec<RpcStateChange>,
    /// Gas used (EVM only).
    pub gas_used: Option<u64>,
    /// Contract address created by this transaction, when applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contract_address: Option<String>,
    /// EVM logs with block/transaction metadata populated when available.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evm_logs: Vec<EthLog>,
    /// Present on the receipt of a decrypted inner transaction, whose
    /// `transaction_hash` is its envelope's `env_hash`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encrypted_inner: Option<RpcEncryptedInner>,
}

/// The decrypted inner transaction of an encrypted-lane envelope. Block N+1 executes the inner transactions of
/// block N's Valid envelopes before its own transactions, so their receipts
/// take its first receipt positions in execution order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RpcEncryptedInner {
    /// The inner payload it ran as (hex); an EVM contract call is
    /// `0x10 ‖ to ‖ value ‖ gas_limit ‖ data`.
    pub payload: String,
    /// The envelope nonce, consumed when the envelope was included.
    pub nonce: u64,
    /// The payer's EVM address when it ran (`sender_vm_address`), 20-byte hex.
    pub evm_from: String,
}

impl RpcEncryptedInner {
    /// True when the inner payload is a VA-DAR SA2 mint, alone or in an atomic batch: its
    /// passphrase-sealed envelope is not re-published (`payload`, eth `input`, NFT storage changes).
    pub fn is_vadar_sa2_mint(&self) -> bool {
        hex::decode(&self.payload).is_ok_and(|payload| ace_n_vm::svm::programs::is_vadar_sa2_mint_payload(&payload))
    }
}

/// Single state change in a receipt (JSON-friendly).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "data")]
pub enum RpcStateChange {
    BalanceChange {
        account: String,
        old: u64,
        new: u64,
    },
    NonceIncrement {
        account: String,
        new_nonce: u64,
    },
    AccountCreated {
        account: String,
    },
    StorageChange {
        account: String,
        slot: String,
        old_value: String,
        new_value: String,
    },
    CodeDeployed {
        account: String,
        code_hash: String,
    },
    Fee {
        amount: u64,
    },
    AddressBound {
        account: String,
        address_type: u8,
    },
    AuthKeyUpdated {
        account: String,
        algorithm: u8,
    },
    IntentChange {
        intent_id: String,
        old_status: u8,
        new_status: u8,
        /// SHA-256(intent_id || ACE_CLAIM_SALT), present only on Claimed transitions.
        #[serde(skip_serializing_if = "Option::is_none")]
        claim_tag: Option<String>,
    },
    ZkReplayConsumed {
        rp_com: String,
        account: String,
    },
    PrivateNoteCommitmentCreated {
        commitment: String,
        position: u64,
    },
    PrivateNoteNullifierConsumed {
        nullifier: String,
    },
}

/// Transaction + location for getTransactionByHash response.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RpcTransactionByHash {
    /// Slot of the block containing this tx.
    pub block_slot: u64,
    /// Block hash (hex).
    pub block_hash: String,
    /// Index in block.
    pub transaction_index: u32,
    /// Transaction hash (hex).
    pub transaction_hash: String,
    /// Full transaction summary (same shape as in getBlockTransactions).
    pub transaction: RpcTransaction,
}

// ── Ethereum JSON-RPC compatible types ──

/// Ethereum-compatible transaction receipt (returned by eth_getTransactionReceipt).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EthTransactionReceipt {
    /// Transaction hash (0x-prefixed hex).
    pub transaction_hash: String,
    /// Index within the block (hex).
    pub transaction_index: String,
    /// Block hash (0x-prefixed hex).
    pub block_hash: String,
    /// Block number (hex). Maps to ACE slot.
    pub block_number: String,
    /// Sender address (0x-prefixed hex, 20 bytes).
    pub from: String,
    /// Recipient address (0x-prefixed hex, 20 bytes). Null for contract creation.
    pub to: Option<String>,
    /// Cumulative gas used in block up to this tx (hex).
    pub cumulative_gas_used: String,
    /// Gas used by this tx (hex).
    pub gas_used: String,
    /// Contract address if this was a contract creation (0x-prefixed hex).
    pub contract_address: Option<String>,
    /// Event logs.
    pub logs: Vec<EthLog>,
    /// Bloom filter (256 bytes, all zeros for now).
    pub logs_bloom: String,
    /// Status: "0x1" for success, "0x0" for failure.
    pub status: String,
    /// Effective gas price (hex, always 0 on ACE).
    pub effective_gas_price: String,
    /// Transaction type: "0x0" legacy, "0x2" EIP-1559.
    #[serde(rename = "type")]
    pub tx_type: String,
}

/// Ethereum-compatible log entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EthLog {
    pub address: String,
    pub topics: Vec<String>,
    pub data: String,
    pub block_number: String,
    pub transaction_hash: String,
    pub transaction_index: String,
    pub block_hash: String,
    pub log_index: String,
    pub removed: bool,
}

/// Ethereum-compatible block (returned by eth_getBlockByNumber / eth_getBlockByHash).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EthBlock {
    pub number: String,
    pub hash: String,
    pub parent_hash: String,
    pub nonce: String,
    pub sha3_uncles: String,
    pub logs_bloom: String,
    pub transactions_root: String,
    pub state_root: String,
    pub receipts_root: String,
    pub miner: String,
    pub difficulty: String,
    pub total_difficulty: String,
    /// Post-merge PREVRANDAO. ACE's EVM leaves it at zero, so this mirrors that.
    pub mix_hash: String,
    pub extra_data: String,
    pub size: String,
    pub gas_limit: String,
    pub gas_used: String,
    pub timestamp: String,
    /// Transaction hashes (when full_transactions=false) or full tx objects.
    pub transactions: Vec<serde_json::Value>,
    pub uncles: Vec<String>,
    pub base_fee_per_gas: String,
}

/// Ethereum-compatible transaction object (returned by eth_getTransactionByHash).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EthTransaction {
    pub hash: String,
    pub nonce: String,
    pub block_hash: Option<String>,
    pub block_number: Option<String>,
    pub transaction_index: Option<String>,
    pub from: String,
    pub to: Option<String>,
    pub value: String,
    pub gas: String,
    pub gas_price: String,
    pub input: String,
    pub v: String,
    pub r: String,
    pub s: String,
    #[serde(rename = "type")]
    pub tx_type: String,
}

impl EthBlock {
    /// Build an Ethereum-compatible block from an ACE Block.
    pub fn from_ace_block(block: &ace_runtime::types::block::Block, full_txs: bool) -> Self {
        let transactions = if full_txs {
            block
                .transactions
                .iter()
                .enumerate()
                .map(|(i, tx)| {
                    let sender_idcom = hex::encode(tx.attestation.idcom);
                    serde_json::json!({
                        "hash": format!("0x{}", hex::encode(tx.tx_hash())),
                        "nonce": "0x0",
                        "blockHash": format!("0x{}", hex::encode(block.hash())),
                        "blockNumber": format!("0x{:x}", block.header.slot),
                        "transactionIndex": format!("0x{:x}", i),
                        "from": format!("0x{}", &sender_idcom[..40]),
                        "to": null,
                        "value": "0x0",
                        "gas": "0x1e8480",
                        "gasPrice": "0x0",
                        "input": format!("0x{}", hex::encode(&tx.payload)),
                        "type": "0x0"
                    })
                })
                .collect()
        } else {
            block
                .transactions
                .iter()
                .map(|tx| serde_json::Value::String(format!("0x{}", hex::encode(tx.tx_hash()))))
                .collect()
        };

        Self {
            number: format!("0x{:x}", block.header.slot),
            hash: format!("0x{}", hex::encode(block.hash())),
            parent_hash: format!("0x{}", hex::encode(block.header.parent_hash)),
            nonce: "0x0000000000000000".into(),
            sha3_uncles: "0x1dcc4de8dec75d7aab85b567b6ccd41ad312451b948a7413f0a142fd40d49347"
                .into(),
            logs_bloom: format!("0x{}", "00".repeat(256)),
            transactions_root: format!("0x{}", hex::encode(block.header.tx_merkle_root)),
            state_root: format!("0x{}", hex::encode(block.header.state_root)),
            receipts_root: format!("0x{}", hex::encode([0u8; 32])),
            miner: format!("0x{}", &hex::encode(block.header.leader_idcom)[..40]),
            difficulty: "0x0".into(),
            total_difficulty: "0x0".into(),
            mix_hash: format!("0x{}", "00".repeat(32)),
            extra_data: "0x".into(),
            size: format!("0x{:x}", 256 + block.transactions.len() * 244),
            gas_limit: "0x1c9c380".into(), // 30M
            gas_used: "0x0".into(),
            timestamp: format!("0x{:x}", block.header.timestamp / 1000),
            transactions,
            uncles: vec![],
            base_fee_per_gas: "0x0".into(),
        }
    }
}

impl RpcBlock {
    /// Convert from an ace-runtime Block.
    pub fn from_block(block: &ace_runtime::types::block::Block, chain_id: u32) -> Self {
        Self {
            slot: block.header.slot,
            parent_hash: hex::encode(block.header.parent_hash),
            state_root: hex::encode(block.header.state_root),
            tx_merkle_root: hex::encode(block.header.tx_merkle_root),
            attest_merkle_root: hex::encode(block.header.attest_merkle_root),
            poh_hash: hex::encode(block.header.poh_hash),
            leader_idcom: encode_native_address(
                &block.header.leader_idcom,
                network_for_chain_id(chain_id),
            ),
            timestamp: block.header.timestamp,
            tx_count: block.header.tx_count,
            round: block.header.round,
            next_committee_root: hex::encode(block.header.next_committee_root),
            mev_ace_material_hash: hex::encode(block.header.mev_ace_material_hash),
            hash: hex::encode(block.hash()),
        }
    }
}

/// Explorer label for a native/EVM/SVM payload. `0x60` is PrivateNote even when
/// the bincode body cannot be decoded (failed or truncated txs still show).
pub(crate) fn describe_opcode(payload: &[u8]) -> (&'static str, &'static str) {
    match payload.first().copied() {
        Some(0x01) => ("Native", "Transfer"),
        Some(0x02) => ("Native", "CreateAccount"),
        Some(0x03) => ("Native", "SetAuthPubkey"),
        Some(0x04) => ("Native", "AddAuthKey"),
        // Node execution path intercepts 0x05 as CrossVmSettle first.
        // Explorer label matches that.
        Some(0x05) => ("DeFi", "CrossVmSettle"),
        Some(ace_engine::executor::OP_HFI_PAY_CLAIM) => ("Native", "HfiPayClaim"),
        Some(ace_engine::executor::OP_HFI_PAY_CREATE) => ("Native", "HfiPayCreate"),
        Some(ace_engine::executor::OP_HFI_PAY_FUND) => ("Native", "HfiPayFund"),
        Some(ace_engine::executor::OP_HFI_PAY_EXPIRE) => ("Native", "HfiPayExpire"),
        Some(ace_engine::executor::OP_HFI_PAY_REFUND) => ("Native", "HfiPayRefund"),
        Some(ace_engine::executor::OP_HFI_PAY_REGISTER_RECIPIENT) => {
            ("Native", "HfiPayRegisterRecipient")
        }
        Some(ace_engine::executor::OP_APPROVE_VALIDATOR) => ("Native", "ApproveValidator"),
        Some(ace_engine::executor::OP_EXIT_VALIDATOR) => ("Native", "ExitValidator"),
        Some(ace_engine::executor::OP_REGISTER_ADDRESSES) => ("Native", "RegisterAddresses"),
        Some(ace_engine::executor::OP_BOOTSTRAP_ADMIT) => ("Native", "BootstrapAdmit"),
        Some(ace_engine::executor::OP_BOOTSTRAP_RECYCLE) => ("Native", "BootstrapRecycle"),
        Some(ace_engine::executor::OP_GOVERNANCE) => ("Native", "Governance"),
        Some(0x10) => ("EVM", "Call"),
        Some(0x11) => ("EVM", "Create"),
        Some(0x12) => ("EVM", "Transfer"),
        Some(0x20) => ("SVM", "Invoke"),
        Some(0x21) => ("SVM", "Transfer"),
        // Do not bincode-decode the body here: Transfer/Unshield proofs are
        // hundreds of kilobytes and `from_tx` runs on every block listing.
        Some(ace_engine::executor::OP_PRIVATE_NOTE) => ("Native", "PrivateNote"),
        _ => ("Unknown", "Unknown"),
    }
}

impl RpcTransaction {
    /// Convert from an ace-runtime Transaction with its index.
    pub fn from_tx(tx: &ace_runtime::types::transaction::Transaction, index: u32) -> Self {
        let opcode = tx.payload.first().copied();
        let (vm_type, op_name) = describe_opcode(&tx.payload);
        let sig_algorithm = match tx.attestation.credential.algorithm {
            ace_runtime::crypto::sig_algo::SignatureAlgorithm::Ed25519 => "Ed25519",
            ace_runtime::crypto::sig_algo::SignatureAlgorithm::Secp256k1 => "Secp256k1",
            ace_runtime::crypto::sig_algo::SignatureAlgorithm::MlDsa44 => "ML-DSA-44",
            ace_runtime::crypto::sig_algo::SignatureAlgorithm::HmacSha256 => "HMAC-SHA256",
            ace_runtime::crypto::sig_algo::SignatureAlgorithm::SlhDsaSha2128s => {
                "SLH-DSA-SHA2-128s"
            }
        };
        Self {
            index,
            tx_hash: hex::encode(tx.tx_hash()),
            sender_idcom: encode_native_address(
                &tx.attestation.idcom,
                network_for_chain_id(tx.attestation.domain.chain_id),
            ),
            payload_size: tx.payload.len(),
            chain_id: tx.attestation.domain.chain_id,
            domain_slot: tx.attestation.domain.slot,
            wire_size: tx.wire_size(),
            opcode,
            vm_type: vm_type.to_string(),
            op_name: op_name.to_string(),
            sig_algorithm: sig_algorithm.to_string(),
            sig_size: tx.attestation.credential.bytes.len(),
            credential_hex: hex::encode(&tx.attestation.credential.to_wire_bytes()),
            governance_payload_hex: matches!(
                opcode,
                Some(ace_engine::executor::OP_APPROVE_VALIDATOR)
                    | Some(ace_engine::executor::OP_EXIT_VALIDATOR)
            )
            .then(|| hex::encode(&tx.payload)),
        }
    }

    /// A decrypted inner transaction of an encrypted-lane envelope, from its receipt:
    /// its hash is the `env_hash`, its sender the payer. It carries no signature of its
    /// own and no signed domain (the envelope's credential authorized it), so
    /// `sig_algorithm` is `"none"`, `sig_size` 0, `credential_hex` empty and `domain_slot` 0.
    pub fn from_decrypted(receipt: &RpcTransactionReceipt, inner: &RpcEncryptedInner, chain_id: u32) -> Self {
        let payload = hex::decode(&inner.payload).unwrap_or_default();
        let (vm_type, op_name) = describe_opcode(&payload);
        let sender = hex::decode(&receipt.from)
            .ok()
            .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
            .map(|id| encode_native_address(&id, network_for_chain_id(chain_id)))
            .unwrap_or_else(|| receipt.from.clone());
        Self {
            index: receipt.transaction_index,
            tx_hash: receipt.transaction_hash.clone(),
            sender_idcom: sender,
            payload_size: payload.len(),
            chain_id,
            domain_slot: 0,
            wire_size: payload.len(),
            opcode: payload.first().copied(),
            vm_type: vm_type.to_string(),
            op_name: op_name.to_string(),
            sig_algorithm: "none".to_string(),
            sig_size: 0,
            credential_hex: String::new(),
            governance_payload_hex: None,
        }
    }
}

/// Canonical oAsset lookup (`ace_getCanonicalAsset`). `symbol` is the mint
/// ticker (`oBTC`); `display_symbol` is the wallet ticker (`BTC`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RpcCanonicalAsset {
    pub mint_hex: String,
    pub symbol: String,
    pub display_symbol: String,
    pub decimals: u8,
}

/// An account's inbound (receive) policy (`ace-engine/src/receive_policy.rs`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RpcReceivePolicy {
    /// `open`, `allowlist_only` or `deny_all`.
    pub mode: String,
    /// Native deposit locked for the policy, in base units.
    #[serde(
        serialize_with = "serialize_u64_dec_string",
        deserialize_with = "deserialize_u64_dec_or_number"
    )]
    pub stake: u64,
    /// Slot from which the deposit can be claimed; 0 when no unbonding is in progress.
    pub unlock_slot: u64,
}

/// One oAsset this `id_com` holds with a strictly positive token-runtime balance.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RpcOwnedToken {
    pub mint_hex: String,
    pub symbol: String,
    pub display_symbol: String,
    pub decimals: u8,
    #[serde(
        serialize_with = "serialize_u64_dec_string",
        deserialize_with = "deserialize_u64_dec_or_number"
    )]
    pub balance: u64,
}

/// Consensus `u64` on the JSON-RPC wire.
///
/// Serialized as a decimal string so values above JS `Number.MAX_SAFE_INTEGER`
/// (2^53−1) round-trip — required for 18-decimal oETH. Deserializes from either
/// a string or a JSON number so existing clients keep working for small amounts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RpcU64(pub u64);

impl From<u64> for RpcU64 {
    fn from(value: u64) -> Self {
        Self(value)
    }
}

impl From<RpcU64> for u64 {
    fn from(value: RpcU64) -> Self {
        value.0
    }
}

impl Serialize for RpcU64 {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serialize_u64_dec_string(&self.0, serializer)
    }
}

impl<'de> Deserialize<'de> for RpcU64 {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserialize_u64_dec_or_number(deserializer).map(Self)
    }
}

pub fn serialize_u64_dec_string<S: Serializer>(
    value: &u64,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(&value.to_string())
}

pub fn deserialize_u64_dec_or_number<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<u64, D::Error> {
    struct Visitor;

    impl<'de> de::Visitor<'de> for Visitor {
        type Value = u64;

        fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
            f.write_str("a u64 decimal string or JSON number")
        }

        fn visit_u64<E: de::Error>(self, v: u64) -> Result<u64, E> {
            Ok(v)
        }

        fn visit_i64<E: de::Error>(self, v: i64) -> Result<u64, E> {
            u64::try_from(v).map_err(|_| E::custom("amount must be >= 0"))
        }

        fn visit_u32<E: de::Error>(self, v: u32) -> Result<u64, E> {
            Ok(u64::from(v))
        }

        fn visit_f64<E: de::Error>(self, v: f64) -> Result<u64, E> {
            if !v.is_finite() || v < 0.0 || v.fract() != 0.0 {
                return Err(E::custom("amount must be a non-negative integer"));
            }
            // JSON numbers above 2^53 are already rounded; require a string.
            if v > ((1u64 << 53) as f64) {
                return Err(E::custom(
                    "JSON number amounts above 2^53 must be decimal strings",
                ));
            }
            Ok(v as u64)
        }

        fn visit_str<E: de::Error>(self, v: &str) -> Result<u64, E> {
            parse_u64_decimal(v).map_err(E::custom)
        }

        fn visit_string<E: de::Error>(self, v: String) -> Result<u64, E> {
            parse_u64_decimal(&v).map_err(E::custom)
        }
    }

    deserializer.deserialize_any(Visitor)
}

fn parse_u64_decimal(raw: &str) -> Result<u64, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("empty u64 string".into());
    }
    if trimmed.starts_with('+') || trimmed.starts_with('-') || trimmed.contains('_') {
        return Err("u64 string must be a plain decimal".into());
    }
    trimmed
        .parse::<u64>()
        .map_err(|e| format!("invalid u64 '{trimmed}': {e}"))
}

#[cfg(test)]
mod opcode_label_tests {
    use super::describe_opcode;

    #[test]
    fn private_note_opcode_is_not_unknown() {
        assert_eq!(describe_opcode(&[0x60]), ("Native", "PrivateNote"));
        assert_eq!(describe_opcode(&[0x60, 0xff]), ("Native", "PrivateNote"));
    }

    #[test]
    fn hfi_and_native_opcodes_are_named() {
        assert_eq!(describe_opcode(&[0x01]), ("Native", "Transfer"));
        assert_eq!(
            describe_opcode(&[0x0B]),
            ("Native", "HfiPayRegisterRecipient")
        );
        assert_eq!(describe_opcode(&[0x99]), ("Unknown", "Unknown"));
    }
}

#[cfg(test)]
mod rpc_u64_tests {
    use super::RpcU64;

    #[test]
    fn serializes_as_decimal_string() {
        let v = RpcU64(10_000_000_000_000_000);
        assert_eq!(serde_json::to_string(&v).unwrap(), "\"10000000000000000\"");
    }

    #[test]
    fn deserializes_string_or_number() {
        assert_eq!(serde_json::from_str::<RpcU64>("\"25\"").unwrap().0, 25);
        assert_eq!(serde_json::from_str::<RpcU64>("25").unwrap().0, 25);
        assert_eq!(
            serde_json::from_str::<RpcU64>("\"10000000000000000\"")
                .unwrap()
                .0,
            10_000_000_000_000_000
        );
    }
}

/// Where an intent stands, for relayers. Amounts are decimal strings.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RpcIntent {
    pub intent_id: String,
    pub registered: bool,
    /// `unregistered`, `registered`, `settled` or `refunded`.
    pub status: String,
    pub escrow_id: String,
    pub escrow_balance: String,
    pub source_amount: String,
    pub expiry_slot: String,
    pub current_slot: u64,
    pub settleable: bool,
    pub refundable: bool,
    pub withdrawal_id: Option<u64>,
}

