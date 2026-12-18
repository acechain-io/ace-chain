//! HFI Pay JSON-RPC methods.
//!
//! Provides relay + payment intent operations as RPC endpoints,
//! integrated directly into the ACE RPC server for devnet simplicity.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use hmac::{Hmac, Mac};
use jsonrpsee::core::RpcResult;
use jsonrpsee::proc_macros::rpc;
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use sha2::Sha256;

use ace_engine::executor::TransactionOp;
#[cfg(test)]
use ace_hfi_pay::address::{derive_intent_evm_address, derive_intent_tvm_address};
use ace_hfi_pay::executor::IntentStore;
use ace_hfi_pay::intent::{ChainId, IntentStatus};
use ace_hfi_pay::onchain::{onchain_id_hash, OnChainIntent};
#[cfg(feature = "persistence")]
use ace_hfi_pay::persistence::replay_record;
use ace_hfi_pay::persistence::{HfiPayPersistence, RegistryRecord};
use ace_hfi_pay::registry::{pending_unregistered_handle, RecipientRegistry};
use ace_hfi_pay::relay::{
    binding_attestation_message, compute_binding_key_commitment, quote_proof_message,
    verify_attested_quote_proof, verify_verified_quote, BindingAttestation, RelayStore,
    VerifiedQuote,
};
#[cfg(test)]
use ace_model::account::Account;
use ace_model::account::AccountId;
use ace_model::block_store::BlockStore;
#[cfg(test)]
use ace_model::sharded_state::ShardedState;
use ace_runtime::crypto::parse_account_id_loose;
use ace_runtime::crypto::sig_algo::{TaggedPubkey, TaggedSignature};
use ace_vadar::{DiscoveryRecord, VadarRegistry, VadarReplicationOp};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};

use crate::error::RpcError;
use crate::methods::RpcState;
use crate::types::{deserialize_u64_dec_or_number, serialize_u64_dec_string, RpcU64};

#[cfg(any(test, feature = "devnet"))]
const DEV_OTP_HMAC_SECRET: &str = "ace-local-otp-dev-secret";
const TOKEN_PURPOSE_REGISTER: &str = "register";
/// Private auditor grant (viewing key). Must never enter the public directory.
const PRIVATE_NOTE_VIEW_PREFIX: &str = "ACEPN-VIEW:v1:";
/// Public receive capability: note-encryption pubkey plus receiving addresses.
const PRIVATE_NOTE_RECV_PREFIX: &str = "ACEPN-RECV:v2:";
/// ML-KEM-768 note-encryption key a v2 receive grant carries.
const PRIVATE_NOTE_KEM_PUBKEY_BYTES: usize = 1184;
const OTP_ISSUER_PUBLIC_KEY_ENV: &str = "ACE_OTP_ISSUER_PUBLIC_KEY_HEX";
const QUOTE_ATTESTOR_SEED_ENV: &str = "ACE_HFI_PAY_QUOTE_ATTESTOR_SEED_HEX";
const HFIPAY_CLAIM_VK_PATH_ENV: &str = "ACE_HFIPAY_CLAIM_VK_PATH";
#[cfg(any(test, feature = "devnet"))]
const DEV_QUOTE_ATTESTOR_SEED: [u8; 32] = [0x51; 32];
const VERIFIED_QUOTE_TTL_SLOTS: u64 = 300;
/// Verifying key basename — must be the Groth16 partner of the proving key shipped to browsers
/// (`zkace_hfipay_claim_pk.bin` / portal `VITE_HFIPAY_CLAIM_PK_URL`), generated from the same
/// `ace-hfi-pay` circuit revision.
const DEFAULT_HFIPAY_CLAIM_VK_FILE: &str = "zkace_hfipay_claim_vk.bin";

fn default_hfipay_claim_vk_repo_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("assets")
        .join(DEFAULT_HFIPAY_CLAIM_VK_FILE)
}

fn load_hfipay_claim_vk_bytes(material_dir: Option<&Path>) -> Option<Vec<u8>> {
    let env_path = std::env::var(HFIPAY_CLAIM_VK_PATH_ENV)
        .ok()
        .map(|raw| raw.trim().to_string())
        .filter(|raw| !raw.is_empty())
        .map(PathBuf::from);

    let candidate_paths = [
        env_path,
        material_dir.map(|dir| dir.join(DEFAULT_HFIPAY_CLAIM_VK_FILE)),
        Some(default_hfipay_claim_vk_repo_path()),
    ];

    for path in candidate_paths.into_iter().flatten() {
        match fs::read(&path) {
            Ok(bytes) if !bytes.is_empty() => {
                tracing::info!(path = %path.display(), "loaded HFI Pay claim verifying key");
                return Some(bytes);
            }
            Ok(_) => {
                tracing::warn!(path = %path.display(), "ignoring empty HFI Pay claim verifying key file");
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                tracing::warn!(path = %path.display(), %err, "failed to read HFI Pay claim verifying key");
            }
        }
    }

    None
}

// ── RPC types ──

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RpcIntent {
    pub intent_id: String,
    #[serde(
        serialize_with = "serialize_u64_dec_string",
        deserialize_with = "deserialize_u64_dec_or_number"
    )]
    pub amount: u64,
    pub chain: String,
    pub mint_hex: Option<String>,
    pub blinded_binding: String,
    pub binding_epoch: u64,
    pub deposit_address: String,
    pub status: String,
    pub expiry: u64,
    pub created_at: u64,
    pub claim_nonce: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RpcPrivateReceiveGrant {
    pub identifier: String,
    pub period: u64,
    pub grant: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateVerifiedQuoteResult {
    pub intent_id: String,
    #[serde(
        serialize_with = "serialize_u64_dec_string",
        deserialize_with = "deserialize_u64_dec_or_number"
    )]
    pub amount: u64,
    pub chain: String,
    pub mint_hex: Option<String>,
    pub binding_epoch: u64,
    pub blinded_binding: String,
    pub deposit_address: String,
    pub refund_dest: Option<String>,
    pub refund_authorizer: Option<String>,
    pub expiry: u64,
    pub created_at: u64,
    pub binding_key_commitment: String,
    pub attestor_pubkey_hex: String,
    pub attestation_signature_hex: String,
    pub attestation_valid_until: u64,
    pub quote_proof_hex: String,
    pub quote_proof_scheme: String,
    pub quote_expiry: u64,
    /// Serialized `0x07` payload (hex). Sign with the sender account whose `nonce` is embedded.
    pub hfi_create_payload_hex: String,
    /// False when the identifier is not yet in the off-chain recipient registry.
    /// The quote still parks funds; Bob's later 0x0B settles them.
    #[serde(default)]
    pub recipient_registered: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RpcDiscoveryRecord {
    pub discovery_id: String,
    pub cid: String,
    pub version: u64,
    pub commit: String,
    pub owner_pubkey_hex: String,
    pub sealed_artifact_b64: Option<String>,
    pub created_at: u64,
    pub updated_at: u64,
    pub tombstoned: bool,
}

#[derive(Debug, Clone, Deserialize)]
struct VerificationTokenClaims {
    exp: u64,
    identifier: String,
    #[serde(default)]
    intent_id: Option<String>,
    purpose: String,
    v: u8,
}

// ── RPC trait ──

#[rpc(server)]
pub trait HfiPayRpc {
    /// Create a sender-verifiable quote for a registered recipient binding.
    #[method(name = "ace_hfiPayCreateVerifiedQuote")]
    fn hfi_pay_create_verified_quote(
        &self,
        identifier: String,
        amount: RpcU64,
        chain: u8,
        expiry_slots: u64,
        sender_id_com_hex: String,
        mint_hex: Option<String>,
        // Required when the recipient is not registered on chain; the refund is authorized by the sender.
        refund_dest_hex: Option<String>,
    ) -> RpcResult<CreateVerifiedQuoteResult>;

    /// Withdraw claimed funds to a destination with an owner signature.
    #[method(name = "ace_hfiPayWithdraw")]
    fn hfi_pay_withdraw(
        &self,
        intent_id_hex: String,
        dest_id_com_hex: String,
        claim_pubkey_hex: String,
        claim_signature_hex: String,
        deadline: u64,
    ) -> RpcResult<String>;

    /// Refund an expired intent.
    #[method(name = "ace_hfiPayRefund")]
    fn hfi_pay_refund(&self, intent_id_hex: String) -> RpcResult<String>;

    /// Register a recipient together with the binding metadata needed for verified quotes.
    #[method(name = "ace_hfiPayRegisterRecipientWithBinding")]
    fn hfi_pay_register_recipient_with_binding(
        &self,
        identifier: String,
        verification_token: String,
        xid_hex: String,
        identity_commitment_hex: String,
        claim_binding_handle_hex: String,
        binding_epoch: u64,
        pubkey_hex: String,
        signature_hex: String,
    ) -> RpcResult<String>;

    /// After OTP, does this identifier already have an HFI binding (relay or 0x0B)?
    /// Not a public email oracle: requires the same register verification token.
    #[method(name = "ace_hfiPayIdentifierBound")]
    fn hfi_pay_identifier_bound(
        &self,
        identifier: String,
        verification_token: String,
    ) -> RpcResult<bool>;

    /// Get intent by ID.
    #[method(name = "ace_hfiPayGetIntent")]
    fn hfi_pay_get_intent(&self, intent_id_hex: String) -> RpcResult<Option<RpcIntent>>;

    /// Relay-side pending intents for an identifier (Created or Funded).
    ///
    /// OTP-gated for the same reason as `ace_hfiPayIdentifierBound`: without a
    /// token this is a public oracle mapping any email to its pending payments
    /// and amounts.
    #[method(name = "ace_hfiPayPendingForIdentifier")]
    fn hfi_pay_pending_for_identifier(
        &self,
        identifier: String,
        verification_token: String,
    ) -> RpcResult<Vec<RpcIntent>>;

    /// Publish this period's private-note receive grant for a verified email.
    /// OTP-gated. Anyone who knows the email can look it up to send into the pool.
    #[method(name = "ace_hfiPayPublishPrivateReceive")]
    fn hfi_pay_publish_private_receive(
        &self,
        identifier: String,
        verification_token: String,
        period: u64,
        grant: String,
    ) -> RpcResult<bool>;

    /// Look up a private-note receive grant by email (HFI directory).
    #[method(name = "ace_hfiPayLookupPrivateReceive")]
    fn hfi_pay_lookup_private_receive(
        &self,
        identifier: String,
    ) -> RpcResult<Option<RpcPrivateReceiveGrant>>;

    /// Look up a VA-DAR discovery record by DiscoveryID (hex).
    ///
    /// Local to this RPC node. Gossip does not create records here; a miss
    /// means this node never saw the original `ace_vadarRegister`.
    #[method(name = "ace_vadarLookup")]
    fn vadar_lookup(&self, discovery_id_hex: String) -> RpcResult<Option<RpcDiscoveryRecord>>;

    /// First-write publish of a passphrase-sealed SA2 on **this** node.
    /// Not consensus: other nodes will not learn this record from gossip.
    #[method(name = "ace_vadarRegister")]
    fn vadar_register(
        &self,
        discovery_id_hex: String,
        cid_hex: String,
        commit_hex: String,
        owner_pubkey: String,
        signature: String,
        sealed_artifact_b64: Option<String>,
    ) -> RpcResult<String>;

    /// Monotonic update of an existing discovery record.
    #[method(name = "ace_vadarUpdate")]
    fn vadar_update(
        &self,
        discovery_id_hex: String,
        cid_hex: String,
        version: u64,
        commit_hex: String,
        signature: String,
        sealed_artifact_b64: Option<String>,
    ) -> RpcResult<String>;
}

/// Shared HFI Pay state.
pub struct HfiPayState {
    pub relay_store: RwLock<RelayStore>,
    pub intent_store: RwLock<IntentStore>,
    pub registry: RwLock<RecipientRegistry>,
    pub claim_verifying_key_bytes: Option<Arc<Vec<u8>>>,
    /// Raw registration records (for Arweave persistence and replay).
    pub registry_records: RwLock<Vec<RegistryRecord>>,
    /// Persistence backend (None = in-memory only).
    pub persistence: Option<HfiPayPersistence>,
    /// VA-DAR DiscoveryID → sealed SA2 registry (passphrase recovery, no mnemonic).
    /// `Err` when the stored registry could not be read at startup: lookups and
    /// writes are refused so stored records are neither hidden nor re-registered.
    pub vadar: RwLock<Result<VadarRegistry, String>>,
    /// Gossip/outbound hook so local register/update replicate across RPC nodes.
    /// Inbound `VadarFetch` is ignored (unauthenticated fetch is an amplifier).
    pub vadar_out: RwLock<Option<tokio::sync::mpsc::Sender<ace_p2p::messages::NetworkMessage>>>,
    /// Email → current-period private-note receive capability (`ACEPN-RECV`).
    /// Off-chain HFI directory, not the on-chain 0x0B leaf. World-readable, so
    /// it must never hold an `ACEPN-VIEW` grant — see the publish path.
    /// `Err` when a stored directory exists but could not be read at startup:
    /// publish and lookup are refused so the stored grants are not overwritten.
    pub private_receive: RwLock<Result<HashMap<String, RpcPrivateReceiveGrant>, String>>,
    /// RocksDB application store for durable write-through persistence.
    #[cfg(feature = "persistence")]
    pub app_store: Option<Arc<RwLock<ace_model::rocks_app_store::RocksDbAppStore>>>,
}

impl HfiPayState {
    /// Create a new in-memory-only state (no persistence).
    pub fn new() -> Self {
        Self {
            relay_store: RwLock::new(RelayStore::new()),
            intent_store: RwLock::new(IntentStore::new()),
            registry: RwLock::new(RecipientRegistry::new()),
            claim_verifying_key_bytes: load_hfipay_claim_vk_bytes(None).map(Arc::new),
            registry_records: RwLock::new(Vec::new()),
            persistence: None,
            vadar: RwLock::new(Ok(VadarRegistry::new())),
            vadar_out: RwLock::new(None),
            private_receive: RwLock::new(Ok(HashMap::new())),
            #[cfg(feature = "persistence")]
            app_store: None,
        }
    }

    /// Create state with file-based persistence, restoring from disk if available.
    pub fn with_persistence(data_dir: std::path::PathBuf) -> Self {
        let claim_vk_bytes = load_hfipay_claim_vk_bytes(Some(&data_dir)).map(Arc::new);
        let persistence = HfiPayPersistence::new(data_dir);
        if let Err(e) = persistence.ensure_dir() {
            tracing::warn!(%e, "failed to create hfi-pay data dir");
        }

        let mut registry = RecipientRegistry::new();
        let registry_records = persistence.load_registry_records().unwrap_or_default();

        if let Err(e) = persistence.replay_into_registry(&mut registry) {
            tracing::warn!(%e, "failed to replay registry records");
        }

        let intent_store = persistence
            .load_intent_store()
            .ok()
            .flatten()
            .unwrap_or_default();

        let relay_store = persistence
            .load_relay_store()
            .ok()
            .flatten()
            .unwrap_or_else(RelayStore::new);

        let vadar = match persistence.load_vadar_json() {
            Ok(None) => Ok(VadarRegistry::new()),
            Ok(Some(json)) => VadarRegistry::import_json(&json),
            Err(e) => Err(e),
        }
        .map_err(|e| {
            let error = format!("stored VA-DAR snapshot cannot be read: {e}");
            tracing::error!(%error, "VA-DAR lookup and writes are disabled");
            error
        });

        Self {
            relay_store: RwLock::new(relay_store),
            intent_store: RwLock::new(intent_store),
            registry: RwLock::new(registry),
            claim_verifying_key_bytes: claim_vk_bytes,
            registry_records: RwLock::new(registry_records),
            persistence: Some(persistence),
            vadar: RwLock::new(vadar),
            vadar_out: RwLock::new(None),
            private_receive: RwLock::new(Ok(HashMap::new())),
            #[cfg(feature = "persistence")]
            app_store: None,
        }
    }

    /// Create state backed by RocksDB, loading existing data on startup.
    ///
    /// If `json_data_dir` is provided and the RocksDB store is empty (fresh
    /// database), existing JSON persistence files are migrated into RocksDB
    /// so that upgrades from JSON-only nodes do not lose state.
    #[cfg(feature = "persistence")]
    pub fn with_rocks_db(
        app_store: Arc<RwLock<ace_model::rocks_app_store::RocksDbAppStore>>,
        json_data_dir: Option<std::path::PathBuf>,
    ) -> Self {
        use ace_model::rocks_app_store::{
            CF_HFI_INTENTS, CF_HFI_META, CF_HFI_RECIPIENTS, CF_HFI_RELAY_INDEX,
            CF_HFI_RELAY_INTENTS,
        };

        // Detect fresh (empty) RocksDB and migrate from JSON if available.
        {
            let store = app_store.read();
            let rocks_is_empty = store.is_cf_empty(CF_HFI_RECIPIENTS).unwrap_or(true)
                && store.is_cf_empty(CF_HFI_INTENTS).unwrap_or(true);
            drop(store);

            if rocks_is_empty {
                if let Some(ref dir) = json_data_dir {
                    let hfi_dir = dir.join("hfi-pay");
                    if hfi_dir.exists() {
                        tracing::info!(path = %hfi_dir.display(), "RocksDB is empty, migrating from JSON persistence");
                        let migrated = Self::migrate_json_to_rocks(&hfi_dir, &app_store);
                        if migrated {
                            tracing::info!("JSON → RocksDB migration complete");
                        }
                    } else {
                        tracing::debug!(
                            "no JSON data dir at {}, starting fresh",
                            hfi_dir.display()
                        );
                    }
                }
            }
        }

        // Now load everything from RocksDB (which may have just been migrated).
        let store = app_store.read();

        // Load or generate salt.
        let salt: [u8; 32] = match store.get(CF_HFI_META, b"registry_salt") {
            Ok(Some(bytes)) if bytes.len() == 32 => {
                let mut s = [0u8; 32];
                s.copy_from_slice(&bytes);
                s
            }
            _ => {
                use rand::RngCore;
                let mut s = [0u8; 32];
                rand::rngs::OsRng.fill_bytes(&mut s);
                if let Err(e) = store.put(CF_HFI_META, b"registry_salt", &s) {
                    tracing::warn!(%e, "failed to persist registry salt");
                }
                s
            }
        };

        // Load recipients (RegistryRecord) and replay into registry.
        let mut registry = RecipientRegistry::with_salt(salt);
        let mut registry_records = Vec::new();
        match store.iter_cf(CF_HFI_RECIPIENTS) {
            Ok(entries) => {
                for (_key, value) in entries {
                    match bincode::deserialize::<RegistryRecord>(&value) {
                        Ok(rec) => match replay_record(&mut registry, &rec) {
                            Ok(()) => registry_records.push(rec),
                            Err(e) => {
                                tracing::warn!(error = %e, "skip invalid registry record from RocksDB")
                            }
                        },
                        Err(e) => {
                            tracing::warn!(%e, "failed to deserialize registry record from RocksDB")
                        }
                    }
                }
                tracing::info!(
                    count = registry_records.len(),
                    "loaded HFI recipients from RocksDB"
                );
            }
            Err(e) => tracing::warn!(%e, "failed to iterate HFI recipients from RocksDB"),
        }

        // Load intents.
        let mut intent_store = IntentStore::new();
        match store.iter_cf(CF_HFI_INTENTS) {
            Ok(entries) => {
                for (_key, value) in entries {
                    match bincode::deserialize::<ace_hfi_pay::intent::Intent>(&value) {
                        Ok(intent) => intent_store.insert(intent),
                        Err(e) => tracing::warn!(%e, "failed to deserialize intent from RocksDB"),
                    }
                }
                tracing::info!(
                    count = intent_store.len(),
                    "loaded HFI intents from RocksDB"
                );
            }
            Err(e) => tracing::warn!(%e, "failed to iterate HFI intents from RocksDB"),
        }

        // Load relay store: salt, intents, identifier index.
        let relay_salt: [u8; 32] = match store.get(CF_HFI_META, b"relay_salt") {
            Ok(Some(bytes)) if bytes.len() == 32 => {
                let mut s = [0u8; 32];
                s.copy_from_slice(&bytes);
                s
            }
            _ => {
                // No relay data yet; a fresh RelayStore will generate its own salt.
                // We'll save it on first persist.
                let rs = RelayStore::new();
                let snap = rs.snapshot();
                let _ = store.put(CF_HFI_META, b"relay_salt", &snap.salt);
                drop(store);
                return Self {
                    relay_store: RwLock::new(rs),
                    intent_store: RwLock::new(intent_store),
                    registry: RwLock::new(registry),
                    claim_verifying_key_bytes: load_hfipay_claim_vk_bytes(
                        json_data_dir
                            .as_deref()
                            .map(|dir| dir.join("hfi-pay"))
                            .as_deref(),
                    )
                    .map(Arc::new),
                    registry_records: RwLock::new(registry_records),
                    persistence: None,
                    vadar: RwLock::new(Self::load_vadar(&app_store)),
                    vadar_out: RwLock::new(None),
                    private_receive: RwLock::new(Self::load_private_receive(&app_store)),
                    app_store: Some(app_store),
                };
            }
        };

        let mut relay_intents = std::collections::HashMap::new();
        match store.iter_cf(CF_HFI_RELAY_INTENTS) {
            Ok(entries) => {
                for (_key, value) in entries {
                    match bincode::deserialize::<ace_hfi_pay::relay::RelayIntent>(&value) {
                        Ok(ri) => {
                            relay_intents.insert(ri.intent_id, ri);
                        }
                        Err(e) => {
                            tracing::warn!(%e, "failed to deserialize relay intent from RocksDB")
                        }
                    }
                }
                tracing::info!(
                    count = relay_intents.len(),
                    "loaded HFI relay intents from RocksDB"
                );
            }
            Err(e) => tracing::warn!(%e, "failed to iterate HFI relay intents from RocksDB"),
        }

        let mut identifier_intents: std::collections::HashMap<[u8; 32], Vec<[u8; 32]>> =
            std::collections::HashMap::new();
        match store.iter_cf(CF_HFI_RELAY_INDEX) {
            Ok(entries) => {
                for (key, value) in entries {
                    if key.len() == 32 {
                        let mut k = [0u8; 32];
                        k.copy_from_slice(&key);
                        if let Ok(ids) = bincode::deserialize::<Vec<[u8; 32]>>(&value) {
                            identifier_intents.insert(k, ids);
                        }
                    }
                }
            }
            Err(e) => tracing::warn!(%e, "failed to iterate HFI relay index from RocksDB"),
        }

        let relay_snapshot = ace_hfi_pay::relay::RelayStoreSnapshot {
            salt: relay_salt,
            identifier_intents,
            intents: relay_intents,
        };
        let relay_store = RelayStore::restore(relay_snapshot);

        drop(store);

        Self {
            relay_store: RwLock::new(relay_store),
            intent_store: RwLock::new(intent_store),
            registry: RwLock::new(registry),
            claim_verifying_key_bytes: load_hfipay_claim_vk_bytes(
                json_data_dir
                    .as_deref()
                    .map(|dir| dir.join("hfi-pay"))
                    .as_deref(),
            )
            .map(Arc::new),
            registry_records: RwLock::new(registry_records),
            persistence: None,
            vadar: RwLock::new(Self::load_vadar(&app_store)),
            vadar_out: RwLock::new(None),
            private_receive: RwLock::new(Self::load_private_receive(&app_store)),
            app_store: Some(app_store),
        }
    }

    /// Migrate data from JSON persistence files into RocksDB.
    ///
    /// Returns `true` if any data was migrated.
    #[cfg(feature = "persistence")]
    fn migrate_json_to_rocks(
        hfi_dir: &std::path::Path,
        app_store: &Arc<RwLock<ace_model::rocks_app_store::RocksDbAppStore>>,
    ) -> bool {
        use ace_model::rocks_app_store::{
            CF_HFI_INTENTS, CF_HFI_META, CF_HFI_RECIPIENTS, CF_HFI_RELAY_INDEX,
            CF_HFI_RELAY_INTENTS,
        };
        use sha2::{Digest, Sha256};

        let persistence = HfiPayPersistence::new(hfi_dir.to_path_buf());
        let store = app_store.read();
        let mut migrated = false;

        // Migrate registry records.
        let records = persistence.load_registry_records().unwrap_or_default();
        if !records.is_empty() {
            // We need the salt to compute identifier hashes.
            // Generate one and persist it since JSON doesn't store salt.
            let salt: [u8; 32] = {
                use rand::RngCore;
                let mut s = [0u8; 32];
                rand::rngs::OsRng.fill_bytes(&mut s);
                let _ = store.put(CF_HFI_META, b"registry_salt", &s);
                s
            };

            for rec in &records {
                // Compute identifier hash matching RecipientRegistry::hash_identifier().
                let mut hasher = Sha256::new();
                hasher.update(b"hfipay:registry:");
                hasher.update(&salt);
                hasher.update(rec.identifier.as_bytes());
                let hash: [u8; 32] = hasher.finalize().into();

                if let Ok(bytes) = bincode::serialize(rec) {
                    let _ = store.put(CF_HFI_RECIPIENTS, &hash, &bytes);
                }
            }
            tracing::info!(
                count = records.len(),
                "migrated registry records from JSON to RocksDB"
            );
            migrated = true;
        }

        // Migrate intents.
        if let Ok(Some(intent_store)) = persistence.load_intent_store() {
            let mut count = 0usize;
            for (id, intent) in intent_store.iter() {
                if let Ok(bytes) = bincode::serialize(intent) {
                    let _ = store.put(CF_HFI_INTENTS, id, &bytes);
                    count += 1;
                }
            }
            if count > 0 {
                tracing::info!(count, "migrated intents from JSON to RocksDB");
                migrated = true;
            }
        }

        // Migrate relay store.
        if let Ok(Some(relay_store)) = persistence.load_relay_store() {
            let snap = relay_store.snapshot();
            let _ = store.put(CF_HFI_META, b"relay_salt", &snap.salt);
            let mut count = 0usize;
            for (id, ri) in &snap.intents {
                if let Ok(bytes) = bincode::serialize(ri) {
                    let _ = store.put(CF_HFI_RELAY_INTENTS, id, &bytes);
                    count += 1;
                }
            }
            for (hash, ids) in &snap.identifier_intents {
                if let Ok(bytes) = bincode::serialize(ids) {
                    let _ = store.put(CF_HFI_RELAY_INDEX, hash, &bytes);
                }
            }
            if count > 0 {
                tracing::info!(count, "migrated relay intents from JSON to RocksDB");
                migrated = true;
            }
        }

        migrated
    }

    /// Write-through a recipient registration record to RocksDB.
    #[cfg(feature = "persistence")]
    fn persist_recipient_to_rocks(&self, id_hash: &[u8; 32], record: &RegistryRecord) {
        if let Some(ref store) = self.app_store {
            let store = store.read();
            match bincode::serialize(record) {
                Ok(bytes) => {
                    if let Err(e) = store.put(
                        ace_model::rocks_app_store::CF_HFI_RECIPIENTS,
                        id_hash,
                        &bytes,
                    ) {
                        tracing::warn!(%e, "failed to persist recipient to RocksDB");
                    }
                }
                Err(e) => tracing::warn!(%e, "failed to serialize recipient for RocksDB"),
            }
        }
    }

    /// Write-through an intent to RocksDB.
    #[cfg(feature = "persistence")]
    fn persist_intent_to_rocks(&self, intent: &ace_hfi_pay::intent::Intent) {
        if let Some(ref store) = self.app_store {
            let store = store.read();
            match bincode::serialize(intent) {
                Ok(bytes) => {
                    if let Err(e) = store.put(
                        ace_model::rocks_app_store::CF_HFI_INTENTS,
                        &intent.intent_id,
                        &bytes,
                    ) {
                        tracing::warn!(%e, "failed to persist intent to RocksDB");
                    }
                }
                Err(e) => tracing::warn!(%e, "failed to serialize intent for RocksDB"),
            }
        }
    }

    /// Write-through relay store state to RocksDB.
    #[cfg(feature = "persistence")]
    fn persist_relay_to_rocks(&self) {
        if let Some(ref store) = self.app_store {
            let store = store.read();
            let relay = self.relay_store.read();
            let snapshot = relay.snapshot();

            // Save relay salt.
            let _ = store.put(
                ace_model::rocks_app_store::CF_HFI_META,
                b"relay_salt",
                &snapshot.salt,
            );

            // Save each relay intent.
            for (id, ri) in &snapshot.intents {
                if let Ok(bytes) = bincode::serialize(ri) {
                    let _ = store.put(ace_model::rocks_app_store::CF_HFI_RELAY_INTENTS, id, &bytes);
                }
            }

            // Save identifier index.
            for (id_hash, intent_ids) in &snapshot.identifier_intents {
                if let Ok(bytes) = bincode::serialize(intent_ids) {
                    let _ = store.put(
                        ace_model::rocks_app_store::CF_HFI_RELAY_INDEX,
                        id_hash,
                        &bytes,
                    );
                }
            }
        }
    }

    /// Persist all state to disk (no-op if persistence is disabled).
    pub fn persist(&self) {
        if let Some(p) = &self.persistence {
            let records = self.registry_records.read();
            let intents = self.intent_store.read();
            let relay = self.relay_store.read();
            if let Err(e) = p.save_all(&records, &intents, &relay) {
                tracing::warn!(%e, "hfi-pay persist failed");
            }
        }
        #[cfg(feature = "persistence")]
        {
            self.persist_all_intents_to_rocks();
            self.persist_relay_to_rocks();
            // An unreadable stored directory is left as it is on disk.
            if let Ok(directory) = &*self.private_receive.read() {
                if let Err(e) = self.persist_private_receive(directory) {
                    tracing::warn!(%e, "failed to persist private receive directory");
                }
            }
        }
    }

    fn persist_private_receive(
        &self,
        directory: &HashMap<String, RpcPrivateReceiveGrant>,
    ) -> Result<(), String> {
        let bytes = serde_json::to_vec(directory)
            .map_err(|e| format!("serialize private receive directory: {e}"))?;
        #[cfg(feature = "persistence")]
        if let Some(store) = &self.app_store {
            store
                .read()
                .put(
                    ace_model::rocks_app_store::CF_HFI_META,
                    b"private_receive_v1",
                    &bytes,
                )
                .map_err(|e| format!("persist private receive directory: {e}"))?;
        }
        let _ = bytes;
        Ok(())
    }

    /// Apply one VA-DAR change so that it is on disk before it is visible. A
    /// RocksDB-backed registry writes the record before changing memory itself; the
    /// file backend keeps one snapshot of the table, so the change is made on a copy
    /// whose snapshot is written first, and the copy replaces the registry after.
    /// `change` answers whether it changed anything; an unchanged copy is not written.
    fn change_vadar(
        &self,
        registry: &mut VadarRegistry,
        change: impl FnOnce(&mut VadarRegistry) -> Result<bool, ace_vadar::VadarError>,
    ) -> Result<bool, String> {
        let Some(p) = &self.persistence else {
            return change(registry).map_err(|e| e.to_string());
        };
        let mut next = registry.clone();
        if !change(&mut next).map_err(|e| e.to_string())? {
            return Ok(false);
        }
        p.save_vadar_json(&next.export_json()?)
            .map_err(|e| format!("VA-DAR snapshot not saved: {e}"))?;
        *registry = next;
        Ok(true)
    }

    /// Load the stored VA-DAR registry; an unreadable store is an error.
    #[cfg(feature = "persistence")]
    fn load_vadar(
        app_store: &Arc<RwLock<ace_model::rocks_app_store::RocksDbAppStore>>,
    ) -> Result<VadarRegistry, String> {
        VadarRegistry::with_rocks_db(app_store.clone()).map_err(|e| {
            let error = e.to_string();
            tracing::error!(%error, "VA-DAR lookup and writes are disabled");
            error
        })
    }

    /// Load the directory, dropping anything that is not a receive capability.
    ///
    /// A node upgraded from the build that published `ACEPN-VIEW` grants still
    /// has viewing keys on disk, and lookup is unauthenticated. Purging them on
    /// load is what actually closes the exposure for existing deployments —
    /// rejecting new publishes only stops it getting worse. Affected users
    /// republish a receive capability the next time their wallet opens, and
    /// should rotate to a new period since the old viewing key was public.
    ///
    /// Only an absent directory starts empty. A stored directory that cannot be
    /// read or decoded is an error, not an empty table: the next publish would
    /// otherwise overwrite every stored grant.
    #[cfg(feature = "persistence")]
    fn load_private_receive(
        app_store: &Arc<RwLock<ace_model::rocks_app_store::RocksDbAppStore>>,
    ) -> Result<HashMap<String, RpcPrivateReceiveGrant>, String> {
        let stored: HashMap<String, RpcPrivateReceiveGrant> = match app_store.read().get(
            ace_model::rocks_app_store::CF_HFI_META,
            b"private_receive_v1",
        ) {
            Ok(Some(bytes)) => serde_json::from_slice(&bytes).map_err(|e| {
                let error = format!("stored private receive directory cannot be decoded: {e}");
                tracing::error!(%error, "private receive publish and lookup are disabled");
                error
            })?,
            Ok(None) => HashMap::new(),
            Err(e) => {
                let error = format!("stored private receive directory cannot be read: {e}");
                tracing::error!(%error, "private receive publish and lookup are disabled");
                return Err(error);
            }
        };
        let before = stored.len();
        let purged: HashMap<String, RpcPrivateReceiveGrant> = stored
            .into_iter()
            .filter(|(_, entry)| entry.grant.trim().starts_with(PRIVATE_NOTE_RECV_PREFIX))
            .collect();
        let dropped = before.saturating_sub(purged.len());
        if dropped > 0 {
            tracing::warn!(
                dropped,
                "purged legacy private-receive entries that carried a viewing key; \
                 affected wallets must republish a receive capability and rotate period"
            );
        }
        Ok(purged)
    }

    /// Write-through all intents currently in the IntentStore to RocksDB.
    #[cfg(feature = "persistence")]
    fn persist_all_intents_to_rocks(&self) {
        if let Some(ref store) = self.app_store {
            let store = store.read();
            let intents = self.intent_store.read();
            for (_id, intent) in intents.iter() {
                if let Ok(bytes) = bincode::serialize(intent) {
                    let _ = store.put(
                        ace_model::rocks_app_store::CF_HFI_INTENTS,
                        &intent.intent_id,
                        &bytes,
                    );
                }
            }
        }
    }

    pub fn with_claim_verifying_key_bytes(mut self, vk_bytes: Vec<u8>) -> Self {
        self.claim_verifying_key_bytes = Some(Arc::new(vk_bytes));
        self
    }

    pub fn attach_vadar_out(
        &self,
        tx: tokio::sync::mpsc::Sender<ace_p2p::messages::NetworkMessage>,
    ) {
        *self.vadar_out.write() = Some(tx);
    }

    fn gossip_vadar(&self, op: &VadarReplicationOp) {
        let Ok(payload) = serde_json::to_vec(op) else {
            return;
        };
        if let Some(tx) = self.vadar_out.read().as_ref() {
            let _ = tx.try_send(ace_p2p::messages::NetworkMessage::VadarReplication { payload });
        }
    }

    pub fn apply_vadar_replication(&self, payload: &[u8], current_slot: u64) {
        // Inbound rate limit is per-peer in ace-p2p (`on_vadar_message`).
        // This path still verifies the signature; the cap is 100_000 records.
        let Ok(op) = serde_json::from_slice::<VadarReplicationOp>(payload) else {
            tracing::debug!("dropping malformed VA-DAR replication payload");
            return;
        };
        let mut vadar = self.vadar.write();
        let Ok(registry) = vadar.as_mut() else {
            tracing::debug!("VA-DAR store unreadable; replication ignored");
            return;
        };
        if let Err(e) = self.change_vadar(registry, |r| r.apply_replication(&op, current_slot)) {
            tracing::debug!(error = %e, "VA-DAR replication not applied");
        }
    }
}

impl Default for HfiPayState {
    fn default() -> Self {
        Self::new()
    }
}

/// HFI Pay RPC method implementation.
pub struct HfiPayRpcImpl<B: BlockStore> {
    pub shared: Arc<RpcState<B>>,
    pub hfi_pay: Arc<HfiPayState>,
}

fn parse_hex_32(hex_str: &str) -> Result<[u8; 32], RpcError> {
    let bytes = hex::decode(hex_str.trim_start_matches("0x"))
        .map_err(|e| RpcError::InvalidParameter(format!("invalid hex: {e}")))?;
    if bytes.len() != 32 {
        return Err(RpcError::InvalidParameter(format!(
            "expected 32 bytes, got {}",
            bytes.len()
        )));
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&bytes);
    Ok(arr)
}

fn parse_tagged_pubkey_hex(pubkey_hex: &str) -> Result<TaggedPubkey, RpcError> {
    let pubkey_bytes = hex::decode(pubkey_hex)
        .map_err(|e| RpcError::ServerError(format!("invalid pubkey hex: {e}")))?;
    match pubkey_bytes.len() {
        32 => {
            let mut pk = [0u8; 32];
            pk.copy_from_slice(&pubkey_bytes);
            Ok(TaggedPubkey::ed25519(pk))
        }
        1312 => Ok(TaggedPubkey::ml_dsa_44(pubkey_bytes)),
        other => Err(RpcError::ServerError(format!(
            "unsupported pubkey length {other} (expected 32 for Ed25519 or 1312 for ML-DSA-44)"
        ))),
    }
}

fn parse_tagged_signature_hex(signature_hex: &str) -> Result<TaggedSignature, RpcError> {
    let sig_bytes = hex::decode(signature_hex)
        .map_err(|e| RpcError::ServerError(format!("invalid signature hex: {e}")))?;
    match sig_bytes.len() {
        64 => {
            let mut sig = [0u8; 64];
            sig.copy_from_slice(&sig_bytes);
            Ok(TaggedSignature::ed25519(sig))
        }
        2420 => Ok(TaggedSignature::ml_dsa_44(sig_bytes)),
        other => Err(RpcError::ServerError(format!(
            "unsupported signature length {other} (expected 64 for Ed25519 or 2420 for ML-DSA-44)"
        ))),
    }
}

fn decode_b64_or_hex(raw: &str) -> Result<Vec<u8>, RpcError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(RpcError::InvalidParameter("empty key/signature".into()));
    }
    let hex_candidate = trimmed.trim_start_matches("0x");
    if hex_candidate.len() % 2 == 0 {
        if let Ok(bytes) = hex::decode(hex_candidate) {
            if matches!(bytes.len(), 32 | 35 | 64 | 67 | 1312 | 1315 | 2420 | 2423) {
                return Ok(bytes);
            }
        }
    }
    STANDARD
        .decode(trimmed)
        .or_else(|_| URL_SAFE_NO_PAD.decode(trimmed.trim_end_matches('=')))
        .map_err(|e| RpcError::InvalidParameter(format!("invalid base64/hex: {e}")))
}

fn parse_vadar_pubkey(raw: &str) -> Result<TaggedPubkey, RpcError> {
    let bytes = decode_b64_or_hex(raw)?;
    match bytes.len() {
        32 => {
            let mut pk = [0u8; 32];
            pk.copy_from_slice(&bytes);
            Ok(TaggedPubkey::ed25519(pk))
        }
        1312 => Ok(TaggedPubkey::ml_dsa_44(bytes)),
        _ => TaggedPubkey::from_wire_bytes(&bytes)
            .map(|(pk, _)| pk)
            .map_err(|e| RpcError::InvalidParameter(format!("invalid VA-DAR pubkey: {e}"))),
    }
}

fn parse_vadar_signature(raw: &str) -> Result<TaggedSignature, RpcError> {
    let bytes = decode_b64_or_hex(raw)?;
    match bytes.len() {
        64 => {
            let mut sig = [0u8; 64];
            sig.copy_from_slice(&bytes);
            Ok(TaggedSignature::ed25519(sig))
        }
        2420 => Ok(TaggedSignature::ml_dsa_44(bytes)),
        _ => TaggedSignature::from_wire_bytes(&bytes)
            .map(|(sig, _)| sig)
            .map_err(|e| RpcError::InvalidParameter(format!("invalid VA-DAR signature: {e}"))),
    }
}

/// The inline sealed artifact a discovery record may carry.
///
/// Refused outside `devnet` builds. A sealed artifact is a passphrase-sealed
/// mnemonic, so a node that stores one holds material its operator can grind
/// offline against every user who published — the same hazard that keeps
/// on-chain SA2 mints out of production builds (`mint_unique_vadar_sa2`).
/// `docs/PROD_BOUNDARY.md` states that the Portal keeps SA2 in local storage;
/// the Portal honouring that is a client-side policy, and this is the node
/// refusing to hold the material whatever a client sends. The two sit on
/// opposite sides of the client/node trust boundary: a compromised or
/// modified client would otherwise reinstate the leak on its own.
fn parse_optional_artifact(raw: Option<&str>) -> Result<Option<Vec<u8>>, RpcError> {
    let Some(value) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    #[cfg(not(any(test, feature = "devnet")))]
    {
        let _ = value;
        Err(RpcError::InvalidParameter(
            "inline sealed artifacts are refused outside devnet builds; register a cid instead"
                .into(),
        ))
    }
    #[cfg(any(test, feature = "devnet"))]
    {
        STANDARD
            .decode(value)
            .or_else(|_| URL_SAFE_NO_PAD.decode(value.trim_end_matches('=')))
            .map(Some)
            .map_err(|e| RpcError::InvalidParameter(format!("invalid sealed artifact: {e}")))
    }
}

fn discovery_record_to_rpc(
    discovery_id: &[u8; 32],
    record: &DiscoveryRecord,
) -> RpcDiscoveryRecord {
    RpcDiscoveryRecord {
        discovery_id: hex::encode(discovery_id),
        cid: hex::encode(record.cid),
        version: record.version,
        commit: hex::encode(record.commit),
        owner_pubkey_hex: hex::encode(record.owner_pubkey.to_wire_bytes()),
        sealed_artifact_b64: record.sealed_artifact.as_ref().map(|b| STANDARD.encode(b)),
        created_at: record.created_at,
        updated_at: record.updated_at,
        tombstoned: record.tombstoned,
    }
}

fn chain_from_tag(tag: u8) -> Result<ChainId, RpcError> {
    ChainId::from_tag(tag)
        .ok_or_else(|| RpcError::InvalidParameter(format!("invalid chain tag: {tag}")))
}

/// Same rules as `ace-portal` `normalizeIdentifier` (email: lowercase, strip +tag in local part).
pub(crate) fn normalize_identifier(identifier: &str) -> String {
    let trimmed = identifier.trim().to_lowercase();
    if let Some((local, domain)) = trimmed.split_once('@') {
        let local = local.split_once('+').map(|(base, _)| base).unwrap_or(local);
        format!("{local}@{domain}")
    } else {
        trimmed
    }
}

/// Well-known denset HMAC / issuer / attestor seeds are forgeable. They may
/// only be used in unit tests or an explicit local denset (`ace-rpc/devnet`
/// plus no `ACE_PUBLIC_NETWORK=1`). Public testnet/mainnet must supply real
/// secrets and must not be built with `devnet`.
#[cfg_attr(not(any(test, feature = "devnet")), allow(dead_code))]
fn allow_dev_identity_secrets() -> bool {
    if std::env::var("ACE_PUBLIC_NETWORK").as_deref() == Ok("1") {
        return false;
    }
    cfg!(test) || cfg!(feature = "devnet")
}

fn otp_hmac_secret() -> Result<String, RpcError> {
    match std::env::var("ACE_OTP_HMAC_SECRET") {
        Ok(secret) if !secret.trim().is_empty() => Ok(secret),
        Ok(_) => Err(RpcError::ServerError(
            "ACE_OTP_HMAC_SECRET must not be empty".into(),
        )),
        Err(_) => {
            #[cfg(any(test, feature = "devnet"))]
            if allow_dev_identity_secrets() {
                return Ok(DEV_OTP_HMAC_SECRET.to_string());
            }
            Err(RpcError::ServerError(
                "ACE_OTP_HMAC_SECRET is required for HFI Pay verification tokens".into(),
            ))
        }
    }
}

fn otp_issuer_public_key() -> Result<VerifyingKey, RpcError> {
    let raw = std::env::var(OTP_ISSUER_PUBLIC_KEY_ENV).map_err(|_| {
        RpcError::ServerError(format!(
            "{OTP_ISSUER_PUBLIC_KEY_ENV} is required for v2 verification tokens"
        ))
    })?;
    let bytes = hex::decode(raw.trim().trim_start_matches("0x"))
        .map_err(|e| RpcError::ServerError(format!("invalid {OTP_ISSUER_PUBLIC_KEY_ENV}: {e}")))?;
    let bytes: [u8; 32] = bytes.try_into().map_err(|_| {
        RpcError::ServerError(format!(
            "{OTP_ISSUER_PUBLIC_KEY_ENV} must be a 32-byte Ed25519 public key"
        ))
    })?;
    VerifyingKey::from_bytes(&bytes)
        .map_err(|e| RpcError::ServerError(format!("invalid {OTP_ISSUER_PUBLIC_KEY_ENV}: {e}")))
}


fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Build a verification token for the given identifier and purpose.
///
/// Uses the same HMAC key policy as [`verify_identifier_token`]: on mainnet builds
/// (`ACE_OTP_HMAC_SECRET` required), devnet/test may use the built-in dev default.
pub fn build_verification_token(identifier: &str, purpose: &str) -> Result<String, RpcError> {
    let secret = otp_hmac_secret()?;
    let claims = serde_json::json!({
        "v": 1,
        "identifier": identifier,
        "purpose": purpose,
        "exp": current_unix_secs() + 600, // 10 minutes
    });
    let payload_b64 =
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(claims.to_string().as_bytes());
    let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes())
        .map_err(|e| RpcError::ServerError(format!("invalid OTP HMAC secret: {e}")))?;
    mac.update(payload_b64.as_bytes());
    let sig = mac.finalize().into_bytes();
    Ok(format!(
        "{}.{}",
        payload_b64,
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(sig)
    ))
}

fn verify_identifier_token(
    token: &str,
    expected_purpose: &str,
    expected_identifier: &str,
    expected_intent_id: Option<&[u8; 32]>,
) -> Result<VerificationTokenClaims, RpcError> {
    if let Some(rest) = token.strip_prefix("v2.") {
        let (payload_b64, sig_b64) = rest
            .split_once('.')
            .ok_or_else(|| RpcError::InvalidParameter("malformed v2 verification token".into()))?;
        let payload_bytes = URL_SAFE_NO_PAD
            .decode(payload_b64.as_bytes())
            .map_err(|e| {
                RpcError::InvalidParameter(format!("invalid verification token payload: {e}"))
            })?;
        let signature_bytes = URL_SAFE_NO_PAD.decode(sig_b64.as_bytes()).map_err(|e| {
            RpcError::InvalidParameter(format!("invalid verification token signature: {e}"))
        })?;
        let signature = Signature::from_slice(&signature_bytes).map_err(|e| {
            RpcError::InvalidParameter(format!("invalid verification token signature: {e}"))
        })?;
        let verifying_key = otp_issuer_public_key()?;
        verifying_key
            .verify(payload_b64.as_bytes(), &signature)
            .map_err(|_| {
                RpcError::InvalidParameter("invalid verification token signature".into())
            })?;
        let claims: VerificationTokenClaims =
            serde_json::from_slice(&payload_bytes).map_err(|e| {
                RpcError::InvalidParameter(format!("invalid verification token JSON: {e}"))
            })?;
        return validate_verification_claims(
            claims,
            expected_purpose,
            expected_identifier,
            expected_intent_id,
        );
    }

    let (payload_b64, sig_b64) = token
        .split_once('.')
        .ok_or_else(|| RpcError::InvalidParameter("malformed verification token".into()))?;

    let payload_bytes = URL_SAFE_NO_PAD
        .decode(payload_b64.as_bytes())
        .map_err(|e| {
            RpcError::InvalidParameter(format!("invalid verification token payload: {e}"))
        })?;
    let signature = URL_SAFE_NO_PAD.decode(sig_b64.as_bytes()).map_err(|e| {
        RpcError::InvalidParameter(format!("invalid verification token signature: {e}"))
    })?;

    let secret = otp_hmac_secret()?;
    let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes())
        .map_err(|e| RpcError::ServerError(format!("invalid OTP HMAC secret: {e}")))?;
    mac.update(payload_b64.as_bytes());
    mac.verify_slice(&signature)
        .map_err(|_| RpcError::InvalidParameter("invalid verification token MAC".into()))?;

    let claims: VerificationTokenClaims = serde_json::from_slice(&payload_bytes)
        .map_err(|e| RpcError::InvalidParameter(format!("invalid verification token JSON: {e}")))?;

    validate_verification_claims(
        claims,
        expected_purpose,
        expected_identifier,
        expected_intent_id,
    )
}

fn validate_verification_claims(
    claims: VerificationTokenClaims,
    expected_purpose: &str,
    expected_identifier: &str,
    expected_intent_id: Option<&[u8; 32]>,
) -> Result<VerificationTokenClaims, RpcError> {
    if claims.v != 1 && claims.v != 2 {
        return Err(RpcError::InvalidParameter(
            "unsupported verification token version".into(),
        ));
    }
    if claims.purpose != expected_purpose {
        return Err(RpcError::InvalidParameter(
            "verification token purpose mismatch".into(),
        ));
    }
    if claims.identifier != expected_identifier {
        return Err(RpcError::InvalidParameter(
            "verification token identifier mismatch".into(),
        ));
    }
    if claims.exp < current_unix_secs() {
        return Err(RpcError::InvalidParameter(
            "verification token expired".into(),
        ));
    }
    if let Some(intent_id) = expected_intent_id {
        let expected_intent_hex = hex::encode(intent_id);
        if claims.intent_id.as_deref() != Some(expected_intent_hex.as_str()) {
            return Err(RpcError::InvalidParameter(
                "verification token intent mismatch".into(),
            ));
        }
    }

    Ok(claims)
}

/// Test-only helper: production creates deposit accounts in block execution (`ace-hfi-pay` executor).
#[cfg(test)]
fn ensure_intent_deposit_account(
    state: &mut ShardedState,
    chain: ChainId,
    intent_id: &[u8; 32],
    deposit_address: AccountId,
) {
    match chain {
        ChainId::Evm => {
            let evm_address = derive_intent_evm_address(intent_id);
            let mut account = state
                .get(&deposit_address)
                .cloned()
                .unwrap_or_else(|| Account::with_evm_address(deposit_address, evm_address));
            account.evm_address = Some(evm_address);
            state.insert(account);
        }
        ChainId::Tvm => {
            let tron_address = derive_intent_tvm_address(intent_id);
            let mut account = state
                .get(&deposit_address)
                .cloned()
                .unwrap_or_else(|| Account::with_tron_address(deposit_address, tron_address));
            account.tron_address = Some(tron_address);
            state.insert(account);
        }
        ChainId::Native | ChainId::Svm | ChainId::Bvm => {
            if !state.contains(&deposit_address) {
                state.insert(Account::new(deposit_address));
            }
        }
    }
}

/// `RelayStore` and `IntentStore` should match, but RPC funding sync and block execution can
/// disagree (e.g. relay advanced while on-chain copy stayed `Created`). Claim opcode `0x06`
/// requires **both** to be `Funded` — surface a conservative status so the portal does not
/// show `Funded` when claim would still fail with `intent not funded`.
fn reconciled_intent_status_for_rpc(relay: IntentStatus, onchain: Option<IntentStatus>) -> String {
    match (relay, onchain) {
        // Relay ahead of chain: funding not committed yet — conservative for claim.
        (IntentStatus::Funded, Some(IntentStatus::Created)) => "Created".to_string(),
        // Chain ahead of relay (e.g. on-chain 0x08): execution state wins.
        (IntentStatus::Created, Some(IntentStatus::Funded)) => "Funded".to_string(),
        (_, Some(o)) => format!("{}", o),
        (r, None) => format!("{}", r),
    }
}

fn intent_to_rpc(
    intent: &ace_hfi_pay::relay::RelayIntent,
    onchain: Option<&OnChainIntent>,
) -> RpcIntent {
    let claim_nonce = onchain.map(|i| i.claim_nonce).unwrap_or(0);
    let status = reconciled_intent_status_for_rpc(intent.status, onchain.map(|i| i.status));
    RpcIntent {
        intent_id: hex::encode(intent.intent_id),
        amount: intent.amount,
        chain: format!("{}", intent.chain),
        mint_hex: intent.mint.map(hex::encode),
        blinded_binding: hex::encode(intent.blinded_binding),
        binding_epoch: intent.binding_epoch,
        deposit_address: hex::encode(intent.deposit_address.as_bytes()),
        status,
        expiry: intent.expiry,
        created_at: intent.created_at,
        claim_nonce,
    }
}

fn onchain_intent_to_rpc(oc: &OnChainIntent) -> RpcIntent {
    RpcIntent {
        intent_id: hex::encode(oc.intent_id),
        amount: oc.amount,
        chain: format!("{}", oc.chain),
        mint_hex: oc.mint.map(hex::encode),
        blinded_binding: hex::encode(oc.blinded_binding),
        binding_epoch: oc.binding_epoch,
        deposit_address: hex::encode(oc.deposit_address.as_bytes()),
        status: format!("{}", oc.status),
        expiry: oc.expiry,
        created_at: oc.created_at,
        claim_nonce: oc.claim_nonce,
    }
}

fn encode_hfi_pay_create_payload_for_quote(
    quote: &VerifiedQuote,
    sender_nonce: u64,
    identity_commitment: [u8; 32],
) -> Result<Vec<u8>, RpcError> {
    let mint = quote.intent.mint.unwrap_or([0u8; 32]);
    let refund_dest = quote
        .intent
        .refund_dest
        .map(|a| *a.as_bytes())
        .unwrap_or([0u8; 32]);
    let refund_authorizer = quote
        .intent
        .refund_authorizer
        .map(|a| *a.as_bytes())
        .unwrap_or([0u8; 32]);
    let op = TransactionOp::HfiPayCreate {
        nonce: sender_nonce,
        intent_id: quote.intent.intent_id,
        blinded_binding: quote.intent.blinded_binding,
        amount: quote.intent.amount,
        chain_id: quote.intent.chain.tag(),
        mint,
        deposit_address: *quote.intent.deposit_address.as_bytes(),
        binding_epoch: quote.intent.binding_epoch,
        expiry_slot: quote.intent.expiry,
        refund_dest,
        refund_authorizer,
        // Recipient's identifier hash. The on-chain handler resolves it in the
        // consensus recipient registry and short-circuits to direct_deposit
        // when registered; otherwise the intent is parked under it.
        identity_commitment,
    };
    Ok(op.encode())
}

fn quote_attestor_signing_key() -> Result<SigningKey, RpcError> {
    match std::env::var(QUOTE_ATTESTOR_SEED_ENV) {
        Ok(seed_hex) => {
            let seed = parse_hex_32(&seed_hex)?;
            Ok(SigningKey::from_bytes(&seed))
        }
        Err(_) => {
            #[cfg(any(test, feature = "devnet"))]
            if allow_dev_identity_secrets() {
                return Ok(SigningKey::from_bytes(&DEV_QUOTE_ATTESTOR_SEED));
            }
            Err(RpcError::ServerError(format!(
                "{QUOTE_ATTESTOR_SEED_ENV} is required for verified quotes"
            )))
        }
    }
}

fn make_binding_attestation(
    identifier: &str,
    claim_binding_handle: &[u8; 32],
    binding_epoch: u64,
    valid_until: u64,
) -> Result<BindingAttestation, RpcError> {
    let signing_key = quote_attestor_signing_key()?;
    let attestor_pubkey = TaggedPubkey::ed25519(signing_key.verifying_key().to_bytes());
    let binding_key_commitment = compute_binding_key_commitment(claim_binding_handle);
    let msg = binding_attestation_message(
        identifier,
        &binding_key_commitment,
        binding_epoch,
        valid_until,
    );
    let signature = TaggedSignature::ed25519(signing_key.sign(&msg).to_bytes());
    Ok(BindingAttestation {
        binding_key_commitment,
        binding_epoch,
        valid_until,
        attestor_pubkey,
        signature,
    })
}

fn sign_quote_proof(quote: &mut VerifiedQuote) -> Result<(), RpcError> {
    let signing_key = quote_attestor_signing_key()?;
    let expected_pubkey = TaggedPubkey::ed25519(signing_key.verifying_key().to_bytes());
    if quote.binding_attestation.attestor_pubkey != expected_pubkey {
        return Err(RpcError::ServerError(
            "binding attestation pubkey does not match configured quote attestor".into(),
        ));
    }
    let msg = quote_proof_message(&quote.quote_proof.public_inputs);
    quote.quote_proof.proof_bytes =
        TaggedSignature::ed25519(signing_key.sign(&msg).to_bytes()).to_wire_bytes();
    Ok(())
}

fn verified_quote_to_rpc(
    quote: &VerifiedQuote,
    hfi_create_payload_hex: String,
    recipient_registered: bool,
) -> CreateVerifiedQuoteResult {
    CreateVerifiedQuoteResult {
        intent_id: hex::encode(quote.intent.intent_id),
        amount: quote.intent.amount,
        chain: format!("{}", quote.intent.chain),
        mint_hex: quote.intent.mint.map(hex::encode),
        binding_epoch: quote.intent.binding_epoch,
        blinded_binding: hex::encode(quote.intent.blinded_binding),
        deposit_address: hex::encode(quote.intent.deposit_address.as_bytes()),
        refund_dest: quote
            .intent
            .refund_dest
            .map(|dest| hex::encode(dest.as_bytes())),
        refund_authorizer: quote
            .intent
            .refund_authorizer
            .map(|dest| hex::encode(dest.as_bytes())),
        expiry: quote.intent.expiry,
        created_at: quote.intent.created_at,
        binding_key_commitment: hex::encode(quote.binding_attestation.binding_key_commitment),
        attestor_pubkey_hex: hex::encode(quote.binding_attestation.attestor_pubkey.to_wire_bytes()),
        attestation_signature_hex: hex::encode(quote.binding_attestation.signature.to_wire_bytes()),
        attestation_valid_until: quote.binding_attestation.valid_until,
        quote_proof_hex: hex::encode(&quote.quote_proof.proof_bytes),
        quote_proof_scheme: "tagged-signature".into(),
        quote_expiry: quote.quote_expiry,
        hfi_create_payload_hex,
        recipient_registered,
    }
}

impl<B: BlockStore + Send + Sync + 'static> HfiPayRpcServer for HfiPayRpcImpl<B> {
    fn hfi_pay_create_verified_quote(
        &self,
        identifier: String,
        amount: RpcU64,
        chain: u8,
        expiry_slots: u64,
        sender_id_com_hex: String,
        mint_hex: Option<String>,
        refund_dest_hex: Option<String>,
    ) -> RpcResult<CreateVerifiedQuoteResult> {
        let amount = amount.0;
        let identifier = normalize_identifier(&identifier);
        let chain_id = chain_from_tag(chain)?;
        let current_slot = self
            .shared
            .current_slot
            .load(std::sync::atomic::Ordering::Relaxed);
        let expiry = current_slot.saturating_add(expiry_slots);

        let sender_id = parse_account_id_loose(sender_id_com_hex.trim()).map_err(|e| {
            RpcError::InvalidParameter(format!("invalid sender_id_com: {e}"))
        })?;
        let sender_account = AccountId::from_bytes(sender_id);
        let (confirmed_nonce, sender_id_com) = {
            let state = self.shared.state.read();
            let account = state.get(&sender_account).ok_or_else(|| {
                RpcError::ServerError(
                    "sender account not found on chain (fund the sender and ensure sender_id_com_hex matches ace_getAccount)".into(),
                )
            })?;
            (account.nonce, account.id_com.0)
        };
        let sender_nonce = self
            .shared
            .mempool
            .pending_nonce(&sender_id_com)
            .map(|pn| pn.max(confirmed_nonce))
            .unwrap_or(confirmed_nonce);

        // The create carries the recipient's identifier hash, never its account: the chain resolves the account, so
        // this unauthenticated quote does not map an email to an account.
        let id_hash = onchain_id_hash(identifier.as_bytes());
        let (claim_binding_handle, binding_epoch, recipient_registered) = {
            let onchain_rec = {
                let state = self.shared.state.read();
                state
                    .default_shard()
                    .hfi_recipient(&id_hash)
                    .and_then(|bytes| ace_hfi_pay::onchain::decode_recipient_record(bytes).ok())
            };
            if let Some(rec) = onchain_rec {
                if rec.identity_commitment != [0u8; 32] && rec.claim_binding_handle != [0u8; 32] {
                    // On-chain 0x0B: auto-claim on create (not 0x06). Portal
                    // quotes always set a non-zero identity_commitment so the
                    // Groth16 0x06 path is unused here by design.
                    (rec.claim_binding_handle, rec.binding_epoch, true)
                } else {
                    // Record present but incomplete — treat as not enrolled.
                    ([0u8; 32], 0, false)
                }
            } else {
                // Off-chain relay registry is not consensus truth. Shared /
                // soft-timings binaries require on-chain 0x0B before quoting
                // so parked intents are not tagged with a confirmable email
                // hash. Devnet (or ACE_HFI_ALLOW_UNREGISTERED_PARK=1) may still
                // park against pending_unregistered_handle for demos.
                let allow_park = cfg!(any(test, feature = "devnet"))
                    || std::env::var("ACE_HFI_ALLOW_UNREGISTERED_PARK").as_deref() == Ok("1");
                if !allow_park {
                    return Err(RpcError::InvalidParameter(
                        "HFI pay requires on-chain recipient enroll (opcode 0x0B) before \
                         quoting; unregistered / relay-only park is disabled outside \
                         devnet (set ACE_HFI_ALLOW_UNREGISTERED_PARK=1 to override)"
                            .into(),
                    )
                    .into());
                }
                let registry = self.hfi_pay.registry.read();
                match registry.lookup(identifier.as_bytes()) {
                    Some(recipient)
                        if recipient.claim_binding_handle != [0u8; 32]
                            && recipient.identity_commitment != [0u8; 32] =>
                    {
                        (recipient.claim_binding_handle, recipient.binding_epoch, false)
                    }
                    _ => {
                        let handle = pending_unregistered_handle(&identifier);
                        (handle, 0, false)
                    }
                }
            }
        };
        if !recipient_registered {
            let allow_park = cfg!(any(test, feature = "devnet"))
                || std::env::var("ACE_HFI_ALLOW_UNREGISTERED_PARK").as_deref() == Ok("1");
            if !allow_park {
                return Err(RpcError::InvalidParameter(
                    "HFI pay requires on-chain recipient enroll (opcode 0x0B) before quoting"
                        .into(),
                )
                .into());
            }
        }
        // A payment to an unregistered recipient is parked in escrow, and only a refund releases
        // it if the recipient never registers. The payer authorizes that refund with its own transaction.
        let refund_dest = match refund_dest_hex.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(hex) => Some(AccountId::from_bytes(parse_account_id_loose(hex).map_err(|e| {
                RpcError::InvalidParameter(format!("invalid refund_dest: {e}"))
            })?)),
            None => None,
        };
        if !recipient_registered && refund_dest.is_none() {
            return Err(RpcError::InvalidParameter(
                "a payment to a recipient who is not registered on chain requires a refund address".into(),
            )
            .into());
        }
        let refund_authorizer = refund_dest.map(|_| AccountId::from_bytes(sender_id_com));

        let mint = match mint_hex.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(hex) => {
                let mint = parse_hex_32(hex)?;
                if mint == [0u8; 32] {
                    None
                } else {
                    let state = self.shared.state.read();
                    if ace_n_vm::token_runtime::get_mint_meta(state.default_shard(), &mint)
                        .is_none()
                    {
                        return Err(RpcError::InvalidParameter("mint does not exist".into()).into());
                    }
                    Some(mint)
                }
            }
            None => None,
        };

        let quote_expiry = expiry.min(current_slot.saturating_add(VERIFIED_QUOTE_TTL_SLOTS));
        let binding_attestation = make_binding_attestation(
            &identifier,
            &claim_binding_handle,
            binding_epoch,
            quote_expiry,
        )?;

        // Built, not stored: storing it let any caller replace another sender's quote metadata, and every call rewrote
        // the whole relay store.
        let mut quote = {
            let relay = self.hfi_pay.relay_store.read();
            relay
                .create_verified_quote(
                    // The create below is signed by `sender_id_com` with `sender_nonce`; 0x07 accepts only this id (L5).
                    ace_hfi_pay::derive_intent_id(&sender_id_com, sender_nonce),
                    &identifier,
                    &claim_binding_handle,
                    amount,
                    chain_id,
                    mint,
                    binding_epoch,
                    refund_dest,
                    refund_authorizer,
                    expiry,
                    None,
                    current_slot,
                    binding_attestation,
                    quote_expiry,
                    Vec::new(),
                )
                .map_err(|e| RpcError::ServerError(format!("create verified quote failed: {e}")))?
        };
        sign_quote_proof(&mut quote)?;
        verify_verified_quote(&identifier, &quote, current_slot, |proof| {
            verify_attested_quote_proof(&quote.binding_attestation.attestor_pubkey, proof)
        })
        .map_err(|e| RpcError::ServerError(format!("verified quote sanity-check failed: {e}")))?;

        let create_payload = encode_hfi_pay_create_payload_for_quote(&quote, sender_nonce, id_hash)?;
        let hfi_create_payload_hex = hex::encode(&create_payload);

        // Intent state lives in `StateTree.hfi_intents` after the signed `0x07` tx is committed.
        Ok(verified_quote_to_rpc(
            &quote,
            hfi_create_payload_hex,
            recipient_registered,
        ))
    }

    fn hfi_pay_withdraw(
        &self,
        intent_id_hex: String,
        dest_id_com_hex: String,
        claim_pubkey_hex: String,
        claim_signature_hex: String,
        deadline: u64,
    ) -> RpcResult<String> {
        let _ = (
            &intent_id_hex,
            &dest_id_com_hex,
            &claim_pubkey_hex,
            &claim_signature_hex,
            deadline,
        );
        Err(RpcError::ServerError(
            "hfi_pay_withdraw must be applied via an on-chain transaction; \
             direct state mutation is disabled to prevent leader/validator divergence"
                .into(),
        )
        .into())
    }

    fn hfi_pay_refund(&self, intent_id_hex: String) -> RpcResult<String> {
        let _ = &intent_id_hex;
        Err(RpcError::ServerError(
            "hfi_pay_refund must be applied via an on-chain transaction; \
             direct state mutation is disabled to prevent leader/validator divergence"
                .into(),
        )
        .into())
    }

    fn hfi_pay_register_recipient_with_binding(
        &self,
        identifier: String,
        verification_token: String,
        xid_hex: String,
        identity_commitment_hex: String,
        claim_binding_handle_hex: String,
        binding_epoch: u64,
        pubkey_hex: String,
        signature_hex: String,
    ) -> RpcResult<String> {
        let identifier = normalize_identifier(&identifier);
        verify_identifier_token(
            &verification_token,
            TOKEN_PURPOSE_REGISTER,
            &identifier,
            None,
        )?;

        let xid = parse_hex_32(&xid_hex)?;
        let identity_commitment = parse_hex_32(&identity_commitment_hex)?;
        let claim_binding_handle = parse_hex_32(&claim_binding_handle_hex)?;
        let pubkey = parse_tagged_pubkey_hex(&pubkey_hex)?;
        let signature = parse_tagged_signature_hex(&signature_hex)?;

        let recipient = {
            let mut registry = self.hfi_pay.registry.write();
            registry
                .register_with_binding_epoch(
                    identifier.as_bytes(),
                    xid,
                    identity_commitment,
                    claim_binding_handle,
                    binding_epoch,
                    &pubkey,
                    &signature,
                )
                .map_err(|e| RpcError::ServerError(format!("registration failed: {e}")))?
        };

        let record = RegistryRecord {
            identifier: identifier.clone(),
            xid_hex,
            identity_commitment_hex,
            claim_binding_handle_hex,
            pubkey_hex,
            signature_hex,
            registered_at: current_unix_secs(),
        };
        self.hfi_pay.registry_records.write().push(record.clone());

        #[cfg(feature = "persistence")]
        {
            let id_hash = self
                .hfi_pay
                .registry
                .read()
                .hash_identifier(identifier.as_bytes());
            self.hfi_pay.persist_recipient_to_rocks(&id_hash, &record);
        }

        self.hfi_pay.persist();
        Ok(hex::encode(recipient.account_id.as_bytes()))
    }

    fn hfi_pay_identifier_bound(
        &self,
        identifier: String,
        verification_token: String,
    ) -> RpcResult<bool> {
        let identifier = normalize_identifier(&identifier);
        verify_identifier_token(
            &verification_token,
            TOKEN_PURPOSE_REGISTER,
            &identifier,
            None,
        )?;
        let id_hash = onchain_id_hash(identifier.as_bytes());
        let onchain = {
            let state = self.shared.state.read();
            state.default_shard().hfi_recipient(&id_hash).is_some()
        };
        let relay = self
            .hfi_pay
            .registry
            .read()
            .is_registered(identifier.as_bytes());
        Ok(onchain || relay)
    }

    fn hfi_pay_get_intent(&self, intent_id_hex: String) -> RpcResult<Option<RpcIntent>> {
        let intent_id = parse_hex_32(&intent_id_hex)?;
        let state = self.shared.state.read();
        let shard = state.default_shard();
        let relay = self.hfi_pay.relay_store.read();

        let onchain = shard
            .hfi_intent(&intent_id)
            .map(OnChainIntent::decode)
            .transpose()
            .map_err(RpcError::ServerError)?;

        match (relay.get(&intent_id), onchain.as_ref()) {
            (Some(ri), Some(oc)) => Ok(Some(intent_to_rpc(ri, Some(oc)))),
            (Some(ri), None) => Ok(Some(intent_to_rpc(ri, None))),
            (None, Some(oc)) => Ok(Some(onchain_intent_to_rpc(oc))),
            (None, None) => Ok(None),
        }
    }

    fn hfi_pay_pending_for_identifier(
        &self,
        identifier: String,
        verification_token: String,
    ) -> RpcResult<Vec<RpcIntent>> {
        let identifier = normalize_identifier(&identifier);
        verify_identifier_token(
            &verification_token,
            TOKEN_PURPOSE_REGISTER,
            &identifier,
            None,
        )?;
        // Parked intents are indexed on chain by the identifier hash, so the list comes from consensus state rather
        // than from quote metadata any caller could write.
        let id_hash = onchain_id_hash(identifier.as_bytes());
        let state = self.shared.state.read();
        let shard = state.default_shard();
        Ok(shard
            .hfi_parked_intent_ids(&id_hash)
            .iter()
            .filter_map(|id| shard.hfi_intent(id))
            .filter_map(|bytes| OnChainIntent::decode(bytes).ok())
            .map(|oc| onchain_intent_to_rpc(&oc))
            .collect())
    }

    fn hfi_pay_publish_private_receive(
        &self,
        identifier: String,
        verification_token: String,
        period: u64,
        grant: String,
    ) -> RpcResult<bool> {
        let identifier = normalize_identifier(&identifier);
        let grant = grant.trim().to_string();
        // Only the public receive capability may enter the directory.
        //
        // Lookup is unauthenticated by necessity — a payer is not the mailbox
        // owner and can never hold its OTP token — so whatever is stored here
        // is world-readable. An ACEPN-VIEW grant is a *decryption* key for the
        // whole period, so publishing one hands every note the recipient
        // receives to anyone who knows their email address. Reject it here as
        // well as client-side: this is the boundary that has to hold when an
        // older wallet build is still calling.
        if grant.starts_with(PRIVATE_NOTE_VIEW_PREFIX) {
            return Err(RpcError::InvalidParameter(
                "refusing to publish an ACEPN-VIEW grant: it decrypts every note in the period. \
                 Publish the ACEPN-RECV receive capability instead"
                    .into(),
            )
            .into());
        }
        let Some(fields) = grant.strip_prefix(PRIVATE_NOTE_RECV_PREFIX) else {
            return Err(RpcError::InvalidParameter(
                "grant must be an ACEPN-RECV:v2 receive capability".into(),
            )
            .into());
        };
        // Confirm only a capability a paying wallet can use: the same fields
        // `parse_receive_grant` (vendor/acegf-wallet/src/private_note_wallet.rs)
        // requires, with the period it carries equal to `period`. Refusing here
        // keeps the previously published grant in place.
        let mut parts = fields.split(':');
        if parts.next().and_then(|p| p.parse::<u64>().ok()) != Some(period) {
            return Err(RpcError::InvalidParameter(
                "receive grant period is missing or does not match period".into(),
            )
            .into());
        }
        parse_hex_32(parts.next().unwrap_or_default())?;
        let kem = hex::decode(parts.next().unwrap_or_default()).map_err(|e| {
            RpcError::InvalidParameter(format!("invalid ML-KEM note-encryption key: {e}"))
        })?;
        if kem.len() != PRIVATE_NOTE_KEM_PUBKEY_BYTES {
            return Err(RpcError::InvalidParameter(format!(
                "ML-KEM note-encryption key must be {PRIVATE_NOTE_KEM_PUBKEY_BYTES} bytes"
            ))
            .into());
        }
        let owners = parts
            .filter(|part| !part.is_empty())
            .map(parse_hex_32)
            .collect::<Result<Vec<_>, _>>()?;
        if owners.is_empty() {
            return Err(RpcError::InvalidParameter(
                "receive grant has no receiving address".into(),
            )
            .into());
        }
        // Lookup is world-readable, so publish must prove mailbox ownership.
        // "Email already has an HFI binding" is not ownership: anyone who knows
        // the address could overwrite the ACEPN-RECV grant and redirect future
        // private-note payments. Require a register OTP (or the local test
        // open). Directory persistence covers node restart; republish on a new
        // node needs a fresh OTP.
        // OPEN_FOR_TEST must not bypass OTP on shared / soft-timings binaries.
        #[cfg(feature = "devnet")]
        let local_open = std::env::var("ACE_PRIVATE_NOTE_OPEN_FOR_TEST").as_deref() == Ok("1");
        #[cfg(not(feature = "devnet"))]
        let local_open = false;
        let token_ok = !verification_token.trim().is_empty()
            && verify_identifier_token(
                &verification_token,
                TOKEN_PURPOSE_REGISTER,
                &identifier,
                None,
            )
            .is_ok();
        if !local_open && !token_ok {
            return Err(RpcError::InvalidParameter(
                "private receive publish requires a register OTP verification token".into(),
            )
            .into());
        }
        // Write the new directory before serving it: a grant confirmed here but
        // not on disk would revert to the previous one on restart.
        let mut guard = self.hfi_pay.private_receive.write();
        let directory = guard
            .as_mut()
            .map_err(|e| RpcError::ServerError(format!("private receive publish refused: {e}")))?;
        let mut updated = directory.clone();
        updated.insert(
            identifier.clone(),
            RpcPrivateReceiveGrant {
                identifier,
                period,
                grant,
            },
        );
        self.hfi_pay
            .persist_private_receive(&updated)
            .map_err(RpcError::ServerError)?;
        *directory = updated;
        Ok(true)
    }

    fn hfi_pay_lookup_private_receive(
        &self,
        identifier: String,
    ) -> RpcResult<Option<RpcPrivateReceiveGrant>> {
        let identifier = normalize_identifier(&identifier);
        Ok(self
            .hfi_pay
            .private_receive
            .read()
            .as_ref()
            .map_err(|e| RpcError::ServerError(format!("private receive lookup refused: {e}")))?
            .get(&identifier)
            .cloned())
    }

    fn vadar_lookup(&self, discovery_id_hex: String) -> RpcResult<Option<RpcDiscoveryRecord>> {
        let discovery_id = parse_hex_32(&discovery_id_hex)?;
        let vadar = self.hfi_pay.vadar.read();
        Ok(vadar
            .as_ref()
            .map_err(|e| RpcError::ServerError(format!("VA-DAR lookup refused: {e}")))?
            .lookup(&discovery_id)
            .map(|record| discovery_record_to_rpc(&discovery_id, record)))
    }

    fn vadar_register(
        &self,
        discovery_id_hex: String,
        cid_hex: String,
        commit_hex: String,
        owner_pubkey: String,
        signature: String,
        sealed_artifact_b64: Option<String>,
    ) -> RpcResult<String> {
        let discovery_id = parse_hex_32(&discovery_id_hex)?;
        let cid = parse_hex_32(&cid_hex)?;
        let commit = parse_hex_32(&commit_hex)?;
        let pubkey = parse_vadar_pubkey(&owner_pubkey)?;
        let sig = parse_vadar_signature(&signature)?;
        let artifact = parse_optional_artifact(sealed_artifact_b64.as_deref())?;
        let slot = self
            .shared
            .current_slot
            .load(std::sync::atomic::Ordering::Relaxed);
        let mut vadar = self.hfi_pay.vadar.write();
        let registry = vadar
            .as_mut()
            .map_err(|e| RpcError::ServerError(format!("VA-DAR write refused: {e}")))?;
        self.hfi_pay
            .change_vadar(registry, |r| {
                r.register(discovery_id, cid, commit, pubkey, &sig, artifact, slot).map(|()| true)
            })
            .map_err(RpcError::ServerError)?;
        // First-seen authority: do not gossip v1. Empty peers ignore first
        // inserts anyway; broadcasting them only leaks discovery_id.
        Ok(hex::encode(discovery_id))
    }

    fn vadar_update(
        &self,
        discovery_id_hex: String,
        cid_hex: String,
        version: u64,
        commit_hex: String,
        signature: String,
        sealed_artifact_b64: Option<String>,
    ) -> RpcResult<String> {
        let discovery_id = parse_hex_32(&discovery_id_hex)?;
        let cid = parse_hex_32(&cid_hex)?;
        let commit = parse_hex_32(&commit_hex)?;
        let sig = parse_vadar_signature(&signature)?;
        let artifact = parse_optional_artifact(sealed_artifact_b64.as_deref())?;
        let slot = self
            .shared
            .current_slot
            .load(std::sync::atomic::Ordering::Relaxed);
        let mut vadar = self.hfi_pay.vadar.write();
        let registry = vadar
            .as_mut()
            .map_err(|e| RpcError::ServerError(format!("VA-DAR write refused: {e}")))?;
        self.hfi_pay
            .change_vadar(registry, |r| {
                r.update(&discovery_id, cid, version, commit, &sig, artifact.clone(), slot)
                    .map(|()| true)
            })
            .map_err(RpcError::ServerError)?;
        if let Some(op) = registry.replication_op(&discovery_id) {
            self.hfi_pay.gossip_vadar(&op);
        }
        Ok(hex::encode(discovery_id))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::sync::atomic::AtomicU64;
    use std::sync::Mutex;
    use std::sync::{mpsc, Arc};
    use std::time::Duration;

    use ace_mempool::pool::{Mempool, MempoolConfig};
    use ace_model::block_store::InMemoryBlockStore;
    use ace_model::sharded_state::ShardedState;
    use ed25519_dalek::{Signer, SigningKey};
    use tempfile::TempDir;

    use crate::eth_rpc::EthEventHub;
    use crate::methods::TxReceiptStore;

    static ENV_LOCK: Mutex<()> = Mutex::new(());

    /// Hex of a placeholder ML-KEM-768 key of the length a receive grant carries.
    fn test_kem() -> String {
        "33".repeat(PRIVATE_NOTE_KEM_PUBKEY_BYTES)
    }

    fn sign_test_token(purpose: &str, identifier: &str, exp_offset_secs: u64) -> String {
        let payload = serde_json::json!({
            "exp": current_unix_secs() + exp_offset_secs,
            "identifier": normalize_identifier(identifier),
            "intent_id": serde_json::Value::Null,
            "purpose": purpose,
            "v": 1u8,
        })
        .to_string();
        let payload_b64 = URL_SAFE_NO_PAD.encode(payload.as_bytes());
        let secret = std::env::var("ACE_OTP_HMAC_SECRET")
            .ok()
            .filter(|secret| !secret.trim().is_empty())
            .unwrap_or_else(|| DEV_OTP_HMAC_SECRET.to_string());
        let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).unwrap();
        mac.update(payload_b64.as_bytes());
        let sig = mac.finalize().into_bytes();
        format!("{}.{}", payload_b64, URL_SAFE_NO_PAD.encode(sig))
    }

    fn sign_test_token_v2(
        purpose: &str,
        identifier: &str,
        exp_offset_secs: u64,
        issuer: &SigningKey,
    ) -> String {
        let payload = serde_json::json!({
            "exp": current_unix_secs() + exp_offset_secs,
            "identifier": normalize_identifier(identifier),
            "purpose": purpose,
            "v": 2u8,
        })
        .to_string();
        let payload_b64 = URL_SAFE_NO_PAD.encode(payload.as_bytes());
        let sig = issuer.sign(payload_b64.as_bytes()).to_bytes();
        format!("v2.{}.{}", payload_b64, URL_SAFE_NO_PAD.encode(sig))
    }

    fn test_rpc() -> HfiPayRpcImpl<InMemoryBlockStore> {
        let state = Arc::new(RwLock::new(ShardedState::new()));
        let current_slot = Arc::new(AtomicU64::new(1));
        let shared = Arc::new(RpcState {
            state: Arc::clone(&state),
            block_store: Arc::new(RwLock::new(InMemoryBlockStore::new())),
            mempool: Arc::new(Mempool::new(MempoolConfig::default())),
            mempool_notify: None,
            current_slot,
            peer_count: Arc::new(AtomicU64::new(0)),
            peer_snapshot: Arc::new(std::sync::RwLock::new(Vec::new())),
            chain_id: 1,
            genesis_time_ms: 0,
            native_token: None,
            tx_receipt_store: Arc::new(RwLock::new(TxReceiptStore::new())),
            eth_events: Arc::new(EthEventHub::new(16)),
            outbound_tx: None,
            otp_store: Arc::new(parking_lot::RwLock::new(std::collections::HashMap::new())),
            tps_samples: Arc::new(parking_lot::RwLock::new(std::collections::VecDeque::new())),
            validator_admission_policy: "devnet-derived".into(),
            founder_id_com: None,
            validator_count: 0,
            validator: false,
            public_node_roles: Vec::new(),
            public_rpc: false,
            encrypted_lane: None,
        });

        shared
            .state
            .write()
            .insert(Account::new(AccountId::from_bytes([0x77; 32])));

        HfiPayRpcImpl {
            shared,
            hfi_pay: Arc::new(HfiPayState::new()),
        }
    }

    fn test_sender_hex() -> String {
        hex::encode([0x77u8; 32])
    }

    /// The on-chain intent a committed `0x07` from this quote would store.
    fn onchain_intent_from_quote(
        quote: &CreateVerifiedQuoteResult,
        status: IntentStatus,
        owner: Option<AccountId>,
    ) -> OnChainIntent {
        let payload = hex::decode(&quote.hfi_create_payload_hex).unwrap();
        let TransactionOp::HfiPayCreate {
            intent_id,
            blinded_binding,
            amount,
            chain_id,
            mint,
            deposit_address,
            binding_epoch,
            expiry_slot,
            refund_dest,
            refund_authorizer,
            ..
        } = TransactionOp::decode(&payload).unwrap()
        else {
            panic!("quote payload is not a create");
        };
        let optional = |raw: [u8; 32]| (raw != [0u8; 32]).then(|| AccountId::from_bytes(raw));
        OnChainIntent {
            intent_id,
            blinded_binding,
            amount,
            chain: ChainId::from_tag(chain_id).unwrap(),
            mint: (mint != [0u8; 32]).then_some(mint),
            deposit_address: AccountId::from_bytes(deposit_address),
            binding_epoch,
            expiry: expiry_slot,
            refund_dest: optional(refund_dest),
            refund_authorizer: optional(refund_authorizer),
            created_at: 0,
            status,
            claim_nonce: 0,
            refund_nonce: 0,
            withdrawn_amount: 0,
            owner,
        }
    }

    fn register_verified_recipient(
        rpc: &HfiPayRpcImpl<InMemoryBlockStore>,
        identifier: &str,
        xid: [u8; 32],
        identity_commitment: [u8; 32],
        claim_binding_handle: [u8; 32],
        binding_epoch: u64,
        signing_key: &SigningKey,
    ) -> String {
        let normalized = normalize_identifier(identifier);
        let registration_msg = ace_hfi_pay::registry::offchain_registration_message(
            &xid,
            normalized.as_bytes(),
            &identity_commitment,
            &claim_binding_handle,
            binding_epoch,
        );
        let signature = TaggedSignature::ed25519(signing_key.sign(&ace_runtime::crypto::generic_message(&registration_msg)).to_bytes());
        let token = sign_test_token(TOKEN_PURPOSE_REGISTER, identifier, 60);

        rpc.hfi_pay_register_recipient_with_binding(
            identifier.into(),
            token,
            hex::encode(xid),
            hex::encode(identity_commitment),
            hex::encode(claim_binding_handle),
            binding_epoch,
            hex::encode(signing_key.verifying_key().to_bytes()),
            hex::encode(signature.bytes.clone()),
        )
        .expect("binding-aware registration should succeed")
    }

    #[test]
    fn publish_private_receive_rejects_unauthenticated_overwrite() {
        let _guard = ENV_LOCK.lock().unwrap();
        let _ = std::env::remove_var("ACE_PRIVATE_NOTE_OPEN_FOR_TEST");
        let rpc = test_rpc();
        let email = "owner@example.com";
        // Minimal well-formed receive grant (period + pubkey-ish fields).
        let grant = format!("{PRIVATE_NOTE_RECV_PREFIX}1:{}:{}:{}", "11".repeat(32), test_kem(), "11".repeat(32));

        let err = rpc
            .hfi_pay_publish_private_receive(email.into(), String::new(), 1, grant.clone())
            .expect_err("empty token must fail even if the email is later bound");
        let msg = err.to_string();
        assert!(
            msg.contains("verification token") || msg.contains("OTP"),
            "{msg}"
        );

        let token = sign_test_token(TOKEN_PURPOSE_REGISTER, email, 600);
        rpc.hfi_pay_publish_private_receive(email.into(), token, 1, grant.clone())
            .expect("OTP authorizes publish");
        let stored = rpc
            .hfi_pay_lookup_private_receive(email.into())
            .unwrap()
            .expect("grant stored");
        assert_eq!(stored.grant, grant);

        // A second caller with no token still cannot overwrite after a grant exists.
        let attacker_grant = format!("{PRIVATE_NOTE_RECV_PREFIX}1:{}:{}:{}", "22".repeat(32), test_kem(), "22".repeat(32));
        let err = rpc
            .hfi_pay_publish_private_receive(email.into(), String::new(), 1, attacker_grant)
            .expect_err("overwrite without OTP must fail");
        assert!(
            err.to_string().contains("verification token") || err.to_string().contains("OTP"),
            "{err}"
        );
        assert_eq!(
            rpc.hfi_pay_lookup_private_receive(email.into())
                .unwrap()
                .unwrap()
                .grant,
            grant
        );
    }

    /// A receive grant the paying wallet cannot parse, or whose period differs
    /// from the published period, must be refused and leave the previous one.
    #[test]
    fn publish_private_receive_refuses_a_grant_the_wallet_cannot_use() {
        let _guard = ENV_LOCK.lock().unwrap();
        let _ = std::env::remove_var("ACE_PRIVATE_NOTE_OPEN_FOR_TEST");
        let rpc = test_rpc();
        let email = "owner@example.com";
        let token = sign_test_token(TOKEN_PURPOSE_REGISTER, email, 600);
        let key = "11".repeat(32);
        let kem = test_kem();
        let good = format!("{PRIVATE_NOTE_RECV_PREFIX}1:{key}:{kem}:{key}");
        rpc.hfi_pay_publish_private_receive(email.into(), token.clone(), 1, good.clone())
            .expect("well-formed grant is published");

        for (period, bad) in [
            (2, format!("{PRIVATE_NOTE_RECV_PREFIX}1:{key}:{kem}:{key}")),
            (1, format!("{PRIVATE_NOTE_RECV_PREFIX}x:{key}:{kem}:{key}")),
            (1, format!("{PRIVATE_NOTE_RECV_PREFIX}1:{}", "11".repeat(48))),
            (1, format!("{PRIVATE_NOTE_RECV_PREFIX}1:{key}:{kem}")),
            (1, format!("{PRIVATE_NOTE_RECV_PREFIX}1:{key}:{kem}:zz")),
            // No ML-KEM key: a payer would have to encrypt with X25519 alone.
            (1, format!("{PRIVATE_NOTE_RECV_PREFIX}1:{key}:{key}")),
            (1, format!("ACEPN-RECV:v1:1:{key}:{key}")),
        ] {
            assert!(
                rpc.hfi_pay_publish_private_receive(email.into(), token.clone(), period, bad.clone())
                    .is_err(),
                "{bad} published for period {period}"
            );
        }
        let stored = rpc.hfi_pay_lookup_private_receive(email.into()).unwrap().unwrap();
        assert_eq!((stored.period, stored.grant), (1, good));
    }

    /// A publish whose directory write fails must be refused and leave the
    /// previously confirmed grant in place, so a restart cannot bring back an
    /// older grant than the one the wallet was told is published.
    #[cfg(all(unix, feature = "persistence"))]
    #[test]
    fn publish_private_receive_refuses_when_the_directory_write_fails() {
        use std::os::unix::fs::PermissionsExt;
        let _guard = ENV_LOCK.lock().unwrap();
        let _ = std::env::remove_var("ACE_PRIVATE_NOTE_OPEN_FOR_TEST");
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(RwLock::new(
            ace_model::rocks_app_store::RocksDbAppStore::open(dir.path()).unwrap(),
        ));
        let mut rpc = test_rpc();
        rpc.hfi_pay = Arc::new(HfiPayState::with_rocks_db(store.clone(), None));
        let email = "owner@example.com";
        let first = format!("{PRIVATE_NOTE_RECV_PREFIX}1:{}:{}:{}", "11".repeat(32), test_kem(), "11".repeat(32));
        let token = sign_test_token(TOKEN_PURPOSE_REGISTER, email, 600);
        rpc.hfi_pay_publish_private_receive(email.into(), token.clone(), 1, first.clone())
            .expect("first publish is written");

        // Make every later write fail: with the directory read-only, filling
        // the memtable forces a new WAL file that RocksDB cannot create.
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o500)).unwrap();
        let filler = vec![0u8; 80 << 20];
        let _ = store
            .read()
            .put(ace_model::rocks_app_store::CF_HFI_META, b"filler", &filler);
        assert!(
            store
                .read()
                .put(ace_model::rocks_app_store::CF_HFI_META, b"probe", b"x")
                .is_err(),
            "test setup: the store must refuse writes"
        );

        let second = format!("{PRIVATE_NOTE_RECV_PREFIX}2:{}:{}:{}", "22".repeat(32), test_kem(), "22".repeat(32));
        let result = rpc.hfi_pay_publish_private_receive(email.into(), token, 2, second);
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(result.is_err(), "a publish that was not written must not be confirmed");
        let stored = rpc
            .hfi_pay_lookup_private_receive(email.into())
            .unwrap()
            .expect("the confirmed grant stays");
        assert_eq!((stored.period, stored.grant), (1, first));
    }

    /// A stored directory that cannot be decoded at startup is not restored as
    /// an empty table: publish and lookup are refused and the stored bytes stay,
    /// including through the periodic persist.
    #[cfg(feature = "persistence")]
    #[test]
    fn undecodable_private_receive_directory_refuses_publish_and_keeps_the_stored_data() {
        let _guard = ENV_LOCK.lock().unwrap();
        let _ = std::env::remove_var("ACE_PRIVATE_NOTE_OPEN_FOR_TEST");
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(RwLock::new(
            ace_model::rocks_app_store::RocksDbAppStore::open(dir.path()).unwrap(),
        ));
        let stored = b"{not json".to_vec();
        store
            .read()
            .put(ace_model::rocks_app_store::CF_HFI_META, b"private_receive_v1", &stored)
            .unwrap();
        let mut rpc = test_rpc();
        rpc.hfi_pay = Arc::new(HfiPayState::with_rocks_db(store.clone(), None));
        let email = "owner@example.com";
        let grant = format!("{PRIVATE_NOTE_RECV_PREFIX}1:{}:{}:{}", "11".repeat(32), test_kem(), "11".repeat(32));
        let token = sign_test_token(TOKEN_PURPOSE_REGISTER, email, 600);

        let err = rpc
            .hfi_pay_publish_private_receive(email.into(), token, 1, grant)
            .unwrap_err();
        assert!(err.to_string().contains("cannot be decoded"), "{err}");
        assert!(rpc.hfi_pay_lookup_private_receive(email.into()).is_err());
        rpc.hfi_pay.persist();
        assert_eq!(
            store
                .read()
                .get(ace_model::rocks_app_store::CF_HFI_META, b"private_receive_v1")
                .unwrap(),
            Some(stored)
        );
    }

    #[test]
    fn normalize_identifier_matches_frontend_rules() {
        assert_eq!(
            normalize_identifier("  User.Name+promo@Example.COM "),
            "user.name@example.com"
        );
        assert_eq!(normalize_identifier(" +1234567890 "), "+1234567890");
    }

    #[test]
    fn v2_ed25519_verification_token_registers_recipient() {
        let _guard = ENV_LOCK.lock().unwrap();
        let issuer = SigningKey::from_bytes(&[0x9A; 32]);
        unsafe {
            std::env::set_var(
                OTP_ISSUER_PUBLIC_KEY_ENV,
                hex::encode(issuer.verifying_key().to_bytes()),
            );
        }
        let rpc = test_rpc();
        let wallet = SigningKey::from_bytes(&[0x44; 32]);
        let identifier = "v2-user@example.com";
        let normalized = normalize_identifier(identifier);
        let xid = [0x31; 32];
        let identity_commitment = [0x32; 32];
        let claim_binding_handle = [0x33; 32];
        let registration_msg = ace_hfi_pay::registry::offchain_registration_message(
            &xid,
            normalized.as_bytes(),
            &identity_commitment,
            &claim_binding_handle,
            0,
        );
        let signature = TaggedSignature::ed25519(wallet.sign(&ace_runtime::crypto::generic_message(&registration_msg)).to_bytes());
        let token = sign_test_token_v2(TOKEN_PURPOSE_REGISTER, identifier, 60, &issuer);

        rpc.hfi_pay_register_recipient_with_binding(
            identifier.into(),
            token,
            hex::encode(xid),
            hex::encode(identity_commitment),
            hex::encode(claim_binding_handle),
            0,
            hex::encode(wallet.verifying_key().to_bytes()),
            hex::encode(signature.bytes.clone()),
        )
        .expect("v2 signed token should register");
    }

    #[test]
    fn v2_ed25519_verification_token_rejects_bad_signature() {
        let _guard = ENV_LOCK.lock().unwrap();
        let issuer = SigningKey::from_bytes(&[0x9B; 32]);
        let wrong_issuer = SigningKey::from_bytes(&[0x9C; 32]);
        unsafe {
            std::env::set_var(
                OTP_ISSUER_PUBLIC_KEY_ENV,
                hex::encode(issuer.verifying_key().to_bytes()),
            );
        }
        let token = sign_test_token_v2(
            TOKEN_PURPOSE_REGISTER,
            "bad-v2@example.com",
            60,
            &wrong_issuer,
        );
        let err = verify_identifier_token(
            &token,
            TOKEN_PURPOSE_REGISTER,
            &normalize_identifier("bad-v2@example.com"),
            None,
        )
        .expect_err("wrong issuer must fail");
        assert!(format!("{err}").contains("invalid verification token signature"));
    }

    #[test]
    fn persistent_create_verified_quote_returns_without_deadlock() {
        let _guard = ENV_LOCK.lock().unwrap();
        let tmp = TempDir::new().unwrap();
        let state = Arc::new(RwLock::new(ShardedState::new()));
        let current_slot = Arc::new(AtomicU64::new(10));
        let shared = Arc::new(RpcState {
            state,
            block_store: Arc::new(RwLock::new(InMemoryBlockStore::new())),
            mempool: Arc::new(Mempool::new(MempoolConfig::default())),
            mempool_notify: None,
            current_slot,
            peer_count: Arc::new(AtomicU64::new(0)),
            peer_snapshot: Arc::new(std::sync::RwLock::new(Vec::new())),
            chain_id: 1,
            genesis_time_ms: 0,
            native_token: None,
            tx_receipt_store: Arc::new(RwLock::new(TxReceiptStore::new())),
            eth_events: Arc::new(EthEventHub::new(16)),
            outbound_tx: None,
            otp_store: Arc::new(parking_lot::RwLock::new(std::collections::HashMap::new())),
            tps_samples: Arc::new(parking_lot::RwLock::new(std::collections::VecDeque::new())),
            validator_admission_policy: "devnet-derived".into(),
            founder_id_com: None,
            validator_count: 0,
            validator: false,
            public_node_roles: Vec::new(),
            public_rpc: false,
            encrypted_lane: None,
        });
        shared
            .state
            .write()
            .insert(Account::new(AccountId::from_bytes([0x77; 32])));

        let rpc = HfiPayRpcImpl {
            shared,
            hfi_pay: Arc::new(HfiPayState::with_persistence(tmp.path().to_path_buf())),
        };
        let signing_key = SigningKey::from_bytes(&[0x41; 32]);
        register_verified_recipient(
            &rpc,
            "User+test@Example.com",
            [0x24; 32],
            [0xAA; 32],
            [0xBB; 32],
            7,
            &signing_key,
        );

        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let result = rpc.hfi_pay_create_verified_quote(
                "User+test@Example.com".into(),
                RpcU64(25),
                0,
                100,
                test_sender_hex(),
                None,
                Some(test_sender_hex()),
            );
            tx.send(result).unwrap();
        });

        let result = rx
            .recv_timeout(Duration::from_secs(2))
            .expect("persistent create_verified_quote timed out");
        let quote = result.expect("verified quote should succeed");
        assert_eq!(quote.intent_id.len(), 64);
        assert_eq!(quote.hfi_create_payload_hex.len(), 258 * 2);
    }

    #[test]
    fn create_verified_quote_does_not_mutate_chain_state() {
        let _guard = ENV_LOCK.lock().unwrap();
        let rpc = test_rpc();
        let signing_key = SigningKey::from_bytes(&[0x42; 32]);
        register_verified_recipient(
            &rpc,
            "user@example.com",
            [0x25; 32],
            [0xAC; 32],
            [0xBC; 32],
            5,
            &signing_key,
        );
        let quote = rpc
            .hfi_pay_create_verified_quote(
                "user@example.com".into(),
                RpcU64(25),
                0,
                100,
                test_sender_hex(),
                None,
                Some(test_sender_hex()),
            )
            .expect("verified quote should succeed");
        assert!(quote.hfi_create_payload_hex.len() >= 64);
        let deposit = AccountId::from_bytes(parse_hex_32(&quote.deposit_address).unwrap());

        assert!(
            !rpc.shared.state.read().contains(&deposit),
            "deposit account is created on-chain when intent is executed, not from this RPC"
        );
        assert!(
            !quote.recipient_registered,
            "off-chain registry is not consensus state; park until 0x0B"
        );
    }

    #[test]
    fn create_verified_quote_allows_unregistered_recipient() {
        let _guard = ENV_LOCK.lock().unwrap();
        let rpc = test_rpc();
        let quote = rpc
            .hfi_pay_create_verified_quote(
                "new-bob@example.com".into(),
                RpcU64(40),
                0,
                100,
                test_sender_hex(),
                None,
                Some(test_sender_hex()),
            )
            .expect("Alice can quote a payment to an unregistered email");
        assert!(!quote.recipient_registered);
        assert_eq!(quote.amount, 40);
        assert!(!quote.hfi_create_payload_hex.is_empty());
        // OTP-gated: a caller who has not verified the mailbox learns nothing.
        assert!(rpc
            .hfi_pay_pending_for_identifier("new-bob@example.com".into(), String::new())
            .is_err());
        let token = build_verification_token("new-bob@example.com", TOKEN_PURPOSE_REGISTER)
            .expect("verification token");
        // The list reads the parked intent the signed 0x07 leaves on chain.
        let id_hash = onchain_id_hash(b"new-bob@example.com");
        let oc = onchain_intent_from_quote(
            &quote,
            IntentStatus::Funded,
            Some(AccountId::from_bytes(id_hash)),
        );
        rpc.shared
            .state
            .write()
            .default_shard_mut()
            .hfi_intent_put(oc.intent_id, oc.encode());
        let pending = rpc
            .hfi_pay_pending_for_identifier("new-bob@example.com".into(), token)
            .expect("pending list");
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].intent_id, quote.intent_id);
    }

    /// 0x07 accepts only the intent id derived from the creator and its create nonce, so the quote
    /// must name that id for the create it pre-encodes.
    #[test]
    fn verified_quote_intent_id_is_derived_from_the_sender_and_nonce() {
        let _guard = ENV_LOCK.lock().unwrap();
        let rpc = test_rpc();
        let quote = rpc
            .hfi_pay_create_verified_quote("carol@example.com".into(), RpcU64(40), 0, 100, test_sender_hex(), None, Some(test_sender_hex()))
            .expect("quote");
        let (nonce, id_com) = {
            let state = rpc.shared.state.read();
            let account = state.get(&AccountId::from_bytes([0x77u8; 32])).expect("sender");
            (account.nonce, account.id_com.0)
        };
        assert_eq!(quote.intent_id, hex::encode(ace_hfi_pay::derive_intent_id(&id_com, nonce)));
        let payload = hex::decode(&quote.hfi_create_payload_hex).unwrap();
        match TransactionOp::decode(&payload).unwrap() {
            TransactionOp::HfiPayCreate { nonce: create_nonce, intent_id, .. } => {
                assert_eq!(create_nonce, nonce);
                assert_eq!(hex::encode(intent_id), quote.intent_id);
            }
            other => panic!("not a create: {other:?}"),
        }
    }

    /// A quote to an unregistered recipient was created with no refund parameters, so its escrow
    /// could never leave if the recipient did not register. The refund address is required and the sender authorizes.
    #[test]
    fn unregistered_quote_requires_a_refund_destination() {
        let _guard = ENV_LOCK.lock().unwrap();
        let rpc = test_rpc();
        let err = rpc
            .hfi_pay_create_verified_quote("dave@example.com".into(), RpcU64(40), 0, 100, test_sender_hex(), None, None)
            .unwrap_err();
        assert!(err.to_string().contains("refund address"), "{err}");

        let refund = hex::encode([0x78u8; 32]);
        let quote = rpc
            .hfi_pay_create_verified_quote("dave@example.com".into(), RpcU64(40), 0, 100, test_sender_hex(), None, Some(refund))
            .expect("quote with a refund address");
        let id_com = rpc.shared.state.read().get(&AccountId::from_bytes([0x77u8; 32])).expect("sender").id_com.0;
        match TransactionOp::decode(&hex::decode(&quote.hfi_create_payload_hex).unwrap()).unwrap() {
            TransactionOp::HfiPayCreate { refund_dest, refund_authorizer, .. } => {
                assert_eq!(refund_dest, [0x78u8; 32]);
                assert_eq!(refund_authorizer, id_com);
            }
            other => panic!("not a create: {other:?}"),
        }
    }

    /// File persistence: a registration whose snapshot cannot be written fails and
    /// leaves nothing in memory, so a retry is not answered "already registered" for
    /// a record that is not on disk.
    #[test]
    fn vadar_register_is_not_visible_when_snapshot_write_fails() {
        use ace_vadar::{artifact_commitment, wasm_authorization_message};
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let mut rpc = test_rpc();
        rpc.hfi_pay = Arc::new(HfiPayState::with_persistence(dir.path().to_path_buf()));
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o500)).unwrap();

        let sk = SigningKey::from_bytes(&[0x72; 32]);
        let pk = TaggedPubkey::ed25519(sk.verifying_key().to_bytes());
        let discovery_id = [0xAEu8; 32];
        let cid = [0u8; 32];
        let artifact = b"sealed-sa2-bytes".to_vec();
        let commit = artifact_commitment(&artifact);
        let sig = TaggedSignature::ed25519(
            sk.sign(&wasm_authorization_message(&discovery_id, &cid, 1, &commit)).to_bytes(),
        );
        let result = rpc.vadar_register(
            hex::encode(discovery_id),
            hex::encode(cid),
            hex::encode(commit),
            hex::encode(pk.to_wire_bytes()),
            hex::encode(sig.to_wire_bytes()),
            Some(STANDARD.encode(&artifact)),
        );
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(result.unwrap_err().to_string().contains("snapshot not saved"));
        assert!(rpc.vadar_lookup(hex::encode(discovery_id)).unwrap().is_none());
    }

    /// A stored VA-DAR snapshot that cannot be read disables lookup and
    /// registration instead of starting empty, so a stored DiscoveryID cannot
    /// be registered again by someone else.
    #[test]
    fn vadar_rpc_refuses_when_store_unreadable() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("vadar_records.json"), b"not json").unwrap();
        let mut rpc = test_rpc();
        rpc.hfi_pay = Arc::new(HfiPayState::with_persistence(dir.path().to_path_buf()));

        assert!(rpc.vadar_lookup(hex::encode([0xADu8; 32])).is_err());
        let err = rpc
            .vadar_register(
                hex::encode([0xADu8; 32]),
                hex::encode([0u8; 32]),
                hex::encode([0u8; 32]),
                hex::encode(TaggedPubkey::ed25519([1; 32]).to_wire_bytes()),
                hex::encode(TaggedSignature::ed25519([2; 64]).to_wire_bytes()),
                None,
            )
            .unwrap_err();
        assert!(err.to_string().contains("VA-DAR write refused"));
        assert_eq!(
            std::fs::read(dir.path().join("vadar_records.json")).unwrap(),
            b"not json",
            "the stored snapshot is left as it is"
        );
    }

    #[test]
    fn vadar_register_and_lookup_roundtrip() {
        use ace_vadar::{artifact_commitment, wasm_authorization_message};
        let rpc = test_rpc();
        let sk = SigningKey::from_bytes(&[0x71; 32]);
        let pk = TaggedPubkey::ed25519(sk.verifying_key().to_bytes());
        let discovery_id = [0xADu8; 32];
        let cid = [0u8; 32];
        let artifact = b"sealed-sa2-bytes-for-rpc".to_vec();
        let commit = artifact_commitment(&artifact);
        let msg = wasm_authorization_message(&discovery_id, &cid, 1, &commit);
        let sig = TaggedSignature::ed25519(sk.sign(&msg).to_bytes());

        rpc.vadar_register(
            hex::encode(discovery_id),
            hex::encode(cid),
            hex::encode(commit),
            hex::encode(pk.to_wire_bytes()),
            hex::encode(sig.to_wire_bytes()),
            Some(STANDARD.encode(&artifact)),
        )
        .expect("discovery register");

        let record = rpc
            .vadar_lookup(hex::encode(discovery_id))
            .expect("lookup")
            .expect("record");
        assert_eq!(record.version, 1);
        assert!(!record.tombstoned);
        assert_eq!(
            STANDARD
                .decode(record.sealed_artifact_b64.unwrap())
                .unwrap(),
            artifact
        );
    }

    #[test]
    fn vadar_register_accepts_wasm_utf8_signature() {
        use ace_vadar::{artifact_commitment, wasm_authorization_message};
        let rpc = test_rpc();
        let sk = SigningKey::from_bytes(&[0x72; 32]);
        let pk = TaggedPubkey::ed25519(sk.verifying_key().to_bytes());
        let discovery_id = [0xAEu8; 32];
        let cid = [0u8; 32];
        let artifact = b"wasm-sa2".to_vec();
        let commit = artifact_commitment(&artifact);
        let wasm_msg = wasm_authorization_message(&discovery_id, &cid, 1, &commit);
        let sig = sk.sign(&wasm_msg);

        rpc.vadar_register(
            hex::encode(discovery_id),
            hex::encode(cid),
            hex::encode(commit),
            STANDARD.encode(pk.bytes.clone()),
            STANDARD.encode(sig.to_bytes()),
            Some(STANDARD.encode(&artifact)),
        )
        .expect("WASM-style VA-DAR register");
    }

    #[test]
    fn get_intent_detects_manual_funding() {
        let _guard = ENV_LOCK.lock().unwrap();
        let rpc = test_rpc();
        let signing_key = SigningKey::from_bytes(&[0x43; 32]);
        register_verified_recipient(
            &rpc,
            "user@example.com",
            [0x26; 32],
            [0xAD; 32],
            [0xBD; 32],
            6,
            &signing_key,
        );
        let quote = rpc
            .hfi_pay_create_verified_quote(
                "user@example.com".into(),
                RpcU64(25),
                0,
                100,
                test_sender_hex(),
                None,
                Some(test_sender_hex()),
            )
            .expect("verified quote should succeed");
        let intent_id = parse_hex_32(&quote.intent_id).unwrap();
        let oc = onchain_intent_from_quote(&quote, IntentStatus::Funded, None);
        rpc.shared
            .state
            .write()
            .default_shard_mut()
            .hfi_intent_put(intent_id, oc.encode());

        let fetched = rpc
            .hfi_pay_get_intent(hex::encode(intent_id))
            .expect("get intent should succeed")
            .expect("intent should exist");
        assert_eq!(fetched.status, "Funded");
    }

    /// The unauthenticated quote put the registered recipient's account into the `0x07` payload, so
    /// anyone could resolve an email to its account. The payload names the identifier hash; the chain resolves it.
    #[test]
    fn verified_quote_does_not_reveal_the_recipient_account() {
        let _guard = ENV_LOCK.lock().unwrap();
        let rpc = test_rpc();
        let id_hash = onchain_id_hash(b"carol@example.com");
        let account = [0xC4u8; 32];
        let record = ace_hfi_pay::onchain::encode_recipient_record(
            &[0xC5; 32],
            &AccountId::from_bytes(account),
            &account,
            &[0xC6; 32],
            0,
            &[],
            &[],
        );
        rpc.shared.state.write().default_shard_mut().hfi_recipient_put(id_hash, account, record);

        let quote = rpc
            .hfi_pay_create_verified_quote("Carol@Example.com".into(), RpcU64(40), 0, 100, test_sender_hex(), None, None)
            .expect("quote to a registered recipient");
        assert!(quote.recipient_registered);
        let payload = hex::decode(&quote.hfi_create_payload_hex).unwrap();
        match TransactionOp::decode(&payload).unwrap() {
            TransactionOp::HfiPayCreate { identity_commitment, .. } => assert_eq!(identity_commitment, id_hash),
            other => panic!("not a create: {other:?}"),
        }
        assert!(!payload.windows(32).any(|w| w == account));
        assert!(!serde_json::to_string(&quote).unwrap().contains(&hex::encode(account)));
    }

    /// The quote stored its metadata under the intent id derived from the named sender, so any
    /// caller could replace another sender's pending quote, and every call rewrote the whole relay store.
    #[test]
    fn verified_quote_writes_nothing_to_the_relay_store() {
        let _guard = ENV_LOCK.lock().unwrap();
        let rpc = test_rpc();
        let first = rpc
            .hfi_pay_create_verified_quote("erin@example.com".into(), RpcU64(40), 0, 100, test_sender_hex(), None, Some(test_sender_hex()))
            .expect("sender's own quote");
        let other = rpc
            .hfi_pay_create_verified_quote("mallory@example.com".into(), RpcU64(1), 0, 100, test_sender_hex(), None, Some(test_sender_hex()))
            .expect("anyone may quote for the same sender");
        assert_eq!(first.intent_id, other.intent_id);
        let intent_id = parse_hex_32(&first.intent_id).unwrap();
        assert!(rpc.hfi_pay.relay_store.read().get(&intent_id).is_none());
        assert!(rpc.hfi_pay_get_intent(first.intent_id.clone()).unwrap().is_none());
    }

    #[test]
    fn register_with_binding_enables_verified_quote_rpc() {
        let _guard = ENV_LOCK.lock().unwrap();
        let rpc = test_rpc();
        let _ = std::env::remove_var(QUOTE_ATTESTOR_SEED_ENV);

        let signing_key = SigningKey::from_bytes(&[0x41; 32]);
        let xid = [0x24; 32];
        let identifier = "verified@example.com";
        let normalized = normalize_identifier(identifier);
        let identity_commitment = [0xAA; 32];
        let claim_binding_handle = [0xBB; 32];
        let msg = ace_hfi_pay::registry::offchain_registration_message(
            &xid,
            normalized.as_bytes(),
            &identity_commitment,
            &claim_binding_handle,
            7,
        );
        let signature = TaggedSignature::ed25519(signing_key.sign(&ace_runtime::crypto::generic_message(&msg)).to_bytes());
        let token = sign_test_token(TOKEN_PURPOSE_REGISTER, identifier, 60);

        let account_id = rpc
            .hfi_pay_register_recipient_with_binding(
                identifier.into(),
                token,
                hex::encode(xid),
                hex::encode([0xAA; 32]),
                hex::encode([0xBB; 32]),
                7,
                hex::encode(signing_key.verifying_key().to_bytes()),
                hex::encode(signature.bytes.clone()),
            )
            .expect("binding-aware registration should succeed");

        assert_eq!(account_id.len(), 64);

        let quote = rpc
            .hfi_pay_create_verified_quote(
                identifier.into(),
                RpcU64(77),
                0,
                100,
                test_sender_hex(),
                None,
                Some(test_sender_hex()),
            )
            .expect("verified quote should succeed");

        assert_eq!(quote.amount, 77);
        assert_eq!(quote.chain, "Native");
        assert_eq!(quote.binding_epoch, 7);
        assert_eq!(quote.quote_proof_scheme, "tagged-signature");
        assert!(
            !quote.recipient_registered,
            "relay binding alone must not auto-claim; wait for on-chain 0x0B"
        );
        assert!(!quote.attestation_signature_hex.is_empty());
        assert!(!quote.quote_proof_hex.is_empty());
    }

    #[test]
    fn create_verified_quote_accepts_registered_oasset_mint() {
        let _guard = ENV_LOCK.lock().unwrap();
        let rpc = test_rpc();
        let mint = [0xB7u8; 32];
        let authority = [0xA1u8; 32];
        ace_n_vm::token_runtime::create_mint(
            rpc.shared.state.write().default_shard_mut(),
            &mint,
            8,
            &authority,
        )
        .expect("create oBTC mint");

        let quote = rpc
            .hfi_pay_create_verified_quote(
                "btc-bob@example.com".into(),
                RpcU64(100_000),
                0,
                100,
                test_sender_hex(),
                Some(hex::encode(mint)),
                Some(test_sender_hex()),
            )
            .expect("quote with oBTC mint");
        assert_eq!(quote.mint_hex, Some(hex::encode(mint)));
        assert!(!quote.hfi_create_payload_hex.is_empty());
    }

    #[test]
    fn refund_requires_stored_authorization_even_after_manual_funding() {
        let rpc = test_rpc();
        let intent_id = {
            let mut relay = rpc.hfi_pay.relay_store.write();
            let intent = relay
                .create_intent(
                    "user@example.com",
                    &[0u8; 32],
                    25,
                    ChainId::Native,
                    None,
                    0,
                    None,
                    None,
                    10,
                    None,
                    1,
                )
                .unwrap();
            let on_chain = ace_hfi_pay::intent::Intent::new(
                intent.intent_id,
                intent.blinded_binding,
                intent.amount,
                intent.chain,
                intent.deposit_address,
                intent.mint,
                intent.binding_epoch,
                None,
                None,
                None,
                intent.expiry,
                intent.created_at,
            );
            rpc.hfi_pay.intent_store.write().insert(on_chain);
            intent.intent_id
        };
        let deposit = {
            let store = rpc.hfi_pay.intent_store.read();
            let intent = store.get(&intent_id).expect("intent should exist");
            ensure_intent_deposit_account(
                &mut rpc.shared.state.write(),
                intent.chain,
                &intent.intent_id,
                intent.deposit_address,
            );
            intent.deposit_address
        };

        rpc.shared
            .state
            .write()
            .get_mut(&deposit)
            .expect("deposit account")
            .balance = 25;
        rpc.shared
            .current_slot
            .store(200, std::sync::atomic::Ordering::Relaxed);

        let result = rpc.hfi_pay_refund(hex::encode(intent_id));
        assert!(result.is_err());
        assert_eq!(rpc.shared.state.read().get(&deposit).unwrap().balance, 25);
        // Refund is enforced on-chain; RPC does not mutate intent state.
        assert_eq!(
            rpc.hfi_pay
                .intent_store
                .read()
                .get(&intent_id)
                .expect("intent")
                .status,
            IntentStatus::Created
        );
    }

    #[test]
    fn public_network_refuses_dev_identity_secret_fallbacks() {
        let _guard = ENV_LOCK.lock().unwrap();
        let prev_hmac = std::env::var("ACE_OTP_HMAC_SECRET").ok();
        let prev_attestor = std::env::var("ACE_HFI_PAY_QUOTE_ATTESTOR_SEED_HEX").ok();
        let prev_public = std::env::var("ACE_PUBLIC_NETWORK").ok();
        std::env::remove_var("ACE_OTP_HMAC_SECRET");
        std::env::remove_var("ACE_HFI_PAY_QUOTE_ATTESTOR_SEED_HEX");
        std::env::set_var("ACE_PUBLIC_NETWORK", "1");
        assert!(otp_hmac_secret().is_err());
        assert!(quote_attestor_signing_key().is_err());
        std::env::remove_var("ACE_PUBLIC_NETWORK");
        if let Some(v) = prev_hmac { std::env::set_var("ACE_OTP_HMAC_SECRET", v); }
        if let Some(v) = prev_attestor { std::env::set_var("ACE_HFI_PAY_QUOTE_ATTESTOR_SEED_HEX", v); }
        if let Some(v) = prev_public { std::env::set_var("ACE_PUBLIC_NETWORK", v); }
    }

    /// The Portal signs identifier attestations now. Its output for fixed inputs
    /// (ace-portal/lib/identifierAttestation.test.ts uses the same vector) must be exactly
    /// what the node's own signer produces over the `0x0B` digest the node verifies.
    #[test]
    fn portal_identifier_attestation_matches_node_signer() {
        const PORTAL_GOLDEN: &str = "00400094642b2d2ae654023d58a40a7247b455d34c3156a55ff984a9e56ee7de28c476f2d455bb6f764dac2f5fbd498a8843a1ae73f88f01bb1c280120e8f8d6547408";
        let wire = ace_hfi_pay::onchain::sign_identifier_attestation(
            &[0x11; 32],
            122_766,
            &onchain_id_hash(b"alice@example.com"),
            &[0x22; 32],
            &[0x33; 32],
            12_345,
        );
        assert_eq!(hex::encode(wire), PORTAL_GOLDEN);
    }
}
