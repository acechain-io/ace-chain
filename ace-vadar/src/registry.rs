//! On-chain VA-DAR discovery registry.
//!
//! Stores `DiscoveryID → DiscoveryRecord` mappings with signature-verified
//! updates and monotonic versioning.
//!
//! The registry is intentionally identifier-agnostic: the DiscoveryID is a
//! 32-byte keyed HMAC computed client-side from the user's passphrase and
//! an arbitrary identifier (email, phone, username, etc.). The chain never
//! sees the raw identifier.

use std::collections::BTreeMap;
#[cfg(feature = "persistence")]
use std::sync::Arc;

use ace_runtime::crypto::sig_algo::{verify_signature, TaggedPubkey, TaggedSignature};
use sha2::{Digest, Sha256};

use crate::error::VadarError;

/// Maximum inline sealed artifact size (4 KiB).
const MAX_ARTIFACT_SIZE: usize = 4096;
/// Hard cap on Discovery records stored on one RPC node.
const MAX_REGISTRY_RECORDS: usize = 100_000;

/// Domain separator for registry authorization signatures.
const AUTH_DOMAIN: &[u8] = b"va-dar:registry:auth:v1";

/// A single discovery record in the on-chain registry.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct DiscoveryRecord {
    /// Content identifier of the SA2 blob. For ACE this is the Unique721
    /// collection id `SHA-256(b"ace-vadar-sa2-v1:" || owner_id_com || discovery_id)`.
    /// All zeros was the legacy "inline artifact" encoding.
    pub cid: [u8; 32],

    /// Monotonically increasing version counter (starts at 1).
    pub version: u64,

    /// Commitment: `SHA-256(sealed_artifact)` for integrity verification.
    pub commit: [u8; 32],

    /// Owner public key, bound atomically at first registration.
    /// All subsequent updates must be signed by this key.
    pub owner_pubkey: TaggedPubkey,

    /// Optional inline sealed artifact (SA2). Legacy: new publishes store the
    /// blob as an NFT and leave this empty.
    pub sealed_artifact: Option<Vec<u8>>,

    /// Slot at which this record was first created.
    pub created_at: u64,

    /// Slot of the most recent update.
    pub updated_at: u64,

    /// Whether this record has been tombstoned (migration/revocation).
    pub tombstoned: bool,

    /// Last verified registry signature, retained so peers can re-gossip
    /// the current snapshot without trusting unsigned state.
    #[serde(default)]
    pub last_signature: Option<TaggedSignature>,
}

/// Compute the message that must be signed for a registry operation.
///
/// `SHA-256("va-dar:registry:auth:v1" || discovery_id || cid || version_le || commit)`
pub fn authorization_message(
    discovery_id: &[u8; 32],
    cid: &[u8; 32],
    version: u64,
    commit: &[u8; 32],
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(AUTH_DOMAIN);
    hasher.update(discovery_id);
    hasher.update(cid);
    hasher.update(version.to_le_bytes());
    hasher.update(commit);
    let result = hasher.finalize();
    let mut hash = [0u8; 32];
    hash.copy_from_slice(&result);
    hash
}

/// UTF-8 registry message used by the ACE-GF WASM wallet.
///
/// `vadar-update:{discovery_id_hex}:{cid_hex}:{version}:{commit_hex}`
///
/// Hex encodings are lowercase and unprefixed so they match
/// `vadar_sign_registry_update` in `vendor/acegf-wallet`.
pub fn wasm_authorization_message(
    discovery_id: &[u8; 32],
    cid: &[u8; 32],
    version: u64,
    commit: &[u8; 32],
) -> Vec<u8> {
    format!(
        "vadar-update:{}:{}:{}:{}",
        hex::encode(discovery_id),
        hex::encode(cid),
        version,
        hex::encode(commit),
    )
    .into_bytes()
}

/// Verify the WASM UTF-8 registry transcript used by ACE-GF wallets.
///
/// Dual-transcript acceptance (hashed `va-dar:registry:auth:v1` vs
/// `vadar-update:{hex}…`) is intentionally closed: only the wallet format
/// is valid so every node verifies the same message the user signed.
pub fn verify_registry_auth(
    owner_pubkey: &TaggedPubkey,
    signature: &TaggedSignature,
    discovery_id: &[u8; 32],
    cid: &[u8; 32],
    version: u64,
    commit: &[u8; 32],
) -> bool {
    let wasm = wasm_authorization_message(discovery_id, cid, version, commit);
    verify_signature(owner_pubkey, &wasm, signature)
}

/// Signed VA-DAR snapshot replicated over gossip. Peers re-verify the
/// signature before inserting; unsigned JSON snapshots stay local-only.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct VadarReplicationOp {
    pub discovery_id: [u8; 32],
    pub cid: [u8; 32],
    pub version: u64,
    pub commit: [u8; 32],
    pub owner_pubkey: TaggedPubkey,
    pub signature: TaggedSignature,
    pub sealed_artifact: Option<Vec<u8>>,
    /// When true, this op is a tombstone (signature is over zeros at
    /// `existing.version + 1`). Default false so older gossip payloads still parse.
    #[serde(default)]
    pub tombstoned: bool,
}

/// Compute the artifact commitment: `SHA-256(artifact_bytes)`.
pub fn artifact_commitment(artifact: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(artifact);
    let result = hasher.finalize();
    let mut hash = [0u8; 32];
    hash.copy_from_slice(&result);
    hash
}

/// The on-chain VA-DAR registry.
#[derive(Default, Clone)]
pub struct VadarRegistry {
    records: BTreeMap<[u8; 32], DiscoveryRecord>,
    #[cfg(feature = "persistence")]
    app_store: Option<Arc<parking_lot::RwLock<ace_model::rocks_app_store::RocksDbAppStore>>>,
}

impl std::fmt::Debug for VadarRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VadarRegistry")
            .field("records", &self.records)
            .finish()
    }
}

impl VadarRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Create a registry backed by RocksDB, loading existing records.
    ///
    /// A stored record that cannot be read is an error, not a gap: dropping it
    /// would let anyone register that DiscoveryID again as a first write.
    #[cfg(feature = "persistence")]
    pub fn with_rocks_db(
        app_store: Arc<parking_lot::RwLock<ace_model::rocks_app_store::RocksDbAppStore>>,
    ) -> Result<Self, VadarError> {
        let mut records = BTreeMap::new();
        {
            let store = app_store.read();
            let entries = store
                .iter_cf(ace_model::rocks_app_store::CF_VADAR_RECORDS)
                .map_err(|e| VadarError::Persistence(format!("read records: {e}")))?;
            for (key, value) in entries {
                let did: [u8; 32] = key.as_slice().try_into().map_err(|_| {
                    VadarError::Persistence(format!("stored key of {} bytes", key.len()))
                })?;
                let record = bincode::deserialize::<DiscoveryRecord>(&value).map_err(|e| {
                    VadarError::Persistence(format!("decode record {}: {e}", hex::encode(did)))
                })?;
                records.insert(did, record);
            }
            tracing::info!(count = records.len(), "loaded Vadar records from RocksDB");
        }
        Ok(Self {
            records,
            app_store: Some(app_store),
        })
    }

    /// Write one record to RocksDB before it is changed in memory.
    #[cfg(feature = "persistence")]
    fn persist_record(
        &self,
        discovery_id: &[u8; 32],
        record: &DiscoveryRecord,
    ) -> Result<(), VadarError> {
        if let Some(ref store) = self.app_store {
            let bytes = bincode::serialize(record)
                .map_err(|e| VadarError::Persistence(format!("encode record: {e}")))?;
            store
                .read()
                .put(
                    ace_model::rocks_app_store::CF_VADAR_RECORDS,
                    discovery_id,
                    &bytes,
                )
                .map_err(|e| VadarError::Persistence(format!("write record: {e}")))?;
        }
        Ok(())
    }

    /// Look up a discovery record by its DiscoveryID.
    pub fn lookup(&self, discovery_id: &[u8; 32]) -> Option<&DiscoveryRecord> {
        self.records.get(discovery_id)
    }

    /// Number of registered discovery records.
    pub fn len(&self) -> usize {
        self.records.len()
    }

    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    /// Register a new discovery record (first write).
    ///
    /// Atomically binds `owner_pubkey` to this DiscoveryID.  Fails if the
    /// DiscoveryID is already registered (use `update` instead).
    ///
    /// The caller provides either an inline `sealed_artifact` or an external
    /// `cid`.  If an inline artifact is provided, `commit` must equal
    /// `SHA-256(sealed_artifact)`.
    pub fn register(
        &mut self,
        discovery_id: [u8; 32],
        cid: [u8; 32],
        commit: [u8; 32],
        owner_pubkey: TaggedPubkey,
        signature: &TaggedSignature,
        sealed_artifact: Option<Vec<u8>>,
        current_slot: u64,
    ) -> Result<(), VadarError> {
        // M-8: Allow re-registration after tombstone (migration to new passphrase),
        // but only by the key the record was already bound to. A tombstone is
        // the owner retiring their own record, not an open slot: letting any
        // key re-bind it would hand a `discovery_id` squatter the same lockout
        // that `apply_replication` already refuses over gossip.
        // A re-registration continues the tombstoned record's version line
        // instead of restarting at 1, so signatures from the earlier lifetime
        // (updates, the tombstone itself) can never satisfy a later version check.
        let mut version = 1;
        if let Some(existing) = self.records.get(&discovery_id) {
            if !existing.tombstoned {
                return Err(VadarError::AlreadyRegistered);
            }
            if existing.owner_pubkey != owner_pubkey {
                return Err(VadarError::NotAuthorized);
            }
            version = existing
                .version
                .checked_add(1)
                .ok_or(VadarError::VersionNotMonotonic {
                    current: existing.version,
                    proposed: existing.version,
                })?;
        } else if self.records.len() >= MAX_REGISTRY_RECORDS {
            return Err(VadarError::RegistryFull {
                max: MAX_REGISTRY_RECORDS,
            });
        }

        // Verify inline artifact commitment if provided.
        if let Some(ref artifact) = sealed_artifact {
            if artifact.len() > MAX_ARTIFACT_SIZE {
                return Err(VadarError::ArtifactTooLarge {
                    size: artifact.len(),
                    max: MAX_ARTIFACT_SIZE,
                });
            }
            let actual = artifact_commitment(artifact);
            if actual != commit {
                return Err(VadarError::CommitmentMismatch {
                    expected: hex::encode(commit),
                    actual: hex::encode(actual),
                });
            }
        }

        if !verify_registry_auth(
            &owner_pubkey,
            signature,
            &discovery_id,
            &cid,
            version,
            &commit,
        ) {
            return Err(VadarError::InvalidSignature);
        }

        let record = DiscoveryRecord {
            cid,
            version,
            commit,
            owner_pubkey,
            sealed_artifact,
            created_at: current_slot,
            updated_at: current_slot,
            tombstoned: false,
            last_signature: Some(signature.clone()),
        };
        #[cfg(feature = "persistence")]
        self.persist_record(&discovery_id, &record)?;
        self.records.insert(discovery_id, record);

        Ok(())
    }

    /// Update an existing discovery record.
    ///
    /// The new version must be strictly greater than the current version.
    /// The signature must be valid under the record's bound `owner_pubkey`.
    pub fn update(
        &mut self,
        discovery_id: &[u8; 32],
        cid: [u8; 32],
        version: u64,
        commit: [u8; 32],
        signature: &TaggedSignature,
        sealed_artifact: Option<Vec<u8>>,
        current_slot: u64,
    ) -> Result<(), VadarError> {
        let record = self
            .records
            .get(discovery_id)
            .ok_or_else(|| VadarError::NotFound(hex::encode(discovery_id)))?;

        if record.tombstoned {
            return Err(VadarError::Tombstoned);
        }

        if version <= record.version {
            return Err(VadarError::VersionNotMonotonic {
                current: record.version,
                proposed: version,
            });
        }

        if let Some(ref artifact) = sealed_artifact {
            if artifact.len() > MAX_ARTIFACT_SIZE {
                return Err(VadarError::ArtifactTooLarge {
                    size: artifact.len(),
                    max: MAX_ARTIFACT_SIZE,
                });
            }
            let actual = artifact_commitment(artifact);
            if actual != commit {
                return Err(VadarError::CommitmentMismatch {
                    expected: hex::encode(commit),
                    actual: hex::encode(actual),
                });
            }
        }

        if !verify_registry_auth(
            &record.owner_pubkey,
            signature,
            discovery_id,
            &cid,
            version,
            &commit,
        ) {
            return Err(VadarError::InvalidSignature);
        }

        let mut updated = record.clone();
        updated.cid = cid;
        updated.version = version;
        updated.commit = commit;
        updated.sealed_artifact = sealed_artifact;
        updated.updated_at = current_slot;
        updated.last_signature = Some(signature.clone());

        #[cfg(feature = "persistence")]
        self.persist_record(discovery_id, &updated)?;
        self.records.insert(*discovery_id, updated);

        Ok(())
    }

    /// Apply a signed replication snapshot from gossip.
    ///
    /// Returns `true` when local state changed. Older or duplicate versions
    /// are ignored (`Ok(false)`). Signature verification uses the same
    /// WASM transcript as [`Self::register`] / [`Self::update`].
    ///
    /// **First-seen node is authoritative.** Gossip never inserts a record
    /// this node has never seen, and never re-binds a tombstoned id. An
    /// attacker who knows `discovery_id` cannot v1-squat a late-joining or
    /// post-tombstone node; the owner can still `register` locally.
    pub fn apply_replication(
        &mut self,
        op: &VadarReplicationOp,
        current_slot: u64,
    ) -> Result<bool, VadarError> {
        let Some(existing) = self.records.get(&op.discovery_id) else {
            return Ok(false);
        };
        let existing_tombstoned = existing.tombstoned;
        let existing_version = existing.version;
        let owner_matches = existing.owner_pubkey == op.owner_pubkey;

        if op.tombstoned {
            if existing_tombstoned {
                return Ok(false);
            }
            if !owner_matches {
                return Err(VadarError::NotAuthorized);
            }
            self.tombstone(&op.discovery_id, &op.signature, current_slot)?;
            return Ok(true);
        }
        // Tombstone is a vacant slot, not a live binding. Gossip must not
        // become a first-write for a new owner — same rule as an empty node.
        if existing_tombstoned || existing_version >= op.version {
            return Ok(false);
        }
        if !owner_matches {
            return Err(VadarError::NotAuthorized);
        }
        self.update(
            &op.discovery_id,
            op.cid,
            op.version,
            op.commit,
            &op.signature,
            op.sealed_artifact.clone(),
            current_slot,
        )?;
        Ok(true)
    }

    /// Signed snapshot for gossip, if the last signature is still stored.
    pub fn replication_op(&self, discovery_id: &[u8; 32]) -> Option<VadarReplicationOp> {
        let record = self.records.get(discovery_id)?;
        Some(VadarReplicationOp {
            discovery_id: *discovery_id,
            cid: record.cid,
            version: record.version,
            commit: record.commit,
            owner_pubkey: record.owner_pubkey.clone(),
            signature: record.last_signature.clone()?,
            sealed_artifact: record.sealed_artifact.clone(),
            tombstoned: record.tombstoned,
        })
    }

    /// Tombstone a discovery record (soft delete for migration).
    ///
    /// The record remains queryable but is marked as inactive.
    /// Clients should treat tombstoned records as hints to re-register
    /// with a new passphrase if applicable.
    pub fn tombstone(
        &mut self,
        discovery_id: &[u8; 32],
        signature: &TaggedSignature,
        current_slot: u64,
    ) -> Result<(), VadarError> {
        let record = self
            .records
            .get(discovery_id)
            .ok_or_else(|| VadarError::NotFound(hex::encode(discovery_id)))?;

        if record.tombstoned {
            return Err(VadarError::Tombstoned);
        }

        let tombstone_version =
            record
                .version
                .checked_add(1)
                .ok_or(VadarError::VersionNotMonotonic {
                    current: record.version,
                    proposed: record.version,
                })?;
        if !verify_registry_auth(
            &record.owner_pubkey,
            signature,
            discovery_id,
            &[0u8; 32],
            tombstone_version,
            &[0u8; 32],
        ) {
            return Err(VadarError::InvalidSignature);
        }

        let mut updated = record.clone();
        updated.tombstoned = true;
        updated.version = tombstone_version;
        updated.updated_at = current_slot;
        updated.last_signature = Some(signature.clone());

        #[cfg(feature = "persistence")]
        self.persist_record(discovery_id, &updated)?;
        self.records.insert(*discovery_id, updated);

        Ok(())
    }
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct VadarSnapshotEntry {
    discovery_id_hex: String,
    record: DiscoveryRecord,
}

impl VadarRegistry {
    /// JSON snapshot for file-backed RPC nodes (RocksDB uses write-through).
    pub fn export_json(&self) -> Result<String, String> {
        let entries: Vec<VadarSnapshotEntry> = self
            .records
            .iter()
            .map(|(id, record)| VadarSnapshotEntry {
                discovery_id_hex: hex::encode(id),
                record: record.clone(),
            })
            .collect();
        serde_json::to_string(&entries).map_err(|e| e.to_string())
    }

    /// Restore records from [`Self::export_json`]. Does not bind a RocksDB store.
    ///
    /// Trust boundary is the local filesystem (or an operator-supplied
    /// snapshot). This path does **not** re-check signatures, commits, or
    /// artifact size — unlike [`Self::apply_replication`]. Do not feed it
    /// untrusted gossip payloads.
    pub fn import_json(json: &str) -> Result<Self, String> {
        let entries: Vec<VadarSnapshotEntry> =
            serde_json::from_str(json).map_err(|e| e.to_string())?;
        let mut records = BTreeMap::new();
        for entry in entries {
            let raw = hex::decode(entry.discovery_id_hex.trim()).map_err(|e| e.to_string())?;
            if raw.len() != 32 {
                return Err("vadar snapshot discovery_id must be 32 bytes".into());
            }
            let mut id = [0u8; 32];
            id.copy_from_slice(&raw);
            records.insert(id, entry.record);
        }
        Ok(Self {
            records,
            #[cfg(feature = "persistence")]
            app_store: None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use rand::rngs::OsRng;

    fn make_keypair() -> (TaggedPubkey, SigningKey) {
        let sk = SigningKey::generate(&mut OsRng);
        let pk_bytes: [u8; 32] = sk.verifying_key().to_bytes();
        (TaggedPubkey::ed25519(pk_bytes), sk)
    }

    /// A record written by `register` is on disk when the call returns, and a
    /// stored record that cannot be decoded fails the load instead of being
    /// dropped (which would free its DiscoveryID for anyone).
    #[cfg(feature = "persistence")]
    #[test]
    fn with_rocks_db_fails_on_undecodable_record() {
        use ace_model::rocks_app_store::{RocksDbAppStore, CF_VADAR_RECORDS};
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(parking_lot::RwLock::new(
            RocksDbAppStore::open(&dir.path().join("app_store")).unwrap(),
        ));
        let (pk, sk) = make_keypair();
        let did = [0x5A; 32];
        let cid = [0x5B; 32];
        let commit = [0x5C; 32];
        let sig = sign_ed25519(&sk, &wasm_authorization_message(&did, &cid, 1, &commit));
        let mut registry = VadarRegistry::with_rocks_db(store.clone()).unwrap();
        registry.register(did, cid, commit, pk, &sig, None, 1).unwrap();
        drop(registry);
        let reloaded = VadarRegistry::with_rocks_db(store.clone()).unwrap();
        assert_eq!(reloaded.lookup(&did).map(|r| r.version), Some(1));

        store.read().put(CF_VADAR_RECORDS, &[0x6A; 32], b"not a record").unwrap();
        assert!(matches!(
            VadarRegistry::with_rocks_db(store),
            Err(VadarError::Persistence(_))
        ));
    }

    fn sign_ed25519(sk: &SigningKey, msg: &[u8]) -> TaggedSignature {
        let sig = sk.sign(msg);
        let mut sig_bytes = [0u8; 64];
        sig_bytes.copy_from_slice(&sig.to_bytes());
        TaggedSignature::ed25519(sig_bytes)
    }

    #[test]
    fn register_and_lookup() {
        let mut registry = VadarRegistry::new();
        let (pk, sk) = make_keypair();

        let did = [0xAA; 32];
        let cid = [0xBB; 32];
        let artifact = b"encrypted-sa2-payload-here";
        let commit = artifact_commitment(artifact);

        let msg = wasm_authorization_message(&did, &cid, 1, &commit);
        let sig = sign_ed25519(&sk, &msg);

        registry
            .register(
                did,
                cid,
                commit,
                pk.clone(),
                &sig,
                Some(artifact.to_vec()),
                100,
            )
            .unwrap();

        let record = registry.lookup(&did).unwrap();
        assert_eq!(record.version, 1);
        assert_eq!(record.cid, cid);
        assert_eq!(record.commit, commit);
        assert!(!record.tombstoned);
        assert_eq!(record.sealed_artifact.as_deref(), Some(artifact.as_slice()));
    }

    #[test]
    fn register_rejects_duplicate() {
        let mut registry = VadarRegistry::new();
        let (pk, sk) = make_keypair();

        let did = [0x11; 32];
        let cid = [0x22; 32];
        let commit = [0x33; 32];
        let msg = wasm_authorization_message(&did, &cid, 1, &commit);
        let sig = sign_ed25519(&sk, &msg);

        registry
            .register(did, cid, commit, pk.clone(), &sig, None, 1)
            .unwrap();
        assert!(registry
            .register(did, cid, commit, pk, &sig, None, 2)
            .is_err());
    }

    #[test]
    fn update_enforces_monotonic_version() {
        let mut registry = VadarRegistry::new();
        let (pk, sk) = make_keypair();

        let did = [0x44; 32];
        let cid1 = [0x55; 32];
        let commit1 = [0x66; 32];
        let msg1 = wasm_authorization_message(&did, &cid1, 1, &commit1);
        let sig1 = sign_ed25519(&sk, &msg1);
        registry
            .register(did, cid1, commit1, pk, &sig1, None, 1)
            .unwrap();

        // version=1 should fail (not strictly greater)
        let cid2 = [0x77; 32];
        let commit2 = [0x88; 32];
        let msg_bad = wasm_authorization_message(&did, &cid2, 1, &commit2);
        let sig_bad = sign_ed25519(&sk, &msg_bad);
        assert!(registry
            .update(&did, cid2, 1, commit2, &sig_bad, None, 2)
            .is_err());

        // version=2 should succeed
        let msg2 = wasm_authorization_message(&did, &cid2, 2, &commit2);
        let sig2 = sign_ed25519(&sk, &msg2);
        registry
            .update(&did, cid2, 2, commit2, &sig2, None, 2)
            .unwrap();
        assert_eq!(registry.lookup(&did).unwrap().version, 2);
    }

    #[test]
    fn update_rejects_wrong_key() {
        let mut registry = VadarRegistry::new();
        let (pk, sk) = make_keypair();
        let (_, attacker_sk) = make_keypair();

        let did = [0xCC; 32];
        let cid = [0xDD; 32];
        let commit = [0xEE; 32];
        let msg = wasm_authorization_message(&did, &cid, 1, &commit);
        let sig = sign_ed25519(&sk, &msg);
        registry
            .register(did, cid, commit, pk, &sig, None, 1)
            .unwrap();

        // Attacker tries to update with their own key
        let cid2 = [0xFF; 32];
        let commit2 = [0x11; 32];
        let msg2 = wasm_authorization_message(&did, &cid2, 2, &commit2);
        let sig2 = sign_ed25519(&attacker_sk, &msg2);
        let result = registry.update(&did, cid2, 2, commit2, &sig2, None, 2);
        assert!(matches!(result, Err(VadarError::InvalidSignature)));
    }

    #[test]
    fn tombstone_prevents_further_updates() {
        let mut registry = VadarRegistry::new();
        let (pk, sk) = make_keypair();

        let did = [0xAA; 32];
        let cid = [0xBB; 32];
        let commit = [0xCC; 32];
        let msg = wasm_authorization_message(&did, &cid, 1, &commit);
        let sig = sign_ed25519(&sk, &msg);
        registry
            .register(did, cid, commit, pk, &sig, None, 1)
            .unwrap();

        // Tombstone
        let tombstone_msg = wasm_authorization_message(&did, &[0u8; 32], 2, &[0u8; 32]);
        let tombstone_sig = sign_ed25519(&sk, &tombstone_msg);
        registry.tombstone(&did, &tombstone_sig, 10).unwrap();

        assert!(registry.lookup(&did).unwrap().tombstoned);

        // Further update should fail
        let cid3 = [0xDD; 32];
        let commit3 = [0xEE; 32];
        let msg3 = wasm_authorization_message(&did, &cid3, 3, &commit3);
        let sig3 = sign_ed25519(&sk, &msg3);
        assert!(matches!(
            registry.update(&did, cid3, 3, commit3, &sig3, None, 11),
            Err(VadarError::Tombstoned)
        ));
    }

    #[test]
    fn inline_artifact_commitment_verified() {
        let mut registry = VadarRegistry::new();
        let (pk, sk) = make_keypair();

        let did = [0x11; 32];
        let cid = [0x22; 32];
        let artifact = b"the-sealed-artifact";
        let wrong_commit = [0xFF; 32]; // doesn't match artifact

        let msg = wasm_authorization_message(&did, &cid, 1, &wrong_commit);
        let sig = sign_ed25519(&sk, &msg);

        let result =
            registry.register(did, cid, wrong_commit, pk, &sig, Some(artifact.to_vec()), 1);
        assert!(matches!(result, Err(VadarError::CommitmentMismatch { .. })));
    }

    #[test]
    fn register_accepts_wasm_utf8_authorization_message() {
        let mut registry = VadarRegistry::new();
        let (pk, sk) = make_keypair();

        let did = [0xA1; 32];
        let cid = [0u8; 32];
        let artifact = b"inline-sa2-for-wasm-auth";
        let commit = artifact_commitment(artifact);
        let wasm_msg = wasm_authorization_message(&did, &cid, 1, &commit);
        let sig = sign_ed25519(&sk, &wasm_msg);

        registry
            .register(did, cid, commit, pk, &sig, Some(artifact.to_vec()), 7)
            .expect("WASM UTF-8 registry transcript must be accepted");

        let record = registry.lookup(&did).unwrap();
        assert_eq!(record.version, 1);
        assert_eq!(record.sealed_artifact.as_deref(), Some(artifact.as_slice()));
    }

    #[test]
    fn register_rejects_legacy_hashed_authorization_message() {
        let mut registry = VadarRegistry::new();
        let (pk, sk) = make_keypair();
        let did = [0xA2; 32];
        let cid = [0u8; 32];
        let artifact = b"hashed-transcript-must-fail";
        let commit = artifact_commitment(artifact);
        let hashed = authorization_message(&did, &cid, 1, &commit);
        let sig = sign_ed25519(&sk, &hashed);
        let err = registry
            .register(did, cid, commit, pk, &sig, Some(artifact.to_vec()), 1)
            .unwrap_err();
        assert!(matches!(err, VadarError::InvalidSignature));
    }

    #[test]
    fn poc_replication_version_squat_locks_out_real_owner() {
        let (attacker_pk, attacker_sk) = make_keypair();
        let (owner_pk, owner_sk) = make_keypair();
        let did = [0x51; 32];
        let cid = [0x52; 32];
        let artifact = b"honest-sa2";
        let commit = artifact_commitment(artifact);

        let squat = VadarReplicationOp {
            discovery_id: did,
            cid,
            version: u64::MAX,
            commit: [0xEE; 32],
            owner_pubkey: attacker_pk,
            signature: sign_ed25519(
                &attacker_sk,
                &wasm_authorization_message(&did, &cid, u64::MAX, &[0xEE; 32]),
            ),
            sealed_artifact: None,
            tombstoned: false,
        };
        let mut empty = VadarRegistry::new();
        assert!(!empty.apply_replication(&squat, 1).unwrap());
        assert!(empty.lookup(&did).is_none());

        let honest_gossip = VadarReplicationOp {
            discovery_id: did,
            cid,
            version: 1,
            commit,
            owner_pubkey: owner_pk.clone(),
            signature: sign_ed25519(
                &owner_sk,
                &wasm_authorization_message(&did, &cid, 1, &commit),
            ),
            sealed_artifact: Some(artifact.to_vec()),
            tombstoned: false,
        };
        assert!(!empty.apply_replication(&honest_gossip, 2).unwrap());
        empty
            .register(
                did,
                cid,
                commit,
                owner_pk.clone(),
                &honest_gossip.signature,
                Some(artifact.to_vec()),
                3,
            )
            .unwrap();
        assert_eq!(empty.lookup(&did).unwrap().owner_pubkey, owner_pk);
    }

    #[test]
    fn poc_v1_squat_still_locks_out_owner_on_a_fresh_node() {
        let (attacker_pk, attacker_sk) = make_keypair();
        let (owner_pk, owner_sk) = make_keypair();
        let did = [0x71; 32];
        let cid = [0x72; 32];
        let victim_artifact = b"victim-sa2";
        let victim_commit = artifact_commitment(victim_artifact);
        let attacker_commit = [0xEEu8; 32];

        let squat = VadarReplicationOp {
            discovery_id: did,
            cid,
            version: 1,
            commit: attacker_commit,
            owner_pubkey: attacker_pk,
            signature: sign_ed25519(
                &attacker_sk,
                &wasm_authorization_message(&did, &cid, 1, &attacker_commit),
            ),
            sealed_artifact: None,
            tombstoned: false,
        };
        let mut node = VadarRegistry::new();
        assert!(!node.apply_replication(&squat, 1).unwrap());
        assert!(node.lookup(&did).is_none());

        let owner_sig = sign_ed25519(
            &owner_sk,
            &wasm_authorization_message(&did, &cid, 1, &victim_commit),
        );
        node.register(
            did,
            cid,
            victim_commit,
            owner_pk,
            &owner_sig,
            Some(victim_artifact.to_vec()),
            2,
        )
        .unwrap();
        assert_eq!(node.lookup(&did).unwrap().commit, victim_commit);
    }

    #[test]
    fn poc_tombstone_replication_stores_unsigned_version() {
        let mut registry = VadarRegistry::new();
        let (pk, sk) = make_keypair();
        let did = [0x61; 32];
        let cid = [0x62; 32];
        let artifact = b"tombstone-replay";
        let commit = artifact_commitment(artifact);
        let v1_sig = sign_ed25519(&sk, &wasm_authorization_message(&did, &cid, 1, &commit));
        registry
            .register(
                did,
                cid,
                commit,
                pk.clone(),
                &v1_sig,
                Some(artifact.to_vec()),
                1,
            )
            .unwrap();
        let tomb_sig = sign_ed25519(
            &sk,
            &wasm_authorization_message(&did, &[0u8; 32], 2, &[0u8; 32]),
        );
        registry.tombstone(&did, &tomb_sig, 2).unwrap();
        assert_eq!(registry.lookup(&did).unwrap().version, 2);

        let replay = VadarReplicationOp {
            discovery_id: did,
            cid,
            version: 9_999_999,
            commit,
            owner_pubkey: pk,
            signature: v1_sig,
            sealed_artifact: Some(artifact.to_vec()),
            tombstoned: false,
        };
        assert!(!registry.apply_replication(&replay, 3).unwrap());
        assert_eq!(registry.lookup(&did).unwrap().version, 2);
        assert!(registry.lookup(&did).unwrap().tombstoned);
    }

    #[test]
    fn tombstoned_record_cannot_be_rebound_by_another_key() {
        let (owner_pk, owner_sk) = make_keypair();
        let (attacker_pk, attacker_sk) = make_keypair();
        let did = [0x91; 32];
        let cid = [0x92; 32];
        let artifact = b"owner-sa2";
        let commit = artifact_commitment(artifact);
        let mut registry = VadarRegistry::new();
        registry
            .register(
                did,
                cid,
                commit,
                owner_pk.clone(),
                &sign_ed25519(
                    &owner_sk,
                    &wasm_authorization_message(&did, &cid, 1, &commit),
                ),
                Some(artifact.to_vec()),
                1,
            )
            .unwrap();
        registry
            .tombstone(
                &did,
                &sign_ed25519(
                    &owner_sk,
                    &wasm_authorization_message(&did, &[0u8; 32], 2, &[0u8; 32]),
                ),
                2,
            )
            .unwrap();

        // A tombstone retires the owner's record; it is not an open slot.
        let attacker_commit = [0xABu8; 32];
        let err = registry
            .register(
                did,
                cid,
                attacker_commit,
                attacker_pk,
                &sign_ed25519(
                    &attacker_sk,
                    &wasm_authorization_message(&did, &cid, 1, &attacker_commit),
                ),
                None,
                3,
            )
            .unwrap_err();
        assert!(matches!(err, VadarError::NotAuthorized));
        assert_eq!(registry.lookup(&did).unwrap().owner_pubkey, owner_pk);

        // The first lifetime's registration signature cannot reopen the tombstone.
        let new_artifact = b"owner-rebuilt";
        let new_commit = artifact_commitment(new_artifact);
        let replay = registry
            .register(
                did,
                cid,
                new_commit,
                owner_pk.clone(),
                &sign_ed25519(
                    &owner_sk,
                    &wasm_authorization_message(&did, &cid, 1, &new_commit),
                ),
                Some(new_artifact.to_vec()),
                3,
            )
            .unwrap_err();
        assert!(matches!(replay, VadarError::InvalidSignature));

        // The real owner can rebuild it with the next monotonic version.
        registry
            .register(
                did,
                cid,
                new_commit,
                owner_pk,
                &sign_ed25519(
                    &owner_sk,
                    &wasm_authorization_message(&did, &cid, 3, &new_commit),
                ),
                Some(new_artifact.to_vec()),
                4,
            )
            .unwrap();
        assert!(!registry.lookup(&did).unwrap().tombstoned);

        // The rebuilt record continues past the tombstone version, so the
        // first lifetime's tombstone signature cannot retire it again.
        assert_eq!(registry.lookup(&did).unwrap().version, 3);
        let err = registry
            .tombstone(
                &did,
                &sign_ed25519(
                    &owner_sk,
                    &wasm_authorization_message(&did, &[0u8; 32], 2, &[0u8; 32]),
                ),
                5,
            )
            .unwrap_err();
        assert!(matches!(err, VadarError::InvalidSignature));
    }

    #[test]
    fn poc_tombstone_gossip_reregister_does_not_bind_attacker() {
        let (owner_pk, owner_sk) = make_keypair();
        let (attacker_pk, attacker_sk) = make_keypair();
        let did = [0x81; 32];
        let cid = [0x82; 32];
        let artifact = b"owner-sa2";
        let commit = artifact_commitment(artifact);
        let v1_sig = sign_ed25519(
            &owner_sk,
            &wasm_authorization_message(&did, &cid, 1, &commit),
        );
        let mut node = VadarRegistry::new();
        node.register(
            did,
            cid,
            commit,
            owner_pk.clone(),
            &v1_sig,
            Some(artifact.to_vec()),
            1,
        )
        .unwrap();
        let tomb_sig = sign_ed25519(
            &owner_sk,
            &wasm_authorization_message(&did, &[0u8; 32], 2, &[0u8; 32]),
        );
        node.tombstone(&did, &tomb_sig, 2).unwrap();

        let attacker_commit = [0xAAu8; 32];
        let squat = VadarReplicationOp {
            discovery_id: did,
            cid,
            version: 1,
            commit: attacker_commit,
            owner_pubkey: attacker_pk.clone(),
            signature: sign_ed25519(
                &attacker_sk,
                &wasm_authorization_message(&did, &cid, 1, &attacker_commit),
            ),
            sealed_artifact: None,
            tombstoned: false,
        };
        assert!(!node.apply_replication(&squat, 3).unwrap());
        let after = node.lookup(&did).unwrap();
        assert!(after.tombstoned);
        assert_eq!(after.owner_pubkey, owner_pk);

        let new_artifact = b"owner-rebuilt";
        let new_commit = artifact_commitment(new_artifact);
        let rebuild = sign_ed25519(
            &owner_sk,
            &wasm_authorization_message(&did, &cid, 3, &new_commit),
        );
        node.register(
            did,
            cid,
            new_commit,
            owner_pk.clone(),
            &rebuild,
            Some(new_artifact.to_vec()),
            4,
        )
        .unwrap();
        let live = node.lookup(&did).unwrap();
        assert!(!live.tombstoned);
        assert_eq!(live.owner_pubkey, owner_pk);
        assert_eq!(live.commit, new_commit);
    }
}
