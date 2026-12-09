//! On-chain trusted VC issuer registry (EUDI trust anchors).
//!
//! Issuers are registered by the founder/governance account. Wallets and
//! verifiers read this set at verify time; raw VCs never land on chain.
//! Optional Merkle root support lets a future STARK prove issuer membership
//! without revealing which trusted issuer signed a credential.

use ace_model::account::{Account, AccountId};
use ace_model::sharded_state::ShardedState;
use ace_model::state_tree::StateTree;
use sha2::{Digest, Sha256};

use crate::error::EngineError;

/// Minimal storage view used by trusted-issuer reads (StateTree or ShardedState).
pub trait StorageView {
    fn get_storage(&self, account: &AccountId, slot: &[u8; 32]) -> [u8; 32];
}

impl StorageView for StateTree {
    fn get_storage(&self, account: &AccountId, slot: &[u8; 32]) -> [u8; 32] {
        StateTree::get_storage(self, account, slot)
    }
}

impl StorageView for ShardedState {
    fn get_storage(&self, account: &AccountId, slot: &[u8; 32]) -> [u8; 32] {
        ShardedState::get_storage(self, account, slot)
    }
}

/// Synthetic account owning the trusted-issuer registry.
pub fn vc_issuer_registry_authority_id() -> AccountId {
    let mut hasher = Sha256::new();
    hasher.update(b"ace:vc:trusted-issuer:v1");
    AccountId::from_bytes(hasher.finalize().into())
}

/// Local/devnet only. Shared testnet must not set `ACE_VC_OPEN_FOR_TEST`.
fn vc_open_for_test() -> bool {
    #[cfg(any(test, not(feature = "devnet")))]
    {
        false
    }
    #[cfg(all(feature = "devnet", not(test)))]
    {
        std::env::var("ACE_VC_OPEN_FOR_TEST").as_deref() == Ok("1")
    }
}

fn registry_slot(tag: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"ace:vc:trusted-issuer:controls:v1:");
    hasher.update(tag);
    hasher.finalize().into()
}

fn issuer_slot(issuer_pubkey: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"ace:vc:trusted-issuer:entry:v1:");
    hasher.update(issuer_pubkey);
    hasher.finalize().into()
}

fn issuer_index_len_slot() -> [u8; 32] {
    registry_slot(b"issuer_index_len")
}

fn issuer_index_slot(index: u64) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"ace:vc:trusted-issuer:index:v1:");
    hasher.update(index.to_le_bytes());
    hasher.finalize().into()
}

/// Append-only index length (number of historically registered issuer pubkeys).
pub fn trusted_issuer_index_len(state: &impl StorageView) -> u64 {
    let raw = state.get_storage(&vc_issuer_registry_authority_id(), &issuer_index_len_slot());
    u64::from_le_bytes(raw[0..8].try_into().unwrap_or([0u8; 8]))
}

/// Pubkey at append-only index `i`, if present.
pub fn trusted_issuer_at_index(state: &impl StorageView, index: u64) -> Option<[u8; 32]> {
    let raw = state.get_storage(
        &vc_issuer_registry_authority_id(),
        &issuer_index_slot(index),
    );
    if raw == [0u8; 32] {
        return None;
    }
    Some(raw)
}

/// List all historically indexed issuer pubkeys (includes revoked entries).
pub fn list_trusted_issuers(state: &impl StorageView) -> Vec<[u8; 32]> {
    let len = trusted_issuer_index_len(state);
    let mut out = Vec::with_capacity(len as usize);
    for i in 0..len {
        if let Some(pk) = trusted_issuer_at_index(state, i) {
            out.push(pk);
        }
    }
    out
}

fn append_issuer_index(state: &mut StateTree, issuer_pubkey: [u8; 32]) {
    // Skip if already indexed (refresh of an existing issuer).
    let len = trusted_issuer_index_len(state);
    for i in 0..len {
        if trusted_issuer_at_index(state, i) == Some(issuer_pubkey) {
            return;
        }
    }
    let owner = vc_issuer_registry_authority_id();
    state.set_storage(&owner, issuer_index_slot(len), issuer_pubkey);
    let mut len_raw = [0u8; 32];
    len_raw[0..8].copy_from_slice(&(len + 1).to_le_bytes());
    state.set_storage(&owner, issuer_index_len_slot(), len_raw);
}

/// Compact on-chain record for one trusted issuer pubkey (Ed25519).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrustedIssuerRecord {
    pub active: bool,
    pub valid_from_slot: u64,
    pub valid_until_slot: u64,
}

impl TrustedIssuerRecord {
    fn encode(self) -> [u8; 32] {
        let mut out = [0u8; 32];
        out[0] = 1; // initialized
        out[1] = u8::from(self.active);
        out[2..10].copy_from_slice(&self.valid_from_slot.to_le_bytes());
        out[10..18].copy_from_slice(&self.valid_until_slot.to_le_bytes());
        out
    }

    fn decode(raw: &[u8; 32]) -> Option<Self> {
        if raw[0] != 1 {
            return None;
        }
        let valid_from_slot = u64::from_le_bytes(raw[2..10].try_into().ok()?);
        let valid_until_slot = u64::from_le_bytes(raw[10..18].try_into().ok()?);
        Some(Self {
            active: raw[1] == 1,
            valid_from_slot,
            valid_until_slot,
        })
    }
}

fn ensure_registry_account(state: &mut StateTree) {
    let owner = vc_issuer_registry_authority_id();
    if !state.contains(&owner) {
        state.insert(Account::with_balance(owner, 0));
    }
}

/// Current trusted-issuer set root (for ZK membership public inputs).
///
/// `None` means the accumulator has not been published yet; wallets may still
/// use the flat issuer slots for off-chain allowlists.
pub fn trusted_issuer_set_root(state: &impl StorageView) -> Option<[u8; 32]> {
    let owner = vc_issuer_registry_authority_id();
    let flags = state.get_storage(&owner, &registry_slot(b"flags"));
    if flags[0] != 1 {
        return None;
    }
    let root = state.get_storage(&owner, &registry_slot(b"issuer_set_root"));
    if root == [0u8; 32] {
        None
    } else {
        Some(root)
    }
}

pub fn set_trusted_issuer_set_root(state: &mut StateTree, root: [u8; 32]) {
    ensure_registry_account(state);
    let owner = vc_issuer_registry_authority_id();
    let mut flags = state.get_storage(&owner, &registry_slot(b"flags"));
    flags[0] = 1;
    state.set_storage(&owner, registry_slot(b"flags"), flags);
    state.set_storage(&owner, registry_slot(b"issuer_set_root"), root);
}

pub fn set_trusted_issuer(
    state: &mut StateTree,
    issuer_pubkey: [u8; 32],
    record: TrustedIssuerRecord,
) {
    ensure_registry_account(state);
    let owner = vc_issuer_registry_authority_id();
    let mut flags = state.get_storage(&owner, &registry_slot(b"flags"));
    flags[0] = 1;
    state.set_storage(&owner, registry_slot(b"flags"), flags);
    state.set_storage(&owner, issuer_slot(&issuer_pubkey), record.encode());
}

pub fn get_trusted_issuer(
    state: &impl StorageView,
    issuer_pubkey: &[u8; 32],
) -> Option<TrustedIssuerRecord> {
    let raw = state.get_storage(
        &vc_issuer_registry_authority_id(),
        &issuer_slot(issuer_pubkey),
    );
    TrustedIssuerRecord::decode(&raw)
}

pub fn is_trusted_issuer(state: &impl StorageView, issuer_pubkey: &[u8; 32], at_slot: u64) -> bool {
    match get_trusted_issuer(state, issuer_pubkey) {
        Some(rec) if rec.active => {
            if at_slot < rec.valid_from_slot {
                return false;
            }
            if rec.valid_until_slot != 0 && at_slot > rec.valid_until_slot {
                return false;
            }
            true
        }
        _ => false,
    }
}

/// Register or refresh a trusted issuer. Founder-gated at the executor layer.
pub fn register_trusted_issuer(
    state: &mut StateTree,
    issuer_pubkey: [u8; 32],
    valid_from_slot: u64,
    valid_until_slot: u64,
) -> Result<(), EngineError> {
    if valid_until_slot != 0 && valid_until_slot < valid_from_slot {
        return Err(EngineError::InvalidPayload(
            "trusted issuer valid_until_slot must be 0 or >= valid_from_slot".into(),
        ));
    }
    set_trusted_issuer(
        state,
        issuer_pubkey,
        TrustedIssuerRecord {
            active: true,
            valid_from_slot,
            valid_until_slot,
        },
    );
    append_issuer_index(state, issuer_pubkey);
    Ok(())
}

pub fn revoke_trusted_issuer(
    state: &mut StateTree,
    issuer_pubkey: [u8; 32],
) -> Result<(), EngineError> {
    let existing = get_trusted_issuer(state, &issuer_pubkey).unwrap_or(TrustedIssuerRecord {
        active: false,
        valid_from_slot: 0,
        valid_until_slot: 0,
    });
    set_trusted_issuer(
        state,
        issuer_pubkey,
        TrustedIssuerRecord {
            active: false,
            valid_from_slot: existing.valid_from_slot,
            valid_until_slot: existing.valid_until_slot,
        },
    );
    Ok(())
}

/// On-chain issuer *application* workflow (anyone applies → founder approves/rejects).
///
/// This is the chain-native stand-in for an "application NFT": pending/approved/
/// rejected state lives in registry storage and is queryable by wallets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum IssuerApplicationStatus {
    Pending = 1,
    Approved = 2,
    Rejected = 3,
}

impl IssuerApplicationStatus {
    fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Pending),
            2 => Some(Self::Approved),
            3 => Some(Self::Rejected),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Approved => "approved",
            Self::Rejected => "rejected",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssuerApplication {
    pub status: IssuerApplicationStatus,
    pub applicant: [u8; 32],
    pub issuer_pubkey: [u8; 32],
    /// Applicant-supplied institution profile (UTF-8, usually JSON). Public.
    pub profile: Vec<u8>,
}

/// Upper bound on the institution profile carried by an issuer application.
pub const MAX_ISSUER_PROFILE_LEN: usize = 512;

fn app_meta_slot(issuer_pubkey: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"ace:vc:trusted-issuer:app-meta:v1:");
    hasher.update(issuer_pubkey);
    hasher.finalize().into()
}

fn app_applicant_slot(issuer_pubkey: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"ace:vc:trusted-issuer:app-applicant:v1:");
    hasher.update(issuer_pubkey);
    hasher.finalize().into()
}

/// Chunk 0 holds the profile length (u16 LE); chunk i+1 holds bytes 32i..32i+32.
fn app_profile_slot(issuer_pubkey: &[u8; 32], chunk: u8) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"ace:vc:trusted-issuer:app-profile:v1:");
    hasher.update(issuer_pubkey);
    hasher.update([chunk]);
    hasher.finalize().into()
}

fn read_application_profile(state: &impl StorageView, issuer_pubkey: &[u8; 32]) -> Vec<u8> {
    let owner = vc_issuer_registry_authority_id();
    let len_raw = state.get_storage(&owner, &app_profile_slot(issuer_pubkey, 0));
    let len = usize::from(u16::from_le_bytes([len_raw[0], len_raw[1]])).min(MAX_ISSUER_PROFILE_LEN);
    let mut out = Vec::with_capacity(len);
    let mut chunk = 1u8;
    while out.len() < len {
        let raw = state.get_storage(&owner, &app_profile_slot(issuer_pubkey, chunk));
        let take = (len - out.len()).min(32);
        out.extend_from_slice(&raw[..take]);
        chunk += 1;
    }
    out
}

fn write_application_profile(state: &mut StateTree, issuer_pubkey: &[u8; 32], profile: &[u8]) {
    let owner = vc_issuer_registry_authority_id();
    let old_len = usize::from({
        let raw = state.get_storage(&owner, &app_profile_slot(issuer_pubkey, 0));
        u16::from_le_bytes([raw[0], raw[1]])
    });
    // A legacy 42-byte application must touch exactly the slots it always did,
    // so blocks applied before profiles existed replay to the same state root.
    if profile.is_empty() && old_len == 0 {
        return;
    }
    let mut len_raw = [0u8; 32];
    len_raw[0..2].copy_from_slice(&(profile.len() as u16).to_le_bytes());
    state.set_storage(&owner, app_profile_slot(issuer_pubkey, 0), len_raw);
    // Overwrite every chunk the previous (re-)application used so no stale
    // bytes survive a shorter profile.
    let chunks = profile.len().max(old_len.min(MAX_ISSUER_PROFILE_LEN)).div_ceil(32);
    for i in 0..chunks {
        let mut raw = [0u8; 32];
        let start = i * 32;
        if start < profile.len() {
            let end = (start + 32).min(profile.len());
            raw[..end - start].copy_from_slice(&profile[start..end]);
        }
        state.set_storage(&owner, app_profile_slot(issuer_pubkey, (i + 1) as u8), raw);
    }
}

fn app_index_len_slot() -> [u8; 32] {
    registry_slot(b"app_index_len")
}

fn app_index_slot(index: u64) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"ace:vc:trusted-issuer:app-index:v1:");
    hasher.update(index.to_le_bytes());
    hasher.finalize().into()
}

fn append_application_index(state: &mut StateTree, issuer_pubkey: [u8; 32]) {
    let len = application_index_len(state);
    let owner = vc_issuer_registry_authority_id();
    state.set_storage(&owner, app_index_slot(len), issuer_pubkey);
    let mut len_raw = [0u8; 32];
    len_raw[0..8].copy_from_slice(&(len + 1).to_le_bytes());
    state.set_storage(&owner, app_index_len_slot(), len_raw);
}

pub fn application_index_len(state: &impl StorageView) -> u64 {
    let raw = state.get_storage(&vc_issuer_registry_authority_id(), &app_index_len_slot());
    u64::from_le_bytes(raw[0..8].try_into().unwrap_or([0u8; 8]))
}

pub fn application_at_index(state: &impl StorageView, index: u64) -> Option<[u8; 32]> {
    let raw = state.get_storage(&vc_issuer_registry_authority_id(), &app_index_slot(index));
    if raw == [0u8; 32] {
        None
    } else {
        Some(raw)
    }
}

pub fn get_issuer_application(
    state: &impl StorageView,
    issuer_pubkey: &[u8; 32],
) -> Option<IssuerApplication> {
    let owner = vc_issuer_registry_authority_id();
    let meta = state.get_storage(&owner, &app_meta_slot(issuer_pubkey));
    if meta[0] != 1 {
        return None;
    }
    let status = IssuerApplicationStatus::from_u8(meta[1])?;
    let applicant = state.get_storage(&owner, &app_applicant_slot(issuer_pubkey));
    Some(IssuerApplication {
        status,
        applicant,
        issuer_pubkey: *issuer_pubkey,
        profile: read_application_profile(state, issuer_pubkey),
    })
}

/// One page of the permissionless application index, in filing order: the
/// applications at index positions `start..start + limit`, and the index length.
pub fn list_issuer_applications(
    state: &impl StorageView,
    start: u64,
    limit: u64,
) -> (Vec<IssuerApplication>, u64) {
    let len = application_index_len(state);
    let end = start.saturating_add(limit).min(len);
    let mut out = Vec::new();
    for i in start..end {
        if let Some(pk) = application_at_index(state, i) {
            if let Some(app) = get_issuer_application(state, &pk) {
                out.push(app);
            }
        }
    }
    (out, len)
}

fn write_application(
    state: &mut StateTree,
    issuer_pubkey: [u8; 32],
    applicant: [u8; 32],
    status: IssuerApplicationStatus,
) {
    ensure_registry_account(state);
    let owner = vc_issuer_registry_authority_id();
    // The meta slot is written exactly when the pubkey is indexed, so it
    // answers "already indexed" without scanning the permissionless index.
    let already_indexed = state.get_storage(&owner, &app_meta_slot(&issuer_pubkey))[0] == 1;
    let mut meta = [0u8; 32];
    meta[0] = 1;
    meta[1] = status as u8;
    state.set_storage(&owner, app_meta_slot(&issuer_pubkey), meta);
    state.set_storage(&owner, app_applicant_slot(&issuer_pubkey), applicant);
    if !already_indexed {
        append_application_index(state, issuer_pubkey);
    }
}

/// Message the proposed issuer key signs to prove possession when it applies:
/// SHA-256 over a domain tag, the chain id, the applying account, the profile
/// digest and the applicant's transaction nonce.
pub fn issuer_application_possession_message(
    chain_id: u32,
    applicant: &[u8; 32],
    profile: &[u8],
    nonce: u64,
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"ace:vc:issuer-application-pop:v1");
    hasher.update(chain_id.to_le_bytes());
    hasher.update(applicant);
    hasher.update(Sha256::digest(profile));
    hasher.update(nonce.to_le_bytes());
    hasher.finalize().into()
}

/// Possession check for an issuer application signed under `domain`.
///
/// Under the 2026-11-20 rules an application must carry a signature by the
/// proposed key, so a pending application can no longer hold a key its
/// applicant does not control. Before those rules the testnet keeps the
/// unproven form, and the proven form is refused as it was before it existed.
pub fn check_issuer_application_possession(
    domain: &ace_runtime::types::attestation::Domain,
    applicant: &[u8; 32],
    issuer_pubkey: &[u8; 32],
    profile: &[u8],
    nonce: u64,
    possession_signature: Option<&[u8; 64]>,
) -> Result<(), EngineError> {
    use ace_runtime::crypto::sig_algo::{verify_signature, TaggedPubkey, TaggedSignature};

    if !ace_runtime::config::rules_2026_11_20_active(domain) {
        return match possession_signature {
            None => Ok(()),
            Some(_) => Err(EngineError::InvalidPayload(
                "issuer application with proof of possession is not active on this chain yet".into(),
            )),
        };
    }
    let signature = possession_signature.ok_or_else(|| {
        EngineError::InvalidPayload(
            "issuer application must carry a proof of possession of the issuer key".into(),
        )
    })?;
    let msg = issuer_application_possession_message(domain.chain_id, applicant, profile, nonce);
    if !verify_signature(
        &TaggedPubkey::ed25519(*issuer_pubkey),
        &msg,
        &TaggedSignature::ed25519(*signature),
    ) {
        return Err(EngineError::InvalidPayload(
            "issuer application proof of possession is invalid".into(),
        ));
    }
    Ok(())
}

/// Anyone may file (or re-file after reject). Pending/approved applications are sticky.
pub fn apply_issuer_application(
    state: &mut StateTree,
    applicant: [u8; 32],
    issuer_pubkey: [u8; 32],
    profile: &[u8],
) -> Result<(), EngineError> {
    if profile.len() > MAX_ISSUER_PROFILE_LEN {
        return Err(EngineError::InvalidPayload(format!(
            "issuer profile exceeds {MAX_ISSUER_PROFILE_LEN} bytes"
        )));
    }
    if std::str::from_utf8(profile).is_err() {
        return Err(EngineError::InvalidPayload(
            "issuer profile must be UTF-8".into(),
        ));
    }
    if issuer_pubkey == [0u8; 32] {
        return Err(EngineError::InvalidPayload(
            "issuer application pubkey must be non-zero".into(),
        ));
    }
    if is_registered_issuer(state, &issuer_pubkey) {
        return Err(EngineError::InvalidPayload(
            "issuer pubkey is already a trusted issuer".into(),
        ));
    }
    if let Some(existing) = get_issuer_application(state, &issuer_pubkey) {
        match existing.status {
            IssuerApplicationStatus::Pending => {
                return Err(EngineError::InvalidPayload(
                    "issuer application is already pending".into(),
                ));
            }
            IssuerApplicationStatus::Approved => {
                return Err(EngineError::InvalidPayload(
                    "issuer application was already approved".into(),
                ));
            }
            IssuerApplicationStatus::Rejected => {
                // Re-apply after reject.
            }
        }
    }
    write_application(
        state,
        issuer_pubkey,
        applicant,
        IssuerApplicationStatus::Pending,
    );
    write_application_profile(state, &issuer_pubkey, profile);
    Ok(())
}

/// Founder-gated: pending application → trusted issuer + approved marker.
pub fn approve_issuer_application(
    state: &mut StateTree,
    issuer_pubkey: [u8; 32],
    valid_from_slot: u64,
    valid_until_slot: u64,
) -> Result<(), EngineError> {
    let app = get_issuer_application(state, &issuer_pubkey).ok_or_else(|| {
        EngineError::InvalidPayload("no issuer application for this pubkey".into())
    })?;
    if app.status != IssuerApplicationStatus::Pending {
        return Err(EngineError::InvalidPayload(format!(
            "issuer application is {}, not pending",
            app.status.as_str()
        )));
    }
    register_trusted_issuer(state, issuer_pubkey, valid_from_slot, valid_until_slot)?;
    write_application(
        state,
        issuer_pubkey,
        app.applicant,
        IssuerApplicationStatus::Approved,
    );
    Ok(())
}

/// Founder-gated: mark pending application rejected (may re-apply later).
pub fn reject_issuer_application(
    state: &mut StateTree,
    issuer_pubkey: [u8; 32],
) -> Result<(), EngineError> {
    let app = get_issuer_application(state, &issuer_pubkey).ok_or_else(|| {
        EngineError::InvalidPayload("no issuer application for this pubkey".into())
    })?;
    if app.status != IssuerApplicationStatus::Pending {
        return Err(EngineError::InvalidPayload(format!(
            "issuer application is {}, not pending",
            app.status.as_str()
        )));
    }
    write_application(
        state,
        issuer_pubkey,
        app.applicant,
        IssuerApplicationStatus::Rejected,
    );
    Ok(())
}

/// Per-asset flag: Unshield (and optionally Transfer) must carry a VC attribute gate.
pub fn set_asset_requires_vc_gate(state: &mut StateTree, asset: [u8; 32], required: bool) {
    ensure_registry_account(state);
    let owner = vc_issuer_registry_authority_id();
    let mut hasher = Sha256::new();
    hasher.update(b"ace:vc:asset-gate-required:v1:");
    hasher.update(asset);
    let slot: [u8; 32] = hasher.finalize().into();
    let mut value = [0u8; 32];
    value[0] = u8::from(required);
    state.set_storage(&owner, slot, value);
}

pub fn asset_requires_vc_gate(state: &impl StorageView, asset: &[u8; 32]) -> bool {
    let mut hasher = Sha256::new();
    hasher.update(b"ace:vc:asset-gate-required:v1:");
    hasher.update(asset);
    let slot: [u8; 32] = hasher.finalize().into();
    state.get_storage(&vc_issuer_registry_authority_id(), &slot)[0] == 1
}

/// Allowed attribute-gate template for `(asset, operation_class)`.
///
/// Consensus stores the expected gate digest template. Zero is reject-closed
/// when the asset requires a VC gate: operators must publish an exact allowed
/// template. Templates alone are not issuer-bound in-circuit; spends must also present a registered Poseidon attestation leaf.
fn allowed_attribute_gate_slot(asset: &[u8; 32], spend_kind: u8, operation_class: u32) -> [u8; 32] {
    let mut hasher = Sha256::new();
    // v2: the spend kind is part of the key. Under v1 the template was found by
    // `(asset, operation_class)` alone, so a class published for in-pool
    // transfers was equally a licence to leave the pool — the spender picked the
    // class, and nothing compared it to what the spend did.
    hasher.update(b"ace:vc:allowed-attribute-gate:v2:");
    hasher.update(asset);
    hasher.update([spend_kind]);
    hasher.update(operation_class.to_le_bytes());
    hasher.finalize().into()
}

pub fn set_allowed_attribute_gate(
    state: &mut StateTree,
    asset: [u8; 32],
    spend_kind: u8,
    operation_class: u32,
    gate: [u8; 32],
) {
    ensure_registry_account(state);
    let owner = vc_issuer_registry_authority_id();
    state.set_storage(
        &owner,
        allowed_attribute_gate_slot(&asset, spend_kind, operation_class),
        gate,
    );
}

/// Template for `(asset, spend kind, operation class)`.
///
/// Zero is reject-closed, which is what makes the kind binding work: a spend
/// claiming a class its kind has no template for finds nothing and is refused,
/// rather than falling through to a template meant for the other kind.
pub fn allowed_attribute_gate(
    state: &impl StorageView,
    asset: &[u8; 32],
    spend_kind: u8,
    operation_class: u32,
) -> [u8; 32] {
    state.get_storage(
        &vc_issuer_registry_authority_id(),
        &allowed_attribute_gate_slot(asset, spend_kind, operation_class),
    )
}

/// Storage slot for a Poseidon VC attestation leaf.
fn vc_attestation_leaf_slot(leaf: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"ace:vc:attestation-leaf:v1:");
    hasher.update(leaf);
    hasher.finalize().into()
}

fn vc_attestation_issuer_slot(leaf: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"ace:vc:attestation-issuer:v1:");
    hasher.update(leaf);
    hasher.finalize().into()
}

/// Permanent tombstone for a revoked leaf.
///
/// The issuer signature that authorizes a registration binds only the leaf and
/// its expiry, and `VcRegisterAttestation` is deliberately not founder-gated —
/// so that signature is a bearer token any observer can resubmit. Without a
/// tombstone, revocation would last exactly until someone replays the original
/// registration. Re-issuing after a revoke means a new leaf (a new policy epoch
/// or attribute gate), which is the rotation path operators already have.
fn vc_attestation_revoked_slot(leaf: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"ace:vc:attestation-revoked:v1:");
    hasher.update(leaf);
    hasher.finalize().into()
}

/// Whether `leaf` was revoked and may never be registered again.
pub fn is_vc_attestation_revoked(state: &impl StorageView, leaf: &[u8; 32]) -> bool {
    state.get_storage(
        &vc_issuer_registry_authority_id(),
        &vc_attestation_revoked_slot(leaf),
    )[0] == 1
}

/// Whether `issuer_pubkey` has an active trust-anchor record, ignoring its
/// validity window.
///
/// Registration uses this rather than [`is_trusted_issuer`]: the window is a
/// statement about when a credential may be *spent*, and only the spend path
/// knows the block slot. Judging the window at registration time with a
/// placeholder slot silently inverted it in both directions — a window that had
/// not opened blocked registration forever, and one that had closed never
/// stopped it.
pub fn is_registered_issuer(state: &impl StorageView, issuer_pubkey: &[u8; 32]) -> bool {
    get_trusted_issuer(state, issuer_pubkey).is_some_and(|rec| rec.active)
}

/// Signing message for issuer registration of a VC attestation leaf.
///
/// `SHA-256("ace:vc:attestation-reg:v3" || chain_id_le || leaf || issuer_pubkey || valid_until_slot_le)` under the
/// 2026-11-21 rules, and `SHA-256("ace:vc:attestation-reg:v2" || leaf || issuer_pubkey || valid_until_slot_le)`
/// before them. v2 named no chain, so a registration signed for one chain registered on every chain trusting the
/// same issuer.
///
/// The issuer pubkey is bound into the transcript (v2) so the signature names
/// which trust anchor is being asserted, not only which leaf. Spend-time leaf
/// identity stays Poseidon over policy fields alone — that is what the AIR
/// already constrains — while registration refuses later writers for the same
/// leaf (first-writer-wins).
pub fn vc_attestation_registration_message(
    domain: &ace_runtime::types::attestation::Domain,
    leaf: &[u8; 32],
    issuer_pubkey: &[u8; 32],
    valid_until_slot: u64,
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    if ace_runtime::config::rules_2026_11_21_active(domain) {
        hasher.update(b"ace:vc:attestation-reg:v3");
        hasher.update(domain.chain_id.to_le_bytes());
    } else {
        hasher.update(b"ace:vc:attestation-reg:v2");
    }
    hasher.update(leaf);
    hasher.update(issuer_pubkey);
    hasher.update(valid_until_slot.to_le_bytes());
    hasher.finalize().into()
}

/// Issuer pubkey recorded for an active attestation leaf, if any.
pub fn vc_attestation_issuer(state: &impl StorageView, leaf: &[u8; 32]) -> Option<[u8; 32]> {
    let owner = vc_issuer_registry_authority_id();
    let raw = state.get_storage(&owner, &vc_attestation_leaf_slot(leaf));
    if raw[0] != 1 {
        return None;
    }
    let issuer = state.get_storage(&owner, &vc_attestation_issuer_slot(leaf));
    if issuer == [0u8; 32] {
        return None;
    }
    Some(issuer)
}

/// Compute the Poseidon attestation leaf for a VC-gated spend's public inputs.
pub fn compute_vc_attestation_leaf(
    policy_pseudonym: [u8; 32],
    attribute_gate: [u8; 32],
    policy_epoch: u64,
    operation_class: u32,
) -> [u8; 32] {
    ace_private_note::vc_attestation_leaf(
        policy_pseudonym,
        attribute_gate,
        policy_epoch,
        operation_class,
    )
}

/// Register a VC attestation leaf after the caller verified the issuer signature.
///
/// `valid_until_slot = 0` means no expiry. Both this expiry and the issuer's own
/// validity window are enforced at *spend* time by
/// [`vc_attestation_valid_at`], which is the only place that knows the block
/// slot. A leaf that was revoked can never be registered again.
///
/// First-writer-wins: once a leaf is active, later registrations for the same
/// leaf are refused (including from other trusted issuers). Re-submitting the
/// exact same `(issuer, valid_until_slot)` is idempotent so clients can retry
/// safely. Changing expiry, or claiming the leaf under a different issuer,
/// requires a founder revoke and a *new* leaf — the Poseidon leaf does not
/// commit to the issuer (the spend AIR cannot), so storage ownership is what
/// binds the trust anchor.
pub fn register_vc_attestation(
    state: &mut StateTree,
    leaf: [u8; 32],
    issuer_pubkey: [u8; 32],
    valid_until_slot: u64,
) -> Result<(), EngineError> {
    if leaf == [0u8; 32] {
        return Err(EngineError::InvalidPayload(
            "VC attestation leaf must be non-zero".into(),
        ));
    }
    if is_vc_attestation_revoked(state, &leaf) {
        return Err(EngineError::InvalidPayload(
            "VC attestation leaf was revoked and cannot be re-registered".into(),
        ));
    }
    if !vc_open_for_test() && !is_registered_issuer(state, &issuer_pubkey) {
        return Err(EngineError::InvalidPayload(
            "VC attestation issuer is not a registered trusted issuer".into(),
        ));
    }
    ensure_registry_account(state);
    let owner = vc_issuer_registry_authority_id();
    let existing = state.get_storage(&owner, &vc_attestation_leaf_slot(&leaf));
    if existing[0] == 1 {
        let existing_until = u64::from_le_bytes(existing[1..9].try_into().unwrap_or([0u8; 8]));
        let existing_issuer = state.get_storage(&owner, &vc_attestation_issuer_slot(&leaf));
        if existing_issuer == issuer_pubkey && existing_until == valid_until_slot {
            // Exact replay of the first write: treat as success so retries do
            // not look like conflicts.
            return Ok(());
        }
        return Err(EngineError::InvalidPayload(
            "VC attestation leaf is already registered (first-writer-wins; \
             revoke and issue a new leaf to rotate issuer or expiry)"
                .into(),
        ));
    }
    let mut value = [0u8; 32];
    value[0] = 1; // active
    value[1..9].copy_from_slice(&valid_until_slot.to_le_bytes());
    state.set_storage(&owner, vc_attestation_leaf_slot(&leaf), value);
    state.set_storage(&owner, vc_attestation_issuer_slot(&leaf), issuer_pubkey);
    Ok(())
}

/// Whether `leaf` authorizes a spend at `at_slot`.
///
/// Three things must hold, and all three need the block slot:
///
/// 1. the leaf is registered and not revoked;
/// 2. its own expiry has not passed (`valid_until_slot == 0` means no expiry);
/// 3. the issuer that signed it is *still* trusted at `at_slot`.
///
/// (3) is what makes revoking a trust anchor take effect immediately: the
/// issuer is checked here, at spend time, not only when the leaf was
/// registered. `at_slot` must be a real block slot — there is deliberately no
/// "unknown slot" escape, because skipping the comparison is indistinguishable
/// from having no expiry at all.
pub fn vc_attestation_valid_at(state: &impl StorageView, leaf: &[u8; 32], at_slot: u64) -> bool {
    if *leaf == [0u8; 32] || is_vc_attestation_revoked(state, leaf) {
        return false;
    }
    let owner = vc_issuer_registry_authority_id();
    let raw = state.get_storage(&owner, &vc_attestation_leaf_slot(leaf));
    if raw[0] != 1 {
        return false;
    }
    let valid_until = u64::from_le_bytes(raw[1..9].try_into().unwrap_or([0u8; 8]));
    if valid_until != 0 && at_slot > valid_until {
        return false;
    }
    let issuer = state.get_storage(&owner, &vc_attestation_issuer_slot(leaf));
    if vc_open_for_test() {
        return issuer != [0u8; 32];
    }
    is_trusted_issuer(state, &issuer, at_slot)
}

/// Clear a previously registered attestation leaf (founder-gated at executor).
///
/// Writes a permanent tombstone as well as clearing the record, so a replay of
/// the issuer's registration signature cannot reinstate the leaf.
pub fn revoke_vc_attestation(state: &mut StateTree, leaf: [u8; 32]) -> Result<(), EngineError> {
    if leaf == [0u8; 32] {
        return Err(EngineError::InvalidPayload(
            "VC attestation leaf must be non-zero".into(),
        ));
    }
    ensure_registry_account(state);
    let owner = vc_issuer_registry_authority_id();
    state.set_storage(&owner, vc_attestation_leaf_slot(&leaf), [0u8; 32]);
    state.set_storage(&owner, vc_attestation_issuer_slot(&leaf), [0u8; 32]);
    let mut tombstone = [0u8; 32];
    tombstone[0] = 1;
    state.set_storage(&owner, vc_attestation_revoked_slot(&leaf), tombstone);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn issuer_application_apply_approve_reject() {
        let mut state = StateTree::new();
        let applicant = [0xAAu8; 32];
        let pk = [0x55u8; 32];
        apply_issuer_application(&mut state, applicant, pk, b"").unwrap();
        let app = get_issuer_application(&state, &pk).unwrap();
        assert_eq!(app.status, IssuerApplicationStatus::Pending);
        assert_eq!(app.applicant, applicant);
        assert_eq!(list_issuer_applications(&state, 0, 10).0.len(), 1);

        approve_issuer_application(&mut state, pk, 0, 0).unwrap();
        assert!(is_registered_issuer(&state, &pk));
        assert_eq!(
            get_issuer_application(&state, &pk).unwrap().status,
            IssuerApplicationStatus::Approved
        );

        let pk2 = [0x66u8; 32];
        apply_issuer_application(&mut state, applicant, pk2, b"").unwrap();
        reject_issuer_application(&mut state, pk2).unwrap();
        assert_eq!(
            get_issuer_application(&state, &pk2).unwrap().status,
            IssuerApplicationStatus::Rejected
        );
        // Re-apply after reject is allowed.
        apply_issuer_application(&mut state, applicant, pk2, b"").unwrap();
        assert_eq!(
            get_issuer_application(&state, &pk2).unwrap().status,
            IssuerApplicationStatus::Pending
        );
    }

    #[test]
    fn issuer_application_list_reads_only_the_requested_page() {
        let mut state = StateTree::new();
        for b in 1..=5u8 {
            apply_issuer_application(&mut state, [0xAAu8; 32], [b; 32], b"").unwrap();
        }
        let (page, total) = list_issuer_applications(&state, 1, 2);
        assert_eq!(total, 5);
        let keys: Vec<[u8; 32]> = page.iter().map(|a| a.issuer_pubkey).collect();
        assert_eq!(keys, vec![[2u8; 32], [3u8; 32]]);
        let (tail, _) = list_issuer_applications(&state, 4, u64::MAX);
        assert_eq!(tail.len(), 1);
        assert!(list_issuer_applications(&state, 5, 2).0.is_empty());
    }

    #[test]
    fn issuer_application_profile_round_trips_and_shrinks_on_reapply() {
        let mut state = StateTree::new();
        let applicant = [0xAAu8; 32];
        let pk = [0x77u8; 32];
        let long = br#"{"type":"bank","name":"Example Bank of Testing","domain":"bank.example","branch":"Main Street 1"}"#;
        apply_issuer_application(&mut state, applicant, pk, long).unwrap();
        assert_eq!(get_issuer_application(&state, &pk).unwrap().profile, long.to_vec());

        reject_issuer_application(&mut state, pk).unwrap();
        let short = br#"{"type":"school"}"#;
        apply_issuer_application(&mut state, applicant, pk, short).unwrap();
        assert_eq!(get_issuer_application(&state, &pk).unwrap().profile, short.to_vec());

        // A legacy empty application writes no profile slots at all.
        let untouched = [0x7Au8; 32];
        apply_issuer_application(&mut state, applicant, untouched, b"").unwrap();
        assert_eq!(
            state.get_storage(&vc_issuer_registry_authority_id(), &app_profile_slot(&untouched, 0)),
            [0u8; 32]
        );

        let too_long = vec![b'a'; MAX_ISSUER_PROFILE_LEN + 1];
        assert!(apply_issuer_application(&mut state, applicant, [0x78u8; 32], &too_long).is_err());
        assert!(apply_issuer_application(&mut state, applicant, [0x79u8; 32], &[0xFF, 0xFE]).is_err());
    }

    #[test]
    fn register_and_query_trusted_issuer() {
        let mut state = StateTree::new();
        let pk = [0x11u8; 32];
        register_trusted_issuer(&mut state, pk, 10, 0).unwrap();
        assert!(!is_trusted_issuer(&state, &pk, 9));
        assert!(is_trusted_issuer(&state, &pk, 10));
        assert!(is_trusted_issuer(&state, &pk, 10_000));
        assert_eq!(list_trusted_issuers(&state), vec![pk]);
        register_trusted_issuer(&mut state, pk, 10, 0).unwrap();
        assert_eq!(trusted_issuer_index_len(&state), 1);
        revoke_trusted_issuer(&mut state, pk).unwrap();
        assert!(!is_trusted_issuer(&state, &pk, 10_000));
        assert_eq!(list_trusted_issuers(&state), vec![pk]);
    }

    #[test]
    fn issuer_set_root_roundtrip() {
        let mut state = StateTree::new();
        assert!(trusted_issuer_set_root(&state).is_none());
        set_trusted_issuer_set_root(&mut state, [0xABu8; 32]);
        assert_eq!(trusted_issuer_set_root(&state), Some([0xABu8; 32]));
    }

    #[test]
    fn asset_gate_requirement_roundtrip() {
        let mut state = StateTree::new();
        let asset = [0xACu8; 32];
        assert!(!asset_requires_vc_gate(&state, &asset));
        set_asset_requires_vc_gate(&mut state, asset, true);
        assert!(asset_requires_vc_gate(&state, &asset));
        set_allowed_attribute_gate(&mut state, asset, 0, 1, [0x42u8; 32]);
        assert_eq!(allowed_attribute_gate(&state, &asset, 0, 1), [0x42u8; 32]);
        // The kind is part of the key, so the same class under the other kind
        // reads as unpublished — which is reject-closed at the gate.
        assert_eq!(allowed_attribute_gate(&state, &asset, 1, 1), [0u8; 32]);
    }

    #[test]
    fn vc_attestation_leaf_roundtrip() {
        let mut state = StateTree::new();
        let issuer = [0x55u8; 32];
        register_trusted_issuer(&mut state, issuer, 0, 0).unwrap();
        let leaf = compute_vc_attestation_leaf([1u8; 32], [2u8; 32], 7, 1);
        assert!(!vc_attestation_valid_at(&state, &leaf, 1));
        register_vc_attestation(&mut state, leaf, issuer, 0).unwrap();
        assert!(vc_attestation_valid_at(&state, &leaf, 1));
        revoke_vc_attestation(&mut state, leaf).unwrap();
        assert!(!vc_attestation_valid_at(&state, &leaf, 1));
    }

    /// The issuer signature that authorizes a registration binds leaf, issuer,
    /// and expiry, and the op is not founder-gated, so it is still replayable by
    /// anyone holding that signature. Revocation therefore has to be permanent
    /// for that exact leaf.
    #[test]
    fn revoked_leaf_cannot_be_reinstated_by_replaying_the_registration() {
        let mut state = StateTree::new();
        let issuer = [0x55u8; 32];
        register_trusted_issuer(&mut state, issuer, 0, 0).unwrap();
        let leaf = compute_vc_attestation_leaf([1u8; 32], [2u8; 32], 7, 1);
        register_vc_attestation(&mut state, leaf, issuer, 0).unwrap();
        revoke_vc_attestation(&mut state, leaf).unwrap();

        let replay = register_vc_attestation(&mut state, leaf, issuer, 0);
        assert!(
            replay.is_err(),
            "a revoked leaf must not be re-registerable"
        );
        assert!(is_vc_attestation_revoked(&state, &leaf));
        assert!(!vc_attestation_valid_at(&state, &leaf, 1));
    }

    /// Expiry and the issuer's own window are both judged at the spend slot.
    #[test]
    fn attestation_expiry_and_issuer_window_are_enforced_at_the_spend_slot() {
        let mut state = StateTree::new();
        let issuer = [0x56u8; 32];
        register_trusted_issuer(&mut state, issuer, 0, 0).unwrap();
        let leaf = compute_vc_attestation_leaf([3u8; 32], [4u8; 32], 7, 1);
        register_vc_attestation(&mut state, leaf, issuer, 50).unwrap();

        assert!(
            vc_attestation_valid_at(&state, &leaf, 50),
            "valid up to expiry"
        );
        assert!(
            !vc_attestation_valid_at(&state, &leaf, 51),
            "an expired attestation must not authorize a spend"
        );

        // Revoking the trust anchor invalidates leaves it already signed.
        let leaf2 = compute_vc_attestation_leaf([5u8; 32], [6u8; 32], 7, 1);
        register_vc_attestation(&mut state, leaf2, issuer, 0).unwrap();
        assert!(vc_attestation_valid_at(&state, &leaf2, 10));
        revoke_trusted_issuer(&mut state, issuer).unwrap();
        assert!(
            !vc_attestation_valid_at(&state, &leaf2, 10),
            "revoking an issuer must disable the leaves it signed"
        );
    }

    /// An issuer whose window has not opened yet must still be able to register
    /// — the window is a statement about spending, enforced at the spend slot.
    #[test]
    fn issuer_with_a_future_window_can_register_but_not_yet_authorize() {
        let mut state = StateTree::new();
        let issuer = [0x57u8; 32];
        register_trusted_issuer(&mut state, issuer, 10, 0).unwrap();
        let leaf = compute_vc_attestation_leaf([7u8; 32], [8u8; 32], 7, 1);
        register_vc_attestation(&mut state, leaf, issuer, 0)
            .expect("registration must not judge the issuer's spend-time window");
        assert!(
            !vc_attestation_valid_at(&state, &leaf, 9),
            "window not open yet"
        );
        assert!(vc_attestation_valid_at(&state, &leaf, 10), "window open");
    }

    /// Two trusted issuers must not be able to fight over the same leaf: the
    /// first registration binds the issuer in storage, and later writers are
    /// refused. Exact retries by the first writer stay idempotent.
    #[test]
    fn first_writer_wins_and_binds_the_issuer_for_a_leaf() {
        let mut state = StateTree::new();
        let first = [0x61u8; 32];
        let second = [0x62u8; 32];
        register_trusted_issuer(&mut state, first, 0, 0).unwrap();
        register_trusted_issuer(&mut state, second, 0, 0).unwrap();
        let leaf = compute_vc_attestation_leaf([9u8; 32], [0xAAu8; 32], 7, 1);

        register_vc_attestation(&mut state, leaf, first, 100).unwrap();
        assert_eq!(vc_attestation_issuer(&state, &leaf), Some(first));

        // Idempotent retry by the first writer.
        register_vc_attestation(&mut state, leaf, first, 100)
            .expect("exact retry of the first write must succeed");

        // Same issuer trying to change expiry: refused.
        let shorten = register_vc_attestation(&mut state, leaf, first, 1);
        assert!(
            shorten.is_err(),
            "first writer must not silently rewrite expiry"
        );

        // Another trusted issuer trying to claim / shorten the leaf: refused.
        let steal = register_vc_attestation(&mut state, leaf, second, 1);
        assert!(
            steal.is_err(),
            "a second trusted issuer must not overwrite the first writer"
        );
        assert_eq!(
            vc_attestation_issuer(&state, &leaf),
            Some(first),
            "issuer binding in storage must survive the overwrite attempt"
        );
        assert!(
            vc_attestation_valid_at(&state, &leaf, 100),
            "original expiry must still govern spends"
        );
        assert!(
            !vc_attestation_valid_at(&state, &leaf, 101),
            "stolen shorter expiry must not have taken effect"
        );
    }

    #[test]
    fn registration_message_binds_issuer_pubkey() {
        let domain = ace_runtime::types::attestation::Domain::new(122_776, 1);
        let leaf = [0x11u8; 32];
        let a = vc_attestation_registration_message(&domain, &leaf, &[0xAAu8; 32], 7);
        let b = vc_attestation_registration_message(&domain, &leaf, &[0xBBu8; 32], 7);
        let c = vc_attestation_registration_message(&domain, &leaf, &[0xAAu8; 32], 8);
        assert_ne!(a, b, "different issuers must produce different transcripts");
        assert_ne!(
            a, c,
            "different expiries must produce different transcripts"
        );
        assert_eq!(
            a,
            vc_attestation_registration_message(&domain, &leaf, &[0xAAu8; 32], 7)
        );
    }

    /// Under the 2026-11-21 rules the registration names its chain, so it does
    /// not register on another chain trusting the same issuer.
    #[test]
    fn registration_message_binds_the_chain() {
        use ace_runtime::types::attestation::Domain;
        let leaf = [0x11u8; 32];
        let on = |chain_id| vc_attestation_registration_message(&Domain::new(chain_id, 1), &leaf, &[0xAA; 32], 7);
        assert_ne!(on(122_776), on(1));
    }
}
