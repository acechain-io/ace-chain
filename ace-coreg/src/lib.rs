//! # Collaborative Registration (ace-chain internal, no external storage)
//!
//! Turns a user's first wallet registration into a complete, verifiable
//! receiving profile in a single flow, using only ace-chain primitives:
//!
//! - [`ace_identity`] — ACE-GF identity root, multi-chain address derivation,
//!   Ed25519 authorization signing.
//! - [`ace_vadar`] — recovery discovery registry. The sealed recovery artifact
//!   is stored inline in the VA-DAR record (`cid = [0; 32]`); no Arweave/IPFS.
//!   VA-DAR is a per-node registry, not consensus state: the first write is
//!   accepted only by the RPC node the user registers with, and gossip never
//!   creates a record on a node that lacks it. Recovery through it works on
//!   nodes that saw the registration (or restored an operator snapshot); the
//!   mnemonic remains the only backup that does not depend on a node.
//! - [`ace_hfi_pay`] — on-chain recipient registry binding the human identifier
//!   to the wallet for routed/claimable payments.
//!
//! One [`CollaborativeRegistrar::register`] call:
//!
//! 1. requires identifier verification (caller-supplied OTP/magic-link result);
//! 2. derives the full supported address set from the ACE-GF wallet;
//! 3. builds a signed [`ReceiveProfile`] (domain-separated, sequenced);
//! 4. seals an encrypted recovery artifact inline into VA-DAR;
//! 5. binds the identifier in the HFI recipient registry;
//! 6. stores the public profile commitment for later resolution.
//!
//! [`CollaborativeRegistrar::resolve`] routes a payment to one of the wallet's
//! addresses according to [`ReceivePolicy`], or falls back to a lazy claim when
//! the recipient is unregistered or the asset is unsupported.
//!
//! Sensitive material (full address set, recovery artifact) is only ever stored
//! **encrypted**; the public profile commitment never exposes the cross-chain
//! address graph.

use std::collections::HashMap;

use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use ace_hfi_pay::registry::offchain_registration_message;
use ace_hfi_pay::{RecipientRegistry, RegisteredRecipient};
use ace_identity::LoadedIdentity;
use ace_runtime::crypto::sig_algo::{verify_signature, TaggedPubkey, TaggedSignature};
use ace_vadar::registry::{artifact_commitment, wasm_authorization_message};
use ace_vadar::VadarRegistry;

/// Domain separator for the collaborative-registration profile signature.
/// Keeps profile signatures from being replayed as HFI/VA-DAR/login/tx auth.
const PROFILE_DOMAIN: &[u8] = b"acegf:collaborative-registration:v1";
/// Current receive-profile schema version.
pub const PROFILE_VERSION: u32 = 1;

type HmacSha256 = Hmac<Sha256>;

// ─────────────────────────────────────────────────────────────────────────────
// Asset families and routing policy
// ─────────────────────────────────────────────────────────────────────────────

/// Coarse asset/route families. Only families that map to an address the
/// ACE-GF wallet actually derives are routable; everything else is `Unknown`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AssetFamily {
    AceNative,
    Evm,
    Solana,
    Bitcoin,
    Cosmos,
    Polkadot,
    Tron,
    Unknown,
}

impl AssetFamily {
    fn tag(self) -> u8 {
        match self {
            AssetFamily::AceNative => 0,
            AssetFamily::Evm => 1,
            AssetFamily::Solana => 2,
            AssetFamily::Bitcoin => 3,
            AssetFamily::Cosmos => 4,
            AssetFamily::Polkadot => 5,
            AssetFamily::Tron => 6,
            AssetFamily::Unknown => 255,
        }
    }

    /// All concrete (non-`Unknown`) families, in canonical order.
    pub const ROUTABLE: [AssetFamily; 7] = [
        AssetFamily::AceNative,
        AssetFamily::Evm,
        AssetFamily::Solana,
        AssetFamily::Bitcoin,
        AssetFamily::Cosmos,
        AssetFamily::Polkadot,
        AssetFamily::Tron,
    ];
}

/// How a payment to a route should be handled.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RouteMode {
    /// Route directly to the configured address.
    Auto,
    /// Create a claimable payment; recipient must claim.
    Claim,
    /// Require explicit manual handling by the recipient.
    Manual,
}

impl RouteMode {
    fn tag(self) -> u8 {
        match self {
            RouteMode::Auto => 0,
            RouteMode::Claim => 1,
            RouteMode::Manual => 2,
        }
    }
}

/// One routing rule for an asset family.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Route {
    pub asset_family: AssetFamily,
    pub mode: RouteMode,
    pub enabled: bool,
}

/// The recipient's routing policy across asset families.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReceivePolicy {
    pub routes: Vec<Route>,
}

impl ReceivePolicy {
    /// Conservative default policy (doc §5.3): ACE-native, EVM and Solana
    /// auto-route; Bitcoin/Cosmos/Polkadot fall back to claim by default
    /// because of privacy / UTXO / chain-specific considerations.
    pub fn conservative_default() -> Self {
        let routes = AssetFamily::ROUTABLE
            .iter()
            .map(|&f| {
                let mode = match f {
                    AssetFamily::AceNative
                    | AssetFamily::Evm
                    | AssetFamily::Solana
                    | AssetFamily::Tron => RouteMode::Auto,
                    AssetFamily::Bitcoin | AssetFamily::Cosmos | AssetFamily::Polkadot => {
                        RouteMode::Claim
                    }
                    AssetFamily::Unknown => RouteMode::Claim,
                };
                Route {
                    asset_family: f,
                    mode,
                    enabled: true,
                }
            })
            .collect();
        Self { routes }
    }

    fn route_for(&self, family: AssetFamily) -> Option<&Route> {
        self.routes.iter().find(|r| r.asset_family == family)
    }

    /// Deterministic policy digest, bound into the profile signature so the
    /// registry/frontend cannot downgrade a route after the wallet signed.
    fn hash(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"ace-coreg:policy:v1");
        // Canonical order: iterate ROUTABLE, not the (possibly reordered) vec.
        for &family in AssetFamily::ROUTABLE.iter() {
            match self.route_for(family) {
                Some(r) => {
                    h.update([family.tag(), r.mode.tag(), u8::from(r.enabled)]);
                }
                None => h.update([family.tag(), 0xFE, 0]),
            }
        }
        h.finalize().into()
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Address set
// ─────────────────────────────────────────────────────────────────────────────

/// The wallet's supported receiving addresses. Mirrors exactly the set the
/// ACE-GF `WalletPublicView` exposes (note: no Tron address is derived).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReceiveAddresses {
    pub ace_native: String,
    pub evm: String,
    pub solana: String,
    pub bitcoin: String,
    pub cosmos: String,
    pub polkadot: String,
    pub tron: String,
}

impl ReceiveAddresses {
    fn from_wallet(w: &ace_identity::WalletPublicView) -> Self {
        Self {
            ace_native: w.xaddress.clone(),
            evm: w.evm_address.clone(),
            solana: w.solana_address.clone(),
            bitcoin: w.bitcoin_address.clone(),
            cosmos: w.cosmos_address.clone(),
            polkadot: w.polkadot_address.clone(),
            tron: w.tron_address.clone(),
        }
    }

    fn address_for(&self, family: AssetFamily) -> Option<&str> {
        let a = match family {
            AssetFamily::AceNative => &self.ace_native,
            AssetFamily::Evm => &self.evm,
            AssetFamily::Solana => &self.solana,
            AssetFamily::Bitcoin => &self.bitcoin,
            AssetFamily::Cosmos => &self.cosmos,
            AssetFamily::Polkadot => &self.polkadot,
            AssetFamily::Tron => &self.tron,
            AssetFamily::Unknown => return None,
        };
        if a.is_empty() {
            None
        } else {
            Some(a.as_str())
        }
    }

    /// Digest over the full address set, bound into the profile signature so
    /// no party can substitute a receiving address after signing.
    fn hash(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"ace-coreg:addrs:v1");
        for a in [
            &self.ace_native,
            &self.evm,
            &self.solana,
            &self.bitcoin,
            &self.cosmos,
            &self.polkadot,
            &self.tron,
        ] {
            h.update((a.len() as u32).to_le_bytes());
            h.update(a.as_bytes());
        }
        h.finalize().into()
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Receive profile
// ─────────────────────────────────────────────────────────────────────────────

/// A signed statement of how payments to a human identifier route to a wallet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReceiveProfile {
    pub version: u32,
    /// `SHA-256(domain || normalized_identifier_hash || xid)`.
    pub profile_id: [u8; 32],
    pub chain_id: u32,

    /// Normalized identifier (e.g. lowercased email). Stored in the profile but
    /// the on-chain commitment only exposes its hash.
    pub identifier: String,
    /// `SHA-256(normalized_identifier)`.
    pub identifier_hash: [u8; 32],

    /// ACE-GF wallet fingerprint used by the HFI registry.
    pub xid: [u8; 32],
    /// Chain identity commitment (`idcom`) from [`ace_identity`].
    pub identity_commitment: [u8; 32],
    /// Ed25519 authorization public key that signed this profile.
    pub owner_pubkey: [u8; 32],
    /// X25519 public key (Base64) for encrypting payloads to the recipient.
    pub x25519: String,
    /// ML-KEM-768 encapsulation key (Base64) for post-quantum encryption.
    pub xkem: String,

    pub addresses: ReceiveAddresses,
    pub policy: ReceivePolicy,

    /// VA-DAR inline-artifact commitment (`SHA-256(sealed_artifact)`).
    pub vadar_commitment: [u8; 32],

    /// Monotonic sequence number; higher replaces lower.
    pub sequence: u64,
    /// Issuing slot.
    pub issued_at: u64,
    /// Optional expiry slot (`0` = no expiry).
    pub expires_at: u64,

    /// Ed25519 signature (64 bytes) over [`ReceiveProfile::signing_message`].
    pub profile_signature: Vec<u8>,
}

impl ReceiveProfile {
    /// The exact bytes the wallet signs. Binds every field that, if mutated,
    /// would let a registry/frontend reroute, downgrade, or replay the profile.
    fn signing_message(&self) -> Vec<u8> {
        let mut m = Vec::with_capacity(PROFILE_DOMAIN.len() + 8 * 32);
        m.extend_from_slice(PROFILE_DOMAIN);
        m.extend_from_slice(&self.chain_id.to_le_bytes());
        m.extend_from_slice(&self.version.to_le_bytes());
        m.extend_from_slice(&self.profile_id);
        m.extend_from_slice(&self.identifier_hash);
        m.extend_from_slice(&self.xid);
        m.extend_from_slice(&self.identity_commitment);
        m.extend_from_slice(&self.owner_pubkey);
        for key in [&self.x25519, &self.xkem] {
            m.extend_from_slice(&(key.len() as u32).to_le_bytes());
            m.extend_from_slice(key.as_bytes());
        }
        m.extend_from_slice(&self.addresses.hash());
        m.extend_from_slice(&self.policy.hash());
        m.extend_from_slice(&self.vadar_commitment);
        m.extend_from_slice(&self.sequence.to_le_bytes());
        m.extend_from_slice(&self.issued_at.to_le_bytes());
        m.extend_from_slice(&self.expires_at.to_le_bytes());
        m
    }

    /// Recompute the signing message and verify the Ed25519 profile signature.
    /// Returns `false` after any address, key, identifier or policy substitution.
    pub fn verify(&self) -> bool {
        // The signature covers `identifier_hash`; the stored identifier must be its preimage.
        if sha256(self.identifier.as_bytes()) != self.identifier_hash {
            return false;
        }
        let sig_bytes: [u8; 64] = match self.profile_signature.as_slice().try_into() {
            Ok(s) => s,
            Err(_) => return false,
        };
        let pubkey = TaggedPubkey::ed25519(self.owner_pubkey);
        let sig = TaggedSignature::ed25519(sig_bytes);
        verify_signature(&pubkey, &self.signing_message(), &sig)
    }

    /// Public commitment to the profile (safe to publish / anchor on-chain).
    /// Does not expose the cross-chain address graph.
    pub fn commitment(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"ace-coreg:profile-commitment:v1");
        h.update(self.signing_message());
        h.update(&self.profile_signature);
        h.finalize().into()
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Registration result / resolution
// ─────────────────────────────────────────────────────────────────────────────

/// Outcome of a successful registration.
#[derive(Debug, Clone)]
pub struct RegistrationReceipt {
    pub profile: ReceiveProfile,
    pub profile_commitment: [u8; 32],
    pub discovery_id: [u8; 32],
    pub recipient: RegisteredRecipient,
}

/// Result of resolving an identifier + asset family to a route.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Resolution {
    /// Route directly to `target_address`.
    Auto {
        asset_family: AssetFamily,
        target_address: String,
    },
    /// Registered, but this asset must be claimed (unsupported/conservative).
    Claim { asset_family: AssetFamily },
    /// Registered, but this asset requires manual handling.
    Manual { asset_family: AssetFamily },
    /// No profile for this identifier — fall back to lazy claim onboarding.
    LazyClaim,
    /// A profile exists but is invalid (bad signature, expired). Do not route.
    Rejected { reason: &'static str },
}

#[derive(Debug, thiserror::Error)]
pub enum CoregError {
    #[error("identifier not verified")]
    IdentifierNotVerified,
    #[error("stale profile: sequence {got} <= existing {existing}")]
    StaleProfile { got: u64, existing: u64 },
    #[error("recovery artifact encryption failed: {0}")]
    Encryption(String),
    #[error("HFI registry error: {0}")]
    Hfi(String),
    #[error("VA-DAR registry error: {0}")]
    Vadar(String),
}

// ─────────────────────────────────────────────────────────────────────────────
// Registrar
// ─────────────────────────────────────────────────────────────────────────────

/// In-memory stand-in for the collaborative-registration state. In a node the
/// HFI recipient registry is consensus state and the VA-DAR registry is the
/// node's own discovery registry (both support RocksDB persistence); the
/// `profiles` map is the public profile-commitment table.
pub struct CollaborativeRegistrar {
    recipients: RecipientRegistry,
    vadar: VadarRegistry,
    /// identifier_hash → active receive profile (public commitment table).
    profiles: HashMap<[u8; 32], ReceiveProfile>,
}

impl Default for CollaborativeRegistrar {
    fn default() -> Self {
        Self::new()
    }
}

impl CollaborativeRegistrar {
    pub fn new() -> Self {
        Self {
            recipients: RecipientRegistry::new(),
            vadar: VadarRegistry::new(),
            profiles: HashMap::new(),
        }
    }

    /// One-shot collaborative registration. See module docs for the flow.
    ///
    /// * `identity` — the unlocked ACE-GF wallet/identity.
    /// * `identifier` — raw human identifier (e.g. email); normalized internally.
    /// * `identifier_verified` — result of OTP/magic-link verification.
    /// * `discovery_secret` — recovery secret (e.g. derived from the wallet
    ///   passphrase) keying the VA-DAR `DiscoveryID`. Never stored on-chain.
    /// * `recovery_plaintext` — the recovery package to seal inline (kept
    ///   encrypted; the chain only ever sees ciphertext).
    /// * `sequence` — monotonic profile sequence (1 for first registration).
    /// * `slot` — current chain slot.
    pub fn register(
        &mut self,
        identity: &LoadedIdentity,
        identifier: &str,
        identifier_verified: bool,
        discovery_secret: &[u8],
        recovery_plaintext: &[u8],
        sequence: u64,
        slot: u64,
    ) -> Result<RegistrationReceipt, CoregError> {
        if !identifier_verified {
            return Err(CoregError::IdentifierNotVerified);
        }

        let normalized = normalize_identifier(identifier);
        let identifier_hash = sha256(normalized.as_bytes());

        // Replay/stale guard against any already-active profile.
        if let Some(existing) = self.profiles.get(&identifier_hash) {
            if sequence <= existing.sequence {
                return Err(CoregError::StaleProfile {
                    got: sequence,
                    existing: existing.sequence,
                });
            }
        }

        let auth_pubkey = identity.auth_pubkey();
        let xid = derive_xid(&auth_pubkey);
        let identity_commitment = identity.chain_identity().idcom;
        let claim_binding_handle = derive_claim_binding_handle(&auth_pubkey, discovery_secret);
        let addresses = ReceiveAddresses::from_wallet(identity.wallet());

        // 1. Seal the recovery artifact, encrypted to the wallet's own x25519,
        //    and store it inline in the VA-DAR record (cid = all-zeros).
        let sealed = identity
            .encrypt_for_recipient(identity.x25519(), recovery_plaintext)
            .map_err(|e| CoregError::Encryption(e.to_string()))?;
        let sealed_bytes =
            serde_json::to_vec(&sealed).map_err(|e| CoregError::Encryption(e.to_string()))?;
        let vadar_commitment = artifact_commitment(&sealed_bytes);
        let cid = [0u8; 32];

        // 2. Build and sign the receive profile.
        let profile_id = {
            let mut h = Sha256::new();
            h.update(PROFILE_DOMAIN);
            h.update(identifier_hash);
            h.update(xid);
            h.finalize().into()
        };
        let mut profile = ReceiveProfile {
            version: PROFILE_VERSION,
            profile_id,
            chain_id: identity.chain_id(),
            identifier: normalized.clone(),
            identifier_hash,
            xid,
            identity_commitment,
            owner_pubkey: auth_pubkey,
            x25519: identity.x25519().to_string(),
            xkem: identity.wallet().xkem.clone(),
            addresses,
            policy: ReceivePolicy::conservative_default(),
            vadar_commitment,
            sequence,
            issued_at: slot,
            expires_at: 0,
            profile_signature: Vec::new(),
        };
        profile.profile_signature = identity
            .sign_identity_message(&profile.signing_message())
            .to_vec();

        // 3. Seal the inline recovery record in VA-DAR. First time → register
        //    (binds owner key); subsequent registrations for the same identifier
        //    → monotonic update signed by the bound owner key.
        let discovery_id = derive_discovery_id(&normalized, discovery_secret);
        // A tombstoned record is re-registered, but its signature continues
        // the old version line so an earlier registration cannot be replayed.
        match self.vadar.lookup(&discovery_id).map(|r| (r.version, r.tombstoned)) {
            None => {
                let msg = wasm_authorization_message(&discovery_id, &cid, 1, &vadar_commitment);
                let sig = TaggedSignature::ed25519(identity.sign_identity_message(&msg));
                self.vadar
                    .register(
                        discovery_id,
                        cid,
                        vadar_commitment,
                        TaggedPubkey::ed25519(auth_pubkey),
                        &sig,
                        Some(sealed_bytes),
                        slot,
                    )
                    .map_err(|e| CoregError::Vadar(e.to_string()))?;
            }
            Some((current_version, tombstoned)) => {
                let new_version = current_version
                    .checked_add(1)
                    .ok_or_else(|| CoregError::Vadar("version overflow".into()))?;
                let msg =
                    wasm_authorization_message(&discovery_id, &cid, new_version, &vadar_commitment);
                let sig = TaggedSignature::ed25519(identity.sign_identity_message(&msg));
                if tombstoned {
                    self.vadar.register(
                        discovery_id,
                        cid,
                        vadar_commitment,
                        TaggedPubkey::ed25519(auth_pubkey),
                        &sig,
                        Some(sealed_bytes),
                        slot,
                    )
                } else {
                    self.vadar.update(
                        &discovery_id,
                        cid,
                        new_version,
                        vadar_commitment,
                        &sig,
                        Some(sealed_bytes),
                        slot,
                    )
                }
                .map_err(|e| CoregError::Vadar(e.to_string()))?;
            }
        }

        // 4. Bind the identifier in the HFI recipient registry.
        let hfi_msg = offchain_registration_message(
            &xid,
            normalized.as_bytes(),
            &identity_commitment,
            &claim_binding_handle,
            0,
        );
        let hfi_sig = TaggedSignature::ed25519(identity.sign_identity_message(&ace_runtime::crypto::generic_message(&hfi_msg)));
        let recipient = self
            .recipients
            .register(
                normalized.as_bytes(),
                xid,
                identity_commitment,
                claim_binding_handle,
                &TaggedPubkey::ed25519(auth_pubkey),
                &hfi_sig,
            )
            .map_err(|e| CoregError::Hfi(e.to_string()))?;

        // 5. Store the public profile commitment.
        let profile_commitment = profile.commitment();
        self.profiles.insert(identifier_hash, profile.clone());

        Ok(RegistrationReceipt {
            profile,
            profile_commitment,
            discovery_id,
            recipient,
        })
    }

    /// Resolve an identifier + asset family to a route per the signed profile.
    pub fn resolve(&self, identifier: &str, asset_family: AssetFamily, slot: u64) -> Resolution {
        let identifier_hash = sha256(normalize_identifier(identifier).as_bytes());
        let profile = match self.profiles.get(&identifier_hash) {
            Some(p) => p,
            None => return Resolution::LazyClaim,
        };

        // Never route against a tampered profile.
        if !profile.verify() {
            return Resolution::Rejected {
                reason: "invalid profile signature",
            };
        }
        if profile.expires_at != 0 && slot > profile.expires_at {
            return Resolution::Rejected {
                reason: "profile expired",
            };
        }

        let route = match profile.policy.route_for(asset_family) {
            Some(r) if r.enabled => r,
            _ => return Resolution::Claim { asset_family },
        };
        let address = match profile.addresses.address_for(asset_family) {
            Some(a) => a.to_string(),
            None => return Resolution::Claim { asset_family },
        };
        match route.mode {
            RouteMode::Auto => Resolution::Auto {
                asset_family,
                target_address: address,
            },
            RouteMode::Claim => Resolution::Claim { asset_family },
            RouteMode::Manual => Resolution::Manual { asset_family },
        }
    }

    /// Read-only access to a stored profile (e.g. for advanced UI / audit).
    pub fn profile(&self, identifier: &str) -> Option<&ReceiveProfile> {
        self.profiles
            .get(&sha256(normalize_identifier(identifier).as_bytes()))
    }

    pub fn is_registered(&self, identifier: &str) -> bool {
        self.profiles
            .contains_key(&sha256(normalize_identifier(identifier).as_bytes()))
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Helpers
// ─────────────────────────────────────────────────────────────────────────────

fn sha256(bytes: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(bytes);
    h.finalize().into()
}

/// Lowercase + trim, and strip `+tag` from email local-parts so parked
/// intents hash the same identifier the portal / RPC use.
pub fn normalize_identifier(identifier: &str) -> String {
    let trimmed = identifier.trim().to_lowercase();
    if let Some((local, domain)) = trimmed.split_once('@') {
        let local = local.split_once('+').map(|(base, _)| base).unwrap_or(local);
        format!("{local}@{domain}")
    } else {
        trimmed
    }
}

/// Demo XID derivation. A production wallet exposes `xid` directly from the
/// ACE-GF sealed seed; here we derive a deterministic 32-byte fingerprint from
/// the authorization key so the HFI binding is self-consistent.
fn derive_xid(auth_pubkey: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"ace-coreg:xid:v1");
    h.update(auth_pubkey);
    h.finalize().into()
}

/// Demo claim-binding handle `u_B`. High-sensitivity in production (derived from
/// the wallet revocation secret); here keyed by the recovery secret.
fn derive_claim_binding_handle(auth_pubkey: &[u8; 32], discovery_secret: &[u8]) -> [u8; 32] {
    let mut mac =
        HmacSha256::new_from_slice(discovery_secret).expect("HMAC accepts any key length");
    mac.update(b"ace-coreg:bind:v1");
    mac.update(auth_pubkey);
    mac.finalize().into_bytes().into()
}

/// VA-DAR `DiscoveryID = HMAC-SHA256(discovery_secret, normalized_identifier)`.
/// The chain only ever sees this keyed digest, never the raw identifier.
fn derive_discovery_id(normalized: &str, discovery_secret: &[u8]) -> [u8; 32] {
    let mut mac =
        HmacSha256::new_from_slice(discovery_secret).expect("HMAC accepts any key length");
    mac.update(b"ace-coreg:discovery:v1");
    mac.update(normalized.as_bytes());
    mac.finalize().into_bytes().into()
}
