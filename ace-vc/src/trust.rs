//! Trusted VC issuer registry traits and helpers.
//!
//! On-chain production trust anchors live in `ace_engine::vc_issuer_registry`.
//! Wallets and verifiers consume the same allowlist shape here without
//! depending on engine state types.

use crate::did::AceDid;
use crate::error::{VcError, VcResult};

/// Read-only view of trusted issuer pubkeys (Ed25519 / `did:ace:v1:`).
pub trait TrustedIssuerRegistry {
    /// Whether `issuer_did` is trusted at `at_slot` (slot may be ignored by
    /// static allowlists).
    fn is_trusted(&self, issuer_did: &AceDid, at_slot: u64) -> bool;

    /// Optional Merkle / accumulator root for ZK membership proofs.
    fn issuer_set_root(&self) -> Option<[u8; 32]> {
        None
    }
}

/// Static allowlist used by demos and offline verification.
#[derive(Debug, Clone, Default)]
pub struct StaticTrustedIssuerRegistry {
    pub issuer_dids: Vec<AceDid>,
    pub issuer_set_root: Option<[u8; 32]>,
}

impl TrustedIssuerRegistry for StaticTrustedIssuerRegistry {
    fn is_trusted(&self, issuer_did: &AceDid, _at_slot: u64) -> bool {
        self.issuer_dids.iter().any(|d| d == issuer_did)
    }

    fn issuer_set_root(&self) -> Option<[u8; 32]> {
        self.issuer_set_root
    }
}

impl StaticTrustedIssuerRegistry {
    pub fn from_dids(issuer_dids: impl IntoIterator<Item = AceDid>) -> Self {
        Self {
            issuer_dids: issuer_dids.into_iter().collect(),
            issuer_set_root: None,
        }
    }
}

/// Require the credential issuer to appear in `registry`.
pub fn require_trusted_issuer(
    issuer_did: &AceDid,
    registry: &dyn TrustedIssuerRegistry,
    at_slot: u64,
) -> VcResult<()> {
    if registry.is_trusted(issuer_did, at_slot) {
        Ok(())
    } else {
        Err(VcError::UntrustedIssuer(issuer_did.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;

    #[test]
    fn static_registry_trusts_listed_issuers() {
        let sk = SigningKey::from_bytes(&[9u8; 32]);
        let did = AceDid::from_signing_key(&sk);
        let reg = StaticTrustedIssuerRegistry::from_dids([did.clone()]);
        assert!(reg.is_trusted(&did, 0));
        let other = AceDid::from_signing_key(&SigningKey::from_bytes(&[8u8; 32]));
        assert!(!reg.is_trusted(&other, 0));
    }
}
