//! ACE Verifiable Credentials for embedded wallets.
//!
//! EUDI / eIDAS 2.0–oriented selective disclosure credentials bound to
//! `did:ace:v1:<pubkey>`, with a shielded-asset policy gate that never
//! places raw VCs or KYC attributes on chain.

pub mod claims;
pub mod credential;
pub mod did;
pub mod error;
pub mod jcs;
pub mod presentation;
pub mod shielded;
pub mod trust;
pub mod wallet;

pub use claims::{
    claim_root, commit_claim, seal_claims, verify_disclosures, ClaimCommitment, ClaimEntry,
    ClaimSalt, DisclosedClaim,
};
pub use credential::{
    eudi_pid_claims, issue_credential, verify_credential, verify_credential_trusted,
    verify_credential_with_issuer_key, CredentialSubject, DataIntegrityProof,
    IssuedCredentialBundle, VerifiableCredential, ACE_PID_TYPE, CRYPTOSUITE, EUDI_PID_TYPE,
    PROOF_TYPE, VC_CONTEXT,
};
pub use did::{AceDid, DID_METHOD_PREFIX};
pub use error::{VcError, VcResult};
pub use presentation::{present, verify_presentation, PresentationRequest, VerifiablePresentation};
pub use shielded::{
    attribute_gate_commitment, gate_from_presentation, gate_from_verified_presentation,
    gate_to_private_note_public_fields, verify_attribute_gate, verify_policy_pseudonym,
    PrivateNotePolicyPublicFields, ShieldedCredentialGate,
};
pub use trust::{require_trusted_issuer, StaticTrustedIssuerRegistry, TrustedIssuerRegistry};
pub use wallet::CredentialWallet;
