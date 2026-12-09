use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum VcError {
    #[error("invalid DID: {0}")]
    InvalidDid(String),
    #[error("invalid key material")]
    InvalidKey,
    #[error("invalid signature")]
    InvalidSignature,
    #[error("credential expired")]
    Expired,
    #[error("credential not yet valid")]
    NotYetValid,
    #[error("missing claim: {0}")]
    MissingClaim(String),
    #[error("claim commitment mismatch for {0}")]
    ClaimMismatch(String),
    #[error("selective disclosure proof invalid")]
    DisclosureInvalid,
    #[error("presentation challenge mismatch")]
    ChallengeMismatch,
    #[error("holder binding mismatch")]
    HolderMismatch,
    #[error("issuer mismatch")]
    IssuerMismatch,
    #[error("untrusted issuer: {0}")]
    UntrustedIssuer(String),
    #[error("serialization error: {0}")]
    Serialization(String),
    #[error("store error: {0}")]
    Store(String),
    #[error("shielded gate rejected: {0}")]
    ShieldedGate(String),
}

pub type VcResult<T> = Result<T, VcError>;
