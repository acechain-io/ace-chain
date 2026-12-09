//! Backend trait for pluggable proof systems.
//!
//! Each backend (Stwo Circle STARK) implements `ZkAceEngine`
//! to provide verification using its native field and proof system. Proving
//! takes the witness and lives in ace-gf.

use crate::errors::ZkAceError;
use crate::types::{PublicInputs, ReplayMode};

/// Core engine trait that every ZK-ACE backend must implement.
///
/// The trait operates on byte-based types so callers are decoupled from the
/// backend's internal field representation (M31).
pub trait ZkAceEngine {
    /// Verify a proof against the given public inputs.
    fn verify(
        proof: &[u8],
        public_inputs: &PublicInputs,
        mode: ReplayMode,
    ) -> Result<bool, ZkAceError>;

    /// Human-readable name of this backend (e.g., "stwo").
    fn name() -> &'static str;

    /// Verify a batch proof against N public input sets.
    ///
    /// When `pi_commitment` is `Some`, it must match the commitment returned by
    /// `prove_batch` for the same public inputs.
    ///
    /// Default implementation returns `Err` (not all backends support batching).
    fn verify_batch(
        _proof: &[u8],
        _public_inputs: &[PublicInputs],
        _modes: &[ReplayMode],
        _pi_commitment: Option<[u8; 32]>,
    ) -> Result<bool, ZkAceError> {
        Err(ZkAceError::VerificationFailed(
            "batch verification not supported by this backend".into(),
        ))
    }
}
