//! ZK-ACE prover witness types (moved from zk-ace).

use stwo::core::fields::m31::M31;
use zk_ace::stwo::types::{DerivationContext, ELEMENTS_PER_BYTES32, ELEMENTS_PER_DOMAIN};

/// Backend-agnostic witness (private inputs).
///
/// All 32-byte values are raw bytes; scalar values fit in u64.
/// The backend converts these into its native field representation.
#[derive(Clone)]
pub(crate) struct Witness {
    /// REV: 256-bit Root Entropy Value. Prover-only witness — never serialized
    /// into public inputs, proofs, RPC, or JS. See `.cursor/rules/ace-gf-rev-boundary.mdc`.
    pub(crate) rev: [u8; 32],
    /// Identity-specific commitment salt.
    pub(crate) salt: [u8; 32],
    /// Target cryptographic algorithm ID.
    pub(crate) alg_id: u64,
    /// Chain/application domain tag.
    pub(crate) domain: u64,
    /// Derivation index.
    pub(crate) index: u64,
    /// Replay-prevention nonce.
    pub(crate) nonce: u64,
}

/// Private witness for the ZK-ACE circuit.
/// REV and salt are 32-byte values represented as 9 M31 elements each (lossless).
/// Scalar values (alg_id, domain, index) fit in single elements.
/// Nonce is a u64 encoded as [M31; 3] (lossless, same as domain encoding).
#[derive(Clone)]
pub(crate) struct ZkAceWitness {
    pub(crate) rev: [M31; ELEMENTS_PER_BYTES32],
    pub(crate) salt: [M31; ELEMENTS_PER_BYTES32],
    pub(crate) ctx: DerivationContext,
    pub(crate) nonce: [M31; ELEMENTS_PER_DOMAIN],
}
