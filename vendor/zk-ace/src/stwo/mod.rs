//! Stwo Circle STARK backend for ZK-ACE.
//!
//! Post-quantum secure: verification relies only on hash functions (Blake2s)
//! and the FRI protocol. No elliptic curve assumptions.

pub mod air;
pub mod batch;
pub mod hfipay_claim;
pub mod native;
pub mod preprocessed_commitment;
pub mod private_note;
pub mod prover;
pub mod serde_utils;
pub mod types;
pub mod verifier;

use stwo::core::fields::m31::M31;

use crate::errors::ZkAceError;
use crate::traits::ZkAceEngine;
use crate::types::{PublicInputs, ReplayMode};

use self::types as stwo_types;

/// Run stwo's verifier on an untrusted proof.
///
/// stwo's verifier indexes, zips and unwraps the proof's trees, columns and
/// queried values without checking them against the circuit, and asserts on
/// some values, so a malformed proof panics rather than failing. Every proof
/// reaching here comes from the network, so a panic is a rejection.
/// This relies on the workspace's default unwinding panic strategy.
pub(crate) fn verify_untrusted_stark(
    components: &[&dyn stwo::core::air::Component],
    channel: &mut stwo::core::channel::Blake2sChannel,
    commitment_scheme: &mut stwo::core::pcs::CommitmentSchemeVerifier<
        stwo::core::vcs_lifted::blake2_merkle::Blake2sMerkleChannel,
    >,
    proof: stwo::core::proof::StarkProof<stwo::core::vcs_lifted::blake2_merkle::Blake2sMerkleHasher>,
) -> Result<(), ZkAceError> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        stwo::core::verifier::verify::<stwo::core::vcs_lifted::blake2_merkle::Blake2sMerkleChannel>(
            components,
            channel,
            commitment_scheme,
            proof,
        )
    }))
    .map_err(|_| ZkAceError::VerificationFailed("malformed proof structure".into()))?
    .map_err(|e| ZkAceError::VerificationFailed(format!("{e}")))
}

/// Stwo Circle STARK backend.
pub struct StwoEngine;

impl StwoEngine {
    /// Convert core `PublicInputs` to Stwo-internal `ZkAcePublicInputs`.
    pub fn to_internal_pi(pi: &PublicInputs) -> Result<stwo_types::ZkAcePublicInputs, ZkAceError> {
        Ok(stwo_types::ZkAcePublicInputs {
            id_com: bytes32_to_hash8(&pi.id_com, "id_com")?,
            tx_hash: stwo_types::bytes_to_elements(&pi.tx_hash),
            domain: stwo_types::u64_to_domain_elements(pi.domain),
            target: bytes32_to_hash8(&pi.target, "target")?,
            rp_com: bytes32_to_hash8(&pi.rp_com, "rp_com")?,
        })
    }

    /// Convert Stwo-internal `ZkAcePublicInputs` to core `PublicInputs`.
    pub fn from_internal_pi(pi: &stwo_types::ZkAcePublicInputs) -> PublicInputs {
        PublicInputs {
            id_com: hash8_to_bytes32(&pi.id_com),
            tx_hash: stwo_types::bytes32_from_elements(&pi.tx_hash),
            domain: stwo_types::domain_elements_to_u64(&pi.domain),
            target: hash8_to_bytes32(&pi.target),
            rp_com: hash8_to_bytes32(&pi.rp_com),
        }
    }

    /// Convert core `ReplayMode` to Stwo-internal `ReplayMode`.
    pub fn to_internal_mode(mode: ReplayMode) -> stwo_types::ReplayMode {
        match mode {
            ReplayMode::NonceRegistry => stwo_types::ReplayMode::NonceRegistry,
            ReplayMode::NullifierSet => stwo_types::ReplayMode::NullifierSet,
        }
    }
}

impl ZkAceEngine for StwoEngine {

    fn verify(
        proof: &[u8],
        public_inputs: &PublicInputs,
        mode: ReplayMode,
    ) -> Result<bool, ZkAceError> {
        let pi = Self::to_internal_pi(public_inputs)?;
        let internal_mode = Self::to_internal_mode(mode);
        let proof_vec = proof.to_vec();
        verifier::verify(&proof_vec, &pi, internal_mode)
    }

    fn name() -> &'static str {
        "stwo"
    }

    fn verify_batch(
        proof: &[u8],
        public_inputs: &[crate::types::PublicInputs],
        modes: &[crate::types::ReplayMode],
        pi_commitment: Option<[u8; 32]>,
    ) -> Result<bool, ZkAceError> {
        let internal_pis: Vec<stwo_types::ZkAcePublicInputs> = public_inputs
            .iter()
            .map(Self::to_internal_pi)
            .collect::<Result<Vec<_>, ZkAceError>>()?;
        let internal_modes: Vec<stwo_types::ReplayMode> =
            modes.iter().map(|m| Self::to_internal_mode(*m)).collect();

        batch::verify_batch(
            proof,
            &internal_pis,
            &internal_modes,
            public_inputs.len(),
            pi_commitment,
        )
    }
}

/// Convert 32 bytes to canonical [M31; 8] hash elements.
fn bytes32_to_hash8(
    bytes: &[u8; 32],
    label: &str,
) -> Result<[M31; stwo_types::ELEMENTS_PER_HASH], ZkAceError> {
    stwo_types::try_bytes32_to_hash_elements(bytes).ok_or_else(|| {
        ZkAceError::InvalidInput(format!(
            "{label} is not canonically encoded as 8 M31 elements"
        ))
    })
}

/// Convert [M31; 8] to 32 bytes.
fn hash8_to_bytes32(elems: &[M31; stwo_types::ELEMENTS_PER_HASH]) -> [u8; 32] {
    stwo_types::elements_to_bytes(elems)
}

pub mod private_note_prover;

#[cfg(test)]
mod malformed_proof_tests {
    use num_traits::Zero;
    use stwo::core::fields::qm31::SecureField;
    use stwo::core::fri::{FriLayerProof, FriProof};
    use stwo::core::pcs::quotients::CommitmentSchemeProof;
    use stwo::core::pcs::TreeVec;
    use stwo::core::poly::line::LinePoly;
    use stwo::core::proof::StarkProof;
    use stwo::core::vcs_lifted::blake2_merkle::Blake2sMerkleHasher;
    use stwo::core::vcs_lifted::verifier::MerkleDecommitmentLifted;

    use super::StwoEngine;
    use crate::traits::ZkAceEngine;
    use crate::types::{PublicInputs, ReplayMode};

    /// A proof whose commitments match the circuit but whose sampled values are
    /// only the composition tree's, so stwo indexes past them.
    fn malformed_proof(root: <Blake2sMerkleHasher as stwo::core::vcs_lifted::merkle_hasher::MerkleHasherLifted>::Hash) -> StarkProof<Blake2sMerkleHasher> {
        let layer = || FriLayerProof::<Blake2sMerkleHasher> {
            fri_witness: vec![],
            decommitment: MerkleDecommitmentLifted { hash_witness: vec![] },
            commitment: root,
        };
        StarkProof::<Blake2sMerkleHasher>(CommitmentSchemeProof {
            config: super::prover::default_pcs_config(),
            commitments: TreeVec(vec![root, root, root]),
            sampled_values: TreeVec(vec![vec![vec![SecureField::zero()]; 8]]),
            decommitments: TreeVec(vec![]),
            queried_values: TreeVec(vec![]),
            proof_of_work: 0,
            fri_proof: FriProof {
                first_layer: layer(),
                inner_layers: vec![],
                last_layer_poly: LinePoly::new(vec![SecureField::zero()]),
            },
        })
    }

    /// A malformed authorization proof from the network is rejected; it used to
    /// panic inside stwo and stop the validator.
    #[test]
    fn malformed_proofs_are_rejected_without_panicking() {
        let config = super::prover::default_pcs_config();
        let pi = PublicInputs { id_com: [1; 32], tx_hash: [2; 32], domain: 7, target: [3; 32], rp_com: [4; 32] };

        let root = super::preprocessed_commitment::expected_single_preprocessed_root(config);
        let bytes = super::prover::encode_proof(
            super::prover::SINGLE_PROOF_PROFILE,
            &malformed_proof(root),
        )
        .unwrap();
        assert!(StwoEngine::verify(&bytes, &pi, ReplayMode::NonceRegistry).is_err());

        let ipi = StwoEngine::to_internal_pi(&pi).unwrap();
        let log = super::air::schedule::compute_batch_log_trace_size(1);
        let broot = super::preprocessed_commitment::expected_batch_preprocessed_root(config, log, 1, &[ipi.clone()]);
        let raw = super::prover::encode_proof(
            super::prover::BATCH_PROOF_PROFILE,
            &malformed_proof(broot),
        )
        .unwrap();
        let acbp = super::batch::encode_batch_proof(&raw, &[ipi], &[super::types::ReplayMode::NonceRegistry]);
        assert!(super::batch::verify_batch(&acbp, &[], &[], 0, None).is_err());
    }
}
