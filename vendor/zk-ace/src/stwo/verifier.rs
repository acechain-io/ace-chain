use num_traits::Zero;
use stwo::core::channel::Blake2sChannel;
use stwo::core::fields::qm31::SecureField;
use stwo::core::pcs::CommitmentSchemeVerifier;
use stwo::core::vcs_lifted::blake2_merkle::Blake2sMerkleChannel;
use stwo_constraint_framework::{FrameworkComponent, TraceLocationAllocator};

use super::air::schedule::{LOG_TRACE_SIZE, NUM_MAIN_COLUMNS};
use super::air::zkace_air::ZkAceEval;
use super::preprocessed_commitment::expected_single_preprocessed_root;
use super::prover::{
    decode_proof, default_pcs_config, mix_statement, ZkAceProof, SINGLE_PROOF_PROFILE,
};
use super::types::{ReplayMode, ZkAcePublicInputs};
use crate::errors::ZkAceError;

/// Maximum proof size accepted before deserialization (prevents OOM from malicious inputs).
const MAX_PROOF_BYTES: usize = 4 * 1024 * 1024; // 4 MB

/// Verify a Circle STARK proof for a ZK-ACE authorization.
///
/// Deserialises the proof bytes and delegates to Stwo's verifier.
/// Returns `Ok(true)` when the proof is valid, or an error otherwise.
pub fn verify(
    proof_bytes: &ZkAceProof,
    public_inputs: &ZkAcePublicInputs,
    replay_mode: ReplayMode,
) -> Result<bool, ZkAceError> {
    if proof_bytes.len() > MAX_PROOF_BYTES {
        return Err(ZkAceError::VerificationFailed(format!(
            "proof too large: {} bytes (max {})",
            proof_bytes.len(),
            MAX_PROOF_BYTES
        )));
    }
    // Unwrap the envelope and deserialize the proof
    let proof = decode_proof(SINGLE_PROOF_PROFILE, proof_bytes)?;

    let config = default_pcs_config();

    // Reconstruct the component
    let eval = ZkAceEval::new(public_inputs.clone(), replay_mode);
    let mut location_allocator = TraceLocationAllocator::default();
    let component = FrameworkComponent::new(&mut location_allocator, eval, SecureField::zero());

    // Set up the verification channel
    let mut channel = Blake2sChannel::default();
    config.mix_into(&mut channel);
    mix_statement(&mut channel, public_inputs, replay_mode);

    // Pin the preprocessed trace Merkle root before accepting the proof commitment.
    let expected_preprocessed = expected_single_preprocessed_root(config);
    let supplied_preprocessed = *proof
        .commitments
        .first()
        .ok_or_else(|| ZkAceError::VerificationFailed("missing preprocessed commitment".into()))?;
    if supplied_preprocessed != expected_preprocessed {
        return Err(ZkAceError::VerificationFailed(
            "preprocessed trace commitment mismatch".into(),
        ));
    }

    // Set up the commitment scheme verifier
    let mut commitment_scheme = CommitmentSchemeVerifier::<Blake2sMerkleChannel>::new(config);

    let num_preprocessed_cols = super::air::preprocessed::generate_preprocessed_trace().len();
    let preprocessed_sizes: Vec<u32> = vec![LOG_TRACE_SIZE; num_preprocessed_cols];
    commitment_scheme.commit(supplied_preprocessed, &preprocessed_sizes, &mut channel);

    // Commit the main trace
    let trace_sizes: Vec<u32> = vec![LOG_TRACE_SIZE; NUM_MAIN_COLUMNS];
    commitment_scheme.commit(
        *proof
            .commitments
            .get(1)
            .ok_or_else(|| ZkAceError::VerificationFailed("missing trace commitment".into()))?,
        &trace_sizes,
        &mut channel,
    );

    // Verify the proof
    let components: Vec<&dyn stwo::core::air::Component> = vec![&component];
    super::verify_untrusted_stark(&components, &mut channel, &mut commitment_scheme, proof)?;

    Ok(true)
}
