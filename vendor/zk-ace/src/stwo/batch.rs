//! Batch proving: single STARK proof covering an entire block of N transactions.
//!
//! Instead of N separate proofs + bundle concatenation (O(N) verification),
//! this module tiles N copies of the 264-row ZK-ACE permutation schedule into
//! a single trace and produces one proof — O(1) verification.
//!
//! ## Trace layout
//!
//! ```text
//! Row 0..263:          TX 0: 11 Poseidon2 permutations
//! Row 264..527:        TX 1: 11 Poseidon2 permutations
//! ...
//! Row (N-1)*264..N*264-1: TX N-1
//! Row N*264..2^k-1:    Padding
//! ```
//!
//! ## Public inputs
//!
//! Instead of N × 36 M31 elements, the batch proof binds a single **PI
//! commitment** — a Poseidon2 hash chain over all N public input sets.
//! The verifier recomputes this commitment from the block's transactions
//! and checks it matches.

use num_traits::Zero;
use sha2::{Digest, Sha256};
use stwo::core::channel::{Blake2sChannel, Channel};
use stwo::core::fields::qm31::SecureField;
use stwo::core::pcs::CommitmentSchemeVerifier;
use stwo::core::vcs_lifted::blake2_merkle::Blake2sMerkleChannel;
use stwo_constraint_framework::{FrameworkComponent, TraceLocationAllocator};

use super::air::schedule::{
    compute_batch_log_trace_size, NUM_BATCH_PREPROCESSED_COLUMNS, NUM_MAIN_COLUMNS,
};
use super::air::zkace_air::ZkAceBatchEval;
use super::preprocessed_commitment::expected_batch_preprocessed_root;
use super::prover::{decode_proof, default_pcs_config, BATCH_PROOF_PROFILE};
use super::types::{ReplayMode, ZkAcePublicInputs};
use crate::errors::ZkAceError;

/// Magic bytes identifying a batch proof (vs ACPS bundle).
pub const BATCH_PROOF_MAGIC: [u8; 4] = *b"ACBP"; // ACE Batch Proof

/// Serialized batch proof format:
/// ```text
/// ACBP (4 bytes magic)
/// version (1 byte) = 1
/// num_txs (4 bytes LE)
/// replay_mode (1 byte per tx, num_txs bytes)
/// pi_data (36 * 4 = 144 bytes per tx, num_txs entries)
/// proof_len (4 bytes LE)
/// proof_bytes (proof_len bytes)
/// ```
pub fn encode_batch_proof(
    proof_bytes: &[u8],
    public_inputs: &[ZkAcePublicInputs],
    modes: &[ReplayMode],
) -> Vec<u8> {
    let num_txs = public_inputs.len() as u32;
    let mut out = Vec::new();
    out.extend_from_slice(&BATCH_PROOF_MAGIC);
    out.push(1); // version
    out.extend_from_slice(&num_txs.to_le_bytes());
    // Replay modes
    for mode in modes {
        out.push(match mode {
            ReplayMode::NonceRegistry => 0,
            ReplayMode::NullifierSet => 1,
        });
    }
    // Public inputs
    for pi in public_inputs {
        let serialized = super::serde_utils::serialize_public_inputs(pi);
        out.extend_from_slice(&serialized);
    }
    // Proof
    out.extend_from_slice(&(proof_bytes.len() as u32).to_le_bytes());
    out.extend_from_slice(proof_bytes);
    out
}

/// Maximum number of transactions in a single batch proof.
///
/// Limits memory allocation during decoding to prevent DoS attacks
/// with maliciously large `num_txs` values.
pub const MAX_BATCH_TXS: usize = 16_384;

/// Decode a serialized batch proof. Returns (proof_bytes, public_inputs, modes, num_txs).
///
/// Returns `None` on any of:
/// - Wrong magic or version
/// - `num_txs` exceeds `MAX_BATCH_TXS` or is zero
/// - Invalid replay mode byte (must be 0 or 1)
/// - Truncated or trailing data
pub fn decode_batch_proof(
    data: &[u8],
) -> Option<(Vec<u8>, Vec<ZkAcePublicInputs>, Vec<ReplayMode>, usize)> {
    if data.len() < 9 || data[0..4] != BATCH_PROOF_MAGIC || data[4] != 1 {
        return None;
    }
    let num_txs = u32::from_le_bytes(data[5..9].try_into().ok()?) as usize;
    if num_txs == 0 || num_txs > MAX_BATCH_TXS {
        return None;
    }
    let mut offset = 9;
    // Modes — reject any byte that is not 0 or 1
    if offset + num_txs > data.len() {
        return None;
    }
    let mut modes = Vec::with_capacity(num_txs);
    for &b in &data[offset..offset + num_txs] {
        match b {
            0 => modes.push(ReplayMode::NonceRegistry),
            1 => modes.push(ReplayMode::NullifierSet),
            _ => return None, // reject unknown replay mode
        }
    }
    offset += num_txs;
    // Public inputs
    let pi_bytes_per_tx = super::types::ZkAcePublicInputs::NUM_ELEMENTS * 4;
    let mut public_inputs = Vec::with_capacity(num_txs);
    for _ in 0..num_txs {
        if offset + pi_bytes_per_tx > data.len() {
            return None;
        }
        let pi =
            super::serde_utils::deserialize_public_inputs(&data[offset..offset + pi_bytes_per_tx])
                .ok()?;
        public_inputs.push(pi);
        offset += pi_bytes_per_tx;
    }
    // Proof
    if offset + 4 > data.len() {
        return None;
    }
    let proof_len = u32::from_le_bytes(data[offset..offset + 4].try_into().ok()?) as usize;
    offset += 4;
    if offset + proof_len > data.len() {
        return None;
    }
    let proof_bytes = data[offset..offset + proof_len].to_vec();
    offset += proof_len;
    // Reject trailing bytes
    if offset != data.len() {
        return None;
    }
    Some((proof_bytes, public_inputs, modes, num_txs))
}

/// Check if data starts with batch proof magic.
pub fn is_batch_proof(data: &[u8]) -> bool {
    data.len() >= 4 && data[0..4] == BATCH_PROOF_MAGIC
}

pub fn mix_batch_statement(
    channel: &mut Blake2sChannel,
    public_inputs: &[ZkAcePublicInputs],
    modes: &[ReplayMode],
) {
    let mut limbs = Vec::with_capacity(
        1 + public_inputs.len() * (ZkAcePublicInputs::NUM_ELEMENTS + 1),
    );
    limbs.push(public_inputs.len() as u32);
    for (public, mode) in public_inputs.iter().zip(modes) {
        limbs.extend(public.to_elements().into_iter().map(|value| value.0));
        limbs.push(match mode {
            ReplayMode::NonceRegistry => 0,
            ReplayMode::NullifierSet => 1,
        });
    }
    channel.mix_u32s(&limbs);
}

/// Compute the PI commitment for a batch of public inputs.
///
/// Uses SHA-256 hash chain (not Poseidon2) for simplicity — the commitment
/// is verified outside the circuit by the verifier recomputing it from the
/// block's transactions.
///
/// ```text
/// commitment = SHA-256("ZK-ACE-BATCH-PI-V1" || count_le || PI[0] || PI[1] || ... || PI[N-1])
/// ```
pub fn compute_batch_pi_commitment(public_inputs: &[ZkAcePublicInputs]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"ZK-ACE-BATCH-PI-V1");
    hasher.update((public_inputs.len() as u32).to_le_bytes());
    for pi in public_inputs {
        for elem in &pi.id_com {
            hasher.update(elem.0.to_le_bytes());
        }
        for elem in &pi.tx_hash {
            hasher.update(elem.0.to_le_bytes());
        }
        for elem in &pi.domain {
            hasher.update(elem.0.to_le_bytes());
        }
        for elem in &pi.target {
            hasher.update(elem.0.to_le_bytes());
        }
        for elem in &pi.rp_com {
            hasher.update(elem.0.to_le_bytes());
        }
    }
    let result = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&result);
    out
}

/// Verify a batch STARK proof.
///
/// Accepts either:
/// - Self-contained ACBP-encoded batch proof (extracts PIs internally)
/// - Raw STARK proof bytes with separate PIs and modes
///
/// When `pi_commitment` is `Some`, it must match the SHA-256 commitment recomputed
/// from the supplied (or ACBP-embedded) public inputs.
///
/// # Security note — `pi_commitment: None`
///
/// Passing `None` skips the PI-commitment binding check. The STARK proof still
/// cryptographically binds the trace to the public inputs embedded in the
/// preprocessed columns, so soundness is preserved. However, the caller loses the
/// ability to verify that the `all_pis` slice matches an externally published
/// commitment (e.g. a value stored on-chain). Consensus and on-chain verifiers
/// SHOULD pass `Some(commitment)` and reject proofs that omit it.
/// `None` is intended for development and testing only.
pub fn verify_batch(
    proof_bytes: &[u8],
    all_pis: &[ZkAcePublicInputs],
    all_modes: &[ReplayMode],
    num_txs: usize,
    pi_commitment: Option<[u8; 32]>,
) -> Result<bool, ZkAceError> {
    // If encoded as ACBP, decode and extract PIs
    let (raw_proof, pis, modes, n) = if is_batch_proof(proof_bytes) {
        let (raw, embedded_pis, embedded_modes, n) = decode_batch_proof(proof_bytes)
            .ok_or_else(|| ZkAceError::VerificationFailed("malformed ACBP batch proof".into()))?;
        // If the caller supplied explicit PIs, they must match what the proof embeds.
        // Silently ignoring caller-supplied PIs would let a proof carry arbitrary data
        // while the caller believes it is verifying their own inputs.
        if !all_pis.is_empty() && all_pis != embedded_pis.as_slice() {
            return Err(ZkAceError::VerificationFailed(
                "ACBP embedded public inputs do not match caller-supplied public inputs".into(),
            ));
        }
        if !all_modes.is_empty() && all_modes != embedded_modes.as_slice() {
            return Err(ZkAceError::VerificationFailed(
                "ACBP embedded replay modes do not match caller-supplied modes".into(),
            ));
        }
        (raw, embedded_pis, embedded_modes, n)
    } else {
        (
            proof_bytes.to_vec(),
            all_pis.to_vec(),
            all_modes.to_vec(),
            num_txs,
        )
    };

    if n == 0 || pis.len() != n || modes.len() != n {
        return Err(ZkAceError::VerificationFailed(
            "invalid batch params".into(),
        ));
    }

    let expected_pi_commitment = compute_batch_pi_commitment(&pis);
    if let Some(supplied) = pi_commitment {
        if supplied != expected_pi_commitment {
            return Err(ZkAceError::VerificationFailed(
                "batch PI commitment mismatch".into(),
            ));
        }
    }

    let log_trace_size = compute_batch_log_trace_size(n);

    const MAX_BATCH_PROOF_BYTES: usize = 64 * 1024 * 1024; // 64 MB
    if raw_proof.len() > MAX_BATCH_PROOF_BYTES {
        return Err(ZkAceError::VerificationFailed(format!(
            "batch proof too large: {} bytes (max {})",
            raw_proof.len(),
            MAX_BATCH_PROOF_BYTES
        )));
    }
    let proof = decode_proof(BATCH_PROOF_PROFILE, &raw_proof)?;

    let config = default_pcs_config();

    let eval = ZkAceBatchEval::new(pis.clone(), modes.clone(), n, log_trace_size);
    let mut location_allocator = TraceLocationAllocator::default();
    let component = FrameworkComponent::new(&mut location_allocator, eval, SecureField::zero());

    let mut channel = Blake2sChannel::default();
    config.mix_into(&mut channel);
    mix_batch_statement(&mut channel, &pis, &modes);
    let mut commitment_scheme = CommitmentSchemeVerifier::<Blake2sMerkleChannel>::new(config);

    let expected_preprocessed = expected_batch_preprocessed_root(config, log_trace_size, n, &pis);
    let supplied_preprocessed = *proof
        .commitments
        .first()
        .ok_or_else(|| ZkAceError::VerificationFailed("missing preprocessed commitment".into()))?;
    if supplied_preprocessed != expected_preprocessed {
        return Err(ZkAceError::VerificationFailed(
            "preprocessed trace commitment mismatch".into(),
        ));
    }

    // Commit preprocessed trace
    let preprocessed_sizes: Vec<u32> = vec![log_trace_size; NUM_BATCH_PREPROCESSED_COLUMNS];
    commitment_scheme.commit(supplied_preprocessed, &preprocessed_sizes, &mut channel);

    // Commit main trace
    let trace_sizes: Vec<u32> = vec![log_trace_size; NUM_MAIN_COLUMNS];
    commitment_scheme.commit(
        *proof
            .commitments
            .get(1)
            .ok_or_else(|| ZkAceError::VerificationFailed("missing trace commitment".into()))?,
        &trace_sizes,
        &mut channel,
    );

    // Verify
    let components: Vec<&dyn stwo::core::air::Component> = vec![&component];
    super::verify_untrusted_stark(&components, &mut channel, &mut commitment_scheme, proof)?;

    Ok(true)
}
