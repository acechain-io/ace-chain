//! Recompute the Merkle root of the preprocessed trace exactly as the prover does.
//!
//! Verifiers must pin this root before accepting `proof.commitments[0]`; otherwise a
//! malicious prover could substitute arbitrary preprocessed columns.

use std::sync::OnceLock;

use stwo::core::channel::Blake2sChannel;
use stwo::core::fields::m31::M31;
use stwo::core::pcs::PcsConfig;
use stwo::core::poly::circle::CanonicCoset;
use stwo::core::vcs_lifted::blake2_merkle::{Blake2sMerkleChannel, Blake2sMerkleHasher};
use stwo::core::vcs_lifted::merkle_hasher::MerkleHasherLifted;
use stwo::prover::backend::simd::SimdBackend;
use stwo::prover::poly::circle::{CircleEvaluation, PolyOps};
use stwo::prover::poly::NaturalOrder;
use stwo::prover::CommitmentSchemeProver;

use super::air::preprocessed::{generate_batch_preprocessed_trace, generate_preprocessed_trace};
use super::air::schedule::{coset_order_to_circle_domain_order, LOG_TRACE_SIZE};
use super::types::ZkAcePublicInputs;

type PreprocessedRoot = <Blake2sMerkleHasher as MerkleHasherLifted>::Hash;

fn commit_preprocessed_columns(
    config: PcsConfig,
    log_trace_size: u32,
    preprocessed_columns: Vec<Vec<M31>>,
) -> PreprocessedRoot {
    let log_domain_size = log_trace_size + config.fri_config.log_blowup_factor;
    let twiddles =
        SimdBackend::precompute_twiddles(CanonicCoset::new(log_domain_size).half_coset());

    let mut commitment_scheme =
        CommitmentSchemeProver::<SimdBackend, Blake2sMerkleChannel>::new(config, &twiddles);
    let mut channel = Blake2sChannel::default();
    config.mix_into(&mut channel);

    let domain = CanonicCoset::new(log_trace_size).circle_domain();
    let preprocessed_evals: Vec<CircleEvaluation<SimdBackend, M31, _>> = preprocessed_columns
        .into_iter()
        .map(|col_data| {
            let cd_data = coset_order_to_circle_domain_order(&col_data);
            let eval: CircleEvaluation<SimdBackend, M31, NaturalOrder> =
                CircleEvaluation::new(domain, cd_data.into_iter().collect());
            eval.bit_reverse()
        })
        .collect();

    let mut preprocessed_builder = commitment_scheme.tree_builder();
    preprocessed_builder.extend_evals(preprocessed_evals);
    preprocessed_builder.commit(&mut channel);

    commitment_scheme.roots()[0]
}

/// Expected preprocessed Merkle root for single-tx mode.
///
/// Result is cached after the first call; subsequent calls return the stored value.
pub fn expected_single_preprocessed_root(config: PcsConfig) -> PreprocessedRoot {
    static CACHE: OnceLock<PreprocessedRoot> = OnceLock::new();
    *CACHE.get_or_init(|| {
        commit_preprocessed_columns(config, LOG_TRACE_SIZE, generate_preprocessed_trace())
    })
}

/// Expected preprocessed Merkle root for batch mode.
pub fn expected_batch_preprocessed_root(
    config: PcsConfig,
    log_trace_size: u32,
    num_txs: usize,
    all_pis: &[ZkAcePublicInputs],
) -> PreprocessedRoot {
    let columns = generate_batch_preprocessed_trace(log_trace_size, num_txs, all_pis);
    commit_preprocessed_columns(config, log_trace_size, columns)
}
