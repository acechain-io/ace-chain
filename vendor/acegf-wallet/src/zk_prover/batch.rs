//! ZK-ACE batch prover (moved from zk-ace `stwo::batch`).
//!
//! The batch proof format, its decoding and verification stay in
//! `zk_ace::stwo::batch`.

use num_traits::Zero;
use stwo::core::channel::Blake2sChannel;
use stwo::core::fields::m31::M31;
use stwo::core::fields::qm31::SecureField;
use stwo::core::poly::circle::CanonicCoset;
use stwo::core::vcs_lifted::blake2_merkle::Blake2sMerkleChannel;
use stwo::prover::backend::simd::SimdBackend;
use stwo::prover::poly::circle::{CircleEvaluation, PolyOps};
use stwo::prover::poly::NaturalOrder;
use stwo::prover::CommitmentSchemeProver;
use stwo_constraint_framework::{FrameworkComponent, TraceLocationAllocator};
use zk_ace::stwo::air::preprocessed::generate_batch_preprocessed_trace;
use zk_ace::stwo::air::schedule::{compute_batch_log_trace_size, coset_order_to_circle_domain_order};
use zk_ace::stwo::air::zkace_air::ZkAceBatchEval;
use zk_ace::stwo::batch::*;
use zk_ace::stwo::prover::default_pcs_config;
use zk_ace::stwo::types::{ReplayMode, ZkAcePublicInputs};
use zk_ace::ZkAceError;

use crate::zk_prover::commitment::validate_public_inputs;
use crate::zk_prover::trace::build_batch_trace;
use crate::zk_prover::types::ZkAceWitness;

/// A single entry for batch proving.
pub(crate) struct BatchEntry {
    pub(crate) witness: ZkAceWitness,
    pub(crate) public_inputs: ZkAcePublicInputs,
    pub(crate) replay_mode: ReplayMode,
}

/// Generate a single Circle STARK proof covering N transactions.
///
/// Returns `(proof_bytes, pi_commitment)`.
pub(crate) fn prove_batch(entries: &[BatchEntry]) -> Result<(Vec<u8>, [u8; 32]), ZkAceError> {
    if entries.is_empty() {
        return Err(ZkAceError::ProvingFailed(
            "cannot batch-prove zero entries".into(),
        ));
    }
    if entries.len() > MAX_BATCH_TXS {
        return Err(ZkAceError::ProvingFailed(format!(
            "batch size {} exceeds maximum {}",
            entries.len(),
            MAX_BATCH_TXS
        )));
    }

    // Reject mixed replay modes — the batch evaluator applies a single mode
    // to all tiles for perm 11/12 constraints.
    let first_mode = entries[0].replay_mode;
    if entries.iter().any(|e| e.replay_mode != first_mode) {
        return Err(ZkAceError::ProvingFailed(
            "batch proving requires all entries to use the same replay mode".into(),
        ));
    }

    let num_txs = entries.len();
    for entry in entries {
        validate_public_inputs(
            &entry.witness,
            &entry.public_inputs,
            &entry.public_inputs.tx_hash,
            &entry.public_inputs.domain,
            entry.replay_mode,
        )?;
    }

    let log_trace_size = compute_batch_log_trace_size(num_txs);
    let witnesses: Vec<_> = entries.iter().map(|e| &e.witness).collect();
    let pis: Vec<_> = entries.iter().map(|e| &e.public_inputs).collect();
    let modes: Vec<_> = entries.iter().map(|e| e.replay_mode).collect();
    let columns = build_batch_trace(&witnesses, &pis, &modes, log_trace_size)?;
    prove_batch_columns(entries, columns)
}

/// Prove a batch main trace for `entries`. `prove_batch` builds the trace from
/// the witnesses; tests pass tampered traces to check that the AIR rejects
/// them.
fn prove_batch_columns(
    entries: &[BatchEntry],
    columns: Vec<Vec<M31>>,
) -> Result<(Vec<u8>, [u8; 32]), ZkAceError> {
    let num_txs = entries.len();
    let log_trace_size = compute_batch_log_trace_size(num_txs);
    let all_pis: Vec<_> = entries.iter().map(|e| e.public_inputs.clone()).collect();

    // Compute PI commitment
    let pi_commitment = compute_batch_pi_commitment(&all_pis);

    let config = default_pcs_config();

    // Create the batch evaluator
    let eval = ZkAceBatchEval::new(
        all_pis.clone(),
        entries.iter().map(|e| e.replay_mode).collect(),
        num_txs,
        log_trace_size,
    );
    let mut location_allocator = TraceLocationAllocator::default();
    let component = FrameworkComponent::new(&mut location_allocator, eval, SecureField::zero());

    // Precompute twiddles
    let log_domain_size = log_trace_size + config.fri_config.log_blowup_factor;
    let twiddles =
        SimdBackend::precompute_twiddles(CanonicCoset::new(log_domain_size).half_coset());

    let mut commitment_scheme =
        CommitmentSchemeProver::<SimdBackend, Blake2sMerkleChannel>::new(config, &twiddles);
    let mut channel = Blake2sChannel::default();
    config.mix_into(&mut channel);
    let all_modes: Vec<_> = entries.iter().map(|entry| entry.replay_mode).collect();
    mix_batch_statement(&mut channel, &all_pis, &all_modes);

    // 1. Commit preprocessed trace (tiled selectors)
    let preprocessed_columns = generate_batch_preprocessed_trace(log_trace_size, num_txs, &all_pis);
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

    // 2. Commit main trace (all N tx traces tiled)
    let trace_evals: Vec<CircleEvaluation<SimdBackend, M31, _>> = columns
        .into_iter()
        .map(|col_data| {
            let cd_data = coset_order_to_circle_domain_order(&col_data);
            let eval: CircleEvaluation<SimdBackend, M31, NaturalOrder> =
                CircleEvaluation::new(domain, cd_data.into_iter().collect());
            eval.bit_reverse()
        })
        .collect();
    let mut tree_builder = commitment_scheme.tree_builder();
    tree_builder.extend_evals(trace_evals);
    tree_builder.commit(&mut channel);

    // 3. Generate proof
    let components: Vec<&dyn stwo::prover::ComponentProver<SimdBackend>> = vec![&component];
    let proof = stwo::prover::prove(&components, &mut channel, commitment_scheme)
        .map_err(|e| ZkAceError::ProvingFailed(format!("{e:?}")))?;

    let raw_proof =
        zk_ace::stwo::prover::encode_proof(zk_ace::stwo::prover::BATCH_PROOF_PROFILE, &proof)?;

    // Wrap in self-contained batch proof format (ACBP header + PIs + raw STARK proof)
    let all_pis: Vec<_> = entries.iter().map(|e| e.public_inputs.clone()).collect();
    let all_modes: Vec<_> = entries.iter().map(|e| e.replay_mode).collect();
    let encoded = encode_batch_proof(&raw_proof, &all_pis, &all_modes);

    Ok((encoded, pi_commitment))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::zk_prover::commitment::compute_public_inputs;
    use zk_ace::stwo::types::{DerivationContext, ELEMENTS_PER_BYTES32, ELEMENTS_PER_DOMAIN};

    fn make_entry(seed: u32) -> BatchEntry {
        let witness = ZkAceWitness {
            rev: [
                M31(seed),
                M31(seed + 1),
                M31(seed + 2),
                M31(seed + 3),
                M31(seed + 4),
                M31(seed + 5),
                M31(seed + 6),
                M31(seed + 7),
                M31(0),
            ],
            salt: [
                M31(seed + 100),
                M31(seed + 101),
                M31(seed + 102),
                M31(seed + 103),
                M31(seed + 104),
                M31(seed + 105),
                M31(seed + 106),
                M31(seed + 107),
                M31(0),
            ],
            ctx: DerivationContext {
                alg_id: M31(0),
                domain: M31(1),
                index: M31(0),
            },
            nonce: [M31(seed), M31(0), M31(0)],
        };
        let tx_hash: [M31; ELEMENTS_PER_BYTES32] = [
            M31(seed + 200),
            M31(seed + 201),
            M31(seed + 202),
            M31(seed + 203),
            M31(seed + 204),
            M31(seed + 205),
            M31(seed + 206),
            M31(seed + 207),
            M31(0),
        ];
        let domain: [M31; ELEMENTS_PER_DOMAIN] = [M31(1), M31(0), M31(0)];
        let public_inputs =
            compute_public_inputs(&witness, &tx_hash, &domain, ReplayMode::NullifierSet);
        BatchEntry {
            witness,
            public_inputs,
            replay_mode: ReplayMode::NullifierSet,
        }
    }

    #[test]
    fn an_overflow_bit_column_holding_a_non_bit_in_a_later_tile_is_unprovable() {
        // Tile 1 of three: the top bit column of REV's overflow limb holds 2
        // (its square 4) across the tile, so the limb 0x100 recomposes and
        // every row satisfies `square = bit * bit`; only `square = bit` on
        // the tile's first row rejects it. The control writes a real bit.
        use zk_ace::stwo::air::schedule::{BYTES32_OVERFLOW_BITS, ROWS_PER_TX};
        let top_bit = 64 + 9 + 9 + 3 + 3 + BYTES32_OVERFLOW_BITS - 1;
        let top_square = top_bit + BYTES32_OVERFLOW_BITS;
        for (top, limb) in [(1u32, 0x80u32), (2, 0x100)] {
            let mut entries = vec![make_entry(42), make_entry(99), make_entry(7)];
            entries[1].witness.rev[8] = M31(limb);
            entries[1].public_inputs = compute_public_inputs(
                &entries[1].witness,
                &entries[1].public_inputs.tx_hash,
                &entries[1].public_inputs.domain,
                ReplayMode::NullifierSet,
            );
            let witnesses: Vec<_> = entries.iter().map(|e| &e.witness).collect();
            let pis: Vec<_> = entries.iter().map(|e| &e.public_inputs).collect();
            let modes: Vec<_> = entries.iter().map(|e| e.replay_mode).collect();
            let log_size = compute_batch_log_trace_size(entries.len());
            let mut columns = build_batch_trace(&witnesses, &pis, &modes, log_size).unwrap();
            for row in ROWS_PER_TX..2 * ROWS_PER_TX {
                columns[top_bit][row] = M31(top);
                columns[top_square][row] = M31(top * top);
            }
            let result = prove_batch_columns(&entries, columns);
            if top == 1 {
                let (proof, commitment) = result.unwrap();
                let all_pis: Vec<_> = entries.iter().map(|e| e.public_inputs.clone()).collect();
                assert!(verify_batch(&proof, &all_pis, &modes, 3, Some(commitment)).unwrap());
            } else {
                match result {
                    Err(ZkAceError::ProvingFailed(message)) => {
                        assert!(message.contains("ConstraintsNotSatisfied"), "{message}")
                    }
                    other => panic!("a non-bit in tile 1 was not rejected by the AIR: {other:?}"),
                }
            }
        }
    }

    #[test]
    fn batch_prove_single_tx() {
        let entry = make_entry(42);
        let (proof, commitment) = prove_batch(&[entry]).unwrap();
        assert!(!proof.is_empty());
        assert_ne!(commitment, [0u8; 32]);
    }

    #[test]
    fn batch_prove_verify_roundtrip_2tx() {
        let entries = vec![make_entry(42), make_entry(99)];
        let all_pis: Vec<_> = entries.iter().map(|e| e.public_inputs.clone()).collect();
        let all_modes: Vec<_> = entries.iter().map(|e| e.replay_mode).collect();

        let (proof, commitment) = prove_batch(&entries).unwrap();
        let ok = verify_batch(&proof, &all_pis, &all_modes, 2, Some(commitment)).unwrap();
        assert!(ok);
        let ok_none = verify_batch(&proof, &all_pis, &all_modes, 2, None).unwrap();
        assert!(ok_none);
    }

    #[test]
    fn batch_pi_commitment_is_deterministic() {
        let entries = vec![make_entry(1), make_entry(2)];
        let pis: Vec<_> = entries.iter().map(|e| e.public_inputs.clone()).collect();
        let c1 = compute_batch_pi_commitment(&pis);
        let c2 = compute_batch_pi_commitment(&pis);
        assert_eq!(c1, c2);
    }

    #[test]
    fn batch_pi_commitment_differs_on_reorder() {
        let entries = vec![make_entry(1), make_entry(2)];
        let pis_a: Vec<_> = entries.iter().map(|e| e.public_inputs.clone()).collect();
        let pis_b: Vec<_> = entries
            .iter()
            .rev()
            .map(|e| e.public_inputs.clone())
            .collect();
        let c1 = compute_batch_pi_commitment(&pis_a);
        let c2 = compute_batch_pi_commitment(&pis_b);
        assert_ne!(c1, c2);
    }

    #[test]
    fn batch_pi_commitment_mismatch_rejected() {
        let entries = vec![make_entry(1), make_entry(2)];
        let all_pis: Vec<_> = entries.iter().map(|e| e.public_inputs.clone()).collect();
        let all_modes: Vec<_> = entries.iter().map(|e| e.replay_mode).collect();
        let (proof, _commitment) = prove_batch(&entries).unwrap();
        let result = verify_batch(&proof, &all_pis, &all_modes, 2, Some([0u8; 32]));
        assert!(result.is_err(), "wrong pi_commitment must be rejected");
    }

    #[test]
    fn batch_tampered_preprocessed_commitment_rejected() {
        let entries: Vec<_> = (0..2).map(|i| make_entry(i as u32 * 7 + 1)).collect();
        let (proof_bytes, _commitment) = prove_batch(&entries).unwrap();
        // Decode ACBP to get raw proof, tamper it, re-encode
        let (raw, pis, modes, n) = decode_batch_proof(&proof_bytes).unwrap();
        let idx = raw.len() / 3;
        let mut bad_raw = raw.clone();
        bad_raw[idx] ^= 0xFF;
        let bad_proof = encode_batch_proof(&bad_raw, &pis, &modes);
        let pi_commitment = compute_batch_pi_commitment(&pis);
        let all_pis: Vec<_> = pis.iter().collect();
        let result = verify_batch(&bad_proof, &[], &[], n, Some(pi_commitment));
        assert!(
            result.is_err(),
            "tampered batch proof bytes must be rejected"
        );
    }

    #[test]
    fn batch_prove_rejects_ctx_domain_mismatch() {
        let mut entry = make_entry(7);
        entry.witness.ctx.domain = M31(999);
        let err = prove_batch(&[entry]).unwrap_err();
        assert!(matches!(err, ZkAceError::InvalidInput(_)));
    }

    #[test]
    fn debug_batch_selectors() {
        use zk_ace::stwo::air::preprocessed::generate_batch_preprocessed_trace;
        use zk_ace::stwo::air::schedule::compute_batch_log_trace_size;

        let num_txs = 2;
        let log_size = compute_batch_log_trace_size(num_txs);
        let mut all_pis = Vec::new();
        for i in 0..num_txs {
            let entry = make_entry(i as u32);
            all_pis.push(entry.public_inputs);
        }
        let cols = generate_batch_preprocessed_trace(log_size, num_txs, &all_pis);
        let trace_len = 1usize << log_size;

        eprintln!(
            "log_size={log_size}, trace_len={trace_len}, cols={}",
            cols.len()
        );

        // Check around tile boundary
        for row in [
            400,
            401,
            402,
            403,
            404,
            405,
            803,
            804,
            805,
            806,
            807,
            trace_len - 2,
            trace_len - 1,
        ] {
            let is_full = cols[16][row].0;
            let is_partial = cols[17][row].0;
            let is_padding = cols[18][row].0;
            let init0 = cols[19][row].0;
            let out_rp = cols[34][row].0;
            let pad_start = cols[35][row].0;
            let tile_b = cols[36][row].0;
            let inter = cols[37][row].0;
            eprintln!(
                "row {row:>4}: full={is_full} part={is_partial} pad={is_padding} init0={init0} out_rp={out_rp} padst={pad_start} tile_b={tile_b} inter={inter}"
            );
        }

        // Also verify trace state at boundary
        let entries = vec![make_entry(42), make_entry(99)];
        let ws: Vec<_> = entries.iter().map(|e| &e.witness).collect();
        let pis: Vec<_> = entries.iter().map(|e| &e.public_inputs).collect();
        let modes: Vec<_> = entries.iter().map(|e| e.replay_mode).collect();
        let trace = crate::zk_prover::trace::build_batch_trace(&ws, &pis, &modes, log_size).unwrap();

        eprintln!("\nState at critical rows:");
        for row in [0, 402, 403, 404, 805, 806, 1022, 1023] {
            eprintln!(
                "row {row:>4}: state[0]={:>10} state[8]={:>10} w_rev[0]={:>4} w_salt[0]={:>4}",
                trace[0][row].0, trace[8][row].0, trace[64][row].0, trace[73][row].0
            );
        }
        // Check witness constancy within tiles
        for row in [0, 200, 402] {
            let same = trace[64][row] == trace[64][row + 1];
            eprintln!(
                "w_rev[0] row {row}->{}: {} -> {} (same={})",
                row + 1,
                trace[64][row].0,
                trace[64][row + 1].0,
                same
            );
        }
        // Check witness change at tile boundary
        eprintln!(
            "w_rev[0] row 402->403: {} -> {} (should differ)",
            trace[64][402].0, trace[64][403].0
        );
    }
}
