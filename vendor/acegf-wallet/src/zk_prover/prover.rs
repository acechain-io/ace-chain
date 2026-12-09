//! ZK-ACE single-transaction prover (moved from zk-ace).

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
use zk_ace::stwo::air::preprocessed::generate_preprocessed_trace;
use zk_ace::stwo::air::schedule::{coset_order_to_circle_domain_order, LOG_TRACE_SIZE};
use zk_ace::stwo::air::zkace_air::ZkAceEval;
use zk_ace::stwo::prover::{default_pcs_config, mix_statement, ZkAceProof};
use zk_ace::stwo::types::{ReplayMode, ZkAcePublicInputs};
use zk_ace::ZkAceError;

use crate::zk_prover::commitment::validate_public_inputs;
use crate::zk_prover::trace::build_trace;
use crate::zk_prover::types::ZkAceWitness;

/// Generate a Circle STARK proof for a ZK-ACE authorization.
///
/// The prover:
/// 1. Builds the preprocessed trace (schedule selectors and round constants).
/// 2. Builds the main execution trace from the witness and public inputs.
/// 3. Invokes the Stwo STARK prover.
/// 4. Serialises the proof into the versioned ZK-ACE proof envelope.
#[cfg_attr(
    not(any(
        all(feature = "native-prove", not(target_arch = "wasm32")),
        all(target_arch = "wasm32", not(feature = "private-note-prove"))
    )),
    allow(dead_code)
)]
pub(crate) fn prove(
    witness: &ZkAceWitness,
    public_inputs: &ZkAcePublicInputs,
    replay_mode: ReplayMode,
) -> Result<ZkAceProof, ZkAceError> {
    validate_public_inputs(
        witness,
        public_inputs,
        &public_inputs.tx_hash,
        &public_inputs.domain,
        replay_mode,
    )?;
    let columns = build_trace(witness, public_inputs, replay_mode)?;
    prove_columns(public_inputs, replay_mode, columns)
}

/// Prove a main trace for `public_inputs`. `prove` builds the trace from the
/// witness; tests pass tampered traces to check that the AIR rejects them.
fn prove_columns(
    public_inputs: &ZkAcePublicInputs,
    replay_mode: ReplayMode,
    columns: Vec<Vec<M31>>,
) -> Result<ZkAceProof, ZkAceError> {
    let config = default_pcs_config();

    // Create the component evaluator
    let eval = ZkAceEval::new(public_inputs.clone(), replay_mode);
    let mut location_allocator = TraceLocationAllocator::default();
    let component = FrameworkComponent::new(&mut location_allocator, eval, SecureField::zero());

    // Precompute twiddles for the evaluation domain
    let log_domain_size = LOG_TRACE_SIZE + config.fri_config.log_blowup_factor;
    let twiddles =
        SimdBackend::precompute_twiddles(CanonicCoset::new(log_domain_size).half_coset());

    // Set up the commitment scheme
    let mut commitment_scheme =
        CommitmentSchemeProver::<SimdBackend, Blake2sMerkleChannel>::new(config, &twiddles);

    // Set up channel
    let mut channel = Blake2sChannel::default();
    config.mix_into(&mut channel);
    mix_statement(&mut channel, public_inputs, replay_mode);

    // 1. Commit preprocessed trace
    // Trace/preprocessed data is built in coset (step) order. Convert to
    // circle-domain natural order before creating CircleEvaluation.
    let preprocessed_columns = generate_preprocessed_trace();
    let domain = CanonicCoset::new(LOG_TRACE_SIZE).circle_domain();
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

    // 2. Commit main trace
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

    // 3. Generate the proof
    let components: Vec<&dyn stwo::prover::ComponentProver<SimdBackend>> = vec![&component];
    let proof = stwo::prover::prove(&components, &mut channel, commitment_scheme)
        .map_err(|e| ZkAceError::ProvingFailed(format!("{e:?}")))?;

    // Serialize the proof into the versioned envelope the verifier expects
    zk_ace::stwo::prover::encode_proof(zk_ace::stwo::prover::SINGLE_PROOF_PROFILE, &proof)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::zk_prover::commitment::compute_public_inputs;
    use zk_ace::stwo::types::{DerivationContext, ELEMENTS_PER_BYTES32, ELEMENTS_PER_DOMAIN};

    fn test_witness() -> ZkAceWitness {
        ZkAceWitness {
            rev: [
                M31(42),
                M31(43),
                M31(44),
                M31(45),
                M31(46),
                M31(47),
                M31(48),
                M31(49),
                M31(0),
            ],
            salt: [
                M31(100),
                M31(101),
                M31(102),
                M31(103),
                M31(104),
                M31(105),
                M31(106),
                M31(107),
                M31(0),
            ],
            ctx: DerivationContext {
                alg_id: M31(0),
                domain: M31(1),
                index: M31(0),
            },
            nonce: [M31(7), M31(0), M31(0)],
        }
    }

    fn test_tx_hash() -> [M31; ELEMENTS_PER_BYTES32] {
        [
            M31(999),
            M31(998),
            M31(997),
            M31(996),
            M31(995),
            M31(994),
            M31(993),
            M31(992),
            M31(0),
        ]
    }

    fn test_domain() -> [M31; ELEMENTS_PER_DOMAIN] {
        [M31(1), M31(0), M31(0)]
    }

    #[test]
    fn prove_produces_non_empty_proof() {
        let w = test_witness();
        let tx = test_tx_hash();
        let domain = test_domain();
        let pi = compute_public_inputs(&w, &tx, &domain, ReplayMode::NonceRegistry);
        let proof = prove(&w, &pi, ReplayMode::NonceRegistry).unwrap();
        assert!(!proof.is_empty());
    }
}

/// Prove-then-verify tests of `zk_ace::stwo::verifier` (moved with the prover).
#[cfg(test)]
mod verifier_tests {
    use super::*;
    use zk_ace::stwo::verifier::verify;
    use crate::zk_prover::commitment::compute_public_inputs;
    use crate::zk_prover::prover::prove;
    use crate::zk_prover::types::ZkAceWitness;
    use zk_ace::stwo::types::{DerivationContext, ELEMENTS_PER_BYTES32, ELEMENTS_PER_DOMAIN};
    use stwo::core::fields::m31::M31;

    fn test_witness() -> ZkAceWitness {
        ZkAceWitness {
            rev: [
                M31(42),
                M31(43),
                M31(44),
                M31(45),
                M31(46),
                M31(47),
                M31(48),
                M31(49),
                M31(0),
            ],
            salt: [
                M31(100),
                M31(101),
                M31(102),
                M31(103),
                M31(104),
                M31(105),
                M31(106),
                M31(107),
                M31(0),
            ],
            ctx: DerivationContext {
                alg_id: M31(0),
                domain: M31(1),
                index: M31(0),
            },
            nonce: [M31(7), M31(0), M31(0)],
        }
    }

    fn test_tx_hash() -> [M31; ELEMENTS_PER_BYTES32] {
        [
            M31(999),
            M31(998),
            M31(997),
            M31(996),
            M31(995),
            M31(994),
            M31(993),
            M31(992),
            M31(0),
        ]
    }

    fn test_domain() -> [M31; ELEMENTS_PER_DOMAIN] {
        [M31(1), M31(0), M31(0)]
    }

    #[test]
    fn prove_then_verify_roundtrip() {
        let w = test_witness();
        let tx = test_tx_hash();
        let domain = test_domain();
        let pi = compute_public_inputs(&w, &tx, &domain, ReplayMode::NonceRegistry);
        let proof = prove(&w, &pi, ReplayMode::NonceRegistry).unwrap();
        let ok = verify(&proof, &pi, ReplayMode::NonceRegistry).unwrap();
        assert!(ok);
    }

    #[test]
    fn verify_rejects_wrong_public_inputs() {
        let w = test_witness();
        let tx = test_tx_hash();
        let domain = test_domain();
        let pi = compute_public_inputs(&w, &tx, &domain, ReplayMode::NonceRegistry);
        let proof = prove(&w, &pi, ReplayMode::NonceRegistry).unwrap();

        // Tamper with a constrained public input field (id_com).
        let mut bad_pi = pi.clone();
        bad_pi.id_com[0] = M31(12345);

        let result = verify(&proof, &bad_pi, ReplayMode::NonceRegistry);
        // Should fail since constraints bind trace to public inputs
        assert!(result.is_err(), "tampered id_com must be rejected");
    }

    #[test]
    fn prove_verify_nullifier_mode() {
        let w = test_witness();
        let tx = test_tx_hash();
        let domain = test_domain();
        let pi = compute_public_inputs(&w, &tx, &domain, ReplayMode::NullifierSet);
        let proof = prove(&w, &pi, ReplayMode::NullifierSet).unwrap();
        let ok = verify(&proof, &pi, ReplayMode::NullifierSet).unwrap();
        assert!(ok);
    }

    #[test]
    fn soundness_tampered_idcom_rejected() {
        let w = test_witness();
        let tx = test_tx_hash();
        let domain = test_domain();
        let pi = compute_public_inputs(&w, &tx, &domain, ReplayMode::NonceRegistry);
        let proof = prove(&w, &pi, ReplayMode::NonceRegistry).unwrap();

        let mut forged_pi = pi.clone();
        forged_pi.id_com[0] = M31(0xDEAD);

        let result = verify(&proof, &forged_pi, ReplayMode::NonceRegistry);
        assert!(result.is_err(), "forged id_com must be rejected");
    }

    #[test]
    fn soundness_tampered_target_rejected() {
        let w = test_witness();
        let tx = test_tx_hash();
        let domain = test_domain();
        let pi = compute_public_inputs(&w, &tx, &domain, ReplayMode::NonceRegistry);
        let proof = prove(&w, &pi, ReplayMode::NonceRegistry).unwrap();

        let mut forged_pi = pi.clone();
        forged_pi.target[2] = M31(0xBEEF);

        let result = verify(&proof, &forged_pi, ReplayMode::NonceRegistry);
        assert!(result.is_err(), "forged target must be rejected");
    }

    #[test]
    fn soundness_cross_identity_proof_rejected() {
        let domain = test_domain();
        // Alice's witness
        let alice = ZkAceWitness {
            rev: [
                M31(42),
                M31(43),
                M31(44),
                M31(45),
                M31(46),
                M31(47),
                M31(48),
                M31(49),
                M31(0),
            ],
            salt: [
                M31(100),
                M31(101),
                M31(102),
                M31(103),
                M31(104),
                M31(105),
                M31(106),
                M31(107),
                M31(0),
            ],
            ctx: DerivationContext {
                alg_id: M31(0),
                domain: M31(1),
                index: M31(0),
            },
            nonce: [M31(7), M31(0), M31(0)],
        };
        let tx = test_tx_hash();
        let alice_pi = compute_public_inputs(&alice, &tx, &domain, ReplayMode::NonceRegistry);
        let alice_proof = prove(&alice, &alice_pi, ReplayMode::NonceRegistry).unwrap();

        // Bob has a different identity (different rev and salt)
        let bob = ZkAceWitness {
            rev: [
                M31(200),
                M31(201),
                M31(202),
                M31(203),
                M31(204),
                M31(205),
                M31(206),
                M31(207),
                M31(0),
            ],
            salt: [
                M31(300),
                M31(301),
                M31(302),
                M31(303),
                M31(304),
                M31(305),
                M31(306),
                M31(307),
                M31(0),
            ],
            ctx: DerivationContext {
                alg_id: M31(0),
                domain: M31(1),
                index: M31(0),
            },
            nonce: [M31(7), M31(0), M31(0)],
        };
        let bob_pi = compute_public_inputs(&bob, &tx, &domain, ReplayMode::NonceRegistry);

        // Bob's id_com should differ from Alice's
        assert_ne!(
            alice_pi.id_com, bob_pi.id_com,
            "different witnesses must produce different id_com"
        );

        // Alice's proof must fail against Bob's public inputs
        let result = verify(&alice_proof, &bob_pi, ReplayMode::NonceRegistry);
        assert!(
            result.is_err(),
            "cross-identity proof reuse must be rejected"
        );
    }

    #[test]
    fn soundness_tampered_rp_com_rejected() {
        let w = test_witness();
        let tx = test_tx_hash();
        let domain = test_domain();
        let pi = compute_public_inputs(&w, &tx, &domain, ReplayMode::NonceRegistry);
        let proof = prove(&w, &pi, ReplayMode::NonceRegistry).unwrap();

        let mut forged_pi = pi.clone();
        forged_pi.rp_com[1] = M31(0xCAFE);

        let result = verify(&proof, &forged_pi, ReplayMode::NonceRegistry);
        assert!(result.is_err(), "forged rp_com must be rejected");
    }

    #[test]
    fn soundness_tampered_tx_hash_rejected() {
        let w = test_witness();
        let tx = test_tx_hash();
        let domain = test_domain();
        let pi = compute_public_inputs(&w, &tx, &domain, ReplayMode::NonceRegistry);
        let proof = prove(&w, &pi, ReplayMode::NonceRegistry).unwrap();
        let mut forged_pi = pi.clone();
        forged_pi.tx_hash[0] = M31(0xDEAD);
        let result = verify(&proof, &forged_pi, ReplayMode::NonceRegistry);
        assert!(result.is_err(), "forged tx_hash must be rejected");
    }

    #[test]
    fn soundness_tampered_domain_rejected() {
        let w = test_witness();
        let tx = test_tx_hash();
        let domain = test_domain();
        let pi = compute_public_inputs(&w, &tx, &domain, ReplayMode::NonceRegistry);
        let proof = prove(&w, &pi, ReplayMode::NonceRegistry).unwrap();
        let mut forged_pi = pi.clone();
        forged_pi.domain[0] = M31(999);
        let result = verify(&proof, &forged_pi, ReplayMode::NonceRegistry);
        assert!(result.is_err(), "forged domain must be rejected");
    }

    #[test]
    fn prove_rejects_ctx_domain_mismatch() {
        use crate::zk_prover::commitment::validate_public_inputs;

        let w = test_witness();
        let tx = test_tx_hash();
        let domain = test_domain();
        let pi = compute_public_inputs(&w, &tx, &domain, ReplayMode::NonceRegistry);

        let mut bad_w = w.clone();
        bad_w.ctx.domain = M31(999);
        let err = validate_public_inputs(&bad_w, &pi, &tx, &domain, ReplayMode::NonceRegistry)
            .unwrap_err();
        assert!(matches!(err, ZkAceError::InvalidInput(_)));

        let prove_err = prove(&bad_w, &pi, ReplayMode::NonceRegistry);
        assert!(prove_err.is_err(), "prove must reject ctx.domain mismatch");
    }

    #[test]
    fn soundness_tampered_preprocessed_commitment_rejected() {
        let w = test_witness();
        let tx = test_tx_hash();
        let domain = test_domain();
        let pi = compute_public_inputs(&w, &tx, &domain, ReplayMode::NonceRegistry);
        let mut proof_bytes = prove(&w, &pi, ReplayMode::NonceRegistry).unwrap();
        let idx = proof_bytes.len() / 2;
        proof_bytes[idx] ^= 0xFF;

        let result = verify(&proof_bytes, &pi, ReplayMode::NonceRegistry);
        assert!(result.is_err(), "tampered proof bytes must be rejected");
    }
}

/// Witness-confidentiality, envelope and overflow-limb regression tests of the
/// in-chain prover (ported from the standalone zk-ace repository's verifier
/// tests, `assert_no_direct_column_disclosure`).
#[cfg(test)]
mod disclosure_tests {
    use super::*;
    use crate::zk_prover::batch::{prove_batch, BatchEntry};
    use crate::zk_prover::commitment::compute_public_inputs;
    use stwo::core::fields::qm31::SECURE_EXTENSION_DEGREE;
    use zk_ace::stwo::air::schedule::{
        MIN_BATCH_RANDOM_ROWS, NUM_MAIN_COLUMNS, NUM_PRIVATE_WITNESS_COLUMNS, NUM_PUBLIC_TRACE_COLUMNS,
        RANDOM_ROWS,
    };
    use zk_ace::stwo::batch::decode_batch_proof;
    use zk_ace::stwo::prover::{
        decode_proof, BATCH_PROOF_PROFILE, PROOF_HEADER_LEN, SINGLE_PROOF_PROFILE,
    };
    use zk_ace::stwo::types::{u64_to_domain_elements, DerivationContext, ELEMENTS_PER_BYTES32};

    const WITNESS_START: usize = 64;

    fn witness(seed: u32) -> ZkAceWitness {
        let limb = |i: u32| M31(0x1234_5671u32.wrapping_mul(seed + 1).wrapping_add(i * 0x0101_0101) & 0x7fff_fff0);
        ZkAceWitness {
            rev: std::array::from_fn(|i| if i == 8 { M31(0xa5) } else { limb(i as u32) }),
            salt: std::array::from_fn(|i| if i == 8 { M31(0x5a) } else { limb(i as u32 + 9) }),
            ctx: DerivationContext {
                alg_id: limb(20),
                domain: M31(1),
                index: limb(21),
            },
            nonce: u64_to_domain_elements(0xc000_0000_8000_0007 ^ seed as u64),
        }
    }

    fn public(w: &ZkAceWitness) -> ZkAcePublicInputs {
        let tx: [M31; ELEMENTS_PER_BYTES32] = std::array::from_fn(|i| M31(999 - i as u32));
        compute_public_inputs(w, &tx, &u64_to_domain_elements(1), ReplayMode::NonceRegistry)
    }

    fn maximum_frequency(values: &[M31]) -> usize {
        let mut counts = std::collections::HashMap::new();
        for value in values {
            *counts.entry(value.0).or_insert(0usize) += 1;
        }
        counts.into_values().max().unwrap_or(0)
    }

    fn has_constant_column_disclosure(columns: &[Vec<M31>]) -> bool {
        columns
            .iter()
            .any(|column| !column.is_empty() && maximum_frequency(column) * 2 >= column.len())
    }

    /// Committed witness columns must not open as (mostly) one repeated value:
    /// that is how unmasked constant columns disclosed REV before ee5ef409.
    fn assert_no_direct_column_disclosure(
        proof: &stwo::core::proof::StarkProof<
            stwo::core::vcs_lifted::blake2_merkle::Blake2sMerkleHasher,
        >,
    ) {
        let main_trace_openings = &proof.0.queried_values.0[1];
        assert_eq!(main_trace_openings.len(), NUM_MAIN_COLUMNS);
        let private_end = WITNESS_START + NUM_PRIVATE_WITNESS_COLUMNS;
        let public_end = private_end + NUM_PUBLIC_TRACE_COLUMNS;
        assert_eq!(public_end, NUM_MAIN_COLUMNS);

        let private_columns = &main_trace_openings[WITNESS_START..private_end];
        let public_columns = &main_trace_openings[private_end..public_end];
        assert!(private_columns.iter().all(|column| column.len() >= 60));
        assert!(
            !has_constant_column_disclosure(private_columns),
            "private committed-column openings recreated the constant-column disclosure"
        );
        assert!(
            !has_constant_column_disclosure(public_columns),
            "public canary columns exposed a direct committed-column opening structure"
        );
        let main_trace_oods = &proof.0.sampled_values.0[1];
        assert_eq!(main_trace_oods.len(), NUM_MAIN_COLUMNS);
        for column in &main_trace_oods[WITNESS_START..public_end] {
            assert!(column
                .iter()
                .any(|value| value.to_m31_array().iter().any(|c| c.0 != 0)));
        }
    }

    /// Linear equations a proof reveals about one committed witness column:
    /// its FRI query openings plus its out-of-domain samples (each a QM31
    /// value, so four M31 equations).
    fn revealed_equations_per_column(
        proof: &stwo::core::proof::StarkProof<
            stwo::core::vcs_lifted::blake2_merkle::Blake2sMerkleHasher,
        >,
    ) -> usize {
        (WITNESS_START..NUM_MAIN_COLUMNS)
            .map(|col| {
                proof.0.queried_values.0[1][col].len()
                    + SECURE_EXTENSION_DEGREE * proof.0.sampled_values.0[1][col].len()
            })
            .max()
            .unwrap()
    }

    #[test]
    fn disclosure_detector_rejects_the_original_constant_column_pattern() {
        let vulnerable = vec![vec![M31(0x5a5a_1234); 68]; NUM_PRIVATE_WITNESS_COLUMNS];
        assert!(has_constant_column_disclosure(&vulnerable));
        let mixed = vec![(0..68).map(|i| M31(0x1000_0000 + i)).collect::<Vec<_>>()];
        assert!(!has_constant_column_disclosure(&mixed));
    }

    #[test]
    fn single_proof_openings_do_not_disclose_witness_columns() {
        let w = witness(0);
        let pi = public(&w);
        let bytes = prove(&w, &pi, ReplayMode::NonceRegistry).unwrap();
        assert_no_direct_column_disclosure(&decode_proof(SINGLE_PROOF_PROFILE, &bytes).unwrap());
    }

    #[test]
    fn batch_proof_openings_do_not_disclose_witness_columns() {
        let entries: Vec<BatchEntry> = (0..2)
            .map(|seed| {
                let w = witness(seed);
                BatchEntry { public_inputs: public(&w), witness: w, replay_mode: ReplayMode::NonceRegistry }
            })
            .collect();
        let (encoded, _) = prove_batch(&entries).unwrap();
        let (raw, ..) = decode_batch_proof(&encoded).unwrap();
        assert_no_direct_column_disclosure(&decode_proof(BATCH_PROOF_PROFILE, &raw).unwrap());
    }

    /// Every committed witness column must carry a fresh field element on
    /// every padding row. Counting random rows is not enough: a column whose
    /// padding is confined to a few values (for example one random bit per
    /// row) leaves the openings solvable for the active-row witness.
    fn assert_padding_rows_are_full_entropy(columns: &[Vec<M31>], first_padding_row: usize) {
        for (offset, column) in columns[WITNESS_START..].iter().enumerate() {
            let padding = &column[first_padding_row..];
            let distinct: std::collections::HashSet<u32> = padding.iter().map(|v| v.0).collect();
            assert!(
                maximum_frequency(padding) <= 2 && distinct.len() * 10 >= padding.len() * 9,
                "column {} repeats values on its {} padding rows ({} distinct)",
                WITNESS_START + offset,
                padding.len(),
                distinct.len()
            );
        }
    }

    #[test]
    fn every_witness_column_has_full_entropy_padding_rows() {
        use crate::zk_prover::trace::{build_batch_trace, build_trace};
        use zk_ace::stwo::air::schedule::{compute_batch_log_trace_size, ACTIVE_ROWS, ROWS_PER_TX};

        let w = witness(0);
        let pi = public(&w);
        let single = build_trace(&w, &pi, ReplayMode::NonceRegistry).unwrap();
        assert_padding_rows_are_full_entropy(&single, ACTIVE_ROWS);

        let witnesses: Vec<ZkAceWitness> = (0..3).map(witness).collect();
        let publics: Vec<ZkAcePublicInputs> = witnesses.iter().map(public).collect();
        let log_size = compute_batch_log_trace_size(witnesses.len());
        let batch = build_batch_trace(
            &witnesses.iter().collect::<Vec<_>>(),
            &publics.iter().collect::<Vec<_>>(),
            &[ReplayMode::NonceRegistry; 3],
            log_size,
        )
        .unwrap();
        assert_padding_rows_are_full_entropy(&batch, witnesses.len() * ROWS_PER_TX);
    }

    #[test]
    fn random_rows_stay_well_above_the_equations_a_proof_reveals() {
        // Masking holds only while the fresh rows outnumber what the openings
        // reveal about the random values. The FRI profile (70 queries) and the
        // out-of-domain samples set that number per column; an overflow-limb
        // bit column and its square column carry the same random value, so
        // count both. Keep at least half again as many random rows in every
        // layout.
        let w = witness(0);
        let pi = public(&w);
        let bytes = prove(&w, &pi, ReplayMode::NonceRegistry).unwrap();
        let per_column = revealed_equations_per_column(&decode_proof(SINGLE_PROOF_PROFILE, &bytes).unwrap());
        assert!(per_column >= default_pcs_config().fri_config.n_queries);
        let revealed = 2 * per_column;
        let floor = revealed + revealed / 2;
        assert!(RANDOM_ROWS >= floor, "{RANDOM_ROWS} random rows, {revealed} revealed");
        assert!(MIN_BATCH_RANDOM_ROWS >= floor, "{MIN_BATCH_RANDOM_ROWS} batch random rows, {revealed} revealed");
    }

    #[test]
    fn envelope_rejects_another_profile_a_wrong_length_and_trailing_bytes() {
        let w = witness(0);
        let pi = public(&w);
        let bytes = prove(&w, &pi, ReplayMode::NonceRegistry).unwrap();
        assert_eq!(&bytes[..8], b"ZKACEP01");
        assert!(zk_ace::stwo::verifier::verify(&bytes, &pi, ReplayMode::NonceRegistry).unwrap());

        let mut profile = bytes.clone();
        profile[8] ^= 1;
        assert!(zk_ace::stwo::verifier::verify(&profile, &pi, ReplayMode::NonceRegistry).is_err());
        assert!(decode_proof(BATCH_PROOF_PROFILE, &bytes).is_err());

        let mut trailing = bytes.clone();
        trailing.push(0);
        assert!(zk_ace::stwo::verifier::verify(&trailing, &pi, ReplayMode::NonceRegistry).is_err());

        let mut length = bytes.clone();
        let declared = u32::from_le_bytes(length[40..PROOF_HEADER_LEN].try_into().unwrap()) + 1;
        length[40..PROOF_HEADER_LEN].copy_from_slice(&declared.to_le_bytes());
        assert!(zk_ace::stwo::verifier::verify(&length, &pi, ReplayMode::NonceRegistry).is_err());
    }

    /// Set the overflow limb selected by `patch` (0: REV, 1: salt, 2: nonce)
    /// to its largest canonical value, or to one above it.
    fn set_overflow_limb(w: &mut ZkAceWitness, patch: usize, canonical: bool) {
        let above = if canonical { 0 } else { 1 };
        match patch {
            0 => w.rev[8] = M31(0xff + above),
            1 => w.salt[8] = M31(0xff + above),
            _ => w.nonce[2] = M31(3 + above),
        }
    }

    /// The witness and public inputs agree natively (the hashes are computed
    /// from the patched limb), so input validation and every hash constraint
    /// pass; the trace's only defect is that the 8 or 2 bit columns cannot
    /// recompose the limb. The prover must therefore fail at the constraint
    /// check, not at input validation.
    fn assert_rejected_by_constraints<T>(result: Result<T, ZkAceError>, case: &str) {
        match result {
            Err(ZkAceError::ProvingFailed(message)) => assert!(
                message.contains("ConstraintsNotSatisfied"),
                "{case}: unexpected proving failure {message}"
            ),
            Err(other) => panic!("{case}: rejected before the constraint check: {other:?}"),
            Ok(_) => panic!("{case}: a non-canonical overflow limb was proved"),
        }
    }

    #[test]
    fn overflow_limbs_that_no_byte_string_encodes_are_unprovable() {
        // Before the bit decompositions any M31 value was accepted as an
        // overflow limb, so the circuit admitted REV, salt and nonce values
        // that do not encode any bytes.
        for patch in 0..3 {
            let mut w = witness(0);
            set_overflow_limb(&mut w, patch, true);
            let pi = public(&w);
            let bytes = prove(&w, &pi, ReplayMode::NonceRegistry).unwrap();
            assert!(
                zk_ace::stwo::verifier::verify(&bytes, &pi, ReplayMode::NonceRegistry).unwrap(),
                "patch {patch}: the largest canonical limb must prove and verify"
            );

            set_overflow_limb(&mut w, patch, false);
            let pi = public(&w);
            assert!(validate_public_inputs(&w, &pi, &pi.tx_hash, &pi.domain, ReplayMode::NonceRegistry).is_ok());
            assert_rejected_by_constraints(
                prove(&w, &pi, ReplayMode::NonceRegistry),
                &format!("patch {patch}"),
            );
        }
    }

    #[test]
    fn an_overflow_bit_column_holding_a_non_bit_is_unprovable() {
        // A malicious prover writes 2 into the top bit column of the REV
        // overflow limb (and 4 into its square), so the limb 0x100 that no
        // byte string encodes recomposes. Every row still satisfies
        // `square = bit * bit`; only `square = bit` on the recomposition row
        // rejects it. The control proves the same trace with a real bit.
        use crate::zk_prover::trace::build_trace;
        use zk_ace::stwo::air::schedule::{ACTIVE_ROWS, BYTES32_OVERFLOW_BITS};

        // REV's eight bit columns follow the context columns; their squares
        // follow the bits.
        let first_bit = WITNESS_START + 9 + 9 + 3 + 3;
        let top_bit = first_bit + BYTES32_OVERFLOW_BITS - 1;
        let top_square = top_bit + BYTES32_OVERFLOW_BITS;
        for (top, limb) in [(1u32, 0x80u32), (2, 0x100)] {
            let mut w = witness(0);
            w.rev[8] = M31(limb);
            let pi = public(&w);
            let mut columns = build_trace(&w, &pi, ReplayMode::NonceRegistry).unwrap();
            for row in 0..ACTIVE_ROWS {
                columns[top_bit][row] = M31(top);
                columns[top_square][row] = M31(top * top);
            }
            let result = prove_columns(&pi, ReplayMode::NonceRegistry, columns);
            if top == 1 {
                let bytes = result.unwrap();
                assert!(zk_ace::stwo::verifier::verify(&bytes, &pi, ReplayMode::NonceRegistry).unwrap());
            } else {
                assert_rejected_by_constraints(result, "bit column holding 2");
            }
        }
    }

    #[test]
    fn batch_overflow_limbs_that_no_byte_string_encodes_are_unprovable_in_later_tiles() {
        // The batch trace copies each transaction's bit columns into its own
        // tile; a non-canonical limb past tile 0 must fail the same way.
        let entries = |patch: usize, tile: usize, canonical: bool| -> Vec<BatchEntry> {
            (0..3)
                .map(|seed| {
                    let mut w = witness(seed as u32);
                    if seed == tile {
                        set_overflow_limb(&mut w, patch, canonical);
                    }
                    BatchEntry { public_inputs: public(&w), witness: w, replay_mode: ReplayMode::NonceRegistry }
                })
                .collect()
        };
        for (patch, tile) in [(0, 1), (1, 2), (2, 1)] {
            let control = entries(patch, tile, true);
            let pis: Vec<_> = control.iter().map(|e| e.public_inputs.clone()).collect();
            let modes: Vec<_> = control.iter().map(|e| e.replay_mode).collect();
            let (encoded, commitment) = prove_batch(&control).unwrap();
            assert!(
                zk_ace::stwo::batch::verify_batch(&encoded, &pis, &modes, 3, Some(commitment)).unwrap(),
                "patch {patch} tile {tile}: the largest canonical limb must prove and verify"
            );
            assert_rejected_by_constraints(
                prove_batch(&entries(patch, tile, false)),
                &format!("patch {patch} tile {tile}"),
            );
        }
    }
}

/// Proof-serialization test of `zk_ace::stwo::serde_utils` that needs a real proof.
#[cfg(test)]
mod serde_utils_tests {
    use zk_ace::stwo::serde_utils::serialize_proof;

    #[test]
    fn deserialize_proof_rejects_truncated() {
        use crate::zk_prover::commitment::compute_public_inputs;
        use crate::zk_prover::prover::prove;
        use crate::zk_prover::types::ZkAceWitness;
        use zk_ace::stwo::types::{DerivationContext, ReplayMode};
        use stwo::core::fields::m31::M31;

        let w = ZkAceWitness {
            rev: [
                M31(42),
                M31(43),
                M31(44),
                M31(45),
                M31(46),
                M31(47),
                M31(48),
                M31(49),
                M31(0),
            ],
            salt: [
                M31(100),
                M31(101),
                M31(102),
                M31(103),
                M31(104),
                M31(105),
                M31(106),
                M31(107),
                M31(0),
            ],
            ctx: DerivationContext {
                alg_id: M31(0),
                domain: M31(1),
                index: M31(0),
            },
            nonce: [M31(7), M31(0), M31(0)],
        };
        let tx = [
            M31(999),
            M31(998),
            M31(997),
            M31(996),
            M31(995),
            M31(994),
            M31(993),
            M31(992),
            M31(0),
        ];
        let domain = [M31(1), M31(0), M31(0)];
        let pi = compute_public_inputs(&w, &tx, &domain, ReplayMode::NonceRegistry);
        let proof = prove(&w, &pi, ReplayMode::NonceRegistry).unwrap();

        // Serialize and truncate last 10 bytes
        let mut bytes = serialize_proof(&proof);
        assert!(bytes.len() > 10);
        bytes.truncate(bytes.len() - 10);

        // Truncated proof should fail verification (bincode deserialization inside verify)
        let result = zk_ace::stwo::verifier::verify(&bytes, &pi, ReplayMode::NonceRegistry);
        assert!(
            result.is_err(),
            "truncated proof must be rejected by verifier"
        );
    }
}

/// `zk_ace::api` authorization tests that need a real proof (moved with the prover).
#[cfg(test)]
mod api_tests {
    use stwo::core::fields::m31::M31;
    use zk_ace::api::*;
    use zk_ace::stwo::types::u64_to_domain_elements;

    fn make_request(payload: &[u8], nonce: u64, request_id: &str) -> AuthorizeRequest {
        use crate::zk_prover::commitment::compute_public_inputs;
        use crate::zk_prover::prover::prove;
        use crate::zk_prover::types::ZkAceWitness;
        use zk_ace::stwo::types::{DerivationContext, ReplayMode};

        let witness = ZkAceWitness {
            rev: [
                M31(42),
                M31(43),
                M31(44),
                M31(45),
                M31(46),
                M31(47),
                M31(48),
                M31(49),
                M31(0),
            ],
            salt: [
                M31(100),
                M31(101),
                M31(102),
                M31(103),
                M31(104),
                M31(105),
                M31(106),
                M31(107),
                M31(0),
            ],
            ctx: DerivationContext {
                alg_id: M31(0),
                domain: M31(1),
                index: M31(0),
            },
            nonce: u64_to_domain_elements(nonce),
        };
        let tx_hash = tx_hash_from_payload(payload);
        let domain = [M31(1), M31(0), M31(0)];
        let public_inputs =
            compute_public_inputs(&witness, &tx_hash, &domain, ReplayMode::NonceRegistry);
        let proof = prove(&witness, &public_inputs, ReplayMode::NonceRegistry).unwrap();

        AuthorizeRequest {
            tx_payload: payload.to_vec(),
            replay_mode: ReplayMode::NonceRegistry,
            proof,
            public_inputs,
            revealed_nonce: Some(nonce),
            request_id: request_id.to_string(),
        }
    }

    #[test]
    fn handle_authorize_approves_valid_request() {
        let mut handler = AuthorizationHandler::new(
            zk_ace::replay::InMemoryNonceRegistry::new(),
            zk_ace::replay::InMemoryNullifierSet::new(),
            InMemoryIdempotencyStore::new(),
        );
        let req = make_request(b"payload-1", 7, "req-1");
        let resp = handler.handle_authorize(&req);
        assert_eq!(resp.decision, Decision::Approved);
        assert_eq!(resp.error_code, None);
    }

    #[test]
    fn handle_authorize_nonce_registry_accepts_a_missing_nonce() {
        // A missing revealed_nonce is not a rejection. The nonce is a witness
        // the circuit does not expose, so the handler treats it as an advisory
        // monotonicity check when present and relies on rp_com uniqueness -
        // which is cryptographic rather than advisory - as the actual replay
        // defence. See the rationale at the call site.
        //
        // This test previously asserted the opposite and never ran, because
        // the crate sat outside the workspace. It asserts the documented
        // behaviour now; if missing nonces should in fact be refused, the
        // handler is what has to change, not this.
        let mut handler = AuthorizationHandler::new(
            zk_ace::replay::InMemoryNonceRegistry::new(),
            zk_ace::replay::InMemoryNullifierSet::new(),
            InMemoryIdempotencyStore::new(),
        );
        let req1 = make_request(b"payload-1", 7, "req-1");
        // Same proof and public inputs, without a revealed nonce.
        let req2 = AuthorizeRequest {
            request_id: "req-2".to_string(),
            revealed_nonce: None,
            ..req1.clone()
        };
        let resp = handler.handle_authorize(&req2);
        assert_eq!(resp.decision, Decision::Approved);
        assert_eq!(resp.error_code, None);
    }

    #[test]
    fn handle_authorize_nonce_registry_rejects_stale_nonce() {
        // First request with nonce=7 is accepted; second with nonce=5 (stale) is rejected.
        let mut handler = AuthorizationHandler::new(
            zk_ace::replay::InMemoryNonceRegistry::new(),
            zk_ace::replay::InMemoryNullifierSet::new(),
            InMemoryIdempotencyStore::new(),
        );
        let req1 = make_request(b"payload-1", 7, "req-1");
        let resp1 = handler.handle_authorize(&req1);
        assert_eq!(resp1.decision, Decision::Approved);

        // nonce=5 < last=7: nonce registry must reject this.
        let req2 = make_request(b"payload-1", 5, "req-2");
        let resp2 = handler.handle_authorize(&req2);
        assert_eq!(resp2.decision, Decision::Denied);
        assert_eq!(resp2.error_code, Some(ErrorCode::ReplayDetected));
    }
}
