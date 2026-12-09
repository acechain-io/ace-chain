//! HFI Pay claim prover (moved from zk-ace `stwo::hfipay_claim`).
//!
//! The claim AIR, public inputs and verifier stay in `zk_ace::stwo::hfipay_claim`.

use num_traits::Zero;
use rand::{rngs::OsRng, Rng, RngCore, SeedableRng};
use rand_chacha::ChaCha20Rng;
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
use zk_ace::stwo::air::schedule::{
    coset_order_to_circle_domain_order, permutation_rows, PermRow, BYTES32_OVERFLOW_BITS, CAPACITY,
    OUTPUT_OFFSET, RATE, ROWS_PER_PERM, STATE_WIDTH,
};
use zk_ace::stwo::hfipay_claim::*;
use zk_ace::stwo::native::hash::{
    poseidon2_hash, sponge_initial_state, TAG_HFI_CLAIM_AUTH, TAG_HFI_CLAIM_IDENTITY,
    TAG_HFI_CLAIM_TRANSCRIPT,
};
use zk_ace::stwo::prover::default_pcs_config;
use zk_ace::stwo::types::{u64_to_domain_elements, ELEMENTS_PER_BYTES32, ELEMENTS_PER_HASH};
use zk_ace::ZkAceError;

#[allow(dead_code)]
fn hfipay_random_m31(rng: &mut impl Rng) -> M31 {
    M31(rng.gen_range(0..0x7FFF_FFFFu32))
}

#[allow(dead_code)]
fn hfipay_padding_rng() -> Result<ChaCha20Rng, ZkAceError> {
    let mut seed = [0u8; 32];
    OsRng.try_fill_bytes(&mut seed).map_err(|error| {
        ZkAceError::ProvingFailed(format!("operating-system randomness unavailable: {error}"))
    })?;
    let rng = ChaCha20Rng::from_seed(seed);
    seed.fill(0);
    Ok(rng)
}

#[derive(Clone)]
#[allow(dead_code)]
pub(crate) struct HfiPayClaimWitness {
    pub(crate) rev: [M31; ELEMENTS_PER_BYTES32],
    pub(crate) claim_limbs: [M31; HFIPAY_CLAIM_LIMBS],
}

#[allow(dead_code)]
pub(crate) fn compute_identity_commitment(rev: &[M31; ELEMENTS_PER_BYTES32]) -> [M31; ELEMENTS_PER_HASH] {
    poseidon2_hash(TAG_HFI_CLAIM_IDENTITY, rev)
}

#[allow(dead_code)]
pub(crate) fn compute_auth_commitment(
    rev: &[M31; ELEMENTS_PER_BYTES32],
    binding_epoch: &[M31; 3],
) -> [M31; ELEMENTS_PER_HASH] {
    let mut inputs = Vec::with_capacity(ELEMENTS_PER_BYTES32 + 3);
    inputs.extend_from_slice(rev);
    inputs.extend_from_slice(binding_epoch);
    poseidon2_hash(TAG_HFI_CLAIM_AUTH, &inputs)
}

#[allow(dead_code)]
pub(crate) fn compute_public_inputs(
    witness: &HfiPayClaimWitness,
    binding_epoch_u64: u64,
) -> HfiPayClaimPublicInputs {
    let binding_epoch = u64_to_domain_elements(binding_epoch_u64);
    let digest = claim_poseidon_digest(&witness.claim_limbs);
    HfiPayClaimPublicInputs {
        identity_commitment: compute_identity_commitment(&witness.rev),
        auth_commitment: compute_auth_commitment(&witness.rev, &binding_epoch),
        binding_epoch,
        claim_message_digest: claim_digest_as_pi_limbs(&digest),
    }
}

#[allow(dead_code)]
const P: u64 = 0x7FFF_FFFF;

#[inline]
#[allow(dead_code)]
fn m31_mul(a: M31, b: M31) -> M31 {
    M31::reduce((a.0 as u64) * (b.0 as u64))
}

#[inline]
#[allow(dead_code)]
fn m31_add(a: M31, b: M31) -> M31 {
    let s = a.0 as u64 + b.0 as u64;
    M31::partial_reduce(if s >= P { (s - P) as u32 } else { s as u32 })
}

#[allow(dead_code)]
fn run_permutation(
    init_state: [M31; STATE_WIDTH],
    start_row: usize,
    state_cols: &mut [Vec<M31>; STATE_WIDTH],
    x2_cols: &mut [Vec<M31>; STATE_WIDTH],
    x4_cols: &mut [Vec<M31>; STATE_WIDTH],
    x5_cols: &mut [Vec<M31>; STATE_WIDTH],
) -> [M31; STATE_WIDTH] {
    let rows = permutation_rows(&init_state);
    for (offset, row) in rows.iter().enumerate() {
        write_row(row, start_row + offset, state_cols, x2_cols, x4_cols, x5_cols);
    }
    rows[OUTPUT_OFFSET].state
}

fn write_row(
    row: &PermRow,
    at: usize,
    state_cols: &mut [Vec<M31>; STATE_WIDTH],
    x2_cols: &mut [Vec<M31>; STATE_WIDTH],
    x4_cols: &mut [Vec<M31>; STATE_WIDTH],
    x5_cols: &mut [Vec<M31>; STATE_WIDTH],
) {
    for k in 0..STATE_WIDTH {
        state_cols[k][at] = row.state[k];
        x2_cols[k][at] = row.x2[k];
        x4_cols[k][at] = row.x4[k];
        x5_cols[k][at] = row.x5[k];
    }
}

#[allow(dead_code)]
fn build_hfipay_trace_unmasked(
    witness: &HfiPayClaimWitness,
    public_inputs: &HfiPayClaimPublicInputs,
) -> Vec<Vec<M31>> {
    debug_assert_eq!(
        compute_identity_commitment(&witness.rev),
        public_inputs.identity_commitment
    );
    debug_assert_eq!(
        compute_auth_commitment(&witness.rev, &public_inputs.binding_epoch),
        public_inputs.auth_commitment
    );
    debug_assert_eq!(
        claim_digest_as_pi_limbs(&claim_poseidon_digest(&witness.claim_limbs)),
        public_inputs.claim_message_digest
    );
    let mut state_cols: [Vec<M31>; STATE_WIDTH] =
        std::array::from_fn(|_| vec![M31(0); HFIPAY_TRACE_LEN]);
    let mut x2_cols: [Vec<M31>; STATE_WIDTH] =
        std::array::from_fn(|_| vec![M31(0); HFIPAY_TRACE_LEN]);
    let mut x4_cols: [Vec<M31>; STATE_WIDTH] =
        std::array::from_fn(|_| vec![M31(0); HFIPAY_TRACE_LEN]);
    let mut x5_cols: [Vec<M31>; STATE_WIDTH] =
        std::array::from_fn(|_| vec![M31(0); HFIPAY_TRACE_LEN]);
    let rev = &witness.rev;
    let epoch = &public_inputs.binding_epoch;
    let claim = &witness.claim_limbs;

    // Perm 0: identity_commitment part 1
    let mut init0 = sponge_initial_state(TAG_HFI_CLAIM_IDENTITY, ELEMENTS_PER_BYTES32);
    for k in 0..RATE {
        init0[CAPACITY + k] = rev[k];
    }
    let perm0_out = run_permutation(
        init0,
        0,
        &mut state_cols,
        &mut x2_cols,
        &mut x4_cols,
        &mut x5_cols,
    );
    // Perm 1: identity_commitment part 2
    let mut init1 = perm0_out;
    init1[CAPACITY] = m31_add(init1[CAPACITY], rev[RATE]);
    run_permutation(
        init1,
        ROWS_PER_PERM,
        &mut state_cols,
        &mut x2_cols,
        &mut x4_cols,
        &mut x5_cols,
    );
    // Perm 2: auth_commitment part 1
    let mut init2 = sponge_initial_state(TAG_HFI_CLAIM_AUTH, ELEMENTS_PER_BYTES32 + 3);
    for k in 0..RATE {
        init2[CAPACITY + k] = rev[k];
    }
    let perm2_out = run_permutation(
        init2,
        2 * ROWS_PER_PERM,
        &mut state_cols,
        &mut x2_cols,
        &mut x4_cols,
        &mut x5_cols,
    );
    // Perm 3: auth_commitment part 2
    let mut init3 = perm2_out;
    init3[CAPACITY] = m31_add(init3[CAPACITY], rev[RATE]);
    init3[CAPACITY + 1] = m31_add(init3[CAPACITY + 1], epoch[0]);
    init3[CAPACITY + 2] = m31_add(init3[CAPACITY + 2], epoch[1]);
    init3[CAPACITY + 3] = m31_add(init3[CAPACITY + 3], epoch[2]);
    run_permutation(
        init3,
        3 * ROWS_PER_PERM,
        &mut state_cols,
        &mut x2_cols,
        &mut x4_cols,
        &mut x5_cols,
    );

    // Perms 4..10: claim sponge (mirrors poseidon2_absorb for 50 limbs).
    let mut init_claim = sponge_initial_state(TAG_HFI_CLAIM_TRANSCRIPT, HFIPAY_CLAIM_LIMBS);
    for k in 0..RATE {
        init_claim[CAPACITY + k] = claim[k];
    }
    let mut claim_state = run_permutation(
        init_claim,
        HFIPAY_CLAIM_PERM_START * ROWS_PER_PERM,
        &mut state_cols,
        &mut x2_cols,
        &mut x4_cols,
        &mut x5_cols,
    );
    // Five full-rate continuation blocks: limbs[8..48].
    for block in 1..6 {
        let base = block * RATE;
        let mut init = claim_state;
        for k in 0..RATE {
            init[CAPACITY + k] = m31_add(init[CAPACITY + k], claim[base + k]);
        }
        claim_state = run_permutation(
            init,
            (HFIPAY_CLAIM_PERM_START + block) * ROWS_PER_PERM,
            &mut state_cols,
            &mut x2_cols,
            &mut x4_cols,
            &mut x5_cols,
        );
    }
    // Final partial block: limbs[48..50].
    let mut init_final = claim_state;
    for k in 0..(HFIPAY_CLAIM_LIMBS % RATE) {
        init_final[CAPACITY + k] = m31_add(init_final[CAPACITY + k], claim[48 + k]);
    }
    run_permutation(
        init_final,
        (HFIPAY_CLAIM_PERM_START + 6) * ROWS_PER_PERM,
        &mut state_cols,
        &mut x2_cols,
        &mut x4_cols,
        &mut x5_cols,
    );

    // Padding rows copy the claim-output state.
    let pad_row = (HFIPAY_NUM_PERMS - 1) * ROWS_PER_PERM + OUTPUT_OFFSET;
    let padding: [M31; STATE_WIDTH] = std::array::from_fn(|k| state_cols[k][pad_row]);
    let padding = PermRow::new(padding, &[M31(0); STATE_WIDTH]);
    for row in (pad_row + 1)..HFIPAY_TRACE_LEN {
        write_row(
            &padding,
            row,
            &mut state_cols,
            &mut x2_cols,
            &mut x4_cols,
            &mut x5_cols,
        );
    }
    let mut columns: Vec<Vec<M31>> = Vec::with_capacity(HFIPAY_NUM_MAIN_COLUMNS);
    for k in 0..STATE_WIDTH {
        columns.push(state_cols[k].clone());
    }
    for k in 0..STATE_WIDTH {
        columns.push(x2_cols[k].clone());
    }
    for k in 0..STATE_WIDTH {
        columns.push(x4_cols[k].clone());
    }
    for k in 0..STATE_WIDTH {
        columns.push(x5_cols[k].clone());
    }
    for k in 0..ELEMENTS_PER_BYTES32 {
        columns.push(vec![rev[k]; HFIPAY_TRACE_LEN]);
    }
    for k in 0..HFIPAY_CLAIM_LIMBS {
        columns.push(vec![claim[k]; HFIPAY_TRACE_LEN]);
    }
    // Bit columns of REV's overflow limb, then their squares (padding rows are
    // masked by `mask_hfipay_padding`).
    let limb = rev[ELEMENTS_PER_BYTES32 - 1].0;
    for bit in 0..BYTES32_OVERFLOW_BITS {
        columns.push(vec![M31((limb >> bit) & 1); HFIPAY_TRACE_LEN]);
    }
    for bit in 0..BYTES32_OVERFLOW_BITS {
        columns.push(vec![M31((limb >> bit) & 1); HFIPAY_TRACE_LEN]);
    }
    assert_eq!(columns.len(), HFIPAY_NUM_MAIN_COLUMNS);
    columns
}

#[allow(dead_code)]
fn mask_hfipay_padding(columns: &mut [Vec<M31>], rng: &mut impl Rng) {
    for row in HFIPAY_ACTIVE_ROWS..HFIPAY_TRACE_LEN {
        for k in 0..STATE_WIDTH {
            let state = hfipay_random_m31(rng);
            let x2 = m31_mul(state, state);
            let x4 = m31_mul(x2, x2);
            columns[k][row] = state;
            columns[STATE_WIDTH + k][row] = x2;
            columns[2 * STATE_WIDTH + k][row] = x4;
            columns[3 * STATE_WIDTH + k][row] = m31_mul(x4, state);
        }
        for column in columns.iter_mut().skip(4 * STATE_WIDTH) {
            column[row] = hfipay_random_m31(rng);
        }
        // Each square column of REV's overflow-limb bits stays the square of
        // its bit column.
        let first_bit = HFIPAY_NUM_MAIN_COLUMNS - 2 * BYTES32_OVERFLOW_BITS;
        for bit in first_bit..first_bit + BYTES32_OVERFLOW_BITS {
            columns[bit + BYTES32_OVERFLOW_BITS][row] = m31_mul(columns[bit][row], columns[bit][row]);
        }
    }
}

#[allow(dead_code)]
pub(crate) fn build_hfipay_trace(
    witness: &HfiPayClaimWitness,
    public_inputs: &HfiPayClaimPublicInputs,
) -> Vec<Vec<M31>> {
    let mut columns = build_hfipay_trace_unmasked(witness, public_inputs);
    let mut rng = OsRng;
    mask_hfipay_padding(&mut columns, &mut rng);
    columns
}

#[allow(dead_code)]
fn build_masked_hfipay_trace(
    witness: &HfiPayClaimWitness,
    public_inputs: &HfiPayClaimPublicInputs,
) -> Result<Vec<Vec<M31>>, ZkAceError> {
    let mut columns = build_hfipay_trace_unmasked(witness, public_inputs);
    let mut rng = hfipay_padding_rng()?;
    mask_hfipay_padding(&mut columns, &mut rng);
    Ok(columns)
}

#[allow(dead_code)]
pub(crate) fn prove_hfipay_claim(
    witness: &HfiPayClaimWitness,
    public_inputs: &HfiPayClaimPublicInputs,
) -> Result<HfiPayClaimProof, ZkAceError> {
    let columns = build_masked_hfipay_trace(witness, public_inputs)?;
    prove_hfipay_columns(public_inputs, columns)
}

/// Prove a claim main trace for `public_inputs`. `prove_hfipay_claim` builds
/// the masked trace from the witness; tests pass tampered traces to check
/// that the AIR rejects them.
fn prove_hfipay_columns(
    public_inputs: &HfiPayClaimPublicInputs,
    columns: Vec<Vec<M31>>,
) -> Result<HfiPayClaimProof, ZkAceError> {
    let config = default_pcs_config();
    let eval = HfiPayClaimEval::new(public_inputs.clone());
    let mut location_allocator = TraceLocationAllocator::default();
    let component = FrameworkComponent::new(&mut location_allocator, eval, SecureField::zero());
    let log_domain_size = HFIPAY_LOG_TRACE_SIZE + config.fri_config.log_blowup_factor;
    let twiddles =
        SimdBackend::precompute_twiddles(CanonicCoset::new(log_domain_size).half_coset());
    let mut commitment_scheme =
        CommitmentSchemeProver::<SimdBackend, Blake2sMerkleChannel>::new(config, &twiddles);
    let mut channel = Blake2sChannel::default();
    config.mix_into(&mut channel);
    mix_hfipay_statement(&mut channel, public_inputs);
    let domain = CanonicCoset::new(HFIPAY_LOG_TRACE_SIZE).circle_domain();
    let prep_evals: Vec<CircleEvaluation<SimdBackend, M31, _>> =
        generate_hfipay_preprocessed_trace()
            .into_iter()
            .map(|col| {
                let cd = coset_order_to_circle_domain_order(&col);
                CircleEvaluation::<SimdBackend, M31, NaturalOrder>::new(
                    domain,
                    cd.into_iter().collect(),
                )
                .bit_reverse()
            })
            .collect();
    let mut pb = commitment_scheme.tree_builder();
    pb.extend_evals(prep_evals);
    pb.commit(&mut channel);
    let trace_evals: Vec<CircleEvaluation<SimdBackend, M31, _>> =
        columns
            .into_iter()
            .map(|col| {
                let cd = coset_order_to_circle_domain_order(&col);
                CircleEvaluation::<SimdBackend, M31, NaturalOrder>::new(
                    domain,
                    cd.into_iter().collect(),
                )
                .bit_reverse()
            })
            .collect();
    let mut tb = commitment_scheme.tree_builder();
    tb.extend_evals(trace_evals);
    tb.commit(&mut channel);
    let components: Vec<&dyn stwo::prover::ComponentProver<SimdBackend>> = vec![&component];
    let proof = stwo::prover::prove(&components, &mut channel, commitment_scheme)
        .map_err(|e| ZkAceError::ProvingFailed(format!("{e:?}")))?;
    zk_ace::stwo::prover::encode_proof(zk_ace::stwo::prover::HFIPAY_CLAIM_PROOF_PROFILE, &proof)
}

#[cfg(test)]
mod tests {
    use super::*;
    use zk_ace::stwo::types::bytes_to_elements;

    fn test_claim_limbs() -> [M31; HFIPAY_CLAIM_LIMBS] {
        encode_claim_limbs(
            1,
            None,
            42,
            &[0x11; 32],
            &[0x22; 32],
            1_000,
            &[0xAA, 0xBB, 0xCC],
            1_700_000_000,
            7,
        )
        .expect("encode")
    }

    fn test_witness() -> HfiPayClaimWitness {
        let mut rev_bytes = [0u8; 32];
        rev_bytes[0] = 42;
        rev_bytes[1] = 99;
        HfiPayClaimWitness {
            rev: bytes_to_elements(&rev_bytes),
            claim_limbs: test_claim_limbs(),
        }
    }

    #[test]
    fn native_commitments_deterministic() {
        let w = test_witness();
        assert_eq!(
            compute_public_inputs(&w, 12345),
            compute_public_inputs(&w, 12345)
        );
    }

    #[test]
    fn different_epochs_different_auth_commitment() {
        let w = test_witness();
        let pi1 = compute_public_inputs(&w, 1);
        let pi2 = compute_public_inputs(&w, 2);
        assert_eq!(pi1.identity_commitment, pi2.identity_commitment);
        assert_ne!(pi1.auth_commitment, pi2.auth_commitment);
    }

    #[test]
    fn different_claim_limbs_different_digest() {
        let mut w = test_witness();
        let pi1 = compute_public_inputs(&w, 42);
        w.claim_limbs[36] = M31(w.claim_limbs[36].0 ^ 1);
        let pi2 = compute_public_inputs(&w, 42);
        assert_ne!(pi1.claim_message_digest, pi2.claim_message_digest);
    }

    #[test]
    fn claim_digest_trailing_limb_is_zero() {
        let pi = compute_public_inputs(&test_witness(), 42);
        assert_eq!(pi.claim_message_digest[ELEMENTS_PER_HASH], M31(0));
    }

    #[test]
    fn wire_bytes_roundtrip() {
        let w = test_witness();
        let pi = compute_public_inputs(&w, 42);
        let wire = pi.to_wire_bytes();
        assert_eq!(wire.len(), HFIPAY_ZK_PI_WIRE_BYTES);
        let pi2 = HfiPayClaimPublicInputs::from_wire_bytes(&wire);
        assert_eq!(pi, pi2);
    }

    #[test]
    fn prove_and_verify_roundtrip() {
        let w = test_witness();
        let pi = compute_public_inputs(&w, 42);
        let proof = prove_hfipay_claim(&w, &pi).expect("prove failed");
        assert!(!proof.is_empty());
        assert!(verify_hfipay_claim(&proof, &pi).expect("verify failed"));
    }

    #[test]
    fn an_overflow_limb_that_no_byte_string_encodes_is_unprovable() {
        // REV's overflow limb is a bit field; 0xff is the largest canonical
        // value. With 0x100 the public inputs are computed from the same
        // limbs, so only the bit decomposition can reject it.
        let mut w = test_witness();
        w.rev[ELEMENTS_PER_BYTES32 - 1] = M31(0xff);
        let pi = compute_public_inputs(&w, 42);
        let proof = prove_hfipay_claim(&w, &pi).expect("the largest canonical limb must prove");
        assert!(verify_hfipay_claim(&proof, &pi).expect("verify failed"));

        w.rev[ELEMENTS_PER_BYTES32 - 1] = M31(0x100);
        let pi = compute_public_inputs(&w, 42);
        match prove_hfipay_claim(&w, &pi) {
            Err(ZkAceError::ProvingFailed(message)) => {
                assert!(message.contains("ConstraintsNotSatisfied"), "{message}")
            }
            other => panic!("a non-canonical overflow limb was not rejected by the AIR: {other:?}"),
        }
    }

    #[test]
    fn an_overflow_bit_column_holding_a_non_bit_is_unprovable() {
        // The top bit column of REV's overflow limb holds 2 (its square 4) on
        // the active rows, so the limb 0x100 recomposes and every row
        // satisfies `square = bit * bit`; only `square = bit` on row 0
        // rejects it. The control writes a real bit.
        let first_bit = HFIPAY_NUM_MAIN_COLUMNS - 2 * BYTES32_OVERFLOW_BITS;
        let top_bit = first_bit + BYTES32_OVERFLOW_BITS - 1;
        let top_square = top_bit + BYTES32_OVERFLOW_BITS;
        for (top, limb) in [(1u32, 0x80u32), (2, 0x100)] {
            let mut w = test_witness();
            w.rev[ELEMENTS_PER_BYTES32 - 1] = M31(limb);
            let pi = compute_public_inputs(&w, 42);
            let mut columns = build_masked_hfipay_trace(&w, &pi).unwrap();
            for row in 0..HFIPAY_ACTIVE_ROWS {
                columns[top_bit][row] = M31(top);
                columns[top_square][row] = M31(top * top);
            }
            let result = prove_hfipay_columns(&pi, columns);
            if top == 1 {
                assert!(verify_hfipay_claim(&result.unwrap(), &pi).unwrap());
            } else {
                match result {
                    Err(ZkAceError::ProvingFailed(message)) => {
                        assert!(message.contains("ConstraintsNotSatisfied"), "{message}")
                    }
                    other => panic!("a non-bit was not rejected by the AIR: {other:?}"),
                }
            }
        }
    }

    #[test]
    fn every_witness_column_has_full_entropy_padding_rows() {
        // A column whose padding is confined to a few values leaves the
        // openings solvable for the active-row witness.
        let w = test_witness();
        let pi = compute_public_inputs(&w, 42);
        let columns = build_masked_hfipay_trace(&w, &pi).unwrap();
        for (offset, column) in columns[4 * STATE_WIDTH..].iter().enumerate() {
            let padding = &column[HFIPAY_ACTIVE_ROWS..];
            let distinct: std::collections::HashSet<u32> = padding.iter().map(|v| v.0).collect();
            assert!(
                distinct.len() * 10 >= padding.len() * 9,
                "column {} has {} distinct values on {} padding rows",
                4 * STATE_WIDTH + offset,
                distinct.len(),
                padding.len()
            );
        }
    }

    #[test]
    fn the_claim_envelope_rejects_another_profile_and_trailing_bytes() {
        let w = test_witness();
        let pi = compute_public_inputs(&w, 42);
        let proof = prove_hfipay_claim(&w, &pi).expect("prove failed");
        assert_eq!(&proof[..8], b"ZKACEP01");
        let mut trailing = proof.clone();
        trailing.push(0);
        assert!(verify_hfipay_claim(&trailing, &pi).is_err());
        let mut profile = proof.clone();
        profile[8] ^= 1;
        assert!(verify_hfipay_claim(&profile, &pi).is_err());
        let bare = &proof[zk_ace::stwo::prover::PROOF_HEADER_LEN..];
        assert!(verify_hfipay_claim(&bare.to_vec(), &pi).is_err());
    }

    #[test]
    fn verify_rejects_wrong_identity_commitment() {
        let w = test_witness();
        let pi = compute_public_inputs(&w, 42);
        let proof = prove_hfipay_claim(&w, &pi).expect("prove failed");
        let mut bad_pi = pi.clone();
        bad_pi.identity_commitment[0] = M31(0xDEAD);
        assert!(verify_hfipay_claim(&proof, &bad_pi).is_err());
    }

    #[test]
    fn verify_rejects_wrong_auth_commitment() {
        let w = test_witness();
        let pi = compute_public_inputs(&w, 42);
        let proof = prove_hfipay_claim(&w, &pi).expect("prove failed");
        let mut bad_pi = pi.clone();
        bad_pi.auth_commitment[3] = M31(0xBEEF);
        assert!(verify_hfipay_claim(&proof, &bad_pi).is_err());
    }

    #[test]
    fn verify_rejects_wrong_binding_epoch() {
        let w = test_witness();
        let pi = compute_public_inputs(&w, 42);
        let proof = prove_hfipay_claim(&w, &pi).expect("prove failed");
        let bad_pi = compute_public_inputs(&w, 99);
        assert!(verify_hfipay_claim(&proof, &bad_pi).is_err());
    }

    #[test]
    fn verify_rejects_wrong_claim_message_digest() {
        let w = test_witness();
        let pi = compute_public_inputs(&w, 42);
        let proof = prove_hfipay_claim(&w, &pi).expect("prove failed");
        let mut bad_pi = pi.clone();
        bad_pi.claim_message_digest[0] = M31(0xDEAD);
        assert!(verify_hfipay_claim(&proof, &bad_pi).is_err());
    }
}
