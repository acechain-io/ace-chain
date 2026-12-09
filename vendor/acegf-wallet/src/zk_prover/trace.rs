//! Trace builder for ZK-ACE Stwo proofs.
//!
//! Builds the execution trace for the full Poseidon2 constraint circuit.
//! The trace contains 11 Poseidon2 permutations computed step-by-step,
//! along with S-box intermediates and constant witness columns.

use rand::{rngs::OsRng, Rng, RngCore, SeedableRng};
use rand_chacha::ChaCha20Rng;
use stwo::core::fields::m31::M31;

use zk_ace::ZkAceError;
use zk_ace::stwo::air::schedule::*;
use zk_ace::stwo::native::hash::{sponge_initial_state, TAG_AUTH, TAG_DERIVE, TAG_ID_COM};
use crate::zk_prover::commitment::{compute_auth_and_rp_com, compute_id_com, compute_target};
use zk_ace::stwo::types::{ReplayMode, ZkAcePublicInputs, ELEMENTS_PER_BYTES32, ELEMENTS_PER_DOMAIN};

use crate::zk_prover::types::ZkAceWitness;

/// Mersenne-31 prime modulus.
const P: u64 = 0x7FFF_FFFF;

fn random_m31(rng: &mut impl Rng) -> M31 {
    M31(rng.gen_range(0..P as u32))
}

fn fresh_padding_rng() -> Result<ChaCha20Rng, ZkAceError> {
    let mut seed = [0u8; 32];
    OsRng.try_fill_bytes(&mut seed).map_err(|error| {
        ZkAceError::ProvingFailed(format!("operating-system randomness unavailable: {error}"))
    })?;
    let rng = ChaCha20Rng::from_seed(seed);
    seed.fill(0);
    Ok(rng)
}

/// Add two M31 values.
#[inline]
fn m31_add(a: M31, b: M31) -> M31 {
    let s = a.0 as u64 + b.0 as u64;
    M31::partial_reduce(if s >= P { (s - P) as u32 } else { s as u32 })
}

/// Build the execution trace columns for a ZK-ACE proof.
///
/// Returns a vector of 136 columns, each `Vec<M31>` of length `TRACE_LEN` (512).
///
/// Column layout:
///   [0..16]    : state[0..16]
///   [16..32]   : x2[0..16]
///   [32..48]   : x4[0..16]
///   [48..64]   : x5[0..16]
///   [64..73]   : w_rev[0..9]
///   [73..82]   : w_salt[0..9]
///   [82..85]   : w_nonce[0..3]
///   [85..88]   : w_ctx[0..3]
///   [88..96]   : bits of w_rev[8], then [96..104] their squares
///   [104..112] : bits of w_salt[8], then [112..120] their squares
///   [120..122] : bits of w_nonce[2], then [122..124] their squares
///   [124..133] : w_tx_hash[0..9]
///   [133..136] : w_domain[0..3]
pub(crate) fn build_trace(
    witness: &ZkAceWitness,
    public_inputs: &ZkAcePublicInputs,
    _replay_mode: ReplayMode,
) -> Result<Vec<Vec<M31>>, ZkAceError> {
    let domain = &public_inputs.domain;
    let id_com = compute_id_com(&witness.rev, &witness.salt, domain);
    let target = compute_target(&witness.rev, &witness.ctx);
    let (_auth, rp_com) = compute_auth_and_rp_com(
        &witness.rev,
        &witness.ctx,
        &public_inputs.tx_hash,
        domain,
        &witness.nonce,
    );
    if id_com != public_inputs.id_com {
        return Err(ZkAceError::ProvingFailed(
            "id_com mismatch: witness/public_inputs inconsistent".into(),
        ));
    }
    if target != public_inputs.target {
        return Err(ZkAceError::ProvingFailed(
            "target mismatch: witness/public_inputs inconsistent".into(),
        ));
    }
    if rp_com != public_inputs.rp_com {
        return Err(ZkAceError::ProvingFailed(
            "rp_com mismatch: witness/public_inputs inconsistent".into(),
        ));
    }

    // Collect all Poseidon2 sponge input sequences for the 5 hashes.
    // We'll step through the sponge manually to fill the trace.

    // Build initial states and absorption data for each permutation.
    // We store the state at each row in the active region.
    let mut row_state: Vec<[M31; STATE_WIDTH]> = vec![[M31(0); STATE_WIDTH]; TRACE_LEN];
    let mut row_x2: Vec<[M31; STATE_WIDTH]> = vec![[M31(0); STATE_WIDTH]; TRACE_LEN];
    let mut row_x4: Vec<[M31; STATE_WIDTH]> = vec![[M31(0); STATE_WIDTH]; TRACE_LEN];
    let mut row_x5: Vec<[M31; STATE_WIDTH]> = vec![[M31(0); STATE_WIDTH]; TRACE_LEN];

    // =========================================================================
    // Hash 1: id_com = Poseidon2(rev || salt || domain)
    // Input length = 9 + 9 + 3 = 21
    // Perms 0, 1, 2
    // =========================================================================
    {
        // Perm 0: fresh init, length 21, tag TAG_ID_COM, absorb rev[0..8]
        let mut state = sponge_initial_state(TAG_ID_COM, 21);
        for k in 0..RATE {
            state[CAPACITY + k] = witness.rev[k];
        }
        let perm0_output = run_permutation(
            &mut row_state,
            &mut row_x2,
            &mut row_x4,
            &mut row_x5,
            0,
            state,
        );

        // Perm 1: continue, absorb [rev[8], salt[0..7]]
        let mut state = perm0_output;
        state[8] = m31_add(state[8], witness.rev[8]);
        for i in 0..7 {
            state[9 + i] = m31_add(state[9 + i], witness.salt[i]);
        }
        let perm1_output = run_permutation(
            &mut row_state,
            &mut row_x2,
            &mut row_x4,
            &mut row_x5,
            1,
            state,
        );

        // Perm 2: continue, absorb [salt[7], salt[8], domain[0], domain[1], domain[2]]
        let mut state = perm1_output;
        state[8] = m31_add(state[8], witness.salt[7]);
        state[9] = m31_add(state[9], witness.salt[8]);
        state[10] = m31_add(state[10], domain[0]);
        state[11] = m31_add(state[11], domain[1]);
        state[12] = m31_add(state[12], domain[2]);
        let _perm2_output = run_permutation(
            &mut row_state,
            &mut row_x2,
            &mut row_x4,
            &mut row_x5,
            2,
            state,
        );
    }

    // =========================================================================
    // C2: (derived_internal, target) = squeeze2(rev || ctx)
    // Input length = 9 + 3 = 12
    // Perms 3, 4 (absorb), Perm 5 (second squeeze)
    // =========================================================================
    {
        // Perm 3: fresh init, length 12, tag TAG_DERIVE, absorb rev[0..8]
        let mut state = sponge_initial_state(TAG_DERIVE, 12);
        for k in 0..RATE {
            state[CAPACITY + k] = witness.rev[k];
        }
        let perm3_output = run_permutation(
            &mut row_state,
            &mut row_x2,
            &mut row_x4,
            &mut row_x5,
            3,
            state,
        );

        // Perm 4: continue, absorb [rev[8], ctx.alg_id, ctx.domain, ctx.index]; final perm → out0
        let mut state = perm3_output;
        state[8] = m31_add(state[8], witness.rev[8]);
        state[9] = m31_add(state[9], witness.ctx.alg_id);
        state[10] = m31_add(state[10], witness.ctx.domain);
        state[11] = m31_add(state[11], witness.ctx.index);
        let perm4_output = run_permutation(
            &mut row_state,
            &mut row_x2,
            &mut row_x4,
            &mut row_x5,
            4,
            state,
        );

        // Perm 5: no-absorb second squeeze → out1 = target
        let _perm5_output = run_permutation(
            &mut row_state,
            &mut row_x2,
            &mut row_x4,
            &mut row_x5,
            5,
            perm4_output,
        );
    }

    // =========================================================================
    // C3+C4: (auth, rp_com) = squeeze2(rev || ctx || tx_hash || domain || nonce)
    // Input length = 9 + 3 + 9 + 3 + 3 = 27
    // Perms 6, 7, 8, 9 (absorb), Perm 10 (second squeeze)
    // =========================================================================
    {
        // Perm 6: fresh init, length 27, tag TAG_AUTH, absorb rev[0..8]
        let mut state = sponge_initial_state(TAG_AUTH, 27);
        for k in 0..RATE {
            state[CAPACITY + k] = witness.rev[k];
        }
        let perm6_output = run_permutation(
            &mut row_state,
            &mut row_x2,
            &mut row_x4,
            &mut row_x5,
            6,
            state,
        );

        // Perm 7: continue, absorb [rev[8], ctx.alg_id, ctx.domain, ctx.index, tx_hash[0..4]]
        let mut state = perm6_output;
        state[8] = m31_add(state[8], witness.rev[8]);
        state[9] = m31_add(state[9], witness.ctx.alg_id);
        state[10] = m31_add(state[10], witness.ctx.domain);
        state[11] = m31_add(state[11], witness.ctx.index);
        state[12] = m31_add(state[12], public_inputs.tx_hash[0]);
        state[13] = m31_add(state[13], public_inputs.tx_hash[1]);
        state[14] = m31_add(state[14], public_inputs.tx_hash[2]);
        state[15] = m31_add(state[15], public_inputs.tx_hash[3]);
        let perm7_output = run_permutation(
            &mut row_state,
            &mut row_x2,
            &mut row_x4,
            &mut row_x5,
            7,
            state,
        );

        // Perm 8: continue, absorb [tx_hash[4..9], domain[0..3]]
        let mut state = perm7_output;
        state[8] = m31_add(state[8], public_inputs.tx_hash[4]);
        state[9] = m31_add(state[9], public_inputs.tx_hash[5]);
        state[10] = m31_add(state[10], public_inputs.tx_hash[6]);
        state[11] = m31_add(state[11], public_inputs.tx_hash[7]);
        state[12] = m31_add(state[12], public_inputs.tx_hash[8]);
        state[13] = m31_add(state[13], domain[0]);
        state[14] = m31_add(state[14], domain[1]);
        state[15] = m31_add(state[15], domain[2]);
        let perm8_output = run_permutation(
            &mut row_state,
            &mut row_x2,
            &mut row_x4,
            &mut row_x5,
            8,
            state,
        );

        // Perm 9: continue, absorb [nonce[0], nonce[1], nonce[2]]; final perm → out0 = auth
        let mut state = perm8_output;
        state[8] = m31_add(state[8], witness.nonce[0]);
        state[9] = m31_add(state[9], witness.nonce[1]);
        state[10] = m31_add(state[10], witness.nonce[2]);
        let perm9_output = run_permutation(
            &mut row_state,
            &mut row_x2,
            &mut row_x4,
            &mut row_x5,
            9,
            state,
        );

        // Perm 10: no-absorb second squeeze → out1 = rp_com
        let _perm10_output = run_permutation(
            &mut row_state,
            &mut row_x2,
            &mut row_x4,
            &mut row_x5,
            10,
            perm9_output,
        );
    }

    // =========================================================================
    // Fill every inactive row with fresh prover-only entropy. Stwo is not
    // zero-knowledge by default; deterministic padding leaves the committed
    // trace vulnerable to witness recovery from polynomial openings.
    // =========================================================================
    let mut rng = fresh_padding_rng()?;
    for row in ACTIVE_ROWS..TRACE_LEN {
        let state: [M31; STATE_WIDTH] = std::array::from_fn(|_| random_m31(&mut rng));
        let padding = PermRow::new(state, &[M31(0); STATE_WIDTH]);
        row_state[row] = padding.state;
        row_x2[row] = padding.x2;
        row_x4[row] = padding.x4;
        row_x5[row] = padding.x5;
    }

    // =========================================================================
    // Build column vectors
    // =========================================================================
    let mut columns: Vec<Vec<M31>> = Vec::with_capacity(NUM_MAIN_COLUMNS);

    // State columns (16)
    for k in 0..STATE_WIDTH {
        columns.push((0..TRACE_LEN).map(|row| row_state[row][k]).collect());
    }
    // x2 columns (16)
    for k in 0..STATE_WIDTH {
        columns.push((0..TRACE_LEN).map(|row| row_x2[row][k]).collect());
    }
    // x4 columns (16)
    for k in 0..STATE_WIDTH {
        columns.push((0..TRACE_LEN).map(|row| row_x4[row][k]).collect());
    }
    // x5 columns (16)
    for k in 0..STATE_WIDTH {
        columns.push((0..TRACE_LEN).map(|row| row_x5[row][k]).collect());
    }

    let active_then_random = |value: M31, rng: &mut ChaCha20Rng| {
        let mut column = vec![value; TRACE_LEN];
        for slot in column.iter_mut().skip(ACTIVE_ROWS) {
            *slot = random_m31(rng);
        }
        column
    };

    // Witness columns are constant only across active rows. Inactive rows are
    // independently masked so their low-degree extensions do not disclose REV.
    // w_rev[0..9]
    for k in 0..ELEMENTS_PER_BYTES32 {
        columns.push(active_then_random(witness.rev[k], &mut rng));
    }
    // w_salt[0..9]
    for k in 0..ELEMENTS_PER_BYTES32 {
        columns.push(active_then_random(witness.salt[k], &mut rng));
    }
    // w_nonce[0..3]
    for k in 0..ELEMENTS_PER_DOMAIN {
        columns.push(active_then_random(witness.nonce[k], &mut rng));
    }
    // w_ctx[0..3]
    columns.push(active_then_random(witness.ctx.alg_id, &mut rng));
    columns.push(active_then_random(witness.ctx.domain, &mut rng));
    columns.push(active_then_random(witness.ctx.index, &mut rng));
    // Bit and square columns of the rev, salt and nonce overflow limbs
    for (limb, bits) in OVERFLOW_LIMBS.iter().zip([
        witness.rev[ELEMENTS_PER_BYTES32 - 1],
        witness.salt[ELEMENTS_PER_BYTES32 - 1],
        witness.nonce[ELEMENTS_PER_DOMAIN - 1],
    ]) {
        columns.extend(limb_bit_columns(bits, limb.1, ACTIVE_ROWS, TRACE_LEN, &mut rng));
    }
    // w_tx_hash[0..9]
    for k in 0..ELEMENTS_PER_BYTES32 {
        columns.push(active_then_random(public_inputs.tx_hash[k], &mut rng));
    }
    // w_domain[0..3]
    for k in 0..ELEMENTS_PER_DOMAIN {
        columns.push(active_then_random(public_inputs.domain[k], &mut rng));
    }

    debug_assert_eq!(columns.len(), NUM_MAIN_COLUMNS);
    Ok(columns)
}

/// Run a single Poseidon2 permutation for `perm_idx`, filling the trace arrays.
/// Returns the permutation's output state.
fn run_permutation(
    row_state: &mut [[M31; STATE_WIDTH]],
    row_x2: &mut [[M31; STATE_WIDTH]],
    row_x4: &mut [[M31; STATE_WIDTH]],
    row_x5: &mut [[M31; STATE_WIDTH]],
    perm_idx: usize,
    init_state: [M31; STATE_WIDTH],
) -> [M31; STATE_WIDTH] {
    let base = perm_start_row(perm_idx);
    let rows = permutation_rows(&init_state);
    for (offset, row) in rows.iter().enumerate() {
        row_state[base + offset] = row.state;
        row_x2[base + offset] = row.x2;
        row_x4[base + offset] = row.x4;
        row_x5[base + offset] = row.x5;
    }
    rows[OUTPUT_OFFSET].state
}

/// Build a batch execution trace for N transactions, tiled side-by-side.
///
/// Each transaction occupies `ROWS_PER_TX` (264) active rows. The total trace
/// length is `2^log_trace_size`, with padding after the last transaction.
///
/// Witness columns are **tile-local**: each tx's witness fills only its tile's
/// rows, allowing different witness values per transaction.
pub(crate) fn build_batch_trace(
    witnesses: &[&ZkAceWitness],
    public_inputs: &[&ZkAcePublicInputs],
    replay_modes: &[ReplayMode],
    log_trace_size: u32,
) -> Result<Vec<Vec<M31>>, ZkAceError> {
    let num_txs = witnesses.len();
    let trace_len = 1usize << log_trace_size;

    // Build each tx's trace independently using the existing single-tx builder,
    // then merge into the batch trace at the correct offset.
    // This reuses all the sponge logic without duplication.
    let tx_traces: Vec<Vec<Vec<M31>>> = (0..num_txs)
        .map(|i| build_trace(witnesses[i], public_inputs[i], replay_modes[i]))
        .collect::<Result<_, _>>()?;

    // Initialize batch columns
    let mut columns: Vec<Vec<M31>> = (0..NUM_MAIN_COLUMNS)
        .map(|_| vec![M31(0); trace_len])
        .collect();

    // Copy each tx's active rows into the batch trace at the correct offset
    for (tx_idx, tx_trace) in tx_traces.iter().enumerate() {
        let base_row = tx_idx * ROWS_PER_TX;
        for col_idx in 0..NUM_MAIN_COLUMNS {
            for local_row in 0..ROWS_PER_TX {
                let global_row = base_row + local_row;
                if global_row < trace_len {
                    columns[col_idx][global_row] = tx_trace[col_idx][local_row];
                }
            }
        }
    }

    // Fill padding rows with fresh entropy; only active transaction tiles carry
    // real witness values.
    let total_active = num_txs * ROWS_PER_TX;
    if total_active < trace_len && total_active > 0 {
        let mut rng = fresh_padding_rng()?;
        for row in total_active..trace_len {
            let state: [M31; STATE_WIDTH] = std::array::from_fn(|_| random_m31(&mut rng));
            let padding = PermRow::new(state, &[M31(0); STATE_WIDTH]);
            for k in 0..STATE_WIDTH {
                columns[k][row] = padding.state[k];
                columns[STATE_WIDTH + k][row] = padding.x2[k];
                columns[2 * STATE_WIDTH + k][row] = padding.x4[k];
                columns[3 * STATE_WIDTH + k][row] = padding.x5[k];
            }
            for col_idx in 64..NUM_MAIN_COLUMNS {
                columns[col_idx][row] = random_m31(&mut rng);
            }
            for &(first, bits) in &OVERFLOW_LIMBS {
                for bit in first..first + bits {
                    let value = columns[bit][row];
                    columns[bit + bits][row] = value * value;
                }
            }
        }
    }

    Ok(columns)
}

/// (first bit column, bits) of the rev, salt and nonce overflow limbs; each
/// limb's square columns follow its bit columns.
const OVERFLOW_LIMBS: [(usize, usize); 3] = {
    let rev = 64 + 9 + 9 + 3 + 3;
    let salt = rev + 2 * BYTES32_OVERFLOW_BITS;
    let nonce = salt + 2 * BYTES32_OVERFLOW_BITS;
    [(rev, BYTES32_OVERFLOW_BITS), (salt, BYTES32_OVERFLOW_BITS), (nonce, DOMAIN_OVERFLOW_BITS)]
};

/// Bit columns of an overflow limb followed by their squares (see
/// `zk_ace::stwo::air::limb_bits`): the limb's bits on the first
/// `active_rows` rows, and on later rows a fresh random field element and
/// its square, like every other witness column.
pub(crate) fn limb_bit_columns(
    limb: M31,
    bits: usize,
    active_rows: usize,
    trace_len: usize,
    rng: &mut ChaCha20Rng,
) -> Vec<Vec<M31>> {
    let bit_columns: Vec<Vec<M31>> = (0..bits)
        .map(|bit| {
            let mut column = vec![M31((limb.0 >> bit) & 1); trace_len];
            for slot in column.iter_mut().skip(active_rows) {
                *slot = random_m31(rng);
            }
            column
        })
        .collect();
    let squares: Vec<Vec<M31>> = bit_columns
        .iter()
        .map(|column| column.iter().map(|&value| value * value).collect())
        .collect();
    bit_columns.into_iter().chain(squares).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::zk_prover::commitment::compute_public_inputs;
    use zk_ace::stwo::types::{DerivationContext, ELEMENTS_PER_HASH};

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
    fn trace_has_correct_dimensions() {
        let w = test_witness();
        let tx = test_tx_hash();
        let domain = test_domain();
        let pi = compute_public_inputs(&w, &tx, &domain, ReplayMode::NonceRegistry);
        let columns = build_trace(&w, &pi, ReplayMode::NonceRegistry).unwrap();
        assert_eq!(columns.len(), NUM_MAIN_COLUMNS);
        for col in &columns {
            assert_eq!(col.len(), TRACE_LEN);
        }
    }

    #[test]
    fn trace_output_matches_public_inputs() {
        let w = test_witness();
        let tx = test_tx_hash();
        let domain = test_domain();
        let pi = compute_public_inputs(&w, &tx, &domain, ReplayMode::NonceRegistry);
        let columns = build_trace(&w, &pi, ReplayMode::NonceRegistry).unwrap();

        // id_com output at row 71, state columns 8..16
        for k in 0..ELEMENTS_PER_HASH {
            assert_eq!(
                columns[CAPACITY + k][71],
                pi.id_com[k],
                "id_com mismatch at element {k}"
            );
        }
        // target output at row 143, state columns 8..16
        for k in 0..ELEMENTS_PER_HASH {
            assert_eq!(
                columns[CAPACITY + k][143],
                pi.target[k],
                "target mismatch at element {k}"
            );
        }
        // rp_com output at row 263, state columns 8..16
        for k in 0..ELEMENTS_PER_HASH {
            assert_eq!(
                columns[CAPACITY + k][263],
                pi.rp_com[k],
                "rp_com mismatch at element {k}"
            );
        }
    }

    #[test]
    fn trace_matches_native_hash() {
        // Verify that the step-by-step trace produces the same results as the native hash
        let w = test_witness();
        let tx = test_tx_hash();
        let domain = test_domain();

        // Compute with native hash
        let id_com = compute_id_com(&w.rev, &w.salt, &domain);
        let target = compute_target(&w.rev, &w.ctx);

        let pi = compute_public_inputs(&w, &tx, &domain, ReplayMode::NonceRegistry);
        assert_eq!(pi.id_com, id_com);
        assert_eq!(pi.target, target);

        // Build trace and check outputs
        let columns = build_trace(&w, &pi, ReplayMode::NonceRegistry).unwrap();
        for k in 0..ELEMENTS_PER_HASH {
            assert_eq!(columns[CAPACITY + k][71], id_com[k]);
            assert_eq!(columns[CAPACITY + k][143], target[k]);
        }
    }

    #[test]
    fn trace_nullifier_mode() {
        let w = test_witness();
        let tx = test_tx_hash();
        let domain = test_domain();
        let pi = compute_public_inputs(&w, &tx, &domain, ReplayMode::NullifierSet);
        let columns = build_trace(&w, &pi, ReplayMode::NullifierSet).unwrap();

        // rp_com output at row 263
        for k in 0..ELEMENTS_PER_HASH {
            assert_eq!(
                columns[CAPACITY + k][263],
                pi.rp_com[k],
                "rp_com nullifier mismatch at element {k}"
            );
        }
    }
}
