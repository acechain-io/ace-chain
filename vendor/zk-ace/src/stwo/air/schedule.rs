//! Computation schedule for the ZK-ACE Poseidon2 constraint circuit.
//!
//! Defines constants, row classification, and round-constant generation
//! for the 11-permutation trace layout.
//!
//! ## Batch proving
//!
//! For batch proving, N transactions are tiled side-by-side in a single
//! trace of size `2^ceil(log2(N * ROWS_PER_TX))`.  Each tile occupies
//! `ROWS_PER_TX = 264` active rows (11 Poseidon2 permutations × 24 rows).
//! Functions that depend on tile position accept a `tx_idx` offset.

use stwo::core::fields::m31::M31;

// ── Single-tx constants (backward compatibility) ──

pub const LOG_TRACE_SIZE: u32 = 9;
pub const TRACE_LEN: usize = 1 << LOG_TRACE_SIZE; // 512

// The permutation itself is defined once, in `native::hash`.
pub use crate::stwo::native::hash::{
    is_full_round_idx, round_constants, CAPACITY, FULL_ROUNDS_BEGIN, FULL_ROUNDS_END,
    PARTIAL_ROUNDS, RATE, STATE_WIDTH, TOTAL_ROUNDS,
};

/// Rows of one permutation: the input row, one row for the initial external
/// linear layer, one row per round and the output row.
pub const ROWS_PER_PERM: usize = TOTAL_ROUNDS + 2; // 24
/// Offset of a permutation's output row within its rows.
pub const OUTPUT_OFFSET: usize = TOTAL_ROUNDS + 1; // 23
pub const NUM_PERMS: usize = 11;
pub const ACTIVE_ROWS: usize = NUM_PERMS * ROWS_PER_PERM; // 264
/// Rows filled with fresh prover entropy in a single-transaction trace.
pub const RANDOM_ROWS: usize = TRACE_LEN - ACTIVE_ROWS; // 248

/// Alias for batch proving: the number of active rows per transaction tile.
pub const ROWS_PER_TX: usize = ACTIVE_ROWS; // 264

/// Conservative masking floor for tiled proofs. The current FRI profile
/// reveals roughly 78 equations per committed column. An overflow-limb bit
/// column and its square column carry the same random value on a padding row,
/// so one value is exposed through both columns (about 156 equations); keep
/// substantially more fresh rows than that even when active tiles nearly fill
/// a power-of-two trace.
pub const MIN_BATCH_RANDOM_ROWS: usize = 256;

/// Bits of the overflow limb of a 32-byte value (REV, salt).
pub const BYTES32_OVERFLOW_BITS: usize = 8;
/// Bits of the overflow limb of a u64 value (nonce).
pub const DOMAIN_OVERFLOW_BITS: usize = 2;
/// Bit columns of the REV, salt and nonce overflow limbs.
pub const OVERFLOW_BIT_COLUMNS: usize = 2 * BYTES32_OVERFLOW_BITS + DOMAIN_OVERFLOW_BITS; // 18

/// Number of main trace columns: 16 state + 16 x2 + 16 x4 + 16 x5 + 72 witness = 136.
pub const NUM_MAIN_COLUMNS: usize = 64 + NUM_WITNESS_COLUMNS;

/// Private witness columns: REV, salt, nonce, derivation context, then the
/// bit decompositions of the REV, salt and nonce overflow limbs, each limb's
/// bit columns followed by their squares (see `limb_bits`).
pub const NUM_PRIVATE_WITNESS_COLUMNS: usize = 9 + 9 + 3 + 3 + 2 * OVERFLOW_BIT_COLUMNS; // 60
/// Public-input copies held in the trace: tx_hash and domain.
pub const NUM_PUBLIC_TRACE_COLUMNS: usize = 9 + 3; // 12

/// Number of witness/PI trace columns.
pub const NUM_WITNESS_COLUMNS: usize = NUM_PRIVATE_WITNESS_COLUMNS + NUM_PUBLIC_TRACE_COLUMNS; // 72

/// Number of preprocessed columns for single-tx mode
/// (round constants, three row selectors, 11 init selectors, three output
/// selectors, padding start, initial linear layer).
pub const NUM_PREPROCESSED_COLUMNS: usize = 16 + 3 + 11 + 3 + 1 + 1; // 35

/// Additional preprocessed columns for batch mode:
/// - `is_tile_boundary` (col 34): witness constancy relaxation
/// - `is_inter_tile_init` (col 35): perm 0 init at tile start (checks state_curr, not state_next)
/// - `pi_id_com` (cols 36..44): 8 columns for id_com
/// - `pi_tx_hash` (cols 44..53): 9 columns for tx_hash
/// - `pi_domain` (cols 53..56): 3 columns for domain
/// - `pi_target` (cols 56..64): 8 columns for target
/// - `pi_rp_com` (cols 64..72): 8 columns for rp_com
/// - `is_linear` (col 72): initial linear layer rows, read last
pub const NUM_BATCH_PREPROCESSED_COLUMNS: usize = NUM_PREPROCESSED_COLUMNS + 2 + 36; // 73

// ── Batch-aware functions ──

/// Compute the minimum `log_trace_size` to fit `num_txs` transaction tiles.
///
/// Returns `LOG_TRACE_SIZE` (9) when `num_txs <= 1` for backward compatibility.
pub fn compute_batch_log_trace_size(num_txs: usize) -> u32 {
    if num_txs <= 1 {
        return LOG_TRACE_SIZE;
    }
    let total_active = num_txs * ROWS_PER_TX;
    let required_rows = total_active.saturating_add(MIN_BATCH_RANDOM_ROWS);
    let mut log_size = 0u32;
    while (1usize << log_size) < required_rows {
        log_size += 1;
    }
    log_size
}

/// Start row of permutation `perm` within transaction tile `tx_idx`.
pub fn batch_perm_start_row(perm: usize, tx_idx: usize) -> usize {
    tx_idx * ROWS_PER_TX + perm * ROWS_PER_PERM
}

/// End row (final output) of permutation `perm` within transaction tile `tx_idx`.
pub fn batch_perm_end_row(perm: usize, tx_idx: usize) -> usize {
    batch_perm_start_row(perm, tx_idx) + OUTPUT_OFFSET
}

/// Classify a row within a batch trace.
///
/// Returns `(RowKind, tx_idx)` where `tx_idx` identifies which transaction
/// tile the row belongs to.  Padding rows return `tx_idx = num_txs`.
pub fn batch_row_kind(row: usize, num_txs: usize) -> (RowKind, usize) {
    let total_active = num_txs * ROWS_PER_TX;
    if row >= total_active {
        return (RowKind::Padding, num_txs);
    }
    let tx_idx = row / ROWS_PER_TX;
    let local_row = row % ROWS_PER_TX;
    (perm_row_kind(local_row), tx_idx)
}

/// Check if a row is a tile boundary transition point.
///
/// Returns true for the LAST row of each non-final tile (row 263, 527, ...).
/// At these rows, the witness constancy constraint is relaxed so that
/// `w[row+1]` (the next tile's witness) can differ from `w[row]`.
pub fn is_tile_boundary(row: usize, num_txs: usize) -> bool {
    if num_txs <= 1 {
        return false;
    }
    // Last row of a non-final tile: row = (tx_idx + 1) * ROWS_PER_TX - 1
    // e.g., for tx 0: row 263, for tx 1: row 527
    let next_row = row + 1;
    next_row > 0 && next_row < num_txs * ROWS_PER_TX && next_row % ROWS_PER_TX == 0
}

// ── Original single-tx functions (unchanged) ──

/// Start row of permutation `perm` (0-indexed).
pub fn perm_start_row(perm: usize) -> usize {
    perm * ROWS_PER_PERM
}

/// End row (final output) of permutation `perm`.
pub fn perm_end_row(perm: usize) -> usize {
    perm_start_row(perm) + OUTPUT_OFFSET
}

/// Row classification for constraint selection.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum RowKind {
    /// The permutation's input row: the next row applies the initial
    /// external linear layer.
    InitialLinear,
    /// Full-round transition row (S-box on all 16 elements).
    FullRound { round: usize },
    /// Partial-round transition row (S-box on element 0 only).
    PartialRound { round: usize },
    /// Permutation output row (last row of a perm, before next perm boundary).
    PermOutput { perm: usize },
    /// Padding row (inactive).
    Padding,
}

/// Classify a row by its function in the trace (single-tx mode).
pub fn row_kind(row: usize) -> RowKind {
    if row >= ACTIVE_ROWS {
        return RowKind::Padding;
    }
    perm_row_kind(row)
}

/// Classify an active row by its offset within its permutation.
///
/// Offset 0 holds the permutation's input, offset `r + 1` the input of round
/// `r`, and offset `OUTPUT_OFFSET` the permutation's output.
pub fn perm_row_kind(row: usize) -> RowKind {
    let perm = row / ROWS_PER_PERM;
    let offset = row % ROWS_PER_PERM;
    if offset == 0 {
        RowKind::InitialLinear
    } else if offset == OUTPUT_OFFSET {
        RowKind::PermOutput { perm }
    } else {
        let round = offset - 1;
        if is_full_round_idx(round) {
            RowKind::FullRound { round }
        } else {
            RowKind::PartialRound { round }
        }
    }
}

/// One trace row of a permutation: the state and the S-box intermediates of
/// `state + rc`, where `rc` is the row's round constants (zero on the input
/// and output rows).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct PermRow {
    pub state: [M31; STATE_WIDTH],
    pub x2: [M31; STATE_WIDTH],
    pub x4: [M31; STATE_WIDTH],
    pub x5: [M31; STATE_WIDTH],
}

impl PermRow {
    /// A row whose round constants are `rc`.
    pub fn new(state: [M31; STATE_WIDTH], rc: &[M31; STATE_WIDTH]) -> Self {
        use crate::stwo::native::hash::{m31_add, m31_mul};
        let mut x2 = [M31(0); STATE_WIDTH];
        let mut x4 = [M31(0); STATE_WIDTH];
        let mut x5 = [M31(0); STATE_WIDTH];
        for k in 0..STATE_WIDTH {
            let x = m31_add(state[k], rc[k]);
            x2[k] = m31_mul(x, x);
            x4[k] = m31_mul(x2[k], x2[k]);
            x5[k] = m31_mul(x4[k], x);
        }
        Self { state, x2, x4, x5 }
    }
}

/// Round constants the preprocessed trace holds at `offset` within a permutation.
pub fn round_constants_at_offset(offset: usize) -> [M31; STATE_WIDTH] {
    if offset == 0 || offset >= OUTPUT_OFFSET {
        [M31(0); STATE_WIDTH]
    } else {
        round_constants()[offset - 1]
    }
}

/// The `ROWS_PER_PERM` trace rows of one permutation of `input`.
///
/// States come from [`crate::stwo::native::hash::poseidon2_permutation_trace`],
/// so the trace proves the permutation the chain computes.
pub fn permutation_rows(input: &[M31; STATE_WIDTH]) -> Vec<PermRow> {
    let states = crate::stwo::native::hash::poseidon2_permutation_trace(input);
    debug_assert_eq!(states.len(), ROWS_PER_PERM);
    states
        .into_iter()
        .enumerate()
        .map(|(offset, state)| PermRow::new(state, &round_constants_at_offset(offset)))
        .collect()
}

/// Reorder a column from coset (step) order to circle-domain natural order.
///
/// The Stwo `CircleEvaluation::new(domain, data)` expects data in circle-domain
/// order, but `build_trace` and `generate_preprocessed_trace` produce data in
/// coset order (step 0, step 1, ...).  The coset-to-circle-domain mapping is:
///
///   circle_domain[i]       = coset[2*i]          for i < n/2
///   circle_domain[n-1-i]   = coset[2*i + 1]      for i < n/2
///
/// Equivalently, for each circle-domain index `cd`:
///   coset_idx = circle_domain_index_to_coset_index(cd, log_size)
///   circle_data[cd] = coset_data[coset_idx]
pub fn coset_order_to_circle_domain_order(coset_data: &[M31]) -> Vec<M31> {
    let n = coset_data.len();
    let half = n / 2;
    let mut out = vec![M31(0); n];
    for i in 0..half {
        out[i] = coset_data[2 * i];
    }
    for i in 0..half {
        out[n - 1 - i] = coset_data[2 * i + 1];
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn active_rows_fit_in_trace() {
        assert!(ACTIVE_ROWS <= TRACE_LEN);
        assert_eq!(ACTIVE_ROWS, 264);
        assert_eq!(RANDOM_ROWS, 248);
        assert_eq!(TOTAL_ROUNDS, 22);
    }

    #[test]
    fn permutation_rows_end_at_the_native_permutation() {
        let input: [M31; STATE_WIDTH] = std::array::from_fn(|i| M31(i as u32 * 7 + 1));
        let rows = permutation_rows(&input);
        assert_eq!(rows.len(), ROWS_PER_PERM);
        assert_eq!(rows[0].state, input);
        let mut expected = input;
        crate::stwo::native::hash::poseidon2_permutation(&mut expected);
        assert_eq!(rows[OUTPUT_OFFSET].state, expected);
    }

    #[test]
    fn every_batch_keeps_a_conservative_random_row_margin() {
        for num_txs in 2..=64 {
            let trace_len = 1usize << compute_batch_log_trace_size(num_txs);
            assert!(trace_len - num_txs * ROWS_PER_TX >= MIN_BATCH_RANDOM_ROWS);
        }
    }

    #[test]
    fn perm_layout() {
        assert_eq!(perm_start_row(0), 0);
        assert_eq!(perm_end_row(0), 23);
        assert_eq!(perm_start_row(1), 24);
        assert_eq!(perm_end_row(10), 263);
    }

    #[test]
    fn row_classification() {
        // First row of perm 0: its input, followed by the initial linear layer
        assert!(matches!(row_kind(0), RowKind::InitialLinear));
        // Row 1 of perm 0: round 0 (full)
        assert!(matches!(row_kind(1), RowKind::FullRound { round: 0 }));
        // Row 5 of perm 0: round 4 (partial)
        assert!(matches!(row_kind(5), RowKind::PartialRound { round: 4 }));
        // Row 23 of perm 0: output
        assert!(matches!(row_kind(23), RowKind::PermOutput { perm: 0 }));
        // Row 24: perm 1 input
        assert!(matches!(row_kind(24), RowKind::InitialLinear));
        // Padding
        assert!(matches!(row_kind(264), RowKind::Padding));
        assert!(matches!(row_kind(511), RowKind::Padding));
    }

    // ── Batch tests ──

    #[test]
    fn batch_log_trace_size_single_tx() {
        assert_eq!(compute_batch_log_trace_size(0), LOG_TRACE_SIZE);
        assert_eq!(compute_batch_log_trace_size(1), LOG_TRACE_SIZE);
    }

    #[test]
    fn batch_log_trace_size_multi_tx() {
        // 2 txs = 528 active rows + 128 random → need 2^10 = 1024
        assert_eq!(compute_batch_log_trace_size(2), 10);
        // 4 txs = 1056 active rows + 128 random → need 2^11 = 2048
        assert_eq!(compute_batch_log_trace_size(4), 11);
        // 8 txs = 2112 active rows + 128 random → need 2^12 = 4096
        assert_eq!(compute_batch_log_trace_size(8), 12);
    }

    #[test]
    fn batch_perm_layout() {
        // TX 0 perm 0: rows 0..23
        assert_eq!(batch_perm_start_row(0, 0), 0);
        assert_eq!(batch_perm_end_row(0, 0), 23);
        // TX 0 perm 10: rows 240..263
        assert_eq!(batch_perm_end_row(10, 0), 263);
        // TX 1 perm 0: rows 264..287
        assert_eq!(batch_perm_start_row(0, 1), 264);
        assert_eq!(batch_perm_end_row(0, 1), 287);
        // TX 1 perm 10: rows 504..527
        assert_eq!(batch_perm_end_row(10, 1), 527);
    }

    #[test]
    fn batch_row_kind_classifies_correctly() {
        let num_txs = 2;
        // TX 0, row 0: input of perm 0
        assert_eq!(batch_row_kind(0, num_txs), (RowKind::InitialLinear, 0));
        // TX 0, row 1: full round
        assert_eq!(
            batch_row_kind(1, num_txs),
            (RowKind::FullRound { round: 0 }, 0)
        );
        // TX 0, row 263: output of perm 10
        assert_eq!(
            batch_row_kind(263, num_txs),
            (RowKind::PermOutput { perm: 10 }, 0)
        );
        // TX 1, row 264: input of perm 0 of tx 1
        assert_eq!(batch_row_kind(264, num_txs), (RowKind::InitialLinear, 1));
        // TX 1, row 527: output of perm 10
        assert_eq!(
            batch_row_kind(527, num_txs),
            (RowKind::PermOutput { perm: 10 }, 1)
        );
        // Padding
        assert_eq!(batch_row_kind(528, num_txs), (RowKind::Padding, num_txs));
    }

    #[test]
    fn tile_boundary_detection() {
        // is_tile_boundary at LAST row of non-final tile
        assert!(!is_tile_boundary(0, 2));
        assert!(is_tile_boundary(263, 2)); // last row of tx 0
        assert!(!is_tile_boundary(264, 2)); // first row of tx 1
        assert!(!is_tile_boundary(265, 2));
        assert!(!is_tile_boundary(527, 2)); // last row of tx 1 (final tile, not boundary)
                                            // Single tx: no boundaries
        assert!(!is_tile_boundary(0, 1));
        assert!(!is_tile_boundary(263, 1));
    }
}
