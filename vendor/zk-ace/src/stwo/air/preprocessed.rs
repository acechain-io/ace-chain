//! Preprocessed trace generation for the ZK-ACE Poseidon2 circuit.
//!
//! Generates the preprocessed (public) columns that encode the computation
//! schedule: round constants, round-type selectors, perm-init selectors,
//! and output selectors.

use stwo::core::fields::m31::M31;

use super::schedule::*;

/// Names for the preprocessed columns, in the order they are read by the AIR.
pub fn preprocessed_column_names() -> Vec<String> {
    let mut names = Vec::with_capacity(NUM_PREPROCESSED_COLUMNS);
    for i in 0..STATE_WIDTH {
        names.push(format!("rc_{i}"));
    }
    names.push("is_full".into());
    names.push("is_partial".into());
    names.push("is_padding".into());
    for i in 0..NUM_PERMS {
        names.push(format!("is_init_perm_{i}"));
    }
    names.push("is_output_idcom".into());
    names.push("is_output_target".into());
    names.push("is_output_rpcom".into());
    names.push("is_padding_start".into());
    names.push("is_linear".into());
    assert_eq!(names.len(), NUM_PREPROCESSED_COLUMNS);
    names
}

/// Generate all preprocessed trace columns.
///
/// Each returned `Vec<M31>` has length `TRACE_LEN` (512).
/// Column order matches `preprocessed_column_names()`.
pub fn generate_preprocessed_trace() -> Vec<Vec<M31>> {
    let rc_all = round_constants();
    let mut columns: Vec<Vec<M31>> = (0..NUM_PREPROCESSED_COLUMNS)
        .map(|_| vec![M31(0); TRACE_LEN])
        .collect();

    // Column index helpers
    let rc_col = |i: usize| i; // 0..15
    let is_full_col = 16;
    let is_partial_col = 17;
    let is_padding_col = 18;
    let is_init_perm_col = |p: usize| 19 + p; // 19..29
    let is_output_idcom_col = 30;
    let is_output_target_col = 31;
    let is_output_rpcom_col = 32;
    let is_padding_start_col = 33;
    let is_linear_col = 34;

    // Bind the first permutation directly at its first row. Keeping this
    // selector on the final padding row would force secret witness values back
    // into otherwise randomized padding.
    columns[is_init_perm_col(0)][0] = M31(1);

    for row in 0..TRACE_LEN {
        match row_kind(row) {
            RowKind::InitialLinear => {
                columns[is_linear_col][row] = M31(1);
            }
            RowKind::FullRound { round } => {
                columns[is_full_col][row] = M31(1);
                for k in 0..STATE_WIDTH {
                    columns[rc_col(k)][row] = rc_all[round][k];
                }
            }
            RowKind::PartialRound { round } => {
                columns[is_partial_col][row] = M31(1);
                for k in 0..STATE_WIDTH {
                    columns[rc_col(k)][row] = rc_all[round][k];
                }
            }
            RowKind::PermOutput { perm } => {
                // Output rows are special: they define the transition to the next perm's
                // initial state. Set the is_init_perm_N selector for the NEXT perm.
                let next_perm = perm + 1;
                if next_perm < NUM_PERMS {
                    columns[is_init_perm_col(next_perm)][row] = M31(1);
                }

                // Output selectors for hash outputs
                match perm {
                    2 => columns[is_output_idcom_col][row] = M31(1),
                    5 => columns[is_output_target_col][row] = M31(1),
                    10 => {
                        columns[is_output_rpcom_col][row] = M31(1);
                        columns[is_padding_start_col][row] = M31(1);
                    }
                    _ => {}
                }
            }
            RowKind::Padding => {
                columns[is_padding_col][row] = M31(1);
            }
        }
    }

    columns
}

/// Generate preprocessed trace columns for a batch of N transactions.
///
/// Tiles the selector pattern N times, adds the batch-only selectors and
/// per-row public-input columns, and puts `is_linear` last (column 72).
///
/// Total columns: `NUM_BATCH_PREPROCESSED_COLUMNS` (73).
pub fn generate_batch_preprocessed_trace(
    log_trace_size: u32,
    num_txs: usize,
    all_pis: &[crate::stwo::types::ZkAcePublicInputs],
) -> Vec<Vec<M31>> {
    let trace_len = 1usize << log_trace_size;
    let num_cols = NUM_BATCH_PREPROCESSED_COLUMNS;

    let rc_all = round_constants();
    let mut columns: Vec<Vec<M31>> = (0..num_cols).map(|_| vec![M31(0); trace_len]).collect();

    // Column indices (same as single-tx, plus tile boundary)
    let rc_col = |i: usize| i;
    let is_full_col = 16;
    let is_partial_col = 17;
    let is_padding_col = 18;
    let is_init_perm_col = |p: usize| 19 + p;
    let is_output_idcom_col = 30;
    let is_output_target_col = 31;
    let is_output_rpcom_col = 32;
    let is_padding_start_col = 33;
    let is_tile_boundary_col = 34;
    let is_inter_tile_init_col = 35;

    // PI columns
    let pi_id_com_col = |i: usize| 36 + i;
    let pi_tx_hash_col = |i: usize| 44 + i;
    let pi_domain_col = |i: usize| 53 + i;
    let pi_target_col = |i: usize| 56 + i;
    let pi_rp_com_col = |i: usize| 64 + i;
    let is_linear_col = 72;

    for row in 0..trace_len {
        let (kind, tx_idx) = batch_row_kind(row, num_txs);

        if tx_idx < num_txs {
            let pi = &all_pis[tx_idx];
            for k in 0..crate::stwo::types::ELEMENTS_PER_HASH {
                columns[pi_id_com_col(k)][row] = pi.id_com[k];
                columns[pi_target_col(k)][row] = pi.target[k];
                columns[pi_rp_com_col(k)][row] = pi.rp_com[k];
            }
            for k in 0..crate::stwo::types::ELEMENTS_PER_BYTES32 {
                columns[pi_tx_hash_col(k)][row] = pi.tx_hash[k];
            }
            for k in 0..crate::stwo::types::ELEMENTS_PER_DOMAIN {
                columns[pi_domain_col(k)][row] = pi.domain[k];
            }
        }

        match kind {
            RowKind::InitialLinear => {
                columns[is_linear_col][row] = M31(1);
            }
            RowKind::FullRound { round } => {
                columns[is_full_col][row] = M31(1);
                for k in 0..STATE_WIDTH {
                    columns[rc_col(k)][row] = rc_all[round][k];
                }
            }
            RowKind::PartialRound { round } => {
                columns[is_partial_col][row] = M31(1);
                for k in 0..STATE_WIDTH {
                    columns[rc_col(k)][row] = rc_all[round][k];
                }
            }
            RowKind::PermOutput { perm } => {
                let next_perm = perm + 1;
                if next_perm < NUM_PERMS {
                    columns[is_init_perm_col(next_perm)][row] = M31(1);
                }
                match perm {
                    2 => columns[is_output_idcom_col][row] = M31(1),
                    5 => columns[is_output_target_col][row] = M31(1),
                    10 => {
                        columns[is_output_rpcom_col][row] = M31(1);
                        // Only set padding_start if this is the LAST tx's perm 10.
                        // For intermediate txs, the next row is the next tile's
                        // perm 0 init (NOT padding), so padding_start must be 0.
                        let is_last_tx = tx_idx == num_txs - 1;
                        if is_last_tx {
                            columns[is_padding_start_col][row] = M31(1);
                        }
                    }
                    _ => {}
                }
            }
            RowKind::Padding => {
                columns[is_padding_col][row] = M31(1);
            }
        }

        // is_tile_boundary: relaxes witness constancy so w[row+1] can differ from w[row].
        // Padding has its own selector, including the wrap from the last row to row zero.
        if is_tile_boundary(row, num_txs) {
            columns[is_tile_boundary_col][row] = M31(1);
        }

        // is_inter_tile_init: at the FIRST row of each tile (row 0, 264, 528, ...).
        // Constrains state_curr (not state_next) for the fresh init pattern and binds PI
        // witness columns (tx_hash, domain) at every tile boundary including tile 0.
        {
            let total_active = num_txs * ROWS_PER_TX;
            if row < total_active && row % ROWS_PER_TX == 0 {
                columns[is_inter_tile_init_col][row] = M31(1);
            }
        }
    }

    columns
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preprocessed_column_count() {
        let cols = generate_preprocessed_trace();
        assert_eq!(cols.len(), NUM_PREPROCESSED_COLUMNS);
        for col in &cols {
            assert_eq!(col.len(), TRACE_LEN);
        }
    }

    #[test]
    fn init_perm_selectors_are_at_correct_rows() {
        let cols = generate_preprocessed_trace();
        // Perm 0 is pinned directly at row zero so padding remains random.
        assert_eq!(cols[19][0], M31(1));
        assert_eq!(cols[19][511], M31(0));
        // is_init_perm_1 at row 23 (perm 0 output)
        assert_eq!(cols[20][23], M31(1));
        // is_init_perm_3 at row 71 (perm 2 output)
        assert_eq!(cols[22][71], M31(1));
    }

    #[test]
    fn linear_layer_rows_are_each_permutation_input_row() {
        let cols = generate_preprocessed_trace();
        for row in 0..TRACE_LEN {
            let expected = row < ACTIVE_ROWS && row % ROWS_PER_PERM == 0;
            assert_eq!(cols[34][row], M31(expected as u32), "row {row}");
            if expected {
                for k in 0..STATE_WIDTH {
                    assert_eq!(cols[k][row], M31(0), "no round constants on a linear row");
                }
            }
        }
    }

    #[test]
    fn output_selectors_at_correct_rows() {
        let cols = generate_preprocessed_trace();
        // id_com output at row 71 (perm 2 output)
        assert_eq!(cols[30][71], M31(1));
        // target output at row 143 (perm 5 output)
        assert_eq!(cols[31][143], M31(1));
        // rp_com output at row 263 (perm 10 output)
        assert_eq!(cols[32][263], M31(1));
    }

    #[test]
    fn names_match_count() {
        let names = preprocessed_column_names();
        assert_eq!(names.len(), NUM_PREPROCESSED_COLUMNS);
    }
}
