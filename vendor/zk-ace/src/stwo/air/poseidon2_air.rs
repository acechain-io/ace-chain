//! Poseidon2 round relations shared by every AIR built on the permutation.
//!
//! The ZK-ACE (single and batch), HFI Pay claim and private-note circuits lay
//! out a permutation the same way (see `schedule::ROWS_PER_PERM`), so they
//! constrain it with the same function. One copy of these relations is what
//! the reference test in `native::hash` covers.

use stwo::core::fields::m31::M31;
use stwo_constraint_framework::EvalAtRow;

use crate::stwo::native::hash::{INTERNAL_DIAG, STATE_WIDTH};

/// Constrain one row of a permutation.
///
/// - S-box decomposition of `state + rc` on every row (the round constants
///   are zero on input, output and padding rows).
/// - `is_linear`: the next row is the initial external linear layer of this row.
/// - `is_full`: the next row is the external linear layer of the S-box outputs.
/// - `is_partial`: the next row is the internal linear layer of the state with
///   element 0 replaced by its S-box output.
#[allow(clippy::too_many_arguments)]
pub fn constrain_permutation_row<E: EvalAtRow>(
    eval: &mut E,
    rc: &[E::F],
    is_linear: &E::F,
    is_full: &E::F,
    is_partial: &E::F,
    state_curr: &[E::F],
    state_next: &[E::F],
    x2: &[E::F],
    x4: &[E::F],
    x5: &[E::F],
) {
    for k in 0..STATE_WIDTH {
        let shifted = state_curr[k].clone() + rc[k].clone();
        eval.add_constraint(x2[k].clone() - shifted.clone() * shifted.clone());
        eval.add_constraint(x4[k].clone() - x2[k].clone() * x2[k].clone());
        eval.add_constraint(x5[k].clone() - x4[k].clone() * shifted);
    }

    let initial = mds_light_exprs(state_curr.to_vec());
    for j in 0..STATE_WIDTH {
        eval.add_constraint(is_linear.clone() * (state_next[j].clone() - initial[j].clone()));
    }

    let external = mds_light_exprs(x5.to_vec());
    for j in 0..STATE_WIDTH {
        eval.add_constraint(is_full.clone() * (state_next[j].clone() - external[j].clone()));
    }

    let mut internal_input = Vec::with_capacity(STATE_WIDTH);
    internal_input.push(x5[0].clone());
    internal_input.extend(state_curr[1..STATE_WIDTH].iter().cloned());
    let internal = internal_linear_exprs(internal_input);
    for j in 0..STATE_WIDTH {
        eval.add_constraint(is_partial.clone() * (state_next[j].clone() - internal[j].clone()));
    }
}

fn apply_mat4_exprs<F>(x: &mut [F; 4])
where
    F: Clone + std::ops::Add<Output = F>,
{
    let t01 = x[0].clone() + x[1].clone();
    let t23 = x[2].clone() + x[3].clone();
    let t0123 = t01.clone() + t23.clone();
    let t01123 = t0123.clone() + x[1].clone();
    let t01233 = t0123 + x[3].clone();
    let x0 = x[0].clone();
    let x2 = x[2].clone();
    x[3] = t01233.clone() + x0.clone() + x0;
    x[1] = t01123.clone() + x2.clone() + x2;
    x[0] = t01123 + t01;
    x[2] = t01233 + t23;
}

/// `native::hash::mds_light` over constraint expressions.
pub fn mds_light_exprs<F>(mut state: Vec<F>) -> Vec<F>
where
    F: Clone + std::ops::Add<Output = F>,
{
    for chunk_start in (0..STATE_WIDTH).step_by(4) {
        let mut chunk = [
            state[chunk_start].clone(),
            state[chunk_start + 1].clone(),
            state[chunk_start + 2].clone(),
            state[chunk_start + 3].clone(),
        ];
        apply_mat4_exprs(&mut chunk);
        for (i, value) in chunk.into_iter().enumerate() {
            state[chunk_start + i] = value;
        }
    }
    let sums = [
        state[0].clone() + state[4].clone() + state[8].clone() + state[12].clone(),
        state[1].clone() + state[5].clone() + state[9].clone() + state[13].clone(),
        state[2].clone() + state[6].clone() + state[10].clone() + state[14].clone(),
        state[3].clone() + state[7].clone() + state[11].clone() + state[15].clone(),
    ];
    for (i, slot) in state.iter_mut().enumerate() {
        *slot = slot.clone() + sums[i % 4].clone();
    }
    state
}

/// `native::hash::internal_linear` over constraint expressions.
pub fn internal_linear_exprs<F>(state: Vec<F>) -> Vec<F>
where
    F: Clone + std::ops::Add<Output = F> + std::ops::Mul<M31, Output = F>,
{
    let mut sum = state[0].clone();
    for item in state.iter().skip(1) {
        sum = sum + item.clone();
    }
    state
        .into_iter()
        .enumerate()
        .map(|(i, value)| value * M31(INTERNAL_DIAG[i]) + sum.clone())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stwo::native::hash::{internal_linear, mds_light};

    #[test]
    fn expression_layers_match_the_native_layers() {
        let input: [M31; STATE_WIDTH] = std::array::from_fn(|i| M31(0x1234_567 * (i as u32 + 3)));
        let mut native = input;
        mds_light(&mut native);
        assert_eq!(mds_light_exprs(input.to_vec()), native.to_vec());

        let mut native = input;
        internal_linear(&mut native);
        assert_eq!(internal_linear_exprs(input.to_vec()), native.to_vec());
    }
}
