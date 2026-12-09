//! Bit decomposition of an overflow limb.
//!
//! The 32-byte and u64 encodings put the top bit of each 32-bit word into an
//! overflow limb, which is a bit field (8 bits for 32 bytes, 2 for a u64).
//! Without a decomposition the limb could be any M31 value, so a circuit
//! would accept values that no byte string encodes.
//!
//! Each bit column has a square column. A bit column is constant across the
//! active rows, so it is a bit if it is a bit on the row where the limb is
//! recomposed: there `square = bit` and on every row `square = bit * bit`.
//! Padding rows of both columns carry a fresh random field element and its
//! square, so they mask the committed polynomials like every other witness
//! column; a booleanity constraint on every row would restrict them to one
//! random bit each and leave the openings solvable for the active bits.
//!
//! Trace layout per limb: the bit columns (least significant first), then
//! one square column per bit in the same order.

use stwo::core::fields::m31::M31;
use stwo_constraint_framework::{EvalAtRow, ORIGINAL_TRACE_IDX};

/// Main trace columns of a limb with `bits` bits.
pub const fn limb_bit_columns(bits: usize) -> usize {
    2 * bits
}

pub(crate) struct LimbBits<E: EvalAtRow> {
    curr: Vec<E::F>,
    next: Vec<E::F>,
    squares: Vec<E::F>,
}

impl<E: EvalAtRow> LimbBits<E> {
    /// Read the bit columns (offsets 0 and 1) and their square columns.
    pub(crate) fn read(eval: &mut E, bits: usize) -> Self {
        let mut curr = Vec::with_capacity(bits);
        let mut next = Vec::with_capacity(bits);
        for _ in 0..bits {
            let [c, n] = eval.next_interaction_mask(ORIGINAL_TRACE_IDX, [0, 1]);
            curr.push(c);
            next.push(n);
        }
        let squares = (0..bits).map(|_| eval.next_trace_mask()).collect();
        Self { curr, next, squares }
    }

    /// Every bit column is constant wherever `sel` is one.
    pub(crate) fn constrain_constant(&self, eval: &mut E, sel: &E::F) {
        for (curr, next) in self.curr.iter().zip(&self.next) {
            eval.add_constraint(sel.clone() * (next.clone() - curr.clone()));
        }
    }

    /// On every row each square column is the square of its bit column; at
    /// `sel` each square equals its bit (so the bit is 0 or 1) and `limb`
    /// equals the decomposition.
    pub(crate) fn constrain_limb(&self, eval: &mut E, sel: &E::F, limb: &E::F) {
        let mut recomposed = E::F::from(M31(0));
        for (i, (bit, square)) in self.curr.iter().zip(&self.squares).enumerate() {
            eval.add_constraint(square.clone() - bit.clone() * bit.clone());
            eval.add_constraint(sel.clone() * (square.clone() - bit.clone()));
            recomposed += bit.clone() * M31(1u32 << i);
        }
        eval.add_constraint(sel.clone() * (limb.clone() - recomposed));
    }
}
