//! ACE private-note AIR.
//!
//! Written against [`super::private_note_schedule`], which pins where every
//! permutation sits and what it computes.
//!
//! A missing constraint here does not fail - it accepts proofs of statements
//! that are not true, and for this circuit that means notes minted from
//! nothing. Every block below therefore states what it forbids, not just what
//! it computes, and the native relation in ace-gf's spend witness
//! (`zk_prover::private_note_trace`) is the reference each one has to agree with.
//!
//! Role digests are carried between absorptions via `_out` selectors: each
//! role's rate digest is bound to the witness columns (or public inputs) that
//! the next absorption consumes. Note commitments absorb the full
//! `tag‖asset‖owner‖rho‖rseed‖amount` sequence; leaves bind the commitment
//! digest into the compression data half; nullifier and output-commit digests
//! are pinned to the public statement; the final Merkle climb digest of each
//! *real* (amount-nonzero) input is pinned to `note_root`. Dummy (amount-zero)
//! slots still climb a path, but that path is not forced to the public root.

use stwo::core::fields::m31::M31;
use stwo_constraint_framework::preprocessed_columns::PreProcessedColumnId;
use stwo_constraint_framework::{EvalAtRow, FrameworkEval};

use super::poseidon2_air::constrain_permutation_row;
use crate::stwo::native::hash::private_note_tag;
use super::private_note_schedule::{
    AMOUNT_BITS, AMOUNT_LIMBS, AMOUNT_LIMB_BITS, LOG_TRACE_SIZE, NUM_CANONICAL_AMOUNT_COLUMNS,
    ROWS_PER_PERM, STATE_WIDTH,
};
use crate::stwo::private_note::{SpendKind, PRIVATE_NOTE_INPUTS, PRIVATE_NOTE_OUTPUTS};
use crate::stwo::types::{ELEMENTS_PER_BYTES32, ELEMENTS_PER_DOMAIN, ELEMENTS_PER_HASH};

/// Domain tags, mirroring `ace_private_note::poseidon::Domain`.
///
/// The circuit has to name these literally. If they drift from the protocol's
/// enum the circuit proves a different statement than the chain evaluates, and
/// nothing else would notice.
pub struct Domain;
impl Domain {
    pub const NOTE_COMMITMENT: u32 = 1;
    pub const NULLIFIER: u32 = 2;
    pub const LEAF: u32 = 3;
    pub const OWNER: u32 = 5;
    pub const POLICY: u32 = 7;
    pub const VIEWING: u32 = 9;
    pub const VIEWING_COMMITMENT: u32 = 10;
    pub const NULLIFIER_KEY: u32 = 13;
    pub const NULLIFIER_KEY_COMMITMENT: u32 = 14;
    pub const DUMMY_SLOT: u32 = 15;
    /// Instrument note. Same absorbed layout as a money note; the tag differs.
    pub const INSTRUMENT_NOTE: u32 = 17;
}

/// Blowup steps the highest-degree constraint needs beyond the trace.
///
/// Every constraint is kept to degree two - the S-box by decomposition, the
/// Merkle child selection by folding its selector into a witness column - so
/// one step suffices. The prover sizes its evaluation domain from this, so the
/// two must not drift.
pub const MAX_CONSTRAINT_DEGREE_STEPS: u32 = 1;

/// The longest absorption any role performs, in rate blocks: a note commitment
/// takes four 32-byte values and an amount (its domain is the capacity tag).
pub const MAX_ROLE_BLOCKS: usize = 5;

/// Row offsets of a role's successive absorptions, one permutation apart.
const ABSORB_OFFSETS: [isize; MAX_ROLE_BLOCKS] = [
    0,
    ROWS_PER_PERM as isize,
    2 * ROWS_PER_PERM as isize,
    3 * ROWS_PER_PERM as isize,
    4 * ROWS_PER_PERM as isize,
];

/// Roles whose edges carry a selector, in declaration order.
pub const INPUT_ROLES: [&str; 10] = [
    "viewkey", "viewcom", "owner", "nullkey", "nullkeycom", "policy", "commit", "null", "leaf",
    "merkle",
];

fn sel<E: EvalAtRow>(eval: &mut E, id: &str) -> E::F {
    eval.get_preprocessed_column(PreProcessedColumnId { id: id.into() })
}

/// The rate blocks of a role, read from its first row.
///
/// A role's absorptions live one permutation apart, so they are read at
/// multiples of `ROWS_PER_PERM` rather than derived by hand. Hand-indexing
/// which element lands in which block is how the second block of a
/// three-block hash silently ends up holding the wrong values.
fn absorbed_sequence<E: EvalAtRow>(blocks: &[Vec<E::F>], count: usize) -> Vec<E::F> {
    let mut seq = Vec::with_capacity(count * ELEMENTS_PER_HASH);
    for block in blocks.iter().take(count) {
        seq.extend(block.iter().cloned());
    }
    seq
}

fn read_pair<E: EvalAtRow>(eval: &mut E, width: usize) -> (Vec<E::F>, Vec<E::F>) {
    let mut curr = Vec::with_capacity(width);
    let mut next = Vec::with_capacity(width);
    for _ in 0..width {
        let [c, n] =
            eval.next_interaction_mask(stwo_constraint_framework::ORIGINAL_TRACE_IDX, [0, 1]);
        curr.push(c);
        next.push(n);
    }
    (curr, next)
}

/// Bind a role's rate digest at an `_out` row to a 9-limb bytes32 encoding.
///
/// Hash digests pack with a zero overflow limb, matching `as_bytes32` for
/// canonical M31 rate elements — the same pattern as the policy pseudonym.
fn bind_hash_out<E: EvalAtRow>(sel: &E::F, state_curr: &[E::F], bytes32: &[E::F], eval: &mut E) {
    for k in 0..ELEMENTS_PER_HASH {
        eval.add_constraint(
            sel.clone() * (state_curr[ELEMENTS_PER_HASH + k].clone() - bytes32[k].clone()),
        );
    }
    eval.add_constraint(sel.clone() * bytes32[ELEMENTS_PER_HASH].clone());
}

/// Bind a compression digest at an `_out` row to a 9-limb bytes32 encoding.
///
/// Merkle leaves and parents take their digest from the capacity half (first
/// eight state limbs), not the rate half sponge hashes use. Overflow limb
/// must still be zero, matching `as_bytes32`.
fn bind_compress_out<E: EvalAtRow>(
    sel: &E::F,
    state_curr: &[E::F],
    bytes32: &[E::F],
    eval: &mut E,
) {
    for k in 0..ELEMENTS_PER_HASH {
        eval.add_constraint(sel.clone() * (state_curr[k].clone() - bytes32[k].clone()));
    }
    eval.add_constraint(sel.clone() * bytes32[ELEMENTS_PER_HASH].clone());
}

/// Which blocks an evaluator enforces.
///
/// A whole-circuit failure names no block, so blocks are switchable and proved
/// cumulatively until one stops the proof. Only the full mask may ever reach a
/// verifier; the rest exist so a failure can be attributed.
pub mod blocks {
    pub const PERMUTATION: u32 = 1 << 0;
    pub const BOUNDARIES: u32 = 1 << 1;
    pub const OWNERSHIP: u32 = 1 << 2;
    pub const ASSET: u32 = 1 << 3;
    pub const LEAF: u32 = 1 << 4;
    pub const AMOUNTS: u32 = 1 << 5;
    pub const RULES: u32 = 1 << 6;
    pub const POLICY: u32 = 1 << 7;
    pub const ALL: u32 = (1 << 8) - 1;
}

/// Evaluator for the private-note statement.
#[derive(Debug, Clone)]
pub struct PrivateNoteEval {
    enabled: u32,
    public_inputs: crate::stwo::private_note::PrivateNotePublicInputs,
}

impl PrivateNoteEval {
    pub fn new(public_inputs: crate::stwo::private_note::PrivateNotePublicInputs) -> Self {
        Self {
            enabled: blocks::ALL,
            public_inputs,
        }
    }

    /// An evaluator enforcing only some blocks. For attributing a failure, not
    /// for proving anything anyone relies on.
    pub fn with_blocks(
        enabled: u32,
        public_inputs: crate::stwo::private_note::PrivateNotePublicInputs,
    ) -> Self {
        Self {
            enabled,
            public_inputs,
        }
    }

    fn on(&self, block: u32) -> bool {
        self.enabled & block != 0
    }

    fn policy_bound(&self) -> bool {
        self.public_inputs.policy_bound()
    }

    fn kind_is(&self, kind: SpendKind) -> bool {
        self.public_inputs.kind.0 == kind as u32
    }

    /// Settlement and issue move money in slot 1 only. Slot 0 is the instrument.
    fn money_is_slot_one(&self) -> bool {
        self.public_inputs.instrument_settlement
            && (self.kind_is(SpendKind::Settlement) || self.kind_is(SpendKind::Issue))
    }

    fn instrument_input(&self, slot: usize) -> bool {
        self.public_inputs.instrument_settlement
            && self.kind_is(SpendKind::Settlement)
            && slot == 0
    }

    fn instrument_output(&self, slot: usize) -> bool {
        self.public_inputs.instrument_settlement
            && slot == 0
            && (self.kind_is(SpendKind::Settlement) || self.kind_is(SpendKind::Issue))
    }
}

impl FrameworkEval for PrivateNoteEval {
    fn log_size(&self) -> u32 {
        LOG_TRACE_SIZE
    }

    fn max_constraint_log_degree_bound(&self) -> u32 {
        // The S-box is decomposed so no round constraint exceeds a selector
        // times a degree-two term. The Merkle step is the exception: choosing a
        // child is `dir * sibling + (1 - dir) * node`, which is degree two
        // before its selector and three after. Two blowup steps cover it.
        LOG_TRACE_SIZE + MAX_CONSTRAINT_DEGREE_STEPS
    }

    fn evaluate<E: EvalAtRow>(&self, mut eval: E) -> E {
        // ── preprocessed selectors ──────────────────────────────────────
        let rc: Vec<E::F> = (0..STATE_WIDTH)
            .map(|k| sel(&mut eval, &format!("pn_rc_{k}")))
            .collect();
        let is_full = sel(&mut eval, "pn_is_full");
        let is_partial = sel(&mut eval, "pn_is_partial");
        let is_padding = sel(&mut eval, "pn_is_padding");
        let is_perm_end = sel(&mut eval, "pn_is_perm_end");
        let is_sponge_continue = sel(&mut eval, "pn_is_sponge_continue");
        let is_merkle_step = sel(&mut eval, "pn_is_merkle_step");
        let is_active = sel(&mut eval, "pn_is_active");
        let is_linear = sel(&mut eval, "pn_is_linear");

        let mut in_start = Vec::new();
        let mut in_out = Vec::new();
        for slot in 0..PRIVATE_NOTE_INPUTS {
            let starts: Vec<E::F> = INPUT_ROLES
                .iter()
                .map(|r| sel(&mut eval, &format!("pn_in{slot}_{r}_start")))
                .collect();
            let outs: Vec<E::F> = INPUT_ROLES
                .iter()
                .map(|r| sel(&mut eval, &format!("pn_in{slot}_{r}_out")))
                .collect();
            in_start.push(starts);
            in_out.push(outs);
        }
        let mut out_start = Vec::new();
        let mut out_out = Vec::new();
        for slot in 0..PRIVATE_NOTE_OUTPUTS {
            out_start.push(sel(&mut eval, &format!("pn_out{slot}_commit_start")));
            out_out.push(sel(&mut eval, &format!("pn_out{slot}_commit_out")));
        }

        // ── main trace ──────────────────────────────────────────────────
        let (state_curr, state_next) = read_pair::<E>(&mut eval, STATE_WIDTH);
        let x2: Vec<E::F> = (0..STATE_WIDTH).map(|_| eval.next_trace_mask()).collect();
        let x4: Vec<E::F> = (0..STATE_WIDTH).map(|_| eval.next_trace_mask()).collect();
        let x5: Vec<E::F> = (0..STATE_WIDTH).map(|_| eval.next_trace_mask()).collect();

        // Constant for the spend. Read at both offsets so constancy can be
        // enforced: a prover that could vary these mid-trace could spend one
        // note's opening and commit to another's.
        let (w_asset, w_asset_n) = read_pair::<E>(&mut eval, ELEMENTS_PER_BYTES32);
        let mut w_rev = Vec::new();
        let mut w_div = Vec::new();
        let mut w_in_amt = Vec::new();
        let mut w_pos = Vec::new();
        let mut constancy: Vec<(Vec<E::F>, Vec<E::F>)> = vec![(w_asset.clone(), w_asset_n)];
        let mut w_period = Vec::new();
        let mut w_viewkey = Vec::new();
        let mut w_viewcom = Vec::new();
        let mut w_owner = Vec::new();
        let mut w_nullkey = Vec::new();
        let mut w_nullkeycom = Vec::new();
        let mut w_rho = Vec::new();
        let mut w_rseed = Vec::new();
        let mut w_commit = Vec::new();
        for _ in 0..PRIVATE_NOTE_INPUTS {
            let (c, n) = read_pair::<E>(&mut eval, ELEMENTS_PER_BYTES32);
            w_rev.push(c.clone());
            constancy.push((c, n));
            let (c, n) = read_pair::<E>(&mut eval, ELEMENTS_PER_DOMAIN);
            w_period.push(c.clone());
            constancy.push((c, n));
            let (c, n) = read_pair::<E>(&mut eval, ELEMENTS_PER_BYTES32);
            w_viewkey.push(c.clone());
            constancy.push((c, n));
            let (c, n) = read_pair::<E>(&mut eval, ELEMENTS_PER_BYTES32);
            w_viewcom.push(c.clone());
            constancy.push((c, n));
            let (c, n) = read_pair::<E>(&mut eval, ELEMENTS_PER_BYTES32);
            w_div.push(c.clone());
            constancy.push((c, n));
            let (c, n) = read_pair::<E>(&mut eval, ELEMENTS_PER_BYTES32);
            w_owner.push(c.clone());
            constancy.push((c, n));
            let (c, n) = read_pair::<E>(&mut eval, ELEMENTS_PER_BYTES32);
            w_nullkey.push(c.clone());
            constancy.push((c, n));
            let (c, n) = read_pair::<E>(&mut eval, ELEMENTS_PER_BYTES32);
            w_nullkeycom.push(c.clone());
            constancy.push((c, n));
            let (c, n) = read_pair::<E>(&mut eval, ELEMENTS_PER_BYTES32);
            w_rho.push(c.clone());
            constancy.push((c, n));
            let (c, n) = read_pair::<E>(&mut eval, ELEMENTS_PER_BYTES32);
            w_rseed.push(c.clone());
            constancy.push((c, n));
            let (c, n) = read_pair::<E>(&mut eval, ELEMENTS_PER_BYTES32);
            w_commit.push(c.clone());
            constancy.push((c, n));
            let (c, n) = read_pair::<E>(&mut eval, ELEMENTS_PER_DOMAIN);
            w_in_amt.push(c.clone());
            constancy.push((c, n));
            let (c, n) = read_pair::<E>(&mut eval, ELEMENTS_PER_DOMAIN);
            w_pos.push(c.clone());
            constancy.push((c, n));
        }
        let mut w_out_amt = Vec::new();
        let mut w_out_owner = Vec::new();
        let mut w_out_rho = Vec::new();
        let mut w_out_rseed = Vec::new();
        for _ in 0..PRIVATE_NOTE_OUTPUTS {
            let (c, n) = read_pair::<E>(&mut eval, ELEMENTS_PER_DOMAIN);
            w_out_amt.push(c.clone());
            constancy.push((c, n));
            let (c, n) = read_pair::<E>(&mut eval, ELEMENTS_PER_BYTES32);
            w_out_owner.push(c.clone());
            constancy.push((c, n));
            let (c, n) = read_pair::<E>(&mut eval, ELEMENTS_PER_BYTES32);
            w_out_rho.push(c.clone());
            constancy.push((c, n));
            let (c, n) = read_pair::<E>(&mut eval, ELEMENTS_PER_BYTES32);
            w_out_rseed.push(c.clone());
            constancy.push((c, n));
        }
        let (w_fee, w_fee_n) = read_pair::<E>(&mut eval, ELEMENTS_PER_DOMAIN);
        constancy.push((w_fee.clone(), w_fee_n));
        let (w_public, w_public_n) = read_pair::<E>(&mut eval, ELEMENTS_PER_DOMAIN);
        constancy.push((w_public.clone(), w_public_n));

        // VC policy public fields — held constant and pinned to Eval PI (C9).
        let (w_policy_pseudonym, w_policy_pseudonym_n) =
            read_pair::<E>(&mut eval, ELEMENTS_PER_BYTES32);
        constancy.push((w_policy_pseudonym.clone(), w_policy_pseudonym_n));
        let (w_attribute_gate, w_attribute_gate_n) =
            read_pair::<E>(&mut eval, ELEMENTS_PER_BYTES32);
        constancy.push((w_attribute_gate.clone(), w_attribute_gate_n));
        let (w_policy_epoch, w_policy_epoch_n) = read_pair::<E>(&mut eval, ELEMENTS_PER_DOMAIN);
        constancy.push((w_policy_epoch.clone(), w_policy_epoch_n));
        let (w_operation_class, w_operation_class_n) = read_pair::<E>(&mut eval, 1);
        constancy.push((w_operation_class.clone(), w_operation_class_n));
        let (w_trusted_issuer_root, w_trusted_issuer_root_n) =
            read_pair::<E>(&mut eval, ELEMENTS_PER_BYTES32);
        constancy.push((w_trusted_issuer_root.clone(), w_trusted_issuer_root_n));

        // Anchored Merkle root — held constant and pinned to Eval PI (C9).
        let (w_note_root, w_note_root_n) = read_pair::<E>(&mut eval, ELEMENTS_PER_BYTES32);
        constancy.push((w_note_root.clone(), w_note_root_n));

        // Per input: amount-nonzero (is_real) and inv(sum of amount bits).
        // Dummy slots (amount 0) must not pin the Merkle climb to `note_root`.
        let mut w_amt_nonzero = Vec::with_capacity(PRIVATE_NOTE_INPUTS);
        let mut w_amt_inv = Vec::with_capacity(PRIVATE_NOTE_INPUTS);
        for _ in 0..PRIVATE_NOTE_INPUTS {
            let (nz, nz_n) = read_pair::<E>(&mut eval, 1);
            w_amt_nonzero.push(nz[0].clone());
            constancy.push((nz, nz_n));
            let (inv, inv_n) = read_pair::<E>(&mut eval, 1);
            w_amt_inv.push(inv[0].clone());
            constancy.push((inv, inv_n));
        }

        // Bit decompositions, one per amount the conservation argument
        // touches. Limbs are derived from these rather than witnessed
        // separately, so a limb cannot disagree with its own bits and the
        // range check comes for free: a value built from sixty-four constrained
        // bits cannot exceed sixty-four bits. Witnessing limbs alongside bits
        // would need a third constraint to reconcile them, and the reconciling
        // constraint is exactly the one that gets forgotten.
        let mut w_bits: Vec<Vec<E::F>> = Vec::new();
        for _ in 0..(PRIVATE_NOTE_INPUTS + PRIVATE_NOTE_OUTPUTS + 2) {
            let (c, n) = read_pair::<E>(&mut eval, AMOUNT_BITS);
            w_bits.push(c.clone());
            constancy.push((c, n));
        }

        // Limb k of amount a, built from its eight bits.
        let limb = |bits: &[E::F], k: usize| -> E::F {
            let mut acc = bits[k * AMOUNT_LIMB_BITS + AMOUNT_LIMB_BITS - 1].clone();
            for b in (0..AMOUNT_LIMB_BITS - 1).rev() {
                acc = acc * E::F::from(M31(2)) + bits[k * AMOUNT_LIMB_BITS + b].clone();
            }
            acc
        };
        let w_in_limb: Vec<Vec<E::F>> = (0..PRIVATE_NOTE_INPUTS)
            .map(|s| (0..AMOUNT_LIMBS).map(|k| limb(&w_bits[s], k)).collect())
            .collect();
        let w_out_limb: Vec<Vec<E::F>> = (0..PRIVATE_NOTE_OUTPUTS)
            .map(|s| {
                (0..AMOUNT_LIMBS)
                    .map(|k| limb(&w_bits[PRIVATE_NOTE_INPUTS + s], k))
                    .collect()
            })
            .collect();
        let fee_bits = &w_bits[PRIVATE_NOTE_INPUTS + PRIVATE_NOTE_OUTPUTS];
        let public_bits = &w_bits[PRIVATE_NOTE_INPUTS + PRIVATE_NOTE_OUTPUTS + 1];
        let w_fee_limb: Vec<E::F> = (0..AMOUNT_LIMBS).map(|k| limb(fee_bits, k)).collect();
        let w_public_limb: Vec<E::F> = (0..AMOUNT_LIMBS).map(|k| limb(public_bits, k)).collect();

        // Which limb set decomposes which amount.
        let mut amount_bindings: Vec<(Vec<E::F>, Vec<E::F>, Vec<E::F>)> = Vec::new();
        for slot in 0..PRIVATE_NOTE_INPUTS {
            amount_bindings.push((
                w_in_limb[slot].clone(),
                w_in_amt[slot].clone(),
                w_bits[slot].clone(),
            ));
        }
        for slot in 0..PRIVATE_NOTE_OUTPUTS {
            amount_bindings.push((
                w_out_limb[slot].clone(),
                w_out_amt[slot].clone(),
                w_bits[PRIVATE_NOTE_INPUTS + slot].clone(),
            ));
        }
        amount_bindings.push((w_fee_limb.clone(), w_fee.clone(), fee_bits.clone()));
        amount_bindings.push((w_public_limb.clone(), w_public.clone(), public_bits.clone()));

        // Per row.
        // Absorb blocks at this row and at each following permutation, so a
        // role's whole absorption sequence is visible from its first row.
        let mut absorb_blocks: Vec<Vec<E::F>> = vec![Vec::new(); MAX_ROLE_BLOCKS];
        for _ in 0..ELEMENTS_PER_HASH {
            let masks: [E::F; MAX_ROLE_BLOCKS] = eval.next_interaction_mask(
                stwo_constraint_framework::ORIGINAL_TRACE_IDX,
                ABSORB_OFFSETS,
            );
            for (block, m) in absorb_blocks.iter_mut().zip(masks) {
                block.push(m);
            }
        }
        let w_absorb = absorb_blocks[0].clone();
        // The successor's absorbed block sits on the *next row*, not one
        // permutation ahead: a continuation constraint fires on an output row,
        // and the block it needs is on the row immediately after it. Reading
        // it a permutation ahead lands on the following output row, where the
        // column is zero - so every real absorption would be constrained to
        // add nothing.
        let mut w_absorb_next = Vec::with_capacity(ELEMENTS_PER_HASH);
        for bound_word in &w_absorb {
            let [curr, next] =
                eval.next_interaction_mask(stwo_constraint_framework::ORIGINAL_TRACE_IDX, [0, 1]);
            // Both openings describe the same absorbed word on active rows.
            eval.add_constraint(is_active.clone() * (curr - bound_word.clone()));
            w_absorb_next.push(next);
        }
        let (w_sibling, w_sibling_next) = read_pair::<E>(&mut eval, ELEMENTS_PER_HASH);
        let [w_dir, w_dir_next] =
            eval.next_interaction_mask(stwo_constraint_framework::ORIGINAL_TRACE_IDX, [0, 1]);
        // The direction bit with its selector already folded in. Choosing a
        // child is `dir * sibling + (1 - dir) * node`, degree two before the
        // selector and three after - and a degree-three constraint needs a
        // larger evaluation domain than the rest of the circuit. Folding the
        // selector into a witness column keeps every constraint at degree two,
        // which is cheaper to prove than widening the domain for one relation.
        let w_step_dir = eval.next_trace_mask();
        // Folded `merkle_out × is_real` per input so the note_root pin stays
        // degree two (same pattern as `w_step_dir` for child selection).
        let w_root_bind: Vec<E::F> = (0..PRIVATE_NOTE_INPUTS)
            .map(|_| eval.next_trace_mask())
            .collect();
        let w_policy_bind: Vec<E::F> = (0..PRIVATE_NOTE_INPUTS)
            .map(|_| eval.next_trace_mask())
            .collect();
        // One carry chain per side of the conservation identity. A single
        // chain over their difference cannot represent the case where the
        // outflow's low limbs exceed the inflow's: what has to move then is a
        // borrow, and a borrow is not a carry.
        let w_in_carry: Vec<E::F> = (0..AMOUNT_LIMBS).map(|_| eval.next_trace_mask()).collect();
        let w_out_carry: Vec<E::F> = (0..AMOUNT_LIMBS).map(|_| eval.next_trace_mask()).collect();
        // PNS10 only: per amount binding, the inverse of (low-31-bit sum - 31)
        // for its low half, then its high half.
        let w_half_inv: Vec<E::F> = if self.public_inputs.canonical_amounts {
            (0..NUM_CANONICAL_AMOUNT_COLUMNS)
                .map(|_| eval.next_trace_mask())
                .collect()
        } else {
            Vec::new()
        };
        // PNS11 only: per limb, the high bit of the outflow carry. The low bit
        // is `w_out_carry`.
        let w_out_carry_high: Vec<E::F> = if self.public_inputs.two_bit_outflow_carry {
            (0..AMOUNT_LIMBS).map(|_| eval.next_trace_mask()).collect()
        } else {
            Vec::new()
        };
        // PNS12 only, after the PNS11 columns. Carry chains, then the inverse
        // of the document commitment's first limb, the payee bit-sum and the
        // issued-face bit-sum.
        let w_inst_in_carry: Vec<E::F> = if self.public_inputs.instrument_settlement {
            (0..AMOUNT_LIMBS).map(|_| eval.next_trace_mask()).collect()
        } else {
            Vec::new()
        };
        let w_inst_out_carry: Vec<E::F> = if self.public_inputs.instrument_settlement {
            (0..AMOUNT_LIMBS).map(|_| eval.next_trace_mask()).collect()
        } else {
            Vec::new()
        };
        let w_rho_inv = if self.public_inputs.instrument_settlement {
            eval.next_trace_mask()
        } else {
            E::F::from(M31(0))
        };
        let w_payee_inv = if self.public_inputs.instrument_settlement {
            eval.next_trace_mask()
        } else {
            E::F::from(M31(0))
        };
        let w_face_inv = if self.public_inputs.instrument_settlement {
            eval.next_trace_mask()
        } else {
            E::F::from(M31(0))
        };

        // ── block 1: the permutation ────────────────────────────────────
        if self.on(blocks::PERMUTATION) {
            //
            // The S-box is x^5 decomposed into three degree-two steps, which is
            // what keeps the whole circuit inside one blowup step. The round
            // relations are the ones every circuit on this permutation uses.
            // Padding carries fresh prover entropy. Round selectors are zero
            // there, so no transition may constrain it back to the active
            // trace and recreate a witness-disclosure channel.
            constrain_permutation_row(
                &mut eval,
                &rc,
                &is_linear,
                &is_full,
                &is_partial,
                &state_curr,
                &state_next,
                &x2,
                &x4,
                &x5,
            );
        }

        // ── block 2: permutation boundaries ─────────────────────────────
        if self.on(blocks::BOUNDARIES) {
            //
            // Without this the circuit proves only that *some* permutations ran.
            // These constraints say which value each one started from, and so tie
            // every permutation to its place in the schedule.
            //
            // At a permutation's output row the state is that permutation's
            // result and `state_next` is the successor's starting state. Two kinds
            // of successor exist. A sponge continuation keeps the capacity and
            // adds the next rate block, which is what makes a multi-permutation
            // hash one hash rather than several. A Merkle step discards the
            // sponge framing entirely: the child pair fills the state, ordered by
            // the direction bit.
            for k in 0..ELEMENTS_PER_HASH {
                let cap = k;
                let rate = ELEMENTS_PER_HASH + k;
                eval.add_constraint(
                    is_sponge_continue.clone()
                        * (state_next[cap].clone() - state_curr[cap].clone()),
                );
                eval.add_constraint(
                    is_sponge_continue.clone()
                        * (state_next[rate].clone()
                            - state_curr[rate].clone()
                            - w_absorb_next[k].clone()),
                );
                // The running node takes whichever side the direction bit does not.
                // Getting this wrong in either direction would let a prover claim
                // membership at a position the note is not at.
                let node = state_curr[k].clone();
                let swap = is_active.clone()
                    * w_step_dir.clone()
                    * (w_sibling_next[k].clone() - node.clone());
                eval.add_constraint(
                    is_merkle_step.clone() * (state_next[k].clone() - node.clone()) - swap.clone(),
                );
                eval.add_constraint(
                    is_merkle_step.clone() * (state_next[rate].clone() - w_sibling_next[k].clone())
                        + swap,
                );
            }
            // The folded column is exactly the selector times the bit, so it can
            // neither invent a swap on a row that is not a Merkle step nor omit
            // one on a row that is.
            eval.add_constraint(
                is_active.clone()
                    * (w_step_dir.clone() - is_merkle_step.clone() * w_dir_next.clone()),
            );

            // The direction bit is a bit. Without this a prover could scale it and
            // mix two children into a node that is neither.
            eval.add_constraint(
                is_active.clone() * w_dir.clone() * (w_dir.clone() - E::F::from(M31(1))),
            );

            // A role's first permutation absorbs a declared block rather than
            // continuing anything, so its state is fully determined: capacity
            // zero, rate equal to the declared block.
            //
            // Two kinds of start exist and conflating them is a live hazard.
            //
            // A sponge start frames its own input length in the first capacity
            // element - `poseidon2_absorb` writes it there - and zeroes the rest,
            // then takes the first rate block. Forcing that element to zero, as an
            // earlier version did, would make every real hash unprovable.
            //
            // A compression start absorbs nothing at all: both halves of the state
            // are data. Leaves and Merkle levels are compressions, so they are
            // excluded here and constrained by their own blocks.
            // Role indices follow INPUT_ROLES. Lengths must match declared_length
            // in the trace checker / sponge_inputs framing.
            let b = ELEMENTS_PER_BYTES32 as u32;
            let d = ELEMENTS_PER_DOMAIN as u32;
            // Each start also names its relation in the second capacity
            // element (`native::hash::private_note_tag`); that tag is the
            // domain separation, so the absorbed sequence carries no domain.
            let sponge_starts: [(usize, u32, u32); 8] = [
                (0, b + d, Domain::VIEWING),                 // viewkey: rev, period
                (1, b, Domain::VIEWING_COMMITMENT),          // viewcom
                (2, 2 * b, Domain::OWNER),                   // owner
                (3, b + d, Domain::NULLIFIER_KEY),           // nullkey: rev, period
                (4, b, Domain::NULLIFIER_KEY_COMMITMENT),    // nullkeycom
                (5, b + d, Domain::POLICY),                  // policy: rev, epoch
                (6, 4 * b + d, Domain::NOTE_COMMITMENT),     // commit
                (7, 2 * b + d, Domain::NULLIFIER),           // null
            ];
            let mut any_sponge_start = E::F::from(M31(0));
            for slot in 0..PRIVATE_NOTE_INPUTS {
                for (role, len, domain) in sponge_starts {
                    let domain = if role == 6 && self.instrument_input(slot) {
                        Domain::INSTRUMENT_NOTE
                    } else {
                        domain
                    };
                    let sel = in_start[slot][role].clone();
                    // The length lives in the first capacity element, so a prover
                    // cannot claim a different absorption shape than it performed.
                    eval.add_constraint(
                        sel.clone() * (state_curr[0].clone() - E::F::from(M31(len))),
                    );
                    eval.add_constraint(
                        sel.clone() * (state_curr[1].clone() - E::F::from(private_note_tag(domain))),
                    );
                    any_sponge_start += sel;
                }
            }
            for slot in 0..PRIVATE_NOTE_OUTPUTS {
                let sel = out_start[slot].clone();
                let len = 4 * ELEMENTS_PER_BYTES32 as u32 + ELEMENTS_PER_DOMAIN as u32;
                let domain = if self.instrument_output(slot) {
                    Domain::INSTRUMENT_NOTE
                } else {
                    Domain::NOTE_COMMITMENT
                };
                eval.add_constraint(sel.clone() * (state_curr[0].clone() - E::F::from(M31(len))));
                eval.add_constraint(
                    sel.clone()
                        * (state_curr[1].clone() - E::F::from(private_note_tag(domain))),
                );
                any_sponge_start += sel;
            }
            for k in 2..ELEMENTS_PER_HASH {
                eval.add_constraint(any_sponge_start.clone() * state_curr[k].clone());
            }
            for k in 0..ELEMENTS_PER_HASH {
                eval.add_constraint(
                    any_sponge_start.clone()
                        * (state_curr[ELEMENTS_PER_HASH + k].clone() - w_absorb[k].clone()),
                );
            }
        }

        // Binding an absorption means matching the whole declared sequence,
        // not block by block. Which element falls in which rate block depends
        // on the sequence length, and getting that arithmetic wrong by two
        // positions - as an earlier version did - yields a circuit that proves
        // a different hash while every structural test still passes.
        //
        // The sponge permutes after every full rate block and once more at the
        // end, so a hash of `n` elements absorbs `n / RATE + 1` blocks and the
        // positions after the n-th are zero in the native sponge. Those tail
        // positions are bound to zero here: left free, they let a prover absorb
        // extra values and claim a second nullifier for the same note.
        let bind = |sel: &E::F, declared: Vec<E::F>, eval: &mut E| {
            let blocks = declared.len() / ELEMENTS_PER_HASH + 1;
            assert!(blocks <= MAX_ROLE_BLOCKS, "a role absorbs more blocks than are read");
            let seq = absorbed_sequence::<E>(&absorb_blocks, blocks);
            let declared_len = declared.len();
            for (k, want) in declared.into_iter().enumerate() {
                eval.add_constraint(sel.clone() * (seq[k].clone() - want));
            }
            for tail in &seq[declared_len..] {
                eval.add_constraint(sel.clone() * tail.clone());
            }
        };

        // ── block 3: ownership ──────────────────────────────────────────
        if self.on(blocks::OWNERSHIP) {
            //
            // Both commitments derive from one root entropy, which is what makes
            // holding a note's opening insufficient to spend it: the spender must
            // know the secret behind the identity that owns the note, not merely
            // the note. The owner commitment also takes the diversifier, which is
            // what lets one spending authority hold unlimited unlinkable
            // receiving identities.
            //
            // Absorptions are matched against the whole declared sequence rather
            // than block by block. Which element falls in which rate block depends
            // on the sequence length, and getting that arithmetic wrong by two
            // positions - as an earlier version did - produces a circuit that
            // proves a different hash while every structural test still passes.
            for slot in 0..PRIVATE_NOTE_INPUTS {
                // The period viewing key, which is what bounds a disclosure: an
                // auditor given one period's key can recompute that period's
                // ownership and nothing else.
                let mut view_seq: Vec<E::F> = Vec::new();
                view_seq.extend(w_rev[slot].iter().cloned());
                view_seq.extend(w_period[slot].iter().cloned());
                bind(&in_start[slot][0].clone(), view_seq, &mut eval);

                let mut viewcom_seq: Vec<E::F> = Vec::new();
                viewcom_seq.extend(w_viewkey[slot].iter().cloned());
                bind(&in_start[slot][1].clone(), viewcom_seq, &mut eval);

                // Ownership binds to that commitment rather than the REV, so a
                // disclosure never has to hand over the REV - which would open
                // every period at once, including ones not yet lived.
                let mut owner_seq: Vec<E::F> = Vec::new();
                owner_seq.extend(w_viewcom[slot].iter().cloned());
                owner_seq.extend(w_div[slot].iter().cloned());
                bind(&in_start[slot][2].clone(), owner_seq, &mut eval);

                // The period nullifier key and its commitment, which the
                // nullifier binds to: a holder of one period's key can tell
                // which of that period's notes are spent, and no others.
                let mut nullkey_seq: Vec<E::F> = Vec::new();
                nullkey_seq.extend(w_rev[slot].iter().cloned());
                nullkey_seq.extend(w_period[slot].iter().cloned());
                bind(&in_start[slot][3].clone(), nullkey_seq, &mut eval);

                let mut nullkeycom_seq: Vec<E::F> = Vec::new();
                nullkeycom_seq.extend(w_nullkey[slot].iter().cloned());
                bind(&in_start[slot][4].clone(), nullkeycom_seq, &mut eval);

                // Carry digests between roles: each `_out` binds the rate digest
                // to the witness columns the next absorption consumes.
                bind_hash_out(&in_out[slot][0], &state_curr, &w_viewkey[slot], &mut eval);
                bind_hash_out(&in_out[slot][1], &state_curr, &w_viewcom[slot], &mut eval);
                bind_hash_out(&in_out[slot][2], &state_curr, &w_owner[slot], &mut eval);
                bind_hash_out(&in_out[slot][3], &state_curr, &w_nullkey[slot], &mut eval);
                bind_hash_out(&in_out[slot][4], &state_curr, &w_nullkeycom[slot], &mut eval);
            }
        }

        // ── block 4: note commitments, nullifiers, outputs ──────────────
        if self.on(blocks::ASSET) {
            for k in 0..ELEMENTS_PER_BYTES32 {
                eval.add_constraint(
                    is_active.clone()
                        * (w_asset[k].clone()
                            - E::F::from(self.public_inputs.boundary_asset[k])),
                );
            }
            //
            // The asset lives in a single set of columns held constant across the
            // trace, so every note commitment absorbs the same value. That is what
            // stops a spend consuming one asset and creating another. Pinning
            // it to boundary_asset also binds the ledger's escrow selection.
            //
            // The full opening is bound: asset‖owner‖rho‖rseed‖amount under the
            // note-commitment tag. Role
            // digests for owner/nullkeycom/commit are forced by `_out` selectors so
            // a prover cannot absorb an unrelated intermediate.
            let pi = &self.public_inputs;
            for slot in 0..PRIVATE_NOTE_INPUTS {
                let mut seq: Vec<E::F> = Vec::new();
                seq.extend(w_asset.iter().cloned());
                seq.extend(w_owner[slot].iter().cloned());
                seq.extend(w_rho[slot].iter().cloned());
                seq.extend(w_rseed[slot].iter().cloned());
                seq.extend(w_in_amt[slot].iter().cloned());
                bind(&in_start[slot][6].clone(), seq, &mut eval);
                bind_hash_out(&in_out[slot][6], &state_curr, &w_commit[slot], &mut eval);

                let mut null_seq: Vec<E::F> = Vec::new();
                null_seq.extend(w_nullkeycom[slot].iter().cloned());
                null_seq.extend(w_commit[slot].iter().cloned());
                null_seq.extend(w_pos[slot].iter().cloned());
                bind(&in_start[slot][7].clone(), null_seq, &mut eval);
                let null_pi: Vec<E::F> =
                    pi.nullifiers[slot].iter().map(|e| E::F::from(*e)).collect();
                bind_hash_out(&in_out[slot][7], &state_curr, &null_pi, &mut eval);
            }
            for slot in 0..PRIVATE_NOTE_OUTPUTS {
                let mut seq: Vec<E::F> = Vec::new();
                seq.extend(w_asset.iter().cloned());
                seq.extend(w_out_owner[slot].iter().cloned());
                seq.extend(w_out_rho[slot].iter().cloned());
                seq.extend(w_out_rseed[slot].iter().cloned());
                seq.extend(w_out_amt[slot].iter().cloned());
                bind(&out_start[slot].clone(), seq, &mut eval);
                let out_pi: Vec<E::F> = pi.output_commitments[slot]
                    .iter()
                    .map(|e| E::F::from(*e))
                    .collect();
                bind_hash_out(&out_out[slot], &state_curr, &out_pi, &mut eval);
            }
        }

        // ── block 5: the Merkle path ────────────────────────────────────
        if self.on(blocks::LEAF) {
            //
            // The leaf absorbs its tag and position, then thirty-two levels climb
            // to the root. Block 2 already binds each level's child ordering to
            // the direction bit; what remains is anchoring both ends - the leaf to
            // the note commitment, and (for real inputs only) the final climb
            // digest to `note_root`. Dummy (amount-zero) slots still execute the
            // climb so the schedule stays fixed, but their digest is not pinned.
            let pi = &self.public_inputs;
            let note_root_pi: Vec<E::F> = pi.note_root.iter().map(|e| E::F::from(*e)).collect();
            for slot in 0..PRIVATE_NOTE_INPUTS {
                let leaf = &in_start[slot][8];
                // A leaf is a compression, so its tagged half occupies the
                // capacity directly rather than being absorbed into the rate.
                eval.add_constraint(
                    leaf.clone() * (state_curr[0].clone() - E::F::from(M31(Domain::LEAF))),
                );
                for k in 0..ELEMENTS_PER_DOMAIN {
                    eval.add_constraint(
                        leaf.clone() * (state_curr[1 + k].clone() - w_pos[slot][k].clone()),
                    );
                }
                // The four trailing zeros are what separates a leaf from an inner
                // node, now that compression has no capacity left to hold a tag.
                // An inner node colliding with one would need a digest matching
                // over a hundred fixed bits.
                for k in (1 + ELEMENTS_PER_DOMAIN)..ELEMENTS_PER_HASH {
                    eval.add_constraint(leaf.clone() * state_curr[k].clone());
                }
                // Data half is the note commitment digest (rate limbs of commit).
                for k in 0..ELEMENTS_PER_HASH {
                    eval.add_constraint(
                        leaf.clone()
                            * (state_curr[ELEMENTS_PER_HASH + k].clone()
                                - w_commit[slot][k].clone()),
                    );
                }
                // Fold `merkle_out × is_real` into a witness column (degree two),
                // then pin that selector's compression digest to `note_root`.
                // When amount is zero, is_real=0 so the pin is vacuous.
                eval.add_constraint(
                    is_active.clone()
                        * (w_root_bind[slot].clone()
                            - in_out[slot][9].clone() * w_amt_nonzero[slot].clone()),
                );
                let active_root_bind = is_active.clone() * w_root_bind[slot].clone();
                bind_compress_out(&active_root_bind, &state_curr, &note_root_pi, &mut eval);
            }
        }

        // ── block 6: amounts ────────────────────────────────────────────
        if self.on(blocks::AMOUNTS) {
            // Transcript binding alone does not tie the ledger's public values
            // to the witness values used by conservation.
            for k in 0..ELEMENTS_PER_DOMAIN {
                eval.add_constraint(
                    is_active.clone()
                        * (w_fee[k].clone() - E::F::from(self.public_inputs.fee[k])),
                );
                eval.add_constraint(
                    is_active.clone()
                        * (w_public[k].clone()
                            - E::F::from(self.public_inputs.public_amount[k])),
                );
            }
            //
            // Every amount is decomposed into eight-bit limbs whose bits are
            // proven, then recomposed. Without the range argument a "64-bit"
            // amount could wrap the field and conservation would hold on values
            // that are not the values anyone meant - the classic way a shielded
            // pool mints from nothing.
            // The field modulus is 2^31 - 1, so amounts cannot be balanced as field
            // elements: a sum of 64-bit values wraps, and a wrapped sum balances on
            // values nobody meant. Each side is summed limb by limb with its own
            // carry chain, and the identity is equality of the two totals.
            let base = E::F::from(M31(1 << AMOUNT_LIMB_BITS));
            for carry in w_in_carry.iter().chain(w_out_carry.iter()).chain(w_out_carry_high.iter()) {
                // Carry columns are bits. Two inputs of eight-bit limbs cannot
                // carry more than one, and a carry free to take any value would
                // let a spend balance by conjuring one. The outflow sums four
                // terms and can carry up to three: from PNS11 its carry is two
                // bits, `low + 2 * high`; earlier circuits keep one bit.
                eval.add_constraint(
                    is_active.clone() * carry.clone() * (carry.clone() - E::F::from(M31(1))),
                );
            }
            let out_carry_value: Vec<E::F> = (0..AMOUNT_LIMBS)
                .map(|k| match w_out_carry_high.get(k) {
                    Some(high) => w_out_carry[k].clone() + high.clone() * E::F::from(M31(2)),
                    None => w_out_carry[k].clone(),
                })
                .collect();
            // Every amount bit is a bit. This is the range argument: limbs are
            // built from these, so a limb cannot exceed its width and an amount
            // cannot exceed 64 bits. Without it a limb could absorb a carry it
            // owed to the next one and the spend would still balance - which is
            // how a shielded pool mints from nothing.
            for bits in w_bits.iter() {
                for b in bits.iter() {
                    eval.add_constraint(
                        is_active.clone() * b.clone() * (b.clone() - E::F::from(M31(1))),
                    );
                }
            }

            // is_real ↔ amount nonzero, from the bit columns (degree-safe via
            // bit-sum inverse). is_dummy = 1 - is_real gates the note_root pin.
            // These columns are constant through the active computation. The
            // inactive rows carry masking entropy, so the relation is gated by
            // is_active; the degree bound already accommodates degree three.
            for slot in 0..PRIVATE_NOTE_INPUTS {
                let mut bit_sum = E::F::from(M31(0));
                for b in w_bits[slot].iter() {
                    bit_sum = bit_sum + b.clone();
                }
                let nz = w_amt_nonzero[slot].clone();
                let inv = w_amt_inv[slot].clone();
                // bit_sum * inv = is_real, and (1 - is_real) * bit_sum = 0.
                // Together these force is_real = 0 when amount bits are all
                // zero and is_real = 1 otherwise (with inv = 1/bit_sum).
                eval.add_constraint(
                    is_active.clone() * (bit_sum.clone() * inv - nz.clone()),
                );
                eval.add_constraint(
                    is_active.clone() * (E::F::from(M31(1)) - nz) * bit_sum,
                );
            }

            let money_slots: &[usize] = if self.money_is_slot_one() { &[1] } else { &[0, 1] };
            let mut in_carry = E::F::from(M31(0));
            let mut out_carry = E::F::from(M31(0));
            for k in 0..AMOUNT_LIMBS {
                let mut into = in_carry.clone();
                for slot in money_slots {
                    into += w_in_limb[*slot][k].clone();
                }
                let mut out = out_carry.clone() + w_fee_limb[k].clone() + w_public_limb[k].clone();
                for slot in money_slots {
                    out += w_out_limb[*slot][k].clone();
                }
                // Each side's limb is its total less what it carries upward, and
                // the two must land on the same value.
                let in_limb = into - w_in_carry[k].clone() * base.clone();
                let out_limb = out - out_carry_value[k].clone() * base.clone();
                eval.add_constraint(is_active.clone() * (in_limb - out_limb));
                in_carry = w_in_carry[k].clone();
                out_carry = out_carry_value[k].clone();
            }
            // A side that ends carrying has overflowed 64 bits, which the range
            // argument exists to prevent.
            eval.add_constraint(is_active.clone() * w_in_carry[AMOUNT_LIMBS - 1].clone());
            eval.add_constraint(is_active.clone() * out_carry_value[AMOUNT_LIMBS - 1].clone());

            if self.public_inputs.instrument_settlement {
                let settling = self.kind_is(SpendKind::Settlement);
                let issuing = self.kind_is(SpendKind::Issue);
                let one = E::F::from(M31(1));
                let zero = E::F::from(M31(0));
                if settling {
                    // Open claim in, same document and holder out. The payee is
                    // money. R + F*N = P + (1-F)*N, with F the output's high bit
                    // and N its low 63 bits.
                    eval.add_constraint(is_active.clone() * (w_amt_nonzero[0].clone() - one.clone()));
                    eval.add_constraint(is_active.clone() * (w_amt_nonzero[1].clone() - one.clone()));
                    eval.add_constraint(is_active.clone() * w_bits[0][63].clone());
                    eval.add_constraint(
                        is_active.clone() * w_bits[PRIVATE_NOTE_INPUTS + 1][63].clone(),
                    );
                    for k in 0..ELEMENTS_PER_BYTES32 {
                        eval.add_constraint(
                            is_active.clone()
                                * (w_rho[0][k].clone() - w_out_rho[0][k].clone()),
                        );
                        eval.add_constraint(
                            is_active.clone()
                                * (w_owner[0][k].clone() - w_out_owner[0][k].clone()),
                        );
                    }
                    let flag = w_bits[PRIVATE_NOTE_INPUTS][63].clone();
                    // Carry columns are bits, for the reason the ordinary
                    // conservation carries are: each side below sums two limbs
                    // and one carry, so it cannot carry more than one. Left
                    // free in the field, only the difference of the two carry
                    // chains is pinned, the chain collapses to the single
                    // equation `sum(D_k * base^k) == 0` over M31, and the
                    // instrument identity would hold modulo 2^31 - 1 instead of
                    // over 64-bit integers — a settlement could then balance on
                    // values nobody meant, or mint a successor claim near 2^63
                    // from a trivial face amount.
                    for c in w_inst_in_carry.iter().chain(w_inst_out_carry.iter()) {
                        eval.add_constraint(
                            is_active.clone() * c.clone() * (c.clone() - one.clone()),
                        );
                    }
                    let mut in_carry = zero.clone();
                    let mut out_carry = zero.clone();
                    for k in 0..AMOUNT_LIMBS {
                        let n_low = if k == AMOUNT_LIMBS - 1 {
                            w_out_limb[0][k].clone() - flag.clone() * E::F::from(M31(128))
                        } else {
                            w_out_limb[0][k].clone()
                        };
                        let left = w_in_limb[0][k].clone()
                            + flag.clone() * n_low.clone()
                            + in_carry.clone();
                        let right = w_out_limb[1][k].clone()
                            + (one.clone() - flag.clone()) * n_low
                            + out_carry.clone();
                        let left_limb =
                            left - w_inst_in_carry[k].clone() * base.clone();
                        let right_limb =
                            right - w_inst_out_carry[k].clone() * base.clone();
                        eval.add_constraint(is_active.clone() * (left_limb - right_limb));
                        in_carry = w_inst_in_carry[k].clone();
                        out_carry = w_inst_out_carry[k].clone();
                    }
                    eval.add_constraint(
                        is_active.clone() * w_inst_in_carry[AMOUNT_LIMBS - 1].clone(),
                    );
                    eval.add_constraint(
                        is_active.clone() * w_inst_out_carry[AMOUNT_LIMBS - 1].clone(),
                    );
                    let mut payee_bits = zero.clone();
                    for b in &w_bits[PRIVATE_NOTE_INPUTS + 1] {
                        payee_bits = payee_bits + b.clone();
                    }
                    eval.add_constraint(
                        is_active.clone() * (payee_bits * w_payee_inv.clone() - one.clone()),
                    );
                    eval.add_constraint(is_active.clone() * w_face_inv.clone());
                    eval.add_constraint(
                        is_active.clone() * (w_rho[0][0].clone() * w_rho_inv.clone() - one.clone()),
                    );
                } else if issuing {
                    for b in &w_bits[0] {
                        eval.add_constraint(is_active.clone() * b.clone());
                    }
                    for b in &w_bits[PRIVATE_NOTE_INPUTS + 1] {
                        eval.add_constraint(is_active.clone() * b.clone());
                    }
                    eval.add_constraint(is_active.clone() * (w_amt_nonzero[1].clone() - one.clone()));
                    eval.add_constraint(
                        is_active.clone() * w_bits[PRIVATE_NOTE_INPUTS][63].clone(),
                    );
                    for c in w_inst_in_carry.iter().chain(w_inst_out_carry.iter()) {
                        eval.add_constraint(is_active.clone() * c.clone());
                    }
                    let mut face_bits = zero.clone();
                    for b in &w_bits[PRIVATE_NOTE_INPUTS] {
                        face_bits = face_bits + b.clone();
                    }
                    eval.add_constraint(
                        is_active.clone() * (face_bits * w_face_inv.clone() - one.clone()),
                    );
                    eval.add_constraint(is_active.clone() * w_payee_inv.clone());
                    eval.add_constraint(
                        is_active.clone()
                            * (w_out_rho[0][0].clone() * w_rho_inv.clone() - one.clone()),
                    );
                } else {
                    for c in w_inst_in_carry.iter().chain(w_inst_out_carry.iter()) {
                        eval.add_constraint(is_active.clone() * c.clone());
                    }
                    eval.add_constraint(is_active.clone() * w_rho_inv.clone());
                    eval.add_constraint(is_active.clone() * w_payee_inv.clone());
                    eval.add_constraint(is_active.clone() * w_face_inv.clone());
                }
            }

            // Limbs must recompose to the amount they claim to decompose, or the
            // conservation above would be about numbers unrelated to the notes.
            //
            // The encoding is not simply two halves. A `u64` is stored as its two
            // 32-bit halves with bit 31 of each stripped into a third element,
            // precisely because 2^31 is one in this field: an unstripped half
            // would alias. So recomposed limbs equal the stored half *plus* the
            // stripped bit, and an earlier version that compared them directly was
            // off by exactly that bit on every amount at or above 2^31 - passing
            // for small fixtures and failing for real balances.
            for (limbs, amount, bits) in amount_bindings.iter() {
                let mut lo = limbs[3].clone();
                for k in (0..3).rev() {
                    lo = lo * base.clone() + limbs[k].clone();
                }
                let mut hi = limbs[7].clone();
                for k in (4..7).rev() {
                    hi = hi * base.clone() + limbs[k].clone();
                }
                let lo_stripped = bits[31].clone();
                let hi_stripped = bits[63].clone();
                eval.add_constraint(
                    is_active.clone() * (lo - amount[0].clone() - lo_stripped.clone()),
                );
                eval.add_constraint(
                    is_active.clone() * (hi - amount[1].clone() - hi_stripped.clone()),
                );
                // And the third element carries exactly those two bits.
                eval.add_constraint(
                    is_active.clone()
                        * (amount[2].clone() - lo_stripped - hi_stripped * E::F::from(M31(2))),
                );
            }

            // PNS10. A half whose low 31 bits are all ones recomposes to
            // 2^31 - 1, which is zero in this field, so the recomposition above
            // accepts it for a stored element of zero: one commitment, two bit
            // decompositions, and conservation runs on the one it never bound.
            // The half's low-31-bit sum must differ from 31, shown by an inverse.
            if self.public_inputs.canonical_amounts {
                for (index, (_, _, bits)) in amount_bindings.iter().enumerate() {
                    for half in 0..2 {
                        let mut sum = E::F::from(M31(0));
                        for b in bits[half * 32..half * 32 + 31].iter() {
                            sum = sum + b.clone();
                        }
                        eval.add_constraint(
                            is_active.clone()
                                * ((sum - E::F::from(M31(31))) * w_half_inv[2 * index + half].clone()
                                    - E::F::from(M31(1))),
                        );
                    }
                }
            }
        }

        // ── block 7: boundary rules ─────────────────────────────────────
        if self.on(blocks::RULES) {
            //
            // Values constant for the spend must actually be constant. A prover
            // able to vary them mid-trace could prove ownership of one note and
            // commit to another, which every block above would still accept.
            for (curr, next) in constancy {
                for k in 0..curr.len() {
                    eval.add_constraint(is_active.clone() * (next[k].clone() - curr[k].clone()));
                }
            }
            let _ = is_perm_end;
            let _ = is_padding;
        }

        // ── block 8: VC policy binding ──────────────────────────────────
        if self.on(blocks::POLICY) {
            let pi = &self.public_inputs;
            // C9-style binding applies to the active computation. Padding is
            // fresh randomness and is intentionally excluded.
            for k in 0..ELEMENTS_PER_BYTES32 {
                eval.add_constraint(
                    is_active.clone()
                        * (w_policy_pseudonym[k].clone()
                            - E::F::from(pi.policy_pseudonym[k])),
                );
                eval.add_constraint(
                    is_active.clone()
                        * (w_attribute_gate[k].clone() - E::F::from(pi.attribute_gate[k])),
                );
                eval.add_constraint(
                    is_active.clone()
                        * (w_trusted_issuer_root[k].clone()
                            - E::F::from(pi.trusted_issuer_root[k])),
                );
                eval.add_constraint(
                    is_active.clone()
                        * (w_note_root[k].clone() - E::F::from(pi.note_root[k])),
                );
            }
            for k in 0..ELEMENTS_PER_DOMAIN {
                eval.add_constraint(
                    is_active.clone()
                        * (w_policy_epoch[k].clone() - E::F::from(pi.policy_epoch[k])),
                );
            }
            eval.add_constraint(
                is_active.clone()
                    * (w_operation_class[0].clone() - E::F::from(pi.operation_class)),
            );

            let bound = self.policy_bound();
            for slot in 0..PRIVATE_NOTE_INPUTS {
                let mut policy_seq: Vec<E::F> = Vec::new();
                if bound {
                    policy_seq.extend(w_rev[slot].iter().cloned());
                    policy_seq.extend(w_policy_epoch.iter().cloned());
                } else {
                    // Fixed-schedule dummy absorption: zeros, not the real REV.
                    policy_seq.extend(
                        std::iter::repeat(E::F::from(M31(0)))
                            .take(ELEMENTS_PER_BYTES32 + ELEMENTS_PER_DOMAIN),
                    );
                }
                bind(&in_start[slot][5].clone(), policy_seq, &mut eval);

                if bound {
                    // Hash digests encode with a zero overflow limb, so the
                    // public 9-element pseudonym's first eight limbs are the
                    // rate digest and the ninth must be zero.
                    eval.add_constraint(
                        is_active.clone()
                            * (w_policy_bind[slot].clone()
                                - in_out[slot][5].clone() * w_amt_nonzero[slot].clone()),
                    );
                    let policy_out = is_active.clone() * w_policy_bind[slot].clone();
                    for k in 0..ELEMENTS_PER_HASH {
                        eval.add_constraint(
                            policy_out.clone()
                                * (state_curr[ELEMENTS_PER_HASH + k].clone()
                                    - E::F::from(pi.policy_pseudonym[k])),
                        );
                    }
                    eval.add_constraint(
                        policy_out.clone() * E::F::from(pi.policy_pseudonym[ELEMENTS_PER_HASH]),
                    );
                }
            }
        }

        eval
    }
}

/// Preprocessed column names, in the order [`PrivateNoteEval::evaluate`] reads
/// them. The trace generator must emit them in exactly this order.
pub fn preprocessed_column_names() -> Vec<String> {
    let mut names: Vec<String> = (0..STATE_WIDTH).map(|k| format!("pn_rc_{k}")).collect();
    for id in [
        "pn_is_full",
        "pn_is_partial",
        "pn_is_padding",
        "pn_is_perm_end",
        "pn_is_sponge_continue",
        "pn_is_merkle_step",
        "pn_is_active",
        "pn_is_linear",
    ] {
        names.push(id.into());
    }
    for slot in 0..PRIVATE_NOTE_INPUTS {
        for role in INPUT_ROLES {
            names.push(format!("pn_in{slot}_{role}_start"));
        }
        for role in INPUT_ROLES {
            names.push(format!("pn_in{slot}_{role}_out"));
        }
    }
    for slot in 0..PRIVATE_NOTE_OUTPUTS {
        names.push(format!("pn_out{slot}_commit_start"));
        names.push(format!("pn_out{slot}_commit_out"));
    }
    names
}

#[cfg(test)]
mod tests {
    use super::super::private_note_schedule::{
        ACTIVE_ROWS, FULL_ROUNDS_BEGIN, FULL_ROUNDS_END, NUM_PERMS, NUM_PREPROCESSED_COLUMNS,
        PARTIAL_ROUNDS, ROWS_PER_PERM, TRACE_LEN,
    };
    use super::*;

    #[test]
    fn the_evaluator_matches_the_pinned_schedule() {
        let eval = PrivateNoteEval::new(
            crate::stwo::private_note::PrivateNotePublicInputs::unbound_zeros(),
        );
        assert_eq!(eval.log_size(), LOG_TRACE_SIZE);
        assert_eq!(1usize << eval.log_size(), TRACE_LEN);
        assert_eq!(NUM_PERMS * ROWS_PER_PERM, ACTIVE_ROWS);
    }

    #[test]
    fn preprocessed_columns_are_declared_once_and_match_the_budget() {
        let names = preprocessed_column_names();
        let unique: std::collections::BTreeSet<_> = names.iter().collect();
        assert_eq!(unique.len(), names.len(), "a selector is declared twice");
        // A generator emitting a different count than the AIR reads would
        // misalign every selector after the gap, silently.
        assert_eq!(names.len(), NUM_PREPROCESSED_COLUMNS);
    }

    #[test]
    fn every_role_edge_has_both_a_start_and_an_output_selector() {
        let names = preprocessed_column_names();
        for slot in 0..PRIVATE_NOTE_INPUTS {
            for role in INPUT_ROLES {
                assert!(names.contains(&format!("pn_in{slot}_{role}_start")));
                assert!(names.contains(&format!("pn_in{slot}_{role}_out")));
            }
        }
        for slot in 0..PRIVATE_NOTE_OUTPUTS {
            assert!(names.contains(&format!("pn_out{slot}_commit_start")));
            assert!(names.contains(&format!("pn_out{slot}_commit_out")));
        }
    }

    #[test]
    fn domain_tags_are_distinct() {
        // Two roles sharing a tag would let a value built for one be accepted
        // as the other. The cross-crate check that these match the protocol's
        // enum lives in ace-private-note, which can see both.
        let tags = [
            Domain::NOTE_COMMITMENT,
            Domain::NULLIFIER,
            Domain::LEAF,
            Domain::OWNER,
            Domain::NULLIFIER_KEY,
            Domain::NULLIFIER_KEY_COMMITMENT,
            Domain::POLICY,
            Domain::VIEWING,
            Domain::VIEWING_COMMITMENT,
            Domain::DUMMY_SLOT,
        ];
        let unique: std::collections::BTreeSet<_> = tags.iter().collect();
        assert_eq!(unique.len(), tags.len());
    }

    #[test]
    fn amounts_are_range_checked_by_construction() {
        // Limbs are derived from constrained bits rather than witnessed, so
        // there is no way for a limb to disagree with its own decomposition.
        // If these ever diverge, the range argument silently stops covering
        // the top of the amount.
        assert_eq!(AMOUNT_BITS, 64);
        assert_eq!(AMOUNT_LIMBS * AMOUNT_LIMB_BITS, AMOUNT_BITS);
    }

    #[test]
    fn the_limb_decomposition_covers_a_u64_exactly() {
        // Too few limbs and an amount could exceed what conservation checks;
        // too many and the recomposition would not equal the encoded value.
        assert_eq!(AMOUNT_LIMBS * AMOUNT_LIMB_BITS, 64);
    }

    #[test]
    fn partial_rounds_carry_most_of_the_round_count() {
        assert!(PARTIAL_ROUNDS > FULL_ROUNDS_BEGIN + FULL_ROUNDS_END);
    }
}
