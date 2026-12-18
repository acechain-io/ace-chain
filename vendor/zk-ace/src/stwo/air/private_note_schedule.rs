//! Trace schedule for the ACE private-note AIR.
//!
//! Every constant here is derived from what the statement in
//! `ace-private-note` actually evaluates, not chosen. The derivation is in
//! `docs/private-note-schedule.md` in the chain workspace; the summary is that
//! a two-in, two-out spend costs 118 Poseidon2 permutations, and at 24 rows
//! each that is 2,832 active rows.
//!
//! Changing any of it after a verifying key exists invalidates the key, the
//! setup and the audit, so it is pinned before the AIR is written rather than
//! discovered while writing it.

use crate::stwo::private_note::{
    PRIVATE_NOTE_INPUTS, PRIVATE_NOTE_MERKLE_DEPTH, PRIVATE_NOTE_OUTPUTS,
};
use crate::stwo::types::{ELEMENTS_PER_BYTES32, ELEMENTS_PER_DOMAIN};

// ── Poseidon2 parameters ────────────────────────────────────────────────
//
// The same permutation the ZK-ACE authorization AIR uses. Sharing it means one
// set of round constants, one MDS and one set of round constraints to audit.

/// The input row, the initial linear layer row, one row per round and one
/// output row, laid out exactly as in the authorization AIR.
pub use super::schedule::{
    is_full_round_idx, round_constants, CAPACITY, FULL_ROUNDS_BEGIN, FULL_ROUNDS_END,
    OUTPUT_OFFSET, PARTIAL_ROUNDS, RATE, ROWS_PER_PERM, STATE_WIDTH, TOTAL_ROUNDS,
};

// ── Permutation budget ──────────────────────────────────────────────────
//
// Costs come from the sponge absorbing at RATE with a final permutation, so a
// hash over n elements costs n / RATE + 1. A hash's domain is its relation tag
// in the capacity, not an absorbed element. Merkle nodes bypass the sponge:
// two eight-element digests fill the state exactly, so a level is one
// permutation.

/// `viewing_key(rev, period)`: 9 + 3 elements.
pub const PERMS_VIEWING_KEY: usize = 2;
/// `viewing_key_commitment(viewing_key)`: 9 elements.
pub const PERMS_VIEWING_COMMITMENT: usize = 2;
/// `owner_commitment(viewing_commitment, diversifier)`: 2 x 9 elements.
pub const PERMS_OWNER: usize = 3;
/// `nullifier_key(rev, period)`: 9 + 3 elements.
pub const PERMS_NULLIFIER_KEY: usize = 2;
/// `nullifier_key_commitment(nullifier_key)`: 9 elements.
pub const PERMS_NULLIFIER_KEY_COMMITMENT: usize = 2;
/// `note_commitment(asset, amount, owner, rho, rseed)`: 4 x 9 + 3.
pub const PERMS_NOTE_COMMITMENT: usize = 5;
/// `nullifier(nullifier_key_commitment, commitment, position)`: 2 x 9 + 3.
pub const PERMS_NULLIFIER: usize = 3;
/// `policy_commitment(rev, epoch)`: 9 + 3 elements.
pub const PERMS_POLICY: usize = 2;
/// Leaf and parent are compressions, not sponge hashes.
pub const PERMS_LEAF: usize = 1;
pub const PERMS_MERKLE_LEVEL: usize = 1;

/// Everything one spent note costs: prove ownership, rebuild the note, derive
/// its nullifier, bind optional VC policy, then climb the tree.
pub const PERMS_PER_INPUT: usize = PERMS_VIEWING_KEY
    + PERMS_VIEWING_COMMITMENT
    + PERMS_OWNER
    + PERMS_NULLIFIER_KEY
    + PERMS_NULLIFIER_KEY_COMMITMENT
    + PERMS_POLICY
    + PERMS_NOTE_COMMITMENT
    + PERMS_NULLIFIER
    + PERMS_LEAF
    + PRIVATE_NOTE_MERKLE_DEPTH * PERMS_MERKLE_LEVEL; // 54

/// A created note only has to be committed to; it is not spent here, so it has
/// no nullifier, no ownership proof and no path.
pub const PERMS_PER_OUTPUT: usize = PERMS_NOTE_COMMITMENT; // 5

pub const NUM_PERMS: usize =
    PRIVATE_NOTE_INPUTS * PERMS_PER_INPUT + PRIVATE_NOTE_OUTPUTS * PERMS_PER_OUTPUT; // 118

pub const ACTIVE_ROWS: usize = NUM_PERMS * ROWS_PER_PERM; // 2832

/// Smallest power of two that holds the active rows.
pub const LOG_TRACE_SIZE: u32 = 12;
pub const TRACE_LEN: usize = 1 << LOG_TRACE_SIZE; // 4096

const _: () = assert!(ACTIVE_ROWS <= TRACE_LEN);
const _: () = assert!(ACTIVE_ROWS > TRACE_LEN / 2, "trace is oversized");

// ── Permutation arrangement ─────────────────────────────────────────────
//
// Inputs first, then outputs. Every note of a kind occupies an identical
// block, so a constraint written for one slot applies to all of them by
// shifting a row offset - which is what keeps inactive slots from needing
// their own constraint path.

/// What a permutation within a note block is computing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PermRole {
    /// Derive the period viewing key that bounds a disclosure.
    ViewingKey,
    /// Commit to it, which is what note ownership binds to.
    ViewingCommitment,
    /// Derive the owning identity's receiving commitment.
    OwnerCommitment,
    /// Derive the period nullifier key, from the same entropy and period.
    NullifierKey,
    /// Commit to it, which is what the nullifier binds to.
    NullifierKeyCommitment,
    /// Bind the spent identity to a VC policy pseudonym for an epoch.
    PolicyCommitment,
    /// Rebuild the note commitment from its opening.
    NoteCommitment,
    /// Derive the nullifier that retires the note.
    Nullifier,
    /// Compress the note commitment into its tree leaf.
    Leaf,
    /// Climb one tree level, `depth` counted from the leaf.
    MerkleLevel { depth: usize },
}

/// Where an input note's block starts.
pub fn input_perm_base(slot: usize) -> usize {
    debug_assert!(slot < PRIVATE_NOTE_INPUTS);
    slot * PERMS_PER_INPUT
}

/// Where an output note's block starts.
pub fn output_perm_base(slot: usize) -> usize {
    debug_assert!(slot < PRIVATE_NOTE_OUTPUTS);
    PRIVATE_NOTE_INPUTS * PERMS_PER_INPUT + slot * PERMS_PER_OUTPUT
}

/// Role of permutation `perm`, and which note slot it belongs to.
///
/// `None` for a permutation past the end of the schedule.
pub fn perm_role(perm: usize) -> Option<(bool, usize, PermRole)> {
    let inputs_end = PRIVATE_NOTE_INPUTS * PERMS_PER_INPUT;
    if perm < inputs_end {
        let slot = perm / PERMS_PER_INPUT;
        let mut offset = perm % PERMS_PER_INPUT;
        for (span, role) in [
            (PERMS_VIEWING_KEY, PermRole::ViewingKey),
            (PERMS_VIEWING_COMMITMENT, PermRole::ViewingCommitment),
            (PERMS_OWNER, PermRole::OwnerCommitment),
            (PERMS_NULLIFIER_KEY, PermRole::NullifierKey),
            (PERMS_NULLIFIER_KEY_COMMITMENT, PermRole::NullifierKeyCommitment),
            (PERMS_POLICY, PermRole::PolicyCommitment),
            (PERMS_NOTE_COMMITMENT, PermRole::NoteCommitment),
            (PERMS_NULLIFIER, PermRole::Nullifier),
            (PERMS_LEAF, PermRole::Leaf),
        ] {
            if offset < span {
                return Some((true, slot, role));
            }
            offset -= span;
        }
        return Some((true, slot, PermRole::MerkleLevel { depth: offset }));
    }
    if perm < NUM_PERMS {
        let slot = (perm - inputs_end) / PERMS_PER_OUTPUT;
        return Some((false, slot, PermRole::NoteCommitment));
    }
    None
}

pub fn perm_start_row(perm: usize) -> usize {
    perm * ROWS_PER_PERM
}

pub fn perm_end_row(perm: usize) -> usize {
    perm_start_row(perm) + ROWS_PER_PERM
}

// ── Column budget ───────────────────────────────────────────────────────

/// 16 state + 16 each for the x^2, x^4 and x^5 stages of the S-box.
pub const NUM_POSEIDON_COLUMNS: usize = 4 * STATE_WIDTH; // 64

// ── Witness columns ─────────────────────────────────────────────────────
//
// Split by lifetime. Values constant for the whole spend are held once and
// constrained equal between adjacent rows, so a prover cannot vary them
// mid-proof. Values that legitimately change per row - the tree sibling, the
// direction bit, amount limbs - are constrained by the block that consumes
// them.

/// Constant for the spend: the asset (9), then per input the root entropy (9),
/// period (3), viewing key/commitment (9+9), diversifier (9), owner digest
/// (9), nullifier key/commitment (9+9), rho/rseed/commit (9+9+9), amount (3) and position (3); per
/// output amount (3) plus owner/rho/rseed (9+9+9); fee (3) and public amount
/// (3); VC policy public fields (9+9+3+1+9); anchored note_root (9); per input
/// amount-nonzero flag + bit-sum inverse (1+1); amount bit decompositions.
pub const NUM_CONSTANT_WITNESS_COLUMNS: usize = 9
    + PRIVATE_NOTE_INPUTS * (9 + 3 + 9 + 9 + 9 + 9 + 9 + 9 + 9 + 9 + 9 + 3 + 3)
    + PRIVATE_NOTE_OUTPUTS * (3 + 9 + 9 + 9)
    + 3
    + 3
    + ELEMENTS_PER_BYTES32
    + ELEMENTS_PER_BYTES32
    + ELEMENTS_PER_DOMAIN
    + 1
    + ELEMENTS_PER_BYTES32
    + ELEMENTS_PER_BYTES32
    // Per input: is_real (amount nonzero) and inv(sum of amount bits).
    // Sapling-style: only real slots pin the Merkle climb to `note_root`.
    + PRIVATE_NOTE_INPUTS * 2
    // One limb decomposition per amount the conservation argument touches.
    // The field modulus is 2^31 - 1, so 64-bit amounts cannot be added as
    // field elements and conservation has to run limb by limb.
    // Amounts are witnessed as bits, and limbs are derived from them. A
    // separately witnessed limb would need a third constraint to agree with
    // its own bits, and that is exactly the constraint that gets forgotten.
    + (PRIVATE_NOTE_INPUTS + PRIVATE_NOTE_OUTPUTS + 2) * AMOUNT_BITS; // 701

/// Per row: the rate block absorbed by a permutation starting here (8), the
/// tree sibling (8), the direction bit (1), folded merkle-step×dir (1),
/// per-input folded merkle_out×is_real root-bind selectors, and the amount
/// carry decomposition.
// Two carry chains, one per side of the conservation identity. A single chain
// over their difference would have to hold a borrow when the outflow's low
// limbs exceed the inflow's, and a borrow is not a carry.
pub const NUM_ROW_WITNESS_COLUMNS: usize =
    8 + 8 + 8 + 1 + 1 + 2 * PRIVATE_NOTE_INPUTS + 2 * AMOUNT_LIMBS; // 46

pub const NUM_WITNESS_COLUMNS: usize = NUM_CONSTANT_WITNESS_COLUMNS + NUM_ROW_WITNESS_COLUMNS; // 747

pub const NUM_MAIN_COLUMNS: usize = NUM_POSEIDON_COLUMNS + NUM_WITNESS_COLUMNS; // 811

/// PNS10 only, appended after the columns above: per amount the conservation
/// argument touches, one inverse per 32-bit half showing that the half's low
/// 31 bits are not all ones. That pattern is 2^31 - 1, zero in M31, so the
/// stored element would admit two bit decompositions.
pub const NUM_CANONICAL_AMOUNT_COLUMNS: usize =
    (PRIVATE_NOTE_INPUTS + PRIVATE_NOTE_OUTPUTS + 2) * 2; // 12

/// PNS11 only, appended after the PNS10 columns: per limb, the high bit of the
/// outflow carry. The outflow sums two outputs, the fee and the public amount,
/// so a limb can carry up to three; the original outflow carry column holds
/// the low bit.
pub const NUM_OUTFLOW_CARRY_HIGH_COLUMNS: usize = AMOUNT_LIMBS; // 8

/// PNS12 only, appended after the PNS11 columns. Two carry chains for the
/// instrument identity, then three inverses: the document commitment's first
/// limb, the payee bit-sum, and the issued-face bit-sum. The first limb has to
/// be nonzero, which is how the document is shown to be present without a
/// higher-degree selector.
pub const NUM_INSTRUMENT_CARRY_COLUMNS: usize = 2 * AMOUNT_LIMBS; // 16
pub const NUM_INSTRUMENT_INVERSES: usize = 3;
pub const NUM_INSTRUMENT_COLUMNS: usize =
    NUM_INSTRUMENT_CARRY_COLUMNS + NUM_INSTRUMENT_INVERSES; // 19

// ── Preprocessed columns ────────────────────────────────────────────────

// Selectors an input note's block needs: one marking where each role starts,
// so the constraint knows which values are being absorbed, and one marking
// where its digest leaves, so the constraint knows where that digest is
// consumed. A selector per permutation would cost 106 columns; roles chain
// internally, so only their edges need naming.
pub const INPUT_ROLE_SELECTORS: usize = 20;
pub const OUTPUT_ROLE_SELECTORS: usize = 2;

/// Round constants (16), the three round-kind selectors, the permutation-end
/// selector, the two successor-kind selectors that say what the next
/// permutation continues, the active-row selector, the initial linear layer
/// selector, and the per-slot role edges.
pub const NUM_PREPROCESSED_COLUMNS: usize = STATE_WIDTH
    + 3
    + 1
    + 2
    + 1
    + 1
    + PRIVATE_NOTE_INPUTS * INPUT_ROLE_SELECTORS
    + PRIVATE_NOTE_OUTPUTS * OUTPUT_ROLE_SELECTORS; // 68

/// Limbs the 64-bit amount range argument decomposes into, and their width.
///
/// Eight limbs of eight bits reconstruct a `u64` exactly, and eight bits is
/// small enough that a limb's range is provable by a degree-256 product only
/// if done naively - so the AIR proves each limb's bits instead, which is what
/// the carry columns are for.
pub const AMOUNT_LIMBS: usize = 8;
pub const AMOUNT_LIMB_BITS: usize = 8;
pub const AMOUNT_BITS: usize = AMOUNT_LIMBS * AMOUNT_LIMB_BITS; // 64


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_column_budget_matches_what_the_generator_emits() {
        // Stated here as well as checked against the generator, because a
        // trailing comment drifting from a computed constant is how a reader
        // ends up trusting the wrong number.
        assert_eq!(NUM_CONSTANT_WITNESS_COLUMNS, 701);
        assert_eq!(NUM_ROW_WITNESS_COLUMNS, 46);
        assert_eq!(NUM_MAIN_COLUMNS, 811);
        assert_eq!(NUM_PREPROCESSED_COLUMNS, 68);
    }

    #[test]
    fn the_budget_is_the_sum_of_its_parts() {
        assert_eq!(PERMS_PER_INPUT, 54);
        assert_eq!(NUM_PERMS, 118);
        assert_eq!(ACTIVE_ROWS, 2_832);
        // A trace one size smaller would not hold the schedule, and one size
        // larger would pay for rows nothing writes to.
        assert!(ACTIVE_ROWS > TRACE_LEN / 2 && ACTIVE_ROWS <= TRACE_LEN);
    }

    #[test]
    fn every_permutation_has_exactly_one_role() {
        let mut merkle_levels = 0;
        for perm in 0..NUM_PERMS {
            let (is_input, slot, role) = perm_role(perm).expect("inside the schedule");
            if is_input {
                assert!(slot < PRIVATE_NOTE_INPUTS);
                if let PermRole::MerkleLevel { depth } = role {
                    assert!(depth < PRIVATE_NOTE_MERKLE_DEPTH);
                    merkle_levels += 1;
                }
            } else {
                assert!(slot < PRIVATE_NOTE_OUTPUTS);
                assert_eq!(role, PermRole::NoteCommitment);
            }
        }
        // Every input climbs the full tree, and nothing else does.
        assert_eq!(
            merkle_levels,
            PRIVATE_NOTE_INPUTS * PRIVATE_NOTE_MERKLE_DEPTH
        );
        assert!(perm_role(NUM_PERMS).is_none());
    }

    #[test]
    fn note_blocks_start_where_the_bases_say_they_do() {
        for slot in 0..PRIVATE_NOTE_INPUTS {
            let (is_input, found, role) = perm_role(input_perm_base(slot)).unwrap();
            // A spend proves the period viewing key first, because ownership
            // binds to its commitment rather than to the REV.
            assert!(is_input && found == slot && role == PermRole::ViewingKey);
        }
        for slot in 0..PRIVATE_NOTE_OUTPUTS {
            let (is_input, found, role) = perm_role(output_perm_base(slot)).unwrap();
            assert!(!is_input && found == slot && role == PermRole::NoteCommitment);
        }
    }

    #[test]
    fn round_kinds_match_the_poseidon2_shape() {
        let full: Vec<usize> = (0..TOTAL_ROUNDS)
            .filter(|r| is_full_round_idx(*r))
            .collect();
        assert_eq!(full.len(), FULL_ROUNDS_BEGIN + FULL_ROUNDS_END);
        assert!(full
            .iter()
            .take(FULL_ROUNDS_BEGIN)
            .all(|r| *r < FULL_ROUNDS_BEGIN));
    }
}
