//! Trace generation for the private-note AIR.
//!
//! The preprocessed columns are built here rather than by hand because they
//! are the skeleton every other column aligns to. A selector one row out of
//! place does not fail: it silently applies a constraint to the wrong
//! permutation, and the proof still verifies against a statement nobody
//! intended.

use stwo::core::fields::m31::M31;

use super::private_note_air::{preprocessed_column_names, INPUT_ROLES};
use super::private_note_schedule::{
    perm_role, PermRole, ACTIVE_ROWS, NUM_PERMS, ROWS_PER_PERM, STATE_WIDTH, TRACE_LEN,
};
use super::schedule::{perm_row_kind, round_constants_at_offset, RowKind};
#[cfg(test)]
use crate::stwo::private_note::{PRIVATE_NOTE_INPUTS, PRIVATE_NOTE_OUTPUTS};
use crate::stwo::types::{ELEMENTS_PER_BYTES32, ELEMENTS_PER_HASH};

const ONE: M31 = M31(1);
const ZERO: M31 = M31(0);

/// Where a permutation sits relative to its role.
pub fn is_role_start(perm: usize) -> bool {
    match (perm.checked_sub(1).and_then(perm_role), perm_role(perm)) {
        (None, Some(_)) => true,
        (Some((pi, ps, pr)), Some((ci, cs, cr))) => {
            pi != ci || ps != cs || role_index(pr) != role_index(cr)
        }
        _ => false,
    }
}

pub fn is_role_end(perm: usize) -> bool {
    perm_role(perm).is_some() && (perm + 1 >= NUM_PERMS || is_role_start(perm + 1))
}

pub fn role_index(role: PermRole) -> usize {
    match role {
        PermRole::ViewingKey => 0,
        PermRole::ViewingCommitment => 1,
        PermRole::OwnerCommitment => 2,
        PermRole::NullifierKey => 3,
        PermRole::NullifierKeyCommitment => 4,
        PermRole::PolicyCommitment => 5,
        PermRole::NoteCommitment => 6,
        PermRole::Nullifier => 7,
        PermRole::Leaf => 8,
        // Every level shares one role: they chain rather than restart, which
        // is why one selector covers all thirty-two.
        PermRole::MerkleLevel { .. } => 9,
    }
}

/// The preprocessed columns, in the order the AIR reads them.
///
/// Constant for every proof, so this is committed once and reused.
pub fn preprocessed_columns() -> Vec<Vec<M31>> {
    let names = preprocessed_column_names();
    let mut columns: Vec<Vec<M31>> = vec![vec![ZERO; TRACE_LEN]; names.len()];
    let index = |id: &str| -> usize {
        names
            .iter()
            .position(|n| n == id)
            .unwrap_or_else(|| panic!("the AIR never reads a column named {id}"))
    };

    for row in 0..TRACE_LEN {
        let perm = row / ROWS_PER_PERM;
        let offset = row % ROWS_PER_PERM;
        let active = row < ACTIVE_ROWS;

        if !active {
            columns[index("pn_is_padding")][row] = ONE;
            continue;
        }
        columns[index("pn_is_active")][row] = ONE;

        // The first row of a permutation feeds the initial linear layer, the
        // next rows carry a round transition each, and the last row carries
        // the permutation's output and no round.
        let rc = round_constants_at_offset(offset);
        for k in 0..STATE_WIDTH {
            columns[index(&format!("pn_rc_{k}"))][row] = rc[k];
        }
        match perm_row_kind(row) {
            RowKind::InitialLinear => {
                columns[index("pn_is_linear")][row] = ONE;
                continue;
            }
            RowKind::FullRound { .. } => {
                columns[index("pn_is_full")][row] = ONE;
                continue;
            }
            RowKind::PartialRound { .. } => {
                columns[index("pn_is_partial")][row] = ONE;
                continue;
            }
            RowKind::PermOutput { .. } | RowKind::Padding => {}
        }

        // Output row: describe what the successor continues.
        columns[index("pn_is_perm_end")][row] = ONE;
        if let Some((is_input, slot, role)) = perm_role(perm) {
            if is_role_end(perm) {
                let name = if is_input {
                    format!("pn_in{slot}_{}_out", INPUT_ROLES[role_index(role)])
                } else {
                    format!("pn_out{slot}_commit_out")
                };
                columns[index(&name)][row] = ONE;
            }
        }
        match perm_role(perm + 1) {
            // A Merkle level installs a child pair rather than absorbing, so
            // its predecessor's output row is a step, never a continuation.
            Some((_, _, PermRole::MerkleLevel { .. })) => {
                columns[index("pn_is_merkle_step")][row] = ONE;
            }
            Some(_) if !is_role_start(perm + 1) => {
                columns[index("pn_is_sponge_continue")][row] = ONE;
            }
            _ => {}
        }
    }

    // Role starts sit on a permutation's first row.
    for perm in 0..NUM_PERMS {
        if !is_role_start(perm) {
            continue;
        }
        let row = perm * ROWS_PER_PERM;
        if let Some((is_input, slot, role)) = perm_role(perm) {
            let name = if is_input {
                format!("pn_in{slot}_{}_start", INPUT_ROLES[role_index(role)])
            } else {
                format!("pn_out{slot}_commit_start")
            };
            columns[index(&name)][row] = ONE;
        }
    }

    columns
}

#[cfg(test)]
mod tests {
    use super::*;

    fn column<'a>(cols: &'a [Vec<M31>], id: &str) -> &'a Vec<M31> {
        let names = preprocessed_column_names();
        &cols[names.iter().position(|n| n == id).unwrap()]
    }

    #[test]
    fn every_declared_column_is_generated() {
        assert_eq!(
            preprocessed_columns().len(),
            preprocessed_column_names().len()
        );
        assert!(preprocessed_columns().iter().all(|c| c.len() == TRACE_LEN));
    }

    #[test]
    fn every_active_row_has_exactly_one_round_kind() {
        let cols = preprocessed_columns();
        for row in 0..TRACE_LEN {
            let linear = column(&cols, "pn_is_linear")[row].0;
            let full = column(&cols, "pn_is_full")[row].0;
            let partial = column(&cols, "pn_is_partial")[row].0;
            let end = column(&cols, "pn_is_perm_end")[row].0;
            let padding = column(&cols, "pn_is_padding")[row].0;
            assert_eq!(
                linear + full + partial + end + padding,
                1,
                "row {row} is described by {linear}+{full}+{partial}+{end}+{padding} kinds, not 1"
            );
        }
    }

    #[test]
    fn padding_and_active_partition_the_trace() {
        let cols = preprocessed_columns();
        let active: u32 = column(&cols, "pn_is_active").iter().map(|m| m.0).sum();
        let padding: u32 = column(&cols, "pn_is_padding").iter().map(|m| m.0).sum();
        assert_eq!(active as usize, ACTIVE_ROWS);
        assert_eq!(active + padding, TRACE_LEN as u32);
    }

    #[test]
    fn each_role_starts_once_per_slot() {
        let cols = preprocessed_columns();
        for slot in 0..PRIVATE_NOTE_INPUTS {
            for role in INPUT_ROLES {
                let starts: u32 = column(&cols, &format!("pn_in{slot}_{role}_start"))
                    .iter()
                    .map(|m| m.0)
                    .sum();
                let outs: u32 = column(&cols, &format!("pn_in{slot}_{role}_out"))
                    .iter()
                    .map(|m| m.0)
                    .sum();
                // A role that started twice would absorb twice and silently
                // discard whatever the first absorption built.
                assert_eq!(starts, 1, "in{slot} {role} starts {starts} times");
                assert_eq!(outs, 1, "in{slot} {role} ends {outs} times");
            }
        }
        for slot in 0..PRIVATE_NOTE_OUTPUTS {
            let starts: u32 = column(&cols, &format!("pn_out{slot}_commit_start"))
                .iter()
                .map(|m| m.0)
                .sum();
            assert_eq!(starts, 1);
        }
    }

    #[test]
    fn merkle_levels_step_and_never_absorb() {
        let cols = preprocessed_columns();
        let steps: u32 = column(&cols, "pn_is_merkle_step").iter().map(|m| m.0).sum();
        // One step per level per input: each level is entered from the
        // previous one, and the first is entered from the leaf.
        assert_eq!(
            steps as usize,
            PRIVATE_NOTE_INPUTS * crate::stwo::private_note::PRIVATE_NOTE_MERKLE_DEPTH
        );
        // A step and a sponge continuation are mutually exclusive: a row that
        // claimed both would constrain the successor's state twice, and the
        // two ways disagree.
        for row in 0..TRACE_LEN {
            let step = column(&cols, "pn_is_merkle_step")[row].0;
            let cont = column(&cols, "pn_is_sponge_continue")[row].0;
            assert!(step + cont <= 1, "row {row} both steps and continues");
        }
    }

    #[test]
    fn selectors_only_ever_land_on_a_permutation_boundary() {
        let cols = preprocessed_columns();
        for row in 0..TRACE_LEN {
            let offset = row % ROWS_PER_PERM;
            for slot in 0..PRIVATE_NOTE_INPUTS {
                for role in INPUT_ROLES {
                    if column(&cols, &format!("pn_in{slot}_{role}_start"))[row].0 == 1 {
                        assert_eq!(offset, 0, "a role starts mid-permutation at row {row}");
                    }
                    if column(&cols, &format!("pn_in{slot}_{role}_out"))[row].0 == 1 {
                        assert_eq!(
                            offset,
                            super::super::schedule::OUTPUT_OFFSET,
                            "a role ends mid-permutation"
                        );
                    }
                }
            }
        }
    }
}

// ── Permutation sequence ────────────────────────────────────────────────
//
// The generator's job before it fills a single cell is to produce the exact
// sequence of permutation inputs the schedule calls for. Getting that wrong is
// the failure mode with no symptom: the trace would satisfy every constraint
// while attesting to a hash the chain never computes.

/// One permutation's input state, the role it belongs to, and the rate block
/// it absorbed.
///
/// The absorbed block is recorded here rather than re-derived when the witness
/// columns are filled. Re-deriving it means computing a second time which
/// elements fall in which block, and that arithmetic has already been wrong
/// once in this circuit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PermInput {
    pub state: [M31; STATE_WIDTH],
    pub role: PermRole,
    pub absorbed: [M31; ELEMENTS_PER_HASH],
    /// Set on a Merkle level: the sibling compressed with, and which side the
    /// running node is on.
    pub sibling: Option<[M31; ELEMENTS_PER_HASH]>,
    pub direction: bool,
}

/// A sponge absorption, expanded into the permutation inputs it performs.
///
/// Mirrors `poseidon2_absorb`: the length and the relation tag frame the
/// capacity, rate blocks are added in, and a final permutation always runs.
/// Written against that routine rather than beside it, because a second absorb
/// loop that drifted would be invisible from either side.
pub fn sponge_inputs(tag: M31, elements: &[M31], role: PermRole) -> Vec<PermInput> {
    let mut inputs = Vec::new();
    let mut state = crate::stwo::native::hash::sponge_initial_state(tag, elements.len());
    let mut rate_idx = 0;
    let mut block = [M31(0); ELEMENTS_PER_HASH];
    for &element in elements {
        let slot = ELEMENTS_PER_HASH + rate_idx;
        state[slot] = m31_add(state[slot], element);
        block[rate_idx] = element;
        rate_idx += 1;
        if rate_idx == ELEMENTS_PER_HASH {
            inputs.push(PermInput {
                state,
                role,
                absorbed: block,
                sibling: None,
                direction: false,
            });
            block = [M31(0); ELEMENTS_PER_HASH];
            state = apply(&state);
            rate_idx = 0;
        }
    }
    inputs.push(PermInput {
        state,
        role,
        absorbed: block,
        sibling: None,
        direction: false,
    });
    inputs
}

/// A two-to-one compression, which absorbs nothing: both halves are data.
pub fn compression_input(
    left: &[M31; ELEMENTS_PER_HASH],
    right: &[M31; ELEMENTS_PER_HASH],
    role: PermRole,
) -> PermInput {
    let mut state = [M31(0); STATE_WIDTH];
    state[..ELEMENTS_PER_HASH].copy_from_slice(left);
    state[ELEMENTS_PER_HASH..].copy_from_slice(right);
    // A compression absorbs nothing: both halves are data.
    PermInput {
        state,
        role,
        absorbed: [M31(0); ELEMENTS_PER_HASH],
        sibling: None,
        direction: false,
    }
}

/// The digest a sequence of permutation inputs ends on.
pub fn digest_of(inputs: &[PermInput]) -> [M31; ELEMENTS_PER_HASH] {
    let final_state = apply(
        &inputs
            .last()
            .expect("a hash performs at least one permutation")
            .state,
    );
    let mut digest = [M31(0); ELEMENTS_PER_HASH];
    digest.copy_from_slice(&final_state[ELEMENTS_PER_HASH..]);
    digest
}

/// The digest a compression ends on, which is taken from the other half.
pub fn compressed_digest(input: &PermInput) -> [M31; ELEMENTS_PER_HASH] {
    let final_state = apply(&input.state);
    let mut digest = [M31(0); ELEMENTS_PER_HASH];
    digest.copy_from_slice(&final_state[..ELEMENTS_PER_HASH]);
    digest
}

fn apply(state: &[M31; STATE_WIDTH]) -> [M31; STATE_WIDTH] {
    let mut next = *state;
    crate::stwo::native::hash::poseidon2_permutation(&mut next);
    next
}

pub fn m31_add(a: M31, b: M31) -> M31 {
    const P: u32 = (1 << 31) - 1;
    let sum = a.0 as u64 + b.0 as u64;
    M31((sum % P as u64) as u32)
}

#[cfg(test)]
mod sequence_tests {
    use super::*;
    use crate::stwo::native::hash::{poseidon2_compress, poseidon2_hash, private_note_tag};

    fn elements(n: usize) -> Vec<M31> {
        (0..n)
            .map(|i| M31((i as u32 * 7 + 1) % ((1 << 31) - 1)))
            .collect()
    }

    #[test]
    fn a_sponge_sequence_ends_on_the_hash_it_claims() {
        // The check the whole generator rests on. If the sequence and the hash
        // ever disagree, the trace satisfies every constraint while attesting
        // to a digest the chain never produced - and both halves keep passing
        // their own tests.
        for n in [1, 7, 8, 9, 13, 16, 19, 40, 44, 73] {
            let input = elements(n);
            let sequence = sponge_inputs(private_note_tag(1), &input, PermRole::NoteCommitment);
            assert_eq!(
                digest_of(&sequence),
                poseidon2_hash(private_note_tag(1), &input),
                "sponge sequence diverged from the hash at {n} elements"
            );
        }
    }

    #[test]
    fn a_sponge_performs_the_permutations_the_budget_paid_for() {
        // The trace has room for exactly the count the schedule pinned. A hash
        // needing one more would not fit, and one needing fewer would leave
        // the following role starting on the wrong row.
        for (n, expected) in [(1usize, 1usize), (8, 2), (9, 2), (16, 3), (19, 3), (44, 6)] {
            assert_eq!(
                sponge_inputs(private_note_tag(1), &elements(n), PermRole::NoteCommitment).len(),
                expected,
                "{n} elements should cost {expected} permutations"
            );
        }
    }

    #[test]
    fn a_compression_ends_on_the_compression_it_claims() {
        let left: [M31; ELEMENTS_PER_HASH] = elements(8).try_into().unwrap();
        let right: [M31; ELEMENTS_PER_HASH] = elements(16)[8..].try_into().unwrap();
        let input = compression_input(&left, &right, PermRole::Leaf);
        assert_eq!(compressed_digest(&input), poseidon2_compress(&left, &right));
        // And a compression is one permutation, which is what made the Merkle
        // path affordable in the first place.
        assert_eq!(role_index(input.role), 8);
    }

    #[test]
    fn compression_is_order_sensitive() {
        // A Merkle level that compressed its children either way round would
        // let a prover claim membership at a position the note is not at.
        let left: [M31; ELEMENTS_PER_HASH] = elements(8).try_into().unwrap();
        let right: [M31; ELEMENTS_PER_HASH] = elements(16)[8..].try_into().unwrap();
        assert_ne!(
            compressed_digest(&compression_input(&left, &right, PermRole::Leaf)),
            compressed_digest(&compression_input(&right, &left, PermRole::Leaf))
        );
    }
}

pub fn as_bytes32(digest: &[M31; ELEMENTS_PER_HASH]) -> [M31; ELEMENTS_PER_BYTES32] {
    // A digest re-enters a later hash through the lossless 32-byte encoding,
    // which is nine elements. The ninth carries the bits the eight cannot.
    let bytes = crate::stwo::types::elements_to_bytes(digest);
    crate::stwo::types::bytes_to_elements(&bytes)
}
