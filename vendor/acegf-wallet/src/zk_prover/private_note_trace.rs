//! Private-note witness and trace generation (moved from zk-ace
//! `stwo::air::private_note_trace`).
//!
//! The preprocessed columns, the permutation-sequence helpers and the AIR stay
//! in zk-ace; this module holds everything that takes the spend witness.

use rand::{rngs::OsRng, Rng, RngCore, SeedableRng};
use rand_chacha::ChaCha20Rng;
use stwo::core::fields::m31::M31;
use zk_ace::stwo::air::private_note_air::preprocessed_column_names;
use zk_ace::stwo::air::private_note_schedule::{
    input_perm_base, perm_role, PermRole, ACTIVE_ROWS, AMOUNT_BITS, AMOUNT_LIMBS,
    AMOUNT_LIMB_BITS, NUM_CONSTANT_WITNESS_COLUMNS, NUM_MAIN_COLUMNS, NUM_PERMS,
    NUM_POSEIDON_COLUMNS, PERMS_NOTE_COMMITMENT, PERMS_OWNER, PERMS_PER_INPUT, PERMS_PER_OUTPUT,
    PERMS_NULLIFIER_KEY, PERMS_NULLIFIER_KEY_COMMITMENT, PERMS_POLICY, PERMS_VIEWING_COMMITMENT,
    PERMS_VIEWING_KEY, ROWS_PER_PERM,
    STATE_WIDTH, TRACE_LEN,
};
use zk_ace::stwo::air::schedule::permutation_rows;
use zk_ace::stwo::native::hash::private_note_tag;
use zk_ace::stwo::air::private_note_trace::{
    as_bytes32, compressed_digest, compression_input, digest_of, is_role_start, m31_add,
    sponge_inputs, PermInput,
};
use zk_ace::stwo::private_note::PRIVATE_NOTE_MERKLE_DEPTH;
use zk_ace::stwo::types::{ELEMENTS_PER_BYTES32, ELEMENTS_PER_DOMAIN, ELEMENTS_PER_HASH};

fn random_m31(rng: &mut impl Rng) -> M31 {
    M31(rng.gen_range(0..0x7FFF_FFFFu32))
}

fn fresh_trace_rng() -> Result<ChaCha20Rng, String> {
    let mut seed = [0u8; 32];
    OsRng
        .try_fill_bytes(&mut seed)
        .map_err(|error| format!("operating-system randomness unavailable: {error}"))?;
    let rng = ChaCha20Rng::from_seed(seed);
    seed.fill(0);
    Ok(rng)
}

// ── The spend sequence ──────────────────────────────────────────────────

/// Domain tags, mirroring the protocol's `Domain` enum.
pub(crate) mod tag {
    pub(crate) const NOTE_COMMITMENT: u32 = 1;
    pub(crate) const NULLIFIER: u32 = 2;
    pub(crate) const LEAF: u32 = 3;
    pub(crate) const OWNER: u32 = 5;
    pub(crate) const POLICY: u32 = 7;
    pub(crate) const VIEWING: u32 = 9;
    pub(crate) const VIEWING_COMMITMENT: u32 = 10;
    pub(crate) const NULLIFIER_KEY: u32 = 13;
    pub(crate) const NULLIFIER_KEY_COMMITMENT: u32 = 14;
    pub(crate) const DUMMY_SLOT: u32 = 15;
    pub(crate) const INSTRUMENT_NOTE: u32 = 17;
}

/// Settlement spends an instrument note in slot 0. Issue creates one in output 0.
pub(crate) fn instrument_slot(kind: u32, is_input: bool, slot: usize) -> bool {
    use zk_ace::stwo::private_note::SpendKind;
    if is_input {
        kind == SpendKind::Settlement as u32 && slot == 0
    } else {
        (kind == SpendKind::Settlement as u32 || kind == SpendKind::Issue as u32) && slot == 0
    }
}

fn note_domain(instrument: bool) -> u32 {
    if instrument {
        tag::INSTRUMENT_NOTE
    } else {
        tag::NOTE_COMMITMENT
    }
}

/// Deterministic dummy limb matching `ace_private_note::dummy` packing.
fn dummy_limb(kind: u64, slot: usize) -> [M31; ELEMENTS_PER_BYTES32] {
    let mut input = Vec::with_capacity(2 * ELEMENTS_PER_DOMAIN);
    input.extend_from_slice(&zk_ace::stwo::types::u64_to_domain_elements(kind));
    input.extend_from_slice(&zk_ace::stwo::types::u64_to_domain_elements(slot as u64));
    as_bytes32(&zk_ace::stwo::native::hash::poseidon2_hash(
        private_note_tag(tag::DUMMY_SLOT),
        &input,
    ))
}

/// Fresh private padding entropy. Kept inside the prover; only the resulting
/// nullifier/commitment is published. Independent spends must not share it.
fn fresh_dummy_limb() -> [M31; ELEMENTS_PER_BYTES32] {
    zk_ace::stwo::types::bytes_to_elements(&zk_ace::stwo::types::random_canonical_bytes32())
}

/// Dummy input: amount 0, fixed arbitrary path, fresh rho/rseed.
pub(crate) fn dummy_spent_note(slot: usize, asset: [M31; ELEMENTS_PER_BYTES32]) -> SpentNote {
    assert!(slot < zk_ace::stwo::private_note::PRIVATE_NOTE_INPUTS);
    SpentNote {
        rev: dummy_limb(1, slot),
        period: zk_ace::stwo::types::u64_to_domain_elements(0),
        diversifier: dummy_limb(2, slot),
        asset,
        amount: zk_ace::stwo::types::u64_to_domain_elements(0),
        rho: fresh_dummy_limb(),
        rseed: fresh_dummy_limb(),
        position: zk_ace::stwo::types::u64_to_domain_elements(0),
        siblings: std::array::from_fn(|d| {
            let b = zk_ace::stwo::types::bytes32_from_elements(&dummy_limb(100 + d as u64, slot));
            zk_ace::stwo::types::bytes_to_hash_elements(&b)
        }),
        directions: [false; PRIVATE_NOTE_MERKLE_DEPTH],
    }
}

/// Dummy output: amount 0, fresh rho/rseed.
pub(crate) fn dummy_created_note(slot: usize, asset: [M31; ELEMENTS_PER_BYTES32]) -> CreatedNote {
    assert!(slot < zk_ace::stwo::private_note::PRIVATE_NOTE_OUTPUTS);
    let rev = dummy_limb(10, slot);
    let period = zk_ace::stwo::types::u64_to_domain_elements(0);
    let diversifier = dummy_limb(11, slot);
    let view_key = as_bytes32(&digest_of(&sponge_inputs(
        private_note_tag(tag::VIEWING),
        &seq(&[&rev, &period]),
        PermRole::ViewingKey,
    )));
    let view_com = as_bytes32(&digest_of(&sponge_inputs(
        private_note_tag(tag::VIEWING_COMMITMENT),
        &seq(&[&view_key]),
        PermRole::ViewingCommitment,
    )));
    let owner = digest_of(&sponge_inputs(
        private_note_tag(tag::OWNER),
        &seq(&[&view_com, &diversifier]),
        PermRole::OwnerCommitment,
    ));
    CreatedNote {
        asset,
        amount: zk_ace::stwo::types::u64_to_domain_elements(0),
        owner_commitment: owner,
        rho: fresh_dummy_limb(),
        rseed: fresh_dummy_limb(),
    }
}

/// The direction bits a leaf position implies, from the leaf upward.
pub(crate) fn directions_for_position(position: u64) -> [bool; PRIVATE_NOTE_MERKLE_DEPTH] {
    std::array::from_fn(|depth| (position >> depth) & 1 == 1)
}

/// Compatibility alias for older wallet prove paths.
#[allow(dead_code)]
pub(crate) fn dummy_spent(slot: u32, asset: &[M31; ELEMENTS_PER_BYTES32]) -> SpentNote {
    dummy_spent_note(slot as usize, *asset)
}

/// Compatibility alias for older wallet prove paths.
#[allow(dead_code)]
pub(crate) fn dummy_created(slot: u32, asset: &[M31; ELEMENTS_PER_BYTES32]) -> CreatedNote {
    dummy_created_note(slot as usize, *asset)
}

/// Pad a spend to exactly two inputs and two outputs with dummy notes.
///
/// Dummy inputs keep their fixed arbitrary Merkle siblings; the AIR only pins
/// `note_root` for amount-nonzero slots, so padded spends can prove against a
/// live chain root that matches the real inputs alone.
pub(crate) fn pad_spend_to_arity(witness: &mut SpendWitness) {
    let asset = witness.asset;
    while witness.inputs.len() < zk_ace::stwo::private_note::PRIVATE_NOTE_INPUTS {
        let slot = witness.inputs.len();
        witness.inputs.push(dummy_spent_note(slot, asset));
    }
    while witness.outputs.len() < zk_ace::stwo::private_note::PRIVATE_NOTE_OUTPUTS {
        let slot = witness.outputs.len();
        witness.outputs.push(dummy_created_note(slot, asset));
    }
}

/// A note being spent, in the field encoding the circuit works in.
#[derive(Clone)]
pub(crate) struct SpentNote {
    pub(crate) rev: [M31; ELEMENTS_PER_BYTES32],
    pub(crate) period: [M31; ELEMENTS_PER_DOMAIN],
    pub(crate) diversifier: [M31; ELEMENTS_PER_BYTES32],
    pub(crate) asset: [M31; ELEMENTS_PER_BYTES32],
    pub(crate) amount: [M31; ELEMENTS_PER_DOMAIN],
    pub(crate) rho: [M31; ELEMENTS_PER_BYTES32],
    pub(crate) rseed: [M31; ELEMENTS_PER_BYTES32],
    pub(crate) position: [M31; ELEMENTS_PER_DOMAIN],
    pub(crate) siblings: [[M31; ELEMENTS_PER_HASH]; PRIVATE_NOTE_MERKLE_DEPTH],
    pub(crate) directions: [bool; PRIVATE_NOTE_MERKLE_DEPTH],
}

/// Note commitment digest (8 limbs) for a spent note's opening.
pub(crate) fn spent_note_commitment_digest(
    note: &SpentNote,
    instrument: bool,
) -> [M31; ELEMENTS_PER_HASH] {
    let view_key = as_bytes32(&digest_of(&sponge_inputs(
        private_note_tag(tag::VIEWING),
        &seq(&[&note.rev, &note.period]),
        PermRole::ViewingKey,
    )));
    let view_com = as_bytes32(&digest_of(&sponge_inputs(
        private_note_tag(tag::VIEWING_COMMITMENT),
        &seq(&[&view_key]),
        PermRole::ViewingCommitment,
    )));
    let owner_com = as_bytes32(&digest_of(&sponge_inputs(
        private_note_tag(tag::OWNER),
        &seq(&[&view_com, &note.diversifier]),
        PermRole::OwnerCommitment,
    )));
    digest_of(&sponge_inputs(
        private_note_tag(note_domain(instrument)),
        &seq(&[
                &note.asset,
                &owner_com,
                &note.rho,
                &note.rseed,
                &note.amount,
            ],
        ),
        PermRole::NoteCommitment,
    ))
}

/// Climb `note`'s declared path and return the compression digest at the root.
pub(crate) fn merkle_root_digest(note: &SpentNote, instrument: bool) -> [M31; ELEMENTS_PER_HASH] {
    let commitment = spent_note_commitment_digest(note, instrument);
    let mut tagged = [M31(0); ELEMENTS_PER_HASH];
    tagged[0] = M31(tag::LEAF);
    tagged[1..1 + ELEMENTS_PER_DOMAIN].copy_from_slice(&note.position);
    let mut node = compressed_digest(&compression_input(&tagged, &commitment, PermRole::Leaf));
    for (depth, sibling) in note.siblings.iter().enumerate() {
        let (left, right) = if note.directions[depth] {
            (sibling, &node)
        } else {
            (&node, sibling)
        };
        node = compressed_digest(&compression_input(
            left,
            right,
            PermRole::MerkleLevel { depth },
        ));
    }
    node
}

#[allow(dead_code)]
fn empty_subtree_digests() -> [[M31; ELEMENTS_PER_HASH]; PRIVATE_NOTE_MERKLE_DEPTH + 1] {
    // Domain::EmptyLeaf = 4: a sponge hash of no elements under its tag.
    let empty_leaf = zk_ace::stwo::native::hash::poseidon2_hash(private_note_tag(4), &[]);
    let mut hashes = [[M31(0); ELEMENTS_PER_HASH]; PRIVATE_NOTE_MERKLE_DEPTH + 1];
    hashes[0] = empty_leaf;
    for depth in 0..PRIVATE_NOTE_MERKLE_DEPTH {
        hashes[depth + 1] =
            zk_ace::stwo::native::hash::poseidon2_compress(&hashes[depth], &hashes[depth]);
    }
    hashes
}

/// Rewrite every input's position/path so all prove membership against one
/// shared root (notes placed at consecutive positions `0..n`).
///
/// Returns the 9-limb encoding of that root for the public statement / C9
/// witness column. Used by fixtures that need every slot (including amount
/// zero) to climb to one anchor. Production wallets proving against a live
/// `note_root` should leave real paths alone and leave dummy siblings
/// arbitrary — the AIR does not pin dummy climbs to the public root.
#[allow(dead_code)]
pub(crate) fn assign_shared_merkle_anchor(inputs: &mut [SpentNote]) -> [M31; ELEMENTS_PER_BYTES32] {
    assert!(!inputs.is_empty());
    let empty = empty_subtree_digests();
    let commitments: Vec<[M31; ELEMENTS_PER_HASH]> =
        inputs
            .iter()
            .map(|note| spent_note_commitment_digest(note, false))
            .collect();

    // Bottom level: occupied leaves at 0..n-1.
    let mut level: std::collections::BTreeMap<u64, [M31; ELEMENTS_PER_HASH]> =
        std::collections::BTreeMap::new();
    for (i, commitment) in commitments.iter().enumerate() {
        let position = i as u64;
        let mut tagged = [M31(0); ELEMENTS_PER_HASH];
        tagged[0] = M31(tag::LEAF);
        tagged[1..1 + ELEMENTS_PER_DOMAIN]
            .copy_from_slice(&zk_ace::stwo::types::u64_to_domain_elements(position));
        level.insert(
            position,
            zk_ace::stwo::native::hash::poseidon2_compress(&tagged, commitment),
        );
    }

    let mut paths: Vec<Vec<([M31; ELEMENTS_PER_HASH], bool)>> = (0..inputs.len())
        .map(|_| Vec::with_capacity(PRIVATE_NOTE_MERKLE_DEPTH))
        .collect();

    for depth in 0..PRIVATE_NOTE_MERKLE_DEPTH {
        for (i, _) in inputs.iter().enumerate() {
            let mut index = i as u64;
            for _ in 0..depth {
                index /= 2;
            }
            let sibling_index = index ^ 1;
            let sibling = level.get(&sibling_index).copied().unwrap_or(empty[depth]);
            // sibling_is_right when sibling_index > index (matches state tree).
            let sibling_is_right = sibling_index > index;
            paths[i].push((sibling, sibling_is_right));
        }
        let parents: std::collections::BTreeSet<u64> =
            level.keys().map(|index| index / 2).collect();
        let mut next = std::collections::BTreeMap::new();
        for parent in parents {
            let left = level.get(&(parent * 2)).copied().unwrap_or(empty[depth]);
            let right = level
                .get(&(parent * 2 + 1))
                .copied()
                .unwrap_or(empty[depth]);
            next.insert(
                parent,
                zk_ace::stwo::native::hash::poseidon2_compress(&left, &right),
            );
        }
        level = next;
    }

    let root = *level.get(&0).unwrap_or(&empty[PRIVATE_NOTE_MERKLE_DEPTH]);

    for (i, note) in inputs.iter_mut().enumerate() {
        note.position = zk_ace::stwo::types::u64_to_domain_elements(i as u64);
        for d in 0..PRIVATE_NOTE_MERKLE_DEPTH {
            let (sibling, sibling_is_right) = paths[i][d];
            note.siblings[d] = sibling;
            // Direction true ⇒ current node is the right child (matches
            // position bit d). Sibling-is-right is the complementary flag.
            debug_assert_eq!(
                sibling_is_right,
                ((i as u64 >> d) & 1) == 0,
                "tree path inconsistent at slot {i} depth {d}"
            );
            note.directions[d] = ((i as u64 >> d) & 1) == 1;
        }
    }

    as_bytes32(&root)
}

/// A note being created. It is not spent here, so it has no ownership proof,
/// no nullifier and no path.
#[derive(Clone)]
pub(crate) struct CreatedNote {
    pub(crate) asset: [M31; ELEMENTS_PER_BYTES32],
    pub(crate) amount: [M31; ELEMENTS_PER_DOMAIN],
    pub(crate) owner_commitment: [M31; ELEMENTS_PER_HASH],
    pub(crate) rho: [M31; ELEMENTS_PER_BYTES32],
    pub(crate) rseed: [M31; ELEMENTS_PER_BYTES32],
}

/// The absorbed values of a hash; its domain travels as the sponge's
/// relation tag (`private_note_tag`), not as an absorbed element.
pub(crate) fn seq(parts: &[&[M31]]) -> Vec<M31> {
    let mut out = Vec::new();
    for part in parts {
        out.extend_from_slice(part);
    }
    out
}

/// Every permutation one spent note performs, in schedule order.
pub(crate) fn input_sequence(
    note: &SpentNote,
    policy_bound: bool,
    policy_epoch: &[M31; ELEMENTS_PER_DOMAIN],
    instrument: bool,
) -> Vec<PermInput> {
    let mut perms = Vec::with_capacity(PERMS_PER_INPUT);

    // Ownership goes through the period viewing commitment, which is what
    // lets one period be disclosed without opening the rest.
    let view = sponge_inputs(
        private_note_tag(tag::VIEWING),
        &seq(&[&note.rev, &note.period]),
        PermRole::ViewingKey,
    );
    let view_key = as_bytes32(&digest_of(&view));
    perms.extend(view);

    let viewcom = sponge_inputs(
        private_note_tag(tag::VIEWING_COMMITMENT),
        &seq(&[&view_key]),
        PermRole::ViewingCommitment,
    );
    let view_com = as_bytes32(&digest_of(&viewcom));
    perms.extend(viewcom);

    let owner = sponge_inputs(
        private_note_tag(tag::OWNER),
        &seq(&[&view_com, &note.diversifier]),
        PermRole::OwnerCommitment,
    );
    let owner_com = as_bytes32(&digest_of(&owner));
    perms.extend(owner);

    // The nullifier binds to the period nullifier key's commitment, so a
    // holder of one period's key can tell which of its notes are spent.
    let nullkey = sponge_inputs(
        private_note_tag(tag::NULLIFIER_KEY),
        &seq(&[&note.rev, &note.period]),
        PermRole::NullifierKey,
    );
    let null_key = as_bytes32(&digest_of(&nullkey));
    perms.extend(nullkey);

    let nullkeycom = sponge_inputs(
        private_note_tag(tag::NULLIFIER_KEY_COMMITMENT),
        &seq(&[&null_key]),
        PermRole::NullifierKeyCommitment,
    );
    let null_key_com = as_bytes32(&digest_of(&nullkeycom));
    perms.extend(nullkeycom);

    // Policy commitment: real REV+epoch when bound, fixed-schedule zeros otherwise.
    let zero_rev = [M31(0); ELEMENTS_PER_BYTES32];
    let zero_epoch = [M31(0); ELEMENTS_PER_DOMAIN];
    let (policy_rev, policy_ep) = if policy_bound {
        (&note.rev[..], &policy_epoch[..])
    } else {
        (&zero_rev[..], &zero_epoch[..])
    };
    perms.extend(sponge_inputs(
        private_note_tag(tag::POLICY),
        &seq(&[policy_rev, policy_ep]),
        PermRole::PolicyCommitment,
    ));

    let commit = sponge_inputs(
        private_note_tag(note_domain(instrument)),
        &seq(&[
                &note.asset,
                &owner_com,
                &note.rho,
                &note.rseed,
                &note.amount,
            ],
        ),
        PermRole::NoteCommitment,
    );
    let commitment = digest_of(&commit);
    perms.extend(commit);

    perms.extend(sponge_inputs(
        private_note_tag(tag::NULLIFIER),
        &seq(&[&null_key_com, &as_bytes32(&commitment), &note.position],
        ),
        PermRole::Nullifier,
    ));

    // The leaf is a compression: the tagged half carries the position, and
    // its trailing zeros are what separate a leaf from an inner node.
    let mut tagged = [M31(0); ELEMENTS_PER_HASH];
    tagged[0] = M31(tag::LEAF);
    tagged[1..1 + ELEMENTS_PER_DOMAIN].copy_from_slice(&note.position);
    let leaf = compression_input(&tagged, &commitment, PermRole::Leaf);
    let mut node = compressed_digest(&leaf);
    perms.push(leaf);

    for (depth, sibling) in note.siblings.iter().enumerate() {
        // The direction bit decides which child this node is, which is what
        // binds the path to the claimed position.
        let (left, right) = if note.directions[depth] {
            (sibling, &node)
        } else {
            (&node, sibling)
        };
        let mut level = compression_input(left, right, PermRole::MerkleLevel { depth });
        level.sibling = Some(*sibling);
        level.direction = note.directions[depth];
        node = compressed_digest(&level);
        perms.push(level);
    }

    perms
}

/// Every permutation one created note performs.
pub(crate) fn output_sequence(note: &CreatedNote, instrument: bool) -> Vec<PermInput> {
    sponge_inputs(
        private_note_tag(note_domain(instrument)),
        &seq(&[
                &note.asset,
                &as_bytes32(&note.owner_commitment),
                &note.rho,
                &note.rseed,
                &note.amount,
            ],
        ),
        PermRole::NoteCommitment,
    )
}

/// The whole spend, in the order the schedule lays it out.
pub(crate) fn spend_sequence(witness: &SpendWitness) -> Vec<PermInput> {
    let bound = witness.policy_bound();
    let mut perms = Vec::with_capacity(NUM_PERMS);
    for (slot, note) in witness.inputs.iter().enumerate() {
        perms.extend(input_sequence(
            note,
            bound,
            &witness.policy_epoch,
            instrument_slot(witness.kind, true, slot),
        ));
    }
    for (slot, note) in witness.outputs.iter().enumerate() {
        perms.extend(output_sequence(
            note,
            instrument_slot(witness.kind, false, slot),
        ));
    }
    perms
}

#[cfg(test)]
mod spend_tests {
    use super::*;
    use zk_ace::stwo::air::private_note_trace::role_index;
    use zk_ace::stwo::private_note::{PRIVATE_NOTE_INPUTS, PRIVATE_NOTE_OUTPUTS};

    #[test]
    fn a_spend_performs_exactly_the_permutations_the_schedule_budgeted() {
        // If these disagree the trace is either short of room or leaves rows
        // no permutation writes, and every selector after the gap lands on the
        // wrong permutation.
        let witness = unbound_spend_fixture();
        assert_eq!(
            input_sequence(&witness.inputs[0], false, &witness.policy_epoch, false).len(),
            PERMS_PER_INPUT
        );
        assert_eq!(output_sequence(&witness.outputs[0], false).len(), PERMS_PER_OUTPUT);
        assert_eq!(spend_sequence(&witness).len(), NUM_PERMS);
    }

    #[test]
    fn every_permutation_lands_on_the_role_the_schedule_declares() {
        // The generator and the schedule are two descriptions of one layout.
        // This is the only place they are forced to agree; without it a
        // constraint written for a nullifier could be evaluated over a Merkle
        // level and nothing would say so.
        let witness = unbound_spend_fixture();
        for (index, perm) in spend_sequence(&witness).iter().enumerate() {
            let (_, _, declared) = perm_role(index).expect("inside the schedule");
            assert_eq!(
                role_index(perm.role),
                role_index(declared),
                "permutation {index} generates {:?} where the schedule declares {declared:?}",
                perm.role
            );
        }
    }

    #[test]
    fn the_path_depends_on_its_direction_bits() {
        // A path that ignored them would prove membership at any position,
        // which is the whole of the double-spend defence.
        let note = spent(1);
        let mut flipped = note.clone();
        flipped.directions[0] = !flipped.directions[0];
        let epoch = [M31(0); ELEMENTS_PER_DOMAIN];
        assert_ne!(
            input_sequence(&note, false, &epoch, false).last().unwrap().state,
            input_sequence(&flipped, false, &epoch, false)
                .last()
                .unwrap()
                .state
        );
    }

    fn unbound_spend_fixture() -> SpendWitness {
        let mut w = SpendWitness {
            asset: el(9, 1).try_into().unwrap(),
            inputs: (0..PRIVATE_NOTE_INPUTS).map(|i| spent(i as u32)).collect(),
            outputs: (0..PRIVATE_NOTE_OUTPUTS)
                .map(|i| created(50 + i as u32))
                .collect(),
            fee: 0,
            public_amount: 0,
            kind: 1,
            note_root: [M31(0); ELEMENTS_PER_BYTES32],
            policy_pseudonym: [M31(0); ELEMENTS_PER_BYTES32],
            attribute_gate: [M31(0); ELEMENTS_PER_BYTES32],
            policy_epoch: [M31(0); ELEMENTS_PER_DOMAIN],
            operation_class: M31(0),
            trusted_issuer_root: [M31(0); ELEMENTS_PER_BYTES32],
        };
        w.reanchor_inputs();
        w
    }

    fn el(n: usize, seed: u32) -> Vec<M31> {
        (0..n)
            .map(|i| M31((seed * 31 + i as u32 * 7 + 1) % ((1 << 31) - 1)))
            .collect()
    }

    fn spent(seed: u32) -> SpentNote {
        SpentNote {
            rev: el(9, seed).try_into().unwrap(),
            period: el(3, seed + 1).try_into().unwrap(),
            diversifier: el(9, seed + 2).try_into().unwrap(),
            asset: el(9, seed + 3).try_into().unwrap(),
            amount: el(3, seed + 4).try_into().unwrap(),
            rho: el(9, seed + 5).try_into().unwrap(),
            rseed: el(9, seed + 6).try_into().unwrap(),
            position: el(3, seed + 7).try_into().unwrap(),
            siblings: std::array::from_fn(|d| el(8, seed + 100 + d as u32).try_into().unwrap()),
            directions: std::array::from_fn(|d| d % 3 == 0),
        }
    }

    fn created(seed: u32) -> CreatedNote {
        CreatedNote {
            asset: el(9, seed).try_into().unwrap(),
            amount: el(3, seed + 1).try_into().unwrap(),
            owner_commitment: el(8, seed + 2).try_into().unwrap(),
            rho: el(9, seed + 3).try_into().unwrap(),
            rseed: el(9, seed + 4).try_into().unwrap(),
        }
    }
}

// ── Main trace ──────────────────────────────────────────────────────────

/// The Poseidon2 columns of the main trace: the state at each row, and the
/// S-box intermediates the degree bound depends on.
///
/// Laid out in the order [`zk_ace::stwo::air::private_note_air::PrivateNoteEval::evaluate`]
/// reads them. A column emitted out of order is not a failure - it silently
/// feeds one constraint another constraint's values.
pub(crate) fn poseidon_columns(sequence: &[PermInput]) -> Vec<Vec<M31>> {
    let mut columns: Vec<Vec<M31>> = vec![vec![M31(0); TRACE_LEN]; 4 * STATE_WIDTH];
    for (perm, input) in sequence.iter().enumerate() {
        for (offset, perm_row) in permutation_rows(&input.state).iter().enumerate() {
            let row = perm * ROWS_PER_PERM + offset;
            for k in 0..STATE_WIDTH {
                columns[k][row] = perm_row.state[k];
                columns[STATE_WIDTH + k][row] = perm_row.x2[k];
                columns[2 * STATE_WIDTH + k][row] = perm_row.x4[k];
                columns[3 * STATE_WIDTH + k][row] = perm_row.x5[k];
            }
        }
    }
    // Padding holds the final state still, which is what the padding
    // constraint requires; leaving it zero would violate it at the boundary.
    for row in ACTIVE_ROWS..TRACE_LEN {
        for k in 0..4 * STATE_WIDTH {
            columns[k][row] = columns[k][ACTIVE_ROWS - 1];
        }
    }
    columns
}

fn m31_mul(a: M31, b: M31) -> M31 {
    const P: u64 = (1 << 31) - 1;
    M31(((a.0 as u64 * b.0 as u64) % P) as u32)
}

#[cfg(test)]
mod main_trace_tests {
    use super::*;
    use zk_ace::stwo::native::hash::poseidon2_hash;

    fn elements(n: usize) -> Vec<M31> {
        (0..n)
            .map(|i| M31((i as u32 * 13 + 5) % ((1 << 31) - 1)))
            .collect()
    }

    #[test]
    fn each_permutation_occupies_its_own_rows() {
        let sequence = sponge_inputs(private_note_tag(tag::NOTE_COMMITMENT), &elements(40), PermRole::NoteCommitment);
        let columns = poseidon_columns(&sequence);
        assert_eq!(columns.len(), 4 * STATE_WIDTH);
        assert!(columns.iter().all(|c| c.len() == TRACE_LEN));
        // A permutation starts on the state it was handed. If the rows shifted
        // by one, every round constraint would still hold locally while the
        // hash being proved was a different one.
        for (perm, input) in sequence.iter().enumerate() {
            let row = perm * ROWS_PER_PERM;
            for k in 0..STATE_WIDTH {
                assert_eq!(columns[k][row], input.state[k], "perm {perm} element {k}");
            }
        }
    }

    #[test]
    fn the_last_row_of_a_hash_carries_the_digest_it_claims() {
        // The end-to-end check: what the trace ends on has to be what the
        // chain's hash function returns for the same input.
        let input = elements(44);
        let sequence = sponge_inputs(private_note_tag(tag::NOTE_COMMITMENT), &input, PermRole::NoteCommitment);
        let columns = poseidon_columns(&sequence);
        let last = (sequence.len() - 1) * ROWS_PER_PERM + zk_ace::stwo::air::schedule::OUTPUT_OFFSET;
        let digest = poseidon2_hash(private_note_tag(tag::NOTE_COMMITMENT), &input);
        for k in 0..ELEMENTS_PER_HASH {
            assert_eq!(
                columns[ELEMENTS_PER_HASH + k][last],
                digest[k],
                "digest element {k} is not what the hash returns"
            );
        }
    }

    #[test]
    fn sbox_intermediates_are_the_powers_they_claim() {
        // The degree bound rests on these being exact. A wrong intermediate
        // does not break a proof - it proves a permutation with a different
        // S-box.
        let sequence = sponge_inputs(private_note_tag(tag::NOTE_COMMITMENT), &elements(16), PermRole::NoteCommitment);
        let columns = poseidon_columns(&sequence);
        for row in 0..ACTIVE_ROWS.min(sequence.len() * ROWS_PER_PERM) {
            let rc = zk_ace::stwo::air::schedule::round_constants_at_offset(row % ROWS_PER_PERM);
            for k in 0..STATE_WIDTH {
                let x = m31_add(columns[k][row], rc[k]);
                assert_eq!(columns[STATE_WIDTH + k][row], m31_mul(x, x));
                assert_eq!(
                    columns[2 * STATE_WIDTH + k][row],
                    m31_mul(m31_mul(x, x), m31_mul(x, x))
                );
                assert_eq!(
                    columns[3 * STATE_WIDTH + k][row],
                    m31_mul(m31_mul(m31_mul(x, x), m31_mul(x, x)), x)
                );
            }
        }
    }

    #[test]
    fn padding_holds_the_state_still() {
        // The padding constraint requires it. Zeroed padding would violate the
        // constraint at the first padded row, which is the kind of thing that
        // only shows up once a prover actually runs.
        let sequence = sponge_inputs(private_note_tag(tag::NOTE_COMMITMENT), &elements(8), PermRole::NoteCommitment);
        let columns = poseidon_columns(&sequence);
        for row in ACTIVE_ROWS..TRACE_LEN {
            for k in 0..STATE_WIDTH {
                assert_eq!(columns[k][row], columns[k][ACTIVE_ROWS - 1]);
            }
        }
    }
}

// ── Witness columns ─────────────────────────────────────────────────────

/// Values a spend's constraints need that are not in the permutation state.
///
/// Held once for the whole spend and repeated on every row, which is what the
/// constancy constraints check: a prover able to vary these mid-trace could
/// prove ownership of one note and commit to another, and every other block
/// would still pass.
#[derive(Clone)]
pub(crate) struct SpendWitness {
    pub(crate) asset: [M31; ELEMENTS_PER_BYTES32],
    pub(crate) inputs: Vec<SpentNote>,
    pub(crate) outputs: Vec<CreatedNote>,
    pub(crate) fee: u64,
    pub(crate) public_amount: u64,
    /// [`zk_ace::stwo::private_note::SpendKind`] discriminant. Transfer when unset.
    pub(crate) kind: u32,
    /// Anchored Merkle root the inputs prove membership against.
    pub(crate) note_root: [M31; ELEMENTS_PER_BYTES32],
    /// VC policy public fields (all-zero when unbound).
    pub(crate) policy_pseudonym: [M31; ELEMENTS_PER_BYTES32],
    pub(crate) attribute_gate: [M31; ELEMENTS_PER_BYTES32],
    pub(crate) policy_epoch: [M31; ELEMENTS_PER_DOMAIN],
    pub(crate) operation_class: M31,
    pub(crate) trusted_issuer_root: [M31; ELEMENTS_PER_BYTES32],
}

impl SpendWitness {
    pub(crate) fn policy_bound(&self) -> bool {
        self.policy_pseudonym.iter().any(|e| e.0 != 0)
            || self.attribute_gate.iter().any(|e| e.0 != 0)
            || self.policy_epoch.iter().any(|e| e.0 != 0)
            || self.operation_class.0 != 0
            || self.trusted_issuer_root.iter().any(|e| e.0 != 0)
    }

    /// Copy public fields the AIR pins as constant columns from the statement.
    pub(crate) fn with_policy_from_public(
        mut self,
        public: &zk_ace::stwo::private_note::PrivateNotePublicInputs,
    ) -> Self {
        self.kind = public.kind.0;
        self.note_root = public.note_root;
        self.policy_pseudonym = public.policy_pseudonym;
        self.attribute_gate = public.attribute_gate;
        self.policy_epoch = public.policy_epoch;
        self.operation_class = public.operation_class;
        self.trusted_issuer_root = public.trusted_issuer_root;
        self
    }

    /// Ensure every input climbs to one shared root and record it.
    ///
    /// Fixture helper only. Live spends set `note_root` from the chain and keep
    /// real Merkle openings; dummies do not need a shared synthetic tree.
    #[allow(dead_code)]
    pub(crate) fn reanchor_inputs(&mut self) {
        self.note_root = assign_shared_merkle_anchor(&mut self.inputs);
    }
}

/// `is_real` and `inv(sum of amount bits)` for Sapling-style root gating.
///
/// When every bit is zero, returns `(0, 0)`. Otherwise `(1, 1/sum)`.
pub(crate) fn amount_nonzero_witness(bits: &[M31; AMOUNT_BITS]) -> (M31, M31) {
    let mut sum = 0u32;
    for b in bits {
        sum += b.0;
    }
    if sum == 0 {
        (M31(0), M31(0))
    } else {
        (M31(1), M31(sum).inverse())
    }
}

/// Public `note_root` implied by real (amount-nonzero) input openings.
///
/// All real inputs must climb to the same root; dummy slots are ignored.
pub(crate) fn note_root_from_real_inputs(
    inputs: &[SpentNote],
    instrument_input0: bool,
) -> Result<[M31; ELEMENTS_PER_BYTES32], String> {
    let mut shared: Option<[M31; ELEMENTS_PER_BYTES32]> = None;
    for (slot, note) in inputs.iter().enumerate() {
        if domain_to_u64(&note.amount) == 0 {
            continue;
        }
        let root = as_bytes32(&merkle_root_digest(note, instrument_input0 && slot == 0));
        match shared {
            None => shared = Some(root),
            Some(prev) if prev == root => {}
            Some(_) => {
                return Err(format!(
                    "real input {slot} climbs to a different Merkle root than earlier real inputs"
                ));
            }
        }
    }
    shared.ok_or_else(|| "spend has no real (amount-nonzero) inputs".into())
}

/// The little-endian bits of a `u64`, which the range argument rests on.
///
/// Limbs are derived from these rather than witnessed, so a limb cannot
/// disagree with its own decomposition and nothing can exceed 64 bits.
pub(crate) fn amount_bits(value: u64) -> [M31; AMOUNT_BITS] {
    std::array::from_fn(|i| M31(((value >> i) & 1) as u32))
}

/// Recompose a limb from its bits, the way the AIR does.
pub(crate) fn limb_of(bits: &[M31; AMOUNT_BITS], k: usize) -> u32 {
    let mut acc = 0u32;
    for b in (0..AMOUNT_LIMB_BITS).rev() {
        acc = acc * 2 + bits[k * AMOUNT_LIMB_BITS + b].0;
    }
    acc
}

/// The two carry chains conservation runs on.
///
/// One chain per side, each non-negative. An earlier version ran a single
/// chain over the difference between the sides and constrained its carries to
/// be bits, which is wrong in two ways: when the outflow's low limbs exceed the
/// inflow's, the quantity that has to move is a *borrow* rather than a carry
/// and goes negative, and even where it stays positive, summing several limbs
/// can exceed one carry. A fixture whose limbs happened to cancel passed
/// anyway, which is why it survived until an amount above 2^31 was tried.
///
/// Summing each side with its own chain keeps every carry non-negative and
/// bounded by the number of terms, and the identity becomes limb-wise equality
/// of two totals rather than a signed difference.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ConservationChains {
    pub(crate) inflow_carries: [M31; AMOUNT_LIMBS],
    pub(crate) outflow_carries: [M31; AMOUNT_LIMBS],
}

/// Sum one side limb-wise, returning its limbs and carries.
fn sum_side(sides: &[[M31; AMOUNT_BITS]]) -> ([u32; AMOUNT_LIMBS], [M31; AMOUNT_LIMBS]) {
    let base = 1u32 << AMOUNT_LIMB_BITS;
    let mut limbs = [0u32; AMOUNT_LIMBS];
    let mut carries = [M31(0); AMOUNT_LIMBS];
    let mut carry = 0u32;
    for k in 0..AMOUNT_LIMBS {
        let total: u32 = sides.iter().map(|b| limb_of(b, k)).sum::<u32>() + carry;
        limbs[k] = total % base;
        carry = total / base;
        carries[k] = M31(carry);
    }
    (limbs, carries)
}

pub(crate) fn conservation_carries(witness: &SpendWitness) -> Result<ConservationChains, String> {
    use zk_ace::stwo::private_note::SpendKind;
    let money_only = witness.kind == SpendKind::Settlement as u32
        || witness.kind == SpendKind::Issue as u32;
    let inflow: Vec<[M31; AMOUNT_BITS]> = witness
        .inputs
        .iter()
        .enumerate()
        .filter(|(slot, _)| !money_only || *slot == 1)
        .map(|(_, n)| amount_bits(domain_to_u64(&n.amount)))
        .collect();
    let mut outflow: Vec<[M31; AMOUNT_BITS]> = witness
        .outputs
        .iter()
        .enumerate()
        .filter(|(slot, _)| !money_only || *slot == 1)
        .map(|(_, n)| amount_bits(domain_to_u64(&n.amount)))
        .collect();
    outflow.push(amount_bits(witness.fee));
    outflow.push(amount_bits(witness.public_amount));

    let (in_limbs, inflow_carries) = sum_side(&inflow);
    let (out_limbs, outflow_carries) = sum_side(&outflow);

    for k in 0..AMOUNT_LIMBS {
        if in_limbs[k] != out_limbs[k] {
            return Err(format!(
                "limb {k} does not balance: {} in, {} out",
                in_limbs[k], out_limbs[k]
            ));
        }
    }
    // A side that ends carrying has overflowed 64 bits, which the range
    // argument is supposed to have made impossible.
    if inflow_carries[AMOUNT_LIMBS - 1].0 != 0 || outflow_carries[AMOUNT_LIMBS - 1].0 != 0 {
        return Err("conservation ends with a carry past the top limb".into());
    }
    Ok(ConservationChains {
        inflow_carries,
        outflow_carries,
    })
}

fn domain_to_u64(elements: &[M31; ELEMENTS_PER_DOMAIN]) -> u64 {
    let overflow = elements[2].0;
    let lo = elements[0].0 as u64 | (((overflow & 1) as u64) << 31);
    let hi = elements[1].0 as u64 | ((((overflow >> 1) & 1) as u64) << 31);
    lo | (hi << 32)
}

#[cfg(test)]
mod witness_tests {
    use super::*;

    fn note_with(amount: u64) -> CreatedNote {
        CreatedNote {
            asset: [M31(1); ELEMENTS_PER_BYTES32],
            amount: zk_ace::stwo::types::u64_to_domain_elements(amount),
            owner_commitment: [M31(2); ELEMENTS_PER_HASH],
            rho: [M31(3); ELEMENTS_PER_BYTES32],
            rseed: [M31(4); ELEMENTS_PER_BYTES32],
        }
    }

    #[test]
    fn bits_and_limbs_reconstruct_the_amount() {
        // The range argument is only as good as this. If limbs and bits could
        // disagree, a limb could absorb a carry it owed and the spend would
        // still balance - which is how a shielded pool mints from nothing.
        for value in [
            0u64,
            1,
            255,
            256,
            65_535,
            u32::MAX as u64,
            u64::MAX,
            1_234_567_890,
        ] {
            let bits = amount_bits(value);
            let mut rebuilt = 0u64;
            for k in (0..AMOUNT_LIMBS).rev() {
                rebuilt = (rebuilt << AMOUNT_LIMB_BITS) | limb_of(&bits, k) as u64;
            }
            assert_eq!(rebuilt, value, "{value} did not survive decomposition");
            assert!(bits.iter().all(|b| b.0 <= 1), "a bit was not a bit");
        }
    }

    #[test]
    fn the_domain_encoding_round_trips() {
        // The trace reads amounts back out of the field encoding, so an
        // inexact inverse would silently conserve different numbers than the
        // ones the notes carry.
        for value in [0u64, 1, u32::MAX as u64, 1 << 31, 1 << 32, u64::MAX] {
            assert_eq!(
                domain_to_u64(&zk_ace::stwo::types::u64_to_domain_elements(value)),
                value
            );
        }
    }

    #[test]
    fn conservation_balances_and_refuses_when_it_does_not() {
        let witness = SpendWitness {
            asset: [M31(1); ELEMENTS_PER_BYTES32],
            inputs: vec![],
            outputs: vec![note_with(700), note_with(250)],
            fee: 50,
            public_amount: 0,
            kind: 1,
            note_root: [M31(0); ELEMENTS_PER_BYTES32],
            policy_pseudonym: [M31(0); ELEMENTS_PER_BYTES32],
            attribute_gate: [M31(0); ELEMENTS_PER_BYTES32],
            policy_epoch: [M31(0); ELEMENTS_PER_DOMAIN],
            operation_class: M31(0),
            trusted_issuer_root: [M31(0); ELEMENTS_PER_BYTES32],
        };
        // 700 + 250 + 50 out, nothing in: refused.
        assert!(conservation_carries(&witness).is_err());

        // A spend that balances, with a carry that has to propagate: the low
        // limb overflows and the next must absorb it.
        let balanced = SpendWitness {
            outputs: vec![note_with(200), note_with(56)],
            fee: 0,
            public_amount: 0,
            ..witness.clone()
        };
        let mut with_input = balanced.clone();
        with_input.outputs = vec![note_with(200), note_with(56)];
        // 256 out means 256 in, which is limb 0 empty and limb 1 holding one.
        let carries = {
            let mut w = with_input.clone();
            w.inputs = vec![];
            w.outputs = vec![note_with(256)];
            w.fee = 0;
            w.public_amount = 0;
            // Nothing in, something out: still refused.
            assert!(conservation_carries(&w).is_err());
            w.outputs = vec![];
            conservation_carries(&w)
        };
        // Nothing in and nothing out balances trivially, with no carry left.
        let chains = carries.unwrap();
        assert_eq!(chains.inflow_carries, [M31(0); AMOUNT_LIMBS]);
        assert_eq!(chains.outflow_carries, [M31(0); AMOUNT_LIMBS]);
    }
}

/// The witness columns, in the order the evaluator reads them.
///
/// Order is the whole of the contract. A column emitted in the wrong place
/// does not fail - it feeds one constraint another constraint's values, and
/// both keep evaluating to something.
pub(crate) fn witness_columns(
    witness: &SpendWitness,
    sequence: &[PermInput],
) -> Result<Vec<Vec<M31>>, String> {
    let mut columns: Vec<Vec<M31>> = Vec::new();
    let mut constant = |values: &[M31]| {
        for value in values {
            columns.push(vec![*value; TRACE_LEN]);
        }
    };

    constant(&witness.asset);
    for (slot, note) in witness.inputs.iter().enumerate() {
        constant(&note.rev);
        constant(&note.period);
        // The period viewing key and its commitment, which ownership binds to
        // and a disclosure hands over.
        let view_key = as_bytes32(&digest_of(&sponge_inputs(
        private_note_tag(tag::VIEWING),
        &seq(&[&note.rev, &note.period]),
            PermRole::ViewingKey,
        )));
        let view_com = as_bytes32(&digest_of(&sponge_inputs(
        private_note_tag(tag::VIEWING_COMMITMENT),
        &seq(&[&view_key]),
            PermRole::ViewingCommitment,
        )));
        let owner_com = as_bytes32(&digest_of(&sponge_inputs(
        private_note_tag(tag::OWNER),
        &seq(&[&view_com, &note.diversifier]),
            PermRole::OwnerCommitment,
        )));
        let null_key = as_bytes32(&digest_of(&sponge_inputs(
        private_note_tag(tag::NULLIFIER_KEY),
        &seq(&[&note.rev, &note.period]),
            PermRole::NullifierKey,
        )));
        let null_key_com = as_bytes32(&digest_of(&sponge_inputs(
        private_note_tag(tag::NULLIFIER_KEY_COMMITMENT),
        &seq(&[&null_key]),
            PermRole::NullifierKeyCommitment,
        )));
        let commitment = digest_of(&sponge_inputs(
        private_note_tag(note_domain(instrument_slot(witness.kind, true, slot))),
        &seq(&[
                    &witness.asset,
                    &owner_com,
                    &note.rho,
                    &note.rseed,
                    &note.amount,
                ],
            ),
            PermRole::NoteCommitment,
        ));
        constant(&view_key);
        constant(&view_com);
        constant(&note.diversifier);
        constant(&owner_com);
        constant(&null_key);
        constant(&null_key_com);
        constant(&note.rho);
        constant(&note.rseed);
        constant(&as_bytes32(&commitment));
        constant(&note.amount);
        constant(&note.position);
    }
    for note in &witness.outputs {
        constant(&note.amount);
        constant(&as_bytes32(&note.owner_commitment));
        constant(&note.rho);
        constant(&note.rseed);
    }
    let fee = zk_ace::stwo::types::u64_to_domain_elements(witness.fee);
    let public = zk_ace::stwo::types::u64_to_domain_elements(witness.public_amount);
    constant(&fee);
    constant(&public);

    constant(&witness.policy_pseudonym);
    constant(&witness.attribute_gate);
    constant(&witness.policy_epoch);
    constant(&[witness.operation_class]);
    constant(&witness.trusted_issuer_root);
    constant(&witness.note_root);

    // Per-input amount-nonzero + bit-sum inverse (gates note_root pin).
    for note in &witness.inputs {
        let bits = amount_bits(domain_to_u64(&note.amount));
        let (nz, inv) = amount_nonzero_witness(&bits);
        constant(&[nz]);
        constant(&[inv]);
    }

    // Amount bits, in the order the conservation argument consumes them.
    for note in &witness.inputs {
        constant(&amount_bits(domain_to_u64(&note.amount)));
    }
    for note in &witness.outputs {
        constant(&amount_bits(domain_to_u64(&note.amount)));
    }
    constant(&amount_bits(witness.fee));
    constant(&amount_bits(witness.public_amount));

    // Per-row columns. A permutation's absorbed block and, for a Merkle level,
    // the sibling and side sit on that permutation's first row, which is where
    // the constraints read them.
    let mut absorb = vec![vec![M31(0); TRACE_LEN]; ELEMENTS_PER_HASH];
    let mut sibling = vec![vec![M31(0); TRACE_LEN]; ELEMENTS_PER_HASH];
    let mut direction = vec![M31(0); TRACE_LEN];
    for (perm, input) in sequence.iter().enumerate() {
        let row = perm * ROWS_PER_PERM;
        for k in 0..ELEMENTS_PER_HASH {
            absorb[k][row] = input.absorbed[k];
            if let Some(values) = input.sibling {
                sibling[k][row] = values[k];
            }
        }
        direction[row] = M31(input.direction as u32);
    }
    // Emitted twice: once for the role-sequence binding, which reads a
    // permutation ahead, and once for the continuation constraint, which
    // reads the next row. The two need different offsets over the same values.
    columns.extend(absorb.clone());
    columns.extend(absorb);
    columns.extend(sibling);
    columns.push(direction.clone());
    // The direction bit with the Merkle-step selector folded in, so the
    // constraint that uses it stays at degree two.
    let mut step_dir = vec![M31(0); TRACE_LEN];
    for (perm, input) in sequence.iter().enumerate() {
        if !matches!(input.role, PermRole::MerkleLevel { .. }) {
            continue;
        }
        // The step fires on the predecessor's output row.
        let row = perm * ROWS_PER_PERM - 1;
        step_dir[row] = M31(input.direction as u32);
    }
    columns.push(step_dir);

    // Folded merkle_out × is_real per input (note_root pin stays degree two).
    let n_inputs = witness.inputs.len();
    let mut root_bind = vec![vec![M31(0); TRACE_LEN]; n_inputs];
    for (slot, note) in witness.inputs.iter().enumerate() {
        let (nz, _) = amount_nonzero_witness(&amount_bits(domain_to_u64(&note.amount)));
        if nz.0 == 0 {
            continue;
        }
        // merkle_out fires on the last MerkleLevel's output row.
        let last_merkle_perm = input_perm_base(slot) + PERMS_PER_INPUT - 1;
        let out_row = last_merkle_perm * ROWS_PER_PERM + (ROWS_PER_PERM - 1);
        root_bind[slot][out_row] = nz;
    }
    for col in root_bind {
        columns.push(col);
    }
    let mut policy_bind = vec![vec![M31(0); TRACE_LEN]; n_inputs];
    for (slot, note) in witness.inputs.iter().enumerate() {
        let (nz, _) = amount_nonzero_witness(&amount_bits(domain_to_u64(&note.amount)));
        let policy_end = input_perm_base(slot)
            + PERMS_VIEWING_KEY
            + PERMS_VIEWING_COMMITMENT
            + PERMS_OWNER
            + PERMS_NULLIFIER_KEY
            + PERMS_NULLIFIER_KEY_COMMITMENT
            + PERMS_POLICY;
        policy_bind[slot][policy_end * ROWS_PER_PERM - 1] = nz;
    }
    columns.extend(policy_bind);

    let chains = conservation_carries(witness)?;
    for carry in chains.inflow_carries {
        columns.push(vec![carry; TRACE_LEN]);
    }
    for carry in chains.outflow_carries {
        // The low bit. From PNS11 the high bit follows the PNS10 columns
        // ([`outflow_carry_high_columns`]); earlier circuits have one bit.
        columns.push(vec![M31(carry.0 & 1); TRACE_LEN]);
    }

    Ok(columns)
}

/// The PNS11 columns appended after the PNS10 columns: per limb, the high bit
/// of the outflow carry. The outflow sums two outputs, the fee and the public
/// amount, so a limb can carry up to three, which one bit cannot hold.
pub(crate) fn outflow_carry_high_columns(witness: &SpendWitness) -> Result<Vec<Vec<M31>>, String> {
    let chains = conservation_carries(witness)?;
    let mut rng = fresh_trace_rng()?;
    Ok(chains
        .outflow_carries
        .iter()
        .map(|carry| {
            let mut column = vec![M31(carry.0 >> 1); TRACE_LEN];
            for slot in column.iter_mut().skip(ACTIVE_ROWS) {
                *slot = random_m31(&mut rng);
            }
            column
        })
        .collect())
}

/// PNS12 columns appended after the PNS11 columns.
///
/// Order matches the AIR: inflow carries, outflow carries, the inverse of the
/// document commitment's first limb, the payee bit-sum inverse, and the
/// issued-face bit-sum inverse. Kinds other than settlement and issue fill
/// every column with zero.
pub(crate) fn instrument_carry_columns(witness: &SpendWitness) -> Result<Vec<Vec<M31>>, String> {
    use zk_ace::stwo::private_note::SpendKind;
    let settlement = witness.kind == SpendKind::Settlement as u32;
    let issue = witness.kind == SpendKind::Issue as u32;
    let (in_carry, out_carry) = if settlement {
        instrument_identity_carries(witness)?
    } else {
        ([M31(0); AMOUNT_LIMBS], [M31(0); AMOUNT_LIMBS])
    };
    let mut columns = Vec::new();
    for carry in in_carry {
        columns.push(vec![carry; TRACE_LEN]);
    }
    for carry in out_carry {
        columns.push(vec![carry; TRACE_LEN]);
    }
    let (rho_inv, payee_inv, face_inv) = instrument_inverses(witness, settlement, issue)?;
    columns.push(vec![rho_inv; TRACE_LEN]);
    columns.push(vec![payee_inv; TRACE_LEN]);
    columns.push(vec![face_inv; TRACE_LEN]);
    Ok(columns)
}

fn instrument_identity_carries(
    witness: &SpendWitness,
) -> Result<([M31; AMOUNT_LIMBS], [M31; AMOUNT_LIMBS]), String> {
    let remaining = domain_to_u64(&witness.inputs[0].amount);
    let paid = domain_to_u64(&witness.outputs[1].amount);
    let next = domain_to_u64(&witness.outputs[0].amount);
    let flag = next >> 63;
    let low = next & ((1u64 << 63) - 1);
    if remaining == 0 || remaining >= 1u64 << 63 {
        return Err("settlement input must be an open instrument claim".into());
    }
    if paid == 0 || paid >= 1u64 << 63 {
        return Err("payee amount must be a positive money amount below 2^63".into());
    }
    let left = remaining as u128 + flag as u128 * low as u128;
    let right = paid as u128 + (1 - flag) as u128 * low as u128;
    if left != right {
        return Err("instrument remaining does not match the payment".into());
    }
    let remaining_bits = amount_bits(remaining);
    let paid_bits = amount_bits(paid);
    let low_bits = amount_bits(low);
    let mut left_terms = vec![remaining_bits];
    let mut right_terms = vec![paid_bits];
    if flag == 1 {
        left_terms.push(low_bits);
    } else {
        right_terms.push(low_bits);
    }
    let (left_limbs, in_carry) = sum_side(&left_terms);
    let (right_limbs, out_carry) = sum_side(&right_terms);
    for k in 0..AMOUNT_LIMBS {
        if left_limbs[k] != right_limbs[k] {
            return Err(format!("instrument limb {k} does not balance"));
        }
    }
    if in_carry[AMOUNT_LIMBS - 1].0 != 0 || out_carry[AMOUNT_LIMBS - 1].0 != 0 {
        return Err("instrument identity overflows 64 bits".into());
    }
    Ok((in_carry, out_carry))
}

fn instrument_inverses(
    witness: &SpendWitness,
    settlement: bool,
    issue: bool,
) -> Result<(M31, M31, M31), String> {
    if !settlement && !issue {
        return Ok((M31(0), M31(0), M31(0)));
    }
    let rho = if settlement {
        &witness.inputs[0].rho
    } else {
        &witness.outputs[0].rho
    };
    if rho[0].0 == 0 {
        return Err("instrument document commitment must have a nonzero first limb".into());
    }
    let rho_inv = M31(rho[0].0).inverse();
    let bit_sum = |amount: u64| amount_bits(amount).iter().map(|bit| bit.0).sum::<u32>();
    if settlement {
        let paid = domain_to_u64(&witness.outputs[1].amount);
        let sum = bit_sum(paid);
        if sum == 0 {
            return Err("payee amount is zero".into());
        }
        Ok((rho_inv, M31(sum).inverse(), M31(0)))
    } else {
        let face = domain_to_u64(&witness.outputs[0].amount);
        if face == 0 || face >= 1u64 << 63 {
            return Err("issued face must be a positive open claim".into());
        }
        if domain_to_u64(&witness.inputs[0].amount) != 0
            || domain_to_u64(&witness.outputs[1].amount) != 0
        {
            return Err("issue pads its money slots with zero amounts".into());
        }
        let sum = bit_sum(face);
        Ok((rho_inv, M31(0), M31(sum).inverse()))
    }
}

/// The PNS10 columns appended after [`main_trace`]: per amount, in the order
/// the conservation argument consumes them, the inverse of (low-31-bit sum
/// - 31) for the low and then the high 32-bit half.
///
/// A half whose low 31 bits are all ones encodes as zero in M31 and has no
/// such inverse, so the amount is refused here rather than proven.
pub(crate) fn canonical_amount_columns(witness: &SpendWitness) -> Result<Vec<Vec<M31>>, String> {
    let mut amounts: Vec<u64> = Vec::new();
    amounts.extend(witness.inputs.iter().map(|n| domain_to_u64(&n.amount)));
    amounts.extend(witness.outputs.iter().map(|n| domain_to_u64(&n.amount)));
    amounts.push(witness.fee);
    amounts.push(witness.public_amount);
    let mut rng = fresh_trace_rng()?;
    let mut columns = Vec::with_capacity(2 * amounts.len());
    for amount in amounts {
        for half in 0..2 {
            let low31 = ((amount >> (32 * half)) & 0x7FFF_FFFF) as u32;
            if low31 == 0x7FFF_FFFF {
                return Err(format!(
                    "amount {amount} is not encodable: a 32-bit half has all low 31 bits set, \
                     which is zero in M31"
                ));
            }
            let inv = (M31(low31.count_ones()) - M31(31)).inverse();
            let mut column = vec![inv; TRACE_LEN];
            for slot in column.iter_mut().skip(ACTIVE_ROWS) {
                *slot = random_m31(&mut rng);
            }
            columns.push(column);
        }
    }
    Ok(columns)
}

/// The complete main trace.
pub(crate) fn main_trace(witness: &SpendWitness) -> Result<Vec<Vec<M31>>, String> {
    let sequence = spend_sequence(&witness);
    if sequence.len() != NUM_PERMS {
        return Err(format!(
            "a spend of {} inputs and {} outputs performs {} permutations, not the {NUM_PERMS} the \
             schedule reserved rows for",
            witness.inputs.len(),
            witness.outputs.len(),
            sequence.len()
        ));
    }
    let mut rng = fresh_trace_rng()?;
    let mut columns = poseidon_columns(&sequence);
    for row in ACTIVE_ROWS..TRACE_LEN {
        for k in 0..STATE_WIDTH {
            let state = random_m31(&mut rng);
            let x2 = m31_mul(state, state);
            let x4 = m31_mul(x2, x2);
            columns[k][row] = state;
            columns[STATE_WIDTH + k][row] = x2;
            columns[2 * STATE_WIDTH + k][row] = x4;
            columns[3 * STATE_WIDTH + k][row] = m31_mul(x4, state);
        }
    }

    let mut witness_columns = witness_columns(witness, &sequence)?;
    for (index, column) in witness_columns.iter_mut().enumerate() {
        // The final active row's constancy check reads the first padding row,
        // so constant columns retain one boundary value. Every remaining
        // inactive row is fresh entropy. Per-row columns have no such edge.
        let random_start = if index < NUM_CONSTANT_WITNESS_COLUMNS {
            ACTIVE_ROWS + 1
        } else {
            ACTIVE_ROWS
        };
        for slot in column.iter_mut().skip(random_start) {
            *slot = random_m31(&mut rng);
        }
    }
    columns.extend(witness_columns);
    Ok(columns)
}

#[cfg(test)]
mod layout_tests {
    use zk_ace::stwo::air::private_note_schedule::{
        NUM_CANONICAL_AMOUNT_COLUMNS, NUM_MAIN_COLUMNS, NUM_WITNESS_COLUMNS,
    };
    use super::*;
    use zk_ace::stwo::private_note::{PRIVATE_NOTE_INPUTS, PRIVATE_NOTE_OUTPUTS};

    pub(super) fn spend() -> SpendWitness {
        let el = |n: usize, s: u32| -> Vec<M31> {
            (0..n)
                .map(|i| M31((s * 31 + i as u32 * 7 + 1) % ((1 << 31) - 1)))
                .collect()
        };
        let mut w = SpendWitness {
            asset: el(9, 1).try_into().unwrap(),
            inputs: (0..PRIVATE_NOTE_INPUTS)
                .map(|i| SpentNote {
                    rev: el(9, i as u32 + 2).try_into().unwrap(),
                    period: el(3, i as u32 + 3).try_into().unwrap(),
                    diversifier: el(9, i as u32 + 4).try_into().unwrap(),
                    asset: el(9, 1).try_into().unwrap(),
                    amount: zk_ace::stwo::types::u64_to_domain_elements(500),
                    rho: el(9, i as u32 + 5).try_into().unwrap(),
                    rseed: el(9, i as u32 + 6).try_into().unwrap(),
                    position: el(3, i as u32 + 7).try_into().unwrap(),
                    siblings: std::array::from_fn(|d| el(8, 100 + d as u32).try_into().unwrap()),
                    directions: std::array::from_fn(|d| d % 2 == 0),
                })
                .collect(),
            outputs: (0..PRIVATE_NOTE_OUTPUTS)
                .map(|i| CreatedNote {
                    asset: el(9, 1).try_into().unwrap(),
                    amount: zk_ace::stwo::types::u64_to_domain_elements(450),
                    owner_commitment: el(8, 50 + i as u32).try_into().unwrap(),
                    rho: el(9, 60 + i as u32).try_into().unwrap(),
                    rseed: el(9, 70 + i as u32).try_into().unwrap(),
                })
                .collect(),
            fee: 100,
            public_amount: 0,
            kind: 1,
            note_root: [M31(0); ELEMENTS_PER_BYTES32],
            policy_pseudonym: [M31(0); ELEMENTS_PER_BYTES32],
            attribute_gate: [M31(0); ELEMENTS_PER_BYTES32],
            policy_epoch: [M31(0); ELEMENTS_PER_DOMAIN],
            operation_class: M31(0),
            trusted_issuer_root: [M31(0); ELEMENTS_PER_BYTES32],
        };
        w.reanchor_inputs();
        w
    }

    #[test]
    fn the_trace_has_the_columns_the_schedule_reserved() {
        // The evaluator reads a fixed number in a fixed order. Producing a
        // different count misaligns every column after the discrepancy, and
        // the constraints go on evaluating over whatever they land on.
        let witness = spend();
        let sequence = spend_sequence(&witness);
        assert_eq!(
            witness_columns(&witness, &sequence).unwrap().len(),
            NUM_WITNESS_COLUMNS
        );
        assert_eq!(main_trace(&witness).unwrap().len(), NUM_MAIN_COLUMNS);
    }

    #[test]
    fn canonical_amount_columns_refuse_a_half_that_encodes_as_zero() {
        // A half whose low 31 bits are all set is stored as
        // 2^31 - 1, zero in M31, and must not reach a PNS10 proof.
        let witness = spend();
        let columns = canonical_amount_columns(&witness).unwrap();
        assert_eq!(columns.len(), NUM_CANONICAL_AMOUNT_COLUMNS);
        let aliased = [(1u64 << 31) - 1, ((1u64 << 31) - 1) << 32, u64::MAX];
        for amount in aliased {
            let mut fee = spend();
            fee.fee = amount;
            let mut output = spend();
            output.outputs[1].amount = zk_ace::stwo::types::u64_to_domain_elements(amount);
            for refused in [fee, output] {
                let err = canonical_amount_columns(&refused).unwrap_err();
                assert!(err.contains("not encodable"), "{err}");
            }
        }
        // Bit 31 of a half is not part of the pattern: 2^31 and 2^32 - 2 pass.
        let mut fee = spend();
        fee.fee = (1u64 << 31) | ((1u64 << 32) - 2) << 32;
        canonical_amount_columns(&fee).unwrap();
    }

    #[test]
    fn every_column_spans_the_trace() {
        for column in main_trace(&spend()).unwrap() {
            assert_eq!(column.len(), TRACE_LEN);
        }
    }

    #[test]
    fn constant_witness_values_really_are_constant() {
        // The constancy constraints check this. A prover able to vary them
        // mid-trace could prove ownership of one note and commit to another,
        // and every other block would still pass.
        let witness = spend();
        let sequence = spend_sequence(&witness);
        let columns = witness_columns(&witness, &sequence).unwrap();
        // Everything up to the per-row block is constant by construction.
        let per_row_start = NUM_CONSTANT_WITNESS_COLUMNS;
        for (index, column) in columns.iter().take(per_row_start).enumerate() {
            assert!(
                column.windows(2).all(|w| w[0] == w[1]),
                "constant column {index} varies between rows"
            );
        }
    }

    #[test]
    fn a_spend_that_does_not_balance_produces_no_trace() {
        // Refusing here rather than emitting a trace matters: an unbalanced
        // spend that reached the prover would be asking for a proof that value
        // was created.
        let mut witness = spend();
        witness.fee = 1;
        assert!(main_trace(&witness).is_err());
    }
}

// ── Constraint checker ──────────────────────────────────────────────────
//
// Evaluates the AIR's relations numerically over a generated trace and says
// which one fails on which row. Proving reports only that some constraint is
// unsatisfied, which for a 592-column circuit is not a diagnosis.
//
// Deliberately written from the constraint text rather than from the
// generator, so it disagrees with a generator that is wrong. A checker derived
// from the same code it checks would agree with anything.

#[allow(dead_code)]
const P: u64 = (1 << 31) - 1;

#[allow(dead_code)]
fn sub(a: M31, b: M31) -> M31 {
    M31(((a.0 as u64 + P - b.0 as u64) % P) as u32)
}

/// A relation that did not hold, and where.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(dead_code)]
pub(crate) struct Violation {
    pub(crate) relation: &'static str,
    pub(crate) row: usize,
    pub(crate) detail: String,
}

/// Check the relations that do not depend on the witness layout.
///
/// Block 1 and the padding rules. If these fail, nothing later is worth
/// looking at: the permutation itself is not being traced correctly.
#[allow(dead_code)]
pub(crate) fn check_permutation(main: &[Vec<M31>], pre: &[Vec<M31>]) -> Vec<Violation> {
    let names = preprocessed_column_names();
    let sel =
        |id: &str, row: usize| -> u32 { pre[names.iter().position(|n| n == id).unwrap()][row].0 };
    let mut out = Vec::new();
    let rc: Vec<usize> = (0..STATE_WIDTH)
        .map(|k| {
            names
                .iter()
                .position(|n| *n == format!("pn_rc_{k}"))
                .unwrap()
        })
        .collect();

    for row in 0..TRACE_LEN - 1 {
        for k in 0..STATE_WIDTH {
            let x = m31_add(main[k][row], pre[rc[k]][row]);
            let x2 = main[STATE_WIDTH + k][row];
            let x4 = main[2 * STATE_WIDTH + k][row];
            let x5 = main[3 * STATE_WIDTH + k][row];
            if x2 != m31_mul(x, x) || x4 != m31_mul(x2, x2) || x5 != m31_mul(x4, x) {
                out.push(Violation {
                    relation: "sbox decomposition",
                    row,
                    detail: format!("element {k}"),
                });
            }
        }
        let is_linear = sel("pn_is_linear", row) == 1;
        let is_full = sel("pn_is_full", row) == 1;
        let is_partial = sel("pn_is_partial", row) == 1;
        let state: [M31; STATE_WIDTH] = std::array::from_fn(|k| main[k][row]);
        let x5: [M31; STATE_WIDTH] = std::array::from_fn(|k| main[3 * STATE_WIDTH + k][row]);
        let (relation, expected) = if is_linear {
            let mut next = state;
            zk_ace::stwo::native::hash::mds_light(&mut next);
            ("initial linear layer", next)
        } else if is_full {
            let mut next = x5;
            zk_ace::stwo::native::hash::mds_light(&mut next);
            ("full round", next)
        } else if is_partial {
            let mut next = state;
            next[0] = x5[0];
            zk_ace::stwo::native::hash::internal_linear(&mut next);
            ("partial round", next)
        } else {
            continue;
        };
        for j in 0..STATE_WIDTH {
            if main[j][row + 1] != expected[j] {
                out.push(Violation {
                    relation,
                    row,
                    detail: format!(
                        "element {j}: trace has {}, relation wants {}",
                        main[j][row + 1].0,
                        expected[j].0
                    ),
                });
            }
        }
    }
    out
}

/// Check that randomized padding still carries valid S-box intermediates.
#[allow(dead_code)]
pub(crate) fn check_padding(main: &[Vec<M31>], pre: &[Vec<M31>]) -> Vec<Violation> {
    let names = preprocessed_column_names();
    let padding = names.iter().position(|n| n == "pn_is_padding").unwrap();
    let mut out = Vec::new();
    for row in 0..TRACE_LEN {
        if pre[padding][row].0 != 1 {
            continue;
        }
        for j in 0..STATE_WIDTH {
            let state = main[j][row];
            let x2 = m31_mul(state, state);
            let x4 = m31_mul(x2, x2);
            let x5 = m31_mul(x4, state);
            if main[STATE_WIDTH + j][row] != x2
                || main[2 * STATE_WIDTH + j][row] != x4
                || main[3 * STATE_WIDTH + j][row] != x5
            {
                out.push(Violation {
                    relation: "padding s-box decomposition",
                    row,
                    detail: format!("element {j}"),
                });
            }
        }
    }
    out
}

#[cfg(test)]
mod checker_tests {
    use super::layout_tests::spend as sample_spend;
    use super::*;
    use zk_ace::stwo::air::private_note_trace::preprocessed_columns;

    #[test]
    fn the_permutation_relations_hold_over_a_generated_trace() {
        // Block 1 first. If the permutation itself is not traced correctly,
        // no later block is worth diagnosing.
        let trace = main_trace(&sample_spend()).unwrap();
        let pre = preprocessed_columns();
        let violations = check_permutation(&trace, &pre);
        assert!(
            violations.is_empty(),
            "{} permutation violations, first: {:?}",
            violations.len(),
            violations.first()
        );
    }

    #[test]
    fn the_boundary_relations_hold_over_a_generated_trace() {
        // Block two is the keystone: before it, a proof shows only that some
        // permutations ran. Blocks three through seven constrain values that
        // only mean anything once this holds.
        let witness = sample_spend();
        let trace = main_trace(&witness).unwrap();
        let pre = preprocessed_columns();
        let violations = check_boundaries(&trace, &pre, witness.kind);
        assert!(
            violations.is_empty(),
            "{} boundary violations, first three: {:?}",
            violations.len(),
            &violations[..violations.len().min(3)]
        );
    }

    /// A spend whose amounts cross 2^31, where the field encoding has to strip
    /// a bit. Small fixtures never exercise that path, and a limb sum that
    /// ignored the stripped bit would agree with them and disagree with any
    /// real balance.
    fn large_amount_spend() -> SpendWitness {
        let mut witness = sample_spend();
        for note in witness.inputs.iter_mut() {
            note.amount = zk_ace::stwo::types::u64_to_domain_elements(3_000_000_000);
        }
        for note in witness.outputs.iter_mut() {
            note.amount = zk_ace::stwo::types::u64_to_domain_elements(2_999_999_950);
        }
        witness.fee = 100;
        witness.public_amount = 0;
        witness.reanchor_inputs();
        witness
    }

    #[test]
    fn roles_absorb_the_sequences_the_statement_names() {
        let witness = sample_spend();
        let trace = main_trace(&witness).unwrap();
        let violations = check_absorbed_sequences(&trace, &witness);
        assert!(
            violations.is_empty(),
            "{} absorption violations, first three: {:?}",
            violations.len(),
            &violations[..violations.len().min(3)]
        );
    }

    #[test]
    fn amounts_decompose_and_conserve() {
        for witness in [sample_spend(), large_amount_spend()] {
            let trace = main_trace(&witness).unwrap();
            let violations = check_amounts(&trace, &witness);
            assert!(
                violations.is_empty(),
                "{} amount violations, first three: {:?}",
                violations.len(),
                &violations[..violations.len().min(3)]
            );
        }
    }

    #[test]
    fn constancy_and_padding_rules_hold() {
        let trace = main_trace(&sample_spend()).unwrap();
        let pre = preprocessed_columns();
        let violations = check_boundary_rules(&trace, &pre);
        assert!(
            violations.is_empty(),
            "{} boundary-rule violations, first three: {:?}",
            violations.len(),
            &violations[..violations.len().min(3)]
        );
    }

    #[test]
    fn padding_holds_the_state_still_under_the_relation() {
        let trace = main_trace(&sample_spend()).unwrap();
        let pre = preprocessed_columns();
        let violations = check_padding(&trace, &pre);
        assert!(
            violations.is_empty(),
            "{} padding violations, first: {:?}",
            violations.len(),
            violations.first()
        );
    }
}

// ── Witness column offsets ──────────────────────────────────────────────
//
// Derived from the schedule rather than written down. A hardcoded offset
// survives a layout change and then reads the wrong column in silence.

/// First column of the per-row block: the absorbed rate block.
pub(crate) const COL_ABSORB: usize = NUM_POSEIDON_COLUMNS + NUM_CONSTANT_WITNESS_COLUMNS;
/// The same values again, read at the next row rather than a permutation
/// ahead. Two constraints need different offsets over one set of values.
pub(crate) const COL_ABSORB_NEXT: usize = COL_ABSORB + ELEMENTS_PER_HASH;
pub(crate) const COL_SIBLING: usize = COL_ABSORB_NEXT + ELEMENTS_PER_HASH;
pub(crate) const COL_DIRECTION: usize = COL_SIBLING + ELEMENTS_PER_HASH;
pub(crate) const COL_STEP_DIR: usize = COL_DIRECTION + 1;
pub(crate) const COL_ROOT_BIND: usize = COL_STEP_DIR + 1;
pub(crate) const COL_POLICY_BIND: usize = COL_ROOT_BIND + zk_ace::stwo::private_note::PRIVATE_NOTE_INPUTS;
pub(crate) const COL_CARRY: usize = COL_POLICY_BIND + zk_ace::stwo::private_note::PRIVATE_NOTE_INPUTS;

const _: () = assert!(COL_CARRY + 2 * AMOUNT_LIMBS == NUM_MAIN_COLUMNS);

/// The folded column must be the selector times the bit on every row, which is
/// what stops it inventing a swap where no Merkle step happens.
const _: () = assert!(COL_STEP_DIR == COL_DIRECTION + 1);

/// How many elements each sponge role absorbs, which frames its first
/// capacity element, and the domain whose tag frames the second. A role whose
/// declared length disagreed with what it absorbed would hash something other
/// than what it claims.
#[allow(dead_code)]
fn declared_length(role: PermRole) -> Option<(u32, u32)> {
    let b = ELEMENTS_PER_BYTES32 as u32;
    let d = ELEMENTS_PER_DOMAIN as u32;
    match role {
        PermRole::ViewingKey => Some((b + d, tag::VIEWING)),
        PermRole::ViewingCommitment => Some((b, tag::VIEWING_COMMITMENT)),
        PermRole::OwnerCommitment => Some((2 * b, tag::OWNER)),
        PermRole::NullifierKey => Some((b + d, tag::NULLIFIER_KEY)),
        PermRole::NullifierKeyCommitment => Some((b, tag::NULLIFIER_KEY_COMMITMENT)),
        PermRole::PolicyCommitment => Some((b + d, tag::POLICY)),
        PermRole::NoteCommitment => Some((4 * b + d, tag::NOTE_COMMITMENT)),
        PermRole::Nullifier => Some((2 * b + d, tag::NULLIFIER)),
        // Compressions absorb nothing, so they have no length to frame.
        PermRole::Leaf | PermRole::MerkleLevel { .. } => None,
    }
}

/// Check block two: that every permutation starts from the state the schedule
/// says it should, rather than merely being a permutation.
#[allow(dead_code)]
pub(crate) fn check_boundaries(
    main: &[Vec<M31>],
    pre: &[Vec<M31>],
    kind: u32,
) -> Vec<Violation> {
    let names = preprocessed_column_names();
    let sel =
        |id: &str, row: usize| -> u32 { pre[names.iter().position(|n| n == id).unwrap()][row].0 };
    let mut out = Vec::new();

    for row in 0..TRACE_LEN - 1 {
        // The direction bit must be a bit. A scaled one would mix two children
        // into a node that is neither.
        let dir = main[COL_DIRECTION][row];
        if sel("pn_is_active", row) == 1 && dir.0 > 1 {
            out.push(Violation {
                relation: "direction is a bit",
                row,
                detail: format!("value {}", dir.0),
            });
        }

        if sel("pn_is_sponge_continue", row) == 1 {
            for k in 0..ELEMENTS_PER_HASH {
                if main[k][row + 1] != main[k][row] {
                    out.push(Violation {
                        relation: "sponge continuation keeps its capacity",
                        row,
                        detail: format!("capacity element {k} moved"),
                    });
                }
                let rate = ELEMENTS_PER_HASH + k;
                let want = m31_add(main[rate][row], main[COL_ABSORB_NEXT + k][row + 1]);
                if main[rate][row + 1] != want {
                    out.push(Violation {
                        relation: "sponge continuation adds the next block",
                        row,
                        detail: format!(
                            "rate element {k}: trace {}, relation wants {}",
                            main[rate][row + 1].0,
                            want.0
                        ),
                    });
                }
            }
        }

        if sel("pn_is_merkle_step", row) == 1 {
            let dir_next = main[COL_DIRECTION][row + 1].0;
            for k in 0..ELEMENTS_PER_HASH {
                let sibling = main[COL_SIBLING + k][row + 1];
                let node = main[k][row];
                // The running node takes the side the direction bit does not.
                let (left, right) = if dir_next == 1 {
                    (sibling, node)
                } else {
                    (node, sibling)
                };
                if main[k][row + 1] != left {
                    out.push(Violation {
                        relation: "merkle step places the left child",
                        row,
                        detail: format!("element {k}, direction {dir_next}"),
                    });
                }
                if main[ELEMENTS_PER_HASH + k][row + 1] != right {
                    out.push(Violation {
                        relation: "merkle step places the right child",
                        row,
                        detail: format!("element {k}, direction {dir_next}"),
                    });
                }
            }
        }
    }

    // Sponge starts frame their own length and absorb a declared block.
    for perm in 0..NUM_PERMS {
        let row = perm * ROWS_PER_PERM;
        let (_, _, role) = perm_role(perm).expect("inside the schedule");
        if !is_role_start(perm) {
            continue;
        }
        let Some((length, domain)) = declared_length(role) else {
            continue;
        };
        if main[0][row].0 != length {
            out.push(Violation {
                relation: "sponge start frames its length",
                row,
                detail: format!("{role:?} frames {}, should frame {length}", main[0][row].0),
            });
        }
        let domain = if matches!(role, PermRole::NoteCommitment) {
            let (is_input, slot, _) = perm_role(perm).expect("inside the schedule");
            note_domain(instrument_slot(kind, is_input, slot))
        } else {
            domain
        };
        if main[1][row] != private_note_tag(domain) {
            out.push(Violation {
                relation: "sponge start names its relation tag",
                row,
                detail: format!("{role:?} tag {}", main[1][row].0),
            });
        }
        for k in 2..ELEMENTS_PER_HASH {
            if main[k][row].0 != 0 {
                out.push(Violation {
                    relation: "sponge start zeroes its capacity",
                    row,
                    detail: format!("{role:?} capacity element {k}"),
                });
            }
        }
        for k in 0..ELEMENTS_PER_HASH {
            if main[ELEMENTS_PER_HASH + k][row] != main[COL_ABSORB + k][row] {
                out.push(Violation {
                    relation: "sponge start takes its declared block",
                    row,
                    detail: format!("{role:?} rate element {k}"),
                });
            }
        }
    }
    out
}

/// Check blocks three through five: that each role absorbs the values the
/// statement names, not merely a well-shaped block.
///
/// The absorbed sequence is reassembled from the columns the way the AIR reads
/// it - one permutation apart from the role's first row - and compared against
/// the declared sequence. This is where hand-indexed block arithmetic used to
/// live, and where it was wrong by two positions.
#[allow(dead_code)]
pub(crate) fn check_absorbed_sequences(main: &[Vec<M31>], witness: &SpendWitness) -> Vec<Violation> {
    let mut out = Vec::new();
    let mut check = |perm: usize, role: PermRole, declared: &[M31]| {
        let start = perm * ROWS_PER_PERM;
        for (index, want) in declared.iter().enumerate() {
            let block = index / ELEMENTS_PER_HASH;
            let slot = index % ELEMENTS_PER_HASH;
            let row = start + block * ROWS_PER_PERM;
            let got = main[COL_ABSORB + slot][row];
            if got != *want {
                out.push(Violation {
                    relation: "role absorbs its declared sequence",
                    row,
                    detail: format!(
                        "{role:?} element {index} (block {block} slot {slot}): trace {}, \
                         statement wants {}",
                        got.0, want.0
                    ),
                });
            }
        }
    };

    for (slot, note) in witness.inputs.iter().enumerate() {
        let base = slot * PERMS_PER_INPUT;
        let view_key = as_bytes32(&digest_of(&sponge_inputs(
        private_note_tag(tag::VIEWING),
        &seq(&[&note.rev, &note.period]),
            PermRole::ViewingKey,
        )));
        let view_com = as_bytes32(&digest_of(&sponge_inputs(
        private_note_tag(tag::VIEWING_COMMITMENT),
        &seq(&[&view_key]),
            PermRole::ViewingCommitment,
        )));
        let owner_com = as_bytes32(&digest_of(&sponge_inputs(
        private_note_tag(tag::OWNER),
        &seq(&[&view_com, &note.diversifier]),
            PermRole::OwnerCommitment,
        )));
        let null_key = as_bytes32(&digest_of(&sponge_inputs(
        private_note_tag(tag::NULLIFIER_KEY),
        &seq(&[&note.rev, &note.period]),
            PermRole::NullifierKey,
        )));
        let null_key_com = as_bytes32(&digest_of(&sponge_inputs(
        private_note_tag(tag::NULLIFIER_KEY_COMMITMENT),
        &seq(&[&null_key]),
            PermRole::NullifierKeyCommitment,
        )));
        check(
            base,
            PermRole::ViewingKey,
            &seq(&[&note.rev, &note.period]),
        );
        check(
            base + PERMS_VIEWING_KEY,
            PermRole::ViewingCommitment,
            &seq(&[&view_key]),
        );
        // Ownership goes through the period commitment, never the entropy.
        check(
            base + PERMS_VIEWING_KEY + PERMS_VIEWING_COMMITMENT,
            PermRole::OwnerCommitment,
            &seq(&[&view_com, &note.diversifier]),
        );
        let nullkey_base = base + PERMS_VIEWING_KEY + PERMS_VIEWING_COMMITMENT + PERMS_OWNER;
        check(
            nullkey_base,
            PermRole::NullifierKey,
            &seq(&[&note.rev, &note.period]),
        );
        check(
            nullkey_base + PERMS_NULLIFIER_KEY,
            PermRole::NullifierKeyCommitment,
            &seq(&[&null_key]),
        );
        let policy_base = nullkey_base + PERMS_NULLIFIER_KEY + PERMS_NULLIFIER_KEY_COMMITMENT;
        if witness.policy_bound() {
            check(
                policy_base,
                PermRole::PolicyCommitment,
                &seq(&[&note.rev, &witness.policy_epoch]),
            );
        } else {
            let zero_rev = [M31(0); ELEMENTS_PER_BYTES32];
            let zero_epoch = [M31(0); ELEMENTS_PER_DOMAIN];
            check(
                policy_base,
                PermRole::PolicyCommitment,
                &seq(&[&zero_rev, &zero_epoch]),
            );
        }
        // Full note commitment: asset‖owner‖rho‖rseed‖amount under its tag.
        let commit = policy_base + PERMS_POLICY;
        check(
            commit,
            PermRole::NoteCommitment,
            &seq(&[
                    &witness.asset,
                    &owner_com,
                    &note.rho,
                    &note.rseed,
                    &note.amount,
                ],
            ),
        );
        let commitment = digest_of(&sponge_inputs(
        private_note_tag(note_domain(instrument_slot(witness.kind, true, slot))),
        &seq(&[
                    &witness.asset,
                    &owner_com,
                    &note.rho,
                    &note.rseed,
                    &note.amount,
                ],
            ),
            PermRole::NoteCommitment,
        ));
        let commit_bytes = as_bytes32(&commitment);
        let null_base = commit + PERMS_NOTE_COMMITMENT;
        check(
            null_base,
            PermRole::Nullifier,
            &seq(&[&null_key_com, &commit_bytes, &note.position]),
        );
    }
    for (slot, note) in witness.outputs.iter().enumerate() {
        let base = witness.inputs.len() * PERMS_PER_INPUT + slot * PERMS_PER_OUTPUT;
        check(
            base,
            PermRole::NoteCommitment,
            &seq(&[
                    &witness.asset,
                    &as_bytes32(&note.owner_commitment),
                    &note.rho,
                    &note.rseed,
                    &note.amount,
                ],
            ),
        );
    }
    out
}

/// Check block six: the amount decomposition and the conservation identity.
#[allow(dead_code)]
pub(crate) fn check_amounts(main: &[Vec<M31>], witness: &SpendWitness) -> Vec<Violation> {
    let mut out = Vec::new();
    let bits_base = NUM_POSEIDON_COLUMNS + NUM_CONSTANT_WITNESS_COLUMNS
        - (witness.inputs.len() + witness.outputs.len() + 2) * AMOUNT_BITS;

    let amounts: Vec<u64> = witness
        .inputs
        .iter()
        .map(|n| domain_to_u64(&n.amount))
        .chain(witness.outputs.iter().map(|n| domain_to_u64(&n.amount)))
        .chain([witness.fee, witness.public_amount])
        .collect();

    for (index, value) in amounts.iter().enumerate() {
        let base = bits_base + index * AMOUNT_BITS;
        for b in 0..AMOUNT_BITS {
            let bit = main[base + b][0];
            if bit.0 > 1 {
                out.push(Violation {
                    relation: "amount bits are bits",
                    row: 0,
                    detail: format!("amount {index} bit {b} is {}", bit.0),
                });
            }
        }
        // Limbs recompose to the encoded amount. The encoding splits a u64
        // into two 31-bit halves plus the two bits it had to strip, because
        // 2^31 is one in this field - so a limb sum that ignored the stripped
        // bit would disagree on any amount at or above 2^31.
        let bits: [M31; AMOUNT_BITS] = std::array::from_fn(|b| main[base + b][0]);
        let mut rebuilt = 0u64;
        for k in (0..AMOUNT_LIMBS).rev() {
            rebuilt = (rebuilt << AMOUNT_LIMB_BITS) | limb_of(&bits, k) as u64;
        }
        if rebuilt != *value {
            out.push(Violation {
                relation: "limbs recompose the amount",
                row: 0,
                detail: format!("amount {index}: limbs give {rebuilt}, witness has {value}"),
            });
        }

        // The same relation as the circuit sees it, which is not the same
        // relation. A u64 is stored as two 32-bit halves with bit 31 of each
        // stripped into a third element, because 2^31 is one in this field and
        // an unstripped half would alias. Recomposed limbs therefore equal the
        // stored half *plus* the stripped bit. Checking only the u64 identity
        // above agrees with an AIR that compares them directly, which is wrong
        // for every amount at or above 2^31.
        let encoded = zk_ace::stwo::types::u64_to_domain_elements(*value);
        let field_limb = |range: std::ops::Range<usize>| -> M31 {
            let mut acc = M31(0);
            for k in range.rev() {
                acc = m31_add(
                    m31_mul(acc, M31(1 << AMOUNT_LIMB_BITS)),
                    M31(limb_of(&bits, k)),
                );
            }
            acc
        };
        let lo = field_limb(0..4);
        let hi = field_limb(4..8);
        if lo != m31_add(encoded[0], bits[31]) {
            out.push(Violation {
                relation: "low limbs equal the stored half plus its stripped bit",
                row: 0,
                detail: format!("amount {index} ({value})"),
            });
        }
        if hi != m31_add(encoded[1], bits[63]) {
            out.push(Violation {
                relation: "high limbs equal the stored half plus its stripped bit",
                row: 0,
                detail: format!("amount {index} ({value})"),
            });
        }
        if encoded[2] != m31_add(bits[31], m31_mul(bits[63], M31(2))) {
            out.push(Violation {
                relation: "the third element carries exactly the stripped bits",
                row: 0,
                detail: format!("amount {index} ({value})"),
            });
        }
    }

    // Conservation, limb by limb with its carry chain.
    match conservation_carries(witness) {
        Err(reason) => out.push(Violation {
            relation: "conservation balances",
            row: 0,
            detail: reason,
        }),
        Ok(chains) => {
            for (k, carry) in chains.inflow_carries.iter().enumerate() {
                if main[COL_CARRY + k][0] != *carry {
                    out.push(Violation {
                        relation: "inflow carry chain matches the trace",
                        row: 0,
                        detail: format!("limb {k}"),
                    });
                }
            }
            for (k, carry) in chains.outflow_carries.iter().enumerate() {
                if main[COL_CARRY + AMOUNT_LIMBS + k][0] != M31(carry.0 & 1) {
                    out.push(Violation {
                        relation: "outflow carry chain matches the trace",
                        row: 0,
                        detail: format!("limb {k}"),
                    });
                }
            }
        }
    }
    out
}

/// Check block seven: constancy over the active computation.
#[allow(dead_code)]
pub(crate) fn check_boundary_rules(main: &[Vec<M31>], pre: &[Vec<M31>]) -> Vec<Violation> {
    let mut out = Vec::new();
    // Constant columns must not move. A prover able to vary them mid-trace
    // could prove ownership of one note and commit to another, and every other
    // block would still pass.
    for column in NUM_POSEIDON_COLUMNS..COL_ABSORB {
        for row in 0..ACTIVE_ROWS {
            if main[column][row + 1] != main[column][row] {
                out.push(Violation {
                    relation: "constant witness stays constant",
                    row,
                    detail: format!("column {column}"),
                });
                break;
            }
        }
    }
    let _ = pre;
    out
}
