//! ACE private-note proving protocol.
//!
//! This crate owns the Note AIR/prover/verifier boundary.  It is intentionally
//! separate from ZK-ACE authorization proofs.

pub const MERKLE_DEPTH: usize = 32;
pub const MAX_INPUTS: usize = 2;
pub const MAX_OUTPUTS: usize = 2;

/// The circuit crate cannot depend on this workspace, so its copies of the
/// shape constants are checked here instead. A silent divergence would let
/// consensus and the AIR disagree about the statement.
#[cfg(feature = "stark")]
const _: () = {
    use zk_ace::stwo::private_note as circuit;
    assert!(MERKLE_DEPTH == circuit::PRIVATE_NOTE_MERKLE_DEPTH);
    assert!(MAX_INPUTS == circuit::PRIVATE_NOTE_INPUTS);
    assert!(MAX_OUTPUTS == circuit::PRIVATE_NOTE_OUTPUTS);
};

/// Circuit id whose spend authorization includes ordered public delivery envelopes.
pub const DELIVERY_BOUND_CIRCUIT_ID: [u8; 32] = [
    0x50, 0x4e, 0x53, 0x09, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0,
];

/// PNS10: the delivery-bound statement plus canonical amounts. No amount
/// half-word may have its low 31 bits all set, so each committed amount has
/// one bit decomposition.
pub const CANONICAL_AMOUNT_CIRCUIT_ID: [u8; 32] = [
    0x50, 0x4e, 0x53, 0x0a, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0,
];

/// PNS11: PNS10 plus a two-bit outflow carry per amount limb. The outflow
/// sums two outputs, the fee and the public amount, so a limb can carry up to
/// three; PNS10 allows one and cannot prove such spends.
pub const OUTFLOW_CARRY_CIRCUIT_ID: [u8; 32] = [
    0x50, 0x4e, 0x53, 0x0b, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0,
];

/// PNS12: PNS11 plus a settlement spend. One input is an instrument note and
/// one is a payment note; one output is the updated instrument and one is the
/// payee. Money notes keep [`poseidon::note_commitment`]. The instrument uses
/// a separate domain tag so its face cannot be spent as money. The document
/// commitment is the instrument's `rho`, inside the opening, not a public input.
pub const INSTRUMENT_SETTLEMENT_CIRCUIT_ID: [u8; 32] = [
    0x50, 0x4e, 0x53, 0x0c, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0,
];

/// Whether proofs for `circuit_id` authenticate the output delivery envelopes.
pub fn circuit_binds_output_delivery(circuit_id: &[u8; 32]) -> bool {
    *circuit_id == DELIVERY_BOUND_CIRCUIT_ID || circuit_has_canonical_amounts(circuit_id)
}

/// Whether `circuit_id` restricts each amount to one bit decomposition (PNS10 on).
pub fn circuit_has_canonical_amounts(circuit_id: &[u8; 32]) -> bool {
    *circuit_id == CANONICAL_AMOUNT_CIRCUIT_ID
        || *circuit_id == OUTFLOW_CARRY_CIRCUIT_ID
        || *circuit_id == INSTRUMENT_SETTLEMENT_CIRCUIT_ID
}

/// Whether `circuit_id` carries the outflow side in two bits per limb (PNS11).
pub fn circuit_has_two_bit_outflow_carry(circuit_id: &[u8; 32]) -> bool {
    *circuit_id == OUTFLOW_CARRY_CIRCUIT_ID || *circuit_id == INSTRUMENT_SETTLEMENT_CIRCUIT_ID
}

/// Whether `circuit_id` can prove an instrument issue or settlement.
pub fn circuit_settles_instrument(circuit_id: &[u8; 32]) -> bool {
    *circuit_id == INSTRUMENT_SETTLEMENT_CIRCUIT_ID
}

pub mod amount;
#[cfg(feature = "stark")]
pub mod identity;
pub mod merkle;
#[cfg(feature = "poseidon")]
pub mod poseidon;
#[cfg(feature = "poseidon")]
pub mod statement;
#[cfg(feature = "stark")]
pub mod viewing;

pub use amount::{conserve, settle_instrument, AmountError, INSTRUMENT_REFUND_FLAG};
#[cfg(feature = "stark")]
pub use identity::owner_commitment;
pub use merkle::{MerklePath, MerklePathError, MerklePathItem};
#[cfg(feature = "poseidon")]
pub use poseidon::{
    bytes32_is_canonical, instrument_note_commitment, note_commitment, nullifier,
    private_note_empty_leaf, private_note_leaf,
    private_note_parent, vc_attestation_leaf, PoseidonError,
};
#[cfg(feature = "poseidon")]
pub use statement::{PrivateNotePublicInputs, SpendKind};

/// The AIR trace budget this protocol implies.
///
/// `zk-ace` owns the schedule but cannot depend on this workspace, so the
/// numbers are asserted here against the shapes they are derived from. A
/// silent divergence would mean the circuit reserved the wrong number of rows
/// for the statement it is meant to prove.
#[cfg(feature = "stark")]
mod schedule_budget {
    use zk_ace::stwo::air::private_note_schedule as schedule;

    const _: () = assert!(schedule::PERMS_PER_INPUT == 54);
    const _: () = assert!(schedule::NUM_PERMS == 118);
    const _: () = assert!(schedule::ACTIVE_ROWS == 2_832);
    const _: () = assert!(schedule::LOG_TRACE_SIZE == 12);

    // The AIR names domain tags literally, because a circuit cannot read an
    // enum. If the two ever drift the circuit proves a different statement
    // than the chain evaluates, and every test on both sides keeps passing.
    use crate::poseidon::Domain;
    use zk_ace::stwo::air::private_note_air::Domain as AirDomain;
    const _: () = assert!(Domain::NoteCommitment as u32 == AirDomain::NOTE_COMMITMENT);
    const _: () = assert!(Domain::Nullifier as u32 == AirDomain::NULLIFIER);
    const _: () = assert!(Domain::Leaf as u32 == AirDomain::LEAF);
    const _: () = assert!(Domain::Owner as u32 == AirDomain::OWNER);
    // The nullifier binds to the period nullifier key's commitment.
    const _: () = assert!(Domain::NullifierKey as u32 == AirDomain::NULLIFIER_KEY);
    const _: () =
        assert!(Domain::NullifierKeyCommitment as u32 == AirDomain::NULLIFIER_KEY_COMMITMENT);
    const _: () = assert!(Domain::Policy as u32 == AirDomain::POLICY);
    const _: () = assert!(Domain::Viewing as u32 == AirDomain::VIEWING);
    const _: () = assert!(Domain::ViewingCommitment as u32 == AirDomain::VIEWING_COMMITMENT);
    const _: () = assert!(Domain::DummySlot as u32 == AirDomain::DUMMY_SLOT);
    const _: () = assert!(Domain::InstrumentNote as u32 == AirDomain::INSTRUMENT_NOTE);
    // A spent note climbs the whole tree, and the tree is the depth this
    // crate builds its Merkle paths for.
    const _: () =
        assert!(schedule::PERMS_PER_INPUT >= crate::MERKLE_DEPTH * schedule::PERMS_MERKLE_LEVEL);
}
