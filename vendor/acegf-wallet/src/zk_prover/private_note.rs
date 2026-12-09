//! Private-note circuit witness types (moved from zk-ace `stwo::private_note`).
//! The public statement types stay in zk-ace.

use stwo::core::fields::m31::M31;
use zk_ace::stwo::private_note::{PRIVATE_NOTE_INPUTS, PRIVATE_NOTE_MERKLE_DEPTH, PRIVATE_NOTE_OUTPUTS};
use zk_ace::stwo::types::{ELEMENTS_PER_BYTES32, ELEMENTS_PER_DOMAIN};

/// Private note opening and Merkle authentication witness.
#[derive(Clone)]
#[allow(dead_code)]
pub(crate) struct PrivateNoteInputWitness {
    pub(crate) amount: [M31; ELEMENTS_PER_DOMAIN],
    pub(crate) owner_commitment: [M31; ELEMENTS_PER_BYTES32],
    pub(crate) rho: [M31; ELEMENTS_PER_BYTES32],
    pub(crate) rseed: [M31; ELEMENTS_PER_BYTES32],
    pub(crate) spend_key_commitment: [M31; ELEMENTS_PER_BYTES32],
    pub(crate) position: [M31; ELEMENTS_PER_DOMAIN],
    pub(crate) siblings: [[M31; ELEMENTS_PER_BYTES32]; PRIVATE_NOTE_MERKLE_DEPTH],
    pub(crate) directions: [M31; PRIVATE_NOTE_MERKLE_DEPTH],
}

/// Private opening of an output slot.  Position/path are intentionally absent:
/// output notes are appended only after the proof is accepted.
#[derive(Clone)]
#[allow(dead_code)]
pub(crate) struct PrivateNoteOutputWitness {
    pub(crate) amount: [M31; ELEMENTS_PER_DOMAIN],
    pub(crate) owner_commitment: [M31; ELEMENTS_PER_BYTES32],
    pub(crate) rho: [M31; ELEMENTS_PER_BYTES32],
    pub(crate) rseed: [M31; ELEMENTS_PER_BYTES32],
}

#[derive(Clone)]
#[allow(dead_code)]
pub(crate) struct PrivateNoteWitness {
    /// Held once for the whole spend, which is what forces every note to carry
    /// the same asset while none of them reveals it.
    pub(crate) asset_id: [M31; ELEMENTS_PER_BYTES32],
    pub(crate) inputs: [Option<PrivateNoteInputWitness>; PRIVATE_NOTE_INPUTS],
    pub(crate) outputs: [Option<PrivateNoteOutputWitness>; PRIVATE_NOTE_OUTPUTS],
}
