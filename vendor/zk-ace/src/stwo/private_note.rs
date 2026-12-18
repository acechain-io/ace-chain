//! ACE Private Note v1 Circle-STARK circuit.
//!
//! This module owns the Stwo-native representation of the fixed two-input,
//! two-output private-note statement.  The higher-level Rust protocol type is
//! deliberately not imported here: `zk-ace` remains usable by wallets and
//! validators without a dependency on the chain workspace.

use stwo::core::fields::m31::M31;

use crate::stwo::types::{
    bytes_to_elements, u64_to_domain_elements, ELEMENTS_PER_BYTES32, ELEMENTS_PER_DOMAIN,
};
use crate::ZkAceError;

pub const PRIVATE_NOTE_INPUTS: usize = 2;
pub const PRIVATE_NOTE_OUTPUTS: usize = 2;
pub const PRIVATE_NOTE_MERKLE_DEPTH: usize = 32;
/// Poseidon permutations for a full two-in/two-out spend (matches schedule NUM_PERMS).
pub const PRIVATE_NOTE_POSEIDON_PERMUTATIONS: usize = 114;

/// Public statement encoded into M31 limbs before proof generation.
///
/// Every byte array uses the canonical lossless nine-element representation;
/// every amount uses the canonical three-limb `u64` representation.  The AIR
/// binds this exact layout.
///
/// Arity is carried by the slots themselves: active slots come first and the
/// remainder are canonically zero.  There is no separate count, which would be
/// redundant with the padding and could contradict it.  When indistinguishable
/// dummy notes are introduced to hide arity, every slot simply becomes
/// non-zero and neither this layout nor the verifying key changes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrivateNotePublicInputs {
    /// v9 associated data, bound before any proof commitment.
    pub output_delivery: Option<[u8; 32]>,
    /// PNS10: every amount half-word's low 31 bits are constrained not to be
    /// all ones, so each stored amount has exactly one bit decomposition, and
    /// every public limb must be a reduced M31 value, so each public bytes32
    /// and u64 has exactly one encoding.
    pub canonical_amounts: bool,
    /// PNS11: the outflow side's carry per limb is two bits, `b0 + 2 * b1`.
    /// The outflow sums four terms (two outputs, fee, public amount), so a
    /// limb can carry up to three; a one-bit carry leaves such spends
    /// unprovable.
    pub two_bit_outflow_carry: bool,
    /// PNS12: slot 0 of a settlement (and of an issue's output) is an
    /// instrument note. Money conservation then covers slot 1 only.
    pub instrument_settlement: bool,
    pub kind: M31,
    /// Asset crossing the pool boundary, or all-zero when none is named.
    /// Transfers name nothing, so every asset's transfers share one anonymity
    /// set and the AIR proves note assets agree without revealing which.
    pub boundary_asset: [M31; ELEMENTS_PER_BYTES32],
    pub note_root: [M31; ELEMENTS_PER_BYTES32],
    pub nullifiers: [[M31; ELEMENTS_PER_BYTES32]; PRIVATE_NOTE_INPUTS],
    pub output_commitments: [[M31; ELEMENTS_PER_BYTES32]; PRIVATE_NOTE_OUTPUTS],
    pub fee: [M31; ELEMENTS_PER_DOMAIN],
    pub public_amount: [M31; ELEMENTS_PER_DOMAIN],
    pub transparent_destination: [M31; ELEMENTS_PER_BYTES32],
    /// Optional VC policy binding (all-zero limbs = unbound).
    pub policy_pseudonym: [M31; ELEMENTS_PER_BYTES32],
    pub attribute_gate: [M31; ELEMENTS_PER_BYTES32],
    pub policy_epoch: [M31; ELEMENTS_PER_DOMAIN],
    pub operation_class: M31,
    pub trusted_issuer_root: [M31; ELEMENTS_PER_BYTES32],
}

impl PrivateNotePublicInputs {
    /// True when any VC/policy public field is bound (non-zero).
    pub fn policy_bound(&self) -> bool {
        self.policy_pseudonym.iter().any(|e| e.0 != 0)
            || self.attribute_gate.iter().any(|e| e.0 != 0)
            || self.policy_epoch.iter().any(|e| e.0 != 0)
            || self.operation_class.0 != 0
            || self.trusted_issuer_root.iter().any(|e| e.0 != 0)
    }

    /// Canonical all-zero public inputs (unbound policy, empty statement shell).
    pub fn unbound_zeros() -> Self {
        Self {
            output_delivery: None,
            canonical_amounts: false,
            two_bit_outflow_carry: false,
            instrument_settlement: false,
            kind: M31(0),
            boundary_asset: [M31(0); ELEMENTS_PER_BYTES32],
            note_root: [M31(0); ELEMENTS_PER_BYTES32],
            nullifiers: [[M31(0); ELEMENTS_PER_BYTES32]; PRIVATE_NOTE_INPUTS],
            output_commitments: [[M31(0); ELEMENTS_PER_BYTES32]; PRIVATE_NOTE_OUTPUTS],
            fee: [M31(0); ELEMENTS_PER_DOMAIN],
            public_amount: [M31(0); ELEMENTS_PER_DOMAIN],
            transparent_destination: [M31(0); ELEMENTS_PER_BYTES32],
            policy_pseudonym: [M31(0); ELEMENTS_PER_BYTES32],
            attribute_gate: [M31(0); ELEMENTS_PER_BYTES32],
            policy_epoch: [M31(0); ELEMENTS_PER_DOMAIN],
            operation_class: M31(0),
            trusted_issuer_root: [M31(0); ELEMENTS_PER_BYTES32],
        }
    }
}

/// Which side of the pool boundary a spend settles on.
///
/// The circuit needs it because the asset binding is conditional: value
/// leaving the pool has to name the ledger it credits, value staying inside
/// must not. The numbering is consensus: it matches the protocol's `SpendKind`
/// discriminants, and renumbering one would make a proof of one kind
/// verifiable as the other.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum SpendKind {
    Transfer = 1,
    Unshield = 2,
    /// Instrument note in, updated instrument and payee note out.
    Settlement = 3,
    /// First instrument note. Input 0 is a zero dummy; input 1 pays the fee.
    Issue = 4,
}

impl SpendKind {
    pub fn from_u8(value: u8) -> Result<Self, ZkAceError> {
        match value {
            1 => Ok(Self::Transfer),
            2 => Ok(Self::Unshield),
            3 => Ok(Self::Settlement),
            4 => Ok(Self::Issue),
            other => Err(ZkAceError::InvalidInput(format!(
                "private-note spend kind {other} is not a consensus kind"
            ))),
        }
    }
}

/// The part of the public statement the AIR / Fiat–Shamir transcript binds.
///
/// [`PrivateNotePublicInputs`] is the whole statement consensus acts on.
/// Every field here is mixed into the Blake2s channel on both prove and verify
/// when a statement is bound, so rewriting any of them — including
/// `transparent_destination` — invalidates the proof.
///
/// `kind` and `boundary_asset` are bound together. The AIR keeps each note's
/// asset private so every asset's transfers share one anonymity set, which is
/// why a transfer names nothing. An unshield must name the asset — consensus
/// credits that specific ledger — and so the circuit proves the public name is
/// the private asset every note in the spend carries. Without that, an
/// unshield of one asset could be settled against another's transparent
/// balance while every other constraint held.
///
/// `transparent_destination` is a chain address id (same encoding class as
/// `boundary_asset`: lossless nine-limb `bytes_to_elements`, not the
/// digest-canonical ninth-limb restriction). Transfers must leave it all-zero;
/// unshields must name a non-zero payout address. Binding it closes the
/// mempool rewrite where an observer replaces `to_idcom` and keeps the same
/// proof.
///
/// Every remaining field is a digest or an amount in the canonical encoding
/// the AIR works in. Digests take their nine-element byte form, whose ninth
/// element is always zero because digest elements are canonical M31 values;
/// [`PrivateNoteStatement::from_bytes`] refuses anything else rather than
/// silently binding eight of nine elements. `boundary_asset` and
/// `transparent_destination` are not digests — they are arbitrary identifiers —
/// so they take the same lossless nine-element encoding without that
/// restriction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrivateNoteStatement {
    pub kind: SpendKind,
    /// The asset crossing the boundary, all-zero on a transfer. Bound to the
    /// spend's private asset only on an unshield.
    pub boundary_asset: [M31; ELEMENTS_PER_BYTES32],
    /// The anchor every input's Merkle path must climb to. One value for the
    /// spend, so binding it also forces the inputs to agree.
    pub note_root: [M31; ELEMENTS_PER_BYTES32],
    pub nullifiers: [[M31; ELEMENTS_PER_BYTES32]; PRIVATE_NOTE_INPUTS],
    pub output_commitments: [[M31; ELEMENTS_PER_BYTES32]; PRIVATE_NOTE_OUTPUTS],
    pub fee: [M31; ELEMENTS_PER_DOMAIN],
    pub public_amount: [M31; ELEMENTS_PER_DOMAIN],
    /// Transparent payout address on an unshield; all-zero on a transfer.
    pub transparent_destination: [M31; ELEMENTS_PER_BYTES32],
}

impl PrivateNoteStatement {
    /// Build a statement from the byte-shaped values consensus holds.
    ///
    /// This is the only constructor callers outside the circuit should use: it
    /// is where a value that is not a canonical digest is refused, rather than
    /// being accepted and then bound in part.
    pub fn from_bytes(
        kind: u8,
        boundary_asset: &[u8; 32],
        note_root: &[u8; 32],
        nullifiers: &[[u8; 32]; PRIVATE_NOTE_INPUTS],
        output_commitments: &[[u8; 32]; PRIVATE_NOTE_OUTPUTS],
        fee: u64,
        public_amount: u64,
        transparent_destination: &[u8; 32],
    ) -> Result<Self, ZkAceError> {
        let kind = SpendKind::from_u8(kind)?;
        // Every spend names the asset it moves, transfer and unshield alike.
        // A transfer used to be required to name none, on the reading that it
        // stays inside the pool; but the asset is a public field of the
        // operation either way, and leaving it out of the statement made it a
        // label the proof did not cover while consensus used it to pick whose
        // escrow paid the fee.
        if *boundary_asset == [0u8; 32] {
            return Err(ZkAceError::InvalidInput(
                "a private-note spend must name the asset it moves".into(),
            ));
        }
        let _ = kind;
        match kind {
            SpendKind::Transfer | SpendKind::Settlement | SpendKind::Issue
                if *transparent_destination != [0u8; 32] =>
            {
                return Err(ZkAceError::InvalidInput(
                    "a private-note transfer must omit transparent_destination".into(),
                ))
            }
            SpendKind::Settlement | SpendKind::Issue if public_amount != 0 => {
                return Err(ZkAceError::InvalidInput(
                    "an instrument spend must not release a public amount".into(),
                ))
            }
            SpendKind::Unshield if *transparent_destination == [0u8; 32] => {
                return Err(ZkAceError::InvalidInput(
                    "a private-note unshield must name transparent_destination".into(),
                ))
            }
            SpendKind::Transfer | SpendKind::Unshield | SpendKind::Settlement | SpendKind::Issue => {
            }
        }
        let digest =
            |label: &str, bytes: &[u8; 32]| -> Result<[M31; ELEMENTS_PER_BYTES32], ZkAceError> {
                let elements = bytes_to_elements(bytes);
                if elements[ELEMENTS_PER_BYTES32 - 1].0 != 0 {
                    return Err(ZkAceError::InvalidInput(format!(
                        "{label} is not a canonical Poseidon2 digest encoding"
                    )));
                }
                Ok(elements)
            };
        Ok(Self {
            kind,
            boundary_asset: bytes_to_elements(boundary_asset),
            note_root: digest("note_root", note_root)?,
            nullifiers: {
                let mut out = [[M31(0); ELEMENTS_PER_BYTES32]; PRIVATE_NOTE_INPUTS];
                for (slot, value) in nullifiers.iter().enumerate() {
                    out[slot] = digest(&format!("nullifier {slot}"), value)?;
                }
                out
            },
            output_commitments: {
                let mut out = [[M31(0); ELEMENTS_PER_BYTES32]; PRIVATE_NOTE_OUTPUTS];
                for (slot, value) in output_commitments.iter().enumerate() {
                    out[slot] = digest(&format!("output commitment {slot}"), value)?;
                }
                out
            },
            fee: u64_to_domain_elements(fee),
            public_amount: u64_to_domain_elements(public_amount),
            // Address id, like boundary_asset: lossless bytes, no digest pad.
            transparent_destination: bytes_to_elements(transparent_destination),
        })
    }
}
