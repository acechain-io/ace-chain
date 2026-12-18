//! Canonical public private-note statement shared by wallet proving and node verification.
//!
//! Secret witness construction belongs to `ace-gf` and the circuit crate. This
//! protocol crate contains consensus-visible values only.

use crate::{MAX_INPUTS, MAX_OUTPUTS};

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[repr(u8)]
pub enum SpendKind {
    Transfer = 1,
    Unshield = 2,
    /// Spend an instrument note and a payment note. Output 0 is the updated
    /// instrument; output 1 is the payee. No change output.
    Settlement = 3,
    /// Create the first instrument note. Input 0 is a zero dummy, input 1 pays
    /// the fee exactly, output 0 is the instrument, output 1 is a zero dummy.
    Issue = 4,
}

/// All consensus-visible values bound by a private-note STARK.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PrivateNotePublicInputs {
    pub kind: SpendKind,
    /// Asset crossing the pool boundary.
    pub boundary_asset: [u8; 32],
    pub note_root: [u8; 32],
    /// Active slots first, followed by canonical zero padding.
    pub nullifiers: [[u8; 32]; MAX_INPUTS],
    /// Present for the v9 transcript. Legacy v8 historical statements omit it.
    pub output_delivery: Option<[u8; 32]>,
    pub output_commitments: [[u8; 32]; MAX_OUTPUTS],
    pub fee: u64,
    pub public_amount: u64,
    pub transparent_destination: [u8; 32],
    /// Per-identity policy pseudonym for the disclosure epoch.
    pub policy_pseudonym: [u8; 32],
    /// Commitment to disclosed VC attributes, never raw claims.
    pub attribute_gate: [u8; 32],
    pub policy_epoch: u64,
    pub operation_class: u32,
    pub trusted_issuer_root: [u8; 32],
}

fn active_prefix(slots: &[[u8; 32]]) -> Option<usize> {
    let active = slots.iter().take_while(|slot| **slot != [0u8; 32]).count();
    if slots[active..].iter().any(|slot| *slot != [0u8; 32]) {
        return None;
    }
    Some(active)
}

impl PrivateNotePublicInputs {
    pub fn input_count(&self) -> Option<usize> {
        active_prefix(&self.nullifiers)
    }

    pub fn output_count(&self) -> Option<usize> {
        active_prefix(&self.output_commitments)
    }

    pub fn policy_bound(&self) -> bool {
        self.policy_pseudonym != [0u8; 32]
            || self.attribute_gate != [0u8; 32]
            || self.policy_epoch != 0
            || self.operation_class != 0
            || self.trusted_issuer_root != [0u8; 32]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn public() -> PrivateNotePublicInputs {
        PrivateNotePublicInputs {
            kind: SpendKind::Transfer,
            boundary_asset: [1u8; 32],
            note_root: [2u8; 32],
            nullifiers: [[3u8; 32], [0u8; 32]],
            output_delivery: None,
            output_commitments: [[4u8; 32], [0u8; 32]],
            fee: 1,
            public_amount: 0,
            transparent_destination: [0u8; 32],
            policy_pseudonym: [0u8; 32],
            attribute_gate: [0u8; 32],
            policy_epoch: 0,
            operation_class: 0,
            trusted_issuer_root: [0u8; 32],
        }
    }

    #[test]
    fn counts_only_canonical_active_prefixes() {
        let mut statement = public();
        assert_eq!(statement.input_count(), Some(1));
        statement.nullifiers = [[0u8; 32], [3u8; 32]];
        assert_eq!(statement.input_count(), None);
    }

    #[test]
    fn detects_policy_binding() {
        let mut statement = public();
        assert!(!statement.policy_bound());
        statement.policy_epoch = 1;
        assert!(statement.policy_bound());
    }
}
