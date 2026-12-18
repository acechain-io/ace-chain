//! Pack wallet-bound private-note proofs into consensus wire types.
//!
//! Wallets prove off-chain and receive opaque proof bytes plus the public
//! statement fields consensus will verify. This module maps those fields into
//! the [`PrivateNoteOp`] shapes validators execute.

use super::private_note::{
    EncryptedNote, NoteCommitment, Nullifier, PrivateAssetId, PrivateInput, PrivateNoteOp,
    PrivateNoteProof, PrivateNoteProofSystem, PrivateOutput, PrivateTransfer, SpendKind, Unshield,
    PRIVATE_NOTE_MAX_INPUTS, PRIVATE_NOTE_MAX_OUTPUTS,
};

/// A bound private-note spend as produced by the wallet prover.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoundPrivateNoteSpend {
    pub proof: Vec<u8>,
    /// The circuit the proof was made for; consensus admits only the one active
    /// at the block's slot.
    pub circuit_id: [u8; 32],
    pub output_delivery: Option<[u8; 32]>,
    pub kind: SpendKind,
    pub boundary_asset: [u8; 32],
    pub note_root: [u8; 32],
    pub nullifiers: [[u8; 32]; PRIVATE_NOTE_MAX_INPUTS],
    pub output_commitments: [[u8; 32]; PRIVATE_NOTE_MAX_OUTPUTS],
    pub fee: u64,
    pub public_amount: u64,
    /// Proven transparent destination for Unshield (zeros for Transfer).
    pub transparent_destination: [u8; 32],
}

/// One output slot's encrypted envelopes, keyed by its commitment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncryptedOutputDraft {
    pub commitment: [u8; 32],
    pub encrypted_notes: Vec<EncryptedNote>,
}

/// Build the consensus proof envelope from a bound spend.
pub fn private_note_proof_from_bound(bound: &BoundPrivateNoteSpend) -> PrivateNoteProof {
    PrivateNoteProof {
        system: PrivateNoteProofSystem::ZkAceCircleStark,
        circuit_id: bound.circuit_id,
        batch_id: None,
        proof: bound.proof.clone(),
    }
}

fn inputs_from_bound(bound: &BoundPrivateNoteSpend) -> Vec<PrivateInput> {
    bound
        .nullifiers
        .iter()
        .map(|nullifier| PrivateInput {
            nullifier: Nullifier(*nullifier),
            merkle_root: bound.note_root,
        })
        .collect()
}

fn outputs_from_drafts(
    bound: &BoundPrivateNoteSpend,
    encrypted_outputs: &[EncryptedOutputDraft],
) -> Result<Vec<PrivateOutput>, String> {
    if encrypted_outputs.len() != PRIVATE_NOTE_MAX_OUTPUTS {
        return Err(format!(
            "private-note spend requires exactly {PRIVATE_NOTE_MAX_OUTPUTS} encrypted outputs"
        ));
    }
    let mut outputs = Vec::with_capacity(PRIVATE_NOTE_MAX_OUTPUTS);
    for (slot, draft) in encrypted_outputs.iter().enumerate() {
        if draft.commitment != bound.output_commitments[slot] {
            return Err(format!(
                "encrypted output commitment at slot {slot} does not match the bound proof"
            ));
        }
        outputs.push(PrivateOutput {
            commitment: NoteCommitment(draft.commitment),
            encrypted_notes: draft.encrypted_notes.clone(),
        });
    }
    if let Some(digest) = bound.output_delivery {
        if super::private_note::output_delivery_digest(&outputs) != digest {
            return Err("output delivery differs from the proven statement".into());
        }
    }
    Ok(outputs)
}

fn pool_spend_from_bound(
    bound: &BoundPrivateNoteSpend,
    asset_id: PrivateAssetId,
    encrypted_outputs: &[EncryptedOutputDraft],
) -> Result<PrivateTransfer, String> {
    if bound.public_amount != 0 {
        return Err("a pool spend must not release a public amount".into());
    }
    if bound.transparent_destination != [0u8; 32] {
        return Err("a pool spend must omit transparent_destination".into());
    }
    Ok(PrivateTransfer {
        asset_id,
        inputs: inputs_from_bound(bound),
        outputs: outputs_from_drafts(bound, encrypted_outputs)?,
        fee: bound.fee,
        proof: private_note_proof_from_bound(bound),
        policy_pseudonym: [0u8; 32],
        attribute_gate: [0u8; 32],
        policy_epoch: 0,
        operation_class: 0,
        trusted_issuer_root: [0u8; 32],
    })
}

/// Pack a bound transfer proof into a consensus [`PrivateTransfer`].
pub fn private_transfer_from_bound(
    bound: &BoundPrivateNoteSpend,
    asset_id: PrivateAssetId,
    encrypted_outputs: &[EncryptedOutputDraft],
) -> Result<PrivateTransfer, String> {
    if bound.kind != SpendKind::Transfer {
        return Err("expected a transfer spend".into());
    }
    pool_spend_from_bound(bound, asset_id, encrypted_outputs)
}

/// Pack a bound unshield proof into a consensus [`Unshield`].
pub fn private_unshield_from_bound(
    bound: &BoundPrivateNoteSpend,
    asset_id: PrivateAssetId,
    encrypted_outputs: &[EncryptedOutputDraft],
    to_idcom: [u8; 32],
) -> Result<Unshield, String> {
    if bound.kind != SpendKind::Unshield {
        return Err("expected an unshield spend".into());
    }
    if bound.public_amount == 0 {
        return Err("an unshield must release a non-zero public amount".into());
    }
    if bound.boundary_asset != asset_id.0 {
        return Err("unshield boundary asset does not match the named asset".into());
    }
    if bound.transparent_destination == [0u8; 32] {
        return Err("unshield bound proof is missing transparent_destination".into());
    }
    if to_idcom != bound.transparent_destination {
        return Err(
            "unshield destination does not match the transparent_destination bound in the proof"
                .into(),
        );
    }
    Ok(Unshield {
        asset_id,
        inputs: inputs_from_bound(bound),
        outputs: outputs_from_drafts(bound, encrypted_outputs)?,
        to_idcom,
        public_amount: bound.public_amount,
        fee: bound.fee,
        proof: private_note_proof_from_bound(bound),
        policy_pseudonym: [0u8; 32],
        attribute_gate: [0u8; 32],
        policy_epoch: 0,
        operation_class: 0,
        trusted_issuer_root: [0u8; 32],
    })
}

/// Pack a bound spend into the appropriate [`PrivateNoteOp`].
///
/// `to_idcom` is required for unshield spends and must equal
/// `bound.transparent_destination`. Ignored for transfers.
pub fn pack_private_note_op(
    bound: &BoundPrivateNoteSpend,
    asset_id: PrivateAssetId,
    encrypted_outputs: Vec<EncryptedOutputDraft>,
    to_idcom: Option<[u8; 32]>,
) -> Result<PrivateNoteOp, String> {
    match bound.kind {
        SpendKind::Transfer => {
            if bound.boundary_asset != asset_id.0 && bound.boundary_asset != [0u8; 32] {
                // Transfer statements omit the asset on the public boundary; when
                // a non-zero boundary is present it must still match the pack asset.
                return Err("transfer boundary asset does not match the named asset".into());
            }
            Ok(PrivateNoteOp::Transfer(private_transfer_from_bound(
                bound,
                asset_id,
                &encrypted_outputs,
            )?))
        }
        SpendKind::Settlement => {
            Ok(PrivateNoteOp::Settlement(pool_spend_from_bound(
                bound,
                asset_id,
                &encrypted_outputs,
            )?))
        }
        SpendKind::Issue => Ok(PrivateNoteOp::Issue(pool_spend_from_bound(
            bound,
            asset_id,
            &encrypted_outputs,
        )?)),
        SpendKind::Unshield => {
            let destination = to_idcom.ok_or("unshield requires transparent destination")?;
            Ok(PrivateNoteOp::Unshield(private_unshield_from_bound(
                bound,
                asset_id,
                &encrypted_outputs,
                destination,
            )?))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::private_note::{
        PRIVATE_NOTE_FEE, PRIVATE_NOTE_VERSION, PRIVATE_NOTE_ZKACE_STARK_CIRCUIT_ID,
    };

    fn sample_bound(kind: SpendKind) -> BoundPrivateNoteSpend {
        BoundPrivateNoteSpend {
            proof: vec![1, 2, 3],
            circuit_id: PRIVATE_NOTE_ZKACE_STARK_CIRCUIT_ID,
            output_delivery: None,
            kind,
            boundary_asset: PrivateAssetId::NATIVE_ACE.0,
            note_root: [0x33; 32],
            nullifiers: [[0x11; 32], [0x12; 32]],
            output_commitments: [[0x21; 32], [0x22; 32]],
            fee: PRIVATE_NOTE_FEE,
            public_amount: if kind == SpendKind::Unshield { 500 } else { 0 },
            transparent_destination: if kind == SpendKind::Unshield {
                [0x44; 32]
            } else {
                [0u8; 32]
            },
        }
    }

    fn encrypted_outputs(bound: &BoundPrivateNoteSpend) -> Vec<EncryptedOutputDraft> {
        bound
            .output_commitments
            .iter()
            .map(|commitment| EncryptedOutputDraft {
                commitment: *commitment,
                encrypted_notes: vec![EncryptedNote {
                    recipient_hint: [0u8; 32],
                    envelope_version: PRIVATE_NOTE_VERSION,
                    envelope: vec![1],
                }],
            })
            .collect()
    }

    #[test]
    fn pack_transfer_matches_bound_statement_fields() {
        let bound = sample_bound(SpendKind::Transfer);
        let op = pack_private_note_op(
            &bound,
            PrivateAssetId::NATIVE_ACE,
            encrypted_outputs(&bound),
            None,
        )
        .expect("transfer packs");
        let transfer = match op {
            PrivateNoteOp::Transfer(transfer) => transfer,
            _ => panic!("expected transfer"),
        };
        assert_eq!(transfer.fee, bound.fee);
        assert_eq!(transfer.inputs.len(), PRIVATE_NOTE_MAX_INPUTS);
        assert_eq!(transfer.outputs.len(), PRIVATE_NOTE_MAX_OUTPUTS);
        assert_eq!(transfer.inputs[0].nullifier.0, bound.nullifiers[0]);
        assert_eq!(
            transfer.outputs[1].commitment.0,
            bound.output_commitments[1]
        );
        assert!(PrivateNoteOp::Transfer(transfer.clone())
            .validate_shape()
            .is_ok());
        let public = transfer.public_inputs(bound.note_root);
        assert_eq!(public.kind, SpendKind::Transfer);
        assert_eq!(public.nullifiers, bound.nullifiers);
        assert_eq!(public.output_commitments, bound.output_commitments);
    }

    #[test]
    fn pack_unshield_binds_destination_and_amount() {
        let bound = sample_bound(SpendKind::Unshield);
        let destination = bound.transparent_destination;
        let op = pack_private_note_op(
            &bound,
            PrivateAssetId::NATIVE_ACE,
            encrypted_outputs(&bound),
            Some(destination),
        )
        .expect("unshield packs");
        let unshield = match op {
            PrivateNoteOp::Unshield(unshield) => unshield,
            _ => panic!("expected unshield"),
        };
        assert_eq!(unshield.to_idcom, destination);
        assert_eq!(unshield.public_amount, bound.public_amount);
        assert!(PrivateNoteOp::Unshield(unshield.clone())
            .validate_shape()
            .is_ok());
        let public = unshield.public_inputs(bound.note_root);
        assert_eq!(public.transparent_destination, destination);
    }

    #[test]
    fn pack_unshield_rejects_destination_mismatch() {
        let bound = sample_bound(SpendKind::Unshield);
        let err = pack_private_note_op(
            &bound,
            PrivateAssetId::NATIVE_ACE,
            encrypted_outputs(&bound),
            Some([0xEE; 32]),
        )
        .expect_err("mismatched destination must fail");
        assert!(err.contains("transparent_destination"));
    }
}
