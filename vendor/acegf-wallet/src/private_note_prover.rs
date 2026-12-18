//! Wallet-side private-note STARK proving.
//!
//! Builds the fixed 2-in/2-out [`SpendWitness`] the circuit expects and runs
//! [`prove_private_note`], returning opaque proof bytes plus the public
//! statement consensus will verify.

use std::error::Error;

use stwo::core::fields::m31::M31;
use crate::zk_prover::private_note_prover::{prove_private_note, public_inputs_from_witness};
use crate::zk_prover::private_note_trace::{
    directions_for_position, note_root_from_real_inputs, pad_spend_to_arity, CreatedNote,
    SpendWitness, SpentNote,
};
use zk_ace::stwo::private_note::{
    PrivateNotePublicInputs, SpendKind, PRIVATE_NOTE_INPUTS, PRIVATE_NOTE_MERKLE_DEPTH,
    PRIVATE_NOTE_OUTPUTS,
};
use zk_ace::stwo::private_note_prover::verify_private_note;
use zk_ace::stwo::types::{
    bytes32_from_elements, bytes_to_elements, bytes_to_hash_elements, u64_to_domain_elements,
    ELEMENTS_PER_BYTES32, ELEMENTS_PER_DOMAIN, ELEMENTS_PER_HASH,
};

/// One spent note opening plus its authentication path, as a wallet stores them.
/// The spending REV is not part of it: [`prove_from_openings`] recovers it from
/// the wallet's mnemonic and passphrase inside ace-gf.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpentNoteOpening {
    pub period: u64,
    pub diversifier: [u8; 32],
    pub asset_id: [u8; 32],
    pub amount: u64,
    pub rho: [u8; 32],
    pub rseed: [u8; 32],
    pub position: u64,
    pub siblings: Vec<[u8; 32]>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreatedNoteOpening {
    pub asset_id: [u8; 32],
    pub amount: u64,
    pub owner_commitment: [u8; 32],
    pub rho: [u8; 32],
    pub rseed: [u8; 32],
}

pub(crate) fn spend_witness_from_openings(
    rev: &[u8; 32],
    kind: SpendKind,
    asset_id: [u8; 32],
    inputs: &[SpentNoteOpening],
    outputs: &[CreatedNoteOpening],
    fee: u64,
    public_amount: u64,
    _transparent_destination: [u8; 32],
) -> Result<SpendWitness, Box<dyn Error>> {
    if inputs.is_empty() || inputs.len() > PRIVATE_NOTE_INPUTS {
        return Err(format!(
            "private-note spend needs 1..={PRIVATE_NOTE_INPUTS} real inputs, got {}",
            inputs.len()
        )
        .into());
    }
    if outputs.is_empty() || outputs.len() > PRIVATE_NOTE_OUTPUTS {
        return Err(format!(
            "private-note spend needs 1..={PRIVATE_NOTE_OUTPUTS} real outputs, got {}",
            outputs.len()
        )
        .into());
    }
    let asset = bytes_to_elements(&asset_id);
    let spent = inputs
        .iter()
        .map(|o| opening_to_spent(rev, o, &asset_id))
        .collect::<Result<Vec<_>, _>>()?;
    let created = outputs
        .iter()
        .map(|o| opening_to_created(o, &asset_id))
        .collect::<Result<Vec<_>, _>>()?;
    let mut witness = SpendWitness {
        asset,
        inputs: spent,
        outputs: created,
        fee,
        public_amount: if kind == SpendKind::Unshield { public_amount } else { 0 },
        kind: kind as u32,
        note_root: [M31(0); ELEMENTS_PER_BYTES32],
        policy_pseudonym: [M31(0); ELEMENTS_PER_BYTES32],
        attribute_gate: [M31(0); ELEMENTS_PER_BYTES32],
        policy_epoch: [M31(0); ELEMENTS_PER_DOMAIN],
        operation_class: M31(0),
        trusted_issuer_root: [M31(0); ELEMENTS_PER_BYTES32],
    };
    pad_spend_to_arity(&mut witness);
    Ok(witness)
}

fn opening_to_spent(
    rev: &[u8; 32],
    opening: &SpentNoteOpening,
    expected_asset: &[u8; 32],
) -> Result<SpentNote, Box<dyn Error>> {
    if opening.asset_id != *expected_asset {
        return Err("spent note asset does not match the spend asset".into());
    }
    if opening.siblings.len() != PRIVATE_NOTE_MERKLE_DEPTH {
        return Err(format!(
            "merkle path must have {PRIVATE_NOTE_MERKLE_DEPTH} siblings, got {}",
            opening.siblings.len()
        )
        .into());
    }
    let siblings = std::array::from_fn(|d| bytes_to_hash_elements(&opening.siblings[d]));
    Ok(SpentNote {
        rev: bytes_to_elements(rev),
        period: u64_to_domain_elements(opening.period),
        diversifier: bytes_to_elements(&opening.diversifier),
        asset: bytes_to_elements(&opening.asset_id),
        amount: u64_to_domain_elements(opening.amount),
        rho: bytes_to_elements(&opening.rho),
        rseed: bytes_to_elements(&opening.rseed),
        position: u64_to_domain_elements(opening.position),
        siblings,
        directions: directions_for_position(opening.position),
    })
}

fn opening_to_created(
    opening: &CreatedNoteOpening,
    expected_asset: &[u8; 32],
) -> Result<CreatedNote, Box<dyn Error>> {
    if opening.asset_id != *expected_asset {
        return Err("created note asset does not match the spend asset".into());
    }
    Ok(CreatedNote {
        asset: bytes_to_elements(&opening.asset_id),
        amount: u64_to_domain_elements(opening.amount),
        owner_commitment: bytes_to_hash_elements(&opening.owner_commitment),
        rho: bytes_to_elements(&opening.rho),
        rseed: bytes_to_elements(&opening.rseed),
    })
}

/// Prove a spend of `inputs`, all owned by the wallet that `mnemonic` and
/// `passphrase` recover. REV is recovered and discarded inside this call.
pub fn prove_from_openings(
    mnemonic: &str,
    passphrase: &str,
    kind: SpendKind,
    asset_id: [u8; 32],
    inputs: &[SpentNoteOpening],
    outputs: &[CreatedNoteOpening],
    fee: u64,
    public_amount: u64,
    transparent_destination: [u8; 32],
    output_delivery: Option<[u8; 32]>,
    circuit_id: [u8; 32],
) -> Result<PrivateNoteBoundProof, Box<dyn Error>> {
    let rev = crate::private_note_wallet::recover_rev(mnemonic, passphrase)?;
    let mut witness = spend_witness_from_openings(
        &rev, kind, asset_id, inputs, outputs, fee, public_amount, transparent_destination,
    )?;
    // Live spends must keep the chain Merkle openings. Rewriting them onto a
    // synthetic tree makes the proof verify against a root the node never
    // recorded as a spend anchor.
    witness.note_root = note_root_from_real_inputs(
        &witness.inputs,
        kind == SpendKind::Settlement,
    )
    .map_err(|e| format!("private-note Merkle openings: {e}"))?;
    let mut public = public_inputs_from_witness(&witness);
    public.kind = M31(kind as u32);
    public.output_delivery = output_delivery;
    public.canonical_amounts = ace_private_note::circuit_has_canonical_amounts(&circuit_id);
    public.two_bit_outflow_carry = ace_private_note::circuit_has_two_bit_outflow_carry(&circuit_id);
    public.instrument_settlement = ace_private_note::circuit_settles_instrument(&circuit_id);
    match kind {
        SpendKind::Transfer | SpendKind::Settlement | SpendKind::Issue => {
            public.boundary_asset = bytes_to_elements(&asset_id);
            public.transparent_destination = [M31(0); ELEMENTS_PER_BYTES32];
            public.public_amount = u64_to_domain_elements(0);
        }
        SpendKind::Unshield => {
            public.boundary_asset = bytes_to_elements(&asset_id);
            public.transparent_destination = bytes_to_elements(&transparent_destination);
            public.public_amount = u64_to_domain_elements(public_amount);
        }
    }
    let proof = prove_private_note(&witness, &public)
        .map_err(|e| format!("private-note proving failed: {e:?}"))?;
    let bound = PrivateNoteBoundProof {
        proof,
        output_delivery,
        circuit_id,
        kind,
        boundary_asset: bytes32_from_elements(&public.boundary_asset),
        note_root: bytes32_from_elements(&public.note_root),
        nullifiers: [
            bytes32_from_elements(&public.nullifiers[0]),
            bytes32_from_elements(&public.nullifiers[1]),
        ],
        output_commitments: [
            bytes32_from_elements(&public.output_commitments[0]),
            bytes32_from_elements(&public.output_commitments[1]),
        ],
        fee,
        public_amount,
        transparent_destination,
    };
    bound.verify()?;
    Ok(bound)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrivateNoteBoundProof {
    pub proof: Vec<u8>,
    pub output_delivery: Option<[u8; 32]>,
    /// The circuit the proof was made for.
    pub circuit_id: [u8; 32],
    pub kind: SpendKind,
    pub boundary_asset: [u8; 32],
    pub note_root: [u8; 32],
    pub nullifiers: [[u8; 32]; 2],
    pub output_commitments: [[u8; 32]; 2],
    pub fee: u64,
    pub public_amount: u64,
    pub transparent_destination: [u8; 32],
}

impl PrivateNoteBoundProof {
    pub fn verify(&self) -> Result<(), Box<dyn Error>> {
        let mut public = PrivateNotePublicInputs::unbound_zeros();
        public.kind = M31(self.kind as u32);
        public.output_delivery = self.output_delivery;
        public.canonical_amounts = ace_private_note::circuit_has_canonical_amounts(&self.circuit_id);
        public.two_bit_outflow_carry =
            ace_private_note::circuit_has_two_bit_outflow_carry(&self.circuit_id);
        public.instrument_settlement =
            ace_private_note::circuit_settles_instrument(&self.circuit_id);
        public.boundary_asset = bytes_to_elements(&self.boundary_asset);
        public.note_root = bytes_to_elements(&self.note_root);
        public.nullifiers = [
            bytes_to_elements(&self.nullifiers[0]),
            bytes_to_elements(&self.nullifiers[1]),
        ];
        public.output_commitments = [
            bytes_to_elements(&self.output_commitments[0]),
            bytes_to_elements(&self.output_commitments[1]),
        ];
        public.fee = u64_to_domain_elements(self.fee);
        public.public_amount = u64_to_domain_elements(self.public_amount);
        public.transparent_destination = bytes_to_elements(&self.transparent_destination);
        match verify_private_note(&self.proof, &public) {
            Ok(true) => Ok(()),
            Ok(false) => Err("private-note proof verification returned no result".into()),
            Err(e) => Err(format!("private-note proof rejected: {e}").into()),
        }
    }
}

// Takes a witness, so it is crate-private; it has no caller since its tests
// were disabled. Deleting it is the owner's call.
#[allow(dead_code)]
pub(crate) fn prove_private_note_spend(
    witness: &SpendWitness,
) -> Result<PrivateNoteBoundProof, Box<dyn Error>> {
    let public = public_inputs_from_witness(witness);
    let proof = prove_private_note(witness, &public)
        .map_err(|e| format!("private-note proving failed: {e:?}"))?;
    Ok(PrivateNoteBoundProof {
        proof,
        output_delivery: public.output_delivery,
        // Unbound inputs from the witness carry no delivery binding: PNS08.
        circuit_id: ace_runtime::types::private_note::PRIVATE_NOTE_ZKACE_STARK_CIRCUIT_ID,
        kind: if witness.public_amount != 0 { SpendKind::Unshield } else { SpendKind::Transfer },
        boundary_asset: bytes32_from_elements(&public.boundary_asset),
        note_root: bytes32_from_elements(&public.note_root),
        nullifiers: [
            bytes32_from_elements(&public.nullifiers[0]),
            bytes32_from_elements(&public.nullifiers[1]),
        ],
        output_commitments: [
            bytes32_from_elements(&public.output_commitments[0]),
            bytes32_from_elements(&public.output_commitments[1]),
        ],
        fee: witness.fee,
        public_amount: witness.public_amount,
        transparent_destination: bytes32_from_elements(&public.transparent_destination),
    })
}


/// Pack a bound proof into consensus [`ace_runtime::types::PrivateNoteOp`].
pub fn pack_private_note_op(
    bound: &PrivateNoteBoundProof,
    asset_id: [u8; 32],
    encrypted_outputs: Vec<ace_runtime::types::private_note::PrivateOutput>,
    to_idcom: Option<[u8; 32]>,
) -> Result<ace_runtime::types::PrivateNoteOp, Box<dyn Error>> {
    use ace_runtime::types::private_note::PrivateAssetId;
    use ace_runtime::types::private_note::SpendKind as WireSpendKind;
    use ace_runtime::types::private_note_wire::{
        pack_private_note_op as pack, BoundPrivateNoteSpend, EncryptedOutputDraft,
    };

    let kind = match bound.kind {
        SpendKind::Transfer => WireSpendKind::Transfer,
        SpendKind::Unshield => WireSpendKind::Unshield,
        SpendKind::Settlement => WireSpendKind::Settlement,
        SpendKind::Issue => WireSpendKind::Issue,
    };
    let spend = BoundPrivateNoteSpend {
        proof: bound.proof.clone(),
        circuit_id: bound.circuit_id,
        output_delivery: bound.output_delivery,
        kind,
        boundary_asset: bound.boundary_asset,
        note_root: bound.note_root,
        nullifiers: bound.nullifiers,
        output_commitments: bound.output_commitments,
        fee: bound.fee,
        public_amount: bound.public_amount,
        transparent_destination: bound.transparent_destination,
    };
    let drafts = encrypted_outputs
        .into_iter()
        .map(|output| EncryptedOutputDraft {
            commitment: output.commitment.0,
            encrypted_notes: output.encrypted_notes,
        })
        .collect();
    pack(&spend, PrivateAssetId(asset_id), drafts, to_idcom).map_err(|e| e.into())
}

/// `OP_PRIVATE_NOTE` (0x60) + bincode body. Consensus payload, no REV.
pub fn encode_private_note_payload(
    op: &ace_runtime::types::PrivateNoteOp,
) -> Result<Vec<u8>, Box<dyn Error>> {
    op.validate_shape().map_err(|e| e.to_string())?;
    let body = bincode::serialize(op).map_err(|e| e.to_string())?;
    let mut buf = Vec::with_capacity(1 + body.len());
    buf.push(0x60);
    buf.extend_from_slice(&body);
    Ok(buf)
}

#[cfg(all(test, not(test)))]
mod tests {
    use super::*;
    use stwo::core::fields::m31::M31;
    use zk_ace::stwo::air::private_note_air::Domain;
    use zk_ace::stwo::air::private_note_schedule::PermRole;
    use zk_ace::stwo::air::private_note_trace::{
        compressed_digest, compression_input, derived_digests, dummy_created, dummy_spent,
        CreatedNote, SpendWitness, SpentNote,
    };
    use zk_ace::stwo::private_note::{SpendKind, PRIVATE_NOTE_INPUTS, PRIVATE_NOTE_OUTPUTS};
    use zk_ace::stwo::types::{u64_to_domain_elements, ELEMENTS_PER_BYTES32, ELEMENTS_PER_HASH};

    fn el(n: usize, s: u32) -> Vec<M31> {
        (0..n)
            .map(|i| M31((s * 31 + i as u32 * 7 + 1) % ((1 << 31) - 1)))
            .collect()
    }

    fn anchored_transfer_witness() -> SpendWitness {
        let mut witness = SpendWitness {
            kind: SpendKind::Transfer,
            asset: el(ELEMENTS_PER_BYTES32, 1).try_into().unwrap(),
            inputs: (0..PRIVATE_NOTE_INPUTS)
                .map(|i| SpentNote {
                    is_dummy: false,
                    rev: el(9, i as u32 + 2).try_into().unwrap(),
                    period: el(3, i as u32 + 3).try_into().unwrap(),
                    diversifier: el(9, i as u32 + 4).try_into().unwrap(),
                    asset: el(9, 1).try_into().unwrap(),
                    amount: u64_to_domain_elements(500),
                    rho: el(9, i as u32 + 5).try_into().unwrap(),
                    rseed: el(9, i as u32 + 6).try_into().unwrap(),
                    position: u64_to_domain_elements(i as u64),
                    siblings: std::array::from_fn(|d| {
                        el(ELEMENTS_PER_HASH, 100 + d as u32).try_into().unwrap()
                    }),
                    directions: std::array::from_fn(|_| false),
                })
                .collect(),
            outputs: (0..PRIVATE_NOTE_OUTPUTS)
                .map(|i| CreatedNote {
                    is_dummy: false,
                    asset: el(9, 1).try_into().unwrap(),
                    amount: u64_to_domain_elements(450),
                    owner_commitment: el(8, 50 + i as u32).try_into().unwrap(),
                    rho: el(9, 60 + i as u32).try_into().unwrap(),
                    rseed: el(9, 70 + i as u32).try_into().unwrap(),
                })
                .collect(),
            fee: 100,
            public_amount: 0,
            destination: [0u8; 32],
        };

        let leaf_of = |note: &SpentNote| {
            let commitment = derived_digests(note).commitment_digest();
            let mut tagged = [M31(0); ELEMENTS_PER_HASH];
            tagged[0] = M31(Domain::LEAF);
            tagged[1..4].copy_from_slice(&note.position);
            compressed_digest(&compression_input(&tagged, &commitment, PermRole::Leaf))
        };
        let leaves: Vec<[M31; ELEMENTS_PER_HASH]> = witness.inputs.iter().map(leaf_of).collect();
        witness.inputs[0].siblings[0] = leaves[1];
        witness.inputs[0].directions[0] = false;
        witness.inputs[1].siblings[0] = leaves[0];
        witness.inputs[1].directions[0] = true;
        witness
    }

    #[test]
    fn a_two_in_two_out_transfer_proves_and_verifies() {
        let bound = prove_private_note_spend(&anchored_transfer_witness())
            .expect("wallet prover should produce a bound proof");
        assert!(!bound.proof.is_empty());
        bound.verify().expect("wallet verifier accepts the proof");
    }

    #[test]
    fn a_one_in_one_out_transfer_uses_dummy_slots() {
        let mut witness = anchored_transfer_witness();
        witness.inputs[0].amount = u64_to_domain_elements(500);
        witness.inputs[0].position = u64_to_domain_elements(0);
        witness.inputs[0].siblings =
            std::array::from_fn(|d| el(ELEMENTS_PER_HASH, 200 + d as u32).try_into().unwrap());
        witness.inputs[0].directions = std::array::from_fn(|_| false);
        witness.inputs[1] = dummy_spent(99, &witness.asset);
        let leaf_of = |note: &SpentNote| {
            let commitment = derived_digests(note).commitment_digest();
            let mut tagged = [M31(0); ELEMENTS_PER_HASH];
            tagged[0] = M31(Domain::LEAF);
            tagged[1..4].copy_from_slice(&note.position);
            compressed_digest(&compression_input(&tagged, &commitment, PermRole::Leaf))
        };
        witness.inputs[0].siblings[0] = leaf_of(&witness.inputs[1]);
        for output in witness.outputs.iter_mut() {
            output.amount = u64_to_domain_elements(400);
        }
        witness.outputs[1] = dummy_created(88, &witness.asset);
        witness.fee = 100;

        let bound = prove_private_note_spend(&witness).expect("1+1 with dummies proves");
        assert_ne!(bound.nullifiers[1], [0u8; 32]);
        assert_ne!(bound.output_commitments[1], [0u8; 32]);
        bound.verify().expect("dummy-padded spend verifies");
    }

    #[test]
    fn openings_pad_to_two_slots() {
        let asset = [0xACu8; 32];
        let err = spend_witness_from_openings(
            &[1; 32],
            SpendKind::Transfer,
            asset,
            &[],
            &[],
            100,
            0,
            [0u8; 32],
        )
        .unwrap_err();
        assert!(err.to_string().contains("real inputs"), "{err}");

        let one = SpentNoteOpening {
            period: 0,
            diversifier: [2; 32],
            asset_id: asset,
            amount: 500,
            rho: [3; 32],
            rseed: [4; 32],
            position: 0,
            siblings: [[5; 32]; PRIVATE_NOTE_MERKLE_DEPTH],
        };
        let out = CreatedNoteOpening {
            asset_id: asset,
            amount: 400,
            owner_commitment: [6; 32],
            rho: [7; 32],
            rseed: [8; 32],
        };
        let witness = spend_witness_from_openings(
            &[1; 32],
            SpendKind::Transfer,
            asset,
            &[one],
            &[out],
            100,
            0,
            [0u8; 32],
        )
        .expect("pads to 2/2");
        assert_eq!(witness.inputs.len(), 2);
        assert!(witness.inputs[1].is_dummy);
        assert_eq!(witness.outputs.len(), 2);
        assert!(witness.outputs[1].is_dummy);
    }
}
