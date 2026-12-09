//! A wallet-made PNS10 proof reaches consensus under the PNS10 id and is
//! admitted from the scheduled rotation slot.

#![cfg(feature = "stark")]

use acegf::acegf_core::ACEGFCore;
use acegf::private_note_prover::{
    pack_private_note_op, prove_from_openings, CreatedNoteOpening, SpentNoteOpening,
};
use ace_engine::private_note::{
    check_private_note_circuit, schedule_vk_rotation, set_v9_activation_slot,
    PrivateNoteProofVerifier, ZkAceStarkPrivateNoteProofVerifier,
};
use ace_model::state_tree::StateTree;
use ace_runtime::types::private_note::{
    compute_note_commitment, output_delivery_digest, EncryptedNote, PrivateAssetId, PrivateNoteOp,
    PrivateOutput, PRIVATE_NOTE_FEE, PRIVATE_NOTE_V10_CIRCUIT_ID, PRIVATE_NOTE_V9_CIRCUIT_ID,
    PRIVATE_NOTE_VERSION,
};
use zk_ace::stwo::private_note::SpendKind;

#[test]
fn wallet_v10_proof_is_packed_as_v10_and_admitted_after_the_rotation() {
    let asset = PrivateAssetId::NATIVE_ACE.0;
    let passphrase = "private-note-v10-wallet";
    let mnemonic = ACEGFCore::generate_ace_internal(passphrase, None)
        .expect("test wallet")
        .mnemonic
        .to_string();
    let input = SpentNoteOpening {
        period: 1,
        diversifier: [4; 32],
        asset_id: asset,
        amount: 1_000_000,
        rho: [5; 32],
        rseed: [6; 32],
        position: 7,
        siblings: vec![[1; 32]; 32],
    };
    let output = |amount: u64, tag: u8| CreatedNoteOpening {
        asset_id: asset,
        amount,
        owner_commitment: [tag; 32],
        rho: [tag + 1; 32],
        rseed: [tag + 2; 32],
    };
    let created = [output(500_000, 8), output(1_000_000 - PRIVATE_NOTE_FEE - 500_000, 11)];

    // Both output slots are real, so their commitments are fixed by the
    // openings and the envelopes can be bound before proving, as the wallet does.
    let outputs: Vec<PrivateOutput> = created
        .iter()
        .map(|note| PrivateOutput {
            commitment: compute_note_commitment(
                PrivateAssetId(note.asset_id), note.amount, note.owner_commitment, note.rho, note.rseed,
            ),
            encrypted_notes: vec![EncryptedNote {
                recipient_hint: [0; 32],
                envelope_version: PRIVATE_NOTE_VERSION,
                envelope: vec![1],
            }],
        })
        .collect();

    let bound = prove_from_openings(
        &mnemonic, passphrase, SpendKind::Transfer, asset, &[input], &created,
        PRIVATE_NOTE_FEE, 0, [0; 32], Some(output_delivery_digest(&outputs)), PRIVATE_NOTE_V10_CIRCUIT_ID,
    )
    .expect("PNS10 proof");
    let op = pack_private_note_op(&bound, asset, outputs, None).expect("packs");
    let PrivateNoteOp::Transfer(transfer) = &op else { panic!("expected a transfer") };
    assert_eq!(transfer.proof.circuit_id, PRIVATE_NOTE_V10_CIRCUIT_ID);
    op.validate_shape().expect("shape");

    let mut state = StateTree::new();
    set_v9_activation_slot(&mut state, 0).unwrap();
    schedule_vk_rotation(&mut state, PRIVATE_NOTE_V10_CIRCUIT_ID, 50).unwrap();
    assert!(check_private_note_circuit(&state, &op, 49).is_err());
    check_private_note_circuit(&state, &op, 50).expect("admitted from the rotation slot");

    let public = transfer.public_inputs(bound.note_root);
    ZkAceStarkPrivateNoteProofVerifier
        .verify_private_note(&public, &transfer.proof)
        .expect("PNS10 proof verifies");
    // The same bytes under the v9 id are a different circuit and do not verify.
    let mut as_v9 = transfer.proof.clone();
    as_v9.circuit_id = PRIVATE_NOTE_V9_CIRCUIT_ID;
    assert!(ZkAceStarkPrivateNoteProofVerifier
        .verify_private_note(&public, &as_v9)
        .is_err());
}
