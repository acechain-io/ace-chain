//! Release acceptance for the private-note pool: a deposit is
//! shielded, transferred and redeemed to a transparent account using only the
//! wallet prover and the consensus STARK verifier, against the note tree the
//! chain itself builds. Run it with `--release` to exercise the release prover.

#![cfg(feature = "stark")]

use acegf::acegf_core::ACEGFCore;
use acegf::private_note_prover::{
    pack_private_note_op, prove_from_openings, CreatedNoteOpening, SpentNoteOpening,
};
use acegf::private_note_wallet::grant_for_mnemonic;
use ace_engine::private_note::{
    assert_pn_supply_consistent, execute_private_note_op, open_private_note_pool_for_test,
    pn_escrow_balance, private_note_authority_id, schedule_vk_rotation, set_v9_activation_slot,
    ZkAceStarkPrivateNoteProofVerifier,
};
use ace_model::account::{Account, AccountId};
use ace_model::state_tree::StateTree;
use ace_runtime::types::private_note::{
    compute_note_commitment, output_delivery_digest, EncryptedNote, NoteCommitment,
    PrivateAssetId, PrivateNoteOp, PrivateOutput, Shield, PRIVATE_NOTE_FEE,
    PRIVATE_NOTE_V11_CIRCUIT_ID, PRIVATE_NOTE_VERSION,
};
use zk_ace::stwo::private_note::SpendKind;

const ASSET: [u8; 32] = PrivateAssetId::NATIVE_ACE.0;
const SLOT: u64 = 10;

/// An owner's spending identity: a wallet's mnemonic and passphrase. The
/// note's owner commitment is derived from it inside ace-gf exactly as the
/// circuit derives it when the note is spent.
struct Owner {
    mnemonic: String,
    passphrase: &'static str,
    diversifier: [u8; 32],
}

impl Owner {
    fn new(passphrase: &'static str, diversifier: [u8; 32]) -> Self {
        let entity = ACEGFCore::generate_ace_internal(passphrase, None).expect("test wallet");
        Owner { mnemonic: entity.mnemonic.to_string(), passphrase, diversifier }
    }

    fn opening(&self, amount: u64, rho: [u8; 32], rseed: [u8; 32], position: u64) -> SpentNoteOpening {
        SpentNoteOpening {
            period: 1,
            diversifier: self.diversifier,
            asset_id: ASSET,
            amount,
            rho,
            rseed,
            position,
            siblings: vec![[0; 32]; 32],
        }
    }

    fn owner_commitment(&self) -> [u8; 32] {
        let grant = grant_for_mnemonic(&self.mnemonic, self.passphrase, 1, 1).expect("period grant");
        let viewing_key: [u8; 32] =
            hex::decode(&grant.viewing_key).expect("viewing key hex").try_into().expect("32 bytes");
        ace_private_note::owner_commitment(
            &ace_private_note::viewing::viewing_key_commitment(&viewing_key),
            &self.diversifier,
        )
    }
}

fn with_chain_path(state: &StateTree, mut opening: SpentNoteOpening, commitment: [u8; 32]) -> SpentNoteOpening {
    opening.position = state.private_note_commitment_position(&commitment).expect("note is in the tree");
    opening.siblings = state
        .private_note_merkle_path(opening.position)
        .expect("path")
        .into_iter()
        .map(|(sibling, _)| sibling)
        .collect();
    opening
}

fn delivered(commitment: [u8; 32], tag: u8) -> PrivateOutput {
    PrivateOutput {
        commitment: NoteCommitment(commitment),
        encrypted_notes: vec![EncryptedNote {
            recipient_hint: [tag; 32],
            envelope_version: PRIVATE_NOTE_VERSION,
            envelope: vec![tag],
        }],
    }
}

/// Prove a spend the way the wallet does: commitments first, then the delivery
/// envelopes they carry are bound into the proof.
fn prove_spend(
    owner: &Owner,
    kind: SpendKind,
    input: SpentNoteOpening,
    created: &[CreatedNoteOpening],
    public_amount: u64,
    destination: [u8; 32],
) -> PrivateNoteOp {
    let outputs: Vec<PrivateOutput> = created
        .iter()
        .enumerate()
        .map(|(slot, note)| {
            let commitment = compute_note_commitment(
                PrivateAssetId(note.asset_id), note.amount, note.owner_commitment, note.rho, note.rseed,
            );
            delivered(commitment.0, slot as u8 + 1)
        })
        .collect();
    let bound = prove_from_openings(
        &owner.mnemonic, owner.passphrase, kind, ASSET, &[input], created, PRIVATE_NOTE_FEE, public_amount, destination,
        Some(output_delivery_digest(&outputs)), PRIVATE_NOTE_V11_CIRCUIT_ID,
    )
    .expect("the wallet proves the spend");
    let to = (kind == SpendKind::Unshield).then_some(destination);
    let op = pack_private_note_op(&bound, ASSET, outputs, to).expect("packs");
    op.validate_shape().expect("shape");
    op
}

#[test]
fn shielded_ace_is_transferred_and_redeemed_with_wallet_proofs() {
    let alice_id = AccountId([0xA1; 32]);
    let bob_account = AccountId([0xB0; 32]);
    let alice = Owner::new("redeem-lifecycle-alice", [0x12; 32]);
    let bob = Owner::new("redeem-lifecycle-bob", [0x22; 32]);

    let mut state = StateTree::new();
    open_private_note_pool_for_test(&mut state, private_note_authority_id());
    set_v9_activation_slot(&mut state, 0).unwrap();
    schedule_vk_rotation(&mut state, PRIVATE_NOTE_V11_CIRCUIT_ID, 0).unwrap();
    state.insert(Account::with_balance(alice_id, 50_000_000));
    state.insert(Account::with_balance(bob_account, 0));
    let verifier = ZkAceStarkPrivateNoteProofVerifier;

    // Shield 10 ACE units into a note Alice can spend.
    let deposit = 10_000_000;
    let (rho, rseed) = ([0x31; 32], [0x32; 32]);
    let owner_commitment = alice.owner_commitment();
    let commitment =
        compute_note_commitment(PrivateAssetId::NATIVE_ACE, deposit, owner_commitment, rho, rseed).0;
    let shield = PrivateNoteOp::Shield(Shield {
        from_idcom: alice_id.0,
        asset_id: PrivateAssetId::NATIVE_ACE,
        public_amount: deposit,
        output: delivered(commitment, 9),
        owner_commitment,
        rho,
        rseed,
    });
    execute_private_note_op(&mut state, alice_id, [1; 32], shield, &verifier, SLOT).expect("shield");

    // Alice pays Bob 5,000,000 and keeps the change.
    let sent = 5_000_000;
    let change = deposit - PRIVATE_NOTE_FEE - sent;
    let created = [
        CreatedNoteOpening { asset_id: ASSET, amount: sent, owner_commitment: bob.owner_commitment(), rho: [0x41; 32], rseed: [0x42; 32] },
        CreatedNoteOpening { asset_id: ASSET, amount: change, owner_commitment, rho: [0x43; 32], rseed: [0x44; 32] },
    ];
    let input = with_chain_path(&state, alice.opening(deposit, rho, rseed, 0), commitment);
    let transfer = prove_spend(&alice, SpendKind::Transfer, input, &created, 0, [0; 32]);
    let PrivateNoteOp::Transfer(wire) = &transfer else { panic!("expected a transfer") };
    assert_eq!(wire.proof.circuit_id, PRIVATE_NOTE_V11_CIRCUIT_ID);
    let bob_note = wire.outputs[0].commitment.0;
    execute_private_note_op(&mut state, bob_account, [2; 32], transfer, &verifier, SLOT).expect("transfer");

    // Bob redeems 2,000,000 to his transparent account and keeps the rest private.
    // Like the wallet, the unused output slot is a zero-value note to a throwaway owner.
    let redeemed = 2_000_000;
    let throwaway = Owner::new("redeem-lifecycle-throwaway", [0x62; 32]);
    let created = [
        CreatedNoteOpening {
            asset_id: ASSET,
            amount: sent - PRIVATE_NOTE_FEE - redeemed,
            owner_commitment: bob.owner_commitment(),
            rho: [0x51; 32],
            rseed: [0x52; 32],
        },
        CreatedNoteOpening { asset_id: ASSET, amount: 0, owner_commitment: throwaway.owner_commitment(), rho: [0x53; 32], rseed: [0x54; 32] },
    ];
    let input = with_chain_path(&state, bob.opening(sent, [0x41; 32], [0x42; 32], 0), bob_note);
    let unshield = prove_spend(&bob, SpendKind::Unshield, input, &created, redeemed, bob_account.0);
    execute_private_note_op(&mut state, bob_account, [3; 32], unshield.clone(), &verifier, SLOT)
        .expect("unshield");

    assert_eq!(state.get(&bob_account).unwrap().balance, redeemed);
    assert_eq!(state.get(&alice_id).unwrap().balance, 50_000_000 - deposit);
    assert_eq!(
        pn_escrow_balance(&state, PrivateAssetId::NATIVE_ACE),
        deposit - 2 * PRIVATE_NOTE_FEE - redeemed
    );
    assert_pn_supply_consistent(&state, PrivateAssetId::NATIVE_ACE).expect("escrow matches supply");
    // The spent note cannot be redeemed twice.
    assert!(execute_private_note_op(&mut state, bob_account, [4; 32], unshield, &verifier, SLOT).is_err());
}
