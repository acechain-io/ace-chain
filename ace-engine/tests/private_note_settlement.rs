//! Issue an instrument note and settle it with a private payment.
//!
//! Run with `--features stark --release`. Issue, settlement and a plain
//! transfer are transactions: opcode `0x60`, an anonymous sender, and the
//! block's batch verifier. The instrument's document commitment stays in the
//! opening. The chain sees the successor commitment and the nullifier of the
//! spent instrument, and refuses that nullifier a second time. A note whose
//! amount records a refund due cannot be settled again.

#![cfg(feature = "stark")]

use acegf::acegf_core::ACEGFCore;
use acegf::private_note_prover::{
    pack_private_note_op, prove_from_openings, CreatedNoteOpening, SpentNoteOpening,
};
use acegf::private_note_wallet::grant_for_mnemonic;
use ace_engine::executor::{
    execute_private_note_block_with_verifier, ExecutionPolicy, TransactionOp, ANONYMOUS_SPENDER,
};
use ace_engine::private_note::{
    assert_pn_supply_consistent, execute_private_note_op, open_private_note_pool_for_test,
    schedule_vk_rotation, set_v9_activation_slot, ZkAceStarkPrivateNoteProofVerifier,
};
use ace_model::account::{Account, AccountId};
use ace_model::state_tree::StateTree;
use ace_private_note::{instrument_note_commitment, settle_instrument};
use ace_runtime::crypto::TaggedSignature;
use ace_runtime::types::attestation::{Attestation, Domain};
use ace_runtime::types::private_note::{
    compute_note_commitment, output_delivery_digest, EncryptedNote, NoteCommitment,
    PrivateAssetId, PrivateNoteOp, PrivateOutput, Shield, PRIVATE_NOTE_FEE,
    PRIVATE_NOTE_V12_CIRCUIT_ID, PRIVATE_NOTE_VERSION,
};
use ace_runtime::types::transaction::Transaction;
use sha2::{Digest, Sha256};
use zk_ace::stwo::private_note::SpendKind;

const ASSET: [u8; 32] = PrivateAssetId::NATIVE_ACE.0;
const SLOT: u64 = 10;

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

    fn opening(&self, amount: u64, rho: [u8; 32], rseed: [u8; 32]) -> SpentNoteOpening {
        SpentNoteOpening {
            period: 1,
            diversifier: self.diversifier,
            asset_id: ASSET,
            amount,
            rho,
            rseed,
            position: 0,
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

fn shield(
    state: &mut StateTree,
    from: AccountId,
    amount: u64,
    owner: [u8; 32],
    rho: [u8; 32],
    rseed: [u8; 32],
    tx: u8,
) -> [u8; 32] {
    let commitment = compute_note_commitment(PrivateAssetId::NATIVE_ACE, amount, owner, rho, rseed).0;
    let op = PrivateNoteOp::Shield(Shield {
        from_idcom: from.0,
        asset_id: PrivateAssetId::NATIVE_ACE,
        public_amount: amount,
        output: delivered(commitment, 9),
        owner_commitment: owner,
        rho,
        rseed,
    });
    execute_private_note_op(state, from, [tx; 32], op, &ZkAceStarkPrivateNoteProofVerifier, SLOT)
        .expect("shield");
    commitment
}

/// `instrument` selects which outputs are instrument notes (slot 0 only, for
/// issue and settlement).
fn prove(
    owner: &Owner,
    kind: SpendKind,
    inputs: &[SpentNoteOpening],
    created: &[CreatedNoteOpening],
    instrument_output0: bool,
) -> PrivateNoteOp {
    let outputs: Vec<PrivateOutput> = created
        .iter()
        .enumerate()
        .map(|(slot, note)| {
            let commitment = if instrument_output0 && slot == 0 {
                instrument_note_commitment(note.asset_id, note.amount, note.owner_commitment, note.rho, note.rseed)
            } else {
                compute_note_commitment(
                    PrivateAssetId(note.asset_id),
                    note.amount,
                    note.owner_commitment,
                    note.rho,
                    note.rseed,
                )
                .0
            };
            delivered(commitment, slot as u8 + 1)
        })
        .collect();
    let bound = prove_from_openings(
        &owner.mnemonic,
        owner.passphrase,
        kind,
        ASSET,
        inputs,
        created,
        PRIVATE_NOTE_FEE,
        0,
        [0; 32],
        Some(output_delivery_digest(&outputs)),
        PRIVATE_NOTE_V12_CIRCUIT_ID,
    )
    .expect("the wallet proves the spend");
    let op = pack_private_note_op(&bound, ASSET, outputs, None).expect("packs");
    op.validate_shape().expect("shape");
    op
}

fn created(amount: u64, owner: [u8; 32], rho: [u8; 32], rseed: [u8; 32]) -> CreatedNoteOpening {
    CreatedNoteOpening { asset_id: ASSET, amount, owner_commitment: owner, rho, rseed }
}

/// `tag` is mixed into the transaction hash and not into the proof, so the
/// same spend can be submitted twice and the second one dies on its nullifier.
fn spend_tx(op: PrivateNoteOp, tag: u8, sender: [u8; 32]) -> Transaction {
    let payload = TransactionOp::PrivateNote { op }.encode();
    let mut obj_hash = [0u8; 32];
    obj_hash.copy_from_slice(&Sha256::digest(&payload));
    Transaction::new(
        payload,
        Attestation {
            obj_hash,
            idcom: sender,
            domain: Domain::new(1, 0),
            context_tag: [tag; 16],
            credential: TaggedSignature::ed25519([tag; 64]),
        },
    )
}

fn apply_anonymous(state: &mut StateTree, op: PrivateNoteOp, tag: u8) -> Result<(), String> {
    let receipts = execute_private_note_block_with_verifier(
        state,
        &[spend_tx(op, tag, ANONYMOUS_SPENDER)],
        &ExecutionPolicy::default(),
        &ZkAceStarkPrivateNoteProofVerifier,
        SLOT,
    );
    match receipts.first() {
        Some(receipt) if receipt.success => Ok(()),
        Some(receipt) => Err(receipt.error.clone().unwrap_or_else(|| "spend failed".into())),
        None => Err("block produced no receipt".into()),
    }
}

#[test]
fn an_instrument_is_issued_then_settled_without_change() {
    let alice_id = AccountId([0xA1; 32]);
    let alice = Owner::new("instrument-alice", [0x12; 32]);
    let throwaway = Owner::new("instrument-throwaway", [0x62; 32]);
    let mut state = StateTree::new();
    open_private_note_pool_for_test(&mut state, ace_engine::private_note::private_note_authority_id());
    set_v9_activation_slot(&mut state, 0).unwrap();
    schedule_vk_rotation(&mut state, PRIVATE_NOTE_V12_CIRCUIT_ID, 0).unwrap();
    state.insert(Account::with_balance(alice_id, 50_000_000));
    let verifier = ZkAceStarkPrivateNoteProofVerifier;
    let owner = alice.owner_commitment();

    // Underpay: face 1_000_000, payee receives 800_000, remaining claim 200_000.
    let fee_note = shield(&mut state, alice_id, PRIVATE_NOTE_FEE, owner, [0x31; 32], [0x32; 32], 1);
    let payment = shield(&mut state, alice_id, 1_000_000, owner, [0x33; 32], [0x34; 32], 7);
    let document = [0x21; 32];
    let face = 1_000_000u64;
    let issued = created(face, owner, document, [0x41; 32]);
    let zero = created(0, throwaway.owner_commitment(), [0x43; 32], [0x44; 32]);
    let dummy = alice.opening(0, [0x51; 32], [0x52; 32]);
    let fee_opening = with_chain_path(&state, alice.opening(PRIVATE_NOTE_FEE, [0x31; 32], [0x32; 32]), fee_note);
    let issue = prove(&alice, SpendKind::Issue, &[dummy, fee_opening], &[issued.clone(), zero], true);
    let PrivateNoteOp::Issue(wire) = &issue else { panic!("expected an issue") };
    assert_eq!(wire.proof.circuit_id, PRIVATE_NOTE_V12_CIRCUIT_ID);
    assert_eq!(wire.outputs[0].commitment.0, instrument_note_commitment(ASSET, face, owner, document, [0x41; 32]));
    let instrument = wire.outputs[0].commitment.0;
    let named = execute_private_note_block_with_verifier(
        &mut state,
        &[spend_tx(issue.clone(), 2, alice_id.0)],
        &ExecutionPolicy::default(),
        &verifier,
        SLOT,
    );
    assert!(!named[0].success);
    assert!(
        named[0].error.as_deref().unwrap_or("").contains("must not name a sender"),
        "{:?}",
        named[0].error
    );
    assert!(state.private_note_commitment_position(&instrument).is_none());
    apply_anonymous(&mut state, issue, 2).expect("issue");

    let paid = 800_000u64;
    let successor_amount = settle_instrument(face, paid).unwrap();
    assert_eq!(successor_amount, 200_000);
    let successor = created(successor_amount, owner, document, [0x45; 32]);
    let payee = created(paid, owner, [0x46; 32], [0x47; 32]);
    let instrument_opening = with_chain_path(&state, alice.opening(face, document, [0x41; 32]), instrument);
    let payment_opening = with_chain_path(&state, alice.opening(1_000_000, [0x33; 32], [0x34; 32]), payment);
    let settlement = prove(
        &alice,
        SpendKind::Settlement,
        &[instrument_opening, payment_opening],
        &[successor, payee],
        true,
    );
    let PrivateNoteOp::Settlement(wire) = &settlement else { panic!("expected a settlement") };
    assert_eq!(
        wire.outputs[0].commitment.0,
        instrument_note_commitment(ASSET, successor_amount, owner, document, [0x45; 32])
    );
    apply_anonymous(&mut state, settlement.clone(), 3).expect("settle");
    let replay = apply_anonymous(&mut state, settlement, 4);
    assert!(
        replay.unwrap_err().contains("nullifier"),
        "spent instrument must not settle twice"
    );

    // Overpay: the excess stays with the payee and the instrument records it as refund due.
    let fee_note = shield(&mut state, alice_id, PRIVATE_NOTE_FEE, owner, [0x35; 32], [0x36; 32], 8);
    let payment = shield(&mut state, alice_id, 1_000_000, owner, [0x37; 32], [0x38; 32], 9);
    let document = [0x22; 32];
    let face = 500_000u64;
    let issued = created(face, owner, document, [0x61; 32]);
    let zero = created(0, throwaway.owner_commitment(), [0x63; 32], [0x64; 32]);
    let fee_opening = with_chain_path(&state, alice.opening(PRIVATE_NOTE_FEE, [0x35; 32], [0x36; 32]), fee_note);
    let issue = prove(
        &alice,
        SpendKind::Issue,
        &[alice.opening(0, [0x71; 32], [0x72; 32]), fee_opening],
        &[issued, zero],
        true,
    );
    let PrivateNoteOp::Issue(wire) = &issue else { panic!("expected an issue") };
    let instrument = wire.outputs[0].commitment.0;
    apply_anonymous(&mut state, issue, 5).expect("second issue");

    let paid = 800_000u64;
    let successor_amount = settle_instrument(face, paid).unwrap();
    assert_eq!(successor_amount, 300_000 | (1u64 << 63));
    let successor = created(successor_amount, owner, document, [0x65; 32]);
    let payee = created(paid, owner, [0x66; 32], [0x67; 32]);
    let settlement = prove(
        &alice,
        SpendKind::Settlement,
        &[
            with_chain_path(&state, alice.opening(face, document, [0x61; 32]), instrument),
            with_chain_path(&state, alice.opening(1_000_000, [0x37; 32], [0x38; 32]), payment),
        ],
        &[successor, payee],
        true,
    );
    apply_anonymous(&mut state, settlement, 6).expect("overpay settlement");
    let refund_note = instrument_note_commitment(ASSET, successor_amount, owner, document, [0x65; 32]);
    assert!(state.private_note_commitment_position(&refund_note).is_some());
    let refund_fee = shield(
        &mut state,
        alice_id,
        PRIVATE_NOTE_FEE,
        owner,
        [0x91; 32],
        [0x92; 32],
        13,
    );
    let refund_err = prove_from_openings(
        &alice.mnemonic,
        alice.passphrase,
        SpendKind::Settlement,
        ASSET,
        &[
            with_chain_path(&state, alice.opening(successor_amount, document, [0x65; 32]), refund_note),
            with_chain_path(&state, alice.opening(PRIVATE_NOTE_FEE, [0x91; 32], [0x92; 32]), refund_fee),
        ],
        &[
            created(successor_amount, owner, document, [0x93; 32]),
            created(0, owner, [0x94; 32], [0x95; 32]),
        ],
        PRIVATE_NOTE_FEE,
        0,
        [0; 32],
        None,
        PRIVATE_NOTE_V12_CIRCUIT_ID,
    )
    .expect_err("a refund-due instrument is not an open claim");
    assert!(
        refund_err.to_string().contains("open instrument claim"),
        "{refund_err}"
    );
    assert!(state.private_note_commitment_position(&refund_note).is_some());

    // Once PNS12 is the active circuit, an ordinary transfer is proved on it too.
    let transfer_in = 1_000_000u64;
    let transfer_out = transfer_in - PRIVATE_NOTE_FEE;
    let transfer_note = shield(
        &mut state,
        alice_id,
        transfer_in,
        owner,
        [0x81; 32],
        [0x82; 32],
        10,
    );
    let sent = created(transfer_out, owner, [0x83; 32], [0x84; 32]);
    let zero = created(0, throwaway.owner_commitment(), [0x85; 32], [0x86; 32]);
    let transfer = prove(
        &alice,
        SpendKind::Transfer,
        &[
            with_chain_path(&state, alice.opening(transfer_in, [0x81; 32], [0x82; 32]), transfer_note),
            alice.opening(0, [0x87; 32], [0x88; 32]),
        ],
        &[sent, zero],
        false,
    );
    let PrivateNoteOp::Transfer(wire) = &transfer else { panic!("expected a transfer") };
    assert_eq!(wire.proof.circuit_id, PRIVATE_NOTE_V12_CIRCUIT_ID);
    let sent_commitment = wire.outputs[0].commitment.0;
    apply_anonymous(&mut state, transfer.clone(), 11).expect("pns12 transfer");
    assert!(state.private_note_commitment_position(&sent_commitment).is_some());
    let replay = apply_anonymous(&mut state, transfer, 12);
    assert!(replay.unwrap_err().contains("nullifier"), "spent payment must not transfer twice");

    assert_pn_supply_consistent(&state, PrivateAssetId::NATIVE_ACE).expect("escrow matches the money still in the pool");
}
