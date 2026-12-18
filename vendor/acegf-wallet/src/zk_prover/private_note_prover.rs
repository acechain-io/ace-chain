//! Private-note STARK prover (moved from zk-ace `stwo::private_note_prover`).
//!
//! The private-note verifier stays in `zk_ace::stwo::private_note_prover`.

use num_traits::Zero;
use stwo::core::fields::m31::M31;
use stwo::{
    core::{
        channel::Blake2sChannel, fields::qm31::SecureField, poly::circle::CanonicCoset,
        vcs_lifted::blake2_merkle::Blake2sMerkleChannel,
    },
    prover::{
        backend::simd::SimdBackend,
        poly::{circle::{CircleEvaluation, PolyOps}, NaturalOrder},
        CommitmentSchemeProver,
    },
};
use stwo_constraint_framework::{FrameworkComponent, TraceLocationAllocator};
use zk_ace::stwo::air::{
    private_note_air::PrivateNoteEval, private_note_schedule::LOG_TRACE_SIZE,
    private_note_trace::preprocessed_columns, schedule::coset_order_to_circle_domain_order,
};
use zk_ace::stwo::private_note::PrivateNotePublicInputs;
use zk_ace::stwo::private_note_prover::*;
use zk_ace::stwo::prover::default_pcs_config;
use zk_ace::ZkAceError;

use crate::zk_prover::private_note_trace::{
    canonical_amount_columns, instrument_carry_columns, main_trace, outflow_carry_high_columns,
    SpendWitness,
};

/// The owner, `rho` and `rseed` limbs of every output, for [`check_canonical_limbs`].
fn output_opening_limbs(witness: &SpendWitness) -> Vec<u32> {
    witness
        .outputs
        .iter()
        .flat_map(|note| {
            note.owner_commitment
                .iter()
                .chain(note.rho.iter())
                .chain(note.rseed.iter())
                .map(|limb| limb.0)
        })
        .collect()
}

/// Prove one private-note spend against the given public inputs.
///
/// The trace is built before anything is committed, so a spend that does not
/// balance is refused here rather than becoming a proof that value was
/// created.
pub(crate) fn prove_private_note(
    witness: &SpendWitness,
    public_inputs: &PrivateNotePublicInputs,
) -> Result<PrivateNoteProof, ZkAceError> {
    prove_with_blocks(
        witness,
        public_inputs,
        zk_ace::stwo::air::private_note_air::blocks::ALL,
    )
}

/// Prove with only some blocks enforced, to attribute a failure to one of
/// them. Never for a proof anyone relies on.
pub(crate) fn prove_with_blocks(
    witness: &SpendWitness,
    public_inputs: &PrivateNotePublicInputs,
    enabled: u32,
) -> Result<PrivateNoteProof, ZkAceError> {
    check_canonical_limbs(public_inputs, &output_opening_limbs(witness))
        .map_err(ZkAceError::ProvingFailed)?;
    let witness = witness.clone().with_policy_from_public(public_inputs);
    let mut columns = main_trace(&witness).map_err(ZkAceError::ProvingFailed)?;
    if public_inputs.canonical_amounts {
        columns.extend(canonical_amount_columns(&witness).map_err(ZkAceError::ProvingFailed)?);
    }
    if public_inputs.two_bit_outflow_carry {
        columns.extend(outflow_carry_high_columns(&witness).map_err(ZkAceError::ProvingFailed)?);
    }
    if public_inputs.instrument_settlement {
        columns.extend(instrument_carry_columns(&witness).map_err(ZkAceError::ProvingFailed)?);
    }
    prove_columns(columns, public_inputs, enabled)
}

/// Commit to a finished main trace and prove it.
fn prove_columns(
    columns: Vec<Vec<M31>>,
    public_inputs: &PrivateNotePublicInputs,
    enabled: u32,
) -> Result<PrivateNoteProof, ZkAceError> {
    let config = default_pcs_config();
    let eval = PrivateNoteEval::with_blocks(enabled, public_inputs.clone());
    let mut location_allocator = TraceLocationAllocator::default();
    let component = FrameworkComponent::new(&mut location_allocator, eval, SecureField::zero());

    let log_domain_size = LOG_TRACE_SIZE + config.fri_config.log_blowup_factor;
    let twiddles =
        SimdBackend::precompute_twiddles(CanonicCoset::new(log_domain_size).half_coset());
    let mut commitment_scheme =
        CommitmentSchemeProver::<SimdBackend, Blake2sMerkleChannel>::new(config, &twiddles);
    let mut channel = Blake2sChannel::default();
    config.mix_into(&mut channel);
    mix_public_inputs(&mut channel, public_inputs);

    let domain = CanonicCoset::new(LOG_TRACE_SIZE).circle_domain();
    let to_evals = |cols: Vec<Vec<M31>>| -> Vec<CircleEvaluation<SimdBackend, M31, _>> {
        cols.into_iter()
            .map(|data| {
                let reordered = coset_order_to_circle_domain_order(&data);
                let eval: CircleEvaluation<SimdBackend, M31, NaturalOrder> =
                    CircleEvaluation::new(domain, reordered.into_iter().collect());
                eval.bit_reverse()
            })
            .collect()
    };

    let mut preprocessed = commitment_scheme.tree_builder();
    preprocessed.extend_evals(to_evals(preprocessed_columns()));
    preprocessed.commit(&mut channel);

    let mut main = commitment_scheme.tree_builder();
    main.extend_evals(to_evals(columns));
    main.commit(&mut channel);

    let components: Vec<&dyn stwo::prover::ComponentProver<SimdBackend>> = vec![&component];
    let proof = stwo::prover::prove(&components, &mut channel, commitment_scheme)
        .map_err(|e| ZkAceError::ProvingFailed(format!("{e:?}")))?;

    zk_ace::stwo::prover::encode_proof(zk_ace::stwo::prover::PRIVATE_NOTE_PROOF_PROFILE, &proof)
}

#[cfg(test)]
fn prove_fixture(
    witness: &SpendWitness,
    public_inputs: &PrivateNotePublicInputs,
) -> Result<PrivateNoteProof, ZkAceError> {
    prove_private_note(witness, public_inputs)
}

#[cfg(test)]
fn verify_fixture(
    proof_bytes: &PrivateNoteProof,
    public_inputs: &PrivateNotePublicInputs,
) -> Result<bool, ZkAceError> {
    verify_private_note(proof_bytes, public_inputs)
}

/// Derive unbound (or policy-carrying) public inputs from a spend witness.
pub(crate) fn public_inputs_from_witness(witness: &SpendWitness) -> PrivateNotePublicInputs {
    use zk_ace::stwo::air::private_note_schedule::PermRole;
    use crate::zk_prover::private_note_trace::{input_sequence, output_sequence};
    use zk_ace::stwo::air::private_note_trace::{as_bytes32, digest_of};
    use zk_ace::stwo::types::u64_to_domain_elements;

    let mut pi = PrivateNotePublicInputs::unbound_zeros();
    pi.fee = u64_to_domain_elements(witness.fee);
    pi.public_amount = u64_to_domain_elements(witness.public_amount);
    pi.note_root = witness.note_root;
    pi.policy_pseudonym = witness.policy_pseudonym;
    pi.attribute_gate = witness.attribute_gate;
    pi.policy_epoch = witness.policy_epoch;
    pi.operation_class = witness.operation_class;
    pi.trusted_issuer_root = witness.trusted_issuer_root;

    // Every spend names the asset it moves, so the boundary comes from the
    // witness for both kinds. A transfer used to leave it zero, which put the
    // asset outside everything the proof commits to while consensus still used
    // it to choose whose escrow paid the fee.
    pi.boundary_asset = witness.asset;
    // Kind / destination: transfer by default (no public amount / dest).
    // Callers that unshield must overwrite these after derivation.
    if witness.public_amount != 0 {
        pi.kind = M31(zk_ace::stwo::private_note::SpendKind::Unshield as u32);
    } else {
        pi.kind = M31(zk_ace::stwo::private_note::SpendKind::Transfer as u32);
    }

    let bound = witness.policy_bound();
    for (slot, note) in witness.inputs.iter().enumerate() {
        let seq = input_sequence(note, bound, &witness.policy_epoch, crate::zk_prover::private_note_trace::instrument_slot(witness.kind, true, slot));
        let null_perms: Vec<_> = seq
            .iter()
            .filter(|p| matches!(p.role, PermRole::Nullifier))
            .cloned()
            .collect();
        pi.nullifiers[slot] = as_bytes32(&digest_of(&null_perms));
    }
    for (slot, note) in witness.outputs.iter().enumerate() {
        let seq = output_sequence(note, crate::zk_prover::private_note_trace::instrument_slot(witness.kind, false, slot));
        pi.output_commitments[slot] = as_bytes32(&digest_of(&seq));
    }
    pi
}

/// Prove a spend and return a [`PrivateNoteStatement`] view for legacy callers.
#[allow(dead_code)]
pub(crate) fn prove_private_note_bound(
    witness: &SpendWitness,
) -> Result<
    (
        PrivateNoteProof,
        zk_ace::stwo::private_note::PrivateNoteStatement,
    ),
    ZkAceError,
> {
    use zk_ace::stwo::private_note::PrivateNoteStatement;
    use zk_ace::stwo::types::bytes32_from_elements;

    let public = public_inputs_from_witness(witness);
    let proof = prove_private_note(witness, &public)?;
    let statement = PrivateNoteStatement::from_bytes(
        public.kind.0 as u8,
        &bytes32_from_elements(&public.boundary_asset),
        &bytes32_from_elements(&public.note_root),
        &std::array::from_fn(|i| bytes32_from_elements(&public.nullifiers[i])),
        &std::array::from_fn(|i| bytes32_from_elements(&public.output_commitments[i])),
        witness.fee,
        witness.public_amount,
        &bytes32_from_elements(&public.transparent_destination),
    )?;
    Ok((proof, statement))
}

#[cfg(test)]
mod tests {
    use super::*;
    use stwo::core::channel::Channel;
    use crate::zk_prover::private_note_trace::{CreatedNote, SpentNote};
    use zk_ace::stwo::native::hash::poseidon2_hash;
    use zk_ace::stwo::private_note::{PRIVATE_NOTE_INPUTS, PRIVATE_NOTE_OUTPUTS};
    use zk_ace::stwo::types::{elements_to_bytes, u64_to_domain_elements, ELEMENTS_PER_BYTES32, ELEMENTS_PER_DOMAIN, ELEMENTS_PER_HASH};

    fn el(n: usize, s: u32) -> Vec<M31> {
        (0..n)
            .map(|i| M31((s * 31 + i as u32 * 7 + 1) % ((1 << 31) - 1)))
            .collect()
    }

    fn spend() -> SpendWitness {
        let mut w = SpendWitness {
            asset: el(9, 1).try_into().unwrap(),
            inputs: (0..PRIVATE_NOTE_INPUTS)
                .map(|i| SpentNote {
                    rev: el(9, i as u32 + 2).try_into().unwrap(),
                    period: el(3, i as u32 + 3).try_into().unwrap(),
                    diversifier: el(9, i as u32 + 4).try_into().unwrap(),
                    asset: el(9, 1).try_into().unwrap(),
                    amount: u64_to_domain_elements(500),
                    rho: el(9, i as u32 + 5).try_into().unwrap(),
                    rseed: el(9, i as u32 + 6).try_into().unwrap(),
                    position: el(3, i as u32 + 7).try_into().unwrap(),
                    siblings: std::array::from_fn(|d| {
                        el(ELEMENTS_PER_HASH, 100 + d as u32).try_into().unwrap()
                    }),
                    directions: std::array::from_fn(|d| d % 2 == 0),
                })
                .collect(),
            outputs: (0..PRIVATE_NOTE_OUTPUTS)
                .map(|i| CreatedNote {
                    asset: el(9, 1).try_into().unwrap(),
                    amount: u64_to_domain_elements(450),
                    owner_commitment: el(ELEMENTS_PER_HASH, 50 + i as u32).try_into().unwrap(),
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

    fn unbound_pi(witness: &SpendWitness) -> PrivateNotePublicInputs {
        use zk_ace::stwo::air::private_note_schedule::PermRole;
        use crate::zk_prover::private_note_trace::{input_sequence, output_sequence};
        use zk_ace::stwo::air::private_note_trace::{as_bytes32, digest_of};

        let mut pi = PrivateNotePublicInputs::unbound_zeros();
        pi.boundary_asset = witness.asset;
        pi.fee = u64_to_domain_elements(witness.fee);
        pi.public_amount = u64_to_domain_elements(witness.public_amount);
        pi.note_root = witness.note_root;

        let bound = witness.policy_bound();
        for (slot, note) in witness.inputs.iter().enumerate() {
            let seq = input_sequence(note, bound, &witness.policy_epoch, crate::zk_prover::private_note_trace::instrument_slot(witness.kind, true, slot));
            let null_perms: Vec<_> = seq
                .iter()
                .filter(|p| matches!(p.role, PermRole::Nullifier))
                .cloned()
                .collect();
            pi.nullifiers[slot] = as_bytes32(&digest_of(&null_perms));
        }
        for (slot, note) in witness.outputs.iter().enumerate() {
            let seq = output_sequence(note, crate::zk_prover::private_note_trace::instrument_slot(witness.kind, false, slot));
            pi.output_commitments[slot] = as_bytes32(&digest_of(&seq));
        }
        pi
    }

    fn policy_pseudonym_for(
        rev: &[M31; ELEMENTS_PER_BYTES32],
        epoch: u64,
    ) -> [M31; ELEMENTS_PER_BYTES32] {
        let mut input = Vec::with_capacity(ELEMENTS_PER_BYTES32 + ELEMENTS_PER_DOMAIN);
        input.extend_from_slice(rev);
        input.extend_from_slice(&u64_to_domain_elements(epoch));
        // Domain::POLICY = 7, carried as the sponge's relation tag.
        let digest = poseidon2_hash(zk_ace::stwo::native::hash::private_note_tag(7), &input);
        zk_ace::stwo::types::bytes_to_elements(&elements_to_bytes(&digest))
    }

    #[test]
    fn a_spend_that_does_not_balance_never_reaches_the_prover() {
        let mut witness = spend();
        witness.fee = 1;
        let pi = unbound_pi(&witness);
        let err = prove_fixture(&witness, &pi).unwrap_err();
        assert!(
            format!("{err:?}").contains("balance"),
            "unexpected refusal: {err:?}"
        );
    }

    /// A settlement whose instrument identity balances: the claim of 1000 is
    /// settled by paying 400, leaving a successor claim of 600.
    fn settlement() -> SpendWitness {
        use zk_ace::stwo::private_note::SpendKind;
        use zk_ace::stwo::air::private_note_schedule::PermRole;
        use zk_ace::stwo::air::private_note_trace::{as_bytes32, digest_of, sponge_inputs};
        use zk_ace::stwo::native::hash::private_note_tag;
        use crate::zk_prover::private_note_trace::{seq, tag};

        let mut w = spend();
        w.kind = SpendKind::Settlement as u32;
        w.inputs[0].amount = u64_to_domain_elements(1_000);
        w.outputs[0].amount = u64_to_domain_elements(600);
        w.outputs[1].amount = u64_to_domain_elements(400);
        // The successor claim keeps the holder and the document of the claim it
        // replaces, which the settlement branch constrains.
        let view_key = as_bytes32(&digest_of(&sponge_inputs(
            private_note_tag(tag::VIEWING),
            &seq(&[&w.inputs[0].rev, &w.inputs[0].period]),
            PermRole::ViewingKey,
        )));
        let view_com = as_bytes32(&digest_of(&sponge_inputs(
            private_note_tag(tag::VIEWING_COMMITMENT),
            &seq(&[&view_key]),
            PermRole::ViewingCommitment,
        )));
        w.outputs[0].owner_commitment = digest_of(&sponge_inputs(
            private_note_tag(tag::OWNER),
            &seq(&[&view_com, &w.inputs[0].diversifier]),
            PermRole::OwnerCommitment,
        ));
        w.outputs[0].rho = w.inputs[0].rho;
        w.reanchor_inputs();
        w
    }

    fn settlement_pi(witness: &SpendWitness) -> PrivateNotePublicInputs {
        let mut pi = unbound_pi(witness);
        pi.kind = M31(witness.kind);
        // The flags the v12 circuit sets. The amount block reads column counts
        // from them, so a settlement has to carry all three.
        pi.canonical_amounts = true;
        pi.two_bit_outflow_carry = true;
        pi.instrument_settlement = true;
        pi
    }

    /// Malicious prover. The honest trace builder derives the instrument
    /// carries from 64-bit arithmetic and refuses a witness that does not
    /// balance, so a soundness bug in the AIR can only be reached by a prover
    /// that writes the carry columns itself. This is that prover.
    ///
    /// `delta` is added to the first column of *both* carry chains. Every limb
    /// constraint is a difference of the two chains, so shifting both leaves
    /// all of them satisfied, and the final columns are untouched, so the
    /// constraints pinning them to zero still hold. A trace forged this way
    /// therefore satisfied every settlement constraint before the carry
    /// columns were constrained to bits — which is exactly the freedom that
    /// let the instrument identity hold modulo the field prime rather than
    /// over 64-bit integers.
    fn prove_with_forged_instrument_carries(
        witness: &SpendWitness,
        public_inputs: &PrivateNotePublicInputs,
        enabled: u32,
        delta: u32,
    ) -> Result<PrivateNoteProof, ZkAceError> {
        use zk_ace::stwo::air::private_note_schedule::AMOUNT_LIMBS;
        let witness = witness.clone().with_policy_from_public(public_inputs);
        let mut columns = main_trace(&witness).map_err(ZkAceError::ProvingFailed)?;
        if public_inputs.canonical_amounts {
            columns.extend(canonical_amount_columns(&witness).map_err(ZkAceError::ProvingFailed)?);
        }
        if public_inputs.two_bit_outflow_carry {
            columns.extend(outflow_carry_high_columns(&witness).map_err(ZkAceError::ProvingFailed)?);
        }
        let mut instrument =
            instrument_carry_columns(&witness).map_err(ZkAceError::ProvingFailed)?;
        // Column 0 is the first inflow carry; column AMOUNT_LIMBS the first
        // outflow carry. Never the last of either chain.
        for index in [0usize, AMOUNT_LIMBS] {
            for cell in instrument[index].iter_mut() {
                *cell = M31(cell.0 + delta);
            }
        }
        columns.extend(instrument);
        prove_columns(columns, public_inputs, enabled)
    }

    #[test]
    fn a_settlement_cannot_forge_its_instrument_carries() {
        use zk_ace::stwo::air::private_note_air::blocks;
        let witness = settlement();
        let pi = settlement_pi(&witness);

        prove_with_blocks(&witness, &pi, blocks::AMOUNTS)
            .expect("the honest settlement satisfies the amount block");

        // A carry of 0 or 1 shifted by one may still be a bit, so shift by two.
        let forged = std::panic::catch_unwind(|| {
            prove_with_forged_instrument_carries(&witness, &pi, blocks::AMOUNTS, 2)
        });
        let rejected = match forged {
            Err(_) => true,
            Ok(result) => result.is_err(),
        };
        assert!(
            rejected,
            "a settlement carry outside {{0, 1}} must not prove: the instrument \
             identity would hold only modulo the field prime"
        );
    }

    #[test]
    fn a_valid_spend_proves() {
        let witness = spend();
        let pi = unbound_pi(&witness);
        prove_fixture(&witness, &pi).expect("a balanced spend should prove");
    }

    #[test]
    fn private_note_v9_delivery_transcript_and_production_path() {
        let witness = spend();
        let mut public = unbound_pi(&witness);
        let transcript = |public: &PrivateNotePublicInputs| {
            let mut channel = Blake2sChannel::default();
            mix_public_inputs(&mut channel, public);
            channel.draw_u32s()
        };
        let legacy_transcript = transcript(&public);
        public.output_delivery = Some([0x10; 32]);
        let bound_transcript = transcript(&public);
        assert_ne!(legacy_transcript, bound_transcript);
        let mut changed = [0x10; 32];
        changed[31] ^= 0x80;
        public.output_delivery = Some(changed);
        assert_ne!(bound_transcript, transcript(&public));
        assert!(private_note_proofs_available());
        let proof = prove_private_note(&witness, &public).expect("production prove");
        assert!(verify_private_note(&proof, &public).expect("production verify"));
    }

    #[test]
    fn private_note_v9_public_fixture_proves_against_the_same_historical_note_opening() {
        let witness = spend();
        let mut public = unbound_pi(&witness);
        let legacy = prove_fixture(&witness, &public).unwrap();
        public.output_delivery = Some([0x10; 32]);
        assert!(!matches!(verify_fixture(&legacy, &public), Ok(true)));
        let bound = prove_fixture(&witness, &public).unwrap();
        assert!(verify_fixture(&bound, &public).unwrap());
        let mut changed = [0x10; 32];
        changed[31] ^= 0x80;
        public.output_delivery = Some(changed);
        assert!(!matches!(verify_fixture(&bound, &public), Ok(true)));
        public.output_delivery = None;
        assert!(!matches!(verify_fixture(&bound, &public), Ok(true)));
        assert!(verify_fixture(&legacy, &public).unwrap());
    }

    #[test]
    fn a_valid_spend_proves_and_verifies() {
        let witness = spend();
        let pi = unbound_pi(&witness);
        let proof = prove_fixture(&witness, &pi).expect("prove");
        assert!(verify_fixture(&proof, &pi).expect("verify"));
    }

    #[test]
    fn ledger_public_values_cannot_disagree_with_balanced_witness() {
        let witness = spend();
        let pi = unbound_pi(&witness);
        let mut wrong_fee = pi.clone();
        wrong_fee.fee = u64_to_domain_elements(witness.fee + 1);
        let mut wrong_amount = pi.clone();
        wrong_amount.public_amount = u64_to_domain_elements(1_000_000);
        wrong_amount.kind = M31(zk_ace::stwo::private_note::SpendKind::Unshield as u32);
        let mut wrong_asset = pi.clone();
        wrong_asset.boundary_asset[0] = M31(pi.boundary_asset[0].0 ^ 1);
        for bad in [wrong_fee, wrong_amount, wrong_asset] {
            // This generates a new proof for the false statement, rather than
            // merely changing the transcript of a previously valid proof.
            if let Ok(proof) = prove_fixture(&witness, &bad) {
                assert!(verify_fixture(&proof, &bad).is_err());
            }
        }
    }

    #[test]
    fn repeated_single_note_padding_uses_fresh_markers() {
        use crate::zk_prover::private_note_trace::pad_spend_to_arity;
        let mut first = spend();
        first.inputs.truncate(1);
        first.outputs.truncate(1);
        let mut second = first.clone();
        pad_spend_to_arity(&mut first);
        pad_spend_to_arity(&mut second);
        let a = public_inputs_from_witness(&first);
        let b = public_inputs_from_witness(&second);
        assert_eq!(a.nullifiers[0], b.nullifiers[0]);
        assert_ne!(a.nullifiers[1], b.nullifiers[1]);
        assert_ne!(a.output_commitments[1], b.output_commitments[1]);
    }

    #[test]
    fn tampered_nullifier_public_input_refuses_to_prove() {
        let witness = spend();
        let mut pi = unbound_pi(&witness);
        pi.nullifiers[0][0] = M31(pi.nullifiers[0][0].0 ^ 1);
        assert!(
            prove_fixture(&witness, &pi).is_err(),
            "broken nullifier chaining must fail proving"
        );
    }

    #[test]
    fn tampered_output_commitment_public_input_refuses_to_prove() {
        let witness = spend();
        let mut pi = unbound_pi(&witness);
        pi.output_commitments[0][0] = M31(pi.output_commitments[0][0].0 ^ 1);
        assert!(
            prove_fixture(&witness, &pi).is_err(),
            "broken output-commit chaining must fail proving"
        );
    }

    #[test]
    fn tampered_note_root_public_input_refuses_to_verify() {
        let witness = spend();
        let pi = unbound_pi(&witness);
        let proof = prove_fixture(&witness, &pi).expect("prove");
        assert!(verify_fixture(&proof, &pi).expect("verify"));

        let mut bad = pi.clone();
        bad.note_root[0] = M31(bad.note_root[0].0 ^ 1);
        assert!(
            verify_fixture(&proof, &bad).is_err(),
            "tampered note_root must be rejected"
        );
        assert!(
            prove_fixture(&witness, &bad).is_err(),
            "tampered note_root must refuse to prove"
        );
    }

    #[test]
    fn a_one_input_spend_pads_with_dummies_and_verifies() {
        use crate::zk_prover::private_note_trace::{assign_shared_merkle_anchor, merkle_root_digest, pad_spend_to_arity};
        use zk_ace::stwo::air::private_note_trace::as_bytes32;

        let mut witness = spend();
        // Keep one real input (amount 1000) and one real output (amount 900); fee 100.
        witness.inputs.truncate(1);
        witness.inputs[0].amount = u64_to_domain_elements(1000);
        witness.outputs.truncate(1);
        witness.outputs[0].amount = u64_to_domain_elements(900);
        witness.fee = 100;
        witness.public_amount = 0;
        // Real input climbs to a fixed external root; dummies are not rewritten.
        let live_root = assign_shared_merkle_anchor(&mut witness.inputs);
        pad_spend_to_arity(&mut witness);
        witness.note_root = live_root;
        assert_eq!(witness.inputs.len(), PRIVATE_NOTE_INPUTS);
        assert_eq!(witness.outputs.len(), PRIVATE_NOTE_OUTPUTS);
        assert!(witness.inputs[1].amount.iter().all(|e| e.0 == 0));
        assert!(witness.outputs[1].amount.iter().all(|e| e.0 == 0));
        assert_eq!(
            as_bytes32(&merkle_root_digest(&witness.inputs[0], false)),
            live_root
        );
        assert_ne!(
            as_bytes32(&merkle_root_digest(&witness.inputs[1], false)),
            live_root,
            "dummy path must not be forced to the live note_root"
        );

        let pi = unbound_pi(&witness);
        let proof = prove_fixture(&witness, &pi).expect("padded prove");
        assert!(verify_fixture(&proof, &pi).expect("padded verify"));
    }

    #[test]
    fn one_real_one_dummy_verifies_against_live_root_matching_only_the_real_path() {
        use crate::zk_prover::private_note_trace::{assign_shared_merkle_anchor, merkle_root_digest, pad_spend_to_arity};
        use zk_ace::stwo::air::private_note_trace::as_bytes32;

        let mut witness = spend();
        witness.inputs.truncate(1);
        witness.inputs[0].amount = u64_to_domain_elements(1000);
        witness.outputs.truncate(1);
        witness.outputs[0].amount = u64_to_domain_elements(900);
        witness.fee = 100;
        let live_root = assign_shared_merkle_anchor(&mut witness.inputs);
        pad_spend_to_arity(&mut witness);
        witness.note_root = live_root;
        assert_ne!(
            as_bytes32(&merkle_root_digest(&witness.inputs[1], false)),
            live_root
        );

        let pi = unbound_pi(&witness);
        let proof = prove_fixture(&witness, &pi).expect("1-real+1-dummy prove");
        assert!(verify_fixture(&proof, &pi).expect("1-real+1-dummy verify"));
    }

    #[test]
    fn real_input_with_wrong_path_refuses_to_prove_against_note_root() {
        use crate::zk_prover::private_note_trace::{assign_shared_merkle_anchor, pad_spend_to_arity};

        let mut witness = spend();
        witness.inputs.truncate(1);
        witness.inputs[0].amount = u64_to_domain_elements(1000);
        witness.outputs.truncate(1);
        witness.outputs[0].amount = u64_to_domain_elements(900);
        witness.fee = 100;
        let live_root = assign_shared_merkle_anchor(&mut witness.inputs);
        pad_spend_to_arity(&mut witness);
        witness.note_root = live_root;
        // Corrupt the real input's path while keeping the public root.
        witness.inputs[0].siblings[0][0] = M31(witness.inputs[0].siblings[0][0].0 ^ 1);

        let pi = unbound_pi(&witness);
        assert!(
            prove_fixture(&witness, &pi).is_err(),
            "real input with wrong Merkle path must refuse to prove"
        );
    }

    #[test]
    fn dummy_slot_with_nonzero_amount_refuses_to_prove_against_dummy_nullifier() {
        use crate::zk_prover::private_note_trace::{assign_shared_merkle_anchor, pad_spend_to_arity};

        let mut witness = spend();
        witness.inputs.truncate(1);
        witness.inputs[0].amount = u64_to_domain_elements(1000);
        witness.outputs.truncate(1);
        witness.outputs[0].amount = u64_to_domain_elements(900);
        witness.fee = 100;
        let live_root = assign_shared_merkle_anchor(&mut witness.inputs);
        pad_spend_to_arity(&mut witness);
        witness.note_root = live_root;
        let pi = unbound_pi(&witness);
        // Tamper: give the dummy input a nonzero amount while keeping the
        // public nullifier (derived from amount-0 dummy). is_real then forces
        // the dummy climb to note_root (which it does not match), and
        // conservation / nullifier chaining also break.
        witness.inputs[1].amount = u64_to_domain_elements(1);
        assert!(prove_fixture(&witness, &pi).is_err());
    }

    #[test]
    fn policy_bound_spend_proves_and_verifies() {
        let mut witness = spend();
        let epoch = 7u64;
        let epoch_el = u64_to_domain_elements(epoch);
        let pseudonym = policy_pseudonym_for(&witness.inputs[0].rev, epoch);
        let shared_rev = witness.inputs[0].rev;
        // All inputs must share the same REV for a single policy_pseudonym.
        for note in witness.inputs.iter_mut() {
            note.rev = shared_rev;
        }
        // Changing REV retargets note commitments, so rebuild the shared path.
        witness.reanchor_inputs();
        witness.policy_pseudonym = pseudonym;
        witness.policy_epoch = epoch_el;
        witness.attribute_gate = el(9, 90).try_into().unwrap();
        witness.operation_class = M31(1);
        witness.trusted_issuer_root = el(9, 91).try_into().unwrap();

        let mut pi = unbound_pi(&witness);
        pi.policy_pseudonym = pseudonym;
        pi.policy_epoch = epoch_el;
        pi.attribute_gate = witness.attribute_gate;
        pi.operation_class = witness.operation_class;
        pi.trusted_issuer_root = witness.trusted_issuer_root;

        let proof = prove_fixture(&witness, &pi).expect("policy-bound prove");
        assert!(verify_fixture(&proof, &pi).expect("policy-bound verify"));

        let mut bad = pi.clone();
        bad.policy_pseudonym[0] = M31(bad.policy_pseudonym[0].0 ^ 1);
        assert!(
            verify_fixture(&proof, &bad).is_err(),
            "tampered policy_pseudonym must be rejected"
        );
    }

    #[test]
    fn security_policy_bound_single_note_padding_verifies() {
        use crate::zk_prover::private_note_trace::pad_spend_to_arity;
        let mut witness = spend();
        witness.inputs.truncate(1);
        witness.inputs[0].amount = u64_to_domain_elements(1000);
        witness.outputs.truncate(1);
        witness.outputs[0].amount = u64_to_domain_elements(900);
        witness.reanchor_inputs();
        witness.policy_pseudonym = policy_pseudonym_for(&witness.inputs[0].rev, 7);
        witness.policy_epoch = u64_to_domain_elements(7);
        witness.attribute_gate = el(9, 90).try_into().unwrap();
        witness.operation_class = M31(1);
        witness.trusted_issuer_root = el(9, 91).try_into().unwrap();
        pad_spend_to_arity(&mut witness);
        assert_ne!(witness.inputs[0].rev, witness.inputs[1].rev);
        let mut pi = unbound_pi(&witness);
        pi.policy_pseudonym = witness.policy_pseudonym;
        pi.policy_epoch = witness.policy_epoch;
        pi.attribute_gate = witness.attribute_gate;
        pi.operation_class = witness.operation_class;
        pi.trusted_issuer_root = witness.trusted_issuer_root;
        let proof = prove_fixture(&witness, &pi).expect("policy padded prove");
        assert!(verify_fixture(&proof, &pi).unwrap());
        pi.policy_pseudonym[0] = M31(pi.policy_pseudonym[0].0 ^ 1);
        assert!(verify_fixture(&proof, &pi).is_err());
        if let Ok(forged) = prove_fixture(&witness, &pi) {
            assert!(verify_fixture(&forged, &pi).is_err());
        }
    }

    /// 500 with a high half whose low 31 bits are all set. That half is
    /// stored as 2^31 - 1, zero in M31, so the opening commits like 500.
    const ALIASED_500: u64 = 500 + (((1u64 << 31) - 1) << 32);

    /// The aliasing forgery: the second honest 500 note spent as
    /// `ALIASED_500`, with the conjured value split across both outputs.
    fn aliased_spend() -> SpendWitness {
        let mut w = spend();
        w.inputs[1].amount = u64_to_domain_elements(ALIASED_500);
        w.outputs[0].amount = u64_to_domain_elements(450 + ((1u64 << 30) << 32));
        w.outputs[1].amount = u64_to_domain_elements(450 + (((1u64 << 30) - 1) << 32));
        w.reanchor_inputs();
        w
    }

    #[test]
    fn pns10_refuses_an_amount_half_that_encodes_as_zero() {
        use zk_ace::stwo::air::private_note_air::blocks;
        use zk_ace::stwo::air::private_note_schedule::TRACE_LEN;
        use crate::zk_prover::private_note_trace::spent_note_commitment_digest;
        use zk_ace::stwo::types::domain_elements_to_u64;

        let honest = spend();
        let forged = aliased_spend();
        assert_eq!(
            spent_note_commitment_digest(&honest.inputs[1], false),
            spent_note_commitment_digest(&forged.inputs[1], false)
        );
        assert_eq!(honest.note_root, forged.note_root);

        // The historical circuit accepts it; replay keeps that key, so the
        // switch to PNS10 has to come before any such spend can land.
        let legacy = unbound_pi(&forged);
        let legacy_proof = prove_fixture(&forged, &legacy).expect("legacy circuit proves");
        assert!(verify_fixture(&legacy_proof, &legacy).unwrap());

        let mut pns10 = legacy.clone();
        pns10.canonical_amounts = true;
        let err = prove_fixture(&forged, &pns10).unwrap_err();
        assert!(format!("{err:?}").contains("not encodable"), "{err:?}");

        // A prover that writes inverses itself, with any value where none
        // exists, is refused by the AIR.
        let mut columns = main_trace(&forged).unwrap();
        let mut amounts: Vec<u64> = Vec::new();
        amounts.extend(forged.inputs.iter().map(|n| domain_elements_to_u64(&n.amount)));
        amounts.extend(forged.outputs.iter().map(|n| domain_elements_to_u64(&n.amount)));
        amounts.extend([forged.fee, forged.public_amount]);
        for amount in amounts {
            for half in 0..2 {
                let ones = (((amount >> (32 * half)) & 0x7FFF_FFFF) as u32).count_ones();
                let inv = if ones == 31 { M31(1) } else { (M31(ones) - M31(31)).inverse() };
                columns.push(vec![inv; TRACE_LEN]);
            }
        }
        if let Ok(proof) = prove_columns(columns, &pns10, blocks::ALL) {
            assert!(!matches!(verify_fixture(&proof, &pns10), Ok(true)));
        }
    }

    #[test]
    fn pns10_proves_and_verifies_an_honest_spend() {
        let witness = spend();
        let mut public = unbound_pi(&witness);
        public.output_delivery = Some([0x10; 32]);
        public.canonical_amounts = true;
        let proof = prove_fixture(&witness, &public).expect("PNS10 prove");
        assert!(verify_fixture(&proof, &public).unwrap());
        // Each circuit verifies only its own proofs.
        public.canonical_amounts = false;
        assert!(!matches!(verify_fixture(&proof, &public), Ok(true)));
    }

    /// Put `extra` into rate slot `slot` of the final absorbed block of the
    /// role `(is_input, note_slot, role)`, recompute that permutation and
    /// claim its new digest as the public value, then try to prove.
    ///
    /// The native sponge leaves the tail of a final block at zero, so with
    /// `extra != 0` the claimed nullifier or commitment is not the one the
    /// chain computes for this note: a second nullifier for the same note is a
    /// double spend. Returns whether such a proof was produced and verified.
    fn prove_with_tail_absorbed(
        is_input: bool,
        note_slot: usize,
        role: zk_ace::stwo::air::private_note_schedule::PermRole,
        slot: usize,
        extra: M31,
    ) -> bool {
        use crate::zk_prover::private_note_trace::{COL_ABSORB, COL_ABSORB_NEXT};
        use zk_ace::stwo::air::private_note_schedule::{perm_role, NUM_PERMS, ROWS_PER_PERM};
        use zk_ace::stwo::air::private_note_trace::as_bytes32;
        use zk_ace::stwo::air::schedule::{permutation_rows, OUTPUT_OFFSET, STATE_WIDTH};

        let witness = spend();
        let mut public = unbound_pi(&witness);
        public.output_delivery = Some([0x10; 32]);
        public.canonical_amounts = true;
        let bound = witness.clone().with_policy_from_public(&public);
        let mut columns = main_trace(&bound).unwrap();
        columns.extend(canonical_amount_columns(&bound).unwrap());

        let perm = (0..NUM_PERMS)
            .filter(|&p| perm_role(p) == Some((is_input, note_slot, role)))
            .last()
            .unwrap();
        let row = perm * ROWS_PER_PERM;
        assert_eq!(columns[COL_ABSORB + slot][row], M31(0), "slot {slot} is not a tail slot");
        columns[COL_ABSORB + slot][row] = extra;
        columns[COL_ABSORB_NEXT + slot][row] = extra;
        let mut input: [M31; STATE_WIDTH] = std::array::from_fn(|k| columns[k][row]);
        input[ELEMENTS_PER_HASH + slot] =
            zk_ace::stwo::air::private_note_trace::m31_add(input[ELEMENTS_PER_HASH + slot], extra);
        let rows = permutation_rows(&input);
        for (offset, r) in rows.iter().enumerate() {
            for k in 0..STATE_WIDTH {
                columns[k][row + offset] = r.state[k];
                columns[STATE_WIDTH + k][row + offset] = r.x2[k];
                columns[2 * STATE_WIDTH + k][row + offset] = r.x4[k];
                columns[3 * STATE_WIDTH + k][row + offset] = r.x5[k];
            }
        }
        let digest: [M31; ELEMENTS_PER_HASH] =
            std::array::from_fn(|k| rows[OUTPUT_OFFSET].state[ELEMENTS_PER_HASH + k]);
        if is_input {
            public.nullifiers[note_slot] = as_bytes32(&digest);
        } else {
            public.output_commitments[note_slot] = as_bytes32(&digest);
        }
        match prove_columns(columns, &public, zk_ace::stwo::air::private_note_air::blocks::ALL) {
            Ok(proof) => matches!(verify_fixture(&proof, &public), Ok(true)),
            Err(_) => false,
        }
    }

    #[test]
    fn an_absorbed_value_in_a_final_block_tail_cannot_change_a_nullifier() {
        use zk_ace::stwo::air::private_note_schedule::PermRole;
        // Control: the tampering harness itself yields a valid proof when it
        // adds nothing.
        assert!(prove_with_tail_absorbed(true, 0, PermRole::Nullifier, 5, M31(0)));
        // A nullifier absorbs 21 elements: slots 5..8 of its third block are tail.
        assert!(!prove_with_tail_absorbed(true, 0, PermRole::Nullifier, 5, M31(0x1234)));
        assert!(!prove_with_tail_absorbed(true, 1, PermRole::Nullifier, 7, M31(1)));
    }

    /// Rewrite input 0's nullifier chain - nullifier key, its commitment and
    /// the nullifier - as if the note belonged to `period`, keep ownership and
    /// the note commitment under the note's own period, claim the resulting
    /// nullifier, and try to prove. Returns whether a verifying proof came out.
    fn prove_with_nullifier_period(period: [M31; ELEMENTS_PER_DOMAIN]) -> bool {
        prove_with_nullifier_chain(period, None)
    }

    /// The nullifier chain rewrite of `prove_with_nullifier_period`. With
    /// `tail = Some((role, slot, extra))`, `extra` is also absorbed into rate
    /// slot `slot` of the final block of input 0's `role` (the nullifier key or
    /// its commitment), and every later link - the nullifier key and commitment
    /// columns, the following sponges and the public nullifier - is recomputed
    /// from the tampered digest, so only the tail constraint can reject it.
    fn prove_with_nullifier_chain(
        period: [M31; ELEMENTS_PER_DOMAIN],
        tail: Option<(zk_ace::stwo::air::private_note_schedule::PermRole, usize, M31)>,
    ) -> bool {
        use crate::zk_prover::private_note_trace::{
            main_trace, poseidon_columns, spend_sequence, COL_ABSORB, COL_ABSORB_NEXT,
        };
        use zk_ace::stwo::air::private_note_schedule::{
            perm_role, PermRole, NUM_POSEIDON_COLUMNS, NUM_PERMS, ROWS_PER_PERM,
        };
        use zk_ace::stwo::air::private_note_trace::{
            as_bytes32, digest_of, m31_add, sponge_inputs, PermInput,
        };
        use zk_ace::stwo::native::hash::private_note_tag;

        let absorb_tail = |inputs: &mut Vec<PermInput>, role: PermRole| {
            if let Some((r, slot, extra)) = tail {
                if r == role {
                    let last = inputs.last_mut().unwrap();
                    assert_eq!(last.absorbed[slot], M31(0), "slot {slot} is not a tail slot");
                    last.absorbed[slot] = extra;
                    last.state[ELEMENTS_PER_HASH + slot] =
                        m31_add(last.state[ELEMENTS_PER_HASH + slot], extra);
                }
            }
        };
        let witness = spend();
        let mut public = unbound_pi(&witness);
        public.output_delivery = Some([0x10; 32]);
        public.canonical_amounts = true;
        let bound = witness.clone().with_policy_from_public(&public);
        let mut columns = main_trace(&bound).unwrap();
        columns.extend(canonical_amount_columns(&bound).unwrap());

        let note = &bound.inputs[0];
        let mut sequence = spend_sequence(&bound);
        let perms_of = |role: PermRole| -> Vec<usize> {
            (0..NUM_PERMS).filter(|&p| perm_role(p) == Some((true, 0, role))).collect()
        };
        let commitment = as_bytes32(&digest_of(
            &perms_of(PermRole::NoteCommitment).iter().map(|&p| sequence[p].clone()).collect::<Vec<_>>(),
        ));
        let mut nullkey = sponge_inputs(
            private_note_tag(13),
            &[&note.rev[..], &period[..]].concat(),
            PermRole::NullifierKey,
        );
        absorb_tail(&mut nullkey, PermRole::NullifierKey);
        let null_key = as_bytes32(&digest_of(&nullkey));
        let mut nullkeycom =
            sponge_inputs(private_note_tag(14), &null_key, PermRole::NullifierKeyCommitment);
        absorb_tail(&mut nullkeycom, PermRole::NullifierKeyCommitment);
        let null_key_com = as_bytes32(&digest_of(&nullkeycom));
        let nullifier = sponge_inputs(
            private_note_tag(2),
            &[&null_key_com[..], &commitment[..], &note.position[..]].concat(),
            PermRole::Nullifier,
        );
        public.nullifiers[0] = as_bytes32(&digest_of(&nullifier));
        let mut replaced = Vec::new();
        for (role, perms) in [
            (PermRole::NullifierKey, nullkey),
            (PermRole::NullifierKeyCommitment, nullkeycom),
            (PermRole::Nullifier, nullifier),
        ] {
            for (p, input) in perms_of(role).into_iter().zip(perms) {
                sequence[p] = input;
                replaced.push(p);
            }
        }
        let poseidon = poseidon_columns(&sequence);
        for &p in &replaced {
            let row = p * ROWS_PER_PERM;
            for offset in 0..ROWS_PER_PERM {
                for (k, column) in poseidon.iter().enumerate() {
                    columns[k][row + offset] = column[row + offset];
                }
            }
            for k in 0..ELEMENTS_PER_HASH {
                columns[COL_ABSORB + k][row] = sequence[p].absorbed[k];
                columns[COL_ABSORB_NEXT + k][row] = sequence[p].absorbed[k];
            }
        }
        // Input 0's nullifier key and commitment columns follow the asset, its
        // REV, period, viewing key, viewing commitment, diversifier and owner.
        let nullkey_col = NUM_POSEIDON_COLUMNS + ELEMENTS_PER_BYTES32 * 6 + ELEMENTS_PER_DOMAIN;
        for k in 0..ELEMENTS_PER_BYTES32 {
            columns[nullkey_col + k].fill(null_key[k]);
            columns[nullkey_col + ELEMENTS_PER_BYTES32 + k].fill(null_key_com[k]);
        }
        match prove_columns(columns, &public, zk_ace::stwo::air::private_note_air::blocks::ALL) {
            Ok(proof) => matches!(verify_fixture(&proof, &public), Ok(true)),
            Err(_) => false,
        }
    }

    /// Double-spend guard: the note's period is fixed by its owner commitment,
    /// so a spend cannot key the nullifier by another period's nullifier key.
    #[test]
    fn a_spend_cannot_use_another_periods_nullifier_key() {
        let own = spend().inputs[0].period;
        // Control: the rewriting harness yields a valid proof for the note's
        // own period.
        assert!(prove_with_nullifier_period(own));
        let mut other = own;
        other[0] = M31(other[0].0 + 1);
        assert!(!prove_with_nullifier_period(other));
    }

    #[test]
    fn an_absorbed_value_in_a_final_block_tail_cannot_change_a_commitment() {
        use zk_ace::stwo::air::private_note_schedule::PermRole;
        // Control: the tampering harness itself yields a valid proof when it
        // adds nothing.
        assert!(prove_with_tail_absorbed(false, 0, PermRole::NoteCommitment, 7, M31(0)));
        // A note commitment absorbs 39 elements: slot 7 of its fifth block is tail.
        assert!(!prove_with_tail_absorbed(false, 0, PermRole::NoteCommitment, 7, M31(9)));
    }

    #[test]
    fn an_absorbed_value_in_a_final_block_tail_cannot_change_a_nullifier_key() {
        use zk_ace::stwo::air::private_note_schedule::PermRole;
        let own = spend().inputs[0].period;
        // Control: the tampering harness itself yields a valid proof when it
        // adds nothing.
        assert!(prove_with_nullifier_chain(own, Some((PermRole::NullifierKey, 4, M31(0)))));
        // A nullifier key absorbs REV and period, 12 elements: slots 4..8 of
        // its second block are tail.
        assert!(!prove_with_nullifier_chain(own, Some((PermRole::NullifierKey, 4, M31(0x1234)))));
    }

    #[test]
    fn an_absorbed_value_in_a_final_block_tail_cannot_change_a_nullifier_key_commitment() {
        use zk_ace::stwo::air::private_note_schedule::PermRole;
        let own = spend().inputs[0].period;
        // Control: the tampering harness itself yields a valid proof when it
        // adds nothing.
        assert!(prove_with_nullifier_chain(
            own,
            Some((PermRole::NullifierKeyCommitment, 1, M31(0)))
        ));
        // A nullifier key commitment absorbs the key, 9 elements: slots 1..8
        // of its second block are tail.
        assert!(!prove_with_nullifier_chain(
            own,
            Some((PermRole::NullifierKeyCommitment, 1, M31(7)))
        ));
    }

    /// Counter-example for PNS10: one input of 200510 split into outputs
    /// of 255 and 255 and a fee of 200000. Limb 0 sums 62 on the inflow and
    /// 255 + 255 + 64 = 574 on the outflow, so the outflow carries 2 there
    /// while the inflow carries 0.
    fn carry_counter_example() -> SpendWitness {
        use crate::zk_prover::private_note_trace::{assign_shared_merkle_anchor, pad_spend_to_arity};
        let mut witness = spend();
        witness.inputs.truncate(1);
        witness.inputs[0].amount = u64_to_domain_elements(200_510);
        witness.outputs[0].amount = u64_to_domain_elements(255);
        witness.outputs[1].amount = u64_to_domain_elements(255);
        witness.fee = 200_000;
        witness.public_amount = 0;
        let live_root = assign_shared_merkle_anchor(&mut witness.inputs);
        pad_spend_to_arity(&mut witness);
        witness.note_root = live_root;
        witness
    }

    fn pns11_public(witness: &SpendWitness) -> PrivateNotePublicInputs {
        let mut public = unbound_pi(witness);
        public.output_delivery = Some([0x10; 32]);
        public.canonical_amounts = true;
        public.two_bit_outflow_carry = true;
        public
    }

    #[test]
    fn pns11_proves_a_spend_whose_outflow_carries_two() {
        use crate::zk_prover::private_note_trace::conservation_carries;
        let witness = carry_counter_example();
        let chains = conservation_carries(&witness).unwrap();
        assert_eq!(chains.outflow_carries[0], M31(2));
        assert_eq!(chains.inflow_carries[0], M31(0));

        let public = pns11_public(&witness);
        let proof = prove_fixture(&witness, &public).expect("PNS11 prove");
        assert!(verify_fixture(&proof, &public).unwrap());

        // PNS10 allows a one-bit outflow carry and cannot prove this spend.
        let mut pns10 = public.clone();
        pns10.two_bit_outflow_carry = false;
        if let Ok(proof) = prove_fixture(&witness, &pns10) {
            assert!(!matches!(verify_fixture(&proof, &pns10), Ok(true)));
        }
        // Each circuit verifies only its own proofs.
        assert!(!matches!(verify_fixture(&proof, &pns10), Ok(true)));
    }

    /// Prove the counter-example under PNS11 with limb 0's outflow carry
    /// written as `(low, high)` instead of the honest `(0, 1)`. Returns
    /// whether a verifying proof came out.
    fn prove_with_outflow_carry(low: M31, high: M31) -> bool {
        use crate::zk_prover::private_note_trace::{outflow_carry_high_columns, COL_CARRY};
        use zk_ace::stwo::air::private_note_schedule::{ACTIVE_ROWS, AMOUNT_LIMBS};

        let witness = carry_counter_example();
        let public = pns11_public(&witness);
        let bound = witness.clone().with_policy_from_public(&public);
        let mut columns = main_trace(&bound).unwrap();
        columns.extend(canonical_amount_columns(&bound).unwrap());
        let high_start = columns.len();
        columns.extend(outflow_carry_high_columns(&bound).unwrap());
        assert_eq!(columns[COL_CARRY + AMOUNT_LIMBS][0], M31(0));
        assert_eq!(columns[high_start][0], M31(1));
        for row in 0..ACTIVE_ROWS {
            columns[COL_CARRY + AMOUNT_LIMBS][row] = low;
            columns[high_start][row] = high;
        }
        match prove_columns(columns, &public, zk_ace::stwo::air::private_note_air::blocks::ALL) {
            Ok(proof) => matches!(verify_fixture(&proof, &public), Ok(true)),
            Err(_) => false,
        }
    }

    #[test]
    fn pns11_refuses_a_forged_outflow_carry() {
        // Control: the harness yields a valid proof with the honest bits.
        assert!(prove_with_outflow_carry(M31(0), M31(1)));
        // The same carry of 2 with a non-boolean low bit: conservation holds,
        // only the bit constraint refuses it.
        assert!(!prove_with_outflow_carry(M31(2), M31(0)));
        // A claimed carry of 4 through a non-boolean high bit.
        assert!(!prove_with_outflow_carry(M31(0), M31(2)));
        // A carry of 3 does not balance limb 0.
        assert!(!prove_with_outflow_carry(M31(1), M31(1)));
    }

    #[test]
    fn a_proof_with_missing_trace_columns_is_rejected_without_a_panic() {
        let witness = spend();
        let mut public = unbound_pi(&witness);
        public.output_delivery = Some([0x10; 32]);
        let v9 = prove_fixture(&witness, &public).expect("v9 prove");

        // One main-trace column dropped from the samples and the queries.
        let profile = zk_ace::stwo::prover::PRIVATE_NOTE_PROOF_PROFILE;
        let mut truncated = zk_ace::stwo::prover::decode_proof(profile, &v9).unwrap();
        truncated.0.sampled_values[1].pop();
        truncated.0.queried_values[1].pop();
        let truncated = zk_ace::stwo::prover::encode_proof(profile, &truncated).unwrap();
        assert!(verify_fixture(&truncated, &public).is_err());

        // A whole v9 proof checked against the larger PNS10 layout.
        public.canonical_amounts = true;
        assert!(verify_fixture(&v9, &public).is_err());
    }

    #[test]
    fn the_private_note_envelope_rejects_another_profile_and_trailing_bytes() {
        let witness = spend();
        let mut public = unbound_pi(&witness);
        public.output_delivery = Some([0x10; 32]);
        let proof = prove_fixture(&witness, &public).expect("prove");
        assert_eq!(&proof[..8], b"ZKACEP01");
        assert!(verify_fixture(&proof, &public).unwrap());
        let mut trailing = proof.clone();
        trailing.push(0);
        assert!(verify_fixture(&trailing, &public).is_err());
        let mut profile = proof.clone();
        profile[8] ^= 1;
        assert!(verify_fixture(&profile, &public).is_err());
        let bare = proof[zk_ace::stwo::prover::PROOF_HEADER_LEN..].to_vec();
        assert!(verify_fixture(&bare, &public).is_err());
    }

    #[test]
    fn pns10_refuses_a_public_bytes32_word_that_encodes_as_zero() {
        use zk_ace::stwo::types::bytes_to_elements;

        // Raw bytes: the word FF FF FF 7F encodes as the limb
        // 2^31 - 1, zero in M31, so it stands for 00 00 00 00. Notes of an
        // asset whose second word is zero are spent here under a boundary
        // asset id whose second word is FF FF FF 7F, a different byte string.
        let mut witness = spend();
        witness.asset[1] = M31(0);
        for note in witness.inputs.iter_mut() {
            note.asset = witness.asset;
        }
        for note in witness.outputs.iter_mut() {
            note.asset = witness.asset;
        }
        witness.reanchor_inputs();
        let mut aliased_asset = zk_ace::stwo::types::bytes32_from_elements(&witness.asset);
        aliased_asset[4..8].copy_from_slice(&0x7FFF_FFFFu32.to_le_bytes());
        let mut legacy = unbound_pi(&witness);
        assert_ne!(bytes_to_elements(&aliased_asset), legacy.boundary_asset);
        legacy.boundary_asset = bytes_to_elements(&aliased_asset);

        // The historical circuit proves and accepts the aliased statement.
        let proof = prove_fixture(&witness, &legacy).expect("legacy circuit proves");
        assert!(verify_fixture(&proof, &legacy).unwrap());

        // PNS10 refuses it on both sides.
        let mut pns10 = legacy.clone();
        pns10.output_delivery = Some([0x10; 32]);
        pns10.canonical_amounts = true;
        let err = prove_fixture(&witness, &pns10).unwrap_err();
        assert!(format!("{err:?}").contains("not canonically encodable"), "{err:?}");
        let err = verify_fixture(&proof, &pns10).unwrap_err();
        assert!(format!("{err:?}").contains("not canonically encodable"), "{err:?}");
    }

    #[test]
    fn pns10_refuses_an_output_opening_word_that_encodes_as_zero() {
        // Private outputs: a transfer whose recipient or change
        // note carries the rho or rseed word FF FF FF 7F, the limb 2^31 - 1.
        let mut rho = spend();
        rho.outputs[0].rho[3] = M31(0x7FFF_FFFF);
        let mut rseed = spend();
        rseed.outputs[1].rseed[0] = M31(0x7FFF_FFFF);
        for witness in [rho, rseed] {
            let mut pns10 = unbound_pi(&witness);
            pns10.output_delivery = Some([0x10; 32]);
            pns10.canonical_amounts = true;
            let err = prove_fixture(&witness, &pns10).unwrap_err();
            assert!(format!("{err:?}").contains("not canonically encodable"), "{err:?}");

            // The opening differs from the canonical one only in bytes the
            // verifier never sees: in the field the limb is zero, so the
            // commitment and the statement are the same, and a trace written
            // with that limb proves exactly the canonical statement. There is
            // nothing further for the AIR to tell apart.
            let mut canonical = witness.clone();
            for note in canonical.outputs.iter_mut() {
                for limb in note.rho.iter_mut().chain(note.rseed.iter_mut()) {
                    if limb.0 == 0x7FFF_FFFF {
                        *limb = M31(0);
                    }
                }
            }
            let mut canonical_pi = unbound_pi(&canonical);
            canonical_pi.output_delivery = pns10.output_delivery;
            canonical_pi.canonical_amounts = true;
            assert_eq!(canonical_pi, pns10);
            let mut columns = main_trace(&witness).unwrap();
            columns.extend(canonical_amount_columns(&witness).unwrap());
            let proof = prove_columns(
                columns,
                &pns10,
                zk_ace::stwo::air::private_note_air::blocks::ALL,
            )
            .unwrap();
            assert!(verify_fixture(&proof, &canonical_pi).unwrap());
        }
    }
}
