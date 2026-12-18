//! Prover and verifier for the private-note AIR.
//!
//! Built on the same stwo pipeline the authorization circuit uses, so there is
//! one proving path to audit rather than two.

use super::private_note::PrivateNotePublicInputs;
use crate::ZkAceError;
use num_traits::Zero;
use stwo::core::fields::m31::M31;
use super::air::{
    private_note_air::PrivateNoteEval,
    private_note_schedule::{
        LOG_TRACE_SIZE, NUM_CANONICAL_AMOUNT_COLUMNS, NUM_INSTRUMENT_COLUMNS, NUM_MAIN_COLUMNS,
        NUM_OUTFLOW_CARRY_HIGH_COLUMNS, NUM_PREPROCESSED_COLUMNS,
    },
    private_note_trace::preprocessed_columns,
    schedule::coset_order_to_circle_domain_order,
};
use crate::stwo::{
    prover::{decode_proof, default_pcs_config, PRIVATE_NOTE_PROOF_PROFILE},
    types::ELEMENTS_PER_BYTES32,
};
use stwo::{
    core::{
        channel::{Blake2sChannel, Channel},
        fields::qm31::SecureField,
        poly::circle::CanonicCoset,
        vcs_lifted::blake2_merkle::{Blake2sMerkleChannel, Blake2sMerkleHasher},
    },
    prover::{
        backend::simd::SimdBackend,
        poly::{circle::{CircleEvaluation, PolyOps}, NaturalOrder},
        CommitmentSchemeProver,
    },
};
use stwo_constraint_framework::{FrameworkComponent, TraceLocationAllocator};

pub type PrivateNoteProof = Vec<u8>;

/// Mix every public-input limb into the Fiat–Shamir channel.
///
/// Prove and verify must call this with the same statement after
/// `config.mix_into` and before committing, so rewriting any public field —
/// notably `transparent_destination` — yields a different transcript and the
/// proof fails.
pub fn mix_public_inputs(channel: &mut Blake2sChannel, public: &PrivateNotePublicInputs) {
    channel.mix_u32s(&public_limbs(public));
    if let Some(delivery) = public.output_delivery {
        // Additional domain and all 256 digest bits. None preserves the historical v8 transcript.
        channel.mix_u32s(&[0x504e5309]);
        let words = std::array::from_fn::<_, 8, _>(|i| {
            u32::from_le_bytes(delivery[i * 4..i * 4 + 4].try_into().unwrap())
        });
        channel.mix_u32s(&words);
    }
}

/// Every public-input limb, in transcript order.
fn public_limbs(public: &PrivateNotePublicInputs) -> Vec<u32> {
    let mut limbs = Vec::with_capacity(
        2 + ELEMENTS_PER_BYTES32 * (5 + public.nullifiers.len() + public.output_commitments.len())
            + public.fee.len()
            + public.public_amount.len()
            + public.policy_epoch.len(),
    );
    limbs.push(public.kind.0);
    limbs.extend(public.boundary_asset.iter().map(|e| e.0));
    limbs.extend(public.note_root.iter().map(|e| e.0));
    for nullifier in &public.nullifiers {
        limbs.extend(nullifier.iter().map(|e| e.0));
    }
    for commitment in &public.output_commitments {
        limbs.extend(commitment.iter().map(|e| e.0));
    }
    limbs.extend(public.fee.iter().map(|e| e.0));
    limbs.extend(public.public_amount.iter().map(|e| e.0));
    limbs.extend(public.transparent_destination.iter().map(|e| e.0));
    limbs.extend(public.policy_pseudonym.iter().map(|e| e.0));
    limbs.extend(public.attribute_gate.iter().map(|e| e.0));
    limbs.extend(public.policy_epoch.iter().map(|e| e.0));
    limbs.push(public.operation_class.0);
    limbs.extend(public.trusted_issuer_root.iter().map(|e| e.0));
    limbs
}

/// PNS10: every public limb must be a reduced M31 value.
///
/// `bytes_to_elements` and `u64_to_domain_elements` carry a 32-bit word's low
/// 31 bits as they are, so a word whose low 31 bits are all ones arrives as
/// 2^31 - 1, which is zero in M31. The AIR reads limbs as field elements, so
/// a witness that satisfies the statement with that limb zero also proves the
/// statement with it all ones: one note could then be spent under two
/// nullifier byte strings, or one asset id could stand for another. The
/// amounts the AIR decomposes obey the same rule through their inverse
/// columns.
///
/// The prover also passes `opening_limbs`, the owner, `rho` and `rseed` limbs of
/// every output it creates, so each new note has one byte encoding too. Those
/// bytes never reach the verifier, and the trace holds field elements, in which
/// the two byte forms are the same value with the same commitment; the rule
/// for them is therefore applied where the opening is made, by the wallet's
/// generator and this check, not in the AIR.
pub fn check_canonical_limbs(
    public: &PrivateNotePublicInputs,
    opening_limbs: &[u32],
) -> Result<(), String> {
    if public.canonical_amounts
        && !public_limbs(public)
            .into_iter()
            .chain(opening_limbs.iter().copied())
            .all(crate::stwo::types::is_valid_m31_value)
    {
        return Err("private-note public input or output opening is not canonically encodable: \
                    a 32-bit word has all low 31 bits set, which is zero in M31"
            .into());
    }
    Ok(())
}

/// The private-note prover/verifier is present in this build.
pub const fn private_note_proofs_available() -> bool {
    true
}

type PrivateNotePreprocessedRoot =
    <Blake2sMerkleHasher as stwo::core::vcs_lifted::merkle_hasher::MerkleHasherLifted>::Hash;

fn expected_private_note_preprocessed_root(
    config: stwo::core::pcs::PcsConfig,
) -> PrivateNotePreprocessedRoot {
    use std::sync::OnceLock;
    static CACHE: OnceLock<PrivateNotePreprocessedRoot> = OnceLock::new();
    *CACHE.get_or_init(|| {
        let log_domain_size = LOG_TRACE_SIZE + config.fri_config.log_blowup_factor;
        let twiddles =
            SimdBackend::precompute_twiddles(CanonicCoset::new(log_domain_size).half_coset());
        let mut cs =
            CommitmentSchemeProver::<SimdBackend, Blake2sMerkleChannel>::new(config, &twiddles);
        let mut ch = Blake2sChannel::default();
        config.mix_into(&mut ch);
        let domain = CanonicCoset::new(LOG_TRACE_SIZE).circle_domain();
        let evals: Vec<CircleEvaluation<SimdBackend, M31, _>> = preprocessed_columns()
            .into_iter()
            .map(|col| {
                let cd = coset_order_to_circle_domain_order(&col);
                CircleEvaluation::<SimdBackend, M31, NaturalOrder>::new(
                    domain,
                    cd.into_iter().collect(),
                )
                .bit_reverse()
            })
            .collect();
        let mut pb = cs.tree_builder();
        pb.extend_evals(evals);
        pb.commit(&mut ch);
        cs.roots()[0]
    })
}

/// Force the private-note preprocessed-root cache to fill before consensus.
pub fn warmup_private_note_verifier() {
    let _ = expected_private_note_preprocessed_root(default_pcs_config());
}

/// Verify a private-note Circle STARK against public inputs.
pub fn verify_private_note(
    proof_bytes: &PrivateNoteProof,
    public_inputs: &PrivateNotePublicInputs,
) -> Result<bool, ZkAceError> {
    check_canonical_limbs(public_inputs, &[]).map_err(ZkAceError::VerificationFailed)?;
    let proof = decode_proof(PRIVATE_NOTE_PROOF_PROFILE, proof_bytes)?;
    let config = default_pcs_config();
    let eval = PrivateNoteEval::new(public_inputs.clone());
    let mut location_allocator = TraceLocationAllocator::default();
    let component = FrameworkComponent::new(&mut location_allocator, eval, SecureField::zero());
    let mut channel = Blake2sChannel::default();
    config.mix_into(&mut channel);
    mix_public_inputs(&mut channel, public_inputs);
    let mut commitment_scheme =
        stwo::core::pcs::CommitmentSchemeVerifier::<Blake2sMerkleChannel>::new(config);

    let expected_preprocessed = expected_private_note_preprocessed_root(config);
    let supplied_preprocessed = *proof
        .commitments
        .first()
        .ok_or_else(|| ZkAceError::VerificationFailed("missing preprocessed commitment".into()))?;
    if supplied_preprocessed != expected_preprocessed {
        return Err(ZkAceError::VerificationFailed(
            "private-note preprocessed trace commitment mismatch".into(),
        ));
    }

    let prep_sizes: Vec<u32> = vec![LOG_TRACE_SIZE; NUM_PREPROCESSED_COLUMNS];
    commitment_scheme.commit(supplied_preprocessed, &prep_sizes, &mut channel);
    let mut main_columns = NUM_MAIN_COLUMNS;
    if public_inputs.canonical_amounts {
        main_columns += NUM_CANONICAL_AMOUNT_COLUMNS;
    }
    if public_inputs.two_bit_outflow_carry {
        main_columns += NUM_OUTFLOW_CARRY_HIGH_COLUMNS;
    }
    if public_inputs.instrument_settlement {
        main_columns += NUM_INSTRUMENT_COLUMNS;
    }
    let trace_sizes: Vec<u32> = vec![LOG_TRACE_SIZE; main_columns];
    commitment_scheme.commit(
        *proof
            .commitments
            .get(1)
            .ok_or_else(|| ZkAceError::VerificationFailed("missing trace commitment".into()))?,
        &trace_sizes,
        &mut channel,
    );
    let components: Vec<&dyn stwo::core::air::Component> = vec![&component];
    super::verify_untrusted_stark(&components, &mut channel, &mut commitment_scheme, proof)?;
    Ok(true)
}
