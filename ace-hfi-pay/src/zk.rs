//! HFI Pay claim ZK proof helpers (Groth16/BN254).
//!
//! This module provides the Groth16 claim circuit for key generation and the
//! verifier. It has no prover: the witness is REV, which never leaves ace-gf.
//! A proof demonstrates knowledge of a private
//! `rev` such that:
//!
//! 1. `identity_commitment = Poseidon(rev)`
//! 2. `auth_commitment = Poseidon(rev, binding_epoch)`
//! 3. `claim_message_digest = Poseidon(claim_limbs)` (in-circuit)
//! 4. Public `intent_id` / `blinded_binding` / `binding_epoch` / `claim_nonce`
//!    match the corresponding claim limbs (chain still checks
//!    `blinded_binding = Poseidon("HFIB" || auth_commitment || intent_id)`)

use ark_bn254::{Bn254, Fr};
use ark_ff::PrimeField;
use ark_groth16::Groth16;
use ark_serialize::CanonicalDeserialize;
use ark_snark::SNARK;
use sha2::{Digest, Sha256};

/// Convert a BN254 Fr field element to a fixed 32-byte big-endian array.
pub fn fr_to_fixed_be_bytes(fr: &Fr) -> [u8; 32] {
    let bigint = fr.into_bigint();
    let limbs = bigint.as_ref(); // [u64; 4] little-endian limbs
    let mut out = [0u8; 32];
    // Write limbs in big-endian order: highest limb first
    for (i, limb) in limbs.iter().rev().enumerate() {
        let start = i * 8;
        out[start..start + 8].copy_from_slice(&limb.to_be_bytes());
    }
    out
}

/// Convert a 32-byte big-endian array to a BN254 Fr field element.
pub fn fr_from_fixed_be_bytes(bytes: &[u8; 32]) -> Fr {
    let mut le = *bytes;
    le.reverse();
    Fr::from_le_bytes_mod_order(&le)
}

/// ZK public inputs for an HFI Pay claim proof.
///
/// These are the values visible to the verifier.  The prover demonstrates
/// knowledge of a private `rev` that ties them together.
#[derive(Debug, Clone)]
pub struct HfiPayClaimZkPublicInputs {
    pub identity_commitment: Fr,
    pub auth_commitment: Fr,
    pub claim_message_digest: [u8; 32],
    pub binding_epoch: Fr,
    pub blinded_binding: [u8; 32],
    pub intent_id: [u8; 32],
    pub claim_nonce: Fr,
}

impl HfiPayClaimZkPublicInputs {
    /// Flatten to a vector of Fr elements in circuit-allocation order.
    fn to_fr_vec(&self) -> Vec<Fr> {
        vec![
            self.identity_commitment,
            self.auth_commitment,
            fr_from_fixed_be_bytes(&self.claim_message_digest),
            self.binding_epoch,
            fr_from_fixed_be_bytes(&self.blinded_binding),
            fr_from_fixed_be_bytes(&self.intent_id),
            self.claim_nonce,
        ]
    }
}

/// Serialize public inputs to a vector of hex-encoded Fr elements.
pub fn hfipay_claim_public_inputs_to_hex_vec(pi: &HfiPayClaimZkPublicInputs) -> Vec<String> {
    pi.to_fr_vec()
        .iter()
        .map(|fr| hex::encode(fr_to_fixed_be_bytes(fr)))
        .collect()
}

/// Parse public inputs from a vector of hex-encoded Fr elements.
pub fn hfipay_claim_public_inputs_from_hex_vec(
    hex_vec: &[String],
) -> Result<HfiPayClaimZkPublicInputs, String> {
    if hex_vec.len() != 7 {
        return Err(format!(
            "expected 7 public input elements, got {}",
            hex_vec.len()
        ));
    }
    let parse = |i: usize| -> Result<Fr, String> {
        let bytes =
            hex::decode(&hex_vec[i]).map_err(|e| format!("invalid hex at index {i}: {e}"))?;
        if bytes.len() != 32 {
            return Err(format!(
                "expected 32 bytes at index {i}, got {}",
                bytes.len()
            ));
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&bytes);
        Ok(fr_from_fixed_be_bytes(&arr))
    };
    let parse_bytes32 = |i: usize| -> Result<[u8; 32], String> {
        let bytes =
            hex::decode(&hex_vec[i]).map_err(|e| format!("invalid hex at index {i}: {e}"))?;
        if bytes.len() != 32 {
            return Err(format!(
                "expected 32 bytes at index {i}, got {}",
                bytes.len()
            ));
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&bytes);
        Ok(arr)
    };

    Ok(HfiPayClaimZkPublicInputs {
        identity_commitment: parse(0)?,
        auth_commitment: parse(1)?,
        claim_message_digest: parse_bytes32(2)?,
        binding_epoch: parse(3)?,
        blinded_binding: parse_bytes32(4)?,
        intent_id: parse_bytes32(5)?,
        claim_nonce: parse(6)?,
    })
}

/// Verify an HFI Pay claim Groth16 proof from serialized bytes.
pub fn hfipay_claim_verify_from_bytes(
    vk_bytes: &[u8],
    proof_bytes: &[u8],
    public_inputs: &HfiPayClaimZkPublicInputs,
) -> Result<bool, String> {
    let vk = ark_groth16::VerifyingKey::<Bn254>::deserialize_compressed(vk_bytes)
        .map_err(|e| format!("failed to deserialize verifying key: {e}"))?;
    let pi_vec = public_inputs.to_fr_vec();
    let vk_pi_count = vk.gamma_abc_g1.len().saturating_sub(1);
    if pi_vec.len() != vk_pi_count {
        return Err(format!(
            "HFI Pay claim verifying key does not match this circuit: VK expects {vk_pi_count} public inputs, \
             proof supplies {} — use zkace_hfipay_claim_vk.bin that is the Groth16 pair of the browser \
             proving key (zkace_hfipay_claim_pk.bin / same ace-hfi-pay revision)",
            pi_vec.len()
        ));
    }
    let proof = ark_groth16::Proof::<Bn254>::deserialize_compressed(proof_bytes)
        .map_err(|e| format!("failed to deserialize proof: {e}"))?;
    let pvk = ark_groth16::prepare_verifying_key(&vk);
    Groth16::<Bn254>::verify_with_processed_vk(&pvk, &pi_vec, &proof)
        .map_err(|e| format!("verification error: {e}"))
}

/// Domain tag for same-chain Poseidon claim transcripts ("HFI1").
pub const HFIPAY_CLAIM_POSEIDON_DOMAIN_SAME: u64 = 0x4846_4931;
/// Domain tag for cross-VM Poseidon claim transcripts ("HFI2").
pub const HFIPAY_CLAIM_POSEIDON_DOMAIN_CROSS: u64 = 0x4846_4932;
/// Domain tag for blinded-binding Poseidon (`ρ = Poseidon("HFIB", u_B, intentId)`).
pub const HFIPAY_BIND_POSEIDON_DOMAIN: u64 = 0x4846_4942;
/// Domain tag for withdraw Poseidon transcripts ("HFIW").
pub const HFIPAY_WITHDRAW_POSEIDON_DOMAIN: u64 = 0x4846_4957;
/// Deployment-isolation limb mixed into the non-circuit authorization
/// transcripts (withdraw / refund).
///
/// The SHA-256 digests these replaced carried `ace-hfi-pay:v1` for exactly this
/// reason: without it, an authorization signed for one deployment verifies on
/// another whenever the remaining fields line up. The type tags below separate
/// *kinds* of digest, not deployments.
///
/// `claim` and `blinded_binding` do not carry it yet: their limb layout is
/// fixed by the STARK AIR (`HFIPAY_CLAIM_LIMBS`) and the Groth16 circuit, so
/// adding a limb there needs a circuit bump and a proving-key regeneration.
/// `intent_id` is not random: 0x07 requires
/// `derive_intent_id(creator id_com, create nonce)`. A native creator's id_com
/// includes the chain id, so its intent ids differ across networks; a creator
/// whose id_com is the same on every network (e.g. a legacy EVM alias) gets the
/// same `intent_id` for the same nonce, so these two transcripts are not
/// deployment-separated for it until the circuit gains the deployment limb.
pub fn hfipay_deployment_domain() -> Fr {
    use sha2::{Digest, Sha256};
    let digest: [u8; 32] = Sha256::digest(b"ace-hfi-pay:v1").into();
    Fr::from_le_bytes_mod_order(&digest)
}

/// Domain tag for refund Poseidon transcripts ("HFIR").
pub const HFIPAY_REFUND_POSEIDON_DOMAIN: u64 = 0x4846_4952;

/// Number of Fr limbs in the Groth16 claim Poseidon transcript.
pub const HFIPAY_CLAIM_POSEIDON_LIMBS: usize = 12;

/// Intent-specific blinded binding via BN254 Poseidon.
///
/// `ρ = Poseidon(HFIB, u_B, intent_id)` encoded as 32-byte BE Fr.
/// Replaces the previous SHA-256(`hfipay:bind` ‖ …) so AR-ACE and ZK paths
/// share one Poseidon binding primitive.
pub fn compute_hfipay_blinded_binding(
    claim_binding_handle: &[u8; 32],
    intent_id: &[u8; 32],
) -> [u8; 32] {
    let digest = poseidon_hash(&[
        Fr::from(HFIPAY_BIND_POSEIDON_DOMAIN),
        fr_from_fixed_be_bytes(claim_binding_handle),
        fr_from_fixed_be_bytes(intent_id),
    ]);
    fr_to_fixed_be_bytes(&digest)
}

/// Encode the public claim transcript into BN254 Fr limbs for in-circuit Poseidon.
///
/// Layout:
///  0: domain, 1: source_chain_tag, 2: mint_flag, 3: mint,
///  4: binding_epoch, 5: intent_id, 6: blinded_binding, 7: amount,
///  8: dest_chain_tag, 9: destination (32-byte padded), 10: expiry, 11: nonce.
pub fn encode_hfipay_claim_limbs_fr(
    cross_vm: bool,
    source_chain_tag: u8,
    mint: Option<&[u8; 32]>,
    binding_epoch: u64,
    intent_id: &[u8; 32],
    blinded_binding: &[u8; 32],
    amount: u64,
    dest_chain_tag: u8,
    destination: &[u8],
    expiry: u64,
    nonce: u64,
) -> Result<[Fr; HFIPAY_CLAIM_POSEIDON_LIMBS], String> {
    if destination.len() > 32 {
        return Err(format!(
            "HFI claim destination is {} bytes; Poseidon transcript pads to at most 32",
            destination.len()
        ));
    }
    let mut limbs = [Fr::zero(); HFIPAY_CLAIM_POSEIDON_LIMBS];
    limbs[0] = Fr::from(if cross_vm {
        HFIPAY_CLAIM_POSEIDON_DOMAIN_CROSS
    } else {
        HFIPAY_CLAIM_POSEIDON_DOMAIN_SAME
    });
    limbs[1] = Fr::from(source_chain_tag as u64);
    match mint {
        Some(m) => {
            limbs[2] = Fr::from(1u64);
            limbs[3] = fr_from_fixed_be_bytes(m);
        }
        None => {
            limbs[2] = Fr::from(0u64);
        }
    }
    limbs[4] = Fr::from(binding_epoch);
    limbs[5] = fr_from_fixed_be_bytes(intent_id);
    limbs[6] = fr_from_fixed_be_bytes(blinded_binding);
    limbs[7] = Fr::from(amount);
    limbs[8] = Fr::from(dest_chain_tag as u64);
    let mut dest = [0u8; 32];
    dest[..destination.len()].copy_from_slice(destination);
    limbs[9] = fr_from_fixed_be_bytes(&dest);
    limbs[10] = Fr::from(expiry);
    limbs[11] = Fr::from(nonce);
    Ok(limbs)
}

/// Poseidon-BN254 digest of claim limbs, encoded as 32-byte BE field element.
pub fn claim_poseidon_digest_bytes(limbs: &[Fr; HFIPAY_CLAIM_POSEIDON_LIMBS]) -> [u8; 32] {
    fr_to_fixed_be_bytes(&poseidon_hash(limbs))
}

/// Compute the HFI Pay claim message digest (Poseidon-BN254 of claim limbs).
///
/// Used by both the Groth16 circuit public inputs and Ed25519
/// [`crate::auth::claim_message`] so AR-ACE and ZK authorize the same transcript.
pub fn compute_hfipay_claim_message_digest(
    chain_tag: u8,
    mint: Option<&[u8; 32]>,
    binding_epoch: u64,
    intent_id: &[u8; 32],
    blinded_binding: &[u8; 32],
    amount: u64,
    destination: &[u8],
    expiry: u64,
    nonce: u64,
) -> [u8; 32] {
    let limbs = encode_hfipay_claim_limbs_fr(
        false,
        chain_tag,
        mint,
        binding_epoch,
        intent_id,
        blinded_binding,
        amount,
        chain_tag,
        destination,
        expiry,
        nonce,
    )
    .expect("destination length checked by encode");
    claim_poseidon_digest_bytes(&limbs)
}

/// Cross-VM Poseidon claim digest (domain tag HFI2, includes dest chain tag).
pub fn compute_hfipay_cross_claim_message_digest(
    source_chain_tag: u8,
    mint: Option<&[u8; 32]>,
    binding_epoch: u64,
    intent_id: &[u8; 32],
    blinded_binding: &[u8; 32],
    amount: u64,
    dest_chain_tag: u8,
    destination: &[u8],
    expiry: u64,
    nonce: u64,
) -> [u8; 32] {
    let limbs = encode_hfipay_claim_limbs_fr(
        true,
        source_chain_tag,
        mint,
        binding_epoch,
        intent_id,
        blinded_binding,
        amount,
        dest_chain_tag,
        destination,
        expiry,
        nonce,
    )
    .expect("destination length checked by encode");
    claim_poseidon_digest_bytes(&limbs)
}

// ── Minimal Poseidon hash (BN254) ──────────────────────────────────────────
//
// Simplified Poseidon for the HFI Pay claim circuit.

use ark_ff::{Field, One, Zero};

const WIDTH: usize = 3;
const RATE: usize = 2;
const CAPACITY: usize = 1;
const FULL_ROUNDS_BEGIN: usize = 4;
const PARTIAL_ROUNDS: usize = 56;
const FULL_ROUNDS_END: usize = 4;
const TOTAL_ROUNDS: usize = FULL_ROUNDS_BEGIN + PARTIAL_ROUNDS + FULL_ROUNDS_END;

fn round_constants() -> &'static Vec<[Fr; WIDTH]> {
    use std::sync::OnceLock;
    static RC: OnceLock<Vec<[Fr; WIDTH]>> = OnceLock::new();
    RC.get_or_init(|| {
        let mut rc = Vec::with_capacity(TOTAL_ROUNDS);
        for round in 0..TOTAL_ROUNDS {
            let mut row = [Fr::zero(); WIDTH];
            for index in 0..WIDTH {
                let mut hasher = Sha256::new();
                hasher.update(format!("ACE-ZK-POSEIDON-BN254-RC-{round}-{index}").as_bytes());
                let hash = hasher.finalize();
                let mut bytes = [0u8; 32];
                bytes[..31].copy_from_slice(&hash[..31]);
                row[index] = Fr::from_le_bytes_mod_order(&bytes);
            }
            rc.push(row);
        }
        rc
    })
}

fn mds_matrix() -> [[Fr; WIDTH]; WIDTH] {
    let two = Fr::from(2u64);
    let one = Fr::one();
    [[two, one, one], [one, two, one], [one, one, two]]
}

#[inline]
fn sbox(x: Fr) -> Fr {
    let x2 = x.square();
    let x4 = x2.square();
    x4 * x
}

fn apply_mds(state: &mut [Fr; WIDTH]) {
    let mds = mds_matrix();
    let old = *state;
    for i in 0..WIDTH {
        state[i] = Fr::zero();
        for j in 0..WIDTH {
            state[i] += mds[i][j] * old[j];
        }
    }
}

fn full_round(state: &mut [Fr; WIDTH], rc: &[Fr; WIDTH]) {
    for i in 0..WIDTH {
        state[i] = sbox(state[i]);
    }
    apply_mds(state);
    for i in 0..WIDTH {
        state[i] += rc[i];
    }
}

fn partial_round(state: &mut [Fr; WIDTH], rc: &[Fr; WIDTH]) {
    state[0] = sbox(state[0]);
    apply_mds(state);
    for i in 0..WIDTH {
        state[i] += rc[i];
    }
}

fn poseidon_permutation(state: &mut [Fr; WIDTH]) {
    let rc = round_constants();
    let mut round = 0;
    for _ in 0..FULL_ROUNDS_BEGIN {
        full_round(state, &rc[round]);
        round += 1;
    }
    for _ in 0..PARTIAL_ROUNDS {
        partial_round(state, &rc[round]);
        round += 1;
    }
    for _ in 0..FULL_ROUNDS_END {
        full_round(state, &rc[round]);
        round += 1;
    }
}

fn poseidon_hash(inputs: &[Fr]) -> Fr {
    let mut state = [Fr::zero(); WIDTH];
    state[0] = Fr::from(inputs.len() as u64);
    let mut rate_idx = 0;
    for &element in inputs {
        state[CAPACITY + rate_idx] += element;
        rate_idx += 1;
        if rate_idx == RATE {
            poseidon_permutation(&mut state);
            rate_idx = 0;
        }
    }
    poseidon_permutation(&mut state);
    state[CAPACITY]
}

// ── HFI Pay Claim Circuit ──────────────────────────────────────────────────

use ark_r1cs_std::fields::fp::FpVar;
use ark_r1cs_std::prelude::*;
use ark_relations::r1cs::{ConstraintSynthesizer, ConstraintSystemRef, SynthesisError};

/// Groth16 circuit for HFI Pay claim verification.
///
/// The circuit enforces:
/// 1. `identity_commitment == Poseidon(rev)`
/// 2. `auth_commitment == Poseidon(rev, binding_epoch)`
/// 3. `claim_message_digest == Poseidon(claim_limbs)` (full claim transcript)
/// 4. Public epoch / intent_id / blinded_binding / nonce match claim limbs
///
/// The circuit carries no assignment: it serves key generation only, which
/// needs the constraint shape and no witness value.
#[derive(Clone)]
pub struct HfiPayClaimCircuit;

/// Assignment closure for every variable: key generation never evaluates it.
fn unassigned() -> Result<Fr, SynthesisError> {
    Err(SynthesisError::AssignmentMissing)
}

impl ConstraintSynthesizer<Fr> for HfiPayClaimCircuit {
    fn generate_constraints(self, cs: ConstraintSystemRef<Fr>) -> Result<(), SynthesisError> {
        // Witness (private)
        let rev_var = FpVar::new_witness(cs.clone(), unassigned)?;

        // Public inputs
        let id_com_var = FpVar::new_input(cs.clone(), unassigned)?;
        let auth_com_var = FpVar::new_input(cs.clone(), unassigned)?;
        let digest_var = FpVar::new_input(cs.clone(), unassigned)?;
        let epoch_var = FpVar::new_input(cs.clone(), unassigned)?;
        let binding_var = FpVar::new_input(cs.clone(), unassigned)?;
        let intent_var = FpVar::new_input(cs.clone(), unassigned)?;
        let nonce_var = FpVar::new_input(cs.clone(), unassigned)?;

        // Claim transcript limbs (private).
        let mut limb_vars = Vec::with_capacity(HFIPAY_CLAIM_POSEIDON_LIMBS);
        for _ in 0..HFIPAY_CLAIM_POSEIDON_LIMBS {
            limb_vars.push(FpVar::new_witness(cs.clone(), unassigned)?);
        }

        // C1: identity_commitment == Poseidon(rev)
        let computed_id_com = poseidon_hash_var(&[rev_var.clone()])?;
        id_com_var.enforce_equal(&computed_id_com)?;

        // C2: auth_commitment == Poseidon(rev, binding_epoch)
        let computed_auth = poseidon_hash_var(&[rev_var, epoch_var.clone()])?;
        auth_com_var.enforce_equal(&computed_auth)?;

        // C3: claim_message_digest == Poseidon(claim_limbs)
        let computed_digest = poseidon_hash_var(&limb_vars)?;
        digest_var.enforce_equal(&computed_digest)?;

        // C4: public binding fields equal the absorbed limbs
        // [4]=epoch, [5]=intent_id, [6]=blinded_binding, [11]=nonce
        limb_vars[4].enforce_equal(&epoch_var)?;
        limb_vars[5].enforce_equal(&intent_var)?;
        limb_vars[6].enforce_equal(&binding_var)?;
        limb_vars[11].enforce_equal(&nonce_var)?;

        Ok(())
    }
}

/// Blank circuit for trusted setup / keygen (`Groth16::circuit_specific_setup`).
pub fn hfipay_claim_circuit_for_keygen() -> HfiPayClaimCircuit {
    HfiPayClaimCircuit
}

// ── In-circuit Poseidon (R1CS) ─────────────────────────────────────────────

fn sbox_var(x: &FpVar<Fr>) -> Result<FpVar<Fr>, SynthesisError> {
    let x2 = x * x;
    let x4 = &x2 * &x2;
    Ok(&x4 * x)
}

fn apply_mds_var(state: &mut [FpVar<Fr>; WIDTH]) {
    let mds = mds_matrix();
    let old = state.clone();
    for i in 0..WIDTH {
        state[i] = FpVar::zero();
        for j in 0..WIDTH {
            state[i] = &state[i] + &(&old[j] * FpVar::constant(mds[i][j]));
        }
    }
}

fn full_round_var(state: &mut [FpVar<Fr>; WIDTH], rc: &[Fr; WIDTH]) -> Result<(), SynthesisError> {
    for i in 0..WIDTH {
        state[i] = sbox_var(&state[i])?;
    }
    apply_mds_var(state);
    for i in 0..WIDTH {
        state[i] = &state[i] + FpVar::constant(rc[i]);
    }
    Ok(())
}

fn partial_round_var(
    state: &mut [FpVar<Fr>; WIDTH],
    rc: &[Fr; WIDTH],
) -> Result<(), SynthesisError> {
    state[0] = sbox_var(&state[0])?;
    apply_mds_var(state);
    for i in 0..WIDTH {
        state[i] = &state[i] + FpVar::constant(rc[i]);
    }
    Ok(())
}

fn poseidon_permutation_var(state: &mut [FpVar<Fr>; WIDTH]) -> Result<(), SynthesisError> {
    let rc = round_constants();
    let mut round = 0;
    for _ in 0..FULL_ROUNDS_BEGIN {
        full_round_var(state, &rc[round])?;
        round += 1;
    }
    for _ in 0..PARTIAL_ROUNDS {
        partial_round_var(state, &rc[round])?;
        round += 1;
    }
    for _ in 0..FULL_ROUNDS_END {
        full_round_var(state, &rc[round])?;
        round += 1;
    }
    Ok(())
}

fn poseidon_hash_var(inputs: &[FpVar<Fr>]) -> Result<FpVar<Fr>, SynthesisError> {
    let mut state: [FpVar<Fr>; WIDTH] = [
        FpVar::constant(Fr::from(inputs.len() as u64)),
        FpVar::zero(),
        FpVar::zero(),
    ];
    let mut rate_idx = 0;
    for element in inputs {
        state[CAPACITY + rate_idx] = &state[CAPACITY + rate_idx] + element;
        rate_idx += 1;
        if rate_idx == RATE {
            poseidon_permutation_var(&mut state)?;
            rate_idx = 0;
        }
    }
    poseidon_permutation_var(&mut state)?;
    Ok(state[CAPACITY].clone())
}

/// Poseidon-BN254 withdraw authorization digest.
///
/// Layout: domain, chain_tag, mint_flag, mint, deposit, dest, amount, nonce, deadline.
pub fn compute_hfipay_withdraw_message_digest(
    chain_tag: u8,
    mint: Option<&[u8; 32]>,
    deposit_address: &[u8; 32],
    dest: &[u8; 32],
    amount: u64,
    nonce: u64,
    deadline: u64,
) -> [u8; 32] {
    let mut limbs = vec![
        Fr::from(HFIPAY_WITHDRAW_POSEIDON_DOMAIN),
        hfipay_deployment_domain(),
        Fr::from(chain_tag as u64),
    ];
    match mint {
        Some(m) => {
            limbs.push(Fr::from(1u64));
            limbs.push(fr_from_fixed_be_bytes(m));
        }
        None => {
            limbs.push(Fr::from(0u64));
            limbs.push(Fr::zero());
        }
    }
    limbs.push(fr_from_fixed_be_bytes(deposit_address));
    limbs.push(fr_from_fixed_be_bytes(dest));
    limbs.push(Fr::from(amount));
    limbs.push(Fr::from(nonce));
    limbs.push(Fr::from(deadline));
    fr_to_fixed_be_bytes(&poseidon_hash(&limbs))
}

/// Poseidon-BN254 refund authorization digest.
///
/// Layout: domain, deployment, chain_tag, mint_flag, mint, intent_id,
/// blinded_binding, amount, refund_authorizer, refund_dest, expiry, nonce.
pub fn compute_hfipay_refund_message_digest(
    chain_tag: u8,
    mint: Option<&[u8; 32]>,
    intent_id: &[u8; 32],
    blinded_binding: &[u8; 32],
    amount: u64,
    refund_authorizer: &[u8; 32],
    refund_dest: &[u8; 32],
    expiry: u64,
    nonce: u64,
) -> [u8; 32] {
    let mut limbs = vec![
        Fr::from(HFIPAY_REFUND_POSEIDON_DOMAIN),
        hfipay_deployment_domain(),
        Fr::from(chain_tag as u64),
    ];
    match mint {
        Some(m) => {
            limbs.push(Fr::from(1u64));
            limbs.push(fr_from_fixed_be_bytes(m));
        }
        None => {
            limbs.push(Fr::from(0u64));
            limbs.push(Fr::zero());
        }
    }
    limbs.push(fr_from_fixed_be_bytes(intent_id));
    limbs.push(fr_from_fixed_be_bytes(blinded_binding));
    limbs.push(Fr::from(amount));
    limbs.push(fr_from_fixed_be_bytes(refund_authorizer));
    limbs.push(fr_from_fixed_be_bytes(refund_dest));
    limbs.push(Fr::from(expiry));
    limbs.push(Fr::from(nonce));
    fr_to_fixed_be_bytes(&poseidon_hash(&limbs))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fr_be_bytes_roundtrip() {
        let fr = Fr::from(123456u64);
        let bytes = fr_to_fixed_be_bytes(&fr);
        let recovered = fr_from_fixed_be_bytes(&bytes);
        assert_eq!(fr, recovered);
    }

    #[test]
    fn groth16_vk_instance_count_matches_to_fr_vec() {
        use ark_groth16::Groth16;
        use ark_snark::SNARK;
        use ark_std::rand::rngs::StdRng;
        use ark_std::rand::SeedableRng;

        let mut rng = StdRng::seed_from_u64(42);
        let (_pk, vk) =
            Groth16::<Bn254>::circuit_specific_setup(hfipay_claim_circuit_for_keygen(), &mut rng)
                .unwrap();
        let vk_pi = vk.gamma_abc_g1.len().saturating_sub(1);
        let mut d = [0u8; 32];
        d[31] = 1;
        let pi = HfiPayClaimZkPublicInputs {
            identity_commitment: Fr::from(1u64),
            auth_commitment: Fr::from(2u64),
            claim_message_digest: d,
            binding_epoch: Fr::from(3u64),
            blinded_binding: d,
            intent_id: d,
            claim_nonce: Fr::from(4u64),
        };
        assert_eq!(
            pi.to_fr_vec().len(),
            vk_pi,
            "HfiPayClaimZkPublicInputs::to_fr_vec length must match Groth16 VK (gamma_abc_g1.len()-1)"
        );
    }

    #[test]
    fn claim_poseidon_digest_binds_destination() {
        let intent = [0x11u8; 32];
        let blinded = [0x22u8; 32];
        let d1 = compute_hfipay_claim_message_digest(
            1,
            None,
            42,
            &intent,
            &blinded,
            100,
            &[0xAA, 0xBB],
            99,
            7,
        );
        let d2 = compute_hfipay_claim_message_digest(
            1,
            None,
            42,
            &intent,
            &blinded,
            100,
            &[0xAA, 0xBC],
            99,
            7,
        );
        assert_ne!(d1, d2);
    }

    #[test]
    fn public_inputs_hex_roundtrip() {
        let mut claim_digest = [0u8; 32];
        claim_digest[31] = 0xAA;
        let mut blinded = [0u8; 32];
        blinded[31] = 0xBB;
        let mut intent = [0u8; 32];
        intent[31] = 0xCC;

        let pi = HfiPayClaimZkPublicInputs {
            identity_commitment: Fr::from(1u64),
            auth_commitment: Fr::from(2u64),
            claim_message_digest: claim_digest,
            binding_epoch: Fr::from(3u64),
            blinded_binding: blinded,
            intent_id: intent,
            claim_nonce: Fr::from(0u64),
        };
        let hex_vec = hfipay_claim_public_inputs_to_hex_vec(&pi);
        assert_eq!(hex_vec.len(), 7);
        let recovered = hfipay_claim_public_inputs_from_hex_vec(&hex_vec).unwrap();
        assert_eq!(recovered.identity_commitment, pi.identity_commitment);
        assert_eq!(recovered.auth_commitment, pi.auth_commitment);
        assert_eq!(recovered.claim_message_digest, pi.claim_message_digest);
        assert_eq!(recovered.binding_epoch, pi.binding_epoch);
        assert_eq!(recovered.blinded_binding, pi.blinded_binding);
        assert_eq!(recovered.intent_id, pi.intent_id);
        assert_eq!(recovered.claim_nonce, pi.claim_nonce);
    }

    #[test]
    fn ed25519_claim_message_matches_poseidon_digest() {
        use crate::auth::claim_message;
        use crate::intent::{ChainId, VmAddress};
        use ace_model::account::AccountId;

        let intent_id = [0x11u8; 32];
        let blinded = crate::compute_blinded_binding(&[0x22u8; 32], &intent_id);
        let dest = VmAddress::Native(AccountId::from_bytes([0x33u8; 32]));
        let via_auth = claim_message(
            ChainId::Native,
            None,
            7,
            &intent_id,
            &blinded,
            100,
            &dest,
            9_000,
            1,
        );
        let via_zk = compute_hfipay_claim_message_digest(
            ChainId::Native.tag(),
            None,
            7,
            &intent_id,
            &blinded,
            100,
            &dest.to_auth_bytes(),
            9_000,
            1,
        );
        assert_eq!(via_auth, via_zk);
    }

    /// Pins the withdraw/refund transcripts so the deployment-isolation limb
    /// cannot be dropped again without a visible break. These digests are not
    /// circuit-bound, so the limb is free to carry here.
    #[test]
    fn withdraw_and_refund_goldens_carry_the_deployment_domain() {
        let w =
            compute_hfipay_withdraw_message_digest(1, None, &[0x01u8; 32], &[0x02u8; 32], 7, 9, 11);
        let r = compute_hfipay_refund_message_digest(
            1,
            None,
            &[0x03u8; 32],
            &[0x04u8; 32],
            7,
            &[0x05u8; 32],
            &[0x06u8; 32],
            9,
            11,
        );
        assert_eq!(
            hex::encode(w),
            "08474b197ecb94a14735803a9798f9f4577ac293f182b46f359ed421d27ba810"
        );
        assert_eq!(
            hex::encode(r),
            "10d3c64c95163c5c8efa60ff2e0b8acdbb9af0756ba545a86fca2598bd0ad0e2"
        );
        assert_ne!(w, r, "type domains must separate withdraw from refund");
        // The deployment limb is a distinct field element, not a repeat of the
        // type tag.
        assert_ne!(
            hfipay_deployment_domain(),
            Fr::from(HFIPAY_WITHDRAW_POSEIDON_DOMAIN)
        );
    }

    #[test]
    fn blinded_binding_poseidon_golden() {
        let handle = [0xAAu8; 32];
        let intent = [0xBBu8; 32];
        let rho = compute_hfipay_blinded_binding(&handle, &intent);
        assert_eq!(
            hex::encode(rho),
            "20c32b7d11f553f1da481a3629298911cbc72e79f4c268fb00cb1168b2918cb7"
        );
        assert_eq!(rho, crate::compute_blinded_binding(&handle, &intent));
        // Must differ from legacy SHA-256 bind.
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        h.update(b"hfipay:bind");
        h.update(handle);
        h.update(intent);
        let legacy: [u8; 32] = h.finalize().into();
        assert_ne!(rho, legacy);
    }
}
