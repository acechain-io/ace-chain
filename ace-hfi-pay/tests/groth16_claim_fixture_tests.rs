//! Verifier coverage for the HFI Pay claim Groth16 proof (claim opcode 0x06).
//!
//! The tree has no Groth16 claim prover: its witness is REV, which never leaves
//! ace-gf. The proof in
//! `fixtures/hfipay_claim_groth16_proof.json` was therefore produced once, at
//! f2b30736 (the last revision with `hfipay_claim_prove_and_serialize`), with the
//! committed proving key `ace-portal/public/zkace_hfipay_claim_pk.bin`, whose
//! embedded verifying key equals `ace-rpc/assets/zkace_hfipay_claim_vk.bin`. The
//! witness was a throwaway field element drawn from `StdRng::seed_from_u64(0x0606)`
//! that belongs to no wallet; the same RNG then drove the prover. The claim was
//! chain tag 1, no mint, binding epoch 9, intent id `[0x33; 32]`, amount 1000,
//! destination `DE AD`, expiry 1_700_000_000 and nonce 3. The fixture holds only
//! the compressed proof bytes and the seven public inputs, as produced by
//! `hfipay_claim_public_inputs_to_hex_vec`.

use ace_hfi_pay::zk::{
    hfipay_claim_public_inputs_from_hex_vec, hfipay_claim_verify_from_bytes,
    HfiPayClaimZkPublicInputs,
};
use ark_bn254::Fr;

const VK: &[u8] = include_bytes!("../../ace-rpc/assets/zkace_hfipay_claim_vk.bin");
const FIXTURE: &str = include_str!("fixtures/hfipay_claim_groth16_proof.json");

fn fixture() -> (Vec<u8>, HfiPayClaimZkPublicInputs) {
    let json: serde_json::Value = serde_json::from_str(FIXTURE).expect("fixture JSON");
    let proof = hex::decode(json["proof_hex"].as_str().expect("proof_hex")).expect("proof hex");
    let inputs: Vec<String> = json["public_inputs_hex"]
        .as_array()
        .expect("public_inputs_hex")
        .iter()
        .map(|v| v.as_str().expect("hex string").to_string())
        .collect();
    let public_inputs = hfipay_claim_public_inputs_from_hex_vec(&inputs).expect("public inputs");
    (proof, public_inputs)
}

#[test]
fn committed_verifying_key_accepts_the_fixture_proof() {
    let (proof, public_inputs) = fixture();
    assert!(hfipay_claim_verify_from_bytes(VK, &proof, &public_inputs).expect("verify"));
}

#[test]
fn tampered_claim_message_digest_is_rejected() {
    let (proof, mut public_inputs) = fixture();
    public_inputs.claim_message_digest[31] ^= 1;
    assert!(!hfipay_claim_verify_from_bytes(VK, &proof, &public_inputs).expect("verify"));
}

#[test]
fn tampered_identity_commitment_is_rejected() {
    let (proof, mut public_inputs) = fixture();
    public_inputs.identity_commitment += Fr::from(1u64);
    assert!(!hfipay_claim_verify_from_bytes(VK, &proof, &public_inputs).expect("verify"));
}

#[test]
fn truncated_proof_bytes_are_rejected() {
    let (proof, public_inputs) = fixture();
    assert!(hfipay_claim_verify_from_bytes(VK, &proof[..proof.len() - 1], &public_inputs).is_err());
}

#[test]
fn corrupt_proof_bytes_are_rejected() {
    let (mut proof, public_inputs) = fixture();
    proof[0] ^= 1;
    assert!(!matches!(
        hfipay_claim_verify_from_bytes(VK, &proof, &public_inputs),
        Ok(true)
    ));
}
