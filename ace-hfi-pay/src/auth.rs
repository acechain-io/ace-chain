//! Authorization construction and verification for claim, withdraw, and refund.
//!
//! Each authorization is a signature over a domain-separated message hash.
//! The protocol supports Ed25519, Secp256k1, and ML-DSA-44 via the
//! `TaggedPubkey` / `TaggedSignature` abstraction.

use crate::intent::{ChainId, VmAddress};
use ace_model::account::AccountId;
use ace_runtime::crypto::sig_algo::{verify_signature, TaggedPubkey, TaggedSignature};

// ── Claim ──

/// Compute the claim authorization message hash.
///
/// Same Poseidon-BN254 digest as [`crate::zk::compute_hfipay_claim_message_digest`]
/// (domain `HFI1`), so Ed25519 claim auth and ZK claim proofs authorize one
/// transcript. Destination bytes are [`VmAddress::to_auth_bytes`].
///
/// # Migration note
///
/// Replaces the former SHA-256(`hfipay:claim` ‖ deployment ‖ …) digest.
/// Existing Ed25519 claim signatures over the SHA-256 message will not verify
/// after upgrade.
pub fn claim_message(
    chain: ChainId,
    mint: Option<&[u8; 32]>,
    binding_epoch: u64,
    intent_id: &[u8; 32],
    blinded_binding: &[u8; 32],
    amount: u64,
    destination: &VmAddress,
    expiry: u64,
    nonce: u64,
) -> [u8; 32] {
    crate::zk::compute_hfipay_claim_message_digest(
        chain.tag(),
        mint,
        binding_epoch,
        intent_id,
        blinded_binding,
        amount,
        &destination.to_auth_bytes(),
        expiry,
        nonce,
    )
}

/// Verify a claim authorization signature.
pub fn verify_claim_auth(
    chain: ChainId,
    mint: Option<&[u8; 32]>,
    binding_epoch: u64,
    intent_id: &[u8; 32],
    blinded_binding: &[u8; 32],
    amount: u64,
    destination: &VmAddress,
    expiry: u64,
    nonce: u64,
    pubkey: &TaggedPubkey,
    signature: &TaggedSignature,
) -> bool {
    let msg = claim_message(
        chain,
        mint,
        binding_epoch,
        intent_id,
        blinded_binding,
        amount,
        destination,
        expiry,
        nonce,
    );
    verify_signature(pubkey, &msg, signature)
}

// ── Withdraw ──

/// Compute the withdraw authorization message hash.
///
/// Poseidon-BN254 digest with domain `HFIW`, matching
/// [`crate::zk::compute_hfipay_withdraw_message_digest`].
///
/// # Migration note
///
/// Replaces the former SHA-256(`hfipay:withdraw` ‖ …) digest. Existing
/// withdraw signatures over the SHA-256 message will not verify after upgrade.
pub fn withdraw_message(
    chain: ChainId,
    mint: Option<&[u8; 32]>,
    deposit_address: &AccountId,
    dest: &AccountId,
    amount: u64,
    nonce: u64,
    deadline: u64,
) -> [u8; 32] {
    crate::zk::compute_hfipay_withdraw_message_digest(
        chain.tag(),
        mint,
        deposit_address.as_bytes(),
        dest.as_bytes(),
        amount,
        nonce,
        deadline,
    )
}

/// Verify a withdraw authorization signature.
pub fn verify_withdraw_auth(
    chain: ChainId,
    mint: Option<&[u8; 32]>,
    deposit_address: &AccountId,
    dest: &AccountId,
    amount: u64,
    nonce: u64,
    deadline: u64,
    pubkey: &TaggedPubkey,
    signature: &TaggedSignature,
) -> bool {
    let msg = withdraw_message(chain, mint, deposit_address, dest, amount, nonce, deadline);
    verify_signature(pubkey, &msg, signature)
}

// ── Refund ──

/// Compute the refund authorization message hash.
///
/// Poseidon-BN254 digest with domain `HFIR`, matching
/// [`crate::zk::compute_hfipay_refund_message_digest`].
///
/// # Migration note
///
/// Replaces the former SHA-256(`hfipay:refund` ‖ …) digest. Existing refund
/// signatures over the SHA-256 message will not verify after upgrade.
pub fn refund_message(
    chain: ChainId,
    mint: Option<&[u8; 32]>,
    intent_id: &[u8; 32],
    blinded_binding: &[u8; 32],
    amount: u64,
    refund_authorizer: &AccountId,
    refund_dest: &AccountId,
    expiry: u64,
    nonce: u64,
) -> [u8; 32] {
    crate::zk::compute_hfipay_refund_message_digest(
        chain.tag(),
        mint,
        intent_id,
        blinded_binding,
        amount,
        refund_authorizer.as_bytes(),
        refund_dest.as_bytes(),
        expiry,
        nonce,
    )
}

/// Verify a refund authorization signature.
pub fn verify_refund_auth(
    chain: ChainId,
    mint: Option<&[u8; 32]>,
    intent_id: &[u8; 32],
    blinded_binding: &[u8; 32],
    amount: u64,
    refund_authorizer: &AccountId,
    refund_dest: &AccountId,
    expiry: u64,
    nonce: u64,
    pubkey: &TaggedPubkey,
    signature: &TaggedSignature,
) -> bool {
    let msg = refund_message(
        chain,
        mint,
        intent_id,
        blinded_binding,
        amount,
        refund_authorizer,
        refund_dest,
        expiry,
        nonce,
    );
    verify_signature(pubkey, &msg, signature)
}

// ── Cross-VM Claim ──

/// Compute the cross-VM claim authorization message hash.
///
/// Same Poseidon-BN254 digest as [`crate::zk::compute_hfipay_cross_claim_message_digest`]
/// (domain `HFI2`). Destination bytes are [`VmAddress::to_auth_bytes`].
///
/// # Migration note
///
/// Replaces the former SHA-256(`hfipay:cross-claim` ‖ …) digest.
pub fn cross_claim_message(
    source_chain: ChainId,
    mint: Option<&[u8; 32]>,
    binding_epoch: u64,
    intent_id: &[u8; 32],
    blinded_binding: &[u8; 32],
    amount: u64,
    dest: &VmAddress,
    expiry: u64,
    nonce: u64,
) -> [u8; 32] {
    crate::zk::compute_hfipay_cross_claim_message_digest(
        source_chain.tag(),
        mint,
        binding_epoch,
        intent_id,
        blinded_binding,
        amount,
        dest.chain().tag(),
        &dest.to_auth_bytes(),
        expiry,
        nonce,
    )
}

/// Verify a cross-VM claim authorization signature.
pub fn verify_cross_claim_auth(
    source_chain: ChainId,
    mint: Option<&[u8; 32]>,
    binding_epoch: u64,
    intent_id: &[u8; 32],
    blinded_binding: &[u8; 32],
    amount: u64,
    dest: &VmAddress,
    expiry: u64,
    nonce: u64,
    pubkey: &TaggedPubkey,
    signature: &TaggedSignature,
) -> bool {
    let msg = cross_claim_message(
        source_chain,
        mint,
        binding_epoch,
        intent_id,
        blinded_binding,
        amount,
        dest,
        expiry,
        nonce,
    );
    verify_signature(pubkey, &msg, signature)
}

// ── ZK-ACE Claim Proof ──

/// Public inputs for a ZK-ACE claim proof.
///
/// The prover demonstrates in zero knowledge that:
/// 1. `identity_commitment` is a valid commitment for the prover's identity root;
/// 2. `u_B = H(Derive(REV_B, Ctx_bind))` for that root;
/// 3. `blinded_binding = Poseidon(HFIB, u_B, intent_id)`;
/// 4. the identity underlying `identity_commitment` authorizes the claim message.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ClaimProofPublicInputs {
    pub identity_commitment: [u8; 32],
    pub claim_message_digest: [u8; 32],
    pub auth_commitment: [u8; 32],
    pub chain: ChainId,
    pub mint: Option<[u8; 32]>,
    #[serde(default)]
    pub binding_epoch: u64,
    pub blinded_binding: [u8; 32],
    pub intent_id: [u8; 32],
    pub amount: u64,
    pub destination: VmAddress,
    pub expiry: u64,
    pub nonce: u64,
}

/// An opaque ZK-ACE claim proof blob.
///
/// The verification circuit is defined in the `zk-ace` crate.  This type
/// carries the serialized proof bytes and the public inputs so that the
/// on-chain executor can verify the claim without learning the recipient's
/// human-friendly identifier or private identity root.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ClaimProof {
    pub public_inputs: ClaimProofPublicInputs,
    /// Serialized proof bytes (circuit-specific).
    pub proof_bytes: Vec<u8>,
}

/// Verify a ZK-ACE claim proof.
///
/// This is a placeholder that checks structural validity.  Full circuit
/// verification requires the `zk-ace` verifier which is instantiated at
/// the node level.  The executor calls this to validate public-input
/// consistency; the actual cryptographic verification is delegated to the
/// proof system configured for the chain.
pub fn verify_claim_proof_inputs(
    chain: ChainId,
    mint: Option<&[u8; 32]>,
    binding_epoch: u64,
    intent_amount: u64,
    intent_expiry: u64,
    claim_nonce: u64,
    intent_id: &[u8; 32],
    intent_blinded_binding: &[u8; 32],
    expected_destination: &VmAddress,
    proof: &ClaimProof,
) -> bool {
    // Defense-in-depth: verify the proof's destination matches the caller's
    // expectation independently of the digest check.  Even if the digest is
    // correct, a mismatched destination would route funds to a wrong address.
    if proof.public_inputs.destination != *expected_destination {
        return false;
    }
    // Bind auth_commitment → blinded_binding the same way the on-chain AR-ACE
    // path does (Poseidon HFIB binding). The Groth16 circuit Poseidon-binds the
    // claim transcript (including blinded_binding) in-circuit; this check
    // still enforces the auth→ρ relation against the funded intent.
    let derived_blinded_binding =
        crate::compute_blinded_binding(&proof.public_inputs.auth_commitment, intent_id);
    if derived_blinded_binding != *intent_blinded_binding
        || proof.public_inputs.blinded_binding != *intent_blinded_binding
        || proof.public_inputs.intent_id != *intent_id
    {
        return false;
    }
    // Public-input consistency: claim message digest and scalar fields.
    // Digests are compared as raw bytes (not Fr reductions) to avoid
    // modular aliasing of distinct 32-byte values.
    proof.public_inputs.claim_message_digest
        == crate::zk::compute_hfipay_claim_message_digest(
            chain.tag(),
            mint,
            binding_epoch,
            intent_id,
            intent_blinded_binding,
            intent_amount,
            &proof.public_inputs.destination.to_auth_bytes(),
            intent_expiry,
            claim_nonce,
        )
        && proof.public_inputs.chain == chain
        && proof.public_inputs.mint.as_ref() == mint
        && proof.public_inputs.binding_epoch == binding_epoch
        && proof.public_inputs.amount == intent_amount
        && proof.public_inputs.expiry == intent_expiry
        && proof.public_inputs.nonce == claim_nonce
        && proof.public_inputs.identity_commitment != [0u8; 32]
        && proof.public_inputs.auth_commitment != [0u8; 32]
        && proof.public_inputs.intent_id != [0u8; 32]
}
