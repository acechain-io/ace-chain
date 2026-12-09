use bincode::Options;
use sha2::{Digest, Sha256};
use stwo::core::channel::{Blake2sChannel, Channel};
use stwo::core::fri::FriConfig;
use stwo::core::pcs::PcsConfig;
use stwo::core::proof::StarkProof;
use stwo::core::vcs_lifted::blake2_merkle::Blake2sMerkleHasher;

use super::types::{ReplayMode, ZkAcePublicInputs};
use crate::errors::ZkAceError;

/// Type alias for serialized STARK proofs.
pub type ZkAceProof = Vec<u8>;

/// Proof envelope: `PROOF_MAGIC || SHA-256(profile) || payload length (u32 LE) || payload`.
pub const PROOF_MAGIC: &[u8; 8] = b"ZKACEP01";
pub const PROOF_HEADER_LEN: usize = 8 + 32 + 4;

/// Profile of a single-transaction ZK-ACE proof. Any change to the hash
/// instance, the trace layout or the PCS parameters needs a new string, so a
/// verifier rejects proofs made for another profile before decoding them.
pub const SINGLE_PROOF_PROFILE: &[u8] = b"ZK-ACE/STWO-2.2.0/M31/P2-T16-RF8-RP14-PLONKY3/ROWS24/SINGLE/TRACE9-ACTIVE264-RANDOM248/OVERFLOW-BITS-8-8-2-SQUARES/BLAKE2S-FRI-B3-Q70-POW16/BINCODE";
/// Profile of the STARK proof inside an `ACBP` batch proof.
pub const BATCH_PROOF_PROFILE: &[u8] = b"ZK-ACE/STWO-2.2.0/M31/P2-T16-RF8-RP14-PLONKY3/ROWS24/BATCH/TILE264-MINRANDOM256/OVERFLOW-BITS-8-8-2-SQUARES/BLAKE2S-FRI-B3-Q70-POW16/BINCODE";

/// Profile of an HFI Pay claim proof.
pub const HFIPAY_CLAIM_PROOF_PROFILE: &[u8] = b"ACE-HFIPAY-CLAIM/STWO-2.2.0/M31/P2-T16-RF8-RP14-PLONKY3/ROWS24/TRACE9-ACTIVE264/REV-OVERFLOW-BITS-8-SQUARES/BLAKE2S-FRI-B3-Q70-POW16/BINCODE";
/// Profile of a private-note proof. The circuit version (PNS08, PNS09,
/// PNS10, PNS11) is part of the public inputs mixed into the statement.
pub const PRIVATE_NOTE_PROOF_PROFILE: &[u8] = b"ACE-PRIVATE-NOTE/STWO-2.2.0/M31/P2-T16-RF8-RP14-PLONKY3/ROWS24/BLAKE2S-FRI-B3-Q70-POW16/BINCODE";

pub fn proof_profile_id(profile: &[u8]) -> [u8; 32] {
    Sha256::digest(profile).into()
}

fn payload_options() -> impl Options {
    // `bincode::serialize` is fixed-width little endian; the decoder adds a
    // size limit and refuses trailing bytes.
    bincode::DefaultOptions::new().with_fixint_encoding()
}

/// Wrap a STARK proof in the envelope for `profile`.
pub fn encode_proof(
    profile: &[u8],
    proof: &StarkProof<Blake2sMerkleHasher>,
) -> Result<ZkAceProof, ZkAceError> {
    let payload = payload_options()
        .serialize(proof)
        .map_err(|e| ZkAceError::ProvingFailed(format!("proof serialization: {e}")))?;
    let payload_len = u32::try_from(payload.len())
        .map_err(|_| ZkAceError::ProvingFailed("proof payload exceeds u32 length".into()))?;
    let mut out = Vec::with_capacity(PROOF_HEADER_LEN + payload.len());
    out.extend_from_slice(PROOF_MAGIC);
    out.extend_from_slice(&proof_profile_id(profile));
    out.extend_from_slice(&payload_len.to_le_bytes());
    out.extend_from_slice(&payload);
    Ok(out)
}

/// Unwrap an envelope made for `profile`.
///
/// Rejects a wrong magic, another profile, or a length header that differs
/// from the payload before decoding; the decoder may read at most the
/// payload and must consume all of it.
pub fn decode_proof(
    profile: &[u8],
    bytes: &[u8],
) -> Result<StarkProof<Blake2sMerkleHasher>, ZkAceError> {
    if bytes.len() < PROOF_HEADER_LEN || &bytes[..8] != PROOF_MAGIC {
        return Err(ZkAceError::VerificationFailed(
            "proof envelope magic is missing or invalid".into(),
        ));
    }
    if bytes[8..40] != proof_profile_id(profile) {
        return Err(ZkAceError::VerificationFailed(
            "proof profile does not match this verifier".into(),
        ));
    }
    let mut len = [0u8; 4];
    len.copy_from_slice(&bytes[40..PROOF_HEADER_LEN]);
    let payload = &bytes[PROOF_HEADER_LEN..];
    if u32::from_le_bytes(len) as usize != payload.len() {
        return Err(ZkAceError::VerificationFailed(
            "proof payload length does not match its envelope".into(),
        ));
    }
    payload_options()
        .with_limit(payload.len() as u64)
        .reject_trailing_bytes()
        .deserialize(payload)
        .map_err(|e| ZkAceError::VerificationFailed(format!("proof deserialization: {e}")))
}

/// Returns PCS config for ~128-bit conjectured security.
pub fn default_pcs_config() -> PcsConfig {
    PcsConfig {
        pow_bits: 16,
        fri_config: FriConfig::new(1, 3, 70, 1),
        lifting_log_size: None,
    }
}

pub fn mix_statement(
    channel: &mut Blake2sChannel,
    public_inputs: &ZkAcePublicInputs,
    replay_mode: ReplayMode,
) {
    let mut limbs = public_inputs.to_elements().into_iter().map(|value| value.0).collect::<Vec<_>>();
    limbs.push(match replay_mode {
        ReplayMode::NonceRegistry => 0,
        ReplayMode::NullifierSet => 1,
    });
    channel.mix_u32s(&limbs);
}
