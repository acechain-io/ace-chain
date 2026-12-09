//! ZK-ACE byte-level prover API (moved from zk-ace `StwoEngine`).
//!
//! These were the witness-taking methods of `zk_ace::ZkAceEngine`. The trait now
//! carries verification only; proving takes REV and stays in ace-gf. Only
//! `prove_batch` has a caller outside tests; the single-transaction
//! `compute_public_inputs` and `prove` serve the attached-proof tests
//! (`provable_tests`) and are compiled for tests only.

use zk_ace::stwo::types as stwo_types;
use zk_ace::types::{PublicInputs, ReplayMode};
use zk_ace::{StwoEngine, ZkAceError};

use crate::zk_prover::types::{Witness, ZkAceWitness};
use crate::zk_prover::batch;
#[cfg(test)]
use crate::zk_prover::{commitment, prover};

/// Convert a core `Witness` to Stwo-internal `ZkAceWitness`.
#[cfg_attr(not(feature = "native-prove"), allow(dead_code))]
fn to_internal_witness(witness: &Witness) -> Result<ZkAceWitness, ZkAceError> {
    let rev = stwo_types::bytes_to_elements(&witness.rev);
    let salt = stwo_types::bytes_to_elements(&witness.salt);
    let ctx = stwo_types::DerivationContext {
        alg_id: stwo_types::try_u64_to_element(witness.alg_id).ok_or_else(|| {
            ZkAceError::InvalidInput(format!(
                "alg_id={} does not fit in a canonical M31 element",
                witness.alg_id
            ))
        })?,
        domain: stwo_types::try_u64_to_element(witness.domain).ok_or_else(|| {
            ZkAceError::InvalidInput(format!(
                "domain={} does not fit in a canonical M31 element",
                witness.domain
            ))
        })?,
        index: stwo_types::try_u64_to_element(witness.index).ok_or_else(|| {
            ZkAceError::InvalidInput(format!(
                "index={} does not fit in a canonical M31 element",
                witness.index
            ))
        })?,
    };
    let nonce = stwo_types::u64_to_domain_elements(witness.nonce);
    Ok(ZkAceWitness {
        rev,
        salt,
        ctx,
        nonce,
    })
}

/// Compute public inputs from a witness, transaction hash, and domain.
#[cfg(test)]
pub(crate) fn compute_public_inputs(
    witness: &Witness,
    tx_hash: &[u8; 32],
    domain: u64,
    mode: ReplayMode,
) -> Result<PublicInputs, ZkAceError> {
    let w = to_internal_witness(witness)?;
    let tx = stwo_types::bytes_to_elements(tx_hash);
    let d = stwo_types::u64_to_domain_elements(domain);
    let internal_mode = StwoEngine::to_internal_mode(mode);
    let pi = commitment::compute_public_inputs(&w, &tx, &d, internal_mode);
    Ok(StwoEngine::from_internal_pi(&pi))
}

/// Generate a proof for the given witness and public inputs.
#[cfg(test)]
pub(crate) fn prove(
    witness: &Witness,
    public_inputs: &PublicInputs,
    mode: ReplayMode,
) -> Result<Vec<u8>, ZkAceError> {
    let w = to_internal_witness(witness)?;
    let pi = StwoEngine::to_internal_pi(public_inputs)?;
    let internal_mode = StwoEngine::to_internal_mode(mode);
    prover::prove(&w, &pi, internal_mode)
}

/// Generate a single batch proof covering N transactions.
///
/// Returns `(proof_bytes, pi_commitment)` where `pi_commitment` is a
/// deterministic hash over all public inputs, used by the verifier to
/// bind the proof to the block contents.
#[cfg_attr(not(feature = "native-prove"), allow(dead_code))]
pub(crate) fn prove_batch(
    entries: &[(
        Witness,
        PublicInputs,
        ReplayMode,
    )],
) -> Result<(Vec<u8>, [u8; 32]), ZkAceError> {
    let batch_entries: Vec<batch::BatchEntry> = entries
        .iter()
        .map(|(w, pi, mode)| {
            let witness = to_internal_witness(w)?;
            let public_inputs = StwoEngine::to_internal_pi(pi)?;
            let replay_mode = StwoEngine::to_internal_mode(*mode);
            Ok(batch::BatchEntry {
                witness,
                public_inputs,
                replay_mode,
            })
        })
        .collect::<Result<Vec<_>, ZkAceError>>()?;

    let (proof_bytes, pi_commitment) = batch::prove_batch(&batch_entries)?;
    Ok((proof_bytes, pi_commitment))
}

#[cfg(test)]
mod tests {
    use super::*;
    use zk_ace::ZkAceEngine;

    fn test_witness() -> Witness {
        let mut rev = [0u8; 32];
        rev[0] = 42;
        let mut salt = [0u8; 32];
        salt[0] = 9;
        Witness {
            rev,
            salt,
            alg_id: 0,
            domain: 1,
            index: 0,
            nonce: 7,
        }
    }

    fn test_tx_hash() -> [u8; 32] {
        let mut tx = [0u8; 32];
        tx[0] = 0xAA;
        tx[1] = 0xBB;
        tx
    }

    #[test]
    fn compute_public_inputs_rejects_large_context_scalars() {
        let mut witness = test_witness();
        witness.alg_id = (1u64 << 31) - 1;
        let err = compute_public_inputs(
            &witness,
            &test_tx_hash(),
            1,
            ReplayMode::NonceRegistry,
        )
        .unwrap_err();
        assert!(matches!(err, ZkAceError::InvalidInput(_)));
    }

    #[test]
    fn verify_rejects_noncanonical_hash_public_input_encoding() {
        let witness = test_witness();
        let tx_hash = test_tx_hash();
        let pi =
            compute_public_inputs(&witness, &tx_hash, 1, ReplayMode::NonceRegistry)
                .unwrap();
        let proof = prove(&witness, &pi, ReplayMode::NonceRegistry).unwrap();

        let mut bad_pi = pi.clone();
        bad_pi.id_com[0..4].copy_from_slice(&0x7FFF_FFFFu32.to_le_bytes());

        let err = StwoEngine::verify(&proof, &bad_pi, ReplayMode::NonceRegistry).unwrap_err();
        assert!(matches!(err, ZkAceError::InvalidInput(_)));
    }
}
