//! Phase 2: Finality certificate generation.
//!
//! Nodes never call this; they only verify proofs. It runs where the private
//! witnesses are, in the wallet (`prove_block_from_mnemonics` in acegf-wallet),
//! on the CPU.
//!
//! The prover backend produces the block-level certificate
//! (`ProofProducer::prove_block_certificate`); a block without ZK-authorized
//! transactions gets a certificate with an empty proof bundle.

#[cfg(feature = "test-utils")]
use crate::crypto::proof::compute_fc_binding_hash;
use crate::crypto::proof::block_has_provable_txs;
use crate::crypto::proof::{compute_statement_root, PrivateWitness, ProofProducer, ProofVerifier};
use crate::types::block::Block;
use crate::types::finality::{
    FinalityCertificate, FinalityProofMode, ZkProof, EMPTY_FC_PROOF_HEADER,
};

/// Generate a finality certificate for a block.
///
/// # Arguments
/// - `block`: The published block to prove.
/// - `prover`: The proof system to use (mock or real STARK).
/// - `witnesses`: Private witnesses for each transaction.
///
/// # Returns
/// A [`FinalityCertificate`] containing the aggregated proof, or an error string
/// if witness count mismatches or the prover backend fails.
pub fn prove_block<P: ProofProducer + ProofVerifier>(
    block: &Block,
    prover: &P,
    witnesses: &[PrivateWitness],
) -> Result<FinalityCertificate, String> {
    if block.transactions.len() != witnesses.len() {
        return Err(format!(
            "witness count {} must match transaction count {}",
            witnesses.len(),
            block.transactions.len()
        ));
    }

    if let Some(fc) = prover
        .prove_block_certificate(block, witnesses)
        .map_err(|e| format!("block-level proof generation failed: {e}"))?
    {
        debug_assert!(
            prover.verify_finality_certificate_for_block(&fc, block),
            "prove_block: direct block-level FC failed verification"
        );
        return Ok(fc);
    }

    // A block with ZK-authorized transactions is proved only by the backend's
    // block-level certificate; any other result could not verify.
    if block_has_provable_txs(block) {
        return Err(
            "the prover produced no certificate for a block with ZK-authorized transactions".into(),
        );
    }

    // No ZK-authorized transaction (an empty block, or only credential and
    // raw-chain transactions): a 0-entry proof bundle, so the verifier accepts
    // `id_com_commitment == 0`; `statement_root` still covers every transaction.
    // Format: ACPS + version + count=0 (9 bytes). No padding — decode_proof_bundle
    // rejects trailing bytes on count=0 bundles.
    let empty_proof = ZkProof::from_bytes(EMPTY_FC_PROOF_HEADER.to_vec());
    Ok(create_finality_certificate(block, [0u8; 32], empty_proof, prover))
}

/// Create a finality certificate with a proof that will pass the prover's
/// `verify_finality_certificate`.
///
/// When the `test-utils` feature is active (MockProver), the `aggregated_proof`
/// is overwritten with a deterministic binding hash so that verify can recompute
/// and compare.  When `test-utils` is **off** (real prover), `aggregated_proof`
/// is used as-is — it already contains the cryptographic binding from STARK.
fn create_finality_certificate<P: ProofVerifier>(
    block: &Block,
    id_com_commitment: [u8; 32],
    aggregated_proof: ZkProof,
    prover: &P,
) -> FinalityCertificate {
    let statement_root = compute_statement_root(block);
    let tx_count = block.transactions.len() as u32;

    // Mock-only: overwrite proof[..32] with a deterministic binding hash
    // so that MockProver::verify_finality_certificate can recompute & compare.
    // When a real STARK prover is used (test-utils off), the aggregated_proof
    // already IS the cryptographic binding and must not be overwritten.
    #[cfg(feature = "test-utils")]
    let fc = {
        let mut fc = FinalityCertificate {
            block_hash: block.hash(),
            slot: block.header.slot,
            proof: aggregated_proof,
            id_com_commitment,
            proof_mode: FinalityProofMode::StarkV1,
            statement_root,
            tx_count,
        };
        // Only apply mock binding on fixed-size mock proofs.
        // STARK bundle proofs are variable-size and must remain untouched.
        if fc.proof.data.len() == ZkProof::SIZE {
            let binding = compute_fc_binding_hash(&fc);
            fc.proof.data[..32].copy_from_slice(&binding);
        }
        fc
    };
    #[cfg(not(feature = "test-utils"))]
    let fc = FinalityCertificate {
        block_hash: block.hash(),
        slot: block.header.slot,
        proof: aggregated_proof,
        id_com_commitment,
        proof_mode: FinalityProofMode::StarkV1,
        statement_root,
        tx_count,
    };

    debug_assert!(
        prover.verify_finality_certificate_for_block(&fc, block),
        "prove_block: generated FC failed verification — is the prover configured correctly?"
    );

    fc
}
