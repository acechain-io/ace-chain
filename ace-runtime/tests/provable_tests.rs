#![cfg(all(feature = "test-utils", feature = "stark"))]

//! Which transactions need a ZK proof in a finality certificate: only those
//! authorized by a ZK-ACE proof. Everything else is authorized by a credential
//! every validator verifies and is covered by the statement root.

mod support;

use ace_runtime::crypto::proof::{
    block_has_provable_txs, compute_idcom_commitment, compute_provable_idcom_commitment,
    compute_statement_root, create_stark_fc_for_block, is_provable_tx, ProofVerifier,
    StarkVerifierOnly,
};
use ace_runtime::types::attestation::Domain;
use ace_runtime::types::block::{Block, BlockBuilder};
use ace_runtime::types::finality::{
    FinalityCertificate, FinalityProofMode, ZkProof, EMPTY_FC_PROOF_HEADER,
};
use ace_runtime::types::transaction::{Transaction, ZkAuth};
use support::{make_test_tx, test_idcom, test_seed};

fn credential_tx(tag: u8, slot: u32) -> Transaction {
    let domain = Domain::new(1, slot);
    make_test_tx(&test_seed(tag), test_idcom(tag, domain), &[0x30, tag], domain)
}

fn zk_tx(tag: u8, slot: u32) -> Transaction {
    let mut tx = credential_tx(tag, slot);
    tx.zk_auth = Some(ZkAuth {
        proof: vec![0xAB; 8],
        target: [tag; 32],
        rp_com: [tag; 32],
        nonce: 1,
    });
    tx
}

fn block_of(txs: Vec<Transaction>) -> Block {
    let mut builder = BlockBuilder::new(100, [0u8; 32], [0u8; 32], [0u8; 32]);
    for tx in txs {
        builder.add_transaction(tx).unwrap();
    }
    builder.build([0u8; 32], 0)
}

#[test]
fn only_zk_authorized_txs_are_provable() {
    assert!(!is_provable_tx(&credential_tx(1, 100)));
    assert!(is_provable_tx(&zk_tx(2, 100)));
}

#[test]
fn provable_commitment_covers_only_zk_txs() {
    let zk = zk_tx(2, 100);
    let mixed = block_of(vec![credential_tx(1, 100), zk.clone()]);
    assert!(block_has_provable_txs(&mixed));
    assert_eq!(
        compute_provable_idcom_commitment(&mixed),
        compute_idcom_commitment(&[zk.attestation.idcom])
    );

    let plain = block_of(vec![credential_tx(1, 100), credential_tx(3, 100)]);
    assert!(!block_has_provable_txs(&plain));
    assert_eq!(
        compute_provable_idcom_commitment(&plain),
        compute_idcom_commitment(&[])
    );
}

#[test]
fn canonical_certificate_finalizes_blocks_of_credential_authorized_txs() {
    let verifier = StarkVerifierOnly;
    for block in [
        block_of(vec![]),
        block_of(vec![credential_tx(1, 100)]),
        block_of(vec![credential_tx(1, 100), credential_tx(3, 100)]),
    ] {
        let fc = create_stark_fc_for_block(&block);
        assert_eq!(fc.proof_mode, FinalityProofMode::StarkV1);
        assert!(verifier.verify_finality_certificate_for_block(&fc, &block));
    }
}

#[test]
fn canonical_certificate_is_never_accepted_for_a_block_with_zk_txs() {
    let verifier = StarkVerifierOnly;
    let block = block_of(vec![credential_tx(1, 100), zk_tx(2, 100)]);
    let forged = FinalityCertificate {
        block_hash: block.hash(),
        slot: block.header.slot,
        proof: ZkProof::from_bytes(EMPTY_FC_PROOF_HEADER.to_vec()),
        id_com_commitment: compute_provable_idcom_commitment(&block),
        proof_mode: FinalityProofMode::StarkV1,
        statement_root: compute_statement_root(&block),
        tx_count: block.transactions.len() as u32,
    };
    assert!(
        !verifier.verify_finality_certificate_for_block(&forged, &block),
        "an empty proof bundle must not make a block with ZK-provable txs hard-final"
    );
}

/// A backend without a block-level certificate (the trait default): STARK
/// verification, no `prove_block_certificate`.
struct NoBlockCertificateProver;

impl ProofVerifier for NoBlockCertificateProver {
    fn verify(&self, proof: &ZkProof, public: &ace_runtime::crypto::proof::PublicInputs) -> bool {
        StarkVerifierOnly.verify(proof, public)
    }
    fn verify_finality_certificate(&self, fc: &FinalityCertificate) -> bool {
        StarkVerifierOnly.verify_finality_certificate(fc)
    }
}

impl ace_runtime::crypto::proof::ProofProducer for NoBlockCertificateProver {
    fn prove(
        &self,
        _public: &ace_runtime::crypto::proof::PublicInputs,
        _witness: &ace_runtime::crypto::proof::PrivateWitness,
    ) -> ZkProof {
        ZkProof::from_bytes(vec![0u8; 8])
    }
    fn aggregate(&self, left: &ZkProof, _right: &ZkProof) -> ZkProof {
        left.clone()
    }
}

/// Regression: `prove_block` fell back to per-transaction proofs bound to
/// `obj_hash` and `attestation.idcom`, which the verifier does not bind, so a
/// backend without a block-level certificate yielded a certificate that could
/// not verify for a block with ZK-authorized transactions. It is now an error;
/// a block without them still gets the empty-bundle certificate.
#[test]
fn prove_block_refuses_zk_transactions_without_a_block_level_certificate() {
    use ace_runtime::crypto::proof::PrivateWitness;
    use ace_runtime::pipeline::prove::prove_block;

    let block = block_of(vec![credential_tx(1, 100), zk_tx(2, 100)]);
    let witnesses = vec![PrivateWitness::legacy_dummy(), PrivateWitness::legacy_dummy()];
    let err = prove_block(&block, &NoBlockCertificateProver, &witnesses).unwrap_err();
    assert!(err.contains("no certificate"), "{err}");

    let block = block_of(vec![credential_tx(1, 100), credential_tx(3, 100)]);
    let fc = prove_block(&block, &NoBlockCertificateProver, &witnesses).unwrap();
    assert_eq!(fc.proof.data, EMPTY_FC_PROOF_HEADER.to_vec());
    assert!(NoBlockCertificateProver.verify_finality_certificate_for_block(&fc, &block));
}
