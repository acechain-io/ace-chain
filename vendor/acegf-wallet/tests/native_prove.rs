//! Native STARK prove path: mnemonic in, REV stays inside ace-gf.

#![cfg(feature = "native-prove")]

use ace_runtime::crypto::attestation::make_credential;
use ace_runtime::crypto::proof::{
    compute_statement_root, PrivateWitness, ProofProducer, ProofReplayMode, ProofVerifier,
};
use ace_runtime::pipeline::execute::{compute_state_root, execute_transactions};
use ace_runtime::pipeline::prove::prove_block;
use ace_runtime::types::attestation::{Attestation, Domain};
use ace_runtime::types::block::BlockBuilder;
use ace_runtime::types::finality::{FinalityCertificate, FinalityProofMode, ZkProof, EMPTY_FC_PROOF_HEADER};
use ace_runtime::types::transaction::{RawChainKind, Transaction, ZkAuth};
use acegf::acegf_core::ACEGFCore;
use acegf::native_prove::{
    derive_public_inputs, id_com_from_mnemonic, native_identity_id_from_mnemonic, GfStarkProver,
};
use sha2::{Digest, Sha256};
use std::sync::OnceLock;

fn test_wallet() -> &'static (String, String) {
    static WALLET: OnceLock<(String, String)> = OnceLock::new();
    WALLET.get_or_init(|| {
        let passphrase = "native-prove-test-pass".to_string();
        let entity = ACEGFCore::generate_ace_internal(&passphrase, None).expect("test wallet");
        (entity.mnemonic.to_string(), passphrase)
    })
}

fn other_wallet() -> &'static (String, String) {
    static WALLET: OnceLock<(String, String)> = OnceLock::new();
    WALLET.get_or_init(|| {
        let passphrase = "native-prove-other-pass".to_string();
        let entity = ACEGFCore::generate_ace_internal(&passphrase, None).expect("other wallet");
        (entity.mnemonic.to_string(), passphrase)
    })
}

fn m() -> &'static str {
    &test_wallet().0
}

fn p() -> &'static str {
    &test_wallet().1
}

fn test_seed(tag: u8) -> [u8; 32] {
    let mut seed = [tag; 32];
    seed[0] ^= 0xA5;
    seed[31] ^= 0x5A;
    seed
}

fn payload_hash(payload: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(payload);
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

fn make_test_attestation(
    auth_signing_seed: &[u8; 32],
    idcom: [u8; 32],
    payload: &[u8],
    domain: Domain,
) -> Attestation {
    let obj_hash = payload_hash(payload);
    let credential = make_credential(auth_signing_seed, &obj_hash, &idcom, &domain, &[0u8; 16]);
    Attestation {
        obj_hash,
        idcom,
        domain,
        context_tag: [0u8; 16],
        credential,
    }
}

fn idcom_commitment(values: &[[u8; 32]]) -> [u8; 32] {
    if values.is_empty() {
        return [0u8; 32];
    }
    let mut hashes: Vec<[u8; 32]> = values
        .iter()
        .map(|idcom| {
            let mut h = Sha256::new();
            h.update(idcom);
            let digest = h.finalize();
            let mut out = [0u8; 32];
            out.copy_from_slice(&digest);
            out
        })
        .collect();
    while hashes.len() > 1 {
        let mut next = Vec::with_capacity(hashes.len().div_ceil(2));
        for pair in hashes.chunks(2) {
            let mut h = Sha256::new();
            h.update(pair[0]);
            if pair.len() == 2 {
                h.update(pair[1]);
            } else {
                h.update(pair[0]);
            }
            let digest = h.finalize();
            let mut out = [0u8; 32];
            out.copy_from_slice(&digest);
            next.push(out);
        }
        hashes = next;
    }
    hashes[0]
}

fn make_raw_chain_test_tx(tag: u8, payload: &[u8], domain: Domain) -> Transaction {
    let idcom = idcom_commitment(&[[tag; 32]]);
    let att = make_test_attestation(&test_seed(tag), idcom, payload, domain);
    Transaction::with_raw_chain(
        payload.to_vec(),
        att,
        RawChainKind::Evm,
        vec![0x02, tag, 0xA5],
    )
}

fn witness_for(mnemonic: &str, passphrase: &str, index: u64, nonce: u64) -> PrivateWitness {
    PrivateWitness {
        mnemonic: mnemonic.to_string(),
        passphrase: passphrase.to_string(),
        salt: [0u8; 32],
        alg_id: 0,
        index,
        nonce,
    }
}

fn bytes_to_hex(bytes: &[u8; 32]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Genesis `founder_id_com` is Poseidon(Recover(SA, Cred)), prod Argon2.
/// `kdf-dev` derives a different REV from the same words — skip it here.
#[cfg(not(feature = "kdf-dev"))]
#[test]
fn testnet_founder_recover_native_identity() {
    // The founder mnemonic is not part of this repository. Supply it through the
    // environment; without it this test is skipped.
    let (Ok(mnemonic), Ok(passphrase)) = (
        std::env::var("ACE_TESTNET_FOUNDER_MNEMONIC"),
        std::env::var("ACE_TESTNET_FOUNDER_PASSPHRASE"),
    ) else {
        eprintln!("skipping: ACE_TESTNET_FOUNDER_MNEMONIC / ACE_TESTNET_FOUNDER_PASSPHRASE not set");
        return;
    };
    const CHAIN_ID: u32 = 122766;
    const FOUNDATION_ID_COM: &str =
        "9864405485b1a9308f079c0cbe13a06f7d625c4cbb0d4e194d6d1c39bf5de04d";
    let kdf = acegf::utils::kdf_profile::ACTIVE.descriptor();
    let id = native_identity_id_from_mnemonic(&mnemonic, &passphrase, CHAIN_ID)
        .unwrap_or_else(|e| panic!("founder Recover failed under {kdf}: {e}"));
    let hex_id = bytes_to_hex(&id);
    assert_eq!(hex_id, FOUNDATION_ID_COM, "kdf={kdf}");
}

/// The canonical test wallet (`src/test_vectors.rs`) gives these pinned public
/// outputs (recorded when the ZK-ACE prover moved into ace-gf;
/// regenerated on 2026-11-23 for the standard Poseidon2 instance). `kdf-dev`
/// derives a different REV from the same words.
#[cfg(not(feature = "kdf-dev"))]
#[test]
fn test_wallet_public_outputs_match_the_pre_move_prover() {
    const MNEMONIC: &str = "express number monitor cigar clown fat ethics emotion claw busy alien begin hotel scare avocado action alley lucky tunnel grape token aim usual increase";
    const PASSPHRASE: &str = "1qazxsw2";
    assert_eq!(
        bytes_to_hex(&native_identity_id_from_mnemonic(MNEMONIC, PASSPHRASE, 1).unwrap()),
        "57aea73665f2893be0943b381c660104379f3f6cdd82b03e000fbe27df2add31"
    );
    assert_eq!(
        bytes_to_hex(&native_identity_id_from_mnemonic(MNEMONIC, PASSPHRASE, 122766).unwrap()),
        "0e3299026d5863231e865f337df0f9770e5dc4732059cb2232cb0f3a619cfa05"
    );
    let domain = Domain::new(1, 100);
    let idcom = id_com_from_mnemonic(MNEMONIC, PASSPHRASE, &[0u8; 32], domain).unwrap();
    assert_eq!(bytes_to_hex(&idcom), "16801612fbcd210a49bd290cdaee8a4a77f0582bbe1df85dd981393bfde50005");
    let witness = PrivateWitness {
        mnemonic: MNEMONIC.to_string(),
        passphrase: PASSPHRASE.to_string(),
        salt: [0u8; 32],
        alg_id: 0,
        index: 0,
        nonce: 3,
    };
    let public = derive_public_inputs(
        [0xAB; 32],
        idcom,
        domain.to_bytes(),
        &witness,
        ProofReplayMode::NonceRegistry,
    );
    assert_eq!(bytes_to_hex(&public.target), "0d9c604a24adcf1b88962172f042944413b7347a2e05f124bbfb4008d8e0ee2a");
    assert_eq!(bytes_to_hex(&public.rp_com), "049d605cd4fe7c0acc209664d572d30c514406798ab0de4dab0251140bda132b");
    let prover = GfStarkProver::new_nonce_registry();
    assert!(prover.verify(&prover.prove(&public, &witness), &public));
}

#[test]
fn chain_id_changes_identity() {
    let a = native_identity_id_from_mnemonic(m(), p(), 1).unwrap();
    let b = native_identity_id_from_mnemonic(m(), p(), 2).unwrap();
    assert_ne!(a, b);
    assert_eq!(native_identity_id_from_mnemonic(m(), p(), 1).unwrap(), a);
}

#[test]
fn stark_single_proof_roundtrip_and_fc_verify() {
    let prover = GfStarkProver::new_nonce_registry();
    let domain = Domain::new(1, 100);
    let payload = b"stark-single";
    let idcom = id_com_from_mnemonic(m(), p(), &[0u8; 32], domain).unwrap();
    let att = make_test_attestation(&test_seed(0x11), idcom, payload, domain);
    let witness = witness_for(m(), p(), 0, 0);
    let public = derive_public_inputs(
        att.obj_hash,
        att.idcom,
        att.domain.to_bytes(),
        &witness,
        ProofReplayMode::NonceRegistry,
    );
    let proof = prover.prove(&public, &witness);
    assert!(prover.verify(&proof, &public));

    let fc = FinalityCertificate {
        block_hash: [7u8; 32],
        slot: domain.slot as u64,
        proof,
        id_com_commitment: idcom_commitment(&[att.idcom]),
        proof_mode: FinalityProofMode::StarkV1,
        statement_root: [0u8; 32],
        tx_count: 0,
    };
    assert!(prover.verify_finality_certificate(&fc));
    let mut bad_fc = fc.clone();
    bad_fc.id_com_commitment[0] ^= 0x01;
    assert!(!prover.verify_finality_certificate(&bad_fc));
}

#[test]
fn stark_bundle_aggregation_verifies() {
    let prover = GfStarkProver::new_nonce_registry();
    let domain = Domain::new(1, 200);
    let att_a = make_test_attestation(
        &test_seed(0xA1),
        id_com_from_mnemonic(m(), p(), &[0u8; 32], domain).unwrap(),
        b"tx-a",
        domain,
    );
    let att_b = make_test_attestation(
        &test_seed(0xB2),
        id_com_from_mnemonic(&other_wallet().0, &other_wallet().1, &[0u8; 32], domain).unwrap(),
        b"tx-b",
        domain,
    );
    let witness_a = witness_for(m(), p(), 0, 1);
    let witness_b = witness_for(&other_wallet().0, &other_wallet().1, 0, 2);
    let public_a = derive_public_inputs(
        att_a.obj_hash,
        att_a.idcom,
        att_a.domain.to_bytes(),
        &witness_a,
        ProofReplayMode::NonceRegistry,
    );
    let public_b = derive_public_inputs(
        att_b.obj_hash,
        att_b.idcom,
        att_b.domain.to_bytes(),
        &witness_b,
        ProofReplayMode::NonceRegistry,
    );
    let proof_a = prover.prove(&public_a, &witness_a);
    let proof_b = prover.prove(&public_b, &witness_b);
    let aggregated = prover.aggregate(&proof_a, &proof_b);
    let fc = FinalityCertificate {
        block_hash: [8u8; 32],
        slot: domain.slot as u64,
        proof: aggregated,
        id_com_commitment: idcom_commitment(&[att_a.idcom, att_b.idcom]),
        proof_mode: FinalityProofMode::StarkV1,
        statement_root: [0u8; 32],
        tx_count: 0,
    };
    assert!(prover.verify_finality_certificate(&fc));
}

/// A ZK-authorized transaction as a wallet submits it: `zk_auth` carries the
/// `target` and `rp_com` the verifier binds for `zk_bound_hash` and the chain
/// id (the per-transaction proof is not needed for the block certificate).
fn make_zk_auth_tx(payload: &str, idcom: [u8; 32], domain: Domain, witness: &PrivateWitness) -> Transaction {
    let att = make_test_attestation(&test_seed(0xCC), idcom, payload.as_bytes(), domain);
    let mut tx = Transaction::new(payload.as_bytes().to_vec(), att);
    let public = derive_public_inputs(
        tx.zk_bound_hash(),
        idcom,
        (domain.chain_id as u64).to_le_bytes(),
        witness,
        ProofReplayMode::NonceRegistry,
    );
    assert_eq!(public.idcom, idcom, "the witness must open the account's id_com");
    tx.zk_auth = Some(ZkAuth {
        proof: Vec::new(),
        target: public.target,
        rp_com: public.rp_com,
        nonce: witness.nonce,
    });
    tx
}

/// A witness for the native identity of the test wallet on `domain.chain_id`.
fn native_witness(index: u64, nonce: u64) -> PrivateWitness {
    PrivateWitness {
        salt: ace_runtime::crypto::ACE_NATIVE_ID_DOMAIN,
        ..witness_for(m(), p(), index, nonce)
    }
}

#[test]
fn stark_pipeline_prove_block_roundtrip() {
    let prover = GfStarkProver::new_nonce_registry();
    let domain = Domain::new(1, 300);
    let idcom = native_identity_id_from_mnemonic(m(), p(), domain.chain_id).unwrap();
    let witnesses: Vec<PrivateWitness> = (0..3).map(|i| native_witness(i, i + 1)).collect();
    let txs: Vec<Transaction> = witnesses
        .iter()
        .enumerate()
        .map(|(i, w)| make_zk_auth_tx(&format!("tx-{i}"), idcom, domain, w))
        .collect();
    let deltas = execute_transactions(&txs);
    let state_root = compute_state_root(&deltas);
    let mut builder = BlockBuilder::new(domain.slot as u64, [0u8; 32], [0u8; 32], [0u8; 32]);
    for tx in &txs {
        builder.add_transaction(tx.clone()).expect("tx should fit");
    }
    let block = builder.build(state_root, 0);
    let fc = prove_block(&block, &prover, &witnesses).unwrap();
    assert!(prover.verify_finality_certificate(&fc));
    assert_eq!(fc.tx_count, txs.len() as u32);
    assert_eq!(fc.statement_root, compute_statement_root(&block));
    assert!(prover.verify_finality_certificate_for_block(&fc, &block));
}

/// Regression: the certificate prover used to prove every non-raw-chain
/// transaction with `obj_hash` and the full domain, while the verifier binds
/// only ZK-authorized transactions with `zk_bound_hash` and the chain id, so a
/// block certificate never verified.
#[test]
fn stark_block_with_zk_auth_and_credential_txs_roundtrip() {
    let prover = GfStarkProver::new_nonce_registry();
    let domain = Domain::new(1, 350);
    let idcom = native_identity_id_from_mnemonic(m(), p(), domain.chain_id).unwrap();
    let zk0 = native_witness(0, 7);
    let zk1 = native_witness(1, 8);
    let txs = vec![
        make_zk_auth_tx("zk-0", idcom, domain, &zk0),
        Transaction::new(
            b"credential".to_vec(),
            make_test_attestation(&test_seed(0xCC), idcom, b"credential", domain),
        ),
        make_zk_auth_tx("zk-1", idcom, domain, &zk1),
    ];
    // The credential transaction gets a real witness too: only `zk_auth`
    // decides which transactions the certificate proves.
    let witnesses = vec![zk0, native_witness(2, 9), zk1];
    let deltas = execute_transactions(&txs);
    let state_root = compute_state_root(&deltas);
    let mut builder = BlockBuilder::new(domain.slot as u64, [0u8; 32], [0u8; 32], [0u8; 32]);
    for tx in &txs {
        builder.add_transaction(tx.clone()).expect("tx should fit");
    }
    let block = builder.build(state_root, 0);
    let fc = prove_block(&block, &prover, &witnesses).unwrap();
    assert_eq!(fc.tx_count, 3);
    assert!(prover.verify_finality_certificate_for_block(&fc, &block));
}

#[test]
fn stark_all_raw_chain_block_roundtrip() {
    let prover = GfStarkProver::new_nonce_registry();
    let domain = Domain::new(1, 400);
    let txs: Vec<Transaction> = (0..2)
        .map(|i| {
            let payload = format!("raw-{i}");
            make_raw_chain_test_tx(0x40 + i as u8, payload.as_bytes(), domain)
        })
        .collect();
    let witnesses = vec![
        PrivateWitness::legacy_dummy(),
        PrivateWitness::legacy_dummy(),
    ];
    let mut builder = BlockBuilder::new(domain.slot as u64, [0u8; 32], [0u8; 32], [0u8; 32]);
    for tx in &txs {
        builder.add_transaction(tx.clone()).expect("tx should fit");
    }
    let block = builder.build([0u8; 32], 0);
    let fc = prove_block(&block, &prover, &witnesses).unwrap();
    assert_eq!(fc.proof.data, EMPTY_FC_PROOF_HEADER.to_vec());
    assert_eq!(fc.id_com_commitment, [0u8; 32]);
    assert_eq!(fc.tx_count, txs.len() as u32);
    assert_eq!(fc.statement_root, compute_statement_root(&block));
    assert!(prover.verify_finality_certificate(&fc));
    assert!(prover.verify_finality_certificate_for_block(&fc, &block));
}

#[test]
fn stark_all_raw_chain_block_rejects_noncanonical_empty_proof() {
    let prover = GfStarkProver::new_nonce_registry();
    let domain = Domain::new(1, 401);
    let tx = make_raw_chain_test_tx(0x51, b"raw-canonical", domain);
    let witnesses = vec![PrivateWitness::legacy_dummy()];
    let mut builder = BlockBuilder::new(domain.slot as u64, [0u8; 32], [0u8; 32], [0u8; 32]);
    builder.add_transaction(tx).expect("tx should fit");
    let block = builder.build([0u8; 32], 0);
    let mut fc = prove_block(&block, &prover, &witnesses).unwrap();
    fc.proof = ZkProof::from_bytes(vec![0x41, 0x43, 0x50, 0x53, 3, 0, 0, 0, 1]);
    assert!(!prover.verify_finality_certificate(&fc));
    assert!(!prover.verify_finality_certificate_for_block(&fc, &block));
}

/// Regression: the certificate prover dropped ZK-authorized transactions whose
/// witness was the legacy dummy or did not open their `zk_auth` statement
/// (another nonce, another wallet), and returned a certificate that cannot
/// verify. Each case is now an error.
#[test]
fn stark_block_certificate_rejects_a_witness_that_does_not_open_zk_auth() {
    let prover = GfStarkProver::new_nonce_registry();
    let domain = Domain::new(1, 450);
    let idcom = native_identity_id_from_mnemonic(m(), p(), domain.chain_id).unwrap();
    let signed = native_witness(0, 11);
    let txs = vec![
        make_zk_auth_tx("zk-signed", idcom, domain, &signed),
        make_zk_auth_tx("zk-other", idcom, domain, &native_witness(1, 12)),
    ];
    let mut builder = BlockBuilder::new(domain.slot as u64, [0u8; 32], [0u8; 32], [0u8; 32]);
    for tx in &txs {
        builder.add_transaction(tx.clone()).expect("tx should fit");
    }
    let block = builder.build([0u8; 32], 0);

    let other_wallet_witness = PrivateWitness {
        salt: ace_runtime::crypto::ACE_NATIVE_ID_DOMAIN,
        ..witness_for(&other_wallet().0, &other_wallet().1, 1, 12)
    };
    for (case, second) in [
        ("legacy dummy", PrivateWitness::legacy_dummy()),
        ("another nonce", native_witness(1, 13)),
        ("another index", native_witness(2, 12)),
        ("another wallet", other_wallet_witness),
    ] {
        let result = prove_block(&block, &prover, &[signed.clone(), second]);
        assert!(result.is_err(), "{case}: a certificate was produced");
    }

    // Every transaction a dummy: no certificate with an empty bundle either.
    let result = prove_block(
        &block,
        &prover,
        &[PrivateWitness::legacy_dummy(), PrivateWitness::legacy_dummy()],
    );
    assert!(result.is_err(), "all dummy: a certificate was produced");
}
