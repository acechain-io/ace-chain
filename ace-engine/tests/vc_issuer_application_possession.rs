//! An issuer application must prove possession of the proposed issuer key
//! (2026-11-20 rules); otherwise any account can park a pending application on
//! someone else's key and block its owner until governance rejects it.

use ace_engine::executor::{execute_transaction, ExecutionPolicy, TransactionOp};
use ace_engine::vc_issuer_registry::{
    get_issuer_application, issuer_application_possession_message, IssuerApplicationStatus,
};
use ace_model::account::{Account, AccountId};
use ace_model::state_tree::StateTree;
use ace_runtime::crypto::attestation::{auth_public_key_from_seed, make_credential};
use ace_runtime::crypto::sig_algo::{LocalSigningKey, SignatureAlgorithm};
use ace_runtime::types::attestation::{Attestation, Domain};
use ace_runtime::types::transaction::Transaction;
use sha2::{Digest, Sha256};

const MAINNET: u32 = 122_776;
const TESTNET: u32 = 122_766;

fn make_tx(sender_id: [u8; 32], sender_seed: [u8; 32], payload: Vec<u8>, chain_id: u32) -> Transaction {
    let obj_hash: [u8; 32] = Sha256::digest(&payload).into();
    let domain = Domain::new(chain_id, 0);
    Transaction::new(
        payload,
        Attestation {
            obj_hash,
            idcom: sender_id,
            domain,
            context_tag: [0u8; 16],
            credential: make_credential(&sender_seed, &obj_hash, &sender_id, &domain, &[0u8; 16]),
        },
    )
}

fn account(tree: &mut StateTree, byte: u8) -> (AccountId, [u8; 32]) {
    let mut seed = [0u8; 32];
    seed[0] = byte;
    let id = AccountId::from_bytes([byte; 32]);
    tree.insert(Account::with_auth(id, 1_000, auth_public_key_from_seed(&seed)));
    (id, seed)
}

#[test]
fn issuer_application_requires_proof_of_possession_of_the_issuer_key() {
    let mut tree = StateTree::new();
    let (squatter, squatter_seed) = account(&mut tree, 0xA1);
    let (owner, owner_seed) = account(&mut tree, 0xB2);
    let policy = ExecutionPolicy { founder_id_com: None };

    let issuer_sk = LocalSigningKey::from_seed(&[0x55u8; 32], SignatureAlgorithm::Ed25519).unwrap();
    let issuer_pk: [u8; 32] = issuer_sk.public_key().bytes.as_slice().try_into().unwrap();
    let pop = |applicant: &AccountId, nonce: u64| -> [u8; 64] {
        let msg = issuer_application_possession_message(MAINNET, &applicant.0, b"", nonce);
        issuer_sk.sign(&msg).bytes.as_slice().try_into().unwrap()
    };

    // Unproven application on someone else's key: refused, the key stays free.
    let unproven = TransactionOp::VcApplyTrustedIssuer {
        nonce: 0,
        issuer_pubkey: issuer_pk,
        profile: Vec::new(),
        possession_signature: None,
    };
    assert!(execute_transaction(&mut tree, &make_tx(squatter.0, squatter_seed, unproven.encode(), MAINNET), &policy).is_err());

    // A proof made for another applicant does not transfer.
    let stolen = TransactionOp::VcApplyTrustedIssuer {
        nonce: 0,
        issuer_pubkey: issuer_pk,
        profile: Vec::new(),
        possession_signature: Some(pop(&owner, 0)),
    };
    assert!(execute_transaction(&mut tree, &make_tx(squatter.0, squatter_seed, stolen.encode(), MAINNET), &policy).is_err());
    assert!(get_issuer_application(&tree, &issuer_pk).is_none());

    // The key holder files with a valid proof.
    let proven = TransactionOp::VcApplyTrustedIssuer {
        nonce: 0,
        issuer_pubkey: issuer_pk,
        profile: Vec::new(),
        possession_signature: Some(pop(&owner, 0)),
    };
    match TransactionOp::decode(&proven.encode()).unwrap() {
        TransactionOp::VcApplyTrustedIssuer { possession_signature, .. } => {
            assert_eq!(possession_signature, Some(pop(&owner, 0)))
        }
        other => panic!("unexpected op {other:?}"),
    }
    execute_transaction(&mut tree, &make_tx(owner.0, owner_seed, proven.encode(), MAINNET), &policy).unwrap();
    let app = get_issuer_application(&tree, &issuer_pk).unwrap();
    assert_eq!(app.status, IssuerApplicationStatus::Pending);
    assert_eq!(app.applicant, owner.0);
}

#[test]
fn issuer_application_needs_a_proof_of_possession_on_the_testnet_from_genesis() {
    let mut tree = StateTree::new();
    let (applicant, seed) = account(&mut tree, 0xC3);
    let policy = ExecutionPolicy { founder_id_com: None };
    let issuer_pk = [0x42u8; 32];

    let proven = TransactionOp::VcApplyTrustedIssuer {
        nonce: 0,
        issuer_pubkey: issuer_pk,
        profile: Vec::new(),
        possession_signature: Some([0u8; 64]),
    };
    assert!(execute_transaction(&mut tree, &make_tx(applicant.0, seed, proven.encode(), TESTNET), &policy).is_err());

    let legacy = TransactionOp::VcApplyTrustedIssuer {
        nonce: 0,
        issuer_pubkey: issuer_pk,
        profile: Vec::new(),
        possession_signature: None,
    };
    assert!(execute_transaction(&mut tree, &make_tx(applicant.0, seed, legacy.encode(), TESTNET), &policy).is_err());
    assert!(get_issuer_application(&tree, &issuer_pk).is_none());
}
