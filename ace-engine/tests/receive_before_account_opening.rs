//! A new wallet's address receives a payment before its account is opened
//! (2026-12-11): the payment opens the account with no key, a key the
//! account does not hold cannot install itself, and the owner installs the
//! first key with a ZK-ACE proof of the identity root (the node charges its
//! fee to that balance; see the devnet end-to-end check). Uses the wallet
//! prover and the consensus STARK verifier; run with `--features stark`.

#![cfg(feature = "stark")]

use acegf::acegf_core::ACEGFCore;
use acegf::native_prove::{native_authorize_from_mnemonic, native_identity_id_from_mnemonic};
use ace_engine::error::EngineError;
use ace_engine::executor::{execute_transaction, ExecutionPolicy, TransactionOp};
use ace_engine::transfer::{transfer, MIN_ACCOUNT_OPENING_TRANSFER};
use ace_model::account::{Account, AccountId};
use ace_model::state_tree::StateTree;
use ace_runtime::crypto::attestation::make_credential_ml_dsa_44;
use ace_runtime::crypto::sig_algo::{LocalSigningKey, SignatureAlgorithm, TaggedPubkey};
use ace_runtime::types::attestation::{Attestation, Domain};
use ace_runtime::types::transaction::{Transaction, ZkAuth};
use sha2::{Digest, Sha256};

const CHAIN_ID: u32 = 122766;

fn ml_dsa_pubkey(seed: &[u8; 32]) -> TaggedPubkey {
    LocalSigningKey::from_seed(seed, SignatureAlgorithm::MlDsa44).unwrap().public_key()
}

fn signed_tx(sender: AccountId, seed: &[u8; 32], payload: Vec<u8>) -> Transaction {
    let obj_hash: [u8; 32] = Sha256::digest(&payload).into();
    let domain = Domain::new(CHAIN_ID, 0);
    let credential = make_credential_ml_dsa_44(seed, &obj_hash, &sender.0, &domain, &[0u8; 16]);
    Transaction::new(
        payload,
        Attestation { obj_hash, idcom: sender.0, domain, context_tag: [0u8; 16], credential },
    )
}

#[test]
fn a_payment_opens_the_account_and_the_owner_installs_its_first_key_with_zk_ace() {
    let wallet = ACEGFCore::generate_ace_internal("pw", None).expect("test wallet");
    let mnemonic = wallet.mnemonic.to_string();
    let owner = AccountId::from_bytes(
        native_identity_id_from_mnemonic(&mnemonic, "pw", CHAIN_ID).expect("identity"),
    );
    let payer = AccountId::from_bytes([1u8; 32]);
    let mut state = StateTree::new();
    state.insert(Account::with_balance(payer, 10 * MIN_ACCOUNT_OPENING_TRANSFER));

    // The payer pays the address the wallet handed out; nothing was opened before.
    transfer(&mut state, &payer, &owner, MIN_ACCOUNT_OPENING_TRANSFER, None).unwrap();
    assert!(!state.get(&owner).unwrap().has_provisioned_auth_key());

    let seed = [0x5Au8; 32];
    let set_key = TransactionOp::SetAuthPubkey { nonce: 0, auth_pubkey: ml_dsa_pubkey(&seed) }.encode();
    let policy = ExecutionPolicy::default();

    // Anyone can pay the address, so a key signing its own installation is refused.
    let hijack = signed_tx(owner, &seed, set_key.clone());
    let error = execute_transaction(&mut state, &hijack, &policy).expect_err("self-signed first key");
    assert!(matches!(error, EngineError::InvalidCredential(_)), "{error}");
    assert!(!state.get(&owner).unwrap().has_provisioned_auth_key());

    // The owner proves the identity root for this transaction instead.
    let mut claim = signed_tx(owner, &seed, set_key);
    let zk_nonce = 7;
    let proof = native_authorize_from_mnemonic(&mnemonic, "pw", CHAIN_ID, claim.zk_bound_hash(), zk_nonce)
        .expect("ZK-ACE proof");
    claim.zk_auth = Some(ZkAuth {
        proof: proof.proof,
        target: proof.target,
        rp_com: proof.rp_com,
        nonce: zk_nonce,
    });
    execute_transaction(&mut state, &claim, &policy).expect("ZK-ACE first key");
    let account = state.get(&owner).unwrap();
    assert!(account.has_provisioned_auth_key());
    assert_eq!(account.auth_pubkey, ml_dsa_pubkey(&seed));

    // The installed key now signs the account's own payments.
    let back = TransactionOp::Transfer { nonce: 1, to: payer, amount: 1 }.encode();
    execute_transaction(&mut state, &signed_tx(owner, &seed, back), &policy).expect("signed transfer");
    assert_eq!(state.get(&payer).unwrap().balance, 9 * MIN_ACCOUNT_OPENING_TRANSFER + 1);
}
