//! Cross-crate wire compatibility between acegf-wallet and ace-runtime.
//!
//! This test lives on the chain side so dependency flow stays one-way:
//! `ace-chain -> acegf-wallet`, never `acegf-wallet -> ace-chain`.

#![cfg(not(target_arch = "wasm32"))]

use ace_identity::ace_chain::{
    ace_build_auth_credential_v2_ml_dsa_44_wallet, ace_wallet_ml_dsa_44_pubkey,
};
use ace_runtime::crypto::attestation::verify_credential;
use ace_runtime::crypto::sig_algo::{SignatureAlgorithm, TaggedPubkey};
use ace_runtime::types::attestation::Attestation;
use acegf::acegf_core::ACEGFCore;

#[test]
fn wallet_v2_auth_credential_verifies_under_runtime() {
    let passphrase = "test-pp";
    let mnemonic = ACEGFCore::generate_ace_internal(passphrase, None)
        .expect("test wallet")
        .mnemonic
        .to_string();
    let payload = b"v2 auth wire compat";
    let idcom = [0xCC; 32];
    let context_tag = [0u8; 16];
    let chain_id = 1u32;
    let slot = 7u32;

    let auth_wire = ace_build_auth_credential_v2_ml_dsa_44_wallet(
        &mnemonic,
        passphrase,
        payload,
        &idcom,
        chain_id,
        slot,
        &context_tag,
    )
    .expect("wallet builds runtime auth credential");

    let attestation = Attestation::from_bytes(&auth_wire).expect("runtime decodes wallet wire");
    assert_eq!(attestation.idcom, idcom);
    assert_eq!(attestation.domain.chain_id, chain_id);
    assert_eq!(attestation.domain.slot, slot);
    assert_eq!(attestation.context_tag, context_tag);
    assert_eq!(
        attestation.credential.algorithm,
        SignatureAlgorithm::MlDsa44
    );

    let pk_bytes = ace_wallet_ml_dsa_44_pubkey(&mnemonic, passphrase).unwrap();
    let auth_pk = TaggedPubkey::ml_dsa_44(pk_bytes);

    assert!(verify_credential(&attestation, payload, &auth_pk));
    assert!(!verify_credential(&attestation, b"other payload", &auth_pk));

    assert!(ace_wallet_ml_dsa_44_pubkey(&mnemonic, "different-pp").is_err());
}
