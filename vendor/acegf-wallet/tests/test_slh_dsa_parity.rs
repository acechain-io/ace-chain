//! Cross-crate SLH-DSA-SHA2-128s parity: wallet keygen/sign ↔ chain verify.
//!
//! Ensures the ACE-GF stream seed → FIPS 205 keygen path in acegf-wallet
//! produces the same public key and verifiable signatures as ace-runtime's
//! `LocalSigningKey` / `verify_signature` hot path.

use ace_runtime::crypto::sig_algo::{
    verify_signature, LocalSigningKey, SignatureAlgorithm, SLH_DSA_SHA2_128S_PK_LEN,
    SLH_DSA_SHA2_128S_SIG_LEN,
};
use acegf::pqclean_ffi::SlhDsaSha2128s;

#[test]
fn wallet_and_runtime_slh_keygen_match_for_same_seed() {
    let seed = [0xC3u8; 32];
    let (wallet_pk, _) = SlhDsaSha2128s::keypair_from_seed(&seed).expect("wallet keygen");
    let runtime_key =
        LocalSigningKey::from_seed(&seed, SignatureAlgorithm::SlhDsaSha2128s).expect("runtime");
    let runtime_pk = runtime_key.public_key();

    assert_eq!(wallet_pk.len(), SLH_DSA_SHA2_128S_PK_LEN);
    assert_eq!(runtime_pk.bytes.as_slice(), wallet_pk.as_slice());
    assert_eq!(runtime_pk.algorithm, SignatureAlgorithm::SlhDsaSha2128s);
}

#[test]
fn wallet_signature_verifies_on_runtime_and_vice_versa() {
    let seed = [0xD4u8; 32];
    let (wallet_pk, wallet_sk) = SlhDsaSha2128s::keypair_from_seed(&seed).unwrap();
    let runtime_key =
        LocalSigningKey::from_seed(&seed, SignatureAlgorithm::SlhDsaSha2128s).unwrap();
    let runtime_pk = runtime_key.public_key();
    let msg = b"cross-crate-slh-parity";

    // Wallet signs → runtime verifies.
    let wallet_sig = SlhDsaSha2128s::sign(&wallet_sk, msg).unwrap();
    assert_eq!(wallet_sig.len(), SLH_DSA_SHA2_128S_SIG_LEN);
    let runtime_tagged = ace_runtime::crypto::sig_algo::TaggedSignature::slh_dsa_sha2_128s(
        wallet_sig.to_vec(),
    );
    assert!(verify_signature(&runtime_pk, msg, &runtime_tagged));

    // Runtime signs → wallet verifies.
    let runtime_sig = runtime_key.sign(msg);
    assert_eq!(runtime_sig.algorithm, SignatureAlgorithm::SlhDsaSha2128s);
    let sig_arr: [u8; SlhDsaSha2128s::SIG_BYTES] = runtime_sig
        .bytes
        .as_slice()
        .try_into()
        .expect("sig length");
    assert!(SlhDsaSha2128s::verify(&wallet_pk, msg, &sig_arr).unwrap_or(false));
}
