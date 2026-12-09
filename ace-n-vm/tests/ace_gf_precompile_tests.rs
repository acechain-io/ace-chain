//! ACE-GF Phase-1 honest precompile / syscall tests (no `mock-precompile`).
//!
//! These exercises run against the default feature set so crypto-verify paths
//! stay fail-closed and derive ops stay deterministic.

use ace_model::account::AccountId;
use ace_n_vm::cross_vm::AddressResolver;
use ace_n_vm::evm::precompile::{
    AcePrecompile, ContextDerive, IdComVerify, MultisigDerive, ResolveSvmAddress,
};
use ace_n_vm::svm::syscall::{AceSyscall, ResolveEvmAddress};
use sha2::{Digest, Sha256};

#[test]
fn context_derive_deterministic() {
    let input = b"phase1-context-tuple";
    let a = ContextDerive.execute(input).unwrap();
    let b = ContextDerive.execute(input).unwrap();
    assert_eq!(a, b);
    assert_eq!(a.len(), 20);

    let mut hasher = Sha256::new();
    hasher.update(b"ace:context_derive:v1");
    hasher.update(input);
    let digest = hasher.finalize();
    assert_eq!(a, &digest[12..32]);
}

#[test]
fn multisig_derive_deterministic() {
    let id0 = [0x10u8; 32];
    let id1 = [0x20u8; 32];
    let mut input = vec![1u8, 7u8, 2u8]; // threshold, chain, n
    input.extend_from_slice(&id1);
    input.extend_from_slice(&id0);

    let a = MultisigDerive.execute(&input).unwrap();
    let b = MultisigDerive.execute(&input).unwrap();
    assert_eq!(a, b);
    assert_eq!(a.len(), 32);

    let mut hasher = Sha256::new();
    hasher.update(b"ace:multisig_derive:v1");
    hasher.update([1u8]);
    hasher.update([7u8]);
    hasher.update(id0); // sorted
    hasher.update(id1);
    assert_eq!(a, hasher.finalize().to_vec());
}

#[test]
fn id_com_verify_fails_closed() {
    let err = IdComVerify.execute(&[0xAB; 32]).unwrap_err();
    assert!(
        err.contains("unavailable") || err.contains("not configured"),
        "{err}"
    );
    // Must never succeed.
    assert!(IdComVerify.execute(&[0xAB; 64]).is_err());
}

#[test]
fn resolve_svm_still_works() {
    let id_com = [0x55u8; 32];
    let out = ResolveSvmAddress.execute(&id_com).unwrap();
    assert_eq!(out.len(), 32);
    let expected = AddressResolver::to_svm_address(&AccountId(id_com));
    assert_eq!(out, expected.to_vec());
}

#[test]
fn svm_resolve_evm_matches_address_resolver() {
    let id_com = [0x77u8; 32];
    let out = ResolveEvmAddress.execute(&id_com).unwrap();
    assert_eq!(out.len(), 20);
    let expected = AddressResolver::to_evm_address(&AccountId(id_com));
    assert_eq!(out, expected.to_vec());
}
