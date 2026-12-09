// src/zk.rs
//
// ZK-ACE integration module for ACE-GF.
//
// This module is a thin bridge between ACE-GF's identity types (Rev32, AcegfError)
// and the zk-ace crate, which holds the Poseidon2 hash, the circuit constraints and
// the verifier. The prover lives in `crate::zk_prover`.
//
// Re-exports from zk-ace:
//   - poseidon2_hash    (native Poseidon2 hash over M31 field)
//   - DerivationContext (aliased as ZkDerivationContext for backward compatibility)
//
// ACE-GF specific wrappers (use ACE-GF types: Rev32, AcegfError):
//   - rev32_to_m31      (Rev32 -> [M31; 9] lossless encoding; crate-private)
//   - mnemonic_to_rev_m31 (Recover(SA, Cred) -> [M31; 9], with AcegfError; crate-private)
//   - bytes_to_m31      (raw bytes -> [M31; 9], with AcegfError)
//
// Compiled only when the `zk` feature is enabled:
//   cargo build --features zk
//   cargo test --features zk

use stwo::core::fields::m31::M31;
use zeroize::Zeroize;

use crate::acegf_core::ACEGFCore;
use crate::acegf_structs::AcegfError;
use crate::utils::acegf_rev_generator::Rev32;

// ============================================================================
//  Re-exports from zk-ace (canonical source of truth)
// ============================================================================

/// Native Poseidon2 hash over M31 field.
/// Canonical implementation lives in zk-ace.
pub use zk_ace::native::hash::poseidon2_hash;

/// Derivation context for ZK-ACE: (AlgID, Domain, Index).
/// Type alias for backward compatibility with existing ACE-GF code.
pub type ZkDerivationContext = zk_ace::stwo::types::DerivationContext;

// ============================================================================
//  REV -> M31 conversion (ACE-GF specific, wraps AcegfError)
// ============================================================================

/// Expected byte length for a REV used in ZK-ACE (256-bit).
pub const ZK_REV_BYTES: usize = 32;

/// Convert a REV32 byte array to 9 M31 field elements (lossless).
///
/// The 256-bit REV is encoded losslessly: each 4-byte chunk maps to a 31-bit
/// M31 element (lower bits), with the high bits collected in a 9th element.
pub(crate) fn rev32_to_m31(rev: &Rev32) -> [M31; 9] {
    zk_ace::stwo::types::bytes_to_elements(rev)
}

/// Recover REV from ACE-GF words + Cred, then encode as M31 limbs.
///
/// The mnemonic is a codec for SA, not BIP-39 HD entropy. Wrong Cred fails
/// closed. Callers must zeroize the returned limbs after use (M31 is not
/// Zeroize).
pub(crate) fn mnemonic_to_rev_m31(
    mnemonic: &str,
    passphrase: &str,
) -> Result<[M31; 9], AcegfError> {
    let mut rev = ACEGFCore::recover_rev32(mnemonic, passphrase, None)?;
    let result = rev32_to_m31(&rev);
    rev.zeroize();
    Ok(result)
}

/// Convert arbitrary bytes to M31 field elements (lossless, 9 elements).
///
/// Accepts exactly 32 bytes. For typed `Rev32` values, prefer `rev32_to_m31`.
pub fn bytes_to_m31(bytes: &[u8]) -> Result<[M31; 9], AcegfError> {
    if bytes.len() != ZK_REV_BYTES {
        return Err(AcegfError::InvalidFormat);
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(bytes);
    Ok(zk_ace::stwo::types::bytes_to_elements(&arr))
}

// ============================================================================
//  Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    // ---- Re-exported Poseidon2 (verify delegation works) ----

    #[test]
    fn poseidon2_hash_via_reexport() {
        let a = M31(42);
        let b = M31(123);
        let tag = zk_ace::native::hash::TAG_ID_COM;
        assert_eq!(poseidon2_hash(tag, &[a, b]), poseidon2_hash(tag, &[a, b]));
    }

    // ---- REV -> M31 conversion ----

    #[test]
    fn rev32_to_m31_is_deterministic() {
        let rev: Rev32 = core::array::from_fn(|i| (i + 1) as u8);
        assert_eq!(rev32_to_m31(&rev), rev32_to_m31(&rev));
    }

    #[test]
    fn rev32_to_m31_nonzero_input_gives_nonzero_output() {
        let rev: Rev32 = core::array::from_fn(|i| (i + 1) as u8);
        assert_ne!(rev32_to_m31(&rev), [M31(0); 9]);
    }

    #[test]
    fn different_revs_produce_different_m31() {
        assert_ne!(rev32_to_m31(&[1u8; 32]), rev32_to_m31(&[2u8; 32]));
    }

    #[test]
    fn recover_rev_m31_is_deterministic_and_needs_cred() {
        let passphrase = "zk-rev-test-pass";
        let entity = ACEGFCore::generate_ace_internal(passphrase, None).unwrap();
        let mnemonic = entity.mnemonic.to_string();
        let a = mnemonic_to_rev_m31(&mnemonic, passphrase).unwrap();
        let b = mnemonic_to_rev_m31(&mnemonic, passphrase).unwrap();
        assert_eq!(a, b);
        assert!(mnemonic_to_rev_m31(&mnemonic, "wrong-pass").is_err());
    }

    #[test]
    fn recover_rev_m31_rejects_non_ace_words() {
        let mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art";
        assert!(mnemonic_to_rev_m31(mnemonic, "any-pass").is_err());
    }

    #[test]
    fn bytes_to_m31_rejects_wrong_length() {
        assert!(bytes_to_m31(&[0u8; 16]).is_err());
        assert!(bytes_to_m31(&[0u8; 31]).is_err());
    }

    #[test]
    fn bytes_to_m31_accepts_32_bytes() {
        let bytes = [42u8; 32];
        assert_eq!(bytes_to_m31(&bytes).unwrap(), rev32_to_m31(&bytes));
    }
}
