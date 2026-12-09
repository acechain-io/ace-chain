//! ACE Chain native attestation: build and verify.
//!
//! The signing lives in `ace-gf` (`acegf::chain_sign`), the only crate allowed to hold REV32, the identity root or
//! a derived seed. This module re-exports its public-output functions and keeps the plain-bytes helpers.

pub use acegf::chain_sign::{
    ace_build_auth_credential_v2_ml_dsa_44_wallet, ace_wallet_ml_dsa_44_pubkey, domain_bytes,
    relay_signing_message, ACE_RELAY_ATTESTATION_WIRE_SIZE,
};

/// Extract `idcom` (32 bytes at offset 32..64) from attestation wire bytes.
pub fn ace_attestation_idcom(attestation_wire: &[u8]) -> Option<[u8; 32]> {
    if attestation_wire.len() < 64 {
        return None;
    }
    let mut idcom = [0u8; 32];
    idcom.copy_from_slice(&attestation_wire[32..64]);
    Some(idcom)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_attestation_idcom_extract_from_relay_layout() {
        let mut wire = vec![0u8; 152];
        wire[32..64].copy_from_slice(&[0x42; 32]);
        let idcom = ace_attestation_idcom(&wire).unwrap();
        assert_eq!(idcom, [0x42; 32]);
    }
}
