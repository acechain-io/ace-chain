// src/utils/acegf_rev_generator.rs
//
// Minimal REV32 helpers for canonical ACE-GF flow.

use crate::acegf_structs::AcegfError;
use hkdf::Hkdf;
use sha2::Sha256;

/// 32-byte Root Entropy Value, expanded from the 16-byte identity material as
/// `HKDF(material16, "ACEGF-V1-REV32")`.
///
/// Iron law: `Rev32` does not leave the ace-gf crate (native or WASM). The only
/// legal uses inside this framework are (1) deriving other algorithm private
/// keys and (2) domain-separated hashes (`id_com` / XID / `policy_pseudonym`).
/// Never return these bytes from WASM/FFI/RPC, never invent a JS stand-in, and
/// never use REV as a DID, issuer key, or account id.
pub type Rev32 = [u8; 32];

/// 32-byte sealed mnemonic payload: the AEAD ciphertext of the 16-byte identity
/// material and its tag, which the mnemonic encodes. It is not REV; opening it
/// requires the passphrase.
pub type SealedPayload32 = [u8; 32];

/// REV format recognition result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RevMode {
    /// Canonical REV32 format.
    Rev32,
    /// Unsupported/non-canonical bytes.
    Invalid,
}

/// Account type metadata (low 4 bits of byte 28).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum AccountType {
    Standard = 0x00,
    MpcShard = 0x01,
    SocialRecovery = 0x02,
    HardwareBacked = 0x03,
    Reserved = 0x0F,
}

impl From<u8> for AccountType {
    fn from(v: u8) -> Self {
        match v & 0x0F {
            0x00 => AccountType::Standard,
            0x01 => AccountType::MpcShard,
            0x02 => AccountType::SocialRecovery,
            0x03 => AccountType::HardwareBacked,
            _ => AccountType::Reserved,
        }
    }
}

pub struct AceRevGenerator;

impl AceRevGenerator {
    // byte[28] high nibble must be 0xA for canonical REV32.
    const REV32_VERSION_NIBBLE: u8 = 0xA;
    const POS_VERSION_TYPE: usize = 28;
    const POS_RESERVED: usize = 31;

    const INFO_SALT: &'static [u8] = b"acegf:rev32:salt";

    /// Identify whether a sealed payload matches the canonical REV32 layout.
    pub fn identify(data: &SealedPayload32) -> RevMode {
        let version_nibble = (data[Self::POS_VERSION_TYPE] >> 4) & 0x0F;
        if version_nibble == Self::REV32_VERSION_NIBBLE && data[Self::POS_RESERVED] == 0 {
            RevMode::Rev32
        } else {
            RevMode::Invalid
        }
    }

    #[inline]
    pub fn is_rev32(data: &SealedPayload32) -> bool {
        matches!(Self::identify(data), RevMode::Rev32)
    }

    /// Derive the per-wallet Argon2 salt from the sealed payload by HKDF.
    pub fn derive_salt(sealed: &SealedPayload32) -> Result<[u8; 16], AcegfError> {
        let mut salt = [0u8; 16];
        let hkdf = Hkdf::<Sha256>::new(None, sealed);
        hkdf.expand(Self::INFO_SALT, &mut salt)
            .map_err(|_| AcegfError::KdfError)?;
        Ok(salt)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_identify_rev32_valid() {
        let mut rev = [0u8; 32];
        rev[28] = 0xA0;
        rev[31] = 0x00;
        assert_eq!(AceRevGenerator::identify(&rev), RevMode::Rev32);
        assert!(AceRevGenerator::is_rev32(&rev));
    }

    #[test]
    fn test_identify_rev32_invalid() {
        let rev = [0u8; 32];
        assert_eq!(AceRevGenerator::identify(&rev), RevMode::Invalid);
    }

    #[test]
    fn test_derive_salt_deterministic() {
        let mut rev = [0u8; 32];
        rev[28] = 0xA0;
        let s1 = AceRevGenerator::derive_salt(&rev).unwrap();
        let s2 = AceRevGenerator::derive_salt(&rev).unwrap();
        assert_eq!(s1, s2);
    }
}
