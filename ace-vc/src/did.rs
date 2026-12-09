//! `did:ace:v1:<hex-ed25519-pubkey>`
use crate::error::{VcError, VcResult};
use ed25519_dalek::{SigningKey, VerifyingKey};

pub const DID_METHOD_PREFIX: &str = "did:ace:v1:";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AceDid {
    pub pubkey: [u8; 32],
}

impl AceDid {
    pub fn from_pubkey(pubkey: [u8; 32]) -> Self {
        Self { pubkey }
    }

    pub fn from_signing_key(sk: &SigningKey) -> Self {
        Self {
            pubkey: sk.verifying_key().to_bytes(),
        }
    }

    pub fn as_str(&self) -> String {
        format!("{DID_METHOD_PREFIX}{}", hex::encode(self.pubkey))
    }

    pub fn verifying_key(&self) -> VcResult<VerifyingKey> {
        VerifyingKey::from_bytes(&self.pubkey).map_err(|_| VcError::InvalidKey)
    }

    pub fn parse(s: &str) -> VcResult<Self> {
        let rest = s
            .strip_prefix(DID_METHOD_PREFIX)
            .ok_or_else(|| VcError::InvalidDid(s.to_owned()))?;
        let bytes = hex::decode(rest).map_err(|_| VcError::InvalidDid(s.to_owned()))?;
        if bytes.len() != 32 {
            return Err(VcError::InvalidDid(s.to_owned()));
        }
        let mut pubkey = [0u8; 32];
        pubkey.copy_from_slice(&bytes);
        let _ = VerifyingKey::from_bytes(&pubkey).map_err(|_| VcError::InvalidDid(s.to_owned()))?;
        Ok(Self { pubkey })
    }
}

impl std::fmt::Display for AceDid {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let sk = SigningKey::from_bytes(&[7u8; 32]);
        let did = AceDid::from_signing_key(&sk);
        assert_eq!(did, AceDid::parse(&did.as_str()).unwrap());
    }
}
