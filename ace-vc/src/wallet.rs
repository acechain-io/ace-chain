//! Serializable credential wallet for embedded holders.
use serde::{Deserialize, Serialize};

use crate::credential::IssuedCredentialBundle;
use crate::error::{VcError, VcResult};

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct CredentialWallet {
    pub holder_did: String,
    pub credentials: Vec<IssuedCredentialBundle>,
}

impl CredentialWallet {
    pub fn new(holder_did: impl Into<String>) -> Self {
        Self {
            holder_did: holder_did.into(),
            credentials: Vec::new(),
        }
    }

    pub fn insert(&mut self, bundle: IssuedCredentialBundle) -> VcResult<()> {
        if bundle.credential.credential_subject.id != self.holder_did {
            return Err(VcError::HolderMismatch);
        }
        if self
            .credentials
            .iter()
            .any(|c| c.credential.id == bundle.credential.id)
        {
            return Err(VcError::Store(format!(
                "credential id already stored: {}",
                bundle.credential.id
            )));
        }
        self.credentials.push(bundle);
        Ok(())
    }

    pub fn get(&self, credential_id: &str) -> Option<&IssuedCredentialBundle> {
        self.credentials
            .iter()
            .find(|c| c.credential.id == credential_id)
    }

    pub fn remove(&mut self, credential_id: &str) -> bool {
        let before = self.credentials.len();
        self.credentials
            .retain(|c| c.credential.id != credential_id);
        self.credentials.len() != before
    }

    pub fn list_ids(&self) -> Vec<String> {
        self.credentials
            .iter()
            .map(|c| c.credential.id.clone())
            .collect()
    }

    pub fn to_json(&self) -> VcResult<String> {
        serde_json::to_string_pretty(self).map_err(|e| VcError::Serialization(e.to_string()))
    }

    pub fn from_json(s: &str) -> VcResult<Self> {
        serde_json::from_str(s).map_err(|e| VcError::Serialization(e.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::credential::{eudi_pid_claims, issue_credential};
    use crate::did::AceDid;
    use ed25519_dalek::SigningKey;
    use rand::SeedableRng;

    #[test]
    fn store_round_trip() {
        let mut rng = rand::rngs::StdRng::seed_from_u64(3);
        let issuer = SigningKey::from_bytes(&[4u8; 32]);
        let holder = SigningKey::from_bytes(&[5u8; 32]);
        let did = AceDid::from_signing_key(&holder);
        let claims = eudi_pid_claims("A", "B", "2000-01-01", true, "FR");
        let bundle = issue_credential(
            &issuer,
            &did,
            &claims,
            "2026-01-01T00:00:00Z",
            None,
            "urn:ace:vc:wallet:1",
            "2026-01-01T00:00:00Z",
            &mut rng,
        )
        .unwrap();
        let mut w = CredentialWallet::new(did.as_str());
        w.insert(bundle).unwrap();
        let json = w.to_json().unwrap();
        let w2 = CredentialWallet::from_json(&json).unwrap();
        assert_eq!(w, w2);
        assert!(w2.get("urn:ace:vc:wallet:1").is_some());
    }
}
