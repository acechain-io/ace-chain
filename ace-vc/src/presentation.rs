//! Verifiable Presentations with selective disclosure and holder binding.
use ed25519_dalek::{Signature, Signer, SigningKey};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::claims::{verify_disclosures, ClaimSalt, DisclosedClaim};
use crate::credential::{
    verify_credential, DataIntegrityProof, IssuedCredentialBundle, VerifiableCredential,
    CRYPTOSUITE, PROOF_TYPE,
};
use crate::did::AceDid;
use crate::error::{VcError, VcResult};
use crate::jcs;
use crate::trust::{require_trusted_issuer, TrustedIssuerRegistry};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct VerifiablePresentation {
    #[serde(rename = "@context")]
    pub context: Vec<String>,
    #[serde(rename = "type")]
    pub types: Vec<String>,
    pub holder: String,
    pub verifiable_credential: Vec<VerifiableCredential>,
    pub disclosed_claims: Vec<DisclosedClaim>,
    pub challenge: String,
    pub domain: String,
    pub proof: DataIntegrityProof,
}

#[derive(Debug, Clone)]
pub struct PresentationRequest {
    pub challenge: String,
    pub domain: String,
    pub claim_ids: Vec<String>,
    pub now_iso: String,
}

pub fn present(
    holder_sk: &SigningKey,
    bundle: &IssuedCredentialBundle,
    request: &PresentationRequest,
    created: &str,
) -> VcResult<VerifiablePresentation> {
    let holder_did = AceDid::from_signing_key(holder_sk);
    if bundle.credential.credential_subject.id != holder_did.as_str() {
        return Err(VcError::HolderMismatch);
    }
    verify_credential(&bundle.credential, &request.now_iso)?;

    let salt_map: std::collections::BTreeMap<&str, &ClaimSalt> = bundle
        .claim_salts
        .iter()
        .map(|s| (s.id.as_str(), s))
        .collect();
    let value_map: std::collections::BTreeMap<&str, &crate::claims::ClaimEntry> = bundle
        .claim_values
        .iter()
        .map(|c| (c.id.as_str(), c))
        .collect();

    let mut disclosed = Vec::new();
    for id in &request.claim_ids {
        let salt = salt_map
            .get(id.as_str())
            .ok_or_else(|| VcError::MissingClaim(id.clone()))?;
        let entry = value_map
            .get(id.as_str())
            .ok_or_else(|| VcError::MissingClaim(id.clone()))?;
        disclosed.push(DisclosedClaim {
            id: id.clone(),
            value: entry.value.clone(),
            salt: salt.salt.clone(),
        });
    }

    verify_disclosures(
        &bundle.credential.credential_subject.claim_commitments,
        &disclosed,
    )?;

    let mut vp = VerifiablePresentation {
        context: vec!["https://www.w3.org/ns/credentials/v2".into()],
        types: vec!["VerifiablePresentation".into()],
        holder: holder_did.as_str(),
        verifiable_credential: vec![bundle.credential.clone()],
        disclosed_claims: disclosed,
        challenge: request.challenge.clone(),
        domain: request.domain.clone(),
        proof: DataIntegrityProof {
            type_: PROOF_TYPE.into(),
            cryptosuite: CRYPTOSUITE.into(),
            created: created.to_string(),
            verification_method: format!("{}#key-1", holder_did.as_str()),
            proof_purpose: "authentication".into(),
            proof_value: String::new(),
        },
    };

    let sig = holder_sk.sign(&presentation_signed_bytes(&vp)?);
    vp.proof.proof_value = hex::encode(sig.to_bytes());
    Ok(vp)
}

/// The signed document: the presentation including its proof options, without
/// `proofValue`, so `created` and `proofPurpose` are authenticated too.
fn unsigned_presentation_json(vp: &VerifiablePresentation) -> VcResult<Value> {
    let mut v = serde_json::to_value(vp).map_err(|e| VcError::Serialization(e.to_string()))?;
    if let Some(proof) = v.get_mut("proof").and_then(Value::as_object_mut) {
        proof.remove("proofValue");
    }
    Ok(v)
}

/// Prefix of the wallet's generic message signatures, which the holder's
/// wallet puts before [`presentation_signing_input`]; the same bytes as
/// `ace_runtime::crypto::GENERIC_MESSAGE_PREFIX` (this crate does not depend on ace-runtime).
pub const GENERIC_MESSAGE_PREFIX: &[u8] = b"ace/msg/v1\0";

/// The bytes the holder signature covers: `GENERIC_MESSAGE_PREFIX ‖ presentation_signing_input`.
pub fn presentation_signed_bytes(vp: &VerifiablePresentation) -> VcResult<Vec<u8>> {
    Ok([GENERIC_MESSAGE_PREFIX, &presentation_signing_input(vp)?[..]].concat())
}

pub fn presentation_signing_input(vp: &VerifiablePresentation) -> VcResult<[u8; 32]> {
    let unsigned = unsigned_presentation_json(vp)?;
    let canonical = jcs::canonicalize(&unsigned)?;
    let mut hasher = Sha256::new();
    hasher.update(b"ace-vp-di-v1");
    hasher.update(canonical.as_bytes());
    Ok(hasher.finalize().into())
}

/// Verifies the presentation and its embedded credential, and requires the
/// credential issuer to be trusted by `trusted_issuers` at `at_slot`.
pub fn verify_presentation(
    vp: &VerifiablePresentation,
    expected_challenge: &str,
    expected_domain: &str,
    now_iso: &str,
    trusted_issuers: &dyn TrustedIssuerRegistry,
    at_slot: u64,
) -> VcResult<Vec<DisclosedClaim>> {
    if vp.challenge != expected_challenge || vp.domain != expected_domain {
        return Err(VcError::ChallengeMismatch);
    }
    if vp.verifiable_credential.len() != 1 {
        return Err(VcError::Serialization(
            "ACE VP currently supports exactly one embedded VC".into(),
        ));
    }
    let vc = &vp.verifiable_credential[0];
    let issuer = verify_credential(vc, now_iso)?;
    require_trusted_issuer(&issuer, trusted_issuers, at_slot)?;

    let holder = AceDid::parse(&vp.holder)?;
    if vc.credential_subject.id != holder.as_str() {
        return Err(VcError::HolderMismatch);
    }

    verify_disclosures(
        &vc.credential_subject.claim_commitments,
        &vp.disclosed_claims,
    )?;

    if vp.proof.type_ != PROOF_TYPE || vp.proof.cryptosuite != CRYPTOSUITE {
        return Err(VcError::InvalidSignature);
    }
    let expected_vm = format!("{}#key-1", holder.as_str());
    if vp.proof.verification_method != expected_vm {
        return Err(VcError::HolderMismatch);
    }

    let input = presentation_signed_bytes(vp)?;
    let sig_bytes = hex::decode(&vp.proof.proof_value).map_err(|_| VcError::InvalidSignature)?;
    if sig_bytes.len() != 64 {
        return Err(VcError::InvalidSignature);
    }
    let mut sig_arr = [0u8; 64];
    sig_arr.copy_from_slice(&sig_bytes);
    let sig = Signature::from_bytes(&sig_arr);
    let vk = holder.verifying_key()?;
    vk.verify_strict(&input, &sig)
        .map_err(|_| VcError::InvalidSignature)?;

    Ok(vp.disclosed_claims.clone())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::trust::StaticTrustedIssuerRegistry;
    use crate::credential::{eudi_pid_claims, issue_credential};
    use rand::SeedableRng;

    #[test]
    fn present_selective_age_only() {
        let mut rng = rand::rngs::StdRng::seed_from_u64(7);
        let issuer = SigningKey::from_bytes(&[9u8; 32]);
        let holder = SigningKey::from_bytes(&[3u8; 32]);
        let subject = AceDid::from_signing_key(&holder);
        let claims = eudi_pid_claims("Doe", "Jane", "1990-01-01", true, "DE");
        let bundle = issue_credential(
            &issuer,
            &subject,
            &claims,
            "2026-01-01T00:00:00Z",
            Some("2030-01-01T00:00:00Z"),
            "urn:ace:vc:test:2",
            "2026-01-01T00:00:00Z",
            &mut rng,
        )
        .unwrap();

        let req = PresentationRequest {
            challenge: "nonce-abc".into(),
            domain: "https://rp.example".into(),
            claim_ids: vec!["age_over_18".into()],
            now_iso: "2026-06-01T00:00:00Z".into(),
        };
        let trusted = StaticTrustedIssuerRegistry::from_dids([AceDid::from_signing_key(&issuer)]);
        let vp = present(&holder, &bundle, &req, "2026-06-01T00:00:01Z").unwrap();
        let disclosed =
            verify_presentation(&vp, "nonce-abc", "https://rp.example", &req.now_iso, &trusted, 0)
                .unwrap();
        assert_eq!(disclosed.len(), 1);
        assert_eq!(disclosed[0].id, "age_over_18");
        assert!(
            verify_presentation(&vp, "wrong", "https://rp.example", &req.now_iso, &trusted, 0).is_err()
        );

        let mut forged = vp.clone();
        forged.proof.created = "2030-01-01T00:00:00Z".into();
        assert_eq!(
            verify_presentation(&forged, "nonce-abc", "https://rp.example", &req.now_iso, &trusted, 0),
            Err(VcError::InvalidSignature)
        );
        let mut forged = vp;
        forged.proof.proof_purpose = "assertionMethod".into();
        assert_eq!(
            verify_presentation(&forged, "nonce-abc", "https://rp.example", &req.now_iso, &trusted, 0),
            Err(VcError::InvalidSignature)
        );
    }
}
