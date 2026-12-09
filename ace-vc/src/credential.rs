//! Issue / verify ACE Verifiable Credentials (W3C VC 2.0–aligned, EUDI-oriented).
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::claims::{claim_root, seal_claims, ClaimCommitment, ClaimEntry, ClaimSalt};
use crate::did::AceDid;
use crate::error::{VcError, VcResult};
use crate::jcs;

pub const PROOF_TYPE: &str = "DataIntegrityProof";
/// v2 signs the proof options (`created`, `proofPurpose`, ...) with the document.
/// v1 proofs left those two fields unsigned and are no longer accepted.
pub const CRYPTOSUITE: &str = "eddsa-jcs-2022-ace-vc-v2";
pub const VC_CONTEXT: &str = "https://www.w3.org/ns/credentials/v2";
pub const ACE_PID_TYPE: &str = "AcePersonIdentificationData";
pub const EUDI_PID_TYPE: &str = "eu.europa.ec.eudi.pid.1";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DataIntegrityProof {
    #[serde(rename = "type")]
    pub type_: String,
    pub cryptosuite: String,
    pub created: String,
    pub verification_method: String,
    pub proof_purpose: String,
    pub proof_value: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct CredentialSubject {
    pub id: String,
    pub claim_commitments: Vec<ClaimCommitment>,
    pub claim_root: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct VerifiableCredential {
    #[serde(rename = "@context")]
    pub context: Vec<String>,
    pub id: String,
    #[serde(rename = "type")]
    pub types: Vec<String>,
    pub issuer: String,
    pub valid_from: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub valid_until: Option<String>,
    pub credential_subject: CredentialSubject,
    pub proof: DataIntegrityProof,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct IssuedCredentialBundle {
    pub credential: VerifiableCredential,
    pub claim_salts: Vec<ClaimSalt>,
    pub claim_values: Vec<ClaimEntry>,
}

/// The signed document: the credential including its proof options, without
/// `proofValue`, so `created` and `proofPurpose` are authenticated too.
fn unsigned_credential_json(vc: &VerifiableCredential) -> VcResult<Value> {
    let mut v = serde_json::to_value(vc).map_err(|e| VcError::Serialization(e.to_string()))?;
    if let Some(proof) = v.get_mut("proof").and_then(Value::as_object_mut) {
        proof.remove("proofValue");
    }
    Ok(v)
}

pub fn signing_input(unsigned: &Value) -> VcResult<[u8; 32]> {
    let canonical = jcs::canonicalize(unsigned)?;
    let mut hasher = Sha256::new();
    hasher.update(b"ace-vc-di-v1");
    hasher.update(canonical.as_bytes());
    Ok(hasher.finalize().into())
}

pub fn issue_credential(
    issuer_sk: &SigningKey,
    subject_did: &AceDid,
    claims: &[ClaimEntry],
    valid_from: &str,
    valid_until: Option<&str>,
    credential_id: &str,
    created: &str,
    rng: &mut impl rand::RngCore,
) -> VcResult<IssuedCredentialBundle> {
    let issuer_did = AceDid::from_signing_key(issuer_sk);
    let (commitments, salts) = seal_claims(claims, rng)?;
    let root = claim_root(&commitments)?;

    let mut vc = VerifiableCredential {
        context: vec![
            VC_CONTEXT.to_string(),
            "https://acechain.io/ns/vc/v1".into(),
        ],
        id: credential_id.to_string(),
        types: vec![
            "VerifiableCredential".into(),
            ACE_PID_TYPE.into(),
            EUDI_PID_TYPE.into(),
        ],
        issuer: issuer_did.as_str(),
        valid_from: valid_from.to_string(),
        valid_until: valid_until.map(|s| s.to_string()),
        credential_subject: CredentialSubject {
            id: subject_did.as_str(),
            claim_commitments: commitments,
            claim_root: hex::encode(root),
        },
        proof: DataIntegrityProof {
            type_: PROOF_TYPE.into(),
            cryptosuite: CRYPTOSUITE.into(),
            created: created.to_string(),
            verification_method: format!("{}#key-1", issuer_did.as_str()),
            proof_purpose: "assertionMethod".into(),
            proof_value: String::new(),
        },
    };

    let unsigned = unsigned_credential_json(&vc)?;
    let input = signing_input(&unsigned)?;
    let sig = issuer_sk.sign(&input);
    vc.proof.proof_value = hex::encode(sig.to_bytes());

    Ok(IssuedCredentialBundle {
        credential: vc,
        claim_salts: salts,
        claim_values: claims.to_vec(),
    })
}

/// Parses an RFC 3339 timestamp (the dateTimeStamp form W3C VC 2.0 uses for
/// `validFrom` / `validUntil`) so that offsets and fractional seconds compare
/// as instants rather than as text.
fn parse_instant(s: &str) -> VcResult<chrono::DateTime<chrono::FixedOffset>> {
    chrono::DateTime::parse_from_rfc3339(s)
        .map_err(|_| VcError::Serialization(format!("invalid RFC 3339 timestamp: {s}")))
}

/// `now_iso` is required: validity (`validFrom` / `validUntil`) is always
/// checked against it.
pub fn verify_credential(vc: &VerifiableCredential, now_iso: &str) -> VcResult<AceDid> {
    if !vc.types.iter().any(|t| t == "VerifiableCredential") {
        return Err(VcError::Serialization(
            "missing VerifiableCredential type".into(),
        ));
    }
    let issuer = AceDid::parse(&vc.issuer)?;
    let _subject = AceDid::parse(&vc.credential_subject.id)?;

    let root = claim_root(&vc.credential_subject.claim_commitments)?;
    if hex::encode(root) != vc.credential_subject.claim_root {
        return Err(VcError::DisclosureInvalid);
    }

    let now = parse_instant(now_iso)?;
    if now < parse_instant(&vc.valid_from)? {
        return Err(VcError::NotYetValid);
    }
    if let Some(until) = &vc.valid_until {
        if now > parse_instant(until)? {
            return Err(VcError::Expired);
        }
    }

    if vc.proof.type_ != PROOF_TYPE || vc.proof.cryptosuite != CRYPTOSUITE {
        return Err(VcError::InvalidSignature);
    }
    let expected_vm = format!("{}#key-1", issuer.as_str());
    if vc.proof.verification_method != expected_vm {
        return Err(VcError::IssuerMismatch);
    }

    let unsigned = unsigned_credential_json(vc)?;
    let input = signing_input(&unsigned)?;
    let sig_bytes = hex::decode(&vc.proof.proof_value).map_err(|_| VcError::InvalidSignature)?;
    if sig_bytes.len() != 64 {
        return Err(VcError::InvalidSignature);
    }
    let mut sig_arr = [0u8; 64];
    sig_arr.copy_from_slice(&sig_bytes);
    let sig = Signature::from_bytes(&sig_arr);
    let vk = issuer.verifying_key()?;
    vk.verify_strict(&input, &sig)
        .map_err(|_| VcError::InvalidSignature)?;
    Ok(issuer)
}

pub fn verify_credential_with_issuer_key(
    vc: &VerifiableCredential,
    issuer_vk: &VerifyingKey,
    now_iso: &str,
) -> VcResult<()> {
    let issuer = verify_credential(vc, now_iso)?;
    if issuer.pubkey != issuer_vk.to_bytes() {
        return Err(VcError::IssuerMismatch);
    }
    Ok(())
}

/// Verify credential and require issuer DID to be in an allowlist (EUDI trust anchor stand-in).
pub fn verify_credential_trusted(
    vc: &VerifiableCredential,
    now_iso: &str,
    trusted_issuers: &[AceDid],
) -> VcResult<AceDid> {
    let issuer = verify_credential(vc, now_iso)?;
    if !trusted_issuers.iter().any(|t| t == &issuer) {
        return Err(VcError::IssuerMismatch);
    }
    Ok(issuer)
}

pub fn eudi_pid_claims(
    family_name: &str,
    given_name: &str,
    birth_date: &str,
    age_over_18: bool,
    resident_country: &str,
) -> Vec<ClaimEntry> {
    vec![
        ClaimEntry {
            id: "family_name".into(),
            value: json!(family_name),
        },
        ClaimEntry {
            id: "given_name".into(),
            value: json!(given_name),
        },
        ClaimEntry {
            id: "birth_date".into(),
            value: json!(birth_date),
        },
        ClaimEntry {
            id: "age_over_18".into(),
            value: json!(age_over_18),
        },
        ClaimEntry {
            id: "resident_country".into(),
            value: json!(resident_country),
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::SeedableRng;

    #[test]
    fn issue_and_verify() {
        let mut rng = rand::rngs::StdRng::seed_from_u64(42);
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
            "urn:ace:vc:test:1",
            "2026-01-01T00:00:00Z",
            &mut rng,
        )
        .unwrap();
        verify_credential(&bundle.credential, "2026-06-01T00:00:00Z").unwrap();
        assert!(verify_credential(&bundle.credential, "2019-01-01T00:00:00Z").is_err());
    }

    #[test]
    fn proof_created_and_purpose_are_signed() {
        let mut rng = rand::rngs::StdRng::seed_from_u64(42);
        let issuer = SigningKey::from_bytes(&[9u8; 32]);
        let subject = AceDid::from_signing_key(&SigningKey::from_bytes(&[3u8; 32]));
        let claims = eudi_pid_claims("Doe", "Jane", "1990-01-01", true, "DE");
        let bundle = issue_credential(
            &issuer,
            &subject,
            &claims,
            "2026-01-01T00:00:00Z",
            None,
            "urn:ace:vc:test:proof-options",
            "2026-01-01T00:00:00Z",
            &mut rng,
        )
        .unwrap();
        let mut vc = bundle.credential.clone();
        vc.proof.created = "2025-01-01T00:00:00Z".into();
        assert_eq!(verify_credential(&vc, "2026-06-01T00:00:00Z"), Err(VcError::InvalidSignature));
        let mut vc = bundle.credential;
        vc.proof.proof_purpose = "authentication".into();
        assert_eq!(verify_credential(&vc, "2026-06-01T00:00:00Z"), Err(VcError::InvalidSignature));
    }

    #[test]
    fn validity_compares_instants_not_strings() {
        let mut rng = rand::rngs::StdRng::seed_from_u64(42);
        let issuer = SigningKey::from_bytes(&[9u8; 32]);
        let subject = AceDid::from_signing_key(&SigningKey::from_bytes(&[3u8; 32]));
        let claims = eudi_pid_claims("Doe", "Jane", "1990-01-01", true, "DE");
        // Valid from 2026-01-01T00:00:00Z until 2026-06-01T00:00:00Z, written with an offset.
        let bundle = issue_credential(
            &issuer,
            &subject,
            &claims,
            "2026-01-01T00:00:00Z",
            Some("2026-06-01T02:00:00+02:00"),
            "urn:ace:vc:test:validity",
            "2026-01-01T00:00:00Z",
            &mut rng,
        )
        .unwrap();
        let vc = &bundle.credential;
        // Half a second after validFrom sorts before it as text ('.' < 'Z').
        verify_credential(vc, "2026-01-01T00:00:00.5Z").unwrap();
        // One hour after validUntil sorts before it as text ("01" < "02").
        assert_eq!(
            verify_credential(vc, "2026-06-01T01:00:00Z"),
            Err(VcError::Expired)
        );
        // The boundary instant itself is still valid.
        verify_credential(vc, "2026-06-01T00:00:00Z").unwrap();
        assert!(matches!(
            verify_credential(vc, "June 1st"),
            Err(VcError::Serialization(_))
        ));
    }
}
