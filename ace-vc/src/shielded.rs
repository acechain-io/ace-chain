//! Bridge VCs to shielded-asset policy gates without putting VCs on chain.
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::claims::DisclosedClaim;
use crate::error::{VcError, VcResult};
use crate::jcs;
use crate::presentation::{verify_presentation, VerifiablePresentation};
use crate::trust::TrustedIssuerRegistry;

/// v2: every variable-length field is length-prefixed. v1 joined the domain
/// and the first claim id with no boundary, so distinct (domain, ids) pairs
/// could hash the same input.
pub const GATE_DOMAIN: &[u8] = b"ace-vc-shielded-gate-v2";

pub mod op {
    pub const UNSHIELD: u32 = 1;
    pub const SHIELD: u32 = 2;
    pub const TRANSFER: u32 = 3;
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ShieldedCredentialGate {
    pub epoch: u64,
    pub operation_class: u32,
    pub policy_pseudonym: String,
    pub attribute_gate: String,
    pub challenge: String,
    pub domain: String,
    pub disclosed_claim_ids: Vec<String>,
}

pub fn attribute_gate_commitment(
    disclosed: &[DisclosedClaim],
    challenge: &str,
    domain: &str,
    operation_class: u32,
    epoch: u64,
) -> VcResult<[u8; 32]> {
    let mut ids: Vec<&str> = disclosed.iter().map(|d| d.id.as_str()).collect();
    ids.sort_by(|a, b| jcs::cmp_utf16(a, b));
    let mut hasher = Sha256::new();
    hasher.update(GATE_DOMAIN);
    hasher.update(operation_class.to_le_bytes());
    hasher.update(epoch.to_le_bytes());
    let mut field = |bytes: &[u8]| {
        hasher.update((bytes.len() as u32).to_le_bytes());
        hasher.update(bytes);
    };
    field(challenge.as_bytes());
    field(domain.as_bytes());
    for id in ids {
        let claim = disclosed
            .iter()
            .find(|d| d.id == id)
            .ok_or_else(|| VcError::MissingClaim(id.to_string()))?;
        field(id.as_bytes());
        field(jcs::canonicalize(&claim.value)?.as_bytes());
    }
    Ok(hasher.finalize().into())
}

pub fn gate_from_presentation(
    vp: &VerifiablePresentation,
    policy_pseudonym: &[u8; 32],
    epoch: u64,
    operation_class: u32,
) -> VcResult<ShieldedCredentialGate> {
    if operation_class == 0 {
        return Err(VcError::ShieldedGate(
            "operation_class must be non-zero".into(),
        ));
    }
    let attr = attribute_gate_commitment(
        &vp.disclosed_claims,
        &vp.challenge,
        &vp.domain,
        operation_class,
        epoch,
    )?;
    let mut ids: Vec<String> = vp.disclosed_claims.iter().map(|d| d.id.clone()).collect();
    ids.sort_by(|a, b| jcs::cmp_utf16(a, b));
    Ok(ShieldedCredentialGate {
        epoch,
        operation_class,
        policy_pseudonym: hex::encode(policy_pseudonym),
        attribute_gate: hex::encode(attr),
        challenge: vp.challenge.clone(),
        domain: vp.domain.clone(),
        disclosed_claim_ids: ids,
    })
}

pub fn verify_attribute_gate(
    gate: &ShieldedCredentialGate,
    disclosed: &[DisclosedClaim],
) -> VcResult<()> {
    let mut ids: Vec<String> = disclosed.iter().map(|d| d.id.clone()).collect();
    ids.sort_by(|a, b| jcs::cmp_utf16(a, b));
    if ids != gate.disclosed_claim_ids {
        return Err(VcError::ShieldedGate(
            "disclosed claim id set mismatch".into(),
        ));
    }
    let attr = attribute_gate_commitment(
        disclosed,
        &gate.challenge,
        &gate.domain,
        gate.operation_class,
        gate.epoch,
    )?;
    if hex::encode(attr) != gate.attribute_gate {
        return Err(VcError::ShieldedGate("attribute gate mismatch".into()));
    }
    Ok(())
}

pub fn verify_policy_pseudonym(
    gate: &ShieldedCredentialGate,
    policy_pseudonym: &[u8; 32],
) -> VcResult<()> {
    if hex::encode(policy_pseudonym) != gate.policy_pseudonym {
        return Err(VcError::ShieldedGate("policy pseudonym mismatch".into()));
    }
    Ok(())
}

/// Public fields a private-note spend must carry to bind a verified VC gate.
///
/// These are digests / pseudonyms only — never raw VC or PII.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PrivateNotePolicyPublicFields {
    pub policy_pseudonym: [u8; 32],
    pub attribute_gate: [u8; 32],
    pub policy_epoch: u64,
    pub operation_class: u32,
    pub trusted_issuer_root: [u8; 32],
}

fn parse_hex32(hex_str: &str) -> VcResult<[u8; 32]> {
    let bytes =
        hex::decode(hex_str).map_err(|e| VcError::ShieldedGate(format!("invalid hex: {e}")))?;
    bytes
        .try_into()
        .map_err(|_| VcError::ShieldedGate("expected 32-byte hex field".into()))
}

/// Map a verified shielded gate (+ optional on-chain issuer root) into the
/// private-note public statement fields.
pub fn gate_to_private_note_public_fields(
    gate: &ShieldedCredentialGate,
    trusted_issuer_root: Option<[u8; 32]>,
) -> VcResult<PrivateNotePolicyPublicFields> {
    if gate.operation_class == 0 {
        return Err(VcError::ShieldedGate(
            "operation_class must be non-zero".into(),
        ));
    }
    Ok(PrivateNotePolicyPublicFields {
        policy_pseudonym: parse_hex32(&gate.policy_pseudonym)?,
        attribute_gate: parse_hex32(&gate.attribute_gate)?,
        policy_epoch: gate.epoch,
        operation_class: gate.operation_class,
        trusted_issuer_root: trusted_issuer_root.unwrap_or([0u8; 32]),
    })
}

/// Build a gate only after the presentation verifies (challenge/domain/holder binding).
/// Prefer this over [`gate_from_presentation`] for any authorization path.
pub fn gate_from_verified_presentation(
    vp: &VerifiablePresentation,
    expected_challenge: &str,
    expected_domain: &str,
    now_iso: &str,
    trusted_issuers: &dyn TrustedIssuerRegistry,
    at_slot: u64,
    policy_pseudonym: &[u8; 32],
    epoch: u64,
    operation_class: u32,
) -> VcResult<(ShieldedCredentialGate, Vec<crate::claims::DisclosedClaim>)> {
    let disclosed = verify_presentation(
        vp,
        expected_challenge,
        expected_domain,
        now_iso,
        trusted_issuers,
        at_slot,
    )?;
    let gate = gate_from_presentation(vp, policy_pseudonym, epoch, operation_class)?;
    verify_attribute_gate(&gate, &disclosed)?;
    verify_policy_pseudonym(&gate, policy_pseudonym)?;
    Ok((gate, disclosed))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::trust::StaticTrustedIssuerRegistry;
    use crate::credential::{eudi_pid_claims, issue_credential};
    use crate::did::AceDid;
    use crate::presentation::{present, verify_presentation, PresentationRequest};
    use ed25519_dalek::SigningKey;
    use rand::SeedableRng;

    /// Fixed vectors shared with `ace-portal/src/lib/vc/shielded.test.ts`. The
    /// first two differ only in where the domain ends and the first claim id
    /// begins; under v1 they hashed the same input.
    #[test]
    fn attribute_gate_separates_domain_from_first_claim_id() {
        let raw = include_str!("../tests/attribute_gate_vectors.json");
        let vectors: Vec<serde_json::Value> = serde_json::from_str(raw).unwrap();
        let mut gates = Vec::new();
        for v in &vectors {
            let disclosed: Vec<DisclosedClaim> = v["claims"]
                .as_array()
                .unwrap()
                .iter()
                .map(|c| DisclosedClaim {
                    id: c["id"].as_str().unwrap().into(),
                    value: c["value"].clone(),
                    salt: String::new(),
                })
                .collect();
            let gate = attribute_gate_commitment(
                &disclosed,
                v["challenge"].as_str().unwrap(),
                v["domain"].as_str().unwrap(),
                v["operationClass"].as_u64().unwrap() as u32,
                v["epoch"].as_u64().unwrap(),
            )
            .unwrap();
            assert_eq!(hex::encode(gate), v["gate"].as_str().unwrap(), "{}", v["name"]);
            gates.push(gate);
        }
        assert_ne!(gates[0], gates[1]);
    }

    #[test]
    fn gate_hides_vc_and_binds_challenge() {
        let mut rng = rand::rngs::StdRng::seed_from_u64(11);
        let issuer = SigningKey::from_bytes(&[1u8; 32]);
        let holder = SigningKey::from_bytes(&[2u8; 32]);
        let subject = AceDid::from_signing_key(&holder);
        let claims = eudi_pid_claims("Doe", "Jane", "1990-01-01", true, "DE");
        let bundle = issue_credential(
            &issuer,
            &subject,
            &claims,
            "2026-01-01T00:00:00Z",
            Some("2030-01-01T00:00:00Z"),
            "urn:ace:vc:test:gate",
            "2026-01-01T00:00:00Z",
            &mut rng,
        )
        .unwrap();
        let req = PresentationRequest {
            challenge: "unshield-req-1".into(),
            domain: "ace:shielded-pool".into(),
            claim_ids: vec!["age_over_18".into(), "resident_country".into()],
            now_iso: "2026-06-01T00:00:00Z".into(),
        };
        let trusted = StaticTrustedIssuerRegistry::from_dids([AceDid::from_signing_key(&issuer)]);
        let vp = present(&holder, &bundle, &req, "2026-06-01T00:00:01Z").unwrap();
        let disclosed = verify_presentation(
            &vp,
            "unshield-req-1",
            "ace:shielded-pool",
            &req.now_iso,
            &trusted,
            0,
        )
        .unwrap();
        let policy_pseudonym = [0xABu8; 32];
        let gate = gate_from_presentation(&vp, &policy_pseudonym, 42, op::UNSHIELD).unwrap();
        verify_attribute_gate(&gate, &disclosed).unwrap();
        verify_policy_pseudonym(&gate, &policy_pseudonym).unwrap();
        let serialized = serde_json::to_string(&gate).unwrap();
        assert!(!serialized.contains("family_name"));
        assert!(!serialized.contains("Doe"));
        assert!(!serialized.contains("VerifiableCredential"));
    }
}
