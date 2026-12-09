//! Adversarial cases for ACE VC + shielded gates.
use ace_vc::presentation::{present, verify_presentation, PresentationRequest};
use ace_vc::shielded::{gate_from_presentation, op, verify_attribute_gate};
use ace_vc::{eudi_pid_claims, issue_credential, verify_credential, AceDid};
use ed25519_dalek::SigningKey;
use rand::SeedableRng;

#[test]
fn rejects_tampered_claim_value_in_presentation() {
    let mut rng = rand::rngs::StdRng::seed_from_u64(5);
    let issuer = SigningKey::from_bytes(&[1u8; 32]);
    let holder = SigningKey::from_bytes(&[2u8; 32]);
    let subject = AceDid::from_signing_key(&holder);
    let claims = eudi_pid_claims("X", "Y", "1990-01-01", true, "DE");
    let bundle = issue_credential(
        &issuer,
        &subject,
        &claims,
        "2026-01-01T00:00:00Z",
        Some("2030-01-01T00:00:00Z"),
        "urn:ace:vc:adv:1",
        "2026-01-01T00:00:00Z",
        &mut rng,
    )
    .unwrap();
    verify_credential(&bundle.credential, "2026-06-01T00:00:00Z").unwrap();

    let req = PresentationRequest {
        challenge: "c".into(),
        domain: "d".into(),
        claim_ids: vec!["age_over_18".into()],
        now_iso: "2026-06-01T00:00:00Z".into(),
    };
    let trusted = ace_vc::StaticTrustedIssuerRegistry::from_dids([AceDid::from_signing_key(&issuer)]);
    let mut vp = present(&holder, &bundle, &req, "2026-06-01T00:00:01Z").unwrap();
    vp.disclosed_claims[0].value = serde_json::json!(false);
    assert!(verify_presentation(&vp, "c", "d", &req.now_iso, &trusted, 0).is_err());
}

#[test]
fn rejects_wrong_holder_key() {
    let mut rng = rand::rngs::StdRng::seed_from_u64(6);
    let issuer = SigningKey::from_bytes(&[3u8; 32]);
    let holder = SigningKey::from_bytes(&[4u8; 32]);
    let attacker = SigningKey::from_bytes(&[5u8; 32]);
    let subject = AceDid::from_signing_key(&holder);
    let claims = eudi_pid_claims("X", "Y", "1990-01-01", true, "FR");
    let bundle = issue_credential(
        &issuer,
        &subject,
        &claims,
        "2026-01-01T00:00:00Z",
        None,
        "urn:ace:vc:adv:2",
        "2026-01-01T00:00:00Z",
        &mut rng,
    )
    .unwrap();
    let req = PresentationRequest {
        challenge: "c2".into(),
        domain: "d2".into(),
        claim_ids: vec!["age_over_18".into()],
        now_iso: "2026-06-01T00:00:00Z".into(),
    };
    assert!(present(&attacker, &bundle, &req, "2026-06-01T00:00:01Z").is_err());
}

#[test]
fn gate_rejects_attribute_set_mismatch() {
    let mut rng = rand::rngs::StdRng::seed_from_u64(7);
    let issuer = SigningKey::from_bytes(&[6u8; 32]);
    let holder = SigningKey::from_bytes(&[7u8; 32]);
    let subject = AceDid::from_signing_key(&holder);
    let claims = eudi_pid_claims("X", "Y", "1990-01-01", true, "NL");
    let bundle = issue_credential(
        &issuer,
        &subject,
        &claims,
        "2026-01-01T00:00:00Z",
        None,
        "urn:ace:vc:adv:3",
        "2026-01-01T00:00:00Z",
        &mut rng,
    )
    .unwrap();
    let req = PresentationRequest {
        challenge: "c3".into(),
        domain: "d3".into(),
        claim_ids: vec!["age_over_18".into(), "resident_country".into()],
        now_iso: "2026-06-01T00:00:00Z".into(),
    };
    let trusted = ace_vc::StaticTrustedIssuerRegistry::from_dids([AceDid::from_signing_key(&issuer)]);
    let vp = present(&holder, &bundle, &req, "2026-06-01T00:00:01Z").unwrap();
    let disclosed = verify_presentation(&vp, "c3", "d3", &req.now_iso, &trusted, 0).unwrap();
    let policy_pseudonym = [9u8; 32];
    let gate = gate_from_presentation(&vp, &policy_pseudonym, 1, op::UNSHIELD).unwrap();
    let mut truncated = disclosed.clone();
    truncated.pop();
    assert!(verify_attribute_gate(&gate, &truncated).is_err());
}

#[test]
fn rejects_untrusted_issuer() {
    use ace_vc::verify_credential_trusted;
    let mut rng = rand::rngs::StdRng::seed_from_u64(8);
    let issuer = SigningKey::from_bytes(&[8u8; 32]);
    let trusted = SigningKey::from_bytes(&[9u8; 32]);
    let holder = SigningKey::from_bytes(&[10u8; 32]);
    let subject = AceDid::from_signing_key(&holder);
    let claims = eudi_pid_claims("X", "Y", "1990-01-01", true, "DE");
    let bundle = issue_credential(
        &issuer,
        &subject,
        &claims,
        "2026-01-01T00:00:00Z",
        None,
        "urn:ace:vc:adv:trust",
        "2026-01-01T00:00:00Z",
        &mut rng,
    )
    .unwrap();
    let allow = [AceDid::from_signing_key(&trusted)];
    assert!(
        verify_credential_trusted(&bundle.credential, "2026-06-01T00:00:00Z", &allow)
            .is_err()
    );
}

#[test]
fn gate_from_verified_presentation_rejects_bad_challenge() {
    use ace_vc::shielded::gate_from_verified_presentation;
    let mut rng = rand::rngs::StdRng::seed_from_u64(9);
    let issuer = SigningKey::from_bytes(&[11u8; 32]);
    let holder = SigningKey::from_bytes(&[12u8; 32]);
    let subject = AceDid::from_signing_key(&holder);
    let claims = eudi_pid_claims("X", "Y", "1990-01-01", true, "DE");
    let bundle = issue_credential(
        &issuer,
        &subject,
        &claims,
        "2026-01-01T00:00:00Z",
        None,
        "urn:ace:vc:adv:gate",
        "2026-01-01T00:00:00Z",
        &mut rng,
    )
    .unwrap();
    let req = PresentationRequest {
        challenge: "good".into(),
        domain: "dom".into(),
        claim_ids: vec!["age_over_18".into()],
        now_iso: "2026-06-01T00:00:00Z".into(),
    };
    let trusted = ace_vc::StaticTrustedIssuerRegistry::from_dids([AceDid::from_signing_key(&issuer)]);
    let vp = present(&holder, &bundle, &req, "2026-06-01T00:00:01Z").unwrap();
    let policy_pseudonym = [1u8; 32];
    assert!(gate_from_verified_presentation(
        &vp,
        "bad",
        "dom",
        &req.now_iso,
        &trusted,
        0,
        &policy_pseudonym,
        1,
        op::UNSHIELD,
    )
    .is_err());
}

#[test]
fn verify_presentation_rejects_untrusted_issuer() {
    use ace_vc::VcError;
    let mut rng = rand::rngs::StdRng::seed_from_u64(10);
    let issuer = SigningKey::from_bytes(&[13u8; 32]);
    let holder = SigningKey::from_bytes(&[14u8; 32]);
    let subject = AceDid::from_signing_key(&holder);
    let claims = eudi_pid_claims("X", "Y", "1990-01-01", true, "DE");
    let bundle = issue_credential(
        &issuer,
        &subject,
        &claims,
        "2026-01-01T00:00:00Z",
        None,
        "urn:ace:vc:adv:vp-trust",
        "2026-01-01T00:00:00Z",
        &mut rng,
    )
    .unwrap();
    let req = PresentationRequest {
        challenge: "c4".into(),
        domain: "d4".into(),
        claim_ids: vec!["age_over_18".into()],
        now_iso: "2026-06-01T00:00:00Z".into(),
    };
    let vp = present(&holder, &bundle, &req, "2026-06-01T00:00:01Z").unwrap();
    let other = AceDid::from_signing_key(&SigningKey::from_bytes(&[15u8; 32]));
    let untrusted = ace_vc::StaticTrustedIssuerRegistry::from_dids([other]);
    assert!(matches!(
        verify_presentation(&vp, "c4", "d4", &req.now_iso, &untrusted, 0),
        Err(VcError::UntrustedIssuer(_))
    ));
}
