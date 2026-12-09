//! End-to-end: issue EUDI-like PID → selective present → shielded gate.
use ace_vc::presentation::{present, verify_presentation, PresentationRequest};
use ace_vc::shielded::{
    gate_from_presentation, op, verify_attribute_gate, verify_policy_pseudonym,
};
use ace_vc::wallet::CredentialWallet;
use ace_vc::{eudi_pid_claims, issue_credential, verify_credential, AceDid};
use ed25519_dalek::SigningKey;
use rand::SeedableRng;

#[test]
fn e2e_issue_present_gate_wallet() {
    let mut rng = rand::rngs::StdRng::seed_from_u64(99);
    let issuer = SigningKey::from_bytes(&[11u8; 32]);
    let holder = SigningKey::from_bytes(&[22u8; 32]);
    let subject = AceDid::from_signing_key(&holder);
    let claims = eudi_pid_claims("Schmidt", "Anna", "1988-04-12", true, "DE");

    let bundle = issue_credential(
        &issuer,
        &subject,
        &claims,
        "2026-01-01T00:00:00Z",
        Some("2031-01-01T00:00:00Z"),
        "urn:ace:vc:eudi:pid:anna-1",
        "2026-01-01T00:00:00Z",
        &mut rng,
    )
    .expect("issue");
    verify_credential(&bundle.credential, "2026-09-11T00:00:00Z").expect("verify vc");

    let mut wallet = CredentialWallet::new(subject.as_str());
    wallet.insert(bundle.clone()).expect("store");
    assert_eq!(wallet.list_ids(), vec!["urn:ace:vc:eudi:pid:anna-1"]);

    let req = PresentationRequest {
        challenge: "ace-unshield-challenge-9".into(),
        domain: "ace:private-note:unshield".into(),
        claim_ids: vec!["age_over_18".into()],
        now_iso: "2026-09-11T00:00:00Z".into(),
    };
    let stored = wallet.get("urn:ace:vc:eudi:pid:anna-1").unwrap();
    let trusted = ace_vc::StaticTrustedIssuerRegistry::from_dids([AceDid::from_signing_key(&issuer)]);
    let vp = present(&holder, stored, &req, "2026-09-11T00:00:01Z").expect("present");
    let disclosed = verify_presentation(
        &vp,
        "ace-unshield-challenge-9",
        "ace:private-note:unshield",
        &req.now_iso,
        &trusted,
        0,
    )
    .expect("verify vp");
    assert_eq!(disclosed.len(), 1);
    assert_eq!(disclosed[0].id, "age_over_18");
    assert_eq!(disclosed[0].value, serde_json::json!(true));

    // Must not leak family name in the presentation payload beyond commitments.
    let vp_json = serde_json::to_string(&vp).unwrap();
    assert!(!vp_json.contains("Schmidt"));
    assert!(!vp_json.contains("Anna"));

    let policy_pseudonym = [0x42u8; 32];
    let gate = gate_from_presentation(&vp, &policy_pseudonym, 7, op::UNSHIELD).expect("gate");
    verify_attribute_gate(&gate, &disclosed).expect("attr gate");
    verify_policy_pseudonym(&gate, &policy_pseudonym).expect("policy");
    let fields =
        ace_vc::gate_to_private_note_public_fields(&gate, Some([0xABu8; 32])).expect("bind");
    assert_ne!(fields.policy_pseudonym, [0u8; 32]);
    assert_ne!(fields.attribute_gate, [0u8; 32]);
    assert_eq!(fields.operation_class, op::UNSHIELD);
    assert_eq!(fields.trusted_issuer_root, [0xABu8; 32]);
    let gate_json = serde_json::to_string(&gate).unwrap();
    assert!(!gate_json.contains("Schmidt"));
    assert!(!gate_json.contains("family_name"));
}
