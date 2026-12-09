//! End-to-end collaborative registration on ace-chain only (no external storage).
//!
//! Exercises the full Phase-1 flow plus the security checks from the design doc
//! (§19): signed profile, address-substitution detection, policy-downgrade
//! detection, sequence replay rejection, unregistered → lazy claim, and that
//! every supported ACE-GF address is registered and routable.

use ace_coreg::{AssetFamily, CollaborativeRegistrar, ReceivePolicy, Resolution, RouteMode};
use ace_identity::LoadedIdentity;

const PASSPHRASE: &str = "coreg-demo-pp";
const CHAIN_ID: u32 = 1;

fn open_identity() -> LoadedIdentity {
    // ACE-GF mnemonics are not plain BIP39 entropy, so generate a real wallet
    // and open an identity against it.
    let generated =
        ace_identity::ACEGF::generate_wallet(PASSPHRASE, None).expect("generate ACE-GF wallet");
    LoadedIdentity::open(
        &generated.mnemonic,
        PASSPHRASE,
        None,
        CHAIN_ID,
        b"ace-coreg-demo",
    )
    .expect("open ACE-GF identity")
}

#[test]
fn one_registration_binds_wallet_recovery_and_all_addresses() {
    let identity = open_identity();
    let mut reg = CollaborativeRegistrar::new();

    let receipt = reg
        .register(
            &identity,
            "Alice@Example.com ", // exercises normalization
            true,                 // OTP verified
            b"discovery-secret-from-passphrase",
            b"sealed-recovery-package-v1",
            1,
            100,
        )
        .expect("registration succeeds");

    // The profile is signed and self-verifying.
    assert!(receipt.profile.verify(), "profile signature must verify");
    assert_eq!(receipt.profile.sequence, 1);
    assert_eq!(receipt.profile.identifier, "alice@example.com");

    // Every ACE-GF-supported address is present and non-empty.
    let a = &receipt.profile.addresses;
    for (label, addr) in [
        ("ace_native", &a.ace_native),
        ("evm", &a.evm),
        ("solana", &a.solana),
        ("bitcoin", &a.bitcoin),
        ("cosmos", &a.cosmos),
        ("polkadot", &a.polkadot),
        ("tron", &a.tron),
    ] {
        assert!(!addr.is_empty(), "{label} address must be derived");
    }

    // Recovery is sealed into the node-local VA-DAR record: the commitment is
    // bound into the profile and the discovery id is a keyed (non-raw) identifier digest.
    assert_ne!(receipt.profile.vadar_commitment, [0u8; 32]);
    assert_ne!(receipt.discovery_id, [0u8; 32]);

    assert!(reg.is_registered("alice@example.com"));
}

#[test]
fn auto_routes_supported_assets_and_claims_conservative_ones() {
    let identity = open_identity();
    let mut reg = CollaborativeRegistrar::new();
    reg.register(
        &identity,
        "bob@example.com",
        true,
        b"sec",
        b"recovery",
        1,
        10,
    )
    .unwrap();

    // ACE-native, EVM, Solana, Tron auto-route to the matching address.
    for fam in [
        AssetFamily::AceNative,
        AssetFamily::Evm,
        AssetFamily::Solana,
        AssetFamily::Tron,
    ] {
        match reg.resolve("bob@example.com", fam, 11) {
            Resolution::Auto {
                asset_family,
                target_address,
            } => {
                assert_eq!(asset_family, fam);
                assert!(!target_address.is_empty());
            }
            other => panic!("expected Auto for {fam:?}, got {other:?}"),
        }
    }

    // Bitcoin / Cosmos / Polkadot are conservative → claim by default.
    for fam in [
        AssetFamily::Bitcoin,
        AssetFamily::Cosmos,
        AssetFamily::Polkadot,
    ] {
        assert_eq!(
            reg.resolve("bob@example.com", fam, 11),
            Resolution::Claim { asset_family: fam }
        );
    }

    // Unknown asset → claim only.
    assert_eq!(
        reg.resolve("bob@example.com", AssetFamily::Unknown, 11),
        Resolution::Claim {
            asset_family: AssetFamily::Unknown
        }
    );
}

#[test]
fn unregistered_recipient_falls_back_to_lazy_claim() {
    let reg = CollaborativeRegistrar::new();
    assert_eq!(
        reg.resolve("nobody@example.com", AssetFamily::Evm, 1),
        Resolution::LazyClaim
    );
}

#[test]
fn unverified_identifier_is_rejected() {
    let identity = open_identity();
    let mut reg = CollaborativeRegistrar::new();
    let err = reg
        .register(
            &identity,
            "eve@example.com",
            false,
            b"sec",
            b"recovery",
            1,
            1,
        )
        .unwrap_err();
    assert!(matches!(err, ace_coreg::CoregError::IdentifierNotVerified));
}

#[test]
fn address_substitution_breaks_the_signature() {
    let identity = open_identity();
    let mut reg = CollaborativeRegistrar::new();
    let receipt = reg
        .register(
            &identity,
            "carol@example.com",
            true,
            b"sec",
            b"recovery",
            1,
            1,
        )
        .unwrap();

    // Tamper with a receiving address after signing.
    let mut tampered = receipt.profile.clone();
    tampered.addresses.evm = "0xattacker0000000000000000000000000000dEaD".to_string();
    assert!(
        !tampered.verify(),
        "address substitution must invalidate the profile signature"
    );
}

/// The encryption keys and the stored identifier are bound
/// to the profile signature too.
#[test]
fn key_or_identifier_substitution_breaks_the_signature() {
    let identity = open_identity();
    let mut reg = CollaborativeRegistrar::new();
    let receipt = reg
        .register(
            &identity,
            "erin@example.com",
            true,
            b"sec",
            b"recovery",
            1,
            1,
        )
        .unwrap();
    assert!(receipt.profile.verify());

    let mut tampered = receipt.profile.clone();
    tampered.x25519 = "attacker-x25519".to_string();
    assert!(!tampered.verify(), "x25519 substitution must invalidate the profile");

    let mut tampered = receipt.profile.clone();
    tampered.xkem = "attacker-xkem".to_string();
    assert!(!tampered.verify(), "xkem substitution must invalidate the profile");

    let mut tampered = receipt.profile.clone();
    tampered.identifier = "mallory@example.com".to_string();
    assert!(!tampered.verify(), "identifier substitution must invalidate the profile");
}

#[test]
fn policy_downgrade_breaks_the_signature() {
    let identity = open_identity();
    let mut reg = CollaborativeRegistrar::new();
    let receipt = reg
        .register(
            &identity,
            "dave@example.com",
            true,
            b"sec",
            b"recovery",
            1,
            1,
        )
        .unwrap();

    // Flip Bitcoin from claim to auto without re-signing.
    let mut tampered = receipt.profile.clone();
    for r in tampered.policy.routes.iter_mut() {
        if r.asset_family == AssetFamily::Bitcoin {
            r.mode = RouteMode::Auto;
        }
    }
    assert!(
        !tampered.verify(),
        "policy downgrade must invalidate the profile signature"
    );
}

#[test]
fn stale_sequence_is_rejected_but_higher_sequence_updates() {
    let identity = open_identity();
    let mut reg = CollaborativeRegistrar::new();
    reg.register(
        &identity,
        "erin@example.com",
        true,
        b"sec",
        b"recovery",
        2,
        1,
    )
    .unwrap();

    // Replay / lower sequence is rejected.
    let err = reg
        .register(
            &identity,
            "erin@example.com",
            true,
            b"sec",
            b"recovery",
            2,
            2,
        )
        .unwrap_err();
    assert!(matches!(
        err,
        ace_coreg::CoregError::StaleProfile {
            got: 2,
            existing: 2
        }
    ));

    // A strictly higher sequence updates the profile.
    let updated = reg
        .register(
            &identity,
            "erin@example.com",
            true,
            b"sec",
            b"recovery",
            3,
            3,
        )
        .unwrap();
    assert_eq!(updated.profile.sequence, 3);
}

#[test]
fn default_policy_is_conservative() {
    let p = ReceivePolicy::conservative_default();
    let mode = |f| {
        p.routes
            .iter()
            .find(|r| r.asset_family == f)
            .map(|r| r.mode)
    };
    assert_eq!(mode(AssetFamily::AceNative), Some(RouteMode::Auto));
    assert_eq!(mode(AssetFamily::Evm), Some(RouteMode::Auto));
    assert_eq!(mode(AssetFamily::Solana), Some(RouteMode::Auto));
    assert_eq!(mode(AssetFamily::Bitcoin), Some(RouteMode::Claim));
    assert_eq!(mode(AssetFamily::Cosmos), Some(RouteMode::Claim));
    assert_eq!(mode(AssetFamily::Polkadot), Some(RouteMode::Claim));
}
