//! Property tests for deterministic derivation and hostile protocol inputs.

use acegf::acegf_core::ACEGFCore;
use acegf::signer::BitcoinSigner;
use acegf::vadar::VADAR;
use acegf::ACEGF;
use base64::Engine as _;
use proptest::prelude::*;

proptest! {
    #[test]
    fn email_normalization_is_idempotent(input in ".{0,256}") {
        let once = VADAR::normalize_email(&input);
        prop_assert_eq!(VADAR::normalize_email(&once), once);
    }

    #[test]
    fn x25519_recipient_is_accepted_exactly_for_32_byte_keys(
        bytes in prop::collection::vec(any::<u8>(), 0..64)
    ) {
        // Every 32-byte string is a syntactically valid X25519 public key, so
        // the length check is the entire acceptance rule. Encoding generated
        // bytes — rather than generating text — reaches that check instead of
        // stopping at the Base64 decoder.
        let recipient = base64::engine::general_purpose::STANDARD.encode(&bytes);
        let result = ACEGF::encrypt_for_x25519(&recipient, b"property-test");
        prop_assert_eq!(result.is_ok(), bytes.len() == 32);
    }

    #[test]
    fn arbitrary_x25519_recipients_never_panic(input in ".{0,256}") {
        let _ = ACEGF::encrypt_for_x25519(&input, b"property-test");
    }

    #[test]
    fn arbitrary_bitcoin_addresses_never_panic(input in ".{0,512}") {
        let _ = BitcoinSigner::address_to_script_pubkey(&input);
    }
}

proptest! {
    // Each case seals and unseals three times, so this property is capped well
    // below the default case count. It lives in its own block because a
    // `proptest_config` inner attribute applies to every test in its block.
    #![proptest_config(ProptestConfig::with_cases(8))]
    #[test]
    fn wallet_view_is_deterministic_for_generated_wallets(pass in "[a-zA-Z0-9]{1,32}") {
        let entity = ACEGFCore::generate_ace_internal(&pass, None).expect("generation");
        let a = ACEGFCore::view_wallet_internal(&entity.mnemonic, &pass, None).expect("first view");
        let b = ACEGFCore::view_wallet_internal(&entity.mnemonic, &pass, None).expect("second view");
        prop_assert_eq!(a.evm_address, b.evm_address);
        prop_assert_eq!(a.x25519, b.x25519);
        prop_assert_eq!(a.xkem, b.xkem);
    }
}
