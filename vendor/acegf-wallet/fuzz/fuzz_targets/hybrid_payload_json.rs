#![no_main]

use acegf::acegf_core::ACEGFCore;
use acegf::acegf_structs::CryptoEntity;
use acegf::utils::passphrase_sealing_util::PassphraseSealingUtil;
use acegf::{HybridEncryptedPayload, ACEGF};
use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;

const PASSPHRASE: &str = "fuzz-recipient";

/// A recipient wallet plus its pre-derived `base_key`, built once per process.
/// `base_key` derivation is the Argon2id step, so deriving it here and using the
/// `_with_base_key` decrypt path keeps per-input cost at protocol parsing only.
fn recipient() -> &'static (CryptoEntity, [u8; 32]) {
    static RECIPIENT: OnceLock<(CryptoEntity, [u8; 32])> = OnceLock::new();
    RECIPIENT.get_or_init(|| {
        let entity =
            ACEGFCore::generate_ace_internal(PASSPHRASE, None).expect("fuzz recipient wallet");
        let base_key = PassphraseSealingUtil::derive_base_key(PASSPHRASE.as_bytes())
            .expect("derive base key");
        (entity, *base_key)
    })
}

fuzz_target!(|data: &[u8]| {
    // Deserializing alone would only exercise serde_json, so feed whatever
    // parses into the decrypt path — that is where this crate's own Base64
    // decoding, length checks and AEAD handling live.
    let Ok(payload) = serde_json::from_slice::<HybridEncryptedPayload>(data) else {
        return;
    };
    let (receiver, base_key) = recipient();
    let _ = ACEGF::decrypt_for_recipient_pq_with_base_key(&receiver.mnemonic, base_key, &payload);
});
