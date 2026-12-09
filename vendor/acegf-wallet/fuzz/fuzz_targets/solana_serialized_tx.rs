#![no_main]

use acegf::signer::SolanaSigner;
use base64::Engine as _;
use ed25519_dalek::SigningKey;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let key = SigningKey::from_bytes(&[0x42; 32]);
    let encoded = base64::engine::general_purpose::STANDARD.encode(data);
    let _ = SolanaSigner::sign_serialized_transaction_with_key(&key, &encoded);
});
