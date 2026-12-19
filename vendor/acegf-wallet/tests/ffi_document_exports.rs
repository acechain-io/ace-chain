use acegf::acegf_core::ACEGFCore;
use acegf::ffi;
use acegf::pqclean_ffi::{MlDsa44, SlhDsaSha2128s};
use base64ct::{Base64, Encoding};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use std::ffi::{CStr, CString};
use std::os::raw::c_char;

fn cstr(s: &str) -> CString {
    CString::new(s).expect("test string has no interior NUL")
}

unsafe fn take_string(ptr: *mut c_char) -> String {
    assert!(!ptr.is_null(), "FFI returned a null pointer");
    let text = CStr::from_ptr(ptr).to_str().expect("UTF-8").to_owned();
    ffi::acegf_free_string(ptr);
    text
}

unsafe fn encrypt_v2(sender: &str, pass: &str, x25519: &str, xkem: &str, plaintext: &[u8]) -> String {
    let m = cstr(sender);
    let p = cstr(pass);
    let x = cstr(x25519);
    let k = cstr(xkem);
    let nonce = cstr("");
    take_string(ffi::acegf_encrypt_for_recipient_pq_v2(
        m.as_ptr(),
        p.as_ptr(),
        x.as_ptr(),
        k.as_ptr(),
        nonce.as_ptr(),
        plaintext.as_ptr(),
        plaintext.len(),
    ))
}

unsafe fn decrypt_v2(recipient: &str, pass: &str, envelope_json: &str) -> String {
    let m = cstr(recipient);
    let p = cstr(pass);
    let e = cstr(envelope_json);
    take_string(ffi::acegf_decrypt_for_recipient_pq_v2(
        m.as_ptr(),
        p.as_ptr(),
        e.as_ptr(),
    ))
}

unsafe fn call_hex1(
    name: unsafe extern "C" fn(*const c_char, *const c_char) -> *mut c_char,
    mnemonic: &str,
    pass: &str,
) -> String {
    let m = cstr(mnemonic);
    let p = cstr(pass);
    take_string(name(m.as_ptr(), p.as_ptr()))
}

unsafe fn attestation_sign(mnemonic: &str, pass: &str, message: &[u8]) -> String {
    let m = cstr(mnemonic);
    let p = cstr(pass);
    take_string(ffi::acegf_attestation_sign(
        m.as_ptr(),
        p.as_ptr(),
        message.as_ptr(),
        message.len(),
    ))
}

#[test]
fn hybrid_v2_ffi_encrypts_compact_and_decrypts_compact_or_expanded() {
    let sender = ACEGFCore::generate_ace_internal("ffi-doc-sender-pass", None).unwrap();
    let recipient = ACEGFCore::generate_ace_internal("ffi-doc-recipient-pass", None).unwrap();
    let sender_mnemonic = sender.mnemonic.as_str();
    let recipient_mnemonic = recipient.mnemonic.as_str();
    let sender_pass = "ffi-doc-sender-pass";
    let recipient_pass = "ffi-doc-recipient-pass";

    let plaintext = b"ACEPFv1\0ledger.xlsx\0application/vnd.openxmlformats-officedocument.spreadsheetml.sheet\0quarterly figures".to_vec();
    let encrypted = unsafe {
        encrypt_v2(
            sender_mnemonic,
            sender_pass,
            &recipient.x25519,
            &recipient.xkem,
            &plaintext,
        )
    };
    assert!(!encrypted.starts_with("error:"), "{encrypted}");

    let parsed: serde_json::Value = serde_json::from_str(&encrypted).unwrap();
    assert_eq!(parsed["v"], "acegf-hybrid-kem-v3");
    let b64_ciphertext = parsed["blob"]["ciphertext"]
        .as_str()
        .expect("compact envelope stores ciphertext as Base64");
    assert!(!b64_ciphertext.is_empty());

    let decrypted_b64 = unsafe { decrypt_v2(recipient_mnemonic, recipient_pass, &encrypted) };
    assert!(!decrypted_b64.starts_with("error:"), "{decrypted_b64}");
    assert_eq!(Base64::decode_vec(&decrypted_b64).unwrap(), plaintext);

    let mut expanded = parsed.clone();
    let ciphertext = Base64::decode_vec(b64_ciphertext).unwrap();
    expanded["blob"]["ciphertext"] = serde_json::json!(ciphertext);
    let expanded_json = expanded.to_string();
    let decrypted_expanded = unsafe { decrypt_v2(recipient_mnemonic, recipient_pass, &expanded_json) };
    assert!(!decrypted_expanded.starts_with("error:"), "{decrypted_expanded}");
    assert_eq!(Base64::decode_vec(&decrypted_expanded).unwrap(), plaintext);
}

#[test]
fn ffi_identity_public_keys_and_attestation_signatures() {
    let wallet = ACEGFCore::generate_ace_internal("ffi-doc-signer-pass", None).unwrap();
    let mnemonic = wallet.mnemonic.as_str();
    let pass = "ffi-doc-signer-pass";

    let id_testnet = unsafe {
        let m = cstr(mnemonic);
        let p = cstr(pass);
        take_string(ffi::acegf_native_identity_id(m.as_ptr(), p.as_ptr(), 122766))
    };
    let id_mainnet = unsafe {
        let m = cstr(mnemonic);
        let p = cstr(pass);
        take_string(ffi::acegf_native_identity_id(m.as_ptr(), p.as_ptr(), 122776))
    };
    assert_eq!(id_testnet.len(), 64);
    assert!(id_testnet.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()));
    assert_ne!(id_testnet, id_mainnet);

    let ed_hex = unsafe { call_hex1(ffi::acegf_ed25519_pubkey_hex, mnemonic, pass) };
    let ml_hex = unsafe { call_hex1(ffi::acegf_ml_dsa_44_pubkey_hex, mnemonic, pass) };
    let slh_hex = unsafe { call_hex1(ffi::acegf_slh_dsa_sha2_128s_pubkey_hex, mnemonic, pass) };
    assert!(!ed_hex.starts_with("error:"), "{ed_hex}");
    assert!(!ml_hex.starts_with("error:"), "{ml_hex}");
    assert!(!slh_hex.starts_with("error:"), "{slh_hex}");
    assert_eq!(ed_hex.len(), 64);
    assert_eq!(ml_hex.len(), MlDsa44::PK_BYTES * 2);
    assert_eq!(slh_hex.len(), SlhDsaSha2128s::PK_BYTES * 2);

    let mut message = [0u8; 89];
    message[0] = 0;
    for (i, byte) in message.iter_mut().enumerate().skip(1) {
        *byte = (i as u8).wrapping_mul(7).wrapping_add(3);
    }

    let ed_sig_b64 = unsafe { attestation_sign(mnemonic, pass, &message) };
    assert!(!ed_sig_b64.starts_with("error:"), "{ed_sig_b64}");
    let ed_pk: [u8; 32] = hex::decode(&ed_hex).unwrap().try_into().unwrap();
    let verifier = VerifyingKey::from_bytes(&ed_pk).unwrap();
    let ed_sig = Signature::from_slice(&Base64::decode_vec(&ed_sig_b64).unwrap()).unwrap();
    verifier.verify(&message, &ed_sig).unwrap();

    message[0] = 2;
    let ml_sig_b64 = unsafe { attestation_sign(mnemonic, pass, &message) };
    assert!(!ml_sig_b64.starts_with("error:"), "{ml_sig_b64}");
    let ml_pk: [u8; MlDsa44::PK_BYTES] = hex::decode(&ml_hex).unwrap().try_into().unwrap();
    let ml_sig: [u8; MlDsa44::SIG_BYTES] = Base64::decode_vec(&ml_sig_b64)
        .unwrap()
        .try_into()
        .unwrap();
    assert!(MlDsa44::verify(&ml_pk, &message, &ml_sig).unwrap());

    message[0] = 4;
    let slh_sig_b64 = unsafe { attestation_sign(mnemonic, pass, &message) };
    assert!(!slh_sig_b64.starts_with("error:"), "{slh_sig_b64}");
    let slh_pk: [u8; SlhDsaSha2128s::PK_BYTES] = hex::decode(&slh_hex).unwrap().try_into().unwrap();
    let slh_sig: [u8; SlhDsaSha2128s::SIG_BYTES] = Base64::decode_vec(&slh_sig_b64)
        .unwrap()
        .try_into()
        .unwrap();
    assert!(SlhDsaSha2128s::verify(&slh_pk, &message, &slh_sig).unwrap());

    let short = unsafe { attestation_sign(mnemonic, pass, &[0u8; 88]) };
    assert!(short.starts_with("error:"), "{short}");

    message[0] = 9;
    let unsupported = unsafe { attestation_sign(mnemonic, pass, &message) };
    assert!(unsupported.starts_with("error:"), "{unsupported}");
}
