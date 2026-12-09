//! Regression tests for the 2026-12-06 signer audit findings.

use acegf::signer::EvmSigner;
use k256::ecdsa::SigningKey;

fn secp_key() -> SigningKey {
    SigningKey::from_bytes((&[7u8; 32]).into()).unwrap()
}

const TO_LOWER: &str = "0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaed";
const TO_CHECKSUMMED: &str = "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed";

fn type0(chain_id: u64, to: &str, value: &str, data: &str) -> Result<String, String> {
    EvmSigner::sign_type0_transaction_with_key(
        &secp_key(),
        chain_id,
        "0x1",
        "0x3b9aca0",
        "0x5208",
        to,
        value,
        data,
    )
    .map_err(|e| e.to_string())
}

fn eip1559(chain_id: u64, to: &str) -> Result<String, String> {
    EvmSigner::sign_eip1559_transaction_with_key(
        &secp_key(),
        chain_id,
        "0x1",
        "0x1",
        "0x3b9aca0",
        "0x5208",
        to,
        "0x1",
        "0x",
    )
    .map_err(|e| e.to_string())
}

#[test]
fn evm_byte_strings_reject_odd_length_but_quantities_accept_it() {
    // Odd-length quantities (nonce 0x1, value 0x1, gas price 0x3b9aca0) are fine.
    assert!(type0(1, TO_LOWER, "0x1", "0x").is_ok());
    // Odd-length data used to be left-padded into different bytes.
    assert!(type0(1, TO_LOWER, "0x1", "0x123").is_err());
}

#[test]
fn evm_address_must_be_40_hex_chars_with_valid_eip55_checksum() {
    assert!(type0(1, TO_CHECKSUMMED, "0x1", "0x").is_ok());
    // 39 hex digits used to be left-padded into a 20-byte address.
    assert!(type0(1, &TO_LOWER[..41], "0x1", "0x").is_err());
    // Mixed case with one letter's case flipped fails the EIP-55 checksum.
    let bad_checksum = TO_CHECKSUMMED.replacen("aA", "AA", 1);
    assert!(type0(1, &bad_checksum, "0x1", "0x").is_err());
    assert!(EvmSigner::encode_erc20_transfer(&bad_checksum, "0x1").is_err());
}

#[test]
fn evm_rejects_chain_id_zero() {
    assert!(type0(0, TO_LOWER, "0x1", "0x").is_err());
    assert!(eip1559(0, TO_LOWER).is_err());
    assert!(eip1559(1, TO_LOWER).is_ok());
}

/// Required FFI string arguments that are null or invalid UTF-8 used to be
/// read as "", so a passphrase the caller did pass silently became the empty
/// passphrase; invalid UTF-8 in an optional argument used to become None.
#[cfg(not(target_arch = "wasm32"))]
mod ffi_string_args {
    use std::ffi::{CStr, CString};
    use std::os::raw::c_char;

    unsafe fn take(out: *mut c_char) -> String {
        let s = CStr::from_ptr(out).to_str().unwrap().to_string();
        acegf::ffi::acegf_free_string(out);
        s
    }

    #[test]
    fn required_and_optional_args_reject_null_and_invalid_utf8() {
        let invalid = [0xffu8, 0x00];
        let invalid = invalid.as_ptr() as *const c_char;
        let pass = CString::new("testpass").unwrap();
        let mnemonic = CString::new("not a mnemonic").unwrap();
        let message = CString::new("hello").unwrap();
        unsafe {
            let r = take(acegf::ffi::acegf_generate(invalid));
            assert!(r.contains("\"error\":true") && r.contains("passphrase"), "{r}");

            let r = take(acegf::ffi::acegf_generate_with_secondary(pass.as_ptr(), invalid));
            assert!(r.contains("\"error\":true") && r.contains("secondary_passphrase"), "{r}");

            let r = take(acegf::ffi::evm_sign_personal_message(
                mnemonic.as_ptr(),
                std::ptr::null(),
                message.as_ptr(),
            ));
            assert!(r.starts_with("error:passphrase"), "{r}");
        }
    }
}

/// An SPL transfer to an off-curve address (a PDA or token account) used to
/// be signed, sending the tokens to an ATA owned by that address, which no
/// one can sign for.
#[test]
fn solana_spl_transfer_rejects_off_curve_recipient() {
    use acegf::acegf_core::ACEGFCore;
    use acegf::signer::SolanaSigner;

    let wallet = ACEGFCore::generate_ace_internal("testpass", None).unwrap();
    let mnemonic = wallet.mnemonic.as_str();
    let mint = [5u8; 32];
    let on_curve_wallet = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32])
        .verifying_key()
        .to_bytes();
    // An ATA is a PDA and therefore off the Ed25519 curve.
    let off_curve = SolanaSigner::get_associated_token_address(&on_curve_wallet, &mint).unwrap();

    let mint_b58 = bs58::encode(mint).into_string();
    let blockhash_b58 = bs58::encode([3u8; 32]).into_string();
    let on_b58 = bs58::encode(on_curve_wallet).into_string();
    let off_b58 = bs58::encode(off_curve).into_string();

    assert!(SolanaSigner::sign_spl_transfer_tx(
        mnemonic, "testpass", &mint_b58, &on_b58, 1, &blockhash_b58
    )
    .is_ok());
    assert!(SolanaSigner::sign_spl_transfer_tx(
        mnemonic, "testpass", &mint_b58, &off_b58, 1, &blockhash_b58
    )
    .is_err());
    assert!(SolanaSigner::sign_spl_transfer_with_create_ata_tx(
        mnemonic, "testpass", &mint_b58, &off_b58, 1, &blockhash_b58
    )
    .is_err());
}

/// Tron personal messages used to be signed over
/// "\x19TRON Signed Message:\n32\n" || Keccak256(message), which TronWeb's
/// verifyMessageV2 does not accept; the signature must recover over the
/// TIP-191 preimage.
#[test]
fn tron_message_signature_recovers_over_tip191_preimage() {
    use acegf::signer::TronSigner;
    use k256::ecdsa::{RecoveryId, Signature as EcdsaSignature, VerifyingKey};
    use sha3::{Digest, Keccak256};

    let key = secp_key();
    let message = b"hello tron";
    let sig_hex = TronSigner::sign_message_with_key(&key, message).unwrap();
    let sig = hex::decode(sig_hex).unwrap();
    assert_eq!(sig.len(), 65);

    let mut preimage = b"\x19TRON Signed Message:\n".to_vec();
    preimage.extend_from_slice(message.len().to_string().as_bytes());
    preimage.extend_from_slice(message);
    let hash = Keccak256::digest(&preimage);

    let signature = EcdsaSignature::from_slice(&sig[..64]).unwrap();
    let recid = RecoveryId::from_byte(sig[64] - 27).unwrap();
    let recovered = VerifyingKey::recover_from_prehash(&hash, &signature, recid).unwrap();
    assert_eq!(&recovered, key.verifying_key());
}
