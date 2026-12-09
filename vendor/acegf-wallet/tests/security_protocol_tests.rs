//! Negative security and protocol-boundary tests.
//!
//! Every test here runs under a plain `cargo test`; there are no ignored gaps
//! left in this file. If a future test documents behaviour production does not
//! yet provide, mark it `#[ignore]` with the reason — but note that nothing
//! gates it then, since this repository has no CI job and `cargo test` skips
//! ignored tests. Surface those explicitly with:
//!
//! ```bash
//! cargo test -- --include-ignored
//! ```

use acegf::acegf_core::ACEGFCore;
use acegf::signer::bitcoin_signer::{TxInput, TxOutput, UnsignedTx};
use acegf::signer::{BitcoinSigner, EvmSigner, SolanaSigner};
use acegf::{HybridEncryptedPayload, ACEGF};
use base64::Engine as _;
use ed25519_dalek::Verifier;
use k256::ecdsa::SigningKey as K256SigningKey;

fn wallet(passphrase: &str) -> acegf::acegf_structs::CryptoEntity {
    ACEGFCore::generate_ace_internal(passphrase, None).expect("test wallet")
}

/// keccak256(uncompressed pubkey without the 0x04 tag)[12..] — the standard
/// EVM address derivation, computed here independently of the signer.
fn evm_address(key: &k256::ecdsa::VerifyingKey) -> [u8; 20] {
    use sha3::{Digest, Keccak256};

    let uncompressed = key.to_encoded_point(false);
    let hash = Keccak256::digest(&uncompressed.as_bytes()[1..]);
    let mut address = [0u8; 20];
    address.copy_from_slice(&hash[12..]);
    address
}

#[test]
fn hybrid_v1_rejects_tampered_transport_fields() {
    let receiver = wallet("receiver-pass");
    let attacker = wallet("attacker-pass");
    let payload = ACEGF::encrypt_for_recipient_pq(&receiver.x25519, &receiver.xkem, b"audit record")
        .expect("encrypt");
    // A well-formed envelope addressed to a different wallet. Substituting its
    // fields keeps every length and Base64 alphabet valid, so the rejections
    // below come from the AEAD tag rather than from input validation.
    let other = ACEGF::encrypt_for_recipient_pq(&attacker.x25519, &attacker.xkem, b"audit record")
        .expect("encrypt for other recipient");

    // V1 carries no AAD, so the version is not authenticated — it is rejected
    // by an explicit equality check in `decrypt_for_recipient_pq_with_seeds`.
    let mut bad_version = payload.clone();
    bad_version.v.push_str("-tampered");
    assert!(ACEGF::decrypt_for_recipient_pq(&receiver.mnemonic, "receiver-pass", &bad_version, None).is_err());

    // Swapping the ephemeral key changes the X25519 half of the shared secret.
    let mut bad_ephemeral = payload.clone();
    bad_ephemeral.ephemeral_x25519_pub_b64 = other.ephemeral_x25519_pub_b64.clone();
    assert_eq!(
        bad_ephemeral.ephemeral_x25519_pub_b64.len(),
        payload.ephemeral_x25519_pub_b64.len(),
        "substituted ephemeral key must stay well-formed"
    );
    assert!(ACEGF::decrypt_for_recipient_pq(&receiver.mnemonic, "receiver-pass", &bad_ephemeral, None).is_err());

    // ML-KEM decapsulation uses implicit rejection: a ciphertext meant for a
    // different key yields a pseudorandom shared secret instead of an error,
    // so this reaches the AEAD too.
    let mut bad_kem = payload.clone();
    bad_kem.kem_ciphertext_b64 = other.kem_ciphertext_b64.clone();
    assert_eq!(
        bad_kem.kem_ciphertext_b64.len(),
        payload.kem_ciphertext_b64.len(),
        "substituted KEM ciphertext must stay well-formed"
    );
    assert!(ACEGF::decrypt_for_recipient_pq(&receiver.mnemonic, "receiver-pass", &bad_kem, None).is_err());

    let mut bad_ciphertext = payload;
    bad_ciphertext.ciphertext[0] ^= 1;
    assert!(ACEGF::decrypt_for_recipient_pq(&receiver.mnemonic, "receiver-pass", &bad_ciphertext, None).is_err());
}

/// `dk_key` mixes in the static-static `DH(sender_x25519, recipient_x25519)`
/// term, so `sender_x25519_b64` is an authenticated claim rather than a label.
/// There is no signature to strip and re-apply: forging attribution needs the
/// claimed sender's X25519 private key, which no envelope carries.
#[test]
fn v2_rejects_sender_identity_substitution() {
    let sender = wallet("sender-pass");
    let receiver = wallet("receiver-pass");
    let attacker = wallet("attacker-pass");
    let payload = ACEGF::encrypt_for_recipient_pq_v2(
        &sender.mnemonic,
        "sender-pass",
        &receiver.x25519,
        &receiver.xkem,
        Some(&[7u8; 16]),
        b"invoice",
    )
    .expect("encrypt v2");

    // Sanity: the untampered envelope decrypts, so the rejections below are
    // caused by the substitution and not by a broken fixture.
    assert_eq!(
        ACEGF::decrypt_for_recipient_pq_v2(&receiver.mnemonic, "receiver-pass", &payload, None)
            .expect("genuine envelope decrypts"),
        b"invoice"
    );

    // The attacker copies wrap and blob verbatim and only claims a different
    // sender. Under a signature-based scheme they would simply re-sign.
    for substituted in [attacker.x25519.clone(), receiver.x25519.clone()] {
        let mut forged = payload.clone();
        forged.sender_x25519_b64 = substituted;
        assert!(
            ACEGF::decrypt_for_recipient_pq_v2(
                &receiver.mnemonic,
                "receiver-pass",
                &forged,
                None,
            )
            .is_err(),
            "recipient accepted an envelope with a substituted sender identity"
        );
    }
}

#[test]
fn evm_signature_recovers_to_signing_key_address() {
    use k256::ecdsa::{RecoveryId, Signature as K256Signature, VerifyingKey as K256VerifyingKey};
    use sha3::{Digest, Keccak256};

    let key = K256SigningKey::from_bytes((&[9u8; 32]).into()).expect("valid test key");
    let signed = EvmSigner::sign_eip1559_transaction_with_key(
        &key, 1, "0x0", "0x1", "0x2", "0x5208",
        "0x1111111111111111111111111111111111111111", "0x0", "0x",
    )
    .expect("type-2 signing");
    assert!(signed.starts_with("0x02"));
    assert!(signed.len() > 2 + 2 * 65, "encoded transaction must include payload and signature");

    // `rlp` is an independent decoder relative to the signer's handwritten
    // encoder. EIP-1559 signed payloads always contain exactly 12 fields.
    let raw = hex::decode(&signed[4..]).expect("hex without 0x02 prefix");
    let rlp = rlp::Rlp::new(&raw);
    assert_eq!(rlp.item_count().expect("typed transaction list"), 12);
    assert_eq!(rlp.at(0).expect("chain id").as_val::<u64>().expect("chain id"), 1);

    // Rebuild the signing preimage from the decoded fields — the first nine
    // items of a signed payload are exactly the unsigned payload — then recover
    // the signer from it. This is what catches a wrong yParity or a preimage
    // that does not match what the network will hash.
    let mut unsigned = rlp::RlpStream::new_list(9);
    for i in 0..9 {
        unsigned.append_raw(rlp.at(i).expect("unsigned field").as_raw(), 1);
    }
    let mut preimage = vec![0x02u8];
    preimage.extend_from_slice(&unsigned.out());
    let prehash = Keccak256::digest(&preimage);

    let y_parity = rlp.at(9).expect("yParity").as_val::<u64>().expect("yParity");
    // RLP integers are minimally encoded, so right-align r and s into 32 bytes.
    let r_bytes = rlp.at(10).expect("r").data().expect("r bytes");
    let s_bytes = rlp.at(11).expect("s").data().expect("s bytes");
    let mut r = [0u8; 32];
    let mut s = [0u8; 32];
    r[32 - r_bytes.len()..].copy_from_slice(r_bytes);
    s[32 - s_bytes.len()..].copy_from_slice(s_bytes);

    let signature = K256Signature::from_scalars(r, s).expect("signature scalars");
    let recovery_id = RecoveryId::from_byte(y_parity as u8).expect("yParity must be 0 or 1");
    let recovered = K256VerifyingKey::recover_from_prehash(&prehash, &signature, recovery_id)
        .expect("recover signer from transaction");
    assert_eq!(evm_address(&recovered), evm_address(key.verifying_key()));
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn bitcoin_signed_segwit_transaction_is_accepted_by_rust_bitcoin_decoder() {
    use bitcoin::consensus::deserialize;
    use bitcoin::Transaction;

    let key = K256SigningKey::from_bytes((&[11u8; 32]).into()).expect("valid test key");
    let encoded = key.verifying_key().to_encoded_point(true);
    let mut compressed = [0u8; 33];
    compressed.copy_from_slice(encoded.as_bytes());
    let mut output_script = vec![0x00, 0x14];
    output_script.extend_from_slice(&[2u8; 20]);
    let tx = UnsignedTx {
        version: 2,
        inputs: vec![TxInput {
            txid: [1u8; 32], vout: 0, value: 50_000, sequence: 0xffff_fffd, script_pubkey: vec![],
        }],
        outputs: vec![TxOutput { value: 49_000, script_pubkey: output_script }],
        locktime: 0,
    };
    let raw = BitcoinSigner::sign_segwit_tx_with_key(&key, &compressed, &tx).expect("sign");
    let parsed: Transaction = deserialize(&hex::decode(raw).expect("hex")).expect("rust-bitcoin decoder");
    assert_eq!(parsed.input.len(), 1);
    assert_eq!(parsed.output.len(), 1);
    assert_eq!(parsed.input[0].witness.len(), 2);
}

#[test]
fn solana_single_signature_is_verifiable_over_original_message() {
    let signing_key = ed25519_dalek::SigningKey::from_bytes(&[4u8; 32]);
    let signer = signing_key.verifying_key().to_bytes();
    let mut message = vec![1, 0, 0, 1]; // header + short_vec(account_keys=1)
    message.extend_from_slice(&signer);
    message.extend_from_slice(&[8u8; 32]); // recent blockhash
    message.push(0); // no instructions

    let mut serialized = vec![1]; // one signature placeholder
    serialized.extend_from_slice(&[0u8; 64]);
    serialized.extend_from_slice(&message);
    let signed_b64 = SolanaSigner::sign_serialized_transaction_with_key(
        &signing_key,
        &base64::engine::general_purpose::STANDARD.encode(serialized),
    )
    .expect("sign legacy transaction");
    let signed = base64::engine::general_purpose::STANDARD.decode(signed_b64).expect("base64");
    assert_eq!(signed[0], 1);
    let sig = ed25519_dalek::Signature::from_slice(&signed[1..65]).expect("signature");
    signing_key.verifying_key().verify(&signed[65..], &sig).expect("signature verifies");
}

#[test]
fn solana_preserves_all_signature_slots_for_multisig_messages() {
    let signing_key = ed25519_dalek::SigningKey::from_bytes(&[5u8; 32]);
    let signer = signing_key.verifying_key().to_bytes();
    let mut message = vec![2, 0, 0, 2]; // 2 required signers, 2 account keys
    message.extend_from_slice(&signer);
    message.extend_from_slice(&[6u8; 32]); // co-signer, signs later
    message.extend_from_slice(&[8u8; 32]); // recent blockhash
    message.push(0); // no instructions
    let mut serialized = vec![2];
    serialized.extend_from_slice(&[0u8; 128]);
    serialized.extend_from_slice(&message);
    let output = SolanaSigner::sign_serialized_transaction_with_key(
        &signing_key,
        &base64::engine::general_purpose::STANDARD.encode(serialized),
    )
    .expect("sign");
    let decoded = base64::engine::general_purpose::STANDARD.decode(output).expect("base64");

    assert_eq!(decoded[0], 2, "must preserve the required signer slots");
    assert_eq!(decoded.len(), 1 + 128 + message.len());
    let sig = ed25519_dalek::Signature::from_slice(&decoded[1..65]).expect("signature");
    signing_key
        .verifying_key()
        .verify(&decoded[129..], &sig)
        .expect("our slot signs the message");
    assert_eq!(&decoded[65..129], &[0u8; 64], "co-signer slot stays unfilled");
    assert_eq!(&decoded[129..], message.as_slice(), "message must pass through unchanged");
}

#[test]
fn evm_supports_contract_creation_with_empty_to_field() {
    let key = K256SigningKey::from_bytes((&[10u8; 32]).into()).expect("valid test key");
    assert!(EvmSigner::sign_eip1559_transaction_with_key(
        &key, 1, "0x0", "0x1", "0x2", "0x100000", "", "0x0", "0x60006000",
    )
    .is_ok());
}

#[test]
fn malformed_hybrid_payloads_fail_without_panicking() {
    let receiver = wallet("receiver-pass");
    let malformed = HybridEncryptedPayload {
        v: HybridEncryptedPayload::VERSION.into(),
        ephemeral_x25519_pub_b64: "not base64".into(),
        kem_ciphertext_b64: String::new(),
        iv_b64: String::new(),
        ciphertext: vec![],
    };
    assert!(ACEGF::decrypt_for_recipient_pq(&receiver.mnemonic, "receiver-pass", &malformed, None).is_err());
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn ffi_rejects_null_binary_pointers_without_unwinding() {
    use std::ffi::CStr;
    use std::ptr;

    let response = unsafe {
        acegf::ffi::acegf_ed25519_verify(
            ptr::null(), ptr::null(), 0, ptr::null(), 0,
        )
    };
    assert!(!response.is_null());
    let message = unsafe { CStr::from_ptr(response) }.to_str().expect("UTF-8 FFI error");
    assert_eq!(message, "error:null pointer");
    unsafe { acegf::ffi::acegf_free_string(response) };
}

/// The FFI's generic Ed25519 signature covers `"ace/msg/v1\0" ‖ message`, so a
/// signature over a transaction credential preimage does not verify over the preimage itself,
/// and `acegf_ed25519_verify` checks the same prefixed bytes.
#[cfg(not(target_arch = "wasm32"))]
#[test]
fn ffi_generic_ed25519_signature_covers_the_generic_prefix() {
    use base64ct::{Base64, Encoding};
    use ed25519_dalek::{Signature, SigningKey, Verifier};
    use std::ffi::{CStr, CString};

    let owner = wallet("d16-pass");
    let mnemonic = CString::new(owner.mnemonic.to_string()).unwrap();
    let pass = CString::new("d16-pass").unwrap();
    let mut preimage = [7u8; 89];
    preimage[0] = 0; // Ed25519 credential tag
    let take = |ptr: *mut std::os::raw::c_char| {
        let text = unsafe { CStr::from_ptr(ptr) }.to_str().unwrap().to_string();
        unsafe { acegf::ffi::acegf_free_string(ptr) };
        text
    };
    let sig_b64 = take(unsafe {
        acegf::ffi::acegf_ed25519_sign(mnemonic.as_ptr(), pass.as_ptr(), preimage.as_ptr(), preimage.len())
    });
    let sig_bytes = Base64::decode_vec(&sig_b64).expect("base64 signature");
    let signature = Signature::from_slice(&sig_bytes).unwrap();
    let seeds = ACEGFCore::unseal_to_seeds(&owner.mnemonic, "d16-pass", None).unwrap();
    let key = SigningKey::from_bytes(&*seeds.ed25519_solana).verifying_key();
    assert!(key.verify(&preimage, &signature).is_err());
    assert!(key.verify(&acegf::generic_message(&preimage), &signature).is_ok());

    let pubkey = CString::new(Base64::encode_string(key.as_bytes())).unwrap();
    let verdict = take(unsafe {
        acegf::ffi::acegf_ed25519_verify(
            pubkey.as_ptr(), preimage.as_ptr(), preimage.len(), sig_bytes.as_ptr(), sig_bytes.len(),
        )
    });
    assert_eq!(verdict, "true");
}

/// The `-v3` key schedule is incompatible with `-v2` at the derivation level:
/// the field set is identical, so nothing but the version string can tell a
/// `dk-wrap-v2` envelope from a `dk-wrap-v3` one. Reusing the old tag would mean
/// silently failing to unwrap instead of reporting a version mismatch.
#[test]
fn v2_format_change_is_visible_in_the_version_string() {
    assert_ne!(
        acegf::HybridEncryptedV2Payload::VERSION,
        "acegf-hybrid-kem-v2",
        "an incompatible wire format must not reuse the previous version string"
    );
}

/// `regenerate_wrap_v2` is the disaster-recovery path: it must reproduce the
/// wrap byte-for-byte from mnemonic + nonce alone. It duplicates the key
/// schedule of `encrypt_for_recipient_pq_v2`, so any change to one that misses
/// the other silently makes stored envelopes unrecoverable.
#[test]
fn v2_regenerated_wrap_is_byte_identical_to_the_original() {
    let sender = wallet("sender-pass");
    let receiver = wallet("receiver-pass");
    let nonce = [7u8; 16];
    let payload = ACEGF::encrypt_for_recipient_pq_v2(
        &sender.mnemonic,
        "sender-pass",
        &receiver.x25519,
        &receiver.xkem,
        Some(&nonce),
        b"invoice",
    )
    .expect("encrypt v2");

    let regenerated = ACEGF::regenerate_wrap_v2(
        &sender.mnemonic,
        "sender-pass",
        &receiver.x25519,
        &receiver.xkem,
        &base64::engine::general_purpose::STANDARD.encode(nonce),
    )
    .expect("regenerate wrap");

    assert_eq!(
        regenerated, payload.wrap,
        "wrap derivation drifted out of lock-step with encrypt_for_recipient_pq_v2"
    );
}

// ── Vault-context derivation ─────────────────────────────────────────────────
//
// Every context-aware entry point routes through
// `PassphraseSealingUtil::derive_context_identity_root`, which mixes `sealed`
// in as the HKDF salt. Before that, the `base_key` entry points derived from
// `base_key` alone and never read the mnemonic, so wallets sharing a secret
// collided and the two doors disagreed for one and the same wallet.

/// The mnemonic must reach the vault derivation. Two wallets opened by the same
/// secret are still two wallets, and must not share vault keys.
#[test]
fn context_derivation_binds_the_mnemonic() {
    use acegf::signer::TronSigner;
    use acegf::utils::passphrase_sealing_util::PassphraseSealingUtil;

    let pass = "a-passphrase-two-people-might-both-pick";
    let ctx = "vault0";

    let a = wallet(pass);
    let b = wallet(pass);
    assert_ne!(
        a.evm_address, b.evm_address,
        "precondition: these must be different wallets"
    );

    let base_key = PassphraseSealingUtil::derive_base_key(pass.as_bytes()).expect("base key");

    let (_, ka) = EvmSigner::derive_keypair_with_context_base_key(&a.mnemonic, &base_key, ctx)
        .expect("evm ctx a");
    let (_, kb) = EvmSigner::derive_keypair_with_context_base_key(&b.mnemonic, &base_key, ctx)
        .expect("evm ctx b");
    assert_ne!(ka, kb, "EVM vault keys collided across distinct wallets");

    let (_, sa) = SolanaSigner::derive_keypair_with_context_base_key(&a.mnemonic, &base_key, ctx)
        .expect("sol ctx a");
    let (_, sb) = SolanaSigner::derive_keypair_with_context_base_key(&b.mnemonic, &base_key, ctx)
        .expect("sol ctx b");
    assert_ne!(sa, sb, "Solana vault keys collided across distinct wallets");

    let (_, ta) = TronSigner::derive_keypair_with_context_base_key(&a.mnemonic, &base_key, ctx)
        .expect("tron ctx a");
    let (_, tb) = TronSigner::derive_keypair_with_context_base_key(&b.mnemonic, &base_key, ctx)
        .expect("tron ctx b");
    assert_ne!(ta, tb, "Tron vault keys collided across distinct wallets");
}

/// Both context entry points must land on the same key for one wallet. An app
/// that shows an address through the passphrase path and signs through the
/// cached-`base_key` path (as `session.rs` does) has to reach the same account.
#[test]
fn context_passphrase_and_base_key_paths_agree() {
    use acegf::signer::TronSigner;
    use acegf::utils::passphrase_sealing_util::PassphraseSealingUtil;

    let pass = "one-wallet-two-entry-points";
    let ctx = "vault0";
    let w = wallet(pass);
    let base_key = PassphraseSealingUtil::derive_base_key(pass.as_bytes()).expect("base key");

    let (_, evm_pass) = EvmSigner::derive_keypair_with_context(&w.mnemonic, pass, None, ctx)
        .expect("evm passphrase ctx");
    let (_, evm_bk) = EvmSigner::derive_keypair_with_context_base_key(&w.mnemonic, &base_key, ctx)
        .expect("evm base_key ctx");
    assert_eq!(evm_pass, evm_bk, "EVM context paths disagree");

    let (_, sol_pass) = SolanaSigner::derive_keypair_with_context(&w.mnemonic, pass, None, ctx)
        .expect("sol passphrase ctx");
    let (_, sol_bk) =
        SolanaSigner::derive_keypair_with_context_base_key(&w.mnemonic, &base_key, ctx)
            .expect("sol base_key ctx");
    assert_eq!(sol_pass, sol_bk, "Solana context paths disagree");

    let (_, tron_pass) = TronSigner::derive_keypair_with_context(&w.mnemonic, pass, None, ctx)
        .expect("tron passphrase ctx");
    let (_, tron_bk) = TronSigner::derive_keypair_with_context_base_key(&w.mnemonic, &base_key, ctx)
        .expect("tron base_key ctx");
    assert_eq!(tron_pass, tron_bk, "Tron context paths disagree");

    // And the view path the wallet UI reads addresses from must match what the
    // signers will actually sign with.
    let viewed = ACEGFCore::view_wallet_unified_with_context(&w.mnemonic, pass, None, ctx)
        .expect("view with context");
    assert_eq!(
        viewed.evm_address.to_lowercase(),
        format!("0x{}", hex::encode(evm_pass)),
        "the address shown by view_wallet_unified_with_context is not the one \
         the EVM signer signs with"
    );
}

/// Distinct contexts must stay isolated, and an empty context must fall back to
/// the wallet's base keys rather than deriving a fourth thing.
#[test]
fn context_isolation_holds_and_empty_context_is_the_base_wallet() {
    let pass = "vault-isolation";
    let w = wallet(pass);

    let (_, base) = EvmSigner::derive_keypair(&w.mnemonic, pass, None).expect("base");
    let (_, empty) =
        EvmSigner::derive_keypair_with_context(&w.mnemonic, pass, None, "").expect("empty ctx");
    assert_eq!(base, empty, "empty context must be the base wallet");

    let (_, v0) = EvmSigner::derive_keypair_with_context(&w.mnemonic, pass, None, "vault0")
        .expect("vault0");
    let (_, v1) = EvmSigner::derive_keypair_with_context(&w.mnemonic, pass, None, "vault1")
        .expect("vault1");
    assert_ne!(v0, v1, "distinct contexts must not collide");
    assert_ne!(v0, base, "a vault must not reuse the base wallet key");
}

/// An empty passphrase makes `base_key` a publicly computable constant, so the
/// mnemonic alone would be the whole wallet. Creation must refuse it; wallets
/// that already exist with one must still open.
#[test]
fn empty_passphrase_is_refused_at_creation_only() {
    assert!(
        ACEGFCore::generate_ace_internal("", None).is_err(),
        "an empty passphrase must not produce a wallet"
    );
    assert!(
        ACEGFCore::generate_ace_internal("", Some("")).is_err(),
        "two empty factors are still empty"
    );
    assert!(
        ACEGFCore::generate_ace_internal("", Some("admin-factor")).is_ok(),
        "a secondary factor alone is still a secret"
    );
    // Recovery with an empty passphrase is covered inside ace-gf
    // (`unseal_accepts_empty_passphrase`): unsealed material is REV root
    // material and is not reachable from outside the crate.
}

/// The envelope's `sender_x25519_b64` must be the sender's *published* X25519
/// identity — the same string `generate_ace_internal` puts in `entity.x25519`.
///
/// `v2_rejects_sender_identity_substitution` proves the field cannot be
/// rewritten; it does not prove the field names anyone in particular. Without
/// this second half, `ss_s` would still authenticate some key, but recipients
/// would have nothing to match it against, and attribution would be
/// unfalsifiable rather than forgeable. The encrypt path re-derives the sender
/// key from `seeds.x25519` with an explicit RFC 7748 clamp while
/// `derive_x25519_public` does not clamp, so the two only agree because
/// x25519-dalek clamps internally — worth pinning rather than assuming.
#[test]
fn v2_publishes_the_senders_real_x25519_identity() {
    let sender = wallet("sender-pass");
    let receiver = wallet("receiver-pass");

    let payload = ACEGF::encrypt_for_recipient_pq_v2(
        &sender.mnemonic,
        "sender-pass",
        &receiver.x25519,
        &receiver.xkem,
        Some(&[9u8; 16]),
        b"attributable",
    )
    .expect("encrypt v2");

    assert_eq!(
        payload.sender_x25519_b64, sender.x25519,
        "the envelope advertises a sender key that does not match the sending \
         wallet's published x25519, so a recipient cannot tie the authenticated \
         key back to a known identity"
    );

    assert_eq!(
        payload.recipient_x25519_b64, receiver.x25519,
        "recipient self-binding field must echo the recipient's published key"
    );
}
