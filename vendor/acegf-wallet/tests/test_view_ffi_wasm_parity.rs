//! Tests that the same mnemonic + passphrase produce identical addresses
//! whether called from Rust (core), FFI, or WASM.
//!
//! Run with: cargo test view_ffi_wasm_parity
//!
//! For WASM parity: build with wasm-pack, then run scripts/test_wasm_view.mjs
//! and compare addresses with this test's expected values.
//!
//! NOTE ON KDF PROFILES: the canonical wallet below is sealed under the
//! `kdf-dev` Argon2 profile. Under any other profile it does not merely derive
//! different addresses — it fails to unseal at all. The golden-vector test is
//! therefore gated on that feature, while the determinism test generates its
//! own wallet so it holds under whichever profile is compiled in.

use acegf::acegf_core::ACEGFCore;

#[cfg(feature = "kdf-dev")]
const MNEMONIC: &str = "express number monitor cigar clown fat ethics emotion claw busy alien begin hotel scare avocado action alley lucky tunnel grape token aim usual increase";
#[cfg(feature = "kdf-dev")]
const PASSPHRASE: &str = "1qazxsw2";
#[cfg(feature = "kdf-dev")]
const EVM_ADDRESS: &str = "0xC01eBEC23B1846bf4Ad6E1C115C723Aad78E7fbF";
#[cfg(feature = "kdf-dev")]
const SOLANA_ADDRESS: &str = "5V31DCoTPC9M4qx4qedTJYCUfJNtfAdWWJx5wmQBC4TL";

#[cfg(feature = "kdf-dev")]
#[test]
fn test_view_unified_24_word_matches_wasm_addresses() {
    let entity = ACEGFCore::view_wallet_unified(MNEMONIC, PASSPHRASE, None)
        .expect("view_wallet_unified should succeed for canonical test wallet");
    assert_eq!(
        entity.evm_address, EVM_ADDRESS,
        "EVM address should match canonical golden vector"
    );
    assert_eq!(
        entity.solana_address, SOLANA_ADDRESS,
        "Solana address should match canonical golden vector"
    );
}

#[test]
fn test_view_unified_deterministic() {
    // Generate under the active profile rather than reusing the canonical
    // wallet, so this holds for both kdf-dev and prod builds.
    let passphrase = "parity-determinism-check";
    let generated =
        ACEGFCore::generate_ace_internal(passphrase, None).expect("generate test wallet");
    let mnemonic = generated.mnemonic.to_string();

    let a = ACEGFCore::view_wallet_unified(&mnemonic, passphrase, None).expect("first view");
    let b = ACEGFCore::view_wallet_unified(&mnemonic, passphrase, None).expect("second view");
    assert_eq!(a.evm_address, b.evm_address);
    assert_eq!(a.solana_address, b.solana_address);
    assert_eq!(a.bitcoin_address, b.bitcoin_address);
    assert_eq!(a.cosmos_address, b.cosmos_address);
    assert_eq!(a.polkadot_address, b.polkadot_address);
}
