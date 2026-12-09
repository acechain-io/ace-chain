#![no_main]

use acegf::signer::BitcoinSigner;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(candidate) = core::str::from_utf8(data) {
        let _ = BitcoinSigner::address_to_script_pubkey(candidate);
        let _ = BitcoinSigner::decode_bech32_address(candidate);
        let _ = BitcoinSigner::decode_base58check_address(candidate);
    }
});
