//! The Portal's deposit PSBT (ace-portal/src/lib/bitcoinDeposit.ts, fixture
//! tests/fixtures/bitcoin_deposit.fixture.json) checked against the Rust side: the hatch script
//! and OP_RETURN commitment ace-defi computes, and ace-btc-wallet's
//! `validate_deposit_psbt`, which accepts the PSBT without change and, by its
//! own policy, refuses change (that validator stays unchanged, and the Portal checks change).

use ace_btc_wallet::{deposit_policy, validate_deposit_psbt, WalletError};
use ace_defi::bitcoin::{hatch_script_pubkey_parts, BitcoinNetwork, BitcoinVaultDescriptor};
use ace_model::account::AccountId;
use bitcoin::psbt::Psbt;

const FIXTURE: &str = include_str!("fixtures/bitcoin_deposit.fixture.json");

fn hex32(value: &serde_json::Value) -> [u8; 32] {
    hex::decode(value.as_str().unwrap()).unwrap().try_into().unwrap()
}

#[test]
fn portal_deposit_psbt_matches_the_rust_validators() {
    let f: serde_json::Value = serde_json::from_str(FIXTURE).unwrap();
    let internal = hex32(&f["vault_internal_key"]);
    let refund = hex32(&f["refund_xonly"]);
    let csv = f["reclaim_csv_delta"].as_u64().unwrap() as u16;
    let hatch = hatch_script_pubkey_parts(&internal, &refund, csv).unwrap();
    assert_eq!(hex::encode(hatch.as_bytes()), f["plan"]["vault_script_pubkey_hex"].as_str().unwrap());

    let vault = BitcoinVaultDescriptor {
        version: 1,
        network: BitcoinNetwork::Testnet4,
        script_pubkey: ace_defi::bitcoin::pooled_key_path_script_pubkey(&internal).unwrap().to_bytes(),
        max_deposit_sats: 100_000_000,
        coordinator: AccountId([0; 32]),
        taproot_output_key: internal,
        signer_threshold: 3,
        signer_count: 5,
        reclaim_csv_delta: csv,
        max_hatch_sweep_fee_sats: 10_000,
    };
    let policy = deposit_policy(
        &vault,
        f["plan"]["amount_sats"].as_u64().unwrap(),
        f["plan"]["max_fee_sats"].as_u64().unwrap(),
        hex32(&f["intent"]),
        AccountId(hex32(&f["recipient"])),
        Some(refund),
    )
    .unwrap();
    assert_eq!(
        hex::encode(policy.commitment_output.script_pubkey.as_bytes()),
        f["plan"]["commitment_script_pubkey_hex"].as_str().unwrap()
    );

    let psbt = |name: &str| Psbt::deserialize(&hex::decode(f[name]["psbt_hex"].as_str().unwrap()).unwrap()).unwrap();
    let exact = psbt("no_change");
    validate_deposit_psbt(&exact, BitcoinNetwork::Testnet4, &policy).unwrap();
    assert_eq!(exact.fee().unwrap().to_sat(), f["no_change"]["fee"].as_u64().unwrap());

    let change = psbt("with_change");
    assert_eq!(change.fee().unwrap().to_sat(), f["with_change"]["fee"].as_u64().unwrap());
    assert!(matches!(
        validate_deposit_psbt(&change, BitcoinNetwork::Testnet4, &policy),
        Err(WalletError::UnexpectedOutput)
    ));
}
