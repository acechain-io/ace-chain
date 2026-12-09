//! Local 2-of-2 FROST signing for an ACE Bitcoin withdrawal batch.
//!
//! This solo vault was keygen'd with the raw FROST verifying key as the Taproot
//! *output* key (no BIP-341 TapTweak). Production vaults should commit the
//! tweaked output key and use `sign_with_tweak`; here we deliberately use
//! untweaked `sign`/`aggregate` so the existing Testnet4 UTXO is spendable.
//!
//! Env:
//!   ACE_RPC_URL
//!   BATCH_TXID_HEX
//!   KEYS_DIR
//!   VAULT_SCRIPT_HEX
//!   MAX_FEE_SATS

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::PathBuf;
use std::str::FromStr;
use std::time::Duration;

use ace_btc_signer::{
    attach_key_spend_signatures, authorize_key_spend, serialize_taproot_signature, signing_package,
    signing_session_id, InputSigningPolicy,
};
use bitcoin::consensus::{deserialize, serialize};
use bitcoin::hashes::Hash as _;
use bitcoin::{Amount, ScriptBuf, Transaction, TxOut, Txid};
use frost_secp256k1_tr as frost;
use frost_secp256k1_tr::keys::KeyPackage;
use rand::rngs::OsRng;

fn rpc(url: &str, method: &str, params: serde_json::Value) -> serde_json::Value {
    let body = serde_json::json!({"jsonrpc":"2.0","id":1,"method":method,"params":params});
    let client = reqwest::blocking::Client::new();
    let resp = client
        .post(url)
        .json(&body)
        .timeout(Duration::from_secs(60))
        .send()
        .unwrap_or_else(|e| panic!("rpc {method}: {e}"));
    let v: serde_json::Value = resp.json().expect("json");
    if !v["error"].is_null() {
        panic!("rpc {method} error: {}", v["error"]);
    }
    v["result"].clone()
}

fn main() {
    let url = env::var("ACE_RPC_URL").unwrap_or_else(|_| "http://127.0.0.1:18545".into());
    let txid_hex = env::var("BATCH_TXID_HEX").expect("BATCH_TXID_HEX");
    let keys_dir = PathBuf::from(env::var("KEYS_DIR").expect("KEYS_DIR"));
    let vault_script = ScriptBuf::from_bytes(
        hex::decode(env::var("VAULT_SCRIPT_HEX").expect("VAULT_SCRIPT_HEX")).expect("script hex"),
    );
    let max_fee: u64 = env::var("MAX_FEE_SATS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(5_000);

    let batch: ace_defi::bitcoin::BitcoinWithdrawalBatch = serde_json::from_value(rpc(
        &url,
        "ace_getBitcoinWithdrawalBatch",
        serde_json::json!([txid_hex]),
    ))
    .expect("batch");
    assert_eq!(
        batch.status,
        ace_defi::bitcoin::BitcoinWithdrawalStatus::Signing,
        "batch must be Signing"
    );

    let unsigned: Transaction = deserialize(&batch.unsigned_transaction).expect("unsigned tx");
    let expected = Txid::from_byte_array(batch.txid);
    assert_eq!(
        expected,
        Txid::from_str(txid_hex.trim()).expect("txid parse")
    );
    assert_eq!(unsigned.compute_txid(), expected);

    let utxos: Vec<ace_defi::bitcoin::VaultUtxo> =
        serde_json::from_value(rpc(&url, "ace_getBitcoinVaultUtxos", serde_json::json!([])))
            .expect("utxos");
    let mut prevouts = Vec::with_capacity(unsigned.input.len());
    for tin in &unsigned.input {
        let want = (
            tin.previous_output.txid.to_byte_array(),
            tin.previous_output.vout,
        );
        let utxo = utxos
            .iter()
            .find(|u| u.txid == want.0 && u.vout == want.1)
            .unwrap_or_else(|| panic!("missing vault utxo {}:{}", hex::encode(want.0), want.1));
        assert!(
            utxo.value_sats > 0 && utxo.script_pubkey == vault_script.as_bytes(),
            "prevout is not the configured vault script"
        );
        // Fee bound from batch must be respected by authorize_key_spend.
        let _ = max_fee;
        prevouts.push(TxOut {
            value: Amount::from_sat(utxo.value_sats),
            script_pubkey: ScriptBuf::from_bytes(utxo.script_pubkey.clone()),
        });
    }

    let public = frost::keys::PublicKeyPackage::deserialize(
        &fs::read(keys_dir.join("public.keypkg")).expect("public.keypkg"),
    )
    .expect("public package");

    let mut key_packages: Vec<KeyPackage> = Vec::new();
    for entry in fs::read_dir(&keys_dir).expect("keys dir") {
        let entry = entry.unwrap();
        let name = entry.file_name().to_string_lossy().into_owned();
        if !(name.starts_with("signer-") && name.ends_with(".key")) {
            continue;
        }
        key_packages.push(
            KeyPackage::deserialize(&fs::read(entry.path()).unwrap())
                .unwrap_or_else(|e| panic!("{name}: {e}")),
        );
    }
    key_packages.sort_by_key(|k| k.identifier().serialize());
    assert!(
        key_packages.len() >= 2,
        "need >=2 signer keys, found {}",
        key_packages.len()
    );

    let mut signatures = Vec::new();
    for input_index in 0..unsigned.input.len() {
        let policy = InputSigningPolicy::pooled(
            batch.unsigned_transaction.clone(),
            prevouts.clone(),
            input_index,
            vault_script.clone(),
            batch.fee_sats.min(max_fee).max(1),
        );
        let digest = authorize_key_spend(&policy).expect("authorize");
        let session = signing_session_id(batch.vault_version, batch.txid, input_index);
        let _ = session; // kept for journaled production signers; local one-shot ignores it

        let mut nonces_map = BTreeMap::new();
        let mut commitments = BTreeMap::new();
        for key in key_packages.iter().take(2) {
            let (nonces, commitment) = frost::round1::commit(key.signing_share(), &mut OsRng);
            commitments.insert(*key.identifier(), commitment);
            nonces_map.insert(*key.identifier(), nonces);
        }
        let package = signing_package(commitments, digest);

        let mut shares = BTreeMap::new();
        for key in key_packages.iter().take(2) {
            let nonces = nonces_map
                .remove(key.identifier())
                .expect("nonce for identifier");
            // Untweaked: vault output key == raw FROST verifying key.
            let share = frost::round2::sign(&package, &nonces, key).expect("untweaked sign");
            shares.insert(*key.identifier(), share);
        }
        let signature = frost::aggregate(&package, &shares, &public).expect("untweaked aggregate");
        signatures.push(serialize_taproot_signature(&signature).expect("serialize"));
    }

    let signed =
        attach_key_spend_signatures(&batch.unsigned_transaction, &signatures).expect("attach");
    println!("{}", hex::encode(serialize(&signed)));
    eprintln!(
        "signed txid={} fee_sats={} inputs={} (untweaked FROST)",
        signed.compute_txid(),
        batch.fee_sats,
        signed.input.len()
    );
}
