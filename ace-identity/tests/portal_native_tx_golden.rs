//! The Portal faucet's native transactions decode and verify on the chain side.
//!
//! `tests/fixtures/portal_native_tx.json` is written by
//! `ace-portal/lib/nativeTxWire.golden.test.ts` (`ACE_WRITE_NATIVE_TX_GOLDEN=1`):
//! a Transfer and a sponsored CreateAccount encoded by `nativeTxWire.ts`, signed
//! and proven by the ACE-GF WASM. The id_com test runs the same WASM through Node.

#![cfg(not(target_arch = "wasm32"))]

use ace_runtime::crypto::attestation::verify_credential;
use ace_runtime::crypto::sig_algo::TaggedPubkey;
use ace_runtime::crypto::zk_auth::{verify_zk_auth, zk_bound_id_com};
use ace_runtime::types::transaction::Transaction;
use acegf::acegf_core::ACEGFCore;
use acegf::native_prove::native_identity_id_from_mnemonic;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).parent().unwrap().to_path_buf()
}

fn fixture() -> serde_json::Value {
    let path = repo_root().join("ace-identity/tests/fixtures/portal_native_tx.json");
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn bytes(v: &serde_json::Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap()).unwrap()
}

fn u64_of(v: &serde_json::Value) -> u64 {
    v.as_u64().unwrap()
}

/// Decode `tx_hex`, check it re-encodes identically and that the sponsor's ML-DSA-44 credential verifies.
fn decode_and_verify(g: &serde_json::Value, tx: &serde_json::Value) -> Transaction {
    let wire = bytes(&tx["tx_hex"]);
    let decoded = Transaction::from_bytes(&wire).expect("Transaction::from_bytes");
    assert_eq!(decoded.to_bytes(), wire, "re-encodes byte for byte");
    assert_eq!(decoded.attestation.idcom.to_vec(), bytes(&g["sponsor_id_com"]));
    assert_eq!(decoded.attestation.domain.chain_id as u64, u64_of(&g["chain_id"]));
    assert_eq!(decoded.attestation.domain.slot as u64, u64_of(&tx["slot"]));
    assert_eq!(decoded.attestation.context_tag, [0u8; 16]);
    let sponsor = TaggedPubkey::ml_dsa_44(bytes(&g["sponsor_ml_dsa_44_pubkey_hex"]));
    assert!(verify_credential(&decoded.attestation, &decoded.payload, &sponsor), "sponsor credential verifies");
    decoded
}

#[test]
fn portal_transfer_decodes_and_its_credential_verifies() {
    let g = fixture();
    let t = &g["transfer"];
    let tx = decode_and_verify(&g, t);
    let mut payload = vec![0x01];
    payload.extend_from_slice(&u64_of(&t["nonce"]).to_le_bytes());
    payload.extend_from_slice(&bytes(&t["to"]));
    payload.extend_from_slice(&u64_of(&t["amount"]).to_le_bytes());
    assert_eq!(tx.payload, payload);
    assert!(tx.zk_auth.is_none());
}

#[test]
fn portal_sponsored_create_account_decodes_and_its_credential_and_proof_verify() {
    let g = fixture();
    let c = &g["create_account"];
    let tx = decode_and_verify(&g, c);
    let mut payload = vec![0x02];
    payload.extend_from_slice(&u64_of(&c["nonce"]).to_le_bytes());
    payload.extend_from_slice(&bytes(&c["id_com"]));
    payload.extend_from_slice(&u64_of(&c["credit"]).to_le_bytes());
    payload.extend_from_slice(&bytes(&c["auth_pubkey_wire_hex"]));
    assert_eq!(tx.payload, payload);
    assert_eq!(zk_bound_id_com(&tx).to_vec(), bytes(&c["id_com"]), "the proof binds the new account");
    let zk = tx.zk_auth.as_ref().expect("zk_auth");
    assert_eq!(zk.nonce, u64_of(&c["zk"]["nonce"]));
    verify_zk_auth(&tx, zk).expect("the WASM ZK-ACE proof verifies under ace-runtime");
}

#[test]
#[ignore = "needs Node.js and the Portal's shipped ACE-GF WASM package (ace-portal/vendor/ace-gf), which the public repository does not contain; run with --ignored"]
fn wasm_native_identity_matches_rust_for_a_throwaway_mnemonic() {
    const PASS: &str = "throwaway parity passphrase";
    const CHAIN_ID: u32 = 122_756;
    let entity = ACEGFCore::generate_ace_internal(PASS, None).expect("throwaway wallet");
    let rust = hex::encode(native_identity_id_from_mnemonic(&entity.mnemonic, PASS, CHAIN_ID).unwrap());

    // The mnemonic goes to Node on stdin, never on a command line.
    let script = r#"
        import fs from "node:fs";
        const dir = process.env.ACE_GF_WASM_DIR;
        const m = await import("file://" + dir + "/acegf.js");
        await m.default({ module_or_path: fs.readFileSync(dir + "/acegf_bg.wasm") });
        const { mnemonic, passphrase, chain_id } = JSON.parse(fs.readFileSync(0, "utf8"));
        process.stdout.write(m.native_identity(mnemonic, passphrase, String(chain_id)));
    "#;
    let mut node = Command::new("node")
        .args(["--input-type=module", "-e", script])
        .env("ACE_GF_WASM_DIR", repo_root().join("ace-portal/vendor/ace-gf"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("node is required for the WASM parity test");
    let input = serde_json::json!({ "mnemonic": entity.mnemonic.as_str(), "passphrase": PASS, "chain_id": CHAIN_ID });
    node.stdin.take().unwrap().write_all(input.to_string().as_bytes()).unwrap();
    let out = node.wait_with_output().unwrap();
    assert!(out.status.success(), "node exited with {}", out.status);
    let wasm = String::from_utf8(out.stdout).unwrap();
    assert_eq!(wasm.trim().trim_start_matches("0x"), rust, "WASM native_identity == Rust native_identity_id_from_mnemonic");
}
