//! Sign contract deploy transactions with the ACE-GF ML-DSA key.
//!
//! The mnemonic is read from the environment (`ACEGF_MNEMONIC`, `ACEGF_PASSPHRASE`),
//! which `contracts/script/deploy-acegf.sh` loads from `.acegf.env`. REV stays inside
//! ace-gf. This process prints only the public EVM address, id_com, and tx hashes.

use ace_identity::ace_chain::{
    ace_build_auth_credential_v2_ml_dsa_44_wallet, ace_wallet_ml_dsa_44_pubkey,
};
use ace_runtime::types::attestation::Attestation;
use ace_runtime::types::transaction::Transaction;
use acegf::native_prove::native_identity_id_from_mnemonic;
use sha2::{Digest, Sha256};
use std::env;

#[path = "../deploy_sign_rpc.rs"]
mod rpc;
use rpc::{block_number, hex_bytes, hex_u64, rpc_call, wait_receipt};

fn main() {
    if let Err(err) = run() {
        eprintln!("acegf-deploy-sign: {err}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
    let mut args = env::args().skip(1);
    let cmd = args.next().ok_or("usage: sender | submit --broadcast <file> --rpc <url> --chain-id <id> | native --payload-file <hex file> --rpc <url> --chain-id <id>")?;
    match cmd.as_str() {
        "sender" => {
            let (id_com, sender, pk) = identity()?;
            println!("ACEGF_IDCOM={}", hex::encode(id_com));
            println!("ACEGF_SENDER=0x{}", hex::encode(sender));
            println!("ACEGF_MLDSA={}", hex::encode(pk));
            Ok(())
        }
        "submit" => submit(args),
        "native" => native(args),
        other => Err(format!("unknown command {other}")),
    }
}

fn identity() -> Result<([u8; 32], [u8; 20], Vec<u8>), String> {
    let mnemonic = env::var("ACEGF_MNEMONIC").map_err(|_| "ACEGF_MNEMONIC is not set".to_string())?;
    let passphrase = env::var("ACEGF_PASSPHRASE").unwrap_or_default();
    if mnemonic.split_whitespace().count() < 12 {
        return Err("ACEGF_MNEMONIC is missing".into());
    }
    let chain_id: u32 = env::var("ACE_CHAIN_ID").ok().and_then(|s| s.parse().ok()).unwrap_or(122766);
    let id_com = native_identity_id_from_mnemonic(mnemonic.trim(), &passphrase, chain_id)?;
    let pk = ace_wallet_ml_dsa_44_pubkey(mnemonic.trim(), &passphrase)
        .map_err(|e| format!("ACE-GF wallet key failed: {e:?}"))?;
    Ok((id_com, evm_address(&id_com), pk))
}

fn evm_address(id_com: &[u8; 32]) -> [u8; 20] {
    let mut hasher = Sha256::new();
    hasher.update(b"evm:");
    hasher.update(id_com);
    let digest = hasher.finalize();
    let mut addr = [0u8; 20];
    addr.copy_from_slice(&digest[12..32]);
    addr
}

fn submit(args: impl Iterator<Item = String>) -> Result<(), String> {
    let mut broadcast = None;
    let mut rpc = None;
    let mut chain_id = 122766u32;
    let mut it = args;
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--broadcast" => broadcast = it.next(),
            "--rpc" => rpc = it.next(),
            "--chain-id" => {
                chain_id = it.next().ok_or("missing --chain-id")?.parse().map_err(|_| "bad --chain-id".to_string())?;
            }
            other => return Err(format!("unknown arg {other}")),
        }
    }
    env::set_var("ACE_CHAIN_ID", chain_id.to_string());
    let broadcast = broadcast.ok_or("--broadcast is required")?;
    let rpc = rpc.ok_or("--rpc is required")?;
    let (id_com, sender, _) = identity()?;
    let file = std::fs::read_to_string(&broadcast).map_err(|e| format!("read {broadcast}: {e}"))?;
    let json: serde_json::Value = serde_json::from_str(&file).map_err(|e| format!("broadcast json: {e}"))?;
    let txs = json.get("transactions").and_then(|v| v.as_array()).ok_or("broadcast has no transactions")?;
    eprintln!("signing {} transactions as 0x{}", txs.len(), hex::encode(sender));
    for (i, tx) in txs.iter().enumerate() {
        let raw = tx.get("transaction").ok_or("transaction missing")?;
        let input = hex_bytes(raw.get("input").and_then(|v| v.as_str()).unwrap_or("0x"))?;
        let to = raw.get("to").and_then(|v| v.as_str()).filter(|s| !s.is_empty());
        let gas = hex_u64(raw.get("gas").and_then(|v| v.as_str()).unwrap_or("0x0"))?;
        let gas = gas.saturating_mul(12) / 10;
        let gas = gas.clamp(3_000_000, 29_000_000);
        let payload = match to {
            Some(addr) => evm_call(&parse_addr(addr)?, 0, gas, &input),
            None => evm_create(0, gas, &input),
        };
        let slot = block_number(&rpc)?;
        let wire = ace_build_auth_credential_v2_ml_dsa_44_wallet(
            env::var("ACEGF_MNEMONIC").map_err(|_| "ACEGF_MNEMONIC is not set".to_string())?.trim(),
            &env::var("ACEGF_PASSPHRASE").unwrap_or_default(),
            &payload,
            &id_com,
            chain_id,
            slot,
            &[0u8; 16],
        )
        .map_err(|e| format!("ACE-GF sign failed: {e:?}"))?;
        let attestation = Attestation::from_bytes(&wire).map_err(|e| e.to_string())?;
        let signed = Transaction::new(payload, attestation);
        let hash = rpc_call(
            &rpc,
            "ace_sendTransaction",
            serde_json::json!([hex::encode(signed.to_bytes())]),
        )?;
        let hash = hash.as_str().ok_or("ace_sendTransaction did not return a hash")?.trim_start_matches("0x").to_string();
        eprintln!("tx {i} submitted {hash}");
        wait_receipt(&rpc, &hash)?;
    }
    eprintln!("all transactions included");
    Ok(())
}

/// Sign one native system payload (hex file) as this identity and submit it.
fn native(args: impl Iterator<Item = String>) -> Result<(), String> {
    let mut payload_file = None;
    let mut rpc = None;
    let mut chain_id = 122766u32;
    let mut it = args;
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--payload-file" => payload_file = it.next(),
            "--rpc" => rpc = it.next(),
            "--chain-id" => {
                chain_id = it.next().ok_or("missing --chain-id")?.parse().map_err(|_| "bad --chain-id".to_string())?;
            }
            other => return Err(format!("unknown arg {other}")),
        }
    }
    env::set_var("ACE_CHAIN_ID", chain_id.to_string());
    let payload_file = payload_file.ok_or("--payload-file is required")?;
    let rpc = rpc.ok_or("--rpc is required")?;
    let (id_com, _, _) = identity()?;
    let payload = hex_bytes(std::fs::read_to_string(&payload_file).map_err(|e| format!("read {payload_file}: {e}"))?.trim())?;
    let slot = block_number(&rpc)?;
    let wire = ace_build_auth_credential_v2_ml_dsa_44_wallet(
        env::var("ACEGF_MNEMONIC").map_err(|_| "ACEGF_MNEMONIC is not set".to_string())?.trim(),
        &env::var("ACEGF_PASSPHRASE").unwrap_or_default(),
        &payload,
        &id_com,
        chain_id,
        slot,
        &[0u8; 16],
    )
    .map_err(|e| format!("ACE-GF sign failed: {e:?}"))?;
    let attestation = Attestation::from_bytes(&wire).map_err(|e| e.to_string())?;
    let signed = Transaction::new(payload, attestation);
    let hash = rpc_call(&rpc, "ace_sendTransaction", serde_json::json!([hex::encode(signed.to_bytes())]))?;
    let hash = hash.as_str().ok_or("ace_sendTransaction did not return a hash")?.trim_start_matches("0x").to_string();
    eprintln!("native tx submitted {hash}");
    wait_receipt(&rpc, &hash)?;
    eprintln!("native tx included");
    Ok(())
}

fn evm_call(to: &[u8; 20], value: u64, gas_limit: u64, data: &[u8]) -> Vec<u8> {
    let mut payload = Vec::with_capacity(1 + 20 + 8 + 8 + data.len());
    payload.push(0x10);
    payload.extend_from_slice(to);
    payload.extend_from_slice(&value.to_le_bytes());
    payload.extend_from_slice(&gas_limit.to_le_bytes());
    payload.extend_from_slice(data);
    payload
}

fn evm_create(value: u64, gas_limit: u64, init_code: &[u8]) -> Vec<u8> {
    let mut payload = Vec::with_capacity(1 + 8 + 8 + init_code.len());
    payload.push(0x11);
    payload.extend_from_slice(&value.to_le_bytes());
    payload.extend_from_slice(&gas_limit.to_le_bytes());
    payload.extend_from_slice(init_code);
    payload
}

fn parse_addr(s: &str) -> Result<[u8; 20], String> {
    let bytes = hex_bytes(s)?;
    bytes.try_into().map_err(|_| format!("bad address {s}"))
}
