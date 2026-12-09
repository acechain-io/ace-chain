//! End-to-end example: issue a fungible token on ACE Chain and mint supply.
//!
//! This drives the real public RPC surface — no internal access:
//!
//!   1. derive a deterministic devnet identity (Ed25519 auth key);
//!   2. fund/create the account via `ace_faucet`;
//!   3. `ace_buildTokenCreate`  → sign → `ace_submitSignedPayload`  (CreateMint);
//!   4. `ace_buildTokenSetMetadata` → sign → `ace_submitSignedPayload` (SetMetadata);
//!   5. `ace_buildTokenMint`    → sign → `ace_submitSignedPayload`  (MintToOwner).
//!
//! The token is a native ACE mint (SPL-style instruction set) living in the
//! shared state tree, so the same balance is simultaneously visible to the SVM
//! and — via its auto-registered synthetic ERC-20 address — to EVM contracts.
//! See `examples/smart-contracts/` for the EVM side.
//!
//! Run against a local devnet node:
//!
//! ```bash
//! cargo run -p ace-token-examples --bin mint_token -- \
//!   --rpc http://127.0.0.1:18545 --chain-id 122766 \
//!   --symbol DEMO --name "Demo Token" --uri ipfs://demo --decimals 6 --amount 1000000
//! ```
//!
//! Note: `ace_faucet` only exists on nodes built with the `faucet` feature
//! and requires `ACE_FAUCET_TOKEN`. Prefer the portal `/api/faucet` path.
//! The `--chain-id` must match the target node's genesis chain id.

use ace_runtime::crypto::attestation::{auth_public_key_from_seed, make_credential_for_algorithm};
use ace_runtime::crypto::{idcom_xid, SignatureAlgorithm};
use ace_runtime::types::attestation::Domain;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::time::{sleep, Duration, Instant};

type DynError = Box<dyn std::error::Error + Send + Sync>;

struct Config {
    rpc: String,
    chain_id: u32,
    symbol: String,
    name: String,
    uri: String,
    decimals: u8,
    amount: u64,
    metadata_only: bool,
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(bytes);
    h.finalize().into()
}

#[tokio::main]
async fn main() -> Result<(), DynError> {
    let cfg = parse_args()?;
    let http = reqwest::Client::new();

    // 1. Deterministic devnet identity. The xid seeds the account id; the auth
    //    seed deterministically derives the Ed25519 key that authorizes txs.
    let xid = sha256(format!("ace-token-example:{}", cfg.symbol).as_bytes());
    let idcom = idcom_xid(&xid);
    let auth_seed = sha256(b"ace-token-example:auth-seed:v1");
    let auth_pubkey = auth_public_key_from_seed(&auth_seed);
    let idcom_hex = hex::encode(idcom);
    let pubkey_hex = hex::encode(&auth_pubkey.bytes);
    // CreateMint binds the id to the issuer: SHA256("ace-user-mint:v1" || issuer || seed).
    let mint_seed = sha256(format!("ace-token-mint:{}", cfg.symbol).as_bytes());
    let mint_id = sha256(&[b"ace-user-mint:v1".as_slice(), &idcom, &mint_seed].concat());
    let mint_id_hex = hex::encode(mint_id);

    println!("issuer idcom = {idcom_hex}");

    if cfg.metadata_only {
        let built = rpc(
            &http,
            &cfg.rpc,
            "ace_buildTokenSetMetadata",
            json!([mint_id_hex, idcom_hex, &cfg.symbol, &cfg.name, &cfg.uri]),
        )
        .await?;
        let metadata_payload = built["payload_hex"].as_str().ok_or("missing payload_hex")?;
        let tx_hash = submit_signed(
            &http,
            &cfg,
            &idcom,
            &idcom_hex,
            &auth_seed,
            &pubkey_hex,
            metadata_payload,
        )
        .await?;
        println!(
            "SetMetadata '{}' / '{}' submitted: tx={}",
            cfg.symbol, cfg.name, tx_hash
        );
        wait_for_receipt_success(&http, &cfg.rpc, &tx_hash, "SetMetadata").await?;

        let token = rpc(&http, &cfg.rpc, "ace_getTokenMint", json!([mint_id_hex])).await?;
        println!("Token metadata: {}", serde_json::to_string_pretty(&token)?);
        return Ok(());
    }

    // 2. Fund the issuer's Poseidon `id_com` through the operator faucet.
    //    First-key install is a ZK-ACE `SetAuthPubkey` (`ace_submitZkTransfer`),
    //    not a self-signed payload key. This script still submits a credential
    //    SetAuthPubkey for already-keyed local accounts; a fresh identity must
    //    use the ZK path.
    let faucet = rpc(
        &http,
        &cfg.rpc,
        "ace_faucet",
        json!([
            idcom_hex,
            1_000_000u64,
            serde_json::Value::Null,
            serde_json::Value::Null,
            "id_com"
        ]),
    )
    .await?;
    let faucet_tx = faucet["tx_hash"].as_str().ok_or("missing faucet tx_hash")?;
    wait_for_receipt_success(&http, &cfg.rpc, faucet_tx, "faucet").await?;
    let account = wait_for_account(&http, &cfg.rpc, &idcom_hex, "issuer funded").await?;
    println!("faucet credited issuer account");

    // Faucet transfers auto-create the receiver with no auth key. A new
    // identity installs the first key with ZK-ACE. If this account already
    // has a key (re-run), credential rotation below still works.
    let set_auth_payload =
        build_set_auth_pubkey_payload(account["nonce"].as_u64().unwrap_or(0), &auth_pubkey.bytes);
    let set_auth_payload_hex = hex::encode(set_auth_payload);
    let tx_hash = submit_signed(
        &http,
        &cfg,
        &idcom,
        &idcom_hex,
        &auth_seed,
        &pubkey_hex,
        &set_auth_payload_hex,
    )
    .await?;
    wait_for_receipt_success(&http, &cfg.rpc, &tx_hash, "SetAuthPubkey").await?;
    println!("issuer auth key registered: tx={tx_hash}");

    // The deterministic mint id is the on-chain identifier of the new token.
    // 3. CreateMint: caller (issuer) becomes the mint authority.
    let built = rpc(
        &http,
        &cfg.rpc,
        "ace_buildTokenCreate",
        json!([hex::encode(mint_seed), cfg.decimals, idcom_hex]),
    )
    .await?;
    let create_payload = built["payload_hex"].as_str().ok_or("missing payload_hex")?;
    let tx_hash = submit_signed(
        &http,
        &cfg,
        &idcom,
        &idcom_hex,
        &auth_seed,
        &pubkey_hex,
        create_payload,
    )
    .await?;
    println!(
        "CreateMint  '{}' (decimals={}) submitted: mint={} tx={}",
        cfg.symbol, cfg.decimals, mint_id_hex, tx_hash
    );
    wait_for_receipt_success(&http, &cfg.rpc, &tx_hash, "CreateMint").await?;

    // 4. SetMetadata: attach chain-readable token identity. This makes
    //    scanner mint_id lookup and EVM name()/symbol() work. It cannot mark
    //    the token verified; verification is reserved for registry/governance.
    let built = rpc(
        &http,
        &cfg.rpc,
        "ace_buildTokenSetMetadata",
        json!([mint_id_hex, idcom_hex, &cfg.symbol, &cfg.name, &cfg.uri]),
    )
    .await?;
    let metadata_payload = built["payload_hex"].as_str().ok_or("missing payload_hex")?;
    let tx_hash = submit_signed(
        &http,
        &cfg,
        &idcom,
        &idcom_hex,
        &auth_seed,
        &pubkey_hex,
        metadata_payload,
    )
    .await?;
    println!(
        "SetMetadata '{}' / '{}' submitted: tx={}",
        cfg.symbol, cfg.name, tx_hash
    );
    wait_for_receipt_success(&http, &cfg.rpc, &tx_hash, "SetMetadata").await?;

    // 5. MintToOwner: credit `amount` units to the issuer itself.
    let built = rpc(
        &http,
        &cfg.rpc,
        "ace_buildTokenMint",
        json!([mint_id_hex, idcom_hex, cfg.amount]),
    )
    .await?;
    let mint_payload = built["payload_hex"].as_str().ok_or("missing payload_hex")?;
    let tx_hash = submit_signed(
        &http,
        &cfg,
        &idcom,
        &idcom_hex,
        &auth_seed,
        &pubkey_hex,
        mint_payload,
    )
    .await?;
    println!(
        "MintToOwner {} {} -> issuer submitted: tx={}",
        cfg.amount, cfg.symbol, tx_hash
    );
    wait_for_receipt_success(&http, &cfg.rpc, &tx_hash, "MintToOwner").await?;

    let token = rpc(&http, &cfg.rpc, "ace_getTokenMint", json!([mint_id_hex])).await?;
    println!("Token metadata: {}", serde_json::to_string_pretty(&token)?);

    println!("\nDone. The token is now also reachable as an ERC-20 from EVM contracts;");
    println!("see examples/smart-contracts/ for the EVM-side view.");
    Ok(())
}

fn build_set_auth_pubkey_payload(nonce: u64, pubkey: &[u8]) -> Vec<u8> {
    let mut payload = Vec::with_capacity(1 + 8 + pubkey.len());
    payload.push(0x03);
    payload.extend_from_slice(&nonce.to_le_bytes());
    payload.extend_from_slice(pubkey);
    payload
}

/// Build the attestation, sign the payload, and submit via `ace_submitSignedPayload`.
/// Returns the RPC result (transaction hash hex).
async fn submit_signed(
    http: &reqwest::Client,
    cfg: &Config,
    idcom: &[u8; 32],
    idcom_hex: &str,
    auth_seed: &[u8; 32],
    pubkey_hex: &str,
    payload_hex: &str,
) -> Result<String, DynError> {
    // The node validates `domain.slot` against committed height; use the
    // latest committed block slot.
    let status = rpc(http, &cfg.rpc, "ace_getNetworkStatus", json!([])).await?;
    let slot = status["latest_block_slot"].as_u64().unwrap_or(0) as u32;

    let payload = hex::decode(payload_hex)?;
    let obj_hash = sha256(&payload);
    let credential = make_credential_for_algorithm(
        auth_seed,
        &obj_hash,
        idcom,
        &Domain::new(cfg.chain_id, slot),
        &[0u8; 16],
        SignatureAlgorithm::Ed25519,
    )
    .map_err(|e| -> DynError { e.into() })?;

    let result = rpc(
        http,
        &cfg.rpc,
        "ace_submitSignedPayload",
        json!([
            idcom_hex,
            payload_hex,
            hex::encode(credential.bytes),
            pubkey_hex,
            cfg.chain_id,
            slot,
            Value::Null,
        ]),
    )
    .await?;
    Ok(result.as_str().unwrap_or_default().to_string())
}

/// Minimal JSON-RPC caller. Returns the `result` field or surfaces `error`.
async fn rpc(
    http: &reqwest::Client,
    url: &str,
    method: &str,
    params: Value,
) -> Result<Value, DynError> {
    let body = json!({ "jsonrpc": "2.0", "method": method, "params": params, "id": 1 });
    let resp: Value = http.post(url).json(&body).send().await?.json().await?;
    if let Some(err) = resp.get("error").filter(|e| !e.is_null()) {
        return Err(format!("{method} failed: {err}").into());
    }
    Ok(resp.get("result").cloned().unwrap_or(Value::Null))
}

async fn wait_for_receipt_success(
    http: &reqwest::Client,
    rpc_url: &str,
    tx_hash: &str,
    label: &str,
) -> Result<(), DynError> {
    let deadline = Instant::now() + Duration::from_secs(60);
    while Instant::now() < deadline {
        let receipt = rpc(http, rpc_url, "ace_getTransactionReceipt", json!([tx_hash])).await?;
        if !receipt.is_null() {
            if receipt["status"].as_bool() == Some(true) {
                return Ok(());
            }
            return Err(format!("{label} failed on chain: {receipt}").into());
        }
        sleep(Duration::from_millis(500)).await;
    }
    Err(format!("timed out waiting for {label} receipt: {tx_hash}").into())
}

async fn wait_for_account(
    http: &reqwest::Client,
    rpc_url: &str,
    idcom_hex: &str,
    label: &str,
) -> Result<Value, DynError> {
    let deadline = Instant::now() + Duration::from_secs(60);
    while Instant::now() < deadline {
        match rpc(http, rpc_url, "ace_getAccount", json!([idcom_hex])).await {
            Ok(account) if !account.is_null() => return Ok(account),
            Ok(_) => {}
            Err(e) if e.to_string().contains("not found") => {}
            Err(e) if e.to_string().contains("Account not found") => {}
            Err(e) => return Err(e),
        }
        sleep(Duration::from_millis(500)).await;
    }
    Err(format!("timed out waiting for account: {label}").into())
}

fn parse_args() -> Result<Config, DynError> {
    let mut cfg = Config {
        rpc: "http://127.0.0.1:18545".to_string(),
        chain_id: 122_766,
        symbol: "DEMO".to_string(),
        name: "Demo Token".to_string(),
        uri: "".to_string(),
        decimals: 6,
        amount: 1_000_000,
        metadata_only: false,
    };
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        let mut next = || args.next().ok_or(format!("missing value for {arg}"));
        match arg.as_str() {
            "--rpc" => cfg.rpc = next()?,
            "--chain-id" => cfg.chain_id = next()?.parse()?,
            "--symbol" => cfg.symbol = next()?,
            "--name" => cfg.name = next()?,
            "--uri" => cfg.uri = next()?,
            "--decimals" => cfg.decimals = next()?.parse()?,
            "--amount" => cfg.amount = next()?.parse()?,
            "--metadata-only" => cfg.metadata_only = true,
            "--help" | "-h" => {
                println!(
                    "Usage: mint_token [--rpc URL] [--chain-id N] \
                     [--symbol S] [--name NAME] [--uri URI] [--decimals D] [--amount A] \
                     [--metadata-only]"
                );
                std::process::exit(0);
            }
            other => return Err(format!("unknown argument: {other}").into()),
        }
    }
    Ok(cfg)
}
