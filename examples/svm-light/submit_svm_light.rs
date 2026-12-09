//! Sign + submit solana-light deploy/invoke payloads to an ACE RPC.
//!
//! Happy path (local faucet / genesis node):
//!
//! 1. Sign with a **pre-funded** wallet (default: local genesis founder,
//!    seed = `SHA256("ACE-DEVNET-AUTH-SIGN" || id_com)`, algorithm ML-DSA-44)
//! 2. Deploy SBPF text (`0x25`) via `ace_submitSignedPayload`
//! 3. CreateAccount + Allocate + Assign counter account
//! 4. Invoke with meta-flags (`0x20`) — clock-aware counter
//!
//! Public testnet has no open faucet for new identities (first-key install is
//! ZK-ACE). Pass a funded `--idcom` + `--auth-seed` (+ `--algo`) instead.
//!
//! ```bash
//! # Local 1-node (deploy/local/start-devnet.sh --nodes=1)
//! cargo run -p ace-svm-light-examples --bin submit_svm_light -- \
//!   --rpc http://127.0.0.1:18545 --chain-id 122766
//!
//! # Already-funded wallet (testnet or local)
//! cargo run -p ace-svm-light-examples --bin submit_svm_light -- \
//!   --rpc https://testnet.acechain.io/rpc --chain-id 122766 \
//!   --idcom <32-byte-hex-or-acet1> --auth-seed <32-byte-hex> --algo ed25519
//! ```

use ace_model::account::AccountId;
use ace_n_vm::svm::account_layout::{first_account_data_offset, SvmAccountMeta};
use ace_n_vm::svm::bpf::{
    assemble_text_program, build_deploy_payload, derive_deploy_program_id, PROGRAM_KIND_TEXT,
    SYSCALL_SOL_GET_CLOCK_SYSVAR, SYSCALL_SOL_LOG_64,
};
use ace_n_vm::svm::engine::encode_invoke_payload;
use ace_n_vm::svm::programs::{
    system_allocate_payload, system_assign_payload, SYSTEM_PROGRAM_ID,
};
use ace_runtime::crypto::attestation::{
    auth_public_key_from_ml_dsa_44_seed, auth_public_key_from_seed, make_credential_for_algorithm,
};
use ace_runtime::crypto::{decode_native_address_any, parse_account_id_loose, SignatureAlgorithm};
use ace_runtime::types::attestation::Domain;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::time::{sleep, Duration, Instant};

type DynError = Box<dyn std::error::Error + Send + Sync>;

/// Local genesis founder (`deploy/local/genesis.devnet-*.json`).
const GENESIS_FOUNDER_BECH32: &str =
    "acet1qpfsawxhgqrtl2n3xysqgst49vqu503n65xvys9zsq09cl0qvh3tyz0ete8";

struct Config {
    rpc: String,
    chain_id: u32,
    idcom: [u8; 32],
    auth_seed: [u8; 32],
    algo: SignatureAlgorithm,
    faucet_token: Option<String>,
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(bytes);
    h.finalize().into()
}

fn derive_devnet_auth_signing_seed(id_com: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"ACE-DEVNET-AUTH-SIGN");
    h.update(id_com);
    h.finalize().into()
}

fn auth_pubkey_hex(seed: &[u8; 32], algo: SignatureAlgorithm) -> Result<String, DynError> {
    let pk = match algo {
        SignatureAlgorithm::Ed25519 => auth_public_key_from_seed(seed),
        SignatureAlgorithm::MlDsa44 => auth_public_key_from_ml_dsa_44_seed(seed),
        other => return Err(format!("unsupported algo for submit demo: {other:?}").into()),
    };
    Ok(hex::encode(&pk.bytes))
}

#[tokio::main]
async fn main() -> Result<(), DynError> {
    let cfg = parse_args()?;
    let http = reqwest::Client::new();

    let idcom_hex = hex::encode(cfg.idcom);
    let pubkey_hex = auth_pubkey_hex(&cfg.auth_seed, cfg.algo)?;

    println!("submitter idcom = {idcom_hex}");
    println!("auth algo       = {:?}", cfg.algo);
    println!("auth pubkey     = {}…", &pubkey_hex[..pubkey_hex.len().min(16)]);
    println!("rpc             = {}", cfg.rpc);

    let account = rpc(&http, &cfg.rpc, "ace_getAccount", json!([&idcom_hex])).await;
    match &account {
        Ok(a) if !a.is_null() => {
            let bal = a["balance"].as_u64().unwrap_or(0);
            println!("account balance = {bal}");
            let keys = a["auth_pubkeys_hex"]
                .as_array()
                .cloned()
                .unwrap_or_default();
            let on_chain_match = keys.iter().any(|k| k.as_str() == Some(pubkey_hex.as_str()));
            if a["has_auth_pubkey"].as_bool() == Some(true) && !on_chain_match {
                return Err(format!(
                    "auth pubkey mismatch: on-chain prefixes={:?} derived={}…",
                    keys.iter()
                        .filter_map(|k| k.as_str())
                        .map(|s| &s[..s.len().min(16)])
                        .collect::<Vec<_>>(),
                    &pubkey_hex[..pubkey_hex.len().min(16)]
                )
                .into());
            }
        }
        _ => {
            if let Some(token) = &cfg.faucet_token {
                match rpc(
                    &http,
                    &cfg.rpc,
                    "ace_faucet",
                    json!([
                        idcom_hex,
                        1_000_000_000u64,
                        Value::Null,
                        token,
                        "id_com"
                    ]),
                )
                .await
                {
                    Ok(v) => {
                        println!("faucet: {v}");
                        let _ = wait_for_account(&http, &cfg.rpc, &idcom_hex).await;
                    }
                    Err(e) => {
                        return Err(format!(
                            "account missing and faucet failed ({e}). \
                             Use a funded --idcom/--auth-seed, or local genesis founder default."
                        )
                        .into());
                    }
                }
            } else {
                return Err(
                    "account not found. Local: start-devnet.sh (genesis founder default). \
                     Testnet: pass funded --idcom + --auth-seed (portal faucet for new wallets)."
                        .into(),
                );
            }
        }
    }

    let data_off = first_account_data_offset();
    // Clock → MM_HEAP_START (mov64+hor64; SBPF V3 disables lddw).
    let src = format!(
        "
        mov64 r6, r1
        mov64 r1, 0
        hor64 r1, 3
        syscall {clock}
        ldxdw r8, [r1+0]
        jeq r8, 0, bad
        ldxdw r7, [r6+{data_off}]
        add64 r7, 1
        stxdw [r6+{data_off}], r7
        mov64 r1, r7
        mov64 r2, r8
        mov64 r3, 0
        mov64 r4, 0
        mov64 r5, 0
        syscall {log64}
        mov64 r0, r7
        exit
bad:
        mov64 r0, 0xDEAD
        exit
        ",
        clock = SYSCALL_SOL_GET_CLOCK_SYSVAR,
        data_off = data_off,
        log64 = SYSCALL_SOL_LOG_64,
    );
    let code = assemble_text_program(&src)?;
    let deployer = AccountId::from_bytes(cfg.idcom);
    let program_id = derive_deploy_program_id(&deployer, PROGRAM_KIND_TEXT, &code);
    let deploy_payload = build_deploy_payload(&program_id, PROGRAM_KIND_TEXT, &code);
    let tx = submit_signed(
        &http,
        &cfg,
        &idcom_hex,
        &pubkey_hex,
        &hex::encode(deploy_payload),
    )
    .await?;
    println!("deploy program={} tx={tx}", hex::encode(program_id));
    wait_for_receipt_success(&http, &cfg.rpc, &tx, "Deploy").await?;

    let counter = sha256(&[b"ace-svm-light-counter-acct:", cfg.idcom.as_slice()].concat());
    let mut create = vec![0x20];
    create.extend_from_slice(&SYSTEM_PROGRAM_ID);
    create.push(1);
    create.extend_from_slice(&counter);
    create.push(0x01);
    let tx = submit_signed(
        &http,
        &cfg,
        &idcom_hex,
        &pubkey_hex,
        &hex::encode(create),
    )
    .await?;
    println!("CreateAccount counter tx={tx}");
    let _ = wait_for_receipt_success(&http, &cfg.rpc, &tx, "CreateAccount").await;

    let tx = submit_signed(
        &http,
        &cfg,
        &idcom_hex,
        &pubkey_hex,
        &hex::encode(system_allocate_payload(&counter, 8)),
    )
    .await?;
    println!("Allocate tx={tx}");
    wait_for_receipt_success(&http, &cfg.rpc, &tx, "Allocate").await?;

    let tx = submit_signed(
        &http,
        &cfg,
        &idcom_hex,
        &pubkey_hex,
        &hex::encode(system_assign_payload(&counter, &program_id)),
    )
    .await?;
    println!("Assign tx={tx}");
    wait_for_receipt_success(&http, &cfg.rpc, &tx, "Assign").await?;

    let metas = [SvmAccountMeta::new(counter, false, true)];
    let invoke = encode_invoke_payload(&program_id, &metas, &[], true)?;
    let tx = submit_signed(
        &http,
        &cfg,
        &idcom_hex,
        &pubkey_hex,
        &hex::encode(invoke),
    )
    .await?;
    println!("Invoke #1 tx={tx}");
    wait_for_receipt_success(&http, &cfg.rpc, &tx, "Invoke").await?;

    println!("\nOK — solana-light deploy+invoke submitted with wallet attestation");
    Ok(())
}

async fn submit_signed(
    http: &reqwest::Client,
    cfg: &Config,
    idcom_hex: &str,
    pubkey_hex: &str,
    payload_hex: &str,
) -> Result<String, DynError> {
    let status = rpc(http, &cfg.rpc, "ace_getNetworkStatus", json!([])).await?;
    let slot = status["latest_block_slot"]
        .as_u64()
        .or_else(|| status["current_slot"].as_u64())
        .unwrap_or(0) as u32;
    let payload = hex::decode(payload_hex)?;
    let obj_hash = sha256(&payload);
    let credential = make_credential_for_algorithm(
        &cfg.auth_seed,
        &obj_hash,
        &cfg.idcom,
        &Domain::new(cfg.chain_id, slot),
        &[0u8; 16],
        cfg.algo,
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
    if tx_hash.is_empty() {
        return Err(format!("{label}: empty tx hash").into());
    }
    let deadline = Instant::now() + Duration::from_secs(90);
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
    Err(format!("timed out waiting for {label}: {tx_hash}").into())
}

async fn wait_for_account(
    http: &reqwest::Client,
    rpc_url: &str,
    idcom_hex: &str,
) -> Result<Value, DynError> {
    let deadline = Instant::now() + Duration::from_secs(30);
    while Instant::now() < deadline {
        match rpc(http, rpc_url, "ace_getAccount", json!([idcom_hex])).await {
            Ok(account) if !account.is_null() => return Ok(account),
            _ => sleep(Duration::from_millis(400)).await,
        }
    }
    Err("timed out waiting for account".into())
}

fn parse_args() -> Result<Config, DynError> {
    let mut rpc = "http://127.0.0.1:18545".to_string();
    let mut chain_id = 122_766u32;
    let mut idcom_arg: Option<String> = None;
    let mut auth_seed_arg: Option<String> = None;
    let mut algo = SignatureAlgorithm::MlDsa44;
    let mut faucet_token = std::env::var("ACE_FAUCET_TOKEN").ok().filter(|s| !s.is_empty());
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--rpc" => rpc = args.next().ok_or("missing --rpc")?,
            "--chain-id" => {
                chain_id = args.next().ok_or("missing --chain-id")?.parse()?;
            }
            "--idcom" => idcom_arg = Some(args.next().ok_or("missing --idcom")?),
            "--auth-seed" => auth_seed_arg = Some(args.next().ok_or("missing --auth-seed")?),
            "--algo" => {
                let v = args.next().ok_or("missing --algo")?;
                algo = match v.to_ascii_lowercase().as_str() {
                    "ed25519" | "ed" => SignatureAlgorithm::Ed25519,
                    "ml-dsa-44" | "mldsa44" | "mldsa" | "pq" => SignatureAlgorithm::MlDsa44,
                    other => return Err(format!("unknown --algo {other}").into()),
                };
            }
            "--faucet-token" => {
                faucet_token = Some(args.next().ok_or("missing --faucet-token")?);
            }
            other => return Err(format!("unknown arg {other}").into()),
        }
    }

    let (idcom, auth_seed, algo) = match (idcom_arg, auth_seed_arg) {
        (Some(id), Some(seed)) => {
            let idcom = parse_account_id_loose(&id).map_err(|e| format!("idcom: {e}"))?;
            let seed_bytes = hex::decode(seed.trim_start_matches("0x"))?;
            let auth_seed: [u8; 32] = seed_bytes
                .as_slice()
                .try_into()
                .map_err(|_| "auth-seed must be 32 bytes")?;
            (idcom, auth_seed, algo)
        }
        (None, None) => {
            let (idcom, _) = decode_native_address_any(GENESIS_FOUNDER_BECH32)
                .map_err(|e| format!("genesis founder id_com: {e}"))?;
            let auth_seed = derive_devnet_auth_signing_seed(&idcom);
            (idcom, auth_seed, SignatureAlgorithm::MlDsa44)
        }
        _ => {
            return Err("--idcom and --auth-seed must be provided together".into());
        }
    };

    Ok(Config {
        rpc,
        chain_id,
        idcom,
        auth_seed,
        algo,
        faucet_token,
    })
}
