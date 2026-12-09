/// Prepare sender accounts for PQC (ML-DSA-44) load testing.
///
/// Identical to `prepare_tx_load_accounts` but every sender uses ML-DSA-44
/// for auth keys and transaction signatures — exercising the full post-quantum
/// attestation path end-to-end.
use std::fs;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

use ace_engine::executor::TransactionOp;
use ace_mempool::pool::MempoolConfig;
use ace_model::account::AccountId;
use ace_runtime::crypto::attestation::{
    auth_public_key_from_ml_dsa_44_seed, auth_public_key_from_seed, make_credential_for_algorithm,
};
use ace_runtime::crypto::{idcom_xid, SignatureAlgorithm, TaggedPubkey};
use ace_runtime::types::attestation::Domain;
use reqwest::blocking::Client;
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};

type DynError = Box<dyn std::error::Error + Send + Sync>;

const DEFAULT_CHAIN_ID: u32 = 122_766;
const DEFAULT_SENDER_COUNT: usize = 1_024;
const DEFAULT_FUND_AMOUNT: u64 = 10_000_000_000;
const DEFAULT_PREP_WAIT: Duration = Duration::from_secs(600);
const POLL_INTERVAL: Duration = Duration::from_millis(500);
const PROGRESS_LOG_INTERVAL: Duration = Duration::from_secs(5);
const DEFAULT_FUNDING_WINDOW_CAP: usize = 8;

#[derive(Debug, Clone)]
struct Config {
    rpc_url: String,
    /// Additional RPC URLs to fan-out write operations to.
    /// Ensures all nodes have the full ML-DSA-44 credential so compact-block
    /// reconstruction succeeds regardless of which node is the proposer.
    fanout_rpc_urls: Vec<String>,
    chain_id: u32,
    sender_count: usize,
    fund_amount: u64,
    prep_wait: Duration,
    funding_window_cap: usize,
    output: PathBuf,
    algo: SignatureAlgorithm,
    /// Skip Phase 0 (faucet key) and Phase 1 (Transfer funding).
    /// Assumes accounts are pre-seeded in genesis.  Used by the portal for
    /// local devnet runs so no "create user" transactions are emitted.
    preseeded: bool,
    /// Offline-only: inject load-test accounts into the given genesis.json
    /// and exit without connecting to the chain.  Called by start-devnet.sh
    /// --clean before nodes start so accounts exist from genesis block 0.
    inject_genesis: Option<PathBuf>,
    /// Offline-only: write the deterministic senders catalog and exit (no RPC,
    /// no genesis mutation). Portal/deploy use this so load tests never re-prepare.
    catalog_only: bool,
    /// Skip the probe phase (Phase 3) and write senders.json immediately after Phase 2b.
    /// Useful for debugging when probe transactions are hanging.
    skip_probe: bool,
}

#[derive(Debug, Clone)]
struct SenderMaterial {
    index: usize,
    xid: [u8; 32],
    idcom: [u8; 32],
    auth_seed: [u8; 32],
    /// ML-DSA-44 public key (1312 bytes).
    auth_pubkey: Vec<u8>,
}

#[derive(Debug, Serialize, Deserialize)]
struct SenderRecord {
    index: usize,
    xid_hex: String,
    idcom_hex: String,
    auth_seed_hex: String,
    /// Ed25519 auth public key (32 bytes / 64 hex chars).
    ed25519_pubkey_hex: String,
    /// ML-DSA-44 auth public key (1312 bytes / 2624 hex chars).
    pqc_pubkey_hex: String,
    /// Always "both" — accounts carry Ed25519 + ML-DSA-44 auth keys on-chain.
    algorithm: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct SenderCatalog {
    chain_id: u32,
    algorithm: String,
    senders: Vec<SenderRecord>,
}

#[derive(Debug, Deserialize)]
struct RpcEnvelope<T> {
    result: Option<T>,
    error: Option<RpcErrorObject>,
}

#[derive(Debug, Deserialize)]
struct RpcErrorObject {
    code: i64,
    message: String,
}

#[derive(Debug, Deserialize)]
struct RpcAccount {
    #[serde(deserialize_with = "ace_rpc::types::deserialize_u64_dec_or_number")]
    balance: u64,
    nonce: u64,
    #[serde(default)]
    auth_algorithms: Vec<String>,
}

impl RpcAccount {
    fn has_algorithm(&self, algo: SignatureAlgorithm) -> bool {
        let needle = match algo {
            SignatureAlgorithm::Ed25519 => "ed25519",
            SignatureAlgorithm::MlDsa44 => "ml-dsa-44",
            SignatureAlgorithm::Secp256k1 => "secp256k1",
            _ => return false,
        };
        self.auth_algorithms.iter().any(|a| a == needle)
    }
}

#[derive(Debug, Deserialize)]
struct RpcNetworkStatus {
    current_slot: u64,
    latest_block_slot: u64,
}

#[derive(Debug, Deserialize)]
struct RpcTransactionReceipt {
    block_slot: u64,
    status: bool,
    error: Option<String>,
}

struct RpcClient {
    url: String,
    http: Client,
    next_id: u64,
    /// Additional (url, client) pairs for write fan-out.
    fanout: Vec<(String, Client)>,
}

impl RpcClient {
    fn new(url: String) -> Result<Self, DynError> {
        Self::new_with_fanout(url, &[])
    }

    fn new_with_fanout(url: String, fanout_urls: &[String]) -> Result<Self, DynError> {
        let http = Client::builder().timeout(Duration::from_secs(10)).build()?;
        let fanout = fanout_urls
            .iter()
            .map(|u| {
                let c = Client::builder()
                    .timeout(Duration::from_secs(5))
                    .build()
                    .unwrap();
                (u.clone(), c)
            })
            .collect();
        Ok(Self {
            url,
            http,
            next_id: 1,
            fanout,
        })
    }

    fn post_rpc(&mut self, method: &str, params: serde_json::Value) -> Result<String, DynError> {
        let mut delay = Duration::from_millis(50);
        let mut last_err = String::new();
        for attempt in 0..12 {
            let id = self.next_id;
            self.next_id += 1;
            let response = self
                .http
                .post(&self.url)
                .json(&json!({
                    "jsonrpc": "2.0",
                    "method": method,
                    "params": params,
                    "id": id,
                }))
                .send()?;
            let status = response.status();
            let body = response.text()?;
            if status.as_u16() == 429 || status.as_u16() == 503 {
                last_err = format!("rpc {method} failed with HTTP {status}: {body}");
                if attempt + 1 < 12 {
                    thread::sleep(delay);
                    delay = (delay * 2).min(Duration::from_secs(2));
                    continue;
                }
                return Err(last_err.into());
            }
            if !status.is_success() {
                return Err(format!("rpc {method} failed with HTTP {status}: {body}").into());
            }
            return Ok(body);
        }
        Err(last_err.into())
    }

    fn call<T: DeserializeOwned>(
        &mut self,
        method: &str,
        params: serde_json::Value,
    ) -> Result<T, DynError> {
        let body = self.post_rpc(method, params)?;
        let envelope: RpcEnvelope<T> = serde_json::from_str(&body)?;
        match (envelope.result, envelope.error) {
            (Some(result), None) => Ok(result),
            (_, Some(error)) => Err(format!(
                "rpc {method} failed with code {}: {}",
                error.code, error.message
            )
            .into()),
            _ => Err(format!("rpc {method} returned neither result nor error").into()),
        }
    }

    fn get_slot(&mut self) -> Result<u64, DynError> {
        self.call("ace_getSlot", json!([]))
    }

    fn get_network_status(&mut self) -> Result<RpcNetworkStatus, DynError> {
        self.call("ace_getNetworkStatus", json!([]))
    }

    fn get_account(&mut self, idcom_hex: &str) -> Result<Option<RpcAccount>, DynError> {
        let body = self.post_rpc("ace_getAccount", json!([idcom_hex]))?;
        let envelope: RpcEnvelope<RpcAccount> = serde_json::from_str(&body)?;
        match (envelope.result, envelope.error) {
            (Some(result), None) => Ok(Some(result)),
            (_, Some(error))
                if error.code == -32001
                    || error.message.contains("account not found")
                    || error.message.contains("Account not found") =>
            {
                Ok(None)
            }
            (_, Some(error)) => Err(format!(
                "rpc ace_getAccount failed with code {}: {}",
                error.code, error.message
            )
            .into()),
            _ => Ok(None),
        }
    }

    fn get_transaction_receipt(
        &mut self,
        tx_hash_hex: &str,
    ) -> Result<Option<RpcTransactionReceipt>, DynError> {
        let body = self.post_rpc("ace_getTransactionReceipt", json!([tx_hash_hex]))?;
        let envelope: RpcEnvelope<RpcTransactionReceipt> = serde_json::from_str(&body)?;
        match (envelope.result, envelope.error) {
            (Some(result), None) => Ok(Some(result)),
            (None, None) => Ok(None),
            (_, Some(error)) => Err(format!(
                "rpc ace_getTransactionReceipt failed with code {}: {}",
                error.code, error.message
            )
            .into()),
        }
    }

    fn submit_signed_transfer(
        &mut self,
        sender_idcom_hex: &str,
        payload_hex: &str,
        credential_hex: &str,
        pubkey_hex: &str,
        chain_id: u32,
        domain_slot: u32,
    ) -> Result<String, DynError> {
        let params = json!([
            sender_idcom_hex,
            payload_hex,
            credential_hex,
            pubkey_hex,
            chain_id,
            domain_slot,
            null
        ]);
        let result = self.call("ace_submitSignedTransfer", params.clone());
        // Fan-out to additional nodes best-effort so each node's mempool holds
        // the full ML-DSA-44 credential before it becomes proposer.
        if result.is_ok() {
            for (url, http) in &self.fanout {
                let id = self.next_id;
                self.next_id += 1;
                let _ = http
                    .post(url)
                    .json(&json!({
                        "jsonrpc": "2.0",
                        "method": "ace_submitSignedTransfer",
                        "params": params,
                        "id": id,
                    }))
                    .send();
            }
        }
        result
    }

    fn submit_signed_payload(
        &mut self,
        sender_idcom_hex: &str,
        payload_hex: &str,
        credential_hex: &str,
        pubkey_hex: &str,
        chain_id: u32,
        domain_slot: u32,
    ) -> Result<String, DynError> {
        let params = json!([
            sender_idcom_hex,
            payload_hex,
            credential_hex,
            pubkey_hex,
            chain_id,
            domain_slot,
            null
        ]);
        let result = self.call("ace_submitSignedPayload", params.clone());
        // Fan-out to additional nodes best-effort.
        if result.is_ok() {
            for (url, http) in &self.fanout {
                let id = self.next_id;
                self.next_id += 1;
                let _ = http
                    .post(url)
                    .json(&json!({
                        "jsonrpc": "2.0",
                        "method": "ace_submitSignedPayload",
                        "params": params,
                        "id": id,
                    }))
                    .send();
            }
        }
        result
    }
}

/// Inject load-test sender accounts into a genesis.json file.
///
/// Deterministically derives account idcoms and auth keys, then adds them to
/// genesis["accounts"] with the specified balance. Existing entries with the
/// same id_com are replaced (idempotent).
///
/// Primary key is ML-DSA-44; Ed25519 is written into `auth_keys` so both Classic
/// and PQC load runners work from block 0 with no on-chain prepare / AddAuthKey.
fn inject_accounts_into_genesis(
    genesis_path: &Path,
    senders: &[SenderMaterial],
    balance: u64,
) -> Result<(), DynError> {
    let data = fs::read_to_string(genesis_path)
        .map_err(|e| format!("cannot read {}: {e}", genesis_path.display()))?;
    let mut genesis: serde_json::Value = serde_json::from_str(&data)
        .map_err(|e| format!("cannot parse {}: {e}", genesis_path.display()))?;

    let accounts = genesis["accounts"]
        .as_array_mut()
        .ok_or("genesis.json: missing 'accounts' array")?;

    // Remove existing load-test accounts so this is idempotent.
    let known: std::collections::HashSet<String> =
        senders.iter().map(|s| hex::encode(s.idcom)).collect();
    accounts.retain(|a| {
        !a["id_com"]
            .as_str()
            .map(|id| known.contains(id))
            .unwrap_or(false)
    });

    for sender in senders {
        let ed25519_pub = pubkey_from_seed(&sender.auth_seed, SignatureAlgorithm::Ed25519);
        accounts.push(serde_json::json!({
            "id_com": hex::encode(sender.idcom),
            "balance": balance,
            "auth_pubkey": hex::encode(&sender.auth_pubkey),
            "auth_keys": [hex::encode(&ed25519_pub.bytes)],
        }));
    }

    let tmp = genesis_path.with_extension("json.tmp");
    fs::write(&tmp, serde_json::to_string_pretty(&genesis)?)?;
    fs::rename(&tmp, genesis_path)?;
    Ok(())
}

fn main() -> Result<(), DynError> {
    let config = parse_args()?;
    if let Some(parent) = config.output.parent() {
        fs::create_dir_all(parent)?;
    }

    let algo = config.algo;

    let senders: Vec<SenderMaterial> =
        build_senders(config.sender_count, SignatureAlgorithm::MlDsa44);

    let catalog_algorithm = "both";
    let catalog = SenderCatalog {
        chain_id: config.chain_id,
        algorithm: catalog_algorithm.to_string(),
        senders: senders
            .iter()
            .map(|sender| {
                let ed25519_pub = pubkey_from_seed(&sender.auth_seed, SignatureAlgorithm::Ed25519);
                SenderRecord {
                    index: sender.index,
                    xid_hex: hex::encode(sender.xid),
                    idcom_hex: hex::encode(sender.idcom),
                    auth_seed_hex: hex::encode(sender.auth_seed),
                    ed25519_pubkey_hex: hex::encode(&ed25519_pub.bytes),
                    pqc_pubkey_hex: hex::encode(&sender.auth_pubkey),
                    algorithm: catalog_algorithm.to_string(),
                }
            })
            .collect(),
    };

    // --catalog-only: write deterministic senders.json and exit (no RPC).
    if config.catalog_only {
        write_catalog_atomically(&config.output, &catalog)?;
        println!(
            "[prepare] Wrote sender catalog ({} lanes) -> {}",
            catalog.senders.len(),
            config.output.display()
        );
        return Ok(());
    }

    // --inject-genesis: offline mode — write accounts into genesis.json, exit.
    // Called by start-devnet.sh --clean before nodes start.
    if let Some(ref genesis_path) = config.inject_genesis {
        inject_accounts_into_genesis(genesis_path, &senders, config.fund_amount)?;
        write_catalog_atomically(&config.output, &catalog)?;
        println!(
            "[prepare] Injected {} load-test accounts (balance={}) into {}",
            senders.len(),
            config.fund_amount,
            genesis_path.display()
        );
        println!(
            "[prepare] Wrote sender catalog -> {}",
            config.output.display()
        );
        return Ok(());
    }

    println!(
        "[pqc-tx-load] Preparing {} {:?} sender lanes via {} (preseeded={})",
        senders.len(),
        algo,
        config.rpc_url,
        config.preseeded,
    );

    let mut rpc = RpcClient::new_with_fanout(config.rpc_url.clone(), &config.fanout_rpc_urls)?;
    wait_for_network_ready(&mut rpc, config.prep_wait)?;

    // --preseeded: accounts are pre-funded in genesis — skip Phase 0 (faucet
    // auth key) and Phase 1 (Transfer to create/fund accounts).  No "create
    // user" transactions are emitted.  Jump straight to Phase 2 (AddAuthKey).
    if !config.preseeded {
        let faucet_idcom = faucet_idcom();
        // Real secret from ACE_FAUCET_SEED when set (not publicly derivable),
        // else the insecure devnet derivation. The faucet's genesis auth_pubkey
        // must match this seed's ML-DSA-44 public key.
        let faucet_seed = faucet_auth_seed();
        // We use the faucet's ML-DSA-44 key for all funding operations
        // regardless of the load-test algo.
        let faucet_algo = SignatureAlgorithm::MlDsa44;
        let faucet_pubkey = auth_public_key_from_ml_dsa_44_seed(&faucet_seed);
        let faucet_pubkey_hex = hex::encode(&faucet_pubkey.bytes);
        let faucet_idcom_hex = hex::encode(faucet_idcom);

        if algo == SignatureAlgorithm::MlDsa44 {
            // Phase 0: Install ML-DSA-44 on the faucet only when genesis still has
            // a non-ML-DSA primary key. Committed testnet genesis already pins
            // ML-DSA-44 on 530eb8… — skip to avoid a failed AddAuthKey that does
            // not consume nonce but still races funding submits.
            let faucet_account = rpc
                .get_account(&faucet_idcom_hex)?
                .ok_or("faucet account missing before AddAuthKey")?;
            let already_mldsa = faucet_account
                .auth_algorithms
                .iter()
                .any(|a| a.eq_ignore_ascii_case("ml-dsa-44"));
            if already_mldsa {
                println!("[pqc-tx-load] Faucet already has ML-DSA-44 auth key, skipping Phase 0");
            } else {
                println!("[pqc-tx-load] Installing ML-DSA-44 auth key on faucet...");
                let add_key_result = submit_with_retry_result(
                    &mut rpc,
                    "faucet AddAuthKey",
                    config.prep_wait,
                    |rpc, domain_slot| {
                        let faucet_account = rpc
                            .get_account(&faucet_idcom_hex)?
                            .ok_or("faucet account missing during AddAuthKey")?;
                        let add_key_payload = TransactionOp::AddAuthKey {
                            nonce: faucet_account.nonce,
                            auth_pubkey: TaggedPubkey::ml_dsa_44(faucet_pubkey.bytes.clone()),
                        }
                        .encode();
                        let signature = sign_payload(
                            &add_key_payload,
                            &faucet_idcom,
                            &faucet_seed,
                            SignatureAlgorithm::MlDsa44,
                            config.chain_id,
                            domain_slot,
                        );
                        rpc.submit_signed_payload(
                            &faucet_idcom_hex,
                            &hex::encode(&add_key_payload),
                            &signature,
                            &faucet_pubkey_hex,
                            config.chain_id,
                            domain_slot,
                        )
                    },
                );
                match add_key_result {
                    Ok(tx_hash) => {
                        println!("[pqc-tx-load] Waiting for faucet AddAuthKey to commit...");
                        let receipt = wait_for_transaction_receipt(
                            &mut rpc,
                            "faucet AddAuthKey",
                            &tx_hash,
                            config.prep_wait,
                        )?;
                        if receipt.status {
                            println!(
                                "[pqc-tx-load] Faucet ML-DSA-44 auth key installed in block {}",
                                receipt.block_slot
                            );
                        } else if receipt
                            .error
                            .as_deref()
                            .map(|error| {
                                error.contains("already exists")
                                    || error.contains("already has")
                                    || error.contains("already uses")
                            })
                            .unwrap_or(false)
                        {
                            println!(
                                "[pqc-tx-load] Faucet already has ML-DSA-44 auth key, skipping"
                            );
                        } else {
                            return Err(format!(
                                "faucet AddAuthKey failed on chain: {}",
                                receipt
                                    .error
                                    .unwrap_or_else(|| "unknown execution error".to_string())
                            )
                            .into());
                        }
                    }
                    Err(e) => {
                        if e.contains("already") || e.contains("duplicate") {
                            println!(
                                "[pqc-tx-load] Faucet already has ML-DSA-44 auth key, skipping"
                            );
                        } else {
                            return Err(e.into());
                        }
                    }
                }
            } // end else !already_mldsa
        } else {
            println!("[pqc-tx-load] Faucet uses genesis ML-DSA-44 auth key for funding");
        }

        let mut faucet_nonce = rpc
            .get_account(&faucet_idcom_hex)?
            .ok_or("devnet faucet account is missing on chain")?
            .nonce;
        let funding_window = usize::try_from(MempoolConfig::default().max_future_nonce_gap)
            .unwrap_or(32)
            .saturating_add(1)
            .min(config.funding_window_cap.max(1));
        let funding_chunks = senders.len().div_ceil(funding_window);

        for (chunk_index, chunk) in senders.chunks(funding_window).enumerate() {
            let chunk_start = chunk_index * funding_window;
            let chunk_end = chunk_start + chunk.len();
            println!(
                "[pqc-tx-load] Funding senders {}-{} of {} (window {}/{})",
                chunk_start + 1,
                chunk_end,
                senders.len(),
                chunk_index + 1,
                funding_chunks
            );
            let mut funding_hashes = Vec::with_capacity(chunk.len());
            for sender in chunk {
                let sender_id = AccountId::from_bytes(sender.idcom);
                let payload = TransactionOp::Transfer {
                    nonce: faucet_nonce,
                    to: sender_id,
                    amount: config.fund_amount,
                }
                .encode();
                let tx_hash = submit_with_retry(
                    &mut rpc,
                    "fund sender",
                    config.prep_wait,
                    |rpc, domain_slot| {
                        let signature = sign_payload(
                            &payload,
                            &faucet_idcom,
                            &faucet_seed,
                            faucet_algo,
                            config.chain_id,
                            domain_slot,
                        );
                        rpc.submit_signed_transfer(
                            &faucet_idcom_hex,
                            &hex::encode(&payload),
                            &signature,
                            &faucet_pubkey_hex,
                            config.chain_id,
                            domain_slot,
                        )
                    },
                    sender.index,
                )?;
                funding_hashes.push((sender.index, tx_hash));
                faucet_nonce = faucet_nonce.saturating_add(1);
            }

            // Receipt-first: Transfer does not create missing recipients, so a
            // failed fund leaves faucet nonce unchanged and the old nonce-wait
            // would hang forever (e.g. after deploy.sh --fresh without inject).
            for (index, tx_hash) in &funding_hashes {
                let receipt = wait_for_transaction_receipt(
                    &mut rpc,
                    &format!("fund sender #{index}"),
                    tx_hash,
                    config.prep_wait,
                )?;
                if !receipt.status {
                    let detail = receipt
                        .error
                        .unwrap_or_else(|| "unknown execution error".to_string());
                    let hint = if detail.contains("recipient account not found") {
                        " Hint: Transfer cannot create accounts — redeploy with \
                         deploy/local/start-devnet.sh --clean (injects load-test accounts) or pass \
                         --preseeded after genesis injection."
                    } else {
                        ""
                    };
                    return Err(format!(
                        "fund sender #{index} failed on chain (tx {tx_hash}): {detail}.{hint}"
                    )
                    .into());
                }
            }

            wait_for(
                "funding window commits",
                &mut rpc,
                config.prep_wait,
                vec![faucet_idcom_hex.clone()],
                |account| account.nonce >= faucet_nonce,
            )?;
        }

        println!("[pqc-tx-load] Waiting for funded sender balances to settle...");
        wait_for(
            "funding commits",
            &mut rpc,
            config.prep_wait,
            senders
                .iter()
                .map(|sender| hex::encode(sender.idcom))
                .collect(),
            |account| account.balance >= config.fund_amount,
        )?;
    } // end !preseeded (Phase 0 + Phase 1)

    // Phase 2: Install ML-DSA-44 auth key for each sender.
    // Ed25519 is already in genesis (preseeded) or will be added in Phase 2b.
    {
        println!("[pqc-tx-load] Installing ML-DSA-44 auth keys for prepared senders...");
        let mut skipped_existing = 0usize;
        for (index, sender) in senders.iter().enumerate() {
            if index % 8 == 0 || index + 1 == senders.len() {
                println!(
                    "[pqc-tx-load] Add auth key progress: {}/{}",
                    index + 1,
                    senders.len()
                );
            }
            let sender_idcom_hex = hex::encode(sender.idcom);
            // If the account already carries ML-DSA-44 (prior prepare run), skip.
            if let Some(account) = rpc.get_account(&sender_idcom_hex)? {
                if account.has_algorithm(SignatureAlgorithm::MlDsa44) {
                    skipped_existing += 1;
                    continue;
                }
            }
            submit_with_retry(
                &mut rpc,
                "set sender auth key",
                config.prep_wait,
                |rpc, domain_slot| {
                    let account = rpc
                        .get_account(&sender_idcom_hex)?
                        .ok_or("sender account disappeared during auth-key setup")?;
                    let new_key = pubkey_from_seed(&sender.auth_seed, SignatureAlgorithm::MlDsa44);
                    let payload = TransactionOp::AddAuthKey {
                        nonce: account.nonce,
                        auth_pubkey: new_key,
                    }
                    .encode();
                    // Preseeded accounts have an Ed25519 key from genesis, so
                    // has_provisioned_auth_key() == true in the executor.  The
                    // executor requires signing with the existing primary key.
                    // Non-preseeded accounts have zero auth_pubkey; the executor
                    // allows bootstrapping with the new key from the payload.
                    let (sign_algo, sign_pubkey_hex) = if config.preseeded {
                        let ed25519_pub =
                            pubkey_from_seed(&sender.auth_seed, SignatureAlgorithm::Ed25519);
                        (SignatureAlgorithm::Ed25519, hex::encode(&ed25519_pub.bytes))
                    } else {
                        let ml_dsa_pub =
                            pubkey_from_seed(&sender.auth_seed, SignatureAlgorithm::MlDsa44);
                        (SignatureAlgorithm::MlDsa44, hex::encode(&ml_dsa_pub.bytes))
                    };
                    let signature = sign_payload(
                        &payload,
                        &sender.idcom,
                        &sender.auth_seed,
                        sign_algo,
                        config.chain_id,
                        domain_slot,
                    );
                    rpc.submit_signed_payload(
                        &sender_idcom_hex,
                        &hex::encode(&payload),
                        &signature,
                        &sign_pubkey_hex,
                        config.chain_id,
                        domain_slot,
                    )
                },
                index,
            )?;
        }
        if skipped_existing > 0 {
            println!(
                "[pqc-tx-load] Phase 2: skipped {}/{} senders that already had ML-DSA-44 auth key",
                skipped_existing,
                senders.len(),
            );
        }

        // Wait for all Phase 2 ML-DSA-44 keys to be committed before Phase 2b.
        // Phase 2b signs AddAuthKey (Ed25519) with the ML-DSA-44 key; if Phase 2
        // txs are still pending the RPC pre-verifier won't find the key on-chain
        // and falls back to the Ed25519 payload key — causing "Invalid attestation
        // signature" because the credential is ML-DSA-44.
        if skipped_existing < senders.len() {
            let phase2_ids: Vec<String> = senders.iter().map(|s| hex::encode(s.idcom)).collect();
            println!("[pqc-tx-load] Waiting for Phase 2 ML-DSA-44 keys to commit...");
            wait_for(
                "phase 2 ml-dsa-44 commit",
                &mut rpc,
                config.prep_wait,
                phase2_ids,
                |acct| acct.has_algorithm(SignatureAlgorithm::MlDsa44),
            )?;
        }

        // Phase 2b: Install Ed25519 secondary auth key so accounts work with both algorithms.
        // Accounts that already have Ed25519 (e.g. preseeded genesis) are skipped automatically.
        // Signs with the ML-DSA-44 key installed in Phase 2.
        println!(
            "[pqc-tx-load] Installing Ed25519 secondary auth keys for dual-algorithm support..."
        );
        let mut secondary_submitted = 0usize;
        for (index, sender) in senders.iter().enumerate() {
            if index % 8 == 0 || index + 1 == senders.len() {
                println!(
                    "[pqc-tx-load] Secondary auth key progress: {}/{}",
                    index + 1,
                    senders.len()
                );
            }
            let sender_idcom_hex = hex::encode(sender.idcom);
            // Skip if Ed25519 is already on-chain (preseeded genesis or re-run).
            if let Some(account) = rpc.get_account(&sender_idcom_hex)? {
                if account.has_algorithm(SignatureAlgorithm::Ed25519) {
                    continue;
                }
            }
            secondary_submitted += 1;
            // ML-DSA-44 was installed in Phase 2; sign AddAuthKey with it.
            let primary_pubkey = pubkey_from_seed(&sender.auth_seed, SignatureAlgorithm::MlDsa44);
            let primary_pubkey_hex = hex::encode(&primary_pubkey.bytes);
            submit_with_retry(
                &mut rpc,
                "add secondary auth key",
                config.prep_wait,
                |rpc, domain_slot| {
                    let account = rpc
                        .get_account(&sender_idcom_hex)?
                        .ok_or("sender account disappeared during secondary auth-key setup")?;
                    let secondary_key =
                        pubkey_from_seed(&sender.auth_seed, SignatureAlgorithm::Ed25519);
                    let payload = TransactionOp::AddAuthKey {
                        nonce: account.nonce,
                        auth_pubkey: secondary_key,
                    }
                    .encode();
                    // Sign with the ML-DSA-44 primary key since the account is already provisioned.
                    let signature = sign_payload(
                        &payload,
                        &sender.idcom,
                        &sender.auth_seed,
                        SignatureAlgorithm::MlDsa44,
                        config.chain_id,
                        domain_slot,
                    );
                    rpc.submit_signed_payload(
                        &sender_idcom_hex,
                        &hex::encode(&payload),
                        &signature,
                        &primary_pubkey_hex,
                        config.chain_id,
                        domain_slot,
                    )
                },
                index,
            )?;
        }

        if secondary_submitted == 0 {
            println!(
                "[pqc-tx-load] Phase 2b: all senders already had Ed25519 auth key, skipping wait."
            );
        } else {
            println!("[pqc-tx-load] Waiting for Ed25519 secondary auth keys to commit ({secondary_submitted} submitted)...");
            let secondary_wait_ids: Vec<String> =
                senders.iter().map(|s| hex::encode(s.idcom)).collect();
            // Wait for Ed25519 presence — not nonce>=2. With --preseeded, Phase 2
            // often skips (ML-DSA already in genesis), so only Phase 2b bumps nonce
            // once and a nonce>=2 predicate hangs forever while Classic shows 0 TPS.
            wait_for(
                "secondary auth key commits",
                &mut rpc,
                config.prep_wait,
                secondary_wait_ids,
                |account| account.has_algorithm(SignatureAlgorithm::Ed25519),
            )?;
        }
    } // end Phase 2 + Phase 2b

    // Phase 3: Probe each sender with a signed self-transfer to confirm the
    // auth key is committed and accepted.
    if !config.skip_probe {
        let probe_algo = algo;
        println!(
            "[pqc-tx-load] Probing prepared senders with {:?} signed self-transfers...",
            probe_algo
        );
        let mut probe_targets = Vec::with_capacity(senders.len());
        for (index, sender) in senders.iter().enumerate() {
            if index % 8 == 0 || index + 1 == senders.len() {
                println!(
                    "[pqc-tx-load] Probe progress: {}/{}",
                    index + 1,
                    senders.len()
                );
            }
            let sender_idcom_hex = hex::encode(sender.idcom);
            let probe_pubkey = pubkey_from_seed(&sender.auth_seed, probe_algo);
            let sender_pubkey_hex = hex::encode(&probe_pubkey.bytes);
            let mut last_probe_retry_log = Instant::now()
                .checked_sub(PROGRESS_LOG_INTERVAL)
                .unwrap_or_else(Instant::now);
            loop {
                let account = rpc
                    .get_account(&sender_idcom_hex)?
                    .ok_or("sender account disappeared during probe")?;
                let payload = TransactionOp::Transfer {
                    nonce: account.nonce,
                    to: AccountId::from_bytes(sender.idcom),
                    amount: 1,
                }
                .encode();
                let result = submit_with_retry_result(
                    &mut rpc,
                    "probe sender auth",
                    config.prep_wait,
                    |rpc, domain_slot| {
                        let signature = sign_payload(
                            &payload,
                            &sender.idcom,
                            &sender.auth_seed,
                            probe_algo,
                            config.chain_id,
                            domain_slot,
                        );
                        rpc.submit_signed_transfer(
                            &sender_idcom_hex,
                            &hex::encode(&payload),
                            &signature,
                            &sender_pubkey_hex,
                            config.chain_id,
                            domain_slot,
                        )
                    },
                );
                match result {
                    Ok(_) => {
                        probe_targets.push(account.nonce.saturating_add(1));
                        break;
                    }
                    Err(error)
                        if error.contains("already has a pending transaction")
                            || error.contains("pending transaction for nonce")
                            || error.contains("stale nonce")
                            || error.contains("duplicate transaction")
                            || error.contains("DuplicateTransaction") =>
                    {
                        probe_targets.push(account.nonce.saturating_add(1));
                        break;
                    }
                    Err(error)
                        if error.contains("Invalid attestation signature")
                            || error.contains("unknown sender")
                            || error.contains("account not found") =>
                    {
                        if last_probe_retry_log.elapsed() >= PROGRESS_LOG_INTERVAL {
                            println!(
                            "[pqc-tx-load] Waiting for sender auth key to commit before probe: sender={} error={}",
                            sender_idcom_hex,
                            error
                        );
                            last_probe_retry_log = Instant::now();
                        }
                        thread::sleep(POLL_INTERVAL);
                    }
                    Err(error) => return Err(error.into()),
                }
            }
        }

        println!("[pqc-tx-load] Waiting for probe commits...");
        let deadline = Instant::now() + config.prep_wait;
        let mut last_progress_log = Instant::now()
            .checked_sub(PROGRESS_LOG_INTERVAL)
            .unwrap_or_else(Instant::now);
        while Instant::now() < deadline {
            let mut done = true;
            let mut committed = 0usize;
            let mut next_pending = None;
            for (sender, target_nonce) in senders.iter().zip(probe_targets.iter()) {
                let account = rpc
                    .get_account(&hex::encode(sender.idcom))?
                    .ok_or("sender account missing while waiting for probe commit")?;
                if account.nonce < *target_nonce {
                    done = false;
                    next_pending = Some(format!(
                        "{} nonce={}/{}",
                        hex::encode(sender.idcom),
                        account.nonce,
                        target_nonce
                    ));
                    break;
                }
                committed += 1;
            }
            if done {
                write_catalog_atomically(&config.output, &catalog)?;
                println!(
                    "[pqc-tx-load] Prepared {} {:?} load senders at {}",
                    senders.len(),
                    algo,
                    config.output.display()
                );
                return Ok(());
            }
            if last_progress_log.elapsed() >= PROGRESS_LOG_INTERVAL {
                println!(
                    "[pqc-tx-load] Waiting for probe commits: {}/{} committed{}",
                    committed,
                    senders.len(),
                    next_pending
                        .map(|detail| format!(" next={detail}"))
                        .unwrap_or_default()
                );
                last_progress_log = Instant::now();
            }
            thread::sleep(POLL_INTERVAL);
        }

        return Err(format!(
            "timed out waiting for probe commits after {:?}",
            config.prep_wait
        )
        .into());
    } else {
        println!("[pqc-tx-load] Skipping Phase 3 (probe) due to --skip-probe flag");
    }

    // Write senders catalog whether we probed or skipped
    write_catalog_atomically(&config.output, &catalog)?;
    println!(
        "[pqc-tx-load] Prepared {} {:?} load senders at {}",
        senders.len(),
        algo,
        config.output.display()
    );
    Ok(())
}

fn write_catalog_atomically(path: &Path, catalog: &SenderCatalog) -> Result<(), DynError> {
    let tmp_path = path.with_extension("tmp");
    fs::write(&tmp_path, serde_json::to_vec_pretty(catalog)?)?;
    fs::rename(&tmp_path, path)?;
    Ok(())
}

fn parse_args() -> Result<Config, DynError> {
    let mut rpc_url = "http://127.0.0.1:18545".to_string();
    let mut fanout_rpc_urls: Vec<String> = Vec::new();
    let mut chain_id = DEFAULT_CHAIN_ID;
    let mut sender_count = DEFAULT_SENDER_COUNT;
    let mut fund_amount = DEFAULT_FUND_AMOUNT;
    let mut prep_wait = DEFAULT_PREP_WAIT;
    let mut funding_window_cap = DEFAULT_FUNDING_WINDOW_CAP;
    let mut output = PathBuf::from("deploy/local/generated/load-senders.json");
    let mut algo = SignatureAlgorithm::MlDsa44;
    let mut preseeded = false;
    let mut inject_genesis: Option<PathBuf> = None;
    let mut catalog_only = false;

    let mut args = std::env::args().skip(1);
    let mut skip_probe = false;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--rpc-url" => rpc_url = args.next().ok_or("missing value for --rpc-url")?,
            "--rpc-urls" => {
                // Comma-separated list: first URL becomes primary, rest become fanout.
                let val = args.next().ok_or("missing value for --rpc-urls")?;
                let mut urls: Vec<String> = val
                    .split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
                if !urls.is_empty() {
                    rpc_url = urls.remove(0);
                    fanout_rpc_urls = urls;
                }
            }
            "--chain-id" => {
                chain_id = args.next().ok_or("missing value for --chain-id")?.parse()?
            }
            "--senders" => {
                sender_count = args.next().ok_or("missing value for --senders")?.parse()?
            }
            "--fund-amount" => {
                fund_amount = args
                    .next()
                    .ok_or("missing value for --fund-amount")?
                    .parse()?
            }
            "--prep-wait-sec" => {
                let seconds: u64 = args
                    .next()
                    .ok_or("missing value for --prep-wait-sec")?
                    .parse()?;
                prep_wait = Duration::from_secs(seconds.max(1));
            }
            "--funding-window" => {
                funding_window_cap = args
                    .next()
                    .ok_or("missing value for --funding-window")?
                    .parse::<usize>()?
                    .max(1);
            }
            "--output" => output = PathBuf::from(args.next().ok_or("missing value for --output")?),
            "--algo" => {
                let val = args.next().ok_or("missing value for --algo")?;
                match val.to_lowercase().as_str() {
                    "ed25519" => algo = SignatureAlgorithm::Ed25519,
                    "ml-dsa-44" | "mldsa44" | "pqc" => algo = SignatureAlgorithm::MlDsa44,
                    other => {
                        return Err(format!(
                            "unknown algo: {other} (use ed25519 or ml-dsa-44)"
                        )
                        .into())
                    }
                };
            }
            "--preseeded" => preseeded = true,
            "--skip-probe" => skip_probe = true,
            "--catalog-only" => catalog_only = true,
            "--print-faucet-pubkey" => {
                // Print the faucet's ML-DSA-44 auth public key (hex) for the
                // current ACE_FAUCET_SEED and exit. Paste this into the faucet
                // account's `auth_pubkey` in genesis so the node uses the real
                // key instead of the publicly-derivable devnet fallback.
                let pubkey = auth_public_key_from_ml_dsa_44_seed(&faucet_auth_seed());
                println!("{}", hex::encode(&pubkey.bytes));
                std::process::exit(0);
            }
            "--inject-genesis" => {
                inject_genesis = Some(PathBuf::from(
                    args.next().ok_or("missing value for --inject-genesis")?,
                ));
            }
            "--help" | "-h" => {
                println!(
                    "Usage: cargo run -p ace-rpc --example prepare_pqc_tx_load_accounts --features devnet -- \\
  [--rpc-url http://127.0.0.1:18545] \\
  [--rpc-urls http://127.0.0.1:18545,http://127.0.0.1:18546,http://127.0.0.1:18547] \\
  [--chain-id 122766] [--senders 1024] \\
  [--fund-amount 10000000000] [--prep-wait-sec 600] [--funding-window 8] \\
  [--algo ml-dsa-44|ed25519] [--preseeded] [--catalog-only] \\
  [--inject-genesis deploy/local/genesis.devnet-3node.json] \\
  [--print-faucet-pubkey] \\
  [--output deploy/local/generated/load-senders.json]

Env:
  ACE_FAUCET_SEED  32-byte hex faucet signing seed (keep secret). When set, the
                   faucet key is not publicly derivable; write its public key
                   (--print-faucet-pubkey) into the genesis faucet auth_pubkey."
                );
                std::process::exit(0);
            }
            other => return Err(format!("unknown argument: {other}").into()),
        }
    }

    Ok(Config {
        rpc_url,
        fanout_rpc_urls,
        chain_id,
        sender_count,
        fund_amount,
        prep_wait,
        funding_window_cap,
        output,
        algo,
        preseeded,
        inject_genesis,
        catalog_only,
        skip_probe,
    })
}

fn pubkey_from_seed(seed: &[u8; 32], algo: SignatureAlgorithm) -> TaggedPubkey {
    match algo {
        SignatureAlgorithm::Ed25519 => auth_public_key_from_seed(seed),
        SignatureAlgorithm::MlDsa44 => auth_public_key_from_ml_dsa_44_seed(seed),
        other => panic!("unsupported algorithm for load testing: {:?}", other),
    }
}

fn build_senders(count: usize, algo: SignatureAlgorithm) -> Vec<SenderMaterial> {
    (0..count)
        .map(|index| {
            let xid = derive_sender_xid(index as u64);
            let idcom = idcom_xid(&xid);
            let auth_seed = derive_sender_seed(index as u64);
            let auth_pubkey = pubkey_from_seed(&auth_seed, algo);
            SenderMaterial {
                index,
                xid,
                idcom,
                auth_seed,
                auth_pubkey: auth_pubkey.bytes,
            }
        })
        .collect()
}

fn derive_sender_xid(index: u64) -> [u8; 32] {
    // Use a different label so PQC senders have distinct identities from Ed25519 senders.
    derive_labeled_hash(b"ace-pqc-load-xid", index)
}

fn derive_sender_seed(index: u64) -> [u8; 32] {
    derive_labeled_hash(b"ace-pqc-load-auth", index)
}

fn derive_labeled_hash(label: &[u8], index: u64) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(label);
    hasher.update(index.to_le_bytes());
    let mut out = [0u8; 32];
    out.copy_from_slice(&hasher.finalize());
    out
}

fn faucet_idcom() -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"ace-devnet-faucet");
    let mut out = [0u8; 32];
    out.copy_from_slice(&hasher.finalize());
    out
}

/// Faucet auth seed used to sign funding transactions.
///
/// Prefers a real secret from the `ACE_FAUCET_SEED` environment variable
/// (32-byte hex) so the faucet's private key is NOT publicly derivable. Only
/// falls back to the deterministic devnet derivation — which anyone can
/// reproduce from public source — when the env var is unset, and warns loudly.
/// Never rely on the fallback for a chain that holds real value or is exposed
/// to untrusted nodes; in that case the matching public key must be written as
/// the faucet's explicit `auth_pubkey` in genesis (see `--print-faucet-pubkey`).
fn faucet_auth_seed() -> [u8; 32] {
    if let Ok(raw) = std::env::var("ACE_FAUCET_SEED") {
        let raw = raw.trim();
        if !raw.is_empty() {
            match hex::decode(raw) {
                Ok(bytes) if bytes.len() == 32 => {
                    let mut seed = [0u8; 32];
                    seed.copy_from_slice(&bytes);
                    return seed;
                }
                _ => eprintln!(
                    "[pqc-tx-load] WARNING: ACE_FAUCET_SEED must be 32-byte hex; ignoring it"
                ),
            }
        }
    }
    eprintln!(
        "[pqc-tx-load] WARNING: ACE_FAUCET_SEED not set — using INSECURE publicly-derivable \
         devnet faucet key. Generate one (openssl rand -hex 32) before exposing this chain to \
         untrusted nodes."
    );
    derive_devnet_auth_seed(&faucet_idcom())
}

fn derive_devnet_auth_seed(idcom: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"ACE-DEVNET-AUTH-SIGN");
    hasher.update(idcom);
    let mut out = [0u8; 32];
    out.copy_from_slice(&hasher.finalize());
    out
}

fn sign_payload(
    payload: &[u8],
    signer_idcom: &[u8; 32],
    signer_seed: &[u8; 32],
    algorithm: SignatureAlgorithm,
    chain_id: u32,
    domain_slot: u32,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(payload);
    let mut obj_hash = [0u8; 32];
    obj_hash.copy_from_slice(&hasher.finalize());
    let credential = make_credential_for_algorithm(
        signer_seed,
        &obj_hash,
        signer_idcom,
        &Domain::new(chain_id, domain_slot),
        &[0u8; 16],
        algorithm,
    )
    .expect("make_credential_for_algorithm failed");
    hex::encode(credential.bytes)
}

fn submit_with_retry<F>(
    rpc: &mut RpcClient,
    label: &str,
    prep_wait: Duration,
    submit: F,
    index: usize,
) -> Result<String, DynError>
where
    F: Fn(&mut RpcClient, u32) -> Result<String, DynError>,
{
    submit_with_retry_result(rpc, label, prep_wait, submit)
        .map_err(|error| format!("{label} #{index} failed permanently: {error}").into())
}

fn submit_with_retry_result<F>(
    rpc: &mut RpcClient,
    label: &str,
    prep_wait: Duration,
    submit: F,
) -> Result<String, String>
where
    F: Fn(&mut RpcClient, u32) -> Result<String, DynError>,
{
    let deadline = Instant::now() + prep_wait;
    let mut delay = Duration::from_millis(100);
    let mut last_progress_log = Instant::now()
        .checked_sub(PROGRESS_LOG_INTERVAL)
        .unwrap_or_else(Instant::now);
    while Instant::now() < deadline {
        let slot = match rpc.get_slot() {
            Ok(slot) => slot as u32,
            Err(error) => return Err(format!("{label}: failed to query slot: {error}")),
        };
        match submit(rpc, slot) {
            Ok(result) => return Ok(result),
            Err(error) => {
                let message = error.to_string();
                if is_retryable(&message) {
                    if last_progress_log.elapsed() >= PROGRESS_LOG_INTERVAL {
                        println!(
                            "[pqc-tx-load] Retrying {label}: {message} (backoff={}ms)",
                            delay.as_millis()
                        );
                        last_progress_log = Instant::now();
                    }
                    thread::sleep(delay);
                    delay = (delay * 2).min(Duration::from_secs(2));
                    continue;
                }
                return Err(format!("{label}: {message}"));
            }
        }
    }
    Err(format!("{label}: timed out after {:?}", prep_wait))
}

fn is_retryable(message: &str) -> bool {
    message.contains("overloaded:")
        || message.contains("mempool is full")
        || message.contains("future nonce too far ahead")
        || message.contains("future queue full")
        || message.contains("HTTP 429")
        || message.contains("HTTP 503")
        || message.contains("Too Many Requests")
}

fn wait_for_network_ready(rpc: &mut RpcClient, prep_wait: Duration) -> Result<(), DynError> {
    println!("[pqc-tx-load] Waiting for devnet to start producing blocks...");
    let deadline = Instant::now() + prep_wait;
    let mut last_progress_log = Instant::now()
        .checked_sub(PROGRESS_LOG_INTERVAL)
        .unwrap_or_else(Instant::now);

    while Instant::now() < deadline {
        let status = rpc.get_network_status()?;
        if status.latest_block_slot >= 1 {
            println!(
                "[pqc-tx-load] Devnet ready at slot {} (latest block {})",
                status.current_slot, status.latest_block_slot
            );
            return Ok(());
        }

        if last_progress_log.elapsed() >= PROGRESS_LOG_INTERVAL {
            println!(
                "[pqc-tx-load] Waiting for first non-genesis block: current_slot={} latest_block_slot={}",
                status.current_slot, status.latest_block_slot
            );
            last_progress_log = Instant::now();
        }
        thread::sleep(POLL_INTERVAL);
    }

    Err(format!(
        "devnet did not start producing blocks within {:?}",
        prep_wait
    )
    .into())
}

fn wait_for_transaction_receipt(
    rpc: &mut RpcClient,
    label: &str,
    tx_hash: &str,
    prep_wait: Duration,
) -> Result<RpcTransactionReceipt, DynError> {
    let deadline = Instant::now() + prep_wait;
    let mut last_progress_log = Instant::now()
        .checked_sub(PROGRESS_LOG_INTERVAL)
        .unwrap_or_else(Instant::now);

    while Instant::now() < deadline {
        if let Some(receipt) = rpc.get_transaction_receipt(tx_hash)? {
            return Ok(receipt);
        }

        if last_progress_log.elapsed() >= PROGRESS_LOG_INTERVAL {
            let status = rpc.get_network_status()?;
            println!(
                "[pqc-tx-load] Waiting for {label} receipt: current_slot={} latest_block_slot={} tx_hash={}",
                status.current_slot,
                status.latest_block_slot,
                tx_hash
            );
            last_progress_log = Instant::now();
        }
        thread::sleep(POLL_INTERVAL);
    }

    Err(format!(
        "{label}: timed out waiting for receipt after {:?}",
        prep_wait
    )
    .into())
}

fn wait_for<F>(
    label: &str,
    rpc: &mut RpcClient,
    prep_wait: Duration,
    ids: Vec<String>,
    predicate: F,
) -> Result<(), DynError>
where
    F: Fn(&RpcAccount) -> bool,
{
    let deadline = Instant::now() + prep_wait;
    let mut last_progress_log = Instant::now()
        .checked_sub(PROGRESS_LOG_INTERVAL)
        .unwrap_or_else(Instant::now);
    while Instant::now() < deadline {
        let mut done = true;
        let mut satisfied = 0usize;
        let mut next_pending = None;
        for id in &ids {
            let Some(account) = rpc.get_account(id)? else {
                done = false;
                next_pending = Some(format!("{id}: missing"));
                break;
            };
            if !predicate(&account) {
                done = false;
                next_pending = Some(format!(
                    "{id}: nonce={} balance={}",
                    account.nonce, account.balance
                ));
                break;
            }
            satisfied += 1;
        }
        if done {
            return Ok(());
        }
        if last_progress_log.elapsed() >= PROGRESS_LOG_INTERVAL {
            println!(
                "[pqc-tx-load] Waiting for {label}: {}/{} satisfied{}",
                satisfied,
                ids.len(),
                next_pending
                    .map(|detail| format!(" next={detail}"))
                    .unwrap_or_default()
            );
            last_progress_log = Instant::now();
        }
        thread::sleep(POLL_INTERVAL);
    }
    Err(format!("{label} did not finish within {:?}", prep_wait).into())
}
