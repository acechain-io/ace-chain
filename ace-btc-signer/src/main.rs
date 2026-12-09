//! Local Unix-socket boundary for an isolated ACE Bitcoin signer.

#[cfg(not(unix))]
compile_error!("ace-btc-signer service currently requires Unix socket permissions");

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::Arc;

use ace_btc_signer::{FileSessionJournal, InputSigningPolicy, VaultSigner};
use bitcoin::consensus::deserialize;
use bitcoin::hashes::Hash as _;
use bitcoin::{ScriptBuf, TxOut};
use frost_secp256k1_tr as frost;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::Mutex;

#[derive(Debug, Deserialize)]
#[serde(tag = "method", rename_all = "snake_case")]
enum Request {
    Round1 {
        session_id_hex: String,
        unsigned_tx_hex: String,
        prevouts_hex: Vec<String>,
        input_index: usize,
        requested_max_fee_sats: u64,
        /// Empty or omitted: every input is the pooled vault. Otherwise one
        /// hex x-only pubkey per prevout; empty string means pooled.
        #[serde(default)]
        input_hatch_refunds_hex: Vec<String>,
        /// Required for a hatch sweep: the peg-in it spends, with its intent
        /// and recipient, so the sweep is signed only if it can be claimed.
        #[serde(default)]
        hatch_deposit: Option<HatchDeposit>,
    },
    Round2 {
        session_id_hex: String,
        signing_package_hex: String,
    },
}

#[derive(Debug, Deserialize)]
struct HatchDeposit {
    raw_tx_hex: String,
    intent_hex: String,
    recipient_hex: String,
}

#[derive(Debug, Serialize)]
struct Response {
    ok: bool,
    result_hex: Option<String>,
    error: Option<String>,
}

fn hex32(value: &str) -> Result<[u8; 32], String> {
    hex::decode(value.trim_start_matches("0x"))
        .map_err(|e| e.to_string())?
        .try_into()
        .map_err(|bytes: Vec<u8>| format!("expected 32 bytes, got {}", bytes.len()))
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 7 && args.len() != 9 {
        return Err("usage: ace-btc-signer <socket> <key-package> <nonce-journal> <vault-script-hex> <absolute-max-fee-sats> <independent-ace-rpc-url> [<taproot-internal-key-hex> <reclaim-csv-delta>]".into());
    }
    let socket = PathBuf::from(&args[1]);
    if socket.exists() {
        return Err(format!("refusing to replace existing socket {}", socket.display()).into());
    }
    let key_path = PathBuf::from(&args[2]);
    let mode = fs::metadata(&key_path)?.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        return Err(
            format!("key package must not be accessible by group/other (mode {mode:o})").into(),
        );
    }
    let key = frost::keys::KeyPackage::deserialize(&fs::read(&key_path)?)?;
    let vault_script = ScriptBuf::from_bytes(hex::decode(&args[4])?);
    let max_fee = args[5].parse::<u64>()?;
    let (internal_key, csv_delta) = if args.len() == 9 {
        (hex32(&args[7])?, args[8].parse::<u16>()?)
    } else {
        ([0u8; 32], 0u16)
    };
    let signer = VaultSigner::with_hatch(
        key,
        None,
        vault_script,
        internal_key,
        csv_delta,
        max_fee,
        Box::new(FileSessionJournal::open(&args[3])?),
    );
    let listener = UnixListener::bind(&socket)?;
    fs::set_permissions(&socket, fs::Permissions::from_mode(0o600))?;
    let signer = Arc::new(Mutex::new(signer));
    let ace_rpc_url = Arc::new(args[6].clone());
    loop {
        let (stream, _) = listener.accept().await?;
        let signer = Arc::clone(&signer);
        let ace_rpc_url = Arc::clone(&ace_rpc_url);
        tokio::spawn(async move {
            let _ = serve(stream, signer, ace_rpc_url).await;
        });
    }
}

async fn serve(
    stream: UnixStream,
    signer: Arc<Mutex<VaultSigner>>,
    ace_rpc_url: Arc<String>,
) -> Result<(), String> {
    let (read, mut write) = stream.into_split();
    let mut lines = BufReader::new(read).lines();
    while let Some(line) = lines.next_line().await.map_err(|e| e.to_string())? {
        // A bounded socket frame prevents local memory exhaustion.
        let response = if line.len() > 2_000_000 {
            Err("request exceeds 2 MB".to_string())
        } else {
            handle(&line, &signer, &ace_rpc_url).await
        };
        let response = match response {
            Ok(result_hex) => Response {
                ok: true,
                result_hex: Some(result_hex),
                error: None,
            },
            Err(error) => Response {
                ok: false,
                result_hex: None,
                error: Some(error),
            },
        };
        let mut encoded = serde_json::to_vec(&response).map_err(|e| e.to_string())?;
        encoded.push(b'\n');
        write.write_all(&encoded).await.map_err(|e| e.to_string())?;
    }
    Ok(())
}

async fn handle(
    line: &str,
    signer: &Arc<Mutex<VaultSigner>>,
    ace_rpc_url: &str,
) -> Result<String, String> {
    match serde_json::from_str::<Request>(line).map_err(|e| e.to_string())? {
        Request::Round1 {
            session_id_hex,
            unsigned_tx_hex,
            prevouts_hex,
            input_index,
            requested_max_fee_sats,
            input_hatch_refunds_hex,
            hatch_deposit,
        } => {
            let unsigned_tx = hex::decode(unsigned_tx_hex).map_err(|e| e.to_string())?;
            let prevouts: Result<Vec<TxOut>, String> = prevouts_hex
                .iter()
                .map(|encoded| {
                    deserialize(&hex::decode(encoded).map_err(|e| e.to_string())?)
                        .map_err(|e| e.to_string())
                })
                .collect();
            let prevouts = prevouts?;
            let signer_guard = signer.lock().await;
            let refunds = parse_hatch_refunds(&input_hatch_refunds_hex, prevouts.len())?;
            let policy = InputSigningPolicy {
                canonical_unsigned_transaction: unsigned_tx,
                prevouts,
                input_index,
                vault_script_pubkey: signer_guard.vault_script_pubkey().clone(),
                max_fee_sats: requested_max_fee_sats,
                taproot_internal_key: signer_guard.taproot_internal_key(),
                reclaim_csv_delta: signer_guard.reclaim_csv_delta(),
                input_hatch_refunds: refunds,
            };
            drop(signer_guard);
            // Only a pure single-input hatch sweep may take the hatch checks
            // instead of the consensus-batch cross-check. `authorize_key_spend`
            // already refuses mixed transactions; re-assert it here so a hatch
            // marker on some other input can never divert a pooled spend away
            // from `verify_consensus_batch`, which is the only thing binding a
            // pooled spend to a withdrawal ACE has authorized.
            let hatch_inputs = policy
                .input_hatch_refunds
                .iter()
                .filter(|refund| refund.is_some())
                .count();
            if hatch_inputs > 0 {
                if policy.input_hatch_refunds.len() != 1 || hatch_inputs != 1 {
                    return Err(
                        "refusing to sign a transaction that mixes hatch and pooled \
                                inputs; hatch sweeps must be single-input"
                            .into(),
                    );
                }
                verify_hatch_sweeps_not_claimed(ace_rpc_url, &policy).await?;
                let vault = verify_hatch_fee_within_vault_bound(ace_rpc_url, &policy).await?;
                let deposit = hatch_deposit
                    .ok_or("a hatch sweep must name the peg-in it spends")?;
                verify_hatch_claimable(ace_rpc_url, &policy, &deposit, vault.version).await?;
            } else {
                verify_consensus_batch(ace_rpc_url, &policy.canonical_unsigned_transaction).await?;
            }
            let commitments = signer
                .lock()
                .await
                .round1(hex32(&session_id_hex)?, &policy)
                .map_err(|e| e.to_string())?;
            Ok(hex::encode(
                commitments.serialize().map_err(|e| e.to_string())?,
            ))
        }
        Request::Round2 {
            session_id_hex,
            signing_package_hex,
        } => {
            let package = frost::SigningPackage::deserialize(
                &hex::decode(signing_package_hex).map_err(|e| e.to_string())?,
            )
            .map_err(|e| e.to_string())?;
            // Every signature share leaves through here, so the emergency
            // signing pause is read here; checking it only when a batch enters
            // Signing would leave sessions already under way, and hatch sweeps,
            // outside the pause.
            verify_signing_not_paused(ace_rpc_url).await?;
            let share = signer
                .lock()
                .await
                .round2(hex32(&session_id_hex)?, &package)
                .map_err(|e| e.to_string())?;
            Ok(hex::encode(share.serialize()))
        }
    }
}

fn parse_hatch_refunds(
    encoded: &[String],
    prevout_count: usize,
) -> Result<Vec<Option<[u8; 32]>>, String> {
    if encoded.is_empty() {
        return Ok(vec![None; prevout_count]);
    }
    if encoded.len() != prevout_count {
        return Err("hatch refund vector must match prevout count".into());
    }
    encoded
        .iter()
        .map(|value| {
            if value.is_empty() {
                Ok(None)
            } else {
                Ok(Some(hex32(value)?))
            }
        })
        .collect()
}

async fn verify_hatch_sweeps_not_claimed(
    ace_rpc_url: &str,
    policy: &InputSigningPolicy,
) -> Result<(), String> {
    let tx: bitcoin::Transaction =
        deserialize(&policy.canonical_unsigned_transaction).map_err(|e| e.to_string())?;
    if tx.input.len() != policy.input_hatch_refunds.len() {
        return Err("hatch origin vector must match inputs".into());
    }
    let client = reqwest::Client::new();
    for (input, refund) in tx.input.iter().zip(&policy.input_hatch_refunds) {
        if refund.is_none() {
            continue;
        }
        let txid = input.previous_output.txid;
        let response: serde_json::Value = client
            .post(ace_rpc_url)
            .json(&serde_json::json!({
                "jsonrpc": "2.0",
                "id": "ace-btc-signer-hatch",
                "method": "ace_isBitcoinDepositClaimed",
                "params": [txid.to_string(), input.previous_output.vout]
            }))
            .send()
            .await
            .map_err(|e| format!("independent ACE RPC unavailable: {e}"))?
            .error_for_status()
            .map_err(|e| e.to_string())?
            .json()
            .await
            .map_err(|e| e.to_string())?;
        if !response["error"].is_null() {
            return Err(format!(
                "independent ACE RPC rejected hatch claim query: {}",
                response["error"]
            ));
        }
        if response["result"].as_bool() == Some(true) {
            return Err(
                "hatch UTXO is already claimed on ACE; refusing to sign a second sweep".into(),
            );
        }
    }
    Ok(())
}

/// Read the on-chain vault and bound the sweep fee by *its* published
/// `max_hatch_sweep_fee_sats`, so the federation cannot sign a sweep that
/// `claim_deposit` will then refuse to honour (which would strand the peg-in).
/// The descriptor must also still match this signer's configured hatch tree,
/// otherwise the bound we just read belongs to a different vault.
async fn verify_hatch_fee_within_vault_bound(
    ace_rpc_url: &str,
    policy: &InputSigningPolicy,
) -> Result<ace_defi::bitcoin::BitcoinVaultDescriptor, String> {
    let requested_max_fee_sats = policy.max_fee_sats;
    let response: serde_json::Value = reqwest::Client::new()
        .post(ace_rpc_url)
        .json(&serde_json::json!({
            "jsonrpc": "2.0",
            "id": "ace-btc-signer-vault",
            "method": "ace_getBitcoinVault",
            "params": []
        }))
        .send()
        .await
        .map_err(|e| format!("independent ACE RPC unavailable: {e}"))?
        .error_for_status()
        .map_err(|e| e.to_string())?
        .json()
        .await
        .map_err(|e| e.to_string())?;
    if !response["error"].is_null() {
        return Err(format!(
            "independent ACE RPC rejected vault query: {}",
            response["error"]
        ));
    }
    let vault: Option<ace_defi::bitcoin::BitcoinVaultDescriptor> = serde_json::from_value(
        response
            .get("result")
            .cloned()
            .unwrap_or(serde_json::Value::Null),
    )
    .map_err(|_| "active Bitcoin vault is absent from independent ACE state".to_string())?;
    let vault = vault
        .ok_or_else(|| "active Bitcoin vault is absent from independent ACE state".to_string())?;
    if vault.taproot_output_key != policy.taproot_internal_key
        || vault.reclaim_csv_delta != policy.reclaim_csv_delta
    {
        return Err(
            "active Bitcoin vault no longer matches this signer's hatch configuration; \
             refusing to sign against another vault's fee bound"
                .into(),
        );
    }
    if requested_max_fee_sats > vault.max_hatch_sweep_fee_sats {
        return Err(format!(
            "hatch sweep fee {} exceeds on-chain vault bound {}",
            requested_max_fee_sats, vault.max_hatch_sweep_fee_sats
        ));
    }
    Ok(vault)
}

/// Refuse a sweep `claim_deposit` would refuse for good, so the sender keeps
/// the CSV refund path. The bridge service checks the same before it asks;
/// the signers check again because they do not trust the coordinator, which
/// would otherwise strand the peg-in if it is faulty or compromised. The
/// recipient comes from the peg-in's commitment. Signers sign only for the
/// active vault, which is never retired, so the retirement window is the
/// service's check alone.
async fn verify_hatch_claimable(
    ace_rpc_url: &str,
    policy: &InputSigningPolicy,
    deposit: &HatchDeposit,
    vault_version: u32,
) -> Result<(), String> {
    let sweep: bitcoin::Transaction =
        deserialize(&policy.canonical_unsigned_transaction).map_err(|e| e.to_string())?;
    let recipient = ace_model::account::AccountId(hex32(&deposit.recipient_hex)?);
    ace_btc_signer::verify_hatch_deposit(
        &sweep,
        &policy.prevouts[0],
        &hex::decode(&deposit.raw_tx_hex).map_err(|e| e.to_string())?,
        &hex32(&deposit.intent_hex)?,
        &recipient,
    )
    .map_err(|e| e.to_string())?;
    let response: serde_json::Value = reqwest::Client::new()
        .post(ace_rpc_url)
        .json(&serde_json::json!({
            "jsonrpc": "2.0",
            "id": "ace-btc-signer-claimability",
            "method": "ace_getBitcoinHatchClaimability",
            "params": [vault_version, hex::encode(recipient.as_bytes())]
        }))
        .send()
        .await
        .map_err(|e| format!("independent ACE RPC unavailable: {e}"))?
        .error_for_status()
        .map_err(|e| e.to_string())?
        .json()
        .await
        .map_err(|e| e.to_string())?;
    if !response["error"].is_null() {
        return Err(format!(
            "independent ACE RPC rejected claimability query: {}",
            response["error"]
        ));
    }
    let facts: ace_defi::bitcoin::BitcoinHatchClaimability =
        serde_json::from_value(response["result"].clone()).map_err(|e| e.to_string())?;
    let credited = sweep.output.first().map_or(0, |o| o.value.to_sat());
    match facts.permanent_blocker(None, credited) {
        Some(reason) => Err(format!("refusing a hatch sweep that can never be claimed: {reason}")),
        None => Ok(()),
    }
}

async fn verify_signing_not_paused(ace_rpc_url: &str) -> Result<(), String> {
    let response: serde_json::Value = reqwest::Client::new()
        .post(ace_rpc_url)
        .json(&serde_json::json!({
            "jsonrpc": "2.0",
            "id": "ace-btc-signer-controls",
            "method": "ace_getBitcoinBridgeControls",
            "params": []
        }))
        .send()
        .await
        .map_err(|e| format!("independent ACE RPC unavailable: {e}"))?
        .error_for_status()
        .map_err(|e| e.to_string())?
        .json()
        .await
        .map_err(|e| e.to_string())?;
    if !response["error"].is_null() {
        return Err(format!(
            "independent ACE RPC rejected bridge controls query: {}",
            response["error"]
        ));
    }
    // Missing controls fail closed, as `check_signing_enabled` does on chain.
    if response["result"]["signing_paused"].as_bool() != Some(false) {
        return Err("Bitcoin signing is paused in independent ACE state".into());
    }
    Ok(())
}

async fn verify_consensus_batch(ace_rpc_url: &str, unsigned_tx: &[u8]) -> Result<(), String> {
    let tx: bitcoin::Transaction = deserialize(unsigned_tx).map_err(|e| e.to_string())?;
    let txid = tx.compute_txid();
    let response: serde_json::Value = reqwest::Client::new()
        .post(ace_rpc_url)
        .json(&serde_json::json!({
            "jsonrpc": "2.0",
            "id": "ace-btc-signer",
            "method": "ace_getBitcoinWithdrawalBatch",
            "params": [txid.to_string()]
        }))
        .send()
        .await
        .map_err(|e| format!("independent ACE RPC unavailable: {e}"))?
        .error_for_status()
        .map_err(|e| e.to_string())?
        .json()
        .await
        .map_err(|e| e.to_string())?;
    if !response["error"].is_null() {
        return Err(format!(
            "independent ACE RPC rejected batch query: {}",
            response["error"]
        ));
    }
    let batch: ace_defi::bitcoin::BitcoinWithdrawalBatch = serde_json::from_value(
        response
            .get("result")
            .cloned()
            .unwrap_or(serde_json::Value::Null),
    )
    .map_err(|_| "withdrawal batch is absent from independent ACE state".to_string())?;
    if batch.txid != txid.to_byte_array()
        || batch.unsigned_transaction != unsigned_tx
        || batch.status != ace_defi::bitcoin::BitcoinWithdrawalStatus::Signing
    {
        return Err(
            "transaction is not the canonical Signing batch in independent ACE state".into(),
        );
    }
    let finality: serde_json::Value = reqwest::Client::new()
        .post(ace_rpc_url)
        .json(&serde_json::json!({
            "jsonrpc": "2.0",
            "id": "ace-btc-signer-finality",
            "method": "ace_getFinalityStatus",
            "params": [batch.updated_at]
        }))
        .send()
        .await
        .map_err(|e| format!("independent ACE finality RPC unavailable: {e}"))?
        .error_for_status()
        .map_err(|e| e.to_string())?
        .json()
        .await
        .map_err(|e| e.to_string())?;
    let finality_state = finality["result"]["state"].as_str().unwrap_or_default();
    if !finality_state.eq_ignore_ascii_case("hard") {
        return Err(format!(
            "ACE batch slot {} is not hard-finalized ({finality_state})",
            batch.updated_at
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ace_btc_signer::{authorize_key_spend, signing_package};
    use bitcoin::absolute::LockTime;
    use bitcoin::transaction::Version;
    use bitcoin::{Amount, OutPoint, Sequence, Transaction, TxIn, Txid, Witness};
    use std::collections::BTreeMap;
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;

    /// Serve one fixed JSON-RPC result to every request.
    async fn mock_ace_rpc(result: serde_json::Value) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let body = serde_json::json!({ "jsonrpc": "2.0", "id": 1, "result": result }).to_string();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let mut request = Vec::new();
                let mut buffer = [0u8; 4096];
                while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                    let read = stream.read(&mut buffer).await.unwrap();
                    request.extend_from_slice(&buffer[..read]);
                }
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(response.as_bytes()).await;
            }
        });
        url
    }

    /// Serve the result `results` gives for each request's JSON-RPC method.
    async fn mock_ace_rpc_by_method(results: serde_json::Value) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let mut request = Vec::new();
                let mut buffer = [0u8; 4096];
                let body = loop {
                    let read = stream.read(&mut buffer).await.unwrap();
                    request.extend_from_slice(&buffer[..read]);
                    let Some(end) = request.windows(4).position(|w| w == b"\r\n\r\n") else { continue };
                    let head = String::from_utf8_lossy(&request[..end]).to_ascii_lowercase();
                    let length: usize = head
                        .lines()
                        .find_map(|l| l.strip_prefix("content-length:"))
                        .map_or(0, |v| v.trim().parse().unwrap());
                    if request.len() >= end + 4 + length {
                        break request[end + 4..end + 4 + length].to_vec();
                    }
                };
                let call: serde_json::Value = serde_json::from_slice(&body).unwrap();
                let method = call["method"].as_str().unwrap();
                let body = serde_json::json!({ "jsonrpc": "2.0", "id": 1, "result": results[method] }).to_string();
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(response.as_bytes()).await;
            }
        });
        url
    }

    /// A hatch signer, a peg-in committing to recipient 0x11, its sweep, and the round1 request for it.
    fn hatch_round1(hatch_deposit: Option<serde_json::Value>) -> (Arc<Mutex<VaultSigner>>, String, serde_json::Value) {
        let (shares, _) = frost::keys::generate_with_dealer(
            2,
            2,
            frost::keys::IdentifierList::Default,
            &mut rand::rngs::OsRng,
        )
        .unwrap();
        let internal = [5u8; 32];
        let vault = ScriptBuf::from_bytes([vec![0x51, 0x20], vec![6; 32]].concat());
        let signer = VaultSigner::with_hatch(
            frost::keys::KeyPackage::try_from(shares.into_values().next().unwrap()).unwrap(),
            None,
            vault.clone(),
            internal,
            144,
            10_000,
            Box::<ace_btc_signer::MemorySessionJournal>::default(),
        );
        let hatch = TxOut { value: Amount::from_sat(50_000), script_pubkey: ScriptBuf::from_bytes(vec![0x51, 0x20, 7]) };
        let commitment = ace_defi::bitcoin::deposit_intent_commitment(&[9; 32], &ace_model::account::AccountId([0x11; 32]));
        let deposit = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint { txid: Txid::from_byte_array([3; 32]), vout: 0 },
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output: vec![
                hatch.clone(),
                TxOut {
                    value: Amount::ZERO,
                    script_pubkey: ScriptBuf::new_op_return(
                        bitcoin::script::PushBytesBuf::try_from(commitment.to_vec()).unwrap(),
                    ),
                },
            ],
        };
        let sweep = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint { txid: deposit.compute_txid(), vout: 0 },
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output: vec![TxOut { value: Amount::from_sat(49_000), script_pubkey: vault.clone() }],
        };
        let mut request = serde_json::json!({
            "method": "round1",
            "session_id_hex": hex::encode([8u8; 32]),
            "unsigned_tx_hex": hex::encode(bitcoin::consensus::serialize(&sweep)),
            "prevouts_hex": [hex::encode(bitcoin::consensus::serialize(&hatch))],
            "input_index": 0,
            "requested_max_fee_sats": 1_000,
            "input_hatch_refunds_hex": [hex::encode([4u8; 32])],
        });
        let deposit = hatch_deposit.unwrap_or_else(|| {
            serde_json::json!({
                "raw_tx_hex": hex::encode(bitcoin::consensus::serialize(&deposit)),
                "intent_hex": hex::encode([9u8; 32]),
                "recipient_hex": hex::encode([0x11u8; 32]),
            })
        });
        if !deposit.is_null() {
            request["hatch_deposit"] = deposit;
        }
        let vault_descriptor = ace_defi::bitcoin::BitcoinVaultDescriptor {
            version: 1,
            network: ace_defi::bitcoin::BitcoinNetwork::Regtest,
            script_pubkey: vault.to_bytes(),
            max_deposit_sats: 1_000_000,
            coordinator: ace_model::account::AccountId([1; 32]),
            taproot_output_key: internal,
            signer_threshold: 2,
            signer_count: 2,
            reclaim_csv_delta: 144,
            max_hatch_sweep_fee_sats: 10_000,
        };
        let results = serde_json::json!({
            "ace_isBitcoinDepositClaimed": false,
            "ace_getBitcoinVault": vault_descriptor,
            "ace_getBitcoinHatchClaimability": {
                "retired_at_height": null,
                "retirement_grace_blocks": 144,
                "recipient_archived": false,
                "max_single_deposit_sats": u64::MAX,
            },
        });
        (Arc::new(Mutex::new(signer)), request.to_string(), results)
    }

    /// round1 of a hatch sweep must refuse a peg-in whose recipient is archived.
    #[tokio::test]
    async fn round1_refuses_a_hatch_sweep_for_an_archived_recipient() {
        let (signer, request, mut results) = hatch_round1(None);
        results["ace_getBitcoinHatchClaimability"]["recipient_archived"] = serde_json::json!(true);
        let rpc = mock_ace_rpc_by_method(results).await;
        let error = handle(&request, &signer, &rpc).await.unwrap_err();
        assert!(error.contains("archived"), "{error}");
    }

    /// round1 of a hatch sweep must refuse a request that does not name its peg-in.
    #[tokio::test]
    async fn round1_refuses_a_hatch_sweep_without_its_peg_in() {
        let (signer, request, results) = hatch_round1(Some(serde_json::Value::Null));
        let rpc = mock_ace_rpc_by_method(results).await;
        let error = handle(&request, &signer, &rpc).await.unwrap_err();
        assert!(error.contains("must name the peg-in"), "{error}");
    }

    /// The signing pause was checked only when a batch entered Signing, so a session
    /// already past round 1 still released its share after the pause. Round 2 must refuse
    /// while the pause is on and keep the session for when it is lifted.
    #[tokio::test]
    async fn round2_refuses_a_share_while_signing_is_paused() {
        let vault = ScriptBuf::from_bytes(vec![0x51]);
        let prevout = TxOut {
            value: Amount::from_sat(10_000),
            script_pubkey: vault.clone(),
        };
        let tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint {
                    txid: Txid::from_byte_array([1; 32]),
                    vout: 0,
                },
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(9_000),
                script_pubkey: vault.clone(),
            }],
        };
        let policy = InputSigningPolicy::pooled(
            bitcoin::consensus::serialize(&tx),
            vec![prevout],
            0,
            vault.clone(),
            1_000,
        );
        let digest = authorize_key_spend(&policy).unwrap();
        let (shares, _) = frost::keys::generate_with_dealer(
            2,
            2,
            frost::keys::IdentifierList::Default,
            &mut rand::rngs::OsRng,
        )
        .unwrap();
        let session = [7u8; 32];
        let mut signers = Vec::new();
        let mut commitments = BTreeMap::new();
        for share in shares.into_values() {
            let mut signer = VaultSigner::new(
                frost::keys::KeyPackage::try_from(share).unwrap(),
                None,
                vault.clone(),
                1_000,
            );
            commitments.insert(signer.identifier(), signer.round1(session, &policy).unwrap());
            signers.push(Arc::new(Mutex::new(signer)));
        }
        let request = serde_json::json!({
            "method": "round2",
            "session_id_hex": hex::encode(session),
            "signing_package_hex": hex::encode(signing_package(commitments, digest).serialize().unwrap()),
        })
        .to_string();

        let paused = mock_ace_rpc(serde_json::json!({ "signing_paused": true })).await;
        let error = handle(&request, &signers[0], &paused).await.unwrap_err();
        assert!(error.contains("paused"), "{error}");

        let resumed = mock_ace_rpc(serde_json::json!({ "signing_paused": false })).await;
        assert!(handle(&request, &signers[0], &resumed).await.is_ok());
    }
}
