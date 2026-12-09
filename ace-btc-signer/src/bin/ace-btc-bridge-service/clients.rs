//! The service's real counterparts: Bitcoin Core RPC (cookie auth), the ACE
//! RPC with the service's two signing accounts, and the signer daemons'
//! Unix sockets.

use std::path::PathBuf;
use std::time::{Duration, Instant};

use ace_btc_signer::dkg::{Identifier, PublicKeyPackage};
use ace_runtime::types::attestation::Attestation;
use ace_runtime::types::transaction::Transaction as AceTransaction;
use bitcoin::{Transaction, TxOut};
use serde_json::{json, Value};
use zeroize::Zeroizing;

use crate::ops::{self, SignerLink, SocketLink};
use crate::service::{
    display_hex, Ace, AceTip, Batch, BitcoinChain, Result, SendError, Signer, Signers, Vault, VaultUtxo, Withdrawal,
};

fn http() -> reqwest::blocking::Client {
    reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(60))
        .build()
        .expect("HTTP client")
}

pub struct BitcoinCore {
    pub url: String,
    pub cookie: PathBuf,
    client: reqwest::blocking::Client,
}

impl BitcoinCore {
    pub fn new(url: String, cookie: PathBuf) -> Self {
        // bitcoind closes idle keep-alive connections before the next poll, so none are kept.
        let client = reqwest::blocking::Client::builder()
            .timeout(Duration::from_secs(60))
            .pool_max_idle_per_host(0)
            .build()
            .expect("HTTP client");
        Self { url, cookie, client }
    }

    fn call(&self, method: &str, params: Value) -> Result<Value> {
        self.call_with_error(method, params)?
            .map_err(|error| format!("bitcoind {method}: {error}"))
    }

    /// The result, or the node's JSON-RPC error object; `Err` only when no answer came.
    fn call_with_error(&self, method: &str, params: Value) -> Result<std::result::Result<Value, Value>> {
        // The node rewrites its cookie on every start, so it is read per call.
        let cookie = std::fs::read_to_string(&self.cookie).map_err(|e| format!("{}: {e}", self.cookie.display()))?;
        let (user, password) = cookie.trim().split_once(':').ok_or("malformed RPC cookie")?;
        let body: Value = self
            .client
            .post(&self.url)
            .basic_auth(user, Some(password))
            .json(&json!({"jsonrpc": "1.0", "id": "ace-btc-bridge", "method": method, "params": params}))
            .send()
            .and_then(|r| r.json())
            .map_err(|e| format!("bitcoind {method}: {e}"))?;
        if !body["error"].is_null() {
            return Ok(Err(body["error"].clone()));
        }
        Ok(Ok(body["result"].clone()))
    }

    fn string(&self, method: &str, params: Value) -> Result<String> {
        self.call(method, params)?
            .as_str()
            .map(str::to_string)
            .ok_or_else(|| format!("bitcoind {method}: not a string"))
    }
}

impl BitcoinChain for BitcoinCore {
    fn tip_height(&self) -> Result<u64> {
        self.call("getblockcount", json!([]))?.as_u64().ok_or_else(|| "getblockcount".into())
    }
    fn block_hash(&self, height: u64) -> Result<String> {
        self.string("getblockhash", json!([height]))
    }
    fn header_info(&self, hash: &str) -> Result<(u64, i64, String)> {
        let h = self.call("getblockheader", json!([hash, true]))?;
        Ok((
            h["height"].as_u64().ok_or("header height")?,
            h["confirmations"].as_i64().ok_or("header confirmations")?,
            h["previousblockhash"].as_str().unwrap_or_default().to_string(),
        ))
    }
    fn header_hex(&self, hash: &str) -> Result<String> {
        self.string("getblockheader", json!([hash, false]))
    }
    fn block_txids(&self, hash: &str) -> Result<Vec<String>> {
        let block = self.call("getblock", json!([hash, 1]))?;
        Ok(block["tx"]
            .as_array()
            .ok_or("getblock tx")?
            .iter()
            .filter_map(|t| t.as_str().map(str::to_string))
            .collect())
    }
    fn raw_block(&self, hash: &str) -> Result<String> {
        self.string("getblock", json!([hash, 0]))
    }
    fn raw_transaction(&self, txid: &str, block: &str) -> Result<String> {
        self.string("getrawtransaction", json!([txid, false, block]))
    }
    fn txout_proof(&self, txid: &str, block: &str) -> Result<String> {
        self.string("gettxoutproof", json!([[txid], block]))
    }
    fn fee_rate(&self) -> Result<f64> {
        // BTC per kvB to sat per vB.
        self.call("estimatesmartfee", json!([3]))?["feerate"]
            .as_f64()
            .map(|btc_per_kvb| btc_per_kvb * 100_000.0)
            .ok_or_else(|| "no fee estimate".into())
    }
    fn send(&self, raw_hex: &str) -> std::result::Result<(), SendError> {
        match self.call_with_error("sendrawtransaction", json!([raw_hex])).map_err(SendError::Other)? {
            Ok(_) => Ok(()),
            Err(error) => classify_send_error(&error),
        }
    }
}

/// Classify a `sendrawtransaction` refusal by Bitcoin Core's reject reasons
/// (`src/validation.cpp` `MemPoolAccept`, `src/node/transaction.cpp`):
/// - The node already has this txid: error code -27 (RPC_VERIFY_ALREADY_IN_CHAIN, "Transaction
///   already in block chain" / "outputs already in utxo set"), `txn-already-in-mempool`,
///   `txn-already-known`, and `txn-same-nonwitness-data-in-mempool` (same txid, other
///   witness). The broadcast has done its job.
/// - Refused for the fee alone: `min relay fee not met`, `mempool min fee not met`,
///   `insufficient fee` (a BIP-125 replacement paying too little) and `mempool full`
///   (evicted by fee rate when the mempool is trimmed).
/// - Anything else (missing or spent inputs, policy, a lost connection) is not about the fee.
/// `error` is the node's JSON-RPC error object, `{"code": .., "message": ..}`.
pub fn classify_send_error(error: &Value) -> std::result::Result<(), SendError> {
    const RPC_VERIFY_ALREADY_IN_CHAIN: i64 = -27;
    const KNOWN: [&str; 3] = ["txn-already-in-mempool", "txn-already-known", "txn-same-nonwitness-data-in-mempool"];
    const FEE: [&str; 4] = ["min relay fee not met", "mempool min fee not met", "insufficient fee", "mempool full"];
    let code = error["code"].as_i64();
    let message = error["message"].as_str().unwrap_or_default();
    if code == Some(RPC_VERIFY_ALREADY_IN_CHAIN) || KNOWN.iter().any(|k| message.contains(k)) {
        Ok(())
    } else if FEE.iter().any(|k| message.contains(k)) {
        Err(SendError::FeeTooLow(format!("bitcoind sendrawtransaction: {error}")))
    } else {
        Err(SendError::Other(format!("bitcoind sendrawtransaction: {error}")))
    }
}

/// An ACE-GF account the service signs with; the mnemonic never leaves this process.
pub struct AceAccount {
    pub mnemonic: Zeroizing<String>,
    pub passphrase: Zeroizing<String>,
    pub id_com: [u8; 32],
}

impl AceAccount {
    pub fn from_env(mnemonic_var: &str, passphrase_var: &str, chain_id: u32) -> Result<Self> {
        let mnemonic = Zeroizing::new(std::env::var(mnemonic_var).map_err(|_| format!("{mnemonic_var} is not set"))?);
        let passphrase = Zeroizing::new(std::env::var(passphrase_var).unwrap_or_default());
        let id_com = acegf::native_prove::native_identity_id_from_mnemonic(mnemonic.trim(), &passphrase, chain_id)?;
        Ok(Self { mnemonic, passphrase, id_com })
    }
}

pub struct AceRpc {
    pub url: String,
    pub chain_id: u32,
    pub founder: AceAccount,
    pub claimer: AceAccount,
    client: reqwest::blocking::Client,
}

impl AceRpc {
    pub fn new(url: String, chain_id: u32, founder: AceAccount, claimer: AceAccount) -> Self {
        Self { url, chain_id, founder, claimer, client: http() }
    }

    fn call(&self, method: &str, params: Value) -> Result<Value> {
        let body: Value = self
            .client
            .post(&self.url)
            .json(&json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}))
            .send()
            .and_then(|r| r.json())
            .map_err(|e| format!("{method}: {e}"))?;
        if !body["error"].is_null() {
            return Err(format!("{method}: {}", body["error"]));
        }
        Ok(body["result"].clone())
    }

    fn account(&self, who: Signer) -> &AceAccount {
        match who {
            Signer::Founder => &self.founder,
            Signer::Claimer => &self.claimer,
        }
    }

    fn parse<T: serde::de::DeserializeOwned>(&self, method: &str, value: Value) -> Result<Option<T>> {
        if value.is_null() {
            return Ok(None);
        }
        serde_json::from_value(value).map(Some).map_err(|e| format!("{method}: {e}"))
    }
}

fn hash_display(value: &Value) -> Result<String> {
    let bytes: [u8; 32] = serde_json::from_value(value.clone()).map_err(|e| format!("tip hash: {e}"))?;
    Ok(display_hex(&bytes))
}

impl Ace for AceRpc {
    fn vault(&self) -> Result<Vault> {
        self.parse("ace_getBitcoinVault", self.call("ace_getBitcoinVault", json!([]))?)?
            .ok_or_else(|| "no active Bitcoin vault".into())
    }
    fn tip(&self) -> Result<AceTip> {
        let tip = self.call("ace_getBitcoinTip", json!([]))?;
        Ok(AceTip {
            height: tip["height"].as_u64().ok_or("ACE Bitcoin tip height")?,
            hash: hash_display(&tip["hash"])?,
            finalized_height: tip["finalized_height"].as_u64().ok_or("ACE finalized height")?,
        })
    }
    fn nonce(&self, who: Signer) -> Result<u64> {
        let account = self.call("ace_getAccount", json!([hex::encode(self.account(who).id_com)]))?;
        account["pending_nonce"]
            .as_u64()
            .or_else(|| account["nonce"].as_u64())
            .ok_or_else(|| format!("{who:?} account has no nonce"))
    }
    fn submit(&self, who: Signer, payload: &[u8]) -> Result<String> {
        let account = self.account(who);
        let slot = self.call("eth_blockNumber", json!([]))?;
        let slot = u32::from_str_radix(slot.as_str().ok_or("eth_blockNumber")?.trim_start_matches("0x"), 16)
            .map_err(|e| e.to_string())?;
        let wire = acegf::chain_sign::ace_build_auth_credential_v2_ml_dsa_44_wallet(
            account.mnemonic.trim(),
            &account.passphrase,
            payload,
            &account.id_com,
            self.chain_id,
            slot,
            &[0u8; 16],
        )
        .map_err(|e| format!("ACE-GF signing failed: {e:?}"))?;
        let attestation = Attestation::from_bytes(&wire).map_err(str::to_string)?;
        let tx = AceTransaction::new(payload.to_vec(), attestation);
        let hash = self.call("ace_sendTransaction", json!([hex::encode(tx.to_bytes())]))?;
        let hash = hash.as_str().ok_or("ace_sendTransaction returned no hash")?.trim_start_matches("0x").to_string();
        let deadline = Instant::now() + Duration::from_secs(90);
        while Instant::now() < deadline {
            if let Ok(receipt) = self.call("ace_getTransactionReceipt", json!([hash])) {
                if !receipt.is_null() {
                    return if receipt["status"].as_bool() == Some(true) {
                        Ok(hash)
                    } else {
                        Err(format!("ACE transaction {hash} failed: {}", receipt["error"]))
                    };
                }
            }
            std::thread::sleep(Duration::from_secs(1));
        }
        Err(format!("no receipt for ACE transaction {hash}"))
    }
    fn plan_hatch_claim(&self, params: Value) -> Result<Value> {
        self.call("ace_planBitcoinHatchClaim", params)
    }
    fn hatch_claimability(&self, vault_version: u32, recipient: &str) -> Result<ace_defi::bitcoin::BitcoinHatchClaimability> {
        self.parse("ace_getBitcoinHatchClaimability", self.call("ace_getBitcoinHatchClaimability", json!([vault_version, recipient]))?)?
            .ok_or_else(|| "ace_getBitcoinHatchClaimability returned nothing".into())
    }
    fn is_claimed(&self, txid: &str, vout: u32) -> Result<bool> {
        self.call("ace_isBitcoinDepositClaimed", json!([txid, vout]))?
            .as_bool()
            .ok_or_else(|| "ace_isBitcoinDepositClaimed".into())
    }
    fn open_bitcoin_withdrawal_ids(&self) -> Result<Vec<u64>> {
        let mut ids = Vec::new();
        let mut start = 0u64;
        loop {
            let page = self.call("ace_getPendingWithdrawalsPage", json!([start, 1_000]))?;
            for w in page["withdrawals"].as_array().ok_or("ace_getPendingWithdrawalsPage withdrawals")? {
                if w["asset"]["Native"] == "Bitcoin" {
                    ids.push(w["withdrawal_id"].as_u64().ok_or("ace_getPendingWithdrawalsPage withdrawal_id")?);
                }
            }
            let next = page["next_index"].as_u64().ok_or("ace_getPendingWithdrawalsPage next_index")?;
            if next >= page["total_indexed"].as_u64().ok_or("ace_getPendingWithdrawalsPage total_indexed")? {
                ids.sort_unstable();
                return Ok(ids);
            }
            start = next;
        }
    }
    fn withdrawal(&self, id: u64) -> Result<Option<Withdrawal>> {
        self.parse("ace_getBitcoinWithdrawal", self.call("ace_getBitcoinWithdrawal", json!([id]))?)
    }
    fn batch(&self, txid_display: &str) -> Result<Option<Batch>> {
        self.parse(
            "ace_getBitcoinWithdrawalBatch",
            self.call("ace_getBitcoinWithdrawalBatch", json!([txid_display]))?,
        )
    }
    fn vault_utxos(&self) -> Result<Vec<VaultUtxo>> {
        Ok(self
            .parse("ace_getBitcoinVaultUtxos", self.call("ace_getBitcoinVaultUtxos", json!([]))?)?
            .unwrap_or_default())
    }
}

/// Try each `threshold`-sized subset of `members`, in order, until `attempt` succeeds,
/// so one signer that refuses does not fail the signing; the last error otherwise.
pub fn with_any_subset<M: Clone, T>(
    members: &[M],
    threshold: usize,
    mut attempt: impl FnMut(&[M]) -> Result<T>,
) -> Result<T> {
    if threshold == 0 || members.len() < threshold {
        return Err(format!("{} of {threshold} signers reachable", members.len()));
    }
    let mut picked: Vec<usize> = (0..threshold).collect();
    loop {
        let subset: Vec<M> = picked.iter().map(|i| members[*i].clone()).collect();
        let error = match attempt(&subset) {
            Ok(value) => return Ok(value),
            Err(e) => e,
        };
        // Next combination in lexicographic order.
        let Some(slot) = (0..threshold).rev().find(|&k| picked[k] < members.len() - threshold + k) else {
            return Err(error);
        };
        picked[slot] += 1;
        for k in slot + 1..threshold {
            picked[k] = picked[k - 1] + 1;
        }
    }
}

/// The signer daemons' sockets; a signing tries subsets of `threshold` reachable signers.
pub struct SocketSigners {
    pub public: PublicKeyPackage,
    pub sockets: Vec<(u16, String)>,
    pub threshold: usize,
}

impl Signers for SocketSigners {
    fn sign(&self, unsigned_tx: &[u8], prevouts: &[TxOut], hatch: Option<&ops::HatchSweep>, max_fee_sats: u64) -> Result<Transaction> {
        let reachable: Vec<&(u16, String)> =
            self.sockets.iter().filter(|(_, path)| std::os::unix::net::UnixStream::connect(path).is_ok()).collect();
        with_any_subset(&reachable, self.threshold, |subset| {
            let mut links: Vec<(Identifier, Box<dyn SignerLink>)> = Vec::new();
            for (id, path) in subset {
                links.push((Identifier::try_from(*id).map_err(|e| e.to_string())?, Box::new(SocketLink::connect(path)?)));
            }
            ops::sign_transaction(&self.public, &mut links, unsigned_tx, prevouts, hatch, max_fee_sats)
        })
    }
    fn reachable(&self) -> usize {
        self.sockets
            .iter()
            .filter(|(_, path)| std::os::unix::net::UnixStream::connect(path).is_ok())
            .count()
    }
}
