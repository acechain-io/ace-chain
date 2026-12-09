//! Deposit and withdrawal state machine of the bridge service.
//! Every external system is behind a trait, so the tests drive the same cycle
//! against an in-memory Bitcoin chain, ACE and in-process FROST signers.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub use ace_defi::bitcoin::VaultUtxo;
use ace_defi::bitcoin::{
    deposit_intent_commitment, hatch_script_pubkey_parts, select_vault_inputs, BitcoinHatchClaimability,
    BitcoinNetwork, BitcoinWithdrawalStatus, BtcWithdrawalProof, BITCOIN_DUST_SATS,
};
use ace_defi::{
    build_bitcoin_headers_payload, build_bitcoin_system_payload, BitcoinBatchStatusRequest,
    BitcoinBuildBatchRequest, BitcoinReplaceBatchRequest, BitcoinWithdrawalProofRequest,
    OP_BITCOIN_BATCH_STATUS, OP_BITCOIN_BUILD_BATCH, OP_BITCOIN_REPLACE_BATCH,
    OP_BITCOIN_WITHDRAWAL_PROOF,
};
use ace_model::account::AccountId;
use bitcoin::consensus::{deserialize, serialize};
use bitcoin::hashes::{sha256d, Hash as _};
use bitcoin::{Amount, Block, ScriptBuf, Transaction, TxOut, Txid};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::ops;

pub type Result<T> = std::result::Result<T, String>;

/// Confirmations the light client requires (ace-defi light client `confirmation_depth` on testnet).
pub const CONFIRMATIONS_REQUIRED: u64 = 6;
/// A registration not seen in a block within this many blocks is dropped (plan section 8.2).
pub const REGISTRATION_EXPIRY_BLOCKS: u64 = 288;
/// Registrations per hour from one client address and for one recipient (plan section 8.1).
pub const REGISTRATIONS_PER_HOUR: usize = 20;
/// Headers per relay transaction (ace-defi `MAX_BITCOIN_HEADERS_PER_TX`).
const HEADERS_PER_TX: u64 = 256;
/// Relay transactions per cycle, so one cycle does not hold the founder nonce for long.
const RELAY_TXS_PER_CYCLE: usize = 8;
/// Virtual size of a hatch sweep: one key-path input, one P2TR output.
const SWEEP_VBYTES: f64 = 111.0;
/// Withdrawals per batch (ace-defi `MAX_WITHDRAWALS_PER_BATCH`).
const WITHDRAWALS_PER_BATCH: usize = 255;
/// Bitcoin Core's default minimum relay fee rate, in sat/vB.
const MIN_RELAY_SAT_PER_VB: f64 = 1.0;

/// Virtual size bound of a payout batch: Taproot key-path inputs (57.5 vB)
/// and standard outputs (at most 43 vB).
fn batch_vbytes(inputs: usize, outputs: usize) -> f64 {
    11.0 + 58.0 * inputs as f64 + 43.0 * outputs as f64
}

/// The ACE accounts the service signs with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Signer {
    /// Bridge-control authority and vault coordinator: header relay and payout batches.
    Founder,
    /// A separate funded account that submits the permissionless 0x16 claims.
    Claimer,
}

pub trait BitcoinChain {
    fn tip_height(&self) -> Result<u64>;
    /// Display-order hash of the main-chain block at `height`.
    fn block_hash(&self, height: u64) -> Result<String>;
    /// The block's height and confirmations (-1 when it left the main chain), and its parent.
    fn header_info(&self, hash: &str) -> Result<(u64, i64, String)>;
    fn header_hex(&self, hash: &str) -> Result<String>;
    fn block_txids(&self, hash: &str) -> Result<Vec<String>>;
    fn raw_block(&self, hash: &str) -> Result<String>;
    fn raw_transaction(&self, txid: &str, block: &str) -> Result<String>;
    fn txout_proof(&self, txid: &str, block: &str) -> Result<String>;
    /// Fee rate for confirmation within a few blocks, in sat/vB.
    fn fee_rate(&self) -> Result<f64>;
    /// Broadcast; a transaction whose txid the node already has, in its mempool or chain, is not an error.
    fn send(&self, raw_hex: &str) -> std::result::Result<(), SendError>;
}

/// Why the Bitcoin node refused a broadcast.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SendError {
    /// Refused for its fee alone: a replacement paying more can be relayed.
    FeeTooLow(String),
    Other(String),
}

impl From<SendError> for String {
    fn from(e: SendError) -> String {
        match e {
            SendError::FeeTooLow(e) | SendError::Other(e) => e,
        }
    }
}

pub trait Ace {
    fn vault(&self) -> Result<Vault>;
    fn tip(&self) -> Result<AceTip>;
    fn nonce(&self, who: Signer) -> Result<u64>;
    /// Sign as `who`, submit, and wait for a successful receipt; returns the transaction hash.
    fn submit(&self, who: Signer, payload: &[u8]) -> Result<String>;
    fn plan_hatch_claim(&self, params: Value) -> Result<Value>;
    fn is_claimed(&self, txid: &str, vout: u32) -> Result<bool>;
    /// `recipient` is the hex ACE account id.
    fn hatch_claimability(&self, vault_version: u32, recipient: &str) -> Result<BitcoinHatchClaimability>;
    /// Ids of the Bitcoin withdrawals ACE still lists as open (not yet finalized), in ascending order.
    fn open_bitcoin_withdrawal_ids(&self) -> Result<Vec<u64>>;
    fn withdrawal(&self, id: u64) -> Result<Option<Withdrawal>>;
    fn batch(&self, txid_display: &str) -> Result<Option<Batch>>;
    fn vault_utxos(&self) -> Result<Vec<VaultUtxo>>;
}

pub trait Signers {
    /// Collect a threshold of FROST signatures over every input (ops::sign_transaction).
    fn sign(
        &self,
        unsigned_tx: &[u8],
        prevouts: &[TxOut],
        hatch: Option<&ops::HatchSweep>,
        max_fee_sats: u64,
    ) -> Result<Transaction>;
    fn reachable(&self) -> usize;
}

#[derive(Debug, Clone, Deserialize)]
pub struct Vault {
    pub version: u32,
    pub network: String,
    pub script_pubkey: Vec<u8>,
    pub taproot_output_key: [u8; 32],
    pub max_deposit_sats: u64,
    pub reclaim_csv_delta: u16,
    pub max_hatch_sweep_fee_sats: u64,
    pub signer_threshold: u16,
}

#[derive(Debug, Clone)]
pub struct AceTip {
    pub height: u64,
    /// Display order.
    pub hash: String,
    pub finalized_height: u64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Withdrawal {
    pub withdrawal_id: u64,
    pub amount_sats: u64,
    pub fee_budget_sats: u64,
    pub status: BitcoinWithdrawalStatus,
    /// Internal byte order.
    pub batch_txid: Option<[u8; 32]>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Batch {
    pub input_outpoints: Vec<([u8; 32], u32)>,
    pub unsigned_transaction: Vec<u8>,
    pub fee_sats: u64,
    pub status: BitcoinWithdrawalStatus,
    /// The batch this one replaced (BIP-125), if any.
    pub replaces: Option<[u8; 32]>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DepositState {
    Registered,
    Confirming,
    Sweeping,
    Claimed,
    Rejected,
    Expired,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockRef {
    pub hash: String,
    pub height: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Deposit {
    pub txid: String,
    pub vout: u32,
    pub amount_sats: u64,
    pub intent: String,
    pub recipient: String,
    pub refund_xonly: String,
    pub vault_version: u32,
    pub hatch_script_hex: String,
    pub state: DepositState,
    pub registered_height: u64,
    pub block: Option<BlockRef>,
    /// Fixed before signing so a retried sweep keeps the same txid.
    pub sweep_unsigned_hex: Option<String>,
    pub sweep_fee_sats: Option<u64>,
    pub sweep_signed_hex: Option<String>,
    pub sweep_txid: Option<String>,
    pub sweep_block: Option<BlockRef>,
    pub credited_sats: Option<u64>,
    pub claim_tx: Option<String>,
    pub error: Option<String>,
}

/// A payout batch this service broadcast, keyed by its display txid.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Payout {
    pub signed_hex: Option<String>,
    pub block: Option<BlockRef>,
}

/// The ACE chain and Bitcoin vault a state file was written for. ACE withdrawal ids restart on a new chain,
/// and deposits and payouts belong to one vault, so state written for another chain or vault does not apply.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StateOwner {
    pub ace_chain_id: u32,
    pub vault_version: u32,
    pub taproot_output_key: String,
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct State {
    #[serde(default)]
    pub owner: Option<StateOwner>,
    /// Highest Bitcoin block scanned for watched transactions.
    pub scan_height: Option<u64>,
    /// Hash of the block at `scan_height`, to notice a reorg that replaced scanned blocks.
    #[serde(default)]
    pub scan_hash: Option<String>,
    pub deposits: BTreeMap<String, Deposit>,
    pub payouts: BTreeMap<String, Payout>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Health {
    pub ok: bool,
    pub bitcoin_height: Option<u64>,
    pub ace_bitcoin_height: Option<u64>,
    pub ace_finalized_height: Option<u64>,
    pub signers_reachable: usize,
    pub last_cycle_unix: Option<u64>,
    pub last_error: Option<String>,
}

/// Registration request body (plan section 8.1).
#[derive(Debug, Clone, Deserialize)]
pub struct Registration {
    pub txid: String,
    pub vout: u32,
    pub amount_sats: u64,
    pub intent: String,
    pub recipient: String,
    pub refund_xonly: String,
}

/// Registration refused: the HTTP status and the reason.
#[derive(Debug, PartialEq, Eq)]
pub struct Refusal(pub u16, pub String);

fn hex32(name: &str, value: &str) -> Result<[u8; 32]> {
    let bytes = hex::decode(value).map_err(|_| format!("{name} is not hex"))?;
    bytes
        .try_into()
        .map_err(|_| format!("{name} must be 32 bytes"))
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Display-order hex of an internal-order hash.
pub fn display_hex(internal: &[u8; 32]) -> String {
    let mut bytes = *internal;
    bytes.reverse();
    hex::encode(bytes)
}

fn network(name: &str) -> Result<BitcoinNetwork> {
    Ok(match name {
        "Mainnet" => BitcoinNetwork::Mainnet,
        "Testnet3" => BitcoinNetwork::Testnet3,
        "Testnet4" => BitcoinNetwork::Testnet4,
        "Signet" => BitcoinNetwork::Signet,
        "Regtest" => BitcoinNetwork::Regtest,
        other => return Err(format!("unknown Bitcoin network {other}")),
    })
}

/// Check a registration against the active hatch vault and recompute its hatch output script.
pub fn validate_registration(
    r: &Registration,
    vault: &Vault,
    registered_height: u64,
) -> std::result::Result<Deposit, Refusal> {
    let bad = |m: String| Refusal(400, m);
    let txid = r.txid.to_ascii_lowercase();
    if Txid::from_str(&txid).is_err() || txid.len() != 64 {
        return Err(bad("txid must be 64 hex characters".into()));
    }
    hex32("intent", &r.intent).map_err(bad)?;
    hex32("recipient", &r.recipient).map_err(bad)?;
    let refund = hex32("refund_xonly", &r.refund_xonly).map_err(bad)?;
    if vault.reclaim_csv_delta == 0 {
        return Err(Refusal(503, "the active Bitcoin vault is not a hatch vault".into()));
    }
    let minimum = vault.max_hatch_sweep_fee_sats + BITCOIN_DUST_SATS;
    if r.amount_sats <= minimum || r.amount_sats > vault.max_deposit_sats {
        return Err(bad(format!(
            "amount_sats must exceed {minimum} and be at most {}",
            vault.max_deposit_sats
        )));
    }
    let script = hatch_script_pubkey_parts(&vault.taproot_output_key, &refund, vault.reclaim_csv_delta)
        .map_err(|_| bad("refund_xonly is not a valid x-only key".into()))?;
    Ok(Deposit {
        txid,
        vout: r.vout,
        amount_sats: r.amount_sats,
        intent: r.intent.to_ascii_lowercase(),
        recipient: r.recipient.to_ascii_lowercase(),
        refund_xonly: r.refund_xonly.to_ascii_lowercase(),
        vault_version: vault.version,
        hatch_script_hex: hex::encode(script.as_bytes()),
        state: DepositState::Registered,
        registered_height,
        block: None,
        sweep_unsigned_hex: None,
        sweep_fee_sats: None,
        sweep_signed_hex: None,
        sweep_txid: None,
        sweep_block: None,
        credited_sats: None,
        claim_tx: None,
        error: None,
    })
}

/// Why a mined deposit transaction cannot be swept for its registration, if it cannot.
pub fn deposit_mismatch(d: &Deposit, tx: &Transaction) -> Option<String> {
    let expected = TxOut {
        value: Amount::from_sat(d.amount_sats),
        script_pubkey: ScriptBuf::from_bytes(hex::decode(&d.hatch_script_hex).ok()?),
    };
    if tx.output.get(d.vout as usize) != Some(&expected) {
        return Some("the registered output does not pay the hatch address the registered amount".into());
    }
    let intent = hex32("intent", &d.intent).ok()?;
    let recipient = AccountId(hex32("recipient", &d.recipient).ok()?);
    let mut commitment = vec![0x6a, 0x20];
    commitment.extend_from_slice(&deposit_intent_commitment(&intent, &recipient));
    let committed = tx
        .output
        .iter()
        .filter(|o| o.value == Amount::ZERO && o.script_pubkey.as_bytes() == commitment.as_slice())
        .count();
    (committed != 1).then(|| "the deposit does not commit to the registered intent and recipient".into())
}

/// Merkle branch of the transaction at `index` (same construction as ace-rpc's
/// bitcoin_build_withdrawal_proof example and ace-defi-relayer `merkle_branch`).
fn merkle_branch(txids: &[[u8; 32]], index: usize) -> Vec<[u8; 32]> {
    let mut level = txids.to_vec();
    let mut cursor = index;
    let mut branch = Vec::new();
    while level.len() > 1 {
        if level.len() % 2 == 1 {
            level.push(*level.last().expect("non-empty level"));
        }
        branch.push(level[cursor ^ 1]);
        level = level
            .chunks_exact(2)
            .map(|pair| {
                let mut bytes = [0u8; 64];
                bytes[..32].copy_from_slice(&pair[0]);
                bytes[32..].copy_from_slice(&pair[1]);
                sha256d::Hash::hash(&bytes).to_byte_array()
            })
            .collect();
        cursor /= 2;
    }
    branch
}

/// The finalize proof of a payout transaction from its raw block.
pub fn withdrawal_proof(raw_block: &[u8], txid: Txid, network: BitcoinNetwork) -> Result<BtcWithdrawalProof> {
    let block: Block = deserialize(raw_block).map_err(|e| format!("invalid block: {e}"))?;
    let index = block
        .txdata
        .iter()
        .position(|tx| tx.compute_txid() == txid)
        .ok_or("payout transaction is not in its block")?;
    let txids: Vec<[u8; 32]> = block
        .txdata
        .iter()
        .map(|tx| tx.compute_txid().to_byte_array())
        .collect();
    Ok(BtcWithdrawalProof {
        network,
        block_hash: block.block_hash().to_byte_array(),
        tx_index: index as u32,
        merkle_branch: merkle_branch(&txids, index),
        raw_transaction: serialize(&block.txdata[index]),
    })
}

struct Limiter(HashMap<String, VecDeque<Instant>>);

impl Limiter {
    fn allow(&mut self, key: String, now: Instant) -> bool {
        let window = self.0.entry(key).or_default();
        while window
            .front()
            .is_some_and(|t| now.duration_since(*t) > Duration::from_secs(3600))
        {
            window.pop_front();
        }
        if window.len() >= REGISTRATIONS_PER_HOUR {
            return false;
        }
        window.push_back(now);
        true
    }
}

pub struct Service<B, A, S> {
    pub btc: B,
    pub ace: A,
    pub signers: S,
    state: Mutex<State>,
    state_path: Option<PathBuf>,
    health: Mutex<Health>,
    limiter: Mutex<Limiter>,
}

impl<B: BitcoinChain, A: Ace, S: Signers> Service<B, A, S> {
    pub fn new(
        btc: B,
        ace: A,
        signers: S,
        state_path: Option<PathBuf>,
        owner: StateOwner,
    ) -> Result<Self> {
        let mut state: State = match &state_path {
            Some(path) if path.exists() => serde_json::from_slice(
                &std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?,
            )
            .map_err(|e| format!("{}: {e}", path.display()))?,
            _ => State::default(),
        };
        if state.owner.as_ref() != Some(&owner) {
            let same_key = state.owner.as_ref().is_some_and(|previous| {
                previous.ace_chain_id == owner.ace_chain_id
                    && previous.taproot_output_key == owner.taproot_output_key
            });
            if same_key {
                // Vault version bumped but the FROST output key is unchanged —
                // keep deposits/payouts/scan so in-flight Broadcast batches are
                // not wiped by a version-only rotation.
                eprintln!(
                    "state vault_version {:?} → {}; keeping deposits/payouts under the same taproot key",
                    state.owner.as_ref().map(|o| o.vault_version),
                    owner.vault_version
                );
                state.owner = Some(owner);
            } else {
                if state.owner.is_some() || state.scan_height.is_some() {
                    eprintln!("state was written for {:?}, not {owner:?}; starting it empty", state.owner);
                }
                state = State { owner: Some(owner), ..State::default() };
            }
        }
        Ok(Self {
            btc,
            ace,
            signers,
            state: Mutex::new(state),
            state_path,
            health: Mutex::new(Health::default()),
            limiter: Mutex::new(Limiter(HashMap::new())),
        })
    }

    fn save(&self, state: &State) -> Result<()> {
        let Some(path) = &self.state_path else { return Ok(()) };
        let tmp = path.with_extension("tmp");
        let bytes = serde_json::to_vec_pretty(state).map_err(|e| e.to_string())?;
        std::fs::write(&tmp, bytes)
            .and_then(|_| std::fs::rename(&tmp, path))
            .map_err(|e| format!("{}: {e}", path.display()))
    }

    fn with_state<T>(&self, f: impl FnOnce(&mut State) -> T) -> Result<T> {
        let mut state = self.state.lock().map_err(|_| "state lock poisoned")?;
        let out = f(&mut state);
        self.save(&state)?;
        Ok(out)
    }

    pub fn health(&self) -> Health {
        self.health.lock().map(|h| h.clone()).unwrap_or_default()
    }

    /// Status view of one deposit (plan section 8.2).
    pub fn status(&self, txid: &str, vout: u32) -> Option<Value> {
        let state = self.state.lock().ok()?;
        let d = state.deposits.get(&format!("{}:{vout}", txid.to_ascii_lowercase()))?;
        let tip = self.health().bitcoin_height.unwrap_or(0);
        let confirmations = |b: &Option<BlockRef>| {
            b.as_ref()
                .map(|b| tip.saturating_add(1).saturating_sub(b.height))
                .unwrap_or(0)
        };
        Some(json!({
            "txid": d.txid,
            "vout": d.vout,
            "amount_sats": d.amount_sats,
            "state": d.state,
            "confirmations": confirmations(&d.block),
            "confirmations_required": CONFIRMATIONS_REQUIRED,
            "sweep_txid": d.sweep_txid,
            "sweep_confirmations": confirmations(&d.sweep_block),
            "credited_sats": d.credited_sats,
            "claim_tx": d.claim_tx,
            "error": d.error,
        }))
    }

    /// Register a deposit before its broadcast (plan section 8.1).
    pub fn register(&self, r: &Registration, client: &str) -> std::result::Result<Value, Refusal> {
        let vault = self
            .ace
            .vault()
            .map_err(|e| Refusal(503, format!("the Bitcoin vault is unavailable: {e}")))?;
        let height = self
            .btc
            .tip_height()
            .map_err(|e| Refusal(503, format!("the Bitcoin node is unavailable: {e}")))?;
        let mut deposit = validate_registration(r, &vault, height)?;
        let key = format!("{}:{}", deposit.txid, deposit.vout);
        let same = |d: &Deposit| {
            d.amount_sats == deposit.amount_sats
                && d.intent == deposit.intent
                && d.recipient == deposit.recipient
                && d.refund_xonly == deposit.refund_xonly
        };
        let existing = self
            .state
            .lock()
            .map_err(|_| Refusal(500, "state lock poisoned".into()))?
            .deposits
            .get(&key)
            .map(|d| (same(d), d.clone()));
        match existing {
            Some((true, _)) => {}
            // A registration that ended because the chain does not match it (rejected, or expired
            // unseen) is replaced, so a wrong registration made by someone else cannot hold the deposit.
            Some((false, old)) if !matches!(old.state, DepositState::Rejected | DepositState::Expired) => {
                return Err(Refusal(409, "this deposit is registered with different parameters".into()))
            }
            replaced => {
                // The old record's block is not kept current after it ended: it is kept while it is
                // still on the main chain; otherwise the scan goes back to just below it.
                let unavailable = |e: String| Refusal(503, format!("the Bitcoin node is unavailable: {e}"));
                let mut rescan_from = None;
                if let Some(b) = replaced.and_then(|(_, old)| old.block) {
                    let (_, confirmations, _) = self.btc.header_info(&b.hash).map_err(unavailable)?;
                    if confirmations >= 0 {
                        deposit.block = Some(b);
                    } else if b.height > 0 {
                        rescan_from = Some((b.height - 1, self.btc.block_hash(b.height - 1).map_err(unavailable)?));
                    }
                }
                let mut limiter = self.limiter.lock().map_err(|_| Refusal(500, "limiter lock poisoned".into()))?;
                let now = Instant::now();
                if !limiter.allow(format!("ip:{client}"), now)
                    || !limiter.allow(format!("recipient:{}", deposit.recipient), now)
                {
                    return Err(Refusal(429, "too many registrations; try again later".into()));
                }
                drop(limiter);
                self.with_state(|s| {
                    if let Some((height, hash)) = rescan_from {
                        if s.scan_height.is_some_and(|h| h > height) {
                            (s.scan_height, s.scan_hash) = (Some(height), Some(hash));
                        }
                    }
                    s.deposits.insert(key, deposit.clone())
                })
                .map_err(|e| Refusal(500, e))?;
            }
        }
        self.status(&deposit.txid, deposit.vout)
            .ok_or_else(|| Refusal(500, "registration lost".into()))
    }

    /// One pass over everything the service does; errors of one step do not stop the others.
    pub fn cycle(&self) {
        let tip = self.btc.tip_height();
        let mut steps = vec![("relay", self.relay_headers()), ("scan", self.scan_blocks())];
        let ace_tip = self.ace.tip();
        if let (Ok(btc_tip), Ok(ace_tip)) = (&tip, &ace_tip) {
            steps.push(("deposits", self.progress_deposits(*btc_tip, ace_tip)));
            steps.push(("withdrawals", self.progress_withdrawals(ace_tip)));
        }
        let mut errors: Vec<String> = steps
            .into_iter()
            .filter_map(|(step, r)| r.err().map(|e| format!("{step}: {e}")))
            .collect();
        let reachable = self.signers.reachable();
        let mut health = self.health.lock().expect("health lock");
        match &tip {
            Ok(h) => health.bitcoin_height = Some(*h),
            Err(e) => errors.push(format!("bitcoin: {e}")),
        }
        match &ace_tip {
            Ok(t) => {
                health.ace_bitcoin_height = Some(t.height);
                health.ace_finalized_height = Some(t.finalized_height);
            }
            Err(e) => errors.push(format!("ace: {e}")),
        }
        health.signers_reachable = reachable;
        health.last_cycle_unix = Some(now_unix());
        health.ok = errors.is_empty();
        health.last_error = (!errors.is_empty()).then(|| errors.join("; "));
    }

    /// Relay Testnet4 headers to ACE from the fork point with ACE's tip.
    pub fn relay_headers(&self) -> Result<()> {
        for _ in 0..RELAY_TXS_PER_CYCLE {
            let ace = self.ace.tip()?;
            let tip = self.btc.tip_height()?;
            let mut from = ace.height + 1;
            if ace.height <= tip && self.btc.block_hash(ace.height)? != ace.hash {
                // ACE follows a block that left the node's main chain: relay from the fork point.
                let mut hash = ace.hash.clone();
                loop {
                    let (height, confirmations, parent) = self.btc.header_info(&hash)?;
                    if confirmations >= 0 {
                        from = height + 1;
                        break;
                    }
                    hash = parent;
                }
            }
            if from > tip {
                return Ok(());
            }
            let end = tip.min(from + HEADERS_PER_TX - 1);
            let mut headers = Vec::new();
            for height in from..=end {
                let hash = self.btc.block_hash(height)?;
                headers.push(hex::decode(self.btc.header_hex(&hash)?).map_err(|e| e.to_string())?);
            }
            let nonce = self.ace.nonce(Signer::Founder)?;
            let payload = build_bitcoin_headers_payload(nonce, &headers).map_err(|e| e.to_string())?;
            self.ace.submit(Signer::Founder, &payload)?;
        }
        Ok(())
    }

    /// Record the block of every watched transaction and drop blocks that left the main chain.
    pub fn scan_blocks(&self) -> Result<()> {
        let tip = self.btc.tip_height()?;
        let mut state = self.state.lock().map_err(|_| "state lock poisoned")?;
        // Blocks recorded earlier must still be in the main chain.
        let check = |b: &mut Option<BlockRef>| -> Result<()> {
            if let Some(r) = b {
                let (_, confirmations, _) = self.btc.header_info(&r.hash)?;
                if confirmations < 0 {
                    *b = None;
                }
            }
            Ok(())
        };
        for d in state.deposits.values_mut().filter(|d| !matches!(d.state, DepositState::Claimed | DepositState::Rejected | DepositState::Expired)) {
            check(&mut d.block)?;
            check(&mut d.sweep_block)?;
        }
        for p in state.payouts.values_mut() {
            check(&mut p.block)?;
        }
        // A reorg can replace blocks already scanned: rescan from the fork point.
        // Every block recorded above descends from `scan_hash`, so this also covers them.
        let (mut height, mut previous) = match (state.scan_height, state.scan_hash.clone()) {
            (None, _) => (tip, None),
            (Some(h), None) => (h, None),
            (Some(_), Some(mut hash)) => loop {
                let (height, confirmations, parent) = self.btc.header_info(&hash)?;
                if confirmations >= 0 {
                    break (height, Some(hash));
                }
                hash = parent;
            },
        };
        while height < tip {
            let hash = self.btc.block_hash(height + 1)?;
            // A reorg during the scan: stop where the chain still connects and
            // let the next cycle walk back from there.
            let (_, _, parent) = self.btc.header_info(&hash)?;
            if previous.as_ref().is_some_and(|p| *p != parent) {
                break;
            }
            height += 1;
            let txids = self.btc.block_txids(&hash)?;
            let found = |txid: &str| txids.iter().any(|t| t == txid);
            let block = || Some(BlockRef { hash: hash.clone(), height });
            for d in state.deposits.values_mut() {
                if d.block.is_none() && found(&d.txid) {
                    d.block = block();
                }
                if let Some(sweep) = &d.sweep_txid {
                    if d.sweep_block.is_none() && found(sweep) {
                        d.sweep_block = block();
                    }
                }
            }
            for (txid, p) in state.payouts.iter_mut() {
                if p.block.is_none() && found(txid) {
                    p.block = block();
                }
            }
            previous = Some(hash);
        }
        state.scan_height = Some(height);
        state.scan_hash = match previous {
            Some(hash) => Some(hash),
            None => Some(self.btc.block_hash(height)?),
        };
        self.save(&state)
    }

    fn update(&self, key: &str, f: impl FnOnce(&mut Deposit)) -> Result<()> {
        self.with_state(|s| {
            if let Some(d) = s.deposits.get_mut(key) {
                f(d);
            }
        })
    }

    pub fn progress_deposits(&self, btc_tip: u64, ace_tip: &AceTip) -> Result<()> {
        let deposits: Vec<(String, Deposit)> = self
            .state
            .lock()
            .map_err(|_| "state lock poisoned")?
            .deposits
            .iter()
            .map(|(k, d)| (k.clone(), d.clone()))
            .collect();
        let mut errors = Vec::new();
        for (key, d) in deposits {
            let result = match d.state {
                DepositState::Registered => self.observe(&key, &d, btc_tip),
                DepositState::Confirming => self.sweep(&key, &d, btc_tip),
                DepositState::Sweeping => self.claim(&key, &d, ace_tip),
                _ => Ok(()),
            };
            if let Err(e) = result {
                let _ = self.update(&key, |d| d.error = Some(e.clone()));
                errors.push(format!("{key}: {e}"));
            }
        }
        if errors.is_empty() { Ok(()) } else { Err(errors.join("; ")) }
    }

    fn observe(&self, key: &str, d: &Deposit, btc_tip: u64) -> Result<()> {
        let Some(block) = &d.block else {
            if btc_tip > d.registered_height + REGISTRATION_EXPIRY_BLOCKS {
                self.update(key, |d| d.state = DepositState::Expired)?;
            }
            return Ok(());
        };
        let raw = hex::decode(self.btc.raw_transaction(&d.txid, &block.hash)?).map_err(|e| e.to_string())?;
        let tx: Transaction = deserialize(&raw).map_err(|e| e.to_string())?;
        match deposit_mismatch(d, &tx) {
            Some(reason) => self.update(key, |d| {
                d.state = DepositState::Rejected;
                d.error = Some(reason);
            }),
            None => self.update(key, |d| {
                d.state = DepositState::Confirming;
                d.error = None;
            }),
        }
    }

    fn sweep(&self, key: &str, d: &Deposit, btc_tip: u64) -> Result<()> {
        let Some(block) = &d.block else {
            return self.update(key, |d| d.state = DepositState::Registered);
        };
        if btc_tip + 1 < block.height + CONFIRMATIONS_REQUIRED {
            return Ok(());
        }
        let vault = self.ace.vault()?;
        let refund = hex32("refund_xonly", &d.refund_xonly)?;
        let (unsigned, fee) = match (&d.sweep_unsigned_hex, d.sweep_fee_sats) {
            (Some(u), Some(f)) => (hex::decode(u).map_err(|e| e.to_string())?, f),
            _ => {
                let rate = self.btc.fee_rate().unwrap_or(2.0).max(2.0);
                let fee = ((rate * SWEEP_VBYTES).ceil() as u64).min(vault.max_hatch_sweep_fee_sats);
                let (tx, _) = ops::hatch_sweep(
                    &vault.taproot_output_key,
                    &refund,
                    vault.reclaim_csv_delta,
                    Txid::from_str(&d.txid).map_err(|e| e.to_string())?,
                    d.vout,
                    d.amount_sats,
                    fee,
                )?;
                let unsigned = serialize(&tx);
                self.update(key, |d| {
                    d.sweep_unsigned_hex = Some(hex::encode(&unsigned));
                    d.sweep_fee_sats = Some(fee);
                    d.sweep_txid = Some(tx.compute_txid().to_string());
                })?;
                (unsigned, fee)
            }
        };
        // A sweep that can never be claimed would cost the sender the CSV refund path.
        let facts = self.ace.hatch_claimability(d.vault_version, &d.recipient)?;
        let peg_in_height = u32::try_from(block.height).map_err(|e| e.to_string())?;
        if let Some(reason) = facts.permanent_blocker(Some(peg_in_height), d.amount_sats - fee) {
            return self.update(key, |d| {
                d.state = DepositState::Rejected;
                d.error = Some(format!(
                    "{reason}; the deposit is not swept and can be refunded through the CSV path after {} blocks",
                    vault.reclaim_csv_delta
                ));
            });
        }
        let raw_deposit = hex::decode(self.btc.raw_transaction(&d.txid, &block.hash)?).map_err(|e| e.to_string())?;
        let (_, prevout) = ops::hatch_sweep(
            &vault.taproot_output_key,
            &refund,
            vault.reclaim_csv_delta,
            Txid::from_str(&d.txid).map_err(|e| e.to_string())?,
            d.vout,
            d.amount_sats,
            fee,
        )?;
        let signed = self.signers.sign(
            &unsigned,
            std::slice::from_ref(&prevout),
            Some(&ops::HatchSweep {
                refund_xonly: refund,
                csv_delta: vault.reclaim_csv_delta,
                deposit_raw_tx: raw_deposit,
                intent: hex32("intent", &d.intent)?,
                recipient: hex32("recipient", &d.recipient)?,
            }),
            fee,
        )?;
        let signed_hex = hex::encode(serialize(&signed));
        self.btc.send(&signed_hex)?;
        self.update(key, |d| {
            d.sweep_signed_hex = Some(signed_hex);
            d.sweep_txid = Some(signed.compute_txid().to_string());
            d.state = DepositState::Sweeping;
            d.error = None;
        })
    }

    fn claim(&self, key: &str, d: &Deposit, ace_tip: &AceTip) -> Result<()> {
        if self.ace.is_claimed(&d.txid, d.vout)? {
            return self.update(key, |d| {
                d.state = DepositState::Claimed;
                d.error = None;
            });
        }
        let (Some(block), Some(sweep_txid)) = (&d.block, &d.sweep_txid) else {
            return Ok(());
        };
        let Some(sweep_block) = &d.sweep_block else {
            // Not mined yet: keep it in the node's mempool.
            if let Some(signed) = &d.sweep_signed_hex {
                self.btc.send(signed)?;
            }
            return Ok(());
        };
        if ace_tip.finalized_height < block.height.max(sweep_block.height) {
            return Ok(());
        }
        let proof = |txid: &str, block: &str| -> Result<Value> {
            Ok(json!({
                "raw_tx_hex": self.btc.raw_transaction(txid, block)?,
                "txoutproof_hex": self.btc.txout_proof(txid, block)?,
            }))
        };
        let nonce = self.ace.nonce(Signer::Claimer)?;
        let plan = self.ace.plan_hatch_claim(json!([
            proof(&d.txid, &block.hash)?,
            proof(sweep_txid, &sweep_block.hash)?,
            d.vault_version,
            d.vout,
            d.refund_xonly,
            d.intent,
            d.recipient,
            nonce,
        ]))?;
        let payload = hex::decode(plan["payload_hex"].as_str().ok_or("claim plan has no payload")?)
            .map_err(|e| e.to_string())?;
        let credited = plan["amount_sats"].as_u64();
        let tx = self.ace.submit(Signer::Claimer, &payload)?;
        let claimed = self.ace.is_claimed(&d.txid, d.vout)?;
        self.update(key, |d| {
            d.claim_tx = Some(tx);
            d.credited_sats = credited;
            if claimed {
                d.state = DepositState::Claimed;
                d.error = None;
            }
        })
    }

    /// Pay withdrawal requests as the vault coordinator, in btc-withdraw.sh order.
    pub fn progress_withdrawals(&self, ace_tip: &AceTip) -> Result<()> {
        // Withdrawal ids are shared by every destination chain, so Bitcoin ids are not contiguous.
        let mut withdrawals = Vec::new();
        for id in self.ace.open_bitcoin_withdrawal_ids()? {
            if let Some(w) = self.ace.withdrawal(id)? {
                withdrawals.push(w);
            }
        }

        let vault = self.ace.vault()?;
        // A new batch that cannot be built must not stop the batches already in flight.
        let mut errors = Vec::new();
        if let Err(e) = self.build_batch(&withdrawals, &vault) {
            errors.push(format!("new batch: {e}"));
        }
        let mut batches: Vec<[u8; 32]> = withdrawals
            .iter()
            .filter(|w| {
                matches!(
                    w.status,
                    BitcoinWithdrawalStatus::Batched | BitcoinWithdrawalStatus::Signing | BitcoinWithdrawalStatus::Broadcast
                )
            })
            .filter_map(|w| w.batch_txid)
            .collect();
        // Withdrawal ids of different batches can interleave, so equal txids are not always adjacent.
        batches.sort_unstable();
        batches.dedup();
        for txid in batches {
            let budget = withdrawals
                .iter()
                .filter(|w| w.batch_txid == Some(txid))
                .map(|w| w.fee_budget_sats)
                .sum();
            if let Err(e) = self.progress_batch(txid, budget, &vault, ace_tip) {
                errors.push(format!("batch {}: {e}", display_hex(&txid)));
            }
        }
        if errors.is_empty() { Ok(()) } else { Err(errors.join("; ")) }
    }

    fn fee_rate(&self) -> f64 {
        self.btc.fee_rate().unwrap_or(2.0).max(2.0)
    }

    /// Build one batch from the Requested withdrawals the vault can pay now, in id order:
    /// a withdrawal joins only if the inputs the ledger would select still cover the batch
    /// and the batch's fee budgets reach the minimum relay fee for its size. Any vault
    /// version may pay any withdrawal; only versions with the active vault's script (the
    /// service's FROST key) are used, the active version first.
    fn build_batch(&self, withdrawals: &[Withdrawal], vault: &Vault) -> Result<()> {
        let requested: Vec<&Withdrawal> = withdrawals
            .iter()
            .filter(|w| w.status == BitcoinWithdrawalStatus::Requested)
            .collect();
        if requested.is_empty() {
            return Ok(());
        }
        let mut by_version: BTreeMap<u32, Vec<VaultUtxo>> = BTreeMap::new();
        for utxo in self.ace.vault_utxos()? {
            if utxo.spent_by.is_none() && utxo.script_pubkey == vault.script_pubkey {
                by_version.entry(utxo.vault_version).or_default().push(utxo);
            }
        }
        let mut versions: Vec<u32> = by_version.keys().rev().copied().collect();
        versions.sort_by_key(|v| *v != vault.version);
        let rate = self.fee_rate();
        for version in versions {
            let available = &by_version[&version];
            let (mut ids, mut needed, mut budget, mut fee) = (Vec::new(), 0u64, 0u64, 0u64);
            for w in &requested {
                if ids.len() == WITHDRAWALS_PER_BATCH {
                    break;
                }
                let (n, b) = (needed + w.amount_sats, budget + w.fee_budget_sats);
                let Ok((inputs, total)) = select_vault_inputs(available.clone(), n) else {
                    continue;
                };
                let vbytes = batch_vbytes(inputs.len(), ids.len() + 1 + usize::from(total > n));
                if (b as f64) < (MIN_RELAY_SAT_PER_VB * vbytes).ceil() {
                    continue;
                }
                ids.push(w.withdrawal_id);
                (needed, budget) = (n, b);
                fee = ((rate * vbytes).ceil() as u64).min(b);
            }
            if ids.is_empty() {
                continue;
            }
            let payload = build_bitcoin_system_payload(
                OP_BITCOIN_BUILD_BATCH,
                &BitcoinBuildBatchRequest {
                    nonce: self.ace.nonce(Signer::Founder)?,
                    vault_version: version,
                    withdrawal_ids: ids,
                    fee_sats: fee,
                },
            )
            .map_err(|e| e.to_string())?;
            return self.ace.submit(Signer::Founder, &payload).map(|_| ());
        }
        Ok(())
    }

    /// After a failed broadcast: replace the batch with the fee its size needs at the current
    /// rate, within the withdrawals' fee budgets, when that is more than it pays.
    fn replace_underpaid_batch(&self, txid: [u8; 32], batch: &Batch, budget: u64) -> Result<()> {
        let tx: Transaction = deserialize(&batch.unsigned_transaction).map_err(|e| e.to_string())?;
        let fee = ((self.fee_rate() * batch_vbytes(tx.input.len(), tx.output.len())).ceil() as u64).min(budget);
        if fee <= batch.fee_sats {
            return Ok(());
        }
        let payload = build_bitcoin_system_payload(
            OP_BITCOIN_REPLACE_BATCH,
            &BitcoinReplaceBatchRequest { nonce: self.ace.nonce(Signer::Founder)?, previous_txid: txid, new_fee_sats: fee },
        )
        .map_err(|e| e.to_string())?;
        self.ace.submit(Signer::Founder, &payload).map(|_| ())
    }

    fn set_batch_status(&self, txid: [u8; 32], status: BitcoinWithdrawalStatus) -> Result<()> {
        let payload = build_bitcoin_system_payload(
            OP_BITCOIN_BATCH_STATUS,
            &BitcoinBatchStatusRequest { nonce: self.ace.nonce(Signer::Founder)?, txid, status },
        )
        .map_err(|e| e.to_string())?;
        self.ace.submit(Signer::Founder, &payload).map(|_| ())
    }

    /// The member of this batch's RBF family (itself or a batch it replaced) the scan found in a block.
    fn confirmed_in_family(&self, txid: [u8; 32], batch: &Batch) -> Result<Option<([u8; 32], BlockRef)>> {
        let (mut member, mut replaces) = (txid, batch.replaces);
        loop {
            let block = self.state.lock().map_err(|_| "state lock poisoned")?.payouts.get(&display_hex(&member)).and_then(|p| p.block.clone());
            if let Some(block) = block {
                return Ok(Some((member, block)));
            }
            let Some(parent) = replaces else { return Ok(None) };
            member = parent;
            replaces = self.ace.batch(&display_hex(&parent))?.ok_or("replaced batch not found")?.replaces;
        }
    }

    /// Submit the finalize proof of the confirmed payout `txid` once its block is final on ACE.
    fn prove_payout(&self, txid: [u8; 32], block: &BlockRef, vault: &Vault, ace_tip: &AceTip) -> Result<()> {
        if ace_tip.finalized_height < block.height {
            return Ok(());
        }
        let raw = hex::decode(self.btc.raw_block(&block.hash)?).map_err(|e| e.to_string())?;
        let proof = withdrawal_proof(&raw, Txid::from_byte_array(txid), network(&vault.network)?)?;
        let payload = build_bitcoin_system_payload(
            OP_BITCOIN_WITHDRAWAL_PROOF,
            &BitcoinWithdrawalProofRequest { nonce: self.ace.nonce(Signer::Founder)?, txid, proof },
        )
        .map_err(|e| e.to_string())?;
        self.ace.submit(Signer::Founder, &payload).map(|_| ())
    }

    fn progress_batch(&self, txid: [u8; 32], budget: u64, vault: &Vault, ace_tip: &AceTip) -> Result<()> {
        let display = display_hex(&txid);
        let batch = self.ace.batch(&display)?.ok_or("batch not found")?;
        match batch.status {
            BitcoinWithdrawalStatus::Batched => self.set_batch_status(txid, BitcoinWithdrawalStatus::Signing),
            BitcoinWithdrawalStatus::Signing | BitcoinWithdrawalStatus::Broadcast => {
                // Any member of the RBF family may be the one Bitcoin confirms.
                if let Some((confirmed, block)) = self.confirmed_in_family(txid, &batch)? {
                    return self.prove_payout(confirmed, &block, vault, ace_tip);
                }
                if batch.status == BitcoinWithdrawalStatus::Broadcast {
                    let signed = self.state.lock().map_err(|_| "state lock poisoned")?.payouts.get(&display).and_then(|p| p.signed_hex.clone());
                    if let Some(signed) = signed {
                        self.btc.send(&signed)?;
                    }
                    return Ok(());
                }
                let utxos = self.ace.vault_utxos()?;
                let prevouts = batch
                    .input_outpoints
                    .iter()
                    .map(|(t, v)| {
                        utxos
                            .iter()
                            .find(|u| u.txid == *t && u.vout == *v)
                            .map(|u| TxOut {
                                value: Amount::from_sat(u.value_sats),
                                script_pubkey: ScriptBuf::from_bytes(u.script_pubkey.clone()),
                            })
                            .ok_or_else(|| format!("vault UTXO {}:{v} not found", display_hex(t)))
                    })
                    .collect::<Result<Vec<_>>>()?;
                let signed = self.signers.sign(&batch.unsigned_transaction, &prevouts, None, batch.fee_sats)?;
                let signed_hex = hex::encode(serialize(&signed));
                // Recorded before the broadcast, so the scan records its block even if it confirms after a replacement.
                self.with_state(|s| s.payouts.entry(display.clone()).or_default().signed_hex = Some(signed_hex.clone()))?;
                match self.btc.send(&signed_hex) {
                    Ok(()) => self.set_batch_status(txid, BitcoinWithdrawalStatus::Broadcast),
                    Err(SendError::FeeTooLow(e)) => {
                        self.replace_underpaid_batch(txid, &batch, budget)?;
                        Err(e)
                    }
                    Err(SendError::Other(e)) => Err(e),
                }
            }
            _ => Ok(()),
        }
    }

    #[cfg(test)]
    pub fn state_snapshot(&self) -> State {
        let s = self.state.lock().unwrap();
        serde_json::from_value(serde_json::to_value(&*s).unwrap()).unwrap()
    }
}
