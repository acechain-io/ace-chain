//! Aptos L2 vault (`ace_vault::ace_aptos_vault`) client for the relayer.
//!
//! The Aptos counterpart of `solana_vault.rs`: read the vault resource and its event streams over the
//! node's REST API, and build, simulate, sign and submit the `pool` / `commit` / `mark_minted` /
//! `release` entry-function transactions.
//!
//! Transactions are BCS-encoded by hand (an `EntryFunction` payload signed with Ed25519) instead of
//! pulling in the Aptos SDK, whose dependency set does not fit this workspace.
//!
//! Aptos has instant finality: a transaction the REST API reports as committed cannot be rolled back, so
//! unlike Solana there is no separate rooted commitment to wait for.

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde_json::{json, Value};
use tiny_keccak::{Hasher, Sha3};

use crate::error::{RelayerError, Result};
use crate::solana_vault::CommitteeMember;

const MODULE: &str = "ace_aptos_vault";
/// Events read per request; each page is handled before the next one is read.
pub const EVENT_PAGE: u64 = 100;

fn rpc_err(msg: impl Into<String>) -> RelayerError {
    RelayerError::RpcError(msg.into())
}

pub fn sha3_256(parts: &[&[u8]]) -> [u8; 32] {
    let mut hasher = Sha3::v256();
    for part in parts {
        hasher.update(part);
    }
    let mut out = [0u8; 32];
    hasher.finalize(&mut out);
    out
}

/// The account address of an Ed25519 key: `sha3_256(pubkey ‖ 0x00)`.
pub fn account_address(public_key: &[u8; 32]) -> [u8; 32] {
    sha3_256(&[public_key, &[0u8]])
}

pub fn address_hex(address: &[u8; 32]) -> String {
    format!("0x{}", hex::encode(address))
}

/// Parse an address the REST API prints: `0x`-prefixed, with leading zeros possibly trimmed.
pub fn parse_address(value: &str) -> Option<[u8; 32]> {
    let body = value.strip_prefix("0x").unwrap_or(value);
    if body.is_empty() || body.len() > 64 || !body.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let padded = format!("{body:0>64}");
    hex::decode(padded).ok()?.try_into().ok()
}

fn parse_bytes(value: &Value) -> Option<Vec<u8>> {
    hex::decode(value.as_str()?.strip_prefix("0x")?).ok()
}

fn parse_u64(value: &Value) -> Option<u64> {
    value.as_str().and_then(|s| s.parse().ok()).or_else(|| value.as_u64())
}

// ───────────────────────── BCS and transactions ─────────────────────────

fn uleb(mut n: usize, out: &mut Vec<u8>) {
    loop {
        let byte = (n & 0x7f) as u8;
        n >>= 7;
        if n == 0 {
            out.push(byte);
            return;
        }
        out.push(byte | 0x80);
    }
}

/// BCS encodings of the entry-function argument types the vault uses. Each returns the bytes of one argument.
pub mod arg {
    use super::uleb;

    pub fn u64(value: u64) -> Vec<u8> {
        value.to_le_bytes().to_vec()
    }

    /// An `address`, or an `Object<T>`, which is passed as its address.
    pub fn address(value: &[u8; 32]) -> Vec<u8> {
        value.to_vec()
    }

    pub fn bytes(value: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(value.len() + 2);
        uleb(value.len(), &mut out);
        out.extend_from_slice(value);
        out
    }

    pub fn bytes_vec(items: &[Vec<u8>]) -> Vec<u8> {
        let mut out = Vec::new();
        uleb(items.len(), &mut out);
        for item in items {
            out.extend_from_slice(&bytes(item));
        }
        out
    }
}

/// A call to `module_address::module_name::function`, with no type arguments.
#[derive(Debug, Clone)]
pub struct EntryFunction {
    pub module_address: [u8; 32],
    pub module_name: String,
    pub function: String,
    pub args: Vec<Vec<u8>>,
}

impl EntryFunction {
    fn vault_call(vault: &[u8; 32], function: &str, args: Vec<Vec<u8>>) -> Self {
        Self { module_address: *vault, module_name: MODULE.into(), function: function.into(), args }
    }

    fn bcs(&self, out: &mut Vec<u8>) {
        out.push(2); // TransactionPayload::EntryFunction
        out.extend_from_slice(&self.module_address);
        for name in [&self.module_name, &self.function] {
            uleb(name.len(), out);
            out.extend_from_slice(name.as_bytes());
        }
        out.push(0); // no type arguments
        uleb(self.args.len(), out);
        for a in &self.args {
            uleb(a.len(), out);
            out.extend_from_slice(a);
        }
    }
}

pub fn pool_call(vault: &[u8; 32], deposit_id: &[u8; 32]) -> EntryFunction {
    EntryFunction::vault_call(vault, "pool", vec![arg::bytes(deposit_id)])
}

pub fn mark_minted_call(vault: &[u8; 32], deposit_id: &[u8; 32], proof: &[[u8; 32]]) -> EntryFunction {
    let siblings: Vec<Vec<u8>> = proof.iter().map(|s| s.to_vec()).collect();
    EntryFunction::vault_call(vault, "mark_minted", vec![arg::bytes(deposit_id), arg::bytes_vec(&siblings)])
}

/// An ACE certificate as the vault takes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AptosCertificate {
    pub epoch: u64,
    pub height: u64,
    pub block_hash: [u8; 32],
    pub state_root: [u8; 32],
    pub withdrawals_root: [u8; 32],
    pub deposits_root: [u8; 32],
    /// The attested ACE block's header time, Unix milliseconds.
    pub ace_timestamp_ms: u64,
}

pub fn commit_call(vault: &[u8; 32], cert: &AptosCertificate, attestations: &[AptosAttestation]) -> EntryFunction {
    let keys: Vec<Vec<u8>> = attestations.iter().map(|a| a.attestor.to_vec()).collect();
    let sigs: Vec<Vec<u8>> = attestations.iter().map(|a| a.signature.to_vec()).collect();
    EntryFunction::vault_call(
        vault,
        "commit",
        vec![
            arg::u64(cert.epoch),
            arg::u64(cert.height),
            arg::bytes(&cert.block_hash),
            arg::bytes(&cert.state_root),
            arg::bytes(&cert.withdrawals_root),
            arg::bytes(&cert.deposits_root),
            arg::u64(cert.ace_timestamp_ms),
            arg::bytes_vec(&keys),
            arg::bytes_vec(&sigs),
        ],
    )
}

pub fn release_call(
    vault: &[u8; 32],
    withdrawal_id: &[u8; 32],
    metadata: &[u8; 32],
    recipient: &[u8; 32],
    amount: u64,
    proof: &[[u8; 32]],
    proof_index: u64,
) -> EntryFunction {
    let siblings: Vec<Vec<u8>> = proof.iter().map(|s| s.to_vec()).collect();
    EntryFunction::vault_call(
        vault,
        "release",
        vec![
            arg::bytes(withdrawal_id),
            arg::address(metadata),
            arg::address(recipient),
            arg::u64(amount),
            arg::bytes_vec(&siblings),
            arg::u64(proof_index),
        ],
    )
}

pub struct TxParams {
    pub sequence_number: u64,
    pub max_gas_amount: u64,
    pub gas_unit_price: u64,
    pub expiration_timestamp_secs: u64,
    pub chain_id: u8,
}

/// BCS of the `RawTransaction`.
pub fn raw_transaction(sender: &[u8; 32], call: &EntryFunction, p: &TxParams) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(sender);
    out.extend_from_slice(&p.sequence_number.to_le_bytes());
    call.bcs(&mut out);
    out.extend_from_slice(&p.max_gas_amount.to_le_bytes());
    out.extend_from_slice(&p.gas_unit_price.to_le_bytes());
    out.extend_from_slice(&p.expiration_timestamp_secs.to_le_bytes());
    out.push(p.chain_id);
    out
}

/// `sha3_256("APTOS::RawTransaction") ‖ bcs(raw)`: what the account key signs.
pub fn signing_message(raw: &[u8]) -> Vec<u8> {
    let mut message = sha3_256(&[b"APTOS::RawTransaction"]).to_vec();
    message.extend_from_slice(raw);
    message
}

/// `SignedTransaction` with an Ed25519 authenticator. A zero `signature` is the form `simulate` takes.
pub fn signed_transaction(raw: &[u8], public_key: &[u8; 32], signature: &[u8; 64]) -> Vec<u8> {
    let mut out = raw.to_vec();
    out.push(0); // TransactionAuthenticator::Ed25519
    uleb(32, &mut out);
    out.extend_from_slice(public_key);
    uleb(64, &mut out);
    out.extend_from_slice(signature);
    out
}

pub fn sign_transaction(key: &SigningKey, raw: &[u8]) -> Vec<u8> {
    let signature = key.sign(&signing_message(raw)).to_bytes();
    signed_transaction(raw, &key.verifying_key().to_bytes(), &signature)
}

// ───────────────────────── vault state and events ─────────────────────────

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultState {
    pub ace_chain_id: u64,
    pub ace_genesis_hash: [u8; 32],
    pub destination_domain: [u8; 32],
    pub unbond_delay: u64,
    pub escape_delay: u64,
    pub deployed_at: u64,
    pub epoch: u64,
    pub quorum_bps: u64,
    pub total_stake: u64,
    pub validators: Vec<CommitteeMember>,
    pub last_commit_at: u64,
    pub last_commit_height: u64,
    pub last_withdrawals_root: [u8; 32],
    pub last_deposits_root: [u8; 32],
}

impl VaultState {
    /// Parse the `data` of the `Vault` resource.
    pub fn parse(data: &Value) -> Result<Self> {
        let bad = |field: &str| rpc_err(format!("vault resource has no usable `{field}`"));
        let u = |field: &str| parse_u64(&data[field]).ok_or_else(|| bad(field));
        let b32 = |field: &str| -> Result<[u8; 32]> {
            parse_bytes(&data[field]).and_then(|v| v.try_into().ok()).ok_or_else(|| bad(field))
        };
        let validators = data["validators"]
            .as_array()
            .ok_or_else(|| bad("validators"))?
            .iter()
            .map(|v| {
                Some(CommitteeMember {
                    ace_id: parse_bytes(&v["ace_id"])?.try_into().ok()?,
                    attestor: parse_bytes(&v["attestor"])?.try_into().ok()?,
                    stake: parse_u64(&v["stake"])?,
                })
            })
            .collect::<Option<Vec<_>>>()
            .ok_or_else(|| bad("validators"))?;
        Ok(Self {
            ace_chain_id: u("ace_chain_id")?,
            ace_genesis_hash: b32("ace_genesis_hash")?,
            destination_domain: b32("destination_domain")?,
            unbond_delay: u("unbond_delay")?,
            escape_delay: u("escape_delay")?,
            deployed_at: u("deployed_at")?,
            epoch: u("epoch")?,
            quorum_bps: u("quorum_bps")?,
            total_stake: u("total_stake")?,
            validators,
            last_commit_at: u("last_commit_at")?,
            last_commit_height: u("last_commit_height")?,
            last_withdrawals_root: b32("last_withdrawals_root")?,
            last_deposits_root: b32("last_deposits_root")?,
        })
    }

    pub fn frozen(&self, now: u64) -> bool {
        let anchor = if self.last_commit_at == 0 { self.deployed_at } else { self.last_commit_at };
        now >= anchor.saturating_add(self.escape_delay)
    }

    pub fn meets_quorum(&self, signed_stake: u128) -> bool {
        signed_stake * 10_000 > self.total_stake as u128 * self.quorum_bps as u128
    }
}

/// `DepositEvent` / `PooledEvent` payload (identical fields).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockEvent {
    pub deposit_id: [u8; 32],
    pub intent_id: [u8; 32],
    pub user: [u8; 32],
    pub token: [u8; 32],
    pub amount: u64,
    pub ace_recipient: [u8; 32],
    pub timestamp: u64,
    pub nonce: u64,
}

impl LockEvent {
    pub fn parse(data: &Value) -> Option<Self> {
        let b32 = |field: &str| -> Option<[u8; 32]> { parse_bytes(&data[field])?.try_into().ok() };
        Some(Self {
            deposit_id: b32("deposit_id")?,
            intent_id: b32("intent_id")?,
            user: parse_address(data["user"].as_str()?)?,
            token: parse_address(data["token"].as_str()?)?,
            amount: parse_u64(&data["amount"])?,
            ace_recipient: b32("ace_recipient")?,
            timestamp: parse_u64(&data["timestamp"])?,
            nonce: parse_u64(&data["nonce"])?,
        })
    }
}

#[derive(Debug, Clone)]
pub struct AptosEvent {
    pub sequence_number: u64,
    pub version: u64,
    pub data: Value,
}

/// An event page requested from sequence number `start`. Callers move their cursor past the last event they act on,
/// so the page must be exactly `start`, `start + 1`, …: a malformed row or a gap is an error, never skipped.
fn parse_event_page(body: &Value, start: u64) -> Result<Vec<AptosEvent>> {
    let rows = body.as_array().ok_or_else(|| rpc_err(format!("event page is not an array: {body}")))?;
    rows.iter()
        .enumerate()
        .map(|(i, row)| {
            let expected = start + i as u64;
            match (parse_u64(&row["sequence_number"]), parse_u64(&row["version"])) {
                (Some(sequence_number), Some(version)) if sequence_number == expected => {
                    Ok(AptosEvent { sequence_number, version, data: row["data"].clone() })
                }
                _ => Err(rpc_err(format!("event page from #{start}: row {i} is not event #{expected}: {row}"))),
            }
        })
        .collect()
}

/// One attestation as the vault takes it: the validator's Ed25519 key and its signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AptosAttestation {
    pub attestor: [u8; 32],
    pub signature: [u8; 64],
}

/// The vault instance's identity: `phase_b_vault_id(u256(chainId), vaultAddress)`, as the
/// module's `vault_id()` computes it and the founder registers it for `aptos` on ACE.
pub fn vault_id(aptos_chain_id: u8, vault: &[u8; 32]) -> [u8; 32] {
    let mut chain_word = [0u8; 32];
    chain_word[31] = aptos_chain_id;
    ace_defi::phase_b_vault_id(&chain_word, vault)
}

/// Pick committee signatures for `cert`, highest stake first, until the quorum is met, verifying each one
/// against the digest the vault will recompute. The digest is ACE's own function for the `aptos` destination.
/// `vault_id` is the vault's own [`vault_id`].
pub fn select_attestations(
    state: &VaultState,
    vault_id: &[u8; 32],
    cert: &AptosCertificate,
    votes: &[([u8; 32], [u8; 64])], // (voter ACE id, signature)
) -> Result<Vec<AptosAttestation>> {
    if cert.epoch != state.epoch {
        return Err(RelayerError::FinalityError(format!(
            "certificate epoch {} does not match vault epoch {}",
            cert.epoch, state.epoch
        )));
    }
    let header = ace_defi::phase_b_egress::phase_b_header_digest_for_destination(
        state.ace_chain_id,
        &state.destination_domain,
        cert.epoch,
        cert.height,
        &cert.block_hash,
        &cert.state_root,
        &cert.withdrawals_root,
        &cert.deposits_root,
        &ace_defi::PhaseBVaultBinding {
            ace_genesis_hash: state.ace_genesis_hash,
            vault_id: *vault_id,
            ace_timestamp_ms: cert.ace_timestamp_ms,
        },
    );
    let mut candidates = Vec::new();
    for member in &state.validators {
        let Some((_, signature)) = votes.iter().find(|(voter, _)| *voter == member.ace_id) else {
            continue;
        };
        let message = ace_defi::phase_b_egress::phase_b_attestation_digest(&header, &member.ace_id);
        let key = VerifyingKey::from_bytes(&member.attestor)
            .map_err(|e| RelayerError::FinalityError(format!("bad committee key: {e}")))?;
        if key.verify(&message, &Signature::from_bytes(signature)).is_err() {
            continue; // signed over a different statement; no use here
        }
        candidates.push((member.stake, AptosAttestation { attestor: member.attestor, signature: *signature }));
    }
    candidates.sort_by(|a, b| b.0.cmp(&a.0));
    let mut chosen = Vec::new();
    let mut stake = 0u128;
    for (member_stake, attestation) in candidates {
        chosen.push(attestation);
        stake += member_stake as u128;
        if state.meets_quorum(stake) {
            return Ok(chosen);
        }
    }
    Err(RelayerError::FinalityError(
        "certificate does not carry a quorum of valid Aptos-statement attestations".into(),
    ))
}

/// The abort code of a failed Move transaction: `vm_status` reads like
/// `Move abort in 0x…::ace_aptos_vault: E_HATCH_OPEN(0x11): …` or `…: 0x11`.
pub fn abort_code(vm_status: &str) -> Option<u64> {
    let tail = &vm_status[vm_status.find("Move abort")?..];
    let at = tail.rfind("(0x").map(|i| i + 1).or_else(|| tail.rfind(": 0x").map(|i| i + 2))?;
    let digits: String = tail[at..].trim_start_matches("0x").chars().take_while(|c| c.is_ascii_hexdigit()).collect();
    u64::from_str_radix(&digits, 16).ok()
}

/// Vault abort codes (see `ace_aptos_vault.move`) after which a pool or mark_minted needs no retry.
pub fn is_settled_abort(code: u64) -> bool {
    // E_ESCAPED, E_UNKNOWN_DEPOSIT, E_NOT_PENDING, E_NOT_POOLED, E_HATCH_OPEN, E_ALREADY_MINTED
    matches!(code, 13 | 14 | 15 | 16 | 17 | 19)
}

// ───────────────────────── REST client ─────────────────────────

#[derive(Debug, Clone)]
pub struct AptosVaultClient {
    http: reqwest::Client,
    /// Base URL including `/v1`, for example `http://127.0.0.1:8080/v1`.
    url: String,
    /// The account the module is published at, which also holds the `Vault` resource.
    pub vault: [u8; 32],
}

impl AptosVaultClient {
    pub fn new(url: impl Into<String>, vault: [u8; 32]) -> Self {
        Self { http: crate::http_client(), url: url.into().trim_end_matches('/').to_string(), vault }
    }

    async fn get(&self, path: &str) -> Result<Value> {
        let response = self
            .http
            .get(format!("{}{path}", self.url))
            .send()
            .await
            .map_err(|e| rpc_err(e.to_string()))?;
        let status = response.status();
        let body: Value = response.json().await.map_err(|e| rpc_err(e.to_string()))?;
        if !status.is_success() {
            return Err(rpc_err(format!("GET {path}: {status} {body}")));
        }
        Ok(body)
    }

    async fn post_bcs(&self, path: &str, body: Vec<u8>) -> Result<Value> {
        let response = self
            .http
            .post(format!("{}{path}", self.url))
            .header("content-type", "application/x.aptos.signed_transaction+bcs")
            .body(body)
            .send()
            .await
            .map_err(|e| rpc_err(e.to_string()))?;
        let status = response.status();
        let body: Value = response.json().await.map_err(|e| rpc_err(e.to_string()))?;
        if !status.is_success() {
            return Err(rpc_err(format!("POST {path}: {status} {body}")));
        }
        Ok(body)
    }

    pub async fn ledger_info(&self) -> Result<Value> {
        self.get("").await
    }

    /// This vault's [`vault_id`], from the chain id the node reports (what `chain_id::get()` sees).
    pub async fn vault_id(&self) -> Result<[u8; 32]> {
        let chain_id = parse_u64(&self.ledger_info().await?["chain_id"]).ok_or_else(|| rpc_err("ledger info has no chain id"))?;
        let chain_id = u8::try_from(chain_id).map_err(|_| rpc_err(format!("Aptos chain id {chain_id} is not a u8")))?;
        Ok(vault_id(chain_id, &self.vault))
    }

    /// The chain's own clock in seconds (what `timestamp::now_seconds()` sees).
    pub async fn chain_time(&self) -> Result<u64> {
        let micros = parse_u64(&self.ledger_info().await?["ledger_timestamp"])
            .ok_or_else(|| rpc_err("ledger info has no timestamp"))?;
        Ok(micros / 1_000_000)
    }

    pub async fn sequence_number(&self, account: &[u8; 32]) -> Result<u64> {
        let info = self.get(&format!("/accounts/{}", address_hex(account))).await?;
        parse_u64(&info["sequence_number"]).ok_or_else(|| rpc_err("account has no sequence number"))
    }

    pub async fn vault_state(&self) -> Result<VaultState> {
        let resource = format!("{}::{MODULE}::Vault", address_hex(&self.vault));
        let body = self
            .get(&format!("/accounts/{}/resource/{resource}", address_hex(&self.vault)))
            .await
            .map_err(|_| RelayerError::ConfigError("the Aptos vault is not initialized".into()))?;
        VaultState::parse(&body["data"])
    }

    /// Events of one handle field (`deposit_events`, `pooled_events`, …) from sequence number `start`.
    pub async fn events(&self, field: &str, start: u64, limit: u64) -> Result<Vec<AptosEvent>> {
        let handle = format!("{}::{MODULE}::Vault", address_hex(&self.vault));
        let body = self
            .get(&format!(
                "/accounts/{}/events/{handle}/{field}?start={start}&limit={limit}",
                address_hex(&self.vault)
            ))
            .await?;
        parse_event_page(&body, start)
    }

    /// The `ReleasedEvent` of withdrawal `key`, searched one page at a time from the newest event back. A release
    /// being recovered is normally recent, so the search stops long before it reaches the start of the history.
    pub async fn released_event(&self, key: &[u8; 32]) -> Result<Option<AptosEvent>> {
        let resource = format!("{}::{MODULE}::Vault", address_hex(&self.vault));
        let body = self.get(&format!("/accounts/{}/resource/{resource}", address_hex(&self.vault))).await?;
        let mut end = parse_u64(&body["data"]["released_events"]["counter"])
            .ok_or_else(|| rpc_err("vault resource has no `released_events` counter"))?;
        while end > 0 {
            let start = end.saturating_sub(EVENT_PAGE);
            let page = self.events("released_events", start, end - start).await?;
            if page.len() as u64 != end - start {
                return Err(rpc_err(format!("released events #{start}..#{end} are incomplete")));
            }
            let found = page.into_iter().rev().find(|e| {
                e.data["withdrawal_id"]
                    .as_str()
                    .and_then(|s| hex::decode(s.trim_start_matches("0x")).ok())
                    .as_deref()
                    == Some(&key[..])
            });
            if found.is_some() {
                return Ok(found);
            }
            end = start;
        }
        Ok(None)
    }

    /// Call a `#[view]` function of the vault module.
    pub async fn view(&self, function: &str, arguments: Vec<Value>) -> Result<Value> {
        let response = self
            .http
            .post(format!("{}/view", self.url))
            .json(&json!({
                "function": format!("{}::{MODULE}::{function}", address_hex(&self.vault)),
                "type_arguments": [],
                "arguments": arguments,
            }))
            .send()
            .await
            .map_err(|e| rpc_err(e.to_string()))?;
        let status = response.status();
        let body: Value = response.json().await.map_err(|e| rpc_err(e.to_string()))?;
        if !status.is_success() {
            return Err(rpc_err(format!("view {function}: {status} {body}")));
        }
        Ok(body)
    }

    pub async fn is_released(&self, withdrawal_id: &[u8; 32]) -> Result<bool> {
        let body = self.view("is_released", vec![json!(format!("0x{}", hex::encode(withdrawal_id)))]).await?;
        body[0].as_bool().ok_or_else(|| rpc_err("is_released returned no boolean"))
    }

    /// `(status, minted, found)` of a deposit: 0 pending, 1 pooled, 2 reclaimed, 3 unbonded.
    pub async fn lock_state(&self, deposit_id: &[u8; 32]) -> Result<(u8, bool, bool)> {
        let body = self.view("lock_state", vec![json!(format!("0x{}", hex::encode(deposit_id)))]).await?;
        Ok((
            body[0].as_u64().unwrap_or(0) as u8,
            body[1].as_bool().unwrap_or(false),
            body[2].as_bool().unwrap_or(false),
        ))
    }

    /// The hash of the transaction at `version`, for locating the release of a withdrawal.
    pub async fn transaction_hash_at(&self, version: u64) -> Result<[u8; 32]> {
        let tx = self.get(&format!("/transactions/by_version/{version}")).await?;
        tx["hash"]
            .as_str()
            .and_then(parse_address)
            .ok_or_else(|| rpc_err(format!("transaction {version} has no hash")))
    }

    /// Simulate, sign, submit and wait for `call` from `key`'s account. Returns the transaction hash.
    /// A failing simulation or execution is an error carrying the VM status, so abort codes can be read.
    pub async fn send(&self, key: &SigningKey, call: &EntryFunction) -> Result<[u8; 32]> {
        let public_key = key.verifying_key().to_bytes();
        let sender = account_address(&public_key);
        let info = self.ledger_info().await?;
        let chain_id = info["chain_id"].as_u64().ok_or_else(|| rpc_err("ledger info has no chain id"))? as u8;
        let gas_price = parse_u64(&self.get("/estimate_gas_price").await?["gas_estimate"]).unwrap_or(100);
        let mut params = TxParams {
            sequence_number: self.sequence_number(&sender).await?,
            max_gas_amount: 2_000_000,
            gas_unit_price: gas_price,
            expiration_timestamp_secs: parse_u64(&info["ledger_timestamp"]).unwrap_or(0) / 1_000_000 + 120,
            chain_id,
        };

        // Simulate with an empty signature: a program error shows up here instead of costing gas.
        let simulated = self
            .post_bcs(
                "/transactions/simulate",
                signed_transaction(&raw_transaction(&sender, call, &params), &public_key, &[0u8; 64]),
            )
            .await?;
        let outcome = simulated.get(0).ok_or_else(|| rpc_err("simulation returned nothing"))?;
        if outcome["success"] != true {
            return Err(rpc_err(format!("transaction would fail: {}", outcome["vm_status"].as_str().unwrap_or("?"))));
        }
        let gas_used = parse_u64(&outcome["gas_used"]).unwrap_or(1_000);
        params.max_gas_amount = (gas_used * 2).clamp(2_000, 2_000_000);

        let submitted = self.post_bcs("/transactions", sign_transaction(key, &raw_transaction(&sender, call, &params))).await?;
        let hash = submitted["hash"].as_str().ok_or_else(|| rpc_err("submission returned no hash"))?.to_string();
        for _ in 0..120 {
            let response = self
                .http
                .get(format!("{}/transactions/by_hash/{hash}", self.url))
                .send()
                .await
                .map_err(|e| rpc_err(e.to_string()))?;
            if response.status().is_success() {
                let tx: Value = response.json().await.map_err(|e| rpc_err(e.to_string()))?;
                if tx["type"] == "user_transaction" {
                    if tx["success"] == true {
                        return parse_address(&hash).ok_or_else(|| rpc_err("malformed transaction hash"));
                    }
                    return Err(rpc_err(format!("transaction {hash} failed: {}", tx["vm_status"].as_str().unwrap_or("?"))));
                }
            }
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        }
        Err(rpc_err(format!("transaction {hash} was not committed in time")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn member(seed: u8, stake: u64) -> (SigningKey, CommitteeMember) {
        let key = SigningKey::from_bytes(&[seed; 32]);
        (key.clone(), CommitteeMember { ace_id: [seed; 32], attestor: key.verifying_key().to_bytes(), stake })
    }

    fn state(validators: Vec<CommitteeMember>) -> VaultState {
        VaultState {
            ace_chain_id: 5,
            ace_genesis_hash: [6; 32],
            destination_domain: ace_defi::phase_b_egress::phase_b_destination_domain("aptos"),
            unbond_delay: 7200,
            escape_delay: 100,
            deployed_at: 0,
            epoch: 1,
            quorum_bps: 6_667,
            total_stake: validators.iter().map(|v| v.stake).sum(),
            validators,
            last_commit_at: 0,
            last_commit_height: 0,
            last_withdrawals_root: [0; 32],
            last_deposits_root: [0; 32],
        }
    }

    fn cert() -> AptosCertificate {
        AptosCertificate {
            epoch: 1,
            height: 3,
            block_hash: [1; 32],
            state_root: [2; 32],
            withdrawals_root: [3; 32],
            deposits_root: [4; 32],
            ace_timestamp_ms: 5,
        }
    }

    const VAULT_ID: [u8; 32] = [0x1D; 32];

    fn vote(key: &SigningKey, st: &VaultState, id: [u8; 32], c: &AptosCertificate) -> ([u8; 32], [u8; 64]) {
        vote_for(key, st, &VAULT_ID, id, c)
    }

    fn vote_for(key: &SigningKey, st: &VaultState, vault_id: &[u8; 32], id: [u8; 32], c: &AptosCertificate) -> ([u8; 32], [u8; 64]) {
        let binding = ace_defi::PhaseBVaultBinding {
            ace_genesis_hash: st.ace_genesis_hash,
            vault_id: *vault_id,
            ace_timestamp_ms: c.ace_timestamp_ms,
        };
        let header = ace_defi::phase_b_egress::phase_b_header_digest_for_destination(
            st.ace_chain_id, &st.destination_domain, c.epoch, c.height, &c.block_hash, &c.state_root,
            &c.withdrawals_root, &c.deposits_root, &binding,
        );
        let digest = ace_defi::phase_b_egress::phase_b_attestation_digest(&header, &id);
        (id, key.sign(&digest).to_bytes())
    }

    /// Recovering a paid withdrawal used to read every release from event #0 before looking for it. The search
    /// now starts at the newest page and stops at the match.
    #[tokio::test]
    async fn a_recent_release_is_found_without_reading_the_whole_history() {
        use std::io::{Read, Write};
        let key = [0x5Au8; 32];
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let reads = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen = reads.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let mut stream = stream.unwrap();
                let mut request = vec![];
                let mut buf = [0; 4096];
                while !request.windows(4).any(|x| x == b"\r\n\r\n") {
                    let n = stream.read(&mut buf).unwrap();
                    request.extend_from_slice(&buf[..n]);
                }
                let line = String::from_utf8_lossy(&request).lines().next().unwrap_or("").to_string();
                let path = line.split_whitespace().nth(1).unwrap_or("").to_string();
                let answer = if path.contains("/resource/") {
                    json!({"data": {"released_events": {"counter": "250"}}})
                } else {
                    seen.lock().unwrap().push(path.clone());
                    let query = |name: &str| -> u64 {
                        path.split(['?', '&']).find_map(|p| p.strip_prefix(name)).unwrap().parse().unwrap()
                    };
                    let (start, limit) = (query("start="), query("limit="));
                    json!((start..start + limit)
                        .map(|i| {
                            let id = if i == 240 { key } else { [0u8; 32] };
                            json!({"sequence_number": i.to_string(), "version": (1_000 + i).to_string(),
                                   "data": {"withdrawal_id": format!("0x{}", hex::encode(id))}})
                        })
                        .collect::<Vec<_>>())
                }
                .to_string();
                let _ = write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    answer.len(),
                    answer
                );
            }
        });

        let event = AptosVaultClient::new(url, [9; 32]).released_event(&key).await.unwrap().unwrap();

        assert_eq!((event.sequence_number, event.version), (240, 1_240));
        let reads = reads.lock().unwrap().clone();
        assert_eq!(reads.len(), 1, "only the newest page is read: {reads:?}");
        assert!(reads[0].ends_with("?start=150&limit=100"));
    }

    #[test]
    fn uleb_and_arguments_follow_bcs() {
        assert_eq!(arg::bytes(&[7; 3]), vec![3, 7, 7, 7]);
        assert_eq!(arg::bytes(&vec![9; 200])[..2], [0xC8, 0x01]); // 200 as ULEB128
        assert_eq!(arg::u64(0x0102), vec![2, 1, 0, 0, 0, 0, 0, 0]);
        assert_eq!(arg::bytes_vec(&[vec![1], vec![2, 3]]), vec![2, 1, 1, 2, 2, 3]);
    }

    #[test]
    fn account_addresses_match_aptos() {
        // The authentication key of an Ed25519 key is sha3_256(pubkey ‖ 0x00); a fresh account's address is that key.
        let key = SigningKey::from_bytes(&[1; 32]);
        let pk = key.verifying_key().to_bytes();
        let expected = sha3_256(&[&pk, &[0u8]]);
        assert_eq!(account_address(&pk), expected);
        assert_eq!(address_hex(&account_address(&pk)).len(), 66);
    }

    #[test]
    fn rest_addresses_are_padded() {
        assert_eq!(parse_address("0x1"), Some({ let mut a = [0u8; 32]; a[31] = 1; a }));
        assert_eq!(parse_address(&format!("0x{}", "ab".repeat(32))), Some([0xAB; 32]));
        assert_eq!(parse_address("0x"), None);
        assert_eq!(parse_address("0xzz"), None);
        assert_eq!(parse_address(&format!("0x{}", "ab".repeat(33))), None);
    }

    #[test]
    fn a_signed_transaction_has_the_aptos_layout() {
        let key = SigningKey::from_bytes(&[1; 32]);
        let pk = key.verifying_key().to_bytes();
        let sender = account_address(&pk);
        let call = pool_call(&[0xCA; 32], &[5; 32]);
        let params = TxParams {
            sequence_number: 9, max_gas_amount: 1000, gas_unit_price: 100, expiration_timestamp_secs: 77, chain_id: 4,
        };
        let raw = raw_transaction(&sender, &call, &params);
        assert_eq!(&raw[..32], &sender);
        assert_eq!(&raw[32..40], &9u64.to_le_bytes());
        assert_eq!(raw[40], 2, "entry-function payload");
        assert_eq!(&raw[41..73], &[0xCA; 32]);
        assert_eq!(*raw.last().unwrap(), 4, "chain id last");
        let tx = sign_transaction(&key, &raw);
        assert_eq!(&tx[..raw.len()], &raw[..]);
        assert_eq!(tx[raw.len()], 0, "Ed25519 authenticator");
        assert_eq!(tx[raw.len() + 1], 32);
        assert_eq!(&tx[raw.len() + 2..raw.len() + 34], &pk);
        assert_eq!(tx[raw.len() + 34], 64);
        // The signature covers the domain-separated message.
        let signature = Signature::from_slice(&tx[raw.len() + 35..]).unwrap();
        key.verifying_key().verify(&signing_message(&raw), &signature).unwrap();
        assert_eq!(&signing_message(&raw)[..32], &sha3_256(&[b"APTOS::RawTransaction"]));
    }

    #[test]
    fn the_vault_resource_is_parsed() {
        let data = json!({
            "ace_chain_id": "122766",
            "ace_genesis_hash": format!("0x{}", "6e".repeat(32)),
            "destination_domain": format!("0x{}", "11".repeat(32)),
            "unbond_delay": "7200", "escape_delay": "86400", "deployed_at": "1000", "epoch": "1", "quorum_bps": "6667", "total_stake": "30",
            "validators": [{"ace_id": format!("0x{}", "a0".repeat(32)), "attestor": format!("0x{}", "b0".repeat(32)), "stake": "10"}],
            "last_commit_at": "0", "last_commit_height": "0",
            "last_withdrawals_root": format!("0x{}", "00".repeat(32)),
            "last_deposits_root": format!("0x{}", "00".repeat(32)),
        });
        let state = VaultState::parse(&data).unwrap();
        assert_eq!(state.ace_chain_id, 122_766);
        assert_eq!(state.ace_genesis_hash, [0x6E; 32]);
        assert_eq!(state.validators.len(), 1);
        assert_eq!(state.validators[0].stake, 10);
        assert!(!state.frozen(1000 + 86_399));
        assert!(state.frozen(1000 + 86_400));
        assert!(VaultState::parse(&json!({})).is_err());
    }

    #[test]
    fn events_are_parsed() {
        let data = json!({
            "deposit_id": format!("0x{}", "01".repeat(32)), "intent_id": format!("0x{}", "02".repeat(32)),
            "user": "0xd1", "token": format!("0x{}", "47".repeat(32)), "amount": "25000000",
            "ace_recipient": format!("0x{}", "ac".repeat(32)), "timestamp": "1700000000", "nonce": "3",
        });
        let event = LockEvent::parse(&data).unwrap();
        assert_eq!(event.amount, 25_000_000);
        assert_eq!(event.user[31], 0xd1);
        assert_eq!(event.token, [0x47; 32]);
        assert!(LockEvent::parse(&json!({"deposit_id": "0x01"})).is_none());
    }

    /// A page with a gap or an unreadable row used to drop the row and let the caller move its cursor past it.
    #[test]
    fn an_event_page_must_continue_from_its_start_without_gaps() {
        let row = |seq: u64| json!({"sequence_number": seq.to_string(), "version": "77", "data": {}});
        assert!(parse_event_page(&json!([]), 5).unwrap().is_empty());
        let page = parse_event_page(&json!([row(5), row(6)]), 5).unwrap();
        assert_eq!(page.iter().map(|e| e.sequence_number).collect::<Vec<_>>(), vec![5, 6]);
        assert!(parse_event_page(&json!([row(5), row(7)]), 5).is_err(), "gap");
        assert!(parse_event_page(&json!([row(6)]), 5).is_err(), "does not start at the cursor");
        assert!(parse_event_page(&json!([row(5), {"sequence_number": "6", "data": {}}]), 5).is_err(), "no version");
        assert!(parse_event_page(&json!({"message": "not found"}), 5).is_err(), "not an array");
    }

    #[test]
    fn attestations_stop_at_the_smallest_quorum_by_stake() {
        let (k1, m1) = member(1, 50);
        let (k2, m2) = member(2, 30);
        let (k3, m3) = member(3, 20);
        let st = state(vec![m1.clone(), m2.clone(), m3.clone()]);
        let c = cert();
        let votes = vec![vote(&k1, &st, m1.ace_id, &c), vote(&k2, &st, m2.ace_id, &c), vote(&k3, &st, m3.ace_id, &c)];
        let chosen = select_attestations(&st, &VAULT_ID, &c, &votes).unwrap();
        assert_eq!(chosen.len(), 2);
        assert_eq!(chosen[0].attestor, m1.attestor);
    }

    #[test]
    fn attestations_over_another_destination_are_not_counted() {
        let (k1, m1) = member(1, 50);
        let (k2, m2) = member(2, 50);
        let st = state(vec![m1.clone(), m2.clone()]);
        let c = cert();
        let mut solana = st.clone();
        solana.destination_domain = ace_defi::phase_b_egress::phase_b_destination_domain("solana");
        let votes = vec![vote(&k1, &st, m1.ace_id, &c), vote(&k2, &solana, m2.ace_id, &c)];
        assert!(select_attestations(&st, &VAULT_ID, &c, &votes).is_err());
    }

    /// Votes for another vault instance or another ACE genesis are not counted.
    #[test]
    fn attestations_for_another_vault_or_genesis_are_not_counted() {
        let (k1, m1) = member(1, 100);
        let st = state(vec![m1.clone()]);
        let c = cert();
        assert!(select_attestations(&st, &VAULT_ID, &c, &[vote(&k1, &st, m1.ace_id, &c)]).is_ok());
        assert!(select_attestations(&st, &VAULT_ID, &c, &[vote_for(&k1, &st, &[0x2D; 32], m1.ace_id, &c)]).is_err());
        let other_genesis = VaultState { ace_genesis_hash: [7; 32], ..st.clone() };
        assert!(select_attestations(&st, &VAULT_ID, &c, &[vote(&k1, &other_genesis, m1.ace_id, &c)]).is_err());
    }

    /// The relayer's vault id is the one the Move module computes (vector from `vault_tests.move`: chain 4, 0xcafe).
    #[test]
    fn vault_id_matches_the_move_module() {
        let mut cafe = [0u8; 32];
        cafe[30..].copy_from_slice(&[0xca, 0xfe]);
        assert_eq!(hex::encode(vault_id(4, &cafe)), "be55991add84d58bbb561efa2c7103c2a72f6870dc0e9dd6db7696cd5ffaf281");
    }

    #[test]
    fn abort_codes_are_read_from_the_vm_status() {
        assert_eq!(abort_code("Move abort in 0xcafe::ace_aptos_vault: E_HATCH_OPEN(0x11): hatch"), Some(17));
        assert_eq!(abort_code("Move abort in 0xcafe::ace_aptos_vault: 0x1a"), Some(26));
        assert_eq!(abort_code("Out of gas"), None);
        assert!(is_settled_abort(17) && is_settled_abort(15) && !is_settled_abort(26));
    }

    #[test]
    fn commit_and_release_calls_carry_the_vaults_argument_order() {
        let vault = [0xCA; 32];
        let a = AptosAttestation { attestor: [1; 32], signature: [2; 64] };
        let call = commit_call(&vault, &cert(), &[a]);
        assert_eq!(call.function, "commit");
        assert_eq!(call.args.len(), 9);
        assert_eq!(call.args[6], arg::u64(5));
        assert_eq!(call.args[0], arg::u64(1));
        assert_eq!(call.args[1], arg::u64(3));
        let release = release_call(&vault, &[7; 32], &[8; 32], &[9; 32], 40, &[[0; 32]; 20], 0);
        assert_eq!(release.args.len(), 6);
        assert_eq!(release.args[1], [8u8; 32].to_vec());
        assert_eq!(release.args[3], arg::u64(40));
    }
}
