//! Open ACE accounts with sponsored `CreateAccount`.
//!
//! The sponsor signs each `CreateAccount { nonce, id_com, initial_credit, auth_pubkey }`;
//! the new identity's ZK-ACE proof is made inside ace-gf over the transaction's
//! `zk_bound_hash`, so it binds the sponsor nonce carried in the payload. An account
//! that already exists with the expected auth key is skipped, so a rerun only opens
//! what is missing; an account that exists without that key is an error.
//!
//! Secrets come from the environment or a mode-0600 file and are never printed:
//! - `ACE_SPONSOR_MNEMONIC`, `ACE_SPONSOR_PASSPHRASE`: the sponsor (ML-DSA-44 ACE-GF account);
//! - `open-account`: `ACE_NEW_ACCOUNT_MNEMONIC`, `ACE_NEW_ACCOUNT_PASSPHRASE`;
//! - `new-load-identities` creates `--out`, the load-test identities file: per sender a
//!   fresh ACE-GF mnemonic and passphrase (ace-gf's own generation) and a random
//!   ML-DSA-44 auth seed (plan section 6). Run it once per reset, before `load-accounts`;
//! - `load-accounts` reads `--identities` and registers each sender's auth-seed key;
//!   each sender then adds the Ed25519 key of the same seed with its own `AddAuthKey`
//!   (plan section 8), so the runner can sign with either algorithm.
//!
//! `--out` of `open-account` / `load-accounts` receives only public data (id_com,
//! address, tx hash). `load-accounts` also writes `--senders`, the
//! `pqc_tx_load_runner` catalog, which holds the auth seeds.

use ace_identity::ace_chain::{ace_build_auth_credential_v2_ml_dsa_44_wallet, ace_wallet_ml_dsa_44_pubkey};
use ace_runtime::crypto::attestation::{auth_public_key_from_ml_dsa_44_seed, make_credential_for_algorithm};
use ace_runtime::crypto::native_identity::{encode_native_address, network_for_chain_id};
use ace_runtime::crypto::sig_algo::{LocalSigningKey, SignatureAlgorithm, TaggedPubkey};
use ace_runtime::types::attestation::{Attestation, Domain};
use ace_runtime::types::transaction::{Transaction, ZkAuth};
use acegf::acegf_core::ACEGFCore;
use acegf::native_prove::{native_authorize_from_mnemonic, native_identity_id_from_mnemonic, NativeAuthorization};
use rand::RngCore;
use sha2::{Digest, Sha256};
use std::env;
use std::io::Write;
use std::path::Path;
use zeroize::Zeroizing;

#[path = "../deploy_sign_rpc.rs"]
mod rpc;
use rpc::{hex_u64, rpc_call, wait_receipt};

/// Base units per ACE (9 decimals).
const ACE: u64 = 1_000_000_000;
const DEFAULT_LOAD_COUNT: u32 = 256;
const DEFAULT_LOAD_CREDIT_ACE: u64 = 100;
const DEFAULT_LOAD_BUDGET_ACE: u64 = 30_000;
/// Submissions per account when another signer of the sponsor takes the nonce first.
const SUBMIT_ATTEMPTS: usize = 3;

const USAGE: &str = "usage:\n  ace-sponsor-accounts open-account --rpc <url> --credit-ace <n> --out <file>\n  ace-sponsor-accounts new-load-identities --out <file> [--count 256]\n  ace-sponsor-accounts load-accounts --rpc <url> --identities <file> --out <file> --senders <file> [--count 256] [--credit-ace 100] [--budget-ace 30000]";

fn main() {
    if let Err(err) = run() {
        eprintln!("ace-sponsor-accounts: {err}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
    let mut args = env::args().skip(1);
    let cmd = args.next().ok_or(USAGE)?;
    let flags = Flags::parse(args)?;
    if cmd == "new-load-identities" {
        let count: u32 = flags.parse_or("--count", DEFAULT_LOAD_COUNT)?;
        let body = new_load_identities(count)?;
        return write_file(Path::new(flags.required("--out")?), &body, false);
    }
    let chain = CurlChain { rpc: flags.required("--rpc")?.to_string() };
    let chain_id = chain.chain_id()?;
    let sponsor = Sponsor::from_env(chain_id)?;
    let out = Path::new(flags.required("--out")?);
    match cmd.as_str() {
        "open-account" => {
            let credit = ace_to_base(flags.required("--credit-ace")?.parse().map_err(|_| "bad --credit-ace")?)?;
            let mnemonic = secret_env("ACE_NEW_ACCOUNT_MNEMONIC")?;
            let passphrase = Zeroizing::new(env::var("ACE_NEW_ACCOUNT_PASSPHRASE").unwrap_or_default());
            let raw_pk = ace_wallet_ml_dsa_44_pubkey(mnemonic.trim(), &passphrase)
                .map_err(|e| format!("new account ML-DSA-44 key failed: {e:?}"))?;
            let target = Target {
                identity: Identity { mnemonic, passphrase },
                auth_pubkey: TaggedPubkey::ml_dsa_44(raw_pk),
                credit,
            };
            let opened = open_accounts(&chain, chain_id, &sponsor, std::slice::from_ref(&target))?;
            write_file(out, &result_json(chain_id, &sponsor.id_com, &opened), true)
        }
        "load-accounts" => {
            let count: u32 = flags.parse_or("--count", DEFAULT_LOAD_COUNT)?;
            let credit = ace_to_base(flags.parse_or("--credit-ace", DEFAULT_LOAD_CREDIT_ACE)?)?;
            let budget = ace_to_base(flags.parse_or("--budget-ace", DEFAULT_LOAD_BUDGET_ACE)?)?;
            check_budget(count, credit, budget)?;
            let senders = Path::new(flags.required("--senders")?);
            let (identities, auth_seeds) = read_load_identities(Path::new(flags.required("--identities")?), count)?;
            let targets: Vec<Target> = identities
                .into_iter()
                .zip(&auth_seeds)
                .map(|(identity, seed)| Target { identity, auth_pubkey: auth_public_key_from_ml_dsa_44_seed(seed), credit })
                .collect();
            let opened = open_accounts(&chain, chain_id, &sponsor, &targets)?;
            add_ed25519_keys(&chain, chain_id, &opened, &auth_seeds)?;
            write_file(senders, &senders_json(chain_id, &auth_seeds, &opened), true)?;
            write_file(out, &result_json(chain_id, &sponsor.id_com, &opened), true)
        }
        other => Err(format!("unknown command {other}\n{USAGE}")),
    }
}

struct Flags(Vec<(String, String)>);

impl Flags {
    fn parse(mut args: impl Iterator<Item = String>) -> Result<Self, String> {
        let mut flags = Vec::new();
        while let Some(name) = args.next() {
            if !name.starts_with("--") {
                return Err(format!("unexpected argument {name}\n{USAGE}"));
            }
            let value = args.next().ok_or_else(|| format!("missing value for {name}"))?;
            flags.push((name, value));
        }
        Ok(Self(flags))
    }

    fn get(&self, name: &str) -> Option<&str> {
        self.0.iter().rev().find(|(n, _)| n == name).map(|(_, v)| v.as_str())
    }

    fn required(&self, name: &str) -> Result<&str, String> {
        self.get(name).ok_or_else(|| format!("{name} is required\n{USAGE}"))
    }

    fn parse_or<T: std::str::FromStr>(&self, name: &str, default: T) -> Result<T, String> {
        match self.get(name) {
            Some(v) => v.parse().map_err(|_| format!("bad {name}")),
            None => Ok(default),
        }
    }
}

fn is_mnemonic(words: &str) -> bool {
    words.split_whitespace().count() >= 12
}

fn secret_env(name: &str) -> Result<Zeroizing<String>, String> {
    let value = Zeroizing::new(env::var(name).map_err(|_| format!("{name} is not set"))?);
    if !is_mnemonic(&value) {
        return Err(format!("{name} is not a mnemonic"));
    }
    Ok(value)
}

fn ace_to_base(ace: u64) -> Result<u64, String> {
    ace.checked_mul(ACE).ok_or_else(|| format!("{ace} ACE overflows u64 base units"))
}

/// Refuse a load-account run whose total credit exceeds the per-reset budget.
fn check_budget(count: u32, credit: u64, budget: u64) -> Result<u64, String> {
    let total = (count as u64)
        .checked_mul(credit)
        .ok_or("count * credit overflows u64")?;
    if total > budget {
        return Err(format!(
            "{count} accounts x {credit} base units = {total} exceeds the load-test budget of {budget} base units"
        ));
    }
    Ok(total)
}

fn random_bytes<const N: usize>() -> Zeroizing<[u8; N]> {
    let mut bytes = Zeroizing::new([0u8; N]);
    rand::rngs::OsRng.fill_bytes(bytes.as_mut());
    bytes
}

/// The load-test identities file: `count` fresh ACE-GF wallets, each with a random
/// passphrase and a random ML-DSA-44 auth seed.
fn new_load_identities(count: u32) -> Result<Zeroizing<String>, String> {
    let mut records = Vec::with_capacity(count as usize);
    for i in 0..count {
        let passphrase = Zeroizing::new(hex::encode(*random_bytes::<16>()));
        let entity = ACEGFCore::generate_ace_internal(&passphrase, None)
            .map_err(|e| format!("load identity {i}: ACE-GF generation failed: {e:?}"))?;
        records.push(serde_json::json!({
            "mnemonic": entity.mnemonic.as_str(),
            "passphrase": passphrase.as_str(),
            "auth_seed_hex": hex::encode(*random_bytes::<32>()),
        }));
    }
    serde_json::to_string_pretty(&serde_json::json!({ "identities": records }))
        .map(Zeroizing::new)
        .map_err(|e| e.to_string())
}

/// The first `count` identities of a `new-load-identities` file and their auth seeds.
fn read_load_identities(path: &Path, count: u32) -> Result<(Vec<Identity>, Vec<Zeroizing<[u8; 32]>>), String> {
    let text = Zeroizing::new(
        std::fs::read_to_string(path)
            .map_err(|e| format!("read {}: {e}; create it with new-load-identities", path.display()))?,
    );
    let file: serde_json::Value =
        serde_json::from_str(&text).map_err(|_| format!("{} is not a load identities file", path.display()))?;
    let records = file["identities"].as_array().ok_or_else(|| format!("{} has no identities", path.display()))?;
    if records.len() < count as usize {
        return Err(format!("{} holds {} identities, fewer than --count {count}", path.display(), records.len()));
    }
    let mut identities = Vec::with_capacity(count as usize);
    let mut seeds = Vec::with_capacity(count as usize);
    for (i, record) in records.iter().take(count as usize).enumerate() {
        let field = |name: &str| {
            record[name]
                .as_str()
                .map(|v| Zeroizing::new(v.to_string()))
                .ok_or_else(|| format!("load identity {i} has no {name}"))
        };
        let mnemonic = field("mnemonic")?;
        if !is_mnemonic(&mnemonic) {
            return Err(format!("load identity {i}: mnemonic is not a mnemonic"));
        }
        let seed_hex = field("auth_seed_hex")?;
        let seed_bytes = Zeroizing::new(hex::decode(seed_hex.trim()).map_err(|_| format!("load identity {i}: auth_seed_hex is not hex"))?);
        let mut seed = Zeroizing::new([0u8; 32]);
        if seed_bytes.len() != 32 {
            return Err(format!("load identity {i}: auth seed must be 32 bytes"));
        }
        seed.copy_from_slice(&seed_bytes);
        identities.push(Identity { mnemonic, passphrase: field("passphrase")? });
        seeds.push(seed);
    }
    Ok((identities, seeds))
}

struct Sponsor {
    mnemonic: Zeroizing<String>,
    passphrase: Zeroizing<String>,
    id_com: [u8; 32],
}

impl Sponsor {
    fn from_env(chain_id: u32) -> Result<Self, String> {
        let mnemonic = secret_env("ACE_SPONSOR_MNEMONIC")?;
        let passphrase = Zeroizing::new(env::var("ACE_SPONSOR_PASSPHRASE").unwrap_or_default());
        Self::new(mnemonic, passphrase, chain_id)
    }

    fn new(mnemonic: Zeroizing<String>, passphrase: Zeroizing<String>, chain_id: u32) -> Result<Self, String> {
        let id_com = native_identity_id_from_mnemonic(mnemonic.trim(), &passphrase, chain_id)?;
        Ok(Self { mnemonic, passphrase, id_com })
    }

    fn attest(&self, payload: &[u8], chain_id: u32, slot: u32) -> Result<Attestation, String> {
        let wire = ace_build_auth_credential_v2_ml_dsa_44_wallet(
            self.mnemonic.trim(),
            &self.passphrase,
            payload,
            &self.id_com,
            chain_id,
            slot,
            &[0u8; 16],
        )
        .map_err(|e| format!("sponsor signing failed: {e:?}"))?;
        Attestation::from_bytes(&wire).map_err(|e| e.to_string())
    }
}

/// An ACE-GF identity to open; its REV stays inside ace-gf.
struct Identity {
    mnemonic: Zeroizing<String>,
    passphrase: Zeroizing<String>,
}

impl Identity {
    fn id_com(&self, chain_id: u32) -> Result<[u8; 32], String> {
        native_identity_id_from_mnemonic(self.mnemonic.trim(), &self.passphrase, chain_id)
    }

    fn authorize(&self, chain_id: u32, zk_bound_hash: [u8; 32], nonce: u64) -> Result<NativeAuthorization, String> {
        native_authorize_from_mnemonic(self.mnemonic.trim(), &self.passphrase, chain_id, zk_bound_hash, nonce)
    }
}

struct Target {
    identity: Identity,
    auth_pubkey: TaggedPubkey,
    credit: u64,
}

/// `0x02 || nonce(8 LE) || id_com(32) || credit(8 LE) || tagged_pubkey` (`TransactionOp::CreateAccount`).
fn create_account_payload(nonce: u64, id_com: &[u8; 32], credit: u64, auth_pubkey: &TaggedPubkey) -> Vec<u8> {
    let pk = auth_pubkey.to_wire_bytes();
    let mut payload = Vec::with_capacity(49 + pk.len());
    payload.push(0x02);
    payload.extend_from_slice(&nonce.to_le_bytes());
    payload.extend_from_slice(id_com);
    payload.extend_from_slice(&credit.to_le_bytes());
    payload.extend_from_slice(&pk);
    payload
}

/// The sponsor-signed `CreateAccount` for `target`. Its ZK-ACE proof covers
/// `zk_bound_hash`, i.e. this payload with the sponsor's `nonce`; the proof's
/// replay nonce is the same `nonce`, unique per sponsor transaction.
fn sponsored_create_account(
    sponsor: &Sponsor,
    target: &Target,
    id_com: &[u8; 32],
    chain_id: u32,
    nonce: u64,
    slot: u32,
) -> Result<Transaction, String> {
    let payload = create_account_payload(nonce, id_com, target.credit, &target.auth_pubkey);
    let attestation = sponsor.attest(&payload, chain_id, slot)?;
    let mut tx = Transaction::new(payload, attestation);
    let zk = target.identity.authorize(chain_id, tx.zk_bound_hash(), nonce)?;
    tx.zk_auth = Some(ZkAuth { proof: zk.proof, target: zk.target, rp_com: zk.rp_com, nonce });
    Ok(tx)
}

/// The chain calls the tool makes; [`CurlChain`] in production, a fake in tests.
trait Chain {
    /// The account's auth public keys (raw key bytes, hex), or `None` when it does not exist.
    fn auth_pubkeys(&self, id: &[u8; 32]) -> Result<Option<Vec<String>>, String>;
    fn pending_nonce(&self, id: &[u8; 32]) -> Result<u64, String>;
    fn current_slot(&self) -> Result<u32, String>;
    fn submit(&self, tx: &[u8]) -> Result<String, String>;
    fn wait(&self, hash: &str) -> Result<(), String>;
}

struct Opened {
    id_com: [u8; 32],
    /// None when the account already existed.
    tx_hash: Option<String>,
}

fn is_nonce_conflict(err: &str) -> bool {
    let e = err.to_ascii_lowercase();
    e.contains("pending transaction for nonce")
        || e.contains("invalid nonce")
        || e.contains("nonce mismatch")
        || e.contains("stale nonce")
}

/// Open every missing target, one sponsor transaction at a time, each waited to inclusion.
fn open_accounts(chain: &dyn Chain, chain_id: u32, sponsor: &Sponsor, targets: &[Target]) -> Result<Vec<Opened>, String> {
    let mut opened = Vec::with_capacity(targets.len());
    for (i, target) in targets.iter().enumerate() {
        let id_com = target.identity.id_com(chain_id)?;
        if let Some(keys) = chain.auth_pubkeys(&id_com)? {
            let expected = hex::encode(&target.auth_pubkey.bytes);
            if !keys.iter().any(|k| k.eq_ignore_ascii_case(&expected)) {
                return Err(format!(
                    "account {i} {} already exists without the expected auth key",
                    hex::encode(id_com)
                ));
            }
            eprintln!("account {i} {} exists with the expected auth key; skipped", hex::encode(id_com));
            opened.push(Opened { id_com, tx_hash: None });
            continue;
        }
        let mut attempt = 0;
        let hash = loop {
            attempt += 1;
            let nonce = chain.pending_nonce(&sponsor.id_com)?;
            let tx = sponsored_create_account(sponsor, target, &id_com, chain_id, nonce, chain.current_slot()?)?;
            match chain.submit(&tx.to_bytes()) {
                Ok(hash) => break hash,
                Err(err) if attempt < SUBMIT_ATTEMPTS && is_nonce_conflict(&err) => {
                    eprintln!("account {i}: sponsor nonce {nonce} taken; retrying");
                }
                Err(err) => return Err(format!("account {i} {}: {err}", hex::encode(id_com))),
            }
        };
        chain.wait(&hash)?;
        eprintln!("account {i} {} opened in {hash}", hex::encode(id_com));
        opened.push(Opened { id_com, tx_hash: Some(hash) });
    }
    Ok(opened)
}

/// The Ed25519 key `pqc_tx_load_runner --algo ed25519` signs with: the same auth seed.
fn ed25519_auth_pubkey(seed: &[u8; 32]) -> TaggedPubkey {
    LocalSigningKey::from_seed(seed, SignatureAlgorithm::Ed25519)
        .expect("an Ed25519 key from any 32-byte seed")
        .public_key()
}

/// `0x04 || nonce(8 LE) || tagged_pubkey` (`TransactionOp::AddAuthKey`).
fn add_auth_key_payload(nonce: u64, auth_pubkey: &TaggedPubkey) -> Vec<u8> {
    let pk = auth_pubkey.to_wire_bytes();
    let mut payload = Vec::with_capacity(9 + pk.len());
    payload.push(0x04);
    payload.extend_from_slice(&nonce.to_le_bytes());
    payload.extend_from_slice(&pk);
    payload
}

/// The load sender's `AddAuthKey` for the Ed25519 key of `seed`, signed by the
/// sender's ML-DSA-44 key of the same seed.
fn add_ed25519_key_tx(id_com: &[u8; 32], seed: &[u8; 32], chain_id: u32, nonce: u64, slot: u32) -> Result<Transaction, String> {
    let payload = add_auth_key_payload(nonce, &ed25519_auth_pubkey(seed));
    let obj_hash: [u8; 32] = Sha256::digest(&payload).into();
    let domain = Domain::new(chain_id, slot);
    let context_tag = [0u8; 16];
    let credential =
        make_credential_for_algorithm(seed, &obj_hash, id_com, &domain, &context_tag, SignatureAlgorithm::MlDsa44)
            .map_err(|e| format!("sender signing failed: {e}"))?;
    Ok(Transaction::new(payload, Attestation { obj_hash, idcom: *id_com, domain, context_tag, credential }))
}

/// Give every opened sender its Ed25519 key (plan section 8), one transaction at a
/// time, each waited to inclusion; a sender that already holds the key is skipped.
fn add_ed25519_keys(
    chain: &dyn Chain,
    chain_id: u32,
    opened: &[Opened],
    auth_seeds: &[Zeroizing<[u8; 32]>],
) -> Result<(), String> {
    for (i, (o, seed)) in opened.iter().zip(auth_seeds).enumerate() {
        let id = hex::encode(o.id_com);
        let keys = chain.auth_pubkeys(&o.id_com)?.ok_or_else(|| format!("account {i} {id} is not on chain"))?;
        let expected = hex::encode(&ed25519_auth_pubkey(seed).bytes);
        if keys.iter().any(|k| k.eq_ignore_ascii_case(&expected)) {
            eprintln!("account {i} {id} has its Ed25519 key; skipped");
            continue;
        }
        let tx = add_ed25519_key_tx(&o.id_com, seed, chain_id, chain.pending_nonce(&o.id_com)?, chain.current_slot()?)?;
        let hash = chain.submit(&tx.to_bytes()).map_err(|err| format!("account {i} {id}: {err}"))?;
        chain.wait(&hash)?;
        eprintln!("account {i} {id} added its Ed25519 key in {hash}");
    }
    Ok(())
}

fn to_json(value: &serde_json::Value) -> Result<Zeroizing<String>, String> {
    serde_json::to_string_pretty(value).map(Zeroizing::new).map_err(|e| e.to_string())
}

fn result_json(chain_id: u32, sponsor: &[u8; 32], opened: &[Opened]) -> Zeroizing<String> {
    let network = network_for_chain_id(chain_id);
    let value = serde_json::json!({
        "chain_id": chain_id,
        "sponsor_id_com": hex::encode(sponsor),
        "accounts": opened.iter().map(|o| serde_json::json!({
            "id_com": hex::encode(o.id_com),
            "address": encode_native_address(&o.id_com, network),
            "tx_hash": o.tx_hash,
        })).collect::<Vec<_>>(),
    });
    to_json(&value).expect("JSON of strings and numbers")
}

/// The `pqc_tx_load_runner` sender catalog (`SenderCatalog`). Accounts carry the
/// ML-DSA-44 and Ed25519 keys of the auth seed; the catalog has no XID for a
/// load-test identity.
fn senders_json(chain_id: u32, auth_seeds: &[Zeroizing<[u8; 32]>], opened: &[Opened]) -> Zeroizing<String> {
    let value = serde_json::json!({
        "chain_id": chain_id,
        "algorithm": "ml-dsa-44",
        "senders": opened.iter().zip(auth_seeds).enumerate().map(|(i, (o, seed))| {
            serde_json::json!({
                "index": i,
                "xid_hex": "",
                "idcom_hex": hex::encode(o.id_com),
                "auth_seed_hex": hex::encode(**seed),
                "pqc_pubkey_hex": hex::encode(auth_public_key_from_ml_dsa_44_seed(seed).bytes),
                "ed25519_pubkey_hex": hex::encode(ed25519_auth_pubkey(seed).bytes),
                "algorithm": "ml-dsa-44",
            })
        }).collect::<Vec<_>>(),
    });
    to_json(&value).expect("JSON of strings and numbers")
}

/// Write `body` to `path` as a mode-0600 file. The body goes to a uniquely named
/// temp file created with that mode, which then replaces `path` (`replace`) or is
/// linked to it, failing when `path` exists (`!replace`).
fn write_file(path: &Path, body: &str, replace: bool) -> Result<(), String> {
    use std::os::unix::fs::OpenOptionsExt;
    let dir = path.parent().filter(|d| !d.as_os_str().is_empty()).unwrap_or(Path::new("."));
    std::fs::create_dir_all(dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
    let name = path.file_name().ok_or_else(|| format!("{} is not a file path", path.display()))?;
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
    let tmp = dir.join(format!(".{}.{}.{nanos}.tmp", name.to_string_lossy(), std::process::id()));
    let written = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)
        .and_then(|mut f| f.write_all(body.as_bytes()).and_then(|_| f.sync_all()))
        .map_err(|e| format!("write {}: {e}", tmp.display()))
        .and_then(|_| {
            if replace {
                std::fs::rename(&tmp, path).map_err(|e| format!("rename to {}: {e}", path.display()))
            } else {
                std::fs::hard_link(&tmp, path).map_err(|e| format!("create {}: {e}", path.display()))
            }
        });
    if written.is_err() || !replace {
        std::fs::remove_file(&tmp).ok();
    }
    written?;
    eprintln!("wrote {}", path.display());
    Ok(())
}

struct CurlChain {
    rpc: String,
}

impl CurlChain {
    fn chain_id(&self) -> Result<u32, String> {
        let id = rpc_call(&self.rpc, "eth_chainId", serde_json::json!([]))?;
        let id = hex_u64(id.as_str().ok_or("eth_chainId was not a string")?)?;
        u32::try_from(id).map_err(|_| "chain id does not fit u32".into())
    }

    fn account(&self, id: &[u8; 32]) -> Result<Option<serde_json::Value>, String> {
        match rpc_call(&self.rpc, "ace_getAccount", serde_json::json!([hex::encode(id)])) {
            Ok(account) => Ok(Some(account)),
            // RpcError::AccountNotFound
            Err(err) if err.contains("-32001") => Ok(None),
            Err(err) => Err(err),
        }
    }
}

impl Chain for CurlChain {
    fn auth_pubkeys(&self, id: &[u8; 32]) -> Result<Option<Vec<String>>, String> {
        let Some(account) = self.account(id)? else { return Ok(None) };
        let keys = account
            .get("auth_pubkeys_hex")
            .and_then(|v| v.as_array())
            .ok_or("ace_getAccount has no auth_pubkeys_hex")?;
        keys.iter()
            .map(|k| k.as_str().map(str::to_string).ok_or_else(|| "auth_pubkeys_hex holds a non-string".to_string()))
            .collect::<Result<Vec<_>, _>>()
            .map(Some)
    }

    fn pending_nonce(&self, id: &[u8; 32]) -> Result<u64, String> {
        let account = self.account(id)?.ok_or_else(|| format!("account {} is not on chain", hex::encode(id)))?;
        account
            .get("pending_nonce")
            .or_else(|| account.get("nonce"))
            .and_then(|v| v.as_u64())
            .ok_or_else(|| format!("account {} has no nonce", hex::encode(id)))
    }

    fn current_slot(&self) -> Result<u32, String> {
        let status = rpc_call(&self.rpc, "ace_getNetworkStatus", serde_json::json!([]))?;
        let slot = status.get("current_slot").and_then(|v| v.as_u64()).ok_or("ace_getNetworkStatus has no current_slot")?;
        u32::try_from(slot).map_err(|_| "current slot does not fit u32".into())
    }

    fn submit(&self, tx: &[u8]) -> Result<String, String> {
        let hash = rpc_call(&self.rpc, "ace_sendTransaction", serde_json::json!([hex::encode(tx)]))?;
        Ok(hash.as_str().ok_or("ace_sendTransaction did not return a hash")?.trim_start_matches("0x").to_string())
    }

    fn wait(&self, hash: &str) -> Result<(), String> {
        wait_receipt(&self.rpc, hash)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ace_runtime::crypto::zk_auth::verify_zk_auth;
    use std::cell::RefCell;
    use std::collections::{HashMap, HashSet};
    use std::os::unix::fs::PermissionsExt;

    const CHAIN_ID: u32 = 122_756;
    const PASS: &str = "throwaway test passphrase";

    /// A fresh random ACE-GF wallet; nothing about it outlives the test.
    fn wallet() -> Zeroizing<String> {
        let entity = ACEGFCore::generate_ace_internal(PASS, None).expect("test wallet");
        Zeroizing::new(entity.mnemonic.to_string())
    }

    fn sponsor() -> Sponsor {
        Sponsor::new(wallet(), Zeroizing::new(PASS.into()), CHAIN_ID).unwrap()
    }

    fn payload_nonce(tx: &Transaction) -> u64 {
        u64::from_le_bytes(tx.payload[1..9].try_into().unwrap())
    }

    fn temp_dir(name: &str) -> std::path::PathBuf {
        let dir = env::temp_dir().join(format!("ace-sponsor-accounts-{name}-{}", std::process::id()));
        std::fs::remove_dir_all(&dir).ok();
        dir
    }

    #[test]
    fn budget_refuses_count_times_credit_over_the_cap() {
        let credit = ace_to_base(DEFAULT_LOAD_CREDIT_ACE).unwrap();
        let budget = ace_to_base(DEFAULT_LOAD_BUDGET_ACE).unwrap();
        assert_eq!(check_budget(256, credit, budget).unwrap(), 25_600 * ACE);
        assert!(check_budget(300, credit, budget).is_ok());
        assert!(check_budget(301, credit, budget).is_err());
        assert!(check_budget(u32::MAX, u64::MAX, u64::MAX).is_err());
        assert!(ace_to_base(u64::MAX).is_err());
    }

    #[test]
    fn stale_nonce_is_a_nonce_conflict() {
        assert!(is_nonce_conflict(
            "ace_sendTransaction: {\"code\":-32602,\"message\":\"stale nonce for sender ab: expected at least 5, got 4\"}"
        ));
        assert!(!is_nonce_conflict("ace_sendTransaction: insufficient balance"));
    }

    #[test]
    fn proof_binds_the_sponsor_nonce_in_the_payload() {
        let sponsor = sponsor();
        let mnemonic = wallet();
        let raw_pk = ace_wallet_ml_dsa_44_pubkey(mnemonic.trim(), PASS).unwrap();
        let target = Target {
            identity: Identity { mnemonic, passphrase: Zeroizing::new(PASS.into()) },
            auth_pubkey: TaggedPubkey::ml_dsa_44(raw_pk),
            credit: 5 * ACE,
        };
        let id_com = target.identity.id_com(CHAIN_ID).unwrap();
        let tx = sponsored_create_account(&sponsor, &target, &id_com, CHAIN_ID, 7, 1_000).unwrap();
        let zk = tx.zk_auth.clone().unwrap();
        assert_eq!(payload_nonce(&tx), 7);
        assert_eq!(zk.nonce, payload_nonce(&tx), "the proof's replay nonce is the payload nonce");
        assert_eq!(tx.attestation.idcom, sponsor.id_com);
        verify_zk_auth(&tx, &zk).expect("proof verifies for the signed payload");

        // The same proof does not authorize this account under another sponsor nonce.
        let mut other = Transaction::new(
            create_account_payload(8, &id_com, target.credit, &target.auth_pubkey),
            sponsor.attest(&create_account_payload(8, &id_com, target.credit, &target.auth_pubkey), CHAIN_ID, 1_000).unwrap(),
        );
        other.zk_auth = Some(zk.clone());
        assert!(verify_zk_auth(&other, &zk).is_err());
    }

    /// In-memory chain: `existing` accounts exist with the given auth keys; the first
    /// submit can lose the nonce to another signer.
    struct FakeChain {
        existing: HashMap<[u8; 32], Vec<String>>,
        nonce: RefCell<u64>,
        steal_first_nonce: RefCell<bool>,
        submitted: RefCell<Vec<Transaction>>,
    }

    impl FakeChain {
        fn new(existing: HashMap<[u8; 32], Vec<String>>) -> Self {
            Self { existing, nonce: RefCell::new(4), steal_first_nonce: RefCell::new(true), submitted: RefCell::new(Vec::new()) }
        }
    }

    impl Chain for FakeChain {
        fn auth_pubkeys(&self, id: &[u8; 32]) -> Result<Option<Vec<String>>, String> {
            Ok(self.existing.get(id).cloned())
        }
        fn pending_nonce(&self, _id: &[u8; 32]) -> Result<u64, String> {
            Ok(*self.nonce.borrow())
        }
        fn current_slot(&self) -> Result<u32, String> {
            Ok(500)
        }
        fn submit(&self, tx: &[u8]) -> Result<String, String> {
            if self.steal_first_nonce.replace(false) {
                *self.nonce.borrow_mut() += 1;
                return Err("ace_sendTransaction: stale nonce for sender ab: expected at least 5, got 4".into());
            }
            let tx = Transaction::from_bytes(tx).map_err(|e| e.to_string())?;
            *self.nonce.borrow_mut() += 1;
            let hash = hex::encode(tx.tx_hash());
            self.submitted.borrow_mut().push(tx);
            Ok(hash)
        }
        fn wait(&self, _hash: &str) -> Result<(), String> {
            Ok(())
        }
    }

    /// Two load identities from a `new-load-identities` file written to disk.
    fn load_targets(dir: &Path) -> (Vec<Target>, Vec<Zeroizing<[u8; 32]>>) {
        let file = dir.join("load-identities.json");
        write_file(&file, &new_load_identities(2).unwrap(), false).unwrap();
        let (identities, seeds) = read_load_identities(&file, 2).unwrap();
        let targets = identities
            .into_iter()
            .zip(&seeds)
            .map(|(identity, seed)| Target { identity, auth_pubkey: auth_public_key_from_ml_dsa_44_seed(seed), credit: 100 * ACE })
            .collect();
        (targets, seeds)
    }

    #[test]
    fn opens_load_identities_skipping_existing_ones_with_sequential_sponsor_nonces() {
        let dir = temp_dir("open");
        let (targets, seeds) = load_targets(&dir);
        let ids: Vec<[u8; 32]> = targets.iter().map(|t| t.identity.id_com(CHAIN_ID).unwrap()).collect();
        assert_eq!(ids.iter().collect::<HashSet<_>>().len(), 2, "fresh identities are distinct");
        // Identity 1 already exists with its expected key (a rerun); identity 0 is opened.
        let chain = FakeChain::new(HashMap::from([(ids[1], vec![hex::encode(&targets[1].auth_pubkey.bytes).to_uppercase()])]));
        let opened = open_accounts(&chain, CHAIN_ID, &sponsor(), &targets).unwrap();

        assert_eq!(opened.iter().map(|o| o.id_com).collect::<Vec<_>>(), ids);
        assert!(opened[0].tx_hash.is_some() && opened[1].tx_hash.is_none());
        let submitted = chain.submitted.borrow();
        assert_eq!(submitted.len(), 1, "the existing account is not opened again");
        // Nonce 4 went to another signer (stale nonce); the retry uses 5.
        assert_eq!(payload_nonce(&submitted[0]), 5);
        assert_eq!(&submitted[0].payload[9..41], &ids[0]);
        let zk = submitted[0].zk_auth.as_ref().unwrap();
        assert_eq!(zk.nonce, 5);
        verify_zk_auth(&submitted[0], zk).expect("load identity proof verifies");

        // The account's auth key is the ML-DSA-44 key of the catalog's auth seed.
        let catalog: serde_json::Value = serde_json::from_str(&senders_json(CHAIN_ID, &seeds, &opened)).unwrap();
        let first = &catalog["senders"][0];
        assert_eq!(first["auth_seed_hex"], hex::encode(*seeds[0]));
        assert_eq!(first["idcom_hex"], hex::encode(ids[0]));
        assert_eq!(&submitted[0].payload[49..], auth_public_key_from_ml_dsa_44_seed(&seeds[0]).to_wire_bytes().as_slice());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn each_sender_adds_its_ed25519_key_signed_by_its_ml_dsa_key() {
        let dir = temp_dir("ed25519");
        let (_, seeds) = load_targets(&dir);
        let ids = [[0x11u8; 32], [0x22u8; 32]];
        let ml_dsa = |seed: &[u8; 32]| hex::encode(auth_public_key_from_ml_dsa_44_seed(seed).bytes);
        // Sender 1 already holds its Ed25519 key (a rerun); sender 0 has only the ML-DSA-44 key.
        let chain = FakeChain::new(HashMap::from([
            (ids[0], vec![ml_dsa(&seeds[0])]),
            (ids[1], vec![ml_dsa(&seeds[1]), hex::encode(ed25519_auth_pubkey(&seeds[1]).bytes)]),
        ]));
        chain.steal_first_nonce.replace(false);
        let opened: Vec<Opened> = ids.iter().map(|id| Opened { id_com: *id, tx_hash: None }).collect();
        add_ed25519_keys(&chain, CHAIN_ID, &opened, &seeds).unwrap();

        let submitted = chain.submitted.borrow();
        assert_eq!(submitted.len(), 1, "a sender with its Ed25519 key is skipped");
        let tx = &submitted[0];
        assert_eq!(tx.payload[0], 0x04);
        assert_eq!(payload_nonce(tx), 4, "the sender's own pending nonce");
        assert_eq!(&tx.payload[9..], ed25519_auth_pubkey(&seeds[0]).to_wire_bytes().as_slice());
        assert_eq!(tx.attestation.idcom, ids[0]);
        assert!(ace_runtime::crypto::attestation::verify_attestation(
            &tx.attestation,
            &tx.payload,
            &auth_public_key_from_ml_dsa_44_seed(&seeds[0]),
        ));

        // The catalog lists the same Ed25519 key, which signs for the sender.
        let catalog: serde_json::Value = serde_json::from_str(&senders_json(CHAIN_ID, &seeds, &opened)).unwrap();
        assert_eq!(catalog["senders"][0]["ed25519_pubkey_hex"], hex::encode(ed25519_auth_pubkey(&seeds[0]).bytes));
        let payload = b"transfer";
        let obj_hash: [u8; 32] = Sha256::digest(payload).into();
        let domain = Domain::new(CHAIN_ID, 9);
        let credential =
            make_credential_for_algorithm(&seeds[0], &obj_hash, &ids[0], &domain, &[0u8; 16], SignatureAlgorithm::Ed25519).unwrap();
        let attestation = Attestation { obj_hash, idcom: ids[0], domain, context_tag: [0u8; 16], credential };
        assert!(ace_runtime::crypto::attestation::verify_attestation(&attestation, payload, &ed25519_auth_pubkey(&seeds[0])));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn an_existing_account_with_another_auth_key_is_an_error() {
        let dir = temp_dir("mismatch");
        let (targets, _) = load_targets(&dir);
        let id = targets[0].identity.id_com(CHAIN_ID).unwrap();
        let chain = FakeChain::new(HashMap::from([(id, vec!["ab".repeat(1312)])]));
        let err = open_accounts(&chain, CHAIN_ID, &sponsor(), &targets[..1]).err().unwrap();
        assert!(err.contains("without the expected auth key"), "{err}");
        assert!(chain.submitted.borrow().is_empty());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn identities_file_is_created_0600_and_never_overwritten() {
        let dir = temp_dir("identities");
        let file = dir.join("load-identities.json");
        let body = new_load_identities(2).unwrap();
        write_file(&file, &body, false).unwrap();
        assert_eq!(std::fs::metadata(&file).unwrap().permissions().mode() & 0o777, 0o600);
        let err = write_file(&file, &new_load_identities(1).unwrap(), false).unwrap_err();
        assert!(err.contains("create"), "{err}");
        assert_eq!(std::fs::read_to_string(&file).unwrap(), *body, "an existing identities file is kept");
        let (identities, seeds) = read_load_identities(&file, 2).unwrap();
        assert!(*identities[0].mnemonic != *identities[1].mnemonic && *seeds[0] != *seeds[1]);
        assert!(read_load_identities(&file, 3).is_err(), "more senders than identities");
        // Replacing writes also leave a 0600 file and no temp files behind.
        let senders = dir.join("senders.json");
        write_file(&senders, "{}", true).unwrap();
        write_file(&senders, "{\"x\":1}", true).unwrap();
        assert_eq!(std::fs::metadata(&senders).unwrap().permissions().mode() & 0o777, 0o600);
        let names: Vec<String> = std::fs::read_dir(&dir).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
        assert_eq!(names.len(), 2, "{names:?}");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn result_file_holds_only_public_data() {
        let opened = vec![
            Opened { id_com: [0x11; 32], tx_hash: Some("ab".repeat(32)) },
            Opened { id_com: [0x22; 32], tx_hash: None },
        ];
        let text = result_json(CHAIN_ID, &[0x33; 32], &opened);
        assert!(text.contains(&hex::encode([0x11u8; 32])) && text.contains(&"ab".repeat(32)));
        assert!(text.contains(&encode_native_address(&[0x22; 32], network_for_chain_id(CHAIN_ID))));
        assert!(!text.contains("seed") && !text.contains("mnemonic") && !text.contains("passphrase"));
    }
}
