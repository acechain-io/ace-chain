//! One-command validator join (docs/VALIDATOR_ADMISSION.md, "One-Command Join").
//!
//! `ace-join apply` runs in the candidate's node container. It opens the node's keystore in
//! `--data-dir` (the identity and the validator secrets the node created on its first start
//! with `--validator`), builds the admission material and submits the application to the
//! Portal (`POST /api/validator/join`). When the identity's account is not on chain yet, the
//! application carries the identity's ZK-ACE proof for the sponsored `CreateAccount` the Portal
//! submits from its faucet account, built exactly as the Portal rebuilds it (`lib/aceFaucet.ts`).
//! The password comes from `ACE_IDENTITY_PASSPHRASE`.
//!
//! `ace-join approve` is the founder's side: it reads the application from the Portal, transfers
//! the genesis `validator_bond` to the candidate unless the candidate already holds it, and
//! submits `ace_approveValidator`. The founder's ACE-GF credentials come from
//! `ACE_FOUNDER_MNEMONIC` and `ACE_FOUNDER_PASSPHRASE`.
//!
//! Neither command prints identity words, passphrases or seeds.

use ace_engine::executor::{validator_admission_message, CandidateAuthorization, TransactionOp};
use ace_identity::ace_chain::{ace_build_auth_credential_v2_ml_dsa_44_wallet, ace_wallet_ml_dsa_44_pubkey};
use ace_identity::keystore::{
    load_or_create_validator_secrets, open_or_create_identity, IDENTITY_FILE, VALIDATOR_SECRETS_FILE,
};
use ace_model::AccountId;
use ace_runtime::config::SLOT_DURATION_MS;
use ace_runtime::crypto::native_identity::{network_for_chain_id, parse_account_id_str};
use ace_runtime::crypto::sig_algo::{verify_signature, LocalSigningKey, SignatureAlgorithm, TaggedPubkey, TaggedSignature};
use ace_runtime::types::attestation::{Attestation, Domain};
use ace_runtime::types::transaction::Transaction;
use ace_runtime::types::{MevAceSignature, RegisterKemKey};
use acegf::acegf_core::ACEGFCore;
use acegf::native_prove::{native_authorize_from_mnemonic, native_identity_id_from_mnemonic};
use sha2::{Digest, Sha256};
use std::env;
use std::io::{Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use zeroize::Zeroizing;

#[path = "../deploy_sign_rpc.rs"]
mod rpc;
use rpc::{hex_bytes, hex_u64, rpc_call, wait_receipt};

/// Initial credit of the sponsored `CreateAccount`: 1 ACE at 9 decimals, as the Portal's new-wallet drip.
const NEW_ACCOUNT_CREDIT: u64 = 1_000_000_000;
/// The candidate authorization stays valid for 14 days of slots: 14 * 86,400,000 ms / 500 ms = 2,419,200.
const AUTHORIZATION_VALIDITY_SLOTS: u64 = 14 * 24 * 60 * 60 * 1000 / SLOT_DURATION_MS;
/// Slots between the current slot and the `CreateAccount` domain slot: proving and the upload take
/// some seconds, and the mempool accepts a domain slot within 100 slots of its own.
const CREATE_ACCOUNT_SLOT_LEAD: u32 = 40;
/// Applications sent when the Portal's faucet account moves to another nonce before the proof arrives.
const APPLY_ATTEMPTS: usize = 3;
const DEFAULT_GENESIS: &str = "/config/genesis.json";
/// The node's libp2p key in its data directory (`ace_p2p::service`).
const P2P_KEY_FILE: &str = "p2p_identity.key";

const USAGE: &str = "usage:\n  ace-join apply --rpc <node rpc url> --portal <portal url> --data-dir <dir> [--genesis /config/genesis.json]\n  ace-join approve --rpc <rpc url> --portal <portal url> [--genesis /config/genesis.json] <candidate id_com or address>";

fn main() {
    if let Err(err) = run() {
        eprintln!("ace-join: {err}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
    let mut args = env::args().skip(1);
    let cmd = args.next().ok_or(USAGE)?;
    let (flags, positional) = parse_args(args)?;
    let flag = |name: &str| {
        flags.iter().rev().find(|(n, _)| n == name).map(|(_, v)| v.as_str())
    };
    let required = |name: &str| flag(name).ok_or_else(|| format!("{name} is required\n{USAGE}"));
    let rpc = required("--rpc")?;
    let portal = required("--portal")?.trim_end_matches('/');
    let genesis = read_genesis(Path::new(flag("--genesis").unwrap_or(DEFAULT_GENESIS)))?;
    match (cmd.as_str(), positional.as_slice()) {
        ("apply", []) => apply(rpc, portal, Path::new(required("--data-dir")?), &genesis),
        ("approve", [candidate]) => approve(rpc, portal, candidate, &genesis),
        _ => Err(USAGE.into()),
    }
}

fn parse_args(mut args: impl Iterator<Item = String>) -> Result<(Vec<(String, String)>, Vec<String>), String> {
    let mut flags = Vec::new();
    let mut positional = Vec::new();
    while let Some(arg) = args.next() {
        if arg.starts_with("--") {
            let value = args.next().ok_or_else(|| format!("missing value for {arg}"))?;
            flags.push((arg, value));
        } else {
            positional.push(arg);
        }
    }
    Ok((flags, positional))
}

fn read_genesis(path: &Path) -> Result<serde_json::Value, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    serde_json::from_str(&text).map_err(|e| format!("{} is not JSON: {e}", path.display()))
}

fn genesis_u64(genesis: &serde_json::Value, pointer: &str) -> Result<u64, String> {
    genesis
        .pointer(pointer)
        .and_then(|v| v.as_u64())
        .ok_or_else(|| format!("the genesis has no {pointer}"))
}

// ── Chain and Portal calls ──

fn chain_id(rpc: &str) -> Result<u32, String> {
    let id = rpc_call(rpc, "eth_chainId", serde_json::json!([]))?;
    u32::try_from(hex_u64(id.as_str().ok_or("eth_chainId was not a string")?)?).map_err(|_| "chain id does not fit u32".into())
}

fn current_slot(rpc: &str) -> Result<u64, String> {
    let status = rpc_call(rpc, "ace_getNetworkStatus", serde_json::json!([]))?;
    status.get("current_slot").and_then(|v| v.as_u64()).ok_or_else(|| "ace_getNetworkStatus has no current_slot".into())
}

/// The account view, or `None` when the account does not exist (`RpcError::AccountNotFound`).
fn account(rpc: &str, id: &[u8; 32]) -> Result<Option<serde_json::Value>, String> {
    match rpc_call(rpc, "ace_getAccount", serde_json::json!([hex::encode(id)])) {
        Ok(account) => Ok(Some(account)),
        Err(err) if err.contains("-32001") => Ok(None),
        Err(err) => Err(err),
    }
}

fn account_u64(account: &serde_json::Value, field: &str) -> Result<u64, String> {
    match account.get(field) {
        Some(serde_json::Value::String(s)) => s.parse().map_err(|_| format!("account {field} is not a number")),
        Some(v) => v.as_u64().ok_or_else(|| format!("account {field} is not a number")),
        None => Err(format!("ace_getAccount has no {field}")),
    }
}

fn pending_nonce(rpc: &str, id: &[u8; 32]) -> Result<u64, String> {
    let account = account(rpc, id)?.ok_or_else(|| format!("account {} is not on chain", hex::encode(id)))?;
    account_u64(&account, "pending_nonce").or_else(|_| account_u64(&account, "nonce"))
}

/// The genesis hash the admission message and the KEM registration bind. The node serves it with
/// the encrypted-lane committee; the testnet and mainnet genesis turn that lane on.
fn genesis_hash(rpc: &str) -> Result<[u8; 32], String> {
    let committee = rpc_call(rpc, "ace_getEncryptionCommittee", serde_json::json!([]))?;
    let hex = committee.get("genesisHash").and_then(|v| v.as_str()).ok_or("ace_getEncryptionCommittee has no genesisHash")?;
    hex_bytes(hex)?.try_into().map_err(|_| "genesisHash is not 32 bytes".into())
}

/// A Portal JSON request through curl: the HTTP status and the parsed body.
fn portal_request(url: &str, body: Option<&serde_json::Value>) -> Result<(u16, serde_json::Value), String> {
    let mut cmd = Command::new("curl");
    cmd.args(["-sS", "-w", "\n%{http_code}", url]).stdout(Stdio::piped());
    if body.is_some() {
        cmd.args(["-X", "POST", "-H", "content-type: application/json", "--data-binary", "@-"]).stdin(Stdio::piped());
    }
    let mut child = cmd.spawn().map_err(|e| format!("curl: {e}"))?;
    if let Some(body) = body {
        child.stdin.take().unwrap().write_all(body.to_string().as_bytes()).map_err(|e| e.to_string())?;
    }
    let mut out = String::new();
    child.stdout.take().unwrap().read_to_string(&mut out).map_err(|e| e.to_string())?;
    if !child.wait().map_err(|e| e.to_string())?.success() {
        return Err(format!("curl {url} failed"));
    }
    let (text, status) = out.rsplit_once('\n').ok_or_else(|| format!("{url}: no HTTP status"))?;
    let status: u16 = status.trim().parse().map_err(|_| format!("{url}: bad HTTP status"))?;
    let value = serde_json::from_str(text).map_err(|e| format!("{url} answered {status} without JSON: {e}"))?;
    Ok((status, value))
}

/// `portal_request` that fails on a non-2xx status with the Portal's error message.
fn portal_ok(url: &str, body: Option<&serde_json::Value>) -> Result<serde_json::Value, String> {
    let (status, value) = portal_request(url, body)?;
    if !(200..300).contains(&status) {
        return Err(format!("{url} answered {status}: {}", value.get("error").unwrap_or(&value)));
    }
    Ok(value)
}

// ── apply ──

/// `TransactionOp::CreateAccount` with the initial credit of a new wallet.
fn create_account_payload(nonce: u64, id_com: &[u8; 32], auth_pubkey: &TaggedPubkey) -> Vec<u8> {
    TransactionOp::CreateAccount {
        nonce,
        id_com: AccountId(*id_com),
        initial_credit: NEW_ACCOUNT_CREDIT,
        auth_pubkey: auth_pubkey.clone(),
    }
    .encode()
}

/// `zk_bound_hash` of the transaction the Portal submits for `payload`: its faucet account
/// `sponsor` signs it at `slot` with a zero context tag (`encodeNativeTransaction`). The hash
/// does not cover the sponsor's credential, so a placeholder stands in for it.
fn sponsored_bound_hash(payload: &[u8], sponsor: &[u8; 32], chain_id: u32, slot: u32) -> [u8; 32] {
    let attestation = Attestation {
        obj_hash: Sha256::digest(payload).into(),
        idcom: *sponsor,
        domain: Domain::new(chain_id, slot),
        context_tag: [0u8; 16],
        credential: TaggedSignature::ed25519([0u8; 64]),
    };
    Transaction::new(payload.to_vec(), attestation).zk_bound_hash()
}

/// The admission material of a candidate: the consensus key, the KEM registration
/// for `period`, and the authorization signed by the account's ML-DSA-44 auth key.
struct Admission {
    signing_pubkey: Vec<u8>,
    kem_registration: RegisterKemKey,
    candidate_signature: TaggedSignature,
    expires_at_slot: u64,
}

#[allow(clippy::too_many_arguments)]
fn admission(
    chain_id: u32,
    genesis_hash: &[u8; 32],
    id_com: &[u8; 32],
    signing_seed: &[u8; 32],
    kem_root: &[u8; 32],
    period: u64,
    auth_seed: &[u8; 32],
    expires_at_slot: u64,
) -> Result<Admission, String> {
    let signing_key = LocalSigningKey::from_seed(signing_seed, SignatureAlgorithm::MlDsa44)?;
    let signing_pubkey = signing_key.public_key().bytes;
    let (ek, _) = ace_te::derive_member_keypair(kem_root, genesis_hash, chain_id, period);
    let message = ace_te::kem_register_signing_message(genesis_hash, chain_id, period, id_com, &ek);
    let kem_registration = RegisterKemKey {
        validator: *id_com,
        period,
        ek,
        signature: MevAceSignature::new(signing_key.sign(&message).bytes).map_err(|e| format!("KEM registration signature: {e}"))?,
    };
    let message = validator_admission_message(
        chain_id,
        genesis_hash,
        &AccountId(*id_com),
        &signing_pubkey,
        Some(&kem_registration),
        expires_at_slot,
    );
    let auth_key = LocalSigningKey::from_seed(auth_seed, SignatureAlgorithm::MlDsa44)?;
    Ok(Admission { signing_pubkey, kem_registration, candidate_signature: auth_key.sign(&message), expires_at_slot })
}

/// The libp2p peer ID of the node whose key is in `data_dir`.
fn local_peer_id(data_dir: &Path) -> Result<String, String> {
    let path = data_dir.join(P2P_KEY_FILE);
    let bytes = Zeroizing::new(std::fs::read(&path).map_err(|e| format!("read {}: {e}; start the node first", path.display()))?);
    let keypair = libp2p_identity::Keypair::from_protobuf_encoding(&bytes).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(keypair.public().to_peer_id().to_string())
}

fn apply(rpc: &str, portal: &str, data_dir: &Path, genesis: &serde_json::Value) -> Result<(), String> {
    let passphrase = Zeroizing::new(env::var("ACE_IDENTITY_PASSPHRASE").map_err(|_| "ACE_IDENTITY_PASSPHRASE is not set")?);
    for file in [IDENTITY_FILE, VALIDATOR_SECRETS_FILE] {
        let path = data_dir.join(file);
        if !path.exists() {
            return Err(format!(
                "{} does not exist; start the node with --validator first, which creates the identity and the validator secrets",
                path.display()
            ));
        }
    }
    let chain_id = chain_id(rpc)?;
    let (identity, _) = open_or_create_identity(data_dir, &passphrase, chain_id)?;
    let (secrets, _) = load_or_create_validator_secrets(data_dir, &identity)?;
    let id_com = identity.chain_identity().idcom;
    let committee = rpc_call(rpc, "ace_getEncryptionCommittee", serde_json::json!([]))?;
    let member = hex::encode(id_com);
    if committee["members"].as_array().into_iter().flatten().any(|m| {
        m["idCom"].as_str().is_some_and(|id| id.trim_start_matches("0x").eq_ignore_ascii_case(&member))
    }) {
        println!("{member} is already a validator; nothing to apply for");
        return Ok(());
    }
    let words = Zeroizing::new(
        std::fs::read_to_string(data_dir.join(IDENTITY_FILE)).map_err(|e| format!("read {IDENTITY_FILE}: {e}"))?,
    );
    let words = words.trim();
    let auth_seed = ACEGFCore::unseal_to_seeds(words, &passphrase, None)
        .map_err(|e| format!("cannot unlock the node identity: {e:?}"))?
        .ml_dsa_44;
    let auth_pubkey = LocalSigningKey::from_seed(&auth_seed, SignatureAlgorithm::MlDsa44)?.public_key();

    let kem_period_blocks = genesis_u64(genesis, "/mev_ace_encrypted/kem_period_blocks")?;
    let slot = current_slot(rpc)?;
    let admission = admission(
        chain_id,
        &genesis_hash(rpc)?,
        &id_com,
        &secrets.signing_seed,
        &secrets.kem_root,
        slot / kem_period_blocks,
        &auth_seed,
        slot + AUTHORIZATION_VALIDITY_SLOTS,
    )?;
    let mut application = serde_json::json!({
        "id_com": hex::encode(id_com),
        "auth_pubkey": hex::encode(auth_pubkey.to_wire_bytes()),
        "peer_id": local_peer_id(data_dir)?,
        "signing_pubkey": hex::encode(&admission.signing_pubkey),
        "kem_registration": hex::encode(admission.kem_registration.encode_payload()),
        "candidate_signature": hex::encode(admission.candidate_signature.to_wire_bytes()),
        "expires_at_slot": admission.expires_at_slot,
    });

    let existing = account(rpc, &id_com)?;
    if let Some(existing) = &existing {
        let expected = hex::encode(&auth_pubkey.bytes);
        let keys = existing.get("auth_pubkeys_hex").and_then(|v| v.as_array()).ok_or("ace_getAccount has no auth_pubkeys_hex")?;
        if !keys.iter().any(|k| k.as_str().is_some_and(|k| k.eq_ignore_ascii_case(&expected))) {
            return Err(format!("account {} exists without the identity's ML-DSA-44 auth key", hex::encode(id_com)));
        }
    }
    let mut attempt = 0;
    let result = loop {
        attempt += 1;
        if existing.is_none() {
            let sponsor = portal_ok(&format!("{portal}/api/faucet/sponsor"), None)?;
            let sponsor_id: [u8; 32] = hex_bytes(sponsor["id_com"].as_str().ok_or("the sponsor has no id_com")?)?
                .try_into()
                .map_err(|_| "the sponsor id_com is not 32 bytes")?;
            let nonce = sponsor["nonce"].as_u64().ok_or("the sponsor has no nonce")?;
            let domain_slot = u32::try_from(current_slot(rpc)?).map_err(|_| "slot does not fit u32")? + CREATE_ACCOUNT_SLOT_LEAD;
            let payload = create_account_payload(nonce, &id_com, &auth_pubkey);
            let bound = sponsored_bound_hash(&payload, &sponsor_id, chain_id, domain_slot);
            eprintln!("proving the account's CreateAccount authorization");
            let zk = native_authorize_from_mnemonic(words, &passphrase, chain_id, bound, nonce)?;
            application["account"] = serde_json::json!({
                "zk_proof": hex::encode(&zk.proof),
                "zk_target": hex::encode(zk.target),
                "zk_rp_com": hex::encode(zk.rp_com),
                "zk_nonce": nonce,
                "zk_domain_slot": domain_slot,
                "zk_payload_nonce": nonce,
            });
        }
        let (status, body) = portal_request(&format!("{portal}/api/validator/join"), Some(&application))?;
        match status {
            200..=299 => break body,
            // The faucet account's nonce moved before the proof arrived.
            409 if existing.is_none() && attempt < APPLY_ATTEMPTS => eprintln!("the Portal sponsor nonce moved; proving again"),
            _ => return Err(format!("the Portal refused the application ({status}): {}", body.get("error").unwrap_or(&body))),
        }
    };
    println!("{}", serde_json::to_string_pretty(&result).map_err(|e| e.to_string())?);
    Ok(())
}

// ── approve ──

/// The founder's ACE-GF identity, ML-DSA-44 credentials.
struct Founder {
    mnemonic: Zeroizing<String>,
    passphrase: Zeroizing<String>,
    id_com: [u8; 32],
}

impl Founder {
    fn from_env(chain_id: u32) -> Result<Self, String> {
        let mnemonic = Zeroizing::new(env::var("ACE_FOUNDER_MNEMONIC").map_err(|_| "ACE_FOUNDER_MNEMONIC is not set")?);
        let passphrase = Zeroizing::new(env::var("ACE_FOUNDER_PASSPHRASE").unwrap_or_default());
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
        .map_err(|e| format!("founder signing failed: {e:?}"))?;
        Attestation::from_bytes(&wire).map_err(|e| e.to_string())
    }
}

fn hex_field(app: &serde_json::Value, name: &str) -> Result<Vec<u8>, String> {
    hex_bytes(app[name].as_str().ok_or_else(|| format!("the application has no {name}"))?)
}

fn approve(rpc: &str, portal: &str, candidate: &str, genesis: &serde_json::Value) -> Result<(), String> {
    let chain_id = chain_id(rpc)?;
    let founder = Founder::from_env(chain_id)?;
    let candidate = parse_account_id_str(candidate, network_for_chain_id(chain_id)).map_err(|e| format!("candidate: {e:?}"))?;
    let app = portal_ok(&format!("{portal}/api/validator/join/{}", hex::encode(candidate)), None)?;
    let signing_pubkey = hex_field(&app, "signing_pubkey")?;
    let kem_registration = match app["kem_registration"].as_str() {
        Some(hex) => Some(RegisterKemKey::decode_payload(&hex_bytes(hex)?).map_err(|e| format!("kem_registration: {e}"))?),
        None => None,
    };
    let signature_bytes = hex_field(&app, "candidate_signature")?;
    let (signature, _) = TaggedSignature::from_wire_bytes(&signature_bytes).map_err(|e| format!("candidate_signature: {e}"))?;
    let expires_at_slot = app["expires_at_slot"].as_u64().ok_or("the application has no expires_at_slot")?;
    let bond = genesis_u64(genesis, "/validator_bond")?;
    let founder_pubkey = TaggedPubkey::ml_dsa_44(
        ace_wallet_ml_dsa_44_pubkey(founder.mnemonic.trim(), &founder.passphrase).map_err(|e| format!("founder key: {e:?}"))?,
    );

    let candidate_account =
        account(rpc, &candidate)?.ok_or_else(|| format!("candidate account {} is not on chain yet", hex::encode(candidate)))?;
    // Independent trust boundaries: the Portal stores applications without authenticating them,
    // and the bond is transferred before the chain checks the authorization in ApproveValidator.
    // The chain's check alone would leave the bond with whoever forged the application.
    let message = validator_admission_message(
        chain_id,
        &genesis_hash(rpc)?,
        &AccountId(candidate),
        &signing_pubkey,
        kem_registration.as_ref(),
        expires_at_slot,
    );
    let authorized = candidate_account["auth_pubkeys_hex"].as_array().into_iter().flatten().any(|key| {
        key.as_str().and_then(|k| hex::decode(k).ok()).is_some_and(|bytes| {
            verify_signature(&TaggedPubkey { algorithm: signature.algorithm, bytes }, &message, &signature)
        })
    });
    if !authorized {
        return Err("the application's candidate_signature does not verify under the candidate account's auth keys".into());
    }
    if expires_at_slot <= current_slot(rpc)? {
        return Err(format!("the candidate authorization expired at slot {expires_at_slot}"));
    }
    let held = account_u64(&candidate_account, "balance")?;
    let mut out = serde_json::json!({ "candidate_id_com": hex::encode(candidate), "bond": bond });
    if held < bond {
        let slot = u32::try_from(current_slot(rpc)?).map_err(|_| "slot does not fit u32")?;
        let payload =
            TransactionOp::Transfer { nonce: pending_nonce(rpc, &founder.id_com)?, to: AccountId(candidate), amount: bond }.encode();
        let tx = Transaction::new(payload.clone(), founder.attest(&payload, chain_id, slot)?);
        let hash = rpc_call(rpc, "ace_sendTransaction", serde_json::json!([hex::encode(tx.to_bytes())]))?;
        let hash = hash.as_str().ok_or("ace_sendTransaction did not return a hash")?.trim_start_matches("0x").to_string();
        wait_receipt(rpc, &hash)?;
        eprintln!("bond transferred in {hash}");
        out["bond_tx_hash"] = serde_json::json!(hash);
    }

    let nonce = pending_nonce(rpc, &founder.id_com)?;
    let slot = u32::try_from(current_slot(rpc)?).map_err(|_| "slot does not fit u32")?;
    let payload = TransactionOp::ApproveValidator {
        nonce,
        candidate_id_com: AccountId(candidate),
        authorization: CandidateAuthorization { expires_at_slot, signature },
        signing_pubkey: signing_pubkey.clone(),
        kem_key: kem_registration.clone(),
    }
    .encode();
    let credential = founder.attest(&payload, chain_id, slot)?.credential;
    let submitted = rpc_call(
        rpc,
        "ace_approveValidator",
        serde_json::json!([
            hex::encode(founder.id_com),
            hex::encode(candidate),
            hex::encode(&signing_pubkey),
            nonce,
            hex::encode(credential.to_wire_bytes()),
            hex::encode(founder_pubkey.to_wire_bytes()),
            chain_id,
            slot,
            expires_at_slot,
            hex::encode(&signature_bytes),
            kem_registration.map(|r| hex::encode(r.encode_payload())),
        ]),
    )?;
    let hash = submitted["tx_hash"].as_str().ok_or("ace_approveValidator did not return a tx_hash")?.trim_start_matches("0x").to_string();
    wait_receipt(rpc, &hash)?;
    out["approve_tx_hash"] = serde_json::json!(hash);
    println!("{}", serde_json::to_string_pretty(&out).map_err(|e| e.to_string())?);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;


    const CHAIN_ID: u32 = 122_756;
    const PASS: &str = "throwaway test passphrase";

    fn fixture() -> serde_json::Value {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/portal_native_tx.json");
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
    }

    #[test]
    fn authorization_validity_is_fourteen_days_of_slots() {
        assert_eq!(AUTHORIZATION_VALIDITY_SLOTS, 2_419_200);
    }

    /// The Portal faucet's sponsored CreateAccount (`nativeTxWire.ts`, golden fixture) has the
    /// payload and `zk_bound_hash` that `apply` proves for.
    #[test]
    fn create_account_matches_the_portal_transaction_byte_for_byte() {
        let g = fixture();
        let c = &g["create_account"];
        let tx = Transaction::from_bytes(&hex::decode(c["tx_hex"].as_str().unwrap()).unwrap()).unwrap();
        let id_com: [u8; 32] = hex::decode(c["id_com"].as_str().unwrap()).unwrap().try_into().unwrap();
        let sponsor: [u8; 32] = hex::decode(g["sponsor_id_com"].as_str().unwrap()).unwrap().try_into().unwrap();
        let (auth_pubkey, _) = TaggedPubkey::from_wire_bytes(&hex::decode(c["auth_pubkey_wire_hex"].as_str().unwrap()).unwrap()).unwrap();
        assert_eq!(c["credit"].as_u64().unwrap(), NEW_ACCOUNT_CREDIT);
        let payload = create_account_payload(c["nonce"].as_u64().unwrap(), &id_com, &auth_pubkey);
        assert_eq!(payload, tx.payload);
        let chain_id = g["chain_id"].as_u64().unwrap() as u32;
        let slot = c["slot"].as_u64().unwrap() as u32;
        assert_eq!(sponsored_bound_hash(&payload, &sponsor, chain_id, slot), tx.zk_bound_hash());
    }

    /// The authorization verifies under the account's registered auth key (the wallet's
    /// ML-DSA-44 key) and the KEM registration under the consensus key.
    #[test]
    fn admission_signatures_verify_under_the_account_and_consensus_keys() {
        let words = ACEGFCore::generate_ace_internal(PASS, None).unwrap().mnemonic.to_string();
        let auth_seed = ACEGFCore::unseal_to_seeds(&words, PASS, None).unwrap().ml_dsa_44;
        let account_key = TaggedPubkey::ml_dsa_44(ace_wallet_ml_dsa_44_pubkey(&words, PASS).unwrap());
        let (id_com, genesis_hash, signing_seed, kem_root) = ([1u8; 32], [2u8; 32], [3u8; 32], [4u8; 32]);
        let a = admission(CHAIN_ID, &genesis_hash, &id_com, &signing_seed, &kem_root, 5, &auth_seed, 900).unwrap();

        let message = validator_admission_message(
            CHAIN_ID,
            &genesis_hash,
            &AccountId(id_com),
            &a.signing_pubkey,
            Some(&a.kem_registration),
            900,
        );
        assert!(verify_signature(&account_key, &message, &a.candidate_signature));
        assert_eq!(a.kem_registration.period, 5);
        let consensus_key = TaggedPubkey::ml_dsa_44(a.signing_pubkey.clone());
        let kem_message = ace_te::kem_register_signing_message(&genesis_hash, CHAIN_ID, 5, &id_com, &a.kem_registration.ek);
        assert!(verify_signature(
            &consensus_key,
            &kem_message,
            &TaggedSignature::ml_dsa_44(a.kem_registration.signature.as_bytes().to_vec())
        ));
    }

    #[test]
    fn peer_id_is_read_from_the_node_key_file() {
        let dir = env::temp_dir().join(format!("ace-join-peer-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let keypair = libp2p_identity::Keypair::ed25519_from_bytes([9u8; 32]).unwrap();
        std::fs::write(dir.join(P2P_KEY_FILE), keypair.to_protobuf_encoding().unwrap()).unwrap();
        assert_eq!(local_peer_id(&dir).unwrap(), keypair.public().to_peer_id().to_string());
        std::fs::remove_dir_all(&dir).ok();
    }
}
