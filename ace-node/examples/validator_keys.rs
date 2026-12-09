//! Public key material of a validator from its secrets, for the key-generation and genesis tooling
//! (`scripts/gen-mainnet-keys.sh`, `scripts/gen-testnet-validator-keys.sh`,
//! `scripts/sign-genesis-kem-keys.py`).
//!
//!   validator_keys                  stdin {"validator_signing_seed"}
//!   validator_keys <genesis.json>   stdin {"id_com", "validator_signing_seed", "validator_kem_root"[, "period"]}
//!   validator_keys --check <genesis.json>
//!   validator_keys --admission <genesis.json>   stdin {"id_com", "auth_seed", "validator_signing_seed",
//!                                               "expires_at_slot"[, "validator_kem_root", "period"]}
//!
//! Prints JSON with `signing_pubkey`, the ML-DSA-44 consensus key of the seed. With a genesis file it
//! also prints the validator's KEM registration for `period` (default 0, the genesis registration):
//! `kem_ek`, the ML-KEM-768 key ACE-GF derives from
//! `validator_kem_root` with context `tag("ace/te-kem/v1") ‖ genesis_hash ‖ chain_id ‖ period`, and
//! `kem_signature`, the consensus key's signature over the registration message. A later period's
//! registration is the body of a `RegisterKemKey` (`ace_buildRegisterKemKey`) or of an admission; a
//! validator rotating its root passes the new root with the next period. `genesis_hash` is the genesis state root, which does not
//! depend on the registrations. Secrets are read from stdin only, never from arguments.
//! `--check` runs the node's genesis initialization, which verifies every registration, and prints the
//! genesis hash. `--admission` prints the candidate's consent to an `ApproveValidator` or `BootstrapAdmit`:
//! `candidate_signature`, the wire hex of the Ed25519 signature by the candidate account's
//! auth key (`auth_seed`) over the admission message, with `expires_at_slot`, `signing_pubkey` and, with a
//! KEM root, `kem_registration` (the `RegisterKemKey` encoding); these are the `ace_approveValidator`
//! parameters.
use std::io::Read;

use ace_node::genesis::{genesis_state_root, initialize_genesis, parse_account_id_field, GenesisConfig};
use ace_runtime::crypto::sig_algo::{LocalSigningKey, SignatureAlgorithm};
use serde::Deserialize;
use serde_json::json;
use zeroize::{Zeroize, Zeroizing};

#[derive(Deserialize)]
struct Input {
    #[serde(default)]
    id_com: Option<String>,
    validator_signing_seed: String,
    #[serde(default)]
    validator_kem_root: Option<String>,
    #[serde(default)]
    period: u64,
    #[serde(default)]
    auth_seed: Option<String>,
    #[serde(default)]
    expires_at_slot: Option<u64>,
}

impl Drop for Input {
    fn drop(&mut self) {
        self.validator_signing_seed.zeroize();
        self.validator_kem_root.zeroize();
        self.auth_seed.zeroize();
    }
}

fn secret32(name: &str, hex_value: &str) -> anyhow::Result<Zeroizing<[u8; 32]>> {
    let bytes = Zeroizing::new(hex::decode(hex_value).map_err(|e| anyhow::anyhow!("{name}: invalid hex: {e}"))?);
    let mut out = Zeroizing::new([0u8; 32]);
    if bytes.len() != out.len() {
        anyhow::bail!("{name} must be 32 bytes, got {}", bytes.len());
    }
    out.copy_from_slice(&bytes);
    Ok(out)
}

fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let [flag, path] = args.as_slice() {
        if flag == "--admission" {
            return admission(path);
        }
        anyhow::ensure!(flag == "--check", "usage: validator_keys [--check|--admission] [<genesis.json>]");
        let config: GenesisConfig = serde_json::from_slice(&std::fs::read(path)?)?;
        initialize_genesis(&config)?;
        println!("{}", json!({ "genesis_hash": hex::encode(genesis_state_root(&config)?) }));
        return Ok(());
    }
    let genesis_path = args.first().cloned();
    let mut raw = Zeroizing::new(String::new());
    std::io::stdin().read_to_string(&mut raw)?;
    let input: Input = serde_json::from_str(&raw)?;
    let seed = secret32("validator_signing_seed", &input.validator_signing_seed)?;
    let signing_key = LocalSigningKey::from_seed(&seed, SignatureAlgorithm::MlDsa44)
        .map_err(|e| anyhow::anyhow!("ML-DSA-44 key generation failed: {e}"))?;
    let mut out = json!({ "signing_pubkey": hex::encode(signing_key.public_key().bytes) });
    if let Some(path) = genesis_path {
        let config: GenesisConfig = serde_json::from_slice(&std::fs::read(&path)?)?;
        let genesis_hash = genesis_state_root(&config)?;
        let id_com = parse_account_id_field(
            input.id_com.as_deref().ok_or_else(|| anyhow::anyhow!("id_com is required with a genesis file"))?,
            config.chain_id,
        )?;
        let root = secret32(
            "validator_kem_root",
            input
                .validator_kem_root
                .as_deref()
                .ok_or_else(|| anyhow::anyhow!("validator_kem_root is required with a genesis file"))?,
        )?;
        let (ek, _) = ace_te::derive_member_keypair(&root, &genesis_hash, config.chain_id, input.period);
        let message =
            ace_te::kem_register_signing_message(&genesis_hash, config.chain_id, input.period, &id_com.0, &ek);
        out["kem_ek"] = json!(hex::encode(ek));
        out["kem_signature"] = json!(hex::encode(signing_key.sign(&message).bytes));
        out["period"] = json!(input.period);
        out["genesis_hash"] = json!(hex::encode(genesis_hash));
    }
    println!("{out}");
    Ok(())
}

/// The candidate's admission authorization.
fn admission(path: &str) -> anyhow::Result<()> {
    let mut raw = Zeroizing::new(String::new());
    std::io::stdin().read_to_string(&mut raw)?;
    let input: Input = serde_json::from_str(&raw)?;
    let config: GenesisConfig = serde_json::from_slice(&std::fs::read(path)?)?;
    let genesis_hash = genesis_state_root(&config)?;
    let id_com = parse_account_id_field(
        input.id_com.as_deref().ok_or_else(|| anyhow::anyhow!("id_com is required"))?,
        config.chain_id,
    )?;
    let expires_at_slot = input
        .expires_at_slot
        .ok_or_else(|| anyhow::anyhow!("expires_at_slot is required"))?;
    let seed = secret32("validator_signing_seed", &input.validator_signing_seed)?;
    let signing_key = LocalSigningKey::from_seed(&seed, SignatureAlgorithm::MlDsa44)
        .map_err(|e| anyhow::anyhow!("ML-DSA-44 key generation failed: {e}"))?;
    let signing_pubkey = signing_key.public_key().bytes;
    let kem_key = match input.validator_kem_root.as_deref() {
        Some(root) => {
            let root = secret32("validator_kem_root", root)?;
            let (ek, _) = ace_te::derive_member_keypair(&root, &genesis_hash, config.chain_id, input.period);
            let message =
                ace_te::kem_register_signing_message(&genesis_hash, config.chain_id, input.period, &id_com.0, &ek);
            Some(ace_runtime::types::RegisterKemKey {
                validator: id_com.0,
                period: input.period,
                ek,
                signature: ace_runtime::types::MevAceSignature::new(signing_key.sign(&message).bytes)
                    .map_err(|e| anyhow::anyhow!("KEM registration signature: {e}"))?,
            })
        }
        None => None,
    };
    let auth_seed = secret32(
        "auth_seed",
        input.auth_seed.as_deref().ok_or_else(|| anyhow::anyhow!("auth_seed is required"))?,
    )?;
    let auth_key = LocalSigningKey::from_seed(&auth_seed, SignatureAlgorithm::Ed25519)
        .map_err(|e| anyhow::anyhow!("Ed25519 key generation failed: {e}"))?;
    let message = ace_engine::executor::validator_admission_message(
        config.chain_id,
        &genesis_hash,
        &id_com,
        &signing_pubkey,
        kem_key.as_ref(),
        expires_at_slot,
    );
    let mut out = json!({
        "candidate_signature": hex::encode(auth_key.sign(&message).to_wire_bytes()),
        "auth_pubkey": hex::encode(auth_key.public_key().bytes),
        "expires_at_slot": expires_at_slot,
        "signing_pubkey": hex::encode(&signing_pubkey),
        "genesis_hash": hex::encode(genesis_hash),
    });
    if let Some(registration) = kem_key {
        out["kem_registration"] = json!(hex::encode(registration.encode_payload()));
    }
    println!("{out}");
    Ok(())
}
