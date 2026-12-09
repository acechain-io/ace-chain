//! `ace-sol-vault-init`: initialize an `ace-sol-vault` deployment and enable its tokens.
//!
//! ```console
//! ace-sol-vault-init --config ace-defi-contracts/solana/deploy/devnet.json --dry-run
//! ace-sol-vault-init --config ace-defi-contracts/solana/deploy/devnet.json
//! ```
//!
//! Safe to re-run: an existing vault is checked against the config instead of being
//! re-created, and a token that is already enabled is skipped. The governor keypair
//! (the program's upgrade authority) pays and becomes the vault's governor (it can enable
//! tokens, schedule committee rotation and hand the role over, but it can never move user
//! funds).
//!
//! The config names `multisig_governor`, a multisig address other than the
//! governor keypair, and a `rotation_delay_secs` of at least two days; the tool refuses
//! anything else. After the tokens are enabled it hands the governor role to the multisig,
//! then reports the program's upgrade authority, which must be set to final before the
//! vault opens: `solana program set-upgrade-authority <program id> --final`.

use std::process::ExitCode;

use ace_defi_relayer::solana_vault::*;
use ed25519_dalek::SigningKey;
use serde::Deserialize;

#[derive(Deserialize)]
struct Config {
    rpc_url: String,
    program_id: String,
    /// A `solana-keygen` keypair file (JSON array of 64 bytes).
    governor_keypair: String,
    /// The multisig the governor role is handed to once the tokens are enabled.
    multisig_governor: String,
    ace_chain_id: u64,
    /// ACE genesis block hash, 32-byte hex.
    ace_genesis_hash: String,
    destination: String,
    rotation_delay_secs: i64,
    hatch_delay_secs: i64,
    unbond_delay_secs: i64,
    escape_delay_secs: i64,
    committee: CommitteeConfig,
    tokens: Vec<TokenConfig>,
}

#[derive(Deserialize)]
struct CommitteeConfig {
    epoch: u64,
    quorum_bps: u64,
    /// Read the validators from an ACE `genesis.json` (`id_com` as the voter id, `signing_pubkey` as the key).
    genesis: Option<String>,
    /// Or list them explicitly.
    validators: Option<Vec<ValidatorConfig>>,
}

#[derive(Deserialize)]
struct ValidatorConfig {
    /// 32-byte hex, or a Bech32m `ace…1q…` address.
    ace_id: String,
    ed25519_pubkey: String,
    stake: u64,
}

#[derive(Deserialize)]
struct TokenConfig {
    mint: String,
    scale: u64,
}

fn expand(path: &str) -> String {
    match path.strip_prefix("~/") {
        Some(rest) => format!("{}/{rest}", std::env::var("HOME").unwrap_or_default()),
        None => path.to_string(),
    }
}

fn hex32(value: &str, what: &str) -> Result<[u8; 32], String> {
    let bytes = hex::decode(value.trim().trim_start_matches("0x")).map_err(|e| format!("{what} is not hex: {e}"))?;
    bytes.try_into().map_err(|_| format!("{what} must be 32 bytes"))
}

fn ace_id(value: &str) -> Result<[u8; 32], String> {
    if value.to_ascii_lowercase().starts_with("ace") {
        return ace_runtime::crypto::native_identity::decode_native_address_any(value)
            .map(|(id, _)| id)
            .map_err(|e| format!("bad ACE address {value}: {e:?}"));
    }
    hex32(value, "ace_id")
}

fn load_keypair(path: &str) -> Result<SigningKey, String> {
    let raw = std::fs::read(expand(path)).map_err(|e| format!("cannot read keypair {path}: {e}"))?;
    let bytes: Vec<u8> = serde_json::from_slice(&raw).map_err(|e| format!("{path} is not a keypair file: {e}"))?;
    if bytes.len() != 64 {
        return Err(format!("{path} must hold 64 bytes, has {}", bytes.len()));
    }
    let key = SigningKey::from_bytes(bytes[..32].try_into().unwrap());
    if key.verifying_key().to_bytes() != bytes[32..] {
        return Err(format!("{path}: public half does not match the secret"));
    }
    Ok(key)
}

fn committee(config: &CommitteeConfig) -> Result<Vec<CommitteeMember>, String> {
    if let Some(list) = &config.validators {
        return list
            .iter()
            .map(|v| {
                Ok(CommitteeMember {
                    ace_id: ace_id(&v.ace_id)?,
                    attestor: hex32(&v.ed25519_pubkey, "ed25519_pubkey")?,
                    stake: v.stake,
                })
            })
            .collect();
    }
    let path = config.genesis.as_deref().ok_or("committee needs `validators` or `genesis`")?;
    let genesis: serde_json::Value =
        serde_json::from_slice(&std::fs::read(expand(path)).map_err(|e| format!("cannot read {path}: {e}"))?)
            .map_err(|e| format!("{path} is not JSON: {e}"))?;
    genesis["validators"]
        .as_array()
        .ok_or("genesis has no validators")?
        .iter()
        .map(|v| {
            Ok(CommitteeMember {
                ace_id: ace_id(v["id_com"].as_str().ok_or("validator without id_com")?)?,
                attestor: hex32(v["signing_pubkey"].as_str().ok_or("validator without signing_pubkey")?, "signing_pubkey")?,
                stake: v["stake"].as_u64().ok_or("validator without stake")?,
            })
        })
        .collect()
}

/// Shortest committee rotation timelock a deployment may use: two days.
const MIN_ROTATION_DELAY_SECS: i64 = 2 * 24 * 60 * 60;

/// The multisig governor, or every reason the config's governance is refused.
fn multisig_governor(config: &Config, governor: &[u8; 32]) -> Result<[u8; 32], String> {
    let multisig = pubkey(&config.multisig_governor).map_err(|e| format!("multisig_governor: {e}"))?;
    let mut problems = Vec::new();
    if multisig == *governor {
        problems.push("multisig_governor must not be the governor keypair".to_string());
    }
    if config.rotation_delay_secs < MIN_ROTATION_DELAY_SECS {
        problems.push(format!("rotation_delay_secs must be at least {MIN_ROTATION_DELAY_SECS}"));
    }
    if problems.is_empty() {
        Ok(multisig)
    } else {
        Err(problems.join("; "))
    }
}

/// Every way an existing vault differs from the config (X3, 2026-11-27: governor and delays were not compared).
/// The governor may be the keypair (handover pending) or the multisig (handed over).
fn vault_mismatches(
    state: &VaultState,
    config: &Config,
    ace_genesis_hash: &[u8; 32],
    validators: &[CommitteeMember],
    governor: &[u8; 32],
    multisig: &[u8; 32],
) -> Vec<String> {
    let mut problems = Vec::new();
    if state.governor != *governor && state.governor != *multisig {
        problems.push(format!(
            "governor is {} on chain, neither {} nor the multisig {} in config",
            pubkey_str(&state.governor),
            pubkey_str(governor),
            pubkey_str(multisig)
        ));
    }
    if state.ace_chain_id != config.ace_chain_id {
        problems.push(format!("ace_chain_id is {} on chain, {} in config", state.ace_chain_id, config.ace_chain_id));
    }
    if state.ace_genesis_hash != *ace_genesis_hash {
        problems.push(format!(
            "ace_genesis_hash is 0x{} on chain, 0x{} in config",
            hex::encode(state.ace_genesis_hash),
            hex::encode(ace_genesis_hash)
        ));
    }
    let domain = destination_domain_for(&config.destination);
    if state.destination_domain != domain {
        problems.push("destination domain differs from the config's destination".into());
    }
    for (name, on_chain, configured) in [
        ("rotation_delay", state.rotation_delay, config.rotation_delay_secs),
        ("hatch_delay", state.hatch_delay, config.hatch_delay_secs),
        ("unbond_delay", state.unbond_delay, config.unbond_delay_secs),
        ("escape_delay", state.escape_delay, config.escape_delay_secs),
    ] {
        if on_chain != configured {
            problems.push(format!("{name} is {on_chain} s on chain, {configured} s in config"));
        }
    }
    if state.validators != validators {
        problems.push("the on-chain committee differs from the config's (rotate it with schedule_validator_update)".into());
    }
    if state.quorum_bps != config.committee.quorum_bps {
        problems.push(format!("quorum is {} bps on chain, {} in config", state.quorum_bps, config.committee.quorum_bps));
    }
    problems
}

async fn run(config_path: &str, dry_run: bool) -> Result<(), String> {
    let config: Config = serde_json::from_slice(&std::fs::read(config_path).map_err(|e| format!("cannot read {config_path}: {e}"))?)
        .map_err(|e| format!("invalid config: {e}"))?;
    let program_id = pubkey(&config.program_id).map_err(|e| e.to_string())?;
    let governor = load_keypair(&config.governor_keypair)?;
    let governor_pk = governor.verifying_key().to_bytes();
    let multisig = multisig_governor(&config, &governor_pk)?;
    let validators = committee(&config.committee)?;
    let ace_genesis_hash = hex32(&config.ace_genesis_hash, "ace_genesis_hash")?;
    let client = SolanaVaultClient::new(&config.rpc_url, program_id, "confirmed");

    println!("program      {}", config.program_id);
    println!("governor     {} (hands over to multisig {})", pubkey_str(&governor_pk), pubkey_str(&multisig));
    println!("vault PDA    {}", pubkey_str(&vault_pda(&program_id)));
    println!("destination  {} (ACE chain {})", config.destination, config.ace_chain_id);
    println!("ACE genesis  0x{}", hex::encode(ace_genesis_hash));
    // The founder registers this id for the destination on ACE (OP_BRIDGE_ADMIN kind 15); validators sign nothing
    // for the destination until it is registered.
    println!("vault id     0x{}", hex::encode(vault_id(&program_id)));
    println!("committee    epoch {}, quorum {} bps, {} validators:", config.committee.epoch, config.committee.quorum_bps, validators.len());
    for v in &validators {
        println!("             ace_id 0x{}  key {}  stake {}", hex::encode(v.ace_id), pubkey_str(&v.attestor), v.stake);
    }

    // The program must actually be deployed.
    let program_account = client
        .rpc("getAccountInfo", serde_json::json!([config.program_id, {"encoding": "base64"}]))
        .await
        .map_err(|e| e.to_string())?;
    if program_account["value"].is_null() || program_account["value"]["executable"] != true {
        return Err(format!("{} is not a deployed program on {}", config.program_id, config.rpc_url));
    }

    // 1. the vault
    match client.account_data(&vault_pda(&program_id)).await.map_err(|e| e.to_string())? {
        Some(data) => {
            let state = VaultState::parse(&data).map_err(|e| e.to_string())?;
            println!("\nvault already initialized (epoch {}, {} validators): checking it against the config", state.epoch, state.validators.len());
            let problems = vault_mismatches(&state, &config, &ace_genesis_hash, &validators, &governor_pk, &multisig);
            if !problems.is_empty() {
                return Err(format!("existing vault does not match the config:\n  - {}", problems.join("\n  - ")));
            }
            println!("vault matches the config");
        }
        None => {
            let call = InitializeCall {
                ace_chain_id: config.ace_chain_id,
                ace_genesis_hash,
                destination: config.destination.clone(),
                rotation_delay: config.rotation_delay_secs,
                hatch_delay: config.hatch_delay_secs,
                unbond_delay: config.unbond_delay_secs,
                escape_delay: config.escape_delay_secs,
                epoch: config.committee.epoch,
                quorum_bps: config.committee.quorum_bps,
                validators: validators.clone(),
            };
            if dry_run {
                println!("\n[dry run] would initialize the vault");
            } else {
                let sig = client
                    .send(&[&governor], &[initialize_instruction(&program_id, &governor_pk, &call)])
                    .await
                    .map_err(|e| format!("initialize failed: {e}"))?;
                println!("\ninitialized the vault: {sig}");
            }
        }
    }

    // 2. tokens
    for token in &config.tokens {
        let mint = pubkey(&token.mint).map_err(|e| e.to_string())?;
        let existing = client.account_data(&token_config_pda(&program_id, &mint)).await.map_err(|e| e.to_string())?;
        if let Some(data) = existing {
            // The scale is set once; an enabled token with another scale cannot be fixed by re-running.
            let scale = token_config_scale(&data).map_err(|e| e.to_string())?;
            if scale != token.scale {
                return Err(format!("token {} is enabled with scale {scale} on chain, {} in config", token.mint, token.scale));
            }
            println!("token {} already enabled", token.mint);
        } else if !dry_run && client.vault_state().await.map_err(|e| e.to_string())?.governor == multisig {
            return Err(format!("token {} is not enabled and the multisig now governs: enable it through the multisig", token.mint));
        } else if dry_run {
            println!("[dry run] would enable token {} with scale {}", token.mint, token.scale);
        } else {
            let sig = client
                .send(&[&governor], &[set_token_scale_instruction(&program_id, &governor_pk, &mint, token.scale)])
                .await
                .map_err(|e| format!("set_token_scale for {} failed: {e}", token.mint))?;
            println!("enabled token {} (scale {}): {sig}", token.mint, token.scale);
        }
    }

    // 3. governance to the multisig
    if dry_run {
        println!("[dry run] would hand the governor role to {}", pubkey_str(&multisig));
    } else if client.vault_state().await.map_err(|e| e.to_string())?.governor == governor_pk {
        let sig = client
            .send(&[&governor], &[transfer_governance_instruction(&program_id, &governor_pk, &multisig)])
            .await
            .map_err(|e| format!("transfer_governance failed: {e}"))?;
        println!("handed the governor role to {}: {sig}", pubkey_str(&multisig));
    }

    // 4. the upgrade authority must be final before the vault opens
    let program_data = client
        .account_data(&program_data_address(&program_id))
        .await
        .map_err(|e| e.to_string())?
        .ok_or("the program has no ProgramData account")?;
    match program_data_upgrade_authority(&program_data).map_err(|e| e.to_string())? {
        None => println!("upgrade authority: none (final)"),
        Some(authority) => println!(
            "upgrade authority is still {}: run `solana program set-upgrade-authority {} --final` before opening the vault",
            pubkey_str(&authority),
            config.program_id
        ),
    }

    if !dry_run {
        let state = client.vault_state().await.map_err(|e| e.to_string())?;
        println!("\nvault ready: epoch {}, quorum {} bps, total stake {}", state.epoch, state.quorum_bps, state.total_stake);
    }
    Ok(())
}

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let dry_run = args.iter().any(|a| a == "--dry-run");
    let config = args.iter().position(|a| a == "--config").and_then(|i| args.get(i + 1));
    let Some(config) = config else {
        eprintln!("usage: ace-sol-vault-init --config <config.json> [--dry-run]");
        return ExitCode::from(2);
    };
    match run(config, dry_run).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vault_config_mismatches_are_reported() {
        let validators = vec![CommitteeMember { ace_id: [1; 32], attestor: [2; 32], stake: 1 }];
        let config: Config = serde_json::from_value(serde_json::json!({
            "rpc_url": "", "program_id": "", "governor_keypair": "", "multisig_governor": "",
            "ace_chain_id": 5, "ace_genesis_hash": format!("0x{}", hex::encode([6u8; 32])), "destination": "solana",
            "rotation_delay_secs": 60, "hatch_delay_secs": 3600, "unbond_delay_secs": 7200, "escape_delay_secs": 86400,
            "committee": {"epoch": 1, "quorum_bps": 6667}, "tokens": []
        }))
        .unwrap();
        let state = VaultState {
            governor: [8; 32],
            ace_chain_id: 5,
            ace_genesis_hash: [6; 32],
            destination_domain: destination_domain_for("solana"),
            rotation_delay: 60,
            hatch_delay: 3600,
            unbond_delay: 7200,
            escape_delay: 86400,
            deployed_at: 0,
            epoch: 1,
            quorum_bps: 6667,
            total_stake: 1,
            validators: validators.clone(),
            last_commit_at: 0,
            last_commit_height: 0,
            last_withdrawals_root: [0; 32],
            last_deposits_root: [0; 32],
        };
        assert!(vault_mismatches(&state, &config, &[6; 32], &validators, &[8; 32], &[3; 32]).is_empty());
        assert!(vault_mismatches(&state, &config, &[6; 32], &validators, &[3; 32], &[8; 32]).is_empty(), "handed over");

        let other = VaultState { rotation_delay: 0, hatch_delay: 1, ..state };
        let problems = vault_mismatches(&other, &config, &[7; 32], &validators, &[9; 32], &[3; 32]);
        assert_eq!(problems.len(), 4, "{problems:?}");
        assert!(problems[0].starts_with("governor"));
        assert!(problems[1].starts_with("ace_genesis_hash"));
        assert!(problems[2].starts_with("rotation_delay"));
        assert!(problems[3].starts_with("hatch_delay"));
    }

    /// The governor role goes to a multisig other than the deploying keypair, behind a rotation
    /// timelock of at least two days, and the upgrade authority is read back from `ProgramData`.
    #[test]
    fn governance_must_be_a_multisig_behind_a_two_day_timelock() {
        let config = |multisig: &str, rotation: i64| -> Config {
            serde_json::from_value(serde_json::json!({
                "rpc_url": "", "program_id": "", "governor_keypair": "", "multisig_governor": multisig,
                "ace_chain_id": 5, "ace_genesis_hash": "", "destination": "solana",
                "rotation_delay_secs": rotation, "hatch_delay_secs": 3600, "unbond_delay_secs": 7200,
                "escape_delay_secs": 86400, "committee": {"epoch": 1, "quorum_bps": 6667}, "tokens": []
            }))
            .unwrap()
        };
        let keypair = [8u8; 32];
        let multisig = [3u8; 32];
        assert_eq!(multisig_governor(&config(&pubkey_str(&multisig), 172_800), &keypair), Ok(multisig));
        assert!(multisig_governor(&config(&pubkey_str(&keypair), 172_800), &keypair).is_err(), "the keypair itself");
        assert!(multisig_governor(&config(&pubkey_str(&multisig), 3_600), &keypair).is_err(), "a one-hour timelock");
        assert!(multisig_governor(&config("", 172_800), &keypair).is_err(), "no multisig");

        let mut data = 3u32.to_le_bytes().to_vec();
        data.extend_from_slice(&9u64.to_le_bytes());
        let mut upgradeable = data.clone();
        upgradeable.push(1);
        upgradeable.extend_from_slice(&keypair);
        assert_eq!(program_data_upgrade_authority(&upgradeable).unwrap(), Some(keypair));
        data.push(0);
        assert_eq!(program_data_upgrade_authority(&data).unwrap(), None);
    }

    /// The checked-in deployment templates carry the governance the tools enforce.
    #[test]
    fn deployment_templates_freeze_upgrades_and_name_a_multisig() {
        let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../ace-defi-contracts");
        let move_toml = std::fs::read_to_string(format!("{root}/aptos/Move.toml")).unwrap();
        assert!(move_toml.contains("upgrade_policy = \"immutable\""), "the Aptos vault package must be immutable");
        let devnet: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(format!("{root}/solana/deploy/devnet.json")).unwrap()).unwrap();
        assert!(devnet["multisig_governor"].is_string(), "the Solana template must name the multisig governor");
        assert!(devnet["rotation_delay_secs"].as_i64().unwrap() >= MIN_ROTATION_DELAY_SECS);
    }
}
