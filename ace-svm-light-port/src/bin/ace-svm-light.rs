//! CLI for Solana→ACE solana-light ports.
//!
//! ```text
//! ace-svm-light lint <path>
//! ace-svm-light fix <path> [--dry-run] [--shim]
//! ace-svm-light pda --program-id <hex> --seed <s> [--seed …]
//! ace-svm-light encode token-transfer --mint <hex> --to <hex> --amount <u64>
//! ace-svm-light ids
//! ace-svm-light deploy --elf <path> --rpc <url> --chain-id <n> [--idcom …] [--auth-seed …]
//! ace-svm-light invoke --program-id <hex> --account <hex> --rpc … …
//! ```

use std::path::PathBuf;

use ace_model::account::AccountId;
use ace_n_vm::svm::account_layout::SvmAccountMeta;
use ace_runtime::crypto::{decode_native_address_any, parse_account_id_loose, SignatureAlgorithm};
use ace_svm_light_port::codemod::{fix_path, format_fix_report};
use ace_svm_light_port::ids::{nft_program_id_hex, system_program_id_hex, token_program_id_hex};
use ace_svm_light_port::ix::{
    allocate_payload, assign_payload, deploy_payload, invoke_with_metas, program_id_table_markdown,
    token_transfer_hex, derive_deploy_program_id, PROGRAM_KIND_ELF,
};
use ace_svm_light_port::lint::{format_findings, lint_path, Severity};
use ace_svm_light_port::pda::{find_hex, parse_32};
use ace_svm_light_port::rpc::{
    derive_devnet_auth_signing_seed, submit_signed, wait_for_receipt_success, Wallet,
};
use clap::{Parser, Subcommand};

type DynError = Box<dyn std::error::Error + Send + Sync>;

const GENESIS_FOUNDER_BECH32: &str =
    "acet1qpfsawxhgqrtl2n3xysqgst49vqu503n65xvys9zsq09cl0qvh3tyz0ete8";

#[derive(Parser)]
#[command(
    name = "ace-svm-light",
    about = "Solana→ACE solana-light port toolkit (lint/fix/PDA/encode/deploy)"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Scan for Solana patterns that break on ACE
    Lint { path: PathBuf },
    /// Apply safe constant rewrites (+ optional ace_port_shim.rs)
    Fix {
        path: PathBuf,
        #[arg(long)]
        dry_run: bool,
        #[arg(long, default_value_t = true)]
        shim: bool,
        #[arg(long)]
        no_shim: bool,
    },
    /// Derive ACE PDA (domain ace-svm:pda:v1:)
    Pda {
        #[arg(long)]
        program_id: String,
        #[arg(long = "seed", required = true)]
        seeds: Vec<String>,
    },
    /// Print ACE / Solana program id table
    Ids,
    /// Encode ACE instruction payloads (hex)
    Encode {
        #[command(subcommand)]
        kind: EncodeCmd,
    },
    /// Deploy an ELF (.so) via ace_submitSignedPayload (opcode 0x25)
    Deploy {
        #[arg(long)]
        elf: PathBuf,
        #[arg(long, default_value = "http://127.0.0.1:18545")]
        rpc: String,
        #[arg(long, default_value_t = 122_766)]
        chain_id: u32,
        #[arg(long)]
        idcom: Option<String>,
        #[arg(long)]
        auth_seed: Option<String>,
        #[arg(long, default_value = "mldsa44")]
        algo: String,
    },
    /// Allocate+assign account data then invoke program (meta-flags)
    Invoke {
        #[arg(long)]
        program_id: String,
        #[arg(long)]
        account: String,
        #[arg(long, default_value_t = 8)]
        space: u64,
        #[arg(long, default_value = "http://127.0.0.1:18545")]
        rpc: String,
        #[arg(long, default_value_t = 122_766)]
        chain_id: u32,
        #[arg(long)]
        idcom: Option<String>,
        #[arg(long)]
        auth_seed: Option<String>,
        #[arg(long, default_value = "mldsa44")]
        algo: String,
        #[arg(long)]
        data_hex: Option<String>,
        #[arg(long, default_value_t = false)]
        skip_alloc: bool,
    },
}

#[derive(Subcommand)]
enum EncodeCmd {
    TokenTransfer {
        #[arg(long)]
        mint: String,
        #[arg(long)]
        to: String,
        #[arg(long)]
        amount: u64,
    },
}

#[tokio::main]
async fn main() -> Result<(), DynError> {
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Lint { path } => {
            let findings = lint_path(&path)?;
            print!("{}", format_findings(&findings));
            let errors = findings
                .iter()
                .filter(|f| f.severity == Severity::Error)
                .count();
            if errors > 0 {
                std::process::exit(1);
            }
        }
        Cmd::Fix {
            path,
            dry_run,
            shim,
            no_shim,
        } => {
            let write_shim = shim && !no_shim;
            let report = fix_path(&path, dry_run, write_shim)?;
            print!("{}", format_fix_report(&report, dry_run));
            print!("{}", format_findings(&report.remaining));
        }
        Cmd::Pda { program_id, seeds } => {
            let seed_refs: Vec<&str> = seeds.iter().map(|s| s.as_str()).collect();
            let (addr, bump) = find_hex(&seed_refs, &program_id)?;
            println!("domain   = ace-svm:pda:v1:");
            println!("address  = {addr}");
            println!("bump     = {bump}");
        }
        Cmd::Ids => {
            println!("{}", program_id_table_markdown());
            println!("ACE system hex = {}", system_program_id_hex());
            println!("ACE token  hex = {}", token_program_id_hex());
            println!("ACE nft    hex = {}", nft_program_id_hex());
        }
        Cmd::Encode { kind } => match kind {
            EncodeCmd::TokenTransfer { mint, to, amount } => {
                println!("{}", token_transfer_hex(&mint, &to, amount)?);
            }
        },
        Cmd::Deploy {
            elf,
            rpc,
            chain_id,
            idcom,
            auth_seed,
            algo,
        } => {
            let wallet = resolve_wallet(idcom, auth_seed, &algo)?;
            let code = std::fs::read(&elf)?;
            let deployer = AccountId::from_bytes(wallet.idcom);
            let program_id = derive_deploy_program_id(&deployer, PROGRAM_KIND_ELF, &code);
            let payload = deploy_payload(&program_id, PROGRAM_KIND_ELF, &code);
            let http = reqwest::Client::new();
            let tx = submit_signed(&http, &rpc, chain_id, &wallet, &payload).await?;
            println!("program_id = {}", hex::encode(program_id));
            println!("deploy tx  = {tx}");
            wait_for_receipt_success(&http, &rpc, &tx, "Deploy").await?;
            println!("OK");
        }
        Cmd::Invoke {
            program_id,
            account,
            space,
            rpc,
            chain_id,
            idcom,
            auth_seed,
            algo,
            data_hex,
            skip_alloc,
        } => {
            let wallet = resolve_wallet(idcom, auth_seed, &algo)?;
            let pid = parse_32(&program_id)?;
            let acct = parse_32(&account)?;
            let http = reqwest::Client::new();

            if !skip_alloc {
                // Best-effort CreateAccount (System create via 0x20 n=1 flag create)
                let mut create = vec![0x20];
                create.extend_from_slice(&ace_svm_light_port::SYSTEM_PROGRAM_ID);
                create.push(1);
                create.extend_from_slice(&acct);
                create.push(0x01);
                match submit_signed(&http, &rpc, chain_id, &wallet, &create).await {
                    Ok(tx) => {
                        println!("CreateAccount tx={tx}");
                        let _ = wait_for_receipt_success(&http, &rpc, &tx, "CreateAccount").await;
                    }
                    Err(e) => println!("CreateAccount skipped/failed: {e}"),
                }

                let tx = submit_signed(
                    &http,
                    &rpc,
                    chain_id,
                    &wallet,
                    &allocate_payload(&acct, space),
                )
                .await?;
                println!("Allocate tx={tx}");
                wait_for_receipt_success(&http, &rpc, &tx, "Allocate").await?;

                let tx = submit_signed(
                    &http,
                    &rpc,
                    chain_id,
                    &wallet,
                    &assign_payload(&acct, &pid),
                )
                .await?;
                println!("Assign tx={tx}");
                wait_for_receipt_success(&http, &rpc, &tx, "Assign").await?;
            }

            let ix_data = match data_hex {
                Some(h) => hex::decode(h.trim().trim_start_matches("0x"))?,
                None => Vec::new(),
            };
            let metas = [SvmAccountMeta::new(acct, false, true)];
            let invoke = invoke_with_metas(&pid, &metas, &ix_data)?;
            let tx = submit_signed(&http, &rpc, chain_id, &wallet, &invoke).await?;
            println!("Invoke tx={tx}");
            wait_for_receipt_success(&http, &rpc, &tx, "Invoke").await?;
            println!("OK");
        }
    }
    Ok(())
}

fn resolve_wallet(
    idcom: Option<String>,
    auth_seed: Option<String>,
    algo: &str,
) -> Result<Wallet, DynError> {
    let algo = match algo.to_ascii_lowercase().as_str() {
        "ed25519" | "ed" => SignatureAlgorithm::Ed25519,
        "ml-dsa-44" | "mldsa44" | "mldsa" | "pq" => SignatureAlgorithm::MlDsa44,
        other => return Err(format!("unknown --algo {other}").into()),
    };
    match (idcom, auth_seed) {
        (Some(id), Some(seed)) => {
            let idcom = parse_account_id_loose(&id).map_err(|e| format!("idcom: {e}"))?;
            let seed_bytes = hex::decode(seed.trim_start_matches("0x"))?;
            let auth_seed: [u8; 32] = seed_bytes
                .as_slice()
                .try_into()
                .map_err(|_| "auth-seed must be 32 bytes")?;
            Ok(Wallet {
                idcom,
                auth_seed,
                algo,
            })
        }
        (None, None) => {
            let (idcom, _) = decode_native_address_any(GENESIS_FOUNDER_BECH32)?;
            Ok(Wallet {
                idcom,
                auth_seed: derive_devnet_auth_signing_seed(&idcom),
                algo: SignatureAlgorithm::MlDsa44,
            })
        }
        _ => Err("--idcom and --auth-seed must be provided together".into()),
    }
}
