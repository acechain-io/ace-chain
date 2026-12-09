//! Resident Bitcoin bridge service of the testnet wallet:
//! takes deposit registrations, sweeps confirmed hatch deposits through the
//! FROST signers, claims them on ACE, relays Testnet4 headers, and pays
//! withdrawal batches as the vault coordinator.
//!
//! Configuration (environment; the two mnemonics come from a mode-600 env file):
//!   ACE_RPC_URL, ACE_CHAIN_ID
//!   BITCOIN_RPC_URL, BITCOIN_RPC_COOKIE
//!   BTC_BRIDGE_LISTEN            e.g. 0.0.0.0:18650
//!   BTC_BRIDGE_TRUSTED_PROXY     optional; the reverse proxy whose X-Real-IP is trusted
//!   BTC_BRIDGE_STATE             JSON state file
//!   BTC_BRIDGE_PUBLIC_KEY_PACKAGE
//!   BTC_BRIDGE_SIGNERS           ID=SOCKET,ID=SOCKET,...
//!   BTC_BRIDGE_POLL_SECS         default 30
//!   ACE_FOUNDER_MNEMONIC, ACE_FOUNDER_PASSPHRASE   header relay and payout batches
//!   ACE_CLAIM_MNEMONIC, ACE_CLAIM_PASSPHRASE       deposit claims

#[allow(dead_code)]
#[path = "../ace-btc-vault-tool/ops.rs"]
mod ops;

mod clients;
mod http;
mod service;

#[cfg(test)]
mod tests;

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use clients::{AceAccount, AceRpc, BitcoinCore, SocketSigners};
use service::{Ace, Result, Service};

fn env(name: &str) -> Result<String> {
    std::env::var(name).map_err(|_| format!("{name} is not set"))
}

fn run() -> Result<()> {
    let chain_id: u32 = env("ACE_CHAIN_ID")?.parse().map_err(|_| "ACE_CHAIN_ID is not a number")?;
    let founder = AceAccount::from_env("ACE_FOUNDER_MNEMONIC", "ACE_FOUNDER_PASSPHRASE", chain_id)?;
    let claimer = AceAccount::from_env("ACE_CLAIM_MNEMONIC", "ACE_CLAIM_PASSPHRASE", chain_id)?;
    // Only public identifiers are logged.
    eprintln!(
        "founder {} claimer {}",
        hex::encode(founder.id_com),
        hex::encode(claimer.id_com)
    );
    let ace = AceRpc::new(env("ACE_RPC_URL")?, chain_id, founder, claimer);
    let public = ops::read_public_key_package(&PathBuf::from(env("BTC_BRIDGE_PUBLIC_KEY_PACKAGE")?))?;
    let vault = ace.vault()?;
    if ops::internal_key(&public)? != vault.taproot_output_key {
        return Err("the public key package is not the active vault's".into());
    }
    let sockets = env("BTC_BRIDGE_SIGNERS")?
        .split(',')
        .filter(|s| !s.trim().is_empty())
        .map(|entry| {
            let (id, path) = entry.trim().split_once('=').ok_or("BTC_BRIDGE_SIGNERS takes ID=SOCKET")?;
            Ok((id.parse::<u16>().map_err(|e| e.to_string())?, path.to_string()))
        })
        .collect::<Result<Vec<_>>>()?;
    let signers = SocketSigners { public, sockets, threshold: usize::from(vault.signer_threshold) };
    let btc = BitcoinCore::new(env("BITCOIN_RPC_URL")?, PathBuf::from(env("BITCOIN_RPC_COOKIE")?));
    let owner = service::StateOwner {
        ace_chain_id: chain_id,
        vault_version: vault.version,
        taproot_output_key: hex::encode(vault.taproot_output_key),
    };
    let service = Arc::new(Service::new(btc, ace, signers, Some(PathBuf::from(env("BTC_BRIDGE_STATE")?)), owner)?);
    let poll = Duration::from_secs(std::env::var("BTC_BRIDGE_POLL_SECS").ok().and_then(|s| s.parse().ok()).unwrap_or(30));

    let worker = Arc::clone(&service);
    std::thread::spawn(move || loop {
        worker.cycle();
        let health = worker.health();
        if let Some(error) = &health.last_error {
            eprintln!("cycle: {error}");
        }
        std::thread::sleep(poll);
    });
    let listen = env("BTC_BRIDGE_LISTEN")?;
    let trusted_proxy = match std::env::var("BTC_BRIDGE_TRUSTED_PROXY") {
        Ok(ip) => Some(ip.parse().map_err(|_| "BTC_BRIDGE_TRUSTED_PROXY is not an IP address")?),
        Err(_) => None,
    };
    eprintln!("listening on {listen}");
    http::serve(service, &listen, trusted_proxy).map_err(|e| format!("{listen}: {e}"))
}

fn main() {
    if let Err(error) = run() {
        eprintln!("error: {error}");
        std::process::exit(1);
    }
}
