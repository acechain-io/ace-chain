//! Solana ingress: `ace-sol-vault` → ACE.
//!
//! Mirrors `monitor_evm_vault_ingress`:
//! 1. scan `DepositEvent`s in finalized (rooted) slots and `pool` each lock;
//! 2. scan `PooledEvent`s and submit them to ACE, which mints only after `Pooled`;
//! 3. `commit` the latest ACE certificate and `mark_minted` the deposits ACE has
//!    included, which closes the depositor's unbond window.
//!
//! Everything read from Solana comes from the `finalized` commitment, so a fork
//! can never un-happen a deposit the relayer already acted on. The scan cursor
//! is a slot number stored in `ChainCheckpoint::last_scanned_block`.

use ed25519_dalek::SigningKey;
use tracing::{error, info};

use crate::error::{RelayerError, Result};
use crate::health::Round;
use crate::ingress::{
    await_mints, drive_awaiting_mints, fetch_deposit_mint_proof, fetch_phase_b_certificate, parse_deposit_id_bytes,
    skip_rejected_deposit, DepositSubmitter,
};
use crate::solana_vault::{
    commit_instruction, compress_proof, compute_budget_instruction, ed25519_instruction,
    mark_minted_instruction, pool_instruction, pubkey, pubkey_str, select_attestations, vault_id,
    LockEvent, SolCertificate, SolanaVaultClient, VaultEvent,
};
use crate::storage::{ChainCheckpoint, CheckpointStore};
use crate::types::DepositEvent;

const CHAIN: &str = "solana";

/// The relayer's view of a Solana lock as an ACE deposit.
pub fn deposit_event(event: &LockEvent, program_id: &[u8; 32], slot: u64) -> DepositEvent {
    let h = |b: &[u8; 32]| format!("0x{}", hex::encode(b));
    DepositEvent {
        deposit_id: h(&event.deposit_id),
        intent_id: h(&event.intent_id),
        source_chain: CHAIN.to_string(),
        token: h(&event.mint),
        amount: event.amount as u128,
        recipient: h(&event.ace_recipient),
        source_sender: h(&event.user),
        source_chain_id: 0,
        source_contract: h(program_id),
        source_nonce: event.nonce,
        block_number: slot,
        tx_hash: String::new(),
        timestamp: event.timestamp.max(0) as u64,
    }
}

pub(crate) fn signing_key_from_env() -> Result<SigningKey> {
    let raw = std::env::var("ACE_DEFI_EGRESS_PRIVATE_KEY_SOLANA")
        .or_else(|_| std::env::var("ACE_DEFI_SOLANA_KEY"))
        .map_err(|_| {
            RelayerError::ConfigError(
                "Solana L2 needs ACE_DEFI_EGRESS_PRIVATE_KEY_SOLANA (hex Ed25519 seed) to pay for pool/commit/mark_minted"
                    .into(),
            )
        })?;
    let bytes = hex::decode(raw.trim().trim_start_matches("0x"))
        .map_err(|e| RelayerError::ConfigError(format!("Solana key is not hex: {e}")))?;
    let seed: [u8; 32] = bytes
        .try_into()
        .map_err(|_| RelayerError::ConfigError("Solana key must be a 32-byte seed".into()))?;
    Ok(SigningKey::from_bytes(&seed))
}

/// Program errors that mean "nothing left to do for this deposit", not "retry".
fn is_settled_error(message: &str) -> bool {
    ["HatchOpen", "NotPending", "Escaped", "AlreadyMinted", "NotPooled"]
        .iter()
        .any(|name| message.contains(name))
}

#[allow(clippy::too_many_arguments)]
pub async fn monitor_solana_vault_ingress(
    rpc_url: String,
    bridge_contract: String,
    ace_rpc_url: String,
    relayer_private_key: String,
    relayer_id: String,
    max_deposit_per_tx: u128,
    poll_interval_secs: u64,
) -> Result<()> {
    let program_id = pubkey(&bridge_contract)?;
    let commitment = std::env::var("SOLANA_COMMITMENT").unwrap_or_else(|_| "finalized".into());
    if commitment != "finalized" && std::env::var("SOLANA_ALLOW_UNROOTED").as_deref() != Ok("1") {
        return Err(RelayerError::ConfigError(
            "SOLANA_COMMITMENT must be finalized (rooted); set SOLANA_ALLOW_UNROOTED=1 only on a local test validator"
                .into(),
        ));
    }
    crate::health::set_commitment(&commitment);
    let client = SolanaVaultClient::new(rpc_url, program_id, &commitment);
    let payer = signing_key_from_env()?;
    let submitter = DepositSubmitter::new(
        ace_rpc_url.clone(),
        relayer_private_key,
        relayer_id,
        max_deposit_per_tx,
    );
    let checkpoint_path = std::env::var("ACE_DEFI_RELAYER_CHECKPOINT_FILE")
        .unwrap_or_else(|_| "ace-defi-relayer-checkpoints.json".to_string());
    let mut store = CheckpointStore::load(checkpoint_path)?;
    let mut checkpoint = store.chain(CHAIN);

    info!(
        program = pubkey_str(&program_id),
        payer = pubkey_str(&payer.verifying_key().to_bytes()),
        commitment,
        "Started Solana L2 ingress against ace-sol-vault"
    );

    loop {
        match tick(&client, &payer, &submitter, &ace_rpc_url, &mut checkpoint).await {
            Ok(()) => crate::health::tick_ok(CHAIN),
            Err(e) => {
                crate::health::tick_failed(CHAIN, "tick", &e.to_string());
                error!(chain = CHAIN, "Solana L2 ingress tick failed: {e}");
            }
        }
        if let Err(e) = store.set_chain(CHAIN, checkpoint.clone()) {
            error!(chain = CHAIN, "checkpoint write failed: {e}");
        }
        tokio::time::sleep(std::time::Duration::from_secs(poll_interval_secs)).await;
    }
}

/// Number of deposits ACE has been told about whose `mark_minted` has not landed yet.
pub(crate) fn pending_mint_count(checkpoint: &ChainCheckpoint) -> usize {
    checkpoint
        .processed_deposits
        .iter()
        .filter(|id| !id.starts_with("pool:") && !id.starts_with("minted:") && !id.starts_with("skip:") && !id.starts_with("rejected:"))
        .filter(|id| !checkpoint.processed_deposits.contains(&format!("minted:{id}")))
        .count()
}

/// Commit only when it does something: a deposit is waiting for a root that contains it, or the vault is
/// approaching its escape delay. Committing every new height burns payer SOL for nothing.
pub(crate) fn should_commit(last_commit_at: i64, now: i64, pending_mints: usize, min_spacing: i64, keepalive: i64) -> bool {
    if last_commit_at == 0 {
        return true;
    }
    let age = now.saturating_sub(last_commit_at);
    (pending_mints > 0 && age >= min_spacing) || age >= keepalive
}

fn env_secs(name: &str, default: i64) -> i64 {
    std::env::var(name).ok().and_then(|v| v.parse().ok()).filter(|v| *v > 0).unwrap_or(default)
}

async fn tick(
    client: &SolanaVaultClient,
    payer: &SigningKey,
    submitter: &DepositSubmitter,
    ace_rpc_url: &str,
    checkpoint: &mut ChainCheckpoint,
) -> Result<()> {
    // Read the rooted slot first: any transaction finalized after this read is
    // above the cursor and is picked up by the next scan.
    let rooted = client.slot().await?;
    if rooted > checkpoint.last_scanned_block {
        let events = client.scan_events(checkpoint.last_scanned_block, rooted).await?;
        if drive_events(client, payer, submitter, &events, checkpoint).await? {
            checkpoint.last_scanned_block = rooted;
        } else {
            error!(chain = CHAIN, "Solana L2 ingress had retryable failures; holding the scan cursor");
        }
    }
    // Pooled deposits awaiting their ACE mint are driven apart from the scan, as on EVM and Tron.
    if !checkpoint.awaiting_mint.is_empty() {
        let unbond_delay = u64::try_from(client.vault_state().await?.unbond_delay).unwrap_or(0);
        drive_awaiting_mints(submitter, unbond_delay, checkpoint, &mut Round::new(CHAIN)).await;
    }
    if let Ok(r) = client.rpc("getBalance", serde_json::json!([pubkey_str(&payer.verifying_key().to_bytes()), {"commitment": "confirmed"}])).await {
        if let Some(lamports) = r["value"].as_u64() {
            crate::health::payer_balance(lamports);
        }
    }
    let pending = pending_mint_count(checkpoint);
    if let Err(e) = commit_latest(client, payer, ace_rpc_url, pending).await {
        crate::health::error_kind("commit");
        error!(chain = CHAIN, "Solana L2 commit failed: {e}");
    }
    mark_minted_pending(client, payer, ace_rpc_url, checkpoint).await
}

/// Pool locks and submit pooled ones to ACE. Returns false if any step is worth retrying.
pub(crate) async fn drive_events(
    client: &SolanaVaultClient,
    payer: &SigningKey,
    submitter: &DepositSubmitter,
    events: &[(u64, VaultEvent)],
    checkpoint: &mut ChainCheckpoint,
) -> Result<bool> {
    let mut all_ok = true;
    for (slot, event) in events {
        match event {
            VaultEvent::Deposit(lock) => {
                let deposit = deposit_event(lock, &client.program_id, *slot);
                let pool_key = format!("pool:{}", deposit.deposit_id);
                if checkpoint.processed_deposits.contains(&pool_key)
                    || checkpoint.processed_deposits.contains(&deposit.deposit_id)
                    || skip_rejected_deposit(submitter, &deposit, checkpoint)
                {
                    continue;
                }
                let ix = pool_instruction(&client.program_id, &lock.deposit_id);
                match client.send(&[payer], &[ix]).await {
                    Ok(sig) => {
                        info!(deposit_id = deposit.deposit_id, sig, "Pooled Solana deposit (ACE will mint only after this)");
                        crate::health::pooled();
                        checkpoint.processed_deposits.insert(pool_key);
                    }
                    Err(e) => {
                        let msg = e.to_string();
                        if is_settled_error(&msg) {
                            info!(deposit_id = deposit.deposit_id, "pool() skipped: {msg}");
                            checkpoint.processed_deposits.insert(pool_key);
                        } else {
                            all_ok = false;
                            error!(deposit_id = deposit.deposit_id, "pool() failed: {msg}");
                        }
                    }
                }
            }
            VaultEvent::Released(_) => {}
            VaultEvent::Pooled(lock) => {
                await_mints(vec![deposit_event(lock, &client.program_id, *slot)], submitter, checkpoint);
            }
        }
    }
    Ok(all_ok)
}

/// Commit the newest ACE certificate for destination `solana`, if the vault is
/// still live and the certificate is newer than what it holds.
async fn commit_latest(
    client: &SolanaVaultClient,
    payer: &SigningKey,
    ace_rpc_url: &str,
    pending_mints: usize,
) -> Result<()> {
    let state = client.vault_state().await?;
    let chain_now = client.chain_time().await?;
    if state.frozen(chain_now) {
        info!(chain = CHAIN, "ace-sol-vault is frozen; skipping commit (escape path is live)");
        return Ok(());
    }
    if !should_commit(
        state.last_commit_at,
        chain_now,
        pending_mints,
        env_secs("SOLANA_COMMIT_MIN_SPACING_SEC", 30),
        env_secs("SOLANA_COMMIT_KEEPALIVE_SEC", 3600),
    ) {
        crate::health::commit_skipped();
        return Ok(());
    }
    let Some(cert) = fetch_phase_b_certificate(ace_rpc_url, CHAIN).await? else {
        return Ok(());
    };
    if state.last_commit_at != 0 && cert.height <= state.last_commit_height {
        return Ok(());
    }
    commit_certificate(client, payer, &state, &cert).await
}

/// Commit an ACE certificate to the vault, signed by a quorum picked from its attestations.
pub(crate) async fn commit_certificate(
    client: &SolanaVaultClient,
    payer: &SigningKey,
    state: &crate::solana_vault::VaultState,
    cert: &ace_runtime::types::finality::PhaseBFinalityCertificate,
) -> Result<()> {
    let sol_cert = SolCertificate {
        epoch: cert.epoch,
        height: cert.height,
        block_hash: cert.block_hash,
        state_root: cert.state_root,
        withdrawals_root: cert.withdrawals_root,
        deposits_root: cert.deposits_root,
        ace_timestamp_ms: cert.ace_timestamp_ms,
    };
    let votes: Vec<([u8; 32], [u8; 64])> = cert
        .attestations
        .iter()
        .filter_map(|a| Some((a.voter, <[u8; 64]>::try_from(a.signature.as_slice()).ok()?)))
        .collect();
    let attestations = select_attestations(state, &vault_id(&client.program_id), &sol_cert, &votes)?;
    let sig = client
        .send(
            &[payer],
            &[
                compute_budget_instruction(400_000),
                ed25519_instruction(&attestations),
                commit_instruction(&client.program_id, &sol_cert),
            ],
        )
        .await?;
    info!(sig, height = cert.height, signatures = attestations.len(), "Committed ace-sol-vault header");
    crate::health::commit_done(&sig, cert.height);
    Ok(())
}

async fn mark_minted_pending(
    client: &SolanaVaultClient,
    payer: &SigningKey,
    ace_rpc_url: &str,
    checkpoint: &mut ChainCheckpoint,
) -> Result<()> {
    let state = client.vault_state().await?;
    if state.last_commit_at == 0 {
        return Ok(());
    }
    let root = format!("0x{}", hex::encode(state.last_deposits_root));
    let pending: Vec<String> = checkpoint
        .processed_deposits
        .iter()
        .filter(|id| !id.starts_with("pool:") && !id.starts_with("minted:") && !id.starts_with("skip:"))
        .cloned()
        .collect();
    for deposit_id in pending {
        let minted_key = format!("minted:{deposit_id}");
        if checkpoint.processed_deposits.contains(&minted_key) {
            continue;
        }
        let Some(proof) = fetch_deposit_mint_proof(ace_rpc_url, &deposit_id, Some(&root)).await? else {
            continue;
        };
        let id = parse_deposit_id_bytes(&deposit_id)?;
        let siblings = proof
            .deposit
            .proof
            .iter()
            .map(|node| crate::phase_b::parse_bytes32(node))
            .collect::<Result<Vec<[u8; 32]>>>()?;
        let ix = mark_minted_instruction(&client.program_id, &id, &compress_proof(&siblings)?);
        match client.send(&[payer], &[compute_budget_instruction(400_000), ix]).await {
            Ok(sig) => {
                info!(deposit_id, sig, "mark_minted closed the Solana unbond window");
                crate::health::minted();
                checkpoint.processed_deposits.insert(minted_key);
            }
            Err(e) => {
                let msg = e.to_string();
                if is_settled_error(&msg) {
                    checkpoint.processed_deposits.insert(minted_key);
                } else {
                    error!(deposit_id, "mark_minted failed: {msg}");
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn commits_only_when_something_is_waiting_or_the_vault_needs_a_keepalive() {
        // never committed: always commit
        assert!(should_commit(0, 1_000, 0, 30, 3_600));
        // fresh commit and nothing pending: skip, even though ACE has new heights
        assert!(!should_commit(1_000, 1_011, 0, 30, 3_600));
        // pending mint but spaced too closely: skip; once spaced: commit
        assert!(!should_commit(1_000, 1_010, 2, 30, 3_600));
        assert!(should_commit(1_000, 1_030, 2, 30, 3_600));
        // nothing pending but the keepalive is due
        assert!(should_commit(1_000, 4_600, 0, 30, 3_600));
    }

    #[test]
    fn counts_only_unminted_submitted_deposits() {
        let mut cp = ChainCheckpoint::default();
        for id in ["0xa", "pool:0xa", "0xb", "minted:0xb", "rejected:0xc", "0xd"] {
            cp.processed_deposits.insert(id.to_string());
        }
        assert_eq!(pending_mint_count(&cp), 2);
    }

    #[test]
    fn solana_lock_maps_to_a_32_byte_ace_deposit() {
        let program = [9u8; 32];
        let event = LockEvent {
            deposit_id: [1; 32],
            intent_id: [2; 32],
            user: [3; 32],
            mint: [4; 32],
            amount: 5_000_000,
            ace_recipient: [6; 32],
            timestamp: 10,
            nonce: 3,
        };
        let deposit = deposit_event(&event, &program, 77);
        assert_eq!(deposit.source_chain, "solana");
        assert_eq!(deposit.token, format!("0x{}", "04".repeat(32)));
        assert_eq!(deposit.source_sender, format!("0x{}", "03".repeat(32)));
        assert_eq!(deposit.source_contract, format!("0x{}", "09".repeat(32)));
        assert_eq!(deposit.block_number, 77);
        // 32-byte Solana addresses are accepted by the local ACE deposit check.
        crate::signing::validate_deposit_event(&deposit).unwrap();
    }

    #[test]
    fn evm_deposits_still_reject_32_byte_senders() {
        let mut deposit = deposit_event(
            &LockEvent {
                deposit_id: [1; 32],
                intent_id: [2; 32],
                user: [3; 32],
                mint: [4; 32],
                amount: 1,
                ace_recipient: [6; 32],
                timestamp: 0,
                nonce: 0,
            },
            &[9; 32],
            1,
        );
        deposit.source_chain = "ethereum".into();
        deposit.token = format!("0x{}", "04".repeat(20));
        assert!(crate::signing::validate_deposit_event(&deposit).is_err());
    }

    /// A pooled deposit ACE had not minted yet held the Solana scan cursor, as it once did on
    /// EVM. The scan now records it in the awaiting set and moves on without reaching any RPC.
    #[tokio::test]
    async fn a_pooled_deposit_awaiting_its_mint_does_not_hold_the_scan_cursor() {
        let client = SolanaVaultClient::new("http://127.0.0.1:1", [9u8; 32], "finalized");
        let payer = SigningKey::from_bytes(&[7u8; 32]);
        let submitter = DepositSubmitter::new(String::new(), String::new(), String::new(), u128::MAX);
        let lock = LockEvent {
            deposit_id: [1; 32],
            intent_id: [2; 32],
            user: [3; 32],
            mint: [4; 32],
            amount: 5_000_000,
            ace_recipient: [6; 32],
            timestamp: 10,
            nonce: 3,
        };
        let mut checkpoint = ChainCheckpoint::default();
        let drained = drive_events(&client, &payer, &submitter, &[(5, VaultEvent::Pooled(lock))], &mut checkpoint)
            .await
            .unwrap();
        assert!(drained, "the cursor moves past a deposit that only awaits its mint");
        assert!(checkpoint.awaiting_mint.contains_key(&format!("0x{}", "01".repeat(32))));
    }

    #[test]
    fn settled_errors_are_recognised() {
        assert!(is_settled_error("AnchorError ... Error Code: HatchOpen. Error Number: 6012"));
        assert!(!is_settled_error("connection refused"));
    }
}
