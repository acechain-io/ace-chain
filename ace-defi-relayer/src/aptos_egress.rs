//! Aptos egress: ACE → `ace_aptos_vault`.
//!
//! The same flow as `solana_egress`: fetch ACE's Phase B proof for the withdrawal, recompute the leaf in the
//! 32-byte-word encoding and fold the proof locally, commit the matching certificate if the vault's stored
//! root is older, then `release`. Aptos commits are final, so success is reported as soon as the release
//! transaction is committed. ACE records the 32-byte transaction hash as it is (`tx_hash_scheme` raw).
//!
//! Running it again for a withdrawal that was already released pays nothing: the released transaction is
//! looked up from the vault's `released_events` and checked against this withdrawal.

use serde_json::Value;
use tracing::info;

use crate::aptos_ingress::{commit_certificate, signing_key_from_env};
use crate::aptos_vault::{address_hex, parse_address, release_call, AptosVaultClient, VaultState};
use crate::error::{RelayerError, Result};
use crate::solana_egress::{
    certificate_matches_for, fetch_certificate, fetch_release_proof, word32_release_from_proof, SolanaRelease,
};
use crate::types::WithdrawalExecutionResult;
use ace_defi::phase_b_egress::{phase_b_destination_domain, phase_b_withdrawal_key};
use ace_defi::types::{ExternalAsset, ExternalChain, WithdrawalRecord};

const CHAIN: &str = "aptos";

fn withdrawal_err(msg: impl Into<String>) -> RelayerError {
    RelayerError::WithdrawalError(msg.into())
}

/// A frozen vault can pay only from the root already on Aptos, even if ACE has since finalized more withdrawals.
async fn fetch_vault_release(
    ace_rpc_url: &str,
    vault_id: &[u8; 32],
    withdrawal: &WithdrawalRecord,
    token: &[u8; 32],
    recipient: &[u8; 32],
    vault: &VaultState,
    now: u64,
) -> Result<SolanaRelease> {
    let height = if vault.frozen(now) {
        if vault.last_commit_at == 0 || vault.last_withdrawals_root == [0; 32] {
            return Err(withdrawal_err("the frozen Aptos vault has no committed withdrawals root"));
        }
        Some(vault.last_commit_height)
    } else {
        None
    };
    let proof = fetch_release_proof(ace_rpc_url, withdrawal.withdrawal_id, height).await?;
    let release = word32_release_from_proof(CHAIN, &proof, vault_id, withdrawal, token, recipient)?;
    if release.ace_chain_id != vault.ace_chain_id {
        return Err(withdrawal_err("the withdrawal proof names a different ACE network"));
    }
    if let Some(height) = height {
        if release.height != height || release.withdrawals_root != vault.last_withdrawals_root {
            return Err(withdrawal_err("the proof does not match the frozen Aptos vault's height and root"));
        }
    }
    Ok(release)
}

/// Pay `withdrawal` from the Aptos vault. Returns the transaction hash as ACE's external tx hash.
pub async fn execute_aptos_withdrawal<'a>(
    node_url: &str,
    bridge_contract: Option<&str>,
    ace_rpc_url: &str,
    withdrawal: &WithdrawalRecord,
    on_prepared: &mut (dyn FnMut(crate::egress::PreparedPayout) -> Result<()> + Send + 'a),
) -> Result<WithdrawalExecutionResult> {
    let vault = bridge_contract.and_then(parse_address).ok_or_else(|| {
        RelayerError::ConfigError(
            "Aptos egress needs APTOS_BRIDGE_CONTRACT (the vault module's address)".into(),
        )
    })?;
    if ace_rpc_url.is_empty() {
        return Err(RelayerError::ConfigError(
            "Aptos egress needs an ACE RPC endpoint to fetch the withdrawals proof".into(),
        ));
    }
    let ExternalAsset::AptosFa(metadata) = &withdrawal.asset else {
        return Err(withdrawal_err(format!(
            "the Aptos vault only releases fungible assets, not {:?}",
            withdrawal.asset
        )));
    };
    if withdrawal.asset.chain() != ExternalChain::Aptos {
        return Err(withdrawal_err("not an Aptos withdrawal"));
    }
    let recipient: [u8; 32] = withdrawal
        .external_dest
        .as_slice()
        .try_into()
        .map_err(|_| {
            withdrawal_err(format!(
                "Aptos address must be 32 bytes, got {}",
                withdrawal.external_dest.len()
            ))
        })?;
    let amount = u64::try_from(withdrawal.amount).map_err(|_| {
        withdrawal_err(format!(
            "withdrawal {} amount does not fit in a u64",
            withdrawal.withdrawal_id
        ))
    })?;
    let payer = signing_key_from_env()?;
    let client = AptosVaultClient::new(node_url, vault);
    let own_vault_id = client.vault_id().await?;
    let key = phase_b_withdrawal_key(&phase_b_destination_domain(CHAIN), &own_vault_id, withdrawal.withdrawal_id);
    let result = |hash: [u8; 32]| WithdrawalExecutionResult {
        withdrawal_id: withdrawal.withdrawal_id,
        destination_chain: CHAIN.into(),
        tx_hash: address_hex(&hash),
        gateway_address: vault.to_vec(),
        success: true,
        error: None,
        timestamp: chrono::Utc::now().timestamp() as u64,
    };

    // Already released (a crash between submit and report): never pay twice, find the transaction, and
    // check it paid exactly this withdrawal before telling ACE so.
    if client.is_released(&key).await? {
        let event = client
            .released_event(&key)
            .await?
            .ok_or_else(|| {
                withdrawal_err(format!(
                    "withdrawal {} is released but its event was not found",
                    withdrawal.withdrawal_id
                ))
            })?;
        let paid_this = event.data["token"].as_str().and_then(parse_address) == Some(*metadata)
            && event.data["recipient"].as_str().and_then(parse_address) == Some(recipient)
            && matches!(&event.data["amount"], Value::String(a) if a.parse::<u64>().ok() == Some(amount));
        if !paid_this {
            return Err(withdrawal_err(format!(
                "withdrawal {} is marked released on Aptos, but not for this asset, recipient and amount",
                withdrawal.withdrawal_id
            )));
        }
        let hash = client.transaction_hash_at(event.version).await?;
        on_prepared(crate::egress::PreparedPayout::hash_only(address_hex(&hash)))?;
        info!(
            withdrawal_id = withdrawal.withdrawal_id,
            "Aptos withdrawal was already released"
        );
        return Ok(result(hash));
    }

    let mut state = client.vault_state().await?;
    let release = fetch_vault_release(
        ace_rpc_url, &own_vault_id, withdrawal, metadata, &recipient, &state, client.chain_time().await?,
    ).await?;
    if state.last_commit_at == 0 || state.last_withdrawals_root != release.withdrawals_root {
        // The vault pays against its stored root and the proof is against a newer one: commit that header.
        let cert = fetch_certificate(CHAIN, ace_rpc_url, release.height).await?;
        if !certificate_matches_for(CHAIN, &cert, &release) {
            return Err(withdrawal_err(format!(
                "no attested header matches the proof for withdrawal {}; retrying once ACE finalizes it",
                withdrawal.withdrawal_id
            )));
        }
        commit_certificate(&client, &payer, &state, &cert).await?;
        state = client.vault_state().await?;
        if state.last_withdrawals_root != release.withdrawals_root {
            return Err(withdrawal_err(
                "the vault did not store the committed withdrawals root",
            ));
        }
    }

    let call = &release.call;
    let hash = client
        .send(
            &payer,
            &release_call(
                &vault,
                &key,
                metadata,
                &recipient,
                call.amount,
                &call.proof,
                call.proof_index,
            ),
        )
        .await?;
    on_prepared(crate::egress::PreparedPayout::hash_only(address_hex(&hash)))?;
    info!(
        withdrawal_id = withdrawal.withdrawal_id,
        tx = address_hex(&hash),
        amount,
        "Released Aptos withdrawal"
    );
    Ok(result(hash))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ingress::tests::ace_stub, solana_egress::tests::{record, word32_proof, VAULT_ID}};
    use serde_json::json;

    #[tokio::test]
    async fn aptos_release_selects_the_frozen_root_or_the_live_proof() {
        let token = [4; 32];
        let recipient = [5; 32];
        let withdrawal = WithdrawalRecord { asset: ExternalAsset::AptosFa(token), ..record(10) };
        let proof = word32_proof(CHAIN, 10);
        let root = crate::phase_b::parse_bytes32(&proof.statement.withdrawals_root).unwrap();
        let height = proof.statement.height;
        let mut vault = VaultState {
            ace_chain_id: proof.statement.ace_chain_id, ace_genesis_hash: [0; 32], destination_domain: phase_b_destination_domain(CHAIN),
            unbond_delay: 30, escape_delay: 100, deployed_at: 1, epoch: 1,
            quorum_bps: 6667, total_stake: 1, validators: vec![],
            last_commit_at: 50, last_commit_height: height, last_withdrawals_root: root,
            last_deposits_root: [6; 32],
        };
        for (now, params) in [
            (149, json!([withdrawal.withdrawal_id])),
            (150, json!([withdrawal.withdrawal_id, height])),
        ] {
            let (url, requests) = ace_stub(vec![json!(proof)]);
            let release = fetch_vault_release(&url, &VAULT_ID, &withdrawal, &token, &recipient, &vault, now).await.unwrap();
            assert_eq!(release.withdrawals_root, root);
            let requests = requests.join().unwrap();
            assert_eq!(requests[0]["method"], "ace_getPhaseBWithdrawalProof");
            assert_eq!(requests[0]["params"], params);
        }
        for (vault_height, vault_root) in [(height + 1, root), (height, [0x77; 32])] {
            vault.last_commit_height = vault_height;
            vault.last_withdrawals_root = vault_root;
            let (url, requests) = ace_stub(vec![json!(proof)]);
            let err = fetch_vault_release(&url, &VAULT_ID, &withdrawal, &token, &recipient, &vault, 150).await.unwrap_err();
            assert!(err.to_string().contains("frozen Aptos vault"));
            assert_eq!(requests.join().unwrap()[0]["params"], json!([withdrawal.withdrawal_id, vault_height]));
        }
        vault.last_commit_at = 0;
        let err = fetch_vault_release("", &VAULT_ID, &withdrawal, &token, &recipient, &vault, 150).await.unwrap_err();
        assert!(err.to_string().contains("no committed withdrawals root"));
    }
}
