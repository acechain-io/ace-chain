//! Solana egress: ACE → `ace-sol-vault`.
//!
//! A withdrawal on ACE burns oUSDC and is paid by `ace_sol_vault::release`, which
//! proves inclusion of the withdrawal leaf against the withdrawals root stored by
//! the last `commit`. The relayer therefore:
//! 1. fetches ACE's Phase B proof for the withdrawal and checks it is the
//!    withdrawal it is about to pay (same asset, recipient, amount);
//! 2. recomputes the leaf in the vault's 32-byte encoding and folds the proof, so
//!    a proof that does not reproduce the attested root never reaches the chain;
//! 3. if the vault's stored root is older than the proof's, commits the matching
//!    ACE certificate first;
//! 4. sends `release` (creating the recipient's token account if needed) and waits
//!    until it is **finalized** before reporting success, so ACE is never told a
//!    withdrawal is paid on a transaction that could still be rolled back.
//!
//! Re-running a withdrawal that was already released is safe: the `released`
//! account exists, the transaction that created it is looked up, and no second
//! payout is attempted.

use ed25519_dalek::SigningKey;
use serde_json::{json, Value};
use tracing::info;

use crate::error::{RelayerError, Result};
use crate::solana_ingress::{commit_certificate, signing_key_from_env};
use crate::solana_vault::{
    associated_token_address, create_ata_idempotent_instruction, pubkey, pubkey_str,
    release_instruction, signature_digest, vault_id, withdrawal_leaf, withdrawal_root,
    ReleaseCall, SolanaVaultClient, WITHDRAWAL_TREE_DEPTH,
};
use crate::types::WithdrawalExecutionResult;
use ace_defi::phase_b_egress::{phase_b_destination_domain, phase_b_withdrawal_key};
use ace_defi::types::{ExternalAsset, ExternalChain, WithdrawalRecord};
use ace_runtime::types::finality::PhaseBFinalityCertificate;

const CHAIN: &str = "solana";
const FINALITY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(180);

/// A withdrawal ready to be paid: the call for `release` plus the ACE header it is proven against.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SolanaRelease {
    pub call: ReleaseCall,
    pub ace_chain_id: u64,
    pub height: u64,
    pub block_hash: [u8; 32],
    pub state_root: [u8; 32],
    pub withdrawals_root: [u8; 32],
    pub deposits_root: [u8; 32],
}

fn withdrawal_err(msg: impl Into<String>) -> RelayerError {
    RelayerError::WithdrawalError(msg.into())
}

/// Turn ACE's proof into a `release` call for the vault `vault_id`, refusing anything that is not exactly
/// `withdrawal`.
pub fn solana_release_from_proof(
    proof: &ace_defi::PhaseBReleaseProof,
    vault_id: &[u8; 32],
    withdrawal: &WithdrawalRecord,
    mint: &[u8; 32],
    recipient: &[u8; 32],
) -> Result<SolanaRelease> {
    word32_release_from_proof(CHAIN, proof, vault_id, withdrawal, mint, recipient)
}

/// The same check for any 32-byte-word destination (Solana, Aptos): the vault verifies one leaf layout.
pub(crate) fn word32_release_from_proof(
    chain: &str,
    proof: &ace_defi::PhaseBReleaseProof,
    vault_id: &[u8; 32],
    withdrawal: &WithdrawalRecord,
    mint: &[u8; 32],
    recipient: &[u8; 32],
) -> Result<SolanaRelease> {
    let statement = &proof.statement;
    let leaf = &proof.withdrawal;
    let id = withdrawal.withdrawal_id;

    if statement.destination != chain || leaf.destination != chain {
        return Err(withdrawal_err(format!(
            "ACE returned a Phase B proof for {}, not {chain}",
            statement.destination
        )));
    }
    if leaf.withdrawal_id != id {
        return Err(withdrawal_err(format!(
            "ACE returned a proof for withdrawal {}, not {id}",
            leaf.withdrawal_id
        )));
    }
    let parse = |value: &str| crate::phase_b::parse_bytes32(value);
    if parse(&leaf.token)? != *mint {
        return Err(withdrawal_err(format!(
            "Phase B proof for withdrawal {id} names another token"
        )));
    }
    if parse(&leaf.recipient)? != *recipient {
        return Err(withdrawal_err(format!(
            "Phase B proof for withdrawal {id} names another recipient"
        )));
    }
    let proof_amount: u128 = leaf
        .amount
        .parse()
        .map_err(|e| withdrawal_err(format!("Phase B proof has an unparseable amount: {e}")))?;
    if proof_amount != withdrawal.amount {
        return Err(withdrawal_err(format!(
            "Phase B proof for withdrawal {id} names amount {proof_amount}, record says {}",
            withdrawal.amount
        )));
    }
    let amount = u64::try_from(withdrawal.amount)
        .map_err(|_| withdrawal_err(format!("withdrawal {id} amount does not fit in a u64")))?;
    if statement.withdrawals_root != leaf.withdrawals_root {
        return Err(withdrawal_err(
            "Phase B statement and leaf proof disagree on the withdrawals root",
        ));
    }
    if statement.finality != "Hard" {
        return Err(withdrawal_err(format!(
            "Phase B statement for withdrawal {id} is at height {} with finality {}; hard finality is required",
            statement.height, statement.finality
        )));
    }

    // The replay key must be the one ACE derives for this destination, this vault and counter value: a leaf keyed to
    // another vault instance is not this vault's to pay.
    let withdrawal_key = parse(&leaf.withdrawal_key)?;
    let expected_key = phase_b_withdrawal_key(&phase_b_destination_domain(chain), vault_id, id);
    if withdrawal_key != expected_key {
        return Err(withdrawal_err(format!(
            "Phase B proof for withdrawal {id} carries an unexpected replay key"
        )));
    }

    let siblings = leaf
        .proof
        .iter()
        .map(|n| parse(n))
        .collect::<Result<Vec<_>>>()?;
    if siblings.len() != WITHDRAWAL_TREE_DEPTH {
        return Err(withdrawal_err(format!(
            "Phase B proof has {} siblings, the vault takes {WITHDRAWAL_TREE_DEPTH}",
            siblings.len()
        )));
    }
    let withdrawals_root = parse(&statement.withdrawals_root)?;
    let computed_leaf = withdrawal_leaf(&withdrawal_key, mint, recipient, amount);
    if !leaf.leaf.is_empty() && parse(&leaf.leaf)? != computed_leaf {
        return Err(withdrawal_err(format!(
            "Phase B proof for withdrawal {id} uses a leaf encoding the {chain} vault does not verify"
        )));
    }
    // Recompute the root locally: a proof that does not reproduce it never reaches the chain.
    if withdrawal_root(computed_leaf, &siblings, leaf.leaf_index) != withdrawals_root {
        return Err(withdrawal_err(format!(
            "Phase B proof for withdrawal {id} does not reproduce its withdrawals root in the {chain} leaf encoding"
        )));
    }

    Ok(SolanaRelease {
        call: ReleaseCall {
            withdrawal_id: withdrawal_key,
            mint: *mint,
            recipient: *recipient,
            amount,
            proof: siblings,
            proof_index: leaf.leaf_index,
        },
        ace_chain_id: statement.ace_chain_id,
        height: statement.height,
        block_hash: parse(&statement.block_hash)?,
        state_root: parse(&statement.state_root)?,
        withdrawals_root,
        deposits_root: if statement.deposits_root.is_empty() {
            [0; 32]
        } else {
            parse(&statement.deposits_root)?
        },
    })
}

/// Whether `cert` is the attested header of exactly the statement `release` was proven against.
pub fn certificate_matches(cert: &PhaseBFinalityCertificate, release: &SolanaRelease) -> bool {
    certificate_matches_for(CHAIN, cert, release)
}

pub(crate) fn certificate_matches_for(
    chain: &str,
    cert: &PhaseBFinalityCertificate,
    release: &SolanaRelease,
) -> bool {
    cert.ace_chain_id == release.ace_chain_id
        && cert.destination_domain == phase_b_destination_domain(chain)
        && cert.height == release.height
        && cert.block_hash == release.block_hash
        && cert.state_root == release.state_root
        && cert.withdrawals_root == release.withdrawals_root
        && cert.deposits_root == release.deposits_root
}

pub(crate) async fn ace_call(ace_rpc_url: &str, method: &str, params: Value) -> Result<Value> {
    let value: Value = crate::http_client()
        .post(ace_rpc_url)
        .json(&json!({"jsonrpc": "2.0", "id": 1u64, "method": method, "params": params}))
        .send()
        .await
        .map_err(|e| RelayerError::AceError(e.to_string()))?
        .json()
        .await
        .map_err(|e| RelayerError::AceError(e.to_string()))?;
    if let Some(error) = value.get("error") {
        return Err(RelayerError::AceError(format!("{method} failed: {error}")));
    }
    Ok(value.get("result").cloned().unwrap_or(Value::Null))
}

pub(crate) async fn fetch_release_proof(
    ace_rpc_url: &str,
    withdrawal_id: u64,
    height: Option<u64>,
) -> Result<ace_defi::PhaseBReleaseProof> {
    let params = match height {
        Some(height) => json!([withdrawal_id, height]),
        None => json!([withdrawal_id]),
    };
    let result = ace_call(
        ace_rpc_url,
        "ace_getPhaseBWithdrawalProof",
        params,
    )
    .await?;
    if result.is_null() {
        return Err(RelayerError::AceError(format!(
            "ACE has no Phase B withdrawal proof for withdrawal {withdrawal_id}"
        )));
    }
    Ok(serde_json::from_value(result)?)
}

pub(crate) async fn fetch_certificate(
    chain: &str,
    ace_rpc_url: &str,
    height: u64,
) -> Result<PhaseBFinalityCertificate> {
    let result = ace_call(
        ace_rpc_url,
        "ace_getPhaseBFinalityCertificate",
        json!([chain, height]),
    )
    .await?;
    if result.is_null() {
        return Err(RelayerError::AceError(format!(
            "ACE has no {chain} finality certificate at height {height}"
        )));
    }
    Ok(serde_json::from_value(result)?)
}

/// Pay `withdrawal` from the Solana vault. Returns the 32-byte digest ACE records as the external tx hash.
pub async fn execute_solana_withdrawal<'a>(
    rpc_url: &str,
    bridge_contract: Option<&str>,
    ace_rpc_url: &str,
    withdrawal: &WithdrawalRecord,
    on_prepared: &mut (dyn FnMut(crate::egress::PreparedPayout) -> Result<()> + Send + 'a),
) -> Result<WithdrawalExecutionResult> {
    let program_id = pubkey(bridge_contract.ok_or_else(|| {
        RelayerError::ConfigError(
            "Solana egress needs SOLANA_BRIDGE_CONTRACT (the ace-sol-vault program id)".into(),
        )
    })?)?;
    if ace_rpc_url.is_empty() {
        return Err(RelayerError::ConfigError(
            "Solana egress needs an ACE RPC endpoint to fetch the withdrawals proof".into(),
        ));
    }
    let mint = match &withdrawal.asset {
        ExternalAsset::SplToken(mint) => *mint,
        other => {
            return Err(withdrawal_err(format!(
                "the Solana vault only releases SPL tokens, not {other:?}"
            )))
        }
    };
    if withdrawal.asset.chain() != ExternalChain::Solana {
        return Err(withdrawal_err("not a Solana withdrawal"));
    }
    let recipient: [u8; 32] = withdrawal
        .external_dest
        .as_slice()
        .try_into()
        .map_err(|_| {
            withdrawal_err(format!(
                "Solana address must be 32 bytes, got {}",
                withdrawal.external_dest.len()
            ))
        })?;
    let payer = signing_key_from_env()?;
    // Decisions use `confirmed`; success is only reported once the release is finalized.
    let client = SolanaVaultClient::new(rpc_url, program_id, "confirmed");

    let own_vault_id = vault_id(&program_id);
    let key = phase_b_withdrawal_key(&phase_b_destination_domain(CHAIN), &own_vault_id, withdrawal.withdrawal_id);
    let result = |digest: [u8; 32]| WithdrawalExecutionResult {
        withdrawal_id: withdrawal.withdrawal_id,
        destination_chain: CHAIN.into(),
        tx_hash: format!("0x{}", hex::encode(digest)),
        gateway_address: program_id.to_vec(),
        success: true,
        error: None,
        timestamp: chrono::Utc::now().timestamp() as u64,
    };

    // Already released (a crash between send and report): never pay twice, just find the transaction,
    // and check it paid exactly this withdrawal before telling ACE so.
    if client.is_released(&key).await? {
        let (signature, paid) = client.released_payment(&key).await?.ok_or_else(|| {
            withdrawal_err(format!(
                "withdrawal {} is released but its transaction was not found",
                withdrawal.withdrawal_id
            ))
        })?;
        let signature_text = bs58::encode(signature).into_string();
        let amount = u64::try_from(withdrawal.amount)
            .map_err(|_| withdrawal_err("withdrawal amount does not fit in a u64"))?;
        if paid.mint != mint || paid.recipient != recipient || paid.amount != amount {
            return Err(withdrawal_err(format!(
                "withdrawal {} is marked released on Solana, but not for this mint, recipient and amount",
                withdrawal.withdrawal_id
            )));
        }
        client
            .wait_finalized(&signature_text, FINALITY_TIMEOUT)
            .await?;
        let digest = signature_digest(&signature);
        on_prepared(crate::egress::PreparedPayout::hash_only(format!(
            "0x{}",
            hex::encode(digest)
        )))?;
        info!(
            withdrawal_id = withdrawal.withdrawal_id,
            "Solana withdrawal was already released"
        );
        return Ok(result(digest));
    }

    let mut state = client.vault_state().await?;
    let proof_height = frozen_proof_height(&state, client.chain_time().await?);
    let proof = fetch_release_proof(ace_rpc_url, withdrawal.withdrawal_id, proof_height).await?;
    let release = solana_release_from_proof(&proof, &own_vault_id, withdrawal, &mint, &recipient)?;

    if state.last_commit_at == 0 || state.last_withdrawals_root != release.withdrawals_root {
        // The vault pays against its stored root, and the proof is against a newer one: commit that header.
        let cert = fetch_certificate(CHAIN, ace_rpc_url, release.height).await?;
        if !certificate_matches(&cert, &release) {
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

    let signature = send_release(&client, &payer, &release).await?;
    let digest = signature_digest(
        &bs58::decode(&signature)
            .into_vec()
            .ok()
            .and_then(|v| <[u8; 64]>::try_from(v).ok())
            .ok_or_else(|| withdrawal_err("Solana returned a malformed signature"))?,
    );
    client.wait_finalized(&signature, FINALITY_TIMEOUT).await?;
    on_prepared(crate::egress::PreparedPayout::hash_only(format!(
        "0x{}",
        hex::encode(digest)
    )))?;
    info!(
        withdrawal_id = withdrawal.withdrawal_id,
        signature,
        recipient = pubkey_str(&recipient),
        amount = release.call.amount,
        "Released Solana withdrawal"
    );
    Ok(result(digest))
}

/// The ACE height to prove a withdrawal at: the vault's last commit once it is frozen, since a frozen vault takes no
/// new `commit` and pays only against the root it holds; otherwise the latest.
fn frozen_proof_height(state: &crate::solana_vault::VaultState, now: i64) -> Option<u64> {
    state.frozen(now).then_some(state.last_commit_height)
}

/// Two transactions, because one carrying the 20-sibling proof plus the token-account creation is over
/// the 1232-byte limit: first the recipient's token account (if missing), then the release itself.
async fn send_release(
    client: &SolanaVaultClient,
    payer: &SigningKey,
    release: &SolanaRelease,
) -> Result<String> {
    let payer_pk = payer.verifying_key().to_bytes();
    let recipient_token = associated_token_address(&release.call.recipient, &release.call.mint);
    if !client.account_exists(&recipient_token).await? {
        client
            .send(
                &[payer],
                &[create_ata_idempotent_instruction(
                    &payer_pk,
                    &release.call.recipient,
                    &release.call.mint,
                )],
            )
            .await?;
    }
    client
        .send(
            &[payer],
            &[release_instruction(
                &client.program_id,
                &payer_pk,
                &release.call,
            )],
        )
        .await
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::solana_vault::zero_hashes;
    use ace_defi::{PhaseBEgressStatement, PhaseBReleaseProof, PhaseBWithdrawalProof};

    const MINT: [u8; 32] = [4; 32];
    const RECIPIENT: [u8; 32] = [5; 32];
    pub(crate) const VAULT_ID: [u8; 32] = [0x1D; 32];

    fn hex32(b: &[u8; 32]) -> String {
        format!("0x{}", hex::encode(b))
    }

    pub(crate) fn record(amount: u128) -> WithdrawalRecord {
        WithdrawalRecord {
            withdrawal_id: 3,
            intent_id: [0; 32],
            asset: ExternalAsset::SplToken(MINT),
            amount,
            sender: ace_model::account::AccountId::from_bytes([9; 32]),
            external_dest: RECIPIENT.to_vec(),
            requested_at: 1,
            completed: false,
        }
    }

    /// A proof for withdrawal 3 sitting at index 3 of an otherwise empty 20-level tree.
    fn proof_for(amount: u64) -> PhaseBReleaseProof {
        word32_proof(CHAIN, amount)
    }

    pub(crate) fn word32_proof(chain: &str, amount: u64) -> PhaseBReleaseProof {
        let key = phase_b_withdrawal_key(&phase_b_destination_domain(chain), &VAULT_ID, 3);
        let zeros = zero_hashes(WITHDRAWAL_TREE_DEPTH);
        let siblings: Vec<[u8; 32]> = zeros[..WITHDRAWAL_TREE_DEPTH].to_vec();
        let leaf = withdrawal_leaf(&key, &MINT, &RECIPIENT, amount);
        let root = withdrawal_root(leaf, &siblings, 3);
        PhaseBReleaseProof {
            statement: PhaseBEgressStatement {
                ace_chain_id: 7,
                destination: chain.into(),
                destination_domain: hex32(&phase_b_destination_domain(chain)),
                height: 11,
                block_hash: hex32(&[1; 32]),
                state_root: hex32(&[2; 32]),
                withdrawals_root: hex32(&root),
                deposits_root: hex32(&[6; 32]),
                deposit_leaf_count: 0,
                leaf_count: 4,
                finality: "Hard".into(),
            },
            withdrawal: PhaseBWithdrawalProof {
                withdrawal_id: 3,
                destination: chain.into(),
                destination_domain: hex32(&phase_b_destination_domain(chain)),
                withdrawal_key: hex32(&key),
                token: hex32(&MINT),
                recipient: hex32(&RECIPIENT),
                amount: amount.to_string(),
                leaf: hex32(&leaf),
                leaf_index: 3,
                proof: siblings.iter().map(hex32).collect(),
                withdrawals_root: hex32(&root),
                tree_depth: WITHDRAWAL_TREE_DEPTH as u32,
                completed: false,
            },
        }
    }

    #[test]
    fn a_matching_proof_becomes_a_release_call() {
        let release =
            solana_release_from_proof(&proof_for(5_000_000), &VAULT_ID, &record(5_000_000), &MINT, &RECIPIENT)
                .unwrap();
        assert_eq!(release.call.amount, 5_000_000);
        assert_eq!(release.call.proof.len(), WITHDRAWAL_TREE_DEPTH);
        assert_eq!(release.call.proof_index, 3);
        assert_eq!(
            release.call.withdrawal_id,
            phase_b_withdrawal_key(&phase_b_destination_domain(CHAIN), &VAULT_ID, 3)
        );
    }

    #[test]
    fn a_proof_for_another_payout_is_refused() {
        let ok = proof_for(5_000_000);
        // Different amount on the record.
        assert!(solana_release_from_proof(&ok, &VAULT_ID, &record(5_000_001), &MINT, &RECIPIENT).is_err());
        // Different recipient or token.
        assert!(solana_release_from_proof(&ok, &VAULT_ID, &record(5_000_000), &MINT, &[8; 32]).is_err());
        assert!(solana_release_from_proof(&ok, &VAULT_ID, &record(5_000_000), &[8; 32], &RECIPIENT).is_err());
        // Different withdrawal.
        let mut other = record(5_000_000);
        other.withdrawal_id = 4;
        assert!(solana_release_from_proof(&ok, &VAULT_ID, &other, &MINT, &RECIPIENT).is_err());
    }

    #[test]
    fn a_proof_that_does_not_reproduce_the_root_is_refused() {
        let mut bad = proof_for(5_000_000);
        bad.withdrawal.proof[0] = hex32(&[0xEE; 32]);
        let err =
            solana_release_from_proof(&bad, &VAULT_ID, &record(5_000_000), &MINT, &RECIPIENT).unwrap_err();
        assert!(err.to_string().contains("does not reproduce"), "{err}");
    }

    #[test]
    fn evm_encoded_leaves_are_refused() {
        // A leaf computed in some other encoding is not what the Solana vault verifies.
        let mut bad = proof_for(5_000_000);
        bad.withdrawal.leaf = hex32(&[0x77; 32]);
        let err =
            solana_release_from_proof(&bad, &VAULT_ID, &record(5_000_000), &MINT, &RECIPIENT).unwrap_err();
        assert!(err.to_string().contains("leaf encoding"), "{err}");
    }

    #[test]
    fn soft_finality_and_wrong_destination_are_refused() {
        let mut soft = proof_for(5_000_000);
        soft.statement.finality = "Soft".into();
        assert!(solana_release_from_proof(&soft, &VAULT_ID, &record(5_000_000), &MINT, &RECIPIENT).is_err());
        let mut wrong = proof_for(5_000_000);
        wrong.statement.destination = "ethereum".into();
        assert!(solana_release_from_proof(&wrong, &VAULT_ID, &record(5_000_000), &MINT, &RECIPIENT).is_err());
    }

    #[test]
    fn replay_key_must_be_the_destination_domain_key() {
        let mut bad = proof_for(5_000_000);
        bad.withdrawal.withdrawal_key = hex32(&[0x33; 32]);
        assert!(solana_release_from_proof(&bad, &VAULT_ID, &record(5_000_000), &MINT, &RECIPIENT).is_err());
    }

    /// A leaf keyed to another vault instance is not paid. A certificate for another vault is refused
    /// by the attestation check, which recomputes the digest with this vault's id (`select_attestations`).
    #[test]
    fn a_leaf_or_certificate_for_another_vault_is_refused() {
        let ok = proof_for(5_000_000);
        assert!(solana_release_from_proof(&ok, &[0x2D; 32], &record(5_000_000), &MINT, &RECIPIENT).is_err());
        let release = solana_release_from_proof(&ok, &VAULT_ID, &record(5_000_000), &MINT, &RECIPIENT).unwrap();
        let s = &ok.statement;
        let cert = PhaseBFinalityCertificate {
            ace_chain_id: s.ace_chain_id,
            destination_domain: phase_b_destination_domain(CHAIN),
            epoch: 1,
            height: s.height,
            block_hash: release.block_hash,
            state_root: release.state_root,
            withdrawals_root: release.withdrawals_root,
            scheme: ace_runtime::types::finality::PhaseBSigScheme::Ed25519,
            validators: vec![],
            attestations: vec![],
            deposits_root: release.deposits_root,
            ace_genesis_hash: [0; 32],
            vault_id: VAULT_ID,
            ace_timestamp_ms: 0,
        };
        assert!(certificate_matches(&cert, &release));

        // Its attestations count only when signed over the digest with this vault's id.
        use crate::solana_vault::{attestation_digest, header_digest, select_attestations, CommitteeMember, SolCertificate, VaultState};
        use ed25519_dalek::Signer;
        let key = SigningKey::from_bytes(&[0x51; 32]);
        let voter = [0x52; 32];
        let state = VaultState {
            governor: [0; 32],
            ace_chain_id: cert.ace_chain_id,
            ace_genesis_hash: cert.ace_genesis_hash,
            destination_domain: cert.destination_domain,
            rotation_delay: 1,
            hatch_delay: 1,
            unbond_delay: 1,
            escape_delay: 100,
            deployed_at: 0,
            epoch: cert.epoch,
            quorum_bps: 6_667,
            total_stake: 1,
            validators: vec![CommitteeMember { ace_id: voter, attestor: key.verifying_key().to_bytes(), stake: 1 }],
            last_commit_at: 0,
            last_commit_height: 0,
            last_withdrawals_root: [0; 32],
            last_deposits_root: [0; 32],
        };
        let sol_cert = SolCertificate {
            epoch: cert.epoch,
            height: cert.height,
            block_hash: cert.block_hash,
            state_root: cert.state_root,
            withdrawals_root: cert.withdrawals_root,
            deposits_root: cert.deposits_root,
            ace_timestamp_ms: cert.ace_timestamp_ms,
        };
        let vote_for = |vault_id: &[u8; 32]| {
            let header = header_digest(state.ace_chain_id, &state.ace_genesis_hash, &state.destination_domain, vault_id, &sol_cert);
            (voter, key.sign(&attestation_digest(&header, &voter)).to_bytes())
        };
        assert!(select_attestations(&state, &VAULT_ID, &sol_cert, &[vote_for(&VAULT_ID)]).is_ok());
        assert!(select_attestations(&state, &VAULT_ID, &sol_cert, &[vote_for(&[0x2D; 32])]).is_err());
    }

    #[test]
    fn a_frozen_vault_is_paid_against_its_last_commit() {
        let state = crate::solana_vault::VaultState {
            governor: [0; 32],
            ace_chain_id: 7,
            ace_genesis_hash: [0; 32],
            destination_domain: phase_b_destination_domain(CHAIN),
            rotation_delay: 1,
            hatch_delay: 1,
            unbond_delay: 1,
            escape_delay: 100,
            deployed_at: 0,
            epoch: 1,
            quorum_bps: 6_667,
            total_stake: 1,
            validators: vec![],
            last_commit_at: 1_000,
            last_commit_height: 42,
            last_withdrawals_root: [0; 32],
            last_deposits_root: [0; 32],
        };
        assert_eq!(frozen_proof_height(&state, 1_099), None);
        assert_eq!(frozen_proof_height(&state, 1_100), Some(42));
    }

    /// The oldest transaction touching the `released` PDA was taken as the payment, so a lamport
    /// transfer to the address before the release made the relayer refuse the withdrawal forever. The payment is the
    /// transaction whose inner instructions carry this withdrawal's Released event.
    #[tokio::test]
    async fn the_paying_transaction_is_found_by_its_released_event() {
        let program = [7u8; 32];
        let key = phase_b_withdrawal_key(&phase_b_destination_domain(CHAIN), &VAULT_ID, 3);
        let mut body = crate::solana_vault::EVENT_IX_TAG_LE.to_vec();
        body.extend_from_slice(&crate::solana_vault::event_discriminator("ReleasedEvent"));
        body.extend_from_slice(&key);
        body.extend_from_slice(&MINT);
        body.extend_from_slice(&RECIPIENT);
        body.extend_from_slice(&5u64.to_le_bytes());
        body.extend_from_slice(&1u64.to_le_bytes());
        body.extend_from_slice(&11u64.to_le_bytes());
        body.extend_from_slice(&[0u8; 32]);
        let id = pubkey_str(&program);
        let payment = bs58::encode([0xABu8; 64]).into_string();
        let transfer = bs58::encode([0xCDu8; 64]).into_string();
        let (url, rpc) = crate::ingress::tests::ace_stub(vec![
            // newest first: the release, then the lamport transfer that came before it
            json!([
                {"signature": payment, "slot": 9, "err": null},
                {"signature": transfer, "slot": 8, "err": null}
            ]),
            json!({"meta": {"innerInstructions": [{"index": 0, "instructions": [
                {"programId": id, "accounts": [], "data": bs58::encode(&body).into_string(), "stackHeight": 2},
            ]}]}}),
        ]);
        let client = SolanaVaultClient::new(url, program, "confirmed");
        let (signature, event) = client.released_payment(&key).await.unwrap().unwrap();
        assert_eq!(signature, [0xABu8; 64]);
        assert_eq!((event.mint, event.recipient, event.amount), (MINT, RECIPIENT, 5));
        assert_eq!(rpc.join().unwrap()[1]["params"][0], payment);
    }

    #[test]
    fn external_tx_hash_commits_to_the_signature() {
        assert_ne!(signature_digest(&[1; 64]), signature_digest(&[2; 64]));
        assert_eq!(signature_digest(&[1; 64]), signature_digest(&[1; 64]));
    }
}
