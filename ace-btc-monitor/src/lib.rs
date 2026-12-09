//! Independent, read-only Bitcoin bridge invariant monitor.

use ace_bitvm_exit::{ClaimStatus, ReimbursementClaim};
use ace_defi::bitcoin::{bridge_controls, vault_utxos, BitcoinLightClient};
use ace_defi::{CanonicalAssetId, ReserveAccounting};
use ace_model::state_tree::StateTree;
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum MonitorError {
    #[error("bridge state error: {0}")]
    Bridge(String),
    #[error("arithmetic overflow")]
    Overflow,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Alert {
    ReserveAccountingMismatch {
        inventory_sats: u64,
        accounting_sats: u64,
    },
    Insolvent {
        reserve_sats: u64,
        liabilities_sats: u64,
    },
    HeaderLag {
        ace_height: u32,
        bitcoin_core_height: u32,
    },
    SignersBelowThreshold {
        online: u16,
        threshold: u16,
    },
    UntrackedVaultSpend {
        txid: [u8; 32],
        vout: u32,
    },
    DepositClaimDelayed {
        blocks: u32,
    },
    PendingWithdrawalStale {
        slots: u64,
    },
    AnchorConflict,
    BitVmUnknownGraph {
        claim_id: [u8; 32],
        graph_id: [u8; 32],
    },
    BitVmDeadlineNear {
        claim_id: [u8; 32],
        blocks_remaining: u32,
    },
    BitVmOperatorResponseOverdue {
        claim_id: [u8; 32],
        deadline: u32,
    },
}

/// Audit BitVM2 claims from independently reconstructed Bitcoin state. This
/// function is intentionally separate from bridge accounting: an optimistic
/// graph must never be counted as spendable federated reserve.
pub fn audit_bitvm_claims(
    claims: &[ReimbursementClaim],
    approved_graph_ids: &[[u8; 32]],
    bitcoin_height: u32,
    deadline_warning_blocks: u32,
) -> Result<Vec<Alert>, MonitorError> {
    let mut alerts = Vec::new();
    for claim in claims {
        let claim_id = claim
            .id()
            .map_err(|error| MonitorError::Bridge(error.to_string()))?;
        if !approved_graph_ids.contains(&claim.graph_id) {
            alerts.push(Alert::BitVmUnknownGraph {
                claim_id,
                graph_id: claim.graph_id,
            });
        }
        match claim.status {
            ClaimStatus::Open if bitcoin_height <= claim.challenge_deadline => {
                let remaining = claim.challenge_deadline - bitcoin_height;
                if remaining <= deadline_warning_blocks {
                    alerts.push(Alert::BitVmDeadlineNear {
                        claim_id,
                        blocks_remaining: remaining,
                    });
                }
            }
            ClaimStatus::Challenged => {
                if let Some(deadline) = claim.response_deadline {
                    if bitcoin_height > deadline {
                        alerts.push(Alert::BitVmOperatorResponseOverdue { claim_id, deadline });
                    } else if deadline - bitcoin_height <= deadline_warning_blocks {
                        alerts.push(Alert::BitVmDeadlineNear {
                            claim_id,
                            blocks_remaining: deadline - bitcoin_height,
                        });
                    }
                }
            }
            _ => {}
        }
    }
    Ok(alerts)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternalObservation {
    pub bitcoin_core_height: u32,
    pub signer_online: u16,
    /// Outpoints which Bitcoin Core reports spent, independently of ACE RPC.
    pub spent_vault_outpoints: Vec<([u8; 32], u32)>,
    pub oldest_unclaimed_deposit_blocks: Option<u32>,
    pub max_deposit_claim_delay_blocks: u32,
    pub oldest_pending_withdrawal_slots: Option<u64>,
    pub max_pending_withdrawal_slots: u64,
    pub anchor_conflict: bool,
}

pub fn audit(
    state: &StateTree,
    obtc: CanonicalAssetId,
    signer_threshold: u16,
    observation: &ExternalObservation,
) -> Result<Vec<Alert>, MonitorError> {
    let utxos = vault_utxos(state).map_err(|e| MonitorError::Bridge(e.to_string()))?;
    let inventory_sats =
        utxos
            .iter()
            .filter(|utxo| !utxo.confirmed_spent)
            .try_fold(0u64, |sum, utxo| {
                sum.checked_add(utxo.value_sats)
                    .ok_or(MonitorError::Overflow)
            })?;
    let accounting_sats = ReserveAccounting::reserve_total(state, &obtc)
        .map_err(|e| MonitorError::Bridge(e.to_string()))?;
    let active = ReserveAccounting::active_supply(state, &obtc)
        .map_err(|e| MonitorError::Bridge(e.to_string()))?;
    let pending = ReserveAccounting::pending_withdrawal(state, &obtc)
        .map_err(|e| MonitorError::Bridge(e.to_string()))?;
    let liabilities = active.checked_add(pending).ok_or(MonitorError::Overflow)?;
    let mut alerts = Vec::new();
    if inventory_sats != accounting_sats {
        alerts.push(Alert::ReserveAccountingMismatch {
            inventory_sats,
            accounting_sats,
        });
    }
    if inventory_sats < liabilities {
        alerts.push(Alert::Insolvent {
            reserve_sats: inventory_sats,
            liabilities_sats: liabilities,
        });
    }
    if let Some(tip) =
        BitcoinLightClient::tip(state).map_err(|e| MonitorError::Bridge(e.to_string()))?
    {
        if observation.bitcoin_core_height > tip.height.saturating_add(2) {
            alerts.push(Alert::HeaderLag {
                ace_height: tip.height,
                bitcoin_core_height: observation.bitcoin_core_height,
            });
        }
    }
    if observation.signer_online < signer_threshold {
        alerts.push(Alert::SignersBelowThreshold {
            online: observation.signer_online,
            threshold: signer_threshold,
        });
    }
    for (txid, vout) in &observation.spent_vault_outpoints {
        if let Some(utxo) = utxos
            .iter()
            .find(|utxo| utxo.txid == *txid && utxo.vout == *vout)
        {
            if utxo.spent_by.is_none() {
                alerts.push(Alert::UntrackedVaultSpend {
                    txid: *txid,
                    vout: *vout,
                });
            }
        }
    }
    if observation
        .oldest_unclaimed_deposit_blocks
        .is_some_and(|blocks| blocks > observation.max_deposit_claim_delay_blocks)
    {
        alerts.push(Alert::DepositClaimDelayed {
            blocks: observation.oldest_unclaimed_deposit_blocks.unwrap(),
        });
    }
    if observation
        .oldest_pending_withdrawal_slots
        .is_some_and(|slots| slots > observation.max_pending_withdrawal_slots)
    {
        alerts.push(Alert::PendingWithdrawalStale {
            slots: observation.oldest_pending_withdrawal_slots.unwrap(),
        });
    }
    if observation.anchor_conflict {
        alerts.push(Alert::AnchorConflict);
    }
    let _ = bridge_controls(state).map_err(|e| MonitorError::Bridge(e.to_string()))?;
    Ok(alerts)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ace_bitvm_exit::{
        GraphManifest, PegOutPublicInputs, ProofProgram, ReimbursementClaim, TransactionTemplate,
        GROTH16_BN254, PROTOCOL_VERSION,
    };

    #[test]
    fn operational_failures_are_reported_without_mutating_consensus_state() {
        let state = StateTree::new();
        let root_before = state.compute_root();
        let alerts = audit(
            &state,
            CanonicalAssetId([1; 32]),
            2,
            &ExternalObservation {
                bitcoin_core_height: 0,
                signer_online: 1,
                spent_vault_outpoints: vec![],
                oldest_unclaimed_deposit_blocks: Some(7),
                max_deposit_claim_delay_blocks: 6,
                oldest_pending_withdrawal_slots: Some(101),
                max_pending_withdrawal_slots: 100,
                anchor_conflict: true,
            },
        )
        .unwrap();
        assert!(alerts
            .iter()
            .any(|alert| matches!(alert, Alert::SignersBelowThreshold { .. })));
        assert!(alerts.contains(&Alert::DepositClaimDelayed { blocks: 7 }));
        assert!(alerts.contains(&Alert::PendingWithdrawalStale { slots: 101 }));
        assert!(alerts.contains(&Alert::AnchorConflict));
        assert_eq!(state.compute_root(), root_before);
    }

    #[test]
    fn bitvm_watchtower_warns_before_permissionless_challenge_deadline() {
        let graph = GraphManifest {
            protocol_version: PROTOCOL_VERSION,
            network: 3,
            vault_version: 9,
            setup_id: [1; 32],
            operator_key: [2; 32],
            verifier_set_commitment: [13; 32],
            upstream_graph_commitment: [3; 32],
            program: ProofProgram {
                proof_system: GROTH16_BN254,
                verifying_key_hash: [4; 32],
                verifier_program_hash: [5; 32],
                chunk_count: 1,
                chunk_merkle_root: [6; 32],
            },
            challenge_window_blocks: 10,
            response_window_blocks: 3,
            transactions: vec![
                TransactionTemplate {
                    label: "kickoff".into(),
                    template_hash: [7; 32],
                    spends: vec![],
                    csv_blocks: 0,
                },
                TransactionTemplate {
                    label: "challenge".into(),
                    template_hash: [8; 32],
                    spends: vec![0],
                    csv_blocks: 0,
                },
                TransactionTemplate {
                    label: "disprove/0".into(),
                    template_hash: [9; 32],
                    spends: vec![1],
                    csv_blocks: 0,
                },
                TransactionTemplate {
                    label: "reimburse".into(),
                    template_hash: [10; 32],
                    spends: vec![0],
                    csv_blocks: 10,
                },
            ],
        };
        let inputs = PegOutPublicInputs {
            protocol_version: PROTOCOL_VERSION,
            ace_chain_id: 7,
            bitcoin_network: 3,
            ace_height: 2,
            ace_block_hash: [11; 32],
            ace_finality_certificate_hash: [12; 32],
            ace_validator_set_commitment: [13; 32],
            bridge_account_id: *ace_defi::bridge_authority_id().as_bytes(),
            pre_state_root: [14; 32],
            post_state_root: [15; 32],
            withdrawal_id: 1,
            withdrawal_record_hash: [16; 32],
            recipient_script_hash: [17; 32],
            gross_amount_sats: 20_000,
            operator_payout_txid: [18; 32],
            operator_payout_vout: 0,
            operator_payout_sats: 19_000,
            operator_payout_block_hash: [19; 32],
            operator_payout_block_height: 90,
            operator_payout_tx_index: 0,
            data_availability_commitment: [20; 32],
            ace_tx_count: 1,
        };
        let claim = ReimbursementClaim::open(inputs, [21; 32], &graph, 20_000, 100).unwrap();
        let alerts = audit_bitvm_claims(&[claim], &[graph.id().unwrap()], 108, 2).unwrap();
        assert!(matches!(
            alerts.as_slice(),
            [Alert::BitVmDeadlineNear {
                blocks_remaining: 2,
                ..
            }]
        ));
    }
}
