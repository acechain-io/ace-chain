//! Transaction validation before mempool admission.
//!
//! Wraps ace-runtime's `verify_payload_binding` for attestation checks
//! and validates transaction format including domain chain_id.

use ace_engine::executor::{TransactionOp, OP_APPROVE_VALIDATOR, OP_EXIT_VALIDATOR};
use ace_model::account::AccountId;
use ace_runtime::config::MAX_NATIVE_TX_WIRE_BYTES;
use ace_runtime::crypto::attestation::verify_payload_binding;
use ace_runtime::types::transaction::Transaction;

use crate::error::MempoolError;

/// Stateless transaction validator.
///
/// Performs lightweight checks suitable for mempool admission:
/// - Non-empty payload
/// - Payload binding: `SHA-256(payload) == attestation.obj_hash`
/// - Domain chain_id matches the node's expected chain_id
///
/// Does NOT verify the HMAC credential (that requires the user's
/// attestation key; full binding is proven in Phase 2 via Groth16).
pub struct TransactionValidator;

/// Maximum slot drift allowed between tx domain.slot and current slot.
const SLOT_TOLERANCE: u64 = 100;
/// Default max wire size when config gives 0 (production must never rely on "no limit").
const DEFAULT_MAX_TX_BYTES: usize = MAX_NATIVE_TX_WIRE_BYTES;

impl TransactionValidator {
    /// Validate a transaction for mempool admission.
    ///
    /// `expected_chain_id` of 0 skips the chain_id check.
    /// `max_tx_bytes` of 0 uses `DEFAULT_MAX_TX_BYTES`; do not use 0 in production to mean "no limit".
    pub fn validate(
        tx: &Transaction,
        expected_chain_id: u32,
        max_tx_bytes: usize,
    ) -> Result<(), MempoolError> {
        // Check 1: non-empty payload
        if tx.payload.is_empty() {
            return Err(MempoolError::EmptyPayload);
        }

        // Check 2: full transaction size limit (0 => use default so we never disable the check)
        let effective_max = if max_tx_bytes == 0 {
            DEFAULT_MAX_TX_BYTES
        } else {
            max_tx_bytes
        };
        let wire_size = tx.wire_size();
        if wire_size > effective_max {
            return Err(MempoolError::PayloadTooLarge {
                size: wire_size,
                max: effective_max,
            });
        }

        // Check 3: payload binding (SHA-256)
        if !verify_payload_binding(&tx.attestation, &tx.payload) {
            return Err(MempoolError::PayloadBindingMismatch);
        }

        // Check 4: domain chain_id
        if expected_chain_id != 0 && tx.attestation.domain.chain_id != expected_chain_id {
            return Err(MempoolError::InvalidChainId {
                expected: expected_chain_id,
                got: tx.attestation.domain.chain_id,
            });
        }

        // Check 5: an atomic batch before its activation slot (`atomic_batch_active`, decided 2026-12-12).
        // Defence in depth across two independent boundaries:
        // - the consensus rule in node execution (`execute_transactions_with_fees`, Phase 1) fails such a batch
        //   before the fee, so a proposer that skips this mempool cannot include one with any effect;
        // - this node-local admission policy keeps such a batch out of the pool and of peer relays. Execution alone
        //   cannot do that: it fails the batch free of charge, so without this check anyone could fill blocks with
        //   signed 0x69 transactions at no cost before activation. Admission alone cannot replace the consensus
        //   rule, because a proposer need not run it.
        if tx.payload.first() == Some(&ace_engine::executor::OP_ATOMIC_BATCH)
            && !ace_runtime::config::atomic_batch_active(&tx.attestation.domain)
        {
            return Err(MempoolError::ValidationError(
                "atomic batch is not active on this chain".into(),
            ));
        }

        // Check 6: a transaction declaring more EVM gas than a block holds is never proposed, and while pooled it
        // holds back its sender's later nonces. Only an atomic batch can: one EVM call declares at most half a block.
        let declared = ace_n_vm::evm::engine::evm_tx_gas_limit(&tx.payload);
        if declared > ace_n_vm::evm::engine::BLOCK_EVM_GAS_LIMIT {
            return Err(MempoolError::ValidationError(format!(
                "declares {declared} EVM gas, more than the {} a block holds",
                ace_n_vm::evm::engine::BLOCK_EVM_GAS_LIMIT
            )));
        }

        Ok(())
    }

    /// Reject doomed `OP_APPROVE_VALIDATOR` / `OP_EXIT_VALIDATOR` before mempool admission.
    pub fn validate_approve_validator(
        tx: &Transaction,
        founder_id_com: Option<AccountId>,
    ) -> Result<(), MempoolError> {
        let op = tx.payload.first().copied();
        if op != Some(OP_APPROVE_VALIDATOR) && op != Some(OP_EXIT_VALIDATOR) {
            return Ok(());
        }
        match TransactionOp::decode(&tx.payload) {
            Ok(TransactionOp::ApproveValidator { .. }) => {
                let founder = founder_id_com.ok_or_else(|| {
                    MempoolError::ValidationError(
                        "validator admission is disabled (no founder_id_com in genesis)".into(),
                    )
                })?;
                let sender = AccountId::from_bytes(tx.attestation.idcom);
                if sender != founder {
                    return Err(MempoolError::ValidationError(format!(
                        "OP_APPROVE_VALIDATOR sender {} is not the founder",
                        hex::encode(sender.0)
                    )));
                }
                Ok(())
            }
            Ok(TransactionOp::ExitValidator { target_id_com, .. }) => {
                let sender = AccountId::from_bytes(tx.attestation.idcom);
                if sender == target_id_com {
                    return Ok(());
                }
                let founder = founder_id_com.ok_or_else(|| {
                    MempoolError::ValidationError(
                        "third-party validator exit requires founder_id_com in genesis".into(),
                    )
                })?;
                if sender != founder {
                    return Err(MempoolError::ValidationError(format!(
                        "OP_EXIT_VALIDATOR sender {} is neither the target nor the founder",
                        hex::encode(sender.0)
                    )));
                }
                Ok(())
            }
            Ok(_) => Err(MempoolError::ValidationError(
                "unexpected opcode after validator set-change prefix".into(),
            )),
            Err(e) => Err(MempoolError::ValidationError(e.to_string())),
        }
    }

    /// Validate that a transaction's domain.slot is within tolerance of the
    /// current slot. At genesis (current_slot == 0), only slots in [0, SLOT_TOLERANCE] are allowed.
    pub fn validate_slot(tx: &Transaction, current_slot: u64) -> Result<(), MempoolError> {
        let tx_slot = tx.attestation.domain.slot as u64;
        let lo = current_slot.saturating_sub(SLOT_TOLERANCE);
        let hi = current_slot + SLOT_TOLERANCE;
        if tx_slot < lo || tx_slot > hi {
            return Err(MempoolError::SlotOutOfRange {
                tx_slot: tx.attestation.domain.slot,
                current: current_slot,
                tolerance: SLOT_TOLERANCE,
            });
        }
        Ok(())
    }
}
