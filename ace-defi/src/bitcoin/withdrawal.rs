//! Consensus state machine for deterministic Bitcoin peg-out batches.

use ace_model::account::AccountId;
use ace_model::state_tree::StateTree;
use bitcoin::absolute::LockTime;
use bitcoin::consensus::serialize;
use bitcoin::hashes::Hash as _;
use bitcoin::transaction::Version;
use bitcoin::{Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Witness};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::canonical::{domain_slot, get_record, put_record, CanonicalAssetRegistry};
use crate::error::BridgeError;
use crate::reserve::ReserveAccounting;
use crate::types::{ExternalAsset, ExternalChain};

use super::deposit::{
    append_vault_utxo, confirm_vault_utxo_spent, mark_vault_utxo_spent, release_vault_utxo,
    replace_vault_utxo_spender, verify_transaction_inclusion,
};
use super::{active_vault, vault_by_version, BitcoinNetwork, VaultUtxo};

const WITHDRAWAL_DOMAIN: &[u8] = b"btc:withdrawal:v1:";
const BATCH_DOMAIN: &[u8] = b"btc:withdrawal-batch:v1:";
const DUST_SATS: u64 = 546;
const MAX_WITHDRAWALS_PER_BATCH: usize = 255;
const MAX_INPUTS_PER_BATCH: usize = 255;
pub const UNSIGNED_BATCH_EXPIRY_SLOTS: u64 = 100;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BitcoinWithdrawalStatus {
    Requested,
    Batched,
    Signing,
    Broadcast,
    Finalized,
    Expired,
    /// Replaced by a higher-fee BIP-125 child. Signers must ignore this batch,
    /// but finalize still accepts it if this txid wins on Bitcoin.
    Superseded,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BitcoinWithdrawal {
    pub withdrawal_id: u64,
    pub sender: AccountId,
    pub destination_script: Vec<u8>,
    pub amount_sats: u64,
    pub fee_budget_sats: u64,
    pub vault_version: u32,
    pub requested_at: u64,
    pub status: BitcoinWithdrawalStatus,
    pub batch_txid: Option<[u8; 32]>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BitcoinWithdrawalBatch {
    pub txid: [u8; 32],
    pub withdrawal_ids: Vec<u64>,
    pub input_outpoints: Vec<([u8; 32], u32)>,
    pub unsigned_transaction: Vec<u8>,
    pub fee_sats: u64,
    pub vault_version: u32,
    pub status: BitcoinWithdrawalStatus,
    pub created_at: u64,
    pub updated_at: u64,
    /// Root transaction of an RBF family. The root points to itself.
    pub rbf_root: [u8; 32],
    pub replaces: Option<[u8; 32]>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BtcWithdrawalProof {
    pub network: BitcoinNetwork,
    pub block_hash: [u8; 32],
    pub tx_index: u32,
    pub merkle_branch: Vec<[u8; 32]>,
    pub raw_transaction: Vec<u8>,
}

/// Commitment used by ZK-ACE/BitVM2.  Only immutable request fields are
/// included, so normal batching/status transitions cannot change the proof
/// statement after the user authorizes a peg-out.
pub fn bitcoin_withdrawal_commitment(withdrawal: &BitcoinWithdrawal) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"ace/bitcoin/withdrawal/v1");
    hasher.update(withdrawal.withdrawal_id.to_le_bytes());
    hasher.update(withdrawal.sender.as_bytes());
    hasher.update((withdrawal.destination_script.len() as u64).to_le_bytes());
    hasher.update(&withdrawal.destination_script);
    hasher.update(withdrawal.amount_sats.to_le_bytes());
    hasher.update(withdrawal.fee_budget_sats.to_le_bytes());
    hasher.update(withdrawal.vault_version.to_le_bytes());
    hasher.update(withdrawal.requested_at.to_le_bytes());
    hasher.finalize().into()
}

#[allow(clippy::too_many_arguments)]
pub fn request_bitcoin_withdrawal(
    state: &mut StateTree,
    sender: &AccountId,
    intent_id: [u8; 32],
    canonical_asset: crate::CanonicalAssetId,
    amount_sats: u64,
    fee_budget_sats: u64,
    destination_script: Vec<u8>,
    current_slot: u64,
    withdrawal_id: u64,
) -> Result<BitcoinWithdrawal, BridgeError> {
    let snapshot = state.snapshot();
    let result = (|| {
        super::check_withdraw_requests_enabled(state)?;
        // A batch may charge a request its whole fee budget, so the payout
        // left after the full budget must still be a standard output.
        if fee_budget_sats == 0
            || amount_sats
                .checked_sub(fee_budget_sats)
                .is_none_or(|net| net < DUST_SATS)
        {
            return Err(BridgeError::InvalidAmount);
        }
        let script = bitcoin::Script::from_bytes(&destination_script);
        if !(script.is_p2pkh()
            || script.is_p2sh()
            || script.is_p2wpkh()
            || script.is_p2wsh()
            || script.is_p2tr())
        {
            return Err(BridgeError::InvalidDestination(
                "Bitcoin destination must be a standard payment scriptPubKey".into(),
            ));
        }
        let vault = active_vault(state)?
            .ok_or_else(|| BridgeError::InvalidDestination("no active Bitcoin vault".into()))?;
        crate::withdraw::request_oasset_withdrawal_inner(
            state,
            sender,
            intent_id,
            canonical_asset,
            amount_sats,
            ExternalAsset::Native(ExternalChain::Bitcoin),
            destination_script.clone(),
            current_slot,
            withdrawal_id,
        )?;
        let withdrawal = BitcoinWithdrawal {
            withdrawal_id,
            sender: *sender,
            destination_script,
            amount_sats,
            fee_budget_sats,
            vault_version: vault.version,
            requested_at: current_slot,
            status: BitcoinWithdrawalStatus::Requested,
            batch_txid: None,
        };
        super::record_exit_requested(
            state,
            withdrawal.withdrawal_id,
            bitcoin_withdrawal_commitment(&withdrawal),
            withdrawal.amount_sats,
        )?;
        put_record(state, &withdrawal_slot(withdrawal_id), &withdrawal)?;
        Ok(withdrawal)
    })();
    if result.is_err() {
        state.rollback(snapshot);
    }
    result
}

pub fn bitcoin_withdrawal(
    state: &StateTree,
    id: u64,
) -> Result<Option<BitcoinWithdrawal>, BridgeError> {
    get_record(state, &withdrawal_slot(id))
}

pub fn bitcoin_withdrawal_batch(
    state: &StateTree,
    txid: [u8; 32],
) -> Result<Option<BitcoinWithdrawalBatch>, BridgeError> {
    get_record(state, &batch_slot(&txid))
}

/// Build the one canonical unsigned transaction for a withdrawal set. Inputs
/// are selected by `(txid, vout)` order and every output is deterministic.
pub fn build_withdrawal_batch(
    state: &mut StateTree,
    vault_version: u32,
    withdrawal_ids: &[u64],
    fee_sats: u64,
    current_slot: u64,
) -> Result<BitcoinWithdrawalBatch, BridgeError> {
    let snapshot = state.snapshot();
    let result =
        build_withdrawal_batch_inner(state, vault_version, withdrawal_ids, fee_sats, current_slot);
    if result.is_err() {
        state.rollback(snapshot);
    }
    result
}

fn build_withdrawal_batch_inner(
    state: &mut StateTree,
    vault_version: u32,
    withdrawal_ids: &[u64],
    fee_sats: u64,
    current_slot: u64,
) -> Result<BitcoinWithdrawalBatch, BridgeError> {
    if withdrawal_ids.is_empty() || fee_sats == 0 {
        return Err(BridgeError::InvalidAmount);
    }
    if withdrawal_ids.len() > MAX_WITHDRAWALS_PER_BATCH {
        return Err(BridgeError::RiskLimitExceeded(format!(
            "Bitcoin withdrawal batch exceeds {MAX_WITHDRAWALS_PER_BATCH} withdrawals"
        )));
    }
    if withdrawal_ids.windows(2).any(|pair| pair[0] >= pair[1]) {
        return Err(BridgeError::WithdrawalNotFound(
            "withdrawal ids must be unique and strictly increasing".into(),
        ));
    }
    let vault = vault_by_version(state, vault_version)?
        .ok_or_else(|| BridgeError::InvalidDestination("unknown Bitcoin vault version".into()))?;
    let mut withdrawals = Vec::with_capacity(withdrawal_ids.len());
    let mut payout = 0u64;
    let mut fee_budget = 0u64;
    for id in withdrawal_ids {
        let withdrawal = bitcoin_withdrawal(state, *id)?
            .ok_or_else(|| BridgeError::WithdrawalNotFound(id.to_string()))?;
        // Any registered vault version may pay a requested withdrawal, so the
        // pre-rotation reserve still backs withdrawals requested afterwards.
        if withdrawal.status != BitcoinWithdrawalStatus::Requested {
            return Err(BridgeError::WithdrawalNotFound(format!(
                "withdrawal {id} is not batchable"
            )));
        }
        payout = payout
            .checked_add(withdrawal.amount_sats)
            .ok_or(BridgeError::ArithmeticOverflow)?;
        fee_budget = fee_budget
            .checked_add(withdrawal.fee_budget_sats)
            .ok_or(BridgeError::ArithmeticOverflow)?;
        withdrawals.push(withdrawal);
    }
    if fee_sats > fee_budget {
        return Err(BridgeError::RiskLimitExceeded(
            "batch fee exceeds user-authorized fee budgets".into(),
        ));
    }
    // The requested amount is gross: the Bitcoin output receives the gross
    // amount minus its deterministic fee share. This prevents miner fees from
    // silently consuming backing that still supports circulating oBTC.
    let needed = payout;
    // Only the live set is read: confirmed-spent history must not make batch
    // construction more expensive over time. `live_vault_utxos` is already
    // ordered by outpoint, so selection stays deterministic.
    let available: Vec<_> = super::deposit::live_vault_utxos_unsorted(state)?
        .into_iter()
        .filter(|utxo| {
            utxo.spent_by.is_none()
                && utxo.vault_version == vault.version
                && utxo.script_pubkey == vault.script_pubkey
        })
        .collect();
    let (selected, input_total) = select_vault_inputs(available, needed)?;
    let mut remaining_fee = fee_sats;
    let mut outputs = Vec::with_capacity(withdrawals.len() + 1);
    for withdrawal in &withdrawals {
        let charged_fee = remaining_fee.min(withdrawal.fee_budget_sats);
        remaining_fee -= charged_fee;
        let net = withdrawal.amount_sats - charged_fee;
        if net < DUST_SATS {
            return Err(BridgeError::InvalidAmount);
        }
        outputs.push(TxOut {
            value: Amount::from_sat(net),
            script_pubkey: ScriptBuf::from_bytes(withdrawal.destination_script.clone()),
        });
    }
    if remaining_fee != 0 {
        return Err(BridgeError::RiskLimitExceeded(
            "batch fee allocation exceeds fee budgets".into(),
        ));
    }
    let change = input_total - needed;
    if change != 0 {
        outputs.push(TxOut {
            value: Amount::from_sat(change),
            script_pubkey: ScriptBuf::from_bytes(vault.script_pubkey.clone()),
        });
    }
    let effective_fee = fee_sats;
    if effective_fee > fee_budget {
        return Err(BridgeError::RiskLimitExceeded(
            "fee including dust remainder exceeds user budgets".into(),
        ));
    }
    let tx = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: selected
            .iter()
            .map(|utxo| TxIn {
                previous_output: OutPoint {
                    txid: Txid::from_byte_array(utxo.txid),
                    vout: utxo.vout,
                },
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::new(),
            })
            .collect(),
        output: outputs,
    };
    let txid = tx.compute_txid().to_byte_array();
    for withdrawal in &mut withdrawals {
        withdrawal.status = BitcoinWithdrawalStatus::Batched;
        withdrawal.batch_txid = Some(txid);
        put_record(
            state,
            &withdrawal_slot(withdrawal.withdrawal_id),
            withdrawal,
        )?;
    }
    for utxo in &selected {
        mark_vault_utxo_spent(state, utxo.txid, utxo.vout, txid)?;
    }
    let batch = BitcoinWithdrawalBatch {
        txid,
        withdrawal_ids: withdrawal_ids.to_vec(),
        input_outpoints: selected.iter().map(|u| (u.txid, u.vout)).collect(),
        unsigned_transaction: serialize(&tx),
        fee_sats: effective_fee,
        vault_version: vault.version,
        status: BitcoinWithdrawalStatus::Batched,
        created_at: current_slot,
        updated_at: current_slot,
        rbf_root: txid,
        replaces: None,
    };
    put_record(state, &batch_slot(&txid), &batch)?;
    Ok(batch)
}

/// The inputs a batch paying `needed` sats spends, and their total. `available`
/// holds the unreserved outputs of one vault version. The largest
/// `MAX_INPUTS_PER_BATCH` are kept so dust deposits cannot crowd out spendable
/// value, then added in outpoint order until they cover `needed` with no change
/// or with change of at least dust. The bridge service forms batches with the
/// same function, so it only submits sets the ledger accepts.
pub fn select_vault_inputs(
    mut available: Vec<VaultUtxo>,
    needed: u64,
) -> Result<(Vec<VaultUtxo>, u64), BridgeError> {
    if available.len() > MAX_INPUTS_PER_BATCH {
        available.select_nth_unstable_by_key(MAX_INPUTS_PER_BATCH, |utxo| {
            (std::cmp::Reverse(utxo.value_sats), utxo.txid, utxo.vout)
        });
        available.truncate(MAX_INPUTS_PER_BATCH);
    }
    available.sort_by_key(|utxo| (utxo.txid, utxo.vout));
    let mut selected = Vec::new();
    let mut input_total = 0u64;
    for utxo in available {
        input_total = input_total
            .checked_add(utxo.value_sats)
            .ok_or(BridgeError::ArithmeticOverflow)?;
        selected.push(utxo);
        if input_total >= needed && (input_total == needed || input_total - needed >= DUST_SATS) {
            break;
        }
    }
    if input_total < needed {
        return Err(BridgeError::InsufficientReserve {
            have: input_total,
            need: needed,
        });
    }
    let change = input_total - needed;
    if change != 0 && change < DUST_SATS {
        return Err(BridgeError::InsufficientReserve {
            have: input_total,
            need: needed.saturating_add(DUST_SATS),
        });
    }
    Ok((selected, input_total))
}

/// Create an authorized BIP-125 replacement. It spends exactly the same inputs
/// and changes only deterministic payout amounts within the users' aggregate
/// fee budgets. Both txids remain acceptable proofs because only one can be
/// mined; withdrawal finalization supplies the family-wide replay guard.
pub fn replace_withdrawal_batch(
    state: &mut StateTree,
    previous_txid: [u8; 32],
    new_fee_sats: u64,
    current_slot: u64,
) -> Result<BitcoinWithdrawalBatch, BridgeError> {
    super::check_signing_enabled(state)?;
    let snapshot = state.snapshot();
    let result = (|| {
        let previous: BitcoinWithdrawalBatch = get_record(state, &batch_slot(&previous_txid))?
            .ok_or_else(|| BridgeError::WithdrawalNotFound(hex::encode(previous_txid)))?;
        if !matches!(
            previous.status,
            BitcoinWithdrawalStatus::Signing | BitcoinWithdrawalStatus::Broadcast
        ) || new_fee_sats <= previous.fee_sats
        {
            return Err(BridgeError::WithdrawalNotFound(
                "RBF requires an unfinalized signed/broadcast batch and a higher fee".into(),
            ));
        }
        let old_tx: Transaction = bitcoin::consensus::deserialize(&previous.unsigned_transaction)
            .map_err(|e| BridgeError::Serialization(e.to_string()))?;
        let mut withdrawals = Vec::with_capacity(previous.withdrawal_ids.len());
        let mut total_budget = 0u64;
        let mut gross = 0u64;
        for id in &previous.withdrawal_ids {
            let withdrawal = bitcoin_withdrawal(state, *id)?
                .ok_or_else(|| BridgeError::WithdrawalNotFound(id.to_string()))?;
            if withdrawal.status == BitcoinWithdrawalStatus::Finalized {
                return Err(BridgeError::WithdrawalAlreadyCompleted(id.to_string()));
            }
            total_budget = total_budget
                .checked_add(withdrawal.fee_budget_sats)
                .ok_or(BridgeError::ArithmeticOverflow)?;
            gross = gross
                .checked_add(withdrawal.amount_sats)
                .ok_or(BridgeError::ArithmeticOverflow)?;
            withdrawals.push(withdrawal);
        }
        if new_fee_sats > total_budget {
            return Err(BridgeError::RiskLimitExceeded(
                "replacement fee exceeds user-authorized fee budgets".into(),
            ));
        }
        let input_total = old_tx
            .output
            .iter()
            .try_fold(previous.fee_sats, |sum, output| {
                sum.checked_add(output.value.to_sat())
                    .ok_or(BridgeError::ArithmeticOverflow)
            })?;
        let vault = vault_by_version(state, previous.vault_version)?.ok_or_else(|| {
            BridgeError::InvalidDestination("batch vault version is unknown".into())
        })?;
        let mut remaining_fee = new_fee_sats;
        let mut outputs = Vec::with_capacity(withdrawals.len() + 1);
        for withdrawal in &withdrawals {
            let charged = remaining_fee.min(withdrawal.fee_budget_sats);
            remaining_fee -= charged;
            let net = withdrawal
                .amount_sats
                .checked_sub(charged)
                .ok_or(BridgeError::InvalidAmount)?;
            if net < DUST_SATS {
                return Err(BridgeError::InvalidAmount);
            }
            outputs.push(TxOut {
                value: Amount::from_sat(net),
                script_pubkey: ScriptBuf::from_bytes(withdrawal.destination_script.clone()),
            });
        }
        if remaining_fee != 0 {
            return Err(BridgeError::InvalidAmount);
        }
        let change = input_total
            .checked_sub(gross)
            .ok_or(BridgeError::ArithmeticOverflow)?;
        if change >= DUST_SATS {
            outputs.push(TxOut {
                value: Amount::from_sat(change),
                script_pubkey: ScriptBuf::from_bytes(vault.script_pubkey),
            });
        } else if change != 0 {
            return Err(BridgeError::InvalidAmount);
        }
        let tx = Transaction {
            version: old_tx.version,
            lock_time: old_tx.lock_time,
            input: old_tx.input,
            output: outputs,
        };
        let txid = tx.compute_txid().to_byte_array();
        if get_record::<BitcoinWithdrawalBatch>(state, &batch_slot(&txid))?.is_some() {
            return Err(BridgeError::WithdrawalNotFound(
                "replacement transaction already exists".into(),
            ));
        }
        for (input_txid, vout) in &previous.input_outpoints {
            replace_vault_utxo_spender(state, *input_txid, *vout, previous_txid, txid)?;
        }
        for withdrawal in &mut withdrawals {
            withdrawal.batch_txid = Some(txid);
            withdrawal.status = BitcoinWithdrawalStatus::Signing;
            put_record(
                state,
                &withdrawal_slot(withdrawal.withdrawal_id),
                withdrawal,
            )?;
        }
        let mut superseded = previous.clone();
        superseded.status = BitcoinWithdrawalStatus::Superseded;
        superseded.updated_at = current_slot;
        put_record(state, &batch_slot(&previous_txid), &superseded)?;
        let batch = BitcoinWithdrawalBatch {
            txid,
            withdrawal_ids: previous.withdrawal_ids,
            input_outpoints: previous.input_outpoints,
            unsigned_transaction: serialize(&tx),
            fee_sats: new_fee_sats,
            vault_version: previous.vault_version,
            status: BitcoinWithdrawalStatus::Signing,
            created_at: current_slot,
            updated_at: current_slot,
            rbf_root: previous.rbf_root,
            replaces: Some(previous_txid),
        };
        put_record(state, &batch_slot(&txid), &batch)?;
        Ok(batch)
    })();
    if result.is_err() {
        state.rollback(snapshot);
    }
    result
}

/// Release a batch only while no signature share could have escaped.
pub fn expire_unsigned_batch(
    state: &mut StateTree,
    txid: [u8; 32],
    current_slot: u64,
) -> Result<(), BridgeError> {
    let snapshot = state.snapshot();
    let result = (|| {
        let mut batch: BitcoinWithdrawalBatch = get_record(state, &batch_slot(&txid))?
            .ok_or_else(|| BridgeError::WithdrawalNotFound(hex::encode(txid)))?;
        if batch.status != BitcoinWithdrawalStatus::Batched
            || current_slot < batch.created_at.saturating_add(UNSIGNED_BATCH_EXPIRY_SLOTS)
        {
            return Err(BridgeError::WithdrawalNotFound(
                "batch is not safely expirable".into(),
            ));
        }
        for (input_txid, vout) in &batch.input_outpoints {
            release_vault_utxo(state, *input_txid, *vout, txid)?;
        }
        for id in &batch.withdrawal_ids {
            let mut withdrawal = bitcoin_withdrawal(state, *id)?
                .ok_or_else(|| BridgeError::WithdrawalNotFound(id.to_string()))?;
            if withdrawal.batch_txid != Some(txid)
                || withdrawal.status != BitcoinWithdrawalStatus::Batched
            {
                return Err(BridgeError::WithdrawalNotFound(
                    "withdrawal no longer belongs to batch".into(),
                ));
            }
            withdrawal.status = BitcoinWithdrawalStatus::Requested;
            withdrawal.batch_txid = None;
            put_record(state, &withdrawal_slot(*id), &withdrawal)?;
        }
        batch.status = BitcoinWithdrawalStatus::Expired;
        batch.updated_at = current_slot;
        put_record(state, &batch_slot(&txid), &batch)
    })();
    if result.is_err() {
        state.rollback(snapshot);
    }
    result
}

pub fn set_batch_status(
    state: &mut StateTree,
    txid: [u8; 32],
    next: BitcoinWithdrawalStatus,
    current_slot: u64,
) -> Result<(), BridgeError> {
    let snapshot = state.snapshot();
    let result = set_batch_status_inner(state, txid, next, current_slot);
    if result.is_err() {
        state.rollback(snapshot);
    }
    result
}

fn set_batch_status_inner(
    state: &mut StateTree,
    txid: [u8; 32],
    next: BitcoinWithdrawalStatus,
    current_slot: u64,
) -> Result<(), BridgeError> {
    if next == BitcoinWithdrawalStatus::Signing {
        super::check_signing_enabled(state)?;
    }
    let mut batch: BitcoinWithdrawalBatch = get_record(state, &batch_slot(&txid))?
        .ok_or_else(|| BridgeError::WithdrawalNotFound(hex::encode(txid)))?;
    let valid = matches!(
        (batch.status, next),
        (
            BitcoinWithdrawalStatus::Batched,
            BitcoinWithdrawalStatus::Signing
        ) | (
            BitcoinWithdrawalStatus::Signing,
            BitcoinWithdrawalStatus::Broadcast
        )
    );
    if !valid {
        return Err(BridgeError::WithdrawalNotFound(
            "invalid Bitcoin withdrawal state transition".into(),
        ));
    }
    batch.status = next;
    batch.updated_at = current_slot;
    for id in &batch.withdrawal_ids {
        let mut withdrawal = bitcoin_withdrawal(state, *id)?
            .ok_or_else(|| BridgeError::WithdrawalNotFound(id.to_string()))?;
        if withdrawal.batch_txid != Some(txid) || withdrawal.status != batch_status_before(next) {
            return Err(BridgeError::WithdrawalNotFound(
                "withdrawal is no longer controlled by this batch".into(),
            ));
        }
        withdrawal.status = next;
        put_record(state, &withdrawal_slot(*id), &withdrawal)?;
    }
    put_record(state, &batch_slot(&txid), &batch)
}

fn batch_status_before(next: BitcoinWithdrawalStatus) -> BitcoinWithdrawalStatus {
    match next {
        BitcoinWithdrawalStatus::Signing => BitcoinWithdrawalStatus::Batched,
        BitcoinWithdrawalStatus::Broadcast => BitcoinWithdrawalStatus::Signing,
        other => other,
    }
}

pub fn finalize_withdrawal_batch(
    state: &mut StateTree,
    expected_txid: [u8; 32],
    proof: &BtcWithdrawalProof,
    current_slot: u64,
) -> Result<(), BridgeError> {
    let snapshot = state.snapshot();
    let result = (|| {
        let mut batch: BitcoinWithdrawalBatch = get_record(state, &batch_slot(&expected_txid))?
            .ok_or_else(|| BridgeError::WithdrawalNotFound(hex::encode(expected_txid)))?;
        if !matches!(
            batch.status,
            BitcoinWithdrawalStatus::Signing
                | BitcoinWithdrawalStatus::Broadcast
                | BitcoinWithdrawalStatus::Superseded
        ) {
            return Err(BridgeError::WithdrawalNotFound(
                "batch is not awaiting confirmation".into(),
            ));
        }
        let tx = verify_transaction_inclusion(
            state,
            proof.network,
            proof.block_hash,
            proof.tx_index,
            &proof.merkle_branch,
            &proof.raw_transaction,
        )?;
        if tx.compute_txid().to_byte_array() != expected_txid {
            return Err(BridgeError::InvalidDepositProof(
                "confirmed transaction does not match batch txid".into(),
            ));
        }
        // Witnesses may differ, but the non-witness serialization committed by
        // txid must be exactly the deterministic batch transaction.
        let unsigned: Transaction = bitcoin::consensus::deserialize(&batch.unsigned_transaction)
            .map_err(|e| BridgeError::Serialization(e.to_string()))?;
        if tx
            .input
            .iter()
            .map(|i| i.previous_output)
            .collect::<Vec<_>>()
            != unsigned
                .input
                .iter()
                .map(|i| i.previous_output)
                .collect::<Vec<_>>()
            || tx.output != unsigned.output
        {
            return Err(BridgeError::InvalidDepositProof(
                "confirmed withdrawal transaction was mutated".into(),
            ));
        }
        let vault = vault_by_version(state, batch.vault_version)?.ok_or_else(|| {
            BridgeError::InvalidDestination("batch vault version is unknown".into())
        })?;
        for (input_txid, vout) in &batch.input_outpoints {
            confirm_vault_utxo_spent(state, *input_txid, *vout, expected_txid)?;
        }
        // Outputs are one payout per withdrawal, then the optional change.
        // Only the change is vault inventory, even if a payout pays the vault.
        let change_vout = batch.withdrawal_ids.len();
        if let Some(output) = tx.output.get(change_vout) {
            if output.script_pubkey.as_bytes() == vault.script_pubkey {
                append_vault_utxo(
                    state,
                    VaultUtxo {
                        txid: expected_txid,
                        vout: change_vout as u32,
                        value_sats: output.value.to_sat(),
                        script_pubkey: vault.script_pubkey.clone(),
                        vault_version: vault.version,
                        spent_by: None,
                        confirmed_spent: false,
                    },
                )?;
            }
        }
        for id in &batch.withdrawal_ids {
            let mut withdrawal = bitcoin_withdrawal(state, *id)?
                .ok_or_else(|| BridgeError::WithdrawalNotFound(id.to_string()))?;
            if withdrawal.status == BitcoinWithdrawalStatus::Finalized {
                return Err(BridgeError::WithdrawalAlreadyCompleted(id.to_string()));
            }
            let current_batch: BitcoinWithdrawalBatch = get_record(
                state,
                &batch_slot(&withdrawal.batch_txid.ok_or_else(|| {
                    BridgeError::WithdrawalNotFound("withdrawal has no active batch".into())
                })?),
            )?
            .ok_or_else(|| BridgeError::WithdrawalNotFound("active batch is missing".into()))?;
            if current_batch.rbf_root != batch.rbf_root {
                return Err(BridgeError::WithdrawalNotFound(
                    "withdrawal belongs to another RBF family".into(),
                ));
            }
            // An earlier member of the RBF family confirmed: the later one
            // the withdrawals still point to can no longer be mined.
            if current_batch.txid != expected_txid
                && current_batch.status != BitcoinWithdrawalStatus::Superseded
            {
                let mut lost = current_batch;
                lost.status = BitcoinWithdrawalStatus::Superseded;
                lost.updated_at = current_slot;
                put_record(state, &batch_slot(&lost.txid), &lost)?;
            }
            withdrawal.batch_txid = Some(expected_txid);
            ReserveAccounting::finalize_withdrawal(
                state,
                &ExternalAsset::Native(ExternalChain::Bitcoin),
                withdrawal.amount_sats,
                current_slot,
            )?;
            super::record_exit_finalized(
                state,
                withdrawal.withdrawal_id,
                bitcoin_withdrawal_commitment(&withdrawal),
                withdrawal.amount_sats,
            )?;
            withdrawal.status = BitcoinWithdrawalStatus::Finalized;
            put_record(state, &withdrawal_slot(*id), &withdrawal)?;
            // Direct keyed update: scanning the full withdrawal index here
            // would make batch finalization cost O(batch x all withdrawals
            // ever created) inside consensus.
            crate::wire::mark_indexed_withdrawal_completed(state, *id)?;
        }
        batch.status = BitcoinWithdrawalStatus::Finalized;
        batch.updated_at = current_slot;
        put_record(state, &batch_slot(&expected_txid), &batch)?;
        let mapping = CanonicalAssetRegistry::get_mapping(
            state,
            &ExternalAsset::Native(ExternalChain::Bitcoin),
        )?
        .ok_or_else(|| BridgeError::AssetNotMapped("bitcoin:native".into()))?;
        ReserveAccounting::check_invariant(state, &mapping.canonical_asset)
    })();
    if result.is_err() {
        state.rollback(snapshot);
    }
    result
}

fn withdrawal_slot(id: u64) -> [u8; 32] {
    domain_slot(WITHDRAWAL_DOMAIN, &id.to_le_bytes())
}

fn batch_slot(txid: &[u8; 32]) -> [u8; 32] {
    domain_slot(BATCH_DOMAIN, txid)
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::block::{Header, Version as BlockVersion};
    use bitcoin::consensus::{deserialize, serialize};
    use bitcoin::hash_types::TxMerkleNode;
    use bitcoin::pow::CompactTarget;

    use crate::bitcoin::{
        set_active_vault, set_bridge_controls, BitcoinBridgeControls, BitcoinLightClient,
        BitcoinLightClientConfig, BitcoinVaultDescriptor,
    };
    use crate::risk::{RiskConfig, RiskTier};
    use crate::types::bridge_authority_id;

    fn setup() -> (StateTree, AccountId, crate::CanonicalAssetId) {
        let mut state = StateTree::new();
        BitcoinLightClient::initialize(
            &mut state,
            BitcoinLightClientConfig {
                network: BitcoinNetwork::Regtest,
                confirmation_depth: 1,
                max_reorg_depth: 5,
                checkpoint: None,
            },
        )
        .unwrap();
        set_active_vault(
            &mut state,
            &BitcoinVaultDescriptor {
                version: 1,
                network: BitcoinNetwork::Regtest,
                script_pubkey: [vec![0x51, 0x20], vec![5; 32]].concat(),
                max_deposit_sats: 1_000_000,
                coordinator: AccountId::from_bytes([3; 32]),
                taproot_output_key: [5; 32],
                signer_threshold: 2,
                signer_count: 3,
                reclaim_csv_delta: 0,
                max_hatch_sweep_fee_sats: 0,
            },
        )
        .unwrap();
        let canonical = CanonicalAssetRegistry::register_canonical_asset(
            &mut state,
            "oBTC",
            8,
            RiskTier::Tier1,
        )
        .unwrap();
        let external = ExternalAsset::Native(ExternalChain::Bitcoin);
        CanonicalAssetRegistry::map_external_asset(
            &mut state,
            external.clone(),
            canonical.id,
            8,
            RiskConfig::tier1_stablecoin(),
        )
        .unwrap();
        set_bridge_controls(
            &mut state,
            &BitcoinBridgeControls {
                authority: AccountId::from_bytes([4; 32]),
                deposit_paused: false,
                withdraw_requests_paused: false,
                signing_paused: false,
                tvl_cap_sats: 1_000_000,
            },
        )
        .unwrap();
        let sender = AccountId::from_bytes([4; 32]);
        state.insert(ace_model::account::Account::new(sender));
        ReserveAccounting::record_deposit(&mut state, &external, &canonical.id, 30_000, 1).unwrap();
        ReserveAccounting::increase_supply(&mut state, &canonical.id, 30_000).unwrap();
        ace_n_vm::token_runtime::mint_to_owner(
            &mut state,
            canonical.mint.as_bytes(),
            sender.as_bytes(),
            30_000,
            &bridge_authority_id(),
        )
        .unwrap();
        append_vault_utxo(
            &mut state,
            VaultUtxo {
                txid: [2; 32],
                vout: 0,
                value_sats: 30_000,
                script_pubkey: [vec![0x51, 0x20], vec![5; 32]].concat(),
                vault_version: 1,
                spent_by: None,
                confirmed_spent: false,
            },
        )
        .unwrap();
        (state, sender, canonical.id)
    }

    /// A request of exactly DUST_SATS with a positive fee budget was admitted and debited,
    /// then no batch could pay it because its fee share left an output below dust. Admission must
    /// require the payout after the full fee budget to stay at or above dust.
    #[test]
    fn withdrawal_below_dust_after_its_fee_budget_is_refused_at_request() {
        let (mut state, sender, canonical_id) = setup();
        let destination = [vec![0x00, 0x14], vec![7; 20]].concat();
        let refused = request_bitcoin_withdrawal(
            &mut state,
            &sender,
            [8; 32],
            canonical_id,
            DUST_SATS,
            1,
            destination.clone(),
            2,
            0,
        );
        assert!(matches!(refused, Err(BridgeError::InvalidAmount)));
        assert!(bitcoin_withdrawal(&state, 0).unwrap().is_none());

        request_bitcoin_withdrawal(
            &mut state,
            &sender,
            [8; 32],
            canonical_id,
            DUST_SATS + 1,
            1,
            destination,
            2,
            0,
        )
        .unwrap();
        let batch = build_withdrawal_batch(&mut state, 1, &[0], 1, 2).unwrap();
        let tx: Transaction = deserialize(&batch.unsigned_transaction).unwrap();
        assert_eq!(tx.output[0].value.to_sat(), DUST_SATS);
    }

    #[test]
    fn deterministic_batch_deducts_fee_from_gross_withdrawal_and_finalizes_by_spv() {
        let (mut state, sender, canonical_id) = setup();
        let destination = [vec![0x00, 0x14], vec![7; 20]].concat();
        request_bitcoin_withdrawal(
            &mut state,
            &sender,
            [8; 32],
            canonical_id,
            10_000,
            1_000,
            destination.clone(),
            2,
            0,
        )
        .unwrap();
        let pending = crate::obtc::product_view(&state).unwrap();
        assert_eq!((pending.supply, pending.mint_supply, pending.pending_withdrawal_sats), (20_000, 30_000, 10_000));
        crate::obtc::check_shared_liquidity_invariants(&state).unwrap();
        let mut clone = state.clone();
        let batch = build_withdrawal_batch(&mut state, 1, &[0], 500, 2).unwrap();
        let same = build_withdrawal_batch(&mut clone, 1, &[0], 500, 2).unwrap();
        assert_eq!(batch, same);
        let tx: Transaction = deserialize(&batch.unsigned_transaction).unwrap();
        assert_eq!(tx.output[0].value.to_sat(), 9_500);
        assert_eq!(tx.output[0].script_pubkey.as_bytes(), destination);
        assert_eq!(tx.output[1].value.to_sat(), 20_000);
        set_batch_status(&mut state, batch.txid, BitcoinWithdrawalStatus::Signing, 3).unwrap();

        let genesis = bitcoin::constants::genesis_block(bitcoin::Network::Regtest).header;
        let mut header = Header {
            version: BlockVersion::ONE,
            prev_blockhash: genesis.block_hash(),
            merkle_root: TxMerkleNode::from_byte_array(batch.txid),
            time: genesis.time + 1,
            bits: CompactTarget::from_consensus(genesis.bits.to_consensus()),
            nonce: 0,
        };
        while header.validate_pow(header.target()).is_err() {
            header.nonce += 1;
        }
        BitcoinLightClient::submit_headers(
            &mut state,
            &[serialize(&header)],
            u64::from(header.time),
        )
        .unwrap();
        finalize_withdrawal_batch(
            &mut state,
            batch.txid,
            &BtcWithdrawalProof {
                network: BitcoinNetwork::Regtest,
                block_hash: header.block_hash().to_byte_array(),
                tx_index: 0,
                merkle_branch: vec![],
                raw_transaction: batch.unsigned_transaction,
            },
            3,
        )
        .unwrap();
        assert_eq!(
            bitcoin_withdrawal(&state, 0).unwrap().unwrap().status,
            BitcoinWithdrawalStatus::Finalized
        );
        assert_eq!(
            ReserveAccounting::reserve_total(&state, &canonical_id).unwrap(),
            20_000
        );
        assert_eq!(
            ReserveAccounting::active_supply(&state, &canonical_id).unwrap(),
            20_000
        );
        assert_eq!(
            ReserveAccounting::pending_withdrawal(&state, &canonical_id).unwrap(),
            0
        );
        let settled = crate::obtc::product_view(&state).unwrap();
        assert_eq!((settled.supply, settled.mint_supply, settled.reserve_backing_sats), (20_000, 30_000, 20_000));
        crate::obtc::check_shared_liquidity_invariants(&state).unwrap();
    }

    #[test]
    fn batch_rejects_fee_above_authorized_budget() {
        let (mut state, sender, canonical_id) = setup();
        let destination = [vec![0x00, 0x14], vec![7; 20]].concat();
        request_bitcoin_withdrawal(
            &mut state,
            &sender,
            [8; 32],
            canonical_id,
            10_000,
            100,
            destination,
            2,
            0,
        )
        .unwrap();
        assert!(build_withdrawal_batch(&mut state, 1, &[0], 101, 2).is_err());
        assert_eq!(
            bitcoin_withdrawal(&state, 0).unwrap().unwrap().status,
            BitcoinWithdrawalStatus::Requested
        );
    }

    #[test]
    fn rbf_is_same_input_family_and_cannot_exceed_authorized_fee() {
        let (mut state, sender, canonical_id) = setup();
        request_bitcoin_withdrawal(
            &mut state,
            &sender,
            [8; 32],
            canonical_id,
            10_000,
            1_000,
            [vec![0x00, 0x14], vec![7; 20]].concat(),
            2,
            0,
        )
        .unwrap();
        let original = build_withdrawal_batch(&mut state, 1, &[0], 200, 2).unwrap();
        set_batch_status(
            &mut state,
            original.txid,
            BitcoinWithdrawalStatus::Signing,
            3,
        )
        .unwrap();
        let replacement = replace_withdrawal_batch(&mut state, original.txid, 700, 3).unwrap();
        assert_eq!(replacement.input_outpoints, original.input_outpoints);
        assert_eq!(replacement.rbf_root, original.txid);
        assert_eq!(replacement.replaces, Some(original.txid));
        assert_ne!(replacement.txid, original.txid);
        assert_eq!(
            bitcoin_withdrawal_batch(&state, original.txid)
                .unwrap()
                .unwrap()
                .status,
            BitcoinWithdrawalStatus::Superseded
        );
        assert!(replace_withdrawal_batch(&mut state, replacement.txid, 1_001, 4).is_err());
        assert_eq!(
            super::super::vault_utxos(&state).unwrap()[0].spent_by,
            Some(replacement.txid)
        );
    }

    /// RBF must not park the parent in `Expired` — that unlocks its inputs and
    /// would refuse an SPV finalize if the parent, not the replacement, is the
    /// one that confirms. `Superseded` keeps the parent in the finalizable set
    /// while telling signers to ignore it.
    #[test]
    fn superseded_parent_remains_finalizable_if_it_wins_on_bitcoin() {
        let (mut state, sender, canonical_id) = setup();
        request_bitcoin_withdrawal(
            &mut state,
            &sender,
            [8; 32],
            canonical_id,
            10_000,
            1_000,
            [vec![0x00, 0x14], vec![7; 20]].concat(),
            2,
            0,
        )
        .unwrap();
        let original = build_withdrawal_batch(&mut state, 1, &[0], 200, 2).unwrap();
        set_batch_status(
            &mut state,
            original.txid,
            BitcoinWithdrawalStatus::Signing,
            3,
        )
        .unwrap();
        let replacement = replace_withdrawal_batch(&mut state, original.txid, 700, 3).unwrap();
        assert_eq!(
            bitcoin_withdrawal_batch(&state, original.txid)
                .unwrap()
                .unwrap()
                .status,
            BitcoinWithdrawalStatus::Superseded
        );
        // The parent's inputs stay reserved, now by the replacement.
        assert_eq!(
            super::super::vault_utxos(&state).unwrap()[0].spent_by,
            Some(replacement.txid)
        );

        // Finalizing the superseded parent must get *past* the status gate. The
        // proof below is deliberately bogus, so it still fails — but on the SPV
        // check, not on "batch is not awaiting confirmation".
        let bogus = BtcWithdrawalProof {
            network: BitcoinNetwork::Regtest,
            block_hash: [0xAB; 32],
            tx_index: 0,
            merkle_branch: vec![],
            raw_transaction: vec![],
        };
        let error = finalize_withdrawal_batch(&mut state, original.txid, &bogus, 4)
            .expect_err("a bogus SPV proof cannot finalize");
        assert!(
            !error.to_string().contains("not awaiting confirmation"),
            "superseded parent was refused at the status gate: {error}"
        );

        // Contrast: a status genuinely outside the finalizable set is refused
        // at that gate, which is what `Expired` would have done here.
        let mut expired = bitcoin_withdrawal_batch(&state, original.txid)
            .unwrap()
            .unwrap();
        expired.status = BitcoinWithdrawalStatus::Expired;
        put_record(&mut state, &batch_slot(&original.txid), &expired).unwrap();
        let error = finalize_withdrawal_batch(&mut state, original.txid, &bogus, 5)
            .expect_err("expired batches are not finalizable");
        assert!(
            error.to_string().contains("not awaiting confirmation"),
            "unexpected error: {error}"
        );
    }

    /// When the superseded parent confirms first, the withdrawal, its
    /// inputs and the replacement must stop pointing at the replacement.
    #[test]
    fn superseded_parent_confirming_first_points_records_at_the_parent() {
        let (mut state, sender, canonical_id) = setup();
        request_bitcoin_withdrawal(
            &mut state,
            &sender,
            [8; 32],
            canonical_id,
            10_000,
            1_000,
            [vec![0x00, 0x14], vec![7; 20]].concat(),
            2,
            0,
        )
        .unwrap();
        let original = build_withdrawal_batch(&mut state, 1, &[0], 200, 2).unwrap();
        set_batch_status(&mut state, original.txid, BitcoinWithdrawalStatus::Signing, 3).unwrap();
        let replacement = replace_withdrawal_batch(&mut state, original.txid, 700, 3).unwrap();

        let genesis = bitcoin::constants::genesis_block(bitcoin::Network::Regtest).header;
        let mut header = Header {
            version: BlockVersion::ONE,
            prev_blockhash: genesis.block_hash(),
            merkle_root: TxMerkleNode::from_byte_array(original.txid),
            time: genesis.time + 1,
            bits: CompactTarget::from_consensus(genesis.bits.to_consensus()),
            nonce: 0,
        };
        while header.validate_pow(header.target()).is_err() {
            header.nonce += 1;
        }
        BitcoinLightClient::submit_headers(&mut state, &[serialize(&header)], u64::from(header.time))
            .unwrap();
        finalize_withdrawal_batch(
            &mut state,
            original.txid,
            &BtcWithdrawalProof {
                network: BitcoinNetwork::Regtest,
                block_hash: header.block_hash().to_byte_array(),
                tx_index: 0,
                merkle_branch: vec![],
                raw_transaction: original.unsigned_transaction.clone(),
            },
            4,
        )
        .unwrap();
        let withdrawal = bitcoin_withdrawal(&state, 0).unwrap().unwrap();
        assert_eq!(withdrawal.status, BitcoinWithdrawalStatus::Finalized);
        assert_eq!(withdrawal.batch_txid, Some(original.txid));
        assert_eq!(super::super::vault_utxos(&state).unwrap()[0].spent_by, Some(original.txid));
        assert_eq!(
            bitcoin_withdrawal_batch(&state, replacement.txid).unwrap().unwrap().status,
            BitcoinWithdrawalStatus::Superseded
        );
        assert_eq!(
            bitcoin_withdrawal_batch(&state, original.txid).unwrap().unwrap().status,
            BitcoinWithdrawalStatus::Finalized
        );
    }

    #[test]
    fn only_unsigned_expired_batch_releases_inputs() {
        let (mut state, sender, canonical_id) = setup();
        request_bitcoin_withdrawal(
            &mut state,
            &sender,
            [8; 32],
            canonical_id,
            10_000,
            1_000,
            [vec![0x00, 0x14], vec![7; 20]].concat(),
            2,
            0,
        )
        .unwrap();
        let batch = build_withdrawal_batch(&mut state, 1, &[0], 200, 2).unwrap();
        assert!(
            expire_unsigned_batch(&mut state, batch.txid, 2 + UNSIGNED_BATCH_EXPIRY_SLOTS - 1)
                .is_err()
        );
        expire_unsigned_batch(&mut state, batch.txid, 2 + UNSIGNED_BATCH_EXPIRY_SLOTS).unwrap();
        assert_eq!(super::super::vault_utxos(&state).unwrap()[0].spent_by, None);
        assert_eq!(
            bitcoin_withdrawal(&state, 0).unwrap().unwrap().status,
            BitcoinWithdrawalStatus::Requested
        );
    }

    #[test]
    fn old_vault_withdrawals_remain_drainable_after_signer_rotation() {
        let (mut state, sender, canonical_id) = setup();
        request_bitcoin_withdrawal(
            &mut state,
            &sender,
            [8; 32],
            canonical_id,
            10_000,
            1_000,
            [vec![0x00, 0x14], vec![7; 20]].concat(),
            2,
            0,
        )
        .unwrap();
        set_active_vault(
            &mut state,
            &BitcoinVaultDescriptor {
                version: 2,
                network: BitcoinNetwork::Regtest,
                script_pubkey: [vec![0x51, 0x20], vec![6; 32]].concat(),
                max_deposit_sats: 1_000_000,
                coordinator: AccountId::from_bytes([4; 32]),
                taproot_output_key: [6; 32],
                signer_threshold: 2,
                signer_count: 3,
                reclaim_csv_delta: 0,
                max_hatch_sweep_fee_sats: 0,
            },
        )
        .unwrap();

        let old_batch = build_withdrawal_batch(&mut state, 1, &[0], 500, 3).unwrap();
        assert_eq!(old_batch.vault_version, 1);
        let tx: Transaction = deserialize(&old_batch.unsigned_transaction).unwrap();
        assert_eq!(
            tx.output.last().unwrap().script_pubkey.as_bytes(),
            [vec![0x51, 0x20], vec![5; 32]].concat()
        );
        assert!(build_withdrawal_batch(&mut state, 2, &[0], 500, 3).is_err());
    }

    fn vault_script(byte: u8) -> Vec<u8> {
        [vec![0x51, 0x20], vec![byte; 32]].concat()
    }

    #[test]
    fn post_rotation_withdrawal_is_paid_from_pre_rotation_reserve() {
        // After a rotation the only reserve is in v1.
        let (mut state, sender, canonical_id) = setup();
        set_active_vault(
            &mut state,
            &BitcoinVaultDescriptor {
                version: 2,
                network: BitcoinNetwork::Regtest,
                script_pubkey: vault_script(6),
                max_deposit_sats: 1_000_000,
                coordinator: AccountId::from_bytes([4; 32]),
                taproot_output_key: [6; 32],
                signer_threshold: 2,
                signer_count: 3,
                reclaim_csv_delta: 0,
                max_hatch_sweep_fee_sats: 0,
            },
        )
        .unwrap();
        let withdrawal = request_bitcoin_withdrawal(
            &mut state,
            &sender,
            [8; 32],
            canonical_id,
            10_000,
            1_000,
            [vec![0x00, 0x14], vec![7; 20]].concat(),
            2,
            0,
        )
        .unwrap();
        assert_eq!(withdrawal.vault_version, 2);
        let batch = build_withdrawal_batch(&mut state, 1, &[0], 500, 3).unwrap();
        assert_eq!(batch.input_outpoints, vec![([2; 32], 0)]);
    }

    #[test]
    fn payout_to_the_vault_script_is_not_counted_as_inventory() {
        // A withdrawal paying the vault script must not
        // inflate inventory above reserve accounting.
        let (mut state, sender, canonical_id) = setup();
        request_bitcoin_withdrawal(
            &mut state,
            &sender,
            [8; 32],
            canonical_id,
            10_000,
            1_000,
            vault_script(5),
            2,
            0,
        )
        .unwrap();
        let batch = build_withdrawal_batch(&mut state, 1, &[0], 500, 2).unwrap();
        set_batch_status(&mut state, batch.txid, BitcoinWithdrawalStatus::Signing, 3).unwrap();
        let genesis = bitcoin::constants::genesis_block(bitcoin::Network::Regtest).header;
        let mut header = Header {
            version: BlockVersion::ONE,
            prev_blockhash: genesis.block_hash(),
            merkle_root: TxMerkleNode::from_byte_array(batch.txid),
            time: genesis.time + 1,
            bits: CompactTarget::from_consensus(genesis.bits.to_consensus()),
            nonce: 0,
        };
        while header.validate_pow(header.target()).is_err() {
            header.nonce += 1;
        }
        BitcoinLightClient::submit_headers(&mut state, &[serialize(&header)], u64::from(header.time))
            .unwrap();
        finalize_withdrawal_batch(
            &mut state,
            batch.txid,
            &BtcWithdrawalProof {
                network: BitcoinNetwork::Regtest,
                block_hash: header.block_hash().to_byte_array(),
                tx_index: 0,
                merkle_branch: vec![],
                raw_transaction: batch.unsigned_transaction.clone(),
            },
            3,
        )
        .unwrap();
        let inventory: u64 = super::super::vault_utxos(&state)
            .unwrap()
            .iter()
            .filter(|utxo| !utxo.confirmed_spent)
            .map(|utxo| utxo.value_sats)
            .sum();
        assert_eq!(inventory, 20_000);
        assert_eq!(
            ReserveAccounting::reserve_total(&state, &canonical_id).unwrap(),
            20_000
        );
    }

    #[test]
    fn relayer_cannot_complete_a_bitcoin_peg_out() {
        // One approved relayer signs a generic completion
        // for a Bitcoin withdrawal.
        use ed25519_dalek::{Signer as _, SigningKey};

        let (mut state, sender, canonical_id) = setup();
        request_bitcoin_withdrawal(
            &mut state,
            &sender,
            [8; 32],
            canonical_id,
            10_000,
            1_000,
            [vec![0x00, 0x14], vec![7; 20]].concat(),
            2,
            0,
        )
        .unwrap();
        let relayer = SigningKey::from_bytes(&[9; 32]);
        crate::wire::approve_relayer_in_state(&mut state, relayer.verifying_key().to_bytes());
        crate::wire::set_bridge_chain_id(&mut state, 7);
        let record = crate::wire::load_indexed_withdrawal_record(&state, 0)
            .unwrap()
            .unwrap();
        let mut completion = crate::types::WithdrawalCompletionRecord {
            withdrawal_id: 0,
            destination_chain: ExternalChain::Bitcoin,
            external_tx_hash: [1; 32],
            withdrawal_record_hash: crate::withdraw::hash_withdrawal_record(&record),
            released_asset: record.asset.clone(),
            released_recipient: record.external_dest.clone(),
            released_amount: record.amount,
            gateway_address: vec![],
            relayer_pubkey: relayer.verifying_key().to_bytes(),
            relayer_signature: [0; 64],
        };
        completion.relayer_signature = relayer
            .sign(&crate::types::hash_withdrawal_completion(&completion, 7))
            .to_bytes();
        let error = crate::wire::complete_indexed_withdrawal(&mut state, &completion).unwrap_err();
        assert!(error.to_string().contains("SPV"), "{error}");
        assert_eq!(
            ReserveAccounting::pending_withdrawal(&state, &canonical_id).unwrap(),
            10_000
        );
    }

    #[test]
    fn generic_withdrawal_to_bitcoin_is_refused() {
        // Opcode 0x13 with target Native(Bitcoin) would burn
        // oBTC into a record no batch can pay.
        let (mut state, sender, canonical_id) = setup();
        let error = crate::withdraw::request_oasset_withdrawal(
            &mut state,
            &sender,
            [8; 32],
            canonical_id,
            10_000,
            ExternalAsset::Native(ExternalChain::Bitcoin),
            [vec![0x00, 0x14], vec![7; 20]].concat(),
            2,
            0,
        )
        .unwrap_err();
        assert!(error.to_string().contains("Bitcoin withdraw opcode"), "{error}");
        assert_eq!(
            ReserveAccounting::pending_withdrawal(&state, &canonical_id).unwrap(),
            0
        );
    }
}
