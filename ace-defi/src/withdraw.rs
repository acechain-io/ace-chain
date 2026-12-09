//! Withdrawal (unwrap) logic.
//!
//! When a user wants to exit to an external chain, they burn their
//! wrapped tokens and create a withdrawal record.  The withdrawal
//! record is stored in the state tree so that external chain bridge
//! contracts can verify it via a Merkle inclusion proof against the
//! ACE Chain state root.

use ace_model::account::AccountId;
use ace_model::state_tree::StateTree;
use sha2::{Digest, Sha256};

use crate::error::BridgeError;
use crate::registry::AssetRegistry;
use crate::types::{bridge_authority_id, wrapped_mint_id, ExternalAsset, WithdrawalRecord};

/// Request a withdrawal (unwrap) of wrapped tokens to an external chain.
///
/// 1. Verify the sender has sufficient wrapped token balance
/// 2. Burn the wrapped tokens (transfer to bridge authority, effectively burn)
/// 3. Create a WithdrawalRecord
///
/// The withdrawal record can later be proven against the ACE state root
/// by the external chain's bridge contract.
pub fn request_withdrawal(
    state: &mut StateTree,
    registry: &AssetRegistry,
    sender: &AccountId,
    intent_id: [u8; 32],
    asset: &ExternalAsset,
    amount: u64,
    external_dest: Vec<u8>,
    current_slot: u64,
    next_withdrawal_id: u64,
) -> Result<WithdrawalRecord, BridgeError> {
    if amount == 0 {
        return Err(BridgeError::InvalidAmount);
    }
    crate::chain_registry::ChainRegistry::check_asset(state, asset)?;
    validate_external_destination(state, asset, &external_dest)?;

    if !registry.is_registered(asset, state) {
        return Err(BridgeError::AssetNotRegistered(format!("{:?}", asset)));
    }

    let mint_id = wrapped_mint_id(asset);
    let authority = bridge_authority_id();

    // Check balance
    let balance = ace_n_vm::token_runtime::balance_of(state, mint_id.as_bytes(), sender);
    if balance < amount {
        return Err(BridgeError::InsufficientBalance {
            have: balance,
            need: amount,
        });
    }

    // Burn: transfer from sender to bridge authority (acts as burn address)
    ace_n_vm::token_runtime::transfer_between_owners(
        state,
        mint_id.as_bytes(),
        sender,
        &authority,
        amount,
    )
    .map_err(|e| BridgeError::BurnError(e))?;

    let record = WithdrawalRecord {
        withdrawal_id: next_withdrawal_id,
        intent_id,
        asset: asset.clone(),
        amount: u128::from(amount),
        sender: *sender,
        external_dest,
        requested_at: current_slot,
        completed: false,
    };

    // Store the withdrawal record hash in the sender's contract storage
    // so it can be proven via Merkle inclusion proof.
    let record_slot = withdrawal_storage_slot(next_withdrawal_id);
    let record_hash = hash_withdrawal_record(&record);
    state.set_storage(sender, record_slot, record_hash);
    crate::wire::index_withdrawal_record(state, &record)?;

    tracing::info!(
        withdrawal_id = next_withdrawal_id,
        asset = ?asset,
        amount,
        sender = hex::encode(sender.as_bytes()),
        "Withdrawal requested: wrapped tokens burned"
    );

    Ok(record)
}

/// Burn a canonical oAsset and create a withdrawal record for a target
/// external reserve asset.
#[allow(clippy::too_many_arguments)]
pub fn request_oasset_withdrawal(
    state: &mut StateTree,
    sender: &AccountId,
    intent_id: [u8; 32],
    canonical_asset: crate::canonical::CanonicalAssetId,
    amount: u64,
    target_asset: ExternalAsset,
    external_dest: Vec<u8>,
    current_slot: u64,
    next_withdrawal_id: u64,
) -> Result<WithdrawalRecord, BridgeError> {
    // A generic record for Bitcoin is never paid: peg-outs go through
    // `request_bitcoin_withdrawal`, which creates the batchable withdrawal.
    if target_asset.chain() == crate::types::ExternalChain::Bitcoin {
        return Err(BridgeError::InvalidDestination(
            "Bitcoin withdrawals must use the Bitcoin withdraw opcode".into(),
        ));
    }
    let snapshot = state.snapshot();
    match request_oasset_withdrawal_inner(
        state,
        sender,
        intent_id,
        canonical_asset,
        amount,
        target_asset,
        external_dest,
        current_slot,
        next_withdrawal_id,
    ) {
        Ok(record) => Ok(record),
        Err(error) => {
            state.rollback(snapshot);
            Err(error)
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn request_oasset_withdrawal_inner(
    state: &mut StateTree,
    sender: &AccountId,
    intent_id: [u8; 32],
    canonical_asset: crate::canonical::CanonicalAssetId,
    amount: u64,
    target_asset: ExternalAsset,
    external_dest: Vec<u8>,
    current_slot: u64,
    next_withdrawal_id: u64,
) -> Result<WithdrawalRecord, BridgeError> {
    if amount == 0 {
        return Err(BridgeError::InvalidAmount);
    }
    let canonical =
        crate::canonical::CanonicalAssetRegistry::get_canonical_asset(state, &canonical_asset)?
            .ok_or_else(|| BridgeError::CanonicalAssetNotFound(hex::encode(canonical_asset.0)))?;
    if !canonical.active {
        return Err(BridgeError::CanonicalAssetInactive(canonical.symbol));
    }

    let mapping = crate::canonical::CanonicalAssetRegistry::get_mapping(state, &target_asset)?
        .ok_or_else(|| BridgeError::AssetNotMapped(format!("{target_asset:?}")))?;
    if mapping.canonical_asset != canonical_asset {
        return Err(BridgeError::MappingMismatch);
    }
    if !mapping.withdraw_enabled {
        return Err(BridgeError::WithdrawDisabled);
    }
    mapping
        .risk
        .check_and_record_withdrawal(state, &target_asset, amount, current_slot)?;
    validate_external_destination(state, &target_asset, &external_dest)?;

    let external_amount = crate::canonical::normalize_amount(
        u128::from(amount),
        mapping.canonical_decimals,
        mapping.external_decimals,
    )?;
    let balance = ace_n_vm::token_runtime::balance_of(state, canonical.mint.as_bytes(), sender);
    if balance < amount {
        return Err(BridgeError::InsufficientBalance {
            have: balance,
            need: amount,
        });
    }

    crate::reserve::ReserveAccounting::reserve_withdrawal(
        state,
        &target_asset,
        &canonical_asset,
        amount,
        current_slot,
    )?;
    ace_n_vm::token_runtime::transfer_between_owners(
        state,
        canonical.mint.as_bytes(),
        sender,
        &bridge_authority_id(),
        amount,
    )
    .map_err(BridgeError::BurnError)?;
    crate::reserve::ReserveAccounting::decrease_supply(state, &canonical_asset, amount)?;

    let record = WithdrawalRecord {
        withdrawal_id: next_withdrawal_id,
        intent_id,
        asset: target_asset,
        amount: external_amount,
        sender: *sender,
        external_dest,
        requested_at: current_slot,
        completed: false,
    };
    crate::wire::index_withdrawal_record(state, &record)?;
    crate::reserve::ReserveAccounting::check_invariant(state, &canonical_asset)?;

    tracing::info!(
        withdrawal_id = next_withdrawal_id,
        canonical_asset = hex::encode(canonical_asset.as_bytes()),
        amount,
        external_amount,
        sender = hex::encode(sender.as_bytes()),
        "OmniLiquid withdrawal requested: burned oAsset"
    );

    Ok(record)
}

/// `OP_BRIDGE_ADMIN` kind of [`FrozenWithdrawalRefundRequest`].
pub const BRIDGE_ADMIN_REFUND_FROZEN_WITHDRAWAL: u8 = 17;

/// Refund one withdrawal its frozen vault can never pay. Anyone may submit it; the funds go back to
/// the withdrawal's sender.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct FrozenWithdrawalRefundRequest {
    pub nonce: u64,
    pub kind: u8,
    pub withdrawal_id: u64,
}

impl FrozenWithdrawalRefundRequest {
    pub fn new(nonce: u64, withdrawal_id: u64) -> Self {
        Self { nonce, kind: BRIDGE_ADMIN_REFUND_FROZEN_WITHDRAWAL, withdrawal_id }
    }
}

pub fn build_frozen_withdrawal_refund_payload(request: &FrozenWithdrawalRefundRequest) -> Result<Vec<u8>, BridgeError> {
    crate::wire::build_bitcoin_system_payload(crate::wire::OP_BRIDGE_ADMIN, request)
}

/// Restore a withdrawal burned on ACE whose leaf is past its frozen vault's last committed root.
///
/// The vault pays nothing outside that root once frozen, and `release` records every live certificate it pays
/// against as a commit, so such a withdrawal was never paid and never will be. The record is marked completed, which
/// makes the refund single-use and refuses any later completion report. Returns the amount restored, in the units
/// that were burned (canonical units for an oAsset withdrawal, the wrapped token's for a legacy one).
pub fn refund_frozen_withdrawal(
    state: &mut StateTree,
    withdrawal_id: u64,
    current_slot: u64,
) -> Result<u64, BridgeError> {
    let snapshot = state.snapshot();
    let result = refund_frozen_withdrawal_inner(state, withdrawal_id, current_slot);
    if result.is_err() {
        state.rollback(snapshot);
    }
    result
}

fn refund_frozen_withdrawal_inner(
    state: &mut StateTree,
    withdrawal_id: u64,
    current_slot: u64,
) -> Result<u64, BridgeError> {
    let refusal = |reason: &str| BridgeError::Serialization(format!("withdrawal {withdrawal_id}: {reason}"));
    let record = crate::wire::load_indexed_withdrawal_record(state, withdrawal_id)?
        .ok_or_else(|| refusal("not found"))?;
    if record.completed {
        return Err(refusal("already completed or refunded"));
    }
    let (_, leaf_index) = crate::phase_b_accumulator::withdrawal_leaf_position(state, &record)?
        .ok_or_else(|| refusal("has no vault withdrawal leaf"))?;
    let frozen = crate::chain_registry::ChainRegistry::frozen_vault(state, record.asset.chain().id())?
        .ok_or_else(|| refusal("its vault is not frozen"))?;
    if leaf_index < frozen.leaf_count {
        return Err(refusal("is in the frozen vault's last committed root; release it from the vault"));
    }
    crate::wire::mark_indexed_withdrawal_completed(state, withdrawal_id)?;

    let authority = bridge_authority_id();
    if is_legacy_wrapped_withdrawal(state, &record) {
        let amount = u64::try_from(record.amount).map_err(|_| BridgeError::ArithmeticOverflow)?;
        ace_n_vm::token_runtime::transfer_between_owners(
            state,
            wrapped_mint_id(&record.asset).as_bytes(),
            &authority,
            &record.sender,
            amount,
        )
        .map_err(BridgeError::BurnError)?;
        return Ok(amount);
    }

    let mapping = crate::canonical::CanonicalAssetRegistry::get_mapping(state, &record.asset)?
        .ok_or_else(|| BridgeError::AssetNotMapped(format!("{:?}", record.asset)))?;
    let canonical =
        crate::canonical::CanonicalAssetRegistry::get_canonical_asset(state, &mapping.canonical_asset)?
            .ok_or_else(|| BridgeError::CanonicalAssetNotFound(hex::encode(mapping.canonical_asset.0)))?;
    let amount = u64::try_from(crate::canonical::normalize_amount(
        record.amount,
        mapping.external_decimals,
        mapping.canonical_decimals,
    )?)
    .map_err(|_| BridgeError::ArithmeticOverflow)?;
    crate::reserve::ReserveAccounting::cancel_withdrawal(state, &record.asset, amount, current_slot)?;
    crate::reserve::ReserveAccounting::increase_supply(state, &mapping.canonical_asset, amount)?;
    ace_n_vm::token_runtime::transfer_between_owners(
        state,
        canonical.mint.as_bytes(),
        &authority,
        &record.sender,
        amount,
    )
    .map_err(BridgeError::BurnError)?;
    crate::reserve::ReserveAccounting::check_invariant(state, &mapping.canonical_asset)?;
    Ok(amount)
}

/// Whether `record` is a legacy wrapped-token withdrawal (`request_withdrawal`), which burns the wrapped token and
/// leaves its record hash in the sender's storage. Such a withdrawal never reserved an oAsset reserve position, even
/// when its asset is also mapped to a canonical asset.
pub(crate) fn is_legacy_wrapped_withdrawal(state: &StateTree, record: &WithdrawalRecord) -> bool {
    state.get_storage(&record.sender, &withdrawal_storage_slot(record.withdrawal_id)) == hash_withdrawal_record(record)
}

/// Compute the storage slot for a withdrawal record.
///
/// `SHA-256("ace-withdrawal-slot:" || withdrawal_id_le)`
pub fn withdrawal_storage_slot(withdrawal_id: u64) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"ace-withdrawal-slot:");
    hasher.update(withdrawal_id.to_le_bytes());
    let result = hasher.finalize();
    let mut slot = [0u8; 32];
    slot.copy_from_slice(&result);
    slot
}

/// Compute the storage slot for a withdrawal completion marker.
///
/// `SHA-256("ace-withdrawal-completed:" || withdrawal_id_le)`
pub fn withdrawal_completed_slot(withdrawal_id: u64) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"ace-withdrawal-completed:");
    hasher.update(withdrawal_id.to_le_bytes());
    let result = hasher.finalize();
    let mut slot = [0u8; 32];
    slot.copy_from_slice(&result);
    slot
}

/// Hash a withdrawal record for storage and proof purposes.
///
/// `SHA-256("ace-withdrawal-v1:" || id_le || intent_id || chain || amount_le || sender || dest)`
pub fn hash_withdrawal_record(record: &WithdrawalRecord) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"ace-withdrawal-v1:");
    hasher.update(record.withdrawal_id.to_le_bytes());
    hasher.update(record.intent_id);
    let label = record.asset.label();
    hasher.update((label.len() as u32).to_le_bytes());
    hasher.update(label);
    hasher.update(record.amount.to_le_bytes());
    hasher.update(record.sender.as_bytes());
    hasher.update((record.external_dest.len() as u32).to_le_bytes());
    hasher.update(&record.external_dest);
    let result = hasher.finalize();
    let mut hash = [0u8; 32];
    hash.copy_from_slice(&result);
    hash
}

pub(crate) fn validate_external_destination(
    state: &StateTree,
    asset: &ExternalAsset,
    external_dest: &[u8],
) -> Result<(), BridgeError> {
    use crate::chain_registry::{AddressRule, ChainRegistry};
    // The destination rule comes from the chain registry: a fixed length for the vault chains, a script for Bitcoin.
    // A chain that is not registered has no rule, so its withdrawals are refused.
    if !ChainRegistry::withdraw_open(state, asset)? {
        return Err(BridgeError::WithdrawDisabled);
    }
    let valid = match ChainRegistry::address_rule(state, asset)? {
        // The all-zero address is not payable on any fixed-length chain (the EVM and Tron zero
        // address, the Solana system program, the reserved Aptos 0x0), and the relayer refuses it.
        AddressRule::Fixed(len) => external_dest.len() == len && external_dest.iter().any(|b| *b != 0),
        AddressRule::BitcoinScript => {
            let script = bitcoin::Script::from_bytes(external_dest);
            script.is_p2pkh()
                || script.is_p2sh()
                || script.is_p2wpkh()
                || script.is_p2wsh()
                || script.is_p2tr()
        }
    };

    if valid {
        Ok(())
    } else {
        Err(BridgeError::InvalidDestination(format!(
            "asset={asset:?}, len={}",
            external_dest.len()
        )))
    }
}
