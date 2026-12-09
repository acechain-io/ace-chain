//! Intent-bound cross-chain settlement.
//!
//! A user locks funds on a source chain with `intentId = ConvertIntent::intent_id` and
//! `aceRecipient = intent_escrow_id(intent_id)`. The minted oAsset lands in that escrow account, which
//! has no key: it can only be spent by an operation that presents the registered intent.
//!
//! * [`register_intent`] stores the full tuple on chain (anyone may submit it; the id is its hash) once the
//!   escrow holds some of the source asset.
//! * [`settle_intent`] swaps the escrowed oAsset into the target oAsset and burns it into a withdrawal
//!   to the intent's recipient, all in one snapshot. Anyone may submit it, so settlement does not depend
//!   on any relayer being honest or online.
//! * [`refund_intent`] returns the escrow to the intent's refund destination once the intent has
//!   expired (or sweeps whatever an already finished intent left behind).
//!
//! `ConvertIntent::source_amount` is in canonical (oAsset) base units. The swap uses the native AMM,
//! through the oUSDC hub when the pair has no direct pool.

use ace_model::account::AccountId;
use ace_model::state_tree::StateTree;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::canonical::{canonical_asset_id, domain_slot, get_record, put_record, CanonicalAssetRegistry};
use crate::error::{BridgeError, SwapError};
use crate::intent::ConvertIntent;
use crate::swap::{load_pool, pool_id};
use crate::types::bridge_authority_id;

/// `OP_BRIDGE_ADMIN` kinds carried by [`IntentRequest`].
pub const BRIDGE_ADMIN_REGISTER_INTENT: u8 = 7;
pub const BRIDGE_ADMIN_SETTLE_INTENT: u8 = 8;
pub const BRIDGE_ADMIN_REFUND_INTENT: u8 = 9;

const INTENT_RECORD_DOMAIN: &[u8] = b"ace-defi:intent-record:v1:";
const ESCROW_DOMAIN: &[u8] = b"ace-defi:intent-escrow:v1:";
const NEXT_WITHDRAWAL_SLOT: &[u8; 8] = b"nxt_w_id";
/// Canonical hub asset used when a pair has no direct pool.
const HUB_SYMBOL: &str = "oUSDC";
const HUB_DECIMALS: u8 = 6;

#[derive(Debug, thiserror::Error)]
pub enum IntentError {
    #[error("intent is invalid: {0}")]
    Invalid(String),
    #[error("intent {0} is already registered")]
    AlreadyRegistered(String),
    #[error("intent {0} is not registered")]
    NotRegistered(String),
    #[error("intent has expired at slot {expiry}, now {now}")]
    Expired { expiry: u64, now: u64 },
    #[error("intent is not refundable yet: expires at slot {expiry}, now {now}")]
    NotExpired { expiry: u64, now: u64 },
    #[error("intent escrow holds {have}, the intent needs {need}")]
    EscrowTooSmall { have: u64, need: u64 },
    #[error("nothing to refund")]
    NothingToRefund,
    #[error("the intent's escrow holds none of the source asset yet")]
    EscrowNotFunded,
    #[error("no swap route between the canonical assets")]
    NoRoute,
    #[error("swap failed: {0}")]
    Swap(#[from] SwapError),
    #[error(transparent)]
    Bridge(#[from] BridgeError),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum IntentStatus {
    Registered,
    Settled { withdrawal_id: u64, amount_out: u64 },
    Refunded { withdrawal_id: u64, amount: u64 },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntentRecord {
    pub intent: ConvertIntent,
    pub status: IntentStatus,
    pub registered_slot: u64,
}

/// What a settlement or refund produced.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IntentOutcome {
    pub withdrawal_id: u64,
    /// Amount burned into the withdrawal, in canonical base units.
    pub amount: u64,
}

/// What a relayer needs to decide the next step for an intent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntentView {
    pub record: Option<IntentRecord>,
    pub escrow: AccountId,
    /// The escrow's balance of the source canonical asset (zero for an unregistered intent).
    pub escrow_balance: u64,
    pub current_slot: u64,
    /// `settle_intent` would be accepted now (it may still fail on slippage).
    pub settleable: bool,
    /// `refund_intent` would be accepted now.
    pub refundable: bool,
}

/// The `OP_BRIDGE_ADMIN` request for kinds 7 to 9. The first nine bytes (`nonce`, `kind`) match every
/// other bridge admin request, so the kind byte tells them apart.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntentRequest {
    pub nonce: u64,
    pub kind: u8,
    pub intent_id: [u8; 32],
    /// Present for registration only.
    pub intent: Option<ConvertIntent>,
}

impl IntentRequest {
    pub fn register(nonce: u64, intent: ConvertIntent) -> Self {
        Self { nonce, kind: BRIDGE_ADMIN_REGISTER_INTENT, intent_id: intent.intent_id, intent: Some(intent) }
    }

    pub fn settle(nonce: u64, intent_id: [u8; 32]) -> Self {
        Self { nonce, kind: BRIDGE_ADMIN_SETTLE_INTENT, intent_id, intent: None }
    }

    pub fn refund(nonce: u64, intent_id: [u8; 32]) -> Self {
        Self { nonce, kind: BRIDGE_ADMIN_REFUND_INTENT, intent_id, intent: None }
    }
}

/// The keyless account that receives a deposit made for `intent_id`.
pub fn intent_escrow_id(intent_id: &[u8; 32]) -> AccountId {
    let mut hasher = Sha256::new();
    hasher.update(ESCROW_DOMAIN);
    hasher.update(intent_id);
    AccountId::from_bytes(hasher.finalize().into())
}

pub fn get_intent(state: &StateTree, intent_id: &[u8; 32]) -> Result<Option<IntentRecord>, BridgeError> {
    get_record(state, &record_slot(intent_id))
}

fn record_slot(intent_id: &[u8; 32]) -> [u8; 32] {
    domain_slot(INTENT_RECORD_DOMAIN, intent_id)
}

/// Read-only view for the RPC and the relayer.
pub fn intent_view(state: &StateTree, intent_id: &[u8; 32], current_slot: u64) -> Result<IntentView, IntentError> {
    let escrow = intent_escrow_id(intent_id);
    let Some(record) = get_intent(state, intent_id)? else {
        return Ok(IntentView {
            record: None,
            escrow,
            escrow_balance: 0,
            current_slot,
            settleable: false,
            refundable: false,
        });
    };
    let source = canonical_of(state, &record.intent.source_asset)?;
    let escrow_balance = ace_n_vm::token_runtime::balance_of(state, source.mint.as_bytes(), &escrow);
    let open = record.status == IntentStatus::Registered;
    let expired = current_slot > record.intent.expiry_slot;
    let settleable = open && !expired && escrow_balance >= record.intent.source_amount;
    let refundable = escrow_balance > 0 && (!open || expired);
    Ok(IntentView { record: Some(record), escrow, escrow_balance, current_slot, settleable, refundable })
}

pub fn register_intent(
    state: &mut StateTree,
    intent: &ConvertIntent,
    current_slot: u64,
) -> Result<(), IntentError> {
    if !intent.validate_id() {
        return Err(IntentError::Invalid("intent_id does not match the tuple".into()));
    }
    if intent.source_amount == 0 || intent.min_amount_out == 0 {
        return Err(IntentError::Invalid("source_amount and min_amount_out must be positive".into()));
    }
    // Phase A has no protocol fee recipient and settlement is intentionally
    // permissionless. Accepting non-zero quote/set fields would commit the
    // user to constraints the chain does not execute, so reserved values fail
    // closed until the verified-quote and versioned relayer-set state exists.
    if intent.fee_quote_bps != 0 {
        return Err(IntentError::Invalid(
            "fee_quote_bps is reserved and must be zero".into(),
        ));
    }
    if intent.relayer_set_id != 0 {
        return Err(IntentError::Invalid(
            "relayer_set_id is reserved and must be zero for permissionless settlement".into(),
        ));
    }
    if intent.expiry_slot <= current_slot {
        return Err(IntentError::Expired { expiry: intent.expiry_slot, now: current_slot });
    }
    if intent.source_asset == intent.target_asset {
        return Err(IntentError::Invalid("source and target asset are the same".into()));
    }
    if get_intent(state, &intent.intent_id)?.is_some() {
        return Err(IntentError::AlreadyRegistered(hex::encode(intent.intent_id)));
    }

    let source = CanonicalAssetRegistry::get_mapping(state, &intent.source_asset)?
        .ok_or_else(|| BridgeError::AssetNotMapped(format!("{:?}", intent.source_asset)))?;
    let target = CanonicalAssetRegistry::get_mapping(state, &intent.target_asset)?
        .ok_or_else(|| BridgeError::AssetNotMapped(format!("{:?}", intent.target_asset)))?;
    if !source.mint_enabled {
        return Err(BridgeError::MintDisabled.into());
    }
    if !target.withdraw_enabled || !source.withdraw_enabled {
        // The refund path withdraws the source asset, so both directions must be open.
        return Err(BridgeError::WithdrawDisabled.into());
    }
    crate::withdraw::validate_external_destination(state, &intent.target_asset, &intent.recipient)?;
    crate::withdraw::validate_external_destination(state, &intent.source_asset, &intent.refund_destination)?;

    // Registration is free of any authority, so it must cost something real or anyone could fill state with
    // records: the escrow has to hold some of the source asset. Any amount will do, so a deposit that is
    // smaller than the intent can still be registered and refunded.
    let source_mint = canonical_of(state, &intent.source_asset)?.mint;
    if ace_n_vm::token_runtime::balance_of(state, source_mint.as_bytes(), &intent_escrow_id(&intent.intent_id)) == 0 {
        return Err(IntentError::EscrowNotFunded);
    }

    put_record(
        state,
        &record_slot(&intent.intent_id),
        &IntentRecord { intent: intent.clone(), status: IntentStatus::Registered, registered_slot: current_slot },
    )?;
    Ok(())
}

pub fn settle_intent(
    state: &mut StateTree,
    intent_id: &[u8; 32],
    current_slot: u64,
) -> Result<IntentOutcome, IntentError> {
    let snapshot = state.snapshot();
    let result = settle_inner(state, intent_id, current_slot);
    if result.is_err() {
        state.rollback(snapshot);
    }
    result
}

fn settle_inner(
    state: &mut StateTree,
    intent_id: &[u8; 32],
    current_slot: u64,
) -> Result<IntentOutcome, IntentError> {
    let mut record = get_intent(state, intent_id)?
        .ok_or_else(|| IntentError::NotRegistered(hex::encode(intent_id)))?;
    if record.status != IntentStatus::Registered {
        return Err(IntentError::Invalid("intent is already finished".into()));
    }
    let intent = record.intent.clone();
    if current_slot > intent.expiry_slot {
        return Err(IntentError::Expired { expiry: intent.expiry_slot, now: current_slot });
    }

    let escrow = intent_escrow_id(intent_id);
    let source = canonical_of(state, &intent.source_asset)?;
    let target = canonical_of(state, &intent.target_asset)?;
    let have = ace_n_vm::token_runtime::balance_of(state, source.mint.as_bytes(), &escrow);
    if have < intent.source_amount {
        return Err(IntentError::EscrowTooSmall { have, need: intent.source_amount });
    }

    let amount_out = if source.id == target.id {
        intent.source_amount
    } else {
        swap_through_hub(state, &escrow, &source.mint, &target.mint, intent.source_amount)?
    };
    if amount_out < intent.min_amount_out {
        return Err(SwapError::SlippageExceeded { min_out: intent.min_amount_out, actual_out: amount_out }.into());
    }

    let withdrawal_id = allocate_withdrawal_id(state)?;
    crate::withdraw::request_oasset_withdrawal(
        state,
        &escrow,
        *intent_id,
        target.id,
        amount_out,
        intent.target_asset.clone(),
        intent.recipient.clone(),
        current_slot,
        withdrawal_id,
    )?;

    record.status = IntentStatus::Settled { withdrawal_id, amount_out };
    put_record(state, &record_slot(intent_id), &record)?;
    Ok(IntentOutcome { withdrawal_id, amount: amount_out })
}

pub fn refund_intent(
    state: &mut StateTree,
    intent_id: &[u8; 32],
    current_slot: u64,
) -> Result<IntentOutcome, IntentError> {
    let snapshot = state.snapshot();
    let result = refund_inner(state, intent_id, current_slot);
    if result.is_err() {
        state.rollback(snapshot);
    }
    result
}

fn refund_inner(
    state: &mut StateTree,
    intent_id: &[u8; 32],
    current_slot: u64,
) -> Result<IntentOutcome, IntentError> {
    let mut record = get_intent(state, intent_id)?
        .ok_or_else(|| IntentError::NotRegistered(hex::encode(intent_id)))?;
    let intent = record.intent.clone();
    let finished = record.status != IntentStatus::Registered;
    if !finished && current_slot <= intent.expiry_slot {
        return Err(IntentError::NotExpired { expiry: intent.expiry_slot, now: current_slot });
    }

    let escrow = intent_escrow_id(intent_id);
    let source = canonical_of(state, &intent.source_asset)?;
    let amount = ace_n_vm::token_runtime::balance_of(state, source.mint.as_bytes(), &escrow);
    if amount == 0 {
        return Err(IntentError::NothingToRefund);
    }

    let withdrawal_id = allocate_withdrawal_id(state)?;
    crate::withdraw::request_oasset_withdrawal(
        state,
        &escrow,
        *intent_id,
        source.id,
        amount,
        intent.source_asset.clone(),
        intent.refund_destination.clone(),
        current_slot,
        withdrawal_id,
    )?;

    if !finished {
        record.status = IntentStatus::Refunded { withdrawal_id, amount };
        put_record(state, &record_slot(intent_id), &record)?;
    }
    Ok(IntentOutcome { withdrawal_id, amount })
}

struct Canonical {
    id: crate::canonical::CanonicalAssetId,
    mint: AccountId,
}

fn canonical_of(state: &StateTree, asset: &crate::types::ExternalAsset) -> Result<Canonical, IntentError> {
    let mapping = CanonicalAssetRegistry::get_mapping(state, asset)?
        .ok_or_else(|| BridgeError::AssetNotMapped(format!("{asset:?}")))?;
    let canonical = CanonicalAssetRegistry::get_canonical_asset(state, &mapping.canonical_asset)?
        .ok_or_else(|| BridgeError::CanonicalAssetNotFound(hex::encode(mapping.canonical_asset.0)))?;
    if !canonical.active {
        return Err(BridgeError::CanonicalAssetInactive(canonical.symbol).into());
    }
    Ok(Canonical { id: mapping.canonical_asset, mint: canonical.mint })
}

/// Swap `amount_in` of `from` into `to` for `owner`: directly when a pool exists, otherwise through the hub.
///
/// Under the 2026-11-21 rules both routes are tried and the one paying more is taken; a route that cannot
/// execute, such as an empty pool, is passed over. Taking the direct pool whenever it existed let anyone stop
/// every intent for a pair with an empty pool, or price them through a thin one.
fn swap_through_hub(
    state: &mut StateTree,
    owner: &AccountId,
    from: &AccountId,
    to: &AccountId,
    amount_in: u64,
) -> Result<u64, IntentError> {
    if !state.rules_2026_11_21() {
        if load_pool(state, &pool_id(from, to))?.is_some() {
            return Ok(crate::swap::swap(state, from, to, owner, amount_in, 1)?);
        }
        return swap_via_hub(state, owner, from, to, amount_in);
    }
    let direct = |state: &mut StateTree| -> Result<u64, IntentError> {
        if load_pool(state, &pool_id(from, to))?.is_none() {
            return Err(IntentError::NoRoute);
        }
        Ok(crate::swap::swap(state, from, to, owner, amount_in, 1)?)
    };
    let via_hub = |state: &mut StateTree| swap_via_hub(state, owner, from, to, amount_in);
    let snapshot = state.snapshot();
    let direct_out = direct(state).ok();
    state.rollback(snapshot.clone());
    match (direct_out, via_hub(state)) {
        (Some(direct_amount), Ok(hub_amount)) if direct_amount <= hub_amount => Ok(hub_amount),
        (Some(_), _) => {
            state.rollback(snapshot);
            direct(state)
        }
        (None, hub_out) => hub_out,
    }
}

/// Swap through the hub asset: `from` → hub → `to`.
fn swap_via_hub(
    state: &mut StateTree,
    owner: &AccountId,
    from: &AccountId,
    to: &AccountId,
    amount_in: u64,
) -> Result<u64, IntentError> {
    let hub_id = canonical_asset_id(HUB_SYMBOL, HUB_DECIMALS)?;
    let hub = CanonicalAssetRegistry::get_canonical_asset(state, &hub_id)?
        .ok_or(IntentError::NoRoute)?
        .mint;
    if &hub == from || &hub == to {
        return Err(IntentError::NoRoute);
    }
    if load_pool(state, &pool_id(from, &hub))?.is_none() || load_pool(state, &pool_id(&hub, to))?.is_none() {
        return Err(IntentError::NoRoute);
    }
    let mid = crate::swap::swap(state, from, &hub, owner, amount_in, 1)?;
    Ok(crate::swap::swap(state, &hub, to, owner, mid, 1)?)
}

/// Same allocator the oAsset withdrawal opcode uses: the next id lives in the bridge account's storage.
fn allocate_withdrawal_id(state: &mut StateTree) -> Result<u64, IntentError> {
    let bridge = bridge_authority_id();
    let mut slot = [0u8; 32];
    slot[..8].copy_from_slice(NEXT_WITHDRAWAL_SLOT);
    let stored = state.get_storage(&bridge, &slot);
    let id = u64::from_le_bytes(stored[..8].try_into().unwrap());
    let mut next = [0u8; 32];
    let after = id
        .checked_add(1)
        .ok_or_else(|| IntentError::Invalid("withdrawal id overflow".into()))?;
    next[..8].copy_from_slice(&after.to_le_bytes());
    state.set_storage(&bridge, slot, next);
    Ok(id)
}
