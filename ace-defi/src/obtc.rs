//! Canonical oBTC product surface across N-VM execution faces.
//!
//! Mainnet rule: every execution style (native token_runtime, EVM ERC-20
//! alias, SVM token account, BVM UTXO representation) settles against the
//! **same** canonical oBTC mint / supply. This module is the single place
//! that resolves those views and checks shared-liquidity invariants.

use ace_model::account::AccountId;
use ace_model::state_tree::StateTree;
use serde::{Deserialize, Serialize};

use crate::bitcoin::{
    active_vault, effective_bridge_controls, check_representation_invariant, represented_balance,
    BitcoinBridgeControls, BitcoinVaultDescriptor,
};
use crate::canonical::{
    canonical_asset_id, CanonicalAsset, CanonicalAssetId, CanonicalAssetRegistry,
};
use crate::error::BridgeError;
use crate::reserve::{
    CanonicalLiability, CanonicalReserveTotal, CanonicalSupply, ReserveAccounting,
};
use crate::types::{ExternalAsset, ExternalChain};

pub const OBTC_SYMBOL: &str = "oBTC";
pub const OBTC_DECIMALS: u8 = 8;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObtcProductView {
    pub canonical: CanonicalAsset,
    pub mint: AccountId,
    pub erc20_address: [u8; 20],
    /// Circulating oBTC, excluding tokens surrendered for redemption.
    pub supply: u64,
    /// Runtime token mint total, including redeemed tokens retained by the bridge.
    pub mint_supply: u64,
    pub reserve_backing_sats: u64,
    pub pending_withdrawal_sats: u64,
    pub bvm_represented_sats: u64,
    pub bridge: Option<BitcoinBridgeControls>,
    pub vault: Option<BitcoinVaultDescriptor>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObtcOwnerBalances {
    pub owner: AccountId,
    pub account_sats: u64,
    pub bvm_obtc_sats: u64,
    pub spendable_sats: u64,
}

/// Deterministic canonical id for oBTC (symbol + 8 decimals).
pub fn obtc_canonical_id() -> Result<CanonicalAssetId, BridgeError> {
    canonical_asset_id(OBTC_SYMBOL, OBTC_DECIMALS)
}

/// Resolve the live oBTC mapping used by the Bitcoin peg, preferring the
/// external Bitcoin native mapping when present.
pub fn resolve_obtc_asset(state: &StateTree) -> Result<CanonicalAssetId, BridgeError> {
    let external = ExternalAsset::Native(ExternalChain::Bitcoin);
    if let Some(mapping) = CanonicalAssetRegistry::get_mapping(state, &external)? {
        return Ok(mapping.canonical_asset);
    }
    let fallback = obtc_canonical_id()?;
    if CanonicalAssetRegistry::get_canonical_asset(state, &fallback)?.is_some() {
        return Ok(fallback);
    }
    Err(BridgeError::CanonicalAssetNotFound(OBTC_SYMBOL.into()))
}

pub fn product_view(state: &StateTree) -> Result<ObtcProductView, BridgeError> {
    let id = resolve_obtc_asset(state)?;
    let canonical = CanonicalAssetRegistry::get_canonical_asset(state, &id)?
        .ok_or_else(|| BridgeError::CanonicalAssetNotFound(hex::encode(id.0)))?;
    if canonical.symbol != OBTC_SYMBOL || canonical.decimals != OBTC_DECIMALS {
        return Err(BridgeError::MappingMismatch);
    }
    let mint_supply = ace_n_vm::token_runtime::get_mint_meta(state, canonical.mint.as_bytes())
        .map(|m| m.supply)
        .unwrap_or(0);
    let reserve =
        ReserveAccounting::get_reserve_total(state, &id)?.unwrap_or(CanonicalReserveTotal {
            canonical_asset: id,
            backing_total: 0,
        });
    let liability = ReserveAccounting::get_liability(state, &id)?.unwrap_or(CanonicalLiability {
        canonical_asset: id,
        pending_withdrawal: 0,
    });
    Ok(ObtcProductView {
        mint: canonical.mint,
        erc20_address: ace_n_vm::token_runtime::runtime_erc20_address_for_mint(
            canonical.mint.as_bytes(),
        ),
        supply: ReserveAccounting::active_supply(state, &id)?,
        mint_supply,
        reserve_backing_sats: reserve.backing_total,
        pending_withdrawal_sats: liability.pending_withdrawal,
        bvm_represented_sats: represented_balance(state, &id)?,
        bridge: effective_bridge_controls(state)?,
        vault: active_vault(state)?,
        canonical,
    })
}

pub fn owner_balances(
    state: &StateTree,
    owner: &AccountId,
) -> Result<ObtcOwnerBalances, BridgeError> {
    let id = resolve_obtc_asset(state)?;
    let canonical = CanonicalAssetRegistry::get_canonical_asset(state, &id)?
        .ok_or_else(|| BridgeError::CanonicalAssetNotFound(hex::encode(id.0)))?;
    let account_sats = ace_n_vm::token_runtime::balance_of(state, canonical.mint.as_bytes(), owner);
    let bvm_obtc_sats = ace_n_vm::bvm::utxo::UtxoState::asset_balance(state, owner, Some(id.0));
    Ok(ObtcOwnerBalances {
        owner: *owner,
        account_sats,
        bvm_obtc_sats,
        spendable_sats: account_sats.saturating_add(bvm_obtc_sats),
    })
}

/// Mainnet shared-liquidity invariant for oBTC:
/// circulating supply plus cumulative redemptions equals minted supply;
/// redemption and BVM escrow must cover their respective obligations.
pub fn check_shared_liquidity_invariants(state: &StateTree) -> Result<(), BridgeError> {
    let view = product_view(state)?;
    if !view.canonical.active {
        return Err(BridgeError::CanonicalAssetInactive(view.canonical.symbol));
    }
    let supply_record =
        ReserveAccounting::get_supply(state, &view.canonical.id)?.unwrap_or(CanonicalSupply {
            canonical_asset: view.canonical.id,
            total_minted: 0,
            total_burned: 0,
            active_supply: 0,
            safety_buffer: 0,
        });
    let issued = view.supply.checked_add(supply_record.total_burned)
        .ok_or(BridgeError::ArithmeticOverflow)?;
    if issued != view.mint_supply || issued != supply_record.total_minted {
        return Err(BridgeError::ReserveInvariantViolation(format!(
            "oBTC issued {issued}, mint supply {}, reserve total minted {}",
            view.mint_supply, supply_record.total_minted
        )));
    }
    let surrendered = ace_n_vm::token_runtime::balance_of(
        state, view.mint.as_bytes(), &crate::types::bridge_authority_id(),
    );
    if surrendered < supply_record.total_burned {
        return Err(BridgeError::ReserveInvariantViolation(format!(
            "oBTC bridge holds {surrendered}, below total redemptions {}", supply_record.total_burned
        )));
    }
    ReserveAccounting::check_invariant(state, &view.canonical.id)?;
    check_representation_invariant(state, &view.canonical.id)?;
    Ok(())
}

/// Ensure the EVM ERC-20 alias for the oBTC mint is registered (idempotent).
pub fn ensure_erc20_alias(state: &mut StateTree) -> Result<[u8; 20], BridgeError> {
    let view = product_view(state)?;
    let addr = ace_n_vm::token_runtime::runtime_erc20_address_for_mint(view.mint.as_bytes());
    if ace_n_vm::token_runtime::mint_for_runtime_erc20_address(state, &addr)
        != Some(*view.mint.as_bytes())
    {
        ace_n_vm::token_runtime::register_runtime_erc20_mapping_for_existing_mint(
            state,
            view.mint.as_bytes(),
        );
    }
    Ok(addr)
}
