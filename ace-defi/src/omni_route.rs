//! Policy for the EVM OmniLiquid route.
//!
//! The Hook contract mirrors this state, but the native pool is what charges
//! the fee and rejects a swap. A reverted EVM transaction never reaches these
//! writers: the VM commits an admin or swap log only after the call succeeds.

use ace_model::account::AccountId;
use ace_model::state_tree::StateTree;
use serde::{Deserialize, Serialize};

use crate::canonical::{domain_slot, get_record, put_record};
use crate::error::SwapError;
use crate::swap::{amm_controls, quote_with_fee_ppm, swap_with_fee_ppm};

const CONTROLS_DOMAIN: &[u8] = b"ace-omni-route:controls:v1";
const ASSET_DOMAIN: &[u8] = b"ace-omni-route:asset:v1:";
const PAIR_DOMAIN: &[u8] = b"ace-omni-route:pair:v1:";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OmniRouteControls {
    pub authority: AccountId,
    pub paused: bool,
}

impl Default for OmniRouteControls {
    fn default() -> Self {
        Self {
            authority: AccountId::from_bytes([0u8; 32]),
            paused: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OmniAssetRoute {
    pub erc20: [u8; 20],
    pub max_amount_in: u64,
    pub enabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OmniPairRoute {
    pub base_fee_ppm: u32,
    pub max_fee_ppm: u32,
    pub enabled: bool,
    pub paused: bool,
}

pub fn dynamic_fee_ppm(
    base_fee_ppm: u32,
    max_fee_ppm: u32,
    amount_in: u64,
    max_amount_in: u64,
) -> Result<u32, SwapError> {
    if amount_in == 0 || max_amount_in == 0 || amount_in > max_amount_in {
        return Err(SwapError::InvalidPoolState(
            "amount is outside the configured OmniLiquid input limit".into(),
        ));
    }
    if base_fee_ppm > max_fee_ppm || max_fee_ppm > 1_000_000 {
        return Err(SwapError::InvalidPoolState(
            "OmniLiquid fee schedule is invalid".into(),
        ));
    }
    let spread = u128::from(max_fee_ppm - base_fee_ppm);
    let variable = spread * u128::from(amount_in) / u128::from(max_amount_in);
    u32::try_from(u128::from(base_fee_ppm) + variable)
        .map_err(|_| SwapError::InvalidPoolState("OmniLiquid fee overflow".into()))
}

pub fn set_omni_route_asset(
    state: &mut StateTree,
    caller: &AccountId,
    erc20: [u8; 20],
    asset_id: AccountId,
    max_amount_in: u64,
    enabled: bool,
) -> Result<(), SwapError> {
    ensure_authority(state, caller)?;
    if max_amount_in == 0 {
        return Err(SwapError::ZeroAmount);
    }
    if ace_n_vm::token_runtime::get_mint_meta(state, asset_id.as_bytes()).is_none() {
        return Err(SwapError::InvalidPoolState(
            "OmniLiquid asset is not a mint".into(),
        ));
    }
    let expected = ace_n_vm::token_runtime::runtime_erc20_address_for_mint(asset_id.as_bytes());
    if expected != erc20 {
        return Err(SwapError::InvalidPoolState(
            "ERC-20 address does not match the canonical mint".into(),
        ));
    }
    put_record(
        state,
        &domain_slot(ASSET_DOMAIN, asset_id.as_bytes()),
        &OmniAssetRoute {
            erc20,
            max_amount_in,
            enabled,
        },
    )
    .map_err(|error| SwapError::TokenRuntime(error.to_string()))
}

pub fn set_omni_route_pair(
    state: &mut StateTree,
    caller: &AccountId,
    asset_a: AccountId,
    asset_b: AccountId,
    base_fee_ppm: u32,
    max_fee_ppm: u32,
    enabled: bool,
    paused: bool,
) -> Result<(), SwapError> {
    ensure_authority(state, caller)?;
    if asset_a == asset_b {
        return Err(SwapError::IdenticalTokens);
    }
    if base_fee_ppm > max_fee_ppm || max_fee_ppm > 1_000_000 {
        return Err(SwapError::InvalidPoolState(
            "OmniLiquid fee schedule is invalid".into(),
        ));
    }
    if load_asset(state, &asset_a)?.is_none() || load_asset(state, &asset_b)?.is_none() {
        return Err(SwapError::InvalidPoolState(
            "OmniLiquid pair assets must be registered first".into(),
        ));
    }
    put_record(
        state,
        &domain_slot(PAIR_DOMAIN, &pair_key(&asset_a, &asset_b)),
        &OmniPairRoute {
            base_fee_ppm,
            max_fee_ppm,
            enabled,
            paused,
        },
    )
    .map_err(|error| SwapError::TokenRuntime(error.to_string()))
}

pub fn set_omni_route_paused(
    state: &mut StateTree,
    caller: &AccountId,
    paused: bool,
) -> Result<(), SwapError> {
    let mut controls = ensure_authority(state, caller)?;
    controls.paused = paused;
    put_controls(state, &controls)
}

pub fn quote_omni_route(
    state: &StateTree,
    token_in: &AccountId,
    token_out: &AccountId,
    amount_in: u64,
) -> Result<u64, SwapError> {
    let fee_ppm = route_fee_ppm(state, token_in, token_out, amount_in)?;
    quote_with_fee_ppm(state, token_in, token_out, amount_in, fee_ppm)
}

pub fn swap_omni_route(
    state: &mut StateTree,
    token_in: &AccountId,
    token_out: &AccountId,
    sender: &AccountId,
    amount_in: u64,
    min_amount_out: u64,
) -> Result<u64, SwapError> {
    let fee_ppm = route_fee_ppm(state, token_in, token_out, amount_in)?;
    swap_with_fee_ppm(
        state,
        token_in,
        token_out,
        sender,
        amount_in,
        min_amount_out,
        fee_ppm,
    )
}

fn route_fee_ppm(
    state: &StateTree,
    token_in: &AccountId,
    token_out: &AccountId,
    amount_in: u64,
) -> Result<u32, SwapError> {
    if amm_controls(state)?.swap_paused {
        return Err(SwapError::Paused("swap"));
    }
    if controls(state)?.paused {
        return Err(SwapError::Paused("omni_route"));
    }
    let input = configured_asset(state, token_in)?;
    let output = configured_asset(state, token_out)?;
    if !input.enabled {
        return Err(SwapError::InvalidPoolState(
            "OmniLiquid input asset is disabled".into(),
        ));
    }
    if !output.enabled {
        return Err(SwapError::InvalidPoolState(
            "OmniLiquid output asset is disabled".into(),
        ));
    }
    if amount_in > input.max_amount_in {
        return Err(SwapError::InvalidPoolState(format!(
            "OmniLiquid input {} exceeds limit {}",
            amount_in, input.max_amount_in
        )));
    }
    let pair = load_pair(state, token_in, token_out)?
        .ok_or_else(|| SwapError::InvalidPoolState("OmniLiquid pair is not configured".into()))?;
    if !pair.enabled || pair.paused {
        return Err(SwapError::Paused("omni_pair"));
    }
    dynamic_fee_ppm(
        pair.base_fee_ppm,
        pair.max_fee_ppm,
        amount_in,
        input.max_amount_in,
    )
}

fn configured_asset(state: &StateTree, asset_id: &AccountId) -> Result<OmniAssetRoute, SwapError> {
    let asset = load_asset(state, asset_id)?
        .ok_or_else(|| SwapError::InvalidPoolState("OmniLiquid asset is not configured".into()))?;
    let expected = ace_n_vm::token_runtime::runtime_erc20_address_for_mint(asset_id.as_bytes());
    if asset.erc20 != expected {
        return Err(SwapError::InvalidPoolState(
            "OmniLiquid asset mapping does not match the canonical mint".into(),
        ));
    }
    Ok(asset)
}

fn ensure_authority(
    state: &mut StateTree,
    caller: &AccountId,
) -> Result<OmniRouteControls, SwapError> {
    let mut controls = controls(state)?;
    if controls.authority == AccountId::from_bytes([0u8; 32]) {
        controls.authority = *caller;
        put_controls(state, &controls)?;
        return Ok(controls);
    }
    if caller != &controls.authority {
        return Err(SwapError::InvalidPoolState(
            "only the OmniLiquid route authority may update policy".into(),
        ));
    }
    Ok(controls)
}

fn controls(state: &StateTree) -> Result<OmniRouteControls, SwapError> {
    Ok(get_record(state, &domain_slot(CONTROLS_DOMAIN, &[]))
        .map_err(|error| SwapError::TokenRuntime(error.to_string()))?
        .unwrap_or_default())
}

fn put_controls(state: &mut StateTree, controls: &OmniRouteControls) -> Result<(), SwapError> {
    put_record(state, &domain_slot(CONTROLS_DOMAIN, &[]), controls)
        .map_err(|error| SwapError::TokenRuntime(error.to_string()))
}

fn load_asset(
    state: &StateTree,
    asset_id: &AccountId,
) -> Result<Option<OmniAssetRoute>, SwapError> {
    get_record(state, &domain_slot(ASSET_DOMAIN, asset_id.as_bytes()))
        .map_err(|error| SwapError::TokenRuntime(error.to_string()))
}

fn load_pair(
    state: &StateTree,
    asset_a: &AccountId,
    asset_b: &AccountId,
) -> Result<Option<OmniPairRoute>, SwapError> {
    get_record(
        state,
        &domain_slot(PAIR_DOMAIN, &pair_key(asset_a, asset_b)),
    )
    .map_err(|error| SwapError::TokenRuntime(error.to_string()))
}

fn pair_key(asset_a: &AccountId, asset_b: &AccountId) -> [u8; 64] {
    let (lo, hi) = if asset_a.as_bytes() <= asset_b.as_bytes() {
        (*asset_a, *asset_b)
    } else {
        (*asset_b, *asset_a)
    };
    let mut key = [0u8; 64];
    key[..32].copy_from_slice(lo.as_bytes());
    key[32..].copy_from_slice(hi.as_bytes());
    key
}
