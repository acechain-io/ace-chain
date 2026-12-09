//! Consensus-enforced Bitcoin bridge circuit breakers and launch cap.

use ace_model::account::AccountId;
use ace_model::state_tree::StateTree;
use serde::{Deserialize, Serialize};

use crate::canonical::{domain_slot, get_record, put_record, CanonicalAssetRegistry};
use crate::error::BridgeError;
use crate::reserve::ReserveAccounting;
use crate::types::{ExternalAsset, ExternalChain};

const CONTROLS_DOMAIN: &[u8] = b"btc:bridge-controls:v1";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BitcoinBridgeControls {
    pub authority: AccountId,
    pub deposit_paused: bool,
    pub withdraw_requests_paused: bool,
    pub signing_paused: bool,
    pub tvl_cap_sats: u64,
}

impl Default for BitcoinBridgeControls {
    fn default() -> Self {
        Self {
            authority: AccountId::from_bytes([0; 32]),
            deposit_paused: true,
            withdraw_requests_paused: true,
            signing_paused: true,
            tvl_cap_sats: 0,
        }
    }
}

pub fn set_bridge_controls(
    state: &mut StateTree,
    controls: &BitcoinBridgeControls,
) -> Result<(), BridgeError> {
    put_record(state, &domain_slot(CONTROLS_DOMAIN, &[]), controls)
}

/// Genesis wrote these authorities with no private key. The founder may claim
/// one once. A real authority is not a placeholder and cannot be seized.
pub fn placeholder_bridge_authority(authority: &AccountId) -> bool {
    authority.0 == [0u8; 32] || authority.0 == [1u8; 32]
}

pub fn authorize_bitcoin_controls_update(
    sender: &AccountId,
    current: &AccountId,
    next: &AccountId,
    founder: Option<AccountId>,
) -> Result<(), &'static str> {
    if sender == current && next == current {
        return Ok(());
    }
    if placeholder_bridge_authority(current) {
        let Some(founder) = founder else {
            return Err(
                "placeholder Bitcoin bridge authority can only be claimed by the genesis founder",
            );
        };
        if sender == &founder && next == &founder {
            return Ok(());
        }
        return Err(
            "only the genesis founder may claim a placeholder Bitcoin bridge authority, and the new authority must be the founder",
        );
    }
    Err("only the immutable Bitcoin bridge control authority may update controls")
}

pub fn authorize_bitcoin_vault_rotation(
    sender: &AccountId,
    authority: &AccountId,
    founder: Option<AccountId>,
) -> Result<(), &'static str> {
    if sender == authority {
        return Ok(());
    }
    if placeholder_bridge_authority(authority) && founder == Some(*sender) {
        return Ok(());
    }
    Err("only the Bitcoin bridge control authority may rotate the vault")
}

pub fn bridge_controls(state: &StateTree) -> Result<Option<BitcoinBridgeControls>, BridgeError> {
    get_record(state, &domain_slot(CONTROLS_DOMAIN, &[]))
}

/// Combine the stored governor flags with the chain and asset gates seen by a wallet.
pub fn effective_bridge_controls(state: &StateTree) -> Result<Option<BitcoinBridgeControls>, BridgeError> {
    let Some(mut controls) = bridge_controls(state)? else { return Ok(None) };
    let btc = ExternalAsset::Native(ExternalChain::Bitcoin);
    let mapping = CanonicalAssetRegistry::get_mapping(state, &btc)?;
    let canonical_active = match &mapping {
        Some(m) => CanonicalAssetRegistry::get_canonical_asset(state, &m.canonical_asset)?
            .is_some_and(|asset| asset.active),
        None => false,
    };
    controls.deposit_paused |= !canonical_active || controls.tvl_cap_sats == 0
        || !crate::ChainRegistry::deposit_open(state, &btc)?
        || !mapping.as_ref().is_some_and(|m| m.mint_enabled && !m.risk.deposit_paused);
    controls.withdraw_requests_paused |= !canonical_active || !crate::ChainRegistry::withdraw_open(state, &btc)?
        || !mapping.as_ref().is_some_and(|m| m.withdraw_enabled && !m.risk.withdraw_paused);
    Ok(Some(controls))
}

pub fn check_deposit_enabled(state: &StateTree, amount_sats: u64) -> Result<(), BridgeError> {
    let controls = bridge_controls(state)?.ok_or(BridgeError::DepositPaused)?;
    if controls.deposit_paused {
        return Err(BridgeError::DepositPaused);
    }
    let external = ExternalAsset::Native(ExternalChain::Bitcoin);
    let mapping = CanonicalAssetRegistry::get_mapping(state, &external)?
        .ok_or_else(|| BridgeError::AssetNotMapped("bitcoin:native".into()))?;
    let reserve = ReserveAccounting::reserve_total(state, &mapping.canonical_asset)?;
    if reserve
        .checked_add(amount_sats)
        .ok_or(BridgeError::ArithmeticOverflow)?
        > controls.tvl_cap_sats
    {
        return Err(BridgeError::LimitExceeded(
            "Bitcoin TVL cap exceeded".into(),
        ));
    }
    Ok(())
}

pub fn check_withdraw_requests_enabled(state: &StateTree) -> Result<(), BridgeError> {
    if bridge_controls(state)?.map_or(true, |controls| controls.withdraw_requests_paused) {
        return Err(BridgeError::WithdrawPaused);
    }
    Ok(())
}

pub fn check_signing_enabled(state: &StateTree) -> Result<(), BridgeError> {
    if bridge_controls(state)?.map_or(true, |controls| controls.signing_paused) {
        return Err(BridgeError::WithdrawPaused);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{RiskConfig, RiskTier};

    #[test]
    fn missing_controls_fail_closed() {
        let state = StateTree::new();
        assert!(matches!(
            check_deposit_enabled(&state, 1),
            Err(BridgeError::DepositPaused)
        ));
        assert!(matches!(
            check_withdraw_requests_enabled(&state),
            Err(BridgeError::WithdrawPaused)
        ));
        assert!(matches!(
            check_signing_enabled(&state),
            Err(BridgeError::WithdrawPaused)
        ));
    }

    #[test]
    fn pause_domains_and_tvl_cap_are_independent() {
        let mut state = StateTree::new();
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
            external,
            canonical.id,
            8,
            RiskConfig::tier1_stablecoin(),
        )
        .unwrap();
        set_bridge_controls(
            &mut state,
            &BitcoinBridgeControls {
                authority: AccountId::from_bytes([9; 32]),
                deposit_paused: false,
                withdraw_requests_paused: true,
                signing_paused: false,
                tvl_cap_sats: 1_000,
            },
        )
        .unwrap();
        assert!(check_deposit_enabled(&state, 1_000).is_ok());
        assert!(check_deposit_enabled(&state, 1_001).is_err());
        assert!(check_withdraw_requests_enabled(&state).is_err());
        assert!(check_signing_enabled(&state).is_ok());
    }

    #[test]
    fn founder_claims_placeholder_authority_once() {
        let founder = AccountId::from_bytes([9; 32]);
        let placeholder = AccountId::from_bytes([1; 32]);
        let stranger = AccountId::from_bytes([2; 32]);
        assert!(
            authorize_bitcoin_controls_update(&founder, &placeholder, &founder, Some(founder),)
                .is_ok()
        );
        assert!(authorize_bitcoin_vault_rotation(&founder, &placeholder, Some(founder)).is_ok());
        assert!(authorize_bitcoin_controls_update(
            &stranger,
            &placeholder,
            &founder,
            Some(founder),
        )
        .is_err());
        assert!(authorize_bitcoin_controls_update(
            &founder,
            &placeholder,
            &stranger,
            Some(founder),
        )
        .is_err());
        assert!(
            authorize_bitcoin_controls_update(&founder, &founder, &stranger, Some(founder))
                .is_err()
        );
        assert!(
            authorize_bitcoin_controls_update(&founder, &founder, &founder, Some(founder)).is_ok()
        );
        assert!(authorize_bitcoin_vault_rotation(&stranger, &founder, Some(founder)).is_err());
    }
}
