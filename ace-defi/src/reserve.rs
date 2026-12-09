//! OmniLiquid reserve accounting for canonical oAssets.

use ace_model::state_tree::StateTree;
use serde::{Deserialize, Serialize};

use crate::canonical::{domain_slot, get_record, put_record, CanonicalAssetId};
use crate::error::BridgeError;
use crate::types::ExternalAsset;

const RESERVE_POSITION_DOMAIN: &[u8] = b"omni:reserve-position:v1:";
const CANONICAL_SUPPLY_DOMAIN: &[u8] = b"omni:canonical-supply:v1:";
const CANONICAL_RESERVE_TOTAL_DOMAIN: &[u8] = b"omni:canonical-reserve-total:v1:";
const CANONICAL_LIABILITY_DOMAIN: &[u8] = b"omni:canonical-liability:v1:";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReservePosition {
    pub external_asset: ExternalAsset,
    pub canonical_asset: CanonicalAssetId,
    pub total_deposited: u64,
    pub total_withdrawn: u64,
    pub pending_withdrawal: u64,
    pub available: u64,
    pub last_updated_slot: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanonicalSupply {
    pub canonical_asset: CanonicalAssetId,
    pub total_minted: u64,
    pub total_burned: u64,
    pub active_supply: u64,
    pub safety_buffer: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanonicalReserveTotal {
    pub canonical_asset: CanonicalAssetId,
    pub backing_total: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanonicalLiability {
    pub canonical_asset: CanonicalAssetId,
    pub pending_withdrawal: u64,
}

pub struct ReserveAccounting;

impl ReserveAccounting {
    pub fn init_position(
        state: &mut StateTree,
        external_asset: &ExternalAsset,
        canonical_asset: &CanonicalAssetId,
    ) -> Result<(), BridgeError> {
        if Self::get_position(state, external_asset)?.is_some() {
            return Ok(());
        }
        let position = ReservePosition {
            external_asset: external_asset.clone(),
            canonical_asset: *canonical_asset,
            total_deposited: 0,
            total_withdrawn: 0,
            pending_withdrawal: 0,
            available: 0,
            last_updated_slot: 0,
        };
        put_record(state, &reserve_slot(external_asset), &position)
    }

    pub fn init_supply(
        state: &mut StateTree,
        canonical_asset: &CanonicalAssetId,
    ) -> Result<(), BridgeError> {
        if Self::get_supply(state, canonical_asset)?.is_some() {
            return Ok(());
        }
        let supply = CanonicalSupply {
            canonical_asset: *canonical_asset,
            total_minted: 0,
            total_burned: 0,
            active_supply: 0,
            safety_buffer: 0,
        };
        put_record(state, &supply_slot(canonical_asset), &supply)?;
        let reserve = CanonicalReserveTotal {
            canonical_asset: *canonical_asset,
            backing_total: 0,
        };
        put_record(state, &reserve_total_slot(canonical_asset), &reserve)?;
        let liability = CanonicalLiability {
            canonical_asset: *canonical_asset,
            pending_withdrawal: 0,
        };
        put_record(state, &liability_slot(canonical_asset), &liability)
    }

    pub fn get_position(
        state: &StateTree,
        external_asset: &ExternalAsset,
    ) -> Result<Option<ReservePosition>, BridgeError> {
        get_record(state, &reserve_slot(external_asset))
    }

    pub fn get_supply(
        state: &StateTree,
        canonical_asset: &CanonicalAssetId,
    ) -> Result<Option<CanonicalSupply>, BridgeError> {
        get_record(state, &supply_slot(canonical_asset))
    }

    pub fn record_deposit(
        state: &mut StateTree,
        external_asset: &ExternalAsset,
        canonical_asset: &CanonicalAssetId,
        amount: u64,
        slot: u64,
    ) -> Result<(), BridgeError> {
        if amount == 0 {
            return Err(BridgeError::InvalidAmount);
        }
        let mut position = Self::get_position(state, external_asset)?.unwrap_or(ReservePosition {
            external_asset: external_asset.clone(),
            canonical_asset: *canonical_asset,
            total_deposited: 0,
            total_withdrawn: 0,
            pending_withdrawal: 0,
            available: 0,
            last_updated_slot: 0,
        });
        if position.canonical_asset != *canonical_asset {
            return Err(BridgeError::MappingMismatch);
        }
        position.total_deposited = position
            .total_deposited
            .checked_add(amount)
            .ok_or(BridgeError::ArithmeticOverflow)?;
        position.available = position
            .available
            .checked_add(amount)
            .ok_or(BridgeError::ArithmeticOverflow)?;
        position.last_updated_slot = slot;
        put_record(state, &reserve_slot(external_asset), &position)?;
        Self::increase_reserve_total(state, canonical_asset, amount).map(|_| ())
    }

    pub fn reserve_withdrawal(
        state: &mut StateTree,
        external_asset: &ExternalAsset,
        canonical_asset: &CanonicalAssetId,
        amount: u64,
        slot: u64,
    ) -> Result<(), BridgeError> {
        if amount == 0 {
            return Err(BridgeError::InvalidAmount);
        }
        let mut position = Self::get_position(state, external_asset)?
            .ok_or(BridgeError::AssetNotMapped(format!("{external_asset:?}")))?;
        if position.canonical_asset != *canonical_asset {
            return Err(BridgeError::MappingMismatch);
        }
        if position.available < amount {
            return Err(BridgeError::InsufficientReserve {
                have: position.available,
                need: amount,
            });
        }
        let next_position_pending = position
            .pending_withdrawal
            .checked_add(amount)
            .ok_or(BridgeError::ArithmeticOverflow)?;
        let mut liability =
            Self::get_liability(state, canonical_asset)?.unwrap_or(CanonicalLiability {
                canonical_asset: *canonical_asset,
                pending_withdrawal: 0,
            });
        let next_canonical_pending = liability
            .pending_withdrawal
            .checked_add(amount)
            .ok_or(BridgeError::ArithmeticOverflow)?;

        position.available -= amount;
        position.pending_withdrawal = next_position_pending;
        position.last_updated_slot = slot;
        liability.pending_withdrawal = next_canonical_pending;
        put_record(state, &reserve_slot(external_asset), &position)?;
        put_record(state, &liability_slot(canonical_asset), &liability)
    }

    pub fn finalize_withdrawal(
        state: &mut StateTree,
        external_asset: &ExternalAsset,
        amount: u64,
        slot: u64,
    ) -> Result<(), BridgeError> {
        let mut position = Self::get_position(state, external_asset)?
            .ok_or(BridgeError::AssetNotMapped(format!("{external_asset:?}")))?;
        if position.pending_withdrawal < amount {
            return Err(BridgeError::InsufficientReserve {
                have: position.pending_withdrawal,
                need: amount,
            });
        }
        let canonical_asset = position.canonical_asset;
        let mut liability = Self::get_liability(state, &canonical_asset)?.ok_or_else(|| {
            BridgeError::ReserveInvariantViolation(format!(
                "missing liability record for {}",
                hex::encode(canonical_asset.as_bytes())
            ))
        })?;
        if liability.pending_withdrawal < amount {
            return Err(BridgeError::ReserveInvariantViolation(format!(
                "canonical pending withdrawal {} is below finalized amount {amount}",
                liability.pending_withdrawal
            )));
        }
        let reserve_total = Self::reserve_total(state, &canonical_asset)?;
        if reserve_total < amount {
            return Err(BridgeError::InsufficientReserve {
                have: reserve_total,
                need: amount,
            });
        }
        position.pending_withdrawal -= amount;
        position.total_withdrawn = position
            .total_withdrawn
            .checked_add(amount)
            .ok_or(BridgeError::ArithmeticOverflow)?;
        position.last_updated_slot = slot;
        liability.pending_withdrawal -= amount;
        put_record(state, &reserve_slot(external_asset), &position)?;
        put_record(state, &liability_slot(&canonical_asset), &liability)?;
        Self::decrease_reserve_total(state, &canonical_asset, amount).map(|_| ())
    }

    pub fn cancel_withdrawal(
        state: &mut StateTree,
        external_asset: &ExternalAsset,
        amount: u64,
        slot: u64,
    ) -> Result<(), BridgeError> {
        let mut position = Self::get_position(state, external_asset)?
            .ok_or(BridgeError::AssetNotMapped(format!("{external_asset:?}")))?;
        if position.pending_withdrawal < amount {
            return Err(BridgeError::InsufficientReserve {
                have: position.pending_withdrawal,
                need: amount,
            });
        }
        let canonical_asset = position.canonical_asset;
        let mut liability = Self::get_liability(state, &canonical_asset)?.ok_or_else(|| {
            BridgeError::ReserveInvariantViolation(format!(
                "missing liability record for {}",
                hex::encode(canonical_asset.as_bytes())
            ))
        })?;
        if liability.pending_withdrawal < amount {
            return Err(BridgeError::ReserveInvariantViolation(format!(
                "canonical pending withdrawal {} is below cancelled amount {amount}",
                liability.pending_withdrawal
            )));
        }
        position.pending_withdrawal -= amount;
        position.available = position
            .available
            .checked_add(amount)
            .ok_or(BridgeError::ArithmeticOverflow)?;
        position.last_updated_slot = slot;
        liability.pending_withdrawal -= amount;
        put_record(state, &reserve_slot(external_asset), &position)?;
        put_record(state, &liability_slot(&canonical_asset), &liability)
    }

    pub fn active_supply(
        state: &StateTree,
        canonical_asset: &CanonicalAssetId,
    ) -> Result<u64, BridgeError> {
        Ok(Self::get_supply(state, canonical_asset)?
            .map(|s| s.active_supply)
            .unwrap_or(0))
    }

    pub fn pending_withdrawal(
        state: &StateTree,
        canonical_asset: &CanonicalAssetId,
    ) -> Result<u64, BridgeError> {
        Ok(Self::get_liability(state, canonical_asset)?
            .map(|liability| liability.pending_withdrawal)
            .unwrap_or(0))
    }

    pub fn get_liability(
        state: &StateTree,
        canonical_asset: &CanonicalAssetId,
    ) -> Result<Option<CanonicalLiability>, BridgeError> {
        get_record(state, &liability_slot(canonical_asset))
    }

    pub fn increase_supply(
        state: &mut StateTree,
        canonical_asset: &CanonicalAssetId,
        amount: u64,
    ) -> Result<(), BridgeError> {
        let mut supply = Self::get_supply(state, canonical_asset)?.unwrap_or(CanonicalSupply {
            canonical_asset: *canonical_asset,
            total_minted: 0,
            total_burned: 0,
            active_supply: 0,
            safety_buffer: 0,
        });
        supply.total_minted = supply
            .total_minted
            .checked_add(amount)
            .ok_or(BridgeError::ArithmeticOverflow)?;
        supply.active_supply = supply
            .active_supply
            .checked_add(amount)
            .ok_or(BridgeError::ArithmeticOverflow)?;
        put_record(state, &supply_slot(canonical_asset), &supply)
    }

    pub fn decrease_supply(
        state: &mut StateTree,
        canonical_asset: &CanonicalAssetId,
        amount: u64,
    ) -> Result<(), BridgeError> {
        let mut supply = Self::get_supply(state, canonical_asset)?.ok_or(
            BridgeError::CanonicalAssetNotFound(hex::encode(canonical_asset.as_bytes())),
        )?;
        if supply.active_supply < amount {
            return Err(BridgeError::InsufficientBalance {
                have: supply.active_supply,
                need: amount,
            });
        }
        supply.total_burned = supply
            .total_burned
            .checked_add(amount)
            .ok_or(BridgeError::ArithmeticOverflow)?;
        supply.active_supply -= amount;
        put_record(state, &supply_slot(canonical_asset), &supply)
    }

    pub fn check_invariant(
        state: &StateTree,
        canonical_asset: &CanonicalAssetId,
    ) -> Result<(), BridgeError> {
        let supply = Self::get_supply(state, canonical_asset)?.unwrap_or(CanonicalSupply {
            canonical_asset: *canonical_asset,
            total_minted: 0,
            total_burned: 0,
            active_supply: 0,
            safety_buffer: 0,
        });
        let reserve_total = Self::reserve_total(state, canonical_asset)?;
        let pending_withdrawal = Self::pending_withdrawal(state, canonical_asset)?;
        let required = supply
            .active_supply
            .checked_add(pending_withdrawal)
            .and_then(|amount| amount.checked_add(supply.safety_buffer))
            .ok_or(BridgeError::ArithmeticOverflow)?;
        if required > reserve_total {
            return Err(BridgeError::ReserveInvariantViolation(format!(
                "active supply {} + pending withdrawal {pending_withdrawal} + safety buffer {} exceeds reserve total {reserve_total}",
                supply.active_supply, supply.safety_buffer
            )));
        }
        Ok(())
    }

    pub fn reserve_total(
        state: &StateTree,
        canonical_asset: &CanonicalAssetId,
    ) -> Result<u64, BridgeError> {
        Ok(Self::get_reserve_total(state, canonical_asset)?
            .map(|r| r.backing_total)
            .unwrap_or(0))
    }

    pub fn get_reserve_total(
        state: &StateTree,
        canonical_asset: &CanonicalAssetId,
    ) -> Result<Option<CanonicalReserveTotal>, BridgeError> {
        get_record(state, &reserve_total_slot(canonical_asset))
    }

    fn increase_reserve_total(
        state: &mut StateTree,
        canonical_asset: &CanonicalAssetId,
        amount: u64,
    ) -> Result<u64, BridgeError> {
        let mut total =
            Self::get_reserve_total(state, canonical_asset)?.unwrap_or(CanonicalReserveTotal {
                canonical_asset: *canonical_asset,
                backing_total: 0,
            });
        total.backing_total = total
            .backing_total
            .checked_add(amount)
            .ok_or(BridgeError::ArithmeticOverflow)?;
        let out = total.backing_total;
        put_record(state, &reserve_total_slot(canonical_asset), &total)?;
        Ok(out)
    }

    fn decrease_reserve_total(
        state: &mut StateTree,
        canonical_asset: &CanonicalAssetId,
        amount: u64,
    ) -> Result<u64, BridgeError> {
        let mut total = Self::get_reserve_total(state, canonical_asset)?.ok_or(
            BridgeError::CanonicalAssetNotFound(hex::encode(canonical_asset.as_bytes())),
        )?;
        if total.backing_total < amount {
            return Err(BridgeError::InsufficientReserve {
                have: total.backing_total,
                need: amount,
            });
        }
        total.backing_total -= amount;
        let out = total.backing_total;
        put_record(state, &reserve_total_slot(canonical_asset), &total)?;
        Ok(out)
    }
}

fn reserve_slot(asset: &ExternalAsset) -> [u8; 32] {
    domain_slot(RESERVE_POSITION_DOMAIN, &asset.label())
}

fn supply_slot(asset: &CanonicalAssetId) -> [u8; 32] {
    domain_slot(CANONICAL_SUPPLY_DOMAIN, asset.as_bytes())
}

fn reserve_total_slot(asset: &CanonicalAssetId) -> [u8; 32] {
    domain_slot(CANONICAL_RESERVE_TOTAL_DOMAIN, asset.as_bytes())
}

fn liability_slot(asset: &CanonicalAssetId) -> [u8; 32] {
    domain_slot(CANONICAL_LIABILITY_DOMAIN, asset.as_bytes())
}

/// One external asset's reserve position, for operators (read-only).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReserveSnapshot {
    pub external_asset: ExternalAsset,
    pub canonical_asset: String,
    pub total_deposited: u64,
    pub total_withdrawn: u64,
    pub pending_withdrawal: u64,
    pub available: u64,
    pub last_updated_slot: u64,
}

/// One canonical asset's supply, backing and liability.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanonicalSnapshot {
    pub canonical_asset: String,
    pub total_minted: u64,
    pub total_burned: u64,
    pub active_supply: u64,
    pub safety_buffer: u64,
    pub backing_total: u64,
    pub pending_withdrawal: u64,
    /// `backing_total - (active_supply + pending_withdrawal + safety_buffer)`; negative means the invariant is broken.
    pub headroom: i128,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct BridgeReservesReport {
    pub positions: Vec<ReserveSnapshot>,
    pub canonical: Vec<CanonicalSnapshot>,
}

impl ReserveAccounting {
    /// Positions for the requested external assets plus the canonical totals they roll up into.
    /// Unmapped assets are skipped, so a caller can ask about every asset it knows of.
    pub fn report(
        state: &StateTree,
        external_assets: &[ExternalAsset],
    ) -> Result<BridgeReservesReport, BridgeError> {
        let mut report = BridgeReservesReport::default();
        let mut seen: Vec<CanonicalAssetId> = Vec::new();
        for asset in external_assets {
            let Some(p) = Self::get_position(state, asset)? else {
                continue;
            };
            if !seen.contains(&p.canonical_asset) {
                seen.push(p.canonical_asset);
            }
            report.positions.push(ReserveSnapshot {
                external_asset: p.external_asset,
                canonical_asset: hex::encode(p.canonical_asset.as_bytes()),
                total_deposited: p.total_deposited,
                total_withdrawn: p.total_withdrawn,
                pending_withdrawal: p.pending_withdrawal,
                available: p.available,
                last_updated_slot: p.last_updated_slot,
            });
        }
        for id in seen {
            let supply = Self::get_supply(state, &id)?.unwrap_or(CanonicalSupply {
                canonical_asset: id,
                total_minted: 0,
                total_burned: 0,
                active_supply: 0,
                safety_buffer: 0,
            });
            let backing_total = Self::reserve_total(state, &id)?;
            let pending_withdrawal = Self::pending_withdrawal(state, &id)?;
            let required = i128::from(supply.active_supply)
                + i128::from(pending_withdrawal)
                + i128::from(supply.safety_buffer);
            report.canonical.push(CanonicalSnapshot {
                canonical_asset: hex::encode(id.as_bytes()),
                total_minted: supply.total_minted,
                total_burned: supply.total_burned,
                active_supply: supply.active_supply,
                safety_buffer: supply.safety_buffer,
                backing_total,
                pending_withdrawal,
                headroom: i128::from(backing_total) - required,
            });
        }
        Ok(report)
    }
}

#[cfg(test)]
mod report_tests {
    use super::*;

    #[test]
    fn report_rolls_positions_up_to_the_canonical_asset() {
        let mut state = StateTree::new();
        let canonical = CanonicalAssetId([7u8; 32]);
        let eth = ExternalAsset::Erc20([1u8; 20]);
        let sol = ExternalAsset::SplToken([2u8; 32]);
        ReserveAccounting::init_supply(&mut state, &canonical).unwrap();
        ReserveAccounting::record_deposit(&mut state, &eth, &canonical, 8, 1).unwrap();
        ReserveAccounting::record_deposit(&mut state, &sol, &canonical, 2, 2).unwrap();
        ReserveAccounting::increase_supply(&mut state, &canonical, 10).unwrap();
        ReserveAccounting::reserve_withdrawal(&mut state, &eth, &canonical, 3, 3).unwrap();

        let unmapped = ExternalAsset::Erc20([9u8; 20]);
        let report = ReserveAccounting::report(&state, &[eth.clone(), sol, unmapped]).unwrap();
        assert_eq!(report.positions.len(), 2);
        let eth_pos = report.positions.iter().find(|p| p.external_asset == eth).unwrap();
        assert_eq!((eth_pos.available, eth_pos.pending_withdrawal), (5, 3));
        assert_eq!(report.canonical.len(), 1);
        let c = &report.canonical[0];
        assert_eq!((c.backing_total, c.active_supply, c.pending_withdrawal), (10, 10, 3));
        // 10 backing - (10 supply + 3 pending): the chain is promising more than it holds
        assert_eq!(c.headroom, -3);
    }
}
