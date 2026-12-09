//! Atomic conversion between account-based canonical oBTC and BVM UTXOs.

use ace_model::account::AccountId;
use ace_model::state_tree::StateTree;
use ace_n_vm::bvm::utxo::{Utxo, UtxoState};
use ace_n_vm::raw_btc::{bvm_account_lock, valid_represented_lock, verify_bvm_redemption};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::canonical::{
    domain_slot, get_record, put_record, CanonicalAssetId, CanonicalAssetRegistry,
};
use crate::error::BridgeError;

const REPRESENTED_DOMAIN: &[u8] = b"btc:bvm-represented:v1:";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BvmRepresentation {
    pub canonical_asset: CanonicalAssetId,
    pub represented_sats: u64,
}

pub fn bvm_escrow_account(asset: &CanonicalAssetId) -> AccountId {
    let mut h = Sha256::new();
    h.update(b"ace:bvm-representation-escrow:v1:");
    h.update(asset.as_bytes());
    AccountId::from_bytes(h.finalize().into())
}

pub fn represented_balance(
    state: &StateTree,
    asset: &CanonicalAssetId,
) -> Result<u64, BridgeError> {
    Ok(
        get_record::<BvmRepresentation>(state, &represented_slot(asset))?
            .map(|record| record.represented_sats)
            .unwrap_or(0),
    )
}

pub fn account_to_bvm(
    state: &mut StateTree,
    owner: &AccountId,
    canonical_asset: CanonicalAssetId,
    amount_sats: u64,
    script_pubkey: Vec<u8>,
    conversion_id: [u8; 32],
) -> Result<Utxo, BridgeError> {
    let snapshot = state.snapshot();
    let result = (|| {
        if amount_sats == 0 || script_pubkey.is_empty() {
            return Err(BridgeError::InvalidAmount);
        }
        if !valid_represented_lock(state, &script_pubkey, owner) {
            return Err(BridgeError::InvalidDepositProof(
                "unsupported BVM output lock or missing verified script registration".into(),
            ));
        }
        let canonical = CanonicalAssetRegistry::get_canonical_asset(state, &canonical_asset)?
            .ok_or_else(|| BridgeError::CanonicalAssetNotFound(hex::encode(canonical_asset.0)))?;
        if canonical.decimals != 8 || !canonical.active {
            return Err(BridgeError::CanonicalAssetInactive(canonical.symbol));
        }
        let escrow = bvm_escrow_account(&canonical_asset);
        ace_n_vm::token_runtime::transfer_between_owners(
            state,
            canonical.mint.as_bytes(),
            owner,
            &escrow,
            amount_sats,
        )
        .map_err(BridgeError::BurnError)?;
        let mut h = Sha256::new();
        h.update(b"ace:bvm-oasset-conversion:v1:");
        h.update(conversion_id);
        h.update(owner.as_bytes());
        h.update(canonical_asset.as_bytes());
        let utxo = Utxo {
            txid: h.finalize().into(),
            vout: 0,
            value: amount_sats,
            script_pubkey,
            asset: Some(canonical_asset.0),
        };
        // Represented-asset outputs exist only under the 2026-11-20 rules: the testnet, the one chain
        // with earlier history, has no Bitcoin vault, so the per-asset balance counter is always kept.
        UtxoState::add_utxo(state, owner, &utxo, true).map_err(BridgeError::MintError)?;
        update_represented(state, &canonical_asset, amount_sats, true)?;
        check_representation_invariant(state, &canonical_asset)?;
        Ok(utxo)
    })();
    if result.is_err() {
        state.rollback(snapshot);
    }
    result
}

pub fn bvm_to_account(
    state: &mut StateTree,
    recipient: &AccountId,
    canonical_asset: CanonicalAssetId,
    txid: [u8; 32],
    vout: u32,
) -> Result<u64, BridgeError> {
    redeem_bvm_output(state, recipient, canonical_asset, txid, vout, None)
}

pub fn redeem_bvm_output(
    state: &mut StateTree,
    recipient: &AccountId,
    canonical_asset: CanonicalAssetId,
    txid: [u8; 32],
    vout: u32,
    bitcoin_spend: Option<(u32, &[u8])>,
) -> Result<u64, BridgeError> {
    let snapshot = state.snapshot();
    let result = (|| {
        let (owner, utxo) = UtxoState::registered_owner(state, &txid, vout)
            .and_then(|owner| UtxoState::get_utxo(state, &owner, &txid, vout).map(|u| (owner, u)))
            .ok_or_else(|| {
                BridgeError::InvalidDepositProof("BVM UTXO is missing or spent".into())
            })?;
        if utxo.asset != Some(canonical_asset.0) {
            return Err(BridgeError::MappingMismatch);
        }
        match bitcoin_spend {
            None if &owner == recipient && utxo.script_pubkey == bvm_account_lock(recipient) => {}
            None => {
                return Err(BridgeError::InvalidDepositProof(
                    "Bitcoin script authorization required".into(),
                ));
            }
            Some((chain_id, raw)) => {
                verify_bvm_redemption(raw, &utxo, &owner, canonical_asset.as_bytes(), recipient, chain_id)
                    .map_err(|e| BridgeError::InvalidDepositProof(e.to_string()))?;
            }
        }
        UtxoState::spend_utxo(state, &owner, &txid, vout, true)
            .ok_or_else(|| BridgeError::InvalidDepositProof("BVM UTXO spend failed".into()))?;
        let canonical = CanonicalAssetRegistry::get_canonical_asset(state, &canonical_asset)?
            .ok_or_else(|| BridgeError::CanonicalAssetNotFound(hex::encode(canonical_asset.0)))?;
        ace_n_vm::token_runtime::transfer_between_owners(
            state,
            canonical.mint.as_bytes(),
            &bvm_escrow_account(&canonical_asset),
            recipient,
            utxo.value,
        )
        .map_err(BridgeError::MintError)?;
        update_represented(state, &canonical_asset, utxo.value, false)?;
        check_representation_invariant(state, &canonical_asset)?;
        Ok(utxo.value)
    })();
    if result.is_err() {
        state.rollback(snapshot);
    }
    result
}

pub fn check_representation_invariant(
    state: &StateTree,
    asset: &CanonicalAssetId,
) -> Result<(), BridgeError> {
    let canonical = CanonicalAssetRegistry::get_canonical_asset(state, asset)?
        .ok_or_else(|| BridgeError::CanonicalAssetNotFound(hex::encode(asset.0)))?;
    let escrow = ace_n_vm::token_runtime::balance_of(
        state,
        canonical.mint.as_bytes(),
        &bvm_escrow_account(asset),
    );
    let represented = represented_balance(state, asset)?;
    // Direct transfers to escrow create no UTXO claim. Only a deficit leaves
    // existing UTXOs undercollateralized.
    if escrow < represented {
        return Err(BridgeError::ReserveInvariantViolation(format!(
            "BVM escrow {escrow} is below represented UTXOs {represented}"
        )));
    }
    Ok(())
}

fn update_represented(
    state: &mut StateTree,
    asset: &CanonicalAssetId,
    amount: u64,
    increase: bool,
) -> Result<(), BridgeError> {
    let current = represented_balance(state, asset)?;
    let represented_sats = if increase {
        current
            .checked_add(amount)
            .ok_or(BridgeError::ArithmeticOverflow)?
    } else {
        current
            .checked_sub(amount)
            .ok_or(BridgeError::InsufficientBalance {
                have: current,
                need: amount,
            })?
    };
    put_record(
        state,
        &represented_slot(asset),
        &BvmRepresentation {
            canonical_asset: *asset,
            represented_sats,
        },
    )
}

fn represented_slot(asset: &CanonicalAssetId) -> [u8; 32] {
    domain_slot(REPRESENTED_DOMAIN, asset.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::risk::RiskTier;
    use crate::types::bridge_authority_id;

    #[test]
    fn conversion_round_trip_preserves_supply_and_native_balance() {
        let mut state = StateTree::new();
        let canonical = CanonicalAssetRegistry::register_canonical_asset(
            &mut state,
            "oBTC",
            8,
            RiskTier::Tier1,
        )
        .unwrap();
        let owner = AccountId::from_bytes([3; 32]);
        state.insert(ace_model::account::Account::new(owner));
        ace_n_vm::token_runtime::mint_to_owner(
            &mut state,
            canonical.mint.as_bytes(),
            owner.as_bytes(),
            10_000,
            &bridge_authority_id(),
        )
        .unwrap();
        crate::ReserveAccounting::increase_supply(&mut state, &canonical.id, 10_000).unwrap();
        let native_before = state.get(&owner).unwrap().balance;
        let escrow = bvm_escrow_account(&canonical.id);
        ace_n_vm::token_runtime::transfer_between_owners(
            &mut state, canonical.mint.as_bytes(), &owner, &escrow, 1,
        ).unwrap();
        let utxo =
            account_to_bvm(&mut state, &owner, canonical.id, 4_000, bvm_account_lock(&owner), [7; 32]).unwrap();
        assert_eq!(state.get(&owner).unwrap().balance, native_before);
        assert_eq!(represented_balance(&state, &canonical.id).unwrap(), 4_000);
        let mut deficient = state.clone();
        ace_n_vm::token_runtime::transfer_between_owners(
            &mut deficient, canonical.mint.as_bytes(), &escrow, &owner, 2,
        ).unwrap();
        assert!(check_representation_invariant(&deficient, &canonical.id).is_err());
        assert_eq!(
            crate::ReserveAccounting::active_supply(&state, &canonical.id).unwrap(),
            10_000
        );
        assert_eq!(
            bvm_to_account(&mut state, &owner, canonical.id, utxo.txid, 0).unwrap(),
            4_000
        );
        assert_eq!(represented_balance(&state, &canonical.id).unwrap(), 0);
        assert_eq!(
            ace_n_vm::token_runtime::balance_of(&state, canonical.mint.as_bytes(), &owner),
            9_999
        );
        assert_eq!(state.get(&owner).unwrap().balance, native_before);
        assert_eq!(ace_n_vm::token_runtime::balance_of(&state, canonical.mint.as_bytes(), &escrow), 1);
    }
}
