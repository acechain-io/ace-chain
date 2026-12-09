//! Runtime-native constant-product AMM with StateTree-persisted pools.
//!
//! # Mainnet invariants
//!
//! - Pool metadata (`token_a`, `token_b`, `lp_mint`) is consensus state.
//! - Reserves are **derived** from `token_runtime` balances of the pool
//!   account — never an independent mutable counter that can drift.
//! - `lp_supply` is derived from the LP mint's total supply.
//! - Every mutating path snapshots + rolls back on failure.
//! - Nodes do not need an in-memory preload; restart reconstitutes from state.

use ace_model::account::{Account, AccountId};
use ace_model::state_tree::StateTree;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::canonical::{domain_slot, get_record, put_record};
use crate::error::{BridgeError, SwapError};
use crate::types::bridge_authority_id;

const POOL_RECORD_DOMAIN: &[u8] = b"ace-amm:pool:v1:";
const POOL_INDEX_COUNT_DOMAIN: &[u8] = b"ace-amm:pool-index-count:v1";
const POOL_INDEX_SLOT_DOMAIN: &[u8] = b"ace-amm:pool-index:v1:";
const AMM_CONTROLS_DOMAIN: &[u8] = b"ace-amm:controls:v1";

/// Fee numerator / denominator.  3/1000 = 0.3% (Uniswap v2 compatible).
pub const FEE_NUMERATOR: u64 = 3;
pub const FEE_DENOMINATOR: u64 = 1000;

/// Persisted pool identity (reserves are never stored here).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PoolRecord {
    pub pool_id: AccountId,
    pub token_a: AccountId,
    pub token_b: AccountId,
    pub lp_mint: AccountId,
    pub created_slot: u64,
}

/// Runtime view with live reserves derived from token balances.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pool {
    pub pool_id: AccountId,
    pub token_a: AccountId,
    pub token_b: AccountId,
    pub reserve_a: u64,
    pub reserve_b: u64,
    pub lp_mint: AccountId,
    pub lp_supply: u64,
    pub created_slot: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AmmControls {
    pub authority: AccountId,
    pub create_paused: bool,
    pub liquidity_paused: bool,
    pub swap_paused: bool,
}

impl Default for AmmControls {
    fn default() -> Self {
        Self {
            authority: AccountId::from_bytes([0; 32]),
            // Fail-closed until governance unpauses for mainnet.
            create_paused: true,
            liquidity_paused: true,
            swap_paused: true,
        }
    }
}

/// Compatibility handle. Correctness does not depend on in-memory caches.
#[derive(Debug, Default)]
pub struct SwapEngine;

impl SwapEngine {
    pub fn new() -> Self {
        Self
    }

    pub fn create_pool(
        &mut self,
        state: &mut StateTree,
        token_a: &AccountId,
        token_b: &AccountId,
    ) -> Result<AccountId, SwapError> {
        create_pool(state, token_a, token_b, 0)
    }

    pub fn add_liquidity(
        &mut self,
        state: &mut StateTree,
        token_a: &AccountId,
        token_b: &AccountId,
        provider: &AccountId,
        amount_a: u64,
        amount_b: u64,
    ) -> Result<u64, SwapError> {
        add_liquidity(state, token_a, token_b, provider, amount_a, amount_b)
    }

    pub fn remove_liquidity(
        &mut self,
        state: &mut StateTree,
        token_a: &AccountId,
        token_b: &AccountId,
        provider: &AccountId,
        lp_amount: u64,
    ) -> Result<(u64, u64), SwapError> {
        remove_liquidity(state, token_a, token_b, provider, lp_amount)
    }

    pub fn swap(
        &mut self,
        state: &mut StateTree,
        token_in: &AccountId,
        token_out: &AccountId,
        sender: &AccountId,
        amount_in: u64,
        min_amount_out: u64,
    ) -> Result<u64, SwapError> {
        swap(
            state,
            token_in,
            token_out,
            sender,
            amount_in,
            min_amount_out,
        )
    }

    pub fn get_pool(
        &self,
        state: &StateTree,
        token_a: &AccountId,
        token_b: &AccountId,
    ) -> Option<Pool> {
        load_pool(state, &pool_id(token_a, token_b)).ok().flatten()
    }

    pub fn quote(
        &self,
        state: &StateTree,
        token_in: &AccountId,
        token_out: &AccountId,
        amount_in: u64,
    ) -> Result<u64, SwapError> {
        quote(state, token_in, token_out, amount_in)
    }

    pub fn pool_count(&self, state: &StateTree) -> Result<u64, SwapError> {
        indexed_pool_count(state)
    }
}

pub fn pool_id(token_a: &AccountId, token_b: &AccountId) -> AccountId {
    let (lo, hi) = sort_pair(token_a, token_b);
    let mut hasher = Sha256::new();
    hasher.update(b"ace-pool:");
    hasher.update(lo.as_bytes());
    hasher.update(hi.as_bytes());
    AccountId::from_bytes(hasher.finalize().into())
}

/// LP shares locked by a pool's first deposit under the 2026-11-21 rules.
/// Without them the first provider could own a pool with one share, then
/// raise its price by donating reserves so a later deposit rounds down to a
/// fraction of what it paid in.
pub const MINIMUM_LIQUIDITY: u64 = 1_000;

/// Holder of the locked shares: derived, so no key controls it. Not the pool
/// account, whose LP balance counts as retired and leaves the supply.
pub fn locked_liquidity_owner() -> AccountId {
    AccountId::from_bytes(Sha256::digest(b"ace-lp-locked").into())
}

pub fn lp_mint_id(pool: &AccountId) -> AccountId {
    let mut hasher = Sha256::new();
    hasher.update(b"ace-lp-mint:");
    hasher.update(pool.as_bytes());
    AccountId::from_bytes(hasher.finalize().into())
}

pub fn set_amm_controls(
    state: &mut StateTree,
    caller: &AccountId,
    controls: &AmmControls,
) -> Result<(), SwapError> {
    let current = amm_controls(state)?;
    // Bootstrap: zero authority may be claimed once. Afterwards only the
    // current authority may update controls, and authority itself is immutable
    // (rotation requires a dedicated two-step path — not offered here).
    if current.authority != AccountId::from_bytes([0u8; 32]) {
        if caller != &current.authority {
            return Err(SwapError::InvalidPoolState(
                "only the AMM control authority may update controls".into(),
            ));
        }
        if controls.authority != current.authority {
            return Err(SwapError::InvalidPoolState(
                "AMM control authority is immutable".into(),
            ));
        }
    } else if controls.authority == AccountId::from_bytes([0u8; 32]) {
        return Err(SwapError::InvalidPoolState(
            "AMM control authority must be set on first write".into(),
        ));
    } else if caller != &controls.authority {
        return Err(SwapError::InvalidPoolState(
            "bootstrap caller must become the AMM control authority".into(),
        ));
    }
    put_record(state, &domain_slot(AMM_CONTROLS_DOMAIN, &[]), controls).map_err(map_bridge)
}

pub fn amm_controls(state: &StateTree) -> Result<AmmControls, SwapError> {
    Ok(get_record(state, &domain_slot(AMM_CONTROLS_DOMAIN, &[]))
        .map_err(map_bridge)?
        .unwrap_or_default())
}

/// Unpause helper for tests / governed bootstrap (still requires caller to
/// write an explicit controls record).
pub fn open_amm_for_tests(state: &mut StateTree) -> Result<(), SwapError> {
    let authority = bridge_authority_id();
    set_amm_controls(
        state,
        &authority,
        &AmmControls {
            authority,
            create_paused: false,
            liquidity_paused: false,
            swap_paused: false,
        },
    )
}

pub fn create_pool(
    state: &mut StateTree,
    token_a: &AccountId,
    token_b: &AccountId,
    created_slot: u64,
) -> Result<AccountId, SwapError> {
    ensure_create_enabled(state)?;
    if token_a == token_b {
        return Err(SwapError::IdenticalTokens);
    }
    if ace_n_vm::token_runtime::get_mint_meta(state, token_a.as_bytes()).is_none()
        || ace_n_vm::token_runtime::get_mint_meta(state, token_b.as_bytes()).is_none()
    {
        return Err(SwapError::InvalidPoolState(
            "both pool tokens must be existing mints".into(),
        ));
    }

    let (lo, hi) = sort_pair(token_a, token_b);
    let pid = pool_id(&lo, &hi);
    if load_pool_record(state, &pid)?.is_some() {
        return Err(SwapError::PoolAlreadyExists(hex::encode(pid.as_bytes())));
    }

    let snapshot = state.snapshot();
    let result = (|| {
        if !state.contains(&pid) {
            state.insert(Account::new(pid));
        }
        let lp = lp_mint_id(&pid);
        ace_n_vm::token_runtime::create_mint(state, lp.as_bytes(), 9, pid.as_bytes())
            .map_err(SwapError::TokenRuntime)?;
        let record = PoolRecord {
            pool_id: pid,
            token_a: lo,
            token_b: hi,
            lp_mint: lp,
            created_slot,
        };
        put_pool_record(state, &record)?;
        append_pool_index(state, &pid)?;
        Ok(pid)
    })();
    if result.is_err() {
        state.rollback(snapshot);
    }
    result
}

pub fn add_liquidity(
    state: &mut StateTree,
    token_a: &AccountId,
    token_b: &AccountId,
    provider: &AccountId,
    amount_a: u64,
    amount_b: u64,
) -> Result<u64, SwapError> {
    ensure_liquidity_enabled(state)?;
    if amount_a == 0 || amount_b == 0 {
        return Err(SwapError::ZeroAmount);
    }
    let mut pool = load_pool(state, &pool_id(token_a, token_b))?.ok_or_else(|| {
        SwapError::PoolNotFound(hex::encode(pool_id(token_a, token_b).as_bytes()))
    })?;
    let (amt_a, amt_b) = if token_a.as_bytes() <= token_b.as_bytes() {
        (amount_a, amount_b)
    } else {
        (amount_b, amount_a)
    };

    let bal_a = ace_n_vm::token_runtime::balance_of(state, pool.token_a.as_bytes(), provider);
    if bal_a < amt_a {
        return Err(SwapError::InsufficientBalance {
            have: bal_a,
            need: amt_a,
        });
    }
    let bal_b = ace_n_vm::token_runtime::balance_of(state, pool.token_b.as_bytes(), provider);
    if bal_b < amt_b {
        return Err(SwapError::InsufficientBalance {
            have: bal_b,
            need: amt_b,
        });
    }

    let snapshot = state.snapshot();
    let result = (|| {
        ace_n_vm::token_runtime::transfer_between_owners(
            state,
            pool.token_a.as_bytes(),
            provider,
            &pool.pool_id,
            amt_a,
        )
        .map_err(SwapError::TokenRuntime)?;
        ace_n_vm::token_runtime::transfer_between_owners(
            state,
            pool.token_b.as_bytes(),
            provider,
            &pool.pool_id,
            amt_b,
        )
        .map_err(SwapError::TokenRuntime)?;

        let lock_minimum = pool.lp_supply == 0 && state.rules_2026_11_21();
        let lp_amount_u128 = if pool.lp_supply == 0 {
            let total = isqrt(amt_a as u128 * amt_b as u128);
            if lock_minimum {
                total.checked_sub(u128::from(MINIMUM_LIQUIDITY)).ok_or(SwapError::ZeroAmount)?
            } else {
                total
            }
        } else {
            if pool.reserve_a == 0 || pool.reserve_b == 0 {
                return Err(SwapError::InvalidPoolState(
                    "non-zero LP supply with zero reserve".into(),
                ));
            }
            let lp_a = (amt_a as u128) * (pool.lp_supply as u128) / (pool.reserve_a as u128);
            let lp_b = (amt_b as u128) * (pool.lp_supply as u128) / (pool.reserve_b as u128);
            lp_a.min(lp_b)
        };
        let lp_amount: u64 = lp_amount_u128
            .try_into()
            .map_err(|_| SwapError::AmountOverflow)?;
        if lp_amount == 0 {
            return Err(SwapError::ZeroAmount);
        }
        if lock_minimum {
            ace_n_vm::token_runtime::mint_to_owner(
                state,
                pool.lp_mint.as_bytes(),
                locked_liquidity_owner().as_bytes(),
                MINIMUM_LIQUIDITY,
                &pool.pool_id,
            )
            .map_err(SwapError::TokenRuntime)?;
        }

        ace_n_vm::token_runtime::mint_to_owner(
            state,
            pool.lp_mint.as_bytes(),
            provider.as_bytes(),
            lp_amount,
            &pool.pool_id,
        )
        .map_err(SwapError::TokenRuntime)?;

        // Re-load and assert reserve derivation matches transfers.
        pool = load_pool(state, &pool.pool_id)?
            .ok_or_else(|| SwapError::InvalidPoolState("pool missing after mint".into()))?;
        assert_pool_healthy(&pool)?;
        Ok(lp_amount)
    })();
    if result.is_err() {
        state.rollback(snapshot);
    }
    result
}

pub fn remove_liquidity(
    state: &mut StateTree,
    token_a: &AccountId,
    token_b: &AccountId,
    provider: &AccountId,
    lp_amount: u64,
) -> Result<(u64, u64), SwapError> {
    ensure_liquidity_enabled(state)?;
    if lp_amount == 0 {
        return Err(SwapError::ZeroAmount);
    }
    let pool = load_pool(state, &pool_id(token_a, token_b))?.ok_or_else(|| {
        SwapError::PoolNotFound(hex::encode(pool_id(token_a, token_b).as_bytes()))
    })?;
    if lp_amount > pool.lp_supply {
        return Err(SwapError::InsufficientBalance {
            have: pool.lp_supply,
            need: lp_amount,
        });
    }
    let provider_lp = ace_n_vm::token_runtime::balance_of(state, pool.lp_mint.as_bytes(), provider);
    if provider_lp < lp_amount {
        return Err(SwapError::InsufficientBalance {
            have: provider_lp,
            need: lp_amount,
        });
    }

    let out_lo: u64 = (lp_amount as u128 * pool.reserve_a as u128 / pool.lp_supply as u128)
        .try_into()
        .map_err(|_| SwapError::AmountOverflow)?;
    let out_hi: u64 = (lp_amount as u128 * pool.reserve_b as u128 / pool.lp_supply as u128)
        .try_into()
        .map_err(|_| SwapError::AmountOverflow)?;
    if out_lo == 0 || out_hi == 0 {
        return Err(SwapError::ZeroAmount);
    }
    // Return amounts in the caller's token_a/token_b order.
    let (out_a, out_b) = if token_a.as_bytes() <= token_b.as_bytes() {
        (out_lo, out_hi)
    } else {
        (out_hi, out_lo)
    };

    let snapshot = state.snapshot();
    let result = (|| {
        ace_n_vm::token_runtime::transfer_between_owners(
            state,
            pool.lp_mint.as_bytes(),
            provider,
            &pool.pool_id,
            lp_amount,
        )
        .map_err(SwapError::TokenRuntime)?;
        ace_n_vm::token_runtime::transfer_between_owners(
            state,
            pool.token_a.as_bytes(),
            &pool.pool_id,
            provider,
            out_lo,
        )
        .map_err(SwapError::TokenRuntime)?;
        ace_n_vm::token_runtime::transfer_between_owners(
            state,
            pool.token_b.as_bytes(),
            &pool.pool_id,
            provider,
            out_hi,
        )
        .map_err(SwapError::TokenRuntime)?;
        let refreshed = load_pool(state, &pool.pool_id)?
            .ok_or_else(|| SwapError::InvalidPoolState("pool missing after remove".into()))?;
        assert_pool_healthy(&refreshed)?;
        Ok((out_a, out_b))
    })();
    if result.is_err() {
        state.rollback(snapshot);
    }
    result
}

/// Fee schedule for a constant-product quote.
///
/// `Legacy` is the native opcode path: 3/1000, unchanged from the original
/// Uniswap v2-compatible formula. `Ppm` is the OmniLiquid EVM route, whose
/// fee is parts-per-million and is chosen by the route policy.
#[derive(Clone, Copy)]
enum SwapFee {
    Legacy,
    Ppm(u32),
}

pub fn swap(
    state: &mut StateTree,
    token_in: &AccountId,
    token_out: &AccountId,
    sender: &AccountId,
    amount_in: u64,
    min_amount_out: u64,
) -> Result<u64, SwapError> {
    swap_with_schedule(
        state,
        token_in,
        token_out,
        sender,
        amount_in,
        min_amount_out,
        SwapFee::Legacy,
    )
}

pub fn swap_with_fee_ppm(
    state: &mut StateTree,
    token_in: &AccountId,
    token_out: &AccountId,
    sender: &AccountId,
    amount_in: u64,
    min_amount_out: u64,
    fee_ppm: u32,
) -> Result<u64, SwapError> {
    if fee_ppm > 1_000_000 {
        return Err(SwapError::InvalidPoolState(format!(
            "fee {fee_ppm} ppm exceeds 100%"
        )));
    }
    swap_with_schedule(
        state,
        token_in,
        token_out,
        sender,
        amount_in,
        min_amount_out,
        SwapFee::Ppm(fee_ppm),
    )
}

fn swap_with_schedule(
    state: &mut StateTree,
    token_in: &AccountId,
    token_out: &AccountId,
    sender: &AccountId,
    amount_in: u64,
    min_amount_out: u64,
    fee: SwapFee,
) -> Result<u64, SwapError> {
    ensure_swap_enabled(state)?;
    if amount_in == 0 {
        return Err(SwapError::ZeroAmount);
    }
    if token_in == token_out {
        return Err(SwapError::IdenticalTokens);
    }
    let pool = load_pool(state, &pool_id(token_in, token_out))?.ok_or_else(|| {
        SwapError::PoolNotFound(hex::encode(pool_id(token_in, token_out).as_bytes()))
    })?;
    if pool.reserve_a == 0 || pool.reserve_b == 0 {
        return Err(SwapError::InsufficientLiquidity);
    }

    let in_is_a = if *token_in == pool.token_a && *token_out == pool.token_b {
        true
    } else if *token_in == pool.token_b && *token_out == pool.token_a {
        false
    } else {
        return Err(SwapError::PoolNotFound(hex::encode(
            pool.pool_id.as_bytes(),
        )));
    };
    let (reserve_in, reserve_out) = if in_is_a {
        (pool.reserve_a, pool.reserve_b)
    } else {
        (pool.reserve_b, pool.reserve_a)
    };
    let amount_out = quote_amount(amount_in, reserve_in, reserve_out, fee)?;
    if amount_out < min_amount_out {
        return Err(SwapError::SlippageExceeded {
            min_out: min_amount_out,
            actual_out: amount_out,
        });
    }
    let bal = ace_n_vm::token_runtime::balance_of(state, token_in.as_bytes(), sender);
    if bal < amount_in {
        return Err(SwapError::InsufficientBalance {
            have: bal,
            need: amount_in,
        });
    }

    let snapshot = state.snapshot();
    let result = (|| {
        ace_n_vm::token_runtime::transfer_between_owners(
            state,
            token_in.as_bytes(),
            sender,
            &pool.pool_id,
            amount_in,
        )
        .map_err(SwapError::TokenRuntime)?;
        ace_n_vm::token_runtime::transfer_between_owners(
            state,
            token_out.as_bytes(),
            &pool.pool_id,
            sender,
            amount_out,
        )
        .map_err(SwapError::TokenRuntime)?;
        let refreshed = load_pool(state, &pool.pool_id)?
            .ok_or_else(|| SwapError::InvalidPoolState("pool missing after swap".into()))?;
        assert_pool_healthy(&refreshed)?;
        // Constant-product must not decrease after fee (k_after >= k_before * rough bound).
        let k_before = pool.reserve_a as u128 * pool.reserve_b as u128;
        let k_after = refreshed.reserve_a as u128 * refreshed.reserve_b as u128;
        if k_after < k_before {
            return Err(SwapError::InvalidPoolState(format!(
                "k decreased: before={k_before} after={k_after}"
            )));
        }
        Ok(amount_out)
    })();
    if result.is_err() {
        state.rollback(snapshot);
    }
    result
}

pub fn quote(
    state: &StateTree,
    token_in: &AccountId,
    token_out: &AccountId,
    amount_in: u64,
) -> Result<u64, SwapError> {
    let pool = load_pool(state, &pool_id(token_in, token_out))?.ok_or_else(|| {
        SwapError::PoolNotFound(hex::encode(pool_id(token_in, token_out).as_bytes()))
    })?;
    let in_is_a = if *token_in == pool.token_a && *token_out == pool.token_b {
        true
    } else if *token_in == pool.token_b && *token_out == pool.token_a {
        false
    } else {
        return Err(SwapError::PoolNotFound(hex::encode(
            pool.pool_id.as_bytes(),
        )));
    };
    let (reserve_in, reserve_out) = if in_is_a {
        (pool.reserve_a, pool.reserve_b)
    } else {
        (pool.reserve_b, pool.reserve_a)
    };
    quote_amount(amount_in, reserve_in, reserve_out, SwapFee::Legacy)
}

pub fn quote_with_fee_ppm(
    state: &StateTree,
    token_in: &AccountId,
    token_out: &AccountId,
    amount_in: u64,
    fee_ppm: u32,
) -> Result<u64, SwapError> {
    if fee_ppm > 1_000_000 {
        return Err(SwapError::InvalidPoolState(format!(
            "fee {fee_ppm} ppm exceeds 100%"
        )));
    }
    let pool = load_pool(state, &pool_id(token_in, token_out))?.ok_or_else(|| {
        SwapError::PoolNotFound(hex::encode(pool_id(token_in, token_out).as_bytes()))
    })?;
    let in_is_a = if *token_in == pool.token_a && *token_out == pool.token_b {
        true
    } else if *token_in == pool.token_b && *token_out == pool.token_a {
        false
    } else {
        return Err(SwapError::PoolNotFound(hex::encode(
            pool.pool_id.as_bytes(),
        )));
    };
    let (reserve_in, reserve_out) = if in_is_a {
        (pool.reserve_a, pool.reserve_b)
    } else {
        (pool.reserve_b, pool.reserve_a)
    };
    quote_amount(amount_in, reserve_in, reserve_out, SwapFee::Ppm(fee_ppm))
}

pub fn load_pool(state: &StateTree, pid: &AccountId) -> Result<Option<Pool>, SwapError> {
    let Some(record) = load_pool_record(state, pid)? else {
        return Ok(None);
    };
    let reserve_a =
        ace_n_vm::token_runtime::balance_of(state, record.token_a.as_bytes(), &record.pool_id);
    let reserve_b =
        ace_n_vm::token_runtime::balance_of(state, record.token_b.as_bytes(), &record.pool_id);
    let lp_supply = live_lp_supply(state, &record)?;
    Ok(Some(Pool {
        pool_id: record.pool_id,
        token_a: record.token_a,
        token_b: record.token_b,
        reserve_a,
        reserve_b,
        lp_mint: record.lp_mint,
        lp_supply,
        created_slot: record.created_slot,
    }))
}

pub fn list_pools(state: &StateTree) -> Result<Vec<Pool>, SwapError> {
    let count = indexed_pool_count(state)?;
    let mut out = Vec::with_capacity(count as usize);
    for idx in 0..count {
        let pid = indexed_pool_id(state, idx)?;
        if let Some(pool) = load_pool(state, &pid)? {
            out.push(pool);
        }
    }
    Ok(out)
}

pub fn list_pools_limited(state: &StateTree, limit: u64) -> Result<Vec<Pool>, SwapError> {
    let count = indexed_pool_count(state)?;
    if count > limit {
        return Err(SwapError::InvalidPoolState(format!(
            "pool collection has {count} entries; RPC limit is {limit}"
        )));
    }
    list_pools(state)
}

fn live_lp_supply(state: &StateTree, record: &PoolRecord) -> Result<u64, SwapError> {
    let meta = ace_n_vm::token_runtime::get_mint_meta(state, record.lp_mint.as_bytes())
        .ok_or_else(|| SwapError::InvalidPoolState("LP mint missing".into()))?;
    let retired =
        ace_n_vm::token_runtime::balance_of(state, record.lp_mint.as_bytes(), &record.pool_id);
    meta.supply
        .checked_sub(retired)
        .ok_or_else(|| SwapError::InvalidPoolState("LP retired exceeds mint supply".into()))
}

fn assert_pool_healthy(pool: &Pool) -> Result<(), SwapError> {
    if pool.lp_supply == 0 {
        if pool.reserve_a != 0 || pool.reserve_b != 0 {
            return Err(SwapError::InvalidPoolState(
                "zero LP with non-zero reserves".into(),
            ));
        }
        return Ok(());
    }
    if pool.reserve_a == 0 || pool.reserve_b == 0 {
        return Err(SwapError::InvalidPoolState(
            "non-zero LP with zero reserve side".into(),
        ));
    }
    Ok(())
}

fn quote_amount(
    amount_in: u64,
    reserve_in: u64,
    reserve_out: u64,
    fee: SwapFee,
) -> Result<u64, SwapError> {
    if amount_in == 0 {
        return Err(SwapError::ZeroAmount);
    }
    if reserve_in == 0 || reserve_out == 0 {
        return Err(SwapError::InsufficientLiquidity);
    }
    let (amount_in_with_fee, fee_denominator) = match fee {
        // 3/1000. Kept as its own integer path so existing native swaps do not
        // change rounding when the EVM route gains a ppm schedule.
        SwapFee::Legacy => (
            amount_in as u128 * (FEE_DENOMINATOR - FEE_NUMERATOR) as u128,
            FEE_DENOMINATOR as u128,
        ),
        SwapFee::Ppm(fee_ppm) => {
            let denominator = 1_000_000u128;
            let kept = denominator - u128::from(fee_ppm);
            (amount_in as u128 * kept, denominator)
        }
    };
    let numerator = amount_in_with_fee
        .checked_mul(reserve_out as u128)
        .ok_or(SwapError::AmountOverflow)?;
    let denominator = (reserve_in as u128)
        .checked_mul(fee_denominator)
        .and_then(|v| v.checked_add(amount_in_with_fee))
        .ok_or(SwapError::AmountOverflow)?;
    let amount_out = numerator / denominator;
    let amount_out: u64 = amount_out
        .try_into()
        .map_err(|_| SwapError::AmountOverflow)?;
    if amount_out == 0 {
        return Err(SwapError::InsufficientLiquidity);
    }
    Ok(amount_out)
}

fn sort_pair(a: &AccountId, b: &AccountId) -> (AccountId, AccountId) {
    if a.as_bytes() <= b.as_bytes() {
        (*a, *b)
    } else {
        (*b, *a)
    }
}

fn load_pool_record(state: &StateTree, pid: &AccountId) -> Result<Option<PoolRecord>, SwapError> {
    get_record(state, &domain_slot(POOL_RECORD_DOMAIN, pid.as_bytes())).map_err(map_bridge)
}

fn put_pool_record(state: &mut StateTree, record: &PoolRecord) -> Result<(), SwapError> {
    put_record(
        state,
        &domain_slot(POOL_RECORD_DOMAIN, record.pool_id.as_bytes()),
        record,
    )
    .map_err(map_bridge)
}

fn indexed_pool_count(state: &StateTree) -> Result<u64, SwapError> {
    let slot = domain_slot(POOL_INDEX_COUNT_DOMAIN, &[]);
    let raw = state.get_storage(&bridge_authority_id(), &slot);
    Ok(u64::from_le_bytes(raw[0..8].try_into().unwrap()))
}

fn indexed_pool_id(state: &StateTree, index: u64) -> Result<AccountId, SwapError> {
    let slot = domain_slot(POOL_INDEX_SLOT_DOMAIN, &index.to_le_bytes());
    let raw = state.get_storage(&bridge_authority_id(), &slot);
    if raw == [0u8; 32] {
        return Err(SwapError::InvalidPoolState(format!(
            "missing pool index {index}"
        )));
    }
    Ok(AccountId::from_bytes(raw))
}

fn append_pool_index(state: &mut StateTree, pid: &AccountId) -> Result<(), SwapError> {
    let count = indexed_pool_count(state)?;
    let count_slot = domain_slot(POOL_INDEX_COUNT_DOMAIN, &[]);
    let mut count_val = [0u8; 32];
    count_val[0..8].copy_from_slice(&(count + 1).to_le_bytes());
    state.set_storage(&bridge_authority_id(), count_slot, count_val);
    let idx_slot = domain_slot(POOL_INDEX_SLOT_DOMAIN, &count.to_le_bytes());
    state.set_storage(&bridge_authority_id(), idx_slot, *pid.as_bytes());
    Ok(())
}

fn ensure_create_enabled(state: &StateTree) -> Result<(), SwapError> {
    if amm_controls(state)?.create_paused {
        Err(SwapError::Paused("create_pool"))
    } else {
        Ok(())
    }
}

fn ensure_liquidity_enabled(state: &StateTree) -> Result<(), SwapError> {
    if amm_controls(state)?.liquidity_paused {
        Err(SwapError::Paused("liquidity"))
    } else {
        Ok(())
    }
}

fn ensure_swap_enabled(state: &StateTree) -> Result<(), SwapError> {
    if amm_controls(state)?.swap_paused {
        Err(SwapError::Paused("swap"))
    } else {
        Ok(())
    }
}

fn map_bridge(err: BridgeError) -> SwapError {
    SwapError::TokenRuntime(err.to_string())
}

fn isqrt(n: u128) -> u128 {
    if n == 0 {
        return 0;
    }
    let mut x = n;
    let mut y = (x + 1) / 2;
    while y < x {
        x = y;
        y = (x + n / x) / 2;
    }
    x
}

#[cfg(test)]
mod persistence_tests {
    use super::*;
    use ace_n_vm::token_runtime;

    fn mint(state: &mut StateTree, seed: u8) -> AccountId {
        let id = AccountId::from_bytes([seed; 32]);
        token_runtime::create_mint(state, id.as_bytes(), 8, id.as_bytes()).unwrap();
        id
    }

    #[test]
    fn pool_survives_engine_drop_via_state() {
        let mut state = StateTree::new();
        open_amm_for_tests(&mut state).unwrap();
        let a = mint(&mut state, 1);
        let b = mint(&mut state, 2);
        let mut eng = SwapEngine::new();
        let pid = eng.create_pool(&mut state, &a, &b).unwrap();
        drop(eng);
        let eng2 = SwapEngine::new();
        let pool = eng2.get_pool(&state, &a, &b).unwrap();
        assert_eq!(pool.pool_id, pid);
        assert_eq!(eng2.pool_count(&state).unwrap(), 1);
    }

    #[test]
    fn fail_closed_when_paused() {
        let mut state = StateTree::new();
        let a = mint(&mut state, 3);
        let b = mint(&mut state, 4);
        assert!(matches!(
            create_pool(&mut state, &a, &b, 0),
            Err(SwapError::Paused(_))
        ));
    }

    #[test]
    fn amm_controls_bootstrap_and_authority_enforcement() {
        let mut state = StateTree::new();
        let authority = AccountId::from_bytes([0xAAu8; 32]);
        let interloper = AccountId::from_bytes([0xBBu8; 32]);

        // First write must set a non-zero authority and be signed by that party.
        assert!(set_amm_controls(
            &mut state,
            &interloper,
            &AmmControls {
                authority,
                create_paused: false,
                liquidity_paused: false,
                swap_paused: false,
            },
        )
        .is_err());
        assert!(set_amm_controls(
            &mut state,
            &authority,
            &AmmControls {
                authority: AccountId::from_bytes([0u8; 32]),
                create_paused: false,
                liquidity_paused: false,
                swap_paused: false,
            },
        )
        .is_err());
        set_amm_controls(
            &mut state,
            &authority,
            &AmmControls {
                authority,
                create_paused: true,
                liquidity_paused: true,
                swap_paused: true,
            },
        )
        .unwrap();

        // Non-authority cannot update; authority cannot rotate away.
        assert!(set_amm_controls(
            &mut state,
            &interloper,
            &AmmControls {
                authority,
                create_paused: false,
                liquidity_paused: false,
                swap_paused: false,
            },
        )
        .is_err());
        assert!(set_amm_controls(
            &mut state,
            &authority,
            &AmmControls {
                authority: interloper,
                create_paused: false,
                liquidity_paused: false,
                swap_paused: false,
            },
        )
        .is_err());
        set_amm_controls(
            &mut state,
            &authority,
            &AmmControls {
                authority,
                create_paused: false,
                liquidity_paused: false,
                swap_paused: false,
            },
        )
        .unwrap();
        let got = amm_controls(&state).unwrap();
        assert_eq!(got.authority, authority);
        assert!(!got.create_paused);
    }
}
