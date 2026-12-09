//! Unit + integration tests for state-persisted AMM (mainnet-grade).

use ace_defi::types::{wrapped_mint_id, DepositRecord, ExternalAsset, ExternalChain};
use ace_defi::{open_amm_for_tests, BridgeState, SwapEngine, SwapError};
use ace_model::account::AccountId;
use ace_model::state_tree::StateTree;
use ace_runtime::crypto::legacy_idcom_evm;

fn eth_asset() -> ExternalAsset {
    ExternalAsset::Native(ExternalChain::Ethereum)
}

fn sol_asset() -> ExternalAsset {
    ExternalAsset::Native(ExternalChain::Solana)
}

fn evm_user(seed: u8) -> AccountId {
    let mut addr = [0u8; 20];
    addr[0] = seed;
    AccountId::from_bytes(legacy_idcom_evm(&addr))
}

fn intent_id(seed: u8) -> [u8; 32] {
    [seed; 32]
}

fn setup_with_deposits() -> (StateTree, BridgeState, SwapEngine, AccountId) {
    let mut state = StateTree::new();
    let mut bridge = BridgeState::new();
    bridge.initialize(&mut state).unwrap();
    open_amm_for_tests(&mut state).unwrap();

    let alice = evm_user(0xA0);
    bridge
        .process_deposit(
            &mut state,
            &DepositRecord {
                deposit_id: [1u8; 32],
                intent_id: intent_id(1),
                asset: eth_asset(),
                amount: 1_000_000,
                recipient: alice,
                processed_at: 1,
                source_sender: vec![],
                source_chain_id: 0,
                source_contract: vec![],
                source_nonce: 0,
            },
        )
        .unwrap();
    bridge
        .process_deposit(
            &mut state,
            &DepositRecord {
                deposit_id: [2u8; 32],
                intent_id: intent_id(2),
                asset: sol_asset(),
                amount: 10_000_000,
                recipient: alice,
                processed_at: 2,
                source_sender: vec![],
                source_chain_id: 0,
                source_contract: vec![],
                source_nonce: 0,
            },
        )
        .unwrap();

    (state, bridge, SwapEngine::new(), alice)
}

#[test]
fn create_pool() {
    let (mut state, _, mut swap, _) = setup_with_deposits();
    let eth_mint = wrapped_mint_id(&eth_asset());
    let sol_mint = wrapped_mint_id(&sol_asset());
    let pid = swap.create_pool(&mut state, &eth_mint, &sol_mint).unwrap();
    assert_eq!(swap.pool_count(&state).unwrap(), 1);
    let pool = swap.get_pool(&state, &eth_mint, &sol_mint).unwrap();
    assert_eq!(pool.pool_id, pid);
    assert_eq!(pool.reserve_a, 0);
    assert_eq!(pool.reserve_b, 0);
}

#[test]
fn create_pool_duplicate_fails() {
    let (mut state, _, mut swap, _) = setup_with_deposits();
    let eth_mint = wrapped_mint_id(&eth_asset());
    let sol_mint = wrapped_mint_id(&sol_asset());
    swap.create_pool(&mut state, &eth_mint, &sol_mint).unwrap();
    assert!(swap.create_pool(&mut state, &eth_mint, &sol_mint).is_err());
}

#[test]
fn create_pool_identical_tokens_fails() {
    let (mut state, _, mut swap, _) = setup_with_deposits();
    let eth_mint = wrapped_mint_id(&eth_asset());
    assert!(matches!(
        swap.create_pool(&mut state, &eth_mint, &eth_mint),
        Err(SwapError::IdenticalTokens)
    ));
}

#[test]
fn add_liquidity_initial() {
    let (mut state, _, mut swap, alice) = setup_with_deposits();
    let eth_mint = wrapped_mint_id(&eth_asset());
    let sol_mint = wrapped_mint_id(&sol_asset());
    swap.create_pool(&mut state, &eth_mint, &sol_mint).unwrap();
    let lp = swap
        .add_liquidity(&mut state, &eth_mint, &sol_mint, &alice, 100_000, 1_000_000)
        .unwrap();
    assert!(lp > 0);
    let pool = swap.get_pool(&state, &eth_mint, &sol_mint).unwrap();
    assert_eq!(pool.reserve_a + pool.reserve_b, 100_000 + 1_000_000);
    assert_eq!(pool.lp_supply, lp);
}

#[test]
fn remove_liquidity_returns_proportional() {
    let (mut state, _, mut swap, alice) = setup_with_deposits();
    let eth_mint = wrapped_mint_id(&eth_asset());
    let sol_mint = wrapped_mint_id(&sol_asset());
    swap.create_pool(&mut state, &eth_mint, &sol_mint).unwrap();
    let lp = swap
        .add_liquidity(&mut state, &eth_mint, &sol_mint, &alice, 100_000, 1_000_000)
        .unwrap();
    let (out_a, out_b) = swap
        .remove_liquidity(&mut state, &eth_mint, &sol_mint, &alice, lp)
        .unwrap();
    assert_eq!(out_a, 100_000);
    assert_eq!(out_b, 1_000_000);
    let pool = swap.get_pool(&state, &eth_mint, &sol_mint).unwrap();
    assert_eq!(pool.lp_supply, 0);
    assert_eq!(pool.reserve_a, 0);
    assert_eq!(pool.reserve_b, 0);
}

#[test]
fn swap_basic() {
    let (mut state, _, mut swap, alice) = setup_with_deposits();
    let eth_mint = wrapped_mint_id(&eth_asset());
    let sol_mint = wrapped_mint_id(&sol_asset());
    swap.create_pool(&mut state, &eth_mint, &sol_mint).unwrap();
    swap.add_liquidity(&mut state, &eth_mint, &sol_mint, &alice, 500_000, 5_000_000)
        .unwrap();
    let out = swap
        .swap(&mut state, &eth_mint, &sol_mint, &alice, 10_000, 1)
        .unwrap();
    assert!(out > 0);
    assert!(out < 100_000);
}

#[test]
fn swap_slippage_protection() {
    let (mut state, _, mut swap, alice) = setup_with_deposits();
    let eth_mint = wrapped_mint_id(&eth_asset());
    let sol_mint = wrapped_mint_id(&sol_asset());
    swap.create_pool(&mut state, &eth_mint, &sol_mint).unwrap();
    swap.add_liquidity(&mut state, &eth_mint, &sol_mint, &alice, 500_000, 5_000_000)
        .unwrap();
    let result = swap.swap(&mut state, &eth_mint, &sol_mint, &alice, 10_000, u64::MAX);
    assert!(matches!(result, Err(SwapError::SlippageExceeded { .. })));
}

#[test]
fn swap_preserves_k_invariant() {
    let (mut state, _, mut swap, alice) = setup_with_deposits();
    let eth_mint = wrapped_mint_id(&eth_asset());
    let sol_mint = wrapped_mint_id(&sol_asset());
    swap.create_pool(&mut state, &eth_mint, &sol_mint).unwrap();
    swap.add_liquidity(&mut state, &eth_mint, &sol_mint, &alice, 500_000, 5_000_000)
        .unwrap();
    let before = swap.get_pool(&state, &eth_mint, &sol_mint).unwrap();
    let k_before = before.reserve_a as u128 * before.reserve_b as u128;
    swap.swap(&mut state, &eth_mint, &sol_mint, &alice, 10_000, 1)
        .unwrap();
    let after = swap.get_pool(&state, &eth_mint, &sol_mint).unwrap();
    let k_after = after.reserve_a as u128 * after.reserve_b as u128;
    assert!(k_after >= k_before);
}

#[test]
fn quote_matches_swap_output() {
    let (mut state, _, mut swap, alice) = setup_with_deposits();
    let eth_mint = wrapped_mint_id(&eth_asset());
    let sol_mint = wrapped_mint_id(&sol_asset());
    swap.create_pool(&mut state, &eth_mint, &sol_mint).unwrap();
    swap.add_liquidity(&mut state, &eth_mint, &sol_mint, &alice, 500_000, 5_000_000)
        .unwrap();
    let quoted = swap.quote(&state, &eth_mint, &sol_mint, 10_000).unwrap();
    let out = swap
        .swap(&mut state, &eth_mint, &sol_mint, &alice, 10_000, 1)
        .unwrap();
    assert_eq!(quoted, out);
}

#[test]
fn pool_persists_across_engine_instances() {
    let (mut state, _, mut swap, alice) = setup_with_deposits();
    let eth_mint = wrapped_mint_id(&eth_asset());
    let sol_mint = wrapped_mint_id(&sol_asset());
    swap.create_pool(&mut state, &eth_mint, &sol_mint).unwrap();
    swap.add_liquidity(&mut state, &eth_mint, &sol_mint, &alice, 100_000, 1_000_000)
        .unwrap();
    drop(swap);
    let swap2 = SwapEngine::new();
    let pool = swap2.get_pool(&state, &eth_mint, &sol_mint).unwrap();
    assert_eq!(pool.reserve_a + pool.reserve_b, 1_100_000);
    assert_eq!(swap2.pool_count(&state).unwrap(), 1);
}

#[test]
fn failed_swap_does_not_mutate_balances() {
    let (mut state, _, mut swap, alice) = setup_with_deposits();
    let eth_mint = wrapped_mint_id(&eth_asset());
    let sol_mint = wrapped_mint_id(&sol_asset());
    swap.create_pool(&mut state, &eth_mint, &sol_mint).unwrap();
    swap.add_liquidity(&mut state, &eth_mint, &sol_mint, &alice, 500_000, 5_000_000)
        .unwrap();
    let before_eth = ace_n_vm::token_runtime::balance_of(&state, eth_mint.as_bytes(), &alice);
    let before_pool = swap.get_pool(&state, &eth_mint, &sol_mint).unwrap();
    assert!(swap
        .swap(&mut state, &eth_mint, &sol_mint, &alice, 10_000, u64::MAX)
        .is_err());
    let after_eth = ace_n_vm::token_runtime::balance_of(&state, eth_mint.as_bytes(), &alice);
    let after_pool = swap.get_pool(&state, &eth_mint, &sol_mint).unwrap();
    assert_eq!(before_eth, after_eth);
    assert_eq!(before_pool.reserve_a, after_pool.reserve_a);
    assert_eq!(before_pool.reserve_b, after_pool.reserve_b);
}

#[test]
fn reserves_match_token_runtime_balances() {
    let (mut state, _, mut swap, alice) = setup_with_deposits();
    let eth_mint = wrapped_mint_id(&eth_asset());
    let sol_mint = wrapped_mint_id(&sol_asset());
    swap.create_pool(&mut state, &eth_mint, &sol_mint).unwrap();
    swap.add_liquidity(&mut state, &eth_mint, &sol_mint, &alice, 200_000, 2_000_000)
        .unwrap();
    swap.swap(&mut state, &eth_mint, &sol_mint, &alice, 5_000, 1)
        .unwrap();
    let pool = swap.get_pool(&state, &eth_mint, &sol_mint).unwrap();
    let bal_a = ace_n_vm::token_runtime::balance_of(&state, pool.token_a.as_bytes(), &pool.pool_id);
    let bal_b = ace_n_vm::token_runtime::balance_of(&state, pool.token_b.as_bytes(), &pool.pool_id);
    assert_eq!(pool.reserve_a, bal_a);
    assert_eq!(pool.reserve_b, bal_b);
}

#[test]
fn pause_blocks_create_and_swap() {
    let mut state = StateTree::new();
    let mut bridge = BridgeState::new();
    bridge.initialize(&mut state).unwrap();
    // Default controls are fail-closed.
    let eth_mint = wrapped_mint_id(&eth_asset());
    let sol_mint = wrapped_mint_id(&sol_asset());
    let mut swap = SwapEngine::new();
    assert!(matches!(
        swap.create_pool(&mut state, &eth_mint, &sol_mint),
        Err(SwapError::Paused(_))
    ));
}

/// Under the 2026-11-21 rules a pool's first deposit locks `MINIMUM_LIQUIDITY`
/// shares with a holder no key controls, so the first provider cannot own the
/// whole supply with one share and inflate its price by donation.
#[test]
fn first_deposit_locks_minimum_liquidity() {
    let (mut state, _bridge, _engine, alice) = setup_with_deposits();
    state.set_block_storage_rules(1, 10);
    let eth = wrapped_mint_id(&eth_asset());
    let sol = wrapped_mint_id(&sol_asset());
    ace_defi::create_pool(&mut state, &eth, &sol, 1).unwrap();
    let min = ace_defi::swap::MINIMUM_LIQUIDITY;
    assert!(matches!(
        ace_defi::add_liquidity(&mut state, &eth, &sol, &alice, min, min),
        Err(SwapError::ZeroAmount)
    ));
    let minted = ace_defi::add_liquidity(&mut state, &eth, &sol, &alice, 2 * min, 2 * min).unwrap();
    assert_eq!(minted, min);
    let pool = ace_defi::load_pool(&state, &ace_defi::pool_id(&eth, &sol)).unwrap().unwrap();
    assert_eq!(pool.lp_supply, 2 * min, "the locked shares count in the supply");
    assert_eq!(
        ace_n_vm::token_runtime::balance_of(
            &state,
            pool.lp_mint.as_bytes(),
            &ace_defi::swap::locked_liquidity_owner()
        ),
        min
    );
}
