//! Security tests for the native OmniLiquid route used by the v4 Hook.

use ace_defi::{
    create_pool, dynamic_fee_ppm, open_amm_for_tests, quote, quote_omni_route,
    set_omni_route_asset, set_omni_route_pair, set_omni_route_paused, swap_omni_route, SwapError,
};
use ace_model::account::AccountId;
use ace_model::state_tree::StateTree;
use ace_n_vm::token_runtime::{
    balance_of, create_mint, mint_to_owner, runtime_erc20_address_for_mint,
};

const AUTHORITY: AccountId = AccountId([0x91; 32]);
const INTRUDER: AccountId = AccountId([0x92; 32]);
const ALICE: AccountId = AccountId([0xA1; 32]);
const MINT_A: [u8; 32] = [0x11; 32];
const MINT_B: [u8; 32] = [0x22; 32];

fn token(mint: &[u8; 32]) -> AccountId {
    AccountId::from_bytes(*mint)
}

fn setup() -> StateTree {
    let mut state = StateTree::new();
    open_amm_for_tests(&mut state).unwrap();
    create_mint(&mut state, &MINT_A, 8, AUTHORITY.as_bytes()).unwrap();
    create_mint(&mut state, &MINT_B, 8, AUTHORITY.as_bytes()).unwrap();
    mint_to_owner(&mut state, &MINT_A, ALICE.as_bytes(), 2_000_000, &AUTHORITY).unwrap();
    mint_to_owner(
        &mut state,
        &MINT_B,
        ALICE.as_bytes(),
        20_000_000,
        &AUTHORITY,
    )
    .unwrap();
    create_pool(&mut state, &token(&MINT_A), &token(&MINT_B), 1).unwrap();
    ace_defi::add_liquidity(
        &mut state,
        &token(&MINT_A),
        &token(&MINT_B),
        &ALICE,
        1_000_000,
        10_000_000,
    )
    .unwrap();
    configure(&mut state, true, false, false);
    state
}

fn configure(state: &mut StateTree, asset_enabled: bool, pair_paused: bool, global_paused: bool) {
    let erc20_a = runtime_erc20_address_for_mint(&MINT_A);
    let erc20_b = runtime_erc20_address_for_mint(&MINT_B);
    set_omni_route_asset(
        state,
        &AUTHORITY,
        erc20_a,
        token(&MINT_A),
        100_000,
        asset_enabled,
    )
    .unwrap();
    set_omni_route_asset(state, &AUTHORITY, erc20_b, token(&MINT_B), 1_000_000, true).unwrap();
    set_omni_route_pair(
        state,
        &AUTHORITY,
        token(&MINT_A),
        token(&MINT_B),
        3_000,
        10_000,
        true,
        pair_paused,
    )
    .unwrap();
    set_omni_route_paused(state, &AUTHORITY, global_paused).unwrap();
}

#[test]
fn dynamic_fee_matches_hook_formula() {
    assert_eq!(dynamic_fee_ppm(3_000, 10_000, 1, 1_000_000).unwrap(), 3_000);
    assert_eq!(
        dynamic_fee_ppm(3_000, 10_000, 500_000, 1_000_000).unwrap(),
        6_500
    );
    assert_eq!(
        dynamic_fee_ppm(3_000, 10_000, 1_000_000, 1_000_000).unwrap(),
        10_000
    );
    assert!(dynamic_fee_ppm(3_000, 10_000, 1_000_001, 1_000_000).is_err());
    assert!(dynamic_fee_ppm(11_000, 10_000, 1, 1_000).is_err());
}

#[test]
fn higher_fee_returns_less_and_quote_matches_swap() {
    let state = setup();
    let small = quote_omni_route(&state, &token(&MINT_A), &token(&MINT_B), 1).unwrap();
    let at_cap = quote_omni_route(&state, &token(&MINT_A), &token(&MINT_B), 100_000).unwrap();
    let legacy = quote(&state, &token(&MINT_A), &token(&MINT_B), 100_000).unwrap();
    assert!(
        at_cap < legacy,
        "dynamic max fee must charge more than the 0.3% opcode fee"
    );
    assert!(small > 0);

    let mut state = state;
    let before_a = balance_of(&state, &MINT_A, &ALICE);
    let out = swap_omni_route(
        &mut state,
        &token(&MINT_A),
        &token(&MINT_B),
        &ALICE,
        100_000,
        1,
    )
    .unwrap();
    assert_eq!(out, at_cap);
    assert_eq!(balance_of(&state, &MINT_A, &ALICE), before_a - 100_000);
    let pool = ace_defi::load_pool(&state, &ace_defi::pool_id(&token(&MINT_A), &token(&MINT_B)))
        .unwrap()
        .unwrap();
    let k_after = pool.reserve_a as u128 * pool.reserve_b as u128;
    assert!(k_after >= 1_000_000u128 * 10_000_000);
}

#[test]
fn input_limit_asset_pause_and_mapping_fail_closed() {
    let mut state = setup();
    let before = balance_of(&state, &MINT_A, &ALICE);
    let over = swap_omni_route(
        &mut state,
        &token(&MINT_A),
        &token(&MINT_B),
        &ALICE,
        100_001,
        1,
    );
    assert!(over.is_err());
    assert_eq!(balance_of(&state, &MINT_A, &ALICE), before);

    configure(&mut state, false, false, false);
    assert!(quote_omni_route(&state, &token(&MINT_A), &token(&MINT_B), 10).is_err());

    configure(&mut state, true, true, false);
    assert!(matches!(
        quote_omni_route(&state, &token(&MINT_A), &token(&MINT_B), 10),
        Err(SwapError::Paused("omni_pair"))
    ));

    configure(&mut state, true, false, true);
    assert!(matches!(
        quote_omni_route(&state, &token(&MINT_A), &token(&MINT_B), 10),
        Err(SwapError::Paused("omni_route"))
    ));

    let wrong = set_omni_route_asset(
        &mut state,
        &AUTHORITY,
        [0xee; 20],
        token(&MINT_A),
        100_000,
        true,
    );
    assert!(wrong.is_err());
}

#[test]
fn non_authority_cannot_raise_the_limit() {
    let mut state = setup();
    let erc20 = runtime_erc20_address_for_mint(&MINT_A);
    let raised = set_omni_route_asset(&mut state, &INTRUDER, erc20, token(&MINT_A), u64::MAX, true);
    assert!(raised.is_err());
    assert!(quote_omni_route(&state, &token(&MINT_A), &token(&MINT_B), 100_000).is_ok());
    assert!(quote_omni_route(&state, &token(&MINT_A), &token(&MINT_B), 100_001).is_err());
}

#[test]
fn slippage_failure_restores_balances() {
    let mut state = setup();
    let before = balance_of(&state, &MINT_A, &ALICE);
    let result = swap_omni_route(
        &mut state,
        &token(&MINT_A),
        &token(&MINT_B),
        &ALICE,
        1_000,
        u64::MAX,
    );
    assert!(matches!(result, Err(SwapError::SlippageExceeded { .. })));
    assert_eq!(balance_of(&state, &MINT_A, &ALICE), before);
}

/// Same vectors as `test_feeMatchesTheSharedVectors` in the Solidity Hook tests, so the two fee schedules
/// cannot drift apart.
#[test]
fn dynamic_fee_matches_the_solidity_hook_vectors() {
    let vectors: serde_json::Value = serde_json::from_str(include_str!(
        "../../integration/uniswap-v4/test/fee_vectors.json"
    ))
    .unwrap();
    let cases = vectors["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 11, "update the case count in the Solidity test too");
    for (index, case) in cases.iter().enumerate() {
        let field = |name: &str| case[name].as_u64().unwrap();
        let got = dynamic_fee_ppm(
            field("base") as u32,
            field("max") as u32,
            field("amount"),
            field("cap"),
        )
        .unwrap();
        assert_eq!(u64::from(got), field("fee"), "case {index}");
    }
}
