//! Integration: Bitcoin oBTC + native AMM + EVM ERC-20 alias share one supply.

use ace_defi::bitcoin::{
    account_to_bvm, set_active_vault, set_bridge_controls, BitcoinBridgeControls,
    BitcoinLightClient, BitcoinLightClientConfig, BitcoinNetwork, BitcoinVaultDescriptor,
};
use ace_defi::canonical::CanonicalAssetRegistry;
use ace_defi::obtc::{
    check_shared_liquidity_invariants, ensure_erc20_alias, owner_balances, product_view,
    OBTC_DECIMALS, OBTC_SYMBOL,
};
use ace_defi::risk::{RiskConfig, RiskTier};
use ace_defi::types::{ExternalAsset, ExternalChain};
use ace_defi::{open_amm_for_tests, SwapEngine};
use ace_model::account::{Account, AccountId};
use ace_model::state_tree::StateTree;
use ace_n_vm::bvm::utxo::UtxoState;
use bitcoin::hashes::Hash;
use bitcoin::ScriptBuf;

fn setup_obtc() -> (StateTree, AccountId, AccountId) {
    let mut state = StateTree::new();
    BitcoinLightClient::initialize(
        &mut state,
        BitcoinLightClientConfig {
            network: BitcoinNetwork::Regtest,
            confirmation_depth: 1,
            max_reorg_depth: 5,
            checkpoint: None,
        },
    )
    .unwrap();
    let vault = BitcoinVaultDescriptor {
        version: 1,
        network: BitcoinNetwork::Regtest,
        script_pubkey: [vec![0x51, 0x20], vec![5; 32]].concat(),
        max_deposit_sats: 50_000_000,
        coordinator: AccountId::from_bytes([3; 32]),
        taproot_output_key: [5; 32],
        signer_threshold: 2,
        signer_count: 3,
        reclaim_csv_delta: 0,
        max_hatch_sweep_fee_sats: 0,
    };
    set_active_vault(&mut state, &vault).unwrap();
    set_bridge_controls(
        &mut state,
        &BitcoinBridgeControls {
            authority: AccountId::from_bytes([4; 32]),
            deposit_paused: false,
            withdraw_requests_paused: false,
            signing_paused: false,
            tvl_cap_sats: 100_000_000,
        },
    )
    .unwrap();
    open_amm_for_tests(&mut state).unwrap();

    let obtc = CanonicalAssetRegistry::register_canonical_asset(
        &mut state,
        OBTC_SYMBOL,
        OBTC_DECIMALS,
        RiskTier::Tier1,
    )
    .unwrap();
    CanonicalAssetRegistry::map_external_asset(
        &mut state,
        ExternalAsset::Native(ExternalChain::Bitcoin),
        obtc.id,
        8,
        RiskConfig::tier1_stablecoin(),
    )
    .unwrap();

    // Pair asset for AMM (canonical stable for tests).
    let ousd =
        CanonicalAssetRegistry::register_canonical_asset(&mut state, "oUSD", 6, RiskTier::Tier1)
            .unwrap();

    let lp = AccountId::from_bytes([0xA1; 32]);
    let trader = AccountId::from_bytes([0xA2; 32]);
    state.insert(Account::new(lp));
    state.insert(Account::new(trader));

    let authority = ace_defi::types::bridge_authority_id();
    ace_n_vm::token_runtime::mint_to_owner(
        &mut state,
        obtc.mint.as_bytes(),
        lp.as_bytes(),
        10_000_000,
        &authority,
    )
    .unwrap();
    ace_defi::reserve::ReserveAccounting::increase_supply(&mut state, &obtc.id, 10_000_000)
        .unwrap();
    ace_n_vm::token_runtime::mint_to_owner(
        &mut state,
        obtc.mint.as_bytes(),
        trader.as_bytes(),
        1_000_000,
        &authority,
    )
    .unwrap();
    ace_defi::reserve::ReserveAccounting::increase_supply(&mut state, &obtc.id, 1_000_000).unwrap();
    ace_n_vm::token_runtime::mint_to_owner(
        &mut state,
        ousd.mint.as_bytes(),
        lp.as_bytes(),
        50_000_000_000,
        &authority,
    )
    .unwrap();

    // Record reserve backing so invariant can check peg-style accounting when set.
    let _ = ace_defi::reserve::ReserveAccounting::record_deposit(
        &mut state,
        &ExternalAsset::Native(ExternalChain::Bitcoin),
        &obtc.id,
        11_000_000,
        1,
    );

    (state, lp, trader)
}

#[test]
fn obtc_product_view_exposes_erc20_alias() {
    let (mut state, _, _) = setup_obtc();
    let view = product_view(&state).unwrap();
    assert_eq!(view.canonical.symbol, "oBTC");
    assert_eq!(view.canonical.decimals, 8);
    let addr = ensure_erc20_alias(&mut state).unwrap();
    assert_eq!(addr, view.erc20_address);
    assert_eq!(
        ace_n_vm::token_runtime::mint_for_runtime_erc20_address(&state, &addr),
        Some(*view.mint.as_bytes())
    );
}

#[test]
fn native_amm_swap_uses_same_obtc_mint_as_erc20_alias() {
    let (mut state, lp, trader) = setup_obtc();
    let view = product_view(&state).unwrap();
    let ousd_id = ace_defi::canonical_asset_id("oUSD", 6).unwrap();
    let ousd_mint = CanonicalAssetRegistry::get_canonical_asset(&state, &ousd_id)
        .unwrap()
        .unwrap()
        .mint;

    let mut swap = SwapEngine::new();
    swap.create_pool(&mut state, &view.mint, &ousd_mint)
        .unwrap();
    swap.add_liquidity(
        &mut state,
        &view.mint,
        &ousd_mint,
        &lp,
        5_000_000,
        25_000_000_000,
    )
    .unwrap();

    let before = owner_balances(&state, &trader).unwrap();
    let out = swap
        .swap(&mut state, &view.mint, &ousd_mint, &trader, 100_000, 1)
        .unwrap();
    assert!(out > 0);
    let after = owner_balances(&state, &trader).unwrap();
    assert_eq!(after.account_sats, before.account_sats - 100_000);

    // ERC-20 alias still points at the same mint / supply.
    let erc20 = ensure_erc20_alias(&mut state).unwrap();
    let mint = ace_n_vm::token_runtime::mint_for_runtime_erc20_address(&state, &erc20).unwrap();
    assert_eq!(mint, *view.mint.as_bytes());
    let supply = ace_n_vm::token_runtime::get_mint_meta(&state, &mint)
        .unwrap()
        .supply;
    assert_eq!(supply, product_view(&state).unwrap().supply);
}

#[test]
fn bvm_representation_and_account_balances_share_one_spendable_surface() {
    let (mut state, _, trader) = setup_obtc();
    let view = product_view(&state).unwrap();
    let script = ScriptBuf::new_p2wpkh(&bitcoin::WPubkeyHash::from_byte_array([9; 20]));
    let utxo = account_to_bvm(
        &mut state,
        &trader,
        view.canonical.id,
        250_000,
        script.into_bytes(),
        [7; 32],
    )
    .unwrap();
    assert_eq!(utxo.value, 250_000);
    let bal = owner_balances(&state, &trader).unwrap();
    assert_eq!(bal.bvm_obtc_sats, 250_000);
    assert_eq!(bal.account_sats + bal.bvm_obtc_sats, bal.spendable_sats);
    assert_eq!(
        UtxoState::list_utxos(&state, &trader)
            .into_iter()
            .filter(|u| u.asset == Some(view.canonical.id.0))
            .map(|u| u.value)
            .sum::<u64>(),
        250_000
    );
    check_shared_liquidity_invariants(&state).unwrap();
}

#[test]
fn amm_pool_does_not_inflate_obtc_supply() {
    let (mut state, lp, trader) = setup_obtc();
    let view_before = product_view(&state).unwrap();
    let ousd_id = ace_defi::canonical_asset_id("oUSD", 6).unwrap();
    let ousd_mint = CanonicalAssetRegistry::get_canonical_asset(&state, &ousd_id)
        .unwrap()
        .unwrap()
        .mint;
    let mut swap = SwapEngine::new();
    swap.create_pool(&mut state, &view_before.mint, &ousd_mint)
        .unwrap();
    swap.add_liquidity(
        &mut state,
        &view_before.mint,
        &ousd_mint,
        &lp,
        4_000_000,
        20_000_000_000,
    )
    .unwrap();
    swap.swap(
        &mut state,
        &view_before.mint,
        &ousd_mint,
        &trader,
        50_000,
        1,
    )
    .unwrap();
    let view_after = product_view(&state).unwrap();
    assert_eq!(view_before.supply, view_after.supply);
}

#[test]
fn paused_amm_cannot_consume_obtc_liquidity() {
    let (mut state, lp, _) = setup_obtc();
    // Re-pause after setup opened AMM.
    ace_defi::set_amm_controls(
        &mut state,
        &ace_defi::types::bridge_authority_id(),
        &ace_defi::AmmControls {
            authority: ace_defi::types::bridge_authority_id(),
            create_paused: true,
            liquidity_paused: true,
            swap_paused: true,
        },
    )
    .unwrap();
    let view = product_view(&state).unwrap();
    let ousd_id = ace_defi::canonical_asset_id("oUSD", 6).unwrap();
    let ousd_mint = CanonicalAssetRegistry::get_canonical_asset(&state, &ousd_id)
        .unwrap()
        .unwrap()
        .mint;
    let mut swap = SwapEngine::new();
    assert!(swap
        .create_pool(&mut state, &view.mint, &ousd_mint)
        .is_err());
    let _ = lp;
}
