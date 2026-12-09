use ace_defi::{
    canonical_asset_id, hash_withdrawal_completion, oasset_mint_id, CanonicalAssetRegistry,
    ExternalAsset, ExternalChain, ReserveAccounting, RiskConfig, RiskTier, SwapEngine,
};
use ace_model::account::AccountId;
use ace_model::state_tree::StateTree;
use ed25519_dalek::{Signer, SigningKey};

const ACE_CHAIN_ID: u64 = 122_766;

fn ethereum_usdt() -> ExternalAsset {
    ExternalAsset::Erc20([0x11; 20])
}

fn bsc_usdt() -> ExternalAsset {
    ExternalAsset::Bep20([0x22; 20])
}

fn ethereum_usdc() -> ExternalAsset {
    ExternalAsset::Erc20([0x33; 20])
}

fn recipient(seed: u8) -> AccountId {
    AccountId::from_bytes([seed; 32])
}

fn signed_deposit(
    signing_key: &SigningKey,
    deposit_id: [u8; 32],
    asset: ExternalAsset,
    amount: u128,
    recipient: AccountId,
) -> ace_defi::SignedDepositRecord {
    let deposit = ace_defi::DepositRecord {
        deposit_id,
        intent_id: [7u8; 32],
        asset,
        amount,
        recipient,
        processed_at: 10,
        source_sender: vec![],
        source_chain_id: 0,
        source_contract: vec![],
        source_nonce: 0,
    };
    let signature = signing_key.sign(&ace_defi::hash_deposit_record(&deposit, ACE_CHAIN_ID));
    ace_defi::SignedDepositRecord {
        deposit,
        relayer_pubkey: signing_key.verifying_key().to_bytes(),
        mint_deadline: 0,
        relayer_signature: signature.to_bytes(),
    }
}

fn setup() -> (StateTree, ace_defi::CanonicalAssetId, SigningKey) {
    let mut state = StateTree::new();
    let relayer = SigningKey::from_bytes(&[9u8; 32]);
    ace_defi::approve_relayer_in_state(&mut state, relayer.verifying_key().to_bytes());
    ace_defi::set_bridge_chain_id(&mut state, ACE_CHAIN_ID);

    let canonical =
        CanonicalAssetRegistry::register_canonical_asset(&mut state, "oUSDT", 6, RiskTier::Tier1)
            .unwrap();
    let risk = RiskConfig::tier1_stablecoin();
    CanonicalAssetRegistry::map_external_asset(
        &mut state,
        ethereum_usdt(),
        canonical.id,
        6,
        risk.clone(),
    )
    .unwrap();
    CanonicalAssetRegistry::map_external_asset(&mut state, bsc_usdt(), canonical.id, 18, risk)
        .unwrap();
    (state, canonical.id, relayer)
}

fn setup_with_risk(risk: RiskConfig) -> (StateTree, ace_defi::CanonicalAssetId, SigningKey) {
    let mut state = StateTree::new();
    let relayer = SigningKey::from_bytes(&[9u8; 32]);
    ace_defi::approve_relayer_in_state(&mut state, relayer.verifying_key().to_bytes());
    ace_defi::set_bridge_chain_id(&mut state, ACE_CHAIN_ID);

    let canonical =
        CanonicalAssetRegistry::register_canonical_asset(&mut state, "oUSDT", 6, RiskTier::Tier1)
            .unwrap();
    CanonicalAssetRegistry::map_external_asset(&mut state, ethereum_usdt(), canonical.id, 6, risk)
        .unwrap();
    (state, canonical.id, relayer)
}

#[test]
fn canonical_asset_registers_oasset_mint() {
    let mut state = StateTree::new();
    let asset =
        CanonicalAssetRegistry::register_canonical_asset(&mut state, "oUSDT", 6, RiskTier::Tier1)
            .unwrap();

    assert_eq!(asset.id, canonical_asset_id("oUSDT", 6).unwrap());
    assert_eq!(asset.mint, oasset_mint_id(&asset.id));
    assert!(ace_n_vm::token_runtime::get_mint_meta(&state, asset.mint.as_bytes()).is_some());
}

#[test]
fn maps_multiple_external_assets_to_same_oasset() {
    let (state, ousdt, _) = setup();

    let eth_mapping = CanonicalAssetRegistry::get_mapping(&state, &ethereum_usdt())
        .unwrap()
        .unwrap();
    let bsc_mapping = CanonicalAssetRegistry::get_mapping(&state, &bsc_usdt())
        .unwrap()
        .unwrap();

    assert_eq!(eth_mapping.canonical_asset, ousdt);
    assert_eq!(bsc_mapping.canonical_asset, ousdt);
    assert_ne!(eth_mapping.reserve_mint, bsc_mapping.reserve_mint);
}

#[test]
fn risk_compartments_are_deterministic_and_scoped() {
    let (state, ousdt, _) = setup();
    let canonical = CanonicalAssetRegistry::get_canonical_asset(&state, &ousdt)
        .unwrap()
        .unwrap();
    let eth_mapping = CanonicalAssetRegistry::get_mapping(&state, &ethereum_usdt())
        .unwrap()
        .unwrap();
    let bsc_mapping = CanonicalAssetRegistry::get_mapping(&state, &bsc_usdt())
        .unwrap()
        .unwrap();

    assert_eq!(
        canonical.risk_compartment_id(),
        ace_defi::canonical_asset_compartment_id(&ousdt)
    );
    assert_eq!(
        eth_mapping.risk_compartment_id(),
        ace_defi::external_asset_mapping_compartment_id(&ethereum_usdt())
    );
    assert_ne!(
        eth_mapping.risk_compartment_id(),
        bsc_mapping.risk_compartment_id()
    );
    assert_ne!(
        canonical.risk_compartment_id(),
        eth_mapping.risk_compartment_id()
    );
}

#[test]
fn deposit_mints_same_ousdt_from_ethereum_and_bsc_usdt() {
    let (mut state, ousdt, relayer) = setup();
    let user = recipient(0xAA);

    let eth_deposit = signed_deposit(&relayer, [1u8; 32], ethereum_usdt(), 1_000_000, user);
    let bsc_deposit = signed_deposit(
        &relayer,
        [2u8; 32],
        bsc_usdt(),
        1_000_000_000_000_000_000,
        user,
    );

    let eth_mint =
        ace_defi::deposit::process_deposit_to_oasset(&mut state, &eth_deposit, 10).unwrap();
    let bsc_mint =
        ace_defi::deposit::process_deposit_to_oasset(&mut state, &bsc_deposit, 11).unwrap();

    assert_eq!(eth_mint, bsc_mint);
    let canonical = CanonicalAssetRegistry::get_canonical_asset(&state, &ousdt)
        .unwrap()
        .unwrap();
    let balance = ace_n_vm::token_runtime::balance_of(&state, canonical.mint.as_bytes(), &user);
    assert_eq!(balance, 2_000_000);
    assert_eq!(
        ReserveAccounting::active_supply(&state, &ousdt).unwrap(),
        2_000_000
    );
}

#[test]
fn duplicate_deposit_is_rejected() {
    let (mut state, _, relayer) = setup();
    let user = recipient(0xBB);
    let deposit = signed_deposit(&relayer, [3u8; 32], ethereum_usdt(), 1_000_000, user);

    ace_defi::deposit::process_deposit_to_oasset(&mut state, &deposit, 10).unwrap();
    let result = ace_defi::deposit::process_deposit_to_oasset(&mut state, &deposit, 11);
    assert!(matches!(
        result,
        Err(ace_defi::BridgeError::DepositAlreadyProcessed(_))
    ));
}

#[test]
fn oasset_mints_can_back_swap_pools() {
    let (mut state, ousdt, relayer) = setup();
    let ousdc =
        CanonicalAssetRegistry::register_canonical_asset(&mut state, "oUSDC", 6, RiskTier::Tier1)
            .unwrap()
            .id;
    CanonicalAssetRegistry::map_external_asset(
        &mut state,
        ethereum_usdc(),
        ousdc,
        6,
        RiskConfig::tier1_stablecoin(),
    )
    .unwrap();

    let lp_provider = recipient(0xF1);
    let trader = recipient(0xF2);
    for (deposit_id, asset, amount, to) in [
        ([0x71u8; 32], ethereum_usdt(), 5_000_000, lp_provider),
        ([0x72u8; 32], ethereum_usdc(), 5_000_000, lp_provider),
        ([0x73u8; 32], ethereum_usdt(), 1_000_000, trader),
    ] {
        let deposit = signed_deposit(&relayer, deposit_id, asset, amount, to);
        ace_defi::deposit::process_deposit_to_oasset(&mut state, &deposit, 10).unwrap();
    }

    let ousdt_mint = CanonicalAssetRegistry::get_canonical_asset(&state, &ousdt)
        .unwrap()
        .unwrap()
        .mint;
    let ousdc_mint = CanonicalAssetRegistry::get_canonical_asset(&state, &ousdc)
        .unwrap()
        .unwrap()
        .mint;

    let mut swap = SwapEngine::new();
    ace_defi::open_amm_for_tests(&mut state).unwrap();
    swap.create_pool(&mut state, &ousdt_mint, &ousdc_mint)
        .unwrap();
    swap.add_liquidity(
        &mut state,
        &ousdt_mint,
        &ousdc_mint,
        &lp_provider,
        4_000_000,
        4_000_000,
    )
    .unwrap();

    let usdt_before = ace_n_vm::token_runtime::balance_of(&state, ousdt_mint.as_bytes(), &trader);
    let usdc_before = ace_n_vm::token_runtime::balance_of(&state, ousdc_mint.as_bytes(), &trader);
    let amount_out = swap
        .swap(&mut state, &ousdt_mint, &ousdc_mint, &trader, 100_000, 1)
        .unwrap();

    assert!(amount_out > 0);
    assert_eq!(
        ace_n_vm::token_runtime::balance_of(&state, ousdt_mint.as_bytes(), &trader),
        usdt_before - 100_000
    );
    assert_eq!(
        ace_n_vm::token_runtime::balance_of(&state, ousdc_mint.as_bytes(), &trader),
        usdc_before + amount_out
    );
}

#[test]
fn withdrawal_burns_oasset_and_reserves_target_asset() {
    let (mut state, ousdt, relayer) = setup();
    let user = recipient(0xCC);
    let deposit = signed_deposit(&relayer, [4u8; 32], ethereum_usdt(), 5_000_000, user);
    ace_defi::deposit::process_deposit_to_oasset(&mut state, &deposit, 10).unwrap();

    let record = ace_defi::withdraw::request_oasset_withdrawal(
        &mut state,
        &user,
        [8u8; 32],
        ousdt,
        2_000_000,
        ethereum_usdt(),
        vec![0x44; 20],
        20,
        1,
    )
    .unwrap();

    assert_eq!(record.amount, 2_000_000);
    assert_eq!(record.asset, ethereum_usdt());
    let canonical = CanonicalAssetRegistry::get_canonical_asset(&state, &ousdt)
        .unwrap()
        .unwrap();
    let balance = ace_n_vm::token_runtime::balance_of(&state, canonical.mint.as_bytes(), &user);
    assert_eq!(balance, 3_000_000);
    let position = ReserveAccounting::get_position(&state, &ethereum_usdt())
        .unwrap()
        .unwrap();
    assert_eq!(position.available, 3_000_000);
    assert_eq!(position.pending_withdrawal, 2_000_000);
    assert_eq!(
        ReserveAccounting::pending_withdrawal(&state, &ousdt).unwrap(),
        2_000_000
    );
    ReserveAccounting::check_invariant(&state, &ousdt).unwrap();
}

#[test]
fn withdrawal_completion_finalizes_oasset_reserve() {
    let (mut state, ousdt, relayer) = setup();
    let user = recipient(0xC1);
    let deposit = signed_deposit(&relayer, [0x41u8; 32], ethereum_usdt(), 5_000_000, user);
    ace_defi::deposit::process_deposit_to_oasset(&mut state, &deposit, 10).unwrap();

    let record = ace_defi::withdraw::request_oasset_withdrawal(
        &mut state,
        &user,
        [0x42u8; 32],
        ousdt,
        2_000_000,
        ethereum_usdt(),
        vec![0x44; 20],
        20,
        11,
    )
    .unwrap();

    let mut completion = ace_defi::WithdrawalCompletionRecord {
        withdrawal_id: record.withdrawal_id,
        destination_chain: ExternalChain::Ethereum,
        external_tx_hash: [0x55; 32],
        withdrawal_record_hash: ace_defi::withdraw::hash_withdrawal_record(&record),
        released_asset: record.asset.clone(),
        released_recipient: record.external_dest.clone(),
        released_amount: record.amount,
        gateway_address: vec![0xAB; 20],
        relayer_pubkey: relayer.verifying_key().to_bytes(),
        relayer_signature: [0u8; 64],
    };
    completion.relayer_signature = relayer
        .sign(&hash_withdrawal_completion(&completion, ACE_CHAIN_ID))
        .to_bytes();

    let completed = ace_defi::complete_indexed_withdrawal(&mut state, &completion).unwrap();
    assert!(completed.completed);

    let position = ReserveAccounting::get_position(&state, &ethereum_usdt())
        .unwrap()
        .unwrap();
    assert_eq!(position.available, 3_000_000);
    assert_eq!(position.pending_withdrawal, 0);
    assert_eq!(position.total_withdrawn, 2_000_000);
    assert_eq!(
        ReserveAccounting::reserve_total(&state, &ousdt).unwrap(),
        3_000_000
    );
    assert_eq!(
        ReserveAccounting::pending_withdrawal(&state, &ousdt).unwrap(),
        0
    );
    ReserveAccounting::check_invariant(&state, &ousdt).unwrap();
}

#[test]
fn canonical_pending_liability_aggregates_across_reserve_routes() {
    let (mut state, ousdt, _) = setup();

    ReserveAccounting::record_deposit(&mut state, &ethereum_usdt(), &ousdt, 100, 1).unwrap();
    ReserveAccounting::record_deposit(&mut state, &bsc_usdt(), &ousdt, 200, 1).unwrap();
    ReserveAccounting::increase_supply(&mut state, &ousdt, 300).unwrap();

    ReserveAccounting::reserve_withdrawal(&mut state, &ethereum_usdt(), &ousdt, 30, 2).unwrap();
    ReserveAccounting::reserve_withdrawal(&mut state, &bsc_usdt(), &ousdt, 40, 2).unwrap();
    ReserveAccounting::decrease_supply(&mut state, &ousdt, 70).unwrap();

    assert_eq!(
        ReserveAccounting::pending_withdrawal(&state, &ousdt).unwrap(),
        70
    );
    ReserveAccounting::check_invariant(&state, &ousdt).unwrap();

    ReserveAccounting::cancel_withdrawal(&mut state, &bsc_usdt(), 10, 3).unwrap();
    ReserveAccounting::increase_supply(&mut state, &ousdt, 10).unwrap();
    assert_eq!(
        ReserveAccounting::pending_withdrawal(&state, &ousdt).unwrap(),
        60
    );
    ReserveAccounting::check_invariant(&state, &ousdt).unwrap();

    ReserveAccounting::finalize_withdrawal(&mut state, &ethereum_usdt(), 30, 4).unwrap();
    assert_eq!(
        ReserveAccounting::pending_withdrawal(&state, &ousdt).unwrap(),
        30
    );
    assert_eq!(
        ReserveAccounting::reserve_total(&state, &ousdt).unwrap(),
        270
    );
    ReserveAccounting::check_invariant(&state, &ousdt).unwrap();
}

#[test]
fn withdrawal_completion_rejects_record_hash_mismatch() {
    let (mut state, ousdt, relayer) = setup();
    let user = recipient(0xC2);
    let deposit = signed_deposit(&relayer, [0x43u8; 32], ethereum_usdt(), 5_000_000, user);
    ace_defi::deposit::process_deposit_to_oasset(&mut state, &deposit, 10).unwrap();

    let record = ace_defi::withdraw::request_oasset_withdrawal(
        &mut state,
        &user,
        [0x44u8; 32],
        ousdt,
        1_000_000,
        ethereum_usdt(),
        vec![0x44; 20],
        20,
        12,
    )
    .unwrap();

    let mut completion = ace_defi::WithdrawalCompletionRecord {
        withdrawal_id: record.withdrawal_id,
        destination_chain: ExternalChain::Ethereum,
        external_tx_hash: [0x56; 32],
        withdrawal_record_hash: [0x99; 32],
        released_asset: record.asset.clone(),
        released_recipient: record.external_dest.clone(),
        released_amount: record.amount,
        gateway_address: vec![0xAB; 20],
        relayer_pubkey: relayer.verifying_key().to_bytes(),
        relayer_signature: [0u8; 64],
    };
    completion.relayer_signature = relayer
        .sign(&hash_withdrawal_completion(&completion, ACE_CHAIN_ID))
        .to_bytes();

    assert!(matches!(
        ace_defi::complete_indexed_withdrawal(&mut state, &completion),
        Err(ace_defi::BridgeError::InvalidDepositProof(_))
    ));
}

#[test]
fn withdrawal_completion_rejects_released_amount_mismatch() {
    let (mut state, ousdt, relayer) = setup();
    let user = recipient(0xC3);
    let deposit = signed_deposit(&relayer, [0x45u8; 32], ethereum_usdt(), 5_000_000, user);
    ace_defi::deposit::process_deposit_to_oasset(&mut state, &deposit, 10).unwrap();

    let record = ace_defi::withdraw::request_oasset_withdrawal(
        &mut state,
        &user,
        [0x46u8; 32],
        ousdt,
        1_000_000,
        ethereum_usdt(),
        vec![0x44; 20],
        20,
        12,
    )
    .unwrap();

    let mut completion = ace_defi::WithdrawalCompletionRecord {
        withdrawal_id: record.withdrawal_id,
        destination_chain: ExternalChain::Ethereum,
        external_tx_hash: [0x57; 32],
        withdrawal_record_hash: ace_defi::withdraw::hash_withdrawal_record(&record),
        released_asset: record.asset.clone(),
        released_recipient: record.external_dest.clone(),
        released_amount: record.amount - 1,
        gateway_address: vec![0xAB; 20],
        relayer_pubkey: relayer.verifying_key().to_bytes(),
        relayer_signature: [0u8; 64],
    };
    completion.relayer_signature = relayer
        .sign(&hash_withdrawal_completion(&completion, ACE_CHAIN_ID))
        .to_bytes();

    assert!(matches!(
        ace_defi::complete_indexed_withdrawal(&mut state, &completion),
        Err(ace_defi::BridgeError::InvalidDepositProof(_))
    ));
}

#[test]
fn daily_deposit_limit_is_enforced() {
    let mut risk = RiskConfig::tier1_stablecoin();
    risk.daily_deposit_limit = 1_500_000;
    let (mut state, _, relayer) = setup_with_risk(risk);
    let user = recipient(0xA1);

    let first = signed_deposit(&relayer, [0x81u8; 32], ethereum_usdt(), 1_000_000, user);
    let second = signed_deposit(&relayer, [0x82u8; 32], ethereum_usdt(), 600_000, user);
    ace_defi::deposit::process_deposit_to_oasset(&mut state, &first, 100).unwrap();
    assert!(matches!(
        ace_defi::deposit::process_deposit_to_oasset(&mut state, &second, 101),
        Err(ace_defi::BridgeError::LimitExceeded(_))
    ));
}

#[test]
fn failed_deposit_does_not_consume_daily_limit() {
    let mut risk = RiskConfig::tier1_stablecoin();
    risk.daily_deposit_limit = 1_000_000;
    let (mut state, ousdt, relayer) = setup_with_risk(risk);
    let user = recipient(0xA3);

    CanonicalAssetRegistry::set_canonical_asset_active(&mut state, &ousdt, false).unwrap();
    let failed = signed_deposit(&relayer, [0x84u8; 32], ethereum_usdt(), 1_000_000, user);
    assert!(matches!(
        ace_defi::deposit::process_deposit_to_oasset(&mut state, &failed, 100),
        Err(ace_defi::BridgeError::CanonicalAssetInactive(_))
    ));

    CanonicalAssetRegistry::set_canonical_asset_active(&mut state, &ousdt, true).unwrap();
    let valid = signed_deposit(&relayer, [0x85u8; 32], ethereum_usdt(), 1_000_000, user);
    ace_defi::deposit::process_deposit_to_oasset(&mut state, &valid, 101)
        .expect("failed deposit must not consume daily quota");
}

#[test]
fn failed_withdrawal_does_not_consume_daily_limit() {
    let mut risk = RiskConfig::tier1_stablecoin();
    risk.daily_withdrawal_limit = 1_000_000;
    let (mut state, ousdt, relayer) = setup_with_risk(risk);
    let user = recipient(0xA4);

    let deposit = signed_deposit(&relayer, [0x86u8; 32], ethereum_usdt(), 2_000_000, user);
    ace_defi::deposit::process_deposit_to_oasset(&mut state, &deposit, 100).unwrap();

    assert!(matches!(
        ace_defi::withdraw::request_oasset_withdrawal(
            &mut state,
            &user,
            [0x87u8; 32],
            ousdt,
            1_000_000,
            ethereum_usdt(),
            vec![0x11; 19],
            101,
            1,
        ),
        Err(ace_defi::BridgeError::InvalidDestination(_))
    ));

    ace_defi::withdraw::request_oasset_withdrawal(
        &mut state,
        &user,
        [0x88u8; 32],
        ousdt,
        1_000_000,
        ethereum_usdt(),
        vec![0x22; 20],
        102,
        2,
    )
    .expect("failed withdrawal must not consume daily quota");
}

#[test]
fn zero_address_withdrawal_is_refused_before_tokens_are_taken() {
    let (mut state, ousdt, relayer) = setup_with_risk(RiskConfig::tier1_stablecoin());
    let user = recipient(0xA5);
    let deposit = signed_deposit(&relayer, [0x89u8; 32], ethereum_usdt(), 1_000_000, user);
    ace_defi::deposit::process_deposit_to_oasset(&mut state, &deposit, 100).unwrap();
    let mint = CanonicalAssetRegistry::get_canonical_asset(&state, &ousdt)
        .unwrap()
        .unwrap()
        .mint;
    let before = ace_n_vm::token_runtime::balance_of(&state, mint.as_bytes(), &user);

    assert!(matches!(
        ace_defi::withdraw::request_oasset_withdrawal(
            &mut state,
            &user,
            [0x8Au8; 32],
            ousdt,
            1_000_000,
            ethereum_usdt(),
            vec![0u8; 20],
            101,
            1,
        ),
        Err(ace_defi::BridgeError::InvalidDestination(_))
    ));
    assert_eq!(
        ace_n_vm::token_runtime::balance_of(&state, mint.as_bytes(), &user),
        before
    );
}

#[test]
/// `BRIDGE_ADMIN_MAP` stored a relayer quorum the single-signature format cannot meet, which stopped
/// every deposit and withdrawal on the mapping. The mapping must be refused instead.
fn unsupported_relayer_quorum_is_refused_when_mapped() {
    let mut state = StateTree::new();
    let canonical =
        CanonicalAssetRegistry::register_canonical_asset(&mut state, "oUSDT", 6, RiskTier::Tier1)
            .unwrap();
    let mut risk = RiskConfig::tier1_stablecoin();
    risk.required_relayer_quorum = 2;

    assert!(matches!(
        CanonicalAssetRegistry::map_external_asset(&mut state, ethereum_usdt(), canonical.id, 6, risk),
        Err(ace_defi::BridgeError::LimitExceeded(_))
    ));
    assert!(CanonicalAssetRegistry::get_mapping(&state, &ethereum_usdt()).unwrap().is_none());
}

#[test]
fn withdrawal_fails_when_target_reserve_is_insufficient() {
    let (mut state, ousdt, relayer) = setup();
    let user = recipient(0xDD);
    let deposit = signed_deposit(&relayer, [5u8; 32], ethereum_usdt(), 5_000_000, user);
    ace_defi::deposit::process_deposit_to_oasset(&mut state, &deposit, 10).unwrap();

    let result = ace_defi::withdraw::request_oasset_withdrawal(
        &mut state,
        &user,
        [9u8; 32],
        ousdt,
        1_000_000,
        bsc_usdt(),
        vec![0x55; 20],
        20,
        2,
    );

    assert!(matches!(
        result,
        Err(ace_defi::BridgeError::InsufficientReserve { .. })
    ));
}

#[test]
fn paused_mapping_rejects_deposit_and_withdrawal() {
    let (mut state, ousdt, relayer) = setup();
    let user = recipient(0xEE);
    CanonicalAssetRegistry::set_mapping_mint_enabled(&mut state, &ethereum_usdt(), false).unwrap();
    let deposit = signed_deposit(&relayer, [6u8; 32], ethereum_usdt(), 1_000_000, user);
    let result = ace_defi::deposit::process_deposit_to_oasset(&mut state, &deposit, 10);
    assert!(matches!(result, Err(ace_defi::BridgeError::MintDisabled)));

    CanonicalAssetRegistry::set_mapping_mint_enabled(&mut state, &ethereum_usdt(), true).unwrap();
    ace_defi::deposit::process_deposit_to_oasset(&mut state, &deposit, 11).unwrap();
    CanonicalAssetRegistry::set_mapping_withdraw_enabled(&mut state, &ethereum_usdt(), false)
        .unwrap();
    let result = ace_defi::withdraw::request_oasset_withdrawal(
        &mut state,
        &user,
        [10u8; 32],
        ousdt,
        1_000_000,
        ethereum_usdt(),
        vec![0x66; 20],
        20,
        3,
    );
    assert!(matches!(
        result,
        Err(ace_defi::BridgeError::WithdrawDisabled)
    ));
}

#[test]
fn paused_mapping_compartment_does_not_block_sibling_mapping() {
    let (mut state, _, relayer) = setup();
    let eth_user = recipient(0xD1);
    let bsc_user = recipient(0xD2);

    CanonicalAssetRegistry::set_mapping_mint_enabled(&mut state, &ethereum_usdt(), false).unwrap();
    let eth_deposit = signed_deposit(&relayer, [0x91u8; 32], ethereum_usdt(), 1_000_000, eth_user);
    assert!(matches!(
        ace_defi::deposit::process_deposit_to_oasset(&mut state, &eth_deposit, 200),
        Err(ace_defi::BridgeError::MintDisabled)
    ));

    let bsc_deposit = signed_deposit(
        &relayer,
        [0x92u8; 32],
        bsc_usdt(),
        1_000_000_000_000_000_000,
        bsc_user,
    );
    ace_defi::deposit::process_deposit_to_oasset(&mut state, &bsc_deposit, 201)
        .expect("pausing one external-asset compartment must not block another mapping");
}

fn complete_withdrawal(
    state: &mut StateTree,
    relayer: &SigningKey,
    record: &ace_defi::WithdrawalRecord,
    external_tx_hash: [u8; 32],
) {
    let mut completion = ace_defi::WithdrawalCompletionRecord {
        withdrawal_id: record.withdrawal_id,
        destination_chain: record.asset.chain(),
        external_tx_hash,
        withdrawal_record_hash: ace_defi::withdraw::hash_withdrawal_record(record),
        released_asset: record.asset.clone(),
        released_recipient: record.external_dest.clone(),
        released_amount: record.amount,
        gateway_address: vec![0xAB; 20],
        relayer_pubkey: relayer.verifying_key().to_bytes(),
        relayer_signature: [0u8; 64],
    };
    completion.relayer_signature = relayer
        .sign(&hash_withdrawal_completion(&completion, ACE_CHAIN_ID))
        .to_bytes();
    let completed = ace_defi::complete_indexed_withdrawal(state, &completion).unwrap();
    assert!(completed.completed);
}

#[test]
fn alice_pays_bob_then_both_withdraw_only_their_own_balance() {
    let (mut state, ousdt, relayer) = setup();
    let alice = recipient(0xA1);
    let bob = recipient(0xB0);
    let hundred = 100_000_000u64;
    let twenty = 20_000_000u64;
    let deposit = signed_deposit(
        &relayer,
        [0xA1; 32],
        ethereum_usdt(),
        u128::from(hundred),
        alice,
    );
    ace_defi::deposit::process_deposit_to_oasset(&mut state, &deposit, 10).unwrap();

    let mint = CanonicalAssetRegistry::get_canonical_asset(&state, &ousdt)
        .unwrap()
        .unwrap()
        .mint;
    ace_n_vm::token_runtime::transfer_between_owners(
        &mut state,
        mint.as_bytes(),
        &alice,
        &bob,
        twenty,
    )
    .unwrap();
    assert_eq!(
        ace_n_vm::token_runtime::balance_of(&state, mint.as_bytes(), &alice),
        hundred - twenty
    );
    assert_eq!(
        ace_n_vm::token_runtime::balance_of(&state, mint.as_bytes(), &bob),
        twenty
    );

    let alice_out = ace_defi::withdraw::request_oasset_withdrawal(
        &mut state,
        &alice,
        [0xA2; 32],
        ousdt,
        hundred - twenty,
        ethereum_usdt(),
        vec![0xAA; 20],
        20,
        1,
    )
    .unwrap();
    let bob_out = ace_defi::withdraw::request_oasset_withdrawal(
        &mut state,
        &bob,
        [0xB2; 32],
        ousdt,
        twenty,
        ethereum_usdt(),
        vec![0xBB; 20],
        21,
        2,
    )
    .unwrap();
    assert_eq!(alice_out.amount, u128::from(hundred - twenty));
    assert_eq!(bob_out.amount, u128::from(twenty));
    assert_eq!(
        ace_n_vm::token_runtime::balance_of(&state, mint.as_bytes(), &alice),
        0
    );
    assert_eq!(
        ace_n_vm::token_runtime::balance_of(&state, mint.as_bytes(), &bob),
        0
    );
    assert!(ace_defi::withdraw::request_oasset_withdrawal(
        &mut state,
        &alice,
        [0xA3; 32],
        ousdt,
        1,
        ethereum_usdt(),
        vec![0xAA; 20],
        22,
        3,
    )
    .is_err());

    let position = ReserveAccounting::get_position(&state, &ethereum_usdt())
        .unwrap()
        .unwrap();
    assert_eq!(position.available, 0);
    assert_eq!(position.pending_withdrawal, hundred);

    complete_withdrawal(&mut state, &relayer, &alice_out, [0xC1; 32]);
    complete_withdrawal(&mut state, &relayer, &bob_out, [0xC2; 32]);
    let position = ReserveAccounting::get_position(&state, &ethereum_usdt())
        .unwrap()
        .unwrap();
    assert_eq!(position.available, 0);
    assert_eq!(position.pending_withdrawal, 0);
    assert_eq!(position.total_withdrawn, hundred);
    assert_eq!(ReserveAccounting::reserve_total(&state, &ousdt).unwrap(), 0);
    ReserveAccounting::check_invariant(&state, &ousdt).unwrap();
}

fn closed_loop_deposit(
    relayer: &SigningKey,
    asset: ExternalAsset,
    amount: u128,
    recipient: AccountId,
) -> ace_defi::SignedDepositRecord {
    let mut signed = signed_deposit(relayer, [0xD1; 32], asset.clone(), amount, recipient);
    if !matches!(asset, ExternalAsset::Native(ExternalChain::Tron)) {
        return signed;
    }
    let sender = [0x41u8; 20];
    let vault = [0x42u8; 20];
    let chain_id = 3_448_148_188u64;
    signed.deposit.source_sender = sender.to_vec();
    signed.deposit.source_contract = vault.to_vec();
    signed.deposit.source_chain_id = chain_id;
    signed.deposit.source_nonce = 1;
    signed.deposit.deposit_id = ace_defi::ace_defi_deposit_id_v1(
        &signed.deposit.intent_id,
        chain_id,
        &vault,
        1,
        &sender,
        &[0u8; 20],
        signed.deposit.amount,
        signed.deposit.recipient.as_bytes(),
    );
    // Vault deposits must carry a mint deadline.
    signed.mint_deadline = u64::MAX;
    signed.relayer_signature = relayer
        .sign(&ace_defi::types::signed_deposit_digest(
            &signed.deposit,
            signed.mint_deadline,
            ACE_CHAIN_ID,
        ))
        .to_bytes();
    signed
}

fn run_native_closed_loop(
    symbol: &str,
    canonical_decimals: u8,
    asset: ExternalAsset,
    external_decimals: u8,
    alice_dest: Vec<u8>,
    bob_dest: Vec<u8>,
) {
    let mut state = StateTree::new();
    let relayer = SigningKey::from_bytes(&[9u8; 32]);
    ace_defi::approve_relayer_in_state(&mut state, relayer.verifying_key().to_bytes());
    ace_defi::set_bridge_chain_id(&mut state, ACE_CHAIN_ID);
    let canonical = CanonicalAssetRegistry::register_canonical_asset(
        &mut state,
        symbol,
        canonical_decimals,
        RiskTier::Tier2,
    )
    .unwrap();
    CanonicalAssetRegistry::map_external_asset(
        &mut state,
        asset.clone(),
        canonical.id,
        external_decimals,
        RiskConfig::tier1_stablecoin(),
    )
    .unwrap();

    let scale = 10u64.pow(u32::from(canonical_decimals));
    let hundred = 100 * scale;
    let twenty = 20 * scale;
    let external_hundred = 100u128 * 10u128.pow(u32::from(external_decimals));
    let alice = recipient(0xA1);
    let bob = recipient(0xB0);
    let deposit = closed_loop_deposit(&relayer, asset.clone(), external_hundred, alice);
    ace_defi::deposit::process_deposit_to_oasset(&mut state, &deposit, 10).unwrap();

    let mint = canonical.mint;
    assert_eq!(
        ace_n_vm::token_runtime::balance_of(&state, mint.as_bytes(), &alice),
        hundred
    );
    ace_n_vm::token_runtime::transfer_between_owners(
        &mut state,
        mint.as_bytes(),
        &alice,
        &bob,
        twenty,
    )
    .unwrap();

    let alice_out = ace_defi::withdraw::request_oasset_withdrawal(
        &mut state,
        &alice,
        [0xA2; 32],
        canonical.id,
        hundred - twenty,
        asset.clone(),
        alice_dest,
        20,
        1,
    )
    .unwrap();
    let bob_out = ace_defi::withdraw::request_oasset_withdrawal(
        &mut state,
        &bob,
        [0xB2; 32],
        canonical.id,
        twenty,
        asset.clone(),
        bob_dest,
        21,
        2,
    )
    .unwrap();
    let external_scale = 10u128.pow(u32::from(external_decimals));
    assert_eq!(alice_out.amount, 80 * external_scale);
    assert_eq!(bob_out.amount, 20 * external_scale);
    assert!(ace_defi::withdraw::request_oasset_withdrawal(
        &mut state,
        &alice,
        [0xA3; 32],
        canonical.id,
        1,
        asset.clone(),
        alice_out.external_dest.clone(),
        22,
        3,
    )
    .is_err());

    complete_withdrawal(&mut state, &relayer, &alice_out, [0xC1; 32]);
    complete_withdrawal(&mut state, &relayer, &bob_out, [0xC2; 32]);
    let position = ReserveAccounting::get_position(&state, &asset)
        .unwrap()
        .unwrap();
    assert_eq!(position.available, 0);
    assert_eq!(position.pending_withdrawal, 0);
    assert_eq!(position.total_withdrawn, hundred);
    assert_eq!(
        ReserveAccounting::reserve_total(&state, &canonical.id).unwrap(),
        0
    );
    ReserveAccounting::check_invariant(&state, &canonical.id).unwrap();
}

#[test]
fn every_supported_chain_closes_the_alice_bob_loop() {
    let evm = vec![0xAA; 20];
    let evm_bob = vec![0xBB; 20];
    run_native_closed_loop(
        "oETH",
        9,
        ExternalAsset::Native(ExternalChain::Ethereum),
        18,
        evm.clone(),
        evm_bob.clone(),
    );
    run_native_closed_loop(
        "oETH",
        9,
        ExternalAsset::Native(ExternalChain::Base),
        18,
        evm.clone(),
        evm_bob.clone(),
    );
    run_native_closed_loop(
        "oBNB",
        9,
        ExternalAsset::Native(ExternalChain::Bsc),
        18,
        evm,
        evm_bob,
    );
    // Bitcoin is not in this loop: its peg-outs go through the Bitcoin
    // withdraw opcode and complete only by SPV (bitcoin_round_trip.rs).
    run_native_closed_loop(
        "oSOL",
        9,
        ExternalAsset::Native(ExternalChain::Solana),
        9,
        vec![0x51; 32],
        vec![0x52; 32],
    );
    run_native_closed_loop(
        "oTRX",
        6,
        ExternalAsset::Native(ExternalChain::Tron),
        6,
        vec![0x71; 20],
        vec![0x72; 20],
    );

    // Ethereum and Base lock different L1 coins into one oETH balance.
    let mut state = StateTree::new();
    let relayer = SigningKey::from_bytes(&[9u8; 32]);
    ace_defi::approve_relayer_in_state(&mut state, relayer.verifying_key().to_bytes());
    ace_defi::set_bridge_chain_id(&mut state, ACE_CHAIN_ID);
    let oeth =
        CanonicalAssetRegistry::register_canonical_asset(&mut state, "oETH", 9, RiskTier::Tier2)
            .unwrap();
    for chain in [ExternalChain::Ethereum, ExternalChain::Base] {
        CanonicalAssetRegistry::map_external_asset(
            &mut state,
            ExternalAsset::Native(chain),
            oeth.id,
            18,
            RiskConfig::tier1_stablecoin(),
        )
        .unwrap();
    }
    let alice = recipient(0xA1);
    let eth = signed_deposit(
        &relayer,
        [0xE1; 32],
        ExternalAsset::Native(ExternalChain::Ethereum),
        60 * 10u128.pow(18),
        alice,
    );
    let base = signed_deposit(
        &relayer,
        [0xE2; 32],
        ExternalAsset::Native(ExternalChain::Base),
        40 * 10u128.pow(18),
        alice,
    );
    ace_defi::deposit::process_deposit_to_oasset(&mut state, &eth, 10).unwrap();
    ace_defi::deposit::process_deposit_to_oasset(&mut state, &base, 11).unwrap();
    assert_eq!(
        ace_n_vm::token_runtime::balance_of(&state, oeth.mint.as_bytes(), &alice),
        100 * 10u64.pow(9)
    );
    ace_defi::withdraw::request_oasset_withdrawal(
        &mut state,
        &alice,
        [0xE3; 32],
        oeth.id,
        60 * 10u64.pow(9),
        ExternalAsset::Native(ExternalChain::Ethereum),
        vec![0xAA; 20],
        12,
        1,
    )
    .unwrap();
    ace_defi::withdraw::request_oasset_withdrawal(
        &mut state,
        &alice,
        [0xE4; 32],
        oeth.id,
        40 * 10u64.pow(9),
        ExternalAsset::Native(ExternalChain::Base),
        vec![0xBB; 20],
        13,
        2,
    )
    .unwrap();
    assert_eq!(
        ace_n_vm::token_runtime::balance_of(&state, oeth.mint.as_bytes(), &alice),
        0
    );
}
