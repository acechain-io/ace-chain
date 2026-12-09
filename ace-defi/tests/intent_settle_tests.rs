//! Intent-bound settlement: register, settle (direct and through the hub), refund and the wire path.

use ace_defi::{
    decode_bridge_admin_action, hash_deposit_record, intent_escrow_id, refund_intent,
    register_intent, settle_intent, BridgeAdminAction, CanonicalAssetRegistry, ConvertIntent,
    ExternalAsset, IntentError, IntentRequest, IntentStatus, ReserveAccounting, RiskConfig,
    RiskTier,
};
use ace_model::account::AccountId;
use ace_model::state_tree::StateTree;
use ed25519_dalek::{Signer, SigningKey};

const ACE_CHAIN_ID: u64 = 122_766;

const SLOT: u64 = 10;
const EXPIRY: u64 = 1_000;
const LP: AccountId = AccountId([0xB1; 32]);

fn eth_usdc() -> ExternalAsset {
    ExternalAsset::Erc20([0x33; 20])
}
fn bsc_usdc() -> ExternalAsset {
    ExternalAsset::Bep20([0x34; 20])
}
fn bsc_usdt() -> ExternalAsset {
    ExternalAsset::Bep20([0x22; 20])
}
fn eth_native() -> ExternalAsset {
    ExternalAsset::Native(ace_defi::ExternalChain::Ethereum)
}

struct World {
    state: StateTree,
    relayer: SigningKey,
    deposits: u8,
}

fn mint_of(state: &StateTree, symbol: &str, decimals: u8) -> AccountId {
    let id = ace_defi::canonical_asset_id(symbol, decimals).unwrap();
    CanonicalAssetRegistry::get_canonical_asset(state, &id)
        .unwrap()
        .unwrap()
        .mint
}

impl World {
    fn new() -> Self {
        let mut state = StateTree::new();
        let relayer = SigningKey::from_bytes(&[9u8; 32]);
        ace_defi::approve_relayer_in_state(&mut state, relayer.verifying_key().to_bytes());
        ace_defi::set_bridge_chain_id(&mut state, ACE_CHAIN_ID);
        ace_defi::open_amm_for_tests(&mut state).unwrap();
        let risk = RiskConfig::tier1_stablecoin();
        for (symbol, decimals, tier) in [
            ("oUSDC", 6, RiskTier::Tier1),
            ("oUSDT", 6, RiskTier::Tier1),
            ("oETH", 9, RiskTier::Tier2),
        ] {
            CanonicalAssetRegistry::register_canonical_asset(&mut state, symbol, decimals, tier)
                .unwrap();
        }
        let usdc = ace_defi::canonical_asset_id("oUSDC", 6).unwrap();
        let usdt = ace_defi::canonical_asset_id("oUSDT", 6).unwrap();
        let eth = ace_defi::canonical_asset_id("oETH", 9).unwrap();
        CanonicalAssetRegistry::map_external_asset(&mut state, eth_usdc(), usdc, 6, risk.clone())
            .unwrap();
        CanonicalAssetRegistry::map_external_asset(&mut state, bsc_usdc(), usdc, 18, risk.clone())
            .unwrap();
        CanonicalAssetRegistry::map_external_asset(&mut state, bsc_usdt(), usdt, 18, risk.clone())
            .unwrap();
        CanonicalAssetRegistry::map_external_asset(&mut state, eth_native(), eth, 18, risk)
            .unwrap();
        Self {
            state,
            relayer,
            deposits: 0,
        }
    }

    /// A backed deposit minted to `recipient`; `amount` is in the external asset's units.
    fn deposit(
        &mut self,
        asset: ExternalAsset,
        amount: u128,
        recipient: AccountId,
        intent_id: [u8; 32],
    ) {
        self.deposits += 1;
        let deposit = ace_defi::DepositRecord {
            deposit_id: [self.deposits; 32],
            intent_id,
            asset,
            amount,
            recipient,
            processed_at: SLOT,
            source_sender: vec![],
            source_chain_id: 0,
            source_contract: vec![],
            source_nonce: 0,
        };
        let signature = self
            .relayer
            .sign(&hash_deposit_record(&deposit, ACE_CHAIN_ID));
        let signed = ace_defi::SignedDepositRecord {
            deposit,
            relayer_pubkey: self.relayer.verifying_key().to_bytes(),
            mint_deadline: 0,
            relayer_signature: signature.to_bytes(),
        };
        ace_defi::deposit::process_deposit_to_oasset(&mut self.state, &signed, SLOT).unwrap();
    }

    fn pool(&mut self, a: &AccountId, b: &AccountId, amount_a: u64, amount_b: u64) {
        ace_defi::create_pool(&mut self.state, a, b, 1).unwrap();
        ace_defi::add_liquidity(&mut self.state, a, b, &LP, amount_a, amount_b).unwrap();
    }

    fn balance(&self, mint: &AccountId, owner: &AccountId) -> u64 {
        ace_n_vm::token_runtime::balance_of(&self.state, mint.as_bytes(), owner)
    }
}

/// oUSDC/oUSDT pool with 1,000 of each, funded by backed deposits.
fn stable_world() -> World {
    let mut world = World::new();
    world.deposit(eth_usdc(), 1_000_000_000, LP, [0; 32]);
    world.deposit(
        bsc_usdt(),
        1_000_000_000u128 * 1_000_000_000_000,
        LP,
        [0; 32],
    );
    let (usdc, usdt) = (
        mint_of(&world.state, "oUSDC", 6),
        mint_of(&world.state, "oUSDT", 6),
    );
    world.pool(&usdc, &usdt, 1_000_000_000, 1_000_000_000);
    world
}

fn intent(
    source: ExternalAsset,
    target: ExternalAsset,
    amount: u64,
    min_out: u64,
    nonce: u64,
) -> ConvertIntent {
    ConvertIntent::new(
        source,
        amount,
        target,
        min_out,
        vec![0xAA; 20],
        vec![0xBB; 20],
        EXPIRY,
        0,
        0,
        nonce,
    )
}

#[test]
fn deposit_to_the_escrow_settles_into_a_withdrawal_for_the_recipient() {
    let mut world = stable_world();
    let usdc = mint_of(&world.state, "oUSDC", 6);
    let intent = intent(eth_usdc(), bsc_usdt(), 100_000_000, 90_000_000, 1);
    let escrow = intent_escrow_id(&intent.intent_id);

    world.deposit(eth_usdc(), 100_000_000, escrow, intent.intent_id);
    register_intent(&mut world.state, &intent, SLOT).unwrap();
    assert_eq!(world.balance(&usdc, &escrow), 100_000_000);

    let outcome = settle_intent(&mut world.state, &intent.intent_id, SLOT + 1).unwrap();
    assert!(outcome.amount >= 90_000_000);
    assert_eq!(world.balance(&usdc, &escrow), 0, "the escrow is spent");

    let record = ace_defi::get_intent(&world.state, &intent.intent_id)
        .unwrap()
        .unwrap();
    assert_eq!(
        record.status,
        IntentStatus::Settled {
            withdrawal_id: outcome.withdrawal_id,
            amount_out: outcome.amount
        }
    );
    let withdrawal =
        ace_defi::wire::load_indexed_withdrawal_record(&world.state, outcome.withdrawal_id)
            .unwrap()
            .unwrap();
    assert_eq!(withdrawal.external_dest, intent.recipient);
    assert_eq!(withdrawal.asset, bsc_usdt());
    assert_eq!(withdrawal.intent_id, intent.intent_id);

    let canonical = ace_defi::canonical_asset_id("oUSDT", 6).unwrap();
    ReserveAccounting::check_invariant(&world.state, &canonical).unwrap();

    // Settling twice is refused.
    assert!(settle_intent(&mut world.state, &intent.intent_id, SLOT + 2).is_err());
}

#[test]
fn a_swap_below_the_minimum_changes_nothing_and_can_be_retried() {
    let mut world = stable_world();
    let usdc = mint_of(&world.state, "oUSDC", 6);
    // A 0.3% fee plus slippage can never return more than the input.
    let intent = intent(eth_usdc(), bsc_usdt(), 100_000_000, 100_000_000, 2);
    let escrow = intent_escrow_id(&intent.intent_id);
    world.deposit(eth_usdc(), 100_000_000, escrow, intent.intent_id);
    register_intent(&mut world.state, &intent, SLOT).unwrap();

    let err = settle_intent(&mut world.state, &intent.intent_id, SLOT + 1).unwrap_err();
    assert!(matches!(err, IntentError::Swap(_)), "{err}");
    assert_eq!(world.balance(&usdc, &escrow), 100_000_000);
    let record = ace_defi::get_intent(&world.state, &intent.intent_id)
        .unwrap()
        .unwrap();
    assert_eq!(record.status, IntentStatus::Registered);
}

#[test]
fn registration_rejects_a_tampered_expired_or_unroutable_intent() {
    let mut world = stable_world();
    let good = intent(eth_usdc(), bsc_usdt(), 1_000_000, 1, 3);

    let mut tampered = good.clone();
    tampered.min_amount_out = 2;
    assert!(matches!(
        register_intent(&mut world.state, &tampered, SLOT),
        Err(IntentError::Invalid(_))
    ));

    let mut expired = good.clone();
    expired.expiry_slot = SLOT;
    expired = ConvertIntent::new(
        expired.source_asset,
        expired.source_amount,
        expired.target_asset,
        expired.min_amount_out,
        expired.recipient,
        expired.refund_destination,
        SLOT,
        expired.fee_quote_bps,
        expired.relayer_set_id,
        4,
    );
    assert!(matches!(
        register_intent(&mut world.state, &expired, SLOT),
        Err(IntentError::Expired { .. })
    ));

    let wrong_destination = ConvertIntent::new(
        eth_usdc(),
        1_000_000,
        bsc_usdt(),
        1,
        vec![0xAA; 5],
        vec![0xBB; 20],
        EXPIRY,
        0,
        0,
        5,
    );
    assert!(register_intent(&mut world.state, &wrong_destination, SLOT).is_err());

    let unmapped = ConvertIntent::new(
        eth_usdc(),
        1_000_000,
        ExternalAsset::Erc20([0x99; 20]),
        1,
        vec![0xAA; 20],
        vec![0xBB; 20],
        EXPIRY,
        0,
        0,
        6,
    );
    assert!(register_intent(&mut world.state, &unmapped, SLOT).is_err());

    world.deposit(
        eth_usdc(),
        1_000_000,
        intent_escrow_id(&good.intent_id),
        good.intent_id,
    );
    register_intent(&mut world.state, &good, SLOT).unwrap();
    assert!(matches!(
        register_intent(&mut world.state, &good, SLOT),
        Err(IntentError::AlreadyRegistered(_))
    ));
}

#[test]
fn registration_rejects_unimplemented_quote_and_relayer_constraints() {
    let mut world = stable_world();
    for candidate in [
        ConvertIntent::new(
            eth_usdc(),
            1_000_000,
            bsc_usdt(),
            1,
            vec![0xAA; 20],
            vec![0xBB; 20],
            EXPIRY,
            10,
            0,
            30,
        ),
        ConvertIntent::new(
            eth_usdc(),
            1_000_000,
            bsc_usdt(),
            1,
            vec![0xAA; 20],
            vec![0xBB; 20],
            EXPIRY,
            0,
            1,
            31,
        ),
    ] {
        assert!(matches!(
            register_intent(&mut world.state, &candidate, SLOT),
            Err(IntentError::Invalid(_))
        ));
    }
}

#[test]
fn an_unregistered_intent_or_a_short_escrow_cannot_settle() {
    let mut world = stable_world();
    assert!(matches!(
        settle_intent(&mut world.state, &[0x77; 32], SLOT),
        Err(IntentError::NotRegistered(_))
    ));

    let intent = intent(eth_usdc(), bsc_usdt(), 100_000_000, 1, 7);
    let escrow = intent_escrow_id(&intent.intent_id);
    world.deposit(eth_usdc(), 50_000_000, escrow, intent.intent_id);
    register_intent(&mut world.state, &intent, SLOT).unwrap();
    assert!(matches!(
        settle_intent(&mut world.state, &intent.intent_id, SLOT + 1),
        Err(IntentError::EscrowTooSmall {
            have: 50_000_000,
            need: 100_000_000
        })
    ));
}

#[test]
fn an_expired_intent_refunds_to_the_refund_destination() {
    let mut world = stable_world();
    let usdc = mint_of(&world.state, "oUSDC", 6);
    let intent = intent(eth_usdc(), bsc_usdt(), 100_000_000, 1, 8);
    let escrow = intent_escrow_id(&intent.intent_id);
    world.deposit(eth_usdc(), 100_000_000, escrow, intent.intent_id);
    register_intent(&mut world.state, &intent, SLOT).unwrap();

    assert!(matches!(
        refund_intent(&mut world.state, &intent.intent_id, EXPIRY),
        Err(IntentError::NotExpired { .. })
    ));
    assert!(matches!(
        settle_intent(&mut world.state, &intent.intent_id, EXPIRY + 1),
        Err(IntentError::Expired { .. })
    ));

    let outcome = refund_intent(&mut world.state, &intent.intent_id, EXPIRY + 1).unwrap();
    assert_eq!(outcome.amount, 100_000_000);
    assert_eq!(world.balance(&usdc, &escrow), 0);
    let withdrawal =
        ace_defi::wire::load_indexed_withdrawal_record(&world.state, outcome.withdrawal_id)
            .unwrap()
            .unwrap();
    assert_eq!(
        withdrawal.asset,
        eth_usdc(),
        "the source asset goes back where it came from"
    );
    assert_eq!(withdrawal.external_dest, intent.refund_destination);

    assert!(matches!(
        refund_intent(&mut world.state, &intent.intent_id, EXPIRY + 2),
        Err(IntentError::NothingToRefund)
    ));

    // A deposit that lands after the intent finished is still recoverable.
    world.deposit(eth_usdc(), 7_000_000, escrow, intent.intent_id);
    let late = refund_intent(&mut world.state, &intent.intent_id, EXPIRY + 3).unwrap();
    assert_eq!(late.amount, 7_000_000);
}

#[test]
fn an_intent_nobody_funded_cannot_be_registered_and_so_cannot_fill_state() {
    let mut world = stable_world();
    let intent = intent(eth_usdc(), bsc_usdt(), 100_000_000, 1, 9);
    assert!(matches!(
        register_intent(&mut world.state, &intent, SLOT),
        Err(IntentError::EscrowNotFunded)
    ));
    assert!(ace_defi::get_intent(&world.state, &intent.intent_id)
        .unwrap()
        .is_none());

    // A deposit smaller than the intent is enough to register, so it can still be refunded.
    let escrow = intent_escrow_id(&intent.intent_id);
    world.deposit(eth_usdc(), 1_000, escrow, intent.intent_id);
    register_intent(&mut world.state, &intent, SLOT).unwrap();
    assert!(matches!(
        settle_intent(&mut world.state, &intent.intent_id, SLOT + 1),
        Err(IntentError::EscrowTooSmall { have: 1_000, .. })
    ));
    let refund = refund_intent(&mut world.state, &intent.intent_id, EXPIRY + 1).unwrap();
    assert_eq!(refund.amount, 1_000);
}

#[test]
fn the_same_canonical_asset_moves_between_chains_without_a_swap() {
    let mut world = World::new();
    let intent = intent(eth_usdc(), bsc_usdc(), 100_000_000, 100_000_000, 10);
    let escrow = intent_escrow_id(&intent.intent_id);
    world.deposit(eth_usdc(), 100_000_000, escrow, intent.intent_id);
    register_intent(&mut world.state, &intent, SLOT).unwrap();
    // The BSC side needs reserve to pay out, so back it with a BSC deposit by someone else.
    world.deposit(bsc_usdc(), 100_000_000u128 * 1_000_000_000_000, LP, [0; 32]);

    let outcome = settle_intent(&mut world.state, &intent.intent_id, SLOT + 1).unwrap();
    assert_eq!(outcome.amount, 100_000_000);
    let withdrawal =
        ace_defi::wire::load_indexed_withdrawal_record(&world.state, outcome.withdrawal_id)
            .unwrap()
            .unwrap();
    assert_eq!(withdrawal.asset, bsc_usdc());
}

#[test]
fn a_pair_without_a_direct_pool_routes_through_the_usdc_hub() {
    let mut world = World::new();
    world.deposit(eth_usdc(), 2_000_000_000, LP, [0; 32]);
    world.deposit(
        bsc_usdt(),
        1_000_000_000u128 * 1_000_000_000_000,
        LP,
        [0; 32],
    );
    world.deposit(eth_native(), 1_000_000_000_000_000_000_000u128, LP, [0; 32]);
    let usdc = mint_of(&world.state, "oUSDC", 6);
    let usdt = mint_of(&world.state, "oUSDT", 6);
    let eth = mint_of(&world.state, "oETH", 9);
    world.pool(&usdc, &usdt, 1_000_000_000, 1_000_000_000);
    world.pool(&eth, &usdc, 1_000_000_000_000, 1_000_000_000);
    assert!(
        ace_defi::load_pool(&world.state, &ace_defi::pool_id(&eth, &usdt))
            .unwrap()
            .is_none()
    );

    // 1 oETH (9 decimals) into oUSDT: oETH -> oUSDC -> oUSDT, about 1 USDT per 1000 oETH at this depth.
    let intent = intent(eth_native(), bsc_usdt(), 10_000_000_000, 1, 11);
    let escrow = intent_escrow_id(&intent.intent_id);
    world.deposit(
        eth_native(),
        10_000_000_000u128 * 1_000_000_000,
        escrow,
        intent.intent_id,
    );
    register_intent(&mut world.state, &intent, SLOT).unwrap();

    let outcome = settle_intent(&mut world.state, &intent.intent_id, SLOT + 1).unwrap();
    assert!(outcome.amount > 0);
    assert_eq!(world.balance(&eth, &escrow), 0);
    assert_eq!(
        world.balance(&usdc, &escrow),
        0,
        "the hub leg leaves nothing behind"
    );
    let withdrawal =
        ace_defi::wire::load_indexed_withdrawal_record(&world.state, outcome.withdrawal_id)
            .unwrap()
            .unwrap();
    assert_eq!(withdrawal.asset, bsc_usdt());
}

#[test]
fn intent_requests_round_trip_through_the_bridge_admin_wire_and_apply_without_authority() {
    let mut world = stable_world();
    let intent = intent(eth_usdc(), bsc_usdt(), 100_000_000, 1, 12);
    let stranger = AccountId([0xEE; 32]);

    world.deposit(
        eth_usdc(),
        1_000_000,
        intent_escrow_id(&intent.intent_id),
        intent.intent_id,
    );
    let payload =
        ace_defi::build_intent_payload(&IntentRequest::register(0, intent.clone())).unwrap();
    let action = decode_bridge_admin_action(&payload).unwrap();
    assert!(
        matches!(&action, BridgeAdminAction::Intent(request) if request.intent_id == intent.intent_id)
    );
    // No founder is configured and the sender is nobody: the intent is the authority.
    action
        .apply(&mut world.state, &stranger, None, SLOT)
        .unwrap();

    let escrow = intent_escrow_id(&intent.intent_id);
    world.deposit(eth_usdc(), 99_000_000, escrow, intent.intent_id);
    let settle = decode_bridge_admin_action(
        &ace_defi::build_intent_payload(&IntentRequest::settle(1, intent.intent_id)).unwrap(),
    )
    .unwrap();
    let data = settle
        .apply(&mut world.state, &stranger, None, SLOT + 1)
        .unwrap();
    assert_eq!(data[0], ace_defi::intent_settle::BRIDGE_ADMIN_SETTLE_INTENT);
    let withdrawal_id = u64::from_le_bytes(data[1..9].try_into().unwrap());
    assert!(
        ace_defi::wire::load_indexed_withdrawal_record(&world.state, withdrawal_id)
            .unwrap()
            .is_some()
    );

    // A register request whose id does not match its intent is refused.
    let mut forged = IntentRequest::register(2, intent.clone());
    forged.intent_id = [0x01; 32];
    let forged =
        decode_bridge_admin_action(&ace_defi::build_intent_payload(&forged).unwrap()).unwrap();
    assert!(forged
        .apply(&mut world.state, &stranger, None, SLOT)
        .is_err());
}

fn vector_cases() -> Vec<ConvertIntent> {
    vec![
        ConvertIntent::new(
            eth_usdc(),
            100_000_000,
            bsc_usdt(),
            90_000_000,
            vec![0xAA; 20],
            vec![0xBB; 20],
            1_000,
            10,
            1,
            1,
        ),
        ConvertIntent::new(
            eth_native(),
            1_500_000_000,
            ExternalAsset::SplToken([0x47; 32]),
            1,
            vec![0x01; 32],
            vec![0x02; 20],
            u64::MAX,
            0,
            0,
            u64::MAX,
        ),
        ConvertIntent::new(
            ExternalAsset::Bep20([0x55; 20]),
            1,
            ExternalAsset::Trc20([0x66; 20]),
            1,
            vec![0x03; 20],
            vec![0x04; 20],
            7,
            9_999,
            12,
            0,
        ),
    ]
}

/// Golden vectors shared with `ace-portal/lib/convertIntent.test.ts`: the TypeScript that builds an intent and
/// its escrow address must agree with this crate to the byte, or a deposit lands in an account nobody can spend.
/// Regenerate with `ACE_WRITE_INTENT_VECTORS=1 cargo test -p ace-defi --test intent_settle_tests`.
#[test]
fn intent_id_and_escrow_match_the_shared_vectors() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/intent_vectors.json"
    );
    let cases: Vec<serde_json::Value> = vector_cases()
        .iter()
        .map(|intent| {
            serde_json::json!({
                "source_label": hex::encode(intent.source_asset.label()),
                "source_amount": intent.source_amount.to_string(),
                "target_label": hex::encode(intent.target_asset.label()),
                "min_amount_out": intent.min_amount_out.to_string(),
                "recipient": hex::encode(&intent.recipient),
                "refund_destination": hex::encode(&intent.refund_destination),
                "expiry_slot": intent.expiry_slot.to_string(),
                "fee_quote_bps": intent.fee_quote_bps.to_string(),
                "relayer_set_id": intent.relayer_set_id.to_string(),
                "nonce": intent.nonce.to_string(),
                "intent_id": hex::encode(intent.intent_id),
                "escrow_id": hex::encode(intent_escrow_id(&intent.intent_id).as_bytes()),
                "register_payload": hex::encode(ace_defi::build_intent_payload(&IntentRequest::register(5, intent.clone())).unwrap()),
                "settle_payload": hex::encode(ace_defi::build_intent_payload(&IntentRequest::settle(6, intent.intent_id)).unwrap()),
                "refund_payload": hex::encode(ace_defi::build_intent_payload(&IntentRequest::refund(7, intent.intent_id)).unwrap()),
            })
        })
        .collect();
    let rendered =
        serde_json::to_string_pretty(&serde_json::json!({ "cases": cases })).unwrap() + "\n";
    if std::env::var("ACE_WRITE_INTENT_VECTORS").is_ok() {
        std::fs::write(path, &rendered).unwrap();
    }
    assert_eq!(
        std::fs::read_to_string(path).unwrap(),
        rendered,
        "fixture is stale"
    );
}

#[test]
fn the_view_tells_a_relayer_what_to_do_next() {
    let mut world = stable_world();
    let intent = intent(eth_usdc(), bsc_usdt(), 100_000_000, 1, 20);
    let escrow = intent_escrow_id(&intent.intent_id);

    let unknown = ace_defi::intent_view(&world.state, &intent.intent_id, SLOT).unwrap();
    assert!(unknown.record.is_none() && !unknown.settleable && !unknown.refundable);

    // Part of the deposit has landed: the intent registers but cannot settle yet.
    world.deposit(eth_usdc(), 1_000, escrow, intent.intent_id);
    register_intent(&mut world.state, &intent, SLOT).unwrap();
    let waiting = ace_defi::intent_view(&world.state, &intent.intent_id, SLOT + 1).unwrap();
    assert!(waiting.record.is_some() && !waiting.settleable && !waiting.refundable);

    world.deposit(eth_usdc(), 99_999_000, escrow, intent.intent_id);
    let ready = ace_defi::intent_view(&world.state, &intent.intent_id, SLOT + 1).unwrap();
    assert!(ready.settleable && !ready.refundable);
    assert_eq!(ready.escrow_balance, 100_000_000);

    let late = ace_defi::intent_view(&world.state, &intent.intent_id, EXPIRY + 1).unwrap();
    assert!(!late.settleable && late.refundable);

    settle_intent(&mut world.state, &intent.intent_id, SLOT + 2).unwrap();
    let done = ace_defi::intent_view(&world.state, &intent.intent_id, SLOT + 3).unwrap();
    assert!(!done.settleable && !done.refundable);
}

/// An empty direct pool for the pair does not stop settlement through the hub
/// under the 2026-11-21 rules; it used to take the direct pool whenever one
/// existed and fail on its empty reserves.
#[test]
fn an_empty_direct_pool_does_not_block_the_hub_route() {
    let mut world = World::new();
    world.deposit(eth_usdc(), 2_000_000_000, LP, [0; 32]);
    world.deposit(bsc_usdt(), 1_000_000_000u128 * 1_000_000_000_000, LP, [0; 32]);
    world.deposit(eth_native(), 1_000_000_000_000_000_000_000u128, LP, [0; 32]);
    let usdc = mint_of(&world.state, "oUSDC", 6);
    let usdt = mint_of(&world.state, "oUSDT", 6);
    let eth = mint_of(&world.state, "oETH", 9);
    world.pool(&usdc, &usdt, 1_000_000_000, 1_000_000_000);
    world.pool(&eth, &usdc, 1_000_000_000_000, 1_000_000_000);
    ace_defi::create_pool(&mut world.state, &eth, &usdt, 1).unwrap();

    let intent = intent(eth_native(), bsc_usdt(), 10_000_000_000, 1, 12);
    let escrow = intent_escrow_id(&intent.intent_id);
    world.deposit(eth_native(), 10_000_000_000u128 * 1_000_000_000, escrow, intent.intent_id);
    register_intent(&mut world.state, &intent, SLOT).unwrap();

    assert!(settle_intent(&mut world.state, &intent.intent_id, SLOT + 1).is_err());
    world.state.set_block_storage_rules(1, SLOT + 1);
    let outcome = settle_intent(&mut world.state, &intent.intent_id, SLOT + 1).unwrap();
    assert!(outcome.amount > 0);
    assert_eq!(world.balance(&eth, &escrow), 0);
}
