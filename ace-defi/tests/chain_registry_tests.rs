use ace_defi::chain_registry::{
    apply_chain_admin, apply_chain_flags, decode_registered_asset, encode_registered_asset,
    evm_statement_domain, AssetKindSpec, ChainAdminRequest, ChainFamily, ChainFlagsRequest, ChainId,
    ChainRecord, ChainRegistry, PhaseBSpec,
};
use ace_defi::destination::{SIG_SCHEME_SECP256K1, TX_HASH_SCHEME_RAW};
use ace_defi::{
    CanonicalAssetRegistry, ExternalAsset, ExternalChain, RiskConfig, RiskTier,
};
use ace_model::account::AccountId;
use ace_model::state_tree::StateTree;
use ed25519_dalek::{Signer, SigningKey};

const ACE_CHAIN_ID: u64 = 122_766;

const ARB: ChainId = ChainId(100);

fn arbitrum() -> ChainRecord {
    ChainRecord {
        id: ARB,
        name: "arbitrum".into(),
        family: ChainFamily::Evm20,
        address_len: 20,
        asset_kinds: vec![
            AssetKindSpec { kind: 0, label: "native".into(), id_len: 0, native_decimals: Some(18), legacy: false },
            AssetKindSpec { kind: 1, label: "erc20".into(), id_len: 20, native_decimals: None, legacy: false },
        ],
        phase_b: Some(PhaseBSpec {
            leaf_scheme: 1,
            statement_domain: evm_statement_domain(),
            sig_scheme: SIG_SCHEME_SECP256K1,
            tx_hash_scheme: TX_HASH_SCHEME_RAW,
            deposit_tree: true,
        }),
        deposit_paused: false,
        withdraw_paused: false,
        registered_slot: 0,
        builtin: false,
    }
}

fn arb_usdc() -> ExternalAsset {
    ExternalAsset::Registered { chain: ARB, kind: 1, id: vec![0x42; 20] }
}

fn founder() -> AccountId {
    AccountId::from_bytes([0xF0; 32])
}

fn signed_deposit(key: &SigningKey, asset: ExternalAsset, amount: u128, to: AccountId) -> ace_defi::SignedDepositRecord {
    let deposit = ace_defi::DepositRecord {
        deposit_id: [5u8; 32],
        intent_id: [7u8; 32],
        asset,
        amount,
        recipient: to,
        processed_at: 10,
        source_sender: vec![],
        source_chain_id: 0,
        source_contract: vec![],
        source_nonce: 0,
    };
    let signature = key.sign(&ace_defi::hash_deposit_record(&deposit, ACE_CHAIN_ID));
    ace_defi::SignedDepositRecord {
        deposit,
        relayer_pubkey: key.verifying_key().to_bytes(),
        mint_deadline: 0,
        relayer_signature: signature.to_bytes(),
    }
}

fn setup() -> (StateTree, ace_defi::CanonicalAssetId, SigningKey) {
    let mut state = StateTree::new();
    let relayer = SigningKey::from_bytes(&[9u8; 32]);
    ace_defi::approve_relayer_in_state(&mut state, relayer.verifying_key().to_bytes());
    ace_defi::set_bridge_chain_id(&mut state, ACE_CHAIN_ID);
    apply_chain_admin(&mut state, &founder(), Some(founder()), &ChainAdminRequest::register(1, arbitrum()), 3).unwrap();
    let canonical =
        CanonicalAssetRegistry::register_canonical_asset(&mut state, "oUSDC", 6, RiskTier::Tier1).unwrap();
    CanonicalAssetRegistry::map_external_asset(&mut state, arb_usdc(), canonical.id, 6, RiskConfig::tier1_stablecoin())
        .unwrap();
    (state, canonical.id, relayer)
}

#[test]
fn registration_is_founder_only() {
    let mut state = StateTree::new();
    let other = AccountId::from_bytes([1u8; 32]);
    let request = ChainAdminRequest::register(1, arbitrum());
    assert!(apply_chain_admin(&mut state, &other, Some(founder()), &request, 3).is_err());
    assert!(apply_chain_admin(&mut state, &founder(), None, &request, 3).is_err());
    assert!(ChainRegistry::get(&state, ARB).unwrap().is_none());
    apply_chain_admin(&mut state, &founder(), Some(founder()), &request, 3).unwrap();
    assert_eq!(ChainRegistry::get(&state, ARB).unwrap().unwrap().registered_slot, 3);
}

#[test]
fn registered_asset_tag_roundtrips() {
    for asset in [arb_usdc(), ExternalAsset::Native(ExternalChain::Registered(ARB))] {
        let bytes = encode_registered_asset(&asset).expect("registered assets have a tag form");
        let (decoded, used) = decode_registered_asset(&bytes).unwrap().unwrap();
        assert_eq!(decoded, asset);
        assert_eq!(used, bytes.len());
    }
}

#[test]
fn deposit_then_withdraw_on_a_registered_chain() {
    let (mut state, canonical, relayer) = setup();
    let user = AccountId::from_bytes([3u8; 32]);

    ace_defi::deposit::process_deposit_to_oasset(&mut state, &signed_deposit(&relayer, arb_usdc(), 5_000_000, user), 11)
        .unwrap();

    let dest = vec![0x77u8; 20];
    let record = ace_defi::withdraw::request_oasset_withdrawal(
        &mut state, &user, [8u8; 32], canonical, 2_000_000, arb_usdc(), dest.clone(), 12, 1,
    )
    .unwrap();
    assert_eq!(record.external_dest, dest);

    let destination = ace_defi::phase_b_accumulator::phase_b_destination_in(&state, &arb_usdc()).unwrap().unwrap();
    assert_eq!(destination.name, "arbitrum");
    assert_eq!(destination.token, [0x42; 20]);

    let wrong_len = ace_defi::withdraw::request_oasset_withdrawal(
        &mut state, &user, [9u8; 32], canonical, 1_000_000, arb_usdc(), vec![1u8; 32], 12, 2,
    );
    assert!(wrong_len.is_err(), "a 32-byte destination is not an Evm20 address");
}

#[test]
fn pause_flags_block_deposit_and_withdrawal() {
    let (mut state, canonical, relayer) = setup();
    let user = AccountId::from_bytes([3u8; 32]);
    ace_defi::deposit::process_deposit_to_oasset(&mut state, &signed_deposit(&relayer, arb_usdc(), 5_000_000, user), 11)
        .unwrap();

    apply_chain_flags(&mut state, &founder(), Some(founder()), &ChainFlagsRequest::set(2, ARB, false, true)).unwrap();
    let blocked = ace_defi::withdraw::request_oasset_withdrawal(
        &mut state, &user, [8u8; 32], canonical, 1_000_000, arb_usdc(), vec![0x77u8; 20], 12, 1,
    );
    assert!(blocked.is_err(), "withdraw_paused must block withdrawals");

    apply_chain_flags(&mut state, &founder(), Some(founder()), &ChainFlagsRequest::set(3, ARB, true, false)).unwrap();
    let mut second = signed_deposit(&relayer, arb_usdc(), 1_000_000, user);
    second.deposit.deposit_id = [6u8; 32];
    second.relayer_signature = relayer.sign(&ace_defi::hash_deposit_record(&second.deposit, ACE_CHAIN_ID)).to_bytes();
    assert!(ace_defi::deposit::process_deposit_to_oasset(&mut state, &second, 13).is_err(), "deposit_paused");

    apply_chain_flags(&mut state, &founder(), Some(founder()), &ChainFlagsRequest::set(4, ARB, false, false)).unwrap();
    ace_defi::deposit::process_deposit_to_oasset(&mut state, &second, 14).unwrap();
}

#[test]
fn unregistered_chain_and_unknown_kind_are_refused() {
    let (mut state, canonical, _) = setup();
    let ghost = ExternalAsset::Registered { chain: ChainId(150), kind: 1, id: vec![1; 20] };
    assert!(CanonicalAssetRegistry::map_external_asset(&mut state, ghost, canonical, 6, RiskConfig::tier1_stablecoin())
        .is_err());
    let bad_kind = ExternalAsset::Registered { chain: ARB, kind: 5, id: vec![1; 20] };
    assert!(CanonicalAssetRegistry::map_external_asset(&mut state, bad_kind, canonical, 6, RiskConfig::tier1_stablecoin())
        .is_err());
}

#[test]
fn admin_payloads_decode_and_apply_through_the_bridge_admin_path() {
    use ace_defi::chain_registry::{build_chain_admin_payload, build_chain_flags_payload};
    use ace_defi::destination::decode_bridge_admin_action;

    let mut state = StateTree::new();
    let payload = build_chain_admin_payload(&ChainAdminRequest::register(1, arbitrum())).unwrap();
    let action = decode_bridge_admin_action(&payload).unwrap();
    assert_eq!(action.kind(), 10);
    let other = AccountId::from_bytes([1u8; 32]);
    assert!(action.apply(&mut state, &other, Some(founder()), 4).is_err());
    action.apply(&mut state, &founder(), Some(founder()), 4).unwrap();
    assert!(ChainRegistry::get(&state, ARB).unwrap().is_some());

    let payload = build_chain_flags_payload(&ChainFlagsRequest::set(2, ARB, true, true)).unwrap();
    let action = decode_bridge_admin_action(&payload).unwrap();
    assert_eq!(action.kind(), 11);
    action.apply(&mut state, &founder(), Some(founder()), 5).unwrap();
    assert!(!ChainRegistry::deposit_open(&state, &arb_usdc()).unwrap());
    assert!(!ChainRegistry::withdraw_open(&state, &arb_usdc()).unwrap());
}

/// The vault instance every Phase B statement for a chain binds is registered by the founder only,
/// for built-in chains as well as registered ones, through the bridge-admin path.
#[test]
fn chain_vault_is_founder_only() {
    use ace_defi::chain_registry::{build_chain_vault_payload, ChainVaultRequest};
    use ace_defi::destination::decode_bridge_admin_action;

    let mut state = StateTree::new();
    let ethereum = ChainId(1);
    let vault = [0x5Au8; 32];
    let payload = build_chain_vault_payload(&ChainVaultRequest::set(1, ethereum, vault)).unwrap();
    let action = decode_bridge_admin_action(&payload).unwrap();
    assert_eq!(action.kind(), 15);
    let other = AccountId::from_bytes([1u8; 32]);
    assert!(action.apply(&mut state, &other, Some(founder()), 4).is_err());
    assert_eq!(ChainRegistry::vault_id_by_name(&state, "ethereum").unwrap(), [0u8; 32]);
    action.apply(&mut state, &founder(), Some(founder()), 4).unwrap();
    assert_eq!(ChainRegistry::vault_id(&state, ethereum).unwrap(), Some(vault));
    assert_eq!(ChainRegistry::vault_id_by_name(&state, "eth").unwrap(), vault);

    assert!(ChainRegistry::set_vault(&mut state, ethereum, [0u8; 32]).is_err(), "zero is not a vault");
    assert!(ChainRegistry::set_vault(&mut state, ChainId(150), vault).is_err(), "unknown chain");
}

/// The withdrawals tree is keyed by the destination domain only, so replacing a chain's
/// vault would let the new vault release withdrawals the old one already paid. Re-setting the same vault is a no-op;
/// a different vault is refused and the registered one stays.
#[test]
fn chain_vault_cannot_be_replaced() {
    let mut state = StateTree::new();
    let ethereum = ChainId(1);
    let vault = [0x5Au8; 32];
    ChainRegistry::set_vault(&mut state, ethereum, vault).unwrap();
    ChainRegistry::set_vault(&mut state, ethereum, vault).unwrap();
    assert!(ChainRegistry::set_vault(&mut state, ethereum, [0x6Bu8; 32]).is_err(), "a second vault is refused");
    assert_eq!(ChainRegistry::vault_id(&state, ethereum).unwrap(), Some(vault));
}

#[test]
fn builtin_chains_cannot_be_registered_again_or_written_in_generic_form() {
    let mut state = StateTree::new();
    let mut eth = arbitrum();
    eth.id = ChainId(1);
    eth.name = "ethereum".into();
    assert!(ChainRegistry::register(&mut state, &eth, 1).is_err());
    let generic = ExternalAsset::Registered { chain: ChainId(1), kind: 1, id: vec![1; 20] };
    assert!(ChainRegistry::check_asset(&state, &generic).is_err(), "built-in chains keep their original variants");
}

#[test]
fn finality_certificate_digest_knows_registered_chains() {
    use ace_defi::phase_b_egress::DynamicDestinations;
    use ace_runtime::types::finality::{PhaseBFinalityCertificate, PhaseBSigScheme};

    let chain = arbitrum();
    let cert = PhaseBFinalityCertificate {
        ace_chain_id: 122766,
        destination_domain: chain.destination_domain(),
        epoch: 1,
        height: 9,
        block_hash: [3; 32],
        state_root: [4; 32],
        withdrawals_root: [5; 32],
        scheme: PhaseBSigScheme::Secp256k1,
        validators: vec![],
        attestations: vec![],
        deposits_root: [6; 32],
        ace_genesis_hash: [0u8; 32],
        vault_id: [0u8; 32],
        ace_timestamp_ms: 0,
    };
    let dynamic = DynamicDestinations::from_records(&[chain]);
    let with = ace_defi::phase_b_certificate_header_digest_with(&dynamic, &cert);
    assert_ne!(with, ace_defi::phase_b_certificate_header_digest(&cert));
    assert_eq!(
        ace_defi::phase_b_certificate_header_digest_with(&DynamicDestinations::none(), &cert),
        ace_defi::phase_b_certificate_header_digest(&cert),
        "with no registered chains the digest is unchanged"
    );
}

/// Once the founder records a chain's vault as frozen at its last committed withdrawals root, the
/// withdrawals past that root are refunded on ACE exactly once and the ones inside it are not; the chain stays closed
/// to withdrawals whatever its pause flags say.
#[test]
fn frozen_vault_refunds_only_withdrawals_past_its_last_root() {
    use ace_defi::chain_registry::{build_vault_frozen_payload, VaultFrozenRequest};
    use ace_defi::destination::decode_bridge_admin_action;
    use ace_defi::reserve::ReserveAccounting;
    use ace_defi::withdraw::{build_frozen_withdrawal_refund_payload, FrozenWithdrawalRefundRequest};

    let (mut state, canonical, relayer) = setup();
    let user = AccountId::from_bytes([3u8; 32]);
    let anyone = AccountId::from_bytes([4u8; 32]);
    let mint = CanonicalAssetRegistry::get_canonical_asset(&state, &canonical).unwrap().unwrap().mint;
    let domain = arbitrum().destination_domain();
    ChainRegistry::set_vault(&mut state, ARB, [0x5A; 32]).unwrap();
    ace_defi::deposit::process_deposit_to_oasset(&mut state, &signed_deposit(&relayer, arb_usdc(), 5_000_000, user), 11)
        .unwrap();
    let withdraw = |state: &mut StateTree, id: u64, amount: u64| {
        ace_defi::withdraw::request_oasset_withdrawal(
            state, &user, [id as u8; 32], canonical, amount, arb_usdc(), vec![0x77u8; 20], 12, id,
        )
        .unwrap()
    };
    withdraw(&mut state, 1, 1_000_000);
    let committed_root = ace_defi::phase_b_accumulator::withdrawals_root(&state, &domain);
    withdraw(&mut state, 2, 2_000_000);
    let balance = |state: &StateTree| ace_n_vm::token_runtime::balance_of(state, mint.as_bytes(), &user);
    assert_eq!(balance(&state), 2_000_000);
    assert_eq!(ReserveAccounting::pending_withdrawal(&state, &canonical).unwrap(), 3_000_000);
    let supply = ReserveAccounting::active_supply(&state, &canonical).unwrap();

    let refund = |state: &mut StateTree, nonce: u64, id: u64| {
        let payload = build_frozen_withdrawal_refund_payload(&FrozenWithdrawalRefundRequest::new(nonce, id)).unwrap();
        decode_bridge_admin_action(&payload).unwrap().apply(state, &anyone, Some(founder()), 20)
    };
    assert!(refund(&mut state, 1, 2).is_err(), "no refund before the vault is recorded as frozen");

    let freeze = |root: [u8; 32]| build_vault_frozen_payload(&VaultFrozenRequest::set(5, ARB, root)).unwrap();
    let action = decode_bridge_admin_action(&freeze(committed_root)).unwrap();
    assert_eq!(action.kind(), 16);
    assert!(action.apply(&mut state, &anyone, Some(founder()), 20).is_err(), "founder only");
    let unknown = decode_bridge_admin_action(&freeze([0x99; 32])).unwrap();
    assert!(unknown.apply(&mut state, &founder(), Some(founder()), 20).is_err(), "a root ACE never had");
    action.apply(&mut state, &founder(), Some(founder()), 20).unwrap();
    action.apply(&mut state, &founder(), Some(founder()), 20).unwrap();
    let live_root = ace_defi::phase_b_accumulator::withdrawals_root(&state, &domain);
    assert!(ChainRegistry::set_vault_frozen(&mut state, ARB, live_root).is_err(), "the record is final");
    assert_eq!(ChainRegistry::frozen_vault(&state, ARB).unwrap().unwrap().leaf_count, 1);

    assert!(refund(&mut state, 2, 1).is_err(), "withdrawal 1 is in the last root; the vault still pays it");
    let data = refund(&mut state, 3, 2).unwrap();
    assert_eq!(data[0], 17);
    assert_eq!(u64::from_le_bytes(data[1..9].try_into().unwrap()), 2);
    assert_eq!(u64::from_le_bytes(data[9..17].try_into().unwrap()), 2_000_000);
    assert_eq!(balance(&state), 4_000_000);
    assert_eq!(ReserveAccounting::pending_withdrawal(&state, &canonical).unwrap(), 1_000_000);
    assert_eq!(ReserveAccounting::active_supply(&state, &canonical).unwrap(), supply + 2_000_000);
    ReserveAccounting::check_invariant(&state, &canonical).unwrap();
    assert!(refund(&mut state, 4, 2).is_err(), "a refund is single-use");
    assert_eq!(balance(&state), 4_000_000);

    apply_chain_flags(&mut state, &founder(), Some(founder()), &ChainFlagsRequest::set(6, ARB, false, false)).unwrap();
    assert!(!ChainRegistry::withdraw_open(&state, &arb_usdc()).unwrap(), "a frozen vault's chain stays closed");
}
