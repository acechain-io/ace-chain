//! oBTC shared mint across SVM TokenProgram, Move `token_transfer`, and SBPF syscall.

use ace_defi::bitcoin::{
    set_active_vault, set_bridge_controls, BitcoinBridgeControls, BitcoinLightClient,
    BitcoinLightClientConfig, BitcoinNetwork, BitcoinVaultDescriptor,
};
use ace_defi::canonical::CanonicalAssetRegistry;
use ace_defi::obtc::{
    check_shared_liquidity_invariants, owner_balances, product_view, OBTC_DECIMALS, OBTC_SYMBOL,
};
use ace_defi::risk::{RiskConfig, RiskTier};
use ace_defi::types::{ExternalAsset, ExternalChain};
use ace_engine::VmEngine;
use ace_model::account::{Account, AccountId};
use ace_model::state_tree::StateTree;
use ace_mvm::MoveVmEngine;
use ace_n_vm::svm::bpf::{
    assemble_text_program, deploy_program, derive_deploy_program_id, execute_bpf_program,
    PROGRAM_KIND_TEXT, SYSCALL_ACE_TOKEN_TRANSFER,
};
use ace_n_vm::svm::engine::SvmEngine;
use ace_n_vm::svm::programs::build_transfer_owner_payload;
use ace_n_vm::token_runtime;
use ace_runtime::types::attestation::{Attestation, Domain};
use ace_runtime::types::transaction::Transaction;
use std::sync::Arc;

fn setup_obtc_accounts() -> (StateTree, AccountId, AccountId, AccountId, [u8; 32]) {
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

    let alice = AccountId::from_bytes([0xA1; 32]);
    let bob = AccountId::from_bytes([0xA2; 32]);
    let carol = AccountId::from_bytes([0xA3; 32]);
    state.insert(Account::new(alice));
    state.insert(Account::new(bob));
    state.insert(Account::new(carol));

    let authority = ace_defi::types::bridge_authority_id();
    token_runtime::mint_to_owner(
        &mut state,
        obtc.mint.as_bytes(),
        alice.as_bytes(),
        10_000_000,
        &authority,
    )
    .unwrap();
    ace_defi::reserve::ReserveAccounting::increase_supply(&mut state, &obtc.id, 10_000_000)
        .unwrap();
    ace_defi::reserve::ReserveAccounting::record_deposit(
        &mut state,
        &ExternalAsset::Native(ExternalChain::Bitcoin),
        &obtc.id,
        10_000_000,
        1,
    )
    .unwrap();

    (state, alice, bob, carol, *obtc.mint.as_bytes())
}

fn make_tx(sender: [u8; 32], payload: Vec<u8>) -> Transaction {
    Transaction {
        payload,
        attestation: Attestation {
            obj_hash: [0u8; 32],
            idcom: sender,
            domain: Domain::new(1, 0),
            context_tag: [0u8; 16],
            credential: ace_runtime::crypto::sig_algo::TaggedSignature::ed25519([0u8; 64]),
        },
        raw_chain: None,
        zk_auth: None,
        local_verified_auth_key: None,
    }
}

fn move_token_transfer_payload(
    nonce: u64,
    recipient: &AccountId,
    mint: &[u8; 32],
    amount: u64,
) -> Vec<u8> {
    let mut payload = vec![0x50];
    payload.extend_from_slice(&nonce.to_le_bytes());
    payload.extend_from_slice(&[0u8; 32]);
    let mut module_name = [0u8; 32];
    module_name[..4].copy_from_slice(b"obtc");
    payload.extend_from_slice(&module_name);
    let func = b"token_transfer";
    payload.extend_from_slice(&(func.len() as u16).to_le_bytes());
    payload.extend_from_slice(func);
    payload.extend_from_slice(&3u16.to_le_bytes());
    payload.push(0x05);
    payload.extend_from_slice(recipient.as_bytes());
    payload.push(0x05);
    payload.extend_from_slice(mint);
    payload.push(0x03);
    payload.extend_from_slice(&amount.to_le_bytes());
    payload
}

#[test]
fn svm_token_program_moves_same_obtc_mint() {
    let (mut state, alice, bob, _carol, mint) = setup_obtc_accounts();
    let supply_before = product_view(&state).unwrap().supply;

    let engine = SvmEngine::new();
    let tx = make_tx(
        alice.0,
        build_transfer_owner_payload(&mint, bob.as_bytes(), 1_000_000),
    );
    let receipt = engine.execute(&mut state, &tx, 1_000).unwrap();
    assert!(receipt.success, "{:?}", receipt.error);

    assert_eq!(token_runtime::balance_of(&state, &mint, &alice), 9_000_000);
    assert_eq!(token_runtime::balance_of(&state, &mint, &bob), 1_000_000);
    assert_eq!(product_view(&state).unwrap().supply, supply_before);
    assert_eq!(
        owner_balances(&state, &bob).unwrap().account_sats,
        1_000_000
    );
    check_shared_liquidity_invariants(&state).unwrap();
}

#[test]
fn move_token_transfer_moves_same_obtc_mint() {
    let (mut state, alice, bob, _carol, mint) = setup_obtc_accounts();
    let supply_before = product_view(&state).unwrap().supply;

    struct Ledger;
    impl ace_mvm::TokenLedger for Ledger {
        fn transfer_between_owners(
            &self,
            state: &mut StateTree,
            mint: &[u8; 32],
            from: &AccountId,
            to: &AccountId,
            amount: u64,
        ) -> Result<Vec<ace_engine::receipt::StateChange>, String> {
            token_runtime::transfer_between_owners(state, mint, from, to, amount)
        }
    }
    let engine = MoveVmEngine::with_token_ledger(Arc::new(Ledger));
    let tx = make_tx(
        alice.0,
        move_token_transfer_payload(0, &bob, &mint, 2_000_000),
    );
    let receipt = engine.execute(&mut state, &tx, 1_000).unwrap();
    assert!(receipt.success, "{:?}", receipt.error);

    assert_eq!(token_runtime::balance_of(&state, &mint, &alice), 8_000_000);
    assert_eq!(token_runtime::balance_of(&state, &mint, &bob), 2_000_000);
    assert_eq!(product_view(&state).unwrap().supply, supply_before);
    check_shared_liquidity_invariants(&state).unwrap();
}

#[test]
fn sbpf_ace_token_transfer_moves_same_obtc_mint() {
    let (mut state, alice, bob, _carol, mint) = setup_obtc_accounts();
    let supply_before = product_view(&state).unwrap().supply;

    let accounts = [*alice.as_bytes(), mint, *bob.as_bytes()];
    let off = 8 + accounts.len() * 96 + 8;
    let text = assemble_text_program(&format!(
        "
        add64 r1, {off}
        mov64 r2, r1
        add64 r2, 32
        mov64 r3, {amount}
        syscall {syscall}
        mov64 r0, 0
        exit
        ",
        off = off,
        amount = 3_000_000u64,
        syscall = SYSCALL_ACE_TOKEN_TRANSFER,
    ))
    .unwrap();

    let program_id = derive_deploy_program_id(&alice, PROGRAM_KIND_TEXT, &text);
    deploy_program(&mut state, &alice, &program_id, PROGRAM_KIND_TEXT, &text).unwrap();

    let mut input = Vec::with_capacity(64);
    input.extend_from_slice(&mint);
    input.extend_from_slice(bob.as_bytes());

    let (_result, changes) =
        execute_bpf_program(&mut state, &alice, &program_id, &accounts, &input).unwrap();
    assert!(!changes.is_empty());
    assert_eq!(token_runtime::balance_of(&state, &mint, &alice), 7_000_000);
    assert_eq!(token_runtime::balance_of(&state, &mint, &bob), 3_000_000);
    assert_eq!(product_view(&state).unwrap().supply, supply_before);
    check_shared_liquidity_invariants(&state).unwrap();
}
