//! Same ledger, multiple VMs: one oBTC balance moved by a Move (ACE-MBF) module and then seized by an EVM contract.
//!
//! Each step is its own signed transaction, executed in order by the n-VM dispatcher against one state. Nothing is
//! bridged between the steps: Move and the EVM read and write the same runtime mint (examples/cross-vm-shared-ledger).
//!
//! 1. oBTC is credited to Alice, as a confirmed Bitcoin deposit would credit it.
//! 2. Move: Alice publishes an ACE-MBF module and calls `lend`, which pays oBTC to Bob and records the loan.
//! 3. EVM: Bob approves the liquidation contract on the oBTC ERC-20 alias.
//! 4. EVM: Carol deploys `ObtcLiquidator` and calls `liquidate`, which pulls Bob's oBTC with `transferFrom`.

use ace_defi::bitcoin::{
    set_active_vault, set_bridge_controls, BitcoinBridgeControls, BitcoinLightClient,
    BitcoinLightClientConfig, BitcoinNetwork, BitcoinVaultDescriptor,
};
use ace_defi::canonical::CanonicalAssetRegistry;
use ace_defi::obtc::{check_shared_liquidity_invariants, product_view, OBTC_DECIMALS, OBTC_SYMBOL};
use ace_defi::risk::{RiskConfig, RiskTier};
use ace_defi::types::{ExternalAsset, ExternalChain};
use ace_model::account::{Account, AccountId};
use ace_model::state_tree::StateTree;
use ace_n_vm::cross_vm::AddressResolver;
use ace_n_vm::dispatcher::NVm;
use ace_n_vm::token_runtime;
use ace_n_vm::vm::{VmId, VmReceipt};
use ace_runtime::crypto::attestation::{
    auth_public_key_from_ml_dsa_44_seed, make_credential_ml_dsa_44,
};
use ace_runtime::types::attestation::{Attestation, Domain};
use ace_runtime::types::transaction::Transaction;
use sha2::{Digest, Sha256};

const ALICE_SEED: [u8; 32] = [0xA1; 32];
const BOB_SEED: [u8; 32] = [0xB2; 32];
const CAROL_SEED: [u8; 32] = [0xC3; 32];
/// Native ACE for fees and EVM gas.
const ACE_FOR_FEES: u64 = 10_000_000_000;
const DEPOSIT_SATS: u64 = 10_000_000;
const LOAN_SATS: u64 = 4_000_000;
const EVM_GAS_LIMIT: u64 = 1_000_000;

const LIQUIDATOR_BIN: &str =
    include_str!("../../examples/cross-vm-shared-ledger/ObtcLiquidator.bin");

struct Party {
    id: AccountId,
    seed: [u8; 32],
}

impl Party {
    fn evm(&self) -> [u8; 20] {
        AddressResolver::to_evm_address(&self.id)
    }
}

/// oBTC registered as a canonical asset mapped to native Bitcoin, and three funded accounts with signing keys.
fn setup() -> (StateTree, [u8; 32], Party, Party, Party) {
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
    set_active_vault(
        &mut state,
        &BitcoinVaultDescriptor {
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
        },
    )
    .unwrap();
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

    let party = |byte: u8, seed: [u8; 32]| Party {
        id: AccountId::from_bytes([byte; 32]),
        seed,
    };
    let (alice, bob, carol) = (
        party(0xA1, ALICE_SEED),
        party(0xB2, BOB_SEED),
        party(0xC3, CAROL_SEED),
    );
    for p in [&alice, &bob, &carol] {
        state.insert(Account::with_auth(
            p.id,
            ACE_FOR_FEES,
            auth_public_key_from_ml_dsa_44_seed(&p.seed),
        ));
    }

    // Step 1: the bridge credits Alice's deposit. A real deposit is credited by the relayers' attested mint; the
    // ledger entry it writes is the same.
    let mint = *obtc.mint.as_bytes();
    token_runtime::mint_to_owner(
        &mut state,
        &mint,
        alice.id.as_bytes(),
        DEPOSIT_SATS,
        &ace_defi::types::bridge_authority_id(),
    )
    .unwrap();
    ace_defi::reserve::ReserveAccounting::increase_supply(&mut state, &obtc.id, DEPOSIT_SATS)
        .unwrap();
    ace_defi::reserve::ReserveAccounting::record_deposit(
        &mut state,
        &ExternalAsset::Native(ExternalChain::Bitcoin),
        &obtc.id,
        DEPOSIT_SATS,
        1,
    )
    .unwrap();
    (state, mint, alice, bob, carol)
}

/// A transaction signed by `party` with ML-DSA-44, as an ACE wallet signs it (a passkey only unlocks the key on the
/// device): the credential covers the payload hash, the sender and the chain domain.
fn signed(party: &Party, payload: Vec<u8>) -> Transaction {
    let obj_hash: [u8; 32] = Sha256::digest(&payload).into();
    let domain = Domain::new(1, 0);
    let credential =
        make_credential_ml_dsa_44(&party.seed, &obj_hash, &party.id.0, &domain, &[0u8; 16]);
    Transaction::new(
        payload,
        Attestation {
            obj_hash,
            idcom: party.id.0,
            domain,
            context_tag: [0u8; 16],
            credential,
        },
    )
}

fn run(vm: &NVm, state: &mut StateTree, tx: &Transaction) -> VmReceipt {
    let receipt = vm.execute_transaction(state, tx, 1, 0).expect("dispatch");
    assert!(
        receipt.success,
        "{:?} failed: {:?}",
        receipt.vm_id, receipt.error
    );
    assert!(!receipt.simulated);
    receipt
}

// ── Move (ACE-MBF) ───────────────────────────────────────────────────────────

const OP_LD_ARG: u8 = 0x04;
const OP_RET: u8 = 0x03;
const OP_DUP: u8 = 0x09;
const OP_HOST_TOKEN_TRANSFER: u8 = 0x11;
const OP_RES_STORE_U64: u8 = 0x20;

/// `lend(borrower, mint, amount)`: pays `amount` of `mint` from the signer to `borrower` through the shared token
/// ledger, records it in the signer's `Lent` resource and returns it.
fn loan_module() -> Vec<u8> {
    let mut code = vec![
        OP_LD_ARG,
        2,
        OP_DUP,
        OP_HOST_TOKEN_TRANSFER,
        0,
        1,
        OP_RES_STORE_U64,
    ];
    code.push(4);
    code.extend_from_slice(b"Lent");
    code.extend_from_slice(&[OP_LD_ARG, 2, OP_RET]);
    ace_mvm::encode_v2_module("lend", &code)
}

fn module_name(name: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[..name.len()].copy_from_slice(name.as_bytes());
    out
}

/// `[0x50][nonce:8][module_addr:32][module_name:32][fn_len:2][fn][argc:2][args]`.
fn move_call(nonce: u64, module_addr: &AccountId, function: &str, args: &[Vec<u8>]) -> Vec<u8> {
    let mut payload = vec![0x50];
    payload.extend_from_slice(&nonce.to_le_bytes());
    payload.extend_from_slice(module_addr.as_bytes());
    payload.extend_from_slice(&module_name("loan"));
    payload.extend_from_slice(&(function.len() as u16).to_le_bytes());
    payload.extend_from_slice(function.as_bytes());
    payload.extend_from_slice(&(args.len() as u16).to_le_bytes());
    for arg in args {
        payload.extend_from_slice(arg);
    }
    payload
}

fn move_address(addr: &[u8; 32]) -> Vec<u8> {
    [&[0x05][..], addr].concat()
}

fn move_u64(v: u64) -> Vec<u8> {
    [&[0x03][..], &v.to_le_bytes()[..]].concat()
}

fn move_bytes(b: &[u8]) -> Vec<u8> {
    [&[0x06][..], &(b.len() as u32).to_le_bytes()[..], b].concat()
}

// ── EVM ──────────────────────────────────────────────────────────────────────

fn word_address(a: &[u8; 20]) -> Vec<u8> {
    [&[0u8; 12][..], a].concat()
}

fn word_u64(v: u64) -> Vec<u8> {
    [&[0u8; 24][..], &v.to_be_bytes()[..]].concat()
}

/// `[0x10][to:20][value:8][gas_limit:8][calldata]`.
fn evm_call(to: &[u8; 20], calldata: Vec<u8>) -> Vec<u8> {
    let mut payload = vec![0x10];
    payload.extend_from_slice(to);
    payload.extend_from_slice(&0u64.to_le_bytes());
    payload.extend_from_slice(&EVM_GAS_LIMIT.to_le_bytes());
    payload.extend_from_slice(&calldata);
    payload
}

/// `[0x11][value:8][gas_limit:8][init_code]`.
fn evm_create(init_code: Vec<u8>) -> Vec<u8> {
    let mut payload = vec![0x11];
    payload.extend_from_slice(&0u64.to_le_bytes());
    payload.extend_from_slice(&EVM_GAS_LIMIT.to_le_bytes());
    payload.extend_from_slice(&init_code);
    payload
}

#[test]
fn one_obtc_balance_moves_through_move_and_is_seized_by_an_evm_contract() {
    let (mut state, mint, alice, bob, carol) = setup();
    let vm = NVm::with_defaults();
    let supply = product_view(&state).unwrap().supply;
    let balance = |state: &StateTree, p: &Party| token_runtime::balance_of(state, &mint, &p.id);
    assert_eq!(balance(&state, &alice), DEPOSIT_SATS);
    let report = |state: &StateTree, step: &str| {
        println!(
            "{step:<44} oBTC sats  alice {:>9}  bob {:>9}  carol {:>9}",
            balance(state, &alice),
            balance(state, &bob),
            balance(state, &carol)
        )
    };
    report(&state, "1. bridge credits Alice's deposit");

    // Step 2: Move. Alice publishes the loan module and lends oBTC to Bob.
    let publish = move_call(
        0,
        &alice.id,
        "publish_module",
        &[move_bytes(&loan_module())],
    );
    assert_eq!(
        run(&vm, &mut state, &signed(&alice, publish)).vm_id,
        VmId::Move
    );
    let lend = move_call(
        1,
        &alice.id,
        "lend",
        &[
            move_address(&bob.id.0),
            move_address(&mint),
            move_u64(LOAN_SATS),
        ],
    );
    let receipt = run(&vm, &mut state, &signed(&alice, lend));
    assert_eq!(receipt.vm_id, VmId::Move);
    assert_eq!(receipt.return_data, Some(LOAN_SATS.to_le_bytes().to_vec()));
    assert_eq!(balance(&state, &alice), DEPOSIT_SATS - LOAN_SATS);
    assert_eq!(balance(&state, &bob), LOAN_SATS);
    report(&state, "2. Move: alice lends to bob (loan::lend)");

    // The EVM sees the balance Move wrote: the oBTC alias is the same runtime mint.
    let alias = token_runtime::runtime_erc20_address_for_mint(&mint);
    assert_eq!(
        token_runtime::mint_for_runtime_erc20_address(&state, &alias),
        Some(mint)
    );

    // Step 3: EVM. Bob approves the liquidation contract, which Carol deploys first so its address is known.
    let init = [
        hex::decode(LIQUIDATOR_BIN.trim()).unwrap(),
        word_address(&alias),
    ]
    .concat();
    let deployed = run(&vm, &mut state, &signed(&carol, evm_create(init)));
    assert_eq!(deployed.vm_id, VmId::Evm);
    let liquidator = deployed.contract_address.expect("contract address");

    let approve = [
        &[0x09, 0x5e, 0xa7, 0xb3][..],
        &word_address(&liquidator),
        &word_u64(LOAN_SATS),
    ]
    .concat();
    assert_eq!(
        run(&vm, &mut state, &signed(&bob, evm_call(&alias, approve))).vm_id,
        VmId::Evm
    );
    report(&state, "3. EVM: bob approves ObtcLiquidator on oBTC");

    // Step 4: EVM. Carol liquidates Bob: the contract pulls Bob's oBTC to Carol with transferFrom.
    let liquidate = [
        &[0xbc, 0xba, 0xf4, 0x87][..],
        &word_address(&bob.evm()),
        &word_u64(LOAN_SATS),
    ]
    .concat();
    let receipt = run(
        &vm,
        &mut state,
        &signed(&carol, evm_call(&liquidator, liquidate)),
    );
    assert_eq!(receipt.vm_id, VmId::Evm);
    assert_eq!(balance(&state, &bob), 0);
    assert_eq!(balance(&state, &carol), LOAN_SATS);
    assert_eq!(balance(&state, &alice), DEPOSIT_SATS - LOAN_SATS);
    report(&state, "4. EVM: carol liquidates bob (transferFrom)");

    // One ledger throughout: no oBTC was minted or burned between the VMs, and the reserve still backs the supply.
    assert_eq!(product_view(&state).unwrap().supply, supply);
    check_shared_liquidity_invariants(&state).unwrap();
}

#[test]
fn the_evm_contract_cannot_seize_more_than_the_borrower_approved() {
    let (mut state, mint, alice, bob, carol) = setup();
    let vm = NVm::with_defaults();
    let lend = |nonce| {
        move_call(
            nonce,
            &alice.id,
            "lend",
            &[
                move_address(&bob.id.0),
                move_address(&mint),
                move_u64(LOAN_SATS),
            ],
        )
    };
    run(
        &vm,
        &mut state,
        &signed(
            &alice,
            move_call(
                0,
                &alice.id,
                "publish_module",
                &[move_bytes(&loan_module())],
            ),
        ),
    );
    run(&vm, &mut state, &signed(&alice, lend(1)));

    let alias = token_runtime::runtime_erc20_address_for_mint(&mint);
    let init = [
        hex::decode(LIQUIDATOR_BIN.trim()).unwrap(),
        word_address(&alias),
    ]
    .concat();
    let liquidator = run(&vm, &mut state, &signed(&carol, evm_create(init)))
        .contract_address
        .unwrap();
    let approve = [
        &[0x09, 0x5e, 0xa7, 0xb3][..],
        &word_address(&liquidator),
        &word_u64(LOAN_SATS - 1),
    ]
    .concat();
    run(&vm, &mut state, &signed(&bob, evm_call(&alias, approve)));

    let liquidate = [
        &[0xbc, 0xba, 0xf4, 0x87][..],
        &word_address(&bob.evm()),
        &word_u64(LOAN_SATS),
    ]
    .concat();
    let receipt = vm
        .execute_transaction(
            &mut state,
            &signed(&carol, evm_call(&liquidator, liquidate)),
            1,
            0,
        )
        .unwrap();
    assert!(!receipt.success);
    assert_eq!(token_runtime::balance_of(&state, &mint, &bob.id), LOAN_SATS);
    assert_eq!(token_runtime::balance_of(&state, &mint, &carol.id), 0);
}
