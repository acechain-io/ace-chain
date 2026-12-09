//! End-to-end rail: Bitcoin L1 peg-in → oBTC → native AMM LP/swap → ERC-20 alias.
//!
//! Product rule under test: deposit mints the same oBTC supply that AMM
//! liquidity and EVM runtime aliases settle against. AMM must not inflate supply.

use ace_defi::bitcoin::{
    claim_deposit, deposit_intent_commitment, set_active_vault, set_bridge_controls,
    BitcoinBridgeControls, BitcoinLightClient, BitcoinLightClientConfig, BitcoinNetwork,
    BitcoinVaultDescriptor, BtcDepositProof,
};
use ace_defi::canonical::CanonicalAssetRegistry;
use ace_defi::obtc::{
    check_shared_liquidity_invariants, ensure_erc20_alias, owner_balances, product_view,
    OBTC_DECIMALS, OBTC_SYMBOL,
};
use ace_defi::reserve::ReserveAccounting;
use ace_defi::risk::{RiskConfig, RiskTier};
use ace_defi::types::{ExternalAsset, ExternalChain};
use ace_defi::{open_amm_for_tests, SwapEngine};
use ace_model::account::{Account, AccountId};
use ace_model::state_tree::StateTree;
use bitcoin::absolute::LockTime;
use bitcoin::block::{Header, Version as BlockVersion};
use bitcoin::consensus::serialize;
use bitcoin::hash_types::TxMerkleNode;
use bitcoin::hashes::Hash as _;
use bitcoin::script::PushBytesBuf;
use bitcoin::transaction::Version;
use bitcoin::{Amount, ScriptBuf, Transaction, TxOut};

const DEPOSIT_SATS: u64 = 100_000;
const LP_OBTC: u64 = 60_000;
const LP_OUSD: u64 = 300_000_000; // 300 oUSD @ 6 decimals
const TRADE_OBTC: u64 = 5_000;
const CONFIRMATION_DEPTH: u32 = 1;

struct Chain {
    headers: Vec<Header>,
}

impl Chain {
    fn new() -> Self {
        Self {
            headers: vec![bitcoin::constants::genesis_block(bitcoin::Network::Regtest).header],
        }
    }

    fn tip(&self) -> Header {
        *self.headers.last().expect("chain is never empty")
    }

    fn mine(&mut self, merkle_root: [u8; 32]) -> Header {
        let parent = self.tip();
        let mut header = Header {
            version: BlockVersion::ONE,
            prev_blockhash: parent.block_hash(),
            merkle_root: TxMerkleNode::from_byte_array(merkle_root),
            time: parent.time + 600,
            bits: parent.bits,
            nonce: 0,
        };
        while header.validate_pow(header.target()).is_err() {
            header.nonce = header.nonce.checked_add(1).expect("regtest nonce space");
        }
        self.headers.push(header);
        header
    }

    fn bury(&mut self, state: &mut StateTree, count: usize) {
        for index in 0..count {
            let header = self.mine([0xBB ^ index as u8; 32]);
            BitcoinLightClient::submit_headers(
                state,
                &[serialize(&header)],
                u64::from(header.time),
            )
            .expect("filler header is valid");
        }
    }
}

fn vault() -> BitcoinVaultDescriptor {
    BitcoinVaultDescriptor {
        version: 1,
        network: BitcoinNetwork::Regtest,
        script_pubkey: [vec![0x51, 0x20], vec![5; 32]].concat(),
        max_deposit_sats: 5_000_000,
        coordinator: AccountId::from_bytes([3; 32]),
        taproot_output_key: [5; 32],
        signer_threshold: 2,
        signer_count: 3,
        reclaim_csv_delta: 0,
        max_hatch_sweep_fee_sats: 0,
    }
}

fn setup() -> (StateTree, AccountId /* oUSD mint */) {
    let mut state = StateTree::new();
    BitcoinLightClient::initialize(
        &mut state,
        BitcoinLightClientConfig {
            network: BitcoinNetwork::Regtest,
            confirmation_depth: CONFIRMATION_DEPTH,
            max_reorg_depth: 5,
            checkpoint: None,
        },
    )
    .expect("light client initializes");
    set_active_vault(&mut state, &vault()).expect("vault registers");
    set_bridge_controls(
        &mut state,
        &BitcoinBridgeControls {
            authority: AccountId::from_bytes([4; 32]),
            deposit_paused: false,
            withdraw_requests_paused: false,
            signing_paused: false,
            tvl_cap_sats: 10_000_000,
        },
    )
    .expect("controls open");
    open_amm_for_tests(&mut state).expect("AMM unpaused");

    let obtc = CanonicalAssetRegistry::register_canonical_asset(
        &mut state,
        OBTC_SYMBOL,
        OBTC_DECIMALS,
        RiskTier::Tier1,
    )
    .expect("oBTC registers");
    CanonicalAssetRegistry::map_external_asset(
        &mut state,
        ExternalAsset::Native(ExternalChain::Bitcoin),
        obtc.id,
        8,
        RiskConfig::tier1_stablecoin(),
    )
    .expect("bitcoin maps to oBTC");

    let ousd =
        CanonicalAssetRegistry::register_canonical_asset(&mut state, "oUSD", 6, RiskTier::Tier1)
            .expect("oUSD registers");
    (state, ousd.mint)
}

fn deposit_transaction(intent: [u8; 32], recipient: AccountId) -> Transaction {
    let commitment = deposit_intent_commitment(&intent, &recipient);
    Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        // The block's only transaction, so it is the coinbase the claim proves the tree depth with.
        input: vec![bitcoin::TxIn {
            previous_output: bitcoin::OutPoint::null(),
            script_sig: ScriptBuf::from_bytes(vec![0x01, 0x01]),
            sequence: bitcoin::Sequence::MAX,
            witness: bitcoin::Witness::new(),
        }],
        output: vec![
            TxOut {
                value: Amount::from_sat(DEPOSIT_SATS),
                script_pubkey: ScriptBuf::from_bytes(vault().script_pubkey),
            },
            TxOut {
                value: Amount::ZERO,
                script_pubkey: ScriptBuf::new_op_return(
                    PushBytesBuf::try_from(commitment.to_vec()).expect("32-byte commitment"),
                ),
            },
        ],
    }
}

#[test]
fn bitcoin_deposit_to_amm_swap_preserves_obtc_supply_and_erc20_alias() {
    let (mut state, ousd_mint) = setup();
    let lp = AccountId::from_bytes([0xB1; 32]);
    let trader = AccountId::from_bytes([0xB2; 32]);
    state.insert(Account::new(lp));
    state.insert(Account::new(trader));

    let mut chain = Chain::new();
    let intent = [0x42; 32];
    let deposit_tx = deposit_transaction(intent, lp);
    let deposit_header = chain.mine(deposit_tx.compute_txid().to_byte_array());
    BitcoinLightClient::submit_headers(
        &mut state,
        &[serialize(&deposit_header)],
        u64::from(deposit_header.time),
    )
    .expect("deposit header accepted");

    let proof = BtcDepositProof {
        network: BitcoinNetwork::Regtest,
        vault_version: 1,
        block_hash: deposit_header.block_hash().to_byte_array(),
        tx_index: 0,
        merkle_branch: vec![],
        raw_transaction: serialize(&deposit_tx),
        vout: 0,
        deposit_intent: intent,
        recipient: lp,
        refund_xonly: [0; 32],
        sweep_block_hash: [0; 32],
        sweep_tx_index: 0,
        sweep_merkle_branch: vec![],
        sweep_raw_transaction: vec![],
        sweep_vin: 0,
        coinbase_raw_transaction: serialize(&deposit_tx),
        coinbase_merkle_branch: vec![],
    };
    chain.bury(&mut state, CONFIRMATION_DEPTH as usize);
    let receipt = claim_deposit(&mut state, &proof, 2).expect("peg-in mints oBTC");
    assert_eq!(receipt.amount_sats, DEPOSIT_SATS);

    let view_after_deposit = product_view(&state).expect("product view");
    assert_eq!(view_after_deposit.supply, DEPOSIT_SATS);
    assert_eq!(
        ReserveAccounting::active_supply(&state, &view_after_deposit.canonical.id).unwrap(),
        DEPOSIT_SATS
    );

    // Fund quote side + give trader a slice of deposited oBTC for the swap.
    let authority = ace_defi::types::bridge_authority_id();
    ace_n_vm::token_runtime::mint_to_owner(
        &mut state,
        ousd_mint.as_bytes(),
        lp.as_bytes(),
        LP_OUSD,
        &authority,
    )
    .expect("mint oUSD to LP");
    ace_n_vm::token_runtime::transfer_between_owners(
        &mut state,
        view_after_deposit.mint.as_bytes(),
        &lp,
        &trader,
        TRADE_OBTC + 1_000,
    )
    .expect("seed trader oBTC from deposited balance");

    let mut swap = SwapEngine::new();
    swap.create_pool(&mut state, &view_after_deposit.mint, &ousd_mint)
        .expect("create oBTC/oUSD pool");
    swap.add_liquidity(
        &mut state,
        &view_after_deposit.mint,
        &ousd_mint,
        &lp,
        LP_OBTC,
        LP_OUSD,
    )
    .expect("seed AMM");

    let supply_before_swap = product_view(&state).unwrap().supply;
    let trader_before = owner_balances(&state, &trader).unwrap();
    let out = swap
        .swap(
            &mut state,
            &view_after_deposit.mint,
            &ousd_mint,
            &trader,
            TRADE_OBTC,
            1,
        )
        .expect("swap oBTC for oUSD");
    assert!(out > 0);

    let trader_after = owner_balances(&state, &trader).unwrap();
    assert_eq!(
        trader_after.account_sats,
        trader_before.account_sats - TRADE_OBTC
    );

    let view_after_swap = product_view(&state).unwrap();
    assert_eq!(
        view_after_swap.supply, supply_before_swap,
        "native AMM must not mint/burn oBTC"
    );
    assert_eq!(view_after_swap.supply, DEPOSIT_SATS);

    // EVM port path: Solidity ObtcSwapPair constructor takes this alias.
    let erc20 = ensure_erc20_alias(&mut state).unwrap();
    assert_eq!(erc20, view_after_swap.erc20_address);
    let alias_mint =
        ace_n_vm::token_runtime::mint_for_runtime_erc20_address(&state, &erc20).unwrap();
    assert_eq!(alias_mint, *view_after_swap.mint.as_bytes());

    let pools = ace_defi::list_pools(&state).unwrap();
    assert!(!pools.is_empty());
    assert!(pools[0].reserve_a > 0 && pools[0].reserve_b > 0);
    let quoted = ace_defi::quote(&state, &view_after_swap.mint, &ousd_mint, TRADE_OBTC).unwrap();
    assert!(quoted > 0);

    check_shared_liquidity_invariants(&state).expect("shared liquidity invariants");
    ReserveAccounting::check_invariant(&state, &view_after_swap.canonical.id)
        .expect("reserve invariant after DEX activity");
}

#[test]
fn evm_router_constructor_inputs_are_stable_runtime_aliases() {
    let (mut state, ousd_mint) = setup();
    let view = product_view(&state).unwrap();
    let obtc_alias = ensure_erc20_alias(&mut state).unwrap();
    let ousd_alias = ace_n_vm::token_runtime::runtime_erc20_address_for_mint(ousd_mint.as_bytes());
    ace_n_vm::token_runtime::register_runtime_erc20_mapping_for_existing_mint(
        &mut state,
        ousd_mint.as_bytes(),
    );
    assert_ne!(obtc_alias, ousd_alias);
    assert_eq!(
        ace_n_vm::token_runtime::mint_for_runtime_erc20_address(&state, &obtc_alias),
        Some(*view.mint.as_bytes())
    );
    assert_eq!(
        ace_n_vm::token_runtime::mint_for_runtime_erc20_address(&state, &ousd_alias),
        Some(*ousd_mint.as_bytes())
    );
    // Second ensure is idempotent — Solidity deployers can cache the address.
    assert_eq!(ensure_erc20_alias(&mut state).unwrap(), obtc_alias);
}
