//! End-to-end Bitcoin peg round trip through the real consensus functions.
//!
//! `scripts/btc-l2-regtest-smoke.sh` only proves that Bitcoin Core can produce
//! and cross-check a fixture; it never touches ACE. This test drives the
//! actual path a validator executes: header submission, permissionless SPV
//! deposit, oBTC mint, withdrawal request, deterministic batching, inclusion
//! proof finalization, and the supply invariant at every step.

use ace_defi::bitcoin::{
    bitcoin_withdrawal, build_withdrawal_batch, claim_deposit, deposit_intent_commitment,
    exit_accumulator, finalize_withdrawal_batch, live_vault_utxos, request_bitcoin_withdrawal,
    set_active_vault, set_batch_status, set_bridge_controls, vault_utxos, BitcoinBridgeControls,
    BitcoinLightClient, BitcoinLightClientConfig, BitcoinNetwork, BitcoinVaultDescriptor,
    BitcoinWithdrawalStatus, BtcDepositProof, BtcWithdrawalProof,
};
use ace_defi::{
    CanonicalAssetId, CanonicalAssetRegistry, ExternalAsset, ExternalChain, ReserveAccounting,
    RiskConfig, RiskTier,
};
use ace_model::account::AccountId;
use ace_model::state_tree::StateTree;
use bitcoin::absolute::LockTime;
use bitcoin::block::{Header, Version as BlockVersion};
use bitcoin::consensus::serialize;
use bitcoin::hash_types::TxMerkleNode;
use bitcoin::hashes::Hash as _;
use bitcoin::script::PushBytesBuf;
use bitcoin::transaction::Version;
use bitcoin::{Amount, ScriptBuf, Transaction, TxOut};

const DEPOSIT_SATS: u64 = 50_000;
const WITHDRAW_SATS: u64 = 40_000;
const FEE_BUDGET_SATS: u64 = 2_000;
const BATCH_FEE_SATS: u64 = 1_000;
const CONFIRMATION_DEPTH: u32 = 2;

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

    /// Mine one regtest block whose only transaction is `merkle_root`.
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

    /// Mine `count` filler blocks so earlier blocks bury past the depth.
    fn bury(&mut self, state: &mut StateTree, count: usize) {
        for index in 0..count {
            let header = self.mine([0xAA ^ index as u8; 32]);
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
        max_deposit_sats: 1_000_000,
        coordinator: AccountId::from_bytes([3; 32]),
        taproot_output_key: [5; 32],
        signer_threshold: 2,
        signer_count: 3,
        reclaim_csv_delta: 0,
        max_hatch_sweep_fee_sats: 0,
    }
}

fn setup() -> (StateTree, CanonicalAssetId) {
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
    let canonical =
        CanonicalAssetRegistry::register_canonical_asset(&mut state, "oBTC", 8, RiskTier::Tier1)
            .expect("canonical oBTC registers");
    CanonicalAssetRegistry::map_external_asset(
        &mut state,
        ExternalAsset::Native(ExternalChain::Bitcoin),
        canonical.id,
        8,
        RiskConfig::tier1_stablecoin(),
    )
    .expect("bitcoin maps to oBTC");
    set_bridge_controls(
        &mut state,
        &BitcoinBridgeControls {
            authority: AccountId::from_bytes([4; 32]),
            deposit_paused: false,
            withdraw_requests_paused: false,
            signing_paused: false,
            tvl_cap_sats: 1_000_000,
        },
    )
    .expect("controls are opened for the test");
    (state, canonical.id)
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
fn bitcoin_to_obtc_and_back_preserves_the_supply_invariant() {
    let (mut state, canonical_id) = setup();
    let user = AccountId::from_bytes([7; 32]);
    let mut chain = Chain::new();

    // ── peg-in ────────────────────────────────────────────────────────────
    let deposit_tx = deposit_transaction([8; 32], user);
    let deposit_header = chain.mine(deposit_tx.compute_txid().to_byte_array());
    BitcoinLightClient::submit_headers(
        &mut state,
        &[serialize(&deposit_header)],
        u64::from(deposit_header.time),
    )
    .expect("deposit header is valid");

    let proof = BtcDepositProof {
        network: BitcoinNetwork::Regtest,
        vault_version: 1,
        block_hash: deposit_header.block_hash().to_byte_array(),
        tx_index: 0,
        merkle_branch: vec![],
        raw_transaction: serialize(&deposit_tx),
        vout: 0,
        deposit_intent: [8; 32],
        recipient: user,
        refund_xonly: [0; 32],
        sweep_block_hash: [0; 32],
        sweep_tx_index: 0,
        sweep_merkle_branch: vec![],
        sweep_raw_transaction: vec![],
        sweep_vin: 0,
        coinbase_raw_transaction: serialize(&deposit_tx),
        coinbase_merkle_branch: vec![],
    };

    // Not yet buried: a permissionless claim must fail before the depth.
    assert!(claim_deposit(&mut state, &proof, 1).is_err());
    chain.bury(&mut state, CONFIRMATION_DEPTH as usize);

    let receipt = claim_deposit(&mut state, &proof, 4).expect("finalized deposit mints");
    assert_eq!(receipt.amount_sats, DEPOSIT_SATS);
    assert_eq!(
        ReserveAccounting::active_supply(&state, &canonical_id).unwrap(),
        DEPOSIT_SATS
    );
    assert_eq!(live_vault_utxos(&state).unwrap().len(), 1);
    // The same outpoint can never mint twice, no matter who submits it.
    assert!(claim_deposit(&mut state, &proof, 5).is_err());

    // ── peg-out request ───────────────────────────────────────────────────
    let destination = [vec![0x00, 0x14], vec![9; 20]].concat();
    let withdrawal = request_bitcoin_withdrawal(
        &mut state,
        &user,
        [21; 32],
        canonical_id,
        WITHDRAW_SATS,
        FEE_BUDGET_SATS,
        destination.clone(),
        6,
        0,
    )
    .expect("withdrawal is requested");
    assert_eq!(withdrawal.status, BitcoinWithdrawalStatus::Requested);

    // Requesting moves satoshis from circulating supply into a pending
    // liability; the same satoshi must never be counted in both.
    assert_eq!(
        ReserveAccounting::pending_withdrawal(&state, &canonical_id).unwrap(),
        WITHDRAW_SATS
    );
    ReserveAccounting::check_invariant(&state, &canonical_id).expect("invariant holds at request");
    let accumulator = exit_accumulator(&state);
    assert_eq!(accumulator.sequence, 1);
    assert_eq!(accumulator.pending_sats, WITHDRAW_SATS);

    // ── deterministic batching ────────────────────────────────────────────
    let batch =
        build_withdrawal_batch(&mut state, 1, &[0], BATCH_FEE_SATS, 7).expect("batch built");
    assert_eq!(batch.fee_sats, BATCH_FEE_SATS);
    // The only vault UTXO is now reserved, so nothing is selectable.
    assert!(build_withdrawal_batch(&mut state, 1, &[0], BATCH_FEE_SATS, 7).is_err());
    set_batch_status(&mut state, batch.txid, BitcoinWithdrawalStatus::Signing, 8).unwrap();
    set_batch_status(
        &mut state,
        batch.txid,
        BitcoinWithdrawalStatus::Broadcast,
        9,
    )
    .unwrap();

    // ── peg-out confirmation ──────────────────────────────────────────────
    let batch_tx: Transaction =
        bitcoin::consensus::deserialize(&batch.unsigned_transaction).expect("batch tx decodes");
    assert_eq!(batch_tx.compute_txid().to_byte_array(), batch.txid);
    let payout: u64 = batch_tx
        .output
        .iter()
        .filter(|out| out.script_pubkey.as_bytes() == destination.as_slice())
        .map(|out| out.value.to_sat())
        .sum();
    assert_eq!(payout, WITHDRAW_SATS - BATCH_FEE_SATS);

    let batch_header = chain.mine(batch.txid);
    BitcoinLightClient::submit_headers(
        &mut state,
        &[serialize(&batch_header)],
        u64::from(batch_header.time),
    )
    .expect("batch header is valid");

    let withdrawal_proof = BtcWithdrawalProof {
        network: BitcoinNetwork::Regtest,
        block_hash: batch_header.block_hash().to_byte_array(),
        tx_index: 0,
        merkle_branch: vec![],
        raw_transaction: batch.unsigned_transaction.clone(),
    };
    // Same rule as deposits: an unburied block proves nothing.
    assert!(finalize_withdrawal_batch(&mut state, batch.txid, &withdrawal_proof, 10).is_err());
    chain.bury(&mut state, CONFIRMATION_DEPTH as usize);
    finalize_withdrawal_batch(&mut state, batch.txid, &withdrawal_proof, 12)
        .expect("confirmed batch finalizes");

    // ── final accounting ──────────────────────────────────────────────────
    let settled = bitcoin_withdrawal(&state, 0).unwrap().unwrap();
    assert_eq!(settled.status, BitcoinWithdrawalStatus::Finalized);
    assert_eq!(
        ReserveAccounting::pending_withdrawal(&state, &canonical_id).unwrap(),
        0
    );
    assert_eq!(
        ReserveAccounting::active_supply(&state, &canonical_id).unwrap(),
        DEPOSIT_SATS - WITHDRAW_SATS
    );
    ReserveAccounting::check_invariant(&state, &canonical_id).expect("invariant holds at finality");
    let accumulator = exit_accumulator(&state);
    assert_eq!(accumulator.pending_sats, 0);
    assert_eq!(accumulator.finalized_sats, WITHDRAW_SATS);

    // The spent deposit leaves the live set; the change output replaces it.
    let live = live_vault_utxos(&state).unwrap();
    assert_eq!(live.len(), 1);
    assert_eq!(live[0].txid, batch.txid);
    assert_eq!(live[0].value_sats, DEPOSIT_SATS - WITHDRAW_SATS);
    // History is retained for reserve reconstruction.
    assert_eq!(vault_utxos(&state).unwrap().len(), 2);

    // Replaying a confirmed batch must not pay twice.
    assert!(finalize_withdrawal_batch(&mut state, batch.txid, &withdrawal_proof, 13).is_err());
}
