use std::sync::Arc;

use ace_model::account::{Account, AccountId};
use ace_model::state_tree::StateTree;
use ace_n_vm::evm::engine::RevmEngine;
use ace_n_vm::evm::OP_EVM_CALL;
use ace_n_vm::omni_liquid::{
    OmniLiquidHost, OmniLiquidRequest, OMNI_LIQUID_PRECOMPILE, OP_QUOTE_EXACT_IN, OP_SWAP_EXACT_IN,
};
use ace_n_vm::vm::VmEngine;
use ace_runtime::crypto::TaggedSignature;
use ace_runtime::types::attestation::{Attestation, Domain};
use ace_runtime::types::transaction::Transaction;

const SENTINEL: AccountId = AccountId([0x77; 32]);
const SENTINEL_SLOT: [u8; 32] = [0x88; 32];
const TOKEN_IN: AccountId = AccountId([0x33; 32]);
const TOKEN_OUT: AccountId = AccountId([0x44; 32]);
const FORWARDER: AccountId = AccountId([0x55; 32]);
const FORWARDER_ADDRESS: [u8; 20] = [0x55; 20];
const FORWARDER_RUNTIME: &str = "608060405234801561000f575f5ffd5b505f6040518060800160405280605181526020016100b76051913990505f5f6101086001600160a01b03168360405161004891906100a0565b5f604051808303815f865af19150503d805f8114610081576040519150601f19603f3d011682016040523d82523d5f602084013e610086565b606091505b50915091508161009857805160208201fd5b805160208201f35b5f82518060208501845e5f92019182525091905056fe023333333333333333333333333333333333333333333333333333333333333333444444444444444444444444444444444444444444444444444444444444444400000000000000190000000000000031a2646970667358221220aac136ef23c12397103b8799b409b2b3cd1319a06942cbde57b0574149d8236064736f6c634300081c0033";

struct MockOmniLiquid;

impl OmniLiquidHost for MockOmniLiquid {
    fn quote(&self, _state: &StateTree, request: &OmniLiquidRequest) -> Result<u64, String> {
        request
            .amount_in
            .checked_mul(2)
            .ok_or_else(|| "quote overflow".into())
    }

    fn apply(
        &self,
        state: &mut StateTree,
        caller: &AccountId,
        request: &OmniLiquidRequest,
    ) -> Result<u64, String> {
        let amount_out = self.quote(state, request)?;
        if amount_out < request.min_amount_out {
            return Err("slippage".into());
        }
        let mut value = [0u8; 32];
        value[..8].copy_from_slice(&request.amount_in.to_le_bytes());
        value[8..].copy_from_slice(&caller.as_bytes()[8..]);
        state.set_storage(&SENTINEL, SENTINEL_SLOT, value);
        Ok(amount_out)
    }
}

fn sender() -> (AccountId, [u8; 20]) {
    (AccountId::from_bytes([0x11; 32]), [0x22; 20])
}

fn state() -> StateTree {
    let (sender_id, sender_address) = sender();
    let mut state = StateTree::new();
    state.insert(Account::with_evm_address(sender_id, sender_address));
    state.insert(Account::new(SENTINEL));
    state.insert(Account::with_evm_address(FORWARDER, FORWARDER_ADDRESS));
    state
        .set_code(&FORWARDER, hex::decode(FORWARDER_RUNTIME).unwrap())
        .unwrap();
    ace_n_vm::token_runtime::create_mint(&mut state, TOKEN_IN.as_bytes(), 8, &[0x99; 32]).unwrap();
    ace_n_vm::token_runtime::create_mint(&mut state, TOKEN_OUT.as_bytes(), 8, &[0x99; 32]).unwrap();
    state
}

fn request(operation: u8, minimum: u64) -> OmniLiquidRequest {
    OmniLiquidRequest {
        operation,
        token_in: TOKEN_IN,
        token_out: TOKEN_OUT,
        amount_in: 25,
        min_amount_out: minimum,
    }
}

fn transaction(request: OmniLiquidRequest) -> Transaction {
    let (sender_id, _) = sender();
    let (target, calldata) = if request.operation == OP_SWAP_EXACT_IN {
        (FORWARDER_ADDRESS, router_calldata(&request))
    } else {
        let mut target = [0u8; 20];
        target[18] = (OMNI_LIQUID_PRECOMPILE >> 8) as u8;
        target[19] = OMNI_LIQUID_PRECOMPILE as u8;
        (target, request.encode())
    };

    let mut payload = vec![OP_EVM_CALL];
    payload.extend_from_slice(&target);
    payload.extend_from_slice(&0u64.to_le_bytes());
    payload.extend_from_slice(&200_000u64.to_le_bytes());
    payload.extend_from_slice(&calldata);
    Transaction::new(
        payload,
        Attestation {
            obj_hash: [0u8; 32],
            idcom: sender_id.0,
            domain: Domain::new(1, 0),
            context_tag: [0u8; 16],
            credential: TaggedSignature::ed25519([0u8; 64]),
        },
    )
}

fn direct_precompile_transaction(request: OmniLiquidRequest) -> Transaction {
    let (sender_id, _) = sender();
    let mut target = [0u8; 20];
    target[18] = (OMNI_LIQUID_PRECOMPILE >> 8) as u8;
    target[19] = OMNI_LIQUID_PRECOMPILE as u8;
    let mut payload = vec![OP_EVM_CALL];
    payload.extend_from_slice(&target);
    payload.extend_from_slice(&0u64.to_le_bytes());
    payload.extend_from_slice(&200_000u64.to_le_bytes());
    payload.extend_from_slice(&request.encode());
    Transaction::new(
        payload,
        Attestation {
            obj_hash: [0u8; 32],
            idcom: sender_id.0,
            domain: Domain::new(1, 0),
            context_tag: [0u8; 16],
            credential: TaggedSignature::ed25519([0u8; 64]),
        },
    )
}

fn router_calldata(request: &OmniLiquidRequest) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + 7 * 32);
    out.extend_from_slice(&[0x02, 0x30, 0x35, 0x8b]);
    for address in [
        ace_n_vm::token_runtime::runtime_erc20_address_for_mint(request.token_in.as_bytes()),
        ace_n_vm::token_runtime::runtime_erc20_address_for_mint(request.token_out.as_bytes()),
        sender().1,
    ] {
        out.extend_from_slice(&[0u8; 12]);
        out.extend_from_slice(&address);
    }
    out.extend_from_slice(&[0u8; 32]); // deadlineBlock
    for value in [request.amount_in, request.min_amount_out] {
        out.extend_from_slice(&[0u8; 24]);
        out.extend_from_slice(&value.to_be_bytes());
    }
    out.extend_from_slice(&[0u8; 32]); // sqrtPriceLimitX96
    out
}

#[test]
fn quote_returns_amount_without_native_commit() {
    let mut state = state();
    let engine = RevmEngine::with_omni_liquid(Arc::new(MockOmniLiquid));
    let receipt = engine
        .execute(&mut state, &transaction(request(OP_QUOTE_EXACT_IN, 0)), 0)
        .unwrap();

    assert!(receipt.success, "{:?}", receipt.error);
    let output = receipt.return_data.unwrap();
    assert_eq!(u64::from_be_bytes(output[24..32].try_into().unwrap()), 50);
    assert_eq!(state.get_storage(&SENTINEL, &SENTINEL_SLOT), [0u8; 32]);
}

#[test]
fn swap_commits_native_state_after_evm_success() {
    let mut state = state();
    let engine = RevmEngine::with_omni_liquid(Arc::new(MockOmniLiquid));
    let receipt = engine
        .execute(&mut state, &transaction(request(OP_SWAP_EXACT_IN, 49)), 0)
        .unwrap();

    assert!(receipt.success, "{:?}", receipt.error);
    let value = state.get_storage(&SENTINEL, &SENTINEL_SLOT);
    assert_eq!(u64::from_le_bytes(value[..8].try_into().unwrap()), 25);
    assert_eq!(&value[8..], &sender().0.as_bytes()[8..]);
}

#[test]
fn slippage_failure_never_commits_native_state() {
    let mut state = state();
    let engine = RevmEngine::with_omni_liquid(Arc::new(MockOmniLiquid));
    let receipt = engine
        .execute(&mut state, &transaction(request(OP_SWAP_EXACT_IN, 51)), 0)
        .unwrap();

    assert!(!receipt.success);
    assert_eq!(state.get_storage(&SENTINEL, &SENTINEL_SLOT), [0u8; 32]);
}

#[test]
fn direct_swap_without_signed_router_calldata_is_rejected() {
    let mut state = state();
    let engine = RevmEngine::with_omni_liquid(Arc::new(MockOmniLiquid));
    let receipt = engine
        .execute(
            &mut state,
            &direct_precompile_transaction(request(OP_SWAP_EXACT_IN, 49)),
            0,
        )
        .unwrap();

    assert!(!receipt.success);
    assert_eq!(state.get_storage(&SENTINEL, &SENTINEL_SLOT), [0u8; 32]);
}

#[test]
fn direct_policy_update_without_admin_calldata_is_rejected() {
    let mut state = state();
    let engine = RevmEngine::with_omni_liquid(Arc::new(MockOmniLiquid));
    let (sender_id, _) = sender();
    let mut target = [0u8; 20];
    target[18] = (OMNI_LIQUID_PRECOMPILE >> 8) as u8;
    target[19] = OMNI_LIQUID_PRECOMPILE as u8;
    let mut payload = vec![OP_EVM_CALL];
    payload.extend_from_slice(&target);
    payload.extend_from_slice(&0u64.to_le_bytes());
    payload.extend_from_slice(&200_000u64.to_le_bytes());
    payload.extend_from_slice(&[0x13, 0x01]);
    let tx = Transaction::new(
        payload,
        Attestation {
            obj_hash: [0u8; 32],
            idcom: sender_id.0,
            domain: Domain::new(1, 0),
            context_tag: [0u8; 16],
            credential: TaggedSignature::ed25519([0u8; 64]),
        },
    );
    let receipt = engine.execute(&mut state, &tx, 0).unwrap();
    assert!(!receipt.success, "{:?}", receipt.error);
    assert_eq!(state.get_storage(&SENTINEL, &SENTINEL_SLOT), [0u8; 32]);
}

/// An envelope's inner EVM call to the router, run through the
/// sequenced entry without a credential, gives the same swap, return data, logs and balances as the identical
/// plaintext call, and leaves the account nonce unchanged whether the swap succeeds or fails on slippage.
#[test]
fn a_sequenced_swap_matches_the_identical_plaintext_swap() {
    let mut vm = ace_n_vm::dispatcher::NVm::new();
    vm.register(Box::new(RevmEngine::with_omni_liquid(Arc::new(MockOmniLiquid))));
    let (sender_id, _) = sender();
    let funded = || {
        let mut state = state();
        let account = state.get_mut(&sender_id).unwrap();
        account.auth_pubkey = ace_runtime::crypto::attestation::auth_public_key_from_seed(&[0x09; 32]);
        account.nonce = 7;
        state
    };
    for (minimum, succeeds) in [(49, true), (51, false)] {
        let tx = transaction(request(OP_SWAP_EXACT_IN, minimum));
        let mut plain = funded();
        let plain_receipt = vm
            .execute_transaction_pre_verified(&mut plain, &tx, 0, 0, true)
            .unwrap();
        let mut inner_tx = tx.clone();
        inner_tx.attestation.credential.bytes = Vec::new();
        let mut sequenced = funded();
        let receipt = vm.execute_sequenced_transaction(&mut sequenced, &inner_tx, 0).unwrap();

        assert_eq!(receipt.success, succeeds, "{:?}", receipt.error);
        assert_eq!(receipt.success, plain_receipt.success);
        assert_eq!(receipt.return_data, plain_receipt.return_data);
        assert_eq!(format!("{:?}", receipt.logs), format!("{:?}", plain_receipt.logs));
        assert_eq!(receipt.gas_used, plain_receipt.gas_used);
        assert_eq!(
            sequenced.get_storage(&SENTINEL, &SENTINEL_SLOT),
            plain.get_storage(&SENTINEL, &SENTINEL_SLOT)
        );
        for id in [sender_id, FORWARDER, SENTINEL] {
            assert_eq!(sequenced.get(&id).unwrap().balance, plain.get(&id).unwrap().balance);
        }
        assert_eq!(sequenced.get(&sender_id).unwrap().nonce, 7, "the sequenced call leaves the nonce");
        assert!(!receipt
            .state_changes
            .iter()
            .any(|change| matches!(change, ace_engine::StateChange::NonceIncrement { .. })));
    }
    let swapped = {
        let mut state = funded();
        let mut tx = transaction(request(OP_SWAP_EXACT_IN, 49));
        tx.attestation.credential.bytes = Vec::new();
        vm.execute_sequenced_transaction(&mut state, &tx, 0).unwrap();
        state.get_storage(&SENTINEL, &SENTINEL_SLOT)
    };
    assert_eq!(u64::from_le_bytes(swapped[..8].try_into().unwrap()), 25, "the swap took effect");
}
