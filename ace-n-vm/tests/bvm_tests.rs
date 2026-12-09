//! Tests for BVM engine: transfers, script execution, and UTXO spending.

use ace_model::account::{Account, AccountId};
use ace_model::state_tree::StateTree;
use ace_n_vm::bvm::engine::BvmEngine;
use ace_n_vm::bvm::utxo::{Utxo, UtxoState};
use ace_n_vm::bvm::{MockBvmEngine, OP_BVM_SCRIPT_EXEC, OP_BVM_TRANSFER, OP_BVM_UTXO_SPEND};
use ace_n_vm::vm::{VmEngine, VmId, VmReceipt};
use ace_runtime::crypto::TaggedSignature;
use ace_runtime::types::attestation::{Attestation, Domain};
use ace_runtime::types::transaction::Transaction;
use sha2::{Digest, Sha256};

fn make_tx(sender_id: [u8; 32], payload: Vec<u8>) -> Transaction {
    make_tx_with_domain(sender_id, payload, Domain::new(1, 0))
}

fn make_tx_with_domain(sender_id: [u8; 32], payload: Vec<u8>, domain: Domain) -> Transaction {
    let mut hasher = Sha256::new();
    hasher.update(&payload);
    let result = hasher.finalize();
    let mut obj_hash = [0u8; 32];
    obj_hash.copy_from_slice(&result);

    Transaction::new(
        payload,
        Attestation {
            obj_hash,
            idcom: sender_id,
            domain,
            context_tag: [0u8; 16],
            credential: TaggedSignature::ed25519([0u8; 64]),
        },
    )
}

fn output_txid(receipt: &VmReceipt) -> [u8; 32] {
    let data = receipt
        .return_data
        .as_ref()
        .expect("BVM output txid should be present");
    let mut txid = [0u8; 32];
    txid.copy_from_slice(data);
    txid
}

fn bvm_transfer_payload(to: [u8; 32], nonce: u64, value: u64) -> Vec<u8> {
    let mut payload = vec![OP_BVM_TRANSFER];
    payload.extend_from_slice(&nonce.to_le_bytes());
    payload.extend_from_slice(&to);
    payload.extend_from_slice(&value.to_le_bytes());
    payload
}

fn bvm_script_payload(nonce: u64, script: &[u8]) -> Vec<u8> {
    let mut payload = vec![OP_BVM_SCRIPT_EXEC];
    payload.extend_from_slice(&nonce.to_le_bytes());
    payload.extend_from_slice(&(script.len() as u32).to_le_bytes());
    payload.extend_from_slice(script);
    payload
}

/// `[0x32][nonce:8 LE][num_inputs:1]`: the inputs and outputs follow.
fn bvm_utxo_spend_header(nonce: u64, num_inputs: u8) -> Vec<u8> {
    let mut payload = vec![OP_BVM_UTXO_SPEND];
    payload.extend_from_slice(&nonce.to_le_bytes());
    payload.push(num_inputs);
    payload
}

// ---------------------------------------------------------------------------
// MockBvmEngine tests
// ---------------------------------------------------------------------------

#[test]
fn mock_bvm_engine_id_and_name() {
    let engine = MockBvmEngine;
    assert_eq!(engine.vm_id(), VmId::Bvm);
    assert_eq!(engine.name(), "Mock BVM (Bitcoin Script)");
}

#[test]
fn mock_bvm_transfer_succeeds() {
    let mut state = StateTree::new();
    let alice = AccountId::from_bytes([1u8; 32]);
    state.insert(Account::new(alice));

    let engine = MockBvmEngine;
    let tx = make_tx(alice.0, vec![OP_BVM_TRANSFER, 0xAA]);
    let receipt = engine.execute(&mut state, &tx, 0).unwrap();
    assert!(receipt.success);
    assert!(receipt.simulated);
    assert_eq!(receipt.vm_id, VmId::Bvm);
}

#[test]
fn mock_bvm_unsupported_opcode() {
    let mut state = StateTree::new();
    let alice = AccountId::from_bytes([1u8; 32]);
    state.insert(Account::new(alice));

    let engine = MockBvmEngine;
    let tx = make_tx(alice.0, vec![0x3F]);
    let err = engine.execute(&mut state, &tx, 0).unwrap_err();
    assert!(err.to_string().contains("unsupported BVM opcode"));
}

// ---------------------------------------------------------------------------
// Real BvmEngine — transfer tests
// ---------------------------------------------------------------------------

#[test]
fn bvm_transfer_basic() {
    let mut state = StateTree::new();
    let alice_bytes = [1u8; 32];
    let bob_bytes = [2u8; 32];
    let alice = AccountId::from_bytes(alice_bytes);
    let bob = AccountId::from_bytes(bob_bytes);

    let mut alice_acct = Account::new(alice);
    alice_acct.balance = 1000;
    state.insert(alice_acct);

    let engine = BvmEngine;
    let value: u64 = 250;
    let tx = make_tx(alice_bytes, bvm_transfer_payload(bob_bytes, 0, value));
    let receipt = engine.execute(&mut state, &tx, 0).unwrap();
    assert!(receipt.success);
    assert!(!receipt.simulated);

    // Check balances
    assert_eq!(state.get(&alice).unwrap().balance, 750);
    assert_eq!(state.get(&bob).unwrap().balance, 250);
    // Sender nonce incremented
    assert_eq!(state.get(&alice).unwrap().nonce, 1);
}

#[test]
fn bvm_transfer_insufficient_balance() {
    let mut state = StateTree::new();
    let alice_bytes = [1u8; 32];
    let bob_bytes = [2u8; 32];
    let alice = AccountId::from_bytes(alice_bytes);

    let mut alice_acct = Account::new(alice);
    alice_acct.balance = 100;
    state.insert(alice_acct);

    let engine = BvmEngine;
    let value: u64 = 500;
    let tx = make_tx(alice_bytes, bvm_transfer_payload(bob_bytes, 0, value));
    let err = engine.execute(&mut state, &tx, 0).unwrap_err();
    assert!(err.to_string().contains("insufficient balance"));
}

#[test]
fn bvm_transfer_zero_value() {
    let mut state = StateTree::new();
    let alice_bytes = [1u8; 32];
    let bob_bytes = [2u8; 32];
    let alice = AccountId::from_bytes(alice_bytes);

    let mut alice_acct = Account::new(alice);
    alice_acct.balance = 1000;
    state.insert(alice_acct);

    let engine = BvmEngine;
    let value: u64 = 0;
    let tx = make_tx(alice_bytes, bvm_transfer_payload(bob_bytes, 0, value));
    let err = engine.execute(&mut state, &tx, 0).unwrap_err();
    assert!(err.to_string().contains("non-zero"));
}

#[test]
fn bvm_transfer_payload_too_short() {
    let mut state = StateTree::new();
    let alice_bytes = [1u8; 32];
    let alice = AccountId::from_bytes(alice_bytes);
    state.insert(Account::new(alice));

    let engine = BvmEngine;
    let tx = make_tx(alice_bytes, vec![OP_BVM_TRANSFER; 10]);
    let err = engine.execute(&mut state, &tx, 0).unwrap_err();
    assert!(err.to_string().contains("too short"));
}

// ---------------------------------------------------------------------------
// Real BvmEngine — script_exec tests
// ---------------------------------------------------------------------------

#[test]
fn bvm_script_exec_op_true() {
    let mut state = StateTree::new();
    let alice_bytes = [1u8; 32];
    let alice = AccountId::from_bytes(alice_bytes);

    let mut alice_acct = Account::new(alice);
    alice_acct.balance = 100;
    state.insert(alice_acct);

    let engine = BvmEngine;
    // Script: OP_1 (0x51) — pushes true onto stack
    let script = vec![0x51];
    let tx = make_tx(alice_bytes, bvm_script_payload(0, &script));
    let receipt = engine.execute(&mut state, &tx, 0).unwrap();
    assert!(receipt.success);
    // Nonce should be incremented
    assert_eq!(state.get(&alice).unwrap().nonce, 1);
}

#[test]
fn bvm_script_exec_op_false() {
    let mut state = StateTree::new();
    let alice_bytes = [1u8; 32];
    let alice = AccountId::from_bytes(alice_bytes);

    let mut alice_acct = Account::new(alice);
    alice_acct.balance = 100;
    state.insert(alice_acct);

    let engine = BvmEngine;
    // Script: OP_0 (0x00) — pushes false/empty onto stack
    let script = vec![0x00];
    let tx = make_tx(alice_bytes, bvm_script_payload(0, &script));
    let err = engine.execute(&mut state, &tx, 0).unwrap_err();
    assert!(err.to_string().contains("false"));
}

#[test]
fn bvm_script_exec_arithmetic() {
    let mut state = StateTree::new();
    let alice_bytes = [1u8; 32];
    let alice = AccountId::from_bytes(alice_bytes);
    state.insert(Account::new(alice));

    let engine = BvmEngine;
    // Script: OP_2 OP_3 OP_ADD OP_5 OP_EQUAL → true
    let script = vec![0x52, 0x53, 0x93, 0x55, 0x87];
    let tx = make_tx(alice_bytes, bvm_script_payload(0, &script));
    let receipt = engine.execute(&mut state, &tx, 0).unwrap();
    assert!(receipt.success);
}

// ---------------------------------------------------------------------------
// Real BvmEngine — unsupported opcode
// ---------------------------------------------------------------------------

#[test]
fn bvm_unsupported_opcode() {
    let mut state = StateTree::new();
    let alice_bytes = [1u8; 32];
    let alice = AccountId::from_bytes(alice_bytes);
    state.insert(Account::new(alice));

    let engine = BvmEngine;
    let tx = make_tx(alice_bytes, vec![0x3F]);
    let err = engine.execute(&mut state, &tx, 0).unwrap_err();
    assert!(err.to_string().contains("unsupported BVM opcode"));
}

// ---------------------------------------------------------------------------
// Real BvmEngine — UTXO transfer and spend round-trip
// ---------------------------------------------------------------------------

#[test]
fn bvm_transfer_creates_utxo_then_visible_in_storage() {
    let mut state = StateTree::new();
    let alice_bytes = [1u8; 32];
    let bob_bytes = [2u8; 32];
    let alice = AccountId::from_bytes(alice_bytes);
    let bob = AccountId::from_bytes(bob_bytes);

    let mut alice_acct = Account::new(alice);
    alice_acct.balance = 500;
    state.insert(alice_acct);

    let engine = BvmEngine;
    let value: u64 = 200;
    let tx = make_tx(alice_bytes, bvm_transfer_payload(bob_bytes, 0, value));
    let receipt = engine.execute(&mut state, &tx, 0).unwrap();
    assert!(receipt.success);

    // Bob now has balance and a UTXO stored in his account storage
    assert_eq!(state.get(&bob).unwrap().balance, 200);
    assert_eq!(state.get(&alice).unwrap().balance, 300);
    assert_eq!(UtxoState::utxo_count(&state, &bob), 1);
    assert!(UtxoState::is_unspent(
        &state,
        &bob,
        &output_txid(&receipt),
        0
    ));
}

/// A plain transfer locked its output to HASH160 of the recipient's account id used as a public
/// key, so the recipient could not spend it. The output now carries the recipient's BVM account lock,
/// which the recipient spends with its own ACE signature.
#[test]
fn bvm_transfer_output_is_spendable_by_the_recipient_account() {
    use ace_n_vm::raw_btc::bvm_account_lock;
    let mut state = StateTree::new();
    let alice = AccountId::from_bytes([1u8; 32]);
    let bob = AccountId::from_bytes([2u8; 32]);
    let carol = AccountId::from_bytes([3u8; 32]);
    state.insert(Account::with_balance(alice, 1000));

    let receipt = BvmEngine
        .execute(&mut state, &make_tx(alice.0, bvm_transfer_payload(bob.0, 0, 600)), 0)
        .unwrap();
    let txid = output_txid(&receipt);
    let output = UtxoState::get_utxo(&state, &bob, &txid, 0).unwrap();
    assert_eq!(output.script_pubkey, bvm_account_lock(&bob));

    let lock = bvm_account_lock(&carol);
    let mut spend = bvm_utxo_spend_header(0, 1);
    spend.extend(txid);
    spend.extend(0u32.to_le_bytes());
    spend.extend(0u32.to_le_bytes()); // empty scriptSig
    spend.push(1);
    spend.extend(carol.0);
    spend.extend(600u64.to_le_bytes());
    spend.extend((lock.len() as u32).to_le_bytes());
    spend.extend(&lock);
    // Another account cannot spend Bob's output.
    assert!(BvmEngine.execute(&mut state, &make_tx(carol.0, spend.clone()), 0).is_err());
    BvmEngine.execute(&mut state, &make_tx(bob.0, spend), 0).unwrap();

    assert!(!UtxoState::is_unspent(&state, &bob, &txid, 0));
    assert_eq!(state.get(&bob).unwrap().balance, 0);
    assert_eq!(state.get(&carol).unwrap().balance, 600);
}

#[test]
fn bvm_multiple_transfers() {
    let mut state = StateTree::new();
    let alice_bytes = [1u8; 32];
    let bob_bytes = [2u8; 32];
    let alice = AccountId::from_bytes(alice_bytes);
    let bob = AccountId::from_bytes(bob_bytes);

    let mut alice_acct = Account::new(alice);
    alice_acct.balance = 1000;
    state.insert(alice_acct);

    let engine = BvmEngine;

    // Transfer 1: 300 to bob
    let payload1 = bvm_transfer_payload(bob_bytes, 0, 300);
    let tx1 = make_tx(alice_bytes, payload1);
    let receipt1 = engine.execute(&mut state, &tx1, 0).unwrap();

    // Transfer 2: 200 to bob
    let payload2 = bvm_transfer_payload(bob_bytes, 1, 200);
    let tx2 = make_tx(alice_bytes, payload2);
    let receipt2 = engine.execute(&mut state, &tx2, 0).unwrap();

    assert_eq!(state.get(&alice).unwrap().balance, 500);
    assert_eq!(state.get(&bob).unwrap().balance, 500);
    assert_eq!(state.get(&alice).unwrap().nonce, 2);
    assert_eq!(UtxoState::utxo_count(&state, &bob), 2);
    assert!(UtxoState::is_unspent(
        &state,
        &bob,
        &output_txid(&receipt1),
        0,
    ));
    assert!(UtxoState::is_unspent(
        &state,
        &bob,
        &output_txid(&receipt2),
        0,
    ));
}

/// A transfer to an archived recipient inserted a blank account over its stub, discarding the
/// archived state. The transfer must be refused and the stub kept.
#[test]
fn bvm_transfer_to_an_archived_recipient_keeps_the_stub() {
    let mut state = StateTree::new();
    let alice_bytes = [1u8; 32];
    let bob_bytes = [2u8; 32];
    let alice = AccountId::from_bytes(alice_bytes);
    let bob = AccountId::from_bytes(bob_bytes);

    let mut alice_acct = Account::new(alice);
    alice_acct.balance = 1000;
    state.insert(alice_acct);
    state.insert(Account::new(bob));
    state.expire_account(&bob, 5).expect("archive recipient");

    let engine = BvmEngine;
    let tx = make_tx(alice_bytes, bvm_transfer_payload(bob_bytes, 0, 200));
    let err = engine.execute(&mut state, &tx, 0).unwrap_err();

    assert!(err.to_string().contains("archived"));
    assert!(state.is_stubbed(&bob), "archived stub must survive");
    assert!(!state.contains(&bob));
}

#[test]
fn bvm_replayed_transfer_nonce_is_rejected() {
    let mut state = StateTree::new();
    let alice_bytes = [1u8; 32];
    let bob_bytes = [2u8; 32];
    let alice = AccountId::from_bytes(alice_bytes);
    let bob = AccountId::from_bytes(bob_bytes);

    let mut alice_acct = Account::new(alice);
    alice_acct.balance = 1000;
    state.insert(alice_acct);

    let engine = BvmEngine;
    let payload = bvm_transfer_payload(bob_bytes, 0, 200);

    let tx1 = make_tx(alice_bytes, payload.clone());
    let tx2 = make_tx(alice_bytes, payload);

    let receipt1 = engine.execute(&mut state, &tx1, 0).unwrap();
    let err = engine.execute(&mut state, &tx2, 0).unwrap_err();

    assert_eq!(tx1.tx_hash(), tx2.tx_hash());
    assert!(err.to_string().contains("invalid nonce"));
    assert_eq!(state.get(&bob).unwrap().balance, 200);
    assert_eq!(UtxoState::utxo_count(&state, &bob), 1);
    assert!(UtxoState::is_unspent(
        &state,
        &bob,
        &output_txid(&receipt1),
        0
    ));
}

#[test]
fn bvm_utxo_spend_uses_stored_script_pubkey() {
    let mut state = StateTree::new();
    let alice_bytes = [1u8; 32];
    let alice = AccountId::from_bytes(alice_bytes);
    state.insert(Account::new(alice));

    let funding_utxo = Utxo {
        txid: [0xAA; 32],
        vout: 0,
        value: 600,
        script_pubkey: vec![0x51], // OP_1
        asset: None,
    };
    UtxoState::add_utxo(&mut state, &alice, &funding_utxo, true).expect("seed utxo");

    let engine = BvmEngine;
    let mut payload = bvm_utxo_spend_header(0, 1);
    payload.extend_from_slice(&funding_utxo.txid);
    payload.extend_from_slice(&funding_utxo.vout.to_le_bytes());
    payload.extend_from_slice(&0u32.to_le_bytes()); // empty scriptSig
    payload.push(1); // one output
    payload.extend_from_slice(&alice_bytes);
    payload.extend_from_slice(&600u64.to_le_bytes());
    payload.extend_from_slice(&1u32.to_le_bytes());
    payload.push(0x51); // OP_1

    let tx = make_tx(alice_bytes, payload);
    let receipt = engine.execute(&mut state, &tx, 0).unwrap();

    assert!(receipt.success);
    assert_eq!(state.get(&alice).unwrap().nonce, 1);
    assert_eq!(state.get(&alice).unwrap().balance, 600);
    assert_eq!(UtxoState::utxo_count(&state, &alice), 1);
    assert!(!UtxoState::is_unspent(
        &state,
        &alice,
        &funding_utxo.txid,
        funding_utxo.vout,
    ));
    assert!(UtxoState::is_unspent(
        &state,
        &alice,
        &output_txid(&receipt),
        0,
    ));
}

#[test]
fn represented_transfer_requires_a_verified_output_before_debit() {
    use ace_n_vm::raw_btc::{bvm_account_lock, BvmScriptDescriptor};
    let owner = AccountId([12; 32]);
    let mut state = StateTree::new();
    state.insert(Account::new(owner));
    let input = Utxo { txid: [4; 32], vout: 0, value: 1000, script_pubkey: bvm_account_lock(&owner), asset: Some([5; 32]) };
    UtxoState::add_utxo(&mut state, &owner, &input, true).unwrap();
    let pk = bitcoin::PublicKey::from_slice(&hex::decode(
        "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
    ).unwrap()).unwrap();
    let witness = bitcoin::script::Builder::new().push_int(1).push_key(&pk).push_int(1)
        .push_opcode(bitcoin::opcodes::all::OP_CHECKMULTISIG).into_script();
    let script = witness.to_p2wsh();
    let mut spend = bvm_utxo_spend_header(0, 1);
    spend.extend(input.txid);
    spend.extend(0u32.to_le_bytes());
    spend.extend(0u32.to_le_bytes());
    spend.push(1);
    spend.extend(owner.0);
    spend.extend(input.value.to_le_bytes());
    spend.extend((script.len() as u32).to_le_bytes());
    spend.extend(script.as_bytes());
    let root = state.compute_root();
    assert!(BvmEngine.execute(&mut state, &make_tx(owner.0, spend.clone()), 0).is_err());
    assert_eq!(state.compute_root(), root);
    let descriptor = BvmScriptDescriptor { script: script.as_bytes(), redeem: &[], witness: witness.as_bytes() };
    let mut invalid = descriptor.payload(0).unwrap();
    invalid.pop();
    assert!(BvmEngine.execute(&mut state, &make_tx(owner.0, invalid), 0).is_err());
    assert_eq!(state.compute_root(), root);
    BvmEngine.execute(&mut state, &make_tx(owner.0, descriptor.payload(0).unwrap()), 0).unwrap();
    spend[1..9].copy_from_slice(&1u64.to_le_bytes()); // the registration consumed nonce 0
    let receipt = BvmEngine.execute(&mut state, &make_tx(owner.0, spend), 0).unwrap();
    let stored = UtxoState::get_utxo(&state, &owner, &output_txid(&receipt), 0).unwrap();
    assert_eq!((stored.script_pubkey, stored.asset, stored.value), (script.to_bytes(), input.asset, input.value));
}

#[test]
fn represented_outputs_enforce_their_lock_on_native_transfer() {
    use ace_n_vm::raw_btc::bvm_account_lock;
    let owner = AccountId([7; 32]);
    let recipient = AccountId([8; 32]);
    let locks = [
        (bvm_account_lock(&owner), true),
        (vec![0x51], true), // historical unconditional lock in the owner's bucket
        (bitcoin::ScriptBuf::new_p2wpkh(&bitcoin::hashes::Hash::from_byte_array([9; 20])).into_bytes(), false),
        (bitcoin::ScriptBuf::new_p2wsh(&bitcoin::hashes::Hash::from_byte_array([8; 32])).into_bytes(), false),
        (bitcoin::ScriptBuf::new_p2sh(&bitcoin::hashes::Hash::from_byte_array([7; 20])).into_bytes(), false),
    ];
    for (lock, account_authorized) in locks {
        let mut state = StateTree::new();
        state.insert(Account::new(owner));
        let input = Utxo { txid: [42; 32], vout: 0, value: 900, script_pubkey: lock, asset: Some([3; 32]) };
        UtxoState::add_utxo(&mut state, &owner, &input, true).unwrap();
        let old_root = state.compute_root();
        let output = bvm_account_lock(&recipient);
        let mut payload = bvm_utxo_spend_header(0, 1);
        payload.extend(input.txid);
        payload.extend(0u32.to_le_bytes());
        payload.extend(0u32.to_le_bytes());
        payload.push(1);
        payload.extend(recipient.0);
        payload.extend(input.value.to_le_bytes());
        payload.extend((output.len() as u32).to_le_bytes());
        payload.extend(&output);
        let result = BvmEngine.execute(&mut state, &make_tx(owner.0, payload), 0);
        if account_authorized {
            let moved = UtxoState::get_utxo(&state, &recipient, &output_txid(&result.unwrap()), 0).unwrap();
            assert_eq!((moved.value, moved.asset, moved.script_pubkey), (input.value, input.asset, output));
        } else {
            assert!(result.is_err());
            assert_eq!(state.compute_root(), old_root);
        }
    }
}

#[test]
fn bvm_utxo_spend_rolls_back_on_failure() {
    let mut state = StateTree::new();
    let alice_bytes = [1u8; 32];
    let bob_bytes = [2u8; 32];
    let alice = AccountId::from_bytes(alice_bytes);
    let bob = AccountId::from_bytes(bob_bytes);
    state.insert(Account::new(alice));

    let funding_utxo = Utxo {
        txid: [0xBB; 32],
        vout: 0,
        value: 600,
        script_pubkey: vec![0x51], // OP_1
        asset: None,
    };
    UtxoState::add_utxo(&mut state, &alice, &funding_utxo, true).expect("seed utxo");
    let root_before = state.compute_root();

    let engine = BvmEngine;
    let mut payload = bvm_utxo_spend_header(0, 1);
    payload.extend_from_slice(&funding_utxo.txid);
    payload.extend_from_slice(&funding_utxo.vout.to_le_bytes());
    payload.extend_from_slice(&0u32.to_le_bytes()); // empty scriptSig
    payload.push(1); // one output
    payload.extend_from_slice(&bob_bytes);
    payload.extend_from_slice(&700u64.to_le_bytes()); // exceeds input value but stays above dust
    payload.extend_from_slice(&1u32.to_le_bytes());
    payload.push(0x51); // OP_1

    let tx = make_tx(alice_bytes, payload);
    let err = engine.execute(&mut state, &tx, 0).unwrap_err();

    assert!(err.to_string().contains("insufficient input value"));
    assert_eq!(state.compute_root(), root_before);
    assert_eq!(state.get(&alice).unwrap().balance, 600);
    assert_eq!(state.get(&alice).unwrap().nonce, 0);
    assert_eq!(UtxoState::utxo_count(&state, &alice), 1);
    assert!(UtxoState::is_unspent(
        &state,
        &alice,
        &funding_utxo.txid,
        funding_utxo.vout,
    ));
    assert!(state.get(&bob).is_none());
}

/// The native spend paths have no signature digest a signer can commit to before signing (the
/// transaction hash covers the unlocking signature), so under the 2026-11-20 rules they refuse the
/// CHECKSIG family outright, executed branch or not. The testnet applies the rules from genesis.
#[test]
fn native_bvm_spends_reject_signature_opcodes() {
    let testnet = Domain::new(122_766, 0);
    for op in [0xac, 0xad, 0xae, 0xaf] {
        // OP_0 OP_IF <op> OP_ENDIF OP_1: the signature opcode sits in a branch that is not taken.
        let script = vec![0x00, 0x63, op, 0x68, 0x51];

        // 0x31 script execution.
        let alice = AccountId::from_bytes([1u8; 32]);
        let run_script = |domain: Domain| {
            let mut state = StateTree::new();
            state.insert(Account::new(alice));
            let tx = make_tx_with_domain(alice.0, bvm_script_payload(0, &script), domain);
            BvmEngine.execute(&mut state, &tx, 0).map(|_| ())
        };
        let err = run_script(Domain::new(1, 0)).unwrap_err();
        assert!(err.to_string().contains("signature opcode"), "{err}");
        assert!(run_script(testnet).is_err());

        // 0x32 UTXO spend of an output locked by that script.
        let spend_output = |domain: Domain| {
            let mut state = StateTree::new();
            state.insert(Account::new(alice));
            let input = Utxo { txid: [0xAB; 32], vout: 0, value: 600, script_pubkey: script.clone(), asset: None };
            UtxoState::add_utxo(&mut state, &alice, &input, true).unwrap();
            let mut payload = bvm_utxo_spend_header(0, 1);
            payload.extend_from_slice(&input.txid);
            payload.extend_from_slice(&0u32.to_le_bytes());
            payload.extend_from_slice(&0u32.to_le_bytes()); // empty scriptSig
            payload.push(1);
            payload.extend_from_slice(&alice.0);
            payload.extend_from_slice(&600u64.to_le_bytes());
            payload.extend_from_slice(&1u32.to_le_bytes());
            payload.push(0x51);
            BvmEngine.execute(&mut state, &make_tx_with_domain(alice.0, payload, domain), 0).map(|_| ())
        };
        let err = spend_output(Domain::new(1, 0)).unwrap_err();
        assert!(err.to_string().contains("signature opcode"), "{err}");
        assert!(spend_output(testnet).is_err());
    }
}

/// Each owner's per-asset counter equals the value of its live outputs after transfers and
/// spends, so balance queries read one slot instead of scanning the owner's output history.
#[test]
fn bvm_asset_balance_counter_tracks_live_outputs() {
    use ace_n_vm::raw_btc::bvm_account_lock;
    let mut state = StateTree::new();
    let alice = AccountId::from_bytes([1u8; 32]);
    let bob = AccountId::from_bytes([2u8; 32]);
    let carol = AccountId::from_bytes([3u8; 32]);
    state.insert(Account::with_balance(alice, 10_000));
    let live_total = |state: &StateTree, owner: &AccountId, asset: Option<[u8; 32]>| -> u64 {
        UtxoState::list_utxos(state, owner).iter().filter(|u| u.asset == asset).map(|u| u.value).sum()
    };

    let first = BvmEngine.execute(&mut state, &make_tx(alice.0, bvm_transfer_payload(bob.0, 0, 2_000)), 0).unwrap();
    BvmEngine.execute(&mut state, &make_tx(alice.0, bvm_transfer_payload(bob.0, 1, 700)), 0).unwrap();
    assert_eq!(UtxoState::asset_balance(&state, &bob, None), 2_700);

    // Bob spends the first output: 600 to Carol, the remaining 1,400 back to himself.
    let mut spend = bvm_utxo_spend_header(0, 1);
    spend.extend(output_txid(&first));
    spend.extend(0u32.to_le_bytes());
    spend.extend(0u32.to_le_bytes());
    spend.push(2);
    for (to, value) in [(carol, 600u64), (bob, 1_400)] {
        let lock = bvm_account_lock(&to);
        spend.extend(to.0);
        spend.extend(value.to_le_bytes());
        spend.extend((lock.len() as u32).to_le_bytes());
        spend.extend(&lock);
    }
    BvmEngine.execute(&mut state, &make_tx(bob.0, spend), 0).unwrap();

    // A represented asset has its own counter, independent of native outputs.
    let asset = [9u8; 32];
    let represented = Utxo { txid: [0xCD; 32], vout: 0, value: 5_000, script_pubkey: vec![0x51], asset: Some(asset) };
    UtxoState::add_utxo(&mut state, &bob, &represented, true).unwrap();
    assert_eq!(UtxoState::asset_balance(&state, &bob, Some(asset)), 5_000);
    UtxoState::spend_utxo(&mut state, &bob, &represented.txid, 0, true).unwrap();

    for owner in [alice, bob, carol] {
        for asset in [None, Some(asset)] {
            assert_eq!(UtxoState::asset_balance(&state, &owner, asset), live_total(&state, &owner, asset));
        }
    }
    assert_eq!(UtxoState::asset_balance(&state, &bob, None), 2_100);
    assert_eq!(UtxoState::asset_balance(&state, &carol, None), 600);
    assert_eq!(UtxoState::asset_balance(&state, &bob, Some(asset)), 0);
}

/// A native UTXO spend signs the account nonce it consumes. A spend
/// whose nonce is not the account's current nonce is rejected and leaves the state unchanged.
#[test]
fn bvm_utxo_spend_checks_the_signed_nonce() {
    let mut state = StateTree::new();
    let alice_bytes = [1u8; 32];
    let alice = AccountId::from_bytes(alice_bytes);
    state.insert(Account::new(alice));
    for txid in [[0xA1; 32], [0xA2; 32]] {
        let utxo = Utxo { txid, vout: 0, value: 600, script_pubkey: vec![0x51], asset: None };
        UtxoState::add_utxo(&mut state, &alice, &utxo, true).expect("seed utxo");
    }
    let spend = |nonce: u64, txid: [u8; 32]| {
        let mut payload = bvm_utxo_spend_header(nonce, 1);
        payload.extend_from_slice(&txid);
        payload.extend_from_slice(&0u32.to_le_bytes());
        payload.extend_from_slice(&0u32.to_le_bytes()); // empty scriptSig
        payload.push(1);
        payload.extend_from_slice(&alice_bytes);
        payload.extend_from_slice(&600u64.to_le_bytes());
        payload.extend_from_slice(&1u32.to_le_bytes());
        payload.push(0x51); // OP_1
        make_tx(alice_bytes, payload)
    };

    BvmEngine.execute(&mut state, &spend(0, [0xA1; 32]), 0).unwrap();
    assert_eq!(state.get(&alice).unwrap().nonce, 1);
    let root = state.compute_root();
    let err = BvmEngine.execute(&mut state, &spend(0, [0xA2; 32]), 0).unwrap_err();
    assert!(err.to_string().contains("invalid nonce"), "{err}");
    assert_eq!(state.compute_root(), root);
    BvmEngine.execute(&mut state, &spend(1, [0xA2; 32]), 0).unwrap();
    assert_eq!(state.get(&alice).unwrap().nonce, 2);
}
