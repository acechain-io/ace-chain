use ace_engine::executor::{TransactionOp, OP_APPROVE_VALIDATOR};
use ace_mempool::error::MempoolError;
use ace_mempool::validator::TransactionValidator;
use ace_model::account::AccountId;
use ace_runtime::crypto::TaggedSignature;
use ace_runtime::types::attestation::{Attestation, Domain};
use ace_runtime::types::transaction::{RawChainKind, Transaction};
use sha2::{Digest, Sha256};

fn make_tx_with_hash_and_chain(payload: &[u8], obj_hash: [u8; 32], chain_id: u32) -> Transaction {
    Transaction::new(
        payload.to_vec(),
        Attestation {
            obj_hash,
            idcom: [1u8; 32],
            domain: Domain::new(chain_id, 0),
            context_tag: [0u8; 16],
            credential: TaggedSignature::ed25519([0u8; 64]),
        },
    )
}

fn make_tx_with_hash(payload: &[u8], obj_hash: [u8; 32]) -> Transaction {
    make_tx_with_hash_and_chain(payload, obj_hash, 1)
}

fn correct_hash(payload: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(payload);
    let result = hasher.finalize();
    let mut h = [0u8; 32];
    h.copy_from_slice(&result);
    h
}

#[test]
fn valid_transaction_accepted() {
    let payload = b"valid payload";
    let tx = make_tx_with_hash(payload, correct_hash(payload));
    assert!(TransactionValidator::validate(&tx, 1, 0).is_ok());
}

#[test]
fn empty_payload_rejected() {
    let tx = make_tx_with_hash(&[], [0u8; 32]);
    let result = TransactionValidator::validate(&tx, 1, 0);
    assert!(matches!(result, Err(MempoolError::EmptyPayload)));
}

#[test]
fn payload_binding_mismatch_rejected() {
    let tx = make_tx_with_hash(b"payload", [0xFFu8; 32]); // Wrong hash
    let result = TransactionValidator::validate(&tx, 1, 0);
    assert!(matches!(result, Err(MempoolError::PayloadBindingMismatch)));
}

#[test]
fn wrong_chain_id_rejected() {
    let payload = b"valid payload";
    let tx = make_tx_with_hash_and_chain(payload, correct_hash(payload), 999);
    let result = TransactionValidator::validate(&tx, 1, 0);
    assert!(matches!(
        result,
        Err(MempoolError::InvalidChainId {
            expected: 1,
            got: 999
        })
    ));
}

#[test]
fn chain_id_zero_skips_check() {
    let payload = b"valid payload";
    let tx = make_tx_with_hash_and_chain(payload, correct_hash(payload), 999);
    // chain_id=0 means skip the check
    assert!(TransactionValidator::validate(&tx, 0, 0).is_ok());
}

#[test]
fn payload_too_large_rejected() {
    let payload = vec![0xABu8; 1024]; // 1 KB payload
    let tx = make_tx_with_hash(&payload, correct_hash(&payload));
    // max_tx_bytes = 100 → rejected
    let result = TransactionValidator::validate(&tx, 1, 100);
    assert!(matches!(
        result,
        Err(MempoolError::PayloadTooLarge { size, max: 100 }) if size == tx.wire_size()
    ));
}

#[test]
fn payload_within_limit_accepted() {
    let payload = b"small payload";
    let tx = make_tx_with_hash(payload, correct_hash(payload));
    // max_tx_bytes = 1000 → accepted
    assert!(TransactionValidator::validate(&tx, 1, 1000).is_ok());
}

#[test]
fn oversized_raw_chain_transaction_rejected_by_wire_size() {
    let payload = b"tiny";
    let tx = Transaction::with_raw_chain(
        payload.to_vec(),
        Attestation {
            obj_hash: correct_hash(payload),
            idcom: [1u8; 32],
            domain: Domain::new(1, 0),
            context_tag: [0u8; 16],
            credential: TaggedSignature::ed25519([0u8; 64]),
        },
        RawChainKind::Btc,
        vec![0x42; 2_048],
    );

    let result = TransactionValidator::validate(&tx, 1, 512);
    assert!(matches!(
        result,
        Err(MempoolError::PayloadTooLarge { size, max: 512 }) if size == tx.wire_size()
    ));
}

fn approve_validator_payload(candidate: AccountId, signing_pubkey: Vec<u8>) -> Vec<u8> {
    TransactionOp::ApproveValidator {
        nonce: 1,
        candidate_id_com: candidate,
        signing_pubkey,
        authorization: ace_engine::executor::CandidateAuthorization {
            expires_at_slot: u64::MAX,
            signature: ace_runtime::crypto::sig_algo::TaggedSignature::ed25519([0; 64]),
        },
        kem_key: None,
    }
    .encode()
}

fn approve_validator_tx(sender: [u8; 32], payload: &[u8]) -> Transaction {
    Transaction::new(
        payload.to_vec(),
        Attestation {
            obj_hash: correct_hash(payload),
            idcom: sender,
            domain: Domain::new(1, 0),
            context_tag: [0u8; 16],
            credential: TaggedSignature::ed25519([0u8; 64]),
        },
    )
}

#[test]
fn approve_validator_rejected_when_founder_not_configured() {
    let candidate = AccountId([0xC0; 32]);
    let payload = approve_validator_payload(candidate, vec![0xAB; 32]);
    let tx = approve_validator_tx([0xF0; 32], &payload);

    let err = TransactionValidator::validate_approve_validator(&tx, None).unwrap_err();
    assert!(err.to_string().contains("disabled"));
}

#[test]
fn approve_validator_rejected_for_non_founder_sender() {
    let founder = AccountId([0xF0; 32]);
    let candidate = AccountId([0xC0; 32]);
    let payload = approve_validator_payload(candidate, vec![0xAB; 32]);
    let tx = approve_validator_tx([0x01; 32], &payload);

    let err = TransactionValidator::validate_approve_validator(&tx, Some(founder)).unwrap_err();
    assert!(err.to_string().contains("not the founder"));
}

#[test]
fn approve_validator_accepted_for_founder_sender() {
    let founder = AccountId([0xF0; 32]);
    let candidate = AccountId([0xC0; 32]);
    let payload = approve_validator_payload(candidate, vec![0xAB; 32]);
    let tx = approve_validator_tx(founder.0, &payload);

    assert!(TransactionValidator::validate_approve_validator(&tx, Some(founder)).is_ok());
    assert_eq!(payload.first(), Some(&OP_APPROVE_VALIDATOR));
}

/// EVM contract call (0x10) declaring `gas`: [to:20][value:8][gas:8].
fn evm_call_declaring(gas: u64) -> Vec<u8> {
    let mut call = vec![0x10];
    call.extend_from_slice(&[0u8; 20]);
    call.extend_from_slice(&0u64.to_le_bytes());
    call.extend_from_slice(&gas.to_le_bytes());
    call
}

#[test]
fn an_atomic_batch_declaring_more_evm_gas_than_a_block_holds_is_refused() {
    // One EVM call declares at most 30M, half a block; three such calls in a batch could never be proposed.
    let block = ace_n_vm::evm::engine::BLOCK_EVM_GAS_LIMIT;
    let fits = TransactionOp::AtomicBatch { nonce: 0, calls: vec![evm_call_declaring(block / 2); 2] }.encode();
    let too_much = TransactionOp::AtomicBatch { nonce: 0, calls: vec![evm_call_declaring(block / 2); 3] }.encode();

    assert!(TransactionValidator::validate(&make_tx_with_hash(&fits, correct_hash(&fits)), 1, 0).is_ok());
    let err = TransactionValidator::validate(&make_tx_with_hash(&too_much, correct_hash(&too_much)), 1, 0).unwrap_err();
    assert!(err.to_string().contains("more than"), "{err}");
}

#[test]
fn an_atomic_batch_is_refused_at_admission_until_its_activation() {
    let payload = TransactionOp::AtomicBatch { nonce: 0, calls: vec![evm_call_declaring(21_000)] }.encode();
    // Mainnet and testnet have no activation slot yet; every admission path, relays included, runs this check.
    for chain_id in [122_776u32, 122_766] {
        let tx = make_tx_with_hash_and_chain(&payload, correct_hash(&payload), chain_id);
        let err = TransactionValidator::validate(&tx, chain_id, 0).unwrap_err();
        assert!(err.to_string().contains("not active"), "chain {chain_id}: {err}");
    }
    // A development chain has them from genesis.
    let tx = make_tx_with_hash_and_chain(&payload, correct_hash(&payload), 1);
    assert!(TransactionValidator::validate(&tx, 1, 0).is_ok());
}
