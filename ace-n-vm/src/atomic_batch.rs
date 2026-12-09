//! Atomic cross-VM batch (`OP_ATOMIC_BATCH`): helpers shared by the
//! dispatcher, which executes a batch, and the fee functions, which sum what its calls declare.

use ace_engine::executor::{TransactionOp, OP_ATOMIC_BATCH};
use ace_runtime::types::transaction::Transaction;

/// The calls of an atomic batch payload, or `None` for any other payload (or a malformed batch).
pub fn calls(payload: &[u8]) -> Option<Vec<Vec<u8>>> {
    if payload.first() != Some(&OP_ATOMIC_BATCH) {
        return None;
    }
    match TransactionOp::decode(payload) {
        Ok(TransactionOp::AtomicBatch { calls, .. }) => Some(calls),
        _ => None,
    }
}

/// The transaction a VM engine executes for one call of `batch`: the batch's attestation with the call as payload.
/// It carries no credential of its own and no ZK-ACE proof; the batch's credential or proof covers it.
pub fn call_tx(batch: &Transaction, call: &[u8]) -> Transaction {
    Transaction {
        payload: call.to_vec(),
        attestation: batch.attestation.clone(),
        raw_chain: None,
        zk_auth: None,
        local_verified_auth_key: None,
    }
}
