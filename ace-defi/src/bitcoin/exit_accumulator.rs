//! Small, proof-oriented accumulator for Bitcoin withdrawal accounting.
//!
//! This duplicates no spend authority. It commits the consensus withdrawal
//! lifecycle into four fixed storage leaves so a zkVM can prove the bridge
//! transition without replaying unrelated ACE VMs.

use ace_model::state_tree::StateTree;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::canonical::domain_slot;
use crate::error::BridgeError;
use crate::types::bridge_authority_id;

const SEQUENCE_DOMAIN: &[u8] = b"btc:exit-accumulator:sequence:v1";
const PENDING_DOMAIN: &[u8] = b"btc:exit-accumulator:pending:v1";
const FINALIZED_DOMAIN: &[u8] = b"btc:exit-accumulator:finalized:v1";
const ROOT_DOMAIN: &[u8] = b"btc:exit-accumulator:root:v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct BitcoinExitAccumulator {
    pub sequence: u64,
    pub pending_sats: u64,
    pub finalized_sats: u64,
    pub root: [u8; 32],
}

pub fn accumulator_slots() -> [[u8; 32]; 4] {
    [
        domain_slot(SEQUENCE_DOMAIN, &[]),
        domain_slot(PENDING_DOMAIN, &[]),
        domain_slot(FINALIZED_DOMAIN, &[]),
        domain_slot(ROOT_DOMAIN, &[]),
    ]
}

pub fn exit_accumulator(state: &StateTree) -> BitcoinExitAccumulator {
    let owner = bridge_authority_id();
    let slots = accumulator_slots();
    BitcoinExitAccumulator {
        sequence: decode_u64(state.get_storage(&owner, &slots[0])),
        pending_sats: decode_u64(state.get_storage(&owner, &slots[1])),
        finalized_sats: decode_u64(state.get_storage(&owner, &slots[2])),
        root: state.get_storage(&owner, &slots[3]),
    }
}

pub fn record_exit_requested(
    state: &mut StateTree,
    withdrawal_id: u64,
    withdrawal_commitment: [u8; 32],
    amount_sats: u64,
) -> Result<BitcoinExitAccumulator, BridgeError> {
    if amount_sats == 0 || withdrawal_commitment == [0; 32] {
        return Err(BridgeError::InvalidAmount);
    }
    let mut accumulator = exit_accumulator(state);
    accumulator.sequence = accumulator
        .sequence
        .checked_add(1)
        .ok_or(BridgeError::ArithmeticOverflow)?;
    accumulator.pending_sats = accumulator
        .pending_sats
        .checked_add(amount_sats)
        .ok_or(BridgeError::ArithmeticOverflow)?;
    accumulator.root = transition_root(
        accumulator.root,
        0,
        withdrawal_id,
        withdrawal_commitment,
        amount_sats,
    );
    write_accumulator(state, accumulator);
    Ok(accumulator)
}

pub fn record_exit_finalized(
    state: &mut StateTree,
    withdrawal_id: u64,
    withdrawal_commitment: [u8; 32],
    amount_sats: u64,
) -> Result<BitcoinExitAccumulator, BridgeError> {
    let mut accumulator = exit_accumulator(state);
    accumulator.pending_sats = accumulator
        .pending_sats
        .checked_sub(amount_sats)
        .ok_or_else(|| {
            BridgeError::ReserveInvariantViolation("exit accumulator pending underflow".into())
        })?;
    accumulator.finalized_sats = accumulator
        .finalized_sats
        .checked_add(amount_sats)
        .ok_or(BridgeError::ArithmeticOverflow)?;
    accumulator.root = transition_root(
        accumulator.root,
        1,
        withdrawal_id,
        withdrawal_commitment,
        amount_sats,
    );
    write_accumulator(state, accumulator);
    Ok(accumulator)
}

pub fn transition_root(
    previous_root: [u8; 32],
    action: u8,
    withdrawal_id: u64,
    withdrawal_commitment: [u8; 32],
    amount_sats: u64,
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"ace/bitcoin/exit-accumulator/v1");
    hasher.update(previous_root);
    hasher.update([action]);
    hasher.update(withdrawal_id.to_le_bytes());
    hasher.update(withdrawal_commitment);
    hasher.update(amount_sats.to_le_bytes());
    hasher.finalize().into()
}

fn write_accumulator(state: &mut StateTree, accumulator: BitcoinExitAccumulator) {
    let owner = bridge_authority_id();
    let slots = accumulator_slots();
    state.set_storage(&owner, slots[0], encode_u64(accumulator.sequence));
    state.set_storage(&owner, slots[1], encode_u64(accumulator.pending_sats));
    state.set_storage(&owner, slots[2], encode_u64(accumulator.finalized_sats));
    state.set_storage(&owner, slots[3], accumulator.root);
}

fn encode_u64(value: u64) -> [u8; 32] {
    let mut encoded = [0; 32];
    encoded[..8].copy_from_slice(&value.to_le_bytes());
    encoded
}

fn decode_u64(encoded: [u8; 32]) -> u64 {
    u64::from_le_bytes(encoded[..8].try_into().expect("fixed prefix"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_and_finalize_are_checked_and_committed() {
        let mut state = StateTree::new();
        let requested = record_exit_requested(&mut state, 4, [7; 32], 20_000).unwrap();
        assert_eq!(requested.sequence, 1);
        assert_eq!(requested.pending_sats, 20_000);
        assert_ne!(requested.root, [0; 32]);
        let finalized = record_exit_finalized(&mut state, 4, [7; 32], 20_000).unwrap();
        assert_eq!(finalized.pending_sats, 0);
        assert_eq!(finalized.finalized_sats, 20_000);
        assert_ne!(finalized.root, requested.root);
        assert!(record_exit_finalized(&mut state, 4, [7; 32], 1).is_err());
    }
}
