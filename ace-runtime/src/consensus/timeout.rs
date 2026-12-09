//! Witness availability for finality proofs.
//!
//! ## Witness Availability (Definition 6)
//! A block B satisfies witness availability when ≥ ⅔ of validators
//! have received the encrypted witness bundles via off-chain gossip.

use std::collections::HashMap;

/// Witness availability check (Definition 6 in the paper).
///
/// A block B satisfies witness availability when ≥ ⅔ of stake-weighted
/// validators have received the encrypted witness bundles via off-chain
/// gossip protocol.
///
/// ## Security properties
/// - **Deduplication**: Uses a `HashSet<u64>` so the same validator
///   cannot be counted twice.
/// - **Membership check**: When constructed with [`new_with_validator_set`],
///   only IDs present in the validator set are accepted. IDs not in the
///   set are silently rejected by [`record_receipt`].
pub struct WitnessAvailability {
    /// Map of validator IDs to their stake weight that have reported receipt.
    received: HashMap<u64, u64>,
    /// Total stake across all validators.
    pub total_validators: u64,
    /// Optional map of valid validator IDs to their stake for membership checking.
    /// When `Some`, only IDs in this map are accepted by `record_receipt`.
    valid_validators: Option<HashMap<u64, u64>>,
}

impl WitnessAvailability {
    /// Create a new witness availability tracker without membership checking.
    ///
    /// All validator IDs will be accepted with weight 1 (equal-weight mode).
    /// Use [`new_with_validator_set`] for production stake-weighted mode.
    pub fn new(total_validators: u64) -> Self {
        Self {
            received: HashMap::new(),
            total_validators,
            valid_validators: None,
        }
    }

    /// Create a new witness availability tracker with validator set membership checking.
    ///
    /// Only validator IDs present in `valid_set` will be accepted by
    /// [`record_receipt`]. `total_validators` is the total stake.
    /// Each validator's stake is used for quorum calculation.
    pub fn new_with_validator_set(total_validators: u64, valid_set: HashMap<u64, u64>) -> Self {
        Self {
            received: HashMap::new(),
            total_validators,
            valid_validators: Some(valid_set),
        }
    }

    /// Record that a validator has received the witness bundle.
    ///
    /// Returns `true` if this is a new, valid receipt.
    /// Returns `false` if:
    /// - The validator already reported (dedup), or
    /// - The validator ID is not in the validator set (membership check).
    pub fn record_receipt(&mut self, validator_id: u64) -> bool {
        if self.received.contains_key(&validator_id) {
            return false;
        }
        let stake = if let Some(ref valid_set) = self.valid_validators {
            match valid_set.get(&validator_id) {
                Some(&s) => s,
                None => return false,
            }
        } else {
            1 // equal-weight fallback
        };
        self.received.insert(validator_id, stake);
        true
    }

    /// Number of unique validators that have reported receipt.
    pub fn received_count(&self) -> u64 {
        self.received.len() as u64
    }

    /// Total stake of validators that have reported receipt.
    pub fn received_stake(&self) -> u64 {
        self.received.values().sum()
    }

    /// Check whether ⅔ quorum of stake-weighted validators have received witness data.
    /// Uses u128 arithmetic to prevent overflow with large stake values.
    pub fn is_available(&self) -> bool {
        let received_stake: u64 = self.received.values().sum();
        crate::config::has_quorum(received_stake, self.total_validators)
    }

    /// Fraction of stake that has received the witness.
    pub fn availability_fraction(&self) -> f64 {
        if self.total_validators == 0 {
            return 0.0;
        }
        let received_stake: u64 = self.received.values().sum();
        received_stake as f64 / self.total_validators as f64
    }
}
