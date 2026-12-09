//! Public helpers for scoped note disclosure.
//!
//! Secret-root derivation stays in `ace-gf`. The inputs accepted here are
//! already-derived period keys that a holder deliberately disclosed.

use crate::poseidon::{hash, Domain};

/// Maximum number of receiving addresses enumerated for one period.
pub const MAX_DIVERSIFIERS_PER_PERIOD: u64 = 4096;

/// Commit to an already-derived period viewing key.
pub fn viewing_key_commitment(viewing_key: &[u8; 32]) -> [u8; 32] {
    hash(Domain::ViewingCommitment, &[*viewing_key], &[])
}

/// Derive a receiving diversifier from an already-disclosed period key.
pub fn diversifier_at(viewing_key: &[u8; 32], index: u64) -> [u8; 32] {
    hash(Domain::ViewingDiversifier, &[*viewing_key], &[index])
}

/// Commit to an already-derived period nullifier key.
pub fn nullifier_key_commitment(nullifier_key: &[u8; 32]) -> [u8; 32] {
    hash(Domain::NullifierKeyCommitment, &[*nullifier_key], &[])
}

/// Enumerate every owner commitment visible under a disclosed period key.
pub fn disclosed_owner_commitments(viewing_key: &[u8; 32], count: u64) -> Vec<[u8; 32]> {
    let count = count.min(MAX_DIVERSIFIERS_PER_PERIOD);
    let commitment = viewing_key_commitment(viewing_key);
    (0..count)
        .map(|index| {
            crate::identity::owner_commitment(&commitment, &diversifier_at(viewing_key, index))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disclosed_key_deterministically_enumerates_the_period() {
        let key = [0x11u8; 32];
        let commitment = viewing_key_commitment(&key);
        let owners = disclosed_owner_commitments(&key, 64);
        for index in 0..64 {
            assert_eq!(
                owners[index as usize],
                crate::identity::owner_commitment(&commitment, &diversifier_at(&key, index))
            );
        }
    }

    #[test]
    fn enumeration_is_bounded() {
        assert_eq!(
            disclosed_owner_commitments(&[7u8; 32], MAX_DIVERSIFIERS_PER_PERIOD + 1).len(),
            MAX_DIVERSIFIERS_PER_PERIOD as usize,
        );
    }
}
