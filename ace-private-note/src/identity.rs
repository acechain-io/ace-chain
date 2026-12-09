//! Public identity-bound note commitments.
//!
//! This crate accepts only already-derived public or disclosure material.
//! Root identity entropy and every derivation from it belong exclusively to
//! `ace-gf`; adding a root-secret parameter here would violate that boundary.

use crate::poseidon::{hash, Domain};

/// Bind a note to a period viewing commitment and a receiving diversifier.
pub fn owner_commitment(viewing_commitment: &[u8; 32], diversifier: &[u8; 32]) -> [u8; 32] {
    hash(Domain::Owner, &[*viewing_commitment, *diversifier], &[])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn receiving_commitments_bind_both_public_inputs() {
        let viewing_commitment = [7u8; 32];
        let first = owner_commitment(&viewing_commitment, &[1u8; 32]);
        let second = owner_commitment(&viewing_commitment, &[2u8; 32]);
        let other_view = owner_commitment(&[8u8; 32], &[1u8; 32]);
        assert_ne!(first, second);
        assert_ne!(first, other_view);
    }
}
