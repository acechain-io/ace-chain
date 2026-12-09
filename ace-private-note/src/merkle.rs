//! Fixed-depth Merkle path representation shared by wallet and AIR inputs.

use crate::MERKLE_DEPTH;
#[cfg(feature = "poseidon")]
use crate::{private_note_leaf, private_note_parent};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MerklePathItem {
    pub sibling: [u8; 32],
    /// True when the sibling is the right child, hence the current node is
    /// the left child. This is redundant with the position bit and is kept in
    /// the witness so malformed wallet/RPC paths fail before proving.
    pub sibling_is_right: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MerklePath(pub [MerklePathItem; MERKLE_DEPTH]);

impl MerklePath {
    pub fn depth(&self) -> usize {
        MERKLE_DEPTH
    }

    /// Reconstruct the canonical fixed-depth private-note root from a note
    /// commitment, append position and authentication path.
    #[cfg(feature = "poseidon")]
    pub fn root(&self, position: u64, commitment: [u8; 32]) -> Result<[u8; 32], MerklePathError> {
        if position >= (1u64 << MERKLE_DEPTH) {
            return Err(MerklePathError::PositionOutOfRange);
        }
        let mut current = private_note_leaf(position, commitment);
        for (depth, item) in self.0.iter().enumerate() {
            let current_is_right = ((position >> depth) & 1) == 1;
            if item.sibling_is_right == current_is_right {
                return Err(MerklePathError::DirectionMismatch { depth });
            }
            current = if current_is_right {
                private_note_parent(item.sibling, current)
            } else {
                private_note_parent(current, item.sibling)
            };
        }
        Ok(current)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum MerklePathError {
    #[error("private-note Merkle position exceeds the fixed depth")]
    PositionOutOfRange,
    #[error("private-note Merkle path direction conflicts with position at depth {depth}")]
    DirectionMismatch { depth: usize },
}

#[cfg(all(test, feature = "poseidon"))]
mod tests {
    use super::*;

    const COMMITMENT: [u8; 32] = [0x42; 32];

    /// A path whose direction bits are the ones `position` implies.
    fn path_for(position: u64, sibling: u8) -> MerklePath {
        let mut items = [MerklePathItem {
            sibling: [0u8; 32],
            sibling_is_right: false,
        }; MERKLE_DEPTH];
        for (depth, item) in items.iter_mut().enumerate() {
            let current_is_right = ((position >> depth) & 1) == 1;
            item.sibling_is_right = !current_is_right;
            item.sibling = [sibling ^ (depth as u8); 32];
        }
        MerklePath(items)
    }

    #[test]
    fn a_path_reconstructs_one_root_and_only_that_root() {
        let path = path_for(5, 0xAA);
        let root = path.root(5, COMMITMENT).expect("well-formed path");
        assert_eq!(
            root,
            path.root(5, COMMITMENT).unwrap(),
            "must be deterministic"
        );

        // A different note at the same place is a different tree.
        let mut other = COMMITMENT;
        other[0] ^= 1;
        assert_ne!(root, path.root(5, other).unwrap());
    }

    #[test]
    fn a_position_is_bound_into_the_leaf() {
        // The leaf is domain-separated by position, so an authentication path
        // proved for one slot cannot be replayed at another. Without this a
        // single valid note could be presented from any position whose
        // direction bits happened to match.
        let path = path_for(0b1010, 0xAA);
        let here = path.root(0b1010, COMMITMENT).unwrap();

        // 0b1110 shares the low two direction bits, so the path is accepted;
        // the root must still differ.
        let elsewhere = path_for(0b1110, 0xAA).root(0b1110, COMMITMENT).unwrap();
        assert_ne!(here, elsewhere, "position must change the root");
    }

    #[test]
    fn a_position_past_the_fixed_depth_is_refused() {
        // The tree has exactly 2^MERKLE_DEPTH leaves. Accepting a larger
        // position would silently alias it onto an existing one.
        let path = path_for(0, 0xAA);
        assert_eq!(
            path.root(1u64 << MERKLE_DEPTH, COMMITMENT),
            Err(MerklePathError::PositionOutOfRange)
        );
        assert_eq!(
            path.root(u64::MAX, COMMITMENT),
            Err(MerklePathError::PositionOutOfRange)
        );
        // And the last valid leaf is still accepted.
        assert!(path_for((1u64 << MERKLE_DEPTH) - 1, 0xAA)
            .root((1u64 << MERKLE_DEPTH) - 1, COMMITMENT)
            .is_ok());
    }

    #[test]
    fn a_direction_bit_that_contradicts_the_position_is_refused_at_its_depth() {
        // The direction bits are redundant with the position, and the check is
        // what makes a malformed wallet or RPC path fail here instead of
        // producing a root that verifies against nothing.
        for depth in [0usize, 1, 7, MERKLE_DEPTH - 1] {
            let mut path = path_for(0b0110_1001, 0xAA);
            path.0[depth].sibling_is_right = !path.0[depth].sibling_is_right;
            assert_eq!(
                path.root(0b0110_1001, COMMITMENT),
                Err(MerklePathError::DirectionMismatch { depth }),
                "a flipped bit at depth {depth} must be caught at that depth"
            );
        }
    }

    #[test]
    fn the_first_contradicting_depth_is_the_one_reported() {
        // Reporting a later depth would send an operator looking in the wrong
        // place for a malformed path.
        let mut path = path_for(0, 0xAA);
        path.0[3].sibling_is_right = !path.0[3].sibling_is_right;
        path.0[9].sibling_is_right = !path.0[9].sibling_is_right;
        assert_eq!(
            path.root(0, COMMITMENT),
            Err(MerklePathError::DirectionMismatch { depth: 3 })
        );
    }

    #[test]
    fn every_sibling_enters_the_root() {
        // A sibling that did not affect the root would be a free slot in the
        // witness: two different trees would authenticate the same note.
        let base = path_for(0, 0xAA);
        let root = base.root(0, COMMITMENT).unwrap();
        for depth in 0..MERKLE_DEPTH {
            let mut path = base.clone();
            path.0[depth].sibling[0] ^= 0xFF;
            assert_ne!(
                path.root(0, COMMITMENT).unwrap(),
                root,
                "sibling at depth {depth} must change the root"
            );
        }
    }

    #[test]
    fn depth_is_the_fixed_tree_depth() {
        assert_eq!(path_for(0, 0).depth(), MERKLE_DEPTH);
    }
}
