//! Compressed sparse Merkle tree with O(log n) updates and inclusion proofs.
//!
//! Replaces the O(n) full-rebuild Merkle root used by earlier revisions of
//! [`crate::state_tree::StateTree`]. That construction hashed every account
//! leaf on every call, which put a hard ceiling on how much state the chain
//! could carry inside a slot budget. Here a write touches only the path from
//! one leaf to the root.
//!
//! ## Structure
//!
//! Keys are 256-bit and are always domain-separated SHA-256 digests (see
//! [`crate::state_tree`] for the key derivations), so they are uniformly
//! distributed. That is what keeps the trie shallow: two random keys share
//! about one leading bit, so the expected depth for `n` keys is `log2(n)`
//! plus a small constant, and no explicit rebalancing is ever needed.
//!
//! The shape is uniquely determined by the key set, which is what makes the
//! root deterministic across nodes:
//!
//! - a subtree holding exactly one key is a [`Node::Leaf`], placed as high as
//!   it can go;
//! - a subtree holding two or more keys is a [`Node::Internal`], whose
//!   children are the subtrees for bit `0` and bit `1` at that depth.
//!
//! An internal node may legitimately have one empty child — that happens when
//! every key below it agrees on the current bit. Those single-child links are
//! what encode the shared prefix, and they are short precisely because the
//! keys are hashes.
//!
//! ## Hashing
//!
//! ```text
//! empty subtree = SHA-256("ACE-SMT-EMPTY-V1")
//! leaf          = SHA-256(0x00 || key || value_hash)
//! internal      = SHA-256(0x01 || left_hash || right_hash)
//! ```
//!
//! The `0x00` / `0x01` prefixes keep leaf and internal preimages disjoint, and
//! because a leaf commits to its *full* key it cannot be relocated to another
//! position in the trie. Depth therefore does not need to be bound into the
//! internal hash.
//!
//! ## Sharing
//!
//! Nodes are immutable and held behind [`Arc`], so cloning a whole tree is
//! O(1) and a write allocates only the nodes along one root-to-leaf path.
//! Snapshot and rollback in `StateTree` rely on this.

use std::sync::{Arc, OnceLock};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Number of bits in a key — the maximum depth of the trie.
pub const KEY_BITS: usize = 256;

/// Hash of an empty subtree, and therefore the root of an empty tree.
///
/// Derived from the domain string rather than hard-coded so that string stays
/// the single source of truth; the result is computed once and cached because
/// [`child_hash`] reads it on every node build.
pub fn empty_hash() -> [u8; 32] {
    static EMPTY: OnceLock<[u8; 32]> = OnceLock::new();
    *EMPTY.get_or_init(|| {
        let mut hasher = Sha256::new();
        hasher.update(b"ACE-SMT-EMPTY-V1");
        let mut out = [0u8; 32];
        out.copy_from_slice(&hasher.finalize());
        out
    })
}

/// Hash of a leaf binding a key to a value hash.
pub fn leaf_hash(key: &[u8; 32], value_hash: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update([0x00u8]);
    hasher.update(key);
    hasher.update(value_hash);
    let mut out = [0u8; 32];
    out.copy_from_slice(&hasher.finalize());
    out
}

/// Hash of an internal node from its two child hashes.
pub fn internal_hash(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update([0x01u8]);
    hasher.update(left);
    hasher.update(right);
    let mut out = [0u8; 32];
    out.copy_from_slice(&hasher.finalize());
    out
}

/// Read bit `depth` of `key`, most-significant bit first.
#[inline]
fn bit(key: &[u8; 32], depth: usize) -> u8 {
    (key[depth / 8] >> (7 - (depth % 8))) & 1
}

#[derive(Debug)]
enum Node {
    Leaf {
        key: [u8; 32],
        value_hash: [u8; 32],
    },
    Internal {
        hash: [u8; 32],
        left: Option<Arc<Node>>,
        right: Option<Arc<Node>>,
    },
}

impl Node {
    fn hash(&self) -> [u8; 32] {
        match self {
            Node::Leaf { key, value_hash } => leaf_hash(key, value_hash),
            Node::Internal { hash, .. } => *hash,
        }
    }

    fn leaf(key: [u8; 32], value_hash: [u8; 32]) -> Arc<Node> {
        Arc::new(Node::Leaf { key, value_hash })
    }

    /// Build an internal node, computing its hash eagerly from the children.
    fn internal(left: Option<Arc<Node>>, right: Option<Arc<Node>>) -> Arc<Node> {
        let hash = internal_hash(&child_hash(&left), &child_hash(&right));
        Arc::new(Node::Internal { hash, left, right })
    }
}

fn child_hash(child: &Option<Arc<Node>>) -> [u8; 32] {
    match child {
        None => empty_hash(),
        Some(node) => node.hash(),
    }
}

/// A sparse Merkle tree over 256-bit keys.
///
/// Cloning is O(1); see the module docs.
#[derive(Debug, Clone, Default)]
pub struct SparseMerkleTree {
    root: Option<Arc<Node>>,
    len: usize,
}

impl SparseMerkleTree {
    /// Create an empty tree.
    pub fn new() -> Self {
        Self { root: None, len: 0 }
    }

    /// Build a tree from a whole key set in one pass.
    ///
    /// Inserting `n` keys one at a time re-allocates a root-to-leaf path every
    /// time, which dominates bulk loads such as restoring state from disk. This
    /// builds each node exactly once instead.
    ///
    /// `entries` may arrive in any order and is sorted here. On duplicate keys
    /// the last entry wins, matching repeated [`Self::insert`] calls.
    ///
    /// The result is identical to inserting the same entries one by one — the
    /// trie shape is a function of the key set, not of how it was assembled.
    pub fn from_entries(mut entries: Vec<([u8; 32], [u8; 32])>) -> Self {
        // Sorting by key ascending orders entries by their bit prefix,
        // most-significant bit first. That is exactly the trie's own ordering,
        // so at every depth the bit-0 keys form a prefix of the slice and the
        // split is a single partition point.
        entries.sort_unstable_by(|a, b| a.0.cmp(&b.0));
        entries.dedup_by(|later, earlier| {
            if later.0 == earlier.0 {
                // `dedup_by` keeps `earlier`; carry the later value onto it so
                // the last write wins.
                earlier.1 = later.1;
                true
            } else {
                false
            }
        });

        let len = entries.len();
        Self {
            root: build_subtree(&entries, 0),
            len,
        }
    }

    /// Current Merkle root. An empty tree hashes to [`empty_hash`].
    pub fn root(&self) -> [u8; 32] {
        child_hash(&self.root)
    }

    /// Number of keys currently in the tree.
    pub fn len(&self) -> usize {
        self.len
    }

    /// Whether the tree holds no keys.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Look up the value hash stored under `key`.
    pub fn get(&self, key: &[u8; 32]) -> Option<[u8; 32]> {
        let mut cur = self.root.as_ref()?;
        let mut depth = 0usize;
        loop {
            match &**cur {
                Node::Leaf {
                    key: k,
                    value_hash: v,
                } => return (k == key).then_some(*v),
                Node::Internal { left, right, .. } => {
                    let next = if bit(key, depth) == 0 { left } else { right };
                    cur = next.as_ref()?;
                    depth += 1;
                }
            }
        }
    }

    /// Insert or overwrite `key`. Touches only the path to that leaf.
    pub fn insert(&mut self, key: [u8; 32], value_hash: [u8; 32]) {
        let (node, added) = insert_at(self.root.take(), key, value_hash, 0);
        self.root = Some(node);
        if added {
            self.len += 1;
        }
    }

    /// Remove `key` if present, collapsing any subtree that drops to one key.
    pub fn remove(&mut self, key: &[u8; 32]) -> bool {
        let (node, removed) = remove_at(self.root.take(), key, 0);
        self.root = node;
        if removed {
            self.len -= 1;
        }
        removed
    }

    /// Build a proof for `key`.
    ///
    /// The result proves membership when the key is present, and
    /// non-membership when it is not — see [`SmtProof::verify`].
    pub fn proof(&self, key: &[u8; 32]) -> SmtProof {
        let mut siblings = Vec::new();
        let mut cur = self.root.as_ref();
        let mut depth = 0usize;

        let leaf = loop {
            match cur {
                None => break None,
                Some(node) => match &**node {
                    Node::Leaf {
                        key: k,
                        value_hash: v,
                    } => break Some((*k, *v)),
                    Node::Internal { left, right, .. } => {
                        let (next, sibling) = if bit(key, depth) == 0 {
                            (left, right)
                        } else {
                            (right, left)
                        };
                        siblings.push(child_hash(sibling));
                        cur = next.as_ref();
                        depth += 1;
                    }
                },
            }
        };

        SmtProof { siblings, leaf }
    }
}

/// Build a canonical subtree from a sorted, deduplicated slice of entries.
///
/// Mirrors the invariant the incremental path maintains: no entries is an
/// empty subtree, exactly one is a leaf, and two or more is an internal node
/// whose children are the bit-0 and bit-1 halves at this depth. When every key
/// agrees on the current bit one of those halves is empty, which reproduces the
/// shared-prefix links [`split`] creates.
fn build_subtree(entries: &[([u8; 32], [u8; 32])], depth: usize) -> Option<Arc<Node>> {
    match entries.len() {
        0 => None,
        1 => Some(Node::leaf(entries[0].0, entries[0].1)),
        _ => {
            debug_assert!(
                depth < KEY_BITS,
                "distinct 256-bit keys must diverge before the trie bottoms out"
            );
            // Entries are sorted, so the bit-0 keys are a prefix of the slice.
            let split = entries.partition_point(|(key, _)| bit(key, depth) == 0);
            let (left, right) = entries.split_at(split);
            Some(Node::internal(
                build_subtree(left, depth + 1),
                build_subtree(right, depth + 1),
            ))
        }
    }
}

/// Returns the new subtree and whether a new key was added (as opposed to an
/// existing key being overwritten).
fn insert_at(
    node: Option<Arc<Node>>,
    key: [u8; 32],
    value_hash: [u8; 32],
    depth: usize,
) -> (Arc<Node>, bool) {
    match node {
        None => (Node::leaf(key, value_hash), true),
        Some(node) => match &*node {
            Node::Leaf {
                key: existing_key,
                value_hash: existing_value,
            } => {
                if *existing_key == key {
                    (Node::leaf(key, value_hash), false)
                } else {
                    (
                        split(*existing_key, *existing_value, key, value_hash, depth),
                        true,
                    )
                }
            }
            Node::Internal { left, right, .. } => {
                if bit(&key, depth) == 0 {
                    let (child, added) = insert_at(left.clone(), key, value_hash, depth + 1);
                    (Node::internal(Some(child), right.clone()), added)
                } else {
                    let (child, added) = insert_at(right.clone(), key, value_hash, depth + 1);
                    (Node::internal(left.clone(), Some(child)), added)
                }
            }
        },
    }
}

/// Place two distinct keys that currently collide at `depth` into a canonical
/// subtree: descend to the first bit where they differ, put both leaves there,
/// then wrap the single-child links back up to `depth`.
fn split(
    key_a: [u8; 32],
    value_a: [u8; 32],
    key_b: [u8; 32],
    value_b: [u8; 32],
    depth: usize,
) -> Arc<Node> {
    debug_assert_ne!(key_a, key_b);

    let mut diverge = depth;
    while diverge < KEY_BITS && bit(&key_a, diverge) == bit(&key_b, diverge) {
        diverge += 1;
    }
    debug_assert!(
        diverge < KEY_BITS,
        "distinct 256-bit keys must differ at some bit"
    );

    let leaf_a = Node::leaf(key_a, value_a);
    let leaf_b = Node::leaf(key_b, value_b);
    let mut node = if bit(&key_a, diverge) == 0 {
        Node::internal(Some(leaf_a), Some(leaf_b))
    } else {
        Node::internal(Some(leaf_b), Some(leaf_a))
    };

    // Re-create the shared-prefix links between `depth` and the divergence.
    let mut level = diverge;
    while level > depth {
        level -= 1;
        node = if bit(&key_a, level) == 0 {
            Node::internal(Some(node), None)
        } else {
            Node::internal(None, Some(node))
        };
    }
    node
}

/// Returns the new subtree and whether the key was actually removed.
///
/// Restores the canonical form on the way back up: a subtree that drops to a
/// single key must be represented as a bare leaf, never as a chain of internal
/// nodes, or the root would depend on insertion order.
fn remove_at(node: Option<Arc<Node>>, key: &[u8; 32], depth: usize) -> (Option<Arc<Node>>, bool) {
    let Some(node) = node else {
        return (None, false);
    };

    match &*node {
        Node::Leaf { key: k, .. } => {
            if k == key {
                (None, true)
            } else {
                (Some(node.clone()), false)
            }
        }
        Node::Internal { left, right, .. } => {
            let (new_left, new_right, removed) = if bit(key, depth) == 0 {
                let (child, removed) = remove_at(left.clone(), key, depth + 1);
                (child, right.clone(), removed)
            } else {
                let (child, removed) = remove_at(right.clone(), key, depth + 1);
                (left.clone(), child, removed)
            };

            if !removed {
                return (Some(node.clone()), false);
            }

            let collapsed = match (&new_left, &new_right) {
                (None, None) => None,
                // A lone leaf floats up; a lone *internal* child still holds
                // two or more keys, so its link must be preserved.
                (Some(only), None) | (None, Some(only)) if matches!(**only, Node::Leaf { .. }) => {
                    Some(only.clone())
                }
                _ => Some(Node::internal(new_left, new_right)),
            };
            (collapsed, true)
        }
    }
}

/// An inclusion or exclusion proof for a single key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SmtProof {
    /// Sibling hashes from the root down to the terminal position.
    pub siblings: Vec<[u8; 32]>,
    /// The leaf occupying the terminal position, if any.
    ///
    /// For a membership proof this is the queried key. For a non-membership
    /// proof it is either `None` (the position is empty) or a *different* key
    /// that sits where the queried key would have gone.
    pub leaf: Option<([u8; 32], [u8; 32])>,
}

impl SmtProof {
    /// Recompute the root this proof implies for `key`.
    pub fn compute_root(&self, key: &[u8; 32]) -> [u8; 32] {
        let mut current = match &self.leaf {
            None => empty_hash(),
            Some((k, v)) => leaf_hash(k, v),
        };
        for (depth, sibling) in self.siblings.iter().enumerate().rev() {
            current = if bit(key, depth) == 0 {
                internal_hash(&current, sibling)
            } else {
                internal_hash(sibling, &current)
            };
        }
        current
    }

    /// Verify this proof against `root`.
    ///
    /// Pass `Some(value_hash)` to assert the key is present with that value,
    /// or `None` to assert it is absent.
    pub fn verify(
        &self,
        root: &[u8; 32],
        key: &[u8; 32],
        expected_value_hash: Option<[u8; 32]>,
    ) -> bool {
        if self.siblings.len() > KEY_BITS {
            return false;
        }
        match (&self.leaf, expected_value_hash) {
            // Membership: the terminal leaf must be exactly this key/value.
            (Some((k, v)), Some(expected)) => {
                if k != key || *v != expected {
                    return false;
                }
            }
            // Exclusion: either nothing there, or some other key there.
            (Some((k, _)), None) => {
                if k == key {
                    return false;
                }
            }
            (None, None) => {}
            (None, Some(_)) => return false,
        }
        self.compute_root(key) == *root
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(seed: u64) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(b"test-key");
        hasher.update(seed.to_le_bytes());
        let mut out = [0u8; 32];
        out.copy_from_slice(&hasher.finalize());
        out
    }

    fn value(seed: u64) -> [u8; 32] {
        let mut out = [0u8; 32];
        out[..8].copy_from_slice(&seed.to_le_bytes());
        out
    }

    /// Deterministic xorshift so the property tests do not need a dev-dependency.
    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            self.0 = x;
            x
        }
    }

    #[test]
    fn empty_tree_root_is_the_domain_constant() {
        let tree = SparseMerkleTree::new();
        assert_eq!(tree.root(), empty_hash());
        assert!(tree.is_empty());
    }

    #[test]
    fn insert_then_get_round_trips() {
        let mut tree = SparseMerkleTree::new();
        for i in 0..200u64 {
            tree.insert(key(i), value(i));
        }
        assert_eq!(tree.len(), 200);
        for i in 0..200u64 {
            assert_eq!(tree.get(&key(i)), Some(value(i)));
        }
        assert_eq!(tree.get(&key(9999)), None);
    }

    #[test]
    fn root_is_independent_of_insertion_order() {
        let mut ascending = SparseMerkleTree::new();
        for i in 0..500u64 {
            ascending.insert(key(i), value(i));
        }

        let mut descending = SparseMerkleTree::new();
        for i in (0..500u64).rev() {
            descending.insert(key(i), value(i));
        }

        let mut shuffled = SparseMerkleTree::new();
        let mut rng = Rng(0x2545F4914F6CDD1D);
        let mut order: Vec<u64> = (0..500).collect();
        for i in (1..order.len()).rev() {
            order.swap(i, (rng.next() % (i as u64 + 1)) as usize);
        }
        for i in order {
            shuffled.insert(key(i), value(i));
        }

        assert_eq!(ascending.root(), descending.root());
        assert_eq!(ascending.root(), shuffled.root());
    }

    #[test]
    fn overwrite_changes_root_but_not_len() {
        let mut tree = SparseMerkleTree::new();
        tree.insert(key(1), value(1));
        let before = tree.root();
        tree.insert(key(1), value(2));
        assert_ne!(tree.root(), before);
        assert_eq!(tree.len(), 1);
    }

    #[test]
    fn remove_restores_the_earlier_root() {
        let mut tree = SparseMerkleTree::new();
        for i in 0..100u64 {
            tree.insert(key(i), value(i));
        }
        let baseline = tree.root();

        tree.insert(key(1000), value(1000));
        assert_ne!(tree.root(), baseline);

        assert!(tree.remove(&key(1000)));
        assert_eq!(
            tree.root(),
            baseline,
            "removal must collapse back to the canonical shape"
        );
        assert!(!tree.remove(&key(1000)));
    }

    #[test]
    fn removing_everything_returns_to_empty() {
        let mut tree = SparseMerkleTree::new();
        for i in 0..64u64 {
            tree.insert(key(i), value(i));
        }
        for i in 0..64u64 {
            assert!(tree.remove(&key(i)));
        }
        assert!(tree.is_empty());
        assert_eq!(tree.root(), empty_hash());
    }

    /// The canonical-form invariant: whatever sequence of writes produced a key
    /// set, the root must match a tree built fresh from that key set.
    #[test]
    fn random_mutations_match_a_fresh_rebuild() {
        let mut rng = Rng(0x9E3779B97F4A7C15);
        let mut tree = SparseMerkleTree::new();
        let mut model: std::collections::BTreeMap<[u8; 32], [u8; 32]> =
            std::collections::BTreeMap::new();

        for step in 0..4000u64 {
            let k = key(rng.next() % 300);
            if step % 3 == 2 {
                tree.remove(&k);
                model.remove(&k);
            } else {
                let v = value(rng.next());
                tree.insert(k, v);
                model.insert(k, v);
            }

            if step.is_multiple_of(97) {
                let mut fresh = SparseMerkleTree::new();
                for (k, v) in &model {
                    fresh.insert(*k, *v);
                }
                assert_eq!(tree.root(), fresh.root(), "diverged at step {step}");
                assert_eq!(tree.len(), model.len());
            }
        }

        let mut fresh = SparseMerkleTree::new();
        for (k, v) in &model {
            fresh.insert(*k, *v);
        }
        assert_eq!(tree.root(), fresh.root());
    }

    #[test]
    fn bulk_build_matches_incremental_insertion() {
        for n in [0u64, 1, 2, 3, 17, 500, 5000] {
            let mut incremental = SparseMerkleTree::new();
            let mut entries = Vec::new();
            for i in 0..n {
                incremental.insert(key(i), value(i));
                entries.push((key(i), value(i)));
            }

            // Feed the bulk builder in a different order to prove it sorts.
            entries.reverse();
            let bulk = SparseMerkleTree::from_entries(entries);

            assert_eq!(bulk.root(), incremental.root(), "root mismatch at n={n}");
            assert_eq!(bulk.len(), incremental.len(), "len mismatch at n={n}");
        }
    }

    #[test]
    fn bulk_build_is_proof_compatible() {
        let entries: Vec<_> = (0..1000u64).map(|i| (key(i), value(i))).collect();
        let bulk = SparseMerkleTree::from_entries(entries);
        let root = bulk.root();

        for i in 0..1000u64 {
            assert!(bulk.proof(&key(i)).verify(&root, &key(i), Some(value(i))));
        }
        assert!(bulk.proof(&key(9999)).verify(&root, &key(9999), None));
    }

    #[test]
    fn bulk_build_last_duplicate_wins() {
        // Same key twice, mirroring two successive inserts.
        let bulk = SparseMerkleTree::from_entries(vec![
            (key(1), value(10)),
            (key(2), value(20)),
            (key(1), value(11)),
        ]);
        let mut incremental = SparseMerkleTree::new();
        incremental.insert(key(1), value(10));
        incremental.insert(key(2), value(20));
        incremental.insert(key(1), value(11));

        assert_eq!(bulk.len(), 2);
        assert_eq!(bulk.get(&key(1)), Some(value(11)));
        assert_eq!(bulk.root(), incremental.root());
    }

    #[test]
    fn bulk_built_tree_accepts_further_writes() {
        let entries: Vec<_> = (0..200u64).map(|i| (key(i), value(i))).collect();
        let mut bulk = SparseMerkleTree::from_entries(entries);
        let mut incremental = SparseMerkleTree::new();
        for i in 0..200u64 {
            incremental.insert(key(i), value(i));
        }

        for i in 200..260u64 {
            bulk.insert(key(i), value(i));
            incremental.insert(key(i), value(i));
        }
        for i in (0..200u64).step_by(7) {
            bulk.remove(&key(i));
            incremental.remove(&key(i));
        }
        assert_eq!(bulk.root(), incremental.root());
        assert_eq!(bulk.len(), incremental.len());
    }

    #[test]
    fn membership_proofs_verify() {
        let mut tree = SparseMerkleTree::new();
        for i in 0..300u64 {
            tree.insert(key(i), value(i));
        }
        let root = tree.root();

        for i in 0..300u64 {
            let proof = tree.proof(&key(i));
            assert!(
                proof.verify(&root, &key(i), Some(value(i))),
                "membership proof failed for {i}"
            );
            // Same proof must not verify against a different claimed value.
            assert!(!proof.verify(&root, &key(i), Some(value(i + 1))));
        }
    }

    #[test]
    fn non_membership_proofs_verify() {
        let mut tree = SparseMerkleTree::new();
        for i in 0..300u64 {
            tree.insert(key(i), value(i));
        }
        let root = tree.root();

        for i in 1000..1100u64 {
            let proof = tree.proof(&key(i));
            assert!(
                proof.verify(&root, &key(i), None),
                "non-membership proof failed for {i}"
            );
            assert!(!proof.verify(&root, &key(i), Some(value(i))));
        }
    }

    #[test]
    fn non_membership_proof_in_an_empty_tree_verifies() {
        let tree = SparseMerkleTree::new();
        let proof = tree.proof(&key(7));
        assert!(proof.verify(&tree.root(), &key(7), None));
        assert!(proof.siblings.is_empty());
    }

    #[test]
    fn proof_does_not_verify_against_a_different_root() {
        let mut tree = SparseMerkleTree::new();
        for i in 0..50u64 {
            tree.insert(key(i), value(i));
        }
        let proof = tree.proof(&key(3));
        let root = tree.root();
        tree.insert(key(999), value(999));
        assert!(proof.verify(&root, &key(3), Some(value(3))));
        assert!(!proof.verify(&tree.root(), &key(3), Some(value(3))));
    }

    #[test]
    fn proof_depth_stays_logarithmic() {
        let mut tree = SparseMerkleTree::new();
        for i in 0..10_000u64 {
            tree.insert(key(i), value(i));
        }
        let mut max_depth = 0;
        for i in 0..10_000u64 {
            max_depth = max_depth.max(tree.proof(&key(i)).siblings.len());
        }
        // log2(10_000) ~= 13.3; hash-distributed keys leave plenty of headroom
        // below this bound, and it is far under the 256-bit worst case.
        assert!(
            max_depth < 40,
            "expected shallow trie for hash keys, got depth {max_depth}"
        );
    }

    #[test]
    fn cloning_is_independent() {
        let mut a = SparseMerkleTree::new();
        for i in 0..100u64 {
            a.insert(key(i), value(i));
        }
        let b = a.clone();
        let b_root = b.root();
        a.insert(key(1), value(42));
        assert_ne!(a.root(), b.root());
        assert_eq!(b.root(), b_root);
    }
}
