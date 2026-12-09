//! Guards on the incrementally-maintained state root.
//!
//! The root is consensus-critical: if the tree that a node maintains as it
//! executes ever disagrees with the tree implied by the data it holds, that
//! node forks. Every test here pins the same invariant from a different angle —
//! `compute_root()` (incremental) must equal `rebuild_root()` (from scratch),
//! no matter what sequence of writes produced the state.

use ace_model::account::{Account, AccountId, AccountStub, ResurrectionProof};
use ace_model::state_tree::StateTree;
use ace_private_note::{private_note_leaf, private_note_parent};
use std::collections::BTreeMap;

fn account_id(seed: u64) -> AccountId {
    let mut bytes = [0u8; 32];
    bytes[..8].copy_from_slice(&seed.to_le_bytes());
    bytes[31] = (seed % 251) as u8;
    AccountId::from_bytes(bytes)
}

fn slot(seed: u64) -> [u8; 32] {
    let mut bytes = [0u8; 32];
    bytes[..8].copy_from_slice(&seed.to_le_bytes());
    bytes
}

fn word(seed: u64) -> [u8; 32] {
    let mut bytes = [0u8; 32];
    bytes[24..].copy_from_slice(&seed.to_le_bytes());
    bytes
}

/// Deterministic xorshift, so failures reproduce exactly.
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

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

/// The core invariant, asserted after every single mutation.
fn assert_consistent(tree: &StateTree, context: &str) {
    assert_eq!(
        tree.compute_root(),
        tree.rebuild_root(),
        "incremental root diverged from a full rebuild: {context}"
    );
}

#[test]
fn empty_tree_is_consistent() {
    assert_consistent(&StateTree::new(), "empty");
}

#[test]
fn insert_update_and_remove_stay_consistent() {
    let mut tree = StateTree::new();

    for i in 0..50u64 {
        tree.insert(Account::with_balance(account_id(i), i * 10));
        assert_consistent(&tree, &format!("after insert {i}"));
    }

    for i in 0..50u64 {
        if let Some(account) = tree.get_mut(&account_id(i)) {
            account.balance += 1;
            account.nonce += 1;
        }
        assert_consistent(&tree, &format!("after get_mut {i}"));
    }

    for i in (0..50u64).step_by(3) {
        tree.remove(&account_id(i));
        assert_consistent(&tree, &format!("after remove {i}"));
    }
}

#[test]
fn get_mut_without_writing_does_not_change_the_root() {
    let mut tree = StateTree::new();
    for i in 0..20u64 {
        tree.insert(Account::with_balance(account_id(i), i));
    }
    let before = tree.compute_root();

    // Marking dirty on handout is conservative; it must not alter the root.
    let _ = tree.get_mut(&account_id(5));
    assert_eq!(tree.compute_root(), before);
    assert_consistent(&tree, "read-only get_mut");
}

#[test]
fn storage_writes_stay_consistent() {
    let mut tree = StateTree::new();
    let id = account_id(1);
    tree.insert(Account::with_balance(id, 100));

    for i in 0..64u64 {
        tree.set_storage(&id, slot(i), word(i));
        assert_consistent(&tree, &format!("after storage write {i}"));
    }

    // Overwrites, including writing an existing slot back to zero.
    tree.set_storage(&id, slot(10), word(999));
    assert_consistent(&tree, "after storage overwrite");
    tree.set_storage(&id, slot(11), [0u8; 32]);
    assert_consistent(&tree, "after explicit zero write");
}

#[test]
fn storage_affects_the_account_leaf() {
    let mut tree = StateTree::new();
    let id = account_id(1);
    tree.insert(Account::with_balance(id, 100));
    let before = tree.compute_root();

    tree.set_storage(&id, slot(1), word(1));
    assert_ne!(
        tree.compute_root(),
        before,
        "a storage write must move the state root"
    );
    assert_consistent(&tree, "storage bound into account leaf");
}

#[test]
fn removing_an_account_drops_its_storage() {
    let mut tree = StateTree::new();
    let id = account_id(1);
    let other = account_id(2);
    tree.insert(Account::with_balance(other, 5));
    let baseline = tree.compute_root();

    tree.insert(Account::with_balance(id, 100));
    for i in 0..8u64 {
        tree.set_storage(&id, slot(i), word(i));
    }
    tree.remove(&id);

    assert_consistent(&tree, "after removing an account with storage");
    assert_eq!(
        tree.compute_root(),
        baseline,
        "removing an account must also retire its storage subtree"
    );
}

#[test]
fn expiry_and_resurrection_stay_consistent() {
    let mut tree = StateTree::new();
    let id = account_id(1);
    let mut account = Account::with_balance(id, 0);
    account.last_touched_slot = 0;
    tree.insert(account.clone());
    tree.set_storage(&id, slot(1), word(1));
    assert_consistent(&tree, "before expiry");

    let storage: BTreeMap<[u8; 32], [u8; 32]> = tree
        .get_account_storage(&id)
        .map(|m| m.iter().map(|(k, v)| (*k, *v)).collect())
        .unwrap_or_default();
    let live_account = tree.get(&id).cloned().expect("account present");

    let stub = tree.expire_account(&id, 1000).expect("expired");
    assert_consistent(&tree, "after expiry");
    assert!(tree.is_stubbed(&id));

    let proof = ResurrectionProof {
        account: live_account,
        storage,
    };
    assert!(proof.verify(&stub));
    tree.resurrect_account(&proof, 1001).expect("resurrected");
    assert_consistent(&tree, "after resurrection");
    assert!(!tree.is_stubbed(&id));
}

#[test]
fn a_live_account_shadows_its_stub() {
    let mut tree = StateTree::new();
    let id = account_id(1);

    tree.insert_stub(AccountStub {
        id_com: id,
        hash: [7u8; 32],
        expired_at_slot: 1,
    });
    assert_consistent(&tree, "stub only");
    let stub_root = tree.compute_root();

    // Inserting a live account for the same id must replace the stub leaf,
    // not add a second one.
    tree.insert(Account::with_balance(id, 42));
    assert_consistent(&tree, "live account over stub");
    assert_ne!(tree.compute_root(), stub_root);
}

#[test]
fn sweep_expired_stays_consistent() {
    let mut tree = StateTree::new();
    for i in 0..40u64 {
        let mut account = Account::with_balance(account_id(i), 0);
        account.last_touched_slot = i;
        tree.insert(account);
    }
    let swept = tree.sweep_expired(1000, 10);
    assert!(swept > 0, "expected some accounts to expire");
    assert_consistent(&tree, "after sweep_expired");
}

#[test]
fn sweep_never_expires_storage_only_system_accounts() {
    use sha2::{Digest, Sha256};
    let mut tree = StateTree::new();
    for tag in [
        &b"ace:vc:trusted-issuer:v1"[..],
        &b"ace:private-note:authority:v1"[..],
    ] {
        let id = AccountId::from_bytes(Sha256::digest(tag).into());
        tree.insert(Account::with_balance(id, 0));
        tree.set_storage(&id, slot(1), word(1));
        assert_eq!(tree.sweep_expired(1000, 10), 0);
        assert_eq!(tree.sweep_expired_bounded(1000, 10, None, 8).0, 0);
        assert!(tree.contains(&id));
        assert_eq!(tree.get_storage(&id, &slot(1)), word(1));
    }
}

#[test]
fn auxiliary_registries_stay_consistent() {
    let mut tree = StateTree::new();

    for i in 0..10u64 {
        tree.hfi_intent_put(slot(i), vec![i as u8; 40]);
        assert_consistent(&tree, &format!("after intent put {i}"));
    }
    for i in 0..5u64 {
        tree.hfi_intent_remove(&slot(i));
        assert_consistent(&tree, &format!("after intent remove {i}"));
    }
    // Removing something that was never there must be a no-op for the root.
    let before = tree.compute_root();
    tree.hfi_intent_remove(&slot(9999));
    assert_eq!(tree.compute_root(), before);

    for i in 0..10u64 {
        let mut bytes = vec![0u8; 96];
        bytes[64..96].copy_from_slice(&word(i));
        tree.hfi_recipient_put(slot(i), word(i), bytes);
        assert_consistent(&tree, &format!("after recipient put {i}"));
    }
    for i in 0..10u64 {
        assert!(tree.zk_replay_consume(slot(i), word(i)));
        assert_consistent(&tree, &format!("after zk replay consume {i}"));
    }
    for i in 0..10u64 {
        assert!(tree.private_note_nullifier_consume(slot(i), word(i)));
        assert_consistent(&tree, &format!("after nullifier consume {i}"));
    }
    for i in 0..10u64 {
        tree.private_note_commitment_append(word(i))
            .expect("append");
        assert_consistent(&tree, &format!("after note append {i}"));
    }
}

#[test]
fn snapshot_and_rollback_restore_the_root() {
    let mut tree = StateTree::new();
    for i in 0..20u64 {
        tree.insert(Account::with_balance(account_id(i), i));
        tree.set_storage(&account_id(i), slot(i), word(i));
    }
    let snapshot = tree.snapshot();
    let root_at_snapshot = tree.compute_root();

    for i in 20..40u64 {
        tree.insert(Account::with_balance(account_id(i), i));
    }
    tree.remove(&account_id(1));
    tree.set_storage(&account_id(2), slot(500), word(500));
    tree.hfi_intent_put(slot(1), vec![1u8; 8]);
    assert_ne!(tree.compute_root(), root_at_snapshot);

    tree.rollback(snapshot);
    assert_eq!(
        tree.compute_root(),
        root_at_snapshot,
        "rollback must restore the Merkle index along with the data"
    );
    assert_consistent(&tree, "after rollback");
}

#[test]
fn commit_does_not_change_the_root() {
    let mut tree = StateTree::new();
    for i in 0..30u64 {
        tree.insert(Account::with_balance(account_id(i), i));
        tree.set_storage(&account_id(i), slot(i), word(i));
    }
    let before = tree.compute_root();

    tree.commit();
    assert_eq!(
        tree.compute_root(),
        before,
        "commit is an optimisation, not a semantic change"
    );
    assert_consistent(&tree, "after commit");

    // And writes after a commit still land.
    tree.insert(Account::with_balance(account_id(99), 1));
    assert_ne!(tree.compute_root(), before);
    assert_consistent(&tree, "write after commit");
}

#[test]
fn root_is_independent_of_the_path_that_produced_it() {
    // Two trees reaching the same logical state by different routes must agree,
    // otherwise nodes replaying history differently would fork.
    let mut direct = StateTree::new();
    for i in 0..30u64 {
        direct.insert(Account::with_balance(account_id(i), 100 + i));
        direct.set_storage(&account_id(i), slot(i), word(i));
    }

    let mut roundabout = StateTree::new();
    // Insert extras, write junk, then walk it all back.
    for i in 0..60u64 {
        roundabout.insert(Account::with_balance(account_id(i), 1));
        roundabout.set_storage(&account_id(i), slot(i), word(999));
    }
    for i in 30..60u64 {
        roundabout.remove(&account_id(i));
    }
    for i in 0..30u64 {
        roundabout.set_storage(&account_id(i), slot(i), word(i));
        if let Some(account) = roundabout.get_mut(&account_id(i)) {
            account.balance = 100 + i;
        }
    }

    assert_eq!(direct.compute_root(), roundabout.compute_root());
}

#[test]
fn randomized_mutation_sequence_stays_consistent() {
    let mut rng = Rng(0xDEADBEEFCAFEBABE);
    let mut tree = StateTree::new();

    for step in 0..3000u64 {
        let id = account_id(rng.below(60));
        match rng.below(9) {
            0 => tree.insert(Account::with_balance(id, rng.below(1_000_000))),
            1 => {
                tree.remove(&id);
            }
            2 => {
                if let Some(account) = tree.get_mut(&id) {
                    account.balance = account.balance.wrapping_add(1);
                    account.last_touched_slot = step;
                }
            }
            3 => tree.set_storage(&id, slot(rng.below(24)), word(rng.next())),
            4 => {
                if tree.contains(&id) {
                    tree.expire_account(&id, step);
                }
            }
            5 => tree.hfi_intent_put(slot(rng.below(20)), vec![rng.next() as u8; 16]),
            6 => {
                tree.hfi_intent_remove(&slot(rng.below(20)));
            }
            7 => {
                tree.zk_replay_consume(slot(rng.below(20)), word(rng.next()));
            }
            _ => {
                tree.private_note_nullifier_consume(slot(rng.below(20)), word(rng.next()));
            }
        }

        // Full cross-check periodically; a per-step check would make this test
        // quadratic without finding anything a windowed check misses.
        if step.is_multiple_of(25) {
            assert_consistent(&tree, &format!("random step {step}"));
        }
    }

    assert_consistent(&tree, "end of random sequence");
}

// ── Inclusion proofs ─────────────────────────────────────────────────────────

#[test]
fn account_proofs_verify_against_the_state_root() {
    let mut tree = StateTree::new();
    for i in 0..100u64 {
        tree.insert(Account::with_balance(account_id(i), i * 7));
    }
    tree.set_storage(&account_id(3), slot(1), word(1));
    let root = tree.compute_root();

    for i in 0..100u64 {
        let proof = tree.account_proof(&account_id(i));
        assert!(proof.verify(&root), "account proof failed for {i}");
        assert!(!proof.is_absence());
        assert_eq!(proof.account.as_ref().map(|a| a.balance), Some(i * 7));
    }
}

#[test]
fn absence_proofs_verify() {
    let mut tree = StateTree::new();
    for i in 0..50u64 {
        tree.insert(Account::with_balance(account_id(i), i));
    }
    let root = tree.compute_root();

    for i in 500..550u64 {
        let proof = tree.account_proof(&account_id(i));
        assert!(proof.is_absence());
        assert!(proof.verify(&root), "absence proof failed for {i}");
    }
}

#[test]
fn a_stubbed_account_still_proves() {
    let mut tree = StateTree::new();
    let id = account_id(1);
    tree.insert(Account::with_balance(id, 0));
    tree.insert(Account::with_balance(account_id(2), 5));
    tree.expire_account(&id, 100);
    let root = tree.compute_root();

    let proof = tree.account_proof(&id);
    assert!(proof.account.is_none());
    assert!(proof.stub.is_some());
    assert!(proof.verify(&root));
}

#[test]
fn a_forged_balance_fails_verification() {
    let mut tree = StateTree::new();
    for i in 0..20u64 {
        tree.insert(Account::with_balance(account_id(i), i));
    }
    let root = tree.compute_root();

    let mut proof = tree.account_proof(&account_id(5));
    assert!(proof.verify(&root));

    // Inflate the balance while keeping the authentication path.
    proof.account.as_mut().expect("account").balance = 999_999;
    assert!(
        !proof.verify(&root),
        "a tampered account must not verify against the honest root"
    );
}

#[test]
fn claiming_absence_for_a_present_account_fails() {
    let mut tree = StateTree::new();
    for i in 0..20u64 {
        tree.insert(Account::with_balance(account_id(i), i));
    }
    let root = tree.compute_root();

    let mut proof = tree.account_proof(&account_id(5));
    proof.account = None;
    proof.stub = None;
    assert!(!proof.verify(&root));
}

#[test]
fn storage_proofs_chain_up_to_the_state_root() {
    let mut tree = StateTree::new();
    let id = account_id(1);
    tree.insert(Account::with_balance(id, 100));
    for i in 0..32u64 {
        tree.set_storage(&id, slot(i), word(i * 3));
    }
    for i in 0..10u64 {
        tree.insert(Account::with_balance(account_id(100 + i), i));
    }
    let root = tree.compute_root();

    // The full light-client path: account proof binds the storage root to the
    // state root, then the storage proof binds the slot to the storage root.
    let account_proof = tree.account_proof(&id);
    assert!(account_proof.verify(&root));

    for i in 0..32u64 {
        let storage_proof = tree.storage_proof(&id, &slot(i));
        assert!(
            storage_proof.verify(&account_proof.storage_root),
            "storage proof failed for slot {i}"
        );
        assert_eq!(storage_proof.value, Some(word(i * 3)));
    }

    // Unwritten slot: provable absence, reading as zero.
    let missing = tree.storage_proof(&id, &slot(9999));
    assert!(missing.verify(&account_proof.storage_root));
    assert_eq!(missing.value, None);
    assert_eq!(missing.value_or_zero(), [0u8; 32]);
}

#[test]
fn a_forged_storage_value_fails_verification() {
    let mut tree = StateTree::new();
    let id = account_id(1);
    tree.insert(Account::with_balance(id, 100));
    for i in 0..16u64 {
        tree.set_storage(&id, slot(i), word(i));
    }
    let account_proof = tree.account_proof(&id);

    let mut proof = tree.storage_proof(&id, &slot(4));
    assert!(proof.verify(&account_proof.storage_root));
    proof.value = Some(word(12345));
    assert!(!proof.verify(&account_proof.storage_root));
}

#[test]
fn proofs_do_not_verify_against_a_later_root() {
    let mut tree = StateTree::new();
    for i in 0..20u64 {
        tree.insert(Account::with_balance(account_id(i), i));
    }
    let proof = tree.account_proof(&account_id(5));
    let root = tree.compute_root();
    assert!(proof.verify(&root));

    tree.insert(Account::with_balance(account_id(5), 12345));
    assert!(
        !proof.verify(&tree.compute_root()),
        "a stale proof must not verify against the updated root"
    );
}

// ── Private-note root: the cached tree must never disagree with a full rebuild ──

/// The note root feeds a state-tree leaf, so a cached value that drifts from
/// the canonical computation would fork the chain just as surely as a bad
/// account leaf.
fn assert_note_root_consistent(tree: &StateTree, context: &str) {
    // `rebuild_root` recomputes the note root the long way, so agreement
    // between the two roots also pins the cached note root.
    assert_eq!(
        tree.compute_root(),
        tree.rebuild_root(),
        "note root cache diverged: {context}"
    );
}

#[test]
fn appending_notes_keeps_the_root_consistent() {
    let mut tree = StateTree::new();
    let mut roots = Vec::new();

    for i in 0..200u64 {
        tree.private_note_commitment_append(word(i))
            .expect("append");
        assert_note_root_consistent(&tree, &format!("after append {i}"));
        roots.push(tree.private_note_root());
    }

    // Every append must move the root — otherwise notes could be replayed.
    let unique: std::collections::BTreeSet<_> = roots.iter().collect();
    assert_eq!(
        unique.len(),
        roots.len(),
        "note root must change per append"
    );
}

#[test]
fn the_cached_note_root_matches_a_fresh_tree() {
    // A tree built by appending and one rebuilt from scratch must agree at
    // every size, including the odd-node cases where a level self-duplicates.
    for n in 0..64u64 {
        let mut appended = StateTree::new();
        for i in 0..n {
            appended
                .private_note_commitment_append(word(i))
                .expect("append");
        }

        let mut rebuilt = StateTree::new();
        for i in 0..n {
            rebuilt
                .private_note_commitment_append(word(i))
                .expect("append");
        }
        rebuilt.rebuild_index();

        assert_eq!(
            appended.private_note_root(),
            rebuilt.private_note_root(),
            "incremental and rebuilt note roots differ at n={n}"
        );
        assert_eq!(appended.compute_root(), rebuilt.compute_root());
    }
}

#[test]
fn out_of_order_restore_still_yields_the_right_root() {
    // RocksDB iterates note commitments in little-endian key order, which is
    // not positional order, so restores can arrive shuffled.
    let mut in_order = StateTree::new();
    for i in 0..40u64 {
        in_order
            .private_note_commitment_append(word(i))
            .expect("append");
    }

    let mut shuffled = StateTree::new();
    for i in (0..40u64).rev() {
        shuffled
            .private_note_commitment_restore(i, word(i))
            .expect("restore");
    }
    assert_eq!(
        shuffled.private_note_root(),
        in_order.private_note_root(),
        "a shuffled restore must still produce the canonical root"
    );
    assert_note_root_consistent(&shuffled, "after out-of-order restore");

    // And rebuilding the index must not change the answer.
    shuffled.rebuild_index();
    assert_eq!(shuffled.private_note_root(), in_order.private_note_root());
    assert_note_root_consistent(&shuffled, "after rebuild following restore");
}

#[test]
fn appends_after_a_restore_stay_correct() {
    let mut tree = StateTree::new();
    for i in (0..10u64).rev() {
        tree.private_note_commitment_restore(i, word(i))
            .expect("restore");
    }
    tree.rebuild_index();

    for i in 10..30u64 {
        tree.private_note_commitment_append(word(i))
            .expect("append");
        assert_note_root_consistent(&tree, &format!("append {i} after restore"));
    }

    let mut reference = StateTree::new();
    for i in 0..30u64 {
        reference
            .private_note_commitment_append(word(i))
            .expect("append");
    }
    assert_eq!(tree.private_note_root(), reference.private_note_root());
}

#[test]
fn note_merkle_paths_still_verify_against_the_cached_root() {
    let mut tree = StateTree::new();
    for i in 0..37u64 {
        tree.private_note_commitment_append(word(i))
            .expect("append");
    }
    let root = tree.private_note_root();

    for position in 0..37u64 {
        let path = tree
            .private_note_merkle_path(position)
            .expect("path for a known position");
        // Fold the authentication path back up to the root with the hashes the
        // tree is actually built from. Restating them here - as a SHA-256
        // leaf tag and a bare SHA-256 parent - is what let this test go on
        // asserting the pre-Poseidon2 tree after the tree moved: it checked a
        // different relation than the implementation computes, so it failed
        // without anything being wrong with the path.
        //
        // The move to Poseidon2 is not incidental. The spend circuit proves
        // membership in this tree, and a SHA-256 path is prohibitively
        // expensive to prove, so the node and the circuit have to agree on a
        // hash both can compute.
        let mut current = private_note_leaf(position, word(position));
        for (sibling, sibling_is_right) in path {
            current = if sibling_is_right {
                private_note_parent(current, sibling)
            } else {
                private_note_parent(sibling, current)
            };
        }
        assert_eq!(current, root, "merkle path failed for position {position}");
    }
}

#[test]
fn note_cache_survives_snapshot_and_rollback() {
    let mut tree = StateTree::new();
    for i in 0..16u64 {
        tree.private_note_commitment_append(word(i))
            .expect("append");
    }
    let snapshot = tree.snapshot();
    let root_at_snapshot = tree.compute_root();

    for i in 16..32u64 {
        tree.private_note_commitment_append(word(i))
            .expect("append");
    }
    assert_ne!(tree.compute_root(), root_at_snapshot);

    tree.rollback(snapshot);
    assert_eq!(tree.compute_root(), root_at_snapshot);
    assert_note_root_consistent(&tree, "after rollback");
}
