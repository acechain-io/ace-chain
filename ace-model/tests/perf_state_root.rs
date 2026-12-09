//! State-root critical-path performance guards.
//!
//! The incremental SMT must stay asymptotically cheaper than a full rebuild.
//! Absolute nanosecond budgets are avoided; we assert relative ratios that
//! catch accidental return to O(n) full rehash on the hot `compute_root` path.
//!
//! These tests populate thousands of `im::OrdMap` / SMT nodes. Debug Drop and
//! `build_subtree` are recursive, so they run on an explicit 16 MiB stack
//! (CI also sets `RUST_MIN_STACK`).

use std::time::Instant;

use ace_model::account::{Account, AccountId};
use ace_model::state_tree::StateTree;

const LARGE_STACK: usize = 16 * 1024 * 1024;

fn with_large_stack(test: impl FnOnce() + Send + 'static) {
    let result = std::thread::Builder::new()
        .name("perf_state_root".into())
        .stack_size(LARGE_STACK)
        .spawn(test)
        .expect("spawn large-stack perf_state_root thread")
        .join();
    if let Err(panic) = result {
        std::panic::resume_unwind(panic);
    }
}

fn account_id(seed: u64) -> AccountId {
    let mut bytes = [0u8; 32];
    bytes[..8].copy_from_slice(&seed.to_le_bytes());
    bytes[31] = (seed % 251) as u8;
    AccountId::from_bytes(bytes)
}

fn populate(n: u64) -> StateTree {
    let mut tree = StateTree::new();
    for i in 0..n {
        tree.insert(Account::with_balance(account_id(i), i + 1));
    }
    tree.commit();
    tree
}

#[test]
fn incremental_root_beats_full_rebuild_on_large_tree() {
    with_large_stack(|| {
        let mut tree = populate(4_000);

        // Touch a small dirty set — the common post-block pattern.
        for i in 0..32u64 {
            let id = account_id(i);
            if let Some(acct) = tree.get_mut(&id) {
                acct.balance = acct.balance.saturating_add(1);
            }
        }

        let t0 = Instant::now();
        let incremental = tree.compute_root();
        let incremental_ns = t0.elapsed().as_nanos().max(1);

        let t1 = Instant::now();
        let rebuilt = tree.rebuild_root();
        let rebuild_ns = t1.elapsed().as_nanos().max(1);

        assert_eq!(incremental, rebuilt, "perf guard must not fork roots");
        assert!(
            incremental_ns * 3 < rebuild_ns,
            "incremental compute_root should be clearly cheaper than rebuild on dirty subset: \
             incremental={incremental_ns}ns rebuild={rebuild_ns}ns"
        );
    });
}

#[test]
fn commit_then_compute_root_scales_with_dirty_not_total() {
    with_large_stack(|| {
        let mut tree = populate(3_000);

        for i in 0..16u64 {
            let id = account_id(1000 + i);
            if let Some(acct) = tree.get_mut(&id) {
                acct.balance = acct.balance.saturating_add(7);
            }
        }
        let t_dirty = Instant::now();
        tree.commit();
        let _ = tree.compute_root();
        let dirty_ns = t_dirty.elapsed().as_nanos().max(1);

        // The guard is "commit+root stays proportional to the dirty set, not the
        // whole tree", so measure it against an actual full rebuild rather than an
        // absolute budget. A clean-root read is not a usable baseline: it is a
        // cached-hash lookup (~1us) while this path does real SMT work, so the old
        // `clean_ns * 500` ratio degenerated into a fixed 5ms floor that sits
        // inside this operation's normal range on some hardware.
        let t_rebuild = Instant::now();
        let _ = tree.rebuild_root();
        let rebuild_ns = t_rebuild.elapsed().as_nanos().max(1);

        // Measured headroom is ~58x at 3k accounts and grows with tree size; a
        // regression to O(n) full rehash would drop this to ~1x.
        assert!(
            dirty_ns.saturating_mul(10) < rebuild_ns,
            "commit+root after 16 dirty accounts looks like a full rebuild: \
             dirty={dirty_ns}ns rebuild={rebuild_ns}ns"
        );
    });
}

#[test]
fn many_independent_updates_keep_root_consistent_and_bounded() {
    with_large_stack(|| {
        let mut tree = populate(1_000);
        let start = Instant::now();
        for round in 0..50u64 {
            for i in 0..20u64 {
                let id = account_id((round * 20 + i) % 1_000);
                if let Some(acct) = tree.get_mut(&id) {
                    acct.balance = acct.balance.saturating_add(1);
                }
            }
            tree.commit();
            let root = tree.compute_root();
            assert_eq!(root, tree.rebuild_root());
        }
        let elapsed = start.elapsed();
        // Soft ceiling: 50 rounds × 20 updates on 1k accounts should finish quickly
        // even in debug. If this trips, something quadratic landed on the hot path.
        assert!(
            elapsed.as_secs() < 20,
            "incremental update loop too slow in debug: {elapsed:?}"
        );
    });
}
