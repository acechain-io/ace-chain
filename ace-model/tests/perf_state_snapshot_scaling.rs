//! L2 relative-scaling guard: the per-transaction `StateTree::snapshot()` that
//! block execution takes must not make a block quadratic in its own length.
//!
//! `execute_transactions_with_fees` snapshots (single-tx batches) or clones
//! (parallel batches) the tree once per transaction, so a second owner of the
//! tree's shared fields is live for every write of the block.  Any field that
//! deep-copies on first write after sharing — a plain `Arc<BTreeSet>` whose
//! contents accumulate across the block, for example — turns one block into
//! O(txs × keys touched so far).
//!
//! The guard is relative, not absolute: it compares per-tx cost in the first
//! tenth of a block against the last tenth of a much longer block, so it stays
//! meaningful on a shared CI runner.  See `docs/PERF_REGRESSION_GUARDS.md` (L2).
use ace_model::account::Account;
use ace_model::state_tree::StateTree;
use ace_model::AccountId;
use std::time::Instant;

const ACCOUNTS: u64 = 50_000;

fn id(i: u64) -> AccountId {
    let mut b = [0u8; 32];
    b[..8].copy_from_slice(&i.to_le_bytes());
    AccountId::from_bytes(b)
}

fn seeded_tree() -> StateTree {
    // Debug builds of `im::OrdMap` can exhaust the small default libtest
    // worker stack while constructing this deliberately large fixture. Keep
    // fixture setup outside the measured section and preserve its full size.
    std::thread::Builder::new()
        .name("snapshot-scaling-fixture".into())
        .stack_size(16 * 1024 * 1024)
        .spawn(|| {
            let mut tree = StateTree::new();
            for i in 0..ACCOUNTS {
                tree.insert(Account::with_balance(id(i), 1_000_000));
            }
            tree.commit();
            let _ = tree.take_persist_delta();
            tree
        })
        .expect("spawn snapshot scaling fixture")
        .join()
        .expect("build snapshot scaling fixture")
}

/// Execute `n` transfer-shaped writes, each under its own snapshot, and return
/// (mean us/tx over the first tenth, mean us/tx over the last tenth).
fn block_edges(n: u64) -> (f64, f64) {
    let mut tree = seeded_tree();
    let chunk = (n / 10).max(1);
    let (mut first, mut last) = (0.0f64, 0.0f64);
    for t in 0..n {
        let started = Instant::now();
        let snapshot = tree.snapshot();
        let from = id((t * 7919) % ACCOUNTS);
        let to = id((t * 7919 + 1) % ACCOUNTS);
        if let Some(a) = tree.get_mut(&from) {
            a.balance = a.balance.saturating_sub(1);
        }
        if let Some(b) = tree.get_mut(&to) {
            b.balance = b.balance.saturating_add(1);
        }
        drop(snapshot);
        let us = started.elapsed().as_secs_f64() * 1e6;
        if t < chunk {
            first += us;
        }
        if t >= n - chunk {
            last += us;
        }
    }
    (first / chunk as f64, last / chunk as f64)
}

/// Per-tx cost must not grow as the block gets longer.
///
/// Before `DirtyKeys` used structurally shared sets this drifted ~21× across a
/// 40 000-tx block (66 us/tx early, 1 386 us/tx late) and the same block took
/// 37 s instead of 0.9 s.
#[test]
fn per_tx_snapshot_cost_does_not_grow_within_a_block() {
    let (first, last) = block_edges(20_000);
    let drift = last / first.max(1e-9);
    assert!(
        drift < 4.0,
        "per-tx snapshot cost grew {drift:.1}x across one block \
         (first tenth {first:.2} us/tx, last tenth {last:.2} us/tx); \
         a StateTree field is deep-copying on first write after snapshot"
    );
}

/// A 10x longer block must cost roughly 10x, not 100x.
#[test]
fn block_cost_is_near_linear_in_block_length() {
    let short = {
        let (f, l) = block_edges(2_000);
        (f + l) / 2.0
    };
    let long = {
        let (f, l) = block_edges(20_000);
        (f + l) / 2.0
    };
    let ratio = long / short.max(1e-9);
    assert!(
        ratio < 4.0,
        "mean per-tx cost rose {ratio:.1}x when the block grew 10x \
         ({short:.2} us/tx at 2 000 txs, {long:.2} us/tx at 20 000 txs)"
    );
}
