//! Golden performance baselines for hot-path packing and relative cost.
//!
//! These are the **L1/L2** guards described in `docs/PERF_REGRESSION_GUARDS.md`.
//! Prefer structural assertions over absolute nanoseconds. When intentional
//! write-set changes alter packing density, update the constants below with a
//! PR-linked comment — do not silently loosen ratios.

use std::time::Instant;

use ace_model::account::{Account, AccountId};
use ace_model::state_tree::StateTree;
use ace_n_vm::dispatcher::NVm;
use ace_n_vm::scheduler::{build_batches, extract_write_set, WriteSet};
use ace_n_vm::svm::programs::{build_mint_to_payload, build_transfer_owner_payload};
use ace_runtime::crypto::attestation::{auth_public_key_from_seed, make_credential};
use ace_runtime::crypto::TaggedPubkey;
use ace_runtime::types::attestation::{Attestation, Domain};
use ace_runtime::types::transaction::Transaction;
use sha2::{Digest, Sha256};

// ── Golden thresholds (intentional cliffs documented in PERF_REGRESSION_GUARDS) ──

/// 256 disjoint native transfers must pack into this many batches or fewer.
const NATIVE_256_MAX_BATCHES: usize = 8;
/// Minimum average txs per batch for the same fixture.
const NATIVE_256_MIN_AVG: f64 = 16.0;
/// Disjoint Token Program TransferOwnerBalance invokes pack via slot locks.
const TOKEN_TRANSFER_64_MAX_BATCHES: usize = 8;
const TOKEN_TRANSFER_64_MIN_AVG: f64 = 4.0;
/// Disjoint MintToOwner invokes pack via their mint supply slot locks.
const TOKEN_MINT_64_MAX_BATCHES: usize = 8;
/// BVM transfers are Global → one batch per tx.
const BVM_64_EXPECTED_BATCHES: usize = 64;
/// Disjoint Move `token_transfer` calls pack via ledger slot locks.
const MOVE_TOKEN_32_MAX_BATCHES: usize = 4;

fn auth_pubkey(seed: [u8; 32]) -> TaggedPubkey {
    auth_public_key_from_seed(&seed)
}

fn make_tx(sender_id: [u8; 32], payload: Vec<u8>) -> Transaction {
    let mut hasher = Sha256::new();
    hasher.update(&payload);
    let mut obj_hash = [0u8; 32];
    obj_hash.copy_from_slice(&hasher.finalize());
    let domain = Domain::new(1, 0);
    let credential = make_credential(&sender_id, &obj_hash, &sender_id, &domain, &[0u8; 16]);
    Transaction::new(
        payload,
        Attestation {
            obj_hash,
            idcom: sender_id,
            domain,
            context_tag: [0u8; 16],
            credential,
        },
    )
}

fn sid(tag: u8, i: u32) -> [u8; 32] {
    let mut id = [0u8; 32];
    id[0] = tag;
    id[1..5].copy_from_slice(&i.to_le_bytes());
    id
}

fn aid(tag: u8, i: u32) -> AccountId {
    AccountId::from_bytes(sid(tag, i))
}

fn native(i: u32) -> Transaction {
    let mut p = vec![0x01];
    p.extend_from_slice(&0u64.to_le_bytes());
    p.extend_from_slice(aid(0x22, i).as_bytes());
    p.extend_from_slice(&1u64.to_le_bytes());
    make_tx(sid(0x11, i), p)
}

fn token_transfer(i: u32) -> Transaction {
    let mint = sid(0xC3, i);
    make_tx(
        sid(0x11, i),
        build_transfer_owner_payload(&mint, aid(0x22, i).as_bytes(), 1),
    )
}

fn token_mint(i: u32) -> Transaction {
    let mint = sid(0xC3, i);
    make_tx(
        sid(0x11, i),
        build_mint_to_payload(&mint, aid(0x22, i).as_bytes(), 1),
    )
}

fn bvm(i: u32) -> Transaction {
    let mut p = vec![0x30];
    p.extend_from_slice(&0u64.to_le_bytes());
    p.extend_from_slice(aid(0x22, i).as_bytes());
    p.extend_from_slice(&1u64.to_le_bytes());
    make_tx(sid(0x11, i), p)
}

/// Move `token_transfer` payload — slot-locked on the shared mint ledger.
fn move_token_transfer(i: u32) -> Transaction {
    let recipient = aid(0x22, i);
    let mint = sid(0xC4, i);
    let mut p = vec![0x50];
    p.extend_from_slice(&0u64.to_le_bytes());
    p.extend_from_slice(&[0u8; 32]); // module_addr
    let mut module_name = [0u8; 32];
    module_name[..4].copy_from_slice(b"obtc");
    p.extend_from_slice(&module_name);
    let func = b"token_transfer";
    p.extend_from_slice(&(func.len() as u16).to_le_bytes());
    p.extend_from_slice(func);
    p.extend_from_slice(&3u16.to_le_bytes()); // args_count
    p.push(0x05); // Address tag — recipient
    p.extend_from_slice(recipient.as_bytes());
    p.push(0x05); // Address tag — mint
    p.extend_from_slice(&mint);
    p.push(0x03); // U64 tag — amount (Move arg encoding)
    p.extend_from_slice(&1u64.to_le_bytes());
    make_tx(sid(0x11, i), p)
}

fn batch_count(txs: &[Transaction]) -> (usize, f64) {
    let batches = build_batches(txs);
    let n = batches.len().max(1);
    (batches.len(), txs.len() as f64 / n as f64)
}

#[test]
fn baseline_native_packing_256() {
    let txs: Vec<_> = (0..256).map(native).collect();
    let (batches, avg) = batch_count(&txs);
    assert!(
        batches <= NATIVE_256_MAX_BATCHES,
        "native packing regression: {batches} batches (max {NATIVE_256_MAX_BATCHES}), avg {avg:.2}"
    );
    assert!(
        avg >= NATIVE_256_MIN_AVG,
        "native avg packing regression: {avg:.2} (min {NATIVE_256_MIN_AVG})"
    );
}

#[test]
fn baseline_token_transfers_pack_when_disjoint_64() {
    let txs: Vec<_> = (0..64).map(token_transfer).collect();
    let (batches, avg) = batch_count(&txs);
    assert!(
        batches <= TOKEN_TRANSFER_64_MAX_BATCHES,
        "token transfer packing regression: {batches} batches (max {TOKEN_TRANSFER_64_MAX_BATCHES}); update PERF_REGRESSION_GUARDS.md if intentional"
    );
    assert!(
        avg >= TOKEN_TRANSFER_64_MIN_AVG,
        "token transfer avg packing regression: {avg:.2} (min {TOKEN_TRANSFER_64_MIN_AVG})"
    );
}

#[test]
fn baseline_token_mint_disjoint_mints_pack_64() {
    let txs: Vec<_> = (0..64).map(token_mint).collect();
    let (batches, _) = batch_count(&txs);
    assert!(
        batches <= TOKEN_MINT_64_MAX_BATCHES,
        "token mint packing regressed: {batches} batches; update PERF_REGRESSION_GUARDS.md if intentional"
    );
}

#[test]
fn baseline_bvm_global_serializes_64() {
    let txs: Vec<_> = (0..64).map(bvm).collect();
    for tx in &txs {
        assert!(matches!(extract_write_set(tx), WriteSet::Global));
    }
    let (batches, _) = batch_count(&txs);
    assert_eq!(batches, BVM_64_EXPECTED_BATCHES);
}

#[test]
fn baseline_move_token_transfer_slot_locks_pack_32() {
    let txs: Vec<_> = (0..32).map(move_token_transfer).collect();
    for tx in &txs {
        assert!(
            matches!(extract_write_set(tx), WriteSet::AccountsWithSlots { .. }),
            "Move token_transfer must use ledger slot locks"
        );
    }
    let (batches, _) = batch_count(&txs);
    assert!(
        batches <= MOVE_TOKEN_32_MAX_BATCHES,
        "Move token_transfer packing regressed: {batches} batches; update PERF_REGRESSION_GUARDS.md if intentional"
    );
}

#[test]
fn baseline_mixed_block_keeps_native_parallel_region() {
    let mut txs = Vec::new();
    for i in 0..200 {
        txs.push(native(i));
    }
    for i in 0..20 {
        txs.push(bvm(1000 + i));
    }
    for i in 0..20 {
        txs.push(token_mint(2000 + i));
    }
    let global = txs
        .iter()
        .filter(|tx| matches!(extract_write_set(tx), WriteSet::Global))
        .count();
    let (batches, avg) = batch_count(&txs);
    assert_eq!(global, 20, "only BVM should be Global in this fixture");
    // Token mints add ~20 singleton batches; natives should still pack densely.
    assert!(
        batches < 80,
        "mixed-block packing regression: {batches} batches avg {avg:.2}"
    );
}

#[test]
fn relative_serial_execution_scales_near_linear() {
    let build_state = |n: u32| {
        let mut state = StateTree::new();
        for i in 0..n {
            let from = aid(0x31, i);
            let to = aid(0x32, i);
            state.insert(Account::with_auth(from, 50_000, auth_pubkey(from.0)));
            state.insert(Account::with_auth(to, 0, auth_pubkey(to.0)));
        }
        state.commit();
        state
    };
    let mk = |n: u32| -> Vec<Transaction> {
        (0..n)
            .map(|i| {
                let mut p = vec![0x01];
                p.extend_from_slice(&0u64.to_le_bytes());
                p.extend_from_slice(aid(0x32, i).as_bytes());
                p.extend_from_slice(&1u64.to_le_bytes());
                make_tx(sid(0x31, i), p)
            })
            .collect()
    };

    let vm = NVm::with_defaults();
    let small_n = 40u32;
    let large_n = 160u32;
    let mut small_state = build_state(small_n);
    let small_txs = mk(small_n);
    let t0 = Instant::now();
    let _ = vm.execute_block(&mut small_state, &small_txs, 0, 0);
    let small_ns = t0.elapsed().as_nanos().max(1);

    let mut large_state = build_state(large_n);
    let large_txs = mk(large_n);
    let t1 = Instant::now();
    let _ = vm.execute_block(&mut large_state, &large_txs, 0, 0);
    let large_ns = t1.elapsed().as_nanos().max(1);

    let size_ratio = large_n as f64 / small_n as f64;
    let time_ratio = large_ns as f64 / small_ns as f64;
    let normalized = time_ratio / size_ratio;
    assert!(
        normalized < 6.0,
        "serial execute_block scaling suspicious: normalized={normalized:.2} \
         (small={small_ns}ns large={large_ns}ns)"
    );
}

#[test]
fn relative_dirty_root_scales_with_dirty_count() {
    let mut tree = StateTree::new();
    for i in 0..2_000u64 {
        let mut bytes = [0u8; 32];
        bytes[..8].copy_from_slice(&i.to_le_bytes());
        tree.insert(Account::with_balance(AccountId::from_bytes(bytes), i + 1));
    }
    tree.commit();

    let touch = |tree: &mut StateTree, count: u64| {
        for i in 0..count {
            let mut bytes = [0u8; 32];
            bytes[..8].copy_from_slice(&i.to_le_bytes());
            let id = AccountId::from_bytes(bytes);
            if let Some(acct) = tree.get_mut(&id) {
                acct.balance = acct.balance.saturating_add(1);
            }
        }
    };

    let mut a = tree.clone();
    touch(&mut a, 8);
    let t0 = Instant::now();
    a.commit();
    let _ = a.compute_root();
    let small_ns = t0.elapsed().as_nanos().max(1);

    let mut b = tree.clone();
    touch(&mut b, 64);
    let t1 = Instant::now();
    b.commit();
    let _ = b.compute_root();
    let large_ns = t1.elapsed().as_nanos().max(1);

    // 8× more dirty accounts should not cost 80× if incremental SMT holds.
    let normalized = (large_ns as f64 / small_ns as f64) / 8.0;
    assert!(
        normalized < 12.0,
        "dirty-root scaling looks like full rehash: normalized={normalized:.2} \
         small={small_ns}ns large={large_ns}ns"
    );
}
