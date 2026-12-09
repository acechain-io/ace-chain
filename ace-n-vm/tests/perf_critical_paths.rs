//! Critical-path performance and parallelism-shape guards.
//!
//! These tests are intentionally dual-purpose:
//! 1. **Shape**: catch scheduler write-set regressions that silently serialize
//!    blocks (the highest-impact class of "perf bug" on testnet vs older tips).
//! 2. **Relative timing**: catch accidental O(n²) / pathological slowdowns
//!    without relying on absolute wall-clock budgets that flake on CI.
//!
//! Absolute microbenches belong in optional `[[bench]]` targets later; keep
//! these always-on so `cargo test -p ace-n-vm` fails closed on regressions.

use std::time::Instant;

use ace_model::account::AccountId;
use ace_n_vm::scheduler::{build_batches, extract_write_set, WriteSet};
use ace_n_vm::svm::programs::{
    build_mint_to_payload, build_transfer_owner_payload, TOKEN_PROGRAM_ID,
};
use ace_n_vm::token_runtime::token_program_account_id;
use ace_runtime::crypto::attestation::make_credential;
use ace_runtime::types::attestation::{Attestation, Domain};
use ace_runtime::types::transaction::Transaction;
use sha2::{Digest, Sha256};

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

fn sender(i: u32) -> [u8; 32] {
    let mut id = [0u8; 32];
    id[..4].copy_from_slice(&i.to_le_bytes());
    id[31] = 0xA1;
    id
}

fn recipient(i: u32) -> AccountId {
    let mut id = [0u8; 32];
    id[..4].copy_from_slice(&i.to_le_bytes());
    id[31] = 0xB2;
    AccountId::from_bytes(id)
}

fn mint(i: u32) -> [u8; 32] {
    let mut id = [0u8; 32];
    id[..4].copy_from_slice(&i.to_le_bytes());
    id[31] = 0xC3;
    id
}

fn native_transfer(i: u32) -> Transaction {
    let to = recipient(i);
    let mut p = vec![0x01];
    p.extend_from_slice(&0u64.to_le_bytes());
    p.extend_from_slice(to.as_bytes());
    p.extend_from_slice(&1u64.to_le_bytes());
    make_tx(sender(i), p)
}

fn svm_system_transfer(i: u32) -> Transaction {
    let to = recipient(i);
    let mut p = vec![0x21];
    p.extend_from_slice(&0u64.to_le_bytes());
    p.extend_from_slice(to.as_bytes());
    p.extend_from_slice(&1u64.to_le_bytes());
    make_tx(sender(i), p)
}

fn token_transfer(i: u32) -> Transaction {
    let payload = build_transfer_owner_payload(&mint(i), recipient(i).as_bytes(), 1);
    make_tx(sender(i), payload)
}

fn token_mint(i: u32) -> Transaction {
    let payload = build_mint_to_payload(&mint(i), recipient(i).as_bytes(), 1);
    make_tx(sender(i), payload)
}

fn bvm_transfer(i: u32) -> Transaction {
    let to = recipient(i);
    let mut p = vec![0x30];
    p.extend_from_slice(&0u64.to_le_bytes());
    p.extend_from_slice(to.as_bytes());
    p.extend_from_slice(&1u64.to_le_bytes());
    make_tx(sender(i), p)
}

fn batch_stats(txs: &[Transaction]) -> (usize, usize, f64) {
    let batches = build_batches(txs);
    let n = batches.len().max(1);
    let singles = batches.iter().filter(|b| b.tx_indices.len() == 1).count();
    let avg = txs.len() as f64 / n as f64;
    (batches.len(), singles, avg)
}

#[test]
fn native_transfers_pack_into_few_parallel_batches() {
    const N: u32 = 256;
    let txs: Vec<_> = (0..N).map(native_transfer).collect();
    let (batches, singles, avg) = batch_stats(&txs);
    // Disjoint sender/recipient pairs must largely co-schedule.
    assert!(
        batches <= 8,
        "native transfers over-serialized: {batches} batches (avg {avg:.2}, singles {singles})"
    );
    assert!(
        avg >= 16.0,
        "native parallel packing too weak: avg txs/batch {avg:.2}"
    );
}

#[test]
fn svm_system_transfers_remain_parallelizable() {
    const N: u32 = 256;
    let txs: Vec<_> = (0..N).map(svm_system_transfer).collect();
    let (batches, _singles, avg) = batch_stats(&txs);
    assert!(
        batches <= 8,
        "SVM 0x21 system transfers over-serialized: {batches} batches"
    );
    assert!(
        avg >= 16.0,
        "SVM system transfer packing weak: avg {avg:.2}"
    );
}

#[test]
fn token_program_transfers_pack_when_mints_and_owners_disjoint() {
    // Disjoint TransferOwnerBalance invokes must not serialize on the shared
    // ledger account — they declare slot-level locks instead.
    const N: u32 = 64;
    let txs: Vec<_> = (0..N).map(token_transfer).collect();

    for tx in &txs {
        match extract_write_set(tx) {
            WriteSet::AccountsWithSlots { accounts, slots } => {
                assert!(
                    !accounts.contains(&token_program_account_id()),
                    "transfer must not put token_program in accounts meta"
                );
                assert!(
                    slots.contains_key(&token_program_account_id()),
                    "transfer must declare token_program storage slots"
                );
                assert_eq!(
                    token_program_account_id().as_bytes(),
                    &TOKEN_PROGRAM_ID,
                    "ledger account id must track TOKEN_PROGRAM_ID"
                );
            }
            WriteSet::Accounts(_) => panic!("token transfer should be AccountsWithSlots"),
            WriteSet::Global => panic!("token transfer should not be Global"),
        }
    }

    let (batches, _singles, avg) = batch_stats(&txs);
    assert!(
        batches <= 8,
        "disjoint token transfers over-serialized: {batches} batches (avg {avg:.2})"
    );
    assert!(
        avg >= 4.0,
        "token transfer packing too weak: avg txs/batch {avg:.2}"
    );
}

#[test]
fn bvm_transfers_are_forced_global_and_serialize() {
    const N: u32 = 64;
    let txs: Vec<_> = (0..N).map(bvm_transfer).collect();
    for tx in &txs {
        assert!(
            matches!(extract_write_set(tx), WriteSet::Global),
            "BVM 0x30 must be Global (outpoint registry)"
        );
    }
    let (batches, singles, _) = batch_stats(&txs);
    assert_eq!(batches, N as usize);
    assert_eq!(singles, N as usize);
}

#[test]
fn extract_write_set_throughput_stays_linearish() {
    // Warm + measure; catch accidental per-tx quadratic scans in extraction.
    let small: Vec<_> = (0..200u32).map(native_transfer).collect();
    let large: Vec<_> = (0..2000u32).map(native_transfer).collect();

    let t0 = Instant::now();
    for tx in &small {
        let _ = extract_write_set(tx);
    }
    let small_ns = t0.elapsed().as_nanos().max(1);

    let t1 = Instant::now();
    for tx in &large {
        let _ = extract_write_set(tx);
    }
    let large_ns = t1.elapsed().as_nanos().max(1);

    let ratio = (large_ns as f64 / small_ns as f64) / (large.len() as f64 / small.len() as f64);
    // Allow generous jitter; fail only on clearly super-linear blowups.
    assert!(
        ratio < 8.0,
        "extract_write_set scaling suspicious: normalized ratio {ratio:.2} \
         (small={small_ns}ns, large={large_ns}ns)"
    );
}

#[test]
fn build_batches_token_mints_pack_by_mint_supply_slot() {
    // MintToOwner locks its mint's supply slot, not the whole token ledger.
    const N: u32 = 512;
    let disjoint: Vec<_> = (0..N).map(token_mint).collect();
    let same_mint: Vec<_> = (0..N)
        .map(|i| {
            make_tx(
                sender(i),
                build_mint_to_payload(&mint(0), recipient(i).as_bytes(), 1),
            )
        })
        .collect();

    let disjoint_batches = build_batches(&disjoint);
    let same_mint_batches = build_batches(&same_mint);

    assert!(
        disjoint_batches.len() * 8 < same_mint_batches.len(),
        "disjoint mints should pack far denser than one mint: disjoint={}, same={}",
        disjoint_batches.len(),
        same_mint_batches.len()
    );
    assert_eq!(same_mint_batches.len(), N as usize);
}

#[test]
fn empty_account_custom_sbpf_invoke_is_global() {
    // Empty metas may call ace_token_transfer → scheduler forces Global.
    let mut program_id = [0x55u8; 32];
    program_id[0] = 0x20; // ensure not system/token builtin ids
    let mut payload = vec![0x20];
    payload.extend_from_slice(&program_id);
    payload.push(0); // num_accounts
    payload.extend_from_slice(&[1, 2, 3, 4]);
    let tx = make_tx(sender(9), payload);
    assert!(
        matches!(extract_write_set(&tx), WriteSet::Global),
        "custom SBPF with empty accounts must be Global"
    );
}

#[test]
fn mixed_block_reports_global_fraction() {
    // Sanity metric for operators: mixed blocks should still keep a large
    // native parallel region; Global-only opcodes must not dominate by accident.
    let mut txs = Vec::new();
    for i in 0..200u32 {
        txs.push(native_transfer(i));
    }
    for i in 0..20u32 {
        txs.push(bvm_transfer(1000 + i));
    }
    for i in 0..20u32 {
        txs.push(token_transfer(2000 + i));
    }

    let global = txs
        .iter()
        .filter(|tx| matches!(extract_write_set(tx), WriteSet::Global))
        .count();
    let (batches, _, avg) = batch_stats(&txs);
    assert_eq!(
        global, 20,
        "only BVM transfers should be Global in this mix"
    );
    assert!(
        batches < 80,
        "mixed block over-serialized: {batches} batches (avg {avg:.2})"
    );
}
