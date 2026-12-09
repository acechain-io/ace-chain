//! Hot-path microbench: `build_batches` over 256 disjoint native transfers.
//!
//! Shape guards live in `tests/perf_baselines.rs`; this criterion target is for
//! optional nightly L3 absolute timing (`scripts/check-l3-bench-criterion.sh`).

use ace_model::account::AccountId;
use ace_n_vm::scheduler::build_batches;
use ace_runtime::crypto::attestation::make_credential;
use ace_runtime::types::attestation::{Attestation, Domain};
use ace_runtime::types::transaction::Transaction;
use criterion::{black_box, criterion_group, criterion_main, Criterion};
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

fn sid(tag: u8, i: u32) -> [u8; 32] {
    let mut id = [0u8; 32];
    id[0] = tag;
    id[1..5].copy_from_slice(&i.to_le_bytes());
    id
}

fn native_256() -> Vec<Transaction> {
    (0..256u32)
        .map(|i| {
            let to = AccountId::from_bytes(sid(0x22, i));
            let mut p = vec![0x01];
            p.extend_from_slice(&0u64.to_le_bytes());
            p.extend_from_slice(to.as_bytes());
            p.extend_from_slice(&1u64.to_le_bytes());
            make_tx(sid(0x11, i), p)
        })
        .collect()
}

fn bench_build_batches(c: &mut Criterion) {
    let txs = native_256();
    c.bench_function("build_batches_256_native", |b| {
        b.iter(|| {
            let batches = build_batches(black_box(&txs));
            black_box(batches.len())
        })
    });
}

criterion_group!(benches, bench_build_batches);
criterion_main!(benches);
