//! Receive-policy hot-path microbenchmarks.
//!
//! Setup and state cloning are excluded from the timed region.  The isolated
//! checks measure the fixed cost added to every inbound credit; the complete
//! operation benchmarks put that cost in context for native, token and NFT
//! transfers.

use ace_engine::receive_policy::{
    check_credit, set_allowed, set_mode, StakeParams, MODE_ALLOWLIST_ONLY,
};
use ace_engine::transfer::transfer;
use ace_model::account::{Account, AccountId};
use ace_model::state_tree::StateTree;
use ace_n_vm::{nft_runtime, token_runtime};
use criterion::{black_box, criterion_group, criterion_main, BatchSize, Criterion};

const ZERO_STAKE: StakeParams = StakeParams {
    stake: 0,
    unbond_slots: 0,
};

fn account(tag: u8) -> AccountId {
    AccountId::from_bytes([tag; 32])
}

fn open_state() -> (StateTree, AccountId, AccountId) {
    (StateTree::new(), account(1), account(2))
}

fn allowlisted_state() -> (StateTree, AccountId, AccountId) {
    let sender = account(1);
    let owner = account(2);
    let mut state = StateTree::new();
    state.insert(Account::with_balance(owner, 1));
    set_mode(
        &mut state,
        &owner,
        MODE_ALLOWLIST_ONLY,
        0,
        &ZERO_STAKE,
    )
    .unwrap();
    set_allowed(&mut state, &owner, &sender, true).unwrap();
    (state, sender, owner)
}

fn native_state() -> (StateTree, AccountId, AccountId) {
    let from = account(1);
    let to = account(2);
    let mut state = StateTree::new();
    state.insert(Account::with_balance(from, 1_000_000));
    state.insert(Account::with_balance(to, 0));
    (state, from, to)
}

fn token_state() -> (StateTree, [u8; 32], AccountId, AccountId) {
    let authority = account(9);
    let from = account(1);
    let to = account(2);
    let mint = [0x44; 32];
    let mut state = StateTree::new();
    token_runtime::create_mint(&mut state, &mint, 6, authority.as_bytes()).unwrap();
    token_runtime::mint_to_owner(&mut state, &mint, from.as_bytes(), 1_000, &authority).unwrap();
    (state, mint, from, to)
}

fn nft_state() -> (StateTree, [u8; 32], u128, AccountId, AccountId) {
    let authority = account(9);
    let from = account(1);
    let to = account(2);
    let collection = [0x55; 32];
    let mut state = StateTree::new();
    nft_runtime::create_collection(
        &mut state,
        &collection,
        authority.as_bytes(),
        nft_runtime::STANDARD_UNIQUE721,
        nft_runtime::COL_FLAG_TRANSFERABLE,
        "Benchmark",
        "BENCH",
        "",
    )
    .unwrap();
    let (token_id, _) = nft_runtime::mint_unique(
        &mut state,
        &collection,
        from.as_bytes(),
        &authority,
        0,
        "",
        &[0x66; 32],
        "",
    )
    .unwrap();
    (state, collection, token_id, from, to)
}

fn bench_receive_policy(c: &mut Criterion) {
    let (open, sender, owner) = open_state();
    c.bench_function("receive_policy/check_open", |b| {
        b.iter(|| check_credit(black_box(&open), black_box(&sender), black_box(&owner)).unwrap())
    });

    let (allowlisted, sender, owner) = allowlisted_state();
    c.bench_function("receive_policy/check_allowlist_hit", |b| {
        b.iter(|| {
            check_credit(
                black_box(&allowlisted),
                black_box(&sender),
                black_box(&owner),
            )
            .unwrap()
        })
    });

    let stranger = account(3);
    c.bench_function("receive_policy/check_allowlist_reject", |b| {
        b.iter(|| {
            black_box(check_credit(
                black_box(&allowlisted),
                black_box(&stranger),
                black_box(&owner),
            ))
        })
    });

    let native = native_state();
    c.bench_function("receive_policy/native_transfer_open", |b| {
        b.iter_batched(
            || native.clone(),
            |(mut state, from, to)| {
                black_box(transfer(&mut state, &from, &to, 1, Some(0)).unwrap())
            },
            BatchSize::SmallInput,
        )
    });

    let token = token_state();
    c.bench_function("receive_policy/token_transfer_open", |b| {
        b.iter_batched(
            || token.clone(),
            |(mut state, mint, from, to)| {
                black_box(
                    token_runtime::transfer_between_owners(&mut state, &mint, &from, &to, 1)
                        .unwrap(),
                )
            },
            BatchSize::SmallInput,
        )
    });

    let nft = nft_state();
    c.bench_function("receive_policy/nft_transfer_open", |b| {
        b.iter_batched(
            || nft.clone(),
            |(mut state, collection, token_id, from, to)| {
                black_box(
                    nft_runtime::transfer_unique(
                        &mut state,
                        &collection,
                        token_id,
                        to.as_bytes(),
                        &from,
                    )
                    .unwrap(),
                )
            },
            BatchSize::SmallInput,
        )
    });
}

criterion_group!(benches, bench_receive_policy);
criterion_main!(benches);
