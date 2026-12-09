# Performance Regression Guards

How ACE keeps hot-path performance from silently regressing without flaky
absolute wall-clock CI.

## Threat model (what actually kills TPS)

| Failure mode | Symptom | Best guard |
|---|---|---|
| Write-set over-declaration | Blocks fully serialize | **Shape / batch-count baselines** |
| Accidental `WriteSet::Global` | Singleton batches | Opcode shape tests |
| State root back to O(n) | Commit/root dominates phase3 | **Incremental ≪ rebuild** |
| Algorithmic blow-up | `extract_write_set` / batching O(n²) | Relative scaling ratios |
| Shared state field that deep-copies | Block cost quadratic in its own length | **Per-tx snapshot scaling** |
| Interpreter path on builtins | SBPF where System/Token expected | Invoke path unit + shape |
| True CPU regression | Same shape, slower code | Nightly absolute benches (optional) |

Wall-clock alone is a poor primary gate on shared CI runners. Shape + relative
scaling catch the regressions that matter most for ACE parallelism.

## Three layers

### L1 — Always-on structural baselines (CI hard fail)

Fixed fixtures → fixed batch counts / Global fractions.

- `ace-n-vm/tests/perf_critical_paths.rs`
- `ace-n-vm/tests/perf_baselines.rs` (golden metrics)
- Asserts like: 256 disjoint natives → ≤8 batches; token transfers (disjoint) → dense; token mints → N batches.

These fail closed if someone widens write sets or forces Global on hot opcodes.

### L2 — Always-on relative timing (CI soft-hard)

Compare two related measurements on the same machine:

- Incremental `compute_root` ≪ `rebuild_root` on dirty subset
- `extract_write_set` 200 vs 2000 txs stays near-linear
- Parallel vs serial on disjoint natives: parallel must not be pathologically slower
  (clone overhead is expected; 50×+ is not)
- Per-tx `StateTree::snapshot()` cost stays flat across one block, and a 10×
  longer block costs ~10× rather than ~100×

Files: `perf_critical_paths.rs`, `perf_state_root.rs`, `perf_baselines.rs`,
`perf_state_snapshot_scaling.rs`.

`perf_state_snapshot_scaling.rs` exists because block execution snapshots the
tree once per transaction, so every write of the block happens with a second
owner live. Any `StateTree` field that deep-copies on first write after sharing
turns one block into O(txs × keys touched so far). Run it in release; it
measures wall-clock per transaction.

### L3 — Optional absolute / e2e (manual or nightly)

- `deploy/local/bench-throughput.sh` — live RPC TPS
- `scripts/check-l3-bench-criterion.sh` — validates
  `perf/baselines/l3-criterion.json` and optionally samples live TPS when
  `ACE_RPC_URLS` is set
- `scripts/chaos-2node-smoke.sh` — 2-node tip-advance / tip-delta smoke
  (skips cleanly when RPCs are down; not an always-on CI hard fail)
- Future: `cargo bench` criterion baselines checked into `perf/baselines/`
- Not required green on every PR; use when investigating real CPU deltas

**L3 acceptance (v1):** see `perf/baselines/l3-criterion.json`
(`min_rpc_tps_optional`, `max_tip_delta_chaos`).

## How to run

```bash
# What CI should run (deterministic + relative):
bash ./scripts/check-perf-guards.sh

# Or manually:
cargo test -p ace-n-vm --test perf_critical_paths --test perf_baselines --test parallel_merge_property
RUST_MIN_STACK=16777216 cargo test -p ace-model --test perf_state_root
cargo test -p ace-model --release --test perf_state_snapshot_scaling

# Optional L3 (manual / nightly; live RPC when ACE_RPC_URLS is set):
bash ./scripts/check-l3-bench-criterion.sh
ACE_RPC_A=... ACE_RPC_B=... bash ./scripts/chaos-2node-smoke.sh
```

## Updating baselines

If a **intentional** write-set change reduces parallelism (e.g. safety fix that
adds a shared account):

1. Update the golden constants in `perf_baselines.rs` with a comment linking
   the PR / rationale.
2. Update this doc's table if the threat model changes.
3. Never “fix” a baseline by loosening a ratio without measuring batch shape.

## Mapping to known cliffs

Documented current behavior (not bugs by themselves, but must stay intentional):

| Workload | Expected packing | Guard |
|---|---|---|
| Native `0x01` disjoint | Dense multi-tx batches | L1 native packing |
| SVM system `0x21` | Dense | L1 svm packing |
| Token Program Transfer (`0x20`/`0x02`) | Dense via slot locks | L1 token transfer packing |
| Token Program Mint/Approve (`0x20`) | Dense via slot locks (same mint's mints serialize on supply) | L1 token mint packing |
| Move `token_transfer` | Dense via slot locks | L1 Move token baseline |
| BVM `0x30` | Fully serial (Global) | L1 BVM Global |
| HFI Pay `0x06..=0x0B` | Fully serial (Global) | scheduler unit test |
| EVM `0x12` without state | Global | scheduler + scheduler_tests |
| EVM `0x12` with state (resolved) | Accounts({sender,to}) / dense | scheduler_tests + merge property |
| Empty-account SBPF | Global | L1 empty SBPF |
| State root after dirty | O(dirty·log n) | L2 incremental root |
| Block execution vs block length | Near-linear | L2 per-tx snapshot scaling |

## Criterion / coverage (optional)

- `ace-n-vm/benches/scheduler_hot_path.rs` — `build_batches` on 256 natives
  (`cargo bench -p ace-n-vm --bench scheduler_hot_path`)
- Nightly: `.github/workflows/testnet-nightly.yml` runs L3 scripts +
  `scripts/check-coverage-hot-path.sh` with `continue-on-error: true`
