# Reproducibility, Audit, and Benchmark Baseline

## 1. Build Reproducibility Checklist

- Use committed `Cargo.lock` for dependency resolution.
- Build with a fixed profile and fresh lock check:

```bash
cargo check --locked
cargo test --locked
```

- Keep `ReplayMode` explicit in all setup/proving scripts (mode mismatch changes circuit behavior).

## 2. Dependency Hygiene

- Produce dependency tree snapshot:

```bash
cargo tree > artifacts/dependency-tree.txt
```

- Review for duplicate major versions:

```bash
cargo tree -d
```

- For external audits, include:
  - `Cargo.toml`
  - `Cargo.lock`
  - exact git commit hash
  - rustc version (`rustc -Vv`)

## 3. Parameter Pinning

Poseidon parameters are pinned in code by explicit constants and generator inputs in:

- `src/poseidon_params.rs`

Audit must confirm:

- `full_rounds = 8`
- `partial_rounds = 57`
- `rate = 2`
- `capacity = 1`
- `alpha = 17`
- `prime_bits = 254`

Any change requires protocol version bump and compatibility review.

## 4. Security Audit Scope (Minimum)

- Correctness of constraint system and public input order consistency.
- Replay mode operational assumptions and state management.
- REV ingestion and entropy requirements.
- Error handling and malformed input behavior.
- Trusted setup artifact lifecycle.

## 5. Performance Baseline

A no-extra-dependency baseline test is provided in:

- `tests/perf_baseline_test.rs`

Run:

```bash
cargo test perf_baseline_nonce_mode -- --ignored --nocapture
```

Record at least:

- CPU model
- RAM
- rustc version
- commit hash
- benchmark output (setup/prove/verify medians)

## 6. Suggested CI Gates

- `cargo fmt --check`
- `cargo clippy --all-targets --all-features -- -D warnings`
- `cargo test --locked`
- `cargo test perf_baseline_nonce_mode -- --ignored --nocapture` (scheduled perf lane)
