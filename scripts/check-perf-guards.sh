#!/usr/bin/env bash
# Always-on performance regression guards (shape + relative timing).
# See docs/PERF_REGRESSION_GUARDS.md.
set -euo pipefail
cd "$(dirname "$0")/.."

echo "=== ACE perf guards (L1/L2) ==="
cargo test -p ace-n-vm --test perf_critical_paths --test perf_baselines --test parallel_merge_property
# Debug Drop of im::OrdMap / SMT tries is recursive; the test also spawns a
# 16 MiB stack thread. RUST_MIN_STACK covers helper threads cargo itself uses.
RUST_MIN_STACK=16777216 cargo test -p ace-model --test perf_state_root
# Release: the snapshot-scaling guard measures per-tx cost, so debug noise swamps it.
cargo test -p ace-model --release --test perf_state_snapshot_scaling
echo "=== perf guards OK ==="
