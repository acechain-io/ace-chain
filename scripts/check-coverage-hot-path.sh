#!/usr/bin/env bash
# Optional hot-path line-coverage gate for ace-n-vm (nightly / continue-on-error).
#
# Requires `cargo-llvm-cov` + llvm-tools. Skips cleanly when unavailable so
# always-on CI is not blocked.
set -euo pipefail
cd "$(dirname "$0")/.."

echo "=== ACE hot-path coverage (ace-n-vm --lib) ==="

if ! command -v cargo >/dev/null 2>&1; then
  echo "SKIP: cargo not found"
  exit 0
fi

if ! cargo llvm-cov --version >/dev/null 2>&1; then
  echo "cargo-llvm-cov not installed; attempting cargo install…"
  if ! cargo install cargo-llvm-cov --locked 2>/dev/null; then
    echo "SKIP: could not install cargo-llvm-cov"
    exit 0
  fi
fi

# Soft floor — raise once baseline coverage is measured on nightly.
FAIL_UNDER="${ACE_LLVM_COV_FAIL_UNDER:-30}"
echo "Running: cargo llvm-cov -p ace-n-vm --lib --fail-under-lines ${FAIL_UNDER}"
cargo llvm-cov -p ace-n-vm --lib --fail-under-lines "${FAIL_UNDER}"
