#!/usr/bin/env bash
# Build the Anchor-shaped oasset_vault program with cargo-build-sbf.
#
# Lockfile pins (indexmap/blake3/zeroize/…) keep platform-tools Cargo 1.79
# away from edition2024 crates. Prefer this script over bare `cargo update`.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")" && pwd)"
export PATH="${HOME}/.local/share/solana/install/active_release/bin:${PATH}"

if ! command -v cargo-build-sbf >/dev/null 2>&1; then
  echo "cargo-build-sbf not found. Install Solana tools:"
  echo '  curl --proto "=https" --tlsv1.2 -sSfL https://release.anza.xyz/v2.1.21/install | sh'
  exit 1
fi

cd "$ROOT/programs/oasset_vault"
echo "Building oasset_vault with $(cargo-build-sbf --version 2>/dev/null | head -1 || echo cargo-build-sbf)…"
cargo-build-sbf

OUT="$ROOT/target/deploy/oasset_vault.so"
# cargo-build-sbf writes under programs/oasset_vault/target or workspace target
if [[ ! -f "$OUT" ]]; then
  CAND=$(find "$ROOT" -name 'oasset_vault.so' 2>/dev/null | head -1 || true)
  if [[ -n "${CAND:-}" ]]; then
    mkdir -p "$ROOT/target/deploy"
    cp "$CAND" "$OUT"
  fi
fi

if [[ -f "$OUT" ]]; then
  echo "OK: $OUT ($(wc -c <"$OUT") bytes)"
  echo "Deploy on ACE: opcode 0x25 kind=1 with this ELF"
  echo "  python3 ../../deploy_invoke.py --print-deploy --program-id <derived> --kind 1 --code-file $OUT"
else
  echo "WARN: .so not found under $ROOT — check cargo-build-sbf output paths" >&2
  exit 1
fi
