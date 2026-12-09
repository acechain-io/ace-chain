#!/usr/bin/env bash
# Same ledger, multiple VMs: one oBTC balance moved by a Move (ACE-MBF) module and seized by an EVM contract.
# Runs the end-to-end test ace-defi/tests/obtc_same_ledger_demo.rs and prints the balances after each step.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
HERE="$ROOT/examples/cross-vm-shared-ledger"

# ObtcLiquidator.bin is the committed build of ObtcLiquidator.sol (solc 0.8.28, --evm-version cancun --optimize).
# With that compiler present, check that the source still produces it.
if command -v solc >/dev/null 2>&1 && solc --version | grep -q '0\.8\.28'; then
  # Compiled from inside the directory: the metadata hash in the bytecode covers the source path.
  built="$(cd "$HERE" && solc --evm-version cancun --optimize --bin ObtcLiquidator.sol 2>/dev/null \
    | awk '/:ObtcLiquidator =/{f=1} f&&/^[0-9a-f]+$/{print; exit}')"
  if [[ "$built" != "$(tr -d '[:space:]' < "$HERE/ObtcLiquidator.bin")" ]]; then
    echo "ObtcLiquidator.bin does not match ObtcLiquidator.sol; rebuild it with the command above" >&2
    exit 1
  fi
fi

cd "$ROOT"
cargo test -p ace-defi --test obtc_same_ledger_demo -- --nocapture --test-threads=1
