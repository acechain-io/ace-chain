#!/usr/bin/env bash
# Run the local BitVM disprove_chain adversarial harness.
#
# This exercises the imported graph's challenge path against a forged header
# chain. It does not talk to bitcoind. To extend the same checks to regtest:
#   1. Import a presigned peg-out graph with `ace-bitvm-exit import-upstream-graph`.
#   2. Mine a payout block plus MIN_PAYOUT_CONFIRMATIONS-1 descendants on regtest.
#   3. Build `BitcoinDepthEvidence` from those headers and pass it to
#      `ace-bitvm-exit claim-open --depth-evidence evidence.json`.
#   4. Broadcast the forged header chain that `disprove_chain_harness` models
#      and activate the graph's disprove path from a challenger key.

set -euo pipefail

cd "$(dirname "$0")/.."

echo "Running ace-bitvm-exit disprove_chain harness..."
cargo test -p ace-bitvm-exit --test disprove_chain_harness -- --nocapture

echo
echo "Harness passed. For regtest extension, see docs/btc-L2-bitvm2.md and"
echo "ace-bitvm-exit/tests/disprove_chain_harness.rs."
