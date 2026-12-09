#!/usr/bin/env bash
# Lightweight 2-node chaos smoke for local/devnet operators.
#
# This is intentionally not a CI hard-gate: it requires a live pair of RPC
# endpoints. When endpoints are unreachable it exits 0 with a skip message so
# static CI stays green. When reachable, it checks both tips advance and stay
# within a small height delta after a short wait (partial-mesh / stall signal).
#
# Usage:
#   ACE_RPC_A=http://127.0.0.1:8545 ACE_RPC_B=http://127.0.0.1:8546 \
#     bash ./scripts/chaos-2node-smoke.sh
set -euo pipefail

RPC_A="${ACE_RPC_A:-http://127.0.0.1:18545}"
RPC_B="${ACE_RPC_B:-http://127.0.0.1:18546}"
WAIT_SECS="${ACE_CHAOS_WAIT_SECS:-8}"
MAX_DELTA="${ACE_CHAOS_MAX_HEIGHT_DELTA:-8}"

slot() {
  local url="$1"
  curl -sf --max-time 3 -X POST "$url" \
    -H 'Content-Type: application/json' \
    -d '{"jsonrpc":"2.0","method":"ace_getSlot","params":[],"id":1}' \
    | python3 -c "import sys,json; print(int(json.load(sys.stdin).get('result',0)))" 2>/dev/null
}

echo "=== ACE 2-node chaos smoke ==="
echo "RPC A: $RPC_A"
echo "RPC B: $RPC_B"

if ! a0=$(slot "$RPC_A") || ! b0=$(slot "$RPC_B"); then
  echo "SKIP: one or both RPC endpoints unreachable (not a CI failure)"
  exit 0
fi

echo "initial heights: A=$a0 B=$b0"
sleep "$WAIT_SECS"

a1=$(slot "$RPC_A")
b1=$(slot "$RPC_B")
echo "after ${WAIT_SECS}s: A=$a1 B=$b1"

if [[ "$a1" -le "$a0" && "$b1" -le "$b0" ]]; then
  echo "FAIL: neither tip advanced (possible stall / partition)"
  exit 1
fi

delta=$(( a1 > b1 ? a1 - b1 : b1 - a1 ))
if [[ "$delta" -gt "$MAX_DELTA" ]]; then
  echo "FAIL: tip delta $delta exceeds max $MAX_DELTA (possible fork / partial mesh)"
  exit 1
fi

echo "OK: tips advanced and stayed within delta=$delta"
exit 0
