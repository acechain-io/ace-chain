#!/usr/bin/env bash
# Run the relayer's Aptos driver end to end against a local Aptos node with the real vault module published.
#
# Starts `aptos node run-localnet` (node API on 8080, faucet on 8081; set APTOS_BIN if `aptos` crashes), publishes the vault and a test token
# under a deterministic publisher key, then runs the ignored Rust test.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
TMP="$(mktemp -d)"
# Aptos CLI 9.6.0 from Homebrew crashes in rocksdb when starting a localnet on macOS 15; 9.5.1 from the
# GitHub release works. Point APTOS_BIN at one that does.
APTOS="${APTOS_BIN:-aptos}"
PUBLISHER_SEED="0101010101010101010101010101010101010101010101010101010101010101"

cleanup() { kill "${NODE_PID:-0}" 2>/dev/null || true; rm -rf "$TMP"; }
trap cleanup EXIT

(cd "$TMP" && exec "$APTOS" node run-localnet --force-restart --test-dir "$TMP/node" >"$TMP/node.log" 2>&1) &
NODE_PID=$!
for _ in $(seq 1 180); do
  if curl -sf http://127.0.0.1:8080/v1 >/dev/null 2>&1 && curl -sf http://127.0.0.1:8081/ >/dev/null 2>&1; then break; fi
  sleep 1
done
curl -sf http://127.0.0.1:8080/v1 >/dev/null || { echo "localnet did not start:"; tail -20 "$TMP/node.log"; exit 1; }

cd "$TMP"
"$APTOS" init --network local --profile pub --private-key "0x$PUBLISHER_SEED" --assume-yes >/dev/null
PUB="$("$APTOS" config show-profiles --profile pub | python3 -c 'import json,sys; print(json.load(sys.stdin)["Result"]["pub"]["account"])')"
PUB="0x${PUB#0x}"
"$APTOS" move publish --profile pub --package-dir "$HERE" --named-addresses "ace_vault=$PUB" --assume-yes >/dev/null
"$APTOS" move publish --profile pub --package-dir "$HERE/test-usdc" --named-addresses "test_usdc=$PUB" --assume-yes >/dev/null

export APTOS_E2E_NODE=http://127.0.0.1:8080/v1 APTOS_E2E_FAUCET=http://127.0.0.1:8081 APTOS_E2E_PUBLISHER="$PUB"
# from the repo root so its pinned Rust toolchain applies
cd "$ROOT" && cargo test -p ace-defi-relayer --test aptos_vault_e2e -- --ignored --nocapture
