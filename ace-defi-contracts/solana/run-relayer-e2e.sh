#!/usr/bin/env bash
# Run the relayer's Solana driver end to end against a local solana-test-validator
# with ace-sol-vault preloaded.
set -euo pipefail
export COPYFILE_DISABLE=1
cd "$(dirname "$0")"
cargo build-sbf --manifest-path programs/ace-sol-vault/Cargo.toml
LEDGER="$(mktemp -d)"
solana-test-validator --reset --quiet --ledger "$LEDGER" \
  --bpf-program Acefq3ePWY94uL7mp4ZtaKdJtV4yp7wH23yFPsAyYANg target/deploy/ace_sol_vault.so &
VALIDATOR=$!
trap 'kill $VALIDATOR 2>/dev/null || true; rm -rf "$LEDGER"' EXIT
for _ in $(seq 1 60); do
  solana --url http://127.0.0.1:8899 cluster-version >/dev/null 2>&1 && break
  sleep 1
done
cargo test --manifest-path ../../ace-defi-relayer/Cargo.toml --test solana_vault_e2e -- --ignored --nocapture
