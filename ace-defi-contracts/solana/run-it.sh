#!/usr/bin/env bash
# Build the vault, start a local solana-test-validator with it preloaded, run the
# integration test, stop the validator.
set -euo pipefail
# macOS tar otherwise adds ._ files that the validator rejects in its genesis archive.
export COPYFILE_DISABLE=1
cd "$(dirname "$0")"
cargo build-sbf --manifest-path programs/ace-sol-vault/Cargo.toml
LEDGER="$(mktemp -d)"
# Upgradeable, with a fresh upgrade authority: only that authority may initialize the vault.
AUTHORITY_DIR="$(mktemp -d)"
export ACE_SOL_VAULT_IT_AUTHORITY="$AUTHORITY_DIR/authority.json"
solana-keygen new --no-bip39-passphrase --silent --force --outfile "$ACE_SOL_VAULT_IT_AUTHORITY"
AUTHORITY="$(solana-keygen pubkey "$ACE_SOL_VAULT_IT_AUTHORITY")"
solana-test-validator --reset --quiet --ledger "$LEDGER" \
  --upgradeable-program HjCxjaE5okugcPknccU7B6Rdy5Hde3wXoyuYpMMJWX7q target/deploy/ace_sol_vault.so "$AUTHORITY" &
VALIDATOR=$!
trap 'kill $VALIDATOR 2>/dev/null || true; rm -rf "$LEDGER" "$AUTHORITY_DIR"' EXIT
for _ in $(seq 1 60); do
  solana --url http://127.0.0.1:8899 cluster-version >/dev/null 2>&1 && break
  sleep 1
done
cargo test --manifest-path tests-it/Cargo.toml -- --nocapture --test-threads=1
