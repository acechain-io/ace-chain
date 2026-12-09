#!/usr/bin/env bash
#
# Bitcoin Core fixture generator and cross-check.
#
# SCOPE: this script exercises bitcoind only. It produces a payout
# transaction, has Bitcoin Core verify its own inclusion proof, and drives an
# invalidateblock/reconsiderblock cycle so the reorg fixtures exist. It never
# starts an ACE node and never submits anything to ACE consensus, so it is not
# end-to-end evidence on its own.
#
# The ACE side of the round trip -- header submission, permissionless SPV
# deposit, oBTC mint, deterministic batching, inclusion-proof finalization and
# the supply invariant -- is covered by:
#
#   cargo test -p ace-defi --test bitcoin_round_trip
#
# Run both. Neither replaces process-level regtest regression against a live
# node, which remains an open Phase 2 release gate.
set -euo pipefail

BITCOIND_BIN="${BITCOIND_BIN:-bitcoind}"
BITCOIN_CLI_BIN="${BITCOIN_CLI_BIN:-bitcoin-cli}"
REGTEST_DIR="$(mktemp -d /tmp/ace-btc-regtest.XXXXXX)"
CLI=("$BITCOIN_CLI_BIN" -regtest -datadir="$REGTEST_DIR")

cleanup() {
  "${CLI[@]}" stop >/dev/null 2>&1 || true
  wait "$BITCOIND_PID" 2>/dev/null || true
}
trap cleanup EXIT

"$BITCOIND_BIN" -regtest -datadir="$REGTEST_DIR" -server -fallbackfee=0.00001 \
  -listen=0 -discover=0 -dnsseed=0 -printtoconsole=0 &
BITCOIND_PID=$!

for _ in $(seq 1 120); do
  if "${CLI[@]}" getblockchaininfo >/dev/null 2>&1; then break; fi
  if ! kill -0 "$BITCOIND_PID" 2>/dev/null; then
    echo "bitcoind exited during startup" >&2
    exit 1
  fi
  sleep 0.1
done
"${CLI[@]}" getblockchaininfo >/dev/null
"${CLI[@]}" createwallet ace-smoke >/dev/null
WALLET_CLI=("${CLI[@]}" -rpcwallet=ace-smoke)
MINER_ADDRESS="$("${WALLET_CLI[@]}" getnewaddress miner bech32m)"
RECIPIENT_ADDRESS="$("${WALLET_CLI[@]}" getnewaddress recipient bech32)"
"${WALLET_CLI[@]}" generatetoaddress 101 "$MINER_ADDRESS" >/dev/null
PAYOUT_TXID="$("${WALLET_CLI[@]}" sendtoaddress "$RECIPIENT_ADDRESS" 0.001)"
PAYOUT_BLOCK="$("${WALLET_CLI[@]}" generatetoaddress 1 "$MINER_ADDRESS" | tr -d '[], "\n')"
RAW_TX="$("${CLI[@]}" getrawtransaction "$PAYOUT_TXID" false "$PAYOUT_BLOCK")"
TX_PROOF="$("${CLI[@]}" gettxoutproof "[\"$PAYOUT_TXID\"]" "$PAYOUT_BLOCK")"
"${CLI[@]}" verifytxoutproof "$TX_PROOF" | grep -q "$PAYOUT_TXID"

# Exercise the reorg state used by ACE light-client negative tests.
"${CLI[@]}" invalidateblock "$PAYOUT_BLOCK"
"${CLI[@]}" getblockheader "$PAYOUT_BLOCK" >/dev/null
"${CLI[@]}" reconsiderblock "$PAYOUT_BLOCK"
"${CLI[@]}" getblockheader "$PAYOUT_BLOCK" >/dev/null

printf 'regtest payout=%s block=%s raw_bytes=%s proof_bytes=%s\n' \
  "$PAYOUT_TXID" "$PAYOUT_BLOCK" "$((${#RAW_TX} / 2))" "$((${#TX_PROOF} / 2))"
