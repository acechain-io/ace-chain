# Base-like Bitcoin UX on ACE

Technical surface for making Bitcoin feel like Base: same address/keys, same BTC
unit, default spends on ACE, Bitcoin L1 only for peg-in/out.

**Status:** planner RPCs and the canonical oBTC mint are in this tree. The
**production BitVM peg and trust-minimized exit are fail-closed** on the shared
pre-testnet. Treat this as the product shape, not a live mainnet bridge.

## User flow

1. **Deposit** — `ace_planBitcoinDeposit` → fund vault + OP_RETURN on Bitcoin L1 → SPV claim mints oBTC.
2. **Activate (optional)** — `ace_planBitcoinActivateBvm` converts account oBTC into BVM UTXOs locked to the user's Bitcoin `scriptPubKey`.
3. **Send on ACE** — `ace_planBitcoinAceTransfer` builds unsigned Bitcoin-style tx JSON → ACE-GF `bitcoin_sign_transaction` → `ace_sendRawTransaction` (settles on ACE, not the Bitcoin mempool).
4. **Withdraw** — `ace_planBitcoinWithdraw` builds `0x17` payload → vault completes Bitcoin L1 payout when the peg is enabled.

## Balance

`ace_getBitcoinBalances(owner)` returns:

- `obtc_account_sats` — token-runtime oBTC
- `bvm_obtc_sats` — oBTC-tagged BVM UTXOs
- `spendable_sats` — sum (what the wallet should show as BTC on ACE)

## Code

- Plans: `ace-btc-wallet/src/ux.rs`
- RPC: `ace_getBitcoinBalances`, `ace_planBitcoinDeposit`, `ace_planBitcoinAceTransfer`, `ace_planBitcoinActivateBvm`, `ace_planBitcoinWithdraw`

See also: [oBTC shared liquidity](OBTC_SHARED_LIQUIDITY.md),
[OMNILIQUID](OMNILIQUID_OASSET_LIQUIDITY.md).
