# oBTC Shared Liquidity (Mainnet Product Standard)

## Goal

Every execution face that touches Bitcoin liquidity — native `token_runtime`,
EVM ERC-20 alias, BVM UTXO representation, SVM TokenProgram / SBPF
`ace_token_transfer`, Move `token_transfer`, and the ACE AMM — settles against
**one canonical oBTC mint and one supply**.

This is not an MVP sketch. Fail-closed controls, state-persisted pools, and
invariant tests are required before mainnet value.

## Product surfaces

| Surface | Entry |
| --- | --- |
| Resolve oBTC | `ace_defi::resolve_obtc_asset` / `ace_getObtcProduct` |
| Owner balances | `ace_defi::owner_balances` / `ace_getObtcBalances` |
| EVM ERC-20 alias | `runtime_erc20_address_for_mint(oBTC mint)` |
| BVM form | `account_to_bvm` / `bvm_to_account` |
| SVM TokenProgram | `0x20` invoke + `build_transfer_owner_payload` (`0x02`) |
| SBPF settle | `syscall ace_token_transfer` (signer is `from`) |
| Move settle | native entry `token_transfer(recipient, mint, amount)` |
| AMM | opcodes `0x21`–`0x24`, `ace_listAmmPools`, `ace_quoteAmmSwap` |

## Mainnet AMM rules

1. Pool metadata lives in `StateTree` (survives restart).
2. Reserves are **derived** from pool token balances — never an independent counter.
3. `lp_supply` is mint supply minus LP retired to the pool account.
4. Default `AmmControls` are paused (`create` / `liquidity` / `swap`); governance must unpause.
5. Swap rejects if constant-product `k` would decrease.
6. Failed paths snapshot + rollback.

## Invariants (tested)

- AMM swap/LP does **not** mint or burn oBTC supply.
- ERC-20 alias resolves to the same mint the AMM uses.
- `ace_getObtcProduct.supply` is circulating oBTC. `mint_supply` includes tokens surrendered to the bridge for redemption. A withdrawal reduces circulating supply when requested and reduces the backing reserve when settled.
- BVM escrow covers every represented satoshi. Direct transfers to escrow create surplus and grant no additional BVM spending rights.
- Pause blocks create/liquidity/swap.

## Redeeming a represented BVM output

Before activating oBTC into a P2SH/P2WSH address or using one for a transfer or change output, register its script once. Any ACE account can call `ace_planBitcoinBvmScriptRegistration(address_or_script_hex, nonce, redeem_script_hex, witness_script_hex)`, sign the returned `payload_hex` and submit it with `ace_submitSignedPayload`. Wait for confirmation before calling `ace_planBitcoinActivateBvm` or `ace_planBitcoinAceTransfer`. Registration publishes the provided scripts on ACE. It establishes the spending template and does not grant the registering account spending rights.

| Destination | Redeem script argument | Witness script argument |
|---|---|---|
| P2SH multisig | Standard m-of-n `CHECKMULTISIG` script | `null` |
| P2SH-P2WPKH | Version 0 key-hash witness program | `null` |
| P2WSH multisig | `null` | Standard m-of-n `CHECKMULTISIG` script |
| P2SH-P2WSH multisig | Version 0 script-hash witness program | Standard m-of-n `CHECKMULTISIG` script |

The node checks the outer and inner hashes, threshold and curve public keys. P2WSH single-key `CHECKSIG`, timelocked and arbitrary conditional programs are outside the supported templates and cannot receive new represented funds. Existing script-hash outputs can still be redeemed with their original supported Bitcoin signatures without registering them. P2PKH, P2WPKH and Taproot key-path addresses need no script registration. A Taproot wallet intending to spend through a leaf must use a supported single-key or `CHECKSIGADD` threshold leaf.

Call `ace_planBitcoinRedeemBvm(recipient, txid, vout, nonce[, signed_transaction_hex])` with a Bitcoin display-order txid. For a standard Bitcoin lock the first call returns the BVM prevout, unsigned transaction JSON and a PSBT in hex. Its virtual Bitcoin parent contains the BVM outpoint, script and amount, chain ID and canonical asset. The parent’s input script starts with `OP_RETURN` and cannot execute on Bitcoin. The child commits the full value and the named ACE recipient. The PSBT includes the complete virtual parent for legacy signers.

A P2WPKH or Taproot key-path holder can use the ACE-GF Bitcoin signer. Multisig holders supply their redeem/witness script or Taproot leaf and control block from their wallet descriptor and collect the required signatures. Submit the finalized raw transaction to the same planning RPC, then sign the returned `0x1D` payload as the recipient and send it with `ace_submitSignedPayload`. Broadcast only the outer ACE transaction.

To create an account-authorized output, pass `"ace-account"` as the locking-script argument of `ace_planBitcoinActivateBvm`. Its named ACE owner can sign the short `0x1D` payload directly. Existing standard-script outputs retain their original Bitcoin authorization even when recorded in a different ACE account's storage. Historical bare `OP_TRUE` outputs require the registered ACE account and an explicit virtual spend with an empty unlocking stack, which the planner constructs. Historical nonstandard scripts outside the verifier's supported templates remain locked.

These checks change consensus execution for both `0x1D` and asset-tagged `0x32`. An existing network must coordinate a single activation boundary and audit prior blocks for transactions that the new rules would reject before replaying from genesis. This implementation enables the strict rules immediately and has no historical-height exception. Existing UTXO storage needs no rewrite.

## Tests

- `ace-defi/tests/swap_tests.rs` — unit + persistence + pause + k-invariant
- `ace-defi/tests/obtc_shared_liquidity.rs` — cross-surface integration
- `ace-defi/tests/obtc_dex_rail.rs` — Bitcoin peg-in → AMM LP/swap → ERC-20 alias (supply invariant)
- `ace-defi/tests/obtc_multivm_rails.rs` — SVM TokenProgram + Move `token_transfer` + SBPF `ace_token_transfer` on the same oBTC mint
- `ace-defi` lib `swap::persistence_tests`, `amm_wire` round-trip
- Solidity port path: `examples/smart-contracts/ObtcSwapPair.sol` (pair + router over runtime aliases)
- Existing `omni_oasset_tests`, `bitcoin_round_trip`, settle/e2e updated for persisted AMM

## Ops

Unpause only after vault, light client, and oBTC mapping are live:

```rust
let authority = bridge_authority_id();
set_amm_controls(state, &authority, &AmmControls {
    authority,
    create_paused: false,
    liquidity_paused: false,
    swap_paused: false,
});
```
