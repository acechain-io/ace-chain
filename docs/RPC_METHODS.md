# RPC Methods

ACE nodes expose JSON-RPC on port `18545` by default.

Wallets and explorers should start with `ace_getRpcCapabilities` instead of
inferring Ethereum / Solana / Move parity from a few method names.

```bash
curl -s -X POST http://127.0.0.1:18545 \
  -H 'content-type: application/json' \
  -d '{"jsonrpc":"2.0","method":"ace_getRpcCapabilities","params":[],"id":1}'
```

The result advertises native `ace_*`, EVM `eth_*`, a thin Solana-named subset,
whether the private-note pool defaults closed, whether BitVM production is
allowed, and Phase-1 native NFT / PQ-sealed NFT flags. On shared testnet
genesis, `private_notes_pool_default_closed` is `false`.

## Network Status

```bash
curl -s -X POST http://127.0.0.1:18545 \
  -H 'content-type: application/json' \
  -d '{"jsonrpc":"2.0","method":"ace_getNetworkStatus","params":[],"id":1}'
```

Use this to confirm local height, observed network height, chain ID, and sync status.

## Public Peers

```bash
curl -s -X POST http://127.0.0.1:18545 \
  -H 'content-type: application/json' \
  -d '{"jsonrpc":"2.0","method":"ace_getPublicPeers","params":[],"id":1}'
```

Returns public, dialable peers known to the node. Private and loopback addresses are filtered.

## Node Contribution

```bash
curl -s -X POST http://127.0.0.1:18545 \
  -H 'content-type: application/json' \
  -d '{"jsonrpc":"2.0","method":"ace_getNodeContribution","params":[],"id":1}'
```

Shows the local node role and advertised non-consensus capabilities such as RPC, transaction relay, block relay, archive, light client provider, proof provider, indexer, or explorer backend.

## Dual-Mode Private Notes

Private-note RPC exposes only public settlement data: commitments, nullifiers,
Merkle roots, encrypted note envelopes, and preflight results. It never returns
plaintext amounts, note openings, viewing keys, or decrypted enterprise metadata.

On the **shared pre-testnet the pool is open** (genesis controls). The public
image still compile-time refuses `ace_proveAndSendPrivateNoteTransfer` — prove
in the wallet, then submit with `ace_sendPrivateNoteTransaction`. Treat the
pool as soak infrastructure, not mainnet TVL. See
[Private notes](PRIVATE_NOTES.md).

```bash
curl -s -X POST http://127.0.0.1:18545 \
  -H 'content-type: application/json' \
  -d '{"jsonrpc":"2.0","method":"ace_getPrivateNoteStatus","params":[],"id":1}'
```

Related methods: `ace_getPrivateNoteRoot`, `ace_getPrivateNoteCommitment`,
`ace_getPrivateNoteNullifierStatus`, `ace_getPrivateNoteMerklePath`,
`ace_getPrivateNotesByHint`, `ace_getPrivateNoteEnvelopes`,
`ace_simulatePrivateNote`, `ace_sendPrivateNoteTransaction`.

## Native Token And NFT

- `ace_getBalance`, `ace_getNativeToken`, `ace_getTokenMint`, `ace_getTokenBalance`, `ace_getOwnedTokens`
- `ace_getNftCollection`, `ace_getNft`, `ace_getNftPayload`, `ace_getNftsByOwner`
- `ace_getVadarSa2Payload` — SA2 lookup by DiscoveryID plus owner-bound collection id; on-chain sealed-mnemonic write is refused on the public image

See [Native NFT](NATIVE_NFT.md).

## Bitcoin / oBTC Planners

Read-only product and balances: `ace_getObtcProduct`, `ace_getObtcBalances`,
`ace_getBitcoinBalances`, `ace_listAmmPools`, `ace_quoteAmmSwap`.

Plans (unsigned / payload only): `ace_planBitcoinDeposit`,
`ace_planBitcoinActivateBvm`, `ace_planBitcoinAceTransfer`,
`ace_planBitcoinWithdraw`.

The production BitVM peg is **off**. See [Bitcoin-like UX](BTC_BASE_LIKE_UX.md)
and [oBTC shared liquidity](OBTC_SHARED_LIQUIDITY.md).

## HFI Pay And VA-DAR

Intent / registry reads: `ace_hfiPayGetIntent`, `ace_hfiPayPendingForIdentifier`,
`ace_hfiPayIdentifierBound`, `ace_hfiPayLookupPrivateReceive`, `ace_vadarLookup`.

Mutating HFI / VA-DAR methods exist for enrolled wallets. Shared-network claims
go through an operator claim relay — do not assume unauthenticated public claim
submission. Papers: [VA-DAR](papers/07-2603.02690v1-VA-DAR.pdf),
[HFI Pay](papers/15-2603.26970v2-hfi-pay.pdf).

## Validator Onboarding

```bash
curl -s -X POST http://127.0.0.1:18545 \
  -H 'content-type: application/json' \
  -d '{"jsonrpc":"2.0","method":"ace_getValidatorOnboarding","params":[],"id":1}'
```

Reports the current validator admission policy. During testnet, full nodes are not automatically validators.

## Validator Candidate Check

```bash
curl -s -X POST http://127.0.0.1:18545 \
  -H 'content-type: application/json' \
  -d '{"jsonrpc":"2.0","method":"ace_checkValidatorCandidate","params":[],"id":1}'
```

Performs a local preflight check for validator candidate configuration. Passing this check does not grant validator rights by itself.

## Compatibility Notes

| Surface | Status |
| --- | --- |
| Native `ace_*` | Primary wallet / explorer surface |
| EVM `eth_*` / `net_*` / `web3_*` | Usable for MetaMask / ethers (gas fields are zero by design; no 4844/7702) |
| `eth_call` / `eth_estimateGas` reverts | As on Ethereum (2026-11-18): code 3, message `execution reverted` (with the reason of an `Error(string)`), the revert data in `data`; clients such as viem and ethers decode the contract error. Before, a revert came back as -32602 `invalid parameter` with the data in the text |
| `eth_estimateGas` | The smallest gas limit with which the call succeeds (2026-11-18), as geth finds it: a call that clears storage spends more before its refund than `gasUsed` reports, so the after-refund figure alone ran such transactions out of gas |
| Solana-named methods | Thin subset — not full `solana-web3.js` |
| Move / Aptos / Sui JSON-RPC | **Absent** — Move goes through ACE opcodes / `ace_submitSignedPayload` |
