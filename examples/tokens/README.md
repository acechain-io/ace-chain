# Tokens on ACE Chain

How to issue and mint a fungible token on ACE — and why it differs from the
"deploy a token contract" model of most chains.

## The model

ACE has a **native token runtime** (`ace-n-vm/src/token_runtime.rs`). A token is
a *mint* — `{ supply, decimals, authority }` — stored once in the shared state
tree under the token-program account. You do **not** deploy a contract to create
one. The mint is created through the SVM SPL-compatible `TokenProgram`:

- `CreateMint` (instruction `0x00`) — the signer becomes the mint authority.
- `MintToOwner` (instruction `0x01`) — only the authority can mint supply.

Because every VM shares one state tree, the same mint is simultaneously:

- an **SPL-style token** for SVM programs, and
- an **ERC-20** for EVM contracts, at an auto-registered synthetic address
  (`token_runtime::runtime_erc20_address_for_mint(mint_id)`).

No bridge, no wrapper — one balance, many execution environments.

## RPC flow

| Step | RPC | Notes |
| --- | --- | --- |
| build create payload | `ace_buildTokenCreate(seed_hex, decimals, issuer_idcom_hex)` | returns `{ payload_hex, mint_id_hex }`; `mint_id = SHA256("ace-user-mint:v1" \|\| issuer \|\| seed)` |
| build mint payload | `ace_buildTokenMint(mint_id_hex, owner_idcom_hex, amount)` | returns `{ payload_hex }` |
| sign | client-side | attestation over `SHA256(payload)` with `Domain(chain_id, slot)` |
| submit | `ace_submitSignedPayload(...)` | works for any n-VM opcode |

The build methods only encode the canonical `0x20` SVM-invoke payload; the
server never signs. The client signs the attestation and submits.

## Run the example

`mint_token.rs` walks the full flow end to end against a running devnet node:

```bash
cargo run -p ace-rpc --example mint_token -- \
  --rpc http://127.0.0.1:18545 \
  --chain-id 122766 \
  --symbol DEMO --decimals 6 --amount 1000000
```

Requirements:

- a node reachable at `--rpc` whose genesis `chain_id` matches `--chain-id`;
- the node built with the `devnet` feature (the example funds the issuer via
  `ace_faucet`; on a non-devnet node, fund the account another way and drop the
  faucet call).

The example: derives a deterministic issuer identity → funds it → `CreateMint`
→ `MintToOwner`. After it runs, the token is also visible to EVM contracts; see
[`../smart-contracts/`](../smart-contracts/).
