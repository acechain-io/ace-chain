# Smart contracts on ACE Chain

ACE runs EVM bytecode as one of its N-VM execution domains, so standard Solidity
contracts deploy and run unchanged. These examples are dependency-free (no
OpenZeppelin) so they read cleanly and compile with any recent `solc`.

| File | What it shows |
| --- | --- |
| `HelloStorage.sol` | Minimal deploy/call — the EVM "hello world" on ACE. |
| `SimpleToken.sol` | A full ERC-20 in Solidity — the *contract* token path. |
| `NativeTokenVault.sol` | An EVM contract managing a **native ACE token** via its synthetic ERC-20 address — the N-VM payoff. |
| `ObtcSwapPair.sol` | Uniswap-V2-shaped pair + router over **canonical oBTC / oAsset** runtime ERC-20 aliases — same mint as native AMM/BVM. |

## Native mint vs. contract token

- A **native mint** (see [`../tokens/`](../tokens/)) needs no contract, lives in
  the shared state tree, and is visible to every VM at once. Use it for plain
  fungible tokens.
- A **contract token** (`SimpleToken.sol`) is ordinary EVM state. Use it when you
  need custom logic (fees, vesting, hooks) a native mint does not provide.

`NativeTokenVault.sol` bridges the two ideas: it treats a native mint as a normal
`IERC20` and custodies it. The tokens it holds are the *same* balance an SVM
program or a native transfer sees — that is the point of the shared state tree.

`ObtcSwapPair.sol` is the DEX port path: Solidity teams deploy a familiar pair
against `runtime_erc20_address_for_mint(oBTC)` (and a quote oAsset). Liquidity
is still oBTC on the shared ledger — not a second wrapped BTC. The ACE-native
AMM (`ace-defi` opcodes `0x21`–`0x24`) is the protocol venue; this pair shows
how an EVM DEX can settle on the same asset.

## Compile

```bash
solc --bin --abi HelloStorage.sol SimpleToken.sol NativeTokenVault.sol ObtcSwapPair.sol -o build/
```

## Deploy

Deploy the produced bytecode with an EVM-create transaction (n-VM opcode `0x11`)
or through the `eth_sendRawTransaction` RPC path, the same as on Ethereum.

For a full English walkthrough (Foundry, Hardhat, ethers.js, viem, MetaMask,
raw RPC, native-mint ERC-20 addresses, ACE-GF vs secp deploy paths, and
ACE-vs-Ethereum differences), see
[`docs/SOLIDITY_SMART_CONTRACT_DEPLOYMENT.md`](../../docs/SOLIDITY_SMART_CONTRACT_DEPLOYMENT.md).

The same init bytecode also deploys on **TVM** (Tron namespace, opcode `0x41`)
via `ace_sendRawTransaction` with a Tron `CreateSmartContract` protobuf.

### Local solo-node smoke (EVM + TVM)

```bash
# 1) build node (once): cargo build --release -p ace-node --features devnet,stark,faucet
# 2) start 1-validator local node with funded EVM/Tron deployer accounts
./examples/smart-contracts/start_solo_for_solidity.sh

# 3) compile + deploy HelloStorage to both namespaces
solc --bin --abi --optimize HelloStorage.sol -o examples/smart-contracts/build/ --overwrite
python3 examples/smart-contracts/deploy_hello_evm_tvm.py --rpc http://127.0.0.1:18545
```

- **EVM**: `eth_sendRawTransaction` create tx (empty `to`), chain id `122766`
- **TVM**: Tron `CreateSmartContract` → ACE opcode `0x41`, isolated Tron address space

For `NativeTokenVault`, pass the native token's synthetic ERC-20 address to the
constructor. That address is derived on-chain by
`ace_n_vm::token_runtime::runtime_erc20_address_for_mint(mint_id)` from the
`mint_id` you chose when issuing the token.

## Public testnet (Uniswap V2)

Canonical Uniswap V2 (`WETH9` + `Factory` + `Router02`) plus two mock ERC-20s
and a live `TTA/TTB` pair are deployed on [testnet.acechain.io](https://testnet.acechain.io)
(chain id `122766`). Addresses and verification notes:

[`deployments/uniswap_v2_testnet.json`](./deployments/uniswap_v2_testnet.json)

These were submitted as native ACE payloads (`0x11` create / `0x10` call) signed
with an ACE-GF ML-DSA-44 credential — not BIP39 / MetaMask. On ACE, a Poseidon
`id_com` deployer maps to EVM `msg.sender` via `SHA-256("evm:" || id_com)[12..32]`.

### Portal (read-only verify + quote)

Open **Uniswap** in the Portal nav, or `/uniswap`. The page calls `eth_getCode`,
`getReserves`, and `getAmountsOut` through the Portal RPC. On-chain swaps still
need ACE-GF native signing, not a BIP39 MetaMask key.
