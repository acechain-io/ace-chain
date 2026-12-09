# Deploying Solidity Smart Contracts on ACE Chain

This guide is a practical, end-to-end reference for compiling, deploying, and
calling Solidity contracts on ACE Chain. It covers Foundry, Hardhat, ethers.js /
viem, MetaMask, and raw JSON-RPC. It also documents where ACE differs from
Ethereum so tooling expectations stay accurate.

Related material in this repository:

| Resource | Path |
| --- | --- |
| Example contracts | [`examples/smart-contracts/`](../examples/smart-contracts/) |
| Local EVM+TVM smoke script | [`examples/smart-contracts/start_solo_for_solidity.sh`](../examples/smart-contracts/start_solo_for_solidity.sh) |
| Testnet Uniswap V2 addresses | [`examples/smart-contracts/deployments/uniswap_v2_testnet.json`](../examples/smart-contracts/deployments/uniswap_v2_testnet.json) |
| RPC method catalog | [`docs/RPC_METHODS.md`](RPC_METHODS.md) |

---

## Table of contents

1. [Mental model](#1-mental-model)
2. [Network parameters](#2-network-parameters)
3. [Two deployment authorization paths](#3-two-deployment-authorization-paths)
4. [Prerequisites](#4-prerequisites)
5. [Fund a deployer account](#5-fund-a-deployer-account)
6. [Add ACE to MetaMask (or Rabby)](#6-add-ace-to-metamask-or-rabby)
7. [Example contracts in this repo](#7-example-contracts-in-this-repo)
8. [Compile with `solc`](#8-compile-with-solc)
9. [Local solo-node smoke (EVM + TVM)](#9-local-solo-node-smoke-evm--tvm)
10. [Deploy with Foundry](#10-deploy-with-foundry)
11. [Deploy with Hardhat](#11-deploy-with-hardhat)
12. [Deploy with ethers.js](#12-deploy-with-ethersjs)
13. [Deploy with viem](#13-deploy-with-viem)
14. [Deploy via raw JSON-RPC](#14-deploy-via-raw-json-rpc)
15. [Verify deployment and interact](#15-verify-deployment-and-interact)
16. [Constructor arguments and ABI encoding](#16-constructor-arguments-and-abi-encoding)
17. [Working with ACE native tokens from Solidity](#17-working-with-ace-native-tokens-from-solidity)
18. [Testnet reference deployments (Uniswap V2)](#18-testnet-reference-deployments-uniswap-v2)
19. [Upgradeable patterns, CREATE2, and factories](#19-upgradeable-patterns-create2-and-factories)
20. [Events, receipts, and indexing](#20-events-receipts-and-indexing)
21. [Security checklist before mainnet](#21-security-checklist-before-mainnet)
22. [Differences from Ethereum (read carefully)](#22-differences-from-ethereum-read-carefully)
23. [Troubleshooting](#23-troubleshooting)
24. [Quick reference](#24-quick-reference)

---

## 1. Mental model

ACE runs EVM bytecode through an embedded **revm** engine as one domain of its
**N-VM** (Native multi-VM) execution layer. From a Solidity developer's point of
view:

- You write ordinary Solidity (`pragma solidity ^0.8.x`).
- You compile to EVM bytecode with `solc`, Foundry, or Hardhat.
- You deploy with a standard **contract-create** transaction (empty `to`,
  initcode in `data`).
- Under the hood the node routes that create through the N-VM EVM create path
  (opcode family `0x11` / `eth_sendRawTransaction`).
- After inclusion, `eth_getCode` returns the runtime bytecode at the new address.
- Calls use the same ABI as on Ethereum: `eth_call` for reads, signed
  transactions for state-changing methods.

ACE is **EVM-compatible**, not Ethereum-identical. Keep the differences in
[§22](#22-differences-from-ethereum-read-carefully) in mind — especially gas
pricing, identity mapping, and unsupported transaction types.

```
┌─────────────┐     signed raw tx      ┌──────────────┐
│ MetaMask /  │ ─────────────────────► │ ACE JSON-RPC │
│ Foundry /   │   eth_sendRawTransaction│  eth_* API   │
│ Hardhat     │ ◄───────────────────── │              │
└─────────────┘     tx hash / receipt  └──────┬───────┘
                                              │
                                              ▼
                                       ┌──────────────┐
                                       │ N-VM / revm  │
                                       │ EVM domain   │
                                       └──────┬───────┘
                                              │
                                              ▼
                                       ┌──────────────┐
                                       │ Shared state │
                                       │ tree (ledger)│
                                       └──────────────┘
```

---

## 2. Network parameters

| Parameter | Value |
| --- | --- |
| Public testnet RPC | `https://testnet.acechain.io/rpc` |
| Local node RPC (default) | `http://127.0.0.1:18545` |
| Chain ID (decimal) | `122766` |
| Chain ID (hex) | `0x1df8e` |
| Native gas / value token | **ACE** (9 decimals) |
| Block / slot mapping | Slot numbers map to EVM block numbers |
| Default local P2P | `31333` (node-1) |

Confirm live values against a node before deploying:

```bash
RPC="${RPC:-https://testnet.acechain.io/rpc}"

curl -s -X POST "$RPC" -H 'content-type: application/json' \
  -d '{"jsonrpc":"2.0","method":"eth_chainId","params":[],"id":1}'

curl -s -X POST "$RPC" -H 'content-type: application/json' \
  -d '{"jsonrpc":"2.0","method":"eth_blockNumber","params":[],"id":1}'

curl -s -X POST "$RPC" -H 'content-type: application/json' \
  -d '{"jsonrpc":"2.0","method":"web3_clientVersion","params":[],"id":1}'

curl -s -X POST "$RPC" -H 'content-type: application/json' \
  -d '{"jsonrpc":"2.0","method":"ace_getRpcCapabilities","params":[],"id":1}'
```

`eth_chainId` should return `"0x1df8e"` (122766). If it does not, stop and
re-check the endpoint — a wrong chain ID will invalidate EIP-155 signatures.

---

## 3. Two deployment authorization paths

ACE accepts Solidity **bytecode** the same way Ethereum does, but the
*credential* that authorizes the create can come from either of two worlds:

| Path | How you sign | Typical tools | `msg.sender` |
| --- | --- | --- | --- |
| **A. Ethereum-compatible** | secp256k1 EIP-155 / EIP-1559 raw tx | MetaMask, Foundry `forge create`, Hardhat, ethers, viem | Recovered EVM address from the secp signature |
| **B. ACE-native credential** | ACE-GF attestation (e.g. ML-DSA-44) over N-VM create payload `0x11` | Portal / ACE wallet / custom native submitters | EVM address derived from Poseidon `id_com` (see note below) |

Most of this guide documents **path A**, because it matches the Ethereum
tooling you already know.

**Path B note (testnet Uniswap deploy):** some contracts on public testnet were
submitted as native ACE payloads (`0x11` create / `0x10` call) signed with an
ACE-GF ML-DSA-44 credential — not a BIP39 MetaMask key. On that path, a Poseidon
`id_com` maps to the EVM `msg.sender` via
`SHA-256("evm:" || id_com)[12..32]`. Portal Uniswap pages can *read* those
contracts over `eth_*`; on-chain swaps that require the original deployer still
need ACE-GF native signing. See
[`examples/smart-contracts/README.md`](../examples/smart-contracts/README.md).

The same init bytecode can also be deployed into the **TVM / Tron namespace**
(opcode `0x41`) via `ace_sendRawTransaction` with a Tron `CreateSmartContract`
protobuf — a separate address space from EVM. Section 9 covers the local smoke
that deploys `HelloStorage` to both.

---

## 4. Prerequisites

Install only what your preferred toolchain needs.

### 4.1 Common tools

- **Git** and a checkout of this repository (for examples).
- A funded **secp256k1** EVM keypair (MetaMask / cast / ethers wallet) for path A.
- Network access to the RPC endpoint above, or a local `ace-node`.

### 4.2 Solidity compiler

Any recent `solc` that can compile `^0.8.20` works for the in-repo examples.
Uniswap v4 uses Cancun transient storage. Compile those contracts with
`--evm-version cancun`. Older examples in this repository can stay on
`--evm-version shanghai`. Foundry reads the version from `foundry.toml`.

```bash
# macOS (Homebrew)
brew install solidity

# Or via solc-select / Docker / Foundry's bundled solc
solc --version
```

### 4.3 Foundry (recommended for CLI deploys)

```bash
curl -L https://foundry.paradigm.xyz | bash
foundryup
forge --version
cast --version
```

### 4.4 Hardhat / Node.js

```bash
node --version   # Node 18+ recommended
npm --version
```

### 4.5 Optional: local ACE node

For offline or CI deploys, run the one-validator
smoke helper in §9. The JSON-RPC listener on node-1 defaults to
`http://127.0.0.1:18545` with chain ID `122766` (local devnet).

---

## 5. Fund a deployer account

Gas fields on ACE's `eth_*` surface currently report **zero** (see §22). You
still need a funded account for native value transfers and for any fee path the
node enforces outside the Ethereum gas-price fields. Treat "have ACE balance" as
a hard prerequisite.

### 5.1 Check balance

```bash
RPC=https://testnet.acechain.io/rpc
ADDR=0xYourEvmAddress

curl -s -X POST "$RPC" -H 'content-type: application/json' \
  -d "{\"jsonrpc\":\"2.0\",\"method\":\"eth_getBalance\",\"params\":[\"$ADDR\",\"latest\"],\"id\":1}"
```

### 5.2 Faucet (devnet / faucet-enabled operators only)

Some operator images expose `ace_faucet`. Public full-node builds often omit it.
Probe first; do not assume a public faucet exists:

```bash
curl -s -X POST https://testnet.acechain.io/rpc \
  -H 'content-type: application/json' \
  -d '{"jsonrpc":"2.0","method":"ace_faucet","params":["<32-byte-xid-hex>",1000000],"id":1}'
```

If the response says the faucet is unavailable, fund the address through your
testnet ops path (Portal faucet UI, operator drip, or genesis-funded keys on a
local cluster).

### 5.3 Local genesis accounts

Local 3-node genesis ships large balances on well-known accounts. The solo smoke script in
§9 also funds dedicated EVM/Tron deployer accounts. Use those only on throwaway
local nets — never reuse demo keys on a shared network.

---

## 6. Add ACE to MetaMask (or Rabby)

1. Open MetaMask → **Settings → Networks → Add network → Add a network manually**.
2. Fill in:

| Field | Value |
| --- | --- |
| Network name | `ACE Testnet` |
| New RPC URL | `https://testnet.acechain.io/rpc` |
| Chain ID | `122766` |
| Currency symbol | `ACE` |
| Block explorer URL | *(optional; point at your explorer if you run one)* |

3. Switch MetaMask to **ACE Testnet**.
4. Confirm the account shows a non-zero ACE balance (or fund it).

Notes:

- The node does **not** implement `eth_sendTransaction`. Wallets must sign
  locally and submit via `eth_sendRawTransaction` (MetaMask already does this).
- Import the same secp256k1 private key into Foundry / Hardhat if you want CLI
  and browser to share one deployer address.

---

## 7. Example contracts in this repo

Dependency-free samples live under [`examples/smart-contracts/`](../examples/smart-contracts/):

| File | Purpose |
| --- | --- |
| `HelloStorage.sol` | Minimal set/get — first deploy target |
| `SimpleToken.sol` | Self-contained ERC-20 (contract token path) |
| `NativeTokenVault.sol` | Custodies an ACE **native mint** via its synthetic ERC-20 address |
| `ObtcSwapPair.sol` | Uniswap-V2-shaped pair over runtime ERC-20 aliases (oBTC / oAsset) |
| `DemoUniswap.sol` | Larger Uniswap-V2-shaped demo used on public testnet |

**Contract token vs native mint:**

- A **contract token** (`SimpleToken.sol`) is ordinary EVM storage. Use it when
  you need custom Solidity logic (fees, vesting, hooks).
- A **native mint** lives in the shared state tree and is visible to every VM
  (see [`examples/tokens/`](../examples/tokens/)). No Solidity deploy is required
  to create one; EVM sees it at a deterministic synthetic ERC-20 address.

---

## 8. Compile with `solc`

From the repository root:

```bash
cd examples/smart-contracts
mkdir -p build
solc --bin --abi --optimize --optimize-runs 200 \
  HelloStorage.sol SimpleToken.sol NativeTokenVault.sol ObtcSwapPair.sol \
  -o build/ --overwrite
```

Outputs:

- `build/HelloStorage.bin` — creation bytecode (hex, no `0x` prefix from solc)
- `build/HelloStorage.abi` — JSON ABI

Inspect bytecode size (EIP-170 style limit awareness; keep contracts lean):

```bash
wc -c build/HelloStorage.bin
# runtime size ≈ (creation size − constructor/init overhead); check after deploy
# with eth_getCode and measure hex length / 2
```

---

## 9. Local solo-node smoke (EVM + TVM)

The repository includes a one-validator helper that funds EVM and Tron deployer
accounts and exposes RPC on `http://127.0.0.1:18545`:

```bash
# 1) build node (once)
cargo build --release -p ace-node --features devnet,stark,faucet

# 2) start solo node
./examples/smart-contracts/start_solo_for_solidity.sh

# 3) compile + deploy HelloStorage to EVM and TVM namespaces
solc --bin --abi --optimize HelloStorage.sol \
  -o examples/smart-contracts/build/ --overwrite
python3 examples/smart-contracts/deploy_hello_evm_tvm.py \
  --rpc http://127.0.0.1:18545
```

What that proves:

- **EVM**: `eth_sendRawTransaction` create tx (empty `to`), chain id `122766`
- **TVM**: Tron `CreateSmartContract` → ACE opcode `0x41`, isolated Tron address space

Use this before chasing public-testnet issues — it isolates compiler / bytecode
problems from network / faucet / wallet problems.

---

## 10. Deploy with Foundry

### 10.1 One-shot `forge create` (no project scaffolding)

```bash
export RPC_URL=https://testnet.acechain.io/rpc
export PRIVATE_KEY=0xYOUR_DEPLOYER_PRIVATE_KEY   # never commit this

cd examples/smart-contracts

forge create HelloStorage.sol:HelloStorage \
  --rpc-url "$RPC_URL" \
  --private-key "$PRIVATE_KEY" \
  --broadcast
```

Successful output includes the deployed address. Save it:

```bash
export HELLO=0xDeployedAddress
```

### 10.2 Deploy with constructor args (`SimpleToken`)

```bash
# name, symbol, decimals, initialSupply (base units)
forge create SimpleToken.sol:SimpleToken \
  --rpc-url "$RPC_URL" \
  --private-key "$PRIVATE_KEY" \
  --constructor-args "Demo Token" "DEMO" 18 1000000000000000000000000 \
  --broadcast
```

### 10.3 Deploy `NativeTokenVault` against a native mint

1. Issue or look up a native mint id (32-byte hex).
2. Derive the synthetic ERC-20 address:

```python
import hashlib
mint_id = bytes.fromhex("<your 32-byte mint id hex>")
addr = hashlib.sha256(b"erc20-addr:" + mint_id).digest()[12:32]
print("0x" + addr.hex())
```

3. Deploy the vault:

```bash
export NATIVE_ERC20=0xDerivedAddressAbove

forge create NativeTokenVault.sol:NativeTokenVault \
  --rpc-url "$RPC_URL" \
  --private-key "$PRIVATE_KEY" \
  --constructor-args "$NATIVE_ERC20" \
  --broadcast
```

### 10.4 Scripted deploy (`forge script`)

```solidity
// script/DeployHello.s.sol
// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;

import "forge-std/Script.sol";
import "../HelloStorage.sol";

contract DeployHello is Script {
    function run() external {
        uint256 pk = vm.envUint("PRIVATE_KEY");
        vm.startBroadcast(pk);
        HelloStorage c = new HelloStorage();
        console2.log("HelloStorage", address(c));
        vm.stopBroadcast();
    }
}
```

```bash
forge script script/DeployHello.s.sol:DeployHello \
  --rpc-url "$RPC_URL" \
  --broadcast \
  -vvvv
```

### 10.5 Post-deploy calls with `cast`

```bash
# write
cast send "$HELLO" "set(uint256)" 42 \
  --rpc-url "$RPC_URL" --private-key "$PRIVATE_KEY"

# read
cast call "$HELLO" "get()(uint256)" --rpc-url "$RPC_URL"

# code present?
cast code "$HELLO" --rpc-url "$RPC_URL" | head -c 66
```

### 10.6 Gas flags on ACE

`eth_gasPrice` / `eth_maxPriorityFeePerGas` return zero on ACE. Foundry usually
still succeeds with default gas limits. If a tool insists on EIP-1559 fields:

```bash
forge create HelloStorage.sol:HelloStorage \
  --rpc-url "$RPC_URL" \
  --private-key "$PRIVATE_KEY" \
  --legacy \
  --gas-price 0 \
  --broadcast
```

Prefer `--legacy` only when your client mis-handles zero tip/base-fee fields.

---

## 11. Deploy with Hardhat

### 11.1 Minimal project layout

```bash
mkdir -p ace-hello && cd ace-hello
npm init -y
npm install --save-dev hardhat @nomicfoundation/hardhat-toolbox dotenv
npx hardhat init   # choose "Create a JavaScript project" (or TypeScript)
```

Copy or symlink the example:

```bash
cp /path/to/ace-chain/examples/smart-contracts/HelloStorage.sol contracts/
```

### 11.2 `hardhat.config.js`

```js
require("@nomicfoundation/hardhat-toolbox");
require("dotenv").config();

const PRIVATE_KEY = process.env.PRIVATE_KEY || "0x" + "11".repeat(32);

/** @type import('hardhat/config').HardhatUserConfig */
module.exports = {
  solidity: {
    version: "0.8.20",
    settings: { optimizer: { enabled: true, runs: 200 } },
  },
  networks: {
    aceTestnet: {
      url: process.env.RPC_URL || "https://testnet.acechain.io/rpc",
      chainId: 122766,
      accounts: [PRIVATE_KEY],
      // ACE reports zero gas price; pin if your Hardhat version estimates poorly
      gasPrice: 0,
    },
    aceLocal: {
      url: "http://127.0.0.1:18545",
      chainId: 122766,
      accounts: [PRIVATE_KEY],
      gasPrice: 0,
    },
  },
};
```

`.env` (never commit):

```bash
PRIVATE_KEY=0xYOUR_DEPLOYER_PRIVATE_KEY
RPC_URL=https://testnet.acechain.io/rpc
```

### 11.3 Deploy script

`scripts/deploy.js`:

```js
const hre = require("hardhat");

async function main() {
  const Hello = await hre.ethers.getContractFactory("HelloStorage");
  const hello = await Hello.deploy();
  await hello.waitForDeployment();
  const address = await hello.getAddress();
  console.log("HelloStorage deployed to", address);

  const tx = await hello.set(42n);
  await tx.wait();
  console.log("get() =", (await hello.get()).toString());
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
```

```bash
npx hardhat compile
npx hardhat run scripts/deploy.js --network aceTestnet
```

### 11.4 Hardhat + OpenZeppelin

OpenZeppelin Contracts compile and deploy the same way as on Ethereum. Pin a
version, enable the optimizer, and test upgrade scripts against ACE testnet
before production. The DeFi bridge package under
[`ace-defi-contracts/ethereum/`](../ace-defi-contracts/ethereum/) is a Hardhat
reference that already uses OpenZeppelin v5 (those contracts target Ethereum /
Sepolia as a *bridge* destination — reuse the Hardhat patterns, not necessarily
the bridge addresses, when deploying *onto* ACE).

---

## 12. Deploy with ethers.js

```bash
npm install ethers dotenv
```

`deploy.mjs`:

```js
import "dotenv/config";
import { readFileSync } from "fs";
import { ethers } from "ethers";

const RPC = process.env.RPC_URL || "https://testnet.acechain.io/rpc";
const pk = process.env.PRIVATE_KEY;
if (!pk) throw new Error("PRIVATE_KEY required");

const provider = new ethers.JsonRpcProvider(RPC, 122766);
const wallet = new ethers.Wallet(pk, provider);

const abi = JSON.parse(readFileSync("./build/HelloStorage.abi", "utf8"));
const bytecode = "0x" + readFileSync("./build/HelloStorage.bin", "utf8").trim();

const factory = new ethers.ContractFactory(abi, bytecode, wallet);
const contract = await factory.deploy();
console.log("tx:", contract.deploymentTransaction().hash);
await contract.waitForDeployment();
console.log("address:", await contract.getAddress());

const tx = await contract.set(7n);
await tx.wait();
console.log("get:", (await contract.get()).toString());
```

```bash
# compile first (see §7), then:
node deploy.mjs
```

### Nonce management

```js
const nonce = await provider.getTransactionCount(wallet.address, "pending");
const contract = await factory.deploy({ nonce });
```

Always advance from `eth_getTransactionCount` when sending bursts of creates;
do not hard-code nonces across processes.

---

## 13. Deploy with viem

```bash
npm install viem dotenv
```

`deploy-viem.mjs`:

```js
import "dotenv/config";
import { readFileSync } from "fs";
import {
  createWalletClient,
  createPublicClient,
  http,
  defineChain,
} from "viem";
import { privateKeyToAccount } from "viem/accounts";

const aceTestnet = defineChain({
  id: 122766,
  name: "ACE Testnet",
  nativeCurrency: { name: "ACE", symbol: "ACE", decimals: 9 },
  rpcUrls: {
    default: { http: [process.env.RPC_URL || "https://testnet.acechain.io/rpc"] },
  },
});

const account = privateKeyToAccount(process.env.PRIVATE_KEY);
const transport = http();
const publicClient = createPublicClient({ chain: aceTestnet, transport });
const walletClient = createWalletClient({ account, chain: aceTestnet, transport });

const abi = JSON.parse(readFileSync("./build/HelloStorage.abi", "utf8"));
const bytecode = `0x${readFileSync("./build/HelloStorage.bin", "utf8").trim()}`;

const hash = await walletClient.deployContract({ abi, bytecode, args: [] });
console.log("tx", hash);
const receipt = await publicClient.waitForTransactionReceipt({ hash });
console.log("contract", receipt.contractAddress);

const value = await publicClient.readContract({
  address: receipt.contractAddress,
  abi,
  functionName: "get",
});
console.log("get", value);
```

---

## 14. Deploy via raw JSON-RPC

Use this path when debugging wallets or building custom clients.

### 14.1 Build and sign a legacy create transaction

With `cast` (Foundry):

```bash
BYTECODE=0x$(cat build/HelloStorage.bin)

cast send --create "$BYTECODE" \
  --rpc-url "$RPC_URL" \
  --private-key "$PRIVATE_KEY" \
  --chain 122766
```

Or sign offline, then submit:

```bash
SIGNED=$(cast mktx --create "$BYTECODE" \
  --private-key "$PRIVATE_KEY" \
  --rpc-url "$RPC_URL" \
  --chain 122766)

curl -s -X POST "$RPC_URL" -H 'content-type: application/json' \
  -d "{\"jsonrpc\":\"2.0\",\"method\":\"eth_sendRawTransaction\",\"params\":[\"$SIGNED\"],\"id\":1}"
```

### 14.2 Supported transaction types

| Type | Status on ACE |
| --- | --- |
| Legacy (type `0x0`) | Supported |
| EIP-2930 (type `0x01`) | Supported |
| EIP-1559 (type `0x02`) | Supported |
| EIP-4844 blob (type `0x03`) | **Rejected** at execution |
| EIP-7702 (type `0x04`) | **Rejected** at execution |

Do not send blob or 7702 transactions; the RPC layer returns an explicit error.

### 14.3 Estimate gas before sending

```bash
curl -s -X POST "$RPC_URL" -H 'content-type: application/json' \
  -d "{\"jsonrpc\":\"2.0\",\"method\":\"eth_estimateGas\",\"params\":[{\"from\":\"$ADDR\",\"data\":\"$BYTECODE\"}],\"id\":1}"
```

Use the returned limit (or a safe multiple) as `gas` on the signed transaction.

---

## 15. Verify deployment and interact

### 15.1 Receipt and contract address

```bash
TX=0xYourTxHash

curl -s -X POST "$RPC_URL" -H 'content-type: application/json' \
  -d "{\"jsonrpc\":\"2.0\",\"method\":\"eth_getTransactionReceipt\",\"params\":[\"$TX\"],\"id\":1}"
```

Look for:

- `status`: `"0x1"` success / `"0x0"` revert
- `contractAddress`: the deployed address on creates
- `logs`: constructor / initialize events if any

### 15.2 Code at address

```bash
curl -s -X POST "$RPC_URL" -H 'content-type: application/json' \
  -d "{\"jsonrpc\":\"2.0\",\"method\":\"eth_getCode\",\"params\":[\"$HELLO\",\"latest\"],\"id\":1}"
```

`"0x"` means no contract (wrong address, failed create, or wrong network).

### 15.3 `eth_call` read

`get()` selector is `0x6d4ce63c`:

```bash
curl -s -X POST "$RPC_URL" -H 'content-type: application/json' \
  -d "{\"jsonrpc\":\"2.0\",\"method\":\"eth_call\",\"params\":[{\"to\":\"$HELLO\",\"data\":\"0x6d4ce63c\"},\"latest\"],\"id\":1}"
```

### 15.4 Storage slot (advanced)

```bash
# slot 0 for HelloStorage's `value` (layout-dependent)
curl -s -X POST "$RPC_URL" -H 'content-type: application/json' \
  -d "{\"jsonrpc\":\"2.0\",\"method\":\"eth_getStorageAt\",\"params\":[\"$HELLO\",\"0x0\",\"latest\"],\"id\":1}"
```

### 15.5 Full call round-trip with `cast`

```bash
cast send "$HELLO" "set(uint256)" 123 --rpc-url "$RPC_URL" --private-key "$PRIVATE_KEY"
cast call "$HELLO" "get()(uint256)" --rpc-url "$RPC_URL"
cast logs --address "$HELLO" --rpc-url "$RPC_URL" --from-block 0
```

---

## 16. Constructor arguments and ABI encoding

Creation transaction `data` is:

```
initcode = creation_bytecode || abi.encode(constructor_args...)
```

Foundry / Hardhat / ethers append constructor encoding automatically when you
pass `--constructor-args` / constructor parameters. If you build raw payloads:

```bash
# Example: SimpleToken(string,string,uint8,uint256)
ARGS=$(cast abi-encode "constructor(string,string,uint8,uint256)" \
  "Demo Token" "DEMO" 18 1000000000000000000000000)

CREATE_DATA=0x$(cat build/SimpleToken.bin)$(echo "$ARGS" | sed 's/^0x//')

cast send --create "$CREATE_DATA" \
  --rpc-url "$RPC_URL" --private-key "$PRIVATE_KEY" --chain 122766
```

Common pitfalls:

- Encoding strings/bytes without the dynamic offset head.
- Passing human decimals instead of base units for `uint256` supplies.
- Forgetting to update bytecode after a recompile (ABI drift).

---

## 17. Working with ACE native tokens from Solidity

ACE's differentiator vs a vanilla EVM L1/L2: **native mints** in the shared
state tree appear to Solidity as ERC-20 contracts at deterministic addresses.

```
erc20_address = sha256("erc20-addr:" || mint_id)[12..32]   // last 20 bytes
```

From a contract, treat that address as `IERC20`:

```solidity
IERC20 token = IERC20(nativeTokenErc20Address);
token.transferFrom(msg.sender, address(this), amount);
```

See [`NativeTokenVault.sol`](../examples/smart-contracts/NativeTokenVault.sol).

For oBTC / oAsset DEX-shaped settlement, study
[`ObtcSwapPair.sol`](../examples/smart-contracts/ObtcSwapPair.sol): pair reserves
are the **same** mint balances native AMM / BVM / SVM faces see — not a second
wrapped BTC.

---

## 18. Testnet reference deployments (Uniswap V2)

Public testnet already hosts a Uniswap-V2-shaped stack (WETH9, Factory,
Router02, two mock ERC-20s, and a live `TTA/TTB` pair). Canonical address file:

[`examples/smart-contracts/deployments/uniswap_v2_testnet.json`](../examples/smart-contracts/deployments/uniswap_v2_testnet.json)

| Item | Value |
| --- | --- |
| Network | `https://testnet.acechain.io/rpc` |
| Chain ID | `122766` |
| HelloStorage | `0xf52e34b2f0d6c68fd909ac31870ce469dd2fedfc` |
| WETH9 | `0xaf880d9ddde28d40a3659b73b9107d323a777c03` |
| UniswapV2Factory | `0xd112d8426388c94fb849b72563cedecc5302f023` |
| UniswapV2Router02 | `0x35111a5a410aeca21ca2b53031c6cb8250593573` |
| TokenA (TTA) | `0xe574c7f90db8f613ecad469a0282076bc2c846f8` |
| TokenB (TTB) | `0xb36ca2dd9e4ac95b55ef391ddfcf4acd1353b383` |
| Pair TTA/TTB | `0x86ab956b5887bf9dae20523bc8a5853bc01454f2` |

Quick read-only checks:

```bash
RPC=https://testnet.acechain.io/rpc
FACTORY=0xd112d8426388c94fb849b72563cedecc5302f023

# allPairsLength()
cast call "$FACTORY" "allPairsLength()(uint256)" --rpc-url "$RPC"

# code at Router
cast code 0x35111a5a410aeca21ca2b53031c6cb8250593573 --rpc-url "$RPC" | head -c 66
```

These were deployed via the ACE-native credential path (§3). Portal **Uniswap**
(`/uniswap`) verifies code and quotes through `eth_*`; executing swaps that
require the original deployer still needs ACE-GF native signing.

---

## 19. Upgradeable patterns, CREATE2, and factories

### 19.1 What works like Ethereum

- Ordinary `CREATE` (nonce-based address).
- Factory contracts that `new Child(...)`.
- Proxy patterns that rely on standard EVM opcodes (`delegatecall`, `sload` /
  `sstore` layout) — UUPS / transparent proxies compile and run if the
  implementation is valid EVM bytecode.
- `CREATE2` **inside** EVM bytecode (the `create2` opcode via revm), subject to
  the same salt/initcode address formula as Ethereum.

### 19.2 What to validate yourself

- Confirm deterministic addresses with a dry-run `eth_call` factory simulation
  before broadcasting.
- ACE identity mapping means an EVM address corresponds to an ACE account via
  `legacy_idcom_evm`; do not assume bare Ethereum account semantics for
  cross-VM ownership without checking identity docs.
- There is no `debug_*` / `trace_*` namespace yet — Tenderly-style tracing and
  some Foundry debug flows are limited. Prefer unit tests + receipt logs.

### 19.3 Optional: n-VM create opcode

Programmatic / non-wallet pipelines can also submit an EVM-create through ACE's
raw-chain / N-VM create path (`0x11`). For application developers, prefer
`eth_sendRawTransaction` so MetaMask, Foundry, and Hardhat stay portable —
unless you intentionally target ACE-GF credentials (§3 path B).

---

## 20. Events, receipts, and indexing

Implemented filter surface (see EVM compatibility doc):

```
eth_getLogs
eth_newFilter
eth_getFilterChanges
eth_getFilterLogs
eth_subscribe / eth_unsubscribe   # WebSocket
```

Example: listen for `ValueChanged(address,uint256)` from `HelloStorage`
(topic0 = `keccak256("ValueChanged(address,uint256)")`):

```bash
TOPIC0=$(cast sig-event "ValueChanged(address,uint256)")

curl -s -X POST "$RPC_URL" -H 'content-type: application/json' \
  -d "{\"jsonrpc\":\"2.0\",\"method\":\"eth_getLogs\",\"params\":[{\"address\":\"$HELLO\",\"topics\":[\"$TOPIC0\"],\"fromBlock\":\"0x0\",\"toBlock\":\"latest\"}],\"id\":1}"
```

Indexers should key off `transactionHash` + `logIndex` and treat slot numbers as
block numbers. Reorg / finality semantics follow ACE consensus, not Ethereum
PoS — wait for your product's chosen finality depth before crediting deposits.

---

## 21. Security checklist before mainnet

1. **Compiler**: pin `solc` version; enable optimizer with a deliberate `runs`.
2. **Tests**: Foundry/`forge test` or Hardhat suites against a local ACE node,
   not only `hardhat` network.
3. **Access control**: explicit `onlyOwner` / roles; no default admin left on
   hot keys.
4. **External calls**: checks-effects-interactions; reentrancy guards where
   needed.
5. **Token assumptions**: if using native ACE mints via synthetic ERC-20, test
   `transfer` / `transferFrom` / `approve` against the real shim, not a mock
   that diverges.
6. **Upgrade safety**: storage layout gaps, `_disableInitializers` on impls.
7. **Ops**: multisig / timelock for owners; documented pause path.
8. **Secrets**: deployer keys in CI secrets or hardware wallets — never in git.
9. **Chain ID**: production genesis must use a non-reserved, ACE-specific chain
   ID (nodes refuse reserved public EVM IDs in production proof modes).
10. **Audit**: third-party review for anything that holds value.

---

## 22. Differences from Ethereum (read carefully)

| Area | ACE behavior |
| --- | --- |
| Gas token | Native **ACE** (9 decimals), not ETH |
| `eth_gasPrice` / priority fee | Returned as **zero**; fees are handled outside classic Ethereum gas auctions |
| `eth_sendTransaction` | **Not provided** — node holds no keys; use `eth_sendRawTransaction` |
| Tx types 0x03 / 0x04 | **Rejected** |
| Identity | EVM 20-byte addresses map into ACE accounts via `legacy_idcom_evm` |
| Finality | Mapped block/slot view; consensus is ACE BFT-style, not Ethereum PoS |
| `debug_*` / `trace_*` | **Not implemented** |
| Shared assets | Native mints appear as ERC-20s at synthetic addresses (N-VM bonus) |
| Multi-VM | Same ledger can be reached from SVM / native opcodes — design for that |

Positioning line used elsewhere in the docs: use your existing Solidity,
Foundry, MetaMask, and ethers skills; mind gas token, identity, and the absent
tracing namespace.

---

## 23. Troubleshooting

| Symptom | Likely cause | Fix |
| --- | --- | --- |
| `invalid chain id` / signature error | Wallet chain ID ≠ 122766 | Re-add network; confirm `eth_chainId` |
| `eth_getCode` → `0x` | Failed create, wrong address, or wrong RPC | Check receipt `status` and network |
| Tx stuck / no receipt | Not broadcast, or watching wrong endpoint | Resubmit; query same RPC you sent to |
| Hardhat gas estimation fails | Zero fee fields confuse estimator | Set `gasPrice: 0`, pin `gas`, or use `--legacy` in Foundry |
| Blob / 7702 errors | Unsupported tx type | Use legacy / 1559 type 2 without blobs |
| `eth_sendTransaction` missing | Expected — by design | Sign locally |
| Native vault `transferFrom` fails | Missing ERC-20 `approve`, or wrong synthetic address | Approve vault; re-derive address from mint id |
| Faucet errors | Public image without faucet feature | Fund via ops / Portal / local genesis |
| Tooling needs traces | `debug_*` absent | Use events + unit tests |

Enable verbose client logs:

```bash
forge create ... -vvvv
# or
cast send ... --async   # print hash, then poll receipt yourself
```

Capability probe when something "should" exist but does not:

```bash
curl -s -X POST "$RPC_URL" -H 'content-type: application/json' \
  -d '{"jsonrpc":"2.0","method":"ace_getRpcCapabilities","params":[],"id":1}'
```

---

## 24. Quick reference

```bash
export RPC_URL=https://testnet.acechain.io/rpc
export PRIVATE_KEY=0x...
export CHAIN_ID=122766

# Compile
cd examples/smart-contracts
solc --bin --abi --optimize --optimize-runs 200 HelloStorage.sol -o build/ --overwrite

# Deploy (Foundry)
forge create HelloStorage.sol:HelloStorage \
  --rpc-url "$RPC_URL" --private-key "$PRIVATE_KEY" --broadcast

# Call
cast send "$HELLO" "set(uint256)" 42 --rpc-url "$RPC_URL" --private-key "$PRIVATE_KEY"
cast call "$HELLO" "get()(uint256)" --rpc-url "$RPC_URL"
```

MetaMask network: **ACE Testnet** / RPC `https://testnet.acechain.io/rpc` /
chain ID **122766** / symbol **ACE**.

---

## Appendix A — Minimal `HelloStorage` source

```solidity
// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;

contract HelloStorage {
    uint256 private value;

    event ValueChanged(address indexed by, uint256 newValue);

    function set(uint256 newValue) external {
        value = newValue;
        emit ValueChanged(msg.sender, newValue);
    }

    function get() external view returns (uint256) {
        return value;
    }
}
```

Canonical copy: [`examples/smart-contracts/HelloStorage.sol`](../examples/smart-contracts/HelloStorage.sol).

## Appendix B — Implemented `eth_*` surface (deploy/call relevant)

```
eth_chainId  eth_blockNumber  eth_gasPrice
eth_getBalance  eth_getCode  eth_getStorageAt
eth_call  eth_estimateGas  eth_getTransactionCount
eth_sendRawTransaction
eth_getTransactionReceipt  eth_getTransactionByHash
eth_getBlockByNumber  eth_getBlockByHash
eth_getLogs  eth_newFilter  eth_getFilterChanges  eth_getFilterLogs
eth_subscribe / eth_unsubscribe
eth_feeHistory  eth_maxPriorityFeePerGas  eth_syncing  eth_accounts
net_version  net_listening  net_peerCount  web3_clientVersion
```

Full capability discovery: `ace_getRpcCapabilities` (see
[`docs/RPC_METHODS.md`](RPC_METHODS.md)).

## Appendix C — Document history

| Date | Notes |
| --- | --- |
| 2026-10-20 | Initial detailed English deployment guide for ACE Solidity / EVM |

If network endpoints or fee semantics change, update §2 and §22 first, then the
tool-specific gas flags in §10–§13.
