# Solana-light port examples (ACE)

**Product goal:** Solana developers can **port application logic** onto ACE
using the solana-light dialect — not full Agave / mainnet `.so` compatibility.

| Doc | Role |
| --- | --- |
| [`docs/SVM_SOLANA_LIGHT_DIALECT.md`](../../docs/SVM_SOLANA_LIGHT_DIALECT.md) | What to change when leaving Solana |
| [`docs/SVM_SOLANA_LIGHT_PORT_TOOLING.md`](../../docs/SVM_SOLANA_LIGHT_PORT_TOOLING.md) | **lint / fix / PDA / deploy CLI** |
| [`docs/plans/SOLANA_LIGHT_PORTABILITY_PLAN.md`](../../docs/plans/SOLANA_LIGHT_PORTABILITY_PLAN.md) | Expansion phases |
| [`docs/SVM_SBPF_INTEGRATION.md`](../../docs/SVM_SBPF_INTEGRATION.md) | Wire opcodes / syscalls |

> **Do not say** “Solana-compatible chain” or “run mainnet programs unchanged.”
> Say: **solana-light dialect on ACE**.

## Port tooling (start here)

```bash
# Scan a Solana/Anchor tree for ACE breaks
cargo run -p ace-svm-light-port --bin ace-svm-light -- lint /path/to/program

# Safe constant rewrites + ace_port_shim.rs
cargo run -p ace-svm-light-port --bin ace-svm-light -- fix /path/to/program --dry-run
cargo run -p ace-svm-light-port --bin ace-svm-light -- fix /path/to/program

# PDA (ACE domain)
cargo run -p ace-svm-light-port --bin ace-svm-light -- \
  pda --program-id <32-byte-hex> --seed vault

# Deploy ELF / invoke (local node or funded wallet)
cargo run -p ace-svm-light-port --bin ace-svm-light -- \
  deploy --elf ./target/deploy/prog.so --rpc http://127.0.0.1:18545

# JS off-chain PDA helper (best-effort; prefer CLI for consensus addresses)
node examples/svm-light/tools/ace_pda.mjs <program_id_hex> vault
```

Full workflow: [`docs/SVM_SOLANA_LIGHT_PORT_TOOLING.md`](../../docs/SVM_SOLANA_LIGHT_PORT_TOOLING.md).

## Counter port demo

In-process vertical slice (no RPC node required):

```bash
cargo run -p ace-svm-light-examples --bin counter_port
```

It:

1. Assembles an SBPF text program that increments a `u64` in account data  
2. Deploys with opcode `0x25`  
3. Allocates + assigns a custom data account (System `0x02` / `0x03`)  
4. Invokes with meta-flags encoding (`0x80|n`)  
5. Reads the persisted counter from `account_data`

## oAsset PDA vault (in-process)

Deposit / withdraw via `sol_invoke_signed` + ACE Token `[…02]`, with Clock
sysvar check on withdraw:

```bash
cargo run -p ace-svm-light-examples --bin oasset_vault
```

## Anchor-shaped `cargo build-sbf` happy path

```bash
# Needs Agave tools (e.g. v2.1.21) on PATH:
#   curl --proto "=https" --tlsv1.2 -sSfL https://release.anza.xyz/v2.1.21/install | sh
./examples/svm-light/anchor-oasset-vault/build.sh
```

Produces `anchor-oasset-vault/target/deploy/oasset_vault.so` for ACE deploy
`0x25` kind=`1`. The workspace pins transitive crates so platform-tools Cargo
1.79 can parse the lockfile (no edition2024 crates). **Do not** `cargo update`
that workspace without re-running `build.sh`.

## Wallet-signed RPC submit

Against a local faucet node (genesis founder ML-DSA wallet):

```bash
# Terminal A
cd deploy/local && ACE_SKIP_BUILD=1 ./start-devnet.sh --nodes=1 --clean
# (or start ace-node with features devnet,stark,faucet)

# Terminal B
cargo run -p ace-svm-light-examples --bin submit_svm_light -- \
  --rpc http://127.0.0.1:18545 --chain-id 122766
```

Deploys a clock-aware counter, Allocate/Assign, then Invoke via
`ace_submitSignedPayload`.

Public testnet: no open faucet for new identities. Pass a funded wallet:

```bash
cargo run -p ace-svm-light-examples --bin submit_svm_light -- \
  --rpc https://testnet.acechain.io/rpc --chain-id 122766 \
  --idcom <acet1…|hex> --auth-seed <32-byte-hex> --algo ed25519
```

Nodes must run a binary that includes `sol_get_clock_sysvar` /
`sol_get_rent_sysvar` for the clock-aware program to succeed.

## Port checklist (copy this)

1. Replace mainnet program ids with ACE System `[…01]` / Token `[…02]` / NFT `[…03]`.  
2. Re-derive PDAs with domain `ace-svm:pda:v1:` (not `"ProgramDerivedAddress"`).  
3. Re-encode token/system instructions to ACE discriminators.  
4. `Allocate` custom account data before your program writes it; `Assign` owner.  
5. Use invoke **meta flags** when you need read-only accounts.  
6. Prefer `sol_get_clock_sysvar` / `sol_get_rent_sysvar` (ACE shims) over sysvar accounts.  
7. Deploy immutable `0x25` ELF/text — no upgradeable loader in this stage.  
8. Settle value as ACE / oAsset on the shared state tree.

## Syscalls available for ports

`ace_token_transfer`, `sol_invoke_signed`, PDA create/find, `sol_log*`,
`sol_mem*`, `sol_sha256` / `sol_keccak256` (contiguous-buffer dialect),
`sol_set_return_data` / `sol_get_return_data`,
`sol_get_clock_sysvar` (ACE slot + host unix time), `sol_get_rent_sysvar`
(all-zero — rent disabled dialect).
