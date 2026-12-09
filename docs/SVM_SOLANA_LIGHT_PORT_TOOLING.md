# Solana → ACE solana-light port tooling

**Goal:** make the *narrow* set of required changes mechanical — not claim
Solana mainnet bytecode compatibility.

Companion docs:

- Dialect cheat-sheet: [`SVM_SOLANA_LIGHT_DIALECT.md`](SVM_SOLANA_LIGHT_DIALECT.md)
- Plan: [`plans/SOLANA_LIGHT_PORTABILITY_PLAN.md`](plans/SOLANA_LIGHT_PORTABILITY_PLAN.md)
- Examples: [`examples/svm-light/README.md`](../examples/svm-light/README.md)

---

## What the toolkit covers

| Piece | Crate / command | Role |
| --- | --- | --- |
| Program ids + shim snippet | `ace_svm_light_port::ids` | ACE `[…01]/[…02]/[…03]` |
| PDA helpers | `ace_svm_light_port::pda` / `ace-svm-light pda` | Domain `ace-svm:pda:v1:` |
| IX / wire encoders | `ace_svm_light_port::ix` / `ace-svm-light encode` | Token transfer, Allocate/Assign, deploy/invoke |
| Lint | `ace-svm-light lint <path>` | Find Tokenkeg / system id / PDA domain / ATA / loader / Clock·Rent |
| Codemod | `ace-svm-light fix <path>` | Safe constant rewrites + optional `ace_port_shim.rs` |
| Deploy / invoke | `ace-svm-light deploy` / `invoke` | `0x25` / `0x20` via `ace_submitSignedPayload` |
| JS PDA (best-effort) | `examples/svm-light/tools/ace_pda.mjs` | Off-chain clients; prefer Rust CLI for consensus addresses |

---

## Recommended workflow (one program)

```bash
# 0) Point at your Solana/Anchor program sources
cd /path/to/your-program

# 1) See what must change
cargo run -p ace-svm-light-port --bin ace-svm-light -- lint .

# 2) Apply safe constant rewrites (review the diff!)
cargo run -p ace-svm-light-port --bin ace-svm-light -- fix . --dry-run
cargo run -p ace-svm-light-port --bin ace-svm-light -- fix .

# 3) Finish by hand (tool will still warn):
#    - CPI instruction bytes → ACE discriminators (use encode / ix helpers)
#    - Drop Clock/Rent accounts; use syscalls
#    - Client: ACE PDA + ace_submitSignedPayload (not full web3.js)

# 4) Build ELF (Agave tools)
#    see examples/svm-light/anchor-oasset-vault/build.sh

# 5) Deploy + invoke (local faucet node or funded wallet)
cargo run -p ace-svm-light-port --bin ace-svm-light -- deploy \
  --elf target/deploy/my_program.so \
  --rpc http://127.0.0.1:18545 --chain-id 122766

cargo run -p ace-svm-light-port --bin ace-svm-light -- invoke \
  --program-id <hex> --account <hex> --space 8 \
  --rpc http://127.0.0.1:18545 --chain-id 122766
```

Public testnet: pass funded `--idcom` + `--auth-seed` (and `--algo ed25519` when
applicable). New identities need Portal/ZK faucet — not Solana airdrop.

---

## Library usage (Rust host / tests)

```rust
use ace_svm_light_port::{find_program_address, TOKEN_PROGRAM_ID};
use ace_svm_light_port::ix::{pack_token_transfer_cpi, token_transfer_owner_payload};

let (vault, bump) = find_program_address(&[b"vault"], &program_id)?;
let wire = token_transfer_owner_payload(&mint, &vault, 1_000);
let cpi = pack_token_transfer_cpi(&mint, &vault, user, 1_000);
assert_eq!(cpi.len(), 140);
let _ = (bump, wire);
```

---

## Lint rules (current)

| Rule id | Severity | Trigger |
| --- | --- | --- |
| `solana-token-program` | error | `Tokenkeg…` |
| `solana-system-program` | error | `1111…` string literal |
| `solana-system-program-const` | warn | `system_program::ID` |
| `solana-pda-domain` | error | `"ProgramDerivedAddress"` |
| `solana-ata` | error | ATA program id |
| `solana-upgradeable-loader` | error | BPF upgradeable loader |
| `clock-sysvar-account` | warn | Clock account / `Clock::id` |
| `rent-sysvar-account` | warn | Rent account / `Rent::id` |
| `anchor-provider-solana` | info | `@solana/web3.js` / Anchor provider |

`fix` rewrites Tokenkeg / system literals / PDA domain string / marks ATA.
It does **not** rewrite Anchor IDL clients or prove semantic CPI equivalence.

---

## What still needs a human

- Token-2022 / Metaplex / any mainnet program you CPI to that ACE does not ship  
- Frontend wallet (Phantom → ACE identity)  
- Economics (SOL/rent → ACE / oAsset)  
- Re-validating PDA seeds after domain change (always re-derive with `ace-svm-light pda`)

---

## Messaging

| Do say | Don’t say |
| --- | --- |
| Port helpers + lint for solana-light | “Solana-compatible toolchain” |
| Narrow automatic rewrites | “Run mainnet programs unchanged” |
| Deploy CLI for opcode `0x25`/`0x20` | “`solana program deploy` drop-in” |
