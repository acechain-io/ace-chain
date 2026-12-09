# Solana-light SBPF on ACE

ACE integrates Solana **contract bytecode execution** the same way it integrates
Move: an opcode-routed `VmEngine` over the shared `StateTree`, starting with a
fail-closed subset — **not** a Solana L1 / ecosystem join.

## License

Execution uses [`solana-sbpf`](https://github.com/anza-xyz/sbpf) (Apache-2.0 /
MIT dual). Embedding and modification are permitted; retain notices. Do not
brand ACE as “Solana” (trademark ≠ copyright).

## Surface

| Opcode | Meaning |
| --- | --- |
| `0x20` | Invoke: built-in System/Token first; else deployed SBPF |
| `0x21` | Native-style transfer (existing; overlaps AMM create-pool `0x21`) |
| `0x25` | Deploy SBPF program account (immutable in this light stage) |

Deploy uses **`0x25`**, outside AMM wire opcodes `0x21..=0x24` in `ace-defi`.

Deploy payload: `[0x25][program_id:32][kind:u8][code…]`

- `kind = 0`: raw SBPF text bytes  
- `kind = 1`: ELF  

### Account metas + CPI (solana-light)

Invoke keeps bare 32-byte account keys (`[0x20][program_id][n][n×32][data…]`).

When `n > 0`, the interpreter maps a **Solana-style** input region (see
`account_layout.rs`) so `entrypoint!(process_instruction)` ports need fewer
edits. Caps: 16 accounts; all declared keys treated writable; signer = tx
idcom. After a successful CPI, lamports / owner / account data in that region
are **written back** from `StateTree`.

Host syscalls:

| Syscall | Role |
| --- | --- |
| `ace_token_transfer` | Signer-bound `token_runtime` transfer |
| `sol_invoke_signed` | CPI → System transfer/allocate/assign / Token `0x02` / nested SBPF; optional **PDA seeds** |
| `sol_create_program_address` | Create PDA (same hash domain; **rejects on-curve**) |
| `sol_try_find_program_address` | Bump-seed search `255..=0` for an off-curve PDA |
| `sol_log_` / `sol_log_64_` / `sol_log_data` | Logging |
| `sol_memcpy_` / `sol_memmove_` / `sol_memcmp_` / `sol_memset_` | Memory |
| `sol_sha256` / `sol_keccak256` | Contiguous-buffer digests (dialect) |
| `sol_set_return_data` / `sol_get_return_data` | Return data |

Invoke account metas: legacy bare pubkeys (all writable) **or**
`0x80\|n` + `[pubkey:32][flags:u8]` (bit0=signer, bit1=writable). Custom
account data persists via `account_data` (10 KiB cap) after successful top-level
SBPF invoke.

#### PDA signing

Seed blob (shared encode/parse in `pda.rs`):

```
[num_seeds:u8][seed_len:u8][seed…]…
```

`num_seeds ≤ 16`, each seed `≤ 32` bytes. Address =

`SHA256("ace-svm:pda:v1:" || seeds… || program_id)`.

`create_program_address` requires an ed25519 **off-curve** result.
`find_program_address` / `sol_try_find_program_address` appends bump bytes
`255..=0` until off-curve (Agave-shaped; ACE hash domain, not `"ProgramDerivedAddress"`).

On `sol_invoke_signed` with non-empty seeds, the derived PDA becomes the
transfer authority (`from`) for CPI and must be off-curve. The PDA **must**
appear in the CPI account list (and in the outer declared set when accounts
were declared). Seeds bind to the **executing** program id only.

#### Nested CPI

`sol_invoke_signed` may target a **deployed** SBPF program (not only
System/Token). Nested invokes share the remaining instruction budget and
increment depth up to `MAX_CPI_DEPTH` (4). Depth exceeded fails closed.

Limits: 64 KiB code, 200k instruction budget (shared across nested CPI),
CPI depth 4. Clock/Rent via `sol_get_clock_sysvar` / `sol_get_rent_sysvar`
(ACE shims; not Solana sysvar accounts). No full Agave account ABI / loader ids.

### Legacy empty-account path

With `n = 0`, input remains raw `instruction_data` (used by
`ace_token_transfer` mint‖recipient layouts). Writeback is a no-op on this path.

## Code

- `ace-n-vm/src/svm/bpf.rs` — storage + interpreter + syscalls  
- `ace-n-vm/src/svm/account_layout.rs` — Solana-style input region + writeback  
- `ace-n-vm/src/svm/pda.rs` — seeds, create/find (off-curve bump)  
- `ace-n-vm/src/svm/engine.rs` — dispatch  
- Tests: `ace-n-vm` lib + `tests/svm_tests.rs`

## Next

**Product target:** expand solana-light so developers can **port application
logic** (documented dialect) — not full Agave / mainnet .so compatibility.

- Dialect cheat-sheet: [`SVM_SOLANA_LIGHT_DIALECT.md`](SVM_SOLANA_LIGHT_DIALECT.md)
- Port tooling (lint/fix/deploy): [`SVM_SOLANA_LIGHT_PORT_TOOLING.md`](SVM_SOLANA_LIGHT_PORT_TOOLING.md)
- Phased plan (P0–P5): [`plans/SOLANA_LIGHT_PORTABILITY_PLAN.md`](plans/SOLANA_LIGHT_PORTABILITY_PLAN.md)

Explicitly out of scope unless product reopens the decision: Agave upgradeable
loader, Token-2022 / Metaplex drop-in, full `solana-web3.js`, mainnet program
ids.
