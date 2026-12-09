# Solana-light dialect (ACE)

This is the developer-facing cheat-sheet for **porting Solana application
logic** to ACE. It is intentionally honest about breaks.

- Product goal & phases: [`plans/SOLANA_LIGHT_PORTABILITY_PLAN.md`](plans/SOLANA_LIGHT_PORTABILITY_PLAN.md)
- **Port tooling (lint/fix/PDA/deploy):** [`SVM_SOLANA_LIGHT_PORT_TOOLING.md`](SVM_SOLANA_LIGHT_PORT_TOOLING.md)
- Wire / opcodes: [`SVM_SBPF_INTEGRATION.md`](SVM_SBPF_INTEGRATION.md)
- Affiliation boundary: [`NVM_PORTABILITY_NOT_ECOSYSTEM_AFFILIATION.md`](NVM_PORTABILITY_NOT_ECOSYSTEM_AFFILIATION.md)

**One line:** same *programming shape* (accounts, programs, PDA, CPI, SBPF);
different *ledger, ids, PDA domain, builtins, fees, and RPC*.

---

## 1. What you can reuse

| From Solana habits | On ACE |
| --- | --- |
| Rust `entrypoint!(process_instruction)` style | Supported when invoke declares accounts (`n > 0`) — see account layout below |
| Custom program state in account data | Yes, subject to solana-light size caps |
| PDA + `invoke_signed` patterns | Yes — **ACE PDA domain** (below) |
| CPI to “system” / “token” | Yes — **ACE program ids + ACE instruction bytes** |
| `cargo build-sbf` ELF artifact | Deploy as `kind = 1` on opcode `0x25` |
| Thinking in accounts + instructions | Unchanged mental model |

## 2. What you must change

| Solana assumption | ACE solana-light |
| --- | --- |
| Program id `1111…` / `Tokenkeg…` | ACE System `[0…01]`, Token `[0…02]`, NFT `[0…03]` |
| PDA = `SHA256(seeds ‖ program_id ‖ "ProgramDerivedAddress")` | `SHA256("ace-svm:pda:v1:" ‖ seeds ‖ program_id)` then off-curve check |
| SPL Token instruction layouts | ACE `TokenProgram` discriminators in `programs.rs` (see §5) |
| Rent-exempt / lamports rent | No rent economy; `rent_epoch` in the input region is `0`; `sol_get_rent_sysvar` returns 17 zero bytes |
| `Clock` / `Rent` sysvar **accounts** | Not present as accounts; use `sol_get_clock_sysvar` / `sol_get_rent_sysvar` (ACE slot + host time / rent-disabled) |
| Native SOL as fee + value | ACE native / oAsset on shared `StateTree` |
| Upgradeable loader (`BPFLoaderUpgradeable`) | Deploy is **immutable** `0x25` in this stage |
| Same pubkey ⇒ same mainnet balance | Identity maps into ACE accounts; no mainnet SOL/SPL |
| Full JSON-RPC + Phantom | Thin Solana-named RPC subset only |
| AccountMeta flags | **Supported** via invoke encoding v2: count byte `0x80\|n` then each `[pubkey:32][flags:u8]` (bit0=signer, bit1=writable). Legacy `n` + bare pubkeys still means all-writable. |

---

## 3. Deploy & invoke wire format

### Deploy — opcode `0x25`

```text
[0x25][program_id:32][kind:u8][code…]
```

- `kind = 0` — raw SBPF text bytes  
- `kind = 1` — ELF (typical `build-sbf` output)  
- Cap: **64 KiB** code (`MAX_PROGRAM_BYTES`)

### Invoke — opcode `0x20`

Legacy (all writable):

```text
[0x20][program_id:32][n:u8][n × pubkey:32][instruction_data…]
```

With flags (v2):

```text
[0x20][program_id:32][0x80|n][n × (pubkey:32 ‖ flags:u8)][instruction_data…]
```

`flags`: bit0 = `is_signer`, bit1 = `is_writable`.

- Built-ins (System / Token / NFT) are tried first by program id, else deployed
  SBPF runs.
- `n = 0`: legacy raw `instruction_data` mapping (used by some
  `ace_token_transfer` layouts). Prefer `n > 0` for entrypoint-style ports.
- Caps: **16** accounts; instruction budget **200_000** (shared across nested
  CPI); CPI depth **4**.
- Custom account data soft cap: **10 KiB** (`account_data` module). Token
  accounts still use the SPL-shaped 165-byte encoding.

### Transfer helper — opcode `0x21`

Native-style transfer path (note: AMM create-pool also uses `0x21` in
`ace-defi` — do not confuse wire consumers). Prefer TokenProgram / syscalls for
token value.

---

## 4. Account input region (when `n > 0`)

Serialized like classic BPF loader input so `entrypoint!` ports need fewer
edits (`account_layout.rs`):

```text
[num_accounts:u64 LE]
per account:
  dup_info:u8 (=0xff)
  is_signer:u8          // 1 iff key == tx idcom bytes today
  is_writable:u8        // 1 for all declared keys today
  executable:u8
  pad: [u8;4]
  pubkey: [u8;32]
  owner: [u8;32]
  lamports: u64 LE      // ACE account balance
  data_len: u64 LE
  data: [u8; data_len]  // 8-byte padded; cap MAX_ACCOUNT_DATA (165 today)
  rent_epoch: u64 LE    // always 0
[ix_data_len:u64 LE][ix_data…]
[program_id:32]
```

After successful CPI, lamports / data in this region are written back from
`StateTree`.

**Port tip:** if your program needs custom account blobs larger than 165 bytes,
that is a known gap (plan Phase P1) — fail closed today.

---

## 5. Built-in program ids & token instructions

### Program ids

| Role | ACE id (32 bytes) |
| --- | --- |
| System | `00…00 01` |
| Token | `00…00 02` |
| NFT | `00…00 03` |

Do **not** hard-code mainnet pubkeys in ACE programs.

### TokenProgram discriminators (ACE, not SPL wire)

High-level map (see `ace-n-vm/src/svm/programs.rs` for account orders):

| `data[0]` | Name |
| --- | --- |
| `0x00` | CreateMint |
| `0x01` | MintToOwner |
| `0x02` | TransferOwnerBalance |
| `0x03` | Approve |
| `0x04` | TransferFrom |
| `0x05` | SetAuthority |
| `0x06` | SetMetadata |
| `0x10`–`0x15` | SPL-shaped token-account helpers (Register / SplTransfer* / Ensure) |

Settlement hits the **same** `token_runtime` mint ledger EVM sees as synthetic
ERC-20 — that is the N-VM point.

### SystemProgram

| `data[0]` | Name |
| --- | --- |
| `0x00` | Transfer (lamports / ACE balance) |
| `0x01` | CreateAccount |
| `0x02` | Allocate (`space:u64` custom data, zeroed) |
| `0x03` | Assign (`owner:32` program id for custom data) |

Helpers: `system_allocate_payload` / `system_assign_payload` in `programs.rs`.

---

## 6. Host syscalls (solana-light)

| Name | Behavior |
| --- | --- |
| `ace_token_transfer` | Signer-bound `token_runtime` transfer (ACE-specific) |
| `sol_invoke_signed` | CPI → System transfer/allocate/assign / Token transfer / nested SBPF; optional PDA seeds |
| `sol_create_program_address` | PDA, ACE domain, reject on-curve |
| `sol_try_find_program_address` | Bump `255..=0`, ACE domain |
| `sol_log_` / `sol_log_64_` / `sol_log_data` | Debug logs (also on `VmReceipt.logs`) |
| `sol_memcpy_` / `sol_memmove_` / `sol_memcmp_` / `sol_memset_` | Memory helpers |
| `sol_sha256` / `sol_keccak256` | **Dialect:** one contiguous buffer → 32-byte digest (not Solana slice-vec) |
| `sol_set_return_data` / `sol_get_return_data` | CPI return blob (max 1024) |
| `sol_get_clock_sysvar` | ACE-shaped 40-byte Clock (slot from domain; unix from host) — not Solana's clock oracle |
| `sol_get_rent_sysvar` | 17 zero bytes (rent disabled dialect) |

**Still absent as accounts:** Clock/Rent sysvar **accounts** (use the syscalls above).

CPI instruction blob for `sol_invoke_signed`:

```text
[program_id:32][n:u8][n×pubkey:32][data_len:u16 LE][data…]
```

PDA seed blob (create / find / invoke_signed):

```text
[num_seeds:u8][seed_len:u8][seed…]…
```

`num_seeds ≤ 16`, each seed `≤ 32` bytes.

---

## 7. PDA formula (copy this into ports)

```text
address_hash = SHA256( "ace-svm:pda:v1:" || seed0 || seed1 || … || program_id )
```

- `create`: hash must be ed25519 **off-curve** or it errors.  
- `find`: append bump byte `255..=0` until off-curve.  
- Seeds in `invoke_signed` bind to the **currently executing** program id only.  
- Derived PDA must appear in the CPI account list.

Client libraries that assume Solana’s PDA domain will derive **wrong addresses**
on ACE — always use ACE domain helpers.

---

## 8. RPC expectations

Usable names exist for a thin subset (`getLatestBlockhash`, `sendTransaction`,
`getAccountInfo`, `simulateTransaction`, …). This is **not** full
`solana-web3.js` / Anchor provider parity.

Prefer ACE-native submit paths when in doubt:

- `ace_submitSignedPayload` / opcode payloads for deploy+invoke
- Capability probe: `ace_getRpcCapabilities` (`solana_named_subset: true`)

---

## 9. Port checklist (practical)

1. Replace mainnet program ids with ACE System/Token/NFT ids.  
2. Re-derive all PDAs with `ace-svm:pda:v1:`.  
3. Re-encode token/system instructions to ACE discriminators (or call
   `ace_token_transfer` / builtins).  
4. `Allocate` + `Assign` custom account data before the program writes it.  
5. Drop Clock/Rent **accounts**; call `sol_get_clock_sysvar` / `sol_get_rent_sysvar` if needed.  
6. Drop upgradeable-loader assumptions; redeploy = new `0x25` (immutable).  
7. Build ELF/text → deploy `0x25` → invoke `0x20` (prefer meta-flags encoding).  
8. Settle value as ACE / oAsset; do not expect mainnet SPL balances.  
9. Run `ace-svm-light lint` / `fix`, then deploy with `ace-svm-light deploy`
   (see [`SVM_SOLANA_LIGHT_PORT_TOOLING.md`](SVM_SOLANA_LIGHT_PORT_TOOLING.md)).  
10. Examples: [`examples/svm-light/`](../examples/svm-light/) (`counter_port`,
   `oasset_vault`, `submit_svm_light`).

---

## 10. Messaging (do / don’t)

| Do say | Don’t say |
| --- | --- |
| Solana-style programs on ACE (solana-light) | Solana-compatible / Solana L2 |
| Port with dialect changes | Deploy mainnet .so unchanged |
| Shared ACE / oAsset settlement | Your SOL on Solana mainnet |

---

## 11. Code map

| Path | Role |
| --- | --- |
| `ace-n-vm/src/svm/bpf.rs` | Deploy, interpret, syscalls |
| `ace-n-vm/src/svm/account_layout.rs` | Input region + writeback |
| `ace-n-vm/src/svm/pda.rs` | PDA domain + seeds |
| `ace-n-vm/src/svm/programs.rs` | System / Token / NFT builtins |
| `ace-n-vm/src/svm/engine.rs` | Opcode dispatch |
| `ace-n-vm/Cargo.toml` | `solana-sbpf` dependency |

When you add a syscall or change a cap, update **this file in the same PR/commit**
as the code change.
