# ACE-MBF (Move-style bytecode subset)

ACE does **not** yet run Aptos/Sui Move bytecode. Instead, `ace-mvm` ships
**ACE-MBF** — a fail-closed bytecode format that executes real opcodes on
published modules while native entrypoints (`transfer`, `token_transfer`)
continue to work.

## Module format

### v1 (flat)

```
[magic:4 = "ACEM"][version:u8 = 1][code…]
```

Entry names: `run` / `main` / `execute` (code starts at offset 0).

### v2 (named exports)

```
[magic:4 = "ACEM"][version:u8 = 2]
[num_exports:u8]
  for each: [name_len:u8][name…][code_off:u16 LE]
[code…]
```

Call any exported name. `run` / `main` / `execute` resolve to export `main`
or the first export.

## Opcodes

| Op | Encoding | Effect |
| --- | --- | --- |
| `0x01` | `LdU64` + u64 LE | push immediate |
| `0x02` | `Add` | a+b |
| `0x03` | `Ret` | return top |
| `0x04` | `LdArg` + u8 | push entry arg\[idx\] as u64 |
| `0x05` | `Sub` | a−b |
| `0x06` | `Mul` | a×b |
| `0x07` | `Eq` | a==b → 0/1 |
| `0x08` | `Lt` | a<b → 0/1 |
| `0x09` | `Dup` | duplicate top |
| `0x0A` | `Drop` | pop |
| `0x0B` | `Jump` + i16 LE | relative jump |
| `0x0C` | `BrFalse` + i16 LE | pop; jump if 0 |
| `0x10` | `HostNativeTransfer` + recip_arg | amount←stack; native transfer |
| `0x11` | `HostTokenTransfer` + recip + mint | amount←stack; oAsset via TokenLedger |
| `0x12` | `HostEmit` | pop tag → receipt log |
| `0x20` | `ResStoreU64` + key | pop value; resource at signer |
| `0x21` | `ResLoadU64` + key | push resource (0 if missing) |

Resource key: `[key_len:u8][bytes…]` (1..=32). Resources use existing
`ace-move:resource:v1:` StateTree slots under the **signer**.

## Entry

Publish with `publish_module`, then call the export / `run` / `main` /
`execute`. Result is in `VmReceipt.return_data` (8-byte LE). Host ops append
`state_changes` and optional `logs`.

Helpers: `encode_add_program`, `encode_add_args_program`,
`encode_v2_module`, `encode_token_transfer_program`, `encode_counter_program`.

## Native entrypoints (unchanged)

- `transfer(recipient, amount)` — native balance
- `token_transfer(recipient, mint, amount)` — shared runtime mint (oBTC)

Bytecode `HostTokenTransfer` is the in-module equivalent of `token_transfer`.

## Still not claimable

Aptos/Sui Move bytecode / `move-vm-runtime`. ACE-MBF is the bridge subset for
shared-state settlement and simple programmable modules.
