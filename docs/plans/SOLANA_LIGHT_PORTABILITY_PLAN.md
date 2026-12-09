# Solana-light portability plan

**Status:** product decision locked (2026-10-20)  
**Goal:** Solana developers can **port application logic** onto ACE with a
documented dialect — **not** Agave / mainnet bytecode / Phantom zero-change
compatibility.

**Authority:** follows
[`docs/NVM_PORTABILITY_NOT_ECOSYSTEM_AFFILIATION.md`](../NVM_PORTABILITY_NOT_ECOSYSTEM_AFFILIATION.md).  
**Runtime surface today:** [`docs/SVM_SBPF_INTEGRATION.md`](../SVM_SBPF_INTEGRATION.md).  
**Dialect cheat-sheet:** [`docs/SVM_SOLANA_LIGHT_DIALECT.md`](../SVM_SOLANA_LIGHT_DIALECT.md).

---

## 1. Decision (locked)

| We will | We will not |
| --- | --- |
| Expand **solana-light** so typical program patterns port with small edits | Vendor whole Agave as ACE’s execution engine |
| Document every dialect break (PDA domain, program ids, rent, RPC, …) | Claim “Solana-compatible”, “Solana L2”, or “run mainnet .so unchanged” |
| Keep settlement on ACE `StateTree` / `token_runtime` / oAssets | Fork a second SPL ledger that fragments liquidity |
| Keep using `solana-sbpf` (Apache-2.0 / MIT) | Use Solana trademark in product branding |

Success metric: a Solana Rust programmer can take a **simple Anchor-shaped or
`entrypoint!` program** (accounts + PDA + CPI to token/system + custom state),
adapt it against the dialect doc, deploy via `0x25`, invoke via `0x20`, and
settle value on ACE native / oAsset rails.

Non-goal metric: Pump.fun / Jupiter / mainnet program IDs / full
`@solana/web3.js` / Token-2022 / Metaplex parity.

---

## 2. What already works (baseline)

| Capability | Status |
| --- | --- |
| SBPF interpret (`solana-sbpf`) | Done |
| Deploy `0x25` (raw text / ELF), immutable program | Done |
| Invoke `0x20` → builtins or deployed SBPF | Done |
| Solana-shaped account input region + CPI writeback | Done (caps: 16 accounts, all writable) |
| PDA create / find / `invoke_signed` seeds | Done (**ACE hash domain**) |
| Nested CPI to deployed SBPF (depth ≤ 4) | Done |
| Token via `token_runtime` + ACE TokenProgram builtins | Done (ACE program ids / ix encoding) |
| Thin Solana-named RPC subset | Done (not full web3.js) |

Code: `ace-n-vm/src/svm/{bpf,account_layout,pda,programs,engine}.rs`.

---

## 3. Dialect that ports must accept (non-negotiable)

These stay **different on purpose** unless a later RFC explicitly versions them:

1. **PDA domain** = `SHA256("ace-svm:pda:v1:" ‖ seeds ‖ program_id)`, not
   Solana’s `"ProgramDerivedAddress"`.
2. **Program ids** for System / Token / NFT are ACE constants
   (`…01` / `…02` / `…03`), not mainnet `1111…` / `Tokenkeg…`.
3. **No rent / clock / epoch sysvar accounts**; ACE-shaped
   `sol_get_clock_sysvar` / `sol_get_rent_sysvar` shims exist (values from ACE
   slot/host time / zeros — still not Solana sysvar accounts).
4. **Fees / CU** follow ACE; `eth_gasPrice`-style Solana fee markets are absent.
5. **Identity** is ACE `id_com` mapped to 32-byte keys; not “same wallet as
   Solana mainnet balances.”
6. **Assets** are ACE / oAsset on the shared tree — not native SOL / mainnet SPL.

Full table: [`SVM_SOLANA_LIGHT_DIALECT.md`](../SVM_SOLANA_LIGHT_DIALECT.md).

---

## 4. Expansion phases (portability only)

Each phase must ship: code + tests in `ace-n-vm` + dialect doc update.
Do **not** open Agave-loader / Token-2022 / full RPC work inside these phases
unless product re-opens the decision in §1.

### Phase P0 — Developer honesty (docs + examples)

**Why:** ports fail first on wrong assumptions, not missing opcodes.

- [x] This plan + dialect doc
- [x] Cross-link from `SVM_SBPF_INTEGRATION.md` and the portability doc
- [x] Minimal example under `examples/svm-light/` (`counter_port` + README checklist)
- [x] Root / examples README one-liner: solana-light dialect, not Solana L1

**Exit:** a new contributor can answer “what do I change when leaving Solana?”
from docs alone. ✅

### Phase P1 — Syscalls programs actually call

**Why:** most “won’t link / traps at runtime” ports die on missing host calls.

Priority order (implement fail-closed stubs only where unsafe; prefer real):

| Syscall | Portability value | Status |
| --- | --- | --- |
| `sol_log` / `sol_log_64` / `sol_log_data` | High | **Done** |
| `sol_memcpy` / `sol_memmove` / `sol_memcmp` / `sol_memset` | High | **Done** |
| `sol_sha256` / `sol_keccak256` | High | **Done** (contiguous-buffer dialect) |
| `sol_set_return_data` / `sol_get_return_data` | Medium | **Done** |
| `sol_get_clock_sysvar` (ACE slot/time shim) | Medium | **Done** (40-byte Clock; host unix + domain slot) |
| `sol_get_rent_sysvar` | Low | **Done** (all-zero — rent disabled dialect) |

Custom account data: **10 KiB** via `account_data` + post-invoke commit. ✅

**Exit:** a no-token counter program runs without host traps. ✅
(`examples/svm-light/counter_port`, `bpf::tests::counter_program_*`)

### Phase P2 — Account metas honesty

**Why:** real programs mark read-only accounts.

- [x] Wire `is_signer` / `is_writable` via `0x80|n` meta-flags encoding
- [x] Enforce writable checks in host mutations (`readonly_meta_blocks_*` test)
- [ ] Duplicate-account / alias rules (still fail-closed / undocumented edge)

**Exit:** read-only meta blocks host mutation. ✅

### Phase P3 — CPI + System/Token enough for app logic

**Why:** apps CPI to system/token constantly; ACE builtins are a *dialect* of
SPL, which is fine if complete for the patterns we advertise.

- [x] System Allocate (`0x02`) / Assign (`0x03`) + CPI whitelist
- [x] Token transfer CPI + PDA vault tests (pre-existing + still green)
- [x] Dialect CPI / discriminator tables updated
- [x] Port helpers crate + CLI (`ace-svm-light-port` / `ace-svm-light`)
- [x] Richer “vault deposit/withdraw oAsset” sample (`examples/svm-light/oasset_vault`)

**Exit:** counter + PDA token vault paths work; dialect documents CPI. ✅

### Phase P4 — Tooling path (not full web3.js)

**Why:** developers need a happy path to deploy/call, not Phantom parity.

- [x] `examples/svm-light/deploy_invoke.py` — encode deploy/invoke payloads
- [x] `counter_port` in-process happy path (no node required)
- [x] Wallet-signed RPC submit (`submit_svm_light`) — local genesis founder; public testnet needs funded `--idcom`/`--auth-seed`
- [x] Anchor-shaped `cargo build-sbf` → `0x25` kind=1 (`anchor-oasset-vault/build.sh`)

**Exit:** README path “build → deploy → invoke → read state” without reading
engine source. ✅

### Phase P5 — Explicit non-goals (parked)

Do not schedule unless §1 is reopened:

- BPF Upgradeable Loader / mainnet loader program ids
- Token-2022, Metaplex, Associated Token **mainnet program** drop-in
- Address Lookup Tables, versioned tx full surface
- `getProgramAccounts` indexing at Solana scale
- PDA domain migration to `"ProgramDerivedAddress"` (breaking; needs versioning
  RFC if ever considered)
- Marketing as Solana L1/L2/app-chain

---

## 5. Suggested implementation order (engineering)

```text
P0 docs/examples ──► P1 syscalls + account data cap
                 └──► P2 AccountMeta flags
                          └──► P3 CPI/System/Token gaps from real example
                                   └──► P4 deploy script / RPC notes
```

Prefer **one vertical example** that forces P1–P3, over scattering syscalls
without a program that uses them.

---

## 6. License reminder

| Dependency | License | Use |
| --- | --- | --- |
| `anza-xyz/sbpf` | MIT / Apache-2.0 | Keep / upgrade tags as needed |
| Selected Agave *snippets* (optional) | Apache-2.0 | Allowed with NOTICE; adapt to StateTree — do not drop in `solana-runtime` wholesale |

Trademark: say “Solana-style / solana-light on ACE”, never “Solana-compatible
chain” in UI or partner decks.

---

## 7. Acceptance checklist (product)

- [x] Dialect doc answers every “why did my Solana program break?” from P0–P3
- [x] At least one ported sample in-repo with CI test (`counter_port` + unit tests)
- [x] Messaging cites solana-light + this plan (docs + `examples/svm-light/README`)
- [x] No open ticket assumes Agave loader or Pump.fun as a solana-light
      deliverable (explicit P5 non-goals)

---

## Related

- [`docs/SVM_SBPF_INTEGRATION.md`](../SVM_SBPF_INTEGRATION.md) — wire opcodes
- [`docs/SVM_SOLANA_LIGHT_DIALECT.md`](../SVM_SOLANA_LIGHT_DIALECT.md) — dialect
