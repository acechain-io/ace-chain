# Confidential Finance Receive — Implementation Plan

Status: active (Phase 1 in progress)  
Branch target: product/solution surface on top of existing private notes  
Non-goal: Tornado-style open mixer / absolute deposit↔withdraw unlinkability

## 1. Product thesis

ACE Chain is not only a public L1. One of its directions is a **financial product / solution**: optional confidential settlement for the next generation of finance, with governance hooks at the pool boundary.

Desired UX (end state):

1. Recipient shares a **confidential payment address** (ACE-native encoding — not a fake `0x` / `bc1`).
2. Payer sends into the private-note pool to that address.
3. Value lands as notes bound to unlinkable `owner_commitment`s derived from the recipient’s viewing key + diversifier.
4. The recipient’s transparent `id_com` / multi-ecosystem aliases are **not** required on the payment path.
5. Entry/exit (Shield / Unshield) remain **auditable boundaries**; in-pool Transfer stays confidential.
6. Selective disclosure (period viewing / audit grants) and VC gates remain available — **not** a black-box mixer.

Explicitly rejected:

- Encoding stealth receives as real EVM/BTC/Solana address bytes (collides with transparent alias resolution; capacity insufficient; regulatory optics of “looks like a mixer address”).
- Anonymous Shield + ungoverned Unshield with no disclosure path.
- Marketing as “erase history / mix funds”.

## 2. What already exists (do not re-invent)

| Layer | Asset | Location |
| --- | --- | --- |
| Multi-stream identity (REV → EVM/BTC/Sol/…) | Done | ACE-GF HKDF streams |
| Native transparent account | `id_com` / `ace1q…` | `ace-runtime` native identity |
| Private notes pool + STARK | PNS11 (PNS08–PNS11 admitted) | `ace-private-note`, `zk-ace`, opcode `0x60` |
| Unlinkable receive slots | diversifier → `owner_commitment` | `ace-private-note` / wallet |
| Publishable receive capability | `ACEPN-RECV:v2:{period}:{pk_d}:{ml_kem_ek}:{owners…}` | `private_note_wallet.rs` |
| Email directory publish/lookup | HFI private receive | Portal + node |
| Boundary controls | fail-closed, pause, VC gate | consensus controls |
| Period disclosure | `ACEPN-VIEW` | wallet + docs redesign |

Gap: the receive capability is a long colon-hex string; payers expect a **short, checksummed payment address**, and the product story is not yet written as “confidential finance” rather than “notes feature”.

## 3. Architecture (target)

```text
                    ┌─────────────────────────────────────┐
  Share / QR        │  Compact payment address            │
  acepn1… / acepnt1 │  (Bech32m, ACE-only HRP)            │
                    └──────────────┬──────────────────────┘
                                   │ decode
                                   ▼
                    ┌─────────────────────────────────────┐
                    │  Canonical receive capability       │
                    │  ACEPN-RECV:v2 (period, pk_d,       │
                    │  one or more owner_commitments)     │
                    └──────────────┬──────────────────────┘
                                   │ private Transfer
                                   ▼
                    ┌─────────────────────────────────────┐
                    │  Note pool                          │
                    │  commitments / nullifiers / envs    │
                    │  (no transparent id_com on path)    │
                    └──────────────┬──────────────────────┘
                                   │ Unshield (optional)
                                   ▼
                    ┌─────────────────────────────────────┐
                    │  Transparent Account.balance        │
                    │  public destination + amount        │
                    └─────────────────────────────────────┘
```

ACE-GF role: derive viewing / note-enc keys and diversifiers from REV inside the wallet boundary. Multi-stream **signing** addresses stay for transparent / external-chain use and must **never** be overloaded as note payment handles.

## 4. Compact payment address (Phase 1 — this branch)

### 4.1 Encoding

| Field | Size | Notes |
| --- | --- | --- |
| version | 1 | `3` = single-slot payment address with diversifier index and ML-KEM key |
| period | 8 | little-endian u64 (matches ACEPN-RECV) |
| note_enc_pubkey (`pk_d`) | 32 | X25519 public; encrypt envelopes |
| note_kem_pubkey | 1184 | ML-KEM-768 encapsulation key; encrypt envelopes |
| owner_commitment | 32 | one diversifier slot |
| diversifier_index | 8 | little-endian u64; must be written into the note opening |

Total payload: **1,265 bytes**, Bech32m-encoded (about 2,000 characters).

v1 (73-byte, no index) is rejected: expanding a non-zero slot to `ACEPN-RECV` forced list index `0` and soft-locked spends. v2 (81-byte, no ML-KEM key) is rejected (2026-12-04): paying it would encrypt the note with X25519 alone.

| Network | HRP | Example shape |
| --- | --- | --- |
| Mainnet | `acepn` | `acepn1…` |
| Testnet | `acepnt` | `acepnt1…` |
| Devnet | `acepnd` | `acepnd1…` |

Rules:

1. Bech32m checksum; reject mixed case; reject wrong HRP when a network is pinned.
2. Must **not** share HRP with native accounts (`ace` / `acet` / `aced`) or Bitcoin (`bc` / `tb`).
3. A compact address expands to an `ACEPN-RECV:v2` grant with **exactly one** owner commitment.
4. Full multi-diversifier directory grants remain `ACEPN-RECV:v2` with N owners; wallets may also publish N compact addresses (one per slot) for QR / copy UX.
5. `parse_receive_grant` accepts **either** form so payers and provers share one path.

### 4.2 Wallet / Portal changes (Phase 1)

- Rust: encode / decode / expand in `acegf-wallet` (`private_note_payment_address`).
- Rust: `parse_receive_grant` accepts compact addresses.
- Rust: `ReceiveGrant` gains `payment_address` (compact for diversifier index 0 by default) and `payment_addresses` (all published slots).
- WASM: parse already goes through `parse_receive_grant`; add encode helpers when WASM is rebuilt.
- Portal TS: pure Bech32m helper + expand-before-prove so UX works **before** a WASM rebuild.
- Portal UI: show copyable payment address; allow pay-to-address (compact or ACEPN-RECV) in addition to email directory.
- Tests: Rust round-trip; Portal unit tests for encode/decode/expand; payment scannability still enforced.

### 4.3 Non-goals of Phase 1

- No consensus / circuit change.
- No transparent `Transfer` → note opcode yet.
- No fake multi-chain address formats.
- No change to Shield’s identified depositor semantics.

## 5. Later phases

### Phase 2 — Pay-to-note from transparent (directed Shield)

- Opcode / plan path: debit transparent balance, create note for compact/`ACEPN-RECV` owner with public opening (same as Shield today).
- Keeps **depositor identified**; recipient `id_com` still hidden.
- Product copy: “confidential credit”, not “anonymous deposit”.
- Requires engine + mempool + Portal plan UX + fixtures.

### Phase 3 — Stable detection key (disclosure redesign)

- Follow `docs/PRIVATE_NOTE_DISCLOSURE_REDESIGN.md`: stable `pk_d`, diversifiers for unlinkability, period audit keys on chain.
- Removes OTP-period staleness for payment addresses.
- Circuit / proving-key ceremony required — schedule with other statement changes.

### Phase 4 — Institutional packaging

- Asset-level VC gates documented as default for regulated assets.
- Operator runbooks: pause domains, disclosure handoff, incident response.
- Pitch / Portal copy: confidential settlement solution; explicitly not a mixer.

## 6. Compliance boundary (iron rules)

1. **Dual-mode default**: transparent is default; private is opt-in.
2. **Boundary visibility**: Shield identifies depositor; Unshield reveals destination and amount.
3. **Selective disclosure**: period grants / future audit keys — cooperation or policy, not global plaintext.
4. **Kill switches**: pool `enabled` + pause flags remain authoritative.
5. **No address camouflage** as foreign-chain addresses.
6. **Narrative**: confidential finance / settlement privacy — never “untraceable cash”.
7. **Quantum claims stay scoped** (see §7): pitch hash-based / HNDL-resistant note confidentiality, not “quantum-proof forever / untraceable”.

## 7. Quantum / HNDL posture

This product path is **partially** post-quantum in the sense that matters for harvest-now-decrypt-later on **in-pool value**, but it is **not** “the whole chain / all funds are quantum-immune.”

| Layer | Quantum-relevant property | Caveat |
| --- | --- | --- |
| Compact payment handle `acepn*` / note `owner_commitment` | On-chain binding is a **Poseidon commitment**, not a secp256k1 / Ed25519 public key. Shor against discrete log does not recover spend authority from that commitment alone. | The payment address still embeds `pk_d` (X25519) for envelope encryption; confidentiality of *ciphertexts* is hybrid (see envelopes). |
| In-pool Transfer proofs | Circle STARK / hash-based soundness — not pairing- or DL-based. | Metadata (commitment tree, nullifiers, timing) remains public. |
| Note envelopes | Hybrid **X25519 + ML-KEM**: classical-only break is insufficient to read historical envelopes. | Permanent on-chain ciphertexts still imply long-term crypto agility for the PQ half. |
| Shield (enter pool) | Depositor is **identified** on the transparent ledger. | Transparent-side classical signatures (if used) remain an HNDL surface for that account’s public auth material. |
| Unshield (exit pool) | Destination account and amount are **public**. | Exited value returns to the transparent threat model. |
| Native ACE `id_com` path (orthogonal but same narrative) | Transparent identity can be a Poseidon commitment with ZK-ACE auth — designed so pubkeys need not sit on-chain for that path. | Only applies when accounts actually use that path; raw-chain aliases can still expose classical keys. |

### What this is *not*

- Not a full substitute for Bitcoin’s “virgin P2WPKH address never spent” operational trick (different ledger model).
- Not absolute untraceability or a claim that “quantum computers cannot touch these funds.”
- Not a reason to weaken boundary visibility or VC / disclosure hooks.

### Product wording (preferred)

Use: **confidential settlement with hash-based confidentiality / HNDL-resistant note layer**.

Avoid: “quantum-unbreakable,” “erase history,” “mixer,” or “equivalent to never exposing a Bitcoin pubkey.”

## 8. Success metrics

| Metric | Phase 1 | Phase 2+ |
| --- | --- | --- |
| Payer can pay without email directory | Compact address copy/paste | Same + transparent pay-to-note |
| Recipient share string size | ≪ ACEPN-RECV hex blob | Stable across periods (Phase 3) |
| Consensus change | None | Directed Shield |
| Mixer resemblance | Low (boundary leaks intact) | Still low if VC/disclosure kept |

## 9. Implementation checklist

- [x] Plan document (this file)
- [x] Rust payment-address module + `parse_receive_grant` dual accept
- [x] Portal Bech32m helper + expand/normalize
- [x] Portal Private Notes UI: show address + pay-to-address
- [x] Unit tests (Rust + Vitest)
- [x] Quantum / HNDL posture written into this plan (§7)
- [ ] WASM rebuild / vendor sync (follow-up — Portal expands compact→ACEPN-RECV in JS today)
- [ ] Phase 2 design ticket after Phase 1 soak
