# Private Notes (Public Status)

ACE supports a dual-mode asset model: transparent balances for composability,
and optional confidential **private notes** for amounts and recipient metadata.

This page is the public status for operators and wallet authors. It is not a
circuit specification.

## What Is Live On The Shared Pre-Testnet

| Item | Status |
| --- | --- |
| Genesis / node template | `private_note_controls.enabled=false` (pool starts closed); it has since been opened on chain, so the shared testnet pool is **open** (`ace_getPrivateNoteStatus`) |
| Public full-node image | No `faucet`; `ace_proveAndSendPrivateNoteTransfer` is **compile-time refused** |
| RPC | Public settlement data only (see below) |
| Circuit id | **PNS11** (live rotations admit PNS08–PNS11) — Unshield `transparent_destination` bound since PNS02; dummy padding + outflow carry as of PNS11 |
| Production settlement | Testnet pool is open for soak; do not treat as mainnet TVL until ceremony + review |

Shared testnet genesis opens the pool explicitly. Uninitialized state (no
controls record) remains fail-closed.

## Prove Off-Path, Verify On-Path

Wallets build witnesses and proofs locally (ACE-GF / zk-ace). The node:

1. admits a serialized private-note transaction after preflight;
2. verifies the proof against the public statement;
3. updates commitments, nullifiers, and the Merkle root;
4. stores encrypted envelopes for later wallet scan.

The node never learns plaintext amounts or viewing keys. The reference wallet seals
envelopes with hybrid X25519 + ML-KEM-768 key agreement and ChaCha20-Poly1305; the
chain stores envelopes without inspecting them.

## JSON-RPC (Public Data Only)

These methods never return plaintext amounts, openings, or viewing keys:

- `ace_getPrivateNoteStatus`
- `ace_getPrivateNoteRoot`
- `ace_getPrivateNoteCommitment`
- `ace_getPrivateNoteNullifierStatus`
- `ace_getPrivateNoteMerklePath`
- `ace_getPrivateNotesByHint`
- `ace_getPrivateNoteEnvelopes`
- `ace_simulatePrivateNote`
- `ace_sendPrivateNoteTransaction`

`ace_proveAndSendPrivateNoteTransfer` exists for private/dev builds only. On
the public image it is refused at compile time — prove in the wallet, then
submit with `ace_sendPrivateNoteTransaction`.

Call `ace_getRpcCapabilities` and read `private_notes_pool_default_closed`
(false on shared testnet genesis).

## What “Closed” Means For Operators

A public full node still syncs any private-note fields that appear in blocks.
When controls are absent or `enabled=false`, new shield / transfer / unshield
admissions fail closed at the protocol controls. Shared testnet genesis starts
the pool closed, and it has since been opened on chain; operators of private forks can
keep the pool closed in their own genesis.

## Monthly Viewing Keys (Scoped Disclosure)

A holder can let an auditor or tax adviser read the private notes of exactly
one calendar month, and nothing else. The disclosure is a key the holder hands
over off chain; the chain is not involved and records nothing about it.

### Periods

Every receiving key belongs to a **period**. The reference wallet numbers
periods as UTC calendar months since January 1970: period 0 is 1970-01, and
period `(year - 1970) * 12 + (month - 1)` is that month. Consensus treats the
period as an opaque 64-bit integer; the monthly numbering is a wallet
convention.

### Key Derivation

Per-period keys are derived inside the ACE-GF wallet from the identity's root
secret with domain-separated Poseidon2 hashes:

```text
viewing_key(P)   = Poseidon2(Viewing,       root, P)
nullifier_key(P) = Poseidon2(NullifierKey,  root, P)
```

The derivation is one-way. Holding the keys of period P reveals nothing about
the keys of any other period, and nothing about the spending key. The root
secret never leaves the wallet.

Everything a payer needs for period P is computed from `viewing_key(P)`:

- **Receiving addresses.** Each address is an owner commitment
  `Poseidon2(Owner, Poseidon2(ViewingCommitment, viewing_key(P)), diversifier_i)`
  with `diversifier_i = Poseidon2(ViewingDiversifier, viewing_key(P), i)`.
  Different diversifiers give addresses that cannot be linked without the
  viewing key.
- **Note-encryption keys.** An X25519 key pair whose secret half is
  `SHA-256("ace-pn-ivk-v1" || viewing_key(P))`, and an ML-KEM-768 key pair
  generated from the 64-byte seed `SHA-512("ace-pn-kem-v1" || viewing_key(P))`.
  Both public halves are published in the receive capability.

The spend circuit binds note ownership to the period viewing commitment, and
each nullifier to the commitment of the period nullifier key. That binding is
what makes a single period disclosable without opening the others.

### Two Capabilities Per Period

| Capability | Prefix | Contains | Who receives it |
| --- | --- | --- | --- |
| Receive capability | `ACEPN-RECV:v2` (or a compact `acepn…` payment address) | Period, X25519 and ML-KEM-768 note-encryption public keys, receiving addresses | Anyone who should be able to pay; safe to publish |
| Viewing grant | `ACEPN-VIEW:v1:<period>:<viewing key>[:<nullifier key>]` | Period viewing key and, optionally, the period nullifier key | Only a party the holder chooses to disclose to |

A wallet refuses to pay to a viewing grant, so a payer never ends up holding a
key that reads the recipient's other notes. A viewing grant cannot spend.

### What A Grant Discloses

With the viewing key of period P, the auditor's wallet reads the public
envelope feed (`ace_getPrivateNoteEnvelopes`), recognizes the notes addressed
to period P, and decrypts each opening: amount, asset, receiving address index
and period. With the nullifier key as well, it computes each note's nullifier
and checks it with `ace_getPrivateNoteNullifierStatus` to learn which of those
notes have been spent.

The grant does not reveal:

- notes addressed to any other period;
- the recipient of a payment made from a period-P note (that output is
  encrypted to the recipient's own period key);
- the spending key, or any ability to move funds.

### Properties And Limits

- **The period is the address's period, not the block's month.** A note
  belongs to the period of the receive capability it was paid to. The wallet
  returns change to the period of the note being spent, so a note received in
  March and spent in June leaves its change in March, and the March grant shows
  that change. Combined with the spent status, the auditor can infer the amount
  that left the period (input minus change minus the fixed private-note fee),
  but not where it went.
- **Disclosure cannot be withdrawn.** The envelopes stay on chain, so whoever
  holds a grant can re-read that period indefinitely. A grant without the
  nullifier key shows incoming notes only, without spent status.
- **Recipients publish one receive capability per month.** A capability names
  a single period. The reference wallet scans every period from the month of
  genesis to the current month plus one, and a payer's wallet refuses a
  capability whose period lies outside that window.
- **Envelope format.** Consensus stores envelopes as opaque bytes. The
  reference wallet writes version-3 envelopes: an ephemeral X25519 key
  agreement and an ML-KEM-768 encapsulation to the period note-encryption
  keys, ChaCha20-Poly1305 encryption under a key derived from both shared
  secrets and the KEM ciphertext, and a per-note detection tag derived from
  both shared secrets, so notes to the same recipient carry no common on-chain
  marker. A v3 envelope is 1,088 bytes longer than v2. Wallets still read v1
  and v2 notes, but no longer write them, and refuse to pay an `ACEPN-RECV:v1`
  grant or a version-2 payment address, which carry no ML-KEM key.
- **Payment address size.** A compact payment address carries the
  1,184-byte ML-KEM-768 key, so it is about 2,000 characters long. It still
  fits a QR code.

### Current State

Implemented in the ACE-GF wallet library and the reference web wallet served
from the testnet RPC home page, which can copy the viewing grant for a chosen
month and open a grant in an auditor view. The pool it depends on is open on
the shared testnet (see the table above).

## VC Attribute Attestations (Operators)

Assets that require a VC gate check a Poseidon attestation leaf at spend time
(`policy_pseudonym`, `attribute_gate`, epoch, op class). Important ops facts:

- **Spend checks use the real block slot.** Leaf expiry and the issuer’s own
  validity window are enforced then; registration does not use a placeholder
  slot.
- **Registration is first-writer-wins.** Once a leaf is active, another trusted
  issuer (or a changed expiry) cannot overwrite it. Exact
  `(issuer, valid_until_slot)` retries are idempotent.
- **The registration signature is v3** under the 2026-11-21 rules (active from
  slot 0 on testnet/mainnet):
  `SHA-256("ace:vc:attestation-reg:v3" ‖ chain_id_le ‖ leaf ‖ issuer_pubkey ‖ valid_until_slot)`.
  Older v1/v2 signatures will not verify once those rules apply.
- **Revocation is permanent for that leaf** (tombstone). Re-issue means a
  *new* leaf (new epoch / gate), not a replay of the old registration.
- The Poseidon leaf itself does **not** commit to the issuer (spend AIR public
  inputs cannot). Issuer binding lives in storage + the v2 transcript.

See also: [RPC methods](RPC_METHODS.md), [Testnet status](TESTNET_READINESS.md).
