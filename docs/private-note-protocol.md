# ACE private notes: what is private, and what must be decided before the AIR

ACE is a dual-mode chain. Transparent balances are the default and confidential
notes are opt-in. This document states exactly which facts the confidential
pool hides, which it does not, and which design questions must be settled
*before* the proving circuit is written, because they change the public
statement and therefore the verifying key, the setup and the audit scope.

## Status

The consensus surface exists and defaults fail-closed. The private-note Circle
STARK schedule, trace, AIR, and prove/verify path are present in `zk-ace`
(circuit id `PNS` version `0x05`). A founder-gated opcode `0x62` can enable the
pool and admit assets once a node is built with the `stark` verifier wired.

| Piece | State |
| --- | --- |
| Wire types, shape validation, proof envelope pinning | implemented |
| Shield opening bound to the debited amount | implemented |
| Consensus controls, default closed, separate pause domains | implemented |
| Opcode `0x60` block execution, fee split, in-band fee accrual | implemented |
| Opcode `0x62` founder-gated enable / admit | implemented |
| Canonical statement derived by consensus | implemented |
| Poseidon2 encodings, Merkle path, value conservation | implemented |
| Schedule, trace, AIR evaluator, prove/verify | implemented (v5) |
| Role-digest chaining via `_out` selectors | implemented |
| Sapling-style dummy 2/2 arity padding | implemented |
| Merkle root binding to `note_root` (real inputs only) | implemented |
| Self-authorizing Transfer/Unshield (D4) | implemented |
| Proof verifier wired into the node (`stark` feature) | implemented when feature on |

## Remaining operational risks

- **Shield** still identifies the depositor (expected): it debits a transparent
  account, so the owner must authorize.
- **Anonymity set / metadata** leaks listed below are unchanged.
- Fresh chains stay fail-closed until a founder submits `0x62` set_controls with
  a safe pause configuration (Shield cannot open alone while Transfer/Unshield
  are paused).
- Dummy input slots (amount 0) are not membership-checked against the live
  `note_root`; only real slots are. That is intentional Sapling-style semantics
  and is required for 1-in spends against the chain tree.

## What the pool hides

Only for value that stays inside it, and only once a real verifier exists:

- the amounts of a private transfer;
- which notes a transfer consumed and which it created.

## What the pool does not hide

Each of these is visible on chain today and stays visible after the AIR lands.
None of them is a bug; they are consequences of the current design, and they
must not be described away.

**The spender on Shield.** Shield debits a transparent account, so its owner
must authorize and remains identified. Transfer and Unshield are
self-authorizing: `attestation.idcom` must be the reserved anonymous spender
(`[0u8; 32]`), the note proof is the credential, and the fee is paid in band.

**Entry and exit.** Shield and Unshield carry a public amount and an
identified transparent counterparty (Unshield's destination). Value that enters
and leaves without resting in the pool gains nothing.

**Shield openings.** A shield reveals `owner_commitment`, `rho` and `rseed` so
consensus can bind the new note to the amount it debits. The first note is
therefore linkable to its depositor; privacy begins at the first transfer.

**Asset type at the boundary.** A shield or unshield names its asset, for the
same reason its amount is public: consensus moves that specific ledger.
Transfers do not.

**Arity.** The statement no longer carries counts, but the unused nullifier
and commitment slots are visibly zero, so the shape of a spend is still
readable. Hiding it needs dummy notes; see D1.

**Anonymity set size.** The commitment tree and nullifier set are public. The
protocol's privacy is bounded by how many notes exist, which cryptography
cannot fix. Early on, timing and amount correlation are cheap.

**Network metadata.** Submitting a transaction reveals the submitter's address
to the receiving node. Out of scope for consensus, in scope for any claim
about end-to-end privacy.

## The one property this pool has that the field does not

A shielded pool is unusual in that its ciphertexts are permanent. Encrypted
note envelopes sit in blocks forever, so "harvest now, decrypt later" applies
here with more force than almost anywhere else: an adversary who records the
chain today and acquires a cryptographically relevant quantum computer in
fifteen years recovers the plaintext of every note ever sent.

Two separate things decide whether a pool survives that.

**Confidentiality of the ciphertexts.** The on-chain commitments and
nullifiers are Poseidon2 outputs, so their hiding property rests on a hash
rather than on a group. Note envelopes are encrypted by the wallet layer with
a hybrid X25519 + ML-KEM-768 construction, so recovering a note requires
breaking the post-quantum half as well.

**Soundness of the proofs.** ZK-ACE proves with a Circle STARK over M31. It is
hash-based: no pairings, no discrete-log assumption. A quantum adversary
cannot forge a proof and mint notes that were never shielded.

The comparison is worth stating plainly, because it is a checkable technical
fact rather than a claim about roadmaps. Groth16 rests on pairings and
Halo2's inner-product argument rests on discrete log; both are broken by a
sufficiently large quantum computer, and X25519-only note encryption is
readable by one. Pools built on them do not merely stop being private in the
future - their entire recorded history becomes readable retroactively.

Nothing here required extra work: it falls out of choices already made
elsewhere in ACE. It should still be stated, because it is the one privacy
property this design has that the established pools do not, and it matters
most to exactly the users the dual-mode model targets - settlement flows whose
confidentiality has to hold for a decade or more.

This claim covers confidentiality and soundness. It says nothing about the
metadata this document lists as public, and it is not a substitute for the
release gates below.

## Settled: the public statement

The layout below is final for v1. It was settled before writing the circuit on
purpose: any later change to it invalidates the verifying key, the setup
ceremony and the audit.

```text
kind                     Transfer | Unshield
boundary_asset           the asset leaving the pool; all-zero for a transfer
note_root                anchor the inputs prove membership against
nullifiers[2]            real slots first; unused slots are Sapling-style dummies (not canonical zeros)
output_commitments[2]    real slots first; unused slots are Sapling-style dummies (not canonical zeros)
fee                      exactly PRIVATE_NOTE_FEE
public_amount            zero for a transfer
transparent_destination  zero for a transfer; the credited account otherwise
```

Four decisions are baked into it:

- **Asset type is named only at the boundary.** A note commitment already
  hides which asset it holds, so the type leaked solely through the public
  statement. A transfer touches no transparent ledger and therefore names
  nothing, while the circuit proves every note in the spend carries one asset
  without revealing which. Were the asset public on every spend the pool would
  split into one disjoint anonymity set per asset, and shielded BTC would only
  ever mix with other shielded BTC. Liquid and Zano hide asset type with
  blinded asset tags resting on discrete log; copying that would forfeit the
  pool's post-quantum confidentiality, whereas hiding by omission assumes only
  the hash.

- **No arity counts.** Unused slots use Sapling-style dummy notes (D1); reading
  arity from zeroed slots is obsolete. The fixed 2/2 layout stays stable.
- **One fixed fee.** `fee` is public, so a freely chosen value fingerprints a
  transaction. `PRIVATE_NOTE_FEE` is the only accepted value, enforced in
  `validate_shape` and bound by the statement. Its magnitude must still be
  re-derived from verification benchmarks before any value is at stake.
- **Transfers and unshields share one shape.** Unshield takes up to two inputs
  and may return change. Previously it consumed exactly one note with no
  change, forcing a split transfer first, and a split immediately followed by
  an unshield is itself a recognisable pattern.

## Decisions still open

Neither is required to write the circuit, and neither is free to adopt later.

**D1 — hide arity, or accept the leak.** *Adopted for v3; root pin gated in v5.*
Inactive slots are filled with Sapling-style dummy notes (amount 0,
deterministic nullifiers / commitments, fixed Merkle path). Public statement
packing no longer uses canonical zeros for unused slots. Only amount-nonzero
input slots bind their Merkle climb to the live `note_root`; padded dummies
do not require a synthetic shared tree.
**D4 — hide the spender.** *Implemented for Transfer/Unshield.* Spends must
carry `ANONYMOUS_SPENDER` (`[0u8; 32]`) as `attestation.idcom`; mempool and
execution skip account credential / transparent fee debit; the circuit proof
is the authorization. Shield remains identified (expected).

Note that ZK-ACE authorization does not solve Shield's identity leak.
`zk_auth` proves knowledge of the root entropy behind an identity commitment
without revealing the entropy, but `id_com` is the on-chain account identity
and stays public: it is a post-quantum performance optimisation, not an
anonymity primitive. Allowing `zk_auth` for private notes would hide nothing
on Shield, and Transfer/Unshield no longer need it.

## Invariants the implementation already relies on

- **The statement is derived, never supplied.** `PrivateTransfer::public_inputs`
  and `Unshield::public_inputs` build it from the operation consensus will act
  on. A verifier never sees the raw operation, so it cannot be induced to check
  a proof against a different recipient than the one credited.
- **Shape constants have one definition.** `ace-private-note` owns them;
  `ace-runtime` and `ace-model` derive theirs, and a compile-time assertion
  checks the circuit crate's copies, which cannot import them.
- **Replay is structural, not nonce-based.** Private-note operations carry no
  nonce. A repeated shield produces a duplicate commitment and a repeated spend
  a duplicate nullifier; both are rejected. Any change that relaxes commitment
  or nullifier uniqueness silently removes replay protection.
- **Batching is safe by construction.** Opcode `0x60` carries a `Global` write
  set, so each operation lands alone in its batch and runs on the sequential
  path.

## Release gates

**Shared testnet** may open the pool for soak once Shield, Transfer, and
Unshield are jointly unpaused and a verifying build is required at startup
(see genesis + `ensure_private_note_controls_openable`). That is soak
infrastructure, not a mainnet TVL claim.

**Mainnet / production TVL** must keep the pool closed until all of the
following are attached to a release. Passing unit tests does not satisfy any
of them.

1. Every relation in the AIR constrained and covered by negative vectors:
   Poseidon2 round state and S-box columns, MDS transitions, preprocessed
   constants and a pinned preprocessed root; Merkle parent direction bound to
   the position bit at every level; commitment and nullifier chains; amount
   limb range, bit and carry decomposition with a zero final carry.
2. Shield's `public_amount == note.amount` binding covered end to end.
3. Proof serialization bounds and tampering vectors for both the proof and the
   public inputs.
4. Cross-crate vectors agreeing between the circuit, `StateTree`, the wallet
   and the engine.
5. A reproducible verifying-key ceremony.
6. Independent cryptographic review of the circuit and the statement.

Opening Shield alone is never acceptable while spends cannot succeed: funds
would enter a pool nothing can drain. The master switch exists for this.
