# Decoupling the payment address from the disclosure period

Status: proposed. Targets the same circuit revision as the HFI `claim` /
`blinded_binding` domain-separation fix, so both land in one proving-key
ceremony.

## The defect

`viewing_key(rev, period) = Poseidon(Viewing, rev, period)` is a *hardened*
derivation: computing it requires the REV. Every address-shaped value hangs off
it —

| value | derived from | rotates with the period |
|---|---|---|
| `pk_d` (note encryption target) | `note_enc_secret(viewing_key)` | yes |
| `owner_commitment` | `viewing_key_commitment` + diversifier | yes |
| scan hint | per-note ECDH tag | yes (key side) |

so nobody but the owner can compute their own address for the *next* period.
The directory entry must therefore be refreshed by the owner every period, and
the refresh needs a register OTP, which makes correct payment depend on the
recipient being online and re-authenticating on a schedule. Staleness is not a
missing call; it is structural.

One level up, the real problem: **the audit cadence drives the lifetime of the
payment address.** No mature shielded pool does this. In Sapling and Orchard the
incoming viewing key is stable for the life of the account and unlinkability
comes from diversifiers; a wallet trial-decrypts every output with one key, so
"which address was this sent to" never has to be looked up and cannot go stale.
ACE rotates the diversifier *and* the detection key together, which buys
time-bounded disclosure — genuinely stronger than Zcash, which has no native
time bound at all — at the cost of the payment path.

The cadence change from quarterly to monthly does not create this; it makes the
window between "current period" and "the period the directory names" open three
times faster.

## What is deployed now

Commits on `testnet` bound the damage without touching the circuit: the wallet
scans every period the chain has existed for rather than the one on screen, the
range is derived from `genesis_time_ms` so a restored wallet scans as completely
as the one it came from, the envelope feed pages to the end with a
`(slot, index)` cursor, and a payer refuses to send to a capability naming a
period outside the window the recipient scans.

That makes the failure impossible to hit silently. It does not remove it: the
scan is still O(periods × notes) because each period has its own `pk_d`, so
detection cost grows with the age of the chain.

## Proposed design

**1. Stable detection key.** Derive `pk_d` from a non-period branch of the REV.
The directory publishes it once and it never expires. A wallet trial-decrypts
every envelope with one key — detection becomes O(notes), independent of chain
age.

**2. Unlinkability stays where it belongs.** `diversifier_at` already gives
unlinkable receiving addresses under one key. That is the Sapling split:
the value rotated for unlinkability is not the value used for detection.

**3. Per-period audit keys, on chain.** `sk_audit(P) = KDF(rev, P)`, hardened,
so holding one period's key yields nothing about another. Its public half is
registered on chain by the owner, as a commitment rather than a bare key so the
ledger does not publish who is auditable and from when.

Additive derivation (`pk_audit(P) = pk_root + H(P)·G`) is the tempting
alternative — it would need no publication at all — and it is wrong here:
an auditor given `sk_audit(P)` could subtract `H(P)` to recover the root and
then derive every other period. Boundedness is the property being bought; a
scheme that leaks it to the party the disclosure was made to buys nothing.

**4. Consensus-enforced audit coverage.** Every output carries a second
ciphertext encrypted to the audit key for the period *of the block it lands in*,
and validation rejects an output whose audit ciphertext is bound to any other
period. The chain derives the period itself — `slot_start_time_ms(slot) =
genesis_time_ms + slot * SLOT_DURATION_MS` is already consensus state, so no
oracle is needed.

This is the step that makes completeness structural. Without it the payer picks
the audit key, and a payer colluding with the recipient picks a stale one — the
note is paid, spendable, and invisible to the period's audit. `viewing.rs` says
a disclosure whose subject chooses the contents is worth nothing to the party
relying on it; publication-dependent audit keys hand that choice back.

**5. Disclosure.** Hand over `sk_audit(P)`. Bounded because the derivation is
hardened, complete because coverage was enforced when the note was written,
non-spendable because the spend authority is a different domain.

## What this changes

- Circuit: ownership binding moves off the period viewing key; the audit
  ciphertext binding becomes a public input. Proving key regenerated.
- Consensus: a new per-identity audit-key record, and an output validity rule.
- Wire: +~100 bytes and one ECDH per output, permanently, whether or not anyone
  ever audits.
- Wallet: one detection key; the multi-period scan and its watermark retire.
- Directory: publish once. The OTP-refresh dependency disappears, and with it
  the payer-side window check deployed above.

## Trust model — unchanged, and worth stating plainly

`sk_audit(P)` derives from the REV, so only the owner can produce it. That is
the same posture as today, where disclosure means the owner handing over
`viewing_key(rev, P)`: an uncooperative subject discloses nothing either way.
What changes is that a *cooperating* subject can no longer cherry-pick, because
coverage was fixed at write time rather than at disclosure time.

The honest cost: every note now permanently carries a ciphertext that one key
opens. The key has no second holder, but the capability is a protocol-level
certainty rather than an artefact of how the pool happens to work. For the
institutional case that is the feature. It belongs in the whitepaper stated
outright, not as a footnote.

## Rejected alternative

Drop the payer-side audit ciphertext; have the owner produce a ZK proof that a
disclosed set is *all* their notes in period P. No per-note cost, nothing on
chain, disclosure stays entirely optional, and completeness is proven rather
than enforced.

Rejected because proving exhaustiveness means covering the whole note set for
the range inside the circuit, so proving cost scales with the pool. That is a
cost that degrades as the chain succeeds — a different technical debt, payable
later and by then unavoidable.

## Open

- Audit-key record: rotation cadence, and whether one commitment covers a batch
  of periods or one record per period.
- Whether `operation_class` should exempt some operation classes from carrying an audit
  ciphertext, and what that does to completeness.
- Interaction with `policy_epoch` rotation, which already re-derives leaves.
