# Private-note AIR: trace budget, and why the schedule is not pinned yet

Writing the schedule means fixing `LOG_TRACE_SIZE`, the column layout and the
permutation arrangement. Those follow from how many Poseidon2 permutations the
statement actually costs, so that number came first. It is not the number
currently pinned.

**Deferred:** accepting STARK verification in consensus until the AIR binds
the public statement. Digest chaining across roles is complete
(`docs/private-note-protocol.md`).

## The count

`zk-ace` pins `PRIVATE_NOTE_POSEIDON_PERMUTATIONS = 70`. Counting what the
statement in `ace-private-note` actually evaluates gives **474**.

The sponge in `zk_ace::stwo::native::hash` absorbs at `RATE = 8` and always
permutes once more at the end, so a hash over `n` field elements costs
`floor(n / 8) + 1` permutations. Every 32-byte value encodes to 9 elements and
every `u64` to 3.

| hash | domain | elements | permutations |
| --- | ---: | ---: | ---: |
| `note_commitment` | 30 B | 73 | 10 |
| `nullifier` | 29 B | 54 | 7 |
| `private_note_leaf` | 24 B | 40 | 6 |
| `private_note_parent` | 25 B | 47 | 6 |
| `owner_commitment` | 25 B | 47 | 6 |
| `spend_key_commitment` | 29 B | 42 | 6 |

One input note costs `owner + spend_key + commitment + nullifier + leaf +
32 x parent = 227`, of which **the Merkle path is 192, or 84%**. Two inputs
and two outputs come to **474**.

At 31 rows per permutation that is 14,694 active rows, so `LOG_TRACE_SIZE = 14`
and a 16,384-row trace.

## Two constructions are paying for this, and both are avoidable

**The domain string is absorbed one byte per field element.** Every hash
spends 24 to 30 elements - three to four permutations - restating a constant
label. Pre-hashing each domain to a single element off-circuit and absorbing
that instead is exactly as domain-separating and costs one element.

**Merkle parents go through the sponge.** A parent hash absorbs two 9-element
children plus framing, which is 6 permutations. But the state is 16 wide and a
digest is 8 elements, so both children fit the state exactly: load them, apply
one permutation, take the first 8 elements out. This is the standard Poseidon2
Merkle compression, and it is **one** permutation instead of six. Against 32
levels per input it is the whole game.

With both applied:

| | permutations | active rows | `LOG_TRACE_SIZE` | trace |
| --- | ---: | ---: | ---: | ---: |
| as written | 474 | 14,694 | 14 | 16,384 |
| corrected | **112** | 3,472 | **12** | 4,096 |

A 4.2x reduction in permutations and a 4x smaller trace, which proving cost
tracks closely.

## Why the schedule is not being pinned against the current construction

Both changes alter what the hashes output. That moves every note commitment,
every nullifier and every Merkle root.

Pinning a schedule now would bake a 4x cost into the verifying key, and
correcting it afterwards would invalidate the key, the setup ceremony, the
audit **and every note already in the tree**. Before any note exists the
change is free; after the first one it is a migration that surfaces the pool.

This is the same reason the public statement was settled before the circuit.
The difference is that the statement was settled correctly, and this was not:
the pinned 70 was never derived from the statement it is meant to cover.

## Order of work

Steps 1 and 2 are **done**.

Domains are now numbered rather than spelled, and the redundant length prefix
and constant marker scalar went with them. Merkle leaves and parents use
`poseidon2_compress`, which loads two eight-element digests into the sixteen
element state and permutes once.

| hash | before | after |
| --- | ---: | ---: |
| `note_commitment` | 10 | 6 |
| `nullifier` | 7 | 3 |
| `owner_commitment` | 6 | 3 |
| `spend_key_commitment` | 6 | 2 |
| `private_note_leaf` | 6 | 1 |
| `private_note_parent` | 6 | 1 |

One input note costs 47 instead of 227, and a two-in two-out spend **106
instead of 474** - 3,286 active rows, so `LOG_TRACE_SIZE = 12` and a 4,096-row
trace. Slightly better than the 112 projected, because the framing removed with
the domain strings was itself costing a permutation in several places.

Remaining:

3. Pin `LOG_TRACE_SIZE`, the column layout and the permutation arrangement,
   and write `schedule.rs`.
4. Write the AIR against the pinned schedule.

## What the AIR will have to constrain

Recorded here so the schedule can budget columns for it, in the order the
statement evaluates:

- Poseidon2 round state, S-box intermediates and MDS transitions, with round
  constants preprocessed and the preprocessed root pinned;
- the ownership derivation - `owner_commitment` and `spend_key_commitment` from
  one root entropy - for every input note, since it is what makes holding an
  opening insufficient to spend;
- one asset held for the whole spend, proving every note agrees without
  revealing which asset it is;
- note commitment and nullifier chains;
- 32 Merkle levels per input, each binding the direction to the position bit;
- 64-bit amount limbs with range, bit and carry decomposition ending in a zero
  carry;
- Sapling-style dummy padding for inactive slots (not canonical zeros);
- the fixed fee, and the denomination ladder on any amount crossing the pool
  boundary.
