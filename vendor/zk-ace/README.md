# ZK-ACE: Zero-Knowledge Authorization for Cryptographic Entities

> **In-tree ACE Chain crate — not a standalone third-party library.**
> This directory is `vendor/zk-ace` in the ACE Chain workspace. The node,
> runtime, private-note pool, and HFI claim path compile against **this tree**.
> Older standalone ZK-ACE checkouts are stale forks; do not copy them over
> this snapshot.

ZK-ACE replaces on-chain digital signature objects with succinct zero-knowledge proofs of
identity-bound authorization. The **authorization circuit** (C1–C5) is the
generic core. The rest of this crate — HFI Pay claim AIR, private-note AIR /
verifier, and ACE Poseidon2 domain tags — is protocol-specific and moves with
ACE Chain consensus.

This crate is the verifier side only: AIR constraints, verifiers, public-input
types and their serialization, and public hashing that never takes REV. The
prover side — witness types, trace generation, the single-tx, batch,
private-note and HFI Pay claim provers, and every function that computes a
commitment from REV — lives in ace-gf (`vendor/acegf-wallet/src/zk_prover`),
because REV never leaves ace-gf.

## The Problem

NIST post-quantum signature standards (ML-DSA, SLH-DSA) produce signatures 10-100x larger
than classical ECDSA. Placing these directly on-chain degrades throughput, inflates gas costs,
and strains storage.

| Scheme | Signature | Public Key | On-Chain Total |
|--------|-----------|------------|----------------|
| ECDSA (secp256k1) | 64 B | 33 B | **~97 B** |
| Schnorr (BIP-340) | 64 B | 32 B | **~96 B** |
| Ed25519 | 64 B | 32 B | **~96 B** |
| ML-DSA-65 (Dilithium) | 3,309 B | 1,952 B | **~5,261 B** |
| SLH-DSA-128s (SPHINCS+) | 7,856 B | 32 B | **~7,888 B** |
| Falcon-512 | 666 B | 897 B | **~1,563 B** |

## The Solution

ZK-ACE proves authorization knowledge inside a minimal ZK circuit and submits only a
constant-size proof on-chain.

| Component | Circle STARK (Stwo) |
|-----------|---------------------|
| Proof | ~50–100 KB |
| Public inputs | 136 B (34 M31 × 4 B) |
| **On-chain total** | **~50–100 KB** |
| Post-quantum | **Yes** |
| Trusted setup | Not required |

The Stwo (Circle STARK) backend is post-quantum secure and setup-free, with proofs
that are more suitable for off-chain or L2 settings.

---

## Architecture

### Circuit

ZK-ACE defines a 5-constraint circuit using Poseidon2 hash:

| Constraint | Purpose | Formula |
|------------|---------|---------|
| C1 | Identity commitment | `id_com = Poseidon2(REV ‖ salt ‖ domain)` |
| C2 | Deterministic derivation | `target = squeeze2(REV ‖ Ctx)[1]` |
| C3+C4 | Authorization + replay prevention | `(auth, rp_com) = squeeze2(REV ‖ Ctx ‖ tx_hash ‖ domain ‖ nonce)` |
| C5 | Domain separation | `Ctx.domain == domain` |

`squeeze2(x)` absorbs `x` into a Poseidon2 sponge and returns two independent outputs:
the rate portion after absorption (`out[0]`) and after one additional permutation (`out[1]`).
C2 and C3+C4 each use a single sponge invocation, reducing total permutation count versus
calling two independent hashes.

**Private witness:** `(REV, salt, alg_id, domain, index, nonce)` — never leaves the prover.

**Public inputs:** `[id_com, tx_hash, domain, target, rp_com]` — verified on-chain.

### Replay Prevention Modes

Both `NonceRegistry` and `NullifierSet` produce the same `rp_com` formula
(`squeeze2(REV ‖ Ctx ‖ tx_hash ‖ domain ‖ nonce)[1]`). The `ReplayMode` enum is
preserved for API compatibility and selects the replay-detection store used at the
application layer; it does not change the circuit or hash computation.

---

## Backends

### Circle STARK (Stwo)

- **Proof size:** ~50–100 KB
- **compute_public_inputs:** ~0.97 ms
- **Prove:** 14.5 ms median
- **Verify:** 1.1 ms
- **Trusted setup:** None required.
- **Post-quantum:** Yes (collision-resistant hash-based commitments, no pairings).
- **Preprocessed commitment:** The verifier pins the Merkle root of the preprocessed
  trace columns before accepting any proof, preventing a malicious prover from
  substituting arbitrary AIR selectors.

---

## Batch Proving (Stwo only)

Multiple transactions can be proven together in a single Circle STARK using
ace-gf's batch prover (`zk_prover::batch::prove_batch`). This tiles N transaction traces inside one AIR component,
so a single FRI proof covers all of them.

### Performance (Criterion medians, reference hardware, zk-ace v0.4.0)

| N | Prove total | Prove / tx | Verify total | Verify / tx |
|---|-------------|-----------|--------------|------------|
| 1 | 14.29 ms | 14.29 ms | 3.18 ms | 3.18 ms |
| 2 | 28.89 ms | 14.45 ms | 5.27 ms | 2.64 ms |
| 4 | 57.84 ms | 14.46 ms | 9.83 ms | 2.46 ms |
| 8 | 126.10 ms | 15.76 ms | 19.90 ms | 2.49 ms |
| 16 | 236.39 ms | 14.77 ms | 37.97 ms | 2.37 ms |

Single-tx verify (non-batch path): **1.09 ms**. Batch verify per-tx is higher than
single-tx verify because each batch verify recomputes the PI-dependent preprocessed
Merkle root and processes a proportionally larger trace; see below.

### Why prove time scales linearly

Batch prove time grows **O(N)** — approximately linearly with the number of transactions.
This is expected and correct. The prover must:

1. Generate a trace of N × `ROWS_PER_TX` rows (O(N)).
2. Commit to that trace via FFT and Merkle tree (O(N log N) ≈ O(N) for small N).
3. Run FRI over the enlarged domain (O(N log N) ≈ O(N) for small N).

Doubling the batch size doubles the trace and therefore doubles prove time.
The FRI overhead **is** shared in the sense that a single FRI proof covers all N
transactions — but the prover still must evaluate the trace polynomials at all N×rows
points. There is no sub-linear shortcut for the proving side.

### Why verify time amortizes

The verifier performs a **fixed number of FRI queries** (determined by the security
parameter, not by N). As N grows, the per-query Merkle path grows by one level, but
the total query count stays constant. This is why verify cost converges to ~2.4 ms/tx
at large N rather than scaling linearly.

The ~3.2 ms for batch n=1 verify is higher than single-tx verify (~1.1 ms) because:

- The batch preprocessed columns embed the per-tx PI values (id_com, tx_hash, domain,
  target, rp_com) and must be recomputed and Merkle-committed on every verify call.
  This is PI-specific data and **cannot be cached**, unlike the single-tx preprocessed
  root which is a circuit constant.
- ACBP (batch proof envelope) decode overhead.

### What batch proving does NOT provide

- **Prove-time amortization.** Total proving work grows linearly with N.
  If you need better prove latency across many transactions:
  - **Parallel proving (Option A, removed):**
    `ZkAceEngine::prove_parallel` proved N independent single-tx STARKs on a rayon
    pool so wall-clock ≈ single-tx on enough cores; total CPU and proof count
    remained O(N). It was removed with its only caller, the load runner's ZK-ACE
    mode, which built REV witnesses outside ace-gf.
  - **Proof aggregation / recursion (Option B) / folding (Option C):** one outer
    proof with sub-linear prove — tracked / deferred.

- **Proof size reduction per tx.** Batch proof bytes grow with N because the larger
  trace requires more FRI evaluation points.

### When to use batch proving

Use batch proving when:

- You need to verify multiple transactions in a single on-chain call (saves one STARK
  verification invocation for the entire batch).
- Verify latency per tx matters more than prove latency (verify amortizes ~35% at n=16).
- You can tolerate proportional prove time growth.

Use individual proving when:

- Transactions are independent and can be proven in parallel across cores.
- Low prove latency for individual transactions is more important than batched verify.

### PI commitment

`prove_batch` returns a `pi_commitment: [u8; 32]` — a SHA-256 commitment over all
public inputs in the batch. Callers passing this commitment to `verify_batch` bind the
STARK proof to a specific set of public inputs. **Consensus and on-chain verifiers
should always pass `Some(pi_commitment)` and reject proofs that omit it.**
Passing `None` skips this binding check and is intended for development only.

---

## Circuit Performance Summary

All timings are Criterion medians, single-core, measured on reference hardware
(Apple M-series, 2026-05-19, zk-ace v0.4.0).

| Metric | Circle STARK |
|--------|-------------|
| Constraints / Permutations | 11 Poseidon2 perms, 264 active rows |
| Poseidon2 invocations | 3 (C1, C2, C3+C4) |
| compute_public_inputs | 0.97 ms |
| Single prove | 14.5 ms (median) |
| Single verify | 1.1 ms |
| Hash function | Poseidon2, M31 |
| Proof system | Circle STARK (FRI) |
| Security level | 128-bit (post-quantum) |
| Trusted setup | None |

---

## Comparison with Existing Approaches

| Approach | On-Chain Size | Prover Cost | PQ-Ready | Privacy |
|----------|---------------|-------------|----------|---------|
| Direct ECDSA | ~97 B | N/A (sign only) | No | None |
| Direct ML-DSA-65 | ~5,261 B | N/A (sign only) | Yes | None |
| Signature aggregation (BLS) | ~48 B (amortized) | Pairing ops | No | None |
| zkLogin (Sui) | ~256 B | ~2s (Groth16) | No | OAuth-bound |
| **ZK-ACE (Stwo)** | **~50–100 KB** | **14.5 ms prove / 1.1 ms verify** | **Yes** | **REV hidden** |

Key differentiators:

- **vs. Direct PQC on-chain:** constant proof size regardless of underlying PQC scheme.
- **vs. BLS aggregation:** BLS requires all signers to use the same curve; ZK-ACE is
  algorithm-agnostic (any PQC scheme via ACE-GF derivation).
- **vs. zkLogin / zk-email:** These bind identity to OAuth providers or email. ZK-ACE
  binds identity to a self-sovereign entropy root (REV) with no external trust dependency.
- **vs. generic ZK signature proofs:** Proving ECDSA or ML-DSA inside a ZK circuit
  requires 100K–1M+ constraints. ZK-ACE sidesteps this by proving knowledge of the
  required private identity material directly (~3K constraints).

---

## Project Structure

```
zk-ace/
├── src/
│   ├── lib.rs                        # Module declarations and re-exports
│   ├── errors.rs                     # Error types
│   ├── types.rs                      # Core domain types (PublicInputs, ReplayMode)
│   ├── traits.rs                     # ZkAceEngine trait (verification)
│   ├── api.rs                        # High-level AuthorizationHandler
│   └── stwo/                         # Circle STARK backend
│       ├── air/
│       │   ├── schedule.rs           # Authorization trace layout
│       │   ├── preprocessed.rs       # Preprocessed column generation
│       │   ├── zkace_air.rs          # Authorization AIR (single-tx + batch)
│       │   ├── private_note_air.rs   # ACE private-note AIR
│       │   ├── private_note_schedule.rs
│       │   └── private_note_trace.rs
│       ├── private_note.rs           # Statement / SpendKind (ACE consensus)
│       ├── private_note_prover.rs    # Bound verify + Fiat–Shamir mix
│       ├── hfipay_claim.rs           # HFI Pay claim AIR (ACE protocol)
│       ├── prover.rs                 # PCS config + single-tx statement mix
│       ├── verifier.rs               # Single-tx verify (pins preprocessed root)
│       ├── batch.rs                  # Batch verify + ACBP encoding
│       ├── preprocessed_commitment.rs# Merkle root computation (cached for single-tx)
│       └── native/
│           └── hash.rs               # Poseidon2 over M31, squeeze2
```

---

## Building and Testing

This crate is a **workspace member** (`Cargo.toml` → `vendor/zk-ace`) so AIR
tests share the repo `target/` directory. Prefer the workspace root:

```bash
# From the ACE Chain repo root
cargo test -p zk-ace
cargo test -p zk-ace --all-features
```

A standalone `cargo test` inside this directory works, but creates a second
`target/` and can exhaust disk on constrained builders.

## ACE Chain binding

| Module | Role | Independent of ACE? |
| --- | --- | --- |
| `stwo` C1–C5 | Identity-bound authorization | Closest to a reusable engine |
| `stwo::hfipay_claim` | HFI Pay claim (Poseidon of `rev` / epoch + claim limbs) | No — ACE HFI wire |
| `stwo::private_note*` | 2-in/2-out note AIR, dummy notes, destination FS bind | No — ACE private-note v1 |
| Domain tags in `private_note_air::Domain` | Must match `ace_private_note::poseidon::Domain` | No — consensus constants |

`ace-runtime`, `ace-engine`, `ace-private-note`, and `ace-rpc` path-depend this
directory. There is no separate git crate. **Bytes in this tree win.**

The HFI Pay STARK claim AIR Poseidon2-hashes claim limbs in-circuit (destination
included). Chain-side checks remain mandatory. Private-note proofs are produced by ace-gf's
`prove_private_note_bound` and verified with `verify_private_note` (statement mixed
into Fiat–Shamir).

---

## Security Notes

### Preprocessed Commitment Pinning

Both the single-tx and batch Stwo verifiers pin the preprocessed trace Merkle root
before accepting `proof.commitments[0]`. This prevents a malicious prover from
substituting forged AIR selectors.

- **Single-tx root:** circuit constant, cached in a `OnceLock` after first computation.
- **Batch root:** embeds per-batch PI values; recomputed on every verify call (cannot
  be cached).

---

## Limitations

- **Stwo proof size.** Circle STARK proofs are 50–100 KB, unsuitable for calldata-heavy
  L1 deployments without compression or off-chain verification.
- **Batch prove does not amortize.** Prove time scales linearly with batch size; see the
  Batch Proving section for details and alternatives.

---

## Docs in this tree

| File | What it is |
| --- | --- |
| `docs/PROTOCOL.md` | Authorization circuit and wire types |
| `docs/THREAT_MODEL.md` | Soundness / replay / domain goals |
| `docs/REPRODUCIBILITY.md` | Lockfile and toolchain pins |
| `SECURITY.md` | Vulnerability reporting |

This crate does not ship standalone-library marketing (no scenarios /
strategies / whitepaper). ACE Chain product papers live under the repo
`docs/` tree.

## License

BUSL-1.1
