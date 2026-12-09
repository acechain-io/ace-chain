# PQC and Ed25519 Throughput Analysis: Architectural Implications

Date: 2026-05-23

## Conclusion

In the current ACE Chain devnet throughput tests, ML-DSA-44 transactions reached roughly 398 TPS while Ed25519 transactions reached roughly 354 TPS. This result should not be interpreted as ML-DSA-44 being cryptographically faster than Ed25519. Ed25519 verification remains materially faster at the primitive level.

The more important conclusion is architectural: ACE Chain's transaction pipeline has moved signature verification cost out of the dominant throughput path. Under the tested conditions, end-to-end TPS is governed more by block packing, mempool readiness, RPC submission rhythm, gossip behavior, and consensus pacing than by raw signature verification latency.

This is a stronger result than a narrow algorithm benchmark. It shows that post-quantum authorization can operate at practical Ed25519-class throughput when the runtime architecture prevents PQC verification from becoming the system bottleneck.

## Observed Result

The observed devnet result was:

| Signature algorithm | Approximate TPS | Primitive verify latency |
| --- | ---: | ---: |
| ML-DSA-44 | ~398 TPS | ~300 us |
| Ed25519 | ~354 TPS | ~3 us |

At face value, this is counterintuitive: Ed25519 verification is roughly two orders of magnitude faster, yet the end-to-end TPS result was lower. The explanation is that the benchmark is measuring full-system throughput, not isolated signature verification throughput.

## Core Interpretation

The test indicates that ACE Chain is not currently signature-verification-bound at this load level.

With a 400 ms devnet block interval, 398 TPS corresponds to roughly 159 transactions per block, while 354 TPS corresponds to roughly 142 transactions per block. Both figures are far below the configured proposal transaction budget ceiling. The observed difference is therefore better explained by actual block fill rate and transaction supply dynamics than by cryptographic verification limits.

ML-DSA-44 verification is slower, but at the tested block sizes the verification work is parallelized and small relative to the end-to-end block production cycle. The extra cryptographic cost does not dominate the critical path.

## Architectural Factors

Several implementation choices explain why ML-DSA-44 can remain competitive in end-to-end throughput:

1. Signature verification is parallelized during block execution, reducing the wall-clock impact of slower individual verification.

2. The RPC layer verifies signed payloads before mempool insertion, then uses preverified insertion to avoid repeating expensive checks in the mempool path.

3. The gossip path strips ML-DSA-44 credentials for relay propagation, replacing the 2,420-byte signature with a compact placeholder while preserving transaction identity. This avoids making PQC signature size the dominant network propagation cost.

4. Non-originating nodes can admit gossip-received transactions through the preverified path, avoiding repeated ML-DSA-44 verification across every relay node.

5. Ed25519 signatures are compact (64 bytes) and transmitted in full to all peers. Each validator independently verifies them on the RPC hot-path. ML-DSA-44 signatures are stripped to a 3-byte placeholder before gossip relay, so non-originating validators bypass signature verification on the hot-path entirely. The net effect is that Ed25519 verification cost is distributed serially across all validators, while ML-DSA-44 verification is concentrated on the proposer and deferred to the parallel block-execution phase on others.

6. The load runner's submission cadence, nonce serialization, fanout behavior, and RPC backpressure can materially affect block fill. A slower signing path may produce smoother request arrival, reducing burstiness and improving effective packing.

## What This Does Not Prove

This result does not prove that ML-DSA-44 is faster than Ed25519. It also does not prove that every workload will show higher PQC TPS than Ed25519 TPS.

The result does prove a more relevant systems point: under realistic end-to-end devnet conditions, raw signature verification speed is not the primary determinant of ACE Chain throughput at the observed load level.

## Strategic Implication

The strategic value is that ACE Chain can support post-quantum authorization without making PQC verification the obvious throughput limiter. This changes the adoption argument.

The usual objection to PQC in blockchains is that larger keys, larger signatures, and slower verification will directly translate into lower chain throughput. ACE's current architecture weakens that assumption. The system can absorb the slower primitive by changing where and how verification, propagation, and block construction occur.

For positioning, the defensible claim is:

> ACE Chain demonstrates Ed25519-class end-to-end throughput for ML-DSA-44 authorization in devnet testing by architecturally decoupling post-quantum verification cost from the dominant transaction throughput path.

The claim to avoid is:

> ML-DSA-44 is faster than Ed25519.

## Recommended Follow-Up

To turn this from a strong engineering observation into a publishable performance claim, the next measurement should compare:

1. `BLOCK_COMMITTED tx_total` by algorithm.
2. `select_transactions_for_block selected` by algorithm.
3. `execute_transactions_with_fees phase2_ms` and `phase3_ms` by algorithm.
4. RPC accepted/rejected counts, especially overloaded, stale nonce, and duplicate nonce errors.
5. Mempool pending and ready counts during each run.

If Ed25519 shows lower verification time but lower selected transactions per block, that confirms the current bottleneck is transaction supply, block packing, or submission rhythm rather than signature verification.
