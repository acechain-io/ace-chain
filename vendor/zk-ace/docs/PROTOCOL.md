# ZK-ACE Protocol Specification (v0.1)

## 1. Scope

This document specifies the current `zk-ace` proving and verification protocol implemented in code.

## 2. Input and Data Model

- `REV`: 32-byte root entropy input, reduced into `Fr` (`BN254`) as the prover's private identity secret.
- `salt`: private field element.
- `Ctx = (AlgID, Domain, Index)`: private derivation context.
- `nonce`: private replay-prevention nonce.
- `tx_hash`: public transaction hash.

Public inputs are ordered exactly as:

1. `id_com`
2. `tx_hash`
3. `domain`
4. `target`
5. `rp_com`

Verifier and circuit MUST use this exact order.

## 3. Required Equations

- C1: `id_com = H(REV, salt, domain)`
- C2:
  - `derived = H(REV, AlgID, Ctx.Domain, Index)`
  - `target = H(derived)`
- C3: `auth = H(REV, AlgID, Ctx.Domain, Index, tx_hash, domain, nonce)`
- C4 replay branch:
  - `NonceRegistry`: `rp_com = H(id_com, nonce)`
  - `NullifierSet`: `rp_com = H(auth, domain)`
- C5: `Ctx.Domain == domain`

`H` is Poseidon over BN254 scalar field with the parameters defined in `src/poseidon_params.rs`.

## 4. REV Input Normative Requirements

- Only 32-byte REV is accepted.
- Any other entropy length MUST fail with `InvalidRevLength`.

## 5. System-Side Replay Requirements

The proof only enforces cryptographic relations. Anti-replay requires external state checks:

- `NonceRegistry` mode:
  - Maintain per-`id_com` monotonic or uniqueness policy for nonce.
  - Reject reused `(id_com, nonce)` commitments (`rp_com`) according to your policy.
  - Strongly recommended: bind nonce policy to chain height / account sequence to avoid race ambiguity.
- `NullifierSet` mode:
  - Maintain global set of consumed nullifiers (`rp_com`).
  - Reject any already-seen nullifier.
  - Ensure identical `tx_hash` canonicalization across all verifiers, otherwise nullifier divergence can occur.

## 6. Parameter / Key Compatibility

- `ReplayMode` is circuit-compiled behavior. Setup keys are mode-specific.
- Verifier key generated for one mode MUST NOT be reused for the other mode.

## 7. Service API Specification

This section defines a minimal server-side verification API contract.

### 7.1 Endpoint

- `POST /v1/zkace/authorize`

### 7.2 Request Fields

- `replay_mode`: enum string
  - `nonce_registry`
  - `nullifier_set`
- `proof`: Groth16 proof bytes for BN254 (encoding must be fixed by the implementation).
- `public_inputs` object:
  - `id_com`: field element encoding
  - `tx_hash`: field element encoding
  - `domain`: field element encoding
  - `target`: field element encoding
  - `rp_com`: field element encoding
- `verifying_key_id`: key identifier for selecting processed VK (mode-scoped).
- `request_id`: client idempotency token (opaque string, recommended).

### 7.3 Request Validation Rules

- Reject if any required field is missing.
- Reject if field encoding cannot be parsed into BN254 `Fr`.
- Reject if `replay_mode` does not match the `verifying_key_id` configuration.
- Reject if `public_inputs` ordering differs from canonical order in section 2.

### 7.4 Verification Procedure

Server MUST execute in this order:

1. Parse and validate request.
2. Perform replay pre-check using `replay_mode` and `public_inputs`.
3. Verify Groth16 proof with processed VK.
4. Atomically commit replay state.
5. Return success only after commit succeeds.

If step 4 fails due to race (duplicate insertion), return replay error.

### 7.5 Response Shape

- Success:
  - `accepted: true`
  - `decision`: `accepted`
  - `replay_mode`: echo
  - `request_id`: echo if provided
- Failure:
  - `accepted: false`
  - `decision`: `rejected`
  - `error_code`: from section 9
  - `message`: non-sensitive operational detail
  - `request_id`: echo if provided

## 8. On-Chain Interface Requirements

For chain-integrated verifiers or precompiles:

- Public input order MUST be `[id_com, tx_hash, domain, target, rp_com]`.
- Verifier key selection MUST be bound to replay mode at deployment or callsite.
- Replay state write (nonce/nullifier) MUST happen in the same state transition as acceptance.
- State update MUST revert on proof invalidity or replay conflict.

Recommended event fields:

- `mode`
- `id_com` (for `nonce_registry`)
- `rp_com`
- `tx_hash`
- `result` (`accepted` / `rejected`)

## 9. Error Codes

Implementations should expose stable machine-readable codes:

- `ERR_BAD_REQUEST`: missing/invalid field shape.
- `ERR_PARSE_FIELD`: field element parse/encoding failure.
- `ERR_MODE_KEY_MISMATCH`: replay mode and key config mismatch.
- `ERR_PROOF_INVALID`: Groth16 verification returned false.
- `ERR_PROOF_ENGINE`: proof engine/runtime failure.
- `ERR_REPLAY_DUP_NONCE`: duplicate nonce commitment in nonce registry mode.
- `ERR_REPLAY_DUP_NULLIFIER`: duplicate nullifier in nullifier mode.
- `ERR_STATE_COMMIT`: storage commit failure not caused by duplicate logic.
- `ERR_INTERNAL`: unexpected internal failure.

## 10. Replay State Machines

### 10.1 NonceRegistry Mode

States:

- `S0`: unseen `(id_com, rp_com)`
- `S1`: seen `(id_com, rp_com)`

Transitions:

1. Input arrives with `(id_com, rp_com)`.
2. If in `S1` -> reject `ERR_REPLAY_DUP_NONCE`.
3. If proof invalid -> reject `ERR_PROOF_INVALID`, remain `S0`.
4. If proof valid -> insert `(id_com, rp_com)` and move to `S1`.

### 10.2 NullifierSet Mode

States:

- `S0`: unseen `rp_com`
- `S1`: seen `rp_com`

Transitions:

1. Input arrives with `rp_com`.
2. If in `S1` -> reject `ERR_REPLAY_DUP_NULLIFIER`.
3. If proof invalid -> reject `ERR_PROOF_INVALID`, remain `S0`.
4. If proof valid -> insert `rp_com` and move to `S1`.

## 11. Concurrency and Idempotency Rules

- Replay check and replay insert must be atomic at storage level.
- If the same request is retried concurrently, only one may succeed.
- Idempotency tokens (`request_id`) should map repeated identical requests to a single final outcome.
- Never return `accepted` before replay state is durably committed.
