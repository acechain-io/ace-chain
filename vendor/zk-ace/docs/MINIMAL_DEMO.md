# ZK-ACE Minimal Runnable Demo

## 1. Demo Goal

Demonstrate an end-to-end service flow:

1. Client prepares proof request.
2. Service verifies proof.
3. Service records replay state.
4. Re-submission is rejected as replay.

This mirrors a real authorization endpoint lifecycle.

## 2. What Is Included

- Handler abstraction:
  - [API Module](../src/api.rs)
- Replay state reference:
  - [Replay Module](../src/replay.rs)

## 3. Run the Demo

```bash
cargo run --example http_handler --offline
```

Expected output pattern:

```text
status=200 accepted=true error=None
```

## 4. Run Full Verification Suite

```bash
cargo test --offline
```

Key replay-related checks:

- `handler_rejects_replay`
- `nonce_registry_rejects_duplicate_for_same_identity_and_nonce_commitment`
- `nullifier_set_rejects_duplicate_nullifier`

## 5. Demo Flow (Service-Side)

The handler (`handle_authorize`) executes:

1. Validate verifying key identity and mode compatibility.
2. Pre-check replay state (`ReplayGuard::check`).
3. Verify Groth16 proof.
4. Commit replay state (`ReplayGuard::record`).
5. Return accepted response.

If step 4 detects a race duplicate, request is rejected as replay.

## 6. Error Code to HTTP Status Mapping (Example)

The example maps:

- `ERR_BAD_REQUEST` / `ERR_PARSE_FIELD` / `ERR_MODE_KEY_MISMATCH` -> `400`
- `ERR_PROOF_INVALID` -> `422`
- `ERR_REPLAY_DUP_NONCE` / `ERR_REPLAY_DUP_NULLIFIER` -> `409`
- engine/internal/storage failures -> `500`

## 7. How to Adapt to Real HTTP Framework

In Axum/Actix/Rocket:

1. Deserialize JSON to `AuthorizeRequest` equivalent DTO.
2. Parse field encodings into `Fr`.
3. Call `AuthorizationHandler::handle_authorize`.
4. Map `ErrorCode` to HTTP status and JSON body.
5. Persist replay state in transactional storage backend.

## 8. Productionization Notes

- Replace in-memory replay stores with durable DB/contract-backed stores.
- Enforce idempotency token handling at API gateway/service layer.
- Keep replay check + replay insert atomic.
- Version and rotate verifying keys per replay mode.
