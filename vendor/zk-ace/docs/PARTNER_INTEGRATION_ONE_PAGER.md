# ZK-ACE Partner Integration One-Pager

## 1. What It Is

ZK-ACE is a zero-knowledge authorization layer that proves a user controls a root identity secret without exposing signing keys or seed material.

In one proof, it binds:

- identity commitment (`id_com`)
- transaction intent (`tx_hash`)
- domain separation (`domain`)
- replay prevention commitment (`rp_com`)

## 2. Why Partners Should Care

### Security Value

- No raw root secret disclosure to verifier services.
- Strong transaction/domain binding inside proof constraints.
- Replay protection model selectable per product:
  - `NonceRegistry` (account-style)
  - `NullifierSet` (privacy-style)

### Product Value

- Works as an authorization middleware for wallets, custodians, and account abstraction stacks.
- Compatible with service-based verification and chain-integrated verification paths.

### Compliance/Operations Value

- Deterministic verification path.
- Explicit machine-readable error codes.
- Traceable acceptance/rejection decisions.

## 3. Integration Fit (Where It Plugs In)

- Wallet backend authorization service
- Custodial transaction policy engine
- Relayer/bundler pre-check stage
- App-layer authorization gateway before signing/execution

## 4. 30-Minute Evaluation Path

### Minute 0-10: Understand the Contract

Read:

- [Protocol Spec](PROTOCOL.md)
- [Threat Model](THREAT_MODEL.md)

Focus on:

- public input order
- replay mode semantics
- service-side error codes and state machine

### Minute 10-20: Run the Minimal Demo

Run:

```bash
cargo run --example http_handler --offline
```

Then run tests including handler and replay behavior:

```bash
cargo test --offline
```

### Minute 20-30: Map to Your Stack

Confirm:

- where your system can persist replay state atomically
- where `tx_hash` canonicalization must be standardized
- which replay mode fits your product threat model

## 5. Integration Requirements from Partner Side

- Ability to persist replay state durably (database/contract storage).
- Deterministic transaction-hash canonicalization.
- Mode-specific verifying key lifecycle management.
- Operational logging for accepted/rejected authorizations.

## 6. Current Maturity Snapshot

- Core proving/verifying flow implemented.
- Replay reference implementation available (in-memory trait-backed).
- API handler abstraction available.
- Documentation for protocol, threat model, reproducibility available.
- Ready for pilot integration; formal audit is the next trust milestone.

## 7. Recommended Pilot Scope

- One workflow (single asset/network/domain).
- One replay mode.
- Service-side verification only.
- Clear success metrics:
  - verification latency
  - replay rejection correctness
  - integration effort (engineering-days)

## 8. Contact Expectations for Pilot

For a productive pilot, partner provides:

- one technical owner
- one product owner
- test environment with durable state storage

ZK-ACE side provides:

- integration support
- reference handler mapping
- protocol conformance checklist
