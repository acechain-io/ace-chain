# ace-vc

W3C VC 2.0–aligned verifiable credentials for ACE embedded wallets.

## Why

EUDI / eIDAS 2.0 wallets need selective disclosure credentials. ACE already binds
shielded notes to identity (`REV`) rather than spend keys. This crate issues
EUDI-oriented PIDs to `did:ace:v1:<ed25519-pubkey>`, lets holders present a
subset of claims, and builds a **shielded policy gate** that never puts the raw
VC (or KYC attributes) on chain.

## Features

- Issue / verify Data Integrity proofs (`eddsa-jcs-2022-ace-vc-v2`; the signature covers the proof options, including `created` and `proofPurpose`)
- Salted claim commitments + selective disclosure presentations
- Holder-bound presentations with challenge/domain replay protection
- Shielded asset gate: policy pseudonym + attribute commitment (for unshield)
- `TrustedIssuerRegistry` trait + static allowlist helpers
- `gate_to_private_note_public_fields` — bind a verified gate into private-note
  public statement fields (`policy_pseudonym`, `attribute_gate`, `policy_epoch`,
  `operation_class`, `trusted_issuer_root`)
- In-memory / JSON credential wallet helpers

## Safety model for shielded assets

Do **not** attach a VC/DID to shield/transfer/unshield transactions.

Instead:

1. Holder presents selected claims off-chain / in-ZK to a verifier.
2. Verifier accepts a `ShieldedCredentialGate` (policy pseudonym + attribute gate).
3. Map the gate to private-note public fields via `gate_to_private_note_public_fields`.
4. Consensus enforces:
   - statement binding: `policy_commitment(rev, epoch) == policy_pseudonym` for spent notes
   - on-chain asset gate: non-zero gate + allowed template + trusted issuer set root
   - production trust anchors via `OP_VC_TRUSTED_ISSUER` (`0x61`) — never raw VC/PII

Enable Poseidon policy commitments with `--features shielded`.

## On-chain trust anchors

Founders register Ed25519 issuer pubkeys with `OP_VC_TRUSTED_ISSUER`. RPC exposes
`ace_isTrustedIssuer`, `ace_getTrustedIssuerSetRoot`, `ace_registerTrustedIssuer`,
and `ace_revokeTrustedIssuer`. Wallets should prefer the on-chain list and only
fall back to a labeled demo allowlist when RPC is unavailable.

## Tests

```bash
cargo test -p ace-vc
```

## Security notes

- **Trusted issuers:** use `verify_credential_trusted` / `TrustedIssuerRegistry`
  before any policy decision.
- **Gates are not proofs by themselves:** always use `gate_from_verified_presentation`
  so the VP is checked first. On-chain spends bind the attribute gate through the
  private-note public statement (circuit id version `0x05`).
- **Poseidon policy:** enable `--features shielded` for Poseidon `policy_commitment`
  parity with `ace-private-note`. Default builds use a SHA-256 stand-in for unit tests only.
- **Storage:** portal demo uses `sessionStorage` and clears on new holder sessions.
  Production must encrypt at rest and use ACE-GF REV (never derive REV from the VC signing key).
