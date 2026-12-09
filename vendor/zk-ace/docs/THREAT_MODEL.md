# ZK-ACE Threat Model (v0.1)

## 1. Assets

- Confidentiality of `REV`, `salt`, `nonce`, and derivation context internals.
- Soundness of authorization proof acceptance.
- Replay resistance under selected replay mode.

## 2. Trust Boundaries

- Trusted: local prover runtime, proving key origin process, verifier runtime integrity.
- Untrusted: transport, relayers, chain mempool ordering, user-provided `tx_hash` if not canonicalized.

## 3. Security Goals

- Proof soundness: attacker cannot produce valid proof without a consistent witness.
- Domain separation: `Ctx.Domain` must match public `domain`.
- Target binding: proof binds to deterministic derived material from `REV` and context.
- Replay resistance: enforced jointly by proof + system state checks.

## 4. Out-of-Scope

- Side-channel resistance in host runtime.
- Compromise of proving key generation ceremony.
- Wallet malware that steals mnemonic before proving.
- Consensus-level chain reorg handling beyond verifier policy.

## 5. Adversary Capabilities

- Full network adversary (replay, reorder, delay, injection).
- Can submit arbitrary public inputs and malformed proofs.
- Can attempt same proof on multiple verifiers/chains if domain and policy are weak.

## 6. Key Risks and Mitigations

- Risk: replay if system does not store nonce/nullifier state.
  - Mitigation: mandatory registry (`NonceRegistry`) or nullifier set (`NullifierSet`).
- Risk: inconsistent `tx_hash` canonicalization across components.
  - Mitigation: single canonical encoding spec and conformance tests.
- Risk: low-entropy or malformed REV ingestion.
  - Mitigation: enforce 32-byte REV only; reject other lengths.
- Risk: verifier/prover using mismatched replay mode keys.
  - Mitigation: tag key artifacts with mode; enforce mode-specific key loading.
- Risk: local path dependency drifts external behavior.
  - Mitigation: reproducible dependency lock and CI environment pinning.

## 7. Operational Security Requirements

- Keep proving key integrity-protected (hash/signature verified at load time).
- Persist replay state durably before acknowledging acceptance.
- Use idempotent verifier APIs to prevent duplicate acceptance under retries.
- Add monitoring for replay rejection counts and invalid proof rate.
