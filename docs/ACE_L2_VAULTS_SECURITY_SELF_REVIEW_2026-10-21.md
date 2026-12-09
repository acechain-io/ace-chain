# ACE L2 vaults (Solana, Aptos): security self-review

**This is not an audit.** It is the author's own review and threat model of the Solana and Aptos vaults and the ACE
consensus code that feeds them, written so an independent auditor has a map and a list of known gaps. Nothing here
has been reviewed by anyone else, and none of it should back a TVL cap.

Scope: `ace-defi-contracts/solana` (Anchor program), `ace-defi-contracts/aptos` (Move module), the 32-byte-word
destination code in `ace-defi` (`phase_b_accumulator.rs`, `phase_b_egress.rs`, `destination.rs`), and the relayer
adapters (`ace-defi-relayer/src/{solana,aptos}_*.rs`).

## 1. Trust model

- A vault releases funds on one condition: a Merkle proof against a withdrawals root that a stake-weighted quorum
  of the ACE committee attested (Ed25519, verified on chain). Compromising more than the quorum threshold of
  committee keys lets the attacker drain the vault. Nothing else (no owner key, no relayer key) can move user funds.
- The relayer is untrusted for safety: it only submits data the vault verifies. It is trusted for liveness.
- The governor can enable tokens, rotate the committee behind a timelock, and hand over the role. It cannot move
  funds. A malicious governor can still enable a hostile token or rotate to a hostile committee after the timelock,
  so the governor and the timelock are part of the trust base. The committee rotation delay is a safety parameter.
- Delays (hatch, unbond, escape) are fixed at initialization on both vaults.

## 2. Properties the tests establish

| Property | Evidence |
| --- | --- |
| ACE's deposit id, leaves, sparse-tree roots and proofs, and header digest are the ones the vaults verify | Solana: real program on `solana-test-validator` accepts ACE's own `record_deposit` / `index_withdrawal_record` outputs (`ace-defi-relayer/tests/solana_vault_e2e.rs`). Aptos: real module on a local Aptos node (`aptos_vault_e2e.rs`), plus Move unit tests against vectors ACE produced (`ace-defi/tests/aptos_vectors.rs`) |
| A quorum is strictly more than the threshold; duplicates, outsiders, wrong statements and short quorums are rejected | both vaults' unit and end-to-end tests (2 of 3 equal stakes is refused) |
| A withdrawal cannot be released twice, with a tampered amount, or before the first commit | both vaults' tests |
| An unminted, pooled deposit can be unbonded only against an attested root that excludes it; a minted one cannot | both vaults' tests |
| A frozen vault takes no deposits or commits and still releases from the last root | both vaults' tests |
| Existing EVM/Tron Phase B output is unchanged | `ace-defi/tests/phase_b_golden.rs`, baseline generated from `HEAD` in a separate worktree |
| Adding the Aptos variants does not change node startup state | `bridge_tests` still expects the same registered count, because `register_all_natives` skips Aptos |

## 3. Known gaps and risks

**Consensus side**
1. Before `REGISTER_DESTINATION` runs for a chain, an SPL or Aptos withdrawal is accepted by ACE and burned but gets
   no Phase B leaf. Do not register a mapping with withdrawals enabled until the profile is registered, or disable
   `withdraw_enabled` on it. (A guard that refuses such withdrawals outright was not added.)
2. `record_word32_withdrawal` returns an error for a destination that is not 32 bytes. Whether the enclosing
   transaction then reverts the burn was not tested at node level; only `ace-defi` was.
3. Registration is a single founder signature (the existing bridge-admin authority). Activation decides the whole
   chain's rules and should be a reviewed, multi-person step.
4. The validators' signing code for these destinations is shared with the existing families and was exercised
   in `ace-defi`; no multi-validator node run was done.
5. Adding another 32-byte-word chain means: a row in `WORD32_L2_VAULTS`, `ExternalChain` / `ExternalAsset` variants,
   and a `register_all_natives` skip if its native coin is not bridged. Forgetting the last one writes new state on
   every node's next start.

**Solana program**
6. No Move-Prover-style formal specification; no fuzzing. Account validation relies on Anchor constraints.
7. Only the classic Token program is supported (no Token-2022 extensions, so no transfer fees or hooks).
8. Not covered on chain: `reclaim` success, escape/freeze, committee rotation instructions, non-governor token enable.
9. A token with a freeze authority (USDC has one) lets its issuer freeze the vault's token account or a recipient's
   account: a frozen recipient makes that `release` fail while ACE has already burned. Unavoidable at the vault level;
   an ops runbook is needed.

**Aptos module**
10. Events use legacy event handles so the REST API can read them. They are deprecated in the framework; moving to
    module events would require reading them from the indexer instead.
11. Locks and released markers are tables that never shrink. Storage grows with usage.
12. A fungible asset with dispatchable hooks (Circle USDC has a deny list) can make `release` abort for a denied
    recipient, leaving the withdrawal burned on ACE and unpaid. Same remedy class as item 9.
13. The module is written against the `mainnet` framework branch; it has not been published to any public network.
14. Gas: the end-to-end test runs the 160-sibling `mark_minted` and the 20-sibling `release` on a local node; real-network
    gas prices and per-transaction limits were not measured.

**Relayer**
15. One key pays for pool, commit, mark_minted and release. Sequence-number or nonce contention between concurrent
    tasks is not handled beyond retrying on the next tick.
16. The Aptos adapter was verified against a node of one CLI version (9.5.1); the Homebrew 9.6.0 build crashes on
    startup on macOS 15 (a rocksdb fault), so the end-to-end script takes `APTOS_BIN`.
17. Public RPC providers can lie or lag; there is no multi-provider quorum.

**Front end**
18. No wallet was driven for real. The Phantom and Petra call shapes follow their documentation.

## 4. Where an auditor should start

1. `ace-defi/src/phase_b_accumulator.rs`: the word32 branches and how they share storage slots with the built-in
   families (`write_deposit_meta_words`, `l2_deposit_domains`, `resolve_l2_deposit_domain`).
2. `require_quorum` (Solana: instruction-sysvar introspection of the native Ed25519 program; Aptos:
   `signature_verify_strict` per attestation) and the strict `>` threshold arithmetic.
3. Deposit proof path bits (`bit i = bit i % 8 of byte 19 - i / 8 of the deposit id`) against ACE's
   `deposit_smt_index`.
4. `unbond` and `mark_minted` interplay: minted deposits must never be refundable.
5. The timelocked committee rotation and what a stale epoch can still do.
