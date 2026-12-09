# ACE BitVM2 + ZK-ACE reimbursement protocol

Status: developer preview; isolated from every production/FROST vault.

## Security objective

An operator pays a finalized ACE Bitcoin withdrawal from the operator's own
Bitcoin liquidity. The operator may recover the corresponding amount from a
dedicated BitVM2 vault only after committing to a ZK-ACE proof that binds:

- one contiguous ACE state transition;
- the runtime finality-certificate hash and a graph-pinned >2/3 post-Hard
  validator attestation certificate;
- the immutable withdrawal record;
- the exact recipient script and user-authorized payout range;
- the confirmed operator payout transaction and Bitcoin block;
- the ACE block transaction/data-availability commitment.

The SP1 guest implementation lives in the isolated `ace-bitvm-zk` workspace;
its dependency-minimal statement is in `ace-bitvm-proof`. It verifies the full
user credential, ACE transaction Merkle path, graph-pinned validator quorum,
Bitcoin payout txid/vout/script/value and Merkle path, and every accumulator
action needed to explain the block-level pre/post roots. `ace-bitvm-exit`
remains the Bitcoin transaction-graph and claim host layer.

Validators sign `ACE-BITVM-HARD-FINALITY-V1` only after locally verifying the
runtime finality certificate and moving the block from Soft to Hard. These
attestations are gossiped, stake-aggregated, persisted in a dedicated RocksDB
column family, and exposed through `ace_getBtcHardFinalityCertificate`. The
relayer accepts this complete certificate, not caller-supplied hash values.

An invalid assertion must have a committed `disprove`/`disprove_chain` path that any
challenger can activate. A local process is never allowed to submit a boolean
"proof valid" result to the protocol state machine.

## Components and trust boundary

```text
ACE hard-finalized block + parent
               |
               v
PegOutPublicInputs <---- confirmed operator payout block
               |
               v
ZK-ACE Groth16 proof + fixed verifying key
               |
               v
pinned BitVM2 compiler ----> GraphManifest + GraphArtifact
               |                         |
               |                         +-- ACE independently checks bytes,
               |                             tx hashes and internal outpoints
               v
Bitcoin kickoff / challenge / assert / disprove / reimbursement graph
```

The pre-v3 smoke witness used 641,107 SP1 guest cycles and program key
`0x00d4e5299fb60cc64f6c9573bf69d587b4b862f375036d953d9b910892143b5f`.
The v3 witness used 1,003,388 cycles and program key
`0x00539eb44fa307b8ca6b62d814fc61ffc863b4efecb070d7d23c2fd5110d5aa9`.
Independent SDK processes verified the v3 Core and Groth16 proofs from disk.
The SP1 Groth16 wrapper uses five public scalars. The pinned Bitcoin compiler
expects one and rejects the wrapper verifying key (six IC points supplied,
two expected). Its default ConnectorC key also rejected the valid proof.
An offline pairing check passed with four public inputs fixed to their fixture
values and the statement left variable. A release needs a versioned key and
graph whose actual assertion scripts enforce those public input values and
verify the intended statement.

The upstream compiler version is pinned in
`ace-bitvm-exit/bitvm2-toolchain.lock`. Upstream code is not linked into ACE
consensus. A compiler upgrade creates a new `ProofProgram`, graph ID and vault
version and must repeat setup and audit.

## Canonical public statement

`PegOutPublicInputs::commitment()` is the only accepted statement identifier.
It uses a domain-separated canonical bincode encoding and includes:

1. protocol and ACE chain identifiers;
2. ACE height, block hash, parent/post-state roots;
3. finality-certificate and validator-set commitments;
4. withdrawal ID and immutable record commitment;
5. recipient script hash and gross amount;
6. payout txid/vout/value and confirmed Bitcoin block identity;
7. ACE transaction Merkle root as the data commitment.

The validator-set commitment is not operator-selected: it must equal the
commitment frozen into `GraphManifest`, and therefore the isolated vault
version. Validator rotation requires a new setup, graph and vault version.

The ZK circuit proves that the withdrawal transition exists between the
committed roots, follows the canonical oBTC liability rules, is hard-finalized
under the graph-committed validator set, and that the Bitcoin payout is in the
committed header. Merely proving storage membership is insufficient.

## Where Bitcoin confirmation depth actually comes from

Read this before describing the exit path to anyone.

The guest proves, from bytes, that the payout transaction is committed by
`operator_payout_block_hash`: it parses the transaction, recomputes the
non-witness txid, and walks the Merkle branch to the root embedded in the
80-byte header. That part is unconditional.

The guest does **not** prove that this header sits on Bitcoin's
most-work chain, and it does not verify any proof of work. That fact enters the
statement as `BitcoinPayoutFinalityWitness`: a set of ACE validators, pinned by
the graph's `ace_validator_set_commitment`, signing
`ACE-BITVM-BTC-PAYOUT-FINALITY-V2` over `(payout block, observed tip)`. The
guest checks those signatures, checks that they carry more than 2/3 of pinned
stake, and derives `MIN_PAYOUT_CONFIRMATIONS` by subtracting the two attested
heights. `observed_tip_hash` and `observed_tip_height` are attested values, not
proven ones; no chainwork, difficulty or parent linkage is checked inside the
circuit.

The consequence is explicit: **for the Bitcoin-side facts of an operator
reimbursement, the trust root is the pinned ACE validator set, not Bitcoin
proof of work.** A colluding set holding more than 2/3 of pinned stake can
attest a payout depth that Bitcoin never produced. Header-chain adjudication is
delegated entirely to the upstream BitVM2 graph's `disprove_chain` path; ACE
contributes no header-chain verifier of its own, and the malicious
header-chain challenge regtest that would exercise that path has not been run.

Until an in-circuit Bitcoin header-chain verifier exists and that regtest is
recorded, do not describe this path as inheriting Bitcoin security, and do not
describe the confirmation depth as proven.

## Operator closed loop (what is actually wired today)

The pieces below exist in the tree and are covered by unit tests. None of them
lift the release gates at the end of this document.

### 1. Bitcoin payout observation

An operator that wants its node to attest Bitcoin payout burial configures a
local observer in the node config:

```json
"btc_payout_observer": {
  "rpc_url": "http://127.0.0.1:38332",
  "rpc_user": "ace",
  "rpc_password": "...",
  "bitcoin_network": 3,
  "candidates_path": "/var/lib/ace/btc-payout-candidates.json",
  "poll_interval_secs": 60
}
```

`candidates_path` holds `[{ "payout_block_hash": "<display hex>",
"payout_block_height": N }]` and is re-read every poll, so payouts can be added
without a restart. A missing or malformed file degrades to attesting nothing.

The observer refuses to attest unless its *own* `bitcoind` reports the candidate
as the canonical block at the claimed height, and it signs the block at
`payout_height + MIN_BTC_PAYOUT_CONFIRMATIONS - 1` on its own best chain rather
than its current tip. Pinning that anchor height is what makes independent
observers produce aggregatable signatures over an identical message.

Nodes with no `btc_payout_observer` never sign a payout attestation. They also
stay out of the aggregation path entirely, because the Bitcoin network byte
bound into the message is only meaningful alongside a configured observer.

### 2. Aggregation, persistence and RPC

Attestations are gossiped on the finality topic, stake-aggregated to more than
2/3 of the *current* validator set, persisted in a dedicated RocksDB column
family, and served over JSON-RPC:

| Method | Argument | Returns |
|--------|----------|---------|
| `ace_getBtcHardFinalityCertificate` | ACE height | `BtcHardFinalityCertificate` |
| `ace_getBtcPayoutFinalityCertificate` | payout block hash, display hex | `BtcPayoutFinalityCertificate` |

Phase B proof-verified egress uses the same gossip/aggregate/persist pattern for
destination-chain header statements. Validators configure `phase_b_attestor` with
a secp256k1 attesting key or an Ed25519 consensus key (`scheme`: `secp256k1` or
`ed25519`) and committee snapshot; after Hard finality they sign
`phase_b_attestation_digest` and gossip the attestation. Nodes aggregate to
>2/3 stake and expose:

| Method | Arguments | Returns |
|--------|-----------|---------|
| `ace_getPhaseBFinalityCertificate` | destination chain name, optional height | `PhaseBFinalityCertificate` |

See `configs/bitvm-node-example.json` for a combined BitVM observer + Phase B
attestor node snippet.

Certificate acceptance re-verifies every signature, the chain id, the Bitcoin
network byte and the `MIN_BTC_PAYOUT_CONFIRMATIONS` depth rule the peg-out guest
enforces, so a certificate can never be persisted at a shallower depth than the
proof program requires. The in-memory store keeps a bounded number of payout
certificates; it is a relay cache, not an archive.

### 3. Claim assembly and replay protection

`ace-bitvm-claim` (in `ace-defi-relayer`) turns an ACE withdrawal plus both
certificates into a deterministic `ReimbursementClaim`, fetching the
certificates over ACE RPC when they are not supplied inline:

```console
# Operator: build a claim and record it in the local replay registry
ace-bitvm-claim build request.json manifest.json proof.bin registry.json claim.json \
  --developer-preview

# Watcher: recompute the claim from the same ACE data and compare ids
ace-bitvm-claim verify request.json manifest.json proof.bin claim.json
```

The request carries the full raw Bitcoin payout block, so an operator and an
unrelated watcher validate the same bytes instead of trusting an index server,
and both derive a byte-identical claim id.

Replay protection lives in `ClaimRegistry`: one ACE withdrawal and one Bitcoin
payout outpoint may each back at most one claim, regardless of which operator or
graph submits it. The registry persists as the ordered claim list and rebuilds
its uniqueness indexes on load, so a hand-edited registry that no longer
satisfies those invariants fails to load rather than loading without the guard.

The mode argument is mandatory. `--production` is refused while
`ace-bitvm-exit/bitvm2-toolchain.lock` records `production_allowed=false`, which
is true for every reviewed pin so far; the lock is compiled into the binary, so
editing the file at runtime does not lift the gate. Inspect it with
`cargo run -p ace-bitvm-exit -- toolchain-lock`.

A claim is local bookkeeping. It does not move Bitcoin: reimbursement still
requires the pinned graph, a real Groth16 proof, and the on-chain
challenge/disprove paths.

## Graph import gate

For every generated graph, retain both JSON files:

- `GraphManifest`: protocol parameters, setup/operator/verifier commitments,
  verifier program, ordered transaction metadata, and a commitment to the
  complete upstream JSON;
- `GraphArtifact`: canonical Bitcoin transaction bytes and the exact upstream
  compiler Git commit, plus the exact upstream JSON carrying MuSig2 nonces and
  partial signatures. Committing only unsigned transaction bytes is unsafe.

Import the upstream `PegOutGraph` JSON only after its `n_of_n_presigned` flag is
true, then independently validate the resulting artifact:

```console
cargo run -p ace-bitvm-exit -- upstream-graph-commitment upstream-peg-out.json
# Copy the result into manifest.upstream_graph_commitment, then import:
cargo run -p ace-bitvm-exit -- import-upstream-graph manifest.json upstream-peg-out.json artifact.json
cargo run -p ace-bitvm-exit -- validate-artifact manifest.json artifact.json
```

Validation rejects non-canonical transactions, modified bytes, forward graph
edges, undeclared internal spends, missing upstream challenge/disprove/take
paths, a compiler commit other than the pinned audited commit, zero setup
commitments and unsupported proof systems.

## Vault isolation

BitVM2 deposits must never enter the existing threshold-FROST descriptor.
Each graph family receives an immutable vault version and setup ID. Assets can
move from the federated vault only through an ordinary, fully accounted Bitcoin
withdrawal followed by a new deposit into the BitVM2 graph. No state migration
may relabel an existing UTXO.

The per-UTXO CSV hatch is a third
descriptor family (`reclaim_csv_delta > 0`). It must not share the FROST pool
or a BitVM2 graph. Timeout spends cannot mint; they are not a substitute for
BitVM2 operator reimbursement, and they do not give circulating pooled oBTC a
Bitcoin-script exit.

## Liveness and user promise

This protocol reduces theft assumptions; it does not guarantee service when
all operators disappear. A user obtains a peg-out when at least one operator
with sufficient liquidity accepts the request. The protocol must expose
operator quotes and permit replacement operators rather than assigning a
single exclusive operator.

## Known gaps

Stated bluntly, so nobody has to infer them from the code:

- `production_allowed=false` in `ace-bitvm-exit/bitvm2-toolchain.lock`. The
  pinned upstream compiler commit is a reviewed developer preview, not an
  audited production toolchain. Every claim path refuses production mode while
  this holds.
- **Validator rotation is not live resharing.** The graph freezes
  `ace_validator_set_commitment` at setup via `ValidatorSetEpoch`, and nodes
  may pin that snapshot with `btc_bitvm_validator_pin`. Any validator-set
  change invalidates the vault version: rotation is a **new setup, graph and
  vault version** announced through `SuccessorVaultAnnouncement`, not an
  in-place reshare or hand-off.
- Payout-finality certificates are verified against the node's *current*
  validator set when unpinned, while the proof statement is verified against the
  *graph-pinned* set. Pinning closes that gap for deployments with a live vault.
- Bitcoin confirmation depth for claims is carried as
  **`BitcoinDepthEvidence`**: a verified header span + chainwork from the
  payout block (optionally cross-checked against the ACE Bitcoin light
  client). Validator payout-finality certificates still attest inclusion;
  depth itself is not left as a bare attestation. Set
  `ACE_BITVM_REQUIRE_DEPTH=1` to require depth evidence even in
  developer-preview `claim-open`.
- The peg-out guest already carries an in-circuit header-chain witness; depth
  is derived inside the proof program from that span once evidence is supplied.
  Run `scripts/bitvm-disprove-harness.sh` for the local adversarial harness;
  extending it to bitcoind regtest is documented in that script's header.
- A local **`disprove_chain` adversarial harness** (`ace-bitvm-exit/tests/
  disprove_chain_harness.rs`) drives a forged-chain claim to `Disproved` through
  the imported graph. **Signet operation and external audit are still missing.**

The terms “trust-minimized exit” and M5 remain disabled until all of the
following have evidence attached to a release:

1. reproducible SP1 guest, Groth16 proof and verifying-key ceremony;
2. reproducible pinned BitVM2 graph generation and complete n-of-n pre-signing;
3. full malicious-operator and permissionless-challenger regtest runs;
4. formal review of every transaction path and timeout;
5. independent cryptography and Bitcoin Script audits;
6. signet operation across fee spikes, reorgs and unavailable operators.

Passing Rust unit tests alone cannot satisfy these release gates.

The current guest accepts credential-authorized ACE withdrawals. `zk_auth` and
raw-chain authorization are fail-closed until their proof verifiers are added
to the guest. Bitcoin confirmation depth is validator-attested at the
certificate layer and proof-backed once `BitcoinDepthEvidence` is supplied;
see the section above before making any external claim about it. Per-withdrawal
finality verification is correct but expensive;
production must benchmark it and may replace it with one recursively reusable
finality proof per ACE block without changing the public statement.
