# ACE DeFi Ethereum Contracts

Phase A custody bridge contracts for ACE DeFi community development.

## Scope

This package contains the EVM-side contracts used by the ACE DeFi relayer:

- `BridgeDeposit.sol` accepts USDT and generic ERC20 deposits (Phase A ingress).
- Every deposit includes an ACE `intentId` and `aceRecipient`.
- Deposit IDs are nonce-based and domain-separated.
- Emergency withdrawals are owner-only, timelocked, nonce-based, and parameter-bound.
- `ProofVerifiedRelease.sol` is the Phase B egress path (default). A release needs an ACE
  finality certificate over `(aceChainId, destinationDomain, epoch, height,
  blockHash, stateRoot, withdrawalsRoot)` plus a Merkle inclusion proof of the
  withdrawal leaf, with a per-withdrawal replay map. Validators register a
  **secp256k1 attesting key** per validator; `ecrecover` verifies it cheaply.
- `ProofVerifiedReleaseEd25519.sol` is the same statement shape with **ACE
  consensus Ed25519** public keys (32 bytes) instead of secp attesting
  addresses. Verification uses the vendored `Ed25519.sol` library (~2–3M gas per
  signature). Set `ACE_DEFI_PHASE_B_SIG=ed25519` on the relayer to target this
  contract. ML-DSA/PQC still needs a SNARK wrapper and is out of scope.

### What the Phase B certificate looks like

The certificate mirrors the finality certificates ACE already materializes for
BitVM exits (`ace_runtime::types::finality`), so the destination chain checks
the same statement shape ACE's own consumers check:

- validators are named by their **ACE validator id** and carry their **ACE
  stake**; the quorum is stake-weighted, matching ACE's `signed * 3 > total * 2`
  rule at the default 6667 bps rather than counting signatures;
- each attestation signs a domain-separated message that **names its voter**,
  as `btc_hard_finality_signing_message` does, so a signature cannot be
  re-attributed to another validator;
- `withdrawalsRoot` is ACE consensus state (`ace_defi::phase_b_accumulator`),
  not an operator-chosen value, and `destinationDomain` keeps one chain's
  inclusion proof from verifying against another's contract;
- the committee `epoch` is inside the signed statement, and rotation is
  timelocked (`scheduleValidatorSetUpdate` → `applyValidatorSetUpdate`), so
  attestations from a retired committee stop verifying once the epoch advances.

This is a development bridge surface, not the final trustless zk/light-client
egress design. Two signature paths exist:

- **secp256k1 (default):** `ProofVerifiedRelease` — each validator registers a
  separate attesting key verified with `ecrecover` (~3k gas). Cheap on mainnet.
- **Ed25519:** `ProofVerifiedReleaseEd25519` — validators register their ACE
  consensus Ed25519 public key; closes the attesting-key gap for Ed25519
  validators but costs ~2–3M gas per signature in pure Solidity.
- **ML-DSA / PQC:** still external; needs a SNARK wrapper for EVM verification.

Neither path is an ACE light client — a >1/3-stake committee compromise still
forges a release.

## Cross-language parity

`ProofVerifiedRelease` / `ProofVerifiedReleaseEd25519` and the Rust builders in
`ace_defi::phase_b_egress` / `ace_defi_relayer::phase_b` (secp) and
`ace_defi::phase_b_ed25519` / `ace_defi_relayer::phase_b_ed25519` must encode
the same bytes. The Solidity suites read generated fixtures checked by Rust:

```bash
# secp256k1 path
cargo test -p ace-defi-relayer --test phase_b_solidity_parity
npx hardhat test test/ProofVerifiedRelease.test.js

# Ed25519 path
cargo test -p ace-defi-relayer --test phase_b_ed25519_solidity_parity
npx hardhat test test/ProofVerifiedReleaseEd25519.test.js

# Regenerate after an intentional encoding change
ACE_WRITE_PHASE_B_FIXTURE=1 cargo test -p ace-defi-relayer --test phase_b_solidity_parity
ACE_WRITE_PHASE_B_ED25519_FIXTURE=1 cargo test -p ace-defi-relayer --test phase_b_ed25519_solidity_parity
```

A change on one side that is not mirrored on the other fails a test rather than
producing withdrawals that cannot be released.

## Commands

```bash
npm install
npm run compile
npm test
```

## Deploy

Set `USDT_ADDRESS` to the token address for the target network:

```bash
USDT_ADDRESS=0x... npx hardhat run scripts/deploy.js --network sepolia
```

The deployer becomes the initial owner/governance address.

`ProofVerifiedRelease` is constructed with `(aceChainId, destination, governor,
rotationDelay, epoch, validators, quorumThresholdBps)`, where `destination` is
the ACE chain name (`ethereum`, `bsc`) that fixes `destinationDomain`, and each
validator is `(aceId, attestor, stake)` for secp or `(aceId, ed25519Pubkey,
stake)` for `ProofVerifiedReleaseEd25519`. `rotationDelay` is the committee
rotation timelock in seconds and cannot be changed after deployment.

Relayer env for Ed25519: `ACE_DEFI_PHASE_B_SIG=ed25519`,
`ACE_DEFI_PHASE_B_ED25519_VALIDATORS=aceId:pubkey:stake,...`.

## Notes

- OpenZeppelin Contracts v5 is used.
- `node_modules/`, `artifacts/`, and `cache/` are generated locally and are not intended for public sync.
- Production deployment requires separate audit, governance, monitoring, and relayer key-management work.

## AceEvmVault (Ethereum L2 portal)

`AceEvmVault` is the Ethereum counterpart of `AceTronVault`: a non-custodial
Phase B L2 portal with hatch / pool / unbond / proof-verified release / escape.

| Item | Value |
| --- | --- |
| Statement domain | `ACE-ETH-L2-COMMIT-V1` |
| Destination name | `ethereum` |
| Native deposit | `depositEth` (`token = address(0)`) |
| ERC-20 deposit | `depositErc20` |
| Unilateral paths | `reclaim` (pre-pool), `unbond` (pooled, never minted), `releaseFromLastCommit` (escape) |

```bash
cd ace-defi-contracts/ethereum
npx hardhat test test/AceEvmVault.test.js
```

One vault per destination for the lifetime of an ACE chain state: the withdrawal key and the certified root
bind the destination name, not the vault address, and the paid set lives in each vault, so a second vault for
the same destination would pay withdrawals the first one already paid. Replace a vault only after a chain reset.

ACE RPC exposes `depositsRoot` for destination `ethereum` the same way as `tron`.
BSC Phase B egress remains on V2 (`ProofVerifiedRelease`) without a deposits tree.

## Sepolia smoke (AceEvmVault)

```bash
cd ace-defi-contracts/ethereum
export PRIVATE_KEY=0x...          # funded Sepolia key
export SEPOLIA_RPC_URL=https://ethereum-sepolia-rpc.publicnode.com
npx hardhat run scripts/sepolia-ace-evm-vault-smoke.js --network sepolia
```

Deploys `AceEvmVault`, then `depositEth` (0.01 ETH) + `pool`. Full mint/commit/release
still needs a live ACE node emitting Ethereum `depositsRoot` certificates.

## Relayer closed loop (`ACE_DEFI_ETH_L2_VAULT`)

With `ACE_DEFI_ETH_L2_VAULT=1` (default), `ace-defi-relayer` drives AceEvmVault the
same way it drives AceTronVault:

1. `Deposit` → `pool` → ACE `ace_submitDeposit` only after `Pooled`
2. `commit` + `markMinted` against ACE Phase B deposits proofs
3. Phase B `release` / `releaseFromLastCommit` for withdrawals (native ETH or ERC-20)

Set `ACE_DEFI_ETH_L2_VAULT=0` to keep legacy BridgeDeposit + ProofVerifiedRelease.
