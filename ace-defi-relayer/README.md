# ACE DeFi Relayer

Phase A relayer for ACE DeFi community development.

## Scope

The relayer connects the EVM-side custody bridge to ACE DeFi:

- Ingress scans Ethereum/BSC/Base bridge contracts with `eth_getLogs`.
- Tron L2 scans `AceTronVault` through Tron full-node HTTP (`/wallet/getblockbynum`, `/wallet/triggersmartcontract`). ACE mints only after `Pooled`; hatch `reclaim` and mint are mutually exclusive.
- Deposit events are decoded into canonical ACE `SignedDepositRecord` values (`ace-deposit-v4c` (with the ACE chain id) on Tron, binding sender, vault, chain id and nonce; `ace-deposit-v4a` for pre-L2 records).
- Signed deposits are submitted to ACE RPC through `ace_submitDeposit`.
- Egress queries ACE RPC for canonical `ace_defi::WithdrawalRecord` values, executes Ethereum/BSC/Base releases, and submits completion records bound to the released asset, recipient, amount and gateway address.
- Tron egress is Phase B only: the relayer builds `release` / `commit` / `markMinted` calldata; users can `release` themselves. After `escapeDelay` without `commit`, `releaseFromLastCommit` pays from the last root.
- Local checkpoints persist scan progress and processed deposit/withdrawal IDs across restarts.

ACE bridge deposits are accepted only from relayer public keys approved in ACE genesis under `ace_defi_approved_relayers`. The `RELAYER_PRIVATE_KEY` configured below must correspond to one of those public keys, or `ace_submitDeposit` will be rejected before mempool admission. Pending withdrawals are read from the node-side consensus-backed withdrawal index. The oracle module remains a development path and is intentionally not treated as production-ready in this milestone.

## Required Environment

```bash
ACE_RPC_URL=http://127.0.0.1:18545
ACE_CHAIN_ID=122766
RELAYER_PRIVATE_KEY=<32-byte-ed25519-private-key-hex>
ETH_RPC_URL=http://127.0.0.1:8545
ETH_BRIDGE_CONTRACT=0x...
BSC_RPC_URL=http://127.0.0.1:8546
BSC_BRIDGE_CONTRACT=0x...
BASE_RPC_URL=https://mainnet.base.org
BASE_BRIDGE_CONTRACT=0x...
TRON_RPC_URL=https://api.trongrid.io
TRON_BRIDGE_CONTRACT=T...   # AceTronVault, hex or T-address
TRON_CHAIN_ID=728126428     # Tron mainnet; Nile is 3448148188. Required with TRON_RPC_URL, no default.
ACE_DEFI_EGRESS_PRIVATE_KEY=<32-byte-evm-transaction-private-key-hex>
ACE_DEFI_EGRESS_RELEASE_PRIVATE_KEYS=<comma-separated-evm-release-signer-private-key-hex-list>
```

`ACE_CHAIN_ID` is the trusted destination-network domain for deposit and withdrawal-completion signatures. The relayer also reads
`eth_chainId` from `ACE_RPC_URL` and refuses to sign when the RPC reports a different network.

`TRON_CHAIN_ID` is the vault chain's `block.chainid`, which AceTronVault binds into every deposit id. Tron L2 ingress refuses to
start when it is missing or not a decimal number.

`ACE_DEFI_EGRESS_PRIVATE_KEY` signs the destination-chain transaction that calls the gateway. `ACE_DEFI_EGRESS_RELEASE_PRIVATE_KEYS` signs the gateway release authorization payload. The release signer public addresses must be configured on `OmniGatewayDeposit`, and the number of keys provided here must satisfy the gateway release threshold. Chain-specific overrides are supported with `ACE_DEFI_EGRESS_PRIVATE_KEY_ETHEREUM`, `ACE_DEFI_EGRESS_PRIVATE_KEY_BSC`, `ACE_DEFI_EGRESS_PRIVATE_KEY_BASE`, `ACE_DEFI_EGRESS_PRIVATE_KEY_TRON`, `ACE_DEFI_EGRESS_RELEASE_PRIVATE_KEYS_ETHEREUM`, `ACE_DEFI_EGRESS_RELEASE_PRIVATE_KEYS_BSC`, and `ACE_DEFI_EGRESS_RELEASE_PRIVATE_KEYS_BASE`. Tron is always Phase B (`AceTronVault`); `ACE_DEFI_EGRESS_MODE_TRON=phase_a` is rejected. Configure the Tron attesting committee with the same `ACE_DEFI_PHASE_B_*_TRON` variables used for EVM Phase B.

Genesis must include the relayer public key:

```json
{
  "ace_defi_approved_relayers": [
    "<32-byte-ed25519-public-key-hex>"
  ]
}
```

## Optional Environment

```bash
POLL_INTERVAL=10
MAX_DEPOSIT=1000000000000000000
ACE_DEFI_RELAYER_CHECKPOINT_FILE=ace-defi-relayer-checkpoints.json
ACE_DEFI_RELAYER_ALLOW_MOCK_RPC=1
ACE_DEFI_RELAYER_ALLOW_MOCK_ACE_WITHDRAWALS=1
ACE_DEFI_RELAYER_ALLOW_MOCK_EGRESS=1
TRON_FINALITY_BLOCKS=32
TRON_BLOCK_TIME_SECS=3
BASE_FINALITY_BLOCKS=20
BASE_BLOCK_TIME_SECS=2
```

Mock flags are only for local tests and demos.

## Commands

```bash
cargo test -p ace-defi-relayer
cargo run -p ace-defi-relayer
# AceTronVault (Hardhat; same bytecode is deployed to Tron)
cd ace-defi-contracts/tron && npm install && npx hardhat test
```

## Current Boundary

This is a community development relayer, not a production bridge operator. Production operation still needs stronger key management, receipt confirmation, multi-node ACE withdrawal verification, monitoring, threshold relayer governance, and finalization of the oracle path.

## Testnet L2 vault addresses + owner keys

Canonical Sepolia / Nile smoke vault addresses and disposable owner keys live in:

`deploy/testnet/l2-vaults.testnet.json`

Shell exports are also mirrored at the bottom of `deploy/testnet/secrets.sh.example`.
These are **testnet-only**; never reuse on mainnet.

## Ethereum / BSC / Base AceEvmVault L2

Ethereum, BSC, and Base run the same AceEvmVault bytecode; the constructor `destination`
(`ethereum` / `bsc` / `base`) separates their attested headers and deposit/withdrawal trees.

Default (`ACE_DEFI_ETH_L2_VAULT=1`, `ACE_DEFI_BSC_L2_VAULT=1`, `ACE_DEFI_BASE_L2_VAULT=1`): ingress pools
AceEvmVault deposits and submits to ACE only after `Pooled`; egress is Phase B-only
against AceEvmVault (native coin and ERC-20/BEP-20). Set the chain's variable to
`0` for BridgeDeposit + Phase A gateway releases on that chain. Phase B is refused
there: ACE attests the vault header (binding `depositsRoot`) for `ethereum` / `bsc` / `base`,
which ProofVerifiedRelease cannot verify.

Per chain (`ETH` / `BSC` / `BASE` prefix, `ETHEREUM` / `BSC` / `BASE` suffix):

```bash
BSC_RPC_URL=https://data-seed-prebsc-1-s1.bnbchain.org:8545
BSC_BRIDGE_CONTRACT=0x...          # AceEvmVault deployed with destination "bsc"
BSC_VAULT_START_BLOCK=...          # optional; default is the vault's deployment block
BSC_LOG_BLOCK_RANGE=5000           # eth_getLogs window (default 5000)
ACE_DEFI_EGRESS_PRIVATE_KEY_BSC=0x...
ACE_DEFI_PHASE_B_VALIDATORS_BSC=... # plus ACE_DEFI_PHASE_B_EPOCH_BSC / _QUORUM_BPS_BSC
BASE_RPC_URL=https://mainnet.base.org
BASE_BRIDGE_CONTRACT=0x...          # AceEvmVault deployed with destination "base"
BASE_VAULT_START_BLOCK=...
BASE_LOG_BLOCK_RANGE=5000
ACE_DEFI_EGRESS_PRIVATE_KEY_BASE=0x...
ACE_DEFI_PHASE_B_VALIDATORS_BASE=... # plus ACE_DEFI_PHASE_B_EPOCH_BASE / _QUORUM_BPS_BASE
```

ACE validators must attest every configured EVM destination: list one entry per chain in
the node config's `phase_b_attestors` (alongside or instead of `phase_b_attestor`).

Amounts are unbounded on the external side (`u128` records). 18-decimal assets
settle at lower ACE precision (native 9, stablecoins 6); the vault locks only
multiples of `scaleOf(token)` and refunds the remainder. Tokens are disabled until
governance sets their scale once with `setTokenScale` (`1` for USDT on Ethereum,
`1e12` for BSC USDT/USDC).

Without a checkpoint, ingress finds the vault's deployment block from `deployedAt()`
and scans every finalized `eth_getLogs` window in one pass. A deposit that fails the
relayer's own checks (for example above `MAX_DEPOSIT`) is recorded as skipped instead
of holding the scan cursor; the depositor recovers it with `reclaim` (never pooled)
or `unbond` (pooled).

## Solana relayer: operating notes

- Rebuild and restart the image (`deploy/testnet/deploy-solana-relayer.sh --build`, then `--start`) whenever `ace-defi` or this crate changes.
  The ACE deposit signature domain includes the ACE chain id since commit `fa55e9b1`; an older image is rejected with
  `invalid deposit proof: ... Verification equation was not satisfied`, and it also commits on every new height instead of only when needed.
- `SOLANA_RPC_URL` should be a private endpoint. The public devnet RPC rate-limits `getTransaction` to a few calls per 10 s from the portal host, and
  an event scan that needs more calls than that fails as a whole on every poll (`HTTP 429`) and never advances.
- The relayer skips its commit without any error while `ace_getPhaseBFinalityCertificate("solana")` is null or the certificate height is not above the vault's
  last committed height. After an ACE reset this lets the vault freeze unnoticed; check the certificate and the vault's `last_commit_at` after every reset.
- After switching `SOLANA_BRIDGE_CONTRACT` to a new vault, delete the checkpoint volume `ace-defi-relayer-solana-data` (back it up first).
