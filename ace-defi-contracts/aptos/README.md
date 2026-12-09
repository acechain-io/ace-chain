# ace_aptos_vault

Aptos L2 portal for ACE: a Move port of `AceEvmVault` and `ace-sol-vault`, for fungible assets. See the header of
`sources/ace_aptos_vault.move` for the lifecycle and `docs/ACE_L2_VAULTS_SECURITY_SELF_REVIEW_2026-10-21.md` for the
trust model and known gaps (this has not been audited).

```bash
aptos move test                 # includes ACE consensus vectors and refund deadline boundaries
./run-aptos-e2e.sh              # relayer driver against a local Aptos node: deposit, pool, commit, mark_minted, release
```

`run-aptos-e2e.sh` starts a localnet and publishes the vault and `test-usdc` (a mintable test asset, never for a real
network). If the Homebrew `aptos` (9.6.0) crashes on `run-localnet`, download the 9.5.1 release from GitHub and set
`APTOS_BIN` to it.

Deploy and initialize (devnet or testnet): publish with `aptos move publish --named-addresses ace_vault=<publisher>`,
then call `initialize` (publisher only, once; delays are fixed afterwards) and `set_token_scale` for each asset,
using the committee from `networks/testnet/genesis.json`. `Move.toml` declares `upgrade_policy = "immutable"`,
so the published package can never be upgraded; after the tokens are enabled, `transfer_governance` hands the governor role
to an Aptos multisig account (threshold at least 2), and `rotation_delay` must be at least 172800 seconds (two days). The relayer needs `APTOS_RPC_URL`, `APTOS_BRIDGE_CONTRACT`
(the publisher address) and `ACE_DEFI_EGRESS_PRIVATE_KEY_APTOS`.

For a pooled deposit refund, pass the canonical 292-byte ACE block header in the `ace_header` argument to
`unbond`. Earlier clients supplied a 32-byte block hash at this position. Update the client when upgrading
the package. The argument type and resource layout are unchanged. The validators sign the SHA-256 hash of the
header, and its Unix time in seconds must exceed `pooled_at + unbond_delay / 2`. Obtain the exclusion proof
for the same certificate height and the `aptos` destination with
`ace_getPhaseBDepositExclusionProof(depositId, depositsRoot, "aptos", height)`.
The `vault_refund_evidence` example in `ace-defi-relayer` prepares the wallet's entry-function arguments.
A vault at a different publisher address has separate custody and lock records.
