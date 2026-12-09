# ace-sol-vault

Solana L2 portal for ACE (port of `AceEvmVault`). See `programs/ace-sol-vault/src/lib.rs` for the lifecycle.

| | |
| --- | --- |
| Program id (devnet) | `FL3dUJEk5deEn334yvcofvRgMjhe4qgNnbSizDAPcWXb` |
| Upgrade authority | the deployer wallet until initialization; then set to final (`solana program show <id> -u devnet`) |
| Program keypair | `keys/ace_sol_vault-keypair-v10.json` (git-ignored; only needed to redeploy at this address) |

## Tests

```bash
./run-it.sh              # program against solana-test-validator: deposit, pool, commit (Ed25519 quorum), release, unbond
./run-relayer-e2e.sh     # relayer driver (scan, pool, commit, mark_minted, release) against the real program
```

## Deploy and initialize

Devnet accepts only SBPFv3 deployments (SIMD-0500, active on devnet since slot 528768000), which needs the Agave 4.3+
toolchain (v10 was built with Agave 4.4.2, platform-tools v1.57).

```bash
cargo build-sbf --arch v3 --manifest-path programs/ace-sol-vault/Cargo.toml
solana program deploy target/deploy/ace_sol_vault.so --program-id keys/ace_sol_vault-keypair-v10.json -u devnet

# from the repo root; check first, then initialize and enable the tokens in deploy/devnet.json
cargo run -p ace-defi-relayer --bin ace-sol-vault-init -- --config ace-defi-contracts/solana/deploy/devnet.json --dry-run
cargo run -p ace-defi-relayer --bin ace-sol-vault-init -- --config ace-defi-contracts/solana/deploy/devnet.json
```

`initialize` fixes the hatch, unbond and escape delays for good (they cannot be changed afterwards), so review
`deploy/devnet.json` before running it for real. The committee comes from `networks/testnet/genesis.json` and can be
rotated by the governor behind the `rotation_delay_secs` timelock. The init binary is safe to re-run: it checks an
existing vault against the config and skips tokens that are already enabled.

Governance: `multisig_governor` in the config is a multisig address (for example a Squads vault) other than
`governor_keypair`, and `rotation_delay_secs` is at least 172800 (two days); the init binary refuses anything else. After
enabling the tokens it hands the governor role to the multisig and reports the program's upgrade authority. Before the vault
opens, freeze the program:

```bash
solana program set-upgrade-authority <program id> --final -u devnet
```

Tokens enabled later go through the multisig (`set_token_scale` signed by the multisig).

## One vault per program, and what a chain reset does

The vault account is the PDA `["vault"]` of the program, so one program id holds exactly one vault. A vault that froze (no `commit` for
`escape_delay`) can never be revived or re-initialised; deploy a new program with a new keypair (`keys/ace_sol_vault-keypair-v10.json` is the
current one), put its id in `declare_id!`, `Anchor.toml` and `deploy/devnet.json`, then initialise it.

`escape_delay_secs` in `deploy/devnet.json` is 31536000 (1 year) for the devnet testnet because ACE testnet resets are not announced; on a
reset the vault must be redeployed anyway (it is bound to the old chain's heights), and a short delay only makes it freeze before anyone notices.

After initialising, the founder must register the destination on ACE and map the USDC mint, in this order, or no `commit` ever arrives:
`encode_bridge_admin register-destination --chain solana` then `encode_bridge_admin map --chain solana --spl-mint <mint hex>`, signed and
submitted with `examples/bridge/register_solana_destination.mjs`. Check with `ace_getPhaseBFinalityCertificate("solana", null)`.
