# Testnet Status (Public Operators)

This is a **shared pre-testnet**, mainly used for internal soak and invited
full-node operators. Genesis, validator set, and RPC surface can reset.
Treat it as unstable; do not put mainnet value on it.

This page describes what a public checkout of this repository can verify.
Cluster deploy scripts, service credentials, and faucet images are **not** part of
the public tree.

## What A Public Full Node Is

The repository `Dockerfile` builds:

```text
cargo build --release -p ace-node --bin ace-node --features stark
```

It **omits** `faucet`, `devnet` and `soft-timings`. There is no `ace_faucet`, no OTP code-echo,
and `ace_proveAndSendPrivateNoteTransfer` is compile-time refused.

| Surface | Shared pre-testnet |
| --- | --- |
| Role | Non-validator full node (sync, relay, local JSON-RPC) |
| Validator set | Permissioned (`founder-provided`) |
| Private-note pool | **Open** (`private_note_controls.enabled=true`; shield/transfer/unshield unpaused) |
| BitVM / production BTC peg | **Off** |
| Genesis pin | `networks/testnet/GENESIS.sha256` must match canonical JSON |
| Bootstrap | `require_authenticated_bootstrap=true` and `/p2p/<peer-id>` multiaddrs |

After building, call `ace_getRpcCapabilities` and compare
`private_notes_pool_default_closed` / `bitvm_production_allowed`.

## Genesis

`networks/testnet/genesis.json` is the public genesis. Recompute the pin:

```bash
python3 - <<'PY'
import hashlib, json, pathlib
obj = json.loads(pathlib.Path("networks/testnet/genesis.json").read_text())
canon = json.dumps(obj, separators=(",", ":"), sort_keys=True).encode()
print(hashlib.sha256(canon).hexdigest())
PY
```

That hex must match `networks/testnet/GENESIS.sha256`. Genesis includes
`hfi_identifier_issuer_pubkey` and `validator_admission_policy: founder-provided`
with an explicit `signing_pubkey` per validator.

## RPC Compatibility

| Surface | Status |
| --- | --- |
| Native `ace_*` | Primary |
| EVM `eth_*` / `net_*` / `web3_*` | Ready enough for MetaMask / ethers (gas fields zero; no 4844/7702) |
| Solana-named methods | Thin subset — not full `solana-web3.js` |
| Move / Aptos / Sui JSON-RPC | **Not present** |

See [RPC methods](RPC_METHODS.md).

## Validator Admission

Setting `validator: true` locally does not join consensus. New validators are
admitted by the founder via `ace_approveValidator` with `signing_pubkey_hex`.
See [Validator admission](VALIDATOR_ADMISSION.md).

## Private Notes And BitVM

- Genesis and `networks/testnet/node.example.json` start the pool closed
  (`enabled=false`, shield/transfer/unshield paused); it has since been opened on
  chain, and `ace_getPrivateNoteStatus` reports the live state.
- Closing it again is an explicit genesis/config choice on a private fork — not
  a public-image env toggle. Uninitialized controls stay fail-closed.
- Public image still compile-time refuses in-node proving; wallets prove locally.
- BitVM / Phase B fields in the node template are null; production peg is research.

See [Private notes](PRIVATE_NOTES.md) and [Bitcoin-like UX](BTC_BASE_LIKE_UX.md).

## Explorer And Dashboard

Hosted UI: [testnet.acechain.io](https://testnet.acechain.io).
The public HTML explorer is at `/scan/` on that host. This repository does not
ship the portal.

## What This Page Is Not

It is not a one-click cluster deploy guide. Building and running the public
image is in the [README](../README.md) and [Full node operation](FULL_NODE_OPERATION.md).
