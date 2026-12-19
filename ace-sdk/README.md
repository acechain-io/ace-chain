# ACE SDK

Client SDKs for applications built on ACE. Each SDK has its own directory, its own `package.json` and its own tests; the
tests check byte layouts against the chain's own golden fixtures in this repository, so a change to a wire format breaks
the SDK's tests in the same commit.

| Directory | Package | What it covers |
|---|---|---|
| `account/` | `@acechain/ace-account` | ACE native accounts. `src/node/`: sign and send EVM calls from an ACE-GF identity (ML-DSA), open accounts for others as a funded sponsor, a viem-style `writeContract` adapter. `src/browser/`: open a user's account and bind its ACE-GF EVM address (`ensureIdentityBinding`), the wagmi connector of the in-page ACE wallet, the wallet's API type. |
| `deposit/` | `@acechain/ace-deposit` | Deposits into ACE from other chains. `src/evm.ts`: the `AceEvmVault` ABI and lock arguments. `src/solana.ts`: the `ace-sol-vault` deposit transaction, withdrawal payload and release events. `src/aptos.ts`: the `ace_aptos_vault` deposit payload, withdrawal payload and release rows. `solidity/CanonicalAssets.sol`: the canonical oAsset ids for contracts on ACE. |
| `graph/` | `@acechain/ace-graph` | The thin graph protocol. Payload builders for schemas, documents, typed edges, pledges, releases and credit notes; deterministic schema/relation/document/edge ids; the built-in `ace.*` schemas and relations; local exposure, DAG cycle and lineage pre-checks. Byte-identical to `ace-n-vm/src/graph.rs` through a shared golden fixture. |
| `vc/` | `@acechain/ace-vc` | Verifiable credentials. `src/issuer.ts`: the trusted-issuer application with proof of possession of the issuer key, and the domain proof file (`/.well-known/ace-vc-issuer.json`) an institution serves and the founder's review reads. The registration page on the public RPC (`issuer.html`) uses it. `src/node/issuer.ts` (Node): issue a credential with the registered issuer key and deliver it to the holder's account as an encrypted, soulbound NFT their wallet opens (`AceVcIssuer`), read a holder's contact card. |

New SDKs go in new directories next to these, one per subject, for example `move/` (Move contracts on ACE), `svm/`
(Solana-style programs on ACE) or `tron/` (Tron-side contracts). A new source chain for deposits is a new file in
`deposit/src/`, not a new SDK.

## Boundaries

- The SDKs hold protocol: byte layouts, signing messages, the order of chain calls. Application concerns stay in the
  application: which contract to approve, user-facing copy beyond error messages, where state is stored, which RPC
  endpoint or proxy to use. Those are passed in as options or callbacks.
- Wallet connection (MetaMask, Phantom, Petra) is not in these SDKs; `@givro/connector` (`ace-wallet-connector`) covers
  connecting and signing on external chains.
- No key material is held or logged. The Node account reads the mnemonic once to open the ACE-GF identity; the browser
  code only asks the wallet to sign or prove.

## The ACE-GF wasm

`account/src/node` loads the ACE-GF wasm from `vendor/ace-gf` one directory above the file (`defaultWasmDir`), or from
`ACE_GF_WASM_DIR` outside production. The wasm is licensed separately and is not part of this repository's SDK
directory: an application vendors the build it uses. The SDK's own tests use `vendor/acegf-wallet/pkg`; build it first with
`vendor/acegf-wallet/scripts/build-wasm.sh release zk`.

## Examples

`examples/` shows each SDK in use; `npm run check` type-checks them with the SDKs.

| File | Runs in | Shows |
|---|---|---|
| `account-node-send.ts` | Node | Open an ACE-GF identity, print the EVM address contracts see and the fee balance, send an ERC-20 `approve` through the viem-style adapter. |
| `account-node-sponsor.ts` | Node (server) | The two sponsor endpoints that open a new user's account: the nonce to prove against, and signing and submitting the registration (409 on a nonce conflict). |
| `account-browser-bind.ts` | Browser | A wagmi config with the in-page ACE wallet connector, and `ensureIdentityBinding` wired to the sponsor endpoints. |
| `deposit-evm-metamask.ts` | Browser | Lock an ERC-20 in `AceEvmVault` with MetaMask for the identity's `id_com`. |
| `deposit-solana-phantom.ts` | Browser | Build and send the `ace_sol_vault` deposit with Phantom; detect a release from the vault in a transaction. |
| `deposit-aptos-petra.ts` | Browser | Build and submit the `ace_aptos_vault` deposit with Petra. |
| `vc-node-issue.ts` | Node (server) | Check the institution's issuer registration, then issue a credential to a holder's contact card and deliver it to their wallet. |
| `graph-commercial-paper.ts` | Node | Run a commercial-paper lifecycle with the graph SDK: invoice acceptance, a shipment edge, a financing facility, pledge, credit note, release and settlement, reading every step back from the RPC. |

```bash
ACEGF_ENV_FILE=./.acegf.env RPC_URL=https://testnet.acechain.io/rpc CHAIN_ID=122766 \
TOKEN=0x… SPENDER=0x… AMOUNT=1000000 npx tsx examples/account-node-send.ts

ACEGF_ENV_FILE=./.acegf.env RPC_URL=https://testnet.acechain.io/rpc CHAIN_ID=122766 \
ACE_GF_WASM_DIR=../vendor/acegf-wallet/pkg npx tsx examples/graph-commercial-paper.ts
```

## Integration kit

`integration/` holds integrator-facing samples for minting encrypted invoice eNFTs from line-of-business apps:
`local/` keeps the ACE-GF identity in the calling process (TypeScript), and `gateway/` puts one identity behind a
small HTTP service for Excel/VBA, curl, Java and other clients. See `integration/README.md` for the shared contract,
run commands, and the security boundaries.

## Tests

```bash
cd ace-sdk
npm install --ignore-scripts
npm test          # every SDK; fixtures come from ace-identity/, ace-defi-relayer/, ace-engine/, ace-n-vm/ and ace-vc/
npm run check     # type check
```

The fixtures are regenerated on the Rust side:

- `ace-identity/tests/fixtures/portal_native_tx.json` (sponsored `CreateAccount`)
- `UPDATE_FIXTURE=1 cargo test -p ace-defi-relayer --test solana_deposit_golden`
- `UPDATE_FIXTURE=1 cargo test -p ace-defi-relayer --test aptos_deposit_golden`
- `UPDATE_FIXTURE=1 cargo test -p ace-engine --test vc_issuer_application_golden`
- `UPDATE_FIXTURE=1 cargo test -p ace-vc --test issued_credential_golden` (ace-portal's wallet tests read it too)
- `UPDATE_FIXTURE=1 cargo test -p ace-n-vm --test nft_payload_golden` (the NFT payloads the VC issuer encodes itself)

## Using an SDK from another repository

Until the packages are published, an application copies the files it uses, for example with its own
`scripts/sync-ace-sdk.sh`, whose `--check` fails when a copy differs from the SDK and needs this repository checked out next to
the application, so it runs on a developer machine, not in the application's CI (which checks out one repository). The copies are never edited in
the application: change the SDK here, run its tests, then sync.
