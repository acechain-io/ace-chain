# ACE integration kit: invoice eNFTs from line-of-business apps

This directory shows integrators how to mint an encrypted invoice eNFT on ACE
from Excel, a backend service, or any HTTP client. The same shared contract is
implemented in two deployment modes:

- **Local integration** (`local/`): the client process holds the ACE-GF
  identity (mnemonic + passphrase) and talks directly to ACE JSON-RPC. Use this
  for a trusted backend service or an internal tool.
- **Gateway integration** (`gateway/`): one service holds the ACE-GF identity
  and exposes a small HTTP API. Desktop and enterprise clients (Excel/VBA,
  curl, Java, .NET, etc.) call the gateway and never see the mnemonic. Use this
  when keys must stay on a controlled host, not in workbooks on user machines.

The invoice payload is data, not the workbook file. The macro sends the selected
row's fields as an `ace.invoice.v1` JSON document, the minter encrypts it to the
recipient's contact-card keys, and the ciphertext is minted as a soulbound
Unique721 eNFT. The plaintext is never stored on chain; the URI is
`ace://invoice/<sha256(plaintext)>`.

## Layout

| Path | Purpose |
| --- | --- |
| `shared/contract.ts` | Request/result types, normalization, deterministic invoice plaintext, collection and URI derivation |
| `shared/rpc.ts` | JSON-RPC reads used to locate the collection and minted token |
| `local/typescript/` | Node/TypeScript local minter and CLI sample |
| `local/dotnet/` | VB.NET (.NET 8) local minter sample using the ACE-GF C ABI |
| `gateway/server.ts` | Reference HTTP gateway (`POST /v1/invoices/mint`, `GET /health`) |
| `gateway/httpClient.ts` | TypeScript client for the gateway |
| `gateway/client-curl/` | Shell/curl sample and request template |
| `gateway/client-java/` | Dependency-free Java 11+ gateway client and file-based sample |
| `gateway/client-vba/` | Excel VBA macro that posts the selected invoice row |

## Quick start

All TypeScript commands run from `ace-sdk/` (the workspace root).

1. Prepare the ACE-GF identity environment expected by `loadAcegfIdentity()`
   (`ACEGF_ENV_FILE`, or `ACEGF_MNEMONIC` / `ACEGF_PASSPHRASE`) and a recipient
   contact card JSON file. The account needs ACE to pay transaction fees.
2. Mint locally:

   ```bash
   ACEGF_ENV_FILE=./.acegf.env \
   ACE_GF_WASM_DIR=../vendor/acegf-wallet/pkg \
   RPC_URL=https://testnet.acechain.io/rpc \
   CHAIN_ID=122766 \
   RECIPIENT_CARD_FILE=./holder-card.json \
   npx tsx integration/local/typescript/sample.ts
   ```

3. Or start the reference gateway and call it:

   ```bash
   ACEGF_ENV_FILE=./.acegf.env \
   ACE_GF_WASM_DIR=../vendor/acegf-wallet/pkg \
   RPC_URL=https://testnet.acechain.io/rpc \
   CHAIN_ID=122766 \
   GATEWAY_AUTH_TOKEN=change-me \
   npx tsx integration/gateway/server.ts
   ```

   `native_identity` lives in the ACE-GF wasm built with the `zk` feature. Build
   `vendor/acegf-wallet/pkg` with
   `vendor/acegf-wallet/scripts/build-wasm.sh release zk` first, or point
   `ACE_GF_WASM_DIR` at another such build.

## Security boundary

- ACE-GF's `REV` / Kmaster / identity seed never leaves the ACE-GF library or
  its FFI/WASM boundary. The integration code only receives the derived
  `id_com`, public keys, signatures, and encryption envelopes.
- A local integrator must protect the mnemonic and passphrase like any signing
  key. A gateway client must protect the gateway token. Do not put either in an
  Excel workbook (the VBA sample keeps only the recipient's public contact
  card and, optionally, the gateway token in a sheet cell or environment
  variable).
- The gateway verifies signed contact cards by default. Raw recipient keys are
  accepted only when the operator explicitly enables
  `GATEWAY_ALLOW_UNSIGNED_RECIPIENT_KEYS=1`.
- The gateway in this directory is a reference implementation. Read
  `docs/security.md` before exposing it beyond loopback.

## Checks

```bash
cd ace-sdk
npx tsc -p tsconfig.json
npx tsx --test \
  integration/shared/contract.test.ts \
  integration/local/typescript/minter.test.ts \
  integration/gateway/server.test.ts
```
