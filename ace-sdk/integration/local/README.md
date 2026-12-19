# Local integration

The local minter holds the ACE-GF identity in the calling process and submits
transactions directly to ACE JSON-RPC. The TypeScript implementation
(`typescript/`) uses `@acechain/ace-account/node` for identity loading,
attestation signing, and raw transaction submission, plus `@acechain/ace-vc`
and `@acechain/ace-graph` helpers.

## Invoice flow

1. Normalize and validate the invoice fields. Amounts are integer minor units
   passed as decimal strings (`"100000"` for 1000.00). `financingBase` defaults
   to `faceAmount`; `legalId` defaults to `docNumber`; `dueAt` defaults to 30
   days after `issuedAt`.
2. Build the deterministic `ace.invoice.v1` plaintext JSON and
   `sha256(plaintext)`.
3. Resolve the recipient. A signed contact card is verified against its
   `ace_ed25519_sig` binding (`id_com`, `x25519`, `xkem`); raw key fields are
   accepted in local mode for trusted callers.
4. Encrypt the plaintext for the recipient with the hybrid v2 envelope and
   compute the collection id:
   `userCollectionId(issuerIdCom, sha256("ace-invoice-v1:" || issuerIdCom))`.
5. Create the collection (`CreateCollection`, flags `6` = burnable |
   encrypted_allowed) if it does not exist.
6. Submit `MintUniqueEncrypted` for the recipient with item flag `1`
   (soulbound), commitment binds plaintext (`0`), URI
   `ace://invoice/<sha256(plaintext)>`, kind `file`, and the envelope JSON.
7. Poll the transaction receipt and resolve the minted token id from the
   collection's `next_token_id` counter.
8. Optionally register an `ace.invoice` graph document with `payloadHash`
   equal to the content commitment and `payloadUri` equal to the invoice URI.
   Disable with `registerGraphDocument: false` or
   `REGISTER_GRAPH_DOCUMENT=0`.

If the graph registration fails after the NFT mint succeeds, the error message
includes the mint transaction so the caller can inspect or retry separately.

## TypeScript

```bash
cd ace-sdk
ACEGF_ENV_FILE=./.acegf.env \
ACE_GF_WASM_DIR=../vendor/acegf-wallet/pkg \
RPC_URL=https://testnet.acechain.io/rpc \
CHAIN_ID=122766 \
RECIPIENT_CARD_FILE=./holder-card.json \
npx tsx integration/local/typescript/sample.ts
```

Optional environment for the sample:

- `INVOICE_JSON_FILE`: path to an `InvoiceInput` JSON object, overriding the
  built-in sample invoice.
- `REGISTER_GRAPH_DOCUMENT=0`: skip the graph document.
- `SELLER_NAME`, `BUYER_NAME`: override the sample's party names.

Use `LocalInvoiceMinter` programmatically:

```ts
import { readFileSync } from "node:fs";
import { loadAcegfIdentity } from "@acechain/ace-account/node";
import { LocalInvoiceMinter } from "./integration/local/typescript/minter.ts";

const identity = await loadAcegfIdentity();
const minter = await LocalInvoiceMinter.open({
  ...identity,
  rpcUrl: process.env.RPC_URL!,
  chainId: Number(process.env.CHAIN_ID),
});
const result = await minter.mintInvoice({
  requestId: "invoice-2026-0001",
  invoice: {
    docNumber: "INV-2026-0001",
    currency: "EUR",
    faceAmount: "100000",
    financingBase: "80000",
  },
  recipient: { card: readFileSync("holder-card.json", "utf8") },
  registerGraphDocument: true,
});
```

`LocalInvoiceMinter.open` also accepts injectable `account`, `seal`, and
`rpcCall` dependencies for tests.

## VB.NET

`dotnet/` is a .NET 8 console sample that mints an encrypted invoice eNFT
directly from JSON-RPC through the ACE-GF C ABI (`libacegf`). See
`dotnet/README.md` for prerequisites and environment variables.

## Limits and assumptions

- Amounts must fit in `u128`; chain graph limits are `doc_type` <= 32 bytes,
  `legal_id` <= 128, `doc_number` <= 128, `payload_uri` <= 512.
- The current envelope/RPC payload size limit is 512 KiB. Keep invoice plaintext
  and line items compact; the shared contract allows up to 1000 line items but
  the envelope must still fit the node's transaction limit.
- The issuer account must already exist and hold ACE for fees.
