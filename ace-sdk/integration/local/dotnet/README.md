# VB.NET local invoice sample

`AceInvoiceSample.vbproj` is a .NET 8 console program that mints one encrypted
invoice eNFT from a local ACE-GF identity. It derives `id_com` and the
ML-DSA-44 public key through the C ABI, encrypts the invoice with
`acegf_encrypt_for_recipient_pq_v2`, signs the 89-byte native attestation with
`acegf_attestation_sign`, and sends `ace_submitSignedPayload` directly to ACE
JSON-RPC.

## Prerequisites

1. .NET 8 SDK.
2. Build the ACE-GF native library (`libacegf.so` / `libacegf.dylib` on
   Unix-likes, `acegf.dll` on Windows):

   ```bash
   cargo build --release --manifest-path vendor/acegf-wallet/Cargo.toml
   ls vendor/acegf-wallet/target/release/libacegf.* vendor/acegf-wallet/target/release/acegf.dll 2>/dev/null
   ```

   Copy the resulting shared library next to the executable (or make it
   loadable via the platform library path). The P/Invoke name is `acegf`.
3. An ACE-GF identity file with `ACEGF_MNEMONIC` and `ACEGF_PASSPHRASE`, or
   those variables set directly, plus `ACEGF_ENV_FILE` if using a file. On
   Unix-like systems the file must not be accessible to group or others
   (`chmod 600`).
4. A recipient JSON file. `RecipientKeys.LoadFromFile` accepts either flat keys
   or a wallet contact card shape:

   ```json
   { "idCom": "…64 hex…", "x25519": "…base64…", "xkem": "…base64…" }
   ```

   or `{ "ace_crypto": { … } }`, or `{ "profile": { "ace_crypto": { … } } }`.
   Local mode trusts the file; it does not verify the card's Ed25519 signature.
   Use the gateway when you need signed-card verification.

## Run

```bash
cd ace-sdk/integration/local/dotnet
dotnet run --project AceInvoiceSample.vbproj
```

Environment:

```bash
RPC_URL=https://testnet.acechain.io/rpc
CHAIN_ID=122766
RECIPIENT_JSON_FILE=/path/to/recipient.json
ACEGF_ENV_FILE=/path/to/.acegf.env
# Optional invoice overrides:
# INVOICE_DOC_NUMBER, INVOICE_LEGAL_ID, INVOICE_CURRENCY,
# INVOICE_FACE_AMOUNT, INVOICE_FINANCING_BASE, SELLER_NAME, BUYER_NAME
# Set REGISTER_GRAPH_DOCUMENT=0 to skip the ace.invoice graph document.
```

The account needs ACE for fees. `Program.vb` prints the issuer/recipient
`id_com`, collection id, token id, mint transaction and block slot, content
commitment, URI, sealed envelope size, and the `ace.invoice` graph document id
and transaction. The sample includes one line item and a workbook source, and
`InvoiceInput` supports `LineItems` and `Source` like the shared contract.

## Notes

- Validate the sample against your .NET 8 SDK and Excel/Windows deployment
  environment before production use.
- Keep the mnemonic and passphrase out of workbooks and source control.
- The shared envelope size limit is 512 KiB at present; a single invoice
  document is far smaller.
