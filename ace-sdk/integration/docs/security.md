# Integration security notes

This kit is an integration sample, not a turnkey custody product. The rules
below keep invoice minting consistent with ACE's key boundaries and the
reference gateway safe to operate.

## ACE-GF boundary

- `REV` / `Rev32`, Kmaster, and the 16-byte identity material never leave the
  ACE-GF library or its WASM/FFI boundary. Clients receive only the derived
  `id_com`, public keys, signatures, and ciphertext envelopes.
- No integration file accepts or returns REV bytes. Do not add a "demo REV" or
  pass identity seeds through gateway JSON, workbook cells, logs, or error
  messages.
- The mnemonic and passphrase belong only on the trusted minter host. Keep them
  out of Excel workbooks, source control, browser code, and gateway responses.

## Local integration

- A local minter signs as the issuer account. Protect the identity file
  (`ACEGF_ENV_FILE` or environment variables) with OS file permissions and
  secret management, and run it only on hosts you control.
- Verify the recipient before minting. TypeScript local mode can verify signed
  contact cards; prefer signed cards or a gateway for untrusted input.
- Review transaction payloads. The TypeScript implementation reuses the SDK's
  protocol builders and does not sign arbitrary RPC-supplied bytes.

## Gateway integration

- The gateway is a reference implementation on `http` Node primitives. Expose
  it beyond loopback only behind TLS (for example a reverse proxy with a
  certificate), a strong random `GATEWAY_AUTH_TOKEN`, and network access
  controls.
- `GATEWAY_ALLOW_UNSIGNED_RECIPIENT_KEYS=1` disables signed contact-card
  verification. Use it only in a controlled environment where the recipient
  keys come from a trusted channel.
- Keep request bodies under the configured `GATEWAY_MAX_BODY_BYTES` (1 MiB
  default) and reject oversized requests before parsing; the server does this
  and returns `413`.
- Idempotency entries are in memory with a 10-minute TTL and an upper bound of
  1000 entries. A restart loses them; design client retries with a fresh
  `requestId` only after confirming the previous request failed.
- Error responses include gateway error messages, which may describe the
  failed chain step. Avoid logging full request bodies or tokens. The reference
  server logs only a short failure message.
- For production custody, replace the in-process `loadAcegfIdentity()` signer
  with an HSM/KMS-backed signer or a dedicated signing service, and add
  rate limiting, audit logging, and monitoring.

## Transaction and data limits

- Amount fields are decimal integer minor units and must fit `u128`;
  `financingBase` must not exceed `faceAmount`.
- Graph limits: `doc_type` <= 32 bytes, `legal_id` <= 128, `doc_number` <=
  128, `payload_uri` <= 512.
- The current transaction/envelope size ceiling is 512 KiB. Keep invoice
  plaintext compact; line items are allowed up to 1000, but the sealed request
  must still fit the node limit.
- Invoices are minted as soulbound encrypted NFTs (`itemFlags = 1`) with
  commitment bound to plaintext. Plaintext is not recoverable from chain data
  without the recipient's decryption keys.
