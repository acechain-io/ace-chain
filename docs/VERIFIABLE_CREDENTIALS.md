# Verifiable Credentials

ACE supports verifiable credentials (VCs) issued by institutions to account
holders. The chain keeps a public registry of trusted issuer keys; credentials
themselves, their claims and any personal data stay off chain. A credential
reaches its holder as an encrypted, soulbound NFT that only the holder's
wallet can open.

This page describes the issuer registration flow, the credential format,
delivery, presentation and verification, and revocation.

## Overview

| Step | Who | Where |
| --- | --- | --- |
| Apply to become a trusted issuer, with proof of possession of the issuer key and a public institution profile | Institution | On chain (`OP_VC_TRUSTED_ISSUER`, opcode `0x61`) |
| Prove control of the institution's domain | Institution | `https://<domain>/.well-known/ace-vc-issuer.json` |
| Review the application and the domain proof; approve or reject | Founder account | On chain |
| Sign a credential for a holder | Institution | Off chain |
| Deliver the credential | Institution | Encrypted, soulbound NFT minted to the holder's account |
| Present selected claims to a verifier | Holder | Off chain |
| Verify the credential and the issuer's registration | Holder's wallet, verifier | Off chain, reading the on-chain registry |
| Revoke an issuer | Founder account | On chain |

The founder account is the `founder_id_com` named in genesis.

## How It Works

### Identifiers And Keys

- **Issuer key.** An Ed25519 key. Its DID is `did:ace:v1:<public key hex>`.
  The reference wallet and the SDK derive it from the institution's ACE-GF
  identity: the identity signs the fixed message `ace:vc:issuer-key:v1` with
  its Ed25519 key, and the issuer seed is
  `SHA-256("ace:vc:issuer-seed:v1" || signature)`. The same identity therefore
  yields the same issuer key in the browser and on a server.
- **Holder key.** The holder's ACE-GF Ed25519 key; the credential subject is
  `did:ace:v1:<holder public key hex>`.
- **Holder contact card.** The holder shares, off chain, its account `id_com`,
  its X25519 and ML-KEM-768 encryption keys, its Ed25519 key (alias
  `ace_ed25519`), and a signature by that Ed25519 key (alias `ace_ed25519_sig`)
  over
  `SHA-256("ace-vc-card-binding-v1" || 0 || id_com || 0 || x25519_b64 || 0 || xkem_b64)`,
  prefixed with the wallet's generic-message tag `ace/msg/v1\0`. The issuer
  verifies this binding before sealing a credential, so a party that relays
  the card cannot substitute its own encryption keys.

### 1. Issuer Application

Any account may apply. The application is an `OP_VC_TRUSTED_ISSUER`
transaction signed by the applying account:

```text
0x61 || 0x0A || nonce (u64 LE) || issuer public key (32)
     || possession signature (64)
     [|| profile length (u16 LE, 1..512) || profile (UTF-8)]
```

The possession signature is the issuer key's Ed25519 signature over

```text
SHA-256("ace:vc:issuer-application-pop:v1" || chain_id (u32 LE)
        || applying account id_com (32) || SHA-256(profile) || nonce (u64 LE))
```

It proves that the applicant controls the issuer key and binds the
application to the applying account, the chain, the profile and the
transaction nonce. An application without it is refused.

The profile is public. The reference registration page files it as JSON with
an institution type (for example `bank`, `government`, `education`,
`employer`), a name, a domain, and optionally a branch and a country.

The application fails if the key is zero, is already a registered issuer, or
already has a pending or approved application. A key whose application was
rejected may apply again.

`ace_applyTrustedIssuer` submits an application without a profile. To include
a profile, submit the payload above with `ace_submitSignedPayload`.

### 2. Domain Proof

The institution serves a proof file at
`https://<domain>/.well-known/ace-vc-issuer.json`, where `<domain>` is the
domain named in its profile:

```json
{ "issuers": [ { "chain_id": 122766, "pubkey": "<issuer public key hex>" } ] }
```

The file must be served over HTTPS without a redirect, with the header
`Access-Control-Allow-Origin: *`, and must be at most 4 KiB. Readers stop
after 10 seconds.

The check is performed off chain: by the registration page before the
applicant submits, and by the founder's review page before approval. The
founder's check is the one that counts; the chain does not read the domain.

### 3. Review And Approval

The founder account approves or rejects a pending application with
`OP_VC_TRUSTED_ISSUER` sub-operations `0x08` (approve) and `0x09` (reject).
Approval registers the key as a trusted issuer with a validity window
`[valid_from_slot, valid_until_slot]` (`valid_until_slot = 0` means no end)
and marks the application approved. The founder can also register a key
directly (`0x01`) without an application.

All registry mutations other than applying and registering an attestation
are accepted only from the founder account.

### 4. Issuance

The issuer signs a credential in the W3C Verifiable Credentials 2.0 data
model:

- `@context`: `https://www.w3.org/ns/credentials/v2`, `https://acechain.io/ns/vc/v1`
- `type`: `VerifiableCredential`, `AcePersonIdentificationData`,
  `eu.europa.ec.eudi.pid.1`
- `issuer`: the issuer DID; `credentialSubject.id`: the holder DID
- `validFrom` and optional `validUntil` (RFC 3339 UTC)

Claim values do not appear in the credential. Each claim is committed with a
fresh 32-byte salt:

```text
commitment = SHA-256("ace-vc-claim-v1" || claim id || 0 || salt || 0 || JCS(value))
claimRoot  = SHA-256("ace-vc-claim-root-v1" || for each claim, sorted by id: id || 0 || commitment)
```

`JCS` is RFC 8785 JSON canonicalization, restricted to safe integers.

The proof is a `DataIntegrityProof` with cryptosuite
`eddsa-jcs-2022-ace-vc-v2`: an Ed25519 signature by the issuer key over
`SHA-256("ace-vc-di-v1" || JCS(credential with proof options, without proofValue))`.
The signature therefore covers the proof's `created` time and purpose as well
as the credential body.

The issuer gives the holder a bundle: the signed credential, the claim values
and their salts.

### 5. Delivery As An Encrypted NFT

The issuer seals the bundle, together with its public institution profile, to
the holder's X25519 and ML-KEM-768 keys with the ACE-GF
`acegf-hybrid-kem-v3` envelope, and mints it to the holder's `id_com` as a
native NFT:

- collection: the issuer's own mailbox collection (encrypted payloads
  allowed, burnable, not transferable);
- item: soulbound, content kind `vc-credential`, content commitment
  `SHA-256(plaintext)`.

Only the holder can decrypt the credential, and it cannot be transferred to
another account. See [Native NFT](NATIVE_NFT.md) for the encrypted-NFT
mechanism.

### 6. Holder Verification

On receipt, the holder's wallet decrypts the item and checks:

1. the issuer's Ed25519 signature and the proof parameters;
2. the validity window against the current time;
3. that the claim commitments hash to `claimRoot`;
4. that the issuer key is an active trusted issuer in the on-chain registry
   (`ace_listTrustedIssuers` or `ace_isTrustedIssuer`).

The wallet names an issuer only from the on-chain registry profile; the
profile carried inside the NFT is self-asserted and is not used to label the
issuer. Anyone can mint an item of kind `vc-credential` to any account, so the
wallet keeps only credentials whose issuer is registered.

### 7. Presentation

The holder discloses a chosen subset of claims in a Verifiable Presentation:
the credential, the disclosed claims with their values and salts, a
verifier-supplied `challenge` and `domain`, and a holder proof. A
presentation embeds exactly one credential. The holder
proof is an Ed25519 signature by the holder key over
`ace/msg/v1\0 || SHA-256("ace-vp-di-v1" || JCS(presentation without proofValue))`.

A verifier checks that the challenge and domain match its request, verifies
the embedded credential, requires its issuer to be trusted at the slot of
verification, checks that the presentation's holder is the credential subject, checks
each disclosed value and salt against its commitment, and verifies the holder
signature. Undisclosed claims stay hidden behind their salted commitments.

The reference wallet can also send a presentation to another account as an
encrypted `vc-presentation` NFT. It sets the presentation's `domain` to
`ace:vc:share:<recipient id_com>`, and the receiving wallet accepts only
presentations addressed to its own account.

### 8. Revocation

- **Issuer revocation.** The founder account revokes an issuer key
  (sub-operation `0x02`). The registry keeps the record and marks it
  inactive; `ace_isTrustedIssuer` and `ace_listTrustedIssuers` then report it
  as not trusted, and wallets and verifiers that check the registry reject
  every credential that key signed. An issuer also stops being trusted when
  its `valid_until_slot` passes.
- **Credential expiry.** A credential past its `validUntil` fails
  verification.

### Attestations For Private-Note Policy Gates

The registry also holds credential attestation leaves used by assets that
require a credential gate on private-note spends. A leaf is a Poseidon
commitment over a policy pseudonym, an attribute gate, a policy epoch and an
operation class, signed by a registered issuer. Any account may submit a
registration (sub-operation `0x05`); only the founder can revoke one (`0x06`),
and revocation is permanent for that leaf. `ace_isVcAttestationValid` reports
whether a leaf is valid at a slot. See
[Private notes](PRIVATE_NOTES.md#vc-attribute-attestations-operators) for the
spend-time rules.

## JSON-RPC

Public reads:

| Method | Returns |
| --- | --- |
| `ace_isTrustedIssuer(issuer_pubkey_hex, at_slot)` | Whether the key is registered, not revoked and inside its validity window at `at_slot`, with its record |
| `ace_listTrustedIssuers()` | Every issuer key ever registered, including revoked ones, with validity, applicant account and profile |
| `ace_listIssuerApplications(start?, limit?)` | Applications in filing order, with status `pending`, `approved` or `rejected` and profile; pages of up to 100 |
| `ace_getTrustedIssuerSetRoot()` | The trusted-issuer set root the founder published, or null |
| `ace_isVcAttestationValid(policy_pseudonym_hex, attribute_gate_hex, policy_epoch, operation_class, at_slot)` | Whether an attestation leaf is registered and valid at `at_slot` |

Submission:

| Method | Purpose |
| --- | --- |
| `ace_applyTrustedIssuer` | File an issuer application (without a profile) |
| `ace_submitSignedPayload` | Submit any signed `0x61` payload, including an application with a profile |

`ace_registerTrustedIssuer`, `ace_approveIssuerApplication`,
`ace_rejectIssuerApplication` and `ace_revokeTrustedIssuer` are founder
operations.

## Tooling

- [`ace-vc/`](../ace-vc/) (Rust): issue and verify credentials, selective
  disclosure presentations, the `TrustedIssuerRegistry` trait, and the mapping
  from a verified presentation to private-note policy fields.
- [`ace-sdk/vc/`](../ace-sdk/vc/) (TypeScript, package `@acechain/ace-vc`):
  `src/issuer.ts` builds the issuer application and its possession message,
  produces the domain proof file and checks a domain; `src/node/issuer.ts`
  (`AceVcIssuer`) checks the institution's registration, issues a credential
  to a holder's contact card and delivers it as an encrypted, soulbound NFT.
  The SDK's tests reproduce the Rust credential fixture byte for byte.
- [`ace-sdk/examples/vc-node-issue.ts`](../ace-sdk/examples/vc-node-issue.ts):
  server-side issuance end to end.
- The testnet RPC host serves an issuer registration page at
  `/rpc-docs/issuer.html`. The reference wallet's Credentials page holds,
  verifies and presents credentials, and lets a registered institution issue
  them.

## Security Properties And Limits

- **No personal data on chain.** The registry stores public keys, validity
  windows, application status, the applicant's public institution profile
  and attestation leaves. Credentials and claims are never part of a
  transaction.
- **Trust is a registry decision.** Registration is approved by the founder
  account. The domain proof is checked off chain during review; the chain
  records the profile as submitted and does not verify the domain.
- **Possession is proven.** An application must carry a signature by the
  issuer key, so nobody can hold a pending application for a key they do not
  control.
- **Delivery metadata is public.** The NFT that carries a credential reveals
  the issuer's account, the holder's account, the time and the envelope size,
  but not the credential or its claims.
- **Revocation is per issuer.** There is no per-credential status list. To
  invalidate a single credential before it expires, the issuer key itself
  must be revoked, which invalidates every credential it signed. Short
  validity windows limit exposure.
- **Verifiers must consult the registry.** A credential's signature proves
  which key signed it, not that the key is trusted. Verification is complete
  only with the registry check at the time of use.
- **Issuer and holder signatures are Ed25519.** The delivery envelope is
  hybrid X25519 + ML-KEM-768; the credential and presentation signatures are
  classical.

## Current State

The registry, the application flow with proof of possession, the founder
review, delivery as encrypted NFTs, and the holder wallet are implemented and
available on the shared testnet. As of 3 December 2026 no issuer is
registered on the shared testnet: `ace_listTrustedIssuers` and
`ace_listIssuerApplications` return empty lists, and no trusted-issuer set
root has been published.

See also: [Native NFT](NATIVE_NFT.md), [Private notes](PRIVATE_NOTES.md),
[RPC methods](RPC_METHODS.md).
