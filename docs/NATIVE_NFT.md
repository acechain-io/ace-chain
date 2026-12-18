# Native NFT (Public Overview)

ACE NFTs are **per-item objects** on the shared state tree, owned by
`owner_idcom`. They are a sibling of fungible `token_runtime`, not
`decimals = 0` token accounts.

Phase 1 runtime (`NftProgram` / Unique721) and getter RPCs are in this
repository. Large off-chain blob minting and full wallet UX are still limited.

## Harvest Now, Decrypt Later

On-chain ciphertext is a public archive. Indexers, peers, and block explorers
can copy an “encrypted NFT” today and sit on it. If the wrap is classical-only
(ECIES, X25519, RSA), a later cryptographically relevant quantum computer can
open every harvested envelope. Web2 unlockables and “encrypted URI” schemes
have the same problem once the blob is durable.

ACE’s answer is **KEM-encrypted NFT storage**, not a privacy sticker on a URI.

## Product Rule

**Post-quantum sealed content is first-class.** Default encrypted unlockables
use ACE-GF **acegf-hybrid-kem-v3**:

- **X25519** (classical ECDH) **and**
- **ML-KEM-768** (FIPS 203)
- wrapping an **AES-256-GCM** payload

The hybrid wrap is so a break of elliptic-curve ECDH does not by itself reveal
the payload. Do not mint new confidential NFTs as X25519-only. Classical-only
decrypt remains for old ciphertexts elsewhere in ACE-GF; new NFT builders
should use hybrid v3.

## Encrypted NFTs As A Storage And Messaging Layer

An encrypted NFT is an item whose payload is ciphertext stored in chain state.
The item records who owns it, what kind of content it carries, and a commitment
to that content; only the holder of the recipient's decryption keys can read
it. The same primitive serves three uses:

- **Storage:** an account mints an item to itself, sealed to its own keys.
- **Messaging:** an account mints an item to another account, sealed to the
  recipient's keys.
- **Delivery of signed documents:** for example a verifiable credential sent
  by an issuer to a holder (see [Verifiable credentials](VERIFIABLE_CREDENTIALS.md)).

### Keys

Ownership and decryption use different keys:

| Purpose | Key |
| --- | --- |
| Owner of the item | The account's `id_com` |
| Decryption | An X25519 key pair and an ML-KEM-768 key pair derived from the ACE-GF identity |
| Signing the mint, transfer or burn | The account's authorization key (Ed25519 or ML-DSA-44) |

A recipient shares its public encryption keys off chain on a **contact card**:
the `id_com`, the X25519 public key and the ML-KEM-768 encapsulation key
(Base64), with an optional hash of the encapsulation key that both sides can
compare to detect a substituted card.

### Sealing

The sender's wallet seals the plaintext with ACE-GF `acegf-hybrid-kem-v3`:

1. A random 32-byte content key encrypts the plaintext with AES-256-GCM.
2. The content key is wrapped under a key derived with HKDF-SHA256 from three
   shared secrets: an ephemeral X25519 agreement with the recipient, an
   ML-KEM-768 encapsulation to the recipient, and a static X25519 agreement
   between the sender's and the recipient's long-term keys.
3. The envelope is a JSON object carrying the wrap, the ciphertext, the
   sender's X25519 public key and the recipient's key identifiers.

Recovering the content key requires both the X25519 and the ML-KEM-768 secrets,
so breaking either scheme alone does not open the envelope. The static
agreement binds the envelope to the sender's X25519 key: an envelope whose
sender field is replaced does not decrypt.

### Minting And Reading

1. The sender creates a collection it controls. Its id is
   `SHA-256("ace-nft-collection-v1:" || creator id_com || seed)`, so no other
   account can create a collection under that id, and only the collection's
   authority can mint into it. The collection must set the
   "encrypted payloads allowed" flag (4).
2. The sender mints with `MintUniqueEncrypted` (`ace_buildNftMintUniqueEncrypted`,
   then `ace_submitSignedPayload`), naming the recipient's `id_com` and
   supplying the envelope (at most 524,288 bytes), a 32-byte
   `content_commitment`, whether that commitment binds the plaintext (0) or
   the envelope (1), a content kind of up to 32 bytes, and a URI of up to 512
   bytes.
3. The recipient's wallet lists its items with `ace_getNftsByOwner`, reads each
   item's kind and encryption label with `ace_getNft`, fetches the envelope
   with `ace_getNftPayload`, decrypts it locally and checks the commitment.

Recognized content kinds include `message`, `file`, `contact_card`, `profile`,
`image`, `pdf`, `video`, `vc-credential` and `vc-presentation`; other short
labels are stored as given.

The reference web wallet on the testnet RPC home page builds on this: an
encrypted mailbox (one collection per sender, from which it mints messages to
recipients), encrypted file storage (files minted to the owner's own account,
with the file name and media type inside the ciphertext), and encrypted
contacts and contact profile. Its message plaintext names the sender, the
recipient and the hash of the recipient's ML-KEM key, so the receiving wallet
can flag a message sealed to keys other than its own.

### Transferability

- Collection flag 1 (transferable) allows transfers; flag 2 (burnable) allows
  the owner to burn.
- Item flag 1 marks an item soulbound. Every item in a collection without the
  transferable flag is soulbound regardless of the item flag. The reference
  wallet's mailbox, file, contact and credential collections are not
  transferable, so their items are soulbound.
- Transferring an encrypted item changes the owner only. The chain does not
  re-encrypt, so the envelope stays sealed to the recipient named at mint and
  a later owner cannot decrypt it.
- Mints and transfers to an account pass its inbound policy: an account can
  restrict credits, including NFTs, to an allowlist of senders or refuse
  third-party credits altogether.

### Fees

An encrypted mint pays the flat transaction fee plus a storage fee of 1,000
base units per envelope byte.

### Security Properties And Limits

- **Metadata is public.** The collection authority (the sender), the recipient,
  the time of the mint, the envelope size, the content kind and the URI are
  visible to everyone.
- **The commitment is public.** When it binds the plaintext, anyone holding a
  candidate plaintext can confirm a guess. Bind the envelope instead when the
  plaintext is guessable and must not be confirmable.
- **The chain does not inspect envelopes.** It enforces the size limit and the
  collection flags; it does not check that an envelope is well formed or sealed
  to the recipient's keys. Recipients must treat a payload that fails to
  decrypt as invalid.
- **Burning deletes the envelope.** The burn instruction names the stored
  envelope length and pays the storage fee for those bytes. A length that does
  not match is rejected before anything is deleted. The burned record stays,
  marked burned, with no owner and no payload.
- **Sender binding is classical.** Confidentiality relies on X25519 and
  ML-KEM-768 together; the binding to the sender's key rests on X25519 alone.
- **Content is on chain only.** Off-chain blobs referenced by URI are not part
  of the encrypted-mint path; large files must fit the 512 KiB envelope limit.

### Current State

`MintUniqueEncrypted`, transfer and burn are part of the native NFT program and
are in use on the shared testnet by the reference wallet. Sealed-mnemonic
(SA2) items are a separate encryption mode and are refused outside `devnet`
builds (see below).

## Portability, Not Affiliation

EVM- or Solana-shaped metadata views exist so developers can reuse familiar
wallet/explorer patterns. They are **not** “ERC-721 on an Ethereum L2,”
“Metaplex-certified,” or source-chain NFT identity. Settlement is an ACE native
object. See [N-VM portability](NVM_PORTABILITY_NOT_ECOSYSTEM_AFFILIATION.md).

## JSON-RPC

- `ace_getNftCollection`
- `ace_getNft`
- `ace_getNftPayload`
- `ace_getNftsByOwner`
- `ace_getVadarSa2Payload` — SA2 (sealed mnemonic) payload lookup by DiscoveryID and owner-bound collection id

On the public / non-`devnet` node, **on-chain SA2 (sealed mnemonic in NFT
history) is refused**. Wallets should keep SA2 material local. Call
`ace_getRpcCapabilities` (`native_nft`, `pq_sealed_nft`).

## Limits (Honest)

- Phase 1 keeps attachments on-chain and size-capped (see capability notes).
- Who pays for large archival blobs is an open product question.
- Co-owned / joint-certificate profiles are scene hooks, not a finished
  multisig NFT standard.

See also: [RPC methods](RPC_METHODS.md).
