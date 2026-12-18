/**
 * Issue verifiable credentials from a server: an institution's backend signs a credential with its trusted-issuer key
 * and delivers it to the holder's ACE account as an encrypted NFT, which the holder's wallet picks up (ace-portal,
 * Credentials page, holder inbox).
 *
 * The credential format is ace-vc (Rust) and ace-portal/src/lib/vc: `tests/fixtures/issued_credential.fixture.json` of
 * ace-vc fixes it, and this SDK's tests reproduce that fixture byte for byte. The issuer key is the one the wallet
 * registered with (`issuer.html`, ace-sdk/vc `issuer.ts`): the same ACE-GF identity derives it here.
 *
 * Node only: Ed25519 and SHA-256 come from node:crypto; the account and the encryption come from the ACE-GF wasm
 * (`@acechain/ace-account/node`). The mnemonic is read once to open the identity and is never logged.
 */
import { createHash, createPrivateKey, createPublicKey, randomBytes, sign, verify } from "node:crypto";
import { AceNativeAccount, defaultWasmDir, loadAceGf, type AcegfIdentity, type AceNativeConfig } from "@acechain/ace-account/node";

// ---------------------------------------------------------------------------------------------------------------
// Credential format (ace-vc)

export type ClaimEntry = { id: string; value: unknown };
export type ClaimCommitment = { id: string; commitment: string };
export type ClaimSalt = { id: string; salt: string };

export type VerifiableCredential = {
  "@context": string[];
  id: string;
  type: string[];
  issuer: string;
  validFrom: string;
  validUntil?: string;
  credentialSubject: { id: string; claimCommitments: ClaimCommitment[]; claimRoot: string };
  proof: {
    type: string;
    cryptosuite: string;
    created: string;
    verificationMethod: string;
    proofPurpose: string;
    proofValue: string;
  };
};

export type IssuedCredentialBundle = {
  credential: VerifiableCredential;
  claimSalts: ClaimSalt[];
  claimValues: ClaimEntry[];
};

/** Public institution profile, as filed with the issuer application (`issuer.html`). */
export type InstitutionProfile = { type: string; name: string; domain: string; branch?: string; country?: string };

const DID_METHOD_PREFIX = "did:ace:v1:";
const RFC3339_UTC = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/;
const enc = new TextEncoder();
const CLAIM_DOMAIN = enc.encode("ace-vc-claim-v1");
const ROOT_DOMAIN = enc.encode("ace-vc-claim-root-v1");
const VC_DI_DOMAIN = enc.encode("ace-vc-di-v1");
/** PKCS#8 DER prefix of an Ed25519 private key; the 32-byte seed follows. */
const ED25519_PKCS8_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");

const sha256 = (...parts: Uint8Array[]) => {
  const hash = createHash("sha256");
  for (const part of parts) hash.update(part);
  return new Uint8Array(hash.digest());
};
const hex = (bytes: Uint8Array) => Buffer.from(bytes).toString("hex");
const byId = (a: { id: string }, b: { id: string }) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0);

function ed25519Key(seed: Uint8Array) {
  if (seed.length !== 32) throw new Error("Ed25519 seed must be 32 bytes");
  return createPrivateKey({ key: Buffer.concat([ED25519_PKCS8_PREFIX, seed]), format: "der", type: "pkcs8" });
}

/** `did:ace:v1:<Ed25519 public key hex>` of a 32-byte issuer seed. */
export function didFromSeed(seed: Uint8Array): string {
  const spki = createPublicKey(ed25519Key(seed)).export({ format: "der", type: "spki" });
  return `${DID_METHOD_PREFIX}${hex(spki.subarray(spki.length - 32))}`;
}

/** RFC 8785 restricted as in ace-vc `jcs.rs`: safe integers only, keys sorted by UTF-16 code units. */
export function canonicalize(value: unknown): string {
  if (value === null) return "null";
  if (typeof value === "boolean") return value ? "true" : "false";
  if (typeof value === "number") {
    if (!Number.isSafeInteger(value)) throw new Error("JSON numbers in ACE VC canonicalization must be safe integers");
    return String(value);
  }
  if (typeof value === "string") {
    let out = '"';
    for (const ch of value) {
      const code = ch.codePointAt(0)!;
      if (code >= 0xd800 && code <= 0xdfff) throw new Error("lone surrogate in ACE VC canonicalization");
      if (ch === '"') out += '\\"';
      else if (ch === "\\") out += "\\\\";
      else if (ch === "\b") out += "\\b";
      else if (ch === "\f") out += "\\f";
      else if (ch === "\n") out += "\\n";
      else if (ch === "\r") out += "\\r";
      else if (ch === "\t") out += "\\t";
      else if (code < 0x20) out += `\\u${code.toString(16).padStart(4, "0")}`;
      else out += ch;
    }
    return `${out}"`;
  }
  if (Array.isArray(value)) return `[${value.map(canonicalize).join(",")}]`;
  if (typeof value === "object") {
    // Only a plain object. `Object.keys` sees no own enumerable properties on a
    // Date, Map, Set or class instance, so every one of them canonicalized to
    // "{}": the claim commitment, the claim root and the issuer's signature
    // came out identical for every value, and the credential bound nothing.
    // The Rust side cannot hit this because `commit_claim` takes a
    // `serde_json::Value`; here the claim value is `unknown`, so reject it.
    const proto = Object.getPrototypeOf(value);
    if (proto !== Object.prototype && proto !== null) {
      throw new Error(
        `unsupported value in ACE VC canonicalization: ${value.constructor?.name ?? "non-plain object"}; ` +
          "pass JSON data (for a date, an ISO 8601 string)",
      );
    }
    const obj = value as Record<string, unknown>;
    return `{${Object.keys(obj).sort().map((k) => `${canonicalize(k)}:${canonicalize(obj[k])}`).join(",")}}`;
  }
  throw new Error(`unsupported JSON value type: ${typeof value}`);
}

function commitClaim(id: string, value: unknown, salt: Uint8Array): string {
  const zero = new Uint8Array([0]);
  return hex(sha256(CLAIM_DOMAIN, enc.encode(id), zero, salt, zero, enc.encode(canonicalize(value))));
}

function claimRoot(commitments: ClaimCommitment[]): string {
  const parts: Uint8Array[] = [ROOT_DOMAIN];
  for (const c of [...commitments].sort(byId)) parts.push(enc.encode(c.id), new Uint8Array([0]), Buffer.from(c.commitment, "hex"));
  return hex(sha256(...parts));
}

export type IssueOptions = {
  /** Holder DID, `did:ace:v1:…` (the holder's ACE-GF Ed25519 key; see `recipientFromContactCard`). */
  subjectDid: string;
  claims: ClaimEntry[];
  /** RFC 3339 UTC, e.g. `2026-12-01T00:00:00Z`. */
  validFrom: string;
  validUntil?: string;
  /** Credential id, e.g. `urn:ace:vc:<uuid>`. */
  id: string;
  /** Proof creation time, RFC 3339 UTC. */
  created: string;
  /** Salt for a claim; random by default. Tests pass fixed salts. */
  salt?: (claimId: string) => Uint8Array;
};

/** Sign a credential with the issuer's 32-byte Ed25519 seed. Claim values are salted and committed; none is in clear. */
export function issueCredential(issuerSeed: Uint8Array, o: IssueOptions): IssuedCredentialBundle {
  for (const t of [o.validFrom, o.validUntil, o.created]) {
    if (t !== undefined && !RFC3339_UTC.test(t)) throw new Error(`times must be RFC 3339 UTC seconds, e.g. 2031-12-01T23:59:59Z: ${t}`);
  }
  if (o.validUntil !== undefined && o.validUntil <= o.validFrom) throw new Error("validUntil must be after validFrom");
  if (!o.subjectDid.startsWith(DID_METHOD_PREFIX) || !/^[0-9a-f]{64}$/.test(o.subjectDid.slice(DID_METHOD_PREFIX.length))) {
    throw new Error(`invalid holder DID: ${o.subjectDid}`);
  }
  const seen = new Set<string>();
  const commitments: ClaimCommitment[] = [];
  const salts: ClaimSalt[] = [];
  for (const claim of o.claims) {
    if (seen.has(claim.id)) throw new Error(`duplicate claim id ${claim.id}`);
    seen.add(claim.id);
    const salt = o.salt ? o.salt(claim.id) : randomBytes(32);
    if (salt.length !== 32) throw new Error("salt must be 32 bytes");
    commitments.push({ id: claim.id, commitment: commitClaim(claim.id, claim.value, salt) });
    salts.push({ id: claim.id, salt: hex(salt) });
  }
  commitments.sort(byId);
  salts.sort(byId);
  const issuer = didFromSeed(issuerSeed);
  const credential: VerifiableCredential = {
    "@context": ["https://www.w3.org/ns/credentials/v2", "https://acechain.io/ns/vc/v1"],
    id: o.id,
    type: ["VerifiableCredential", "AcePersonIdentificationData", "eu.europa.ec.eudi.pid.1"],
    issuer,
    validFrom: o.validFrom,
    ...(o.validUntil ? { validUntil: o.validUntil } : {}),
    credentialSubject: { id: o.subjectDid, claimCommitments: commitments, claimRoot: claimRoot(commitments) },
    proof: {
      type: "DataIntegrityProof",
      cryptosuite: "eddsa-jcs-2022-ace-vc-v2",
      created: o.created,
      verificationMethod: `${issuer}#key-1`,
      proofPurpose: "assertionMethod",
      proofValue: "",
    },
  };
  // The signed document is the credential with its proof options, without `proofValue` (ace-vc `unsigned_credential_json`).
  const { proofValue: _proofValue, ...proofOptions } = credential.proof;
  const input = sha256(VC_DI_DOMAIN, enc.encode(canonicalize({ ...credential, proof: proofOptions })));
  credential.proof.proofValue = hex(sign(null, input, ed25519Key(issuerSeed)));
  return { credential, claimSalts: salts, claimValues: o.claims };
}

/** The NFT plaintext a holder's wallet opens (`VcCredentialNftPayload` in ace-portal `lib/vc/institution.ts`). */
export function credentialNftPlaintext(
  bundle: IssuedCredentialBundle,
  issuerProfile: InstitutionProfile | null,
  issuedAt: string,
): Uint8Array {
  return enc.encode(
    JSON.stringify({ v: 1, content_type: "vc-credential", issued_at: issuedAt, bundle, issuer_profile: issuerProfile }),
  );
}

// ---------------------------------------------------------------------------------------------------------------
// Holder

/** Where a credential goes: the holder's account, DID and encryption keys (Base64, as on the contact card). */
export type CredentialRecipient = { idCom: string; subjectDid: string; x25519: string; xkem: string };

/** Prefix of every wallet generic-message signature (`GENERIC_MESSAGE_PREFIX`, ace-portal `lib/genericMessage.ts`). */
const GENERIC_MESSAGE_PREFIX = enc.encode("ace/msg/v1\0");
/** SubjectPublicKeyInfo DER prefix of an Ed25519 public key; the 32-byte key follows. */
const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

/**
 * What the holder key signs on its own contact card (as a wallet generic message):
 * SHA-256("ace-vc-card-binding-v1" || 0 || id_com || 0 || x25519_b64 || 0 || xkem_b64); ace-portal
 * `cardBindingInput` is the same. Without it anyone passing the card on could swap in their own encryption keys and read
 * the credential, which goes on chain sealed for those keys.
 */
export function cardBindingInput(idCom: string, x25519B64: string, xkemB64: string): Uint8Array {
  const zero = new Uint8Array([0]);
  return sha256(
    enc.encode("ace-vc-card-binding-v1"), zero, Buffer.from(idCom, "hex"), zero, enc.encode(x25519B64), zero, enc.encode(xkemB64),
  );
}

/**
 * Read a holder's contact card, the JSON a wallet shares: the bare pack the wallet's Copy button gives, `{ ace_crypto }`
 * or `{ profile: { ace_crypto } }`. The holder DID is the card's `ace_ed25519` alias, and its `ace_ed25519_sig` alias
 * must sign the card's account and encryption keys (`cardBindingInput`).
 */
export function recipientFromContactCard(card: string | object): CredentialRecipient {
  const raw = (typeof card === "string" ? JSON.parse(card) : card) as Record<string, unknown>;
  const profile = (raw.profile && typeof raw.profile === "object" ? raw.profile : raw) as Record<string, unknown>;
  const pack = ("id_com" in profile ? profile : profile.ace_crypto) as
    | { id_com?: string; x25519_b64?: string; xkem_b64?: string; aliases?: Record<string, string> }
    | undefined;
  const idCom = String(pack?.id_com ?? "").replace(/^0x/i, "").toLowerCase();
  const ed25519 = String(pack?.aliases?.ace_ed25519 ?? "").replace(/^0x/i, "").toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(idCom)) throw new Error("The contact card has no ACE account (ace_crypto.id_com).");
  if (!/^[0-9a-f]{64}$/.test(ed25519)) throw new Error("The contact card has no credential key (ace_ed25519 alias).");
  if (!pack?.x25519_b64 || !pack.xkem_b64) throw new Error("The contact card has no encryption keys.");
  const sig = String(pack.aliases?.ace_ed25519_sig ?? "").replace(/^0x/i, "");
  const signed =
    /^[0-9a-f]{128}$/i.test(sig) &&
    verify(
      null,
      Buffer.concat([GENERIC_MESSAGE_PREFIX, cardBindingInput(idCom, pack.x25519_b64, pack.xkem_b64)]),
      createPublicKey({ key: Buffer.concat([ED25519_SPKI_PREFIX, Buffer.from(ed25519, "hex")]), format: "der", type: "spki" }),
      Buffer.from(sig, "hex"),
    );
  if (!signed) {
    throw new Error("The contact card's keys are not signed by its credential key (ace_ed25519_sig); ask for a fresh card.");
  }
  return { idCom, subjectDid: `${DID_METHOD_PREFIX}${ed25519}`, x25519: pack.x25519_b64, xkem: pack.xkem_b64 };
}

// ---------------------------------------------------------------------------------------------------------------
// The issuer

type IssuerWasm = {
  acegf_ed25519_sign_wasm: (mnemonic: string, passphrase: string, message: Uint8Array) => string;
  acegf_encrypt_for_recipient_pq_v2_wasm: (
    mnemonic: string,
    passphrase: string,
    x25519B64: string,
    xkemB64: string,
    nonceB64: string,
    plaintext: Uint8Array,
  ) => string;
};

/** The wallet's issuer key: SHA-256("ace:vc:issuer-seed:v1" || its ACE-GF Ed25519 signature over "ace:vc:issuer-key:v1"). */
export function issuerSeedFromSignature(signature: Uint8Array): Uint8Array {
  if (signature.length !== 64) throw new Error("issuer key derivation needs a 64-byte signature");
  return sha256(enc.encode("ace:vc:issuer-seed:v1"), signature);
}

/** The seed of the mailbox collection the Portal issuer also delivers from: SHA-256("ace-portal-mail-v1:" || id_com). */
export function mailCollectionSeed(idCom: string): string {
  return hex(sha256(enc.encode("ace-portal-mail-v1:"), Buffer.from(idCom, "hex")));
}

/**
 * The id of the collection `creatorIdCom` creates from `seed`, as the chain derives it (ace-n-vm `user_collection_id`):
 * SHA-256("ace-nft-collection-v1:" || creator id_com || seed). No other account can create a collection under it.
 */
export function userCollectionId(creatorIdCom: string, seed: string): string {
  return hex(sha256(enc.encode("ace-nft-collection-v1:"), hex32(creatorIdCom, "creator id_com"), hex32(seed, "collection seed")));
}

/** The issuer's mailbox collection, the one the Portal issuer also delivers from. */
export function mailCollectionId(idCom: string): string {
  return userCollectionId(idCom, mailCollectionSeed(idCom));
}

/**
 * NFT program payloads, encoded here rather than taken from `ace_buildNft*`: the account signs whatever bytes it is
 * given, so bytes from an RPC server could be any transaction (a transfer of the issuer's funds). The layout is
 * `ace_n_vm::svm::programs` (`[0x20][program id][n][accounts…][instruction]`); ace-n-vm's `nft_payload_golden` test
 * fixes it.
 */
const NFT_PROGRAM_ID = new Uint8Array(32).fill(0).map((_, i) => (i === 31 ? 3 : 0));
const OP_SVM_INVOKE = 0x20;
const STANDARD_UNIQUE721 = 0;

const u16le = (n: number) => Buffer.from([n & 0xff, (n >> 8) & 0xff]);
const u32le = (n: number) => { const b = Buffer.alloc(4); b.writeUInt32LE(n); return b; };

function nftInvokePayload(accounts: Uint8Array[], data: Uint8Array): Uint8Array {
  return Buffer.concat([Buffer.from([OP_SVM_INVOKE]), NFT_PROGRAM_ID, Buffer.from([accounts.length]), ...accounts, data]);
}

function hex32(value: string, what: string): Buffer {
  const clean = value.replace(/^0x/i, "").toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(clean)) throw new Error(`${what} must be 32 bytes of hex`);
  return Buffer.from(clean, "hex");
}

/** CreateCollection (`0x00`), as `build_nft_create_collection_payload`; `collectionId` is `userCollectionId(signer, seed)`. */
export function nftCreateCollectionPayload(o: { collectionId: string; seed: string; flags: number; name: string; symbol: string; baseUri: string }): Uint8Array {
  const [name, symbol, uri] = [o.name, o.symbol, o.baseUri].map((t) => Buffer.from(t, "utf8"));
  const data = Buffer.concat([
    Buffer.from([0x00, STANDARD_UNIQUE721]), u16le(o.flags), u16le(name!.length), u16le(symbol!.length), u16le(uri!.length),
    name!, symbol!, uri!,
  ]);
  return nftInvokePayload([hex32(o.collectionId, "collection id"), hex32(o.seed, "collection seed")], data);
}

/** MintUniqueEncrypted (`0x11`), as `build_nft_mint_unique_encrypted_payload`. */
export function nftMintUniqueEncryptedPayload(o: {
  collectionId: string;
  to: string;
  itemFlags: number;
  uri: string;
  contentCommitment: string;
  commitmentBinds: number;
  kind: string;
  envelope: Uint8Array;
}): Uint8Array {
  const [uri, kind] = [o.uri, o.kind].map((t) => Buffer.from(t, "utf8"));
  const data = Buffer.concat([
    Buffer.from([0x11, o.itemFlags, o.commitmentBinds]), u16le(uri!.length), uri!,
    hex32(o.contentCommitment, "content commitment"), Buffer.from([kind!.length]), kind!,
    u32le(o.envelope.length), o.envelope,
  ]);
  return nftInvokePayload([hex32(o.collectionId, "collection id"), hex32(o.to, "recipient id_com")], data);
}

const COL_FLAG_BURNABLE = 1 << 1;
const COL_FLAG_ENCRYPTED_ALLOWED = 1 << 2;
const ITEM_FLAG_SOULBOUND = 1 << 0;
const COMMITMENT_BINDS_PLAINTEXT = 0;
const MAX_ONCHAIN_ENVELOPE_BYTES = 512 * 1024;

/** The wasm writes ciphertexts as number arrays; the chain stores them as Base64 (ace-portal `compactHybridEnvelopeJson`). */
function compactEnvelope(json: string): string {
  const parsed = JSON.parse(json) as Record<string, unknown>;
  const compact = (o: Record<string, unknown>) => {
    if (Array.isArray(o.ciphertext)) o.ciphertext = Buffer.from(o.ciphertext as number[]).toString("base64");
  };
  if (parsed.blob && typeof parsed.blob === "object") compact(parsed.blob as Record<string, unknown>);
  compact(parsed);
  return JSON.stringify(parsed);
}

/**
 * Encrypt an NFT plaintext to the recipient's X25519 and ML-KEM keys, from the sender's ACE-GF identity, as the
 * envelope the chain stores (ciphertexts in Base64). The holder's wallet opens it with its own identity.
 */
export async function sealForRecipient(
  sender: AcegfIdentity & { wasmDir?: string },
  recipient: Pick<CredentialRecipient, "x25519" | "xkem">,
  plaintext: Uint8Array,
): Promise<Uint8Array> {
  const wasm = (await loadAceGf(sender.wasmDir ?? defaultWasmDir())) as unknown as IssuerWasm;
  const sealed = wasm.acegf_encrypt_for_recipient_pq_v2_wasm(
    sender.mnemonic,
    sender.passphrase,
    recipient.x25519,
    recipient.xkem,
    "",
    plaintext,
  );
  if (typeof sealed !== "string" || sealed.startsWith("error:")) throw new Error(`encryption failed: ${sealed}`);
  const envelope = enc.encode(compactEnvelope(sealed));
  if (envelope.length > MAX_ONCHAIN_ENVELOPE_BYTES) throw new Error("the encrypted credential is too large");
  return envelope;
}

export type IssueToHolder = {
  recipient: CredentialRecipient;
  claims: ClaimEntry[];
  /** RFC 3339 UTC; the credential has no end without it. */
  validUntil?: string;
};

export class AceVcIssuer {
  /** The mnemonic and the issuer seed: `#` fields, so logging or serializing the issuer does not print them. */
  readonly #cfg: AceNativeConfig;
  readonly #seed: Uint8Array;

  private constructor(
    private readonly account: AceNativeAccount,
    cfg: AceNativeConfig,
    seed: Uint8Array,
    /** `did:ace:v1:…` of the issuer key. */
    readonly did: string,
  ) {
    this.#cfg = cfg;
    this.#seed = seed;
  }

  /** Open the institution's ACE-GF identity: its account pays the fees, and it derives the issuer key it registered. */
  static async open(cfg: AceNativeConfig): Promise<AceVcIssuer> {
    const account = await AceNativeAccount.open(cfg);
    const wasm = (await loadAceGf(cfg.wasmDir ?? defaultWasmDir())) as unknown as IssuerWasm;
    const signature = wasm.acegf_ed25519_sign_wasm(cfg.mnemonic, cfg.passphrase, enc.encode("ace:vc:issuer-key:v1"));
    if (signature.startsWith("error:")) throw new Error(`ACE-GF signing failed: ${signature.slice(6)}`);
    const seed = issuerSeedFromSignature(Buffer.from(signature, "base64"));
    return new AceVcIssuer(account, cfg, seed, didFromSeed(seed));
  }

  get idCom(): string {
    return this.account.idCom;
  }

  private async rpc<T>(method: string, params: unknown[]): Promise<T> {
    const response = await fetch(this.#cfg.rpcUrl, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
      signal: AbortSignal.timeout(30_000),
    });
    const body = (await response.json()) as { result?: T; error?: { message?: string } };
    if (body.error) throw new Error(`${method}: ${body.error.message ?? JSON.stringify(body.error)}`);
    return body.result as T;
  }

  /** The registry entry of this issuer key: its public profile. Throws unless the key is an active trusted issuer. */
  async registration(): Promise<{ profile: InstitutionProfile | null }> {
    const key = this.did.slice(DID_METHOD_PREFIX.length);
    const listed = await this.rpc<{ issuers?: { issuer_pubkey_hex: string; active: boolean; profile?: string | null }[] }>(
      "ace_listTrustedIssuers",
      [],
    );
    const entry = listed.issuers?.find((i) => i.issuer_pubkey_hex.toLowerCase() === key && i.active);
    if (!entry) throw new Error(`issuer key ${key} is not an active trusted issuer; register it first (issuer.html)`);
    let profile: InstitutionProfile | null = null;
    try {
      profile = entry.profile ? (JSON.parse(entry.profile) as InstitutionProfile) : null;
    } catch {
      profile = null;
    }
    return { profile };
  }

  private collectionReady: Promise<void> | undefined;

  /**
   * Create the encrypted mailbox collection on first use, once per issuer even when credentials are issued concurrently.
   * The chain refuses a mint by anyone but its authority.
   */
  private ensureCollection(collectionId: string, seed: string): Promise<void> {
    this.collectionReady ??= this.createCollectionIfMissing(collectionId, seed).catch((error) => {
      this.collectionReady = undefined;
      throw error;
    });
    return this.collectionReady;
  }

  private async createCollectionIfMissing(collectionId: string, seed: string): Promise<void> {
    if (await this.rpc<unknown>("ace_getNftCollection", [collectionId])) return;
    await this.account.sendPayload(
      nftCreateCollectionPayload({
        collectionId,
        seed,
        flags: COL_FLAG_BURNABLE | COL_FLAG_ENCRYPTED_ALLOWED,
        name: "ACE Mail",
        symbol: "MAIL",
        baseUri: "ace://mail/",
      }),
    );
  }

  /**
   * Sign a credential for the recipient and deliver it to their account as an encrypted, soulbound NFT. Checks first
   * that this issuer key is an active trusted issuer, so a holder never receives a credential their wallet rejects.
   */
  async issue(o: IssueToHolder): Promise<{ credentialId: string; mintTx: string; bundle: IssuedCredentialBundle }> {
    const { profile } = await this.registration();
    const now = new Date().toISOString().replace(/\.\d{3}Z$/, "Z");
    const bundle = issueCredential(this.#seed, {
      subjectDid: o.recipient.subjectDid,
      claims: o.claims,
      validFrom: now,
      validUntil: o.validUntil,
      id: `urn:ace:vc:${crypto.randomUUID()}`,
      created: now,
    });
    const plaintext = credentialNftPlaintext(bundle, profile, now);
    const envelope = await sealForRecipient(this.#cfg, o.recipient, plaintext);

    const seed = mailCollectionSeed(this.idCom);
    const collectionId = userCollectionId(this.idCom, seed);
    await this.ensureCollection(collectionId, seed);
    const receipt = await this.account.sendPayload(
      nftMintUniqueEncryptedPayload({
        collectionId,
        to: o.recipient.idCom,
        itemFlags: ITEM_FLAG_SOULBOUND,
        uri: `ace://vc-credential/${hex(sha256(plaintext))}`,
        contentCommitment: hex(sha256(plaintext)),
        commitmentBinds: COMMITMENT_BINDS_PLAINTEXT,
        kind: "vc-credential",
        envelope,
      }),
    );
    return { credentialId: bundle.credential.id, mintTx: receipt.hash, bundle };
  }
}
