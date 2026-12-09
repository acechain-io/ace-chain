/**
 * Registering as a trusted verifiable-credential issuer on ACE.
 *
 * An institution applies with an `OP_VC_TRUSTED_ISSUER` application that proves possession of its issuer key
 * (`0x61 / 0x0A`, ace-engine `vc_issuer_registry`); the founder account approves or rejects it. The application names
 * the institution's domain in its profile, and the institution shows that it controls the domain by serving the proof
 * file below there. Both the applicant's page (before submitting) and the founder's review read that file; the
 * founder's read is the one that counts, since an applicant's own page can be bypassed.
 *
 * No dependencies: SHA-256 and HTTP come from the platform (WebCrypto, fetch). No key material: the caller signs the
 * possession message with the issuer key.
 */

export const OP_VC_TRUSTED_ISSUER = 0x61;
/** Application with proof of possession of the issuer key, the only form the chain accepts. */
export const VC_SUB_APPLY_ISSUER_PROVEN = 0x0a;
/** Chain cap on the public institution profile an application carries. */
export const MAX_ISSUER_PROFILE_BYTES = 512;

/** Where an institution serves its proof file, under `https://<domain>`. */
export const ISSUER_PROOF_PATH = "/.well-known/ace-vc-issuer.json";

/** The proof file: the issuer keys the domain's owner registers, one per chain. */
export type IssuerProofFile = { issuers: { chain_id: number; pubkey: string }[] };

export type DomainCheck = { ok: true } | { ok: false; reason: string };

const DOMAIN_PATTERN = /^(?=.{3,253}$)([a-z0-9-]+\.)+[a-z]{2,}$/;

function concat(...parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let offset = 0;
  for (const p of parts) {
    out.set(p, offset);
    offset += p.length;
  }
  return out;
}

function u64le(value: number | bigint): Uint8Array {
  const out = new Uint8Array(8);
  new DataView(out.buffer).setBigUint64(0, BigInt(value), true);
  return out;
}

function u32le(value: number): Uint8Array {
  const out = new Uint8Array(4);
  new DataView(out.buffer).setUint32(0, value, true);
  return out;
}

async function sha256(bytes: Uint8Array): Promise<Uint8Array> {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", new Uint8Array(bytes)));
}

/**
 * The 32-byte message the issuer key signs (Ed25519) to prove possession:
 * SHA-256("ace:vc:issuer-application-pop:v1" || chain_id u32 LE || applicant id_com || SHA-256(profile) || nonce u64 LE),
 * where `nonce` is the applying account's transaction nonce.
 */
export async function issuerApplicationPossessionMessage(
  chainId: number,
  applicant: Uint8Array,
  profile: Uint8Array,
  nonce: number | bigint,
): Promise<Uint8Array> {
  if (applicant.length !== 32) throw new Error("applicant id_com must be 32 bytes");
  return sha256(
    concat(
      new TextEncoder().encode("ace:vc:issuer-application-pop:v1"),
      u32le(chainId),
      applicant,
      await sha256(profile),
      u64le(nonce),
    ),
  );
}

/** `0x61 || 0x0A || nonce u64 LE || issuer pubkey (32) || signature (64) [|| profile len u16 LE || profile]`. */
export function encodeApplyTrustedIssuer(args: {
  nonce: number | bigint;
  issuerPubkey: Uint8Array;
  possessionSignature: Uint8Array;
  profile: Uint8Array;
}): Uint8Array {
  if (args.issuerPubkey.length !== 32) throw new Error("issuer pubkey must be 32 bytes");
  if (args.possessionSignature.length !== 64) throw new Error("possession signature must be 64 bytes");
  if (args.profile.length > MAX_ISSUER_PROFILE_BYTES) {
    throw new Error(`Institution details are too long (${args.profile.length} / ${MAX_ISSUER_PROFILE_BYTES} bytes)`);
  }
  // An empty profile has exactly one encoding: no length prefix.
  const profile = args.profile.length
    ? concat(new Uint8Array([args.profile.length & 0xff, args.profile.length >> 8]), args.profile)
    : new Uint8Array(0);
  return concat(
    new Uint8Array([OP_VC_TRUSTED_ISSUER, VC_SUB_APPLY_ISSUER_PROVEN]),
    u64le(args.nonce),
    args.issuerPubkey,
    args.possessionSignature,
    profile,
  );
}

/** The proof file an institution serves for one issuer key on one chain. */
export function issuerProofFile(chainId: number, issuerPubkeyHex: string): IssuerProofFile {
  return { issuers: [{ chain_id: chainId, pubkey: issuerPubkeyHex.replace(/^0x/i, "").toLowerCase() }] };
}

/** A proof file is a few hundred bytes; a larger or slower answer is refused without reading it all. */
const MAX_PROOF_FILE_BYTES = 4096;
const PROOF_FETCH_TIMEOUT_MS = 10_000;

/**
 * Read `https://<domain>/.well-known/ace-vc-issuer.json` and check that it lists `issuerPubkeyHex` for `chainId`.
 * The file must be served directly (no redirect, so it comes from the domain itself) and, since the reading page is on
 * another site, with `Access-Control-Allow-Origin: *`. The domain is the applicant's choice, so the read is bounded:
 * at most 4 KiB within 10 seconds.
 */
export async function checkIssuerDomain(
  domain: string,
  chainId: number,
  issuerPubkeyHex: string,
  fetchImpl: typeof fetch = fetch,
): Promise<DomainCheck> {
  if (!DOMAIN_PATTERN.test(domain)) return { ok: false, reason: `"${domain}" is not a domain name.` };
  const url = `https://${domain}${ISSUER_PROOF_PATH}`;
  const signal = AbortSignal.timeout(PROOF_FETCH_TIMEOUT_MS);
  let response: Response;
  try {
    response = await fetchImpl(url, { redirect: "error", cache: "no-store", credentials: "omit", signal });
  } catch {
    return {
      ok: false,
      reason: `Could not read ${url}. The file must be served over HTTPS at that address, without a redirect, with the header Access-Control-Allow-Origin: *.`,
    };
  }
  if (!response.ok) return { ok: false, reason: `${url} returned HTTP ${response.status}.` };
  let body: Uint8Array;
  try {
    body = await readAtMost(response, MAX_PROOF_FILE_BYTES);
  } catch {
    return { ok: false, reason: `${url} is larger than ${MAX_PROOF_FILE_BYTES} bytes or did not arrive within ${PROOF_FETCH_TIMEOUT_MS / 1000} s.` };
  }
  let file: Partial<IssuerProofFile>;
  try {
    file = JSON.parse(new TextDecoder().decode(body)) as Partial<IssuerProofFile>;
  } catch {
    return { ok: false, reason: `${url} is not valid JSON.` };
  }
  const key = issuerPubkeyHex.replace(/^0x/i, "").toLowerCase();
  const listed = Array.isArray(file?.issuers)
    && file.issuers.some((entry) => entry?.chain_id === chainId && String(entry?.pubkey).toLowerCase() === key);
  return listed
    ? { ok: true }
    : { ok: false, reason: `${url} does not list this issuer key for chain ${chainId}.` };
}

/** The response body, or an error once it exceeds `limit` bytes (the rest is not read). */
async function readAtMost(response: Response, limit: number): Promise<Uint8Array> {
  if (!response.body) return new Uint8Array(await response.arrayBuffer());
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.length;
    if (size > limit) {
      await reader.cancel();
      throw new Error("response too large");
    }
    chunks.push(value);
  }
  const out = new Uint8Array(size);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.length;
  }
  return out;
}
