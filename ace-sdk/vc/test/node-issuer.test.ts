import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { inspect } from "node:util";
import { defaultWasmDir, loadAceGf } from "@acechain/ace-account/node";
import {
  AceVcIssuer,
  canonicalize,
  credentialNftPlaintext,
  didFromSeed,
  issueCredential,
  issuerSeedFromSignature,
  cardBindingInput,
  mailCollectionId,
  nftCreateCollectionPayload,
  nftMintUniqueEncryptedPayload,
  userCollectionId,
  recipientFromContactCard,
  sealForRecipient,
} from "../src/node/issuer.ts";

// Written by ace-vc (Rust): `cargo test -p ace-vc --test issued_credential_golden`.
const g = JSON.parse(readFileSync(new URL("../../../ace-vc/tests/fixtures/issued_credential.fixture.json", import.meta.url), "utf8"));

test("issueCredential reproduces the ace-vc golden credential byte for byte", () => {
  const salts = new Map<string, string>(g.bundle.claimSalts.map((s: { id: string; salt: string }) => [s.id, s.salt]));
  const bundle = issueCredential(Buffer.from(g.issuer_seed_hex, "hex"), {
    subjectDid: g.subject_did,
    claims: g.claims,
    validFrom: g.valid_from,
    validUntil: g.valid_until,
    id: g.id,
    created: g.created,
    salt: (id) => Buffer.from(salts.get(id)!, "hex"),
  });
  assert.equal(canonicalize(bundle), canonicalize(g.bundle));
  assert.equal(bundle.credential.issuer, didFromSeed(Buffer.from(g.issuer_seed_hex, "hex")));
});

test("issueCredential refuses a malformed holder DID, duplicate claims and malformed or inverted times", () => {
  const seed = new Uint8Array(32).fill(1);
  const base = { validFrom: g.valid_from, id: g.id, created: g.created };
  assert.throws(() => issueCredential(seed, { ...base, subjectDid: "did:ace:v1:xyz", claims: [] }), /invalid holder DID/);
  const claims = [{ id: "a", value: 1 }, { id: "a", value: 2 }];
  assert.throws(() => issueCredential(seed, { ...base, subjectDid: g.subject_did, claims }), /duplicate claim id/);
  const one = { ...base, subjectDid: g.subject_did, claims: [] };
  assert.throws(() => issueCredential(seed, { ...one, validUntil: "2031-12-01" }), /RFC 3339/);
  assert.throws(() => issueCredential(seed, { ...one, validUntil: g.valid_from }), /after validFrom/);
});

test("credentialNftPlaintext has the shape the holder wallet parses", () => {
  const profile = { type: "bank", name: "Example Bank", domain: "bank.example.com" };
  const parsed = JSON.parse(new TextDecoder().decode(credentialNftPlaintext(g.bundle, profile, g.created)));
  assert.deepEqual(parsed, { v: 1, content_type: "vc-credential", issued_at: g.created, bundle: g.bundle, issuer_profile: profile });
});

test("recipientFromContactCard reads a wallet contact card whose keys its credential key signed", () => {
  const holder = generateKeyPairSync("ed25519");
  const holderKey = holder.publicKey.export({ format: "der", type: "spki" }).subarray(-32).toString("hex");
  const keys = { id_com: "0x" + "AB".repeat(32), x25519_b64: "eA==", xkem_b64: "eQ==" };
  // ace-portal (lib/vc/institution.test.ts) signs the same bytes for these keys.
  const binding = cardBindingInput("ab".repeat(32), keys.x25519_b64, keys.xkem_b64);
  assert.equal(Buffer.from(binding).toString("hex"), "ec5f926dec8fc7e9a767333e5d94ae0b8c211f3e7a590bb7a6db2327d790d7c3");
  const sig = sign(null, Buffer.concat([Buffer.from("ace/msg/v1\0"), binding]), holder.privateKey).toString("hex");
  const ace_crypto = { ...keys, aliases: { ace_ed25519: holderKey, ace_ed25519_sig: sig } };
  const expected = { idCom: "ab".repeat(32), subjectDid: `did:ace:v1:${holderKey}`, x25519: "eA==", xkem: "eQ==" };
  assert.deepEqual(recipientFromContactCard(JSON.stringify({ profile: { ace_crypto } })), expected);
  assert.deepEqual(recipientFromContactCard({ ace_crypto }), expected);
  // The wallet's Copy button gives the bare pack (FloatingWalletButton `currentCryptoPack`).
  assert.deepEqual(recipientFromContactCard(JSON.stringify({ ...ace_crypto, xkem_hash_b64: "eg==" }, null, 2)), expected);
  assert.throws(() => recipientFromContactCard({ ace_crypto: { ...ace_crypto, aliases: {} } }), /ace_ed25519/);
  // Someone passing the card on swaps in their own encryption keys, or drops the signature.
  assert.throws(() => recipientFromContactCard({ ...ace_crypto, x25519_b64: "ZXZl" }), /not signed/);
  assert.throws(() => recipientFromContactCard({ ...ace_crypto, xkem_b64: "ZXZl" }), /not signed/);
  assert.throws(() => recipientFromContactCard({ ...ace_crypto, aliases: { ace_ed25519: holderKey } }), /not signed/);
});

test("issuer key and mailbox collection derivations", () => {
  assert.equal(
    Buffer.from(issuerSeedFromSignature(new Uint8Array(64).fill(7))).toString("hex"),
    sha256Hex("ace:vc:issuer-seed:v1", new Uint8Array(64).fill(7)),
  );
  // Bound to the issuer's account as the chain binds it, so no other account can create it first.
  const idCom = Buffer.from("11".repeat(32), "hex");
  const seed = Buffer.from(sha256Hex("ace-portal-mail-v1:", idCom), "hex");
  assert.equal(mailCollectionId("11".repeat(32)), sha256Hex("ace-nft-collection-v1:", Buffer.concat([idCom, seed])));
});

test("sealForRecipient produces an envelope the holder's identity opens", async () => {
  const wasm = (await loadAceGf(defaultWasmDir())) as unknown as {
    generate_wasm: (passphrase: string) => unknown;
    acegf_xkem_pubkey_wasm: (mnemonic: string, passphrase: string) => string;
    acegf_decrypt_for_recipient_pq_v2_wasm: (mnemonic: string, passphrase: string, envelope: string) => string;
  };
  const wallet = (raw: unknown) => (typeof raw === "string" ? JSON.parse(raw) : raw) as { mnemonic: string; x25519: string };
  const issuer = wallet(wasm.generate_wasm("issuer-pass"));
  const holder = wallet(wasm.generate_wasm("holder-pass"));
  const xkem = wasm.acegf_xkem_pubkey_wasm(holder.mnemonic, "holder-pass");
  const plaintext = credentialNftPlaintext(g.bundle, null, g.created);

  const envelope = JSON.parse(
    new TextDecoder().decode(
      await sealForRecipient({ mnemonic: issuer.mnemonic, passphrase: "issuer-pass" }, { x25519: holder.x25519, xkem }, plaintext),
    ),
  );
  // The chain stores ciphertexts in Base64; the wallet expands them to byte arrays before decrypting.
  const expand = (o: Record<string, unknown>) => {
    if (typeof o.ciphertext === "string") o.ciphertext = Array.from(Buffer.from(o.ciphertext, "base64"));
  };
  if (envelope.blob) expand(envelope.blob);
  expand(envelope);
  const opened = wasm.acegf_decrypt_for_recipient_pq_v2_wasm(holder.mnemonic, "holder-pass", JSON.stringify(envelope));
  assert.ok(!opened.startsWith("error:"), opened);
  assert.equal(Buffer.from(opened, "base64").toString("utf8"), new TextDecoder().decode(plaintext));
});

function sha256Hex(prefix: string, bytes: Uint8Array): string {
  return createHash("sha256").update(prefix).update(bytes).digest("hex");
}

test("concurrent first issuances create the mailbox collection once", async () => {
  const calls: string[] = [];
  let created = false;
  const issuer = Object.assign(Object.create(AceVcIssuer.prototype), {
    rpc: async (method: string) => {
      calls.push(method);
      await new Promise((r) => setTimeout(r, 5));
      if (method === "ace_getNftCollection") return created ? {} : null;
      return { payload_hex: "00" };
    },
    account: { sendPayload: async () => ((created = true), { hash: "0x" }) },
  }) as unknown as { ensureCollection: (id: string, seed: string) => Promise<void> };
  await Promise.all([issuer.ensureCollection("aa".repeat(32), "bb".repeat(32)), issuer.ensureCollection("aa".repeat(32), "bb".repeat(32))]);
  assert.deepEqual(calls, ["ace_getNftCollection"]);
});

test("NFT payloads are encoded locally, byte for byte as the chain's builders", () => {
  // Written by ace-n-vm (Rust): `cargo test -p ace-n-vm --test nft_payload_golden`.
  const n = JSON.parse(readFileSync(new URL("../../../ace-n-vm/tests/fixtures/nft_mail_payloads.json", import.meta.url), "utf8"));
  const c = n.create_collection;
  assert.equal(
    Buffer.from(nftCreateCollectionPayload({ collectionId: c.collection_id, seed: c.seed, flags: c.flags, name: c.name, symbol: c.symbol, baseUri: c.base_uri })).toString("hex"),
    c.payload_hex,
  );
  assert.equal(userCollectionId(c.creator, c.seed), c.collection_id);
  const m = n.mint_unique_encrypted;
  const mint = nftMintUniqueEncryptedPayload({
    collectionId: m.collection_id,
    to: m.to,
    itemFlags: m.item_flags,
    uri: m.uri,
    contentCommitment: m.content_commitment,
    commitmentBinds: m.commitment_binds,
    kind: m.kind,
    envelope: Buffer.from(m.envelope_hex, "hex"),
  });
  assert.equal(Buffer.from(mint).toString("hex"), m.payload_hex);
});

test("issuing never signs a payload an RPC server built", async () => {
  const methods: string[] = [];
  const signed: Uint8Array[] = [];
  const issuer = Object.assign(Object.create(AceVcIssuer.prototype), {
    rpc: async (method: string) => (methods.push(method), method === "ace_getNftCollection" ? null : { payload_hex: "12" + "ab".repeat(28) }),
    account: { sendPayload: async (p: Uint8Array) => (signed.push(p), { hash: "0x" }) },
  }) as unknown as { ensureCollection: (id: string, seed: string) => Promise<void> };
  await issuer.ensureCollection("c1".repeat(32), "c2".repeat(32));
  assert.ok(!methods.some((m) => m.startsWith("ace_build")), methods.join());
  assert.equal(signed[0]![0], 0x20);
});

test("printing or serializing an issuer does not reveal its mnemonic or issuer seed", async () => {
  const wasm = (await loadAceGf(defaultWasmDir())) as unknown as { generate_wasm: (p: string) => unknown };
  const passphrase = `pp-${crypto.randomUUID()}`;
  const raw = wasm.generate_wasm(passphrase);
  const { mnemonic } = (typeof raw === "string" ? JSON.parse(raw) : raw) as { mnemonic: string };
  const issuer = await AceVcIssuer.open({ mnemonic, passphrase, rpcUrl: "http://127.0.0.1:9", chainId: 122756 });
  for (const text of [inspect(issuer, { depth: 10, showHidden: true }), JSON.stringify(issuer)]) {
    assert.ok(!text.includes(mnemonic) && !text.includes(passphrase), "the issuer printed its secrets");
  }
});

test("canonicalization refuses values that are not plain JSON data", () => {
  // A Date, Map, Set or class instance has no own enumerable properties, so
  // `Object.keys` saw nothing and every one of them canonicalized to "{}".
  // The claim commitment, the claim root and the issuer's signature then came
  // out identical for every value, and the credential bound nothing at all.
  assert.throws(() => canonicalize(new Date("1990-01-01")), /unsupported value/);
  assert.throws(() => canonicalize(new Map([["a", 1]])), /unsupported value/);
  assert.throws(() => canonicalize(new Set([1, 2])), /unsupported value/);
  assert.throws(() => canonicalize(new Uint8Array([1, 2])), /unsupported value/);
  class Holder {
    constructor(readonly value: string) {}
  }
  assert.throws(() => canonicalize(new Holder("x")), /unsupported value/);

  // Plain JSON data still canonicalizes, and distinct values stay distinct.
  assert.equal(canonicalize({ b: 1, a: "x" }), '{"a":"x","b":1}');
  assert.equal(canonicalize(Object.create(null)), "{}");
  assert.notEqual(canonicalize("1990-01-01"), canonicalize("2010-05-05"));
});
