import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import {
  checkIssuerDomain,
  encodeApplyTrustedIssuer,
  issuerApplicationPossessionMessage,
  issuerProofFile,
} from "../src/issuer.ts";

// Written by ace-engine/tests/vc_issuer_application_golden.rs, whose engine accepts the transaction it describes.
const fixture = JSON.parse(
  readFileSync(new URL("../../../ace-engine/tests/fixtures/vc_issuer_application.fixture.json", import.meta.url), "utf8"),
);
const hex = (s: string) => Uint8Array.from(Buffer.from(s, "hex"));
const toHex = (b: Uint8Array) => Buffer.from(b).toString("hex");

test("possession message matches the engine", async () => {
  const msg = await issuerApplicationPossessionMessage(
    fixture.chain_id,
    hex(fixture.applicant_hex),
    new TextEncoder().encode(fixture.profile),
    fixture.nonce,
  );
  assert.equal(toHex(msg), fixture.possession_message_hex);
});

test("application payload matches the engine", () => {
  const payload = encodeApplyTrustedIssuer({
    nonce: fixture.nonce,
    issuerPubkey: hex(fixture.issuer_pubkey_hex),
    possessionSignature: hex(fixture.possession_signature_hex),
    profile: new TextEncoder().encode(fixture.profile),
  });
  assert.equal(toHex(payload), fixture.payload_hex);
});

const KEY = fixture.issuer_pubkey_hex as string;
const served = (body: unknown, status = 200) =>
  (async () => new Response(typeof body === "string" ? body : JSON.stringify(body), { status })) as typeof fetch;

test("domain check reads the proof file from the domain, without redirects", async () => {
  let seen: { url: string; init?: RequestInit } | undefined;
  const fetchImpl = (async (url: string, init?: RequestInit) => {
    seen = { url, init };
    return new Response(JSON.stringify(issuerProofFile(122766, KEY)));
  }) as typeof fetch;
  assert.deepEqual(await checkIssuerDomain("bank.example.com", 122766, KEY, fetchImpl), { ok: true });
  assert.equal(seen?.url, "https://bank.example.com/.well-known/ace-vc-issuer.json");
  assert.equal(seen?.init?.redirect, "error");
});

test("domain check fails for another key, another chain, a bad file or an unreachable file", async () => {
  const other = issuerProofFile(122766, "11".repeat(32));
  assert.equal((await checkIssuerDomain("bank.example.com", 122766, KEY, served(other))).ok, false);
  assert.equal((await checkIssuerDomain("bank.example.com", 122776, KEY, served(issuerProofFile(122766, KEY)))).ok, false);
  assert.equal((await checkIssuerDomain("bank.example.com", 122766, KEY, served("<html>"))).ok, false);
  assert.equal((await checkIssuerDomain("bank.example.com", 122766, KEY, served({}, 404))).ok, false);
  const unreachable = (async () => {
    throw new TypeError("Failed to fetch");
  }) as typeof fetch;
  assert.equal((await checkIssuerDomain("bank.example.com", 122766, KEY, unreachable)).ok, false);
});

test("domain check refuses anything but a host name", async () => {
  const never = (async () => {
    throw new Error("must not fetch");
  }) as typeof fetch;
  for (const domain of ["evil.com/@bank.example.com", "bank.example.com:8443", "https://bank.example.com", "localhost"]) {
    assert.equal((await checkIssuerDomain(domain, 122766, KEY, never)).ok, false, domain);
  }
});

test("domain check stops reading an oversized or endless proof file and bounds the wait", async () => {
  let pulled = 0;
  let init: RequestInit | undefined;
  const endless = (async (_url: string, i?: RequestInit) => {
    init = i;
    const chunk = new TextEncoder().encode(" ".repeat(1024));
    return new Response(new ReadableStream({ pull: (c) => (pulled++, c.enqueue(chunk)) }));
  }) as typeof fetch;
  const result = await checkIssuerDomain("bank.example.com", 122766, KEY, endless);
  assert.equal(result.ok, false);
  assert.match((result as { reason: string }).reason, /larger than 4096 bytes/);
  assert.ok(pulled <= 6, `read ${pulled} KiB`);
  assert.ok(init?.signal instanceof AbortSignal);
});
