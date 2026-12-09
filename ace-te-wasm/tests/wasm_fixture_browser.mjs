// Encrypts envelopes with the wasm package (ace-te-wasm/pkg, built by scripts/build-wasm.sh,
// which the Portal ships unchanged) in headless
// Chromium and writes tests/fixtures/browser_envelopes.json for the native check
// (tests/wasm_fixture.rs). k must come from one 32-byte crypto.getRandomValues call per
// envelope. Needs Playwright on the module path, for example the Portal's install:
//
//   NODE_PATH=ace-portal/node_modules node ace-te-wasm/tests/wasm_fixture_browser.mjs
import assert from "node:assert/strict";
import { readFile, writeFile } from "node:fs/promises";
import { createRequire } from "node:module";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const { chromium } = createRequire(import.meta.url)("playwright");
const pkg = join(here, "../pkg");
// encrypt_envelope takes only a VerifiedCommittee handle: the page verifies the
// seven-member encryptionTarget proof that tests/committee_proof.rs writes.
const proof = JSON.parse(await readFile(join(here, "fixtures/committee_proof.json"), "utf8"));
const target = {
  checkpoint: JSON.stringify(proof.encryptionTarget.checkpoint),
  pages: JSON.stringify(proof.encryptionTarget.pages),
  nowMs: String(proof.nowMs),
};

const ORIGIN = "https://wallet.test";
const files = {
  "/": ["text/html", "<!doctype html><title>ace-te</title>"],
  "/ace_te.js": ["text/javascript", await readFile(join(pkg, "ace_te.js"))],
  "/ace_te_bg.wasm": ["application/wasm", await readFile(join(pkg, "ace_te_bg.wasm"))],
};

// CHROMIUM_PATH selects an installed browser when Playwright's own build is not downloaded.
const browser = await chromium.launch({ headless: true, executablePath: process.env.CHROMIUM_PATH || undefined });
try {
  const page = await browser.newPage();
  await page.route(`${ORIGIN}/**`, (route) => {
    const file = files[new URL(route.request().url()).pathname];
    return file ? route.fulfill({ contentType: file[0], body: file[1] }) : route.abort();
  });
  await page.goto(`${ORIGIN}/`);
  const result = await page.evaluate(async (target) => {
    const te = await import("/ace_te.js");
    await te.default();
    const committee = te.verify_committee_proof(target.checkpoint, target.pages, BigInt(target.nowMs));
    const calls = [];
    const real = crypto.getRandomValues.bind(crypto);
    crypto.getRandomValues = (buf) => {
      calls.push(buf.length);
      return real(buf);
    };
    const hex = (u8) => Array.from(u8, (b) => b.toString(16).padStart(2, "0")).join("");
    const payer = Uint8Array.from({ length: 32 }, (_, i) => 0xb0 ^ i);
    const cases = [
      { nonce: 9n, sizeBucket: 0, payload: new TextEncoder().encode("browser inner transaction") },
      { nonce: 9n, sizeBucket: 0, payload: new TextEncoder().encode("browser inner transaction") },
      { nonce: 10n, sizeBucket: 2, payload: Uint8Array.from({ length: 5000 }, (_, i) => (i * 7) & 0xff) },
    ];
    const envelopes = cases.map((c) => {
      const sealed = te.encrypt_envelope(committee, payer, c.nonce, c.sizeBucket, c.payload);
      const out = {
        payer: hex(payer),
        nonce: c.nonce.toString(),
        sizeBucket: c.sizeBucket,
        payload: hex(c.payload),
        envelope: hex(sealed.envelope),
        signingMessage: hex(sealed.signingMessage),
      };
      sealed.free();
      return out;
    });
    return { envelopes, calls, userAgent: navigator.userAgent };
  }, target);
  assert.deepEqual(result.calls, [32, 32, 32], "k must come from one 32-byte getRandomValues call per envelope");
  await writeFile(
    join(here, "fixtures/browser_envelopes.json"),
    JSON.stringify({ generator: `ace-te-wasm/pkg in ${result.userAgent}`, envelopes: result.envelopes }, null, 2) +
      "\n",
  );
  console.log(`ok: ${result.envelopes.length} envelopes in headless Chromium`);
} finally {
  await browser.close();
}
