// Encrypts envelopes with the wasm package (ace-te-wasm/pkg, built by scripts/build-wasm.sh, which the
// Portal ships unchanged) under Node.js
// and writes tests/fixtures/wasm_envelopes.json for the native check (tests/wasm_fixture.rs).
// It also checks that k comes from crypto.getRandomValues only: one 32-byte call per
// envelope, a failure when that function is missing or throws, and no other randomness
// import in the wasm module or Math.random in the glue code.
//
//   node ace-te-wasm/tests/wasm_fixture.mjs
import assert from "node:assert/strict";
import { readFile, writeFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const pkg = join(here, "../pkg");
const wasmBytes = await readFile(join(pkg, "ace_te_bg.wasm"));
const glue = await readFile(join(pkg, "ace_te.js"), "utf8");
const te = await import(join(pkg, "ace_te.js"));
await te.default({ module_or_path: wasmBytes });

// The glue's only import that touches randomness is crypto.getRandomValues.
assert.ok(!/Math\.random/.test(glue), "glue code uses Math.random");
const randomImports = WebAssembly.Module.imports(new WebAssembly.Module(wasmBytes)).filter((i) =>
  /random|crypto/i.test(i.name),
);
assert.deepEqual(
  randomImports.map((i) => i.name.replace(/_[0-9a-f]{16}$/, "")),
  ["__wbg_getRandomValues"],
);

// encrypt_envelope takes only a VerifiedCommittee handle: verify the
// seven-member encryptionTarget proof that tests/committee_proof.rs writes.
const proof = JSON.parse(await readFile(join(here, "fixtures/committee_proof.json"), "utf8"));
const committee = te.verify_committee_proof(
  JSON.stringify(proof.encryptionTarget.checkpoint),
  JSON.stringify(proof.encryptionTarget.pages),
  BigInt(proof.nowMs),
);
assert.equal(JSON.parse(committee.committeeJson()).n, 7);
// Committee JSON is not accepted in place of the handle.
assert.throws(() =>
  te.encrypt_envelope(committee.committeeJson(), new Uint8Array(32), 1n, 0, new Uint8Array(1)),
);
const hex = (u8) => Buffer.from(u8).toString("hex");

// Record every crypto.getRandomValues call while delegating to the real CSPRNG.
const realCrypto = globalThis.crypto;
const calls = [];
const recording = {
  getRandomValues(buf) {
    calls.push(buf.length);
    return realCrypto.getRandomValues(buf);
  },
};
Object.defineProperty(globalThis, "crypto", { value: recording, configurable: true, writable: true });

const payer = Uint8Array.from({ length: 32 }, (_, i) => 0xa0 ^ i);
const cases = [
  { nonce: 5n, sizeBucket: 0, payload: new TextEncoder().encode("inner transaction bytes") },
  { nonce: 5n, sizeBucket: 0, payload: new TextEncoder().encode("inner transaction bytes") },
  { nonce: 6n, sizeBucket: 1, payload: Uint8Array.from({ length: 1500 }, (_, i) => i & 0xff) },
];
const envelopes = cases.map((c) => {
  const before = calls.length;
  const sealed = te.encrypt_envelope(committee, payer, c.nonce, c.sizeBucket, c.payload);
  assert.deepEqual(calls.slice(before), [32], "k must come from one 32-byte getRandomValues call");
  // The fee's envelope byte count is known before encryption.
  assert.equal(committee.envelopeLen(c.sizeBucket), sealed.envelope.length);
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
assert.notEqual(envelopes[0].envelope, envelopes[1].envelope, "identical inputs gave identical envelopes");

// No fallback: without a working crypto.getRandomValues the call fails.
for (const broken of [
  {},
  {
    getRandomValues() {
      throw new Error("unavailable");
    },
  },
]) {
  globalThis.crypto = broken;
  assert.throws(() => te.encrypt_envelope(committee, payer, 7n, 0, new Uint8Array(1)), /getRandomValues/);
}
globalThis.crypto = realCrypto;

await writeFile(
  join(here, "fixtures/wasm_envelopes.json"),
  JSON.stringify({ generator: "ace-te-wasm/pkg", envelopes }, null, 2) + "\n",
);
console.log(`ok: ${envelopes.length} envelopes, getRandomValues calls ${JSON.stringify(calls)}`);
