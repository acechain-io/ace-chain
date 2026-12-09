// Runs envelope_hash of the wasm package (ace-te-wasm/pkg, built by scripts/build-wasm.sh, which the
// Portal ships unchanged) under Node.js on
// tests/fixtures/envelope_hash.json, whose hash the native test tests/envelope_hash.rs checks
// against the node's EncryptedEnvelope::env_hash.
//
//   cargo test --manifest-path ace-te-wasm/Cargo.toml --test envelope_hash
//   node ace-te-wasm/tests/envelope_hash_wasm.mjs
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const pkg = join(here, "../pkg");
const te = await import(join(pkg, "ace_te.js"));
await te.default({ module_or_path: await readFile(join(pkg, "ace_te_bg.wasm")) });

const f = JSON.parse(await readFile(join(here, "fixtures/envelope_hash.json"), "utf8"));
const hash = te.envelope_hash(Uint8Array.from(Buffer.from(f.encoding, "hex")));
assert.equal(Buffer.from(hash).toString("hex"), f.envHash);
console.log("ok: the wasm envelope_hash equals the node's env_hash");
