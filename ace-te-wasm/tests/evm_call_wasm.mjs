// Runs the protected EVM call builder of the wasm package (ace-te-wasm/pkg, built by scripts/build-wasm.sh, which the
// Portal ships unchanged)
// under Node.js on tests/fixtures/evm_calls.json, which the native test write_wasm_fixture
// (tests/evm_call.rs) checks against the node's canonical_evm_payload_from_raw, and requires
// byte-identical payloads, buckets and gas limits.
//
//   cargo test --manifest-path ace-te-wasm/Cargo.toml --test evm_call
//   node ace-te-wasm/tests/evm_call_wasm.mjs
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const pkg = join(here, "../pkg");
const te = await import(join(pkg, "ace_te.js"));
await te.default({ module_or_path: await readFile(join(pkg, "ace_te_bg.wasm")) });

const f = JSON.parse(await readFile(join(here, "fixtures/evm_calls.json"), "utf8"));
const table = JSON.stringify(f.sizeBuckets);
const bytes = (hex) => Uint8Array.from(Buffer.from(hex.replace(/^0x/, ""), "hex"));
const be32 = (value) => bytes(BigInt(value).toString(16).padStart(64, "0"));

for (const c of f.calls) {
  const call = te.build_protected_evm_call(
    bytes(c.to),
    be32(c.valueWei),
    bytes(c.data),
    c.gas == null ? undefined : BigInt(c.gas),
    table,
  );
  assert.equal(Buffer.from(call.payload).toString("hex"), c.payload, c.name);
  assert.equal(call.sizeBucket, c.sizeBucket, c.name);
  assert.equal(call.gasLimit, BigInt(c.gasLimit), c.name);
  call.free();
}
assert.throws(() => te.build_protected_evm_call(bytes("11".repeat(20)), be32(1n), new Uint8Array(), 1n, table), /whole number/);
assert.throws(() => te.build_protected_evm_call(bytes("11".repeat(20)), new Uint8Array(), new Uint8Array(), 30_000_001n, table), /no size bucket/);
assert.throws(() => te.build_protected_evm_call(bytes("11".repeat(20)), new Uint8Array(), new Uint8Array(), 0n, table), /gas must be greater than 0/);
console.log(`ok: ${f.calls.length} protected EVM calls built in wasm match the native payloads`);
