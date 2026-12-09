// Runs the committee verification of the wasm package (ace-te-wasm/pkg, built by scripts/build-wasm.sh, which the
// Portal ships unchanged)
// under Node.js on tests/fixtures/committee_proof.json, which the native test
// write_wasm_fixture (tests/committee_proof.rs) produces, and checks that it accepts and
// rejects exactly what the native build does.
//
//   ACE_TE_WRITE_PROOF=1 cargo test --manifest-path ace-te-wasm/Cargo.toml --test committee_proof
//   node ace-te-wasm/tests/committee_proof_wasm.mjs
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const pkg = join(here, "../pkg");
const te = await import(join(pkg, "ace_te.js"));
await te.default({ module_or_path: await readFile(join(pkg, "ace_te_bg.wasm")) });

const f = JSON.parse(await readFile(join(here, "fixtures/committee_proof.json"), "utf8"));
const checkpoint = JSON.stringify(f.checkpoint);
const now = BigInt(f.nowMs);
// verify_committee_proof returns an opaque VerifiedCommittee handle.
const verify = (pages, at = now) => te.verify_committee_proof(checkpoint, JSON.stringify(pages), at);

for (const pages of [f.honest, f.paginated]) {
  const got = verify(pages);
  assert.ok(got instanceof te.VerifiedCommittee);
  assert.equal(got.committeeRoot, f.expectedRoot);
  assert.equal(JSON.parse(got.committeeJson()).committeeRoot, f.expectedRoot);
  assert.equal(got.headHeight, BigInt(f.expectedHeadHeight));
  got.free();
}
const rejects = (pages, pattern, at) => assert.throws(() => verify(pages, at), pattern);
rejects(f.omittedChange, /commits to a committee the proof did not establish/);
rejects(f.headChangesCommittee, /head block 6 changes the committee/);
rejects(f.forgedKey, /does not match its committee root/);
rejects(f.otherReset, /commits to a committee the proof did not establish/);
rejects(f.honest, /more than 60 seconds older/, now + 60_000n);
rejects(f.honest, /older than 7 days/, BigInt(f.checkpoint.timestampMs) + 7n * 86_400_000n + 1n);
// The inclusion fee terms are required checkpoint fields.
for (const field of ["txFee", "encryptedByteFee", "evmGasPrice"]) {
  const { [field]: _, ...partial } = f.checkpoint;
  assert.throws(() => te.verify_committee_proof(JSON.stringify(partial), JSON.stringify(f.honest), now), new RegExp(`missing field \`${field}\``));
}
console.log("ok: committee proof verified in wasm; 6 forged or stale proofs and 3 checkpoints without a fee term rejected");
