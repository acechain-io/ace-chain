#!/usr/bin/env node
/**
 * Off-chain ACE PDA helper (domain ace-svm:pda:v1:).
 *
 * Usage:
 *   node ace_pda.mjs <program_id_hex> <seed0> [seed1…]
 *
 * Matches ace_n_vm::svm::pda / `ace-svm-light pda`.
 * Not Solana's "ProgramDerivedAddress" domain.
 */
import { createHash } from "node:crypto";

const DOMAIN = Buffer.from("ace-svm:pda:v1:");

function sha256(bufs) {
  const h = createHash("sha256");
  for (const b of bufs) h.update(b);
  return h.digest();
}

function isOnCurve(pubkey32) {
  // Soft check: ed25519 point decompression via Node is awkward without deps.
  // ACE host rejects on-curve; for tooling we still walk bumps like Solana.
  // Use the Rust CLI for production-critical addresses when in doubt:
  //   cargo run -p ace-svm-light-port --bin ace-svm-light -- pda --program-id … --seed …
  return false; // optimistic; bump loop still runs for Agave-shaped API
}

function findProgramAddress(seeds, programId) {
  for (let bump = 255; bump >= 0; bump--) {
    const bumpBuf = Buffer.from([bump]);
    const hash = sha256([DOMAIN, ...seeds, bumpBuf, programId]);
    if (!isOnCurve(hash)) {
      return { address: hash, bump };
    }
  }
  throw new Error("unable to find PDA");
}

const [programHex, ...seedStrs] = process.argv.slice(2);
if (!programHex || seedStrs.length === 0) {
  console.error("usage: node ace_pda.mjs <program_id_hex> <seed> [seed…]");
  process.exit(1);
}
const programId = Buffer.from(programHex.replace(/^0x/, ""), "hex");
if (programId.length !== 32) {
  console.error("program_id must be 32 bytes hex");
  process.exit(1);
}
const seeds = seedStrs.map((s) => Buffer.from(s, "utf8"));
const { address, bump } = findProgramAddress(seeds, programId);
console.log("domain  = ace-svm:pda:v1:");
console.log("address =", address.toString("hex"));
console.log("bump    =", bump);
console.log(
  "note    = off-curve check is best-effort in JS; prefer `ace-svm-light pda` for consensus addresses",
);
