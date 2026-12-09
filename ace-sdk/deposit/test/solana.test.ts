// Run: npm test (in ace-sdk/deposit)
//
// The fixture is produced by the Rust relayer's encoders (ace-defi-relayer/tests/solana_deposit_golden.rs), whose
// transactions the real ace-sol-vault program accepts on a local validator. Matching it byte for byte is what makes
// the browser-built deposit valid on chain.
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import {
  base58Decode,
  base58Encode,
  buildDepositMessage,
  buildOassetWithdrawPayload,
  parseReleasedEvents,
  findProgramAddress,
  isOnCurve,
  pubkeyBytes,
  unsignedTransaction,
} from "../src/solana.ts";

const fixture = JSON.parse(readFileSync(new URL("../../../ace-defi-relayer/tests/fixtures/solana_deposit.fixture.json", import.meta.url), "utf8")) as Record<string, string>;
const hex = (h: string) => Uint8Array.from(Buffer.from(h.slice(2), "hex"));
const toHex = (b: Uint8Array) => `0x${Buffer.from(b).toString("hex")}`;

const params = () => ({
  programId: pubkeyBytes(fixture.program_id!),
  mint: pubkeyBytes(fixture.mint!),
  depositor: pubkeyBytes(fixture.payer!),
  amount: BigInt(fixture.amount!),
  intent: hex(fixture.intent!),
  aceRecipient: hex(fixture.ace_recipient!),
  recentBlockhash: hex(fixture.blockhash!),
});

test("base58 round-trips, including leading zeros", () => {
  for (const bytes of [new Uint8Array(32), Uint8Array.of(0, 0, 1, 2, 3), Uint8Array.from({ length: 32 }, (_, i) => i * 8)]) {
    assert.deepEqual(base58Decode(base58Encode(bytes)), bytes);
  }
  assert.equal(base58Encode(new Uint8Array(32)), "1".repeat(32));
  assert.throws(() => base58Decode("0OIl"));
});

test("program derived addresses are off the curve and match the Rust derivation", () => {
  const program = pubkeyBytes(fixture.program_id!);
  const vault = findProgramAddress([new TextEncoder().encode("vault")], program).address;
  assert.equal(base58Encode(vault), fixture.vault);
  assert.equal(isOnCurve(vault), false);
  // A real public key is on the curve.
  assert.equal(isOnCurve(pubkeyBytes(fixture.payer!)), true);
});

test("deposit message matches the relayer's encoding byte for byte", () => {
  const built = buildDepositMessage(params());
  assert.equal(toHex(built.depositId), fixture.deposit_id);
  assert.equal(base58Encode(built.accounts.vault), fixture.vault);
  assert.equal(base58Encode(built.accounts.tokenConfig), fixture.token_config);
  assert.equal(base58Encode(built.accounts.lock), fixture.lock);
  assert.equal(base58Encode(built.accounts.vaultToken), fixture.vault_token);
  assert.equal(base58Encode(built.accounts.depositorToken), fixture.depositor_token);
  assert.equal(base58Encode(built.accounts.eventAuthority), fixture.event_authority);
  assert.equal(toHex(built.message), fixture.message);
});

test("unsigned transaction wraps the message with one empty signature", () => {
  const { message } = buildDepositMessage(params());
  const tx = unsignedTransaction(message);
  assert.equal(tx[0], 1);
  assert.ok(tx.slice(1, 65).every((b) => b === 0));
  assert.deepEqual(tx.slice(65), message);
  assert.ok(tx.length <= 1232);
});

test("the deposit id binds program, amount, recipient and depositor", () => {
  const base = buildDepositMessage(params()).depositId;
  assert.notDeepEqual(base, buildDepositMessage({ ...params(), programId: pubkeyBytes(fixture.mint!) }).depositId);
  assert.notDeepEqual(base, buildDepositMessage({ ...params(), amount: 1n }).depositId);
  assert.notDeepEqual(base, buildDepositMessage({ ...params(), aceRecipient: new Uint8Array(32).fill(1) }).depositId);
  assert.notDeepEqual(base, buildDepositMessage({ ...params(), depositor: pubkeyBytes(fixture.mint!) }).depositId);
});

test("bad input is rejected before anything is signed", () => {
  assert.throws(() => buildDepositMessage({ ...params(), amount: 0n }), /positive/);
  assert.throws(() => buildDepositMessage({ ...params(), aceRecipient: new Uint8Array(32) }), /empty/);
  assert.throws(() => buildDepositMessage({ ...params(), intent: new Uint8Array(31) }), /32 bytes/);
});

test("the ACE withdrawal payload matches ace_defi's encoding byte for byte", () => {
  const payload = buildOassetWithdrawPayload({
    nonce: BigInt(fixture.withdraw_nonce!),
    intent: hex(fixture.intent!),
    canonical: hex(fixture.withdraw_canonical!),
    amount: BigInt(fixture.withdraw_amount!),
    mint: pubkeyBytes(fixture.mint!),
    recipient: pubkeyBytes(fixture.withdraw_recipient!),
  });
  assert.equal(toHex(payload), fixture.withdraw_payload);
  assert.equal(payload[0], 0x13);
});

test("withdrawal payload input is validated", () => {
  const ok = {
    nonce: 1n,
    intent: new Uint8Array(32),
    canonical: new Uint8Array(32),
    amount: 1n,
    mint: new Uint8Array(32),
    recipient: new Uint8Array(32),
  };
  assert.throws(() => buildOassetWithdrawPayload({ ...ok, amount: 0n }), /positive/);
  assert.throws(() => buildOassetWithdrawPayload({ ...ok, recipient: new Uint8Array(20) }), /32 bytes/);
});

// A `ReleasedEvent` as `emit_cpi!` records it: an inner instruction of the vault whose data is Anchor's event tag, the event
// discriminator and the body (id, mint, recipient, amount, epoch, height, root).
function releasedIx(programId: string, mint: string, recipient: string, amount: bigint) {
  const tag = Buffer.alloc(8);
  tag.writeBigUInt64LE(0x1d9acb512ea545e4n);
  const disc = createHash("sha256").update("event:ReleasedEvent").digest().subarray(0, 8);
  const body = Buffer.alloc(32 * 3 + 24 + 32);
  body.set(Buffer.from(pubkeyBytes(mint)), 32);
  body.set(Buffer.from(pubkeyBytes(recipient)), 64);
  body.writeBigUInt64LE(amount, 96);
  return { programId, data: base58Encode(Buffer.concat([tag, disc, body])) };
}

test("a release is read from the vault's own event instructions only", () => {
  const program = fixture.program_id!;
  const other = fixture.payer!;
  const ix = releasedIx(program, fixture.mint!, fixture.withdraw_recipient!, 7_000_000n);
  const tx = (...instructions: { programId?: string; data?: string }[]) => ({ meta: { innerInstructions: [{ instructions }] } });
  assert.deepEqual(
    parseReleasedEvents(tx(ix), program).map((e) => [e.mint, e.recipient, e.amount]),
    [[fixture.mint, fixture.withdraw_recipient, 7_000_000n]],
  );
  // The same bytes in another program's instruction do not count.
  assert.deepEqual(parseReleasedEvents(tx({ ...ix, programId: other }), program), []);
  // A Program data log line is not an event any more: only the self-invocation is.
  assert.deepEqual(parseReleasedEvents(tx({ programId: program, data: base58Encode(Buffer.from("not an event")) }), program), []);
  // Garbage data and parsed (non-raw) instructions are skipped.
  assert.deepEqual(parseReleasedEvents(tx({ programId: program, data: "0OIl" }, { programId: program }), program), []);
  // A failed transaction released nothing, even with a well-formed event instruction of the vault recorded.
  assert.deepEqual(parseReleasedEvents({ meta: { err: { InstructionError: [0, "Custom"] }, innerInstructions: [{ instructions: [ix] }] } }, program), []);
});

test("a transaction without recorded inner instructions is an error, not an empty result", () => {
  assert.throws(() => parseReleasedEvents({ meta: { innerInstructions: null } }, fixture.program_id!), /inner instructions/);
});
