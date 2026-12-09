// Run: npm test (in ace-sdk/deposit)
//
// The fixture is produced by ACE's own Rust code (ace-defi-relayer/tests/aptos_deposit_golden.rs) and the Move vault
// reproduces the same deposit id on chain (ace-defi-contracts/aptos). Matching it byte for byte is what makes the
// wallet-submitted deposit valid.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import {
  addressBytes,
  addressHex,
  aptosDepositId,
  buildAptosDepositPayload,
  buildAptosOassetWithdrawPayload,
  parseReleasedRows,
} from "../src/aptos.ts";

const fixture = JSON.parse(readFileSync(new URL("../../../ace-defi-relayer/tests/fixtures/aptos_deposit.fixture.json", import.meta.url), "utf8")) as Record<string, string>;
const hex = (h: string) => Uint8Array.from(Buffer.from(h.slice(2), "hex"));
const toHex = (b: Uint8Array) => `0x${Buffer.from(b).toString("hex")}`;

test("the deposit id matches ACE's derivation byte for byte", () => {
  const id = aptosDepositId(hex(fixture.vault!), hex(fixture.intent!), hex(fixture.depositor!), hex(fixture.metadata!), BigInt(fixture.amount!), hex(fixture.ace_recipient!));
  assert.equal(toHex(id), fixture.deposit_id);
});

test("the wallet payload carries that id and the documented argument order", () => {
  const { depositId, payload } = buildAptosDepositPayload({
    vault: fixture.vault!,
    metadata: fixture.metadata!,
    depositor: fixture.depositor!,
    amount: BigInt(fixture.amount!),
    intent: hex(fixture.intent!),
    aceRecipient: hex(fixture.ace_recipient!),
  });
  assert.equal(toHex(depositId), fixture.deposit_id);
  assert.equal(payload.function, `${fixture.vault}::ace_aptos_vault::deposit`);
  // deposit(user, metadata, deposit_id, amount, intent_id, ace_recipient): the signer is the wallet.
  assert.deepEqual(payload.arguments, [fixture.metadata, fixture.deposit_id, fixture.amount, fixture.intent, fixture.ace_recipient]);
});

test("the ACE withdrawal payload matches ace_defi's encoding byte for byte", () => {
  const payload = buildAptosOassetWithdrawPayload({
    nonce: BigInt(fixture.withdraw_nonce!),
    intent: hex(fixture.intent!),
    canonical: hex(fixture.withdraw_canonical!),
    amount: BigInt(fixture.withdraw_amount!),
    metadata: hex(fixture.metadata!),
    recipient: hex(fixture.withdraw_recipient!),
  });
  assert.equal(toHex(payload), fixture.withdraw_payload);
  assert.equal(payload[0], 0x13);
});

test("input is validated before anything is signed", () => {
  const ok = {
    vault: "0xcafe", metadata: "0x47", depositor: "0xd1", amount: 1n,
    intent: new Uint8Array(32).fill(1), aceRecipient: new Uint8Array(32).fill(2),
  };
  assert.throws(() => buildAptosDepositPayload({ ...ok, amount: 0n }), /positive/);
  assert.throws(() => buildAptosDepositPayload({ ...ok, aceRecipient: new Uint8Array(32) }), /empty/);
  assert.throws(() => buildAptosDepositPayload({ ...ok, intent: new Uint8Array(31) }), /32 bytes/);
  assert.throws(() => addressBytes("0xzz"), /not an Aptos address/);
});

test("short REST addresses are left-padded", () => {
  assert.equal(addressHex(addressBytes("0x1")), `0x${"0".repeat(63)}1`);
  assert.equal(addressHex(addressBytes("0xD1")), `0x${"0".repeat(62)}d1`);
});

test("release rows are read, and unreadable rows are skipped", () => {
  const rows: { sequence_number: string; data: Record<string, string> }[] = [
    { sequence_number: "4", data: { token: "0x47", recipient: "0xb0b", amount: "7000000" } },
    { sequence_number: "5", data: { token: "oops" } },
  ];
  const events = parseReleasedRows(rows);
  assert.equal(events.length, 1);
  assert.equal(events[0]!.sequence, 4);
  assert.equal(events[0]!.amount, 7_000_000n);
  assert.equal(addressHex(events[0]!.recipient), `0x${"0".repeat(61)}b0b`);
});
