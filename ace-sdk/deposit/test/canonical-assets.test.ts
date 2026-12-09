// Every id in solidity/CanonicalAssets.sol must be the documented hash of the symbol and decimals in its comment.
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { test } from "node:test";

const source = readFileSync(new URL("../solidity/CanonicalAssets.sol", import.meta.url), "utf8");

function canonicalId(symbol: string, decimals: number): string {
  const name = Buffer.from(symbol, "utf8");
  const len = Buffer.alloc(2);
  len.writeUInt16LE(name.length);
  const digest = createHash("sha256").update("omni-canonical-asset:v1:").update(len).update(name).update(Buffer.of(decimals)).digest();
  return `0x${digest.toString("hex")}`;
}

test("each canonical id is the hash of the symbol and decimals it names", () => {
  const rows = [...source.matchAll(/bytes32 internal constant (\w+) = (0x[0-9a-f]{64}); \/\/ (\w+), (\d+)/g)];
  assert.equal(rows.length, 5);
  for (const [, , id, symbol, decimals] of rows) assert.equal(id, canonicalId(symbol!, Number(decimals)), symbol);
});
