import assert from "node:assert/strict";
import { test } from "node:test";
import { aceWalletConnector } from "../src/browser/wagmiConnector.ts";

const typed = (chainId: unknown) =>
  JSON.stringify({
    domain: { name: "Example", version: "1", ...(chainId === undefined ? {} : { chainId }) },
    types: { Mail: [{ name: "body", type: "string" }] },
    primaryType: "Mail",
    message: { body: "hello" },
  });

test("the connector signs typed data only for the wallet's own chain", async () => {
  const signed: string[] = [];
  const connector = aceWalletConnector({
    provider: () => ({ request: async ({ method }) => (method === "eth_chainId" ? "0x1df9e" : null) }),
    signTypedDataHash: () => async (digest) => {
      signed.push(digest);
      return "0x00";
    },
  })({ chains: [], emitter: { emit() {} } } as never);
  const provider = await connector.getProvider();
  const address = "0x" + "11".repeat(20);
  const signTyped = (data: string) => provider.request({ method: "eth_signTypedData_v4", params: [address, data] });

  assert.equal(await signTyped(typed(122782)), "0x00");
  assert.equal(await signTyped(typed("0x1df9e")), "0x00");
  // A permit for another chain, or one valid on every chain.
  await assert.rejects(signTyped(typed(1)), /only for its own chain/);
  await assert.rejects(signTyped(typed(undefined)), /only for its own chain/);
  assert.equal(signed.length, 2);
});
