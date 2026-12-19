import { test } from "node:test";
import assert from "node:assert/strict";
import type { NativeReceipt } from "@acechain/ace-account/node";
import {
  buildInvoicePlaintext,
  invoiceCollectionId,
  invoiceNftUri,
  normalizeInvoiceRequest,
} from "../../shared/contract.ts";
import type { RpcCall } from "../../shared/rpc.ts";
import { LocalInvoiceMinter, type InvoiceAccount } from "./minter.ts";

const issuer = "aa".repeat(32);
const recipient = "bb".repeat(32);

function fakeEnvironment(expectedHash: string, expectedUri: string) {
  let created = false;
  let nextToken = 0;
  let sends = 0;
  const payloads: Uint8Array[] = [];

  const account: InvoiceAccount = {
    idCom: issuer,
    async sendPayload(payload: Uint8Array): Promise<NativeReceipt> {
      payloads.push(payload);
      sends += 1;
      if (payload[0] === 0x20 && payload[32] === 3 && payload[98] === 0x00) created = true;
      if (payload[0] === 0x20 && payload[32] === 3 && payload[98] === 0x11) nextToken += 1;
      const hash = `tx-${sends}`;
      return { hash, externalHash: `0x${hash}` as `0x${string}`, blockSlot: sends };
    },
  };

  const rpcCall: RpcCall = async <T>(method: string, params: unknown[]): Promise<T> => {
    if (method === "ace_getNftCollection") {
      return (created ? { next_token_id: String(nextToken) } : null) as T;
    }
    if (method === "ace_getNft") {
      const tokenId = String(params[1]);
      if (tokenId === "0" && nextToken > 0) {
        return {
          owner_idcom: recipient,
          content_commitment: expectedHash,
          uri: expectedUri,
        } as T;
      }
      return null as T;
    }
    throw new Error(`unexpected RPC ${method}`);
  };

  return { account, rpcCall, payloads };
}

const baseRequest = {
  invoice: {
    docNumber: "INV-TEST-1",
    legalId: "VAT-TEST-1",
    currency: "EUR",
    faceAmount: "100000",
    financingBase: "80000",
    issuedAt: 1_800_000_000,
    dueAt: 1_802_592_000,
    sellerName: "Seller",
    buyerName: "Buyer",
  },
  recipient: {
    idCom: recipient,
    x25519: Buffer.alloc(32, 1).toString("base64"),
    xkem: Buffer.alloc(64, 2).toString("base64"),
  },
};

test("mints an encrypted invoice NFT and ensures the collection first", async () => {
  const normalized = normalizeInvoiceRequest(baseRequest, { nowSec: 1_800_000_000 });
  const expected = buildInvoicePlaintext(normalized.invoice, issuer, recipient);
  const env = fakeEnvironment(expected.sha256Hex, invoiceNftUri(expected.sha256Hex));
  let sealedPlaintext: Uint8Array = new Uint8Array();
  const minter = new LocalInvoiceMinter({
    account: env.account,
    rpcCall: env.rpcCall,
    seal: async (_recipient, plaintext) => {
      sealedPlaintext = plaintext;
      return new TextEncoder().encode('{"v":"test"}');
    },
  });

  const result = await minter.mintInvoice({ ...baseRequest, registerGraphDocument: false });
  assert.deepEqual(sealedPlaintext, expected.bytes);
  assert.equal(result.issuerIdCom, issuer);
  assert.equal(result.recipientIdCom, recipient);
  assert.equal(result.collectionId, invoiceCollectionId(issuer));
  assert.equal(result.tokenId, "0");
  assert.equal(result.mintTx, "tx-2");
  assert.equal(result.contentCommitment, expected.sha256Hex);
  assert.equal(result.uri, invoiceNftUri(expected.sha256Hex));
  assert.equal(result.envelopeBytes, 12);
  assert.equal(env.payloads.length, 2);
  assert.equal(env.payloads[0][98], 0x00);
  assert.equal(env.payloads[1][98], 0x11);
});

test("optionally creates a bound ace.invoice graph document", async () => {
  const request = { ...baseRequest, registerGraphDocument: true, requestId: "req-1" };
  const normalized = normalizeInvoiceRequest(request, { nowSec: 1_800_000_000 });
  const expected = buildInvoicePlaintext(normalized.invoice, issuer, recipient);
  const env = fakeEnvironment(expected.sha256Hex, invoiceNftUri(expected.sha256Hex));
  const minter = new LocalInvoiceMinter({
    account: env.account,
    rpcCall: env.rpcCall,
    seal: async () => new Uint8Array([1, 2, 3]),
  });

  const result = await minter.mintInvoice(request);
  assert.equal(result.requestId, "req-1");
  assert.equal(result.mintTx, "tx-2");
  assert.equal(result.graphTx, "tx-3");
  assert.match(result.graphDocumentId ?? "", /^[0-9a-f]{64}$/);
  assert.equal(env.payloads.length, 3);
  assert.equal(env.payloads[2][32], 4);
});
