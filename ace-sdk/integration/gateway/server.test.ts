import { test } from "node:test";
import assert from "node:assert/strict";
import type { AddressInfo } from "node:net";
import type { InvoiceMinter, InvoiceMintRequest, InvoiceMintResult } from "../shared/contract.ts";
import { createInvoiceGateway, type InvoiceGatewayOptions } from "./server.ts";
import { InvoiceGatewayClient, InvoiceGatewayError } from "./httpClient.ts";

const ISSUER = "aa".repeat(32);
const RECIPIENT = "bb".repeat(32);
const COMMITMENT = "ee".repeat(32);

function rawRequest(overrides: Record<string, unknown> = {}) {
  return {
    invoice: {
      docNumber: "INV-1",
      currency: "EUR",
      faceAmount: "100",
      financingBase: "80",
      issuedAt: 1_800_000_000,
      dueAt: 1_802_592_000,
    },
    recipient: {
      idCom: RECIPIENT,
      x25519: Buffer.alloc(32, 1).toString("base64"),
      xkem: Buffer.alloc(64, 2).toString("base64"),
    },
    ...overrides,
  };
}

function fakeMinter(opts: { fail?: () => boolean } = {}) {
  let calls = 0;
  const requests: InvoiceMintRequest[] = [];
  const minter: InvoiceMinter = {
    async mintInvoice(req: InvoiceMintRequest): Promise<InvoiceMintResult> {
      calls += 1;
      requests.push(req);
      if (opts.fail?.()) throw new Error("chain rejected the mint");
      const result: InvoiceMintResult = {
        issuerIdCom: ISSUER,
        recipientIdCom: "idCom" in req.recipient ? req.recipient.idCom : RECIPIENT,
        collectionId: "dd".repeat(32),
        tokenId: "0",
        mintTx: `tx-${calls}`,
        blockSlot: calls,
        contentCommitment: COMMITMENT,
        uri: `ace://invoice/${COMMITMENT}`,
        envelopeBytes: 42,
      };
      if (req.requestId !== undefined) result.requestId = req.requestId;
      return result;
    },
  };
  return { minter, calls: () => calls, requests };
}

async function startGateway(options: InvoiceGatewayOptions) {
  const server = createInvoiceGateway(options);
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address() as AddressInfo;
  const url = `http://127.0.0.1:${port}`;
  return {
    url,
    async close() {
      await new Promise<void>((resolve, reject) => server.close((error) => (error ? reject(error) : resolve())));
    },
  };
}

async function postJson(url: string, body: unknown, token?: string): Promise<Response> {
  return fetch(`${url}/v1/invoices/mint`, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      ...(token ? { authorization: `Bearer ${token}` } : {}),
    },
    body: JSON.stringify(body),
  });
}

test("health is public and /v1 requires the gateway token when configured", async () => {
  const fake = fakeMinter();
  const gateway = await startGateway({ minter: fake.minter, authToken: "secret", requireSignedContactCard: false });
  try {
    const health = await fetch(`${gateway.url}/health`);
    assert.equal(health.status, 200);
    assert.deepEqual(await health.json(), { ok: true, service: "ace-invoice-gateway" });

    const unauthorized = await postJson(gateway.url, rawRequest());
    assert.equal(unauthorized.status, 401);
    assert.equal(((await unauthorized.json()) as { error: { code: string } }).error.code, "UNAUTHORIZED");

    const ok = await postJson(gateway.url, rawRequest(), "secret");
    assert.equal(ok.status, 200);
    assert.equal(fake.calls(), 1);
  } finally {
    await gateway.close();
  }
});

test("gateway requires a signed contact card by default", async () => {
  const fake = fakeMinter();
  const gateway = await startGateway({ minter: fake.minter });
  try {
    const response = await postJson(gateway.url, rawRequest());
    assert.equal(response.status, 400);
    const body = (await response.json()) as { error: { code: string; message: string } };
    assert.equal(body.error.code, "INVALID_REQUEST");
    assert.match(body.error.message, /signed contact card/);
    assert.equal(fake.calls(), 0);
  } finally {
    await gateway.close();
  }
});

test("requestId replays the same result and rejects a changed request", async () => {
  const fake = fakeMinter();
  const gateway = await startGateway({ minter: fake.minter, requireSignedContactCard: false });
  try {
    const request = rawRequest({ requestId: "excel-INV-1" });
    const first = await postJson(gateway.url, request);
    assert.equal(first.status, 200);
    assert.equal(first.headers.get("idempotency-replayed"), null);
    const firstBody = await first.json();

    const second = await postJson(gateway.url, request);
    assert.equal(second.status, 200);
    assert.equal(second.headers.get("idempotency-replayed"), "true");
    assert.deepEqual(await second.json(), firstBody);
    assert.equal(fake.calls(), 1);

    const changed = rawRequest({
      requestId: "excel-INV-1",
      invoice: { ...rawRequest().invoice, faceAmount: "200" },
    });
    const conflict = await postJson(gateway.url, changed);
    assert.equal(conflict.status, 409);
    assert.equal(((await conflict.json()) as { error: { code: string } }).error.code, "IDEMPOTENCY_CONFLICT");
    assert.equal(fake.calls(), 1);
  } finally {
    await gateway.close();
  }
});

test("requestId replays when issuedAt is defaulted from a later clock", async () => {
  const fake = fakeMinter();
  const gateway = await startGateway({ minter: fake.minter, requireSignedContactCard: false });
  const request = rawRequest({
    requestId: "excel-INV-defaulted-time",
    invoice: { docNumber: "INV-1", currency: "EUR", faceAmount: "100" },
  });
  const realNow = Date.now;
  try {
    const first = await postJson(gateway.url, request);
    assert.equal(first.status, 200);
    const firstBody = await first.json();

    Date.now = () => realNow() + 60_000;
    const second = await postJson(gateway.url, request);
    assert.equal(second.status, 200);
    assert.equal(second.headers.get("idempotency-replayed"), "true");
    assert.deepEqual(await second.json(), firstBody);
    assert.equal(fake.calls(), 1);
  } finally {
    Date.now = realNow;
    await gateway.close();
  }
});

test("a failed mint is not cached under its requestId", async () => {
  let shouldFail = true;
  const fake = fakeMinter({ fail: () => shouldFail });
  const gateway = await startGateway({ minter: fake.minter, requireSignedContactCard: false });
  try {
    const request = rawRequest({ requestId: "retry-1" });
    const failed = await postJson(gateway.url, request);
    assert.equal(failed.status, 502);
    assert.equal(fake.calls(), 1);

    shouldFail = false;
    const retried = await postJson(gateway.url, request);
    assert.equal(retried.status, 200);
    assert.equal(fake.calls(), 2);
  } finally {
    await gateway.close();
  }
});

test("request size, unknown routes and methods fail cleanly", async () => {
  const fake = fakeMinter();
  const gateway = await startGateway({ minter: fake.minter, requireSignedContactCard: false, maxBodyBytes: 1024 });
  try {
    const tooLarge = await postJson(gateway.url, rawRequest({ invoice: { ...rawRequest().invoice, description: "x".repeat(2000) } }));
    assert.equal(tooLarge.status, 413);

    const missing = await fetch(`${gateway.url}/v1/nope`);
    assert.equal(missing.status, 404);

    const wrongMethod = await fetch(`${gateway.url}/v1/invoices/mint`);
    assert.equal(wrongMethod.status, 405);
    assert.equal(wrongMethod.headers.get("allow"), "POST");
  } finally {
    await gateway.close();
  }
});

test("InvoiceGatewayClient talks to the gateway and surfaces errors", async () => {
  const fake = fakeMinter();
  const gateway = await startGateway({ minter: fake.minter, authToken: "secret", requireSignedContactCard: false });
  try {
    const client = new InvoiceGatewayClient({ baseUrl: gateway.url, token: "secret" });
    assert.equal((await client.health()).ok, true);
    const result = await client.mintInvoice(rawRequest({ requestId: "client-1" }));
    assert.equal(result.mintTx, "tx-1");
    assert.equal(result.requestId, "client-1");

    const bad = new InvoiceGatewayClient({ baseUrl: gateway.url, token: "wrong" });
    await assert.rejects(
      () => bad.mintInvoice(rawRequest()),
      (error: unknown) => error instanceof InvoiceGatewayError && error.status === 401 && error.code === "UNAUTHORIZED",
    );
  } finally {
    await gateway.close();
  }
});
