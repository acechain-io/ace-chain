/**
 * Run a commercial-paper lifecycle on the ACE thin graph protocol (Node).
 *
 * One funded ACE-GF identity plays every role so the sample runs on its own: invoice issuer, buyer (subject), lender
 * (financing-document issuer) and credit-note issuer. The chain still checks each instruction against its role rule
 * (only a document issuer may pledge it, only the financing-document issuer may release the pledge, ...); in production
 * those documents belong to separate identities.
 *
 *   ACEGF_ENV_FILE=./.acegf.env RPC_URL=https://testnet.acechain.io/rpc CHAIN_ID=122766 \
 *   ACE_GF_WASM_DIR=../vendor/acegf-wallet/pkg npx tsx examples/graph-commercial-paper.ts
 *
 * Run from `ace-sdk/`. `.acegf.env` holds ACEGF_MNEMONIC and ACEGF_PASSPHRASE and must be chmod 600. The identity's
 * account must exist and hold ACE for the transaction fees. Each run uses fresh document numbers so it can be repeated
 * with the same account. Only public ids, on-chain records and transaction hashes are printed.
 */
import { createHash, randomBytes } from "node:crypto";
import { AceNativeAccount, AceTransactionFailed, loadAcegfIdentity } from "../account/src/node/index.ts";
import {
  DOC_STATUS_ACCEPTED,
  DOC_STATUS_FINANCED,
  DOC_STATUS_SETTLED,
  DOCUMENT_SCHEMA,
  EDGE_SCHEMA,
  FINANCE_SCHEMA,
  INVOICE_SCHEMA,
  RELATIONS,
  assertCreditFits,
  assertCreditNoteFits,
  assertDagEdge,
  assertPledgeFits,
  buildApplyCreditPayload,
  buildCreateDocumentPayload,
  buildCreateEdgePayload,
  buildPledgePayload,
  buildReleasePledgePayload,
  buildUpdateDocumentStatusPayload,
  bytesToHex,
  hexToBytes,
  type GraphDocumentView,
  type GraphEdgeView,
  type GraphExposureView,
} from "../graph/src/index.ts";

const rpcUrl = required("RPC_URL");
const chainId = Number(required("CHAIN_ID"));

const account = await AceNativeAccount.open({ ...(await loadAcegfIdentity()), rpcUrl, chainId });
const idBytes = hexToBytes(account.idCom);
const currency = "EUR";

try {
  console.log("ACE identity (id_com):", account.idCom);
  console.log("fee balance (ACE base units, 9 decimals):", (await account.balance()).toString());

  const now = BigInt(Math.floor(Date.now() / 1000));
  const dueAt = now + 30n * 86_400n;
  const runId = `SAMPLE-${Date.now().toString(36).toUpperCase()}`;
  const legalId = `VAT-${runId}`;

  // 1. Seller issues the invoice. face_amount is the gross claim; financing_base is the part that may be pledged.
  console.log("\n1. issue invoice");
  const invoice = buildCreateDocumentPayload({
    schemaId: INVOICE_SCHEMA.id,
    schemaVersion: INVOICE_SCHEMA.version,
    schemaHash: INVOICE_SCHEMA.hash,
    issuer: idBytes,
    subject: idBytes,
    docType: "invoice",
    legalId,
    docNumber: `INV-${runId}`,
    currency,
    faceAmount: 1_000_000n,
    financingBase: 800_000n,
    issuedAt: now,
    dueAt,
    payloadHash: sha256Bytes({ invoice: `INV-${runId}`, currency, amount: "1000000" }),
    payloadUri: `ace://invoice/${runId}`,
  });
  const invoiceId = bytesToHex(invoice.id);
  await send("create invoice", invoice.payload);
  console.log("  invoice id:", invoiceId);

  // 2. Buyer accepts it (the subject may move ISSUED -> ACCEPTED).
  console.log("\n2. buyer accepts invoice");
  await send(
    "accept invoice",
    buildUpdateDocumentStatusPayload({ docId: invoice.id, newStatus: DOC_STATUS_ACCEPTED }),
  );

  // 3. Attach a shipment document with a typed, active edge (edges carry no amount; pledges carry value).
  console.log("\n3. attach shipment document");
  const shipment = buildCreateDocumentPayload({
    schemaId: DOCUMENT_SCHEMA.id,
    schemaVersion: DOCUMENT_SCHEMA.version,
    schemaHash: DOCUMENT_SCHEMA.hash,
    issuer: idBytes,
    subject: idBytes,
    docType: "shipment",
    legalId,
    docNumber: `SHIP-${runId}`,
    currency,
    faceAmount: 0n,
    financingBase: 0n,
    issuedAt: now,
    dueAt: 0n,
    payloadHash: sha256Bytes({ shipment: `SHIP-${runId}`, invoice: invoiceId }),
    payloadUri: `ace://shipment/${runId}`,
  });
  await send("create shipment", shipment.payload);
  const edgesBeforeLink = await edgesByParent(invoiceId);
  assertDagEdge(edgesBeforeLink, invoiceId, bytesToHex(shipment.id));
  const shipmentEdge = buildCreateEdgePayload({
    parent: invoice.id,
    child: shipment.id,
    relation: RELATIONS.logisticsShips,
    schemaId: EDGE_SCHEMA.id,
    schemaVersion: EDGE_SCHEMA.version,
    schemaHash: EDGE_SCHEMA.hash,
    amount: 0n,
    currency,
    salt: randomBytes(32),
  });
  await send("link invoice -> shipment", shipmentEdge.payload);
  console.log(
    "  active edges on invoice:",
    (await edgesByParent(invoiceId)).map((edge) => `${edge.relation_namespace}.${edge.relation_name}`).join(", "),
  );

  // 4. Lender creates a financing facility and the invoice is pledged against it up to the financing base.
  console.log("\n4. pledge invoice to financing facility");
  const facility = buildCreateDocumentPayload({
    schemaId: FINANCE_SCHEMA.id,
    schemaVersion: FINANCE_SCHEMA.version,
    schemaHash: FINANCE_SCHEMA.hash,
    issuer: idBytes,
    subject: idBytes,
    docType: "finance",
    legalId: `FIN-${runId}`,
    docNumber: `FAC-${runId}`,
    currency,
    faceAmount: 1_000_000n,
    financingBase: 0n,
    issuedAt: now,
    dueAt,
    payloadHash: sha256Bytes({ facility: `FAC-${runId}`, lender: account.idCom }),
    payloadUri: `ace://facility/${runId}`,
  });
  const facilityId = bytesToHex(facility.id);
  await send("create financing facility", facility.payload);

  const pledgeAmount = 500_000n;
  const invoiceBeforePledge = await getExposure(invoiceId);
  assertPledgeFits(invoiceBeforePledge, pledgeAmount);
  const pledge = buildPledgePayload({
    docId: invoice.id,
    financingDocId: facility.id,
    amount: pledgeAmount,
    currency,
    salt: randomBytes(32),
  });
  await send("pledge invoice", pledge.payload);
  const afterPledge = await getExposure(invoiceId);
  expect(BigInt(afterPledge.financing_base) === 800_000n && BigInt(afterPledge.financed_amount) === pledgeAmount,
    `pledge exposure is ${afterPledge.financing_base}/${afterPledge.financed_amount}`);
  expect((await getDocument(invoiceId)).status === DOC_STATUS_FINANCED, "invoice should be FINANCED");
  console.log("  exposure after pledge:", formatExposure(afterPledge));

  // 5. A credit note reduces the invoice's financing base while the pledge is still outstanding.
  console.log("\n5. apply credit note");
  const creditNote = buildCreateDocumentPayload({
    schemaId: INVOICE_SCHEMA.id,
    schemaVersion: INVOICE_SCHEMA.version,
    schemaHash: INVOICE_SCHEMA.hash,
    issuer: idBytes,
    subject: idBytes,
    docType: "credit",
    legalId,
    docNumber: `CN-${runId}`,
    currency,
    faceAmount: 100_000n,
    financingBase: 0n,
    issuedAt: now,
    dueAt: 0n,
    payloadHash: sha256Bytes({ creditNote: `CN-${runId}`, invoice: invoiceId }),
    payloadUri: `ace://credit-note/${runId}`,
  });
  const creditId = bytesToHex(creditNote.id);
  await send("create credit note", creditNote.payload);
  const creditAmount = 100_000n;
  const [invoiceBeforeCredit, creditBeforeApply] = await Promise.all([
    getDocument(invoiceId),
    getDocument(creditId),
  ]);
  assertCreditFits(invoiceBeforeCredit, creditAmount);
  assertCreditNoteFits(creditBeforeApply, creditAmount);
  await send(
    "apply credit note",
    buildApplyCreditPayload({
      invoiceId: invoice.id,
      creditId: creditNote.id,
      amount: creditAmount,
      currency,
      salt: randomBytes(32),
    }).payload,
  );
  const afterCredit = await getExposure(invoiceId);
  expect(BigInt(afterCredit.financing_base) === 700_000n && BigInt(afterCredit.financed_amount) === pledgeAmount,
    `credit exposure is ${afterCredit.financing_base}/${afterCredit.financed_amount}`);
  console.log("  exposure after credit:", formatExposure(afterCredit));

  // 6. Lender releases the pledge; the invoice returns to ACCEPTED once nothing is outstanding.
  console.log("\n6. release pledge");
  await send("release pledge", buildReleasePledgePayload({ docId: invoice.id, edgeId: pledge.id }));
  const afterRelease = await getExposure(invoiceId);
  expect(BigInt(afterRelease.financed_amount) === 0n, `financed is ${afterRelease.financed_amount}`);
  expect((await getDocument(invoiceId)).status === DOC_STATUS_ACCEPTED, "invoice should return to ACCEPTED");
  const activeAfterRelease = await edgesByParent(invoiceId);
  expect(!activeAfterRelease.some((edge) => edge.edge_id_hex === bytesToHex(pledge.id)),
    "released pledge should not be listed as active");
  console.log("  exposure after release:", formatExposure(afterRelease));

  // 7. Issuer settles the invoice; a closed document reports zero financing capacity.
  console.log("\n7. settle invoice");
  await send(
    "settle invoice",
    buildUpdateDocumentStatusPayload({
      docId: invoice.id,
      newStatus: DOC_STATUS_SETTLED,
      reasonHash: sha256Bytes({ settled: `INV-${runId}` }),
    }),
  );
  const finalInvoice = await getDocument(invoiceId);
  const finalExposure = await getExposure(invoiceId);
  const finalCredit = await getDocument(creditId);
  expect(finalInvoice.status === DOC_STATUS_SETTLED, `invoice status is ${finalInvoice.status}`);
  expect(BigInt(finalInvoice.financed_amount) === 0n, "settled invoice has outstanding financing");
  expect(BigInt(finalExposure.financing_base) === 0n, "closed invoice still reports financing capacity");
  expect(BigInt(finalCredit.credited_amount) === creditAmount, `credit note used ${finalCredit.credited_amount}`);

  console.log("\ndone");
  console.log("  invoice:", invoiceId, "status:", finalInvoice.status, "credited:", finalInvoice.credited_amount);
  console.log("  credit note:", creditId, "credited:", finalCredit.credited_amount);
  console.log("  facility:", facilityId);
  console.log("  active edges on invoice:", (await edgesByParent(invoiceId)).length);
  console.log("  final exposure:", formatExposure(finalExposure));
  console.log("  fee balance (ACE base units):", (await account.balance()).toString());
} catch (error) {
  if (error instanceof AceTransactionFailed) {
    console.error(error.message);
    process.exitCode = 1;
  } else {
    throw error;
  }
}

async function send(label: string, payload: Uint8Array): Promise<string> {
  const receipt = await account.sendPayload(payload);
  console.log(`  ${label}: tx ${receipt.hash} (slot ${receipt.blockSlot})`);
  return receipt.hash;
}

async function rpc<T>(method: string, params: unknown[]): Promise<T> {
  for (let attempt = 0; ; attempt++) {
    try {
      const response = await fetch(rpcUrl, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
        signal: AbortSignal.timeout(15_000),
      });
      const body = (await response.json()) as { result?: T; error?: { message?: string } };
      if (body.error) throw new Error(`${method}: ${body.error.message ?? JSON.stringify(body.error)}`);
      return body.result as T;
    } catch (error) {
      if (attempt >= 2) throw error;
      await new Promise((resolve) => setTimeout(resolve, 500 * (attempt + 1)));
    }
  }
}

async function getDocument(docId: string): Promise<GraphDocumentView> {
  const doc = await rpc<GraphDocumentView | null>("ace_getGraphDocument", [docId]);
  if (!doc) throw new Error(`document ${docId} not found`);
  return doc;
}

async function getExposure(docId: string): Promise<GraphExposureView> {
  const exposure = await rpc<GraphExposureView | null>("ace_getGraphExposure", [docId]);
  if (!exposure) throw new Error(`exposure ${docId} not found`);
  return exposure;
}

async function edgesByParent(docId: string): Promise<GraphEdgeView[]> {
  const page = await rpc<{ items: GraphEdgeView[] }>("ace_getGraphEdgesByParent", [docId, 0, 100]);
  return page.items;
}

function sha256Bytes(value: unknown): Uint8Array {
  return createHash("sha256").update(JSON.stringify(value)).digest();
}

function formatExposure(exposure: GraphExposureView): string {
  return `base ${exposure.financing_base}, financed ${exposure.financed_amount}, available ${exposure.available}`;
}

function expect(condition: boolean, message: string): void {
  if (!condition) throw new Error(`unexpected chain state: ${message}`);
}

function required(name: string): string {
  const value = process.env[name]?.trim();
  if (!value) throw new Error(`set ${name}`);
  return value;
}
