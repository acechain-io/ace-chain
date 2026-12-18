import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

import {
  BUILTIN_SCHEMAS,
  DOCUMENT_SCHEMA,
  EDGE_SCHEMA,
  FINANCE_SCHEMA,
  INVOICE_SCHEMA,
  RELATIONS,
  MAX_DAG_DEPTH,
  assertCreditFits,
  assertCreditNoteFits,
  assertDagDepth,
  assertDagEdge,
  assertNotSelfLoop,
  assertPledgeFits,
  buildApplyCreditPayload,
  buildCreateDocumentPayload,
  trimLikeRust,
  u128,
  u16,
  u64,
  buildCreateEdgePayload,
  buildPledgePayload,
  buildRegisterSchemaPayload,
  buildReleasePledgePayload,
  buildRevokeEdgePayload,
  buildUpdateDocumentStatusPayload,
  bytesToHex,
  documentId,
  edgeId,
  hexToBytes,
  normalizeCurrency,
  relationId,
  REL_GENERIC_RELATED,
  schemaId,
  walkLineage,
  wouldCreateCycle,
} from "../src/index.ts";

const fixture = JSON.parse(
  readFileSync(
    new URL("../../../ace-n-vm/tests/fixtures/graph_payloads.json", import.meta.url),
    "utf8",
  ),
) as Record<string, string>;

const issuer = hexToBytes(fixture.issuer_hex);
const subject = hexToBytes(fixture.subject_hex);
const financing = hexToBytes(fixture.financing_id_hex);
const creditDoc = hexToBytes(fixture.credit_id_input_hex);
const salt = hexToBytes(fixture.salt_hex);
const payloadHash = hexToBytes(fixture.payload_hash_hex);
const reason = hexToBytes(fixture.reason_hex);
const revokeReason = hexToBytes(fixture.revoke_reason_hex);
const zero = new Uint8Array(32);

test("built-in schemas match the Rust definitions", () => {
  assert.equal(bytesToHex(INVOICE_SCHEMA.id), fixture.invoice_schema_id);
  assert.equal(bytesToHex(INVOICE_SCHEMA.hash), fixture.invoice_schema_hash);
  assert.equal(bytesToHex(DOCUMENT_SCHEMA.id), fixture.document_schema_id);
  assert.equal(bytesToHex(DOCUMENT_SCHEMA.hash), fixture.document_schema_hash);
  assert.equal(bytesToHex(FINANCE_SCHEMA.id), fixture.finance_schema_id);
  assert.equal(bytesToHex(FINANCE_SCHEMA.hash), fixture.finance_schema_hash);
  assert.equal(bytesToHex(EDGE_SCHEMA.id), fixture.edge_schema_id);
  assert.equal(bytesToHex(EDGE_SCHEMA.hash), fixture.edge_schema_hash);
  assert.equal(BUILTIN_SCHEMAS.length, 4);
  assert.deepEqual(
    BUILTIN_SCHEMAS.map((schema) => `${schema.namespace}.${schema.name}`),
    ["ace.document", "ace.invoice", "ace.finance", "ace.edge"],
  );
  assert.deepEqual(INVOICE_SCHEMA.id, schemaId("ace", "invoice", 1));
});

test("deterministic ids match the Rust vectors", () => {
  assert.equal(bytesToHex(schemaId("acme", "purchase-order", 1)), fixture.schema_id);
  assert.equal(
    bytesToHex(relationId(REL_GENERIC_RELATED)),
    fixture.relation_id,
  );
  assert.equal(
    bytesToHex(documentId(issuer, "VAT-123", "INV-1", 1_700_000_000, "USD")),
    fixture.document_id,
  );
  assert.equal(
    bytesToHex(
      edgeId(
        hexToBytes(fixture.document_id),
        hexToBytes("99".repeat(32)),
        relationId(REL_GENERIC_RELATED),
        salt,
      ),
    ),
    fixture.edge_id,
  );
});

test("register schema payload is byte-identical", () => {
  const built = buildRegisterSchemaPayload({
    namespace: "acme",
    name: "purchase-order",
    version: 1,
    definition: '{"schema":"acme.purchase-order","version":1}',
  });
  assert.equal(bytesToHex(built.id), fixture.schema_id);
  assert.equal(bytesToHex(built.payload), fixture.register_schema_payload);
});

test("create document payload is byte-identical", () => {
  const built = buildCreateDocumentPayload({
    schemaId: INVOICE_SCHEMA.id,
    schemaVersion: INVOICE_SCHEMA.version,
    schemaHash: INVOICE_SCHEMA.hash,
    issuer,
    subject,
    docType: "invoice",
    legalId: "VAT-123",
    docNumber: "INV-1",
    currency: "usd",
    faceAmount: 1_000_000n,
    financingBase: 800_000n,
    issuedAt: 1_700_000_000,
    dueAt: 1_700_086_400,
    payloadHash,
    payloadUri: "ace://invoice/INV-1",
  });
  assert.equal(bytesToHex(built.id), fixture.document_id);
  assert.equal(bytesToHex(built.payload), fixture.create_document_payload);
});

test("status, revoke, pledge, release and credit payloads are byte-identical", () => {
  const docId = hexToBytes(fixture.document_id);

  assert.equal(
    bytesToHex(
      buildUpdateDocumentStatusPayload({
        docId,
        newStatus: 1,
        reasonHash: reason,
      }),
    ),
    fixture.update_status_payload,
  );

  const edge = buildCreateEdgePayload({
    parent: docId,
    child: hexToBytes("99".repeat(32)),
    relation: REL_GENERIC_RELATED,
    schemaId: EDGE_SCHEMA.id,
    schemaVersion: EDGE_SCHEMA.version,
    schemaHash: EDGE_SCHEMA.hash,
    amount: 0,
    currency: "USD",
    payloadHash: zero,
    salt,
  });
  assert.equal(bytesToHex(edge.id), fixture.edge_id);
  assert.equal(bytesToHex(edge.payload), fixture.create_edge_payload);

  assert.equal(
    bytesToHex(buildRevokeEdgePayload({ edgeId: edge.id, reasonHash: revokeReason })),
    fixture.revoke_edge_payload,
  );

  const pledge = buildPledgePayload({
    docId,
    financingDocId: financing,
    amount: 250_000n,
    currency: "USD",
    salt,
  });
  assert.equal(bytesToHex(pledge.id), fixture.pledge_id);
  assert.equal(bytesToHex(pledge.payload), fixture.pledge_payload);

  assert.equal(
    bytesToHex(buildReleasePledgePayload({ docId, edgeId: pledge.id })),
    fixture.release_payload,
  );

  const credit = buildApplyCreditPayload({
    invoiceId: docId,
    creditId: creditDoc,
    amount: 100_000n,
    currency: "USD",
    salt,
  });
  assert.equal(bytesToHex(credit.id), fixture.credit_id);
  assert.equal(bytesToHex(credit.payload), fixture.credit_payload);
});

test("managed relations use their dedicated builders", () => {
  assert.throws(
    () =>
      buildCreateEdgePayload({
        parent: hexToBytes(fixture.document_id),
        child: financing,
        relation: RELATIONS.financePledge,
        schemaId: EDGE_SCHEMA.id,
        schemaVersion: 1,
        schemaHash: EDGE_SCHEMA.hash,
        amount: 1n,
        currency: "USD",
        salt,
      }),
    /managed relation/,
  );
});

test("currency normalization matches consensus", () => {
  assert.equal(normalizeCurrency(" usd "), "USD");
  assert.throws(() => normalizeCurrency("US"), /3-8/);
  assert.throws(() => normalizeCurrency("US$"), /3-8/);
});

test("local exposure pre-checks", () => {
  assert.doesNotThrow(() =>
    assertPledgeFits({ financing_base: "800000", financed_amount: "500000" }, 300_000n),
  );
  assert.throws(
    () => assertPledgeFits({ financing_base: "800000", financed_amount: "500000" }, 300_001n),
    /exceeds financing capacity/,
  );
  assert.doesNotThrow(() =>
    assertCreditFits({ financing_base: "800000", financed_amount: "500000" }, 300_000n),
  );
  assert.throws(
    () => assertCreditFits({ financing_base: "800000", financed_amount: "500000" }, 300_001n),
    /below financed/,
  );
  assert.doesNotThrow(() =>
    assertCreditNoteFits({ face_amount: "400", credited_amount: "0" }, 400n),
  );
  assert.throws(
    () => assertCreditNoteFits({ face_amount: "400", credited_amount: "400" }, 1n),
    /remaining/,
  );
});

test("builders reject a CreateEdge amount and a reversed due date", () => {
  const id = hexToBytes(fixture.document_id);
  assert.throws(
    () =>
      buildCreateEdgePayload({
        parent: id,
        child: financing,
        relation: REL_GENERIC_RELATED,
        schemaId: EDGE_SCHEMA.id,
        schemaVersion: EDGE_SCHEMA.version,
        schemaHash: EDGE_SCHEMA.hash,
        amount: 1n,
        currency: "USD",
        salt,
      }),
    /cannot carry an amount/,
  );
  assert.throws(
    () =>
      buildCreateDocumentPayload({
        schemaId: INVOICE_SCHEMA.id,
        schemaVersion: INVOICE_SCHEMA.version,
        schemaHash: INVOICE_SCHEMA.hash,
        issuer,
        subject,
        docType: "invoice",
        legalId: "VAT-123",
        docNumber: "INV-1",
        currency: "USD",
        faceAmount: 1n,
        financingBase: 1n,
        issuedAt: 1_700_086_400,
        dueAt: 1_700_000_000,
        payloadHash,
        payloadUri: "ace://invoice/INV-1",
      }),
    /due_at/,
  );
});

test("builders reject a self-loop", () => {
  const id = hexToBytes(fixture.document_id);
  assert.throws(() => assertNotSelfLoop(id, id), /itself/);
  assert.throws(
    () =>
      buildCreateEdgePayload({
        parent: id,
        child: id,
        relation: REL_GENERIC_RELATED,
        schemaId: EDGE_SCHEMA.id,
        schemaVersion: EDGE_SCHEMA.version,
        schemaHash: EDGE_SCHEMA.hash,
        amount: 0,
        currency: "USD",
        salt,
      }),
    /itself/,
  );
  assert.throws(
    () =>
      buildPledgePayload({
        docId: id,
        financingDocId: id,
        amount: 1n,
        currency: "USD",
        salt,
      }),
    /itself/,
  );
});

test("local DAG pre-check matches consensus", () => {
  const a = "aa".repeat(32);
  const b = "bb".repeat(32);
  const c = "cc".repeat(32);
  const active = (parent_hex: string, child_hex: string) => ({
    parent_hex,
    child_hex,
    status: 0,
  });
  const revoked = { parent_hex: a, child_hex: b, status: 1 };
  assert.equal(wouldCreateCycle([active(a, b)], a, b), false);
  assert.equal(wouldCreateCycle([active(a, b)], b, a), true);
  assert.equal(wouldCreateCycle([active(a, b), active(b, c)], c, a), true);
  assert.equal(wouldCreateCycle([active(a, c), active(b, c)], a, b), false);
  assert.equal(wouldCreateCycle([revoked], b, a), false);
  assert.doesNotThrow(() => assertDagEdge([active(a, c), active(b, c)], a, b));
  assert.throws(() => assertDagEdge([active(a, b)], b, a), /cycle/);
  assert.doesNotThrow(() => assertDagDepth(MAX_DAG_DEPTH - 1));
  assert.throws(() => assertDagDepth(MAX_DAG_DEPTH), /depth/);
  assert.deepEqual(walkLineage([active(a, b), active(b, c)], a), [b, c]);
  assert.deepEqual(walkLineage([active(a, b), active(b, c)], c, "upstream"), [b, a]);
  assert.deepEqual(walkLineage([revoked], a), []);
});

test("currency normalization is ASCII-only, as the consensus code is", () => {
  // JavaScript `toUpperCase` folds these into valid-looking currencies that
  // Rust's `to_ascii_uppercase` never produces. "usß" became "USSS", which the
  // chain accepted as a currency of its own, so the invoice was booked in a
  // currency the caller never asked for.
  assert.throws(() => normalizeCurrency("usß"), /3-8 uppercase ASCII/);
  assert.throws(() => normalizeCurrency("uſd"), /3-8 uppercase ASCII/);
  assert.throws(() => normalizeCurrency("ısd"), /3-8 uppercase ASCII/);
  assert.equal(normalizeCurrency(" usd "), "USD");
});

test("trimming matches Rust's whitespace set", () => {
  // JS `trim` strips U+FEFF and keeps U+0085; Rust's `trim` does the opposite.
  // Either way the chain hashes different bytes into `document_id` than the
  // SDK did, so the transaction is rejected after paying, or stored under a
  // legal id the caller never supplied.
  assert.equal(trimLikeRust("VAT-123\u0085"), "VAT-123");
  assert.equal(trimLikeRust("﻿VAT-123"), "﻿VAT-123");
  assert.equal(trimLikeRust("  VAT-123\t"), "VAT-123");
});

test("integer encoders reject empty, fractional and oversized input", () => {
  // `BigInt("")` is 0n, so an empty amount field signed a zero-face invoice
  // that the chain accepted.
  assert.throws(() => u128(""), /decimal integer/);
  assert.throws(() => u128("  "), /decimal integer/);
  assert.throws(() => u128("1.5"), /decimal integer/);
  assert.throws(() => u128(-1), /negative/);
  // `DataView` setters silently take the value modulo the field width.
  assert.throws(() => u16(65536), /16 bits/);
  assert.throws(() => u64(2n ** 64n), /64 bits/);
  assert.throws(() => u64(9007199254740993), /safe integer/);
  assert.deepEqual(u128("1000"), u128(1000n));
});

test("builders reject a fixed-width field of the wrong length", () => {
  // A 20-byte EVM address passed as `subject` used to shift every later field,
  // so the payload was signed and paid for before the chain rejected it.
  const evmAddress = new Uint8Array(20).fill(0x11);
  assert.throws(
    () =>
      buildCreateDocumentPayload({
        schemaId: new Uint8Array(32),
        schemaVersion: 1,
        schemaHash: new Uint8Array(32),
        issuer: new Uint8Array(32),
        subject: evmAddress,
        docType: "invoice",
        legalId: "VAT-123",
        docNumber: "INV-1",
        currency: "USD",
        faceAmount: 1n,
        financingBase: 0n,
        issuedAt: 1n,
        dueAt: 0n,
        payloadHash: new Uint8Array(32),
        payloadUri: "",
      }),
    /subject must be 32 bytes, got 20/,
  );
  assert.throws(
    () => buildRevokeEdgePayload({ edgeId: new Uint8Array(31) }),
    /edgeId must be 32 bytes/,
  );
});
