import { generateKeyPairSync, sign, createHash } from "node:crypto";
import { test } from "node:test";
import assert from "node:assert/strict";
import { cardBindingInput, userCollectionId } from "@acechain/ace-vc/node/issuer";
import {
  buildInvoicePlaintext,
  invoiceCollectionId,
  invoiceCollectionSeed,
  invoiceNftUri,
  normalizeInvoice,
  normalizeInvoiceRequest,
  sha256Hex,
} from "./contract.ts";

function signedContactCard() {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const publicDer = publicKey.export({ format: "der", type: "spki" });
  const ed25519 = Buffer.from(publicDer.subarray(publicDer.length - 32)).toString("hex");
  const idCom = "11".repeat(32);
  const x25519 = Buffer.alloc(32, 2).toString("base64");
  const xkem = Buffer.alloc(64, 3).toString("base64");
  const binding = cardBindingInput(idCom, x25519, xkem);
  const message = Buffer.concat([Buffer.from("ace/msg/v1\0", "utf8"), binding]);
  const signature = sign(null, message, privateKey).toString("hex");
  return {
    ace_crypto: {
      id_com: idCom,
      x25519_b64: x25519,
      xkem_b64: xkem,
      aliases: { ace_ed25519: ed25519, ace_ed25519_sig: signature },
    },
  };
}

test("normalizeInvoice applies defaults and canonicalizes fields", () => {
  const invoice = normalizeInvoice(
    {
      docNumber: "  INV-1 ",
      currency: "eur",
      faceAmount: "0001000",
      issuedAt: 1_800_000_000,
      description: "  services ",
    },
    1_700_000_000,
  );
  assert.equal(invoice.docNumber, "INV-1");
  assert.equal(invoice.legalId, "INV-1");
  assert.equal(invoice.currency, "EUR");
  assert.equal(invoice.faceAmount, "1000");
  assert.equal(invoice.financingBase, "1000");
  assert.equal(invoice.issuedAt, 1_800_000_000);
  assert.equal(invoice.dueAt, 1_800_000_000 + 30 * 86_400);
  assert.equal(invoice.description, "services");
});

test("registerGraphDocument defaults to true and can be disabled", () => {
  const base = {
    invoice: { docNumber: "INV-1", currency: "EUR", faceAmount: "1000" },
    recipient: {
      idCom: "11".repeat(32),
      x25519: Buffer.alloc(32, 2).toString("base64"),
      xkem: Buffer.alloc(1184, 3).toString("base64"),
    },
  };
  assert.equal(normalizeInvoiceRequest(base).registerGraphDocument, true);
  assert.equal(normalizeInvoiceRequest({ ...base, registerGraphDocument: false }).registerGraphDocument, false);
});

test("normalizeInvoice rejects invalid commercial fields", () => {
  const base = { docNumber: "INV-1", currency: "EUR", faceAmount: "1000" };
  assert.throws(() => normalizeInvoice({ ...base, faceAmount: "0" }), /greater than zero/);
  assert.throws(() => normalizeInvoice({ ...base, financingBase: "1001" }), /cannot exceed/);
  assert.throws(() => normalizeInvoice({ ...base, currency: "€UR" }), /currency/);
  assert.throws(() => normalizeInvoice({ ...base, dueAt: 100, issuedAt: 200 }), /precede/);
  assert.throws(() => normalizeInvoice({ ...base, faceAmount: "10.50" }), /decimal/);
});

test("buildInvoicePlaintext is deterministic and commits to its bytes", () => {
  const invoice = normalizeInvoice({
    docNumber: "INV-2",
    legalId: "VAT-2",
    currency: "USD",
    faceAmount: "25000",
    financingBase: "20000",
    issuedAt: 1000,
    dueAt: 2000,
    sellerName: "Seller",
    buyerName: "Buyer",
  });
  const built = buildInvoicePlaintext(invoice, "aa".repeat(32), "bb".repeat(32));
  assert.equal(built.value.schema, "ace.invoice.v1");
  assert.equal(built.value.seller.idCom, "aa".repeat(32));
  assert.equal(built.value.buyer.name, "Buyer");
  assert.equal(built.sha256Hex, sha256Hex(Buffer.from(JSON.stringify(built.value), "utf8")));
  assert.equal(invoiceNftUri(built.sha256Hex), `ace://invoice/${built.sha256Hex}`);
});

test("contact cards are verified and required when gateway options ask for it", () => {
  const card = signedContactCard();
  const normalized = normalizeInvoiceRequest({
    invoice: { docNumber: "INV-3", currency: "EUR", faceAmount: "100" },
    recipient: { card },
  });
  assert.equal(normalized.recipient.source, "signed-card");
  assert.equal(normalized.recipient.idCom, "11".repeat(32));

  const tampered = structuredClone(card);
  tampered.ace_crypto.aliases.ace_ed25519_sig = "00".repeat(64);
  assert.throws(
    () =>
      normalizeInvoiceRequest({
        invoice: { docNumber: "INV-3", currency: "EUR", faceAmount: "100" },
        recipient: { card: tampered },
      }),
    /not signed/,
  );

  const raw = {
    idCom: "cc".repeat(32),
    x25519: Buffer.alloc(32, 4).toString("base64"),
    xkem: Buffer.alloc(64, 5).toString("base64"),
  };
  assert.equal(
    normalizeInvoiceRequest(
      {
        invoice: { docNumber: "INV-3", currency: "EUR", faceAmount: "100" },
        recipient: raw,
      },
      { requireSignedCard: false },
    ).recipient.source,
    "keys",
  );
  assert.throws(
    () =>
      normalizeInvoiceRequest(
        {
          invoice: { docNumber: "INV-3", currency: "EUR", faceAmount: "100" },
          recipient: raw,
        },
        { requireSignedCard: true },
      ),
    /signed contact card/,
  );
});

test("collection seed and id follow the chain derivation", () => {
  const creator = "22".repeat(32);
  const prefix = "ace-invoice-v1:";
  const seed = invoiceCollectionSeed(creator, prefix);
  const expectedSeed = createHash("sha256")
    .update(Buffer.from(prefix, "utf8"))
    .update(Buffer.from(creator, "hex"))
    .digest("hex");
  assert.equal(seed, expectedSeed);
  assert.equal(invoiceCollectionId(creator, prefix), userCollectionId(creator, seed));
});
