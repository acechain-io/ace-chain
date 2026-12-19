/**
 * Shared request, payload and result contract for local and gateway integrations.
 *
 * Both modes accept the same `InvoiceMintRequest` and return the same `InvoiceMintResult`.
 * The only differences are where encryption/signing happens (local process vs gateway)
 * and who holds the ACE-GF identity.
 */
import { createHash } from "node:crypto";
import { recipientFromContactCard } from "@acechain/ace-vc/node/issuer";
import { normalizeCurrency } from "@acechain/ace-graph";

export const INVOICE_PLAINTEXT_SCHEMA = "ace.invoice.v1";
export const INVOICE_COLLECTION_PREFIX = "ace-invoice-v1:";
export const INVOICE_COLLECTION_FLAGS = 6; // burnable | encrypted_payload_allowed
export const INVOICE_ITEM_FLAG_SOULBOUND = 1;
export const INVOICE_COMMITMENT_BINDS_PLAINTEXT = 0;
export const INVOICE_NFT_KIND = "file";

export type InvoiceLineItem = {
  description: string;
  quantity?: string;
  unitPrice?: string;
  amount?: string;
};

export type InvoiceSource = {
  application: string;
  workbook?: string;
  sheet?: string;
  file?: string;
  row?: number;
};

export type InvoiceInput = {
  /** Invoice number; unique within seller and legal id. */
  docNumber: string;
  /** Seller legal/VAT identifier. Defaults to `docNumber`. */
  legalId?: string;
  /** ISO 4217-like currency code (3-8 ASCII letters/digits). */
  currency: string;
  /** Gross face amount in integer minor units, decimal string. */
  faceAmount: string;
  /** Part of the face amount available for financing, integer minor units. Defaults to `faceAmount`. */
  financingBase?: string;
  /** Unix seconds. Defaults to now. */
  issuedAt?: number;
  /** Unix seconds. Defaults to 30 days after `issuedAt`. */
  dueAt?: number;
  sellerName?: string;
  buyerName?: string;
  description?: string;
  lineItems?: InvoiceLineItem[];
  source?: InvoiceSource;
};

export type RecipientReference =
  | { card: string | Record<string, unknown> }
  | { idCom: string; x25519: string; xkem: string; subjectDid?: string };

export type InvoiceCollectionConfig = {
  prefix?: string;
  name?: string;
  symbol?: string;
  baseUri?: string;
};

export type InvoiceMintRequest = {
  /** Optional idempotency key. A gateway replays the same result for the same request. */
  requestId?: string;
  invoice: InvoiceInput;
  recipient: RecipientReference;
  collection?: InvoiceCollectionConfig;
  /** Also create an `ace.invoice` graph document bound to the same payload hash. */
  registerGraphDocument?: boolean;
};

export type InvoiceMintResult = {
  requestId?: string;
  issuerIdCom: string;
  recipientIdCom: string;
  collectionId: string;
  tokenId?: string;
  mintTx: string;
  blockSlot?: number;
  contentCommitment: string;
  uri: string;
  envelopeBytes: number;
  graphDocumentId?: string;
  graphTx?: string;
  graphBlockSlot?: number;
};

export type InvoiceMinter = {
  mintInvoice(request: InvoiceMintRequest): Promise<InvoiceMintResult>;
};

export type ResolvedRecipient = {
  idCom: string;
  x25519: string;
  xkem: string;
  subjectDid?: string;
  source: "signed-card" | "keys";
};

export type NormalizedCollection = {
  prefix: string;
  name: string;
  symbol: string;
  baseUri: string;
  flags: number;
};

export type NormalizedInvoice = {
  docNumber: string;
  legalId: string;
  currency: string;
  faceAmount: string;
  financingBase: string;
  issuedAt: number;
  dueAt: number;
  sellerName?: string;
  buyerName?: string;
  description?: string;
  lineItems?: InvoiceLineItem[];
  source?: InvoiceSource;
};

export type NormalizedInvoiceRequest = {
  requestId?: string;
  invoice: NormalizedInvoice;
  recipient: ResolvedRecipient;
  collection: NormalizedCollection;
  registerGraphDocument: boolean;
};

export type InvoicePlaintext = {
  schema: typeof INVOICE_PLAINTEXT_SCHEMA;
  documentType: "invoice";
  docNumber: string;
  legalId: string;
  currency: string;
  faceAmount: string;
  financingBase: string;
  issuedAt: number;
  dueAt: number;
  seller: { idCom: string; name?: string };
  buyer: { idCom: string; name?: string };
  description?: string;
  lineItems?: InvoiceLineItem[];
  source?: InvoiceSource;
};

export type NormalizeOptions = {
  /** Gateway mode: reject recipient key objects and require a signed contact card. */
  requireSignedCard?: boolean;
  /** Override the clock in tests. */
  nowSec?: number;
};

const HEX32 = /^[0-9a-f]{64}$/;
const DECIMAL = /^[0-9]+$/;
const MAX_U128 = (1n << 128n) - 1n;
const MAX_SAFE_SECONDS = 9_007_199_254_740_991;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function text(value: unknown, field: string, maxLength: number, required = true): string | undefined {
  if (value === undefined || value === null || value === "") {
    if (required) throw new Error(`${field} is required`);
    return undefined;
  }
  if (typeof value !== "string") throw new Error(`${field} must be a string`);
  const trimmed = value.trim();
  if (!trimmed) {
    if (required) throw new Error(`${field} is required`);
    return undefined;
  }
  if (trimmed.length > maxLength) throw new Error(`${field} is longer than ${maxLength} characters`);
  return trimmed;
}

function uintString(value: unknown, field: string): string {
  if (typeof value !== "string") throw new Error(`${field} must be a decimal string of minor units`);
  const trimmed = value.trim();
  if (!DECIMAL.test(trimmed)) throw new Error(`${field} must be an unsigned decimal integer string`);
  const parsed = BigInt(trimmed);
  if (parsed > MAX_U128) throw new Error(`${field} exceeds u128`);
  return parsed.toString();
}

function unixSeconds(value: unknown, field: string): number {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 0 || value > MAX_SAFE_SECONDS) {
    throw new Error(`${field} must be a non-negative integer Unix timestamp in seconds`);
  }
  return value;
}

export function normalizeHex32(value: unknown, field: string): string {
  if (typeof value !== "string") throw new Error(`${field} must be 32 bytes of hex`);
  const clean = value.trim().replace(/^0x/i, "").toLowerCase();
  if (!HEX32.test(clean)) throw new Error(`${field} must be 32 bytes of hex`);
  return clean;
}

export function normalizeInvoice(input: unknown, nowSec = Math.floor(Date.now() / 1000)): NormalizedInvoice {
  if (!isRecord(input)) throw new Error("invoice must be an object");
  const docNumber = text(input.docNumber, "invoice.docNumber", 128)!;
  const legalId = text(input.legalId, "invoice.legalId", 128, false) ?? docNumber;
  if (typeof input.currency !== "string") throw new Error("invoice.currency must be a string");
  const currency = normalizeCurrency(input.currency);
  const faceAmount = uintString(input.faceAmount, "invoice.faceAmount");
  if (BigInt(faceAmount) <= 0n) throw new Error("invoice.faceAmount must be greater than zero");
  const financingBase =
    input.financingBase === undefined ? faceAmount : uintString(input.financingBase, "invoice.financingBase");
  if (BigInt(financingBase) > BigInt(faceAmount)) {
    throw new Error("invoice.financingBase cannot exceed invoice.faceAmount");
  }
  const issuedAt = input.issuedAt === undefined ? nowSec : unixSeconds(input.issuedAt, "invoice.issuedAt");
  const dueAt =
    input.dueAt === undefined
      ? issuedAt + 30 * 86_400
      : unixSeconds(input.dueAt, "invoice.dueAt");
  if (dueAt !== 0 && dueAt < issuedAt) throw new Error("invoice.dueAt cannot precede invoice.issuedAt");

  const sellerName = text(input.sellerName, "invoice.sellerName", 256, false);
  const buyerName = text(input.buyerName, "invoice.buyerName", 256, false);
  const description = text(input.description, "invoice.description", 2048, false);

  let lineItems: InvoiceLineItem[] | undefined;
  if (input.lineItems !== undefined) {
    if (!Array.isArray(input.lineItems)) throw new Error("invoice.lineItems must be an array");
    if (input.lineItems.length > 1000) throw new Error("invoice.lineItems has more than 1000 entries");
    lineItems = input.lineItems.map((raw, index) => {
      if (!isRecord(raw)) throw new Error(`invoice.lineItems[${index}] must be an object`);
      const item: InvoiceLineItem = {
        description: text(raw.description, `invoice.lineItems[${index}].description`, 512)!,
      };
      const quantity = text(raw.quantity, `invoice.lineItems[${index}].quantity`, 64, false);
      const unitPrice = text(raw.unitPrice, `invoice.lineItems[${index}].unitPrice`, 64, false);
      const amount = text(raw.amount, `invoice.lineItems[${index}].amount`, 64, false);
      if (quantity !== undefined) item.quantity = quantity;
      if (unitPrice !== undefined) item.unitPrice = unitPrice;
      if (amount !== undefined) item.amount = amount;
      return item;
    });
  }

  let source: InvoiceSource | undefined;
  if (input.source !== undefined) {
    if (!isRecord(input.source)) throw new Error("invoice.source must be an object");
    source = {
      application: text(input.source.application, "invoice.source.application", 64)!,
    };
    const workbook = text(input.source.workbook, "invoice.source.workbook", 256, false);
    const sheet = text(input.source.sheet, "invoice.source.sheet", 128, false);
    const file = text(input.source.file, "invoice.source.file", 256, false);
    if (workbook !== undefined) source.workbook = workbook;
    if (sheet !== undefined) source.sheet = sheet;
    if (file !== undefined) source.file = file;
    if (input.source.row !== undefined) {
      if (typeof input.source.row !== "number" || !Number.isSafeInteger(input.source.row) || input.source.row < 0) {
        throw new Error("invoice.source.row must be a non-negative integer");
      }
      source.row = input.source.row;
    }
  }

  const normalized: NormalizedInvoice = {
    docNumber,
    legalId,
    currency,
    faceAmount,
    financingBase,
    issuedAt,
    dueAt,
  };
  if (sellerName !== undefined) normalized.sellerName = sellerName;
  if (buyerName !== undefined) normalized.buyerName = buyerName;
  if (description !== undefined) normalized.description = description;
  if (lineItems !== undefined) normalized.lineItems = lineItems;
  if (source !== undefined) normalized.source = source;
  return normalized;
}

export function resolveRecipient(ref: unknown): ResolvedRecipient {
  if (!isRecord(ref)) throw new Error("recipient must be an object");
  if ("card" in ref) {
    const resolved = recipientFromContactCard(ref.card as string | Record<string, unknown>);
    return { ...resolved, source: "signed-card" };
  }
  if ("idCom" in ref && "x25519" in ref && "xkem" in ref) {
    const idCom = normalizeHex32(ref.idCom, "recipient.idCom");
    const x25519 = text(ref.x25519, "recipient.x25519", 4096)!;
    const xkem = text(ref.xkem, "recipient.xkem", 8192)!;
    if (!/^[A-Za-z0-9+/]+={0,2}$/.test(x25519)) throw new Error("recipient.x25519 must be Base64");
    if (!/^[A-Za-z0-9+/]+={0,2}$/.test(xkem)) throw new Error("recipient.xkem must be Base64");
    const subjectDid = text(ref.subjectDid, "recipient.subjectDid", 256, false);
    const resolved: ResolvedRecipient = { idCom, x25519, xkem, source: "keys" };
    if (subjectDid !== undefined) resolved.subjectDid = subjectDid;
    return resolved;
  }
  throw new Error("recipient must be either { card } or { idCom, x25519, xkem }");
}

export function normalizeCollection(input: unknown): NormalizedCollection {
  const raw = input === undefined ? {} : input;
  if (!isRecord(raw)) throw new Error("collection must be an object");
  const prefix = text(raw.prefix, "collection.prefix", 64, false) ?? INVOICE_COLLECTION_PREFIX;
  const name = text(raw.name, "collection.name", 96, false) ?? "ACE Invoices";
  const symbol = text(raw.symbol, "collection.symbol", 32, false) ?? "INV";
  const baseUri = text(raw.baseUri, "collection.baseUri", 256, false) ?? "ace://invoice/";
  return { prefix, name, symbol, baseUri, flags: INVOICE_COLLECTION_FLAGS };
}

export function normalizeInvoiceRequest(request: unknown, options: NormalizeOptions = {}): NormalizedInvoiceRequest {
  if (!isRecord(request)) throw new Error("request must be an object");
  const recipient = resolveRecipient(request.recipient);
  if (options.requireSignedCard && recipient.source !== "signed-card") {
    throw new Error("recipient.card must be a signed contact card in gateway mode");
  }
  const requestId = text(request.requestId, "requestId", 128, false);
  const registerGraphDocument = request.registerGraphDocument;
  if (registerGraphDocument !== undefined && typeof registerGraphDocument !== "boolean") {
    throw new Error("registerGraphDocument must be a boolean");
  }
  const normalized: NormalizedInvoiceRequest = {
    invoice: normalizeInvoice(request.invoice, options.nowSec),
    recipient,
    collection: normalizeCollection(request.collection),
    registerGraphDocument: registerGraphDocument !== false,
  };
  if (requestId !== undefined) normalized.requestId = requestId;
  return normalized;
}

export function buildInvoicePlaintext(
  invoice: NormalizedInvoice,
  issuerIdCom: string,
  recipientIdCom: string,
): { value: InvoicePlaintext; bytes: Uint8Array; sha256Hex: string } {
  const seller: { idCom: string; name?: string } = { idCom: normalizeHex32(issuerIdCom, "issuerIdCom") };
  if (invoice.sellerName !== undefined) seller.name = invoice.sellerName;
  const buyer: { idCom: string; name?: string } = { idCom: normalizeHex32(recipientIdCom, "recipientIdCom") };
  if (invoice.buyerName !== undefined) buyer.name = invoice.buyerName;
  const value: InvoicePlaintext = {
    schema: INVOICE_PLAINTEXT_SCHEMA,
    documentType: "invoice",
    docNumber: invoice.docNumber,
    legalId: invoice.legalId,
    currency: invoice.currency,
    faceAmount: invoice.faceAmount,
    financingBase: invoice.financingBase,
    issuedAt: invoice.issuedAt,
    dueAt: invoice.dueAt,
    seller,
    buyer,
  };
  if (invoice.description !== undefined) value.description = invoice.description;
  if (invoice.lineItems !== undefined) value.lineItems = invoice.lineItems;
  if (invoice.source !== undefined) value.source = invoice.source;
  const bytes = new Uint8Array(Buffer.from(JSON.stringify(value), "utf8"));
  return { value, bytes, sha256Hex: sha256Hex(bytes) };
}

export function sha256Hex(data: Uint8Array | string): string {
  return createHash("sha256").update(typeof data === "string" ? Buffer.from(data, "utf8") : data).digest("hex");
}

/** Collection seed = SHA-256(prefix || creator id_com). */
export function invoiceCollectionSeed(creatorIdCom: string, prefix = INVOICE_COLLECTION_PREFIX): string {
  const id = Buffer.from(normalizeHex32(creatorIdCom, "creatorIdCom"), "hex");
  return createHash("sha256").update(Buffer.from(prefix, "utf8")).update(id).digest("hex");
}

/** Collection id = SHA-256("ace-nft-collection-v1:" || creator id_com || seed), as the chain derives it. */
export function invoiceCollectionId(creatorIdCom: string, prefix = INVOICE_COLLECTION_PREFIX): string {
  const id = Buffer.from(normalizeHex32(creatorIdCom, "creatorIdCom"), "hex");
  const seed = Buffer.from(invoiceCollectionSeed(creatorIdCom, prefix), "hex");
  return createHash("sha256").update(Buffer.from("ace-nft-collection-v1:", "utf8")).update(id).update(seed).digest("hex");
}

export function invoiceNftUri(contentCommitment: string): string {
  return `ace://invoice/${normalizeHex32(contentCommitment, "contentCommitment")}`;
}

export function invoiceRequestFingerprint(request: NormalizedInvoiceRequest): string {
  return sha256Hex(JSON.stringify(request));
}
