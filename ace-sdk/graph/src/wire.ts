/**
 * Wire helpers for the ACE thin graph protocol.
 *
 * Every payload is an SVM invoke (`0x20`) to program `[0.., 0x04]` with zero
 * accounts. Instruction data starts at byte 34. Identifiers and hashes use
 * length-prefixed SHA-256, matching `ace-n-vm/src/graph.rs`.
 */
import { sha256 } from "@noble/hashes/sha256";

export const GRAPH_PROGRAM_ID = hexToBytes(
  "0000000000000000000000000000000000000000000000000000000000000004",
);
export const GRAPH_VERSION = 1;
/** Longest directed path of active edges. Keep in sync with `ace-n-vm/src/graph.rs`. */
export const MAX_DAG_DEPTH = 32;
/** Unique documents visited while checking that a new edge stays a DAG. */
export const MAX_DAG_WALK = 256;

export const OP_REGISTER_SCHEMA = 0x00;
export const OP_CREATE_DOCUMENT = 0x10;
export const OP_UPDATE_DOCUMENT_STATUS = 0x11;
export const OP_CREATE_EDGE = 0x20;
export const OP_REVOKE_EDGE = 0x21;
export const OP_PLEDGE = 0x30;
export const OP_RELEASE_PLEDGE = 0x31;
export const OP_APPLY_CREDIT = 0x32;

export const DOC_STATUS_ISSUED = 0;
export const DOC_STATUS_ACCEPTED = 1;
export const DOC_STATUS_FINANCED = 2;
export const DOC_STATUS_SETTLED = 3;
export const DOC_STATUS_CREDITED = 4;
export const DOC_STATUS_VOIDED = 5;

export const EDGE_STATUS_ACTIVE = 0;
export const EDGE_STATUS_REVOKED = 1;

export interface RelationRef {
  namespace: string;
  name: string;
  version: number;
}

export const REL_DOCUMENT_SUPERSEDES: RelationRef = {
  namespace: "ace",
  name: "document.supersedes",
  version: 1,
};
export const REL_DOCUMENT_CORRECTS: RelationRef = {
  namespace: "ace",
  name: "document.corrects",
  version: 1,
};
export const REL_INVOICE_CREDIT_NOTE: RelationRef = {
  namespace: "ace",
  name: "invoice.credit-note-of",
  version: 1,
};
export const REL_FINANCE_PLEDGE: RelationRef = {
  namespace: "ace",
  name: "finance.pledge",
  version: 1,
};
export const REL_SETTLEMENT_SETTLES: RelationRef = {
  namespace: "ace",
  name: "settlement.settles",
  version: 1,
};
export const REL_LOGISTICS_SHIPS: RelationRef = {
  namespace: "ace",
  name: "logistics.ships",
  version: 1,
};
export const REL_GENERIC_RELATED: RelationRef = {
  namespace: "ace",
  name: "generic.related",
  version: 1,
};

export const BUILTIN_RELATIONS: RelationRef[] = [
  REL_DOCUMENT_SUPERSEDES,
  REL_DOCUMENT_CORRECTS,
  REL_INVOICE_CREDIT_NOTE,
  REL_FINANCE_PLEDGE,
  REL_SETTLEMENT_SETTLES,
  REL_LOGISTICS_SHIPS,
  REL_GENERIC_RELATED,
];

/** Target of a builder: the id the program derives and the signed payload. */
export interface BuiltPayload {
  id: Uint8Array;
  payload: Uint8Array;
}

const encoder = new TextEncoder();

export function utf8(value: string): Uint8Array {
  return encoder.encode(value);
}

export function hexToBytes(value: string): Uint8Array {
  const clean = value.startsWith("0x") || value.startsWith("0X") ? value.slice(2) : value;
  if (clean.length % 2 !== 0 || /[^0-9a-fA-F]/.test(clean)) {
    throw new Error(`invalid hex: ${value}`);
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i += 1) {
    out[i] = Number.parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
}

export function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) {
    return false;
  }
  for (let i = 0; i < a.length; i += 1) {
    if (a[i] !== b[i]) {
      return false;
    }
  }
  return true;
}

/** Consensus rejects a self-loop; builders fail locally so the payload is never signed. */
export function assertNotSelfLoop(parent: Uint8Array, child: Uint8Array): void {
  if (bytesEqual(parent, child)) {
    throw new Error("an edge cannot point a document at itself");
  }
}

export function normalizeHex(value: string): string {
  const clean = value.startsWith("0x") || value.startsWith("0X") ? value.slice(2) : value;
  if (clean.length % 2 !== 0 || /[^0-9a-fA-F]/.test(clean)) {
    throw new Error(`invalid hex: ${value}`);
  }
  return clean.toLowerCase();
}

export function concat(...parts: Uint8Array[]): Uint8Array {
  const total = parts.reduce((sum, part) => sum + part.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

export function u16(value: number): Uint8Array {
  const out = new Uint8Array(2);
  new DataView(out.buffer).setUint16(0, value, true);
  return out;
}

export function u32(value: number): Uint8Array {
  const out = new Uint8Array(4);
  new DataView(out.buffer).setUint32(0, value, true);
  return out;
}

export function u64(value: bigint | number): Uint8Array {
  const out = new Uint8Array(8);
  new DataView(out.buffer).setBigUint64(0, BigInt(value), true);
  return out;
}

export function u128(value: bigint | number | string): Uint8Array {
  let remaining = BigInt(value);
  if (remaining < 0n) {
    throw new Error("u128 cannot be negative");
  }
  const out = new Uint8Array(16);
  for (let i = 0; i < 16; i += 1) {
    out[i] = Number(remaining & 0xffn);
    remaining >>= 8n;
  }
  if (remaining !== 0n) {
    throw new Error("u128 overflow");
  }
  return out;
}

export function str16(value: string): Uint8Array {
  const bytes = utf8(value);
  return concat(u16(bytes.length), bytes);
}

export function str32(value: string): Uint8Array {
  const bytes = utf8(value);
  return concat(u32(bytes.length), bytes);
}

export function hashParts(domain: string, parts: Uint8Array[]): Uint8Array {
  const chunks: Uint8Array[] = [utf8(domain)];
  for (const part of parts) {
    chunks.push(u64(part.length), part);
  }
  return sha256(concat(...chunks));
}

export function schemaId(namespace: string, name: string, version: number): Uint8Array {
  return hashParts("ace-graph-schema:v1:", [utf8(namespace), utf8(name), u32(version)]);
}

export function relationId(relation: RelationRef): Uint8Array;
export function relationId(namespace: string, name: string, version: number): Uint8Array;
export function relationId(
  relationOrNamespace: RelationRef | string,
  name?: string,
  version?: number,
): Uint8Array {
  const relation =
    typeof relationOrNamespace === "string"
      ? { namespace: relationOrNamespace, name: name ?? "", version: version ?? 0 }
      : relationOrNamespace;
  return hashParts("ace-graph-relation:v1:", [
    utf8(relation.namespace),
    utf8(relation.name),
    u32(relation.version),
  ]);
}

/** 3-8 uppercase ASCII letters or digits. */
export function normalizeCurrency(value: string): string {
  const normalized = value.trim().toUpperCase();
  if (!/^[A-Z0-9]{3,8}$/.test(normalized)) {
    throw new Error("currency must be 3-8 uppercase ASCII letters or digits");
  }
  return normalized;
}

function packCurrency(currency: string): Uint8Array {
  const out = new Uint8Array(8);
  out.set(utf8(currency), 0);
  return out;
}

export function documentId(
  issuer: Uint8Array,
  legalId: string,
  docNumber: string,
  issuedAt: bigint | number,
  currency: string,
): Uint8Array {
  return hashParts("ace-graph-document:v1:", [
    issuer,
    utf8(legalId),
    utf8(docNumber),
    u64(issuedAt),
    utf8(currency),
  ]);
}

export function edgeId(
  parent: Uint8Array,
  child: Uint8Array,
  relation: Uint8Array,
  salt: Uint8Array,
): Uint8Array {
  return hashParts("ace-graph-edge:v1:", [parent, child, relation, salt]);
}

function invoke(data: Uint8Array): Uint8Array {
  return concat(new Uint8Array([0x20]), GRAPH_PROGRAM_ID, new Uint8Array([0]), data);
}

export interface RegisterSchemaArgs {
  namespace: string;
  name: string;
  version: number;
  definition: string;
  validatorId?: Uint8Array;
}

export function buildRegisterSchemaPayload(args: RegisterSchemaArgs): BuiltPayload {
  const id = schemaId(args.namespace, args.name, args.version);
  const validatorId = args.validatorId ?? new Uint8Array(32);
  if (validatorId.length !== 32) {
    throw new Error("validatorId must be 32 bytes");
  }
  const data = concat(
    new Uint8Array([OP_REGISTER_SCHEMA, GRAPH_VERSION]),
    id,
    u32(args.version),
    validatorId,
    str16(args.namespace),
    str16(args.name),
    str32(args.definition),
  );
  return { id, payload: invoke(data) };
}

export interface CreateDocumentArgs {
  schemaId: Uint8Array;
  schemaVersion: number;
  schemaHash: Uint8Array;
  issuer: Uint8Array;
  subject: Uint8Array;
  docType: string;
  legalId: string;
  docNumber: string;
  currency: string;
  faceAmount: bigint | number | string;
  financingBase: bigint | number | string;
  issuedAt: bigint | number;
  dueAt: bigint | number;
  payloadHash: Uint8Array;
  payloadUri: string;
}

export function buildCreateDocumentPayload(args: CreateDocumentArgs): BuiltPayload {
  const currency = normalizeCurrency(args.currency);
  const legalId = args.legalId.trim();
  const docNumber = args.docNumber.trim();
  const issuedAt = BigInt(args.issuedAt);
  const dueAt = BigInt(args.dueAt);
  if (dueAt !== 0n && dueAt < issuedAt) {
    throw new Error("due_at precedes issued_at");
  }
  const id = documentId(args.issuer, legalId, docNumber, args.issuedAt, currency);
  const data = concat(
    new Uint8Array([OP_CREATE_DOCUMENT, GRAPH_VERSION]),
    id,
    args.schemaId,
    u32(args.schemaVersion),
    args.schemaHash,
    args.subject,
    u128(args.faceAmount),
    u128(args.financingBase),
    u64(args.issuedAt),
    u64(args.dueAt),
    args.payloadHash,
    packCurrency(currency),
    str16(args.docType.trim()),
    str16(legalId),
    str16(docNumber),
    str16(args.payloadUri),
  );
  return { id, payload: invoke(data) };
}

export function buildUpdateDocumentStatusPayload(args: {
  docId: Uint8Array;
  newStatus: number;
  reasonHash?: Uint8Array;
}): Uint8Array {
  if (args.newStatus > DOC_STATUS_VOIDED) {
    throw new Error("unknown document status");
  }
  const data = concat(
    new Uint8Array([OP_UPDATE_DOCUMENT_STATUS, GRAPH_VERSION]),
    args.docId,
    new Uint8Array([args.newStatus]),
    args.reasonHash ?? new Uint8Array(32),
  );
  return invoke(data);
}

export interface CreateEdgeArgs {
  parent: Uint8Array;
  child: Uint8Array;
  relation: RelationRef;
  schemaId: Uint8Array;
  schemaVersion: number;
  schemaHash: Uint8Array;
  amount: bigint | number | string;
  currency: string;
  payloadHash?: Uint8Array;
  salt: Uint8Array;
}

export function buildCreateEdgePayload(args: CreateEdgeArgs): BuiltPayload {
  const relation = relationId(args.relation);
  if (
    relationEquals(args.relation, REL_FINANCE_PLEDGE) ||
    relationEquals(args.relation, REL_INVOICE_CREDIT_NOTE)
  ) {
    throw new Error("managed relation: use buildPledgePayload or buildApplyCreditPayload");
  }
  assertNotSelfLoop(args.parent, args.child);
  if (BigInt(args.amount) !== 0n) {
    throw new Error("CreateEdge cannot carry an amount; use Pledge or ApplyCredit");
  }
  if (args.salt.length !== 32) {
    throw new Error("salt must be 32 bytes");
  }
  const currency = normalizeCurrency(args.currency);
  const id = edgeId(args.parent, args.child, relation, args.salt);
  const data = concat(
    new Uint8Array([OP_CREATE_EDGE, GRAPH_VERSION]),
    id,
    args.parent,
    args.child,
    relation,
    u32(args.relation.version),
    args.schemaId,
    u32(args.schemaVersion),
    args.schemaHash,
    u128(args.amount),
    args.payloadHash ?? new Uint8Array(32),
    args.salt,
    packCurrency(currency),
    str16(args.relation.namespace),
    str16(args.relation.name),
  );
  return { id, payload: invoke(data) };
}

export function buildRevokeEdgePayload(args: {
  edgeId: Uint8Array;
  reasonHash?: Uint8Array;
}): Uint8Array {
  return invoke(
    concat(
      new Uint8Array([OP_REVOKE_EDGE, GRAPH_VERSION]),
      args.edgeId,
      args.reasonHash ?? new Uint8Array(32),
    ),
  );
}

export interface PledgeArgs {
  docId: Uint8Array;
  financingDocId: Uint8Array;
  amount: bigint | number | string;
  currency: string;
  salt: Uint8Array;
}

export function buildPledgePayload(args: PledgeArgs): BuiltPayload {
  assertNotSelfLoop(args.docId, args.financingDocId);
  if (args.salt.length !== 32) {
    throw new Error("salt must be 32 bytes");
  }
  const currency = normalizeCurrency(args.currency);
  const relation = relationId(REL_FINANCE_PLEDGE);
  const id = edgeId(args.docId, args.financingDocId, relation, args.salt);
  const data = concat(
    new Uint8Array([OP_PLEDGE, GRAPH_VERSION]),
    id,
    args.docId,
    args.financingDocId,
    u128(args.amount),
    args.salt,
    packCurrency(currency),
  );
  return { id, payload: invoke(data) };
}

export function buildReleasePledgePayload(args: {
  docId: Uint8Array;
  edgeId: Uint8Array;
}): Uint8Array {
  return invoke(
    concat(
      new Uint8Array([OP_RELEASE_PLEDGE, GRAPH_VERSION]),
      args.docId,
      args.edgeId,
    ),
  );
}

export interface ApplyCreditArgs {
  invoiceId: Uint8Array;
  creditId: Uint8Array;
  amount: bigint | number | string;
  currency: string;
  salt: Uint8Array;
}

export function buildApplyCreditPayload(args: ApplyCreditArgs): BuiltPayload {
  assertNotSelfLoop(args.invoiceId, args.creditId);
  if (args.salt.length !== 32) {
    throw new Error("salt must be 32 bytes");
  }
  const currency = normalizeCurrency(args.currency);
  const relation = relationId(REL_INVOICE_CREDIT_NOTE);
  const id = edgeId(args.invoiceId, args.creditId, relation, args.salt);
  const data = concat(
    new Uint8Array([OP_APPLY_CREDIT, GRAPH_VERSION]),
    id,
    args.invoiceId,
    args.creditId,
    u128(args.amount),
    args.salt,
    packCurrency(currency),
  );
  return { id, payload: invoke(data) };
}

export function relationEquals(a: RelationRef, b: RelationRef): boolean {
  return (
    a.namespace === b.namespace && a.name === b.name && a.version === b.version
  );
}
