export * from "./wire.ts";
export * from "./schema.ts";

import {
  DOCUMENT_SCHEMA,
  INVOICE_SCHEMA,
  RELATIONS,
  EDGE_SCHEMA,
} from "./schema.ts";
import {
  EDGE_STATUS_ACTIVE,
  EDGE_STATUS_REVOKED,
  MAX_DAG_DEPTH,
  MAX_DAG_WALK,
  normalizeCurrency,
  normalizeHex,
  type BuiltPayload,
} from "./wire.ts";

/**
 * A commercial invoice under `ace.invoice`. The tax and jurisdiction details
 * live in the off-chain payload; this record is the on-chain identity and the
 * financing cap the pledge invariant checks.
 */
export interface AceInvoice {
  schemaId?: Uint8Array;
  schemaVersion?: number;
  schemaHash?: Uint8Array;
  issuer: Uint8Array;
  subject: Uint8Array;
  legalId: string;
  docNumber: string;
  currency: string;
  faceAmount: bigint;
  financingBase: bigint;
  issuedAt: bigint;
  dueAt: bigint;
  payloadHash: Uint8Array;
  payloadUri: string;
}

export function invoiceToDocumentArgs(invoice: AceInvoice) {
  return {
    schemaId: invoice.schemaId ?? INVOICE_SCHEMA.id,
    schemaVersion: invoice.schemaVersion ?? INVOICE_SCHEMA.version,
    schemaHash: invoice.schemaHash ?? INVOICE_SCHEMA.hash,
    issuer: invoice.issuer,
    subject: invoice.subject,
    docType: "invoice",
    legalId: invoice.legalId,
    docNumber: invoice.docNumber,
    currency: invoice.currency,
    faceAmount: invoice.faceAmount,
    financingBase: invoice.financingBase,
    issuedAt: invoice.issuedAt,
    dueAt: invoice.dueAt,
    payloadHash: invoice.payloadHash,
    payloadUri: invoice.payloadUri,
  };
}

/** Document view returned by `ace_getGraphDocument` and friends. */
export interface GraphDocumentView {
  doc_id_hex: string;
  schema_id_hex: string;
  schema_version: number;
  schema_hash: string;
  doc_type: string;
  issuer_idcom: string;
  subject_idcom: string | null;
  legal_id: string;
  doc_number: string;
  currency: string;
  face_amount: string;
  financing_base: string;
  financed_amount: string;
  credited_amount: string;
  issued_at: number;
  due_at: number;
  status: number;
  payload_hash: string;
  payload_uri: string;
  created_at: number;
  dag_depth?: number;
  accepted?: boolean;
}

export interface GraphEdgeView {
  edge_id_hex: string;
  parent_hex: string;
  child_hex: string;
  relation_id_hex: string;
  relation_namespace: string;
  relation_name: string;
  relation_version: number;
  schema_id_hex: string;
  schema_version: number;
  schema_hash: string;
  amount: string;
  currency: string;
  status: number;
  creator_idcom: string;
  payload_hash: string;
  salt: string;
  created_at: number;
}

export interface GraphExposureView {
  doc_id_hex: string;
  financing_base: string;
  financed_amount: string;
  available: string;
}

export interface GraphSchemaView {
  schema_id_hex: string;
  namespace: string;
  name: string;
  schema_version: number;
  schema_hash: string;
  owner: string | null;
  validator_id: string | null;
  definition: string;
  created_at: number;
}

/**
 * Local pre-check for the consensus anti-double-financing invariant:
 * `financed + amount <= financing_base`.
 */
export function assertPledgeFits(
  exposure: Pick<GraphExposureView, "financing_base" | "financed_amount">,
  amount: bigint | number | string,
): void {
  const base = BigInt(exposure.financing_base);
  const financed = BigInt(exposure.financed_amount);
  const next = financed + BigInt(amount);
  if (next > base) {
    throw new Error(
      `pledge of ${amount} exceeds financing capacity: financed ${financed}, base ${base}`,
    );
  }
}

/** Local pre-check that a credit note cannot push the base below outstanding. */
export function assertCreditFits(
  exposure: Pick<GraphExposureView, "financing_base" | "financed_amount">,
  amount: bigint | number | string,
): void {
  const next = BigInt(exposure.financing_base) - BigInt(amount);
  const financed = BigInt(exposure.financed_amount);
  if (next < financed) {
    throw new Error(
      `credit of ${amount} would drop the base below financed ${financed}`,
    );
  }
}

/** Local pre-check that a credit note still has unused face amount. */
export function assertCreditNoteFits(
  credit: Pick<GraphDocumentView, "face_amount" | "credited_amount">,
  amount: bigint | number | string,
): void {
  const face = BigInt(credit.face_amount);
  const used = BigInt(credit.credited_amount);
  const next = used + BigInt(amount);
  if (face === 0n) {
    throw new Error("a credit note needs a non-zero face amount");
  }
  if (next > face) {
    throw new Error(
      `credit of ${amount} exceeds the credit note remaining face amount: used ${used}, face ${face}`,
    );
  }
}

/**
 * Local pre-check for the consensus DAG rule: adding parent → child is a
 * cycle iff `child` can already reach `parent` along active edges.
 * Revoked edges are ignored. Throws if the walk exceeds `MAX_DAG_WALK`.
 */
export function wouldCreateCycle(
  edges: Array<Pick<GraphEdgeView, "parent_hex" | "child_hex" | "status">>,
  parentHex: string,
  childHex: string,
): boolean {
  const parent = normalizeHex(parentHex);
  const child = normalizeHex(childHex);
  if (parent === child) {
    return true;
  }
  const outgoing = new Map<string, string[]>();
  for (const edge of edges) {
    if (edge.status !== EDGE_STATUS_ACTIVE) {
      continue;
    }
    const from = normalizeHex(edge.parent_hex);
    const to = normalizeHex(edge.child_hex);
    if (from === to) {
      continue;
    }
    const list = outgoing.get(from) ?? [];
    list.push(to);
    outgoing.set(from, list);
  }
  const seen = new Set<string>([child]);
  const queue = [child];
  while (queue.length > 0) {
    const node = queue.shift()!;
    if (node === parent) {
      return true;
    }
    for (const next of outgoing.get(node) ?? []) {
      if (!seen.has(next)) {
        seen.add(next);
        if (seen.size > MAX_DAG_WALK) {
          throw new Error("lineage walk exceeds bound");
        }
        queue.push(next);
      }
    }
  }
  return false;
}

export function assertDagEdge(
  edges: Array<Pick<GraphEdgeView, "parent_hex" | "child_hex" | "status">>,
  parentHex: string,
  childHex: string,
): void {
  if (wouldCreateCycle(edges, parentHex, childHex)) {
    throw new Error("edge would create a cycle");
  }
}

export function assertDagDepth(parentDepth: number): void {
  if (parentDepth + 1 > MAX_DAG_DEPTH) {
    throw new Error("edge would exceed DAG depth bound");
  }
}

/**
 * Active-edge lineage from `startHex`. Downstream follows parent → child;
 * upstream follows child → parent. Revoked edges are ignored. Throws if the
 * walk exceeds `MAX_DAG_WALK`.
 */
export function walkLineage(
  edges: Array<Pick<GraphEdgeView, "parent_hex" | "child_hex" | "status">>,
  startHex: string,
  direction: "downstream" | "upstream" = "downstream",
): string[] {
  const start = normalizeHex(startHex);
  const adj = new Map<string, string[]>();
  for (const edge of edges) {
    if (edge.status !== EDGE_STATUS_ACTIVE) {
      continue;
    }
    const from = normalizeHex(edge.parent_hex);
    const to = normalizeHex(edge.child_hex);
    if (from === to) {
      continue;
    }
    const key = direction === "downstream" ? from : to;
    const next = direction === "downstream" ? to : from;
    const list = adj.get(key) ?? [];
    list.push(next);
    adj.set(key, list);
  }
  const order: string[] = [];
  const seen = new Set<string>([start]);
  const queue = [start];
  while (queue.length > 0) {
    const node = queue.shift()!;
    if (node !== start) {
      order.push(node);
    }
    for (const next of adj.get(node) ?? []) {
      if (!seen.has(next)) {
        seen.add(next);
        if (seen.size > MAX_DAG_WALK) {
          throw new Error("lineage walk exceeds bound");
        }
        queue.push(next);
      }
    }
  }
  return order;
}

export function isPledgeEdge(edge: Pick<GraphEdgeView, "relation_id_hex">): boolean {
  return edge.relation_id_hex === RELATIONS.financePledge.idHex;
}

export function isActiveEdge(edge: Pick<GraphEdgeView, "status">): boolean {
  return edge.status === EDGE_STATUS_ACTIVE;
}

export function isRevokedEdge(edge: Pick<GraphEdgeView, "status">): boolean {
  return edge.status === EDGE_STATUS_REVOKED;
}

/** The `ace.edge` schema is the generic schema every typed edge carries. */
export const EDGE_SCHEMA_ID = EDGE_SCHEMA.id;
export const DOCUMENT_SCHEMA_ID = DOCUMENT_SCHEMA.id;

/** Convenience: normalize and assert a document currency once, at the edge of the app. */
export function currency(value: string): string {
  return normalizeCurrency(value);
}

export type { BuiltPayload };
