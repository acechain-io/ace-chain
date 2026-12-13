/**
 * Built-in `ace.*` graph schemas. The definitions are the exact strings hashed
 * on chain, so their ids and hashes match `ace-n-vm/src/graph.rs`.
 */
import { sha256 } from "@noble/hashes/sha256";
import {
  BUILTIN_RELATIONS,
  REL_DOCUMENT_CORRECTS,
  REL_DOCUMENT_SUPERSEDES,
  REL_FINANCE_PLEDGE,
  REL_GENERIC_RELATED,
  REL_INVOICE_CREDIT_NOTE,
  REL_LOGISTICS_SHIPS,
  REL_SETTLEMENT_SETTLES,
  bytesToHex,
  relationId,
  schemaId,
  utf8,
  type RelationRef,
} from "./wire.ts";

export const DOCUMENT_SCHEMA_JSON =
  '{"schema":"ace.document","version":1,"description":"Generic document identity and lifecycle. Payloads stay off-chain; payload_hash commits to the canonical payload.","fields":["doc_type","issuer","subject","legal_id","doc_number","currency","face_amount","financing_base","issued_at","due_at","payload_hash","payload_uri"],"indexes":["issuer","subject","legal_id+doc_number+currency","currency","status"]}';

export const INVOICE_SCHEMA_JSON =
  '{"schema":"ace.invoice","version":1,"extends":"ace.document","description":"Commercial invoice profile. Tax lines, VAT/GST identifiers and jurisdiction codes live in the off-chain payload; the on-chain record keeps the composite identity and financing base.","standards":{"eu":"EN 16931 / Peppol BIS 3.0","jp":"Qualified Invoice (T + 13 digits)"},"fields":["tax_breakdown","reverse_charge","exemption_reason","exchange_rate"],"indexes":["issuer_legal_id","doc_number","currency","due_at"]}';

export const FINANCE_SCHEMA_JSON =
  '{"schema":"ace.finance","version":1,"extends":"ace.document","description":"Financing contract or assignment document that can be the child endpoint of ace.finance.pledge.","fields":["facility_id","advance_rate","settlement_currency"],"indexes":["facility_id"]}';

export const EDGE_SCHEMA_JSON =
  '{"schema":"ace.edge","version":1,"description":"Thin edge payload. Relation semantics are identified by namespace, name and version; amount is optional and must use the parent document currency.","fields":["relation","amount","currency","payload_hash"],"indexes":["parent","child","relation_id"]}';

export interface BuiltinSchema {
  id: Uint8Array;
  idHex: string;
  namespace: string;
  name: string;
  version: number;
  hash: Uint8Array;
  hashHex: string;
  definition: string;
}

function define(namespace: string, name: string, version: number, definition: string): BuiltinSchema {
  const id = schemaId(namespace, name, version);
  const hash = sha256(utf8(definition));
  return {
    id,
    idHex: bytesToHex(id),
    namespace,
    name,
    version,
    hash,
    hashHex: bytesToHex(hash),
    definition,
  };
}

export const DOCUMENT_SCHEMA = define("ace", "document", 1, DOCUMENT_SCHEMA_JSON);
export const INVOICE_SCHEMA = define("ace", "invoice", 1, INVOICE_SCHEMA_JSON);
export const FINANCE_SCHEMA = define("ace", "finance", 1, FINANCE_SCHEMA_JSON);
export const EDGE_SCHEMA = define("ace", "edge", 1, EDGE_SCHEMA_JSON);

export const BUILTIN_SCHEMAS: BuiltinSchema[] = [
  DOCUMENT_SCHEMA,
  INVOICE_SCHEMA,
  FINANCE_SCHEMA,
  EDGE_SCHEMA,
];

export function builtinSchemaById(id: Uint8Array): BuiltinSchema | undefined {
  const hex = bytesToHex(id);
  return BUILTIN_SCHEMAS.find((schema) => schema.idHex === hex);
}

export function builtinSchemaByName(
  namespace: string,
  name: string,
  version: number,
): BuiltinSchema | undefined {
  return BUILTIN_SCHEMAS.find(
    (schema) =>
      schema.namespace === namespace && schema.name === name && schema.version === version,
  );
}

export interface BuiltinRelation extends RelationRef {
  id: Uint8Array;
  idHex: string;
}

function relation(ref: RelationRef): BuiltinRelation {
  const id = relationId(ref);
  return { ...ref, id, idHex: bytesToHex(id) };
}

export const RELATIONS = {
  documentSupersedes: relation(REL_DOCUMENT_SUPERSEDES),
  documentCorrects: relation(REL_DOCUMENT_CORRECTS),
  invoiceCreditNoteOf: relation(REL_INVOICE_CREDIT_NOTE),
  financePledge: relation(REL_FINANCE_PLEDGE),
  settlementSettles: relation(REL_SETTLEMENT_SETTLES),
  logisticsShips: relation(REL_LOGISTICS_SHIPS),
  genericRelated: relation(REL_GENERIC_RELATED),
} as const;

export const BUILTIN_RELATION_REFS: RelationRef[] = BUILTIN_RELATIONS;
