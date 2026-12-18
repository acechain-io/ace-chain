//! Thin on-chain document graph (program id `0x04`).
//!
//! Documents are immutable identities plus a mutable lifecycle record. Edges
//! link two documents by a namespaced, versioned relation. Payloads stay
//! off-chain; a document commits to its canonical payload with a 32-byte hash.
//!
//! Active edges form a protocol-level DAG: parent is upstream, child is
//! downstream (Order → Invoice → Payment → Refund). Fan-in and fan-out are
//! allowed; cycles and paths longer than `MAX_DAG_DEPTH` are not. Depth is
//! stored on each document and is monotonic (revoking an edge does not
//! recompute it).
//!
//! The core deliberately knows only three semantic relations:
//! - `ace.finance.pledge` (aggregate exposure per receivable)
//! - `ace.invoice.credit-note-of` (reduce the financing base; consumes the
//!   credit note's face amount; both documents share an issuer)
//! - generic `ace.*` / third-party relations (stored, authorised, indexed;
//!   CreateEdge cannot carry an amount). `ace.document.supersedes` voids the
//!   original and is irrevocable. A pledge can be released only by a party
//!   to the financing document.
//!
//! Jurisdiction-specific invoice rules belong in a schema/profile validator,
//! not in consensus state.

use std::collections::{HashMap, HashSet, VecDeque};

use ace_engine::receipt::StateChange;
use ace_model::account::{Account, AccountId};
use ace_model::state_tree::StateTree;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::svm::programs::{SvmProgram, GRAPH_PROGRAM_ID};

const ZERO32: [u8; 32] = [0u8; 32];

const DOC_HDR_PREFIX: &[u8] = b"graph-doc:";
const DOC_CHUNK_PREFIX: &[u8] = b"graph-doc-chunk:";
const EDGE_HDR_PREFIX: &[u8] = b"graph-edge:";
const EDGE_CHUNK_PREFIX: &[u8] = b"graph-edge-chunk:";
const SCHEMA_HDR_PREFIX: &[u8] = b"graph-schema:";
const SCHEMA_CHUNK_PREFIX: &[u8] = b"graph-schema-chunk:";
const EXPOSURE_PREFIX: &[u8] = b"graph-exposure:";

const DOC_IDENT_PREFIX: &[u8] = b"graph-doc-ident:";
const DOC_ISSUER_CNT: &[u8] = b"graph-doc-issuer-cnt:";
const DOC_ISSUER_ITEM: &[u8] = b"graph-doc-issuer-item:";
const DOC_SUBJECT_CNT: &[u8] = b"graph-doc-subject-cnt:";
const DOC_SUBJECT_ITEM: &[u8] = b"graph-doc-subject-item:";
const EDGE_PARENT_CNT: &[u8] = b"graph-edge-parent-cnt:";
const EDGE_PARENT_ITEM: &[u8] = b"graph-edge-parent-item:";
const EDGE_CHILD_CNT: &[u8] = b"graph-edge-child-cnt:";
const EDGE_CHILD_ITEM: &[u8] = b"graph-edge-child-item:";
const EDGE_REL_CNT: &[u8] = b"graph-edge-rel-cnt:";
const EDGE_REL_ITEM: &[u8] = b"graph-edge-rel-item:";
const SCHEMA_CNT: &[u8] = b"graph-schema-cnt:";
const SCHEMA_ITEM: &[u8] = b"graph-schema-item:";

pub const GRAPH_VERSION: u8 = 1;
pub const MAX_DOCUMENT_BYTES: usize = 8 * 1024;
pub const MAX_EDGE_BYTES: usize = 8 * 1024;
pub const MAX_SCHEMA_BYTES: usize = 16 * 1024;
pub const MAX_INDEX_ENTRIES: u64 = 4096;
/// Longest directed path of active edges. Matches commercial lineage
/// (order → invoice → payment → refund, plus multi-tier supply chain).
pub const MAX_DAG_DEPTH: u32 = 32;
/// Unique documents visited while checking that a new edge stays a DAG.
/// Fail closed: a walk that would exceed this bound is rejected.
pub const MAX_DAG_WALK: usize = 256;
/// Edges loaded across one lineage walk. `MAX_DAG_WALK` counts distinct
/// documents, so on its own it bounds neither a node's fan-out nor the
/// re-expansion that happens when a node is reached again at a greater depth:
/// one instruction could load `MAX_DAG_WALK * MAX_DAG_DEPTH * MAX_INDEX_ENTRIES`
/// edge records. This path has no gas, so the work must be bounded here.
pub const MAX_DAG_EDGE_VISITS: usize = 4096;
pub const MAX_DOC_TYPE_LEN: usize = 32;
pub const MAX_LEGAL_ID_LEN: usize = 128;
pub const MAX_DOC_NUMBER_LEN: usize = 128;
pub const MAX_PAYLOAD_URI_LEN: usize = 512;
pub const MAX_SCHEMA_NAME_LEN: usize = 64;
pub const MAX_SCHEMA_DEFINITION_BYTES: usize = 12 * 1024;

pub const OP_REGISTER_SCHEMA: u8 = 0x00;
pub const OP_CREATE_DOCUMENT: u8 = 0x10;
pub const OP_UPDATE_DOCUMENT_STATUS: u8 = 0x11;
pub const OP_CREATE_EDGE: u8 = 0x20;
pub const OP_REVOKE_EDGE: u8 = 0x21;
pub const OP_PLEDGE: u8 = 0x30;
pub const OP_RELEASE_PLEDGE: u8 = 0x31;
pub const OP_APPLY_CREDIT: u8 = 0x32;

pub const DOC_STATUS_ISSUED: u8 = 0;
pub const DOC_STATUS_ACCEPTED: u8 = 1;
pub const DOC_STATUS_FINANCED: u8 = 2;
pub const DOC_STATUS_SETTLED: u8 = 3;
pub const DOC_STATUS_CREDITED: u8 = 4;
pub const DOC_STATUS_VOIDED: u8 = 5;

pub const EDGE_STATUS_ACTIVE: u8 = 0;
pub const EDGE_STATUS_REVOKED: u8 = 1;

pub const REL_DOCUMENT_SUPERSEDES: (&str, &str, u32) = ("ace", "document.supersedes", 1);
pub const REL_DOCUMENT_CORRECTS: (&str, &str, u32) = ("ace", "document.corrects", 1);
pub const REL_INVOICE_CREDIT_NOTE: (&str, &str, u32) = ("ace", "invoice.credit-note-of", 1);
pub const REL_FINANCE_PLEDGE: (&str, &str, u32) = ("ace", "finance.pledge", 1);
pub const REL_SETTLEMENT_SETTLES: (&str, &str, u32) = ("ace", "settlement.settles", 1);
pub const REL_LOGISTICS_SHIPS: (&str, &str, u32) = ("ace", "logistics.ships", 1);
pub const REL_GENERIC_RELATED: (&str, &str, u32) = ("ace", "generic.related", 1);

const BUILTIN_RELATIONS: &[(&str, &str, u32)] = &[
    REL_DOCUMENT_SUPERSEDES,
    REL_DOCUMENT_CORRECTS,
    REL_INVOICE_CREDIT_NOTE,
    REL_FINANCE_PLEDGE,
    REL_SETTLEMENT_SETTLES,
    REL_LOGISTICS_SHIPS,
    REL_GENERIC_RELATED,
];

const DOCUMENT_SCHEMA_JSON: &str = r#"{"schema":"ace.document","version":1,"description":"Generic document identity and lifecycle. Payloads stay off-chain; payload_hash commits to the canonical payload.","fields":["doc_type","issuer","subject","legal_id","doc_number","currency","face_amount","financing_base","issued_at","due_at","payload_hash","payload_uri"],"indexes":["issuer","subject","legal_id+doc_number+currency","currency","status"]}"#;
const INVOICE_SCHEMA_JSON: &str = r#"{"schema":"ace.invoice","version":1,"extends":"ace.document","description":"Commercial invoice profile. Tax lines, VAT/GST identifiers and jurisdiction codes live in the off-chain payload; the on-chain record keeps the composite identity and financing base.","standards":{"eu":"EN 16931 / Peppol BIS 3.0","jp":"Qualified Invoice (T + 13 digits)"},"fields":["tax_breakdown","reverse_charge","exemption_reason","exchange_rate"],"indexes":["issuer_legal_id","doc_number","currency","due_at"]}"#;
const FINANCE_SCHEMA_JSON: &str = r#"{"schema":"ace.finance","version":1,"extends":"ace.document","description":"Financing contract or assignment document that can be the child endpoint of ace.finance.pledge.","fields":["facility_id","advance_rate","settlement_currency"],"indexes":["facility_id"]}"#;
const EDGE_SCHEMA_JSON: &str = r#"{"schema":"ace.edge","version":1,"description":"Thin edge payload. Relation semantics are identified by namespace, name and version; amount is optional and must use the parent document currency.","fields":["relation","amount","currency","payload_hash"],"indexes":["parent","child","relation_id"]}"#;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GraphSchema {
    pub version: u8,
    pub schema_id: [u8; 32],
    pub namespace: String,
    pub name: String,
    pub schema_version: u32,
    pub schema_hash: [u8; 32],
    pub owner: [u8; 32],
    pub validator_id: [u8; 32],
    pub definition: String,
    pub created_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GraphDocument {
    pub version: u8,
    pub doc_id: [u8; 32],
    pub schema_id: [u8; 32],
    pub schema_version: u32,
    pub schema_hash: [u8; 32],
    pub doc_type: String,
    pub issuer: [u8; 32],
    pub subject: [u8; 32],
    pub legal_id: String,
    pub doc_number: String,
    pub currency: String,
    #[serde(with = "u128_dec")]
    pub face_amount: u128,
    #[serde(with = "u128_dec")]
    pub financing_base: u128,
    #[serde(with = "u128_dec")]
    pub financed_amount: u128,
    #[serde(with = "u128_dec")]
    pub credited_amount: u128,
    pub issued_at: u64,
    pub due_at: u64,
    pub status: u8,
    pub payload_hash: [u8; 32],
    pub payload_uri: String,
    pub created_at: u64,
    /// Longest active path from a source to this document. `serde(default)`
    /// keeps documents written before the DAG bound readable as depth 0.
    #[serde(default)]
    pub dag_depth: u32,
    /// Set when the subject accepts. Survives the FINANCED overlay so a full
    /// pledge release restores ACCEPTED rather than ISSUED.
    #[serde(default)]
    pub accepted: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GraphEdge {
    pub version: u8,
    pub edge_id: [u8; 32],
    pub parent: [u8; 32],
    pub child: [u8; 32],
    pub relation_id: [u8; 32],
    pub relation_namespace: String,
    pub relation_name: String,
    pub relation_version: u32,
    pub schema_id: [u8; 32],
    pub schema_version: u32,
    pub schema_hash: [u8; 32],
    #[serde(with = "u128_dec")]
    pub amount: u128,
    pub currency: String,
    pub status: u8,
    pub creator: [u8; 32],
    pub payload_hash: [u8; 32],
    pub salt: [u8; 32],
    pub created_at: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphExposure {
    #[serde(with = "u128_dec")]
    pub financing_base: u128,
    #[serde(with = "u128_dec")]
    pub financed_amount: u128,
}

mod u128_dec {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S>(value: &u128, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&value.to_string())
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<u128, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        value.parse().map_err(serde::de::Error::custom)
    }
}

pub fn graph_program_account_id() -> AccountId {
    AccountId::from_bytes(GRAPH_PROGRAM_ID)
}

pub fn ensure_graph_program_account(state: &mut StateTree) -> Option<StateChange> {
    let account = graph_program_account_id();
    if state.contains(&account) {
        return None;
    }
    state.insert(Account::new(account));
    Some(StateChange::AccountCreated { account })
}

// ── Deterministic identifiers ──

fn hash_parts(domain: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(domain);
    for part in parts {
        hasher.update((part.len() as u64).to_le_bytes());
        hasher.update(part);
    }
    hasher.finalize().into()
}

pub fn schema_id(namespace: &str, name: &str, version: u32) -> [u8; 32] {
    hash_parts(
        b"ace-graph-schema:v1:",
        &[
            namespace.as_bytes(),
            name.as_bytes(),
            &version.to_le_bytes(),
        ],
    )
}

pub fn relation_id(namespace: &str, name: &str, version: u32) -> [u8; 32] {
    hash_parts(
        b"ace-graph-relation:v1:",
        &[
            namespace.as_bytes(),
            name.as_bytes(),
            &version.to_le_bytes(),
        ],
    )
}

pub fn document_id(
    issuer: &[u8; 32],
    legal_id: &str,
    doc_number: &str,
    issued_at: u64,
    currency: &str,
) -> [u8; 32] {
    hash_parts(
        b"ace-graph-document:v1:",
        &[
            issuer,
            legal_id.as_bytes(),
            doc_number.as_bytes(),
            &issued_at.to_le_bytes(),
            currency.as_bytes(),
        ],
    )
}

pub fn edge_id(
    parent: &[u8; 32],
    child: &[u8; 32],
    relation: &[u8; 32],
    salt: &[u8; 32],
) -> [u8; 32] {
    hash_parts(b"ace-graph-edge:v1:", &[parent, child, relation, salt])
}

fn identity_key(
    issuer: &[u8; 32],
    legal_id: &str,
    doc_number: &str,
    currency: &str,
) -> Option<[u8; 32]> {
    if doc_number.is_empty() {
        return None;
    }
    // The issuer is always part of the key. Keying on `legal_id` alone let
    // anyone squat a company's `(legal_id, doc_number, currency)` — no caller
    // proves it owns a legal id — and made `get_document_by_identity` return
    // the squatter's record for a lookup that named the real issuer.
    Some(hash_parts(
        b"ace-graph-identity:v1:",
        &[
            issuer,
            legal_id.as_bytes(),
            doc_number.as_bytes(),
            currency.as_bytes(),
        ],
    ))
}

// ── Built-in schemas ──

fn builtin_schema(namespace: &str, name: &str, version: u32, definition: &str) -> GraphSchema {
    GraphSchema {
        version: GRAPH_VERSION,
        schema_id: schema_id(namespace, name, version),
        namespace: namespace.to_string(),
        name: name.to_string(),
        schema_version: version,
        schema_hash: Sha256::digest(definition.as_bytes()).into(),
        owner: ZERO32,
        validator_id: ZERO32,
        definition: definition.to_string(),
        created_at: 0,
    }
}

pub fn builtin_schemas() -> Vec<GraphSchema> {
    vec![
        builtin_schema("ace", "document", 1, DOCUMENT_SCHEMA_JSON),
        builtin_schema("ace", "invoice", 1, INVOICE_SCHEMA_JSON),
        builtin_schema("ace", "finance", 1, FINANCE_SCHEMA_JSON),
        builtin_schema("ace", "edge", 1, EDGE_SCHEMA_JSON),
    ]
}

pub fn builtin_schema_by_id(id: &[u8; 32]) -> Option<GraphSchema> {
    builtin_schemas()
        .into_iter()
        .find(|schema| schema.schema_id == *id)
}

pub fn builtin_schema_by_name(namespace: &str, name: &str, version: u32) -> Option<GraphSchema> {
    builtin_schemas().into_iter().find(|schema| {
        schema.namespace == namespace && schema.name == name && schema.schema_version == version
    })
}

pub fn builtin_relation(name: &str) -> Option<(&'static str, &'static str, u32)> {
    BUILTIN_RELATIONS
        .iter()
        .copied()
        .find(|(namespace, relation_name, _)| *namespace == "ace" && *relation_name == name)
}

// ── State storage ──

fn prefixed_slot(prefix: &[u8], key: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(prefix);
    hasher.update(key);
    hasher.finalize().into()
}

fn indexed_slot(prefix: &[u8], key: &[u8], index: u64) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(prefix);
    hasher.update(key);
    hasher.update(index.to_le_bytes());
    hasher.finalize().into()
}

fn storage_change(
    account: AccountId,
    slot: [u8; 32],
    old_value: [u8; 32],
    new_value: [u8; 32],
) -> StateChange {
    StateChange::StorageChange {
        account,
        slot,
        old_value,
        new_value,
    }
}

fn write_blob(
    state: &mut StateTree,
    hdr_prefix: &[u8],
    chunk_prefix: &[u8],
    key: &[u8],
    data: &[u8],
    max_bytes: usize,
) -> Result<Vec<StateChange>, String> {
    if data.len() > max_bytes {
        return Err(format!("graph record exceeds {max_bytes} bytes"));
    }
    let program = graph_program_account_id();
    let hdr_slot = prefixed_slot(hdr_prefix, key);
    let old_hdr = state.get_storage(&program, &hdr_slot);
    let old_chunks = u32::from_le_bytes(old_hdr[4..8].try_into().unwrap_or_default()) as usize;

    let chunks = data.len().div_ceil(32);
    let mut hdr = ZERO32;
    hdr[0..4].copy_from_slice(&(data.len() as u32).to_le_bytes());
    hdr[4..8].copy_from_slice(&(chunks as u32).to_le_bytes());
    state.set_storage(&program, hdr_slot, hdr);
    let mut changes = vec![storage_change(program, hdr_slot, old_hdr, hdr)];

    for (index, chunk) in data.chunks(32).enumerate() {
        let slot = indexed_slot(chunk_prefix, key, index as u64);
        let old = state.get_storage(&program, &slot);
        let mut new_value = ZERO32;
        new_value[..chunk.len()].copy_from_slice(chunk);
        state.set_storage(&program, slot, new_value);
        changes.push(storage_change(program, slot, old, new_value));
    }

    for index in chunks..old_chunks {
        let slot = indexed_slot(chunk_prefix, key, index as u64);
        let old = state.get_storage(&program, &slot);
        if old != ZERO32 {
            state.set_storage(&program, slot, ZERO32);
            changes.push(storage_change(program, slot, old, ZERO32));
        }
    }
    Ok(changes)
}

fn read_blob(
    state: &StateTree,
    hdr_prefix: &[u8],
    chunk_prefix: &[u8],
    key: &[u8],
    max_bytes: usize,
) -> Option<Vec<u8>> {
    let program = graph_program_account_id();
    let hdr = state.get_storage(&program, &prefixed_slot(hdr_prefix, key));
    let len = u32::from_le_bytes(hdr[0..4].try_into().ok()?) as usize;
    let chunks = u32::from_le_bytes(hdr[4..8].try_into().ok()?) as usize;
    if len > max_bytes || chunks > len.div_ceil(32) {
        return None;
    }
    if len == 0 {
        return Some(Vec::new());
    }
    if chunks == 0 {
        return None;
    }
    let mut out = Vec::with_capacity(len);
    for index in 0..chunks {
        out.extend_from_slice(
            &state.get_storage(&program, &indexed_slot(chunk_prefix, key, index as u64)),
        );
    }
    out.truncate(len);
    Some(out)
}

fn write_json<T: Serialize>(
    state: &mut StateTree,
    hdr_prefix: &[u8],
    chunk_prefix: &[u8],
    key: &[u8],
    value: &T,
    max_bytes: usize,
) -> Result<Vec<StateChange>, String> {
    let bytes = serde_json::to_vec(value).map_err(|e| e.to_string())?;
    write_blob(state, hdr_prefix, chunk_prefix, key, &bytes, max_bytes)
}

fn read_json<T: DeserializeOwned>(
    state: &StateTree,
    hdr_prefix: &[u8],
    chunk_prefix: &[u8],
    key: &[u8],
    max_bytes: usize,
) -> Option<T> {
    let bytes = read_blob(state, hdr_prefix, chunk_prefix, key, max_bytes)?;
    serde_json::from_slice(&bytes).ok()
}

fn index_count(state: &StateTree, prefix: &[u8], key: &[u8]) -> u64 {
    let raw = state.get_storage(&graph_program_account_id(), &prefixed_slot(prefix, key));
    u64::from_le_bytes(raw[0..8].try_into().unwrap_or_default())
}

/// Append to a lookup index that only serves RPC listing. The cap is advisory:
/// past it the entry stops being indexed and the instruction still succeeds.
///
/// Failing here would be a permanent, chain-wide denial. `EDGE_REL` is keyed on
/// a relation id that is the same 32 bytes for every pledge system-wide and the
/// schema index is keyed on `b""`, so one account filling either bucket would
/// stop all pledging, all crediting or all schema registration for everyone,
/// forever — nothing ever removes an entry. `DOC_SUBJECT` is worse still:
/// `subject` needs no consent, so spam would wedge a chosen address. The
/// document and edge records stay authoritative; only the listing degrades.
fn append_listing_index(
    state: &mut StateTree,
    count_prefix: &[u8],
    item_prefix: &[u8],
    key: &[u8],
    value: [u8; 32],
) -> Vec<StateChange> {
    // `append_index` fails only when the index is full, and it checks that
    // before touching state, so there is nothing to roll back here.
    append_index(state, count_prefix, item_prefix, key, value).unwrap_or_default()
}

/// Append to an index the consensus rules read back: `EDGE_PARENT` drives cycle
/// detection in [`evaluate_dag_edge`] and `EDGE_CHILD` the supersedes guard in
/// [`has_active_relation`]. Dropping entries here would break those invariants,
/// so this one stays authoritative and fails closed at the cap.
fn append_index(
    state: &mut StateTree,
    count_prefix: &[u8],
    item_prefix: &[u8],
    key: &[u8],
    value: [u8; 32],
) -> Result<Vec<StateChange>, String> {
    let program = graph_program_account_id();
    let count = index_count(state, count_prefix, key);
    if count >= MAX_INDEX_ENTRIES {
        return Err(format!("graph index is full ({MAX_INDEX_ENTRIES} entries)"));
    }
    let item_slot = indexed_slot(item_prefix, key, count);
    let old_item = state.get_storage(&program, &item_slot);
    state.set_storage(&program, item_slot, value);
    let count_slot = prefixed_slot(count_prefix, key);
    let old_count = state.get_storage(&program, &count_slot);
    let mut new_count = ZERO32;
    new_count[0..8].copy_from_slice(&(count + 1).to_le_bytes());
    state.set_storage(&program, count_slot, new_count);
    Ok(vec![
        storage_change(program, item_slot, old_item, value),
        storage_change(program, count_slot, old_count, new_count),
    ])
}

/// One page of an index: the ids in `start..start+limit`, the total entry
/// count, and the next start (`None` once the page reaches the end).
///
/// Reads only the page's slots. The unpaged readers below load every id and
/// then one record per id, so a single RPC call could walk `MAX_INDEX_ENTRIES`
/// chunked blobs while holding the state read lock that block apply needs.
fn read_index_page(
    state: &StateTree,
    count_prefix: &[u8],
    item_prefix: &[u8],
    key: &[u8],
    start: u64,
    limit: u64,
) -> (Vec<[u8; 32]>, u64, Option<u64>) {
    // The count comes from storage and bounds the loop, so clamp it.
    let total = index_count(state, count_prefix, key).min(MAX_INDEX_ENTRIES);
    if limit == 0 || start >= total {
        return (Vec::new(), total, None);
    }
    let end = start.saturating_add(limit).min(total);
    let program = graph_program_account_id();
    let ids = (start..end)
        .map(|index| state.get_storage(&program, &indexed_slot(item_prefix, key, index)))
        .collect();
    (ids, total, (end < total).then_some(end))
}

fn read_index(
    state: &StateTree,
    count_prefix: &[u8],
    item_prefix: &[u8],
    key: &[u8],
) -> Vec<[u8; 32]> {
    let count = index_count(state, count_prefix, key);
    if count == 0 || count > MAX_INDEX_ENTRIES {
        return Vec::new();
    }
    let program = graph_program_account_id();
    (0..count)
        .map(|index| state.get_storage(&program, &indexed_slot(item_prefix, key, index)))
        .collect()
}

pub fn get_schema(state: &StateTree, id: &[u8; 32]) -> Option<GraphSchema> {
    builtin_schema_by_id(id).or_else(|| {
        read_json(
            state,
            SCHEMA_HDR_PREFIX,
            SCHEMA_CHUNK_PREFIX,
            id,
            MAX_SCHEMA_BYTES,
        )
    })
}

pub fn list_schemas(state: &StateTree) -> Vec<GraphSchema> {
    let mut schemas = builtin_schemas();
    for id in read_index(state, SCHEMA_CNT, SCHEMA_ITEM, b"") {
        if let Some(schema) = get_schema(state, &id) {
            if !schemas
                .iter()
                .any(|existing| existing.schema_id == schema.schema_id)
            {
                schemas.push(schema);
            }
        }
    }
    schemas
}

pub fn get_document(state: &StateTree, doc_id: &[u8; 32]) -> Option<GraphDocument> {
    read_json(
        state,
        DOC_HDR_PREFIX,
        DOC_CHUNK_PREFIX,
        doc_id,
        MAX_DOCUMENT_BYTES,
    )
}

pub fn get_edge(state: &StateTree, edge_id: &[u8; 32]) -> Option<GraphEdge> {
    read_json(
        state,
        EDGE_HDR_PREFIX,
        EDGE_CHUNK_PREFIX,
        edge_id,
        MAX_EDGE_BYTES,
    )
}

pub fn get_document_by_identity(
    state: &StateTree,
    issuer: &[u8; 32],
    legal_id: &str,
    doc_number: &str,
    currency: &str,
) -> Option<GraphDocument> {
    let currency = normalize_currency(currency).ok()?;
    let key = identity_key(issuer, legal_id.trim(), doc_number.trim(), &currency)?;
    let id = state.get_storage(
        &graph_program_account_id(),
        &prefixed_slot(DOC_IDENT_PREFIX, &key),
    );
    if id == ZERO32 {
        return None;
    }
    get_document(state, &id)
}

pub fn list_edges_by_parent_page(
    state: &StateTree,
    parent: &[u8; 32],
    start: u64,
    limit: u64,
) -> (Vec<GraphEdge>, u64, Option<u64>) {
    let (ids, total, next) = read_index_page(
        state,
        EDGE_PARENT_CNT,
        EDGE_PARENT_ITEM,
        parent,
        start,
        limit,
    );
    (
        ids.into_iter()
            .filter_map(|id| get_edge(state, &id))
            .filter(|edge| edge.status == EDGE_STATUS_ACTIVE)
            .collect(),
        total,
        next,
    )
}

pub fn list_edges_by_child_page(
    state: &StateTree,
    child: &[u8; 32],
    start: u64,
    limit: u64,
) -> (Vec<GraphEdge>, u64, Option<u64>) {
    let (ids, total, next) =
        read_index_page(state, EDGE_CHILD_CNT, EDGE_CHILD_ITEM, child, start, limit);
    (
        ids.into_iter()
            .filter_map(|id| get_edge(state, &id))
            .filter(|edge| edge.status == EDGE_STATUS_ACTIVE)
            .collect(),
        total,
        next,
    )
}

pub fn list_edges_by_relation_page(
    state: &StateTree,
    relation: &[u8; 32],
    start: u64,
    limit: u64,
) -> (Vec<GraphEdge>, u64, Option<u64>) {
    let (ids, total, next) =
        read_index_page(state, EDGE_REL_CNT, EDGE_REL_ITEM, relation, start, limit);
    (
        ids.into_iter()
            .filter_map(|id| get_edge(state, &id))
            .filter(|edge| edge.status == EDGE_STATUS_ACTIVE)
            .collect(),
        total,
        next,
    )
}

pub fn list_documents_by_issuer_page(
    state: &StateTree,
    issuer: &[u8; 32],
    start: u64,
    limit: u64,
) -> (Vec<GraphDocument>, u64, Option<u64>) {
    let (ids, total, next) = read_index_page(
        state,
        DOC_ISSUER_CNT,
        DOC_ISSUER_ITEM,
        issuer,
        start,
        limit,
    );
    (
        ids.into_iter()
            .filter_map(|id| get_document(state, &id))
            .collect(),
        total,
        next,
    )
}

pub fn list_documents_by_subject_page(
    state: &StateTree,
    subject: &[u8; 32],
    start: u64,
    limit: u64,
) -> (Vec<GraphDocument>, u64, Option<u64>) {
    let (ids, total, next) = read_index_page(
        state,
        DOC_SUBJECT_CNT,
        DOC_SUBJECT_ITEM,
        subject,
        start,
        limit,
    );
    (
        ids.into_iter()
            .filter_map(|id| get_document(state, &id))
            .collect(),
        total,
        next,
    )
}

/// The built-in schemas occupy the first positions, then the registered ones.
pub fn list_schemas_page(
    state: &StateTree,
    start: u64,
    limit: u64,
) -> (Vec<GraphSchema>, u64, Option<u64>) {
    let builtins = builtin_schemas();
    let builtin_len = builtins.len() as u64;
    let registered = index_count(state, SCHEMA_CNT, b"").min(MAX_INDEX_ENTRIES);
    let total = builtin_len.saturating_add(registered);
    if limit == 0 || start >= total {
        return (Vec::new(), total, None);
    }
    let end = start.saturating_add(limit).min(total);
    let program = graph_program_account_id();
    let mut out = Vec::new();
    for position in start..end {
        if let Some(builtin) = builtins.get(position as usize) {
            out.push(builtin.clone());
            continue;
        }
        let id = state.get_storage(
            &program,
            &indexed_slot(SCHEMA_ITEM, b"", position - builtin_len),
        );
        if let Some(schema) = get_schema(state, &id) {
            out.push(schema);
        }
    }
    (out, total, (end < total).then_some(end))
}

/// Active edges only. A revoked edge stays readable by id through
/// [`get_edge`]; the listings describe live relationships.
pub fn list_edges_by_parent(state: &StateTree, parent: &[u8; 32]) -> Vec<GraphEdge> {
    read_index(state, EDGE_PARENT_CNT, EDGE_PARENT_ITEM, parent)
        .into_iter()
        .filter_map(|id| get_edge(state, &id))
        .filter(|edge| edge.status == EDGE_STATUS_ACTIVE)
        .collect()
}

pub fn list_edges_by_child(state: &StateTree, child: &[u8; 32]) -> Vec<GraphEdge> {
    read_index(state, EDGE_CHILD_CNT, EDGE_CHILD_ITEM, child)
        .into_iter()
        .filter_map(|id| get_edge(state, &id))
        .filter(|edge| edge.status == EDGE_STATUS_ACTIVE)
        .collect()
}

pub fn list_edges_by_relation(state: &StateTree, relation: &[u8; 32]) -> Vec<GraphEdge> {
    read_index(state, EDGE_REL_CNT, EDGE_REL_ITEM, relation)
        .into_iter()
        .filter_map(|id| get_edge(state, &id))
        .filter(|edge| edge.status == EDGE_STATUS_ACTIVE)
        .collect()
}

pub fn list_documents_by_issuer(state: &StateTree, issuer: &[u8; 32]) -> Vec<GraphDocument> {
    read_index(state, DOC_ISSUER_CNT, DOC_ISSUER_ITEM, issuer)
        .into_iter()
        .filter_map(|id| get_document(state, &id))
        .collect()
}

pub fn list_documents_by_subject(state: &StateTree, subject: &[u8; 32]) -> Vec<GraphDocument> {
    read_index(state, DOC_SUBJECT_CNT, DOC_SUBJECT_ITEM, subject)
        .into_iter()
        .filter_map(|id| get_document(state, &id))
        .collect()
}

pub fn get_exposure(state: &StateTree, doc_id: &[u8; 32]) -> Option<GraphExposure> {
    let document = get_document(state, doc_id)?;
    let raw = state.get_storage(
        &graph_program_account_id(),
        &prefixed_slot(EXPOSURE_PREFIX, doc_id),
    );
    // A closed document has no capacity left. The stored record is only
    // rewritten by the pledge and credit instructions, so settling, voiding or
    // superseding a document would otherwise keep reporting its last base and
    // show a lender phantom room to lend against.
    let financing_base = if finance_closed(document.status) {
        0
    } else {
        u128::from_le_bytes(raw[0..16].try_into().ok()?)
    };
    Some(GraphExposure {
        financing_base,
        financed_amount: u128::from_le_bytes(raw[16..32].try_into().ok()?),
    })
}

fn write_exposure(
    state: &mut StateTree,
    doc_id: &[u8; 32],
    base: u128,
    financed: u128,
) -> Vec<StateChange> {
    let program = graph_program_account_id();
    let slot = prefixed_slot(EXPOSURE_PREFIX, doc_id);
    let old = state.get_storage(&program, &slot);
    let mut raw = ZERO32;
    raw[0..16].copy_from_slice(&base.to_le_bytes());
    raw[16..32].copy_from_slice(&financed.to_le_bytes());
    state.set_storage(&program, slot, raw);
    vec![storage_change(program, slot, old, raw)]
}

fn save_document(state: &mut StateTree, doc: &GraphDocument) -> Result<Vec<StateChange>, String> {
    write_json(
        state,
        DOC_HDR_PREFIX,
        DOC_CHUNK_PREFIX,
        &doc.doc_id,
        doc,
        MAX_DOCUMENT_BYTES,
    )
}

fn save_edge(state: &mut StateTree, edge: &GraphEdge) -> Result<Vec<StateChange>, String> {
    write_json(
        state,
        EDGE_HDR_PREFIX,
        EDGE_CHUNK_PREFIX,
        &edge.edge_id,
        edge,
        MAX_EDGE_BYTES,
    )
}

// ── Input validation ──

fn text(field: &str, value: &str, max_len: usize, allow_empty: bool) -> Result<String, String> {
    let value = value.trim().to_string();
    if value.is_empty() && !allow_empty {
        return Err(format!("{field} is empty"));
    }
    if value.len() > max_len {
        return Err(format!("{field} exceeds {max_len} bytes"));
    }
    if value.bytes().any(|byte| byte < 0x20 || byte == 0x7f) {
        return Err(format!("{field} contains control characters"));
    }
    Ok(value)
}

fn normalize_currency(value: &str) -> Result<String, String> {
    let value = value.trim().to_ascii_uppercase();
    if !(3..=8).contains(&value.len())
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit())
    {
        return Err("currency must be 3-8 uppercase ASCII letters or digits".into());
    }
    Ok(value)
}

/// Pack a currency for the wire. The payload builders are infallible by
/// signature and fall back to the caller's raw string when normalization
/// fails, so anything `normalize_currency` rejects packs as all zeros: the
/// on-chain decoder then rejects it in turn. Slicing the raw string instead
/// panicked on any currency longer than eight bytes, which the public
/// `ace_buildGraph*` RPC methods passed straight through.
fn pack_currency(currency: &str) -> [u8; 8] {
    let mut packed = [0u8; 8];
    if let Ok(normalized) = normalize_currency(currency) {
        packed[..normalized.len()].copy_from_slice(normalized.as_bytes());
    }
    packed
}

fn unpack_currency(raw: &[u8; 8]) -> Result<String, String> {
    let end = raw.iter().position(|byte| *byte == 0).unwrap_or(8);
    let value = std::str::from_utf8(&raw[..end]).map_err(|_| "currency is not UTF-8")?;
    normalize_currency(value)
}

fn validate_schema(
    state: &StateTree,
    id: &[u8; 32],
    version: u32,
    hash: &[u8; 32],
) -> Result<GraphSchema, String> {
    let schema = get_schema(state, id).ok_or_else(|| "unknown graph schema".to_string())?;
    if schema.schema_version != version {
        return Err("graph schema version mismatch".into());
    }
    if schema.schema_hash != *hash {
        return Err("graph schema hash mismatch".into());
    }
    Ok(schema)
}

fn validate_relation(
    id: &[u8; 32],
    namespace: &str,
    name: &str,
    version: u32,
) -> Result<(), String> {
    let namespace = text("relation namespace", namespace, MAX_SCHEMA_NAME_LEN, false)?;
    let name = text("relation name", name, MAX_SCHEMA_NAME_LEN, false)?;
    if version == 0 {
        return Err("relation version must be non-zero".into());
    }
    if relation_id(&namespace, &name, version) != *id {
        return Err("relation id does not match namespace/name/version".into());
    }
    if namespace == "ace" {
        let known = BUILTIN_RELATIONS.iter().any(|(ns, rel_name, rel_version)| {
            *ns == "ace" && *rel_name == name && *rel_version == version
        });
        if !known {
            return Err("unknown curated ace.* relation".into());
        }
    }
    // A third-party relation is allowed, but it must still be declared through
    // the edge schema used by the caller. The schema hash is checked separately.
    Ok(())
}

fn is_core_managed_relation(namespace: &str, name: &str) -> bool {
    namespace == "ace" && matches!(name, "finance.pledge" | "invoice.credit-note-of")
}

fn finance_closed(status: u8) -> bool {
    matches!(
        status,
        DOC_STATUS_VOIDED | DOC_STATUS_CREDITED | DOC_STATUS_SETTLED
    )
}

fn relation_matches(edge: &GraphEdge, relation: (&str, &str, u32)) -> bool {
    edge.relation_namespace == relation.0
        && edge.relation_name == relation.1
        && edge.relation_version == relation.2
}

fn party(document: &GraphDocument, caller: &AccountId) -> bool {
    caller.as_bytes() == &document.issuer
        || (document.subject != ZERO32 && caller.as_bytes() == &document.subject)
}

fn is_version_claim(namespace: &str, name: &str) -> bool {
    namespace == "ace" && matches!(name, "document.supersedes" | "document.corrects")
}

fn is_supersedes(namespace: &str, name: &str) -> bool {
    namespace == "ace" && name == "document.supersedes"
}

fn has_active_relation(
    state: &StateTree,
    doc: &[u8; 32],
    relation: (&str, &str, u32),
    as_parent: bool,
) -> bool {
    let edges = if as_parent {
        list_edges_by_parent(state, doc)
    } else {
        list_edges_by_child(state, doc)
    };
    edges
        .iter()
        .any(|edge| edge.status == EDGE_STATUS_ACTIVE && relation_matches(edge, relation))
}

/// Adding `parent → child` is a cycle iff `child` can already reach `parent`
/// along active edges. Also computes the depths that would rise, capped by
/// `MAX_DAG_DEPTH` / `MAX_DAG_WALK`. Returns `(id, new_depth)` sorted by id.
fn evaluate_dag_edge(
    state: &StateTree,
    parent: &[u8; 32],
    child: &[u8; 32],
) -> Result<Vec<([u8; 32], u32)>, String> {
    if parent == child {
        return Err("an edge cannot point a document at itself".into());
    }
    let parent_doc = get_document(state, parent).ok_or_else(|| "unknown parent document".to_string())?;
    if get_document(state, child).is_none() {
        return Err("unknown child document".into());
    }
    let start_depth = parent_doc
        .dag_depth
        .checked_add(1)
        .ok_or_else(|| "DAG depth overflow".to_string())?;
    if start_depth > MAX_DAG_DEPTH {
        return Err("edge would exceed DAG depth bound".into());
    }

    let mut assigned: HashMap<[u8; 32], u32> = HashMap::new();
    let mut queue: VecDeque<([u8; 32], u32)> = VecDeque::from([(*child, start_depth)]);
    let mut visited: HashSet<[u8; 32]> = HashSet::new();
    let mut edge_visits: usize = 0;

    while let Some((node, depth)) = queue.pop_front() {
        if node == *parent {
            return Err("edge would create a cycle".into());
        }
        if let Some(&seen) = assigned.get(&node) {
            if depth <= seen {
                continue;
            }
        }
        if !visited.contains(&node) && visited.len() >= MAX_DAG_WALK {
            return Err("lineage walk exceeds bound".into());
        }
        visited.insert(node);
        if depth > MAX_DAG_DEPTH {
            return Err("edge would exceed DAG depth bound".into());
        }
        assigned.insert(node, depth);

        for edge in list_edges_by_parent(state, &node) {
            edge_visits += 1;
            if edge_visits > MAX_DAG_EDGE_VISITS {
                return Err("lineage walk exceeds bound".into());
            }
            if edge.status != EDGE_STATUS_ACTIVE || edge.parent == edge.child {
                continue;
            }
            queue.push_back((edge.child, depth + 1));
        }
    }

    let mut updates = Vec::new();
    for (id, depth) in assigned {
        let doc = get_document(state, &id).ok_or_else(|| "unknown document".to_string())?;
        if depth > doc.dag_depth {
            updates.push((id, depth));
        }
    }
    updates.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(updates)
}

fn apply_depth_updates(
    state: &mut StateTree,
    updates: &[([u8; 32], u32)],
) -> Result<Vec<StateChange>, String> {
    let mut changes = Vec::new();
    for (id, depth) in updates {
        let mut doc = get_document(state, id).ok_or_else(|| "unknown document".to_string())?;
        if *depth > doc.dag_depth {
            doc.dag_depth = *depth;
            changes.extend(save_document(state, &doc)?);
        }
    }
    Ok(changes)
}

// ── Instructions ──

fn register_schema(
    state: &mut StateTree,
    caller: &AccountId,
    id: [u8; 32],
    schema_version: u32,
    validator_id: [u8; 32],
    namespace: &str,
    name: &str,
    definition: &str,
) -> Result<Vec<StateChange>, String> {
    let namespace = text("schema namespace", namespace, MAX_SCHEMA_NAME_LEN, false)?;
    let name = text("schema name", name, MAX_SCHEMA_NAME_LEN, false)?;
    if namespace == "ace" {
        return Err("ace.* schemas are built in and cannot be re-registered".into());
    }
    if schema_version == 0 {
        return Err("schema version must be non-zero".into());
    }
    if definition.is_empty() || definition.len() > MAX_SCHEMA_DEFINITION_BYTES {
        return Err(format!(
            "schema definition must be 1..={MAX_SCHEMA_DEFINITION_BYTES} bytes"
        ));
    }
    serde_json::from_str::<serde_json::Value>(definition)
        .map_err(|_| "schema definition is not valid JSON")?;
    if schema_id(&namespace, &name, schema_version) != id {
        return Err("schema id does not match namespace/name/version".into());
    }
    if get_schema(state, &id).is_some() {
        return Err("schema already exists".into());
    }
    let schema = GraphSchema {
        version: GRAPH_VERSION,
        schema_id: id,
        namespace,
        name,
        schema_version,
        schema_hash: Sha256::digest(definition.as_bytes()).into(),
        owner: *caller.as_bytes(),
        validator_id,
        definition: definition.to_string(),
        created_at: 0,
    };
    let mut changes = write_json(
        state,
        SCHEMA_HDR_PREFIX,
        SCHEMA_CHUNK_PREFIX,
        &id,
        &schema,
        MAX_SCHEMA_BYTES,
    )?;
    changes.extend(append_listing_index(state, SCHEMA_CNT, SCHEMA_ITEM, b"", id));
    Ok(changes)
}

fn create_document(
    state: &mut StateTree,
    caller: &AccountId,
    id: [u8; 32],
    schema: [u8; 32],
    schema_version: u32,
    schema_hash: [u8; 32],
    subject: [u8; 32],
    face_amount: u128,
    financing_base: u128,
    issued_at: u64,
    due_at: u64,
    payload_hash: [u8; 32],
    currency_raw: [u8; 8],
    doc_type: &str,
    legal_id: &str,
    doc_number: &str,
    payload_uri: &str,
) -> Result<Vec<StateChange>, String> {
    let doc_type = text("doc_type", doc_type, MAX_DOC_TYPE_LEN, false)?;
    let legal_id = text("legal_id", legal_id, MAX_LEGAL_ID_LEN, true)?;
    let doc_number = text("doc_number", doc_number, MAX_DOC_NUMBER_LEN, true)?;
    let payload_uri = text("payload_uri", payload_uri, MAX_PAYLOAD_URI_LEN, true)?;
    let currency = unpack_currency(&currency_raw)?;
    validate_schema(state, &schema, schema_version, &schema_hash)?;
    if financing_base > face_amount {
        return Err("financing_base exceeds face_amount".into());
    }
    if due_at != 0 && due_at < issued_at {
        return Err("due_at precedes issued_at".into());
    }
    if financing_base > 0 && doc_number.is_empty() {
        return Err("a financeable document needs a non-empty doc_number".into());
    }
    let expected = document_id(
        caller.as_bytes(),
        &legal_id,
        &doc_number,
        issued_at,
        &currency,
    );
    if expected != id {
        return Err("doc_id does not match issuer/legal_id/doc_number/issued_at/currency".into());
    }
    if get_document(state, &id).is_some() {
        return Err("document already exists".into());
    }

    let identity = identity_key(caller.as_bytes(), &legal_id, &doc_number, &currency);
    if let Some(identity) = identity {
        let program = graph_program_account_id();
        let slot = prefixed_slot(DOC_IDENT_PREFIX, &identity);
        if state.get_storage(&program, &slot) != ZERO32 {
            return Err("document identity (legal_id, doc_number, currency) already exists".into());
        }
    }

    let document = GraphDocument {
        version: GRAPH_VERSION,
        doc_id: id,
        schema_id: schema,
        schema_version,
        schema_hash,
        doc_type,
        issuer: *caller.as_bytes(),
        subject,
        legal_id: legal_id.clone(),
        doc_number: doc_number.clone(),
        currency: currency.clone(),
        face_amount,
        financing_base,
        financed_amount: 0,
        credited_amount: 0,
        issued_at,
        due_at,
        status: DOC_STATUS_ISSUED,
        payload_hash,
        payload_uri,
        created_at: issued_at,
        dag_depth: 0,
        accepted: false,
    };

    let mut changes = save_document(state, &document)?;
    changes.extend(append_listing_index(
        state,
        DOC_ISSUER_CNT,
        DOC_ISSUER_ITEM,
        caller.as_bytes(),
        id,
    ));
    if subject != ZERO32 {
        changes.extend(append_listing_index(
            state,
            DOC_SUBJECT_CNT,
            DOC_SUBJECT_ITEM,
            &subject,
            id,
        ));
    }
    if let Some(identity) = identity {
        let program = graph_program_account_id();
        let slot = prefixed_slot(DOC_IDENT_PREFIX, &identity);
        state.set_storage(&program, slot, id);
        changes.push(storage_change(program, slot, ZERO32, id));
    }
    changes.extend(write_exposure(state, &id, financing_base, 0));
    Ok(changes)
}

fn update_document_status(
    state: &mut StateTree,
    caller: &AccountId,
    id: &[u8; 32],
    new_status: u8,
    _reason_hash: [u8; 32],
) -> Result<Vec<StateChange>, String> {
    if new_status > DOC_STATUS_VOIDED {
        return Err("unknown document status".into());
    }
    let mut document = get_document(state, id).ok_or_else(|| "unknown document".to_string())?;
    if !party(&document, caller) {
        return Err("caller is not the issuer or subject of the document".into());
    }
    if new_status == DOC_STATUS_FINANCED || new_status == DOC_STATUS_CREDITED {
        return Err("use the pledge/credit instructions for this status".into());
    }
    let allowed = match new_status {
        DOC_STATUS_ACCEPTED => {
            caller.as_bytes() == &document.subject && document.status == DOC_STATUS_ISSUED
        }
        // The issuer alone, and SETTLED is terminal: the subject is the buyer,
        // who could otherwise declare an unpaid invoice settled with no proof
        // of payment and permanently strip the seller of its financing.
        DOC_STATUS_SETTLED => {
            caller.as_bytes() == &document.issuer
                && document.financed_amount == 0
                && !finance_closed(document.status)
        }
        DOC_STATUS_VOIDED => {
            caller.as_bytes() == &document.issuer
                && document.financed_amount == 0
                && !finance_closed(document.status)
        }
        _ => false,
    };
    if !allowed {
        return Err("document status transition is not allowed".into());
    }
    if new_status == DOC_STATUS_ACCEPTED {
        document.accepted = true;
    }
    document.status = new_status;
    save_document(state, &document)
}

fn create_edge(
    state: &mut StateTree,
    caller: &AccountId,
    id: [u8; 32],
    parent: [u8; 32],
    child: [u8; 32],
    relation: [u8; 32],
    relation_version: u32,
    schema: [u8; 32],
    schema_version: u32,
    schema_hash: [u8; 32],
    amount: u128,
    payload_hash: [u8; 32],
    salt: [u8; 32],
    currency_raw: [u8; 8],
    namespace: &str,
    name: &str,
) -> Result<Vec<StateChange>, String> {
    let namespace = text("relation namespace", namespace, MAX_SCHEMA_NAME_LEN, false)?;
    let name = text("relation name", name, MAX_SCHEMA_NAME_LEN, false)?;
    validate_relation(&relation, &namespace, &name, relation_version)?;
    if is_core_managed_relation(&namespace, &name) {
        return Err("this relation is written only by its dedicated instruction".into());
    }
    validate_schema(state, &schema, schema_version, &schema_hash)?;
    let parent_doc =
        get_document(state, &parent).ok_or_else(|| "unknown parent document".to_string())?;
    let child_doc =
        get_document(state, &child).ok_or_else(|| "unknown child document".to_string())?;
    // The issuer of both endpoints, because an edge grows the parent's and the
    // child's edge index alike and those indexes fail closed at
    // `MAX_INDEX_ENTRIES`. Being a party to one endpoint, or even to both, is
    // not enough: a counterparty named as `subject` could still fill the other
    // side's index with 4096 edges and leave that document unpledgeable,
    // uncreditable and unsupersedable for good. An issuer has no such reason to
    // wedge its own documents. This also subsumes the same-issuer rule that
    // supersedes and corrects need, so they carry no separate check.
    if caller.as_bytes() != &parent_doc.issuer || caller.as_bytes() != &child_doc.issuer {
        return Err("caller is not the issuer of both documents".into());
    }
    let supersede = is_supersedes(&namespace, &name);
    if supersede {
        if child_doc.financed_amount > 0 || finance_closed(child_doc.status) {
            return Err("a superseded document must be open and unpledged".into());
        }
        if has_active_relation(state, &child, REL_DOCUMENT_SUPERSEDES, false) {
            return Err("document is already superseded".into());
        }
        if has_active_relation(state, &parent, REL_DOCUMENT_SUPERSEDES, true) {
            return Err("document already supersedes another".into());
        }
    }
    let currency = unpack_currency(&currency_raw)?;
    if amount != 0 {
        return Err("CreateEdge cannot carry an amount; use Pledge or ApplyCredit".into());
    }
    if currency != parent_doc.currency {
        return Err("edge currency does not match the parent document".into());
    }
    if id != edge_id(&parent, &child, &relation, &salt) {
        return Err("edge_id does not match parent/child/relation/salt".into());
    }
    if get_edge(state, &id).is_some() {
        return Err("edge already exists".into());
    }
    // Last, because it is the only expensive check: a rejected instruction
    // still pays the flat fee and still occupies a block.
    let depth_updates = evaluate_dag_edge(state, &parent, &child)?;
    let edge = GraphEdge {
        version: GRAPH_VERSION,
        edge_id: id,
        parent,
        child,
        relation_id: relation,
        relation_namespace: namespace,
        relation_name: name,
        relation_version,
        schema_id: schema,
        schema_version,
        schema_hash,
        amount,
        currency,
        status: EDGE_STATUS_ACTIVE,
        creator: *caller.as_bytes(),
        payload_hash,
        salt,
        created_at: 0,
    };
    let mut changes = save_edge(state, &edge)?;
    changes.extend(append_index(
        state,
        EDGE_PARENT_CNT,
        EDGE_PARENT_ITEM,
        &parent,
        id,
    )?);
    changes.extend(append_index(
        state,
        EDGE_CHILD_CNT,
        EDGE_CHILD_ITEM,
        &child,
        id,
    )?);
    changes.extend(append_listing_index(
        state,
        EDGE_REL_CNT,
        EDGE_REL_ITEM,
        &relation,
        id,
    ));
    changes.extend(apply_depth_updates(state, &depth_updates)?);
    if supersede {
        let mut old = get_document(state, &child).ok_or_else(|| "unknown child document".to_string())?;
        old.status = DOC_STATUS_VOIDED;
        changes.extend(save_document(state, &old)?);
    }
    Ok(changes)
}

fn revoke_edge(
    state: &mut StateTree,
    caller: &AccountId,
    id: &[u8; 32],
    _reason_hash: [u8; 32],
) -> Result<Vec<StateChange>, String> {
    let mut edge = get_edge(state, id).ok_or_else(|| "unknown edge".to_string())?;
    if edge.status != EDGE_STATUS_ACTIVE {
        return Err("edge is not active".into());
    }
    if is_core_managed_relation(&edge.relation_namespace, &edge.relation_name) {
        return Err("use the release/credit instruction for this relation".into());
    }
    if is_version_claim(&edge.relation_namespace, &edge.relation_name) {
        return Err("supersedes/corrects cannot be revoked".into());
    }
    let parent =
        get_document(state, &edge.parent).ok_or_else(|| "unknown parent document".to_string())?;
    let child =
        get_document(state, &edge.child).ok_or_else(|| "unknown child document".to_string())?;
    if caller.as_bytes() != &edge.creator
        && caller.as_bytes() != &parent.issuer
        && caller.as_bytes() != &child.issuer
    {
        return Err("caller may not revoke this edge".into());
    }
    edge.status = EDGE_STATUS_REVOKED;
    save_edge(state, &edge)
}

fn pledge(
    state: &mut StateTree,
    caller: &AccountId,
    id: [u8; 32],
    doc_id: [u8; 32],
    financing_doc_id: [u8; 32],
    amount: u128,
    salt: [u8; 32],
    currency_raw: [u8; 8],
) -> Result<Vec<StateChange>, String> {
    if amount == 0 {
        return Err("pledge amount must be non-zero".into());
    }
    if doc_id == financing_doc_id {
        return Err("a pledge must point at a separate financing document".into());
    }
    let mut document =
        get_document(state, &doc_id).ok_or_else(|| "unknown document".to_string())?;
    let financing_doc = get_document(state, &financing_doc_id)
        .ok_or_else(|| "unknown financing document".to_string())?;
    if caller.as_bytes() != &document.issuer {
        return Err("only the document issuer may pledge it".into());
    }
    // A pledge is a claim against a financing document, so it needs that
    // document's consent. Without this anyone could hang junk pledges off a
    // stranger's facility: the facility's child index fills up (and only a
    // party to it may release), leaving real borrowers unable to use it.
    if !party(&financing_doc, caller) {
        return Err("caller is not a party to the financing document".into());
    }
    if document.doc_number.is_empty() {
        return Err("a pledge requires a non-empty document number".into());
    }
    if document.financing_base == 0 {
        return Err("document has no financing capacity".into());
    }
    if finance_closed(document.status) {
        return Err("document is not pledgeable".into());
    }
    if finance_closed(financing_doc.status) {
        return Err("financing document is not pledgeable".into());
    }
    let depth_updates = evaluate_dag_edge(state, &doc_id, &financing_doc_id)?;
    let currency = unpack_currency(&currency_raw)?;
    if currency != document.currency || currency != financing_doc.currency {
        return Err("pledge currency must match both documents".into());
    }
    let relation = relation_id(
        REL_FINANCE_PLEDGE.0,
        REL_FINANCE_PLEDGE.1,
        REL_FINANCE_PLEDGE.2,
    );
    if id != edge_id(&doc_id, &financing_doc_id, &relation, &salt) {
        return Err("edge_id does not match the pledge relation".into());
    }
    if get_edge(state, &id).is_some() {
        return Err("pledge edge already exists".into());
    }
    let base = document.financing_base;
    let financed = document
        .financed_amount
        .checked_add(amount)
        .ok_or_else(|| "pledge amount overflow".to_string())?;
    if financed > base {
        return Err(format!(
            "pledge exceeds financing capacity (base {base}, outstanding {financed})"
        ));
    }
    let edge_schema = builtin_schema_by_name("ace", "edge", 1).expect("built-in edge schema");
    let edge = GraphEdge {
        version: GRAPH_VERSION,
        edge_id: id,
        parent: doc_id,
        child: financing_doc_id,
        relation_id: relation,
        relation_namespace: REL_FINANCE_PLEDGE.0.to_string(),
        relation_name: REL_FINANCE_PLEDGE.1.to_string(),
        relation_version: REL_FINANCE_PLEDGE.2,
        schema_id: edge_schema.schema_id,
        schema_version: edge_schema.schema_version,
        schema_hash: edge_schema.schema_hash,
        amount,
        currency,
        status: EDGE_STATUS_ACTIVE,
        creator: *caller.as_bytes(),
        payload_hash: ZERO32,
        salt,
        created_at: 0,
    };
    let mut changes = save_edge(state, &edge)?;
    changes.extend(append_index(
        state,
        EDGE_PARENT_CNT,
        EDGE_PARENT_ITEM,
        &doc_id,
        id,
    )?);
    changes.extend(append_index(
        state,
        EDGE_CHILD_CNT,
        EDGE_CHILD_ITEM,
        &financing_doc_id,
        id,
    )?);
    changes.extend(append_listing_index(
        state,
        EDGE_REL_CNT,
        EDGE_REL_ITEM,
        &relation,
        id,
    ));
    changes.extend(apply_depth_updates(state, &depth_updates)?);
    document.financed_amount = financed;
    if document.status == DOC_STATUS_ACCEPTED {
        document.accepted = true;
    }
    document.status = DOC_STATUS_FINANCED;
    changes.extend(save_document(state, &document)?);
    changes.extend(write_exposure(state, &doc_id, base, financed));
    Ok(changes)
}

fn release_pledge(
    state: &mut StateTree,
    caller: &AccountId,
    doc_id: [u8; 32],
    id: [u8; 32],
) -> Result<Vec<StateChange>, String> {
    let mut edge = get_edge(state, &id).ok_or_else(|| "unknown edge".to_string())?;
    if !relation_matches(&edge, REL_FINANCE_PLEDGE) || edge.parent != doc_id {
        return Err("edge is not a pledge for this document".into());
    }
    if edge.status != EDGE_STATUS_ACTIVE {
        return Err("pledge is not active".into());
    }
    let mut document =
        get_document(state, &doc_id).ok_or_else(|| "unknown document".to_string())?;
    let financing_doc = get_document(state, &edge.child)
        .ok_or_else(|| "unknown financing document".to_string())?;
    // The financing document's issuer is the lender; its subject is the
    // borrower, who also issued and pledged the receivable. Accepting any
    // party let the borrower release the lender's own collateral unilaterally
    // and pledge the same receivable again elsewhere.
    if caller.as_bytes() != &financing_doc.issuer {
        return Err("only the financing document issuer may release this pledge".into());
    }
    if document.financed_amount < edge.amount {
        return Err("document outstanding amount is below the pledge amount".into());
    }
    let financed = document.financed_amount - edge.amount;
    edge.status = EDGE_STATUS_REVOKED;
    let mut changes = save_edge(state, &edge)?;
    document.financed_amount = financed;
    if financed == 0 && document.status == DOC_STATUS_FINANCED {
        document.status = if document.accepted {
            DOC_STATUS_ACCEPTED
        } else {
            DOC_STATUS_ISSUED
        };
    }
    changes.extend(save_document(state, &document)?);
    changes.extend(write_exposure(
        state,
        &doc_id,
        document.financing_base,
        financed,
    ));
    Ok(changes)
}

fn apply_credit(
    state: &mut StateTree,
    caller: &AccountId,
    id: [u8; 32],
    invoice_id: [u8; 32],
    credit_id: [u8; 32],
    amount: u128,
    salt: [u8; 32],
    currency_raw: [u8; 8],
) -> Result<Vec<StateChange>, String> {
    if amount == 0 {
        return Err("credit amount must be non-zero".into());
    }
    if invoice_id == credit_id {
        return Err("a credit note must be a separate document".into());
    }
    let mut invoice =
        get_document(state, &invoice_id).ok_or_else(|| "unknown invoice".to_string())?;
    let credit =
        get_document(state, &credit_id).ok_or_else(|| "unknown credit note".to_string())?;
    if caller.as_bytes() != &invoice.issuer {
        return Err("only the invoice issuer may apply a credit".into());
    }
    if credit.issuer != invoice.issuer {
        return Err("credit note issuer must match the invoice issuer".into());
    }
    if finance_closed(invoice.status) {
        return Err("a closed document cannot be credited".into());
    }
    if finance_closed(credit.status) {
        return Err("a closed credit note cannot be applied".into());
    }
    // `finance_closed` does not cover FINANCED, so without this a note that is
    // itself collateral for a cash advance could also be spent against an
    // invoice — the same face amount backing two financings.
    if credit.financed_amount > 0 {
        return Err("a pledged credit note cannot be applied".into());
    }
    let currency = unpack_currency(&currency_raw)?;
    if currency != invoice.currency || currency != credit.currency {
        return Err("credit currency must match both documents".into());
    }
    if credit.face_amount == 0 {
        return Err("a credit note needs a non-zero face amount".into());
    }
    let used = credit
        .credited_amount
        .checked_add(amount)
        .ok_or_else(|| "credit amount overflow".to_string())?;
    if used > credit.face_amount {
        return Err("credit amount exceeds the credit note remaining face amount".into());
    }
    let new_base = invoice
        .financing_base
        .checked_sub(amount)
        .ok_or_else(|| "credit exceeds the financing base".to_string())?;
    if new_base < invoice.financed_amount {
        return Err("credit would make the financing base lower than outstanding pledges".into());
    }
    let invoice_credited = invoice
        .credited_amount
        .checked_add(amount)
        .ok_or_else(|| "invoice credited amount overflow".to_string())?;
    let depth_updates = evaluate_dag_edge(state, &invoice_id, &credit_id)?;
    let relation = relation_id(
        REL_INVOICE_CREDIT_NOTE.0,
        REL_INVOICE_CREDIT_NOTE.1,
        REL_INVOICE_CREDIT_NOTE.2,
    );
    if id != edge_id(&invoice_id, &credit_id, &relation, &salt) {
        return Err("edge_id does not match the credit relation".into());
    }
    if get_edge(state, &id).is_some() {
        return Err("credit edge already exists".into());
    }
    let edge_schema = builtin_schema_by_name("ace", "edge", 1).expect("built-in edge schema");
    let edge = GraphEdge {
        version: GRAPH_VERSION,
        edge_id: id,
        parent: invoice_id,
        child: credit_id,
        relation_id: relation,
        relation_namespace: REL_INVOICE_CREDIT_NOTE.0.to_string(),
        relation_name: REL_INVOICE_CREDIT_NOTE.1.to_string(),
        relation_version: REL_INVOICE_CREDIT_NOTE.2,
        schema_id: edge_schema.schema_id,
        schema_version: edge_schema.schema_version,
        schema_hash: edge_schema.schema_hash,
        amount,
        currency,
        status: EDGE_STATUS_ACTIVE,
        creator: *caller.as_bytes(),
        payload_hash: ZERO32,
        salt,
        created_at: 0,
    };
    let mut changes = save_edge(state, &edge)?;
    changes.extend(append_index(
        state,
        EDGE_PARENT_CNT,
        EDGE_PARENT_ITEM,
        &invoice_id,
        id,
    )?);
    changes.extend(append_index(
        state,
        EDGE_CHILD_CNT,
        EDGE_CHILD_ITEM,
        &credit_id,
        id,
    )?);
    changes.extend(append_listing_index(
        state,
        EDGE_REL_CNT,
        EDGE_REL_ITEM,
        &relation,
        id,
    ));
    changes.extend(apply_depth_updates(state, &depth_updates)?);
    let mut credit =
        get_document(state, &credit_id).ok_or_else(|| "unknown credit note".to_string())?;
    credit.credited_amount = used;
    changes.extend(save_document(state, &credit)?);
    invoice.credited_amount = invoice_credited;
    invoice.financing_base = new_base;
    if new_base == 0 && invoice.financed_amount == 0 {
        invoice.status = DOC_STATUS_CREDITED;
    }
    changes.extend(save_document(state, &invoice)?);
    changes.extend(write_exposure(
        state,
        &invoice_id,
        new_base,
        invoice.financed_amount,
    ));
    Ok(changes)
}

// ── SVM program ──

pub struct GraphProgram;

impl SvmProgram for GraphProgram {
    fn program_id(&self) -> [u8; 32] {
        GRAPH_PROGRAM_ID
    }

    fn name(&self) -> &str {
        "GraphProgram"
    }

    fn execute(
        &self,
        state: &mut StateTree,
        caller: &AccountId,
        _accounts: &[[u8; 32]],
        data: &[u8],
    ) -> Result<Vec<StateChange>, String> {
        if data.is_empty() {
            return Err("empty graph instruction data".into());
        }
        let op = data[0];
        let mut reader = Reader::new(&data[1..]);
        let mut changes = Vec::new();
        if let Some(change) = ensure_graph_program_account(state) {
            changes.push(change);
        }
        let mut instruction_changes = match op {
            OP_REGISTER_SCHEMA => {
                let version = reader.u8()?;
                require_version(version)?;
                let id = reader.array32()?;
                let schema_version = reader.u32()?;
                let validator_id = reader.array32()?;
                let namespace = reader.str16()?;
                let name = reader.str16()?;
                let definition = reader.str32()?;
                reader.finish()?;
                register_schema(
                    state,
                    caller,
                    id,
                    schema_version,
                    validator_id,
                    &namespace,
                    &name,
                    &definition,
                )?
            }
            OP_CREATE_DOCUMENT => {
                let version = reader.u8()?;
                require_version(version)?;
                let id = reader.array32()?;
                let schema = reader.array32()?;
                let schema_version = reader.u32()?;
                let schema_hash = reader.array32()?;
                let subject = reader.array32()?;
                let face_amount = reader.u128()?;
                let financing_base = reader.u128()?;
                let issued_at = reader.u64()?;
                let due_at = reader.u64()?;
                let payload_hash = reader.array32()?;
                let currency = reader.array8()?;
                let doc_type = reader.str16()?;
                let legal_id = reader.str16()?;
                let doc_number = reader.str16()?;
                let payload_uri = reader.str16()?;
                reader.finish()?;
                create_document(
                    state,
                    caller,
                    id,
                    schema,
                    schema_version,
                    schema_hash,
                    subject,
                    face_amount,
                    financing_base,
                    issued_at,
                    due_at,
                    payload_hash,
                    currency,
                    &doc_type,
                    &legal_id,
                    &doc_number,
                    &payload_uri,
                )?
            }
            OP_UPDATE_DOCUMENT_STATUS => {
                let version = reader.u8()?;
                require_version(version)?;
                let id = reader.array32()?;
                let status = reader.u8()?;
                let reason_hash = reader.array32()?;
                reader.finish()?;
                update_document_status(state, caller, &id, status, reason_hash)?
            }
            OP_CREATE_EDGE => {
                let version = reader.u8()?;
                require_version(version)?;
                let id = reader.array32()?;
                let parent = reader.array32()?;
                let child = reader.array32()?;
                let relation = reader.array32()?;
                let relation_version = reader.u32()?;
                let schema = reader.array32()?;
                let schema_version = reader.u32()?;
                let schema_hash = reader.array32()?;
                let amount = reader.u128()?;
                let payload_hash = reader.array32()?;
                let salt = reader.array32()?;
                let currency = reader.array8()?;
                let namespace = reader.str16()?;
                let name = reader.str16()?;
                reader.finish()?;
                create_edge(
                    state,
                    caller,
                    id,
                    parent,
                    child,
                    relation,
                    relation_version,
                    schema,
                    schema_version,
                    schema_hash,
                    amount,
                    payload_hash,
                    salt,
                    currency,
                    &namespace,
                    &name,
                )?
            }
            OP_REVOKE_EDGE => {
                let version = reader.u8()?;
                require_version(version)?;
                let id = reader.array32()?;
                let reason_hash = reader.array32()?;
                reader.finish()?;
                revoke_edge(state, caller, &id, reason_hash)?
            }
            OP_PLEDGE => {
                let version = reader.u8()?;
                require_version(version)?;
                let id = reader.array32()?;
                let doc_id = reader.array32()?;
                let financing_doc_id = reader.array32()?;
                let amount = reader.u128()?;
                let salt = reader.array32()?;
                let currency = reader.array8()?;
                reader.finish()?;
                pledge(
                    state,
                    caller,
                    id,
                    doc_id,
                    financing_doc_id,
                    amount,
                    salt,
                    currency,
                )?
            }
            OP_RELEASE_PLEDGE => {
                let version = reader.u8()?;
                require_version(version)?;
                let doc_id = reader.array32()?;
                let id = reader.array32()?;
                reader.finish()?;
                release_pledge(state, caller, doc_id, id)?
            }
            OP_APPLY_CREDIT => {
                let version = reader.u8()?;
                require_version(version)?;
                let id = reader.array32()?;
                let invoice_id = reader.array32()?;
                let credit_id = reader.array32()?;
                let amount = reader.u128()?;
                let salt = reader.array32()?;
                let currency = reader.array8()?;
                reader.finish()?;
                apply_credit(
                    state, caller, id, invoice_id, credit_id, amount, salt, currency,
                )?
            }
            other => return Err(format!("GraphProgram: unknown instruction 0x{other:02x}")),
        };
        changes.append(&mut instruction_changes);
        Ok(changes)
    }
}

fn require_version(version: u8) -> Result<(), String> {
    if version != GRAPH_VERSION {
        return Err(format!("unsupported graph instruction version {version}"));
    }
    Ok(())
}

// ── Payload builders ──

fn graph_invoke_payload(data: &[u8]) -> Vec<u8> {
    let mut payload = Vec::with_capacity(1 + 32 + 1 + data.len());
    payload.push(0x20);
    payload.extend_from_slice(&GRAPH_PROGRAM_ID);
    payload.push(0);
    payload.extend_from_slice(data);
    payload
}

fn push_u16(out: &mut Vec<u8>, value: u16) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn push_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn push_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn push_u128(out: &mut Vec<u8>, value: u128) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn push_str16(out: &mut Vec<u8>, value: &str) {
    push_u16(out, value.len() as u16);
    out.extend_from_slice(value.as_bytes());
}

fn push_str32(out: &mut Vec<u8>, value: &str) {
    push_u32(out, value.len() as u32);
    out.extend_from_slice(value.as_bytes());
}

pub fn build_register_schema_payload(
    namespace: &str,
    name: &str,
    schema_version: u32,
    definition: &str,
    validator_id: &[u8; 32],
) -> ([u8; 32], Vec<u8>) {
    let id = schema_id(namespace, name, schema_version);
    let mut data = Vec::new();
    data.push(OP_REGISTER_SCHEMA);
    data.push(GRAPH_VERSION);
    data.extend_from_slice(&id);
    push_u32(&mut data, schema_version);
    data.extend_from_slice(validator_id);
    push_str16(&mut data, namespace);
    push_str16(&mut data, name);
    push_str32(&mut data, definition);
    (id, graph_invoke_payload(&data))
}

pub fn build_create_document_payload(
    schema: &[u8; 32],
    schema_version: u32,
    schema_hash: &[u8; 32],
    issuer: &[u8; 32],
    subject: &[u8; 32],
    doc_type: &str,
    legal_id: &str,
    doc_number: &str,
    currency: &str,
    face_amount: u128,
    financing_base: u128,
    issued_at: u64,
    due_at: u64,
    payload_hash: &[u8; 32],
    payload_uri: &str,
) -> ([u8; 32], Vec<u8>) {
    let currency = normalize_currency(currency).unwrap_or_else(|_| currency.to_string());
    let id = document_id(
        issuer,
        legal_id.trim(),
        doc_number.trim(),
        issued_at,
        &currency,
    );
    let mut data = Vec::new();
    data.push(OP_CREATE_DOCUMENT);
    data.push(GRAPH_VERSION);
    data.extend_from_slice(&id);
    data.extend_from_slice(schema);
    push_u32(&mut data, schema_version);
    data.extend_from_slice(schema_hash);
    data.extend_from_slice(subject);
    push_u128(&mut data, face_amount);
    push_u128(&mut data, financing_base);
    push_u64(&mut data, issued_at);
    push_u64(&mut data, due_at);
    data.extend_from_slice(payload_hash);
    data.extend_from_slice(&pack_currency(&currency));
    push_str16(&mut data, doc_type.trim());
    push_str16(&mut data, legal_id.trim());
    push_str16(&mut data, doc_number.trim());
    push_str16(&mut data, payload_uri);
    (id, graph_invoke_payload(&data))
}

pub fn build_update_document_status_payload(
    doc_id: &[u8; 32],
    new_status: u8,
    reason_hash: &[u8; 32],
) -> Vec<u8> {
    let mut data = Vec::new();
    data.push(OP_UPDATE_DOCUMENT_STATUS);
    data.push(GRAPH_VERSION);
    data.extend_from_slice(doc_id);
    data.push(new_status);
    data.extend_from_slice(reason_hash);
    graph_invoke_payload(&data)
}

#[allow(clippy::too_many_arguments)]
pub fn build_create_edge_payload(
    parent: &[u8; 32],
    child: &[u8; 32],
    relation: &[u8; 32],
    relation_namespace: &str,
    relation_name: &str,
    relation_version: u32,
    schema: &[u8; 32],
    schema_version: u32,
    schema_hash: &[u8; 32],
    amount: u128,
    currency: &str,
    payload_hash: &[u8; 32],
    salt: &[u8; 32],
) -> ([u8; 32], Vec<u8>) {
    let id = edge_id(parent, child, relation, salt);
    let currency = normalize_currency(currency).unwrap_or_else(|_| currency.to_string());
    let mut data = Vec::new();
    data.push(OP_CREATE_EDGE);
    data.push(GRAPH_VERSION);
    data.extend_from_slice(&id);
    data.extend_from_slice(parent);
    data.extend_from_slice(child);
    data.extend_from_slice(relation);
    push_u32(&mut data, relation_version);
    data.extend_from_slice(schema);
    push_u32(&mut data, schema_version);
    data.extend_from_slice(schema_hash);
    push_u128(&mut data, amount);
    data.extend_from_slice(payload_hash);
    data.extend_from_slice(salt);
    data.extend_from_slice(&pack_currency(&currency));
    push_str16(&mut data, relation_namespace);
    push_str16(&mut data, relation_name);
    (id, graph_invoke_payload(&data))
}

pub fn build_revoke_edge_payload(edge_id: &[u8; 32], reason_hash: &[u8; 32]) -> Vec<u8> {
    let mut data = Vec::new();
    data.push(OP_REVOKE_EDGE);
    data.push(GRAPH_VERSION);
    data.extend_from_slice(edge_id);
    data.extend_from_slice(reason_hash);
    graph_invoke_payload(&data)
}

pub fn build_pledge_payload(
    doc_id: &[u8; 32],
    financing_doc_id: &[u8; 32],
    amount: u128,
    currency: &str,
    salt: &[u8; 32],
) -> ([u8; 32], Vec<u8>) {
    let relation = relation_id(
        REL_FINANCE_PLEDGE.0,
        REL_FINANCE_PLEDGE.1,
        REL_FINANCE_PLEDGE.2,
    );
    let id = edge_id(doc_id, financing_doc_id, &relation, salt);
    let currency = normalize_currency(currency).unwrap_or_else(|_| currency.to_string());
    let mut data = Vec::new();
    data.push(OP_PLEDGE);
    data.push(GRAPH_VERSION);
    data.extend_from_slice(&id);
    data.extend_from_slice(doc_id);
    data.extend_from_slice(financing_doc_id);
    push_u128(&mut data, amount);
    data.extend_from_slice(salt);
    data.extend_from_slice(&pack_currency(&currency));
    (id, graph_invoke_payload(&data))
}

pub fn build_release_pledge_payload(doc_id: &[u8; 32], edge_id: &[u8; 32]) -> Vec<u8> {
    let mut data = Vec::new();
    data.push(OP_RELEASE_PLEDGE);
    data.push(GRAPH_VERSION);
    data.extend_from_slice(doc_id);
    data.extend_from_slice(edge_id);
    graph_invoke_payload(&data)
}

pub fn build_apply_credit_payload(
    invoice_id: &[u8; 32],
    credit_id: &[u8; 32],
    amount: u128,
    currency: &str,
    salt: &[u8; 32],
) -> ([u8; 32], Vec<u8>) {
    let relation = relation_id(
        REL_INVOICE_CREDIT_NOTE.0,
        REL_INVOICE_CREDIT_NOTE.1,
        REL_INVOICE_CREDIT_NOTE.2,
    );
    let id = edge_id(invoice_id, credit_id, &relation, salt);
    let currency = normalize_currency(currency).unwrap_or_else(|_| currency.to_string());
    let mut data = Vec::new();
    data.push(OP_APPLY_CREDIT);
    data.push(GRAPH_VERSION);
    data.extend_from_slice(&id);
    data.extend_from_slice(invoice_id);
    data.extend_from_slice(credit_id);
    push_u128(&mut data, amount);
    data.extend_from_slice(salt);
    data.extend_from_slice(&pack_currency(&currency));
    (id, graph_invoke_payload(&data))
}

// ── Wire reader ──

struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], String> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| "graph instruction length overflow".to_string())?;
        if end > self.data.len() {
            return Err("graph instruction is truncated".into());
        }
        let slice = &self.data[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn u8(&mut self) -> Result<u8, String> {
        Ok(self.take(1)?[0])
    }

    fn u32(&mut self) -> Result<u32, String> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }

    fn u64(&mut self) -> Result<u64, String> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }

    fn u128(&mut self) -> Result<u128, String> {
        Ok(u128::from_le_bytes(self.take(16)?.try_into().unwrap()))
    }

    fn array8(&mut self) -> Result<[u8; 8], String> {
        Ok(self.take(8)?.try_into().unwrap())
    }

    fn array32(&mut self) -> Result<[u8; 32], String> {
        Ok(self.take(32)?.try_into().unwrap())
    }

    fn str16(&mut self) -> Result<String, String> {
        let len = u16::from_le_bytes(self.take(2)?.try_into().unwrap()) as usize;
        String::from_utf8(self.take(len)?.to_vec()).map_err(|_| "graph string is not UTF-8".into())
    }

    fn str32(&mut self) -> Result<String, String> {
        let len = u32::from_le_bytes(self.take(4)?.try_into().unwrap()) as usize;
        String::from_utf8(self.take(len)?.to_vec()).map_err(|_| "graph string is not UTF-8".into())
    }

    fn finish(&self) -> Result<(), String> {
        if self.pos == self.data.len() {
            Ok(())
        } else {
            Err("graph instruction has trailing bytes".into())
        }
    }
}

// ── Tests ──

#[cfg(test)]
mod tests {
    use super::*;

    fn caller(byte: u8) -> AccountId {
        AccountId::from_bytes([byte; 32])
    }

    fn schema() -> GraphSchema {
        builtin_schema_by_name("ace", "document", 1).unwrap()
    }

    fn create_doc_for(
        state: &mut StateTree,
        issuer: &AccountId,
        subject: [u8; 32],
        number: &str,
        face: u128,
        base: u128,
        issued_at: u64,
        due_at: u64,
    ) -> Result<[u8; 32], String> {
        let schema = schema();
        let (id, payload) = build_create_document_payload(
            &schema.schema_id,
            1,
            &schema.schema_hash,
            issuer.as_bytes(),
            &subject,
            "invoice",
            "VAT-123",
            number,
            "USD",
            face,
            base,
            issued_at,
            due_at,
            &ZERO32,
            "ace://invoice/1",
        );
        GraphProgram.execute(state, issuer, &[], &payload[34..])?;
        Ok(id)
    }

    fn create_doc(
        state: &mut StateTree,
        issuer: &AccountId,
        number: &str,
        face: u128,
        base: u128,
    ) -> [u8; 32] {
        create_doc_for(
            state,
            issuer,
            ZERO32,
            number,
            face,
            base,
            1_700_000_000,
            1_700_086_400,
        )
        .unwrap()
    }

    fn add_related(
        state: &mut StateTree,
        caller: &AccountId,
        parent: [u8; 32],
        child: [u8; 32],
        salt: u8,
    ) -> Result<[u8; 32], String> {
        let relation = relation_id(
            REL_GENERIC_RELATED.0,
            REL_GENERIC_RELATED.1,
            REL_GENERIC_RELATED.2,
        );
        let edge_schema = builtin_schema_by_name("ace", "edge", 1).unwrap();
        let (id, payload) = build_create_edge_payload(
            &parent,
            &child,
            &relation,
            REL_GENERIC_RELATED.0,
            REL_GENERIC_RELATED.1,
            REL_GENERIC_RELATED.2,
            &edge_schema.schema_id,
            1,
            &edge_schema.schema_hash,
            0,
            "USD",
            &ZERO32,
            &[salt; 32],
        );
        GraphProgram.execute(state, caller, &[], &payload[34..])?;
        Ok(id)
    }

    fn add_supersedes(
        state: &mut StateTree,
        issuer: &AccountId,
        new_doc: [u8; 32],
        old: [u8; 32],
        salt: u8,
    ) -> Result<[u8; 32], String> {
        let relation = relation_id(
            REL_DOCUMENT_SUPERSEDES.0,
            REL_DOCUMENT_SUPERSEDES.1,
            REL_DOCUMENT_SUPERSEDES.2,
        );
        let edge_schema = builtin_schema_by_name("ace", "edge", 1).unwrap();
        let (id, payload) = build_create_edge_payload(
            &new_doc,
            &old,
            &relation,
            REL_DOCUMENT_SUPERSEDES.0,
            REL_DOCUMENT_SUPERSEDES.1,
            REL_DOCUMENT_SUPERSEDES.2,
            &edge_schema.schema_id,
            1,
            &edge_schema.schema_hash,
            0,
            "USD",
            &ZERO32,
            &[salt; 32],
        );
        GraphProgram.execute(state, issuer, &[], &payload[34..])?;
        Ok(id)
    }

    #[test]
    fn schema_id_and_hash_are_stable() {
        let schema = schema();
        assert_eq!(schema.schema_id, schema_id("ace", "document", 1));
        let digest: [u8; 32] = Sha256::digest(DOCUMENT_SCHEMA_JSON.as_bytes()).into();
        assert_eq!(schema.schema_hash, digest);
    }

    #[test]
    fn creates_and_indexes_documents() {
        let mut state = StateTree::new();
        let issuer = caller(0x11);
        let id = create_doc(&mut state, &issuer, "INV-1", 1_000, 800);
        let doc = get_document(&state, &id).unwrap();
        assert_eq!(doc.issuer, *issuer.as_bytes());
        assert_eq!(doc.doc_number, "INV-1");
        assert_eq!(doc.financing_base, 800);
        assert_eq!(get_exposure(&state, &id).unwrap().financed_amount, 0);
        assert_eq!(list_documents_by_issuer(&state, issuer.as_bytes()).len(), 1);
    }

    #[test]
    fn rejects_duplicate_document_identity() {
        let mut state = StateTree::new();
        let issuer = caller(0x11);
        create_doc(&mut state, &issuer, "INV-1", 1_000, 800);
        let schema = schema();
        let (_, payload) = build_create_document_payload(
            &schema.schema_id,
            1,
            &schema.schema_hash,
            issuer.as_bytes(),
            &ZERO32,
            "invoice",
            "VAT-123",
            "INV-1",
            "USD",
            1_000,
            800,
            1_700_000_001,
            1_700_086_400,
            &ZERO32,
            "ace://invoice/2",
        );
        let err = GraphProgram
            .execute(&mut state, &issuer, &[], &payload[34..])
            .unwrap_err();
        assert!(err.contains("identity"), "{err}");
    }

    #[test]
    fn edge_requires_a_party() {
        let mut state = StateTree::new();
        let issuer = caller(0x11);
        let stranger = caller(0x22);
        let parent = create_doc(&mut state, &issuer, "INV-1", 1_000, 800);
        let child = create_doc(&mut state, &issuer, "INV-2", 500, 0);
        let relation = relation_id(
            REL_GENERIC_RELATED.0,
            REL_GENERIC_RELATED.1,
            REL_GENERIC_RELATED.2,
        );
        let edge_schema = builtin_schema_by_name("ace", "edge", 1).unwrap();
        let (_, payload) = build_create_edge_payload(
            &parent,
            &child,
            &relation,
            REL_GENERIC_RELATED.0,
            REL_GENERIC_RELATED.1,
            REL_GENERIC_RELATED.2,
            &edge_schema.schema_id,
            1,
            &edge_schema.schema_hash,
            0,
            "USD",
            &ZERO32,
            &ZERO32,
        );
        assert!(GraphProgram
            .execute(&mut state, &stranger, &[], &payload[34..])
            .is_err());
        GraphProgram
            .execute(&mut state, &issuer, &[], &payload[34..])
            .unwrap();
        assert_eq!(list_edges_by_parent(&state, &parent).len(), 1);
    }

    #[test]
    fn pledge_cannot_exceed_financing_base() {
        let mut state = StateTree::new();
        let issuer = caller(0x11);
        let doc = create_doc(&mut state, &issuer, "INV-1", 1_000, 800);
        let financing = create_doc(&mut state, &issuer, "FIN-1", 800, 0);
        let (first, p1) = build_pledge_payload(&doc, &financing, 500, "USD", &[0xA1; 32]);
        GraphProgram
            .execute(&mut state, &issuer, &[], &p1[34..])
            .unwrap();
        assert_eq!(get_exposure(&state, &doc).unwrap().financed_amount, 500);
        let (_, p2) = build_pledge_payload(&doc, &financing, 400, "USD", &[0xA2; 32]);
        let err = GraphProgram
            .execute(&mut state, &issuer, &[], &p2[34..])
            .unwrap_err();
        assert!(err.contains("capacity"), "{err}");
        let release = build_release_pledge_payload(&doc, &first);
        GraphProgram
            .execute(&mut state, &issuer, &[], &release[34..])
            .unwrap();
        assert_eq!(get_exposure(&state, &doc).unwrap().financed_amount, 0);
        let (_, p3) = build_pledge_payload(&doc, &financing, 300, "USD", &[0xA3; 32]);
        GraphProgram
            .execute(&mut state, &issuer, &[], &p3[34..])
            .unwrap();
        assert_eq!(get_exposure(&state, &doc).unwrap().financed_amount, 300);
    }

    #[test]
    fn credit_cannot_drop_base_below_outstanding() {
        let mut state = StateTree::new();
        let issuer = caller(0x11);
        let invoice = create_doc(&mut state, &issuer, "INV-1", 1_000, 800);
        let credit = create_doc(&mut state, &issuer, "CN-1", 400, 0);
        let financing = create_doc(&mut state, &issuer, "FIN-1", 800, 0);
        let (_, pledge) = build_pledge_payload(&invoice, &financing, 500, "USD", &[0xB1; 32]);
        GraphProgram
            .execute(&mut state, &issuer, &[], &pledge[34..])
            .unwrap();
        let (_, bad) = build_apply_credit_payload(&invoice, &credit, 400, "USD", &[0xB2; 32]);
        let err = GraphProgram
            .execute(&mut state, &issuer, &[], &bad[34..])
            .unwrap_err();
        assert!(err.contains("outstanding"), "{err}");
        let (_, good) = build_apply_credit_payload(&invoice, &credit, 300, "USD", &[0xB3; 32]);
        GraphProgram
            .execute(&mut state, &issuer, &[], &good[34..])
            .unwrap();
        assert_eq!(get_document(&state, &invoice).unwrap().financing_base, 500);
        assert_eq!(get_document(&state, &invoice).unwrap().credited_amount, 300);
    }

    #[test]
    fn third_party_credit_note_cannot_reduce_the_base() {
        let mut state = StateTree::new();
        let issuer = caller(0x11);
        let attacker = caller(0x99);
        let invoice = create_doc(&mut state, &issuer, "INV-1", 1_000, 800);
        let fake_credit = create_doc(&mut state, &attacker, "CN-1", 400, 0);
        let (_, payload) =
            build_apply_credit_payload(&invoice, &fake_credit, 400, "USD", &[0xC1; 32]);
        let err = GraphProgram
            .execute(&mut state, &attacker, &[], &payload[34..])
            .unwrap_err();
        assert!(err.contains("only the invoice issuer"), "{err}");
        let err = GraphProgram
            .execute(&mut state, &issuer, &[], &payload[34..])
            .unwrap_err();
        assert!(err.contains("credit note issuer"), "{err}");
        assert_eq!(get_document(&state, &invoice).unwrap().financing_base, 800);
    }

    #[test]
    fn rejects_re_registering_a_builtin_schema() {
        let mut state = StateTree::new();
        let issuer = caller(0x11);
        let (_, payload) =
            build_register_schema_payload("ace", "document", 1, DOCUMENT_SCHEMA_JSON, &ZERO32);
        let err = GraphProgram
            .execute(&mut state, &issuer, &[], &payload[34..])
            .unwrap_err();
        assert!(err.contains("built in"), "{err}");
    }

    #[test]
    fn registers_third_party_schema() {
        let mut state = StateTree::new();
        let issuer = caller(0x11);
        let definition = r#"{"schema":"org.example.invoice","version":1}"#;
        let (id, payload) =
            build_register_schema_payload("org.example", "invoice", 1, definition, &ZERO32);
        GraphProgram
            .execute(&mut state, &issuer, &[], &payload[34..])
            .unwrap();
        let schema = get_schema(&state, &id).unwrap();
        assert_eq!(schema.owner, *issuer.as_bytes());
        assert_eq!(schema.namespace, "org.example");
    }

    #[test]
    fn rejects_a_self_loop() {
        let mut state = StateTree::new();
        let issuer = caller(0x11);
        let doc = create_doc(&mut state, &issuer, "INV-1", 1_000, 800);
        let err = add_related(&mut state, &issuer, doc, doc, 1).unwrap_err();
        assert!(err.contains("itself"), "{err}");
    }

    #[test]
    fn rejects_a_two_cycle_and_allows_a_diamond() {
        let mut state = StateTree::new();
        let issuer = caller(0x11);
        let a = create_doc(&mut state, &issuer, "A", 1_000, 0);
        let b = create_doc(&mut state, &issuer, "B", 1_000, 0);
        let c = create_doc(&mut state, &issuer, "C", 1_000, 0);
        add_related(&mut state, &issuer, a, b, 1).unwrap();
        let err = add_related(&mut state, &issuer, b, a, 2).unwrap_err();
        assert!(err.contains("cycle"), "{err}");
        add_related(&mut state, &issuer, a, c, 3).unwrap();
        add_related(&mut state, &issuer, b, c, 4).unwrap();
        // Longest path is A → B → C.
        assert_eq!(get_document(&state, &c).unwrap().dag_depth, 2);
    }

    #[test]
    fn rejects_a_three_cycle() {
        let mut state = StateTree::new();
        let issuer = caller(0x11);
        let a = create_doc(&mut state, &issuer, "A", 1_000, 0);
        let b = create_doc(&mut state, &issuer, "B", 1_000, 0);
        let c = create_doc(&mut state, &issuer, "C", 1_000, 0);
        add_related(&mut state, &issuer, a, b, 1).unwrap();
        add_related(&mut state, &issuer, b, c, 2).unwrap();
        let err = add_related(&mut state, &issuer, c, a, 3).unwrap_err();
        assert!(err.contains("cycle"), "{err}");
    }

    #[test]
    fn revoking_an_edge_breaks_the_cycle_path() {
        let mut state = StateTree::new();
        let issuer = caller(0x11);
        let a = create_doc(&mut state, &issuer, "A", 1_000, 0);
        let b = create_doc(&mut state, &issuer, "B", 1_000, 0);
        let edge = add_related(&mut state, &issuer, a, b, 1).unwrap();
        let revoke = build_revoke_edge_payload(&edge, &ZERO32);
        GraphProgram
            .execute(&mut state, &issuer, &[], &revoke[34..])
            .unwrap();
        add_related(&mut state, &issuer, b, a, 2).unwrap();
    }

    #[test]
    fn attaching_upstream_raises_descendant_depth() {
        let mut state = StateTree::new();
        let issuer = caller(0x11);
        let a = create_doc(&mut state, &issuer, "A", 1_000, 0);
        let b = create_doc(&mut state, &issuer, "B", 1_000, 0);
        let x = create_doc(&mut state, &issuer, "X", 1_000, 0);
        add_related(&mut state, &issuer, a, b, 1).unwrap();
        assert_eq!(get_document(&state, &b).unwrap().dag_depth, 1);
        add_related(&mut state, &issuer, x, a, 2).unwrap();
        assert_eq!(get_document(&state, &a).unwrap().dag_depth, 1);
        assert_eq!(get_document(&state, &b).unwrap().dag_depth, 2);
    }

    #[test]
    fn rejects_a_path_longer_than_the_depth_bound() {
        let mut state = StateTree::new();
        let issuer = caller(0x11);
        let mut prev = create_doc(&mut state, &issuer, "D-0", 1_000, 0);
        for i in 1..=MAX_DAG_DEPTH {
            let next = create_doc(&mut state, &issuer, &format!("D-{i}"), 1_000, 0);
            add_related(&mut state, &issuer, prev, next, i as u8).unwrap();
            prev = next;
        }
        assert_eq!(
            get_document(&state, &prev).unwrap().dag_depth,
            MAX_DAG_DEPTH
        );
        let extra = create_doc(&mut state, &issuer, "D-extra", 1_000, 0);
        let err = add_related(&mut state, &issuer, prev, extra, 0xff).unwrap_err();
        assert!(err.contains("depth"), "{err}");
    }

    #[test]
    fn rejects_a_circular_pledge() {
        let mut state = StateTree::new();
        let issuer = caller(0x11);
        let a = create_doc(&mut state, &issuer, "INV-1", 1_000, 800);
        let b = create_doc(&mut state, &issuer, "INV-2", 1_000, 800);
        let (_, p1) = build_pledge_payload(&a, &b, 100, "USD", &[0xA1; 32]);
        GraphProgram
            .execute(&mut state, &issuer, &[], &p1[34..])
            .unwrap();
        let (_, p2) = build_pledge_payload(&b, &a, 100, "USD", &[0xA2; 32]);
        let err = GraphProgram
            .execute(&mut state, &issuer, &[], &p2[34..])
            .unwrap_err();
        assert!(err.contains("cycle"), "{err}");
    }

    #[test]
    fn credit_note_face_is_consumed_across_invoices() {
        let mut state = StateTree::new();
        let issuer = caller(0x11);
        let first = create_doc(&mut state, &issuer, "INV-1", 1_000, 800);
        let second = create_doc(&mut state, &issuer, "INV-2", 1_000, 800);
        let credit = create_doc(&mut state, &issuer, "CN-1", 400, 0);
        let (_, a) = build_apply_credit_payload(&first, &credit, 300, "USD", &[0xB1; 32]);
        GraphProgram
            .execute(&mut state, &issuer, &[], &a[34..])
            .unwrap();
        let (_, b) = build_apply_credit_payload(&second, &credit, 100, "USD", &[0xB2; 32]);
        GraphProgram
            .execute(&mut state, &issuer, &[], &b[34..])
            .unwrap();
        assert_eq!(get_document(&state, &first).unwrap().financing_base, 500);
        assert_eq!(get_document(&state, &second).unwrap().financing_base, 700);
        assert_eq!(get_document(&state, &credit).unwrap().credited_amount, 400);
        let (_, extra) = build_apply_credit_payload(&second, &credit, 1, "USD", &[0xB3; 32]);
        let err = GraphProgram
            .execute(&mut state, &issuer, &[], &extra[34..])
            .unwrap_err();
        assert!(err.contains("remaining"), "{err}");
    }

    #[test]
    fn credit_note_face_amount_is_consumed() {
        let mut state = StateTree::new();
        let issuer = caller(0x11);
        let invoice = create_doc(&mut state, &issuer, "INV-1", 1_000, 800);
        let credit = create_doc(&mut state, &issuer, "CN-1", 400, 0);
        let (_, first) = build_apply_credit_payload(&invoice, &credit, 400, "USD", &[0xB1; 32]);
        GraphProgram
            .execute(&mut state, &issuer, &[], &first[34..])
            .unwrap();
        assert_eq!(get_document(&state, &credit).unwrap().credited_amount, 400);
        let (_, again) = build_apply_credit_payload(&invoice, &credit, 1, "USD", &[0xB2; 32]);
        let err = GraphProgram
            .execute(&mut state, &issuer, &[], &again[34..])
            .unwrap_err();
        assert!(err.contains("remaining"), "{err}");
    }

    #[test]
    fn supersedes_requires_the_same_issuer() {
        let mut state = StateTree::new();
        let alice = caller(0x11);
        let bob = caller(0x22);
        let old = create_doc(&mut state, &alice, "INV-1", 1_000, 0);
        let new_doc = create_doc(&mut state, &bob, "INV-2", 1_000, 0);
        let relation = relation_id(
            REL_DOCUMENT_SUPERSEDES.0,
            REL_DOCUMENT_SUPERSEDES.1,
            REL_DOCUMENT_SUPERSEDES.2,
        );
        let edge_schema = builtin_schema_by_name("ace", "edge", 1).unwrap();
        let (_, payload) = build_create_edge_payload(
            &new_doc,
            &old,
            &relation,
            REL_DOCUMENT_SUPERSEDES.0,
            REL_DOCUMENT_SUPERSEDES.1,
            REL_DOCUMENT_SUPERSEDES.2,
            &edge_schema.schema_id,
            1,
            &edge_schema.schema_hash,
            0,
            "USD",
            &ZERO32,
            &[0x51; 32],
        );
        let err = GraphProgram
            .execute(&mut state, &bob, &[], &payload[34..])
            .unwrap_err();
        assert!(err.contains("issuer of both"), "{err}");
        let alice_new = create_doc(&mut state, &alice, "INV-3", 1_000, 0);
        let (_, ok) = build_create_edge_payload(
            &alice_new,
            &old,
            &relation,
            REL_DOCUMENT_SUPERSEDES.0,
            REL_DOCUMENT_SUPERSEDES.1,
            REL_DOCUMENT_SUPERSEDES.2,
            &edge_schema.schema_id,
            1,
            &edge_schema.schema_hash,
            0,
            "USD",
            &ZERO32,
            &[0x52; 32],
        );
        GraphProgram
            .execute(&mut state, &alice, &[], &ok[34..])
            .unwrap();
        assert_eq!(
            get_document(&state, &old).unwrap().status,
            DOC_STATUS_VOIDED
        );
    }

    #[test]
    fn supersedes_voids_the_old_document_and_cannot_be_revoked() {
        let mut state = StateTree::new();
        let issuer = caller(0x11);
        let old = create_doc(&mut state, &issuer, "INV-1", 1_000, 800);
        let new_doc = create_doc(&mut state, &issuer, "INV-1b", 1_000, 800);
        let other = create_doc(&mut state, &issuer, "INV-1c", 1_000, 800);
        let edge = add_supersedes(&mut state, &issuer, new_doc, old, 1).unwrap();
        assert_eq!(get_document(&state, &old).unwrap().status, DOC_STATUS_VOIDED);
        let err = add_supersedes(&mut state, &issuer, other, old, 2).unwrap_err();
        assert!(
            err.contains("already superseded") || err.contains("unpledged"),
            "{err}"
        );
        let extra = create_doc(&mut state, &issuer, "INV-2", 1_000, 800);
        let err = add_supersedes(&mut state, &issuer, new_doc, extra, 3).unwrap_err();
        assert!(err.contains("already supersedes"), "{err}");
        let revoke = build_revoke_edge_payload(&edge, &ZERO32);
        let err = GraphProgram
            .execute(&mut state, &issuer, &[], &revoke[34..])
            .unwrap_err();
        assert!(err.contains("cannot be revoked"), "{err}");
        let financing = create_doc(&mut state, &issuer, "FIN-1", 800, 0);
        let (_, pledge) = build_pledge_payload(&old, &financing, 100, "USD", &[0xA1; 32]);
        let err = GraphProgram
            .execute(&mut state, &issuer, &[], &pledge[34..])
            .unwrap_err();
        assert!(err.contains("not pledgeable"), "{err}");
    }

    #[test]
    fn cannot_supersede_a_pledged_document() {
        let mut state = StateTree::new();
        let issuer = caller(0x11);
        let old = create_doc(&mut state, &issuer, "INV-1", 1_000, 800);
        let new_doc = create_doc(&mut state, &issuer, "INV-1b", 1_000, 800);
        let financing = create_doc(&mut state, &issuer, "FIN-1", 800, 0);
        let (_, pledge) = build_pledge_payload(&old, &financing, 100, "USD", &[0xA1; 32]);
        GraphProgram
            .execute(&mut state, &issuer, &[], &pledge[34..])
            .unwrap();
        let err = add_supersedes(&mut state, &issuer, new_doc, old, 1).unwrap_err();
        assert!(err.contains("unpledged"), "{err}");
    }

    #[test]
    fn only_a_financing_party_may_release_a_pledge() {
        let mut state = StateTree::new();
        let issuer = caller(0x11);
        let financier = caller(0x33);
        let invoice = create_doc(&mut state, &issuer, "INV-1", 1_000, 800);
        // The lender issues the facility and names the borrower as its
        // subject; that is what lets the borrower pledge against it.
        let facility = create_doc_for(
            &mut state,
            &financier,
            issuer.0,
            "FAC-1",
            800,
            0,
            1_700_000_000,
            1_700_086_400,
        )
        .unwrap();
        let (edge, pledge) =
            build_pledge_payload(&invoice, &facility, 100, "USD", &[0xA1; 32]);
        GraphProgram
            .execute(&mut state, &issuer, &[], &pledge[34..])
            .unwrap();
        let release = build_release_pledge_payload(&invoice, &edge);
        let err = GraphProgram
            .execute(&mut state, &issuer, &[], &release[34..])
            .unwrap_err();
        assert!(err.contains("financing document"), "{err}");
        GraphProgram
            .execute(&mut state, &financier, &[], &release[34..])
            .unwrap();
        assert_eq!(get_exposure(&state, &invoice).unwrap().financed_amount, 0);
    }

    #[test]
    fn create_edge_rejects_a_nonzero_amount() {
        let mut state = StateTree::new();
        let issuer = caller(0x11);
        let parent = create_doc(&mut state, &issuer, "INV-1", 1_000, 800);
        let child = create_doc(&mut state, &issuer, "PAY-1", 800, 0);
        let relation = relation_id(
            REL_SETTLEMENT_SETTLES.0,
            REL_SETTLEMENT_SETTLES.1,
            REL_SETTLEMENT_SETTLES.2,
        );
        let edge_schema = builtin_schema_by_name("ace", "edge", 1).unwrap();
        let (_, payload) = build_create_edge_payload(
            &parent,
            &child,
            &relation,
            REL_SETTLEMENT_SETTLES.0,
            REL_SETTLEMENT_SETTLES.1,
            REL_SETTLEMENT_SETTLES.2,
            &edge_schema.schema_id,
            1,
            &edge_schema.schema_hash,
            250,
            "USD",
            &ZERO32,
            &[0x61; 32],
        );
        let err = GraphProgram
            .execute(&mut state, &issuer, &[], &payload[34..])
            .unwrap_err();
        assert!(err.contains("cannot carry an amount"), "{err}");
        assert_eq!(get_exposure(&state, &parent).unwrap().financed_amount, 0);
    }

    #[test]
    fn due_at_must_not_precede_issued_at() {
        let mut state = StateTree::new();
        let issuer = caller(0x11);
        let err = create_doc_for(
            &mut state,
            &issuer,
            ZERO32,
            "INV-1",
            1_000,
            800,
            1_700_086_400,
            1_700_000_000,
        )
        .unwrap_err();
        assert!(err.contains("due_at"), "{err}");
    }

    #[test]
    fn zero_base_documents_still_have_exposure() {
        let mut state = StateTree::new();
        let issuer = caller(0x11);
        let credit = create_doc(&mut state, &issuer, "CN-1", 400, 0);
        assert_eq!(
            get_exposure(&state, &credit).unwrap(),
            GraphExposure {
                financing_base: 0,
                financed_amount: 0,
            }
        );
    }

    #[test]
    fn full_credit_keeps_zero_exposure_visible() {
        let mut state = StateTree::new();
        let issuer = caller(0x11);
        let invoice = create_doc(&mut state, &issuer, "INV-1", 1_000, 800);
        let credit = create_doc(&mut state, &issuer, "CN-1", 800, 0);
        let (_, payload) = build_apply_credit_payload(&invoice, &credit, 800, "USD", &[0xB1; 32]);
        GraphProgram
            .execute(&mut state, &issuer, &[], &payload[34..])
            .unwrap();
        let doc = get_document(&state, &invoice).unwrap();
        assert_eq!(doc.status, DOC_STATUS_CREDITED);
        assert_eq!(doc.financing_base, 0);
        assert_eq!(
            get_exposure(&state, &invoice).unwrap(),
            GraphExposure {
                financing_base: 0,
                financed_amount: 0,
            }
        );
    }

    #[test]
    fn settled_invoice_cannot_be_credited_or_voided() {
        let mut state = StateTree::new();
        let issuer = caller(0x11);
        let invoice = create_doc(&mut state, &issuer, "INV-1", 1_000, 800);
        let credit = create_doc(&mut state, &issuer, "CN-1", 400, 0);
        let settle = build_update_document_status_payload(&invoice, DOC_STATUS_SETTLED, &ZERO32);
        GraphProgram
            .execute(&mut state, &issuer, &[], &settle[34..])
            .unwrap();
        let (_, credit_payload) =
            build_apply_credit_payload(&invoice, &credit, 400, "USD", &[0xB1; 32]);
        let err = GraphProgram
            .execute(&mut state, &issuer, &[], &credit_payload[34..])
            .unwrap_err();
        assert!(err.contains("closed document"), "{err}");
        let void = build_update_document_status_payload(&invoice, DOC_STATUS_VOIDED, &ZERO32);
        let err = GraphProgram
            .execute(&mut state, &issuer, &[], &void[34..])
            .unwrap_err();
        assert!(err.contains("not allowed"), "{err}");
        assert_eq!(
            get_document(&state, &invoice).unwrap().status,
            DOC_STATUS_SETTLED
        );
    }

    #[test]
    fn releasing_a_pledge_restores_issued_or_accepted() {
        let mut state = StateTree::new();
        let issuer = caller(0x11);
        let buyer = caller(0x22);
        let issued = create_doc_for(
            &mut state,
            &issuer,
            *buyer.as_bytes(),
            "INV-1",
            1_000,
            800,
            1_700_000_000,
            1_700_086_400,
        )
        .unwrap();
        let accepted = create_doc_for(
            &mut state,
            &issuer,
            *buyer.as_bytes(),
            "INV-2",
            1_000,
            800,
            1_700_000_000,
            1_700_086_400,
        )
        .unwrap();
        let financing = create_doc(&mut state, &issuer, "FIN-1", 800, 0);
        let accept = build_update_document_status_payload(&accepted, DOC_STATUS_ACCEPTED, &ZERO32);
        GraphProgram
            .execute(&mut state, &buyer, &[], &accept[34..])
            .unwrap();
        assert!(get_document(&state, &accepted).unwrap().accepted);

        let (issued_edge, p1) = build_pledge_payload(&issued, &financing, 100, "USD", &[0xA1; 32]);
        GraphProgram
            .execute(&mut state, &issuer, &[], &p1[34..])
            .unwrap();
        let (accepted_edge, p2) =
            build_pledge_payload(&accepted, &financing, 100, "USD", &[0xA2; 32]);
        GraphProgram
            .execute(&mut state, &issuer, &[], &p2[34..])
            .unwrap();
        GraphProgram
            .execute(
                &mut state,
                &issuer,
                &[],
                &build_release_pledge_payload(&issued, &issued_edge)[34..],
            )
            .unwrap();
        GraphProgram
            .execute(
                &mut state,
                &issuer,
                &[],
                &build_release_pledge_payload(&accepted, &accepted_edge)[34..],
            )
            .unwrap();
        assert_eq!(
            get_document(&state, &issued).unwrap().status,
            DOC_STATUS_ISSUED
        );
        assert_eq!(
            get_document(&state, &accepted).unwrap().status,
            DOC_STATUS_ACCEPTED
        );
    }

    #[test]
    fn lineage_walk_fails_closed_at_the_bound() {
        let mut state = StateTree::new();
        let issuer = caller(0x11);
        let hub = create_doc(&mut state, &issuer, "HUB", 1_000, 0);
        for i in 0..MAX_DAG_WALK {
            let leaf = create_doc(&mut state, &issuer, &format!("L-{i}"), 1_000, 0);
            add_related(&mut state, &issuer, hub, leaf, (i % 250) as u8 + 1).unwrap();
        }
        let extra = create_doc(&mut state, &issuer, "UP", 1_000, 0);
        let err = add_related(&mut state, &issuer, extra, hub, 0xff).unwrap_err();
        assert!(err.contains("lineage walk"), "{err}");
    }

    /// Fill a listing index directly. Writing the counter is far cheaper than
    /// issuing `MAX_INDEX_ENTRIES` instructions and exercises the same guard.
    fn fill_listing_index(state: &mut StateTree, count_prefix: &[u8], key: &[u8]) {
        let mut full = ZERO32;
        full[0..8].copy_from_slice(&MAX_INDEX_ENTRIES.to_le_bytes());
        state.set_storage(
            &graph_program_account_id(),
            prefixed_slot(count_prefix, key),
            full,
        );
    }

    #[test]
    fn a_full_pledge_relation_index_still_lets_everyone_pledge() {
        // The pledge relation index is keyed on one compile-time relation id,
        // so failing closed there stopped every pledge on the chain for good.
        let mut state = StateTree::new();
        let issuer = caller(0x11);
        let financier = caller(0x33);
        let invoice = create_doc(&mut state, &issuer, "INV-1", 1_000, 800);
        let facility = create_doc_for(
            &mut state,
            &financier,
            issuer.0,
            "FAC-1",
            800,
            0,
            1_700_000_000,
            1_700_086_400,
        )
        .unwrap();
        let relation = relation_id(
            REL_FINANCE_PLEDGE.0,
            REL_FINANCE_PLEDGE.1,
            REL_FINANCE_PLEDGE.2,
        );
        fill_listing_index(&mut state, EDGE_REL_CNT, &relation);

        let (_, pledge) = build_pledge_payload(&invoice, &facility, 100, "USD", &[0xA1; 32]);
        GraphProgram
            .execute(&mut state, &issuer, &[], &pledge[34..])
            .expect("a full listing index must not block a pledge");
        assert_eq!(
            get_exposure(&state, &invoice).unwrap().financed_amount,
            100
        );
    }

    #[test]
    fn a_full_schema_index_still_lets_anyone_register_a_schema() {
        // The schema index is keyed on `b""`, one bucket for the whole chain.
        let mut state = StateTree::new();
        let owner = caller(0x11);
        fill_listing_index(&mut state, SCHEMA_CNT, b"");
        let (_, payload) = build_register_schema_payload(
            "acme",
            "purchase-order",
            1,
            r#"{"schema":"acme.purchase-order"}"#,
            &ZERO32,
        );
        GraphProgram
            .execute(&mut state, &owner, &[], &payload[34..])
            .expect("a full listing index must not block schema registration");
    }

    #[test]
    fn a_full_subject_index_still_lets_an_issuer_address_that_subject() {
        // `subject` needs no consent, so failing closed here let 4096 junk
        // documents wedge a chosen address permanently.
        let mut state = StateTree::new();
        let issuer = caller(0x11);
        let victim = [0x22; 32];
        fill_listing_index(&mut state, DOC_SUBJECT_CNT, &victim);
        create_doc_for(
            &mut state,
            &issuer,
            victim,
            "INV-1",
            1_000,
            0,
            1_700_000_000,
            1_700_086_400,
        )
        .expect("a full listing index must not block addressing a subject");
    }

    #[test]
    fn two_issuers_may_use_the_same_legal_id_and_document_number() {
        // The identity key dropped the issuer whenever `legal_id` was set, so
        // a squatter could take a company's number and own the lookup.
        let mut state = StateTree::new();
        let squatter = caller(0x99);
        let victim = caller(0x11);
        let squatted = create_doc(&mut state, &squatter, "INV-1", 1_000, 0);
        let genuine = create_doc(&mut state, &victim, "INV-1", 2_000, 0);
        assert_ne!(squatted, genuine);

        let found = get_document_by_identity(&state, victim.as_bytes(), "VAT-123", "INV-1", "USD")
            .expect("the victim's own document resolves");
        assert_eq!(found.doc_id, genuine);
        assert_eq!(found.issuer, victim.0);
    }

    #[test]
    fn a_pledged_credit_note_cannot_be_applied() {
        let mut state = StateTree::new();
        let issuer = caller(0x11);
        let financier = caller(0x33);
        let invoice = create_doc(&mut state, &issuer, "INV-1", 1_000, 1_000);
        let note = create_doc(&mut state, &issuer, "CN-1", 400, 400);
        let facility = create_doc_for(
            &mut state,
            &financier,
            issuer.0,
            "FAC-1",
            400,
            0,
            1_700_000_000,
            1_700_086_400,
        )
        .unwrap();
        let (_, pledge) = build_pledge_payload(&note, &facility, 400, "USD", &[0xA1; 32]);
        GraphProgram
            .execute(&mut state, &issuer, &[], &pledge[34..])
            .unwrap();

        let (_, credit) = build_apply_credit_payload(&invoice, &note, 400, "USD", &[0xB1; 32]);
        let err = GraphProgram
            .execute(&mut state, &issuer, &[], &credit[34..])
            .unwrap_err();
        assert!(err.contains("pledged credit note"), "{err}");
        assert_eq!(
            get_document(&state, &invoice).unwrap().financing_base,
            1_000
        );
    }

    #[test]
    fn the_borrower_cannot_release_the_lender_pledge() {
        let mut state = StateTree::new();
        let borrower = caller(0x11);
        let lender = caller(0x33);
        let invoice = create_doc(&mut state, &borrower, "INV-1", 1_000, 800);
        let facility = create_doc_for(
            &mut state,
            &lender,
            borrower.0,
            "FAC-1",
            800,
            0,
            1_700_000_000,
            1_700_086_400,
        )
        .unwrap();
        let (edge, pledge) = build_pledge_payload(&invoice, &facility, 800, "USD", &[0xA1; 32]);
        GraphProgram
            .execute(&mut state, &borrower, &[], &pledge[34..])
            .unwrap();

        // The borrower is the facility's subject. Releasing here would free the
        // lender's collateral and let the same receivable be pledged again.
        let release = build_release_pledge_payload(&invoice, &edge);
        let err = GraphProgram
            .execute(&mut state, &borrower, &[], &release[34..])
            .unwrap_err();
        assert!(err.contains("financing document issuer"), "{err}");
        assert_eq!(
            get_exposure(&state, &invoice).unwrap().financed_amount,
            800
        );
    }

    #[test]
    fn a_stranger_cannot_hang_an_edge_off_someone_elses_document() {
        let mut state = StateTree::new();
        let victim = caller(0x11);
        let attacker = caller(0x99);
        let invoice = create_doc(&mut state, &victim, "INV-1", 1_000, 800);
        let junk = create_doc(&mut state, &attacker, "JUNK-1", 1, 0);
        let err = add_related(&mut state, &attacker, invoice, junk, 0x7a).unwrap_err();
        assert!(err.contains("issuer of both"), "{err}");
    }

    #[test]
    fn cannot_pledge_into_a_facility_you_are_not_party_to() {
        let mut state = StateTree::new();
        let attacker = caller(0x99);
        let lender = caller(0x33);
        let junk = create_doc(&mut state, &attacker, "JUNK-1", 1_000, 1_000);
        let facility = create_doc(&mut state, &lender, "FAC-1", 1_000, 0);
        let (_, pledge) = build_pledge_payload(&junk, &facility, 1_000, "USD", &[0xA1; 32]);
        let err = GraphProgram
            .execute(&mut state, &attacker, &[], &pledge[34..])
            .unwrap_err();
        assert!(err.contains("party to the financing document"), "{err}");
    }

    #[test]
    fn the_subject_cannot_settle_the_issuers_invoice() {
        let mut state = StateTree::new();
        let seller = caller(0x11);
        let buyer = caller(0x22);
        let invoice = create_doc_for(
            &mut state,
            &seller,
            buyer.0,
            "INV-1",
            1_000,
            800,
            1_700_000_000,
            1_700_086_400,
        )
        .unwrap();
        let payload = build_update_document_status_payload(&invoice, DOC_STATUS_SETTLED, &ZERO32);
        let err = GraphProgram
            .execute(&mut state, &buyer, &[], &payload[34..])
            .unwrap_err();
        assert!(err.contains("not allowed"), "{err}");
        assert_eq!(
            get_document(&state, &invoice).unwrap().status,
            DOC_STATUS_ISSUED
        );
    }

    #[test]
    fn a_closed_document_reports_no_financing_capacity() {
        let mut state = StateTree::new();
        let issuer = caller(0x11);
        let invoice = create_doc(&mut state, &issuer, "INV-1", 1_000, 800);
        assert_eq!(get_exposure(&state, &invoice).unwrap().financing_base, 800);
        let payload = build_update_document_status_payload(&invoice, DOC_STATUS_VOIDED, &ZERO32);
        GraphProgram
            .execute(&mut state, &issuer, &[], &payload[34..])
            .unwrap();
        // Voiding never rewrote the exposure record, so a lender reading it
        // saw room to lend against a dead document.
        assert_eq!(get_exposure(&state, &invoice).unwrap().financing_base, 0);
    }

    #[test]
    fn an_over_long_currency_packs_as_zeros_instead_of_panicking() {
        // The public `ace_buildGraph*` RPC methods pass the client's currency
        // straight through; slicing it into eight bytes used to panic. Zeros
        // are what the on-chain decoder rejects, so this fails closed.
        assert_eq!(pack_currency("TOOLONGCURRENCY"), [0u8; 8]);
        assert_eq!(pack_currency("not a currency"), [0u8; 8]);
        assert_eq!(&pack_currency("usd")[..3], b"USD");
        assert_eq!(unpack_currency(&pack_currency("TOOLONGCURRENCY")).is_err(), true);
        // The builders are infallible by signature; they must not panic.
        build_pledge_payload(&[1; 32], &[2; 32], 1, "TOOLONGCURRENCY", &ZERO32);
        build_create_edge_payload(
            &[1; 32],
            &[2; 32],
            &[3; 32],
            "acme",
            "related",
            1,
            &[4; 32],
            1,
            &[5; 32],
            0,
            "TOOLONGCURRENCY",
            &ZERO32,
            &ZERO32,
        );
    }

    #[test]
    fn the_lineage_walk_bounds_total_edges_loaded() {
        // `MAX_DAG_WALK` counts distinct documents, so the walk could still
        // drag far more edge records than that into one instruction: a parent
        // index holds up to `MAX_INDEX_ENTRIES` edges and every node on the
        // path contributes its own. Spread the load over two nodes so neither
        // alone reaches the budget.
        let mut state = StateTree::new();
        let issuer = caller(0x11);
        let hub = create_doc(&mut state, &issuer, "HUB", 1_000, 0);
        let leaf = create_doc(&mut state, &issuer, "LEAF", 1_000, 0);
        let tail = create_doc(&mut state, &issuer, "TAIL", 1_000, 0);
        let per_node = MAX_DAG_EDGE_VISITS / 2 + 1;
        let relation = relation_id(
            REL_GENERIC_RELATED.0,
            REL_GENERIC_RELATED.1,
            REL_GENERIC_RELATED.2,
        );
        let edge_schema = builtin_schema_by_name("ace", "edge", 1).unwrap();
        // Write the edges and their parent index entries straight to state:
        // the point is the walk's cost, not the instructions that built them.
        for (parent, child, tag) in [(hub, leaf, 0u8), (leaf, tail, 1u8)] {
            for i in 0..per_node {
                let mut salt = ZERO32;
                salt[0] = tag;
                salt[1..9].copy_from_slice(&(i as u64).to_le_bytes());
                let id = edge_id(&parent, &child, &relation, &salt);
                let edge = GraphEdge {
                    version: GRAPH_VERSION,
                    edge_id: id,
                    parent,
                    child,
                    relation_id: relation,
                    relation_namespace: REL_GENERIC_RELATED.0.to_string(),
                    relation_name: REL_GENERIC_RELATED.1.to_string(),
                    relation_version: REL_GENERIC_RELATED.2,
                    schema_id: edge_schema.schema_id,
                    schema_version: edge_schema.schema_version,
                    schema_hash: edge_schema.schema_hash,
                    amount: 0,
                    currency: "USD".to_string(),
                    status: EDGE_STATUS_ACTIVE,
                    creator: issuer.0,
                    payload_hash: ZERO32,
                    salt,
                    created_at: 0,
                };
                save_edge(&mut state, &edge).unwrap();
                append_index(&mut state, EDGE_PARENT_CNT, EDGE_PARENT_ITEM, &parent, id).unwrap();
            }
        }
        let upstream = create_doc(&mut state, &issuer, "UP", 1_000, 0);
        let err = add_related(&mut state, &issuer, upstream, hub, 0xfe).unwrap_err();
        assert!(err.contains("lineage walk"), "{err}");
    }

    /// The storage surcharge is charged before execution from the instruction
    /// bytes, but what lands in state is the serialized record: `serde_json`
    /// renders each `[u8; 32]` as a decimal array of up to 128 characters, so
    /// the stored form is far larger than the wire form and the gap is mostly
    /// fixed. Pin that the charge covers the record at both ends of the range.
    #[test]
    fn the_storage_surcharge_covers_what_a_graph_write_stores() {
        use crate::svm::programs::native_storage_surcharge_bytes_for_payload as charged;

        let mut state = StateTree::new();
        let issuer = caller(0x11);
        let schema = schema();

        let small = build_create_document_payload(
            &schema.schema_id,
            1,
            &schema.schema_hash,
            issuer.as_bytes(),
            &ZERO32,
            "invoice",
            "VAT-1",
            "INV-1",
            "USD",
            1,
            0,
            1_700_000_000,
            0,
            &ZERO32,
            "",
        );
        GraphProgram
            .execute(&mut state, &issuer, &[], &small.1[34..])
            .unwrap();
        let stored = serde_json::to_vec(&get_document(&state, &small.0).unwrap())
            .unwrap()
            .len() as u64;
        let small_gap = (stored as i64) - (charged(&small.1) as i64);

        let large = build_create_document_payload(
            &schema.schema_id,
            1,
            &schema.schema_hash,
            issuer.as_bytes(),
            &[0xff; 32],
            &"d".repeat(MAX_DOC_TYPE_LEN),
            &"l".repeat(MAX_LEGAL_ID_LEN),
            &"n".repeat(MAX_DOC_NUMBER_LEN),
            "USD",
            u128::MAX,
            u128::MAX,
            u64::MAX,
            0,
            &[0xff; 32],
            &"u".repeat(MAX_PAYLOAD_URI_LEN),
        );
        GraphProgram
            .execute(&mut state, &issuer, &[], &large.1[34..])
            .unwrap();
        let stored = serde_json::to_vec(&get_document(&state, &large.0).unwrap())
            .unwrap()
            .len() as u64;
        let large_gap = (stored as i64) - (charged(&large.1) as i64);

        let child = create_doc(&mut state, &issuer, "CHILD-1", 1, 0);
        let relation = relation_id(
            REL_GENERIC_RELATED.0,
            REL_GENERIC_RELATED.1,
            REL_GENERIC_RELATED.2,
        );
        let edge_schema = builtin_schema_by_name("ace", "edge", 1).unwrap();
        let edge = build_create_edge_payload(
            &large.0,
            &child,
            &relation,
            REL_GENERIC_RELATED.0,
            REL_GENERIC_RELATED.1,
            REL_GENERIC_RELATED.2,
            &edge_schema.schema_id,
            1,
            &edge_schema.schema_hash,
            0,
            "USD",
            &[0xff; 32],
            &[0xff; 32],
        );
        GraphProgram
            .execute(&mut state, &issuer, &[], &edge.1[34..])
            .unwrap();
        let stored = serde_json::to_vec(&get_edge(&state, &edge.0).unwrap())
            .unwrap()
            .len() as u64;
        let edge_gap = (stored as i64) - (charged(&edge.1) as i64);
        assert!(
            small_gap <= 0 && large_gap <= 0 && edge_gap <= 0,
            "undercharged by (small {small_gap}, large {large_gap}, edge {edge_gap}) bytes"
        );
    }
}
