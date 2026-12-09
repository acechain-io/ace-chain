//! VA-DAR: Vendor-Agnostic Deterministic Artifact Resolution.
//!
//! Per-node discovery registry mapping passphrase-derived `DiscoveryID`s to
//! sealed artifact locations. This is **not** consensus state.
//!
//! # Authority
//!
//! First write is accepted only via local `register` (the RPC node the user
//! actually talked to). Gossip [`apply_replication`](registry::VadarRegistry::apply_replication)
//! never creates a record on an empty node, and never re-binds a tombstoned
//! id. That is how v1 first-write-wins squatting is kept from locking out
//! the real owner on late-joining or post-tombstone peers.
//! Updates replicate only to nodes that already hold the same owner.
//!
//! Email+passphrase recovery is therefore convenience on nodes that already
//! saw the original register (or an operator JSON snapshot). The mnemonic is
//! the only backup that cannot be first-write-wins stolen. Putting VA-DAR in
//! consensus would be the other architecture; this crate does not do that.
//!
//! # Design principles
//!
//! - The chain never sees raw identifiers (email, phone, etc.) — only the
//!   keyed `DiscoveryID`, a 32-byte HMAC output derived from the user's
//!   passphrase and identifier.
//! - First-write atomically binds `owner_pubkey`; subsequent updates require
//!   a valid signature under that key.
//! - Version numbers are strictly monotonic per DiscoveryID.
//! - Sealed artifacts (SA2) can be stored inline or referenced by CID.

pub mod error;
pub mod registry;

pub use error::VadarError;
pub use registry::{
    artifact_commitment, authorization_message, verify_registry_auth, wasm_authorization_message,
    DiscoveryRecord, VadarRegistry, VadarReplicationOp,
};
