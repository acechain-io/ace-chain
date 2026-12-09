//! ZK-ACE prover: witness types, trace generation and proving.
//!
//! Every item here takes REV or a witness derived from it, so it lives in
//! ace-gf. `zk-ace` keeps the
//! AIR constraints, the verifiers, the public-input types and the public
//! hashing helpers. Proof bytes, public-input encodings and `id_com` values are
//! the ones zk-ace produced before the move. Every module is crate-private:
//! callers outside ace-gf receive only proofs and public outputs.

pub(crate) mod batch;
// Items that moved unchanged from zk-ace and have no caller in any build carry
// an item-level `#[allow(dead_code)]`: the trace self-checks and dummy-slot
// builders, `compute_auth`, `prove_private_note_bound`, the HFI claim prover
// (no wallet entry point yet) and the private-note circuit witness structs.
// Deleting them is the owner's call.
pub(crate) mod commitment;
pub(crate) mod engine;
pub(crate) mod hfipay_claim;
pub(crate) mod private_note;
// The private-note prover and trace have callers only in builds with
// `private-note-prove`; other builds compile them without a caller.
#[cfg_attr(not(feature = "private-note-prove"), allow(dead_code))]
pub(crate) mod private_note_prover;
#[cfg_attr(not(feature = "private-note-prove"), allow(dead_code))]
pub(crate) mod private_note_trace;
pub(crate) mod prover;
pub(crate) mod trace;
pub(crate) mod types;

#[cfg(test)]
mod pre_move_vectors;
#[cfg(test)]
mod provable_tests;
