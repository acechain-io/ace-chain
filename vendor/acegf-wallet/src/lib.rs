// src/lib.rs
// REV-handling items are crate-private (`zk_prover`, `private_note_secret`); a
// public signature that names one of their types is a compile error.
#![deny(private_interfaces)]
pub mod acegf;
pub mod acegf_core;
pub mod acegf_structs;
pub mod chain_sign;
pub mod hfi_pay;
pub mod private_note;
pub mod private_note_payment_address;
pub mod private_note_wallet;
mod private_note_secret;
pub mod pqclean_ffi;
pub mod session;
pub mod signer;
pub mod utils;
pub mod vadar;

/// Canonical mnemonic + passphrase test wallet and golden outputs.
#[cfg(test)]
pub mod test_vectors;

#[cfg(feature = "zk")]
pub mod zk;

#[cfg(feature = "zk")]
mod zk_prover;

#[cfg(feature = "private-note-prove")]
pub mod private_note_prover;

#[cfg(all(feature = "native-prove", not(target_arch = "wasm32")))]
pub mod native_prove;


/// Prefix of every generic message signature, in the WASM and FFI bindings alike:
/// the generic signing functions sign `GENERIC_MESSAGE_PREFIX ‖ message`, so
/// no generic signature is a valid transaction credential (an 89-byte preimage that starts
/// with its algorithm tag) or encrypted-lane envelope credential (a preimage that starts with
/// `tag("ace/te/v1/sig-envelope")`). The same bytes are
/// `ace_runtime::crypto::GENERIC_MESSAGE_PREFIX`, which the verifiers use.
pub const GENERIC_MESSAGE_PREFIX: &[u8] = b"ace/msg/v1\0";

/// The bytes a generic signature over `message` covers.
pub fn generic_message(message: &[u8]) -> Vec<u8> {
    [GENERIC_MESSAGE_PREFIX, message].concat()
}

#[cfg(not(target_arch = "wasm32"))]
pub mod ffi;

// Lite wallet JS surface. Compiled out of the prove package so ace-gf-prove
// cannot call view_wallet / generate / signing helpers from JS.
#[cfg(all(target_arch = "wasm32", not(feature = "private-note-prove")))]
pub mod wasm;

#[cfg(all(target_arch = "wasm32", feature = "zk", not(feature = "private-note-prove")))]
pub mod wasm_zk;

#[cfg(all(target_arch = "wasm32", feature = "private-note-prove"))]
pub mod wasm_prove;

pub use acegf::{HybridEncryptedPayload, HybridEncryptedV2Payload, ACEGF};
pub use private_note::{
    apply_policy_fields_to_job, decrypt_enterprise_note_envelope, encrypt_enterprise_note,
    private_asset_transfer_draft, public_asset_transfer_draft,
    CompletedEnterprisePrivateNoteProofJob, EncryptedEnterpriseNote, EnterpriseNoteEnvelope,
    EnterpriseNoteRecipient, EnterpriseNoteRecipientRole, EnterprisePrivateNote,
    EnterprisePrivateNoteOutputOpening, EnterprisePrivateNoteProof, EnterprisePrivateNoteProofJob,
    EnterprisePrivateNoteProofSystem, EnterprisePrivateNoteSpendKind,
    DualModeAssetMode, PrivateAssetTransferDraft, PublicAssetTransferDraft, ANONYMOUS_SPENDER,
    ENTERPRISE_NOTE_VERSION, PRIVATE_NOTE_MAX_INPUTS, PRIVATE_NOTE_MAX_OUTPUTS,
    PRIVATE_NOTE_MERKLE_DEPTH,
};
pub use session::{EncryptedPayload, GeneratedWallet, Session, WalletPublicView};
pub use vadar::VADAR;
