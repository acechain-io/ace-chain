//! # ace-engine — Transaction Execution Engine for ACE Chain
//!
//! Replaces ace-runtime's simplified `execute_transactions` (which produces
//! synthetic `StateDelta` hashes) with real account state transitions.
//!
//! ## Module Structure
//!
//! - [`executor`]: Block-level and transaction-level execution
//! - [`transfer`]: Native balance transfer logic
//! - [`receipt`]: Execution receipt types
//! - [`error`]: Engine error types

pub mod admission;
pub mod error;
pub mod executor;
pub mod private_note;
pub mod receipt;
pub mod receive_policy;
pub mod transfer;
pub mod vc_issuer_registry;
pub mod vm;

pub use admission::{derive_devnet_signing_seed, devnet_signing_pubkey};
pub use error::EngineError;
pub use executor::{
    credential_verify_pubkey, execute_block, execute_private_note_block_with_verifier,
    execute_private_note_transaction_with_verifier, execute_transaction,
    execute_transaction_presigned, validate_approve_validator_sender, zk_identity_authorizes,
    ExecutionPolicy, HfiPayClaimZk, TransactionOp, OP_HFI_PAY_CLAIM, OP_PRIVATE_NOTE_CTRL,
    OP_VC_TRUSTED_ISSUER,
};
#[allow(deprecated)]
pub use private_note::DigestChainingPrivateNoteProofVerifier;
pub use private_note::{
    admit_private_asset, assert_pn_supply_consistent, ensure_private_note_controls_openable,
    execute_private_note_op, execute_private_note_op_preverified, is_private_asset_admitted,
    pending_vk_rotation, pn_escrow_balance, pn_shielded_supply, pn_supply_snapshot,
    private_note_controls, private_note_pool_readiness, schedule_vk_rotation,
    set_private_note_controls, validate_private_note_controls, validate_public_role_binding,
    PendingVkRotation, PrivateNoteControls, PrivateNotePoolReadiness, PrivateNoteProofRequest,
    PrivateNoteProofVerifier, PrivateNoteSupplySnapshot, RejectingPrivateNoteProofVerifier,
    StatementGatePrivateNoteProofVerifier,
};
#[cfg(feature = "stark")]
pub use private_note::{
    warmup_private_note_stark_verifier, ZkAcePrivateNoteProofVerifier,
    ZkAceStarkPrivateNoteProofVerifier,
};
pub use receipt::{ExecutionReceipt, StateChange};
pub use vc_issuer_registry::{
    allowed_attribute_gate, apply_issuer_application, approve_issuer_application,
    asset_requires_vc_gate, compute_vc_attestation_leaf, get_issuer_application,
    get_trusted_issuer, is_registered_issuer, is_trusted_issuer, is_vc_attestation_revoked,
    list_issuer_applications, list_trusted_issuers, register_trusted_issuer,
    register_vc_attestation, reject_issuer_application, revoke_trusted_issuer,
    revoke_vc_attestation, set_allowed_attribute_gate, set_asset_requires_vc_gate,
    set_trusted_issuer_set_root, trusted_issuer_at_index, trusted_issuer_index_len,
    trusted_issuer_set_root, vc_attestation_issuer, vc_attestation_registration_message,
    vc_attestation_valid_at, IssuerApplication, IssuerApplicationStatus, StorageView,
    TrustedIssuerRecord,
};
pub use vm::{ExecutionHook, VmEngine, VmExecutionError, VmId, VmLog, VmReceipt};
