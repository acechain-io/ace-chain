//! Core data structures matching the paper's definitions.
//!
//! - [`attestation`]: Attestation, Domain
//! - [`transaction`]: Transaction, payload types
//! - [`block`]: BlockHeader, Block, block builder
//! - [`finality`]: FinalityCertificate, FinalityState

pub mod attestation;
pub mod block;
pub mod capability;
pub mod finality;
pub mod private_note;
pub mod private_note_wire;
pub mod transaction;

pub use attestation::{Attestation, Domain};
pub use block::{
    decode_equivocation_evidence_payload, encode_equivocation_evidence_payload,
    encrypted_lane_bytes, encrypted_root, equivocation_evidence_tx_idcom,
    is_equivocation_evidence_payload, Block, BlockHeader, DecryptionResponse, EncryptedEnvelope,
    EncryptedLaneResolution, EnvelopeVerdict, EquivocationProof, EquivocationVoteType,
    MevAceSignature, RoundTimeoutCertificate, RoundTimeoutVote, MEV_ACE_MAX_SIGNATURE_BYTES,
    OP_EQUIVOCATION_EVIDENCE,
};
pub use capability::{
    CommitteeApproval, CommitteeApprovalMessage, CommitteeCertificate, CommitteeDomain,
    ValidatorCapabilities,
};
pub use finality::{FinalityCertificate, FinalityProofMode, FinalityState};
pub use private_note::{
    compute_note_commitment, compute_nullifier, EncryptedNote, NoteCommitment, Nullifier,
    PrivateAssetId, PrivateInput, PrivateNoteOp, PrivateNoteProof, PrivateNoteProofSystem,
    PrivateOutput, PrivateTransfer, Shield, SpendKind, Unshield, PRIVATE_NOTE_MAX_INPUTS,
    PRIVATE_NOTE_MAX_OUTPUTS, PRIVATE_NOTE_MERKLE_DEPTH, PRIVATE_NOTE_VERSION,
};
pub use private_note_wire::{
    pack_private_note_op, private_note_proof_from_bound, private_transfer_from_bound,
    private_unshield_from_bound, BoundPrivateNoteSpend, EncryptedOutputDraft,
};
pub use transaction::{
    RawChainKind, RawChainPayload, RegisterKemKey, Transaction, OP_REGISTER_KEM_KEY,
};
