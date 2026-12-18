//! Enterprise private note encryption helpers.
//!
//! This module is wallet-side only: it prepares the plaintext note that a ZK
//! private asset circuit commits to, then seals the recoverable business record
//! to recipients, sender recovery keys, auditors, or regulated viewers through
//! the existing ACE-GF hybrid X25519 + ML-KEM-768 envelope.

use crate::acegf::{HybridEncryptedV2Payload, ACEGF};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::error::Error;

pub const ENTERPRISE_NOTE_VERSION: u8 = 1;
pub const PRIVATE_NOTE_MAX_INPUTS: usize = 2;
pub const PRIVATE_NOTE_MAX_OUTPUTS: usize = 2;
pub const PRIVATE_NOTE_MERKLE_DEPTH: u8 = 32;

/// Reserved `attestation.idcom` for self-authorizing Transfer / Unshield.
///
/// Matches `ace_engine::executor::ANONYMOUS_SPENDER`. Spends must carry this
/// exact value so a wallet cannot silently deanonymize a user by filling in a
/// real account id. Shield still uses the depositor's real idcom.
pub const ANONYMOUS_SPENDER: [u8; 32] = [0u8; 32];

const NOTE_COMMITMENT_DOMAIN: &[u8] = b"ACE-PRIVATE-NOTE-COMMITMENT-V1";
const RECIPIENT_HINT_DOMAIN: &[u8] = b"ACE-PRIVATE-NOTE-RECIPIENT-HINT-V1";
const PROOF_JOB_DOMAIN: &[u8] = b"ACE-PRIVATE-NOTE-PROOF-JOB-V1";

/// Role of a party that can decrypt an enterprise private note.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum EnterpriseNoteRecipientRole {
    Payee,
    SenderRecovery,
    Auditor,
    Regulator,
    ErpSystem,
}

/// Public encryption material for a note viewer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnterpriseNoteRecipient {
    pub label: String,
    pub role: EnterpriseNoteRecipientRole,
    pub x25519_b64: String,
    pub xkem_b64: String,
}

/// Spend-relevant private note plus enterprise metadata.
///
/// The first five fields are the canonical commitment opening. Business
/// metadata is encrypted to viewers but does not enter the note commitment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnterprisePrivateNote {
    pub v: u8,
    pub asset_id: [u8; 32],
    pub amount: u64,
    pub owner_commitment: [u8; 32],
    pub rho: [u8; 32],
    pub rseed: [u8; 32],
    pub sender_commitment: Option<[u8; 32]>,
    pub invoice_id: Option<String>,
    pub purchase_order_id: Option<String>,
    pub memo: Option<String>,
    pub audit_tags: Vec<String>,
    pub created_at_ms: u64,
}

/// One encrypted copy of a note for one authorized viewer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnterpriseNoteEnvelope {
    pub label: String,
    pub role: EnterpriseNoteRecipientRole,
    pub recipient_hint: [u8; 32],
    pub payload: HybridEncryptedV2Payload,
}

/// Multi-recipient encrypted note package to store on-chain or in durable blob
/// storage next to the note commitment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedEnterpriseNote {
    pub v: u8,
    pub note_commitment: [u8; 32],
    pub envelopes: Vec<EnterpriseNoteEnvelope>,
}

#[cfg(feature = "zk")]
impl EncryptedEnterpriseNote {
    /// Wire encoding used by both the proof job and consensus payload packing.
    pub fn to_wire_output(&self) -> Result<ace_runtime::types::private_note::PrivateOutput, serde_json::Error> {
        use ace_runtime::types::private_note::{EncryptedNote, NoteCommitment, PrivateOutput};
        let encrypted_notes = self.envelopes.iter().map(|envelope| {
            Ok(EncryptedNote {
                recipient_hint: envelope.recipient_hint,
                envelope_version: self.v,
                envelope: serde_json::to_vec(&envelope.payload)?,
            })
        }).collect::<Result<Vec<_>, serde_json::Error>>()?;
        Ok(PrivateOutput { commitment: NoteCommitment(self.note_commitment), encrypted_notes })
    }
}

/// Proof system selected by the external private-note prover.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EnterprisePrivateNoteProofSystem {
    Groth16 = 1,
    Stark = 2,
    Aggregated = 3,
}

/// Opaque proof envelope attached after asynchronous proving completes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnterprisePrivateNoteProof {
    pub system: EnterprisePrivateNoteProofSystem,
    pub circuit_id: [u8; 32],
    pub batch_id: Option<[u8; 32]>,
    pub proof: Vec<u8>,
}

/// Spend kind for an enterprise private-note proof job.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EnterprisePrivateNoteSpendKind {
    Transfer = 1,
    Unshield = 2,
}

/// Public-input job sent to a local wallet prover or enterprise proof service.
///
/// The job contains only consensus-visible values. Plaintext amount openings
/// remain in the wallet/prover boundary and are never placed in the chain
/// payload. Raw VC/PII must never appear here — only policy commitments.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnterprisePrivateNoteProofJob {
    pub v: u8,
    pub job_id: [u8; 32],
    /// v9 only. Derived from the final consensus envelopes before a job is handed to a prover.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_delivery: Option<[u8; 32]>,
    #[serde(default)]
    pub transparent_destination: [u8; 32],
    pub kind: EnterprisePrivateNoteSpendKind,
    pub asset_id: [u8; 32],
    pub note_root: [u8; 32],
    pub input_nullifiers: Vec<[u8; 32]>,
    pub output_commitments: Vec<[u8; 32]>,
    pub public_amount: u64,
    pub fee: u64,
    pub circuit_id: [u8; 32],
    pub created_at_ms: u64,
    /// Optional VC policy binding (all-zero = unbound). Never raw claims.
    pub policy_pseudonym: [u8; 32],
    pub attribute_gate: [u8; 32],
    pub policy_epoch: u64,
    pub operation_class: u32,
    pub trusted_issuer_root: [u8; 32],
}

/// A completed asynchronous proof job.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompletedEnterprisePrivateNoteProofJob {
    pub job: EnterprisePrivateNoteProofJob,
    pub proof: EnterprisePrivateNoteProof,
}

/// User-facing transfer mode for SDK integrations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DualModeAssetMode {
    Public = 1,
    Private = 2,
}

/// Public-mode transfer draft. The amount is intentionally public.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicAssetTransferDraft {
    pub mode: DualModeAssetMode,
    pub from_idcom: [u8; 32],
    pub to_idcom: [u8; 32],
    pub asset_id: [u8; 32],
    pub amount: u64,
    pub nonce: u64,
}

/// Private-mode transfer draft. Amount openings stay outside this public draft;
/// the proof job binds the public nullifiers, commitments, root, fee and circuit.
///
/// Transfer / Unshield transactions built from this draft must set
/// `attestation.idcom = ANONYMOUS_SPENDER` — the note proof is the credential.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrivateAssetTransferDraft {
    pub mode: DualModeAssetMode,
    /// Always [`ANONYMOUS_SPENDER`] for Transfer/Unshield spenders.
    pub spender_idcom: [u8; 32],
    pub proof_job: EnterprisePrivateNoteProofJob,
    pub encrypted_outputs: Vec<EncryptedEnterpriseNote>,
}

impl EnterprisePrivateNote {
    pub fn new(
        asset_id: [u8; 32],
        amount: u64,
        owner_commitment: [u8; 32],
        created_at_ms: u64,
    ) -> Result<Self, Box<dyn Error>> {
        if amount == 0 {
            return Err("enterprise private note amount must be non-zero".into());
        }

        // The same encoding rule as every other note output.
        let rho = zk_ace::stwo::types::random_canonical_bytes32();
        let rseed = zk_ace::stwo::types::random_canonical_bytes32();

        Ok(Self {
            v: ENTERPRISE_NOTE_VERSION,
            asset_id,
            amount,
            owner_commitment,
            rho,
            rseed,
            sender_commitment: None,
            invoice_id: None,
            purchase_order_id: None,
            memo: None,
            audit_tags: Vec::new(),
            created_at_ms,
        })
    }

    /// SHA-256 envelope binding hash (wallet-local). Not the consensus note
    /// commitment — use [`Self::consensus_commitment`] for spendable notes.
    pub fn envelope_hash(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(NOTE_COMMITMENT_DOMAIN);
        hasher.update([ENTERPRISE_NOTE_VERSION]);
        hasher.update(self.asset_id);
        hasher.update(self.amount.to_le_bytes());
        hasher.update(self.owner_commitment);
        hasher.update(self.rho);
        hasher.update(self.rseed);
        let digest = hasher.finalize();
        let mut out = [0u8; 32];
        out.copy_from_slice(&digest);
        out
    }

    /// Consensus Poseidon2 note commitment (`ace-private-note` domain tag 1).
    ///
    /// Requires the `zk` feature so the wallet shares the chain's hash.
    #[cfg(feature = "zk")]
    pub fn consensus_commitment(&self) -> [u8; 32] {
        use zk_ace::stwo::native::hash::{poseidon2_hash, private_note_tag};
        use zk_ace::stwo::types::{bytes_to_elements, elements_to_bytes, u64_to_domain_elements};

        let mut input = Vec::with_capacity(9 * 4 + 3);
        input.extend_from_slice(&bytes_to_elements(&self.asset_id));
        input.extend_from_slice(&bytes_to_elements(&self.owner_commitment));
        input.extend_from_slice(&bytes_to_elements(&self.rho));
        input.extend_from_slice(&bytes_to_elements(&self.rseed));
        input.extend_from_slice(&u64_to_domain_elements(self.amount));
        // Domain::NoteCommitment = 1, carried as the sponge's relation tag.
        elements_to_bytes(&poseidon2_hash(private_note_tag(1), &input))
    }

    /// Commitment used when sealing enterprise notes for a consensus spend.
    ///
    /// With `zk`, this is the Poseidon2 consensus commitment. Without it, the
    /// SHA envelope hash is returned for local demos only and is not
    /// consensus-spendable.
    pub fn commitment(&self) -> [u8; 32] {
        #[cfg(feature = "zk")]
        {
            self.consensus_commitment()
        }
        #[cfg(not(feature = "zk"))]
        {
            self.envelope_hash()
        }
    }
}

impl EnterprisePrivateNoteProofJob {
    fn check_delivery_binding(&self) -> Result<(), Box<dyn Error>> {
        if ace_private_note::circuit_binds_output_delivery(&self.circuit_id) != self.output_delivery.is_some() {
            return Err("private note proof job requires delivery data matching its circuit".into());
        }
        Ok(())
    }

    /// Bind exactly the output bytes destined for the chain. Also fixes the public
    /// recipient of an unshield; the two authorizations share the same transcript.
    #[cfg(feature = "zk")]
    pub fn bind_wire_outputs(
        &mut self,
        outputs: &[ace_runtime::types::private_note::PrivateOutput],
        destination: [u8; 32],
    ) -> Result<(), Box<dyn Error>> {
        if !ace_private_note::circuit_binds_output_delivery(&self.circuit_id)
            || outputs.len() != PRIVATE_NOTE_MAX_OUTPUTS
            || !outputs.iter().map(|o| o.commitment.0).eq(self.output_commitments.iter().copied())
            || outputs.iter().any(|o| o.encrypted_notes.is_empty())
        {
            return Err("output envelopes do not match the v9 proof job".into());
        }
        if (self.kind == EnterprisePrivateNoteSpendKind::Transfer) != (destination == [0; 32]) {
            return Err("invalid transparent destination for private-note spend kind".into());
        }
        self.transparent_destination = destination;
        self.output_delivery = Some(ace_runtime::types::private_note::output_delivery_digest(outputs));
        self.refresh_job_id();
        Ok(())
    }

    fn refresh_job_id(&mut self) {
        let original = proof_job_id(
            self.kind, &self.asset_id, &self.note_root, &self.input_nullifiers,
            &self.output_commitments, self.public_amount, self.fee, &self.circuit_id,
            &self.policy_pseudonym, &self.attribute_gate, self.policy_epoch,
            self.operation_class, &self.trusted_issuer_root,
        );
        self.job_id = match self.output_delivery {
            None => original,
            Some(delivery) => Sha256::new().chain_update(b"ACE-ENTERPRISE-PROOF-JOB-V9")
                .chain_update(original).chain_update(self.transparent_destination)
                .chain_update(delivery).finalize().into(),
        };
    }

    pub fn transfer(
        asset_id: [u8; 32],
        note_root: [u8; 32],
        input_nullifiers: Vec<[u8; 32]>,
        output_commitments: Vec<[u8; 32]>,
        fee: u64,
        circuit_id: [u8; 32],
        created_at_ms: u64,
    ) -> Result<Self, Box<dyn Error>> {
        Self::new(
            EnterprisePrivateNoteSpendKind::Transfer,
            asset_id,
            note_root,
            input_nullifiers,
            output_commitments,
            0,
            fee,
            circuit_id,
            created_at_ms,
        )
    }

    pub fn unshield(
        asset_id: [u8; 32],
        note_root: [u8; 32],
        input_nullifier: [u8; 32],
        public_amount: u64,
        fee: u64,
        circuit_id: [u8; 32],
        created_at_ms: u64,
    ) -> Result<Self, Box<dyn Error>> {
        if public_amount == 0 {
            return Err("enterprise private-note unshield amount must be non-zero".into());
        }
        Self::new(
            EnterprisePrivateNoteSpendKind::Unshield,
            asset_id,
            note_root,
            vec![input_nullifier],
            Vec::new(),
            public_amount,
            fee,
            circuit_id,
            created_at_ms,
        )
    }

    pub fn complete(
        self,
        system: EnterprisePrivateNoteProofSystem,
        batch_id: Option<[u8; 32]>,
        proof: Vec<u8>,
    ) -> Result<CompletedEnterprisePrivateNoteProofJob, Box<dyn Error>> {
        self.check_delivery_binding()?;
        if proof.is_empty() {
            return Err("enterprise private-note proof must be non-empty".into());
        }
        let proof = EnterprisePrivateNoteProof {
            system,
            circuit_id: self.circuit_id,
            batch_id,
            proof,
        };
        Ok(CompletedEnterprisePrivateNoteProofJob { job: self, proof })
    }

    fn new(
        kind: EnterprisePrivateNoteSpendKind,
        asset_id: [u8; 32],
        note_root: [u8; 32],
        input_nullifiers: Vec<[u8; 32]>,
        output_commitments: Vec<[u8; 32]>,
        public_amount: u64,
        fee: u64,
        circuit_id: [u8; 32],
        created_at_ms: u64,
    ) -> Result<Self, Box<dyn Error>> {
        Self::new_with_policy(
            kind,
            asset_id,
            note_root,
            input_nullifiers,
            output_commitments,
            public_amount,
            fee,
            circuit_id,
            created_at_ms,
            [0u8; 32],
            [0u8; 32],
            0,
            0,
            [0u8; 32],
        )
    }

    /// Build a proof job with optional VC policy public fields.
    ///
    /// Policy fields must be commitments / roots only — never raw VC claims.
    pub fn new_with_policy(
        kind: EnterprisePrivateNoteSpendKind,
        asset_id: [u8; 32],
        note_root: [u8; 32],
        input_nullifiers: Vec<[u8; 32]>,
        output_commitments: Vec<[u8; 32]>,
        public_amount: u64,
        fee: u64,
        circuit_id: [u8; 32],
        created_at_ms: u64,
        policy_pseudonym: [u8; 32],
        attribute_gate: [u8; 32],
        policy_epoch: u64,
        operation_class: u32,
        trusted_issuer_root: [u8; 32],
    ) -> Result<Self, Box<dyn Error>> {
        if circuit_id == [0u8; 32] {
            return Err("enterprise private-note circuit_id must be non-zero".into());
        }
        if input_nullifiers.is_empty() || input_nullifiers.len() > PRIVATE_NOTE_MAX_INPUTS {
            return Err(format!(
                "enterprise private-note proof job supports 1..={} inputs",
                PRIVATE_NOTE_MAX_INPUTS
            )
            .into());
        }
        if output_commitments.len() > PRIVATE_NOTE_MAX_OUTPUTS {
            return Err(format!(
                "enterprise private-note proof job supports at most {} outputs",
                PRIVATE_NOTE_MAX_OUTPUTS
            )
            .into());
        }
        if matches!(kind, EnterprisePrivateNoteSpendKind::Transfer) && output_commitments.is_empty()
        {
            return Err("enterprise private-note transfer requires at least one output".into());
        }

        let job_id = proof_job_id(
            kind,
            &asset_id,
            &note_root,
            &input_nullifiers,
            &output_commitments,
            public_amount,
            fee,
            &circuit_id,
            &policy_pseudonym,
            &attribute_gate,
            policy_epoch,
            operation_class,
            &trusted_issuer_root,
        );

        Ok(Self {
            v: ENTERPRISE_NOTE_VERSION,
            job_id,
            output_delivery: None,
            transparent_destination: [0; 32],
            kind,
            asset_id,
            note_root,
            input_nullifiers,
            output_commitments,
            public_amount,
            fee,
            circuit_id,
            created_at_ms,
            policy_pseudonym,
            attribute_gate,
            policy_epoch,
            operation_class,
            trusted_issuer_root,
        })
    }
}

pub fn public_asset_transfer_draft(
    from_idcom: [u8; 32],
    to_idcom: [u8; 32],
    asset_id: [u8; 32],
    amount: u64,
    nonce: u64,
) -> Result<PublicAssetTransferDraft, Box<dyn Error>> {
    if amount == 0 {
        return Err("public asset transfer amount must be non-zero".into());
    }
    Ok(PublicAssetTransferDraft {
        mode: DualModeAssetMode::Public,
        from_idcom,
        to_idcom,
        asset_id,
        amount,
        nonce,
    })
}

pub fn private_asset_transfer_draft(
    asset_id: [u8; 32],
    note_root: [u8; 32],
    input_nullifiers: Vec<[u8; 32]>,
    encrypted_outputs: Vec<EncryptedEnterpriseNote>,
    fee: u64,
    circuit_id: [u8; 32],
    created_at_ms: u64,
) -> Result<PrivateAssetTransferDraft, Box<dyn Error>> {
    if encrypted_outputs.is_empty() {
        return Err("private asset transfer requires at least one encrypted output".into());
    }
    if encrypted_outputs.len() > PRIVATE_NOTE_MAX_OUTPUTS {
        return Err(format!(
            "private asset transfer supports at most {} encrypted outputs",
            PRIVATE_NOTE_MAX_OUTPUTS
        )
        .into());
    }
    let output_commitments = encrypted_outputs
        .iter()
        .map(|output| output.note_commitment)
        .collect();
    let proof_job = EnterprisePrivateNoteProofJob::transfer(
        asset_id,
        note_root,
        input_nullifiers,
        output_commitments,
        fee,
        circuit_id,
        created_at_ms,
    )?;
    #[cfg(feature = "zk")]
    let proof_job = if ace_private_note::circuit_binds_output_delivery(&circuit_id) {
        let outputs = encrypted_outputs.iter().map(EncryptedEnterpriseNote::to_wire_output)
            .collect::<Result<Vec<_>, _>>()?;
        let mut job = proof_job;
        job.bind_wire_outputs(&outputs, [0; 32])?;
        job
    } else {
        proof_job
    };
    proof_job.check_delivery_binding()?;
    Ok(PrivateAssetTransferDraft {
        mode: DualModeAssetMode::Private,
        spender_idcom: ANONYMOUS_SPENDER,
        proof_job,
        encrypted_outputs,
    })
}

/// Encrypt the same enterprise note for every authorized viewer.
pub fn encrypt_enterprise_note(
    sender_mnemonic: &str,
    sender_passphrase: &str,
    note: &EnterprisePrivateNote,
    recipients: &[EnterpriseNoteRecipient],
) -> Result<EncryptedEnterpriseNote, Box<dyn Error>> {
    if note.v != ENTERPRISE_NOTE_VERSION {
        return Err(format!("unsupported enterprise note version {}", note.v).into());
    }
    if recipients.is_empty() {
        return Err("at least one enterprise note recipient is required".into());
    }

    let plaintext = serde_json::to_vec(note)?;
    let note_commitment = note.commitment();
    let mut envelopes = Vec::with_capacity(recipients.len());

    for recipient in recipients {
        let payload = ACEGF::encrypt_for_recipient_pq_v2(
            sender_mnemonic,
            sender_passphrase,
            &recipient.x25519_b64,
            &recipient.xkem_b64,
            None,
            &plaintext,
        )?;
        envelopes.push(EnterpriseNoteEnvelope {
            label: recipient.label.clone(),
            role: recipient.role.clone(),
            recipient_hint: recipient_hint(&note_commitment, recipient),
            payload,
        });
    }

    Ok(EncryptedEnterpriseNote {
        v: ENTERPRISE_NOTE_VERSION,
        note_commitment,
        envelopes,
    })
}

/// Decrypt one authorized envelope and recover the enterprise note plaintext.
pub fn decrypt_enterprise_note_envelope(
    mnemonic: &str,
    passphrase: &str,
    envelope: &EnterpriseNoteEnvelope,
    secondary_passphrase: Option<&str>,
) -> Result<EnterprisePrivateNote, Box<dyn Error>> {
    let plaintext = ACEGF::decrypt_for_recipient_pq_v2(
        mnemonic,
        passphrase,
        &envelope.payload,
        secondary_passphrase,
    )?;
    let note: EnterprisePrivateNote = serde_json::from_slice(&plaintext)?;
    if note.v != ENTERPRISE_NOTE_VERSION {
        return Err(format!("unsupported enterprise note version {}", note.v).into());
    }
    Ok(note)
}

fn recipient_hint(note_commitment: &[u8; 32], recipient: &EnterpriseNoteRecipient) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(RECIPIENT_HINT_DOMAIN);
    hasher.update([ENTERPRISE_NOTE_VERSION]);
    hasher.update(note_commitment);
    hasher.update(recipient.label.as_bytes());
    hasher.update([role_tag(&recipient.role)]);
    hasher.update(recipient.x25519_b64.as_bytes());
    hasher.update(recipient.xkem_b64.as_bytes());
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

fn role_tag(role: &EnterpriseNoteRecipientRole) -> u8 {
    match role {
        EnterpriseNoteRecipientRole::Payee => 1,
        EnterpriseNoteRecipientRole::SenderRecovery => 2,
        EnterpriseNoteRecipientRole::Auditor => 3,
        EnterpriseNoteRecipientRole::Regulator => 4,
        EnterpriseNoteRecipientRole::ErpSystem => 5,
    }
}

fn proof_job_id(
    kind: EnterprisePrivateNoteSpendKind,
    asset_id: &[u8; 32],
    note_root: &[u8; 32],
    input_nullifiers: &[[u8; 32]],
    output_commitments: &[[u8; 32]],
    public_amount: u64,
    fee: u64,
    circuit_id: &[u8; 32],
    policy_pseudonym: &[u8; 32],
    attribute_gate: &[u8; 32],
    policy_epoch: u64,
    operation_class: u32,
    trusted_issuer_root: &[u8; 32],
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(PROOF_JOB_DOMAIN);
    hasher.update([ENTERPRISE_NOTE_VERSION]);
    hasher.update([kind as u8]);
    hasher.update(asset_id);
    hasher.update(note_root);
    hasher.update([input_nullifiers.len() as u8]);
    for nullifier in input_nullifiers {
        hasher.update(nullifier);
    }
    hasher.update([output_commitments.len() as u8]);
    for commitment in output_commitments {
        hasher.update(commitment);
    }
    hasher.update(public_amount.to_le_bytes());
    hasher.update(fee.to_le_bytes());
    hasher.update(circuit_id);
    hasher.update(policy_pseudonym);
    hasher.update(attribute_gate);
    hasher.update(policy_epoch.to_le_bytes());
    hasher.update(operation_class.to_le_bytes());
    hasher.update(trusted_issuer_root);
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Wallet openings needed to build a Circle STARK private-note spend proof.
#[derive(Clone)]
pub(crate) struct EnterprisePrivateNoteSpendOpening {
    pub rev: [u8; 32],
    pub period: u64,
    pub diversifier: [u8; 32],
    pub asset: [u8; 32],
    pub amount: u64,
    pub rho: [u8; 32],
    pub rseed: [u8; 32],
    pub position: u64,
    pub siblings: [[u8; 32]; PRIVATE_NOTE_MERKLE_DEPTH as usize],
    pub directions: [bool; PRIVATE_NOTE_MERKLE_DEPTH as usize],
}

/// Output note opening for the prover (owner commitment is already public-facing).
#[derive(Debug, Clone)]
pub struct EnterprisePrivateNoteOutputOpening {
    pub asset: [u8; 32],
    pub amount: u64,
    pub owner_commitment: [u8; 32],
    pub rho: [u8; 32],
    pub rseed: [u8; 32],
}

/// Prove a private-note spend for an enterprise proof job using zk-ace.
///
/// Requires the `private-note-prove` feature (implies `zk`). Policy fields on
/// the job are bound into the circuit public inputs; raw VC/PII must never be
/// passed here.
///
/// The job must already include both input and output slots, including fresh
/// dummy openings created inside the wallet. This proof-only API cannot invent
/// padding after the job is fixed: the caller would not know its public markers.
#[cfg(feature = "private-note-prove")]
pub(crate) fn prove_enterprise_private_note(
    job: &EnterprisePrivateNoteProofJob,
    inputs: &[EnterprisePrivateNoteSpendOpening],
    outputs: &[EnterprisePrivateNoteOutputOpening],
) -> Result<EnterprisePrivateNoteProof, Box<dyn Error>> {
    use stwo::core::fields::m31::M31;
    use crate::zk_prover::private_note_prover::prove_private_note;
    use crate::zk_prover::private_note_trace::{
        input_sequence, output_sequence, CreatedNote, SpendWitness, SpentNote,
    };
    use zk_ace::stwo::air::private_note_schedule::PermRole;
    use zk_ace::stwo::air::private_note_trace::{as_bytes32, digest_of};
    use zk_ace::stwo::private_note::PrivateNotePublicInputs;
    use zk_ace::stwo::types::{bytes_to_elements, bytes_to_hash_elements, u64_to_domain_elements};

    if inputs.len() != PRIVATE_NOTE_MAX_INPUTS {
        return Err(format!(
            "enterprise private-note job requires {PRIVATE_NOTE_MAX_INPUTS} input openings; pad inside the wallet before creating the job"
        )
        .into());
    }
    if outputs.len() != PRIVATE_NOTE_MAX_OUTPUTS {
        return Err(format!(
            "enterprise private-note job requires {PRIVATE_NOTE_MAX_OUTPUTS} output openings; pad inside the wallet before creating the job"
        )
        .into());
    }
    if inputs.len() != job.input_nullifiers.len() {
        return Err("input openings must match job nullifier arity".into());
    }
    if outputs.len() != job.output_commitments.len() {
        return Err("output openings must match job commitment arity".into());
    }

    let asset = bytes_to_elements(&job.asset_id);
    let spent: Vec<SpentNote> = inputs
        .iter()
        .map(|n| SpentNote {
            rev: bytes_to_elements(&n.rev),
            period: u64_to_domain_elements(n.period),
            diversifier: bytes_to_elements(&n.diversifier),
            asset: bytes_to_elements(&n.asset),
            amount: u64_to_domain_elements(n.amount),
            rho: bytes_to_elements(&n.rho),
            rseed: bytes_to_elements(&n.rseed),
            position: u64_to_domain_elements(n.position),
            siblings: std::array::from_fn(|d| bytes_to_hash_elements(&n.siblings[d])),
            directions: n.directions,
        })
        .collect();
    let created: Vec<CreatedNote> = outputs
        .iter()
        .map(|n| CreatedNote {
            asset: bytes_to_elements(&n.asset),
            amount: u64_to_domain_elements(n.amount),
            owner_commitment: bytes_to_hash_elements(&n.owner_commitment),
            rho: bytes_to_elements(&n.rho),
            rseed: bytes_to_elements(&n.rseed),
        })
        .collect();

    let witness = SpendWitness {
        asset,
        inputs: spent,
        outputs: created,
        fee: job.fee,
        public_amount: job.public_amount,
        kind: 1,
        note_root: bytes_to_elements(&job.note_root),
        policy_pseudonym: bytes_to_elements(&job.policy_pseudonym),
        attribute_gate: bytes_to_elements(&job.attribute_gate),
        policy_epoch: u64_to_domain_elements(job.policy_epoch),
        operation_class: M31(job.operation_class),
        trusted_issuer_root: bytes_to_elements(&job.trusted_issuer_root),
    };
    {
        use crate::zk_prover::private_note_trace::merkle_root_digest;
        use zk_ace::stwo::air::private_note_trace::as_bytes32;
        let expected = bytes_to_elements(&job.note_root);
        for (slot, note) in witness.inputs.iter().enumerate() {
            // Sapling-style: only real (amount-nonzero) slots must climb to the
            // live chain note_root. Dummy padded slots keep arbitrary siblings.
            if note.amount.iter().all(|e| e.0 == 0) {
                continue;
            }
            if as_bytes32(&merkle_root_digest(
                note,
                crate::zk_prover::private_note_trace::instrument_slot(witness.kind, true, slot),
            )) != expected
            {
                return Err(format!(
                    "real input {slot} Merkle path does not climb to job.note_root"
                )
                .into());
            }
        }
    }

    let bound = witness.policy_bound();
    let nullifiers = std::array::from_fn(|slot| {
        let seq = input_sequence(
            &witness.inputs[slot],
            bound,
            &witness.policy_epoch,
            crate::zk_prover::private_note_trace::instrument_slot(witness.kind, true, slot),
        );
        let null_perms: Vec<_> = seq
            .iter()
            .filter(|p| matches!(p.role, PermRole::Nullifier))
            .cloned()
            .collect();
        as_bytes32(&digest_of(&null_perms))
    });
    let output_commitments = std::array::from_fn(|slot| {
        as_bytes32(&digest_of(&output_sequence(
            &witness.outputs[slot],
            crate::zk_prover::private_note_trace::instrument_slot(witness.kind, false, slot),
        )))
    });

    for (i, nf) in job.input_nullifiers.iter().enumerate() {
        if bytes_to_elements(nf) != nullifiers[i] {
            return Err(format!(
                "input nullifier {i} does not match opening / circuit derivation"
            )
            .into());
        }
    }
    for (i, cm) in job.output_commitments.iter().enumerate() {
        if bytes_to_elements(cm) != output_commitments[i] {
            return Err(format!(
                "output commitment {i} does not match opening / circuit derivation"
            )
            .into());
        }
    }

    job.check_delivery_binding()?;
    let public = PrivateNotePublicInputs {
        output_delivery: job.output_delivery,
        canonical_amounts: ace_private_note::circuit_has_canonical_amounts(&job.circuit_id),
        two_bit_outflow_carry: ace_private_note::circuit_has_two_bit_outflow_carry(&job.circuit_id),
        instrument_settlement: ace_private_note::circuit_settles_instrument(&job.circuit_id),
        kind: M31(job.kind as u8 as u32),
        boundary_asset: bytes_to_elements(&job.asset_id),
        note_root: bytes_to_elements(&job.note_root),
        nullifiers,
        output_commitments,
        fee: u64_to_domain_elements(job.fee),
        public_amount: u64_to_domain_elements(job.public_amount),
        transparent_destination: bytes_to_elements(&job.transparent_destination),
        policy_pseudonym: bytes_to_elements(&job.policy_pseudonym),
        attribute_gate: bytes_to_elements(&job.attribute_gate),
        policy_epoch: u64_to_domain_elements(job.policy_epoch),
        operation_class: M31(job.operation_class),
        trusted_issuer_root: bytes_to_elements(&job.trusted_issuer_root),
    };

    let proof_bytes = prove_private_note(&witness, &public)
        .map_err(|e| format!("private-note prove failed: {e}"))?;

    Ok(EnterprisePrivateNoteProof {
        system: EnterprisePrivateNoteProofSystem::Stark,
        circuit_id: job.circuit_id,
        batch_id: None,
        proof: proof_bytes,
    })
}

/// Attach policy public fields from a verified VC gate onto a proof job builder.
pub fn apply_policy_fields_to_job(
    job: &mut EnterprisePrivateNoteProofJob,
    policy_pseudonym: [u8; 32],
    attribute_gate: [u8; 32],
    policy_epoch: u64,
    operation_class: u32,
    trusted_issuer_root: [u8; 32],
) {
    job.policy_pseudonym = policy_pseudonym;
    job.attribute_gate = attribute_gate;
    job.policy_epoch = policy_epoch;
    job.operation_class = operation_class;
    job.trusted_issuer_root = trusted_issuer_root;
    job.refresh_job_id();
}
