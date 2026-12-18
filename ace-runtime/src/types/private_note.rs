//! Dual-mode confidential asset wire types.
//!
//! These types define the consensus-visible surface for ACE private notes.
//! Validators see commitments, nullifiers, encrypted note blobs, public bridge
//! amounts, and opaque proof bytes. Plaintext note contents stay in the wallet
//! layer and are recovered through recipient/auditor viewing keys.

use ace_private_note::{note_commitment, nullifier};

/// Re-exported so consensus callers depend on one definition of the statement.
pub use ace_private_note::{PrivateNotePublicInputs, SpendKind};
use serde::{Deserialize, Serialize};

/// Current private note protocol version.
pub const PRIVATE_NOTE_VERSION: u8 = 1;

/// First production circuit shape: fixed arity keeps verifier routing and
/// prover batching predictable.
/// The only fee a confidential spend may pay.
///
/// `fee` is a public input, so a freely chosen value fingerprints a
/// transaction and shrinks the effective anonymity set. Pinning it to one
/// value removes that channel. It must still cover proof verification;
/// re-derive it from verification benchmarks before any value is at stake.
pub const PRIVATE_NOTE_FEE: u64 = 200_000;

/// Whether an amount crossing the pool boundary is a permitted denomination.
///
/// Entry and exit are public on both sides, so an exact amount is the easiest
/// way to link them: if one account shields 1.37 BTC and another unshields
/// 1.37 BTC an hour later, no amount of cryptography in between matters. The
/// anonymity set is only as large as the group of transactions that look
/// alike, so amounts are restricted to `{1, 2, 5} x 10^k` - the banknote
/// ladder, which composes any value from few notes while collapsing every
/// shield and unshield into a small number of indistinguishable buckets.
///
/// The cost is real and deliberate: shielding an arbitrary balance takes
/// several transactions. Internal transfer amounts stay unconstrained, because
/// they are already hidden.
pub fn is_private_note_denomination(amount: u64) -> bool {
    if amount == 0 {
        return false;
    }
    let mut significand = amount;
    while significand % 10 == 0 {
        significand /= 10;
    }
    matches!(significand, 1 | 2 | 5)
}

pub const PRIVATE_NOTE_MAX_INPUTS: usize = ace_private_note::MAX_INPUTS;
pub const PRIVATE_NOTE_MAX_OUTPUTS: usize = ace_private_note::MAX_OUTPUTS;
pub const PRIVATE_NOTE_MERKLE_DEPTH: u8 = ace_private_note::MERKLE_DEPTH as u8;

/// ZK-ACE Circle STARK circuit identifier for the v8 private-note statement
/// (Sapling-style gated `note_root` pin for real inputs only, role-digest
/// chaining, dummy-slot padding).
///
/// This is intentionally distinct from ZK-ACE authorization and HFI Pay
/// circuits. It is pinned by consensus so transactions cannot choose a
/// verifier or statement at runtime. Byte 3 is the statement version
/// (`0x01` = v1 without policy, `0x02` = v2 with policy binding,
/// `0x03` = v3 with role-digest chaining and dummy-slot padding,
/// `0x04` = v4 with Merkle path final digest bound to `note_root` for every
/// input slot, `0x05` = v5 with `note_root` pin gated by amount-nonzero so
/// dummy slots need not climb to the live chain root,
/// `0x06` = v6 with `boundary_asset` naming the asset on a transfer as well as
/// an unshield, `0x07` = v7 with asset/fee/public amount pinned to witness
/// columns, `0x08` = v8 with per-spend dummy entropy and policy-bind selectors).
pub const PRIVATE_NOTE_ZKACE_STARK_CIRCUIT_ID: [u8; 32] = [
    0x50, 0x4e, 0x53, 0x08, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0,
];

/// v9 additionally authenticates all output delivery data in the STARK transcript.
pub use ace_private_note::DELIVERY_BOUND_CIRCUIT_ID as PRIVATE_NOTE_V9_CIRCUIT_ID;

/// v10 is v9 with each amount restricted to one bit decomposition.
pub use ace_private_note::CANONICAL_AMOUNT_CIRCUIT_ID as PRIVATE_NOTE_V10_CIRCUIT_ID;

/// v11 is v10 with a two-bit outflow carry per amount limb.
pub use ace_private_note::OUTFLOW_CARRY_CIRCUIT_ID as PRIVATE_NOTE_V11_CIRCUIT_ID;

/// v12 is v11 plus instrument issue and settlement. A new chain still schedules
/// v11 before opening the pool; v12 is a later rotation.
pub use ace_private_note::INSTRUMENT_SETTLEMENT_CIRCUIT_ID as PRIVATE_NOTE_V12_CIRCUIT_ID;

pub fn supported_private_note_circuit(id: &[u8; 32]) -> bool {
    *id == PRIVATE_NOTE_ZKACE_STARK_CIRCUIT_ID
        || *id == PRIVATE_NOTE_V9_CIRCUIT_ID
        || *id == PRIVATE_NOTE_V10_CIRCUIT_ID
        || *id == PRIVATE_NOTE_V11_CIRCUIT_ID
        || *id == PRIVATE_NOTE_V12_CIRCUIT_ID
}

/// Upper bound on a serialized Circle STARK private-note proof. Checked before
/// deserialization on every admission path.
///
/// Measured valid 2-in/2-out spends serialize to ~412 KiB. Cap at 1 MiB so a
/// junk proof cannot occupy multi-megabyte mempool/proposer bandwidth while
/// still leaving headroom for proving-parameter growth.
pub const PRIVATE_NOTE_MAX_PROOF_BYTES: usize = 1024 * 1024;

/// Canonical 32-byte asset identifier for the private-note pool.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct PrivateAssetId(pub [u8; 32]);

impl PrivateAssetId {
    /// Reserved identifier for the native ACE balance.
    ///
    /// Deliberately not all-zero. All-zero means "this spend names no boundary
    /// asset" in the public statement, and a real asset must never be
    /// confusable with that.
    ///
    /// Every other value is a canonical asset id. Which of them may enter the
    /// pool is a consensus decision, not a shape rule, so it is enforced by
    /// the admission gate rather than here: an asset needs a transparent
    /// ledger and a supply invariant behind it before it can be shielded.
    pub const NATIVE_ACE: Self = Self([
        0xAC, 0xE0, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0,
    ]);

    /// All-zero: reserved to mean "no boundary asset is named".
    pub const HIDDEN: Self = Self([0u8; 32]);

    pub fn is_native_ace(self) -> bool {
        self.0 == Self::NATIVE_ACE.0
    }

    pub fn is_hidden(self) -> bool {
        self.0 == Self::HIDDEN.0
    }
}

/// Commitment to a private note opening.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct NoteCommitment(pub [u8; 32]);

/// Public spend marker. A nullifier may be consumed once.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Nullifier(pub [u8; 32]);

/// Wallet-produced encrypted note envelope stored on-chain.
///
/// `recipient_hint` should be unlinkability-conscious: for enterprise use this
/// is normally a hash of the viewing key plus a per-note salt, not a raw address.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedNote {
    pub recipient_hint: [u8; 32],
    pub envelope_version: u8,
    pub envelope: Vec<u8>,
}

/// Opaque proof envelope generated off-chain by a wallet or enterprise prover.
///
/// Consensus treats this as verifier input only. Validators must never attempt
/// to generate proofs in the execution path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrivateNoteProof {
    pub system: PrivateNoteProofSystem,
    pub circuit_id: [u8; 32],
    pub batch_id: Option<[u8; 32]>,
    pub proof: Vec<u8>,
}

/// Supported verifier families. The concrete verifier is wired by the node.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PrivateNoteProofSystem {
    ZkAceCircleStark = 2,
}

/// Public output created by a private transfer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrivateOutput {
    pub commitment: NoteCommitment,
    pub encrypted_notes: Vec<EncryptedNote>,
}

/// SHA-256 over the exact ordered delivery data on the wire. Fixed-width little-endian
/// lengths separate variable-size lists and envelopes. Includes dummy outputs and all viewers.
pub fn output_delivery_digest(outputs: &[PrivateOutput]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut hash = Sha256::new();
    hash.update(b"ACE-PRIVATE-NOTE-OUTPUT-DELIVERY-V9");
    hash.update((outputs.len() as u64).to_le_bytes());
    for output in outputs {
        hash.update(output.commitment.0);
        hash.update((output.encrypted_notes.len() as u64).to_le_bytes());
        for note in &output.encrypted_notes {
            hash.update(note.recipient_hint);
            hash.update([note.envelope_version]);
            hash.update((note.envelope.len() as u64).to_le_bytes());
            hash.update(&note.envelope);
        }
    }
    hash.finalize().into()
}

/// Public input consumed by a private transfer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrivateInput {
    pub nullifier: Nullifier,
    pub merkle_root: [u8; 32],
}

/// Public bridge from transparent balance into the private pool.
///
/// The amount is public because the transparent account must be debited by
/// consensus. Subsequent private spends hide amount and recipient metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Shield {
    pub from_idcom: [u8; 32],
    pub asset_id: PrivateAssetId,
    pub public_amount: u64,
    pub output: PrivateOutput,
    /// Opening of `output.commitment`.
    ///
    /// Shielding is a public operation: the debited amount and the payer are
    /// already visible, so the opening is revealed rather than proven. This is
    /// what binds the new note's value to `public_amount`. Without it the
    /// commitment is opaque at the moment it enters the tree and no later
    /// circuit can recover the amount it should have carried, because the
    /// shielded amount is never recorded on chain.
    ///
    /// Privacy therefore begins at the first Transfer, which hides this note
    /// among every other note in the tree. `rho`/`rseed` must be freshly
    /// sampled per note; a repeat produces a duplicate commitment, which
    /// consensus rejects.
    pub owner_commitment: [u8; 32],
    pub rho: [u8; 32],
    pub rseed: [u8; 32],
}

impl PrivateTransfer {
    /// Build the statement for this transfer.
    ///
    /// `input_count` and `output_count` must stay the operation's real lengths
    /// even when they exceed the fixed circuit arity: the slot arrays hold
    /// only `MAX_INPUTS`/`MAX_OUTPUTS` entries, so clamping the counts would
    /// turn an over-long operation into a statement that silently covers fewer
    /// nullifiers than execution consumes. Reporting the true length makes the
    /// arity check reject it instead. `validate_shape` already refuses such an
    /// operation before it reaches here; this keeps that a second line of
    /// defence rather than the only one.
    pub fn public_inputs(&self, note_root: [u8; 32]) -> PrivateNotePublicInputs {
        self.public_inputs_as(note_root, SpendKind::Transfer)
    }

    /// Same statement as [`Self::public_inputs`], with the spend kind the proof
    /// was made under. Settlement and issue share this wire shape.
    pub fn public_inputs_as(
        &self,
        note_root: [u8; 32],
        kind: SpendKind,
    ) -> PrivateNotePublicInputs {
        PrivateNotePublicInputs {
            kind,
            // The asset a transfer moves. It used to be HIDDEN, on the reading
            // that a transfer sharing one anonymity set across assets was worth
            // more than naming it — but `asset_id` is a plain field of this
            // operation, serialized into the transaction and public on chain, so
            // that anonymity set never existed. What the omission did buy was a
            // label doing consensus work that no proof covered: it chooses whose
            // escrow pays the fee and whether that fee mints ACE, and with two
            // admitted assets a spend of the cheaper one could be labelled as
            // the dearer. Naming it costs nothing that was not already public
            // and makes the label part of what the proof commits to.
            boundary_asset: self.asset_id.0,
            note_root,
            nullifiers: pack_nullifiers(&self.inputs),
            output_commitments: pack_commitments(&self.outputs),
            output_delivery: ace_private_note::circuit_binds_output_delivery(&self.proof.circuit_id)
                .then(|| output_delivery_digest(&self.outputs)),
            fee: self.fee,
            public_amount: 0,
            // A transfer never leaves the pool.
            transparent_destination: [0u8; 32],
            policy_pseudonym: self.policy_pseudonym,
            attribute_gate: self.attribute_gate,
            policy_epoch: self.policy_epoch,
            operation_class: self.operation_class,
            trusted_issuer_root: self.trusted_issuer_root,
        }
    }
}

impl Unshield {
    /// See [`PrivateTransfer::public_inputs`] for why slots are packed rather
    /// than counted.
    pub fn public_inputs(&self, note_root: [u8; 32]) -> PrivateNotePublicInputs {
        PrivateNotePublicInputs {
            kind: SpendKind::Unshield,
            // Value leaving the pool must name its asset: consensus credits
            // that specific ledger.
            boundary_asset: self.asset_id.0,
            note_root,
            nullifiers: pack_nullifiers(&self.inputs),
            output_commitments: pack_commitments(&self.outputs),
            output_delivery: ace_private_note::circuit_binds_output_delivery(&self.proof.circuit_id)
                .then(|| output_delivery_digest(&self.outputs)),
            fee: self.fee,
            public_amount: self.public_amount,
            // The account consensus will actually credit.
            transparent_destination: self.to_idcom,
            policy_pseudonym: self.policy_pseudonym,
            attribute_gate: self.attribute_gate,
            policy_epoch: self.policy_epoch,
            operation_class: self.operation_class,
            trusted_issuer_root: self.trusted_issuer_root,
        }
    }
}

/// Pack the explicit slots. Provers supply fresh dummy openings before wire
/// encoding; consensus must not invent global reusable dummy markers. Missing
/// slots remain zero and are rejected by the fixed-arity statement gate.
///
/// Over-long operations are refused by `validate_shape` before they reach
/// here, and an over-long slice would leave a nullifier out of the statement
/// that execution still consumes, so packing is deliberately lossy only for
/// input that has already been rejected.
fn pack_nullifiers(inputs: &[PrivateInput]) -> [[u8; 32]; PRIVATE_NOTE_MAX_INPUTS] {
    let mut slots = [[0u8; 32]; PRIVATE_NOTE_MAX_INPUTS];
    for (slot, input) in slots.iter_mut().zip(inputs) {
        *slot = input.nullifier.0;
    }
    slots
}

fn pack_commitments(outputs: &[PrivateOutput]) -> [[u8; 32]; PRIVATE_NOTE_MAX_OUTPUTS] {
    let mut slots = [[0u8; 32]; PRIVATE_NOTE_MAX_OUTPUTS];
    for (slot, output) in slots.iter_mut().zip(outputs) {
        *slot = output.commitment.0;
    }
    slots
}

/// Private-to-private spend. Amount conservation is proven by `proof`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrivateTransfer {
    pub asset_id: PrivateAssetId,
    pub inputs: Vec<PrivateInput>,
    pub outputs: Vec<PrivateOutput>,
    pub fee: u64,
    pub proof: PrivateNoteProof,
    /// Optional VC policy fields (zeros = unbound). See
    /// [`PrivateNotePublicInputs`].
    #[serde(default)]
    pub policy_pseudonym: [u8; 32],
    #[serde(default)]
    pub attribute_gate: [u8; 32],
    #[serde(default)]
    pub policy_epoch: u64,
    #[serde(default)]
    pub operation_class: u32,
    #[serde(default)]
    pub trusted_issuer_root: [u8; 32],
}

/// Public bridge from the private pool back to a transparent account.
///
/// The released amount is public because the destination account balance is
/// updated in the transparent ledger.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Unshield {
    pub asset_id: PrivateAssetId,
    /// Same shape as a transfer: the circuit has one fixed arity, so an
    /// unshield may combine notes rather than requiring one of exactly the
    /// right value.
    pub inputs: Vec<PrivateInput>,
    /// Change returned to the pool. Without it a note would have to be
    /// consumed exactly, forcing a split transfer first - a pattern that is
    /// itself recognisable.
    pub outputs: Vec<PrivateOutput>,
    pub to_idcom: [u8; 32],
    pub public_amount: u64,
    pub fee: u64,
    pub proof: PrivateNoteProof,
    /// Optional VC policy fields (zeros = unbound). See
    /// [`PrivateNotePublicInputs`].
    #[serde(default)]
    pub policy_pseudonym: [u8; 32],
    #[serde(default)]
    pub attribute_gate: [u8; 32],
    #[serde(default)]
    pub policy_epoch: u64,
    #[serde(default)]
    pub operation_class: u32,
    #[serde(default)]
    pub trusted_issuer_root: [u8; 32],
}

/// Dual-mode private asset operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PrivateNoteOp {
    Shield(Shield),
    Transfer(PrivateTransfer),
    Unshield(Unshield),
    /// Pay an instrument note. Same body as a transfer; the proof's kind is
    /// settlement and its circuit is PNS12.
    Settlement(PrivateTransfer),
    /// Create the first instrument note. Same body as a transfer; the proof's
    /// kind is issue.
    Issue(PrivateTransfer),
}

impl PrivateNoteOp {
    /// Derive the canonical public statement a proof must be checked against.
    ///
    /// Consensus derives this; a verifier is never handed the raw operation.
    /// That removes the freedom to check a proof against fields other than the
    /// ones consensus will act on - in particular `transparent_destination`,
    /// which must be the account an unshield actually credits. Without this,
    /// an unshield proof could be replayed against a different recipient.
    ///
    /// Returns `None` for Shield, which carries no proof: its opening is
    /// revealed and checked directly by [`Self::validate_shape`].
    pub fn public_inputs(&self, note_root: [u8; 32]) -> Option<PrivateNotePublicInputs> {
        match self {
            PrivateNoteOp::Shield(_) => None,
            PrivateNoteOp::Transfer(op) => Some(op.public_inputs(note_root)),
            PrivateNoteOp::Unshield(op) => Some(op.public_inputs(note_root)),
            PrivateNoteOp::Settlement(op) => {
                Some(op.public_inputs_as(note_root, SpendKind::Settlement))
            }
            PrivateNoteOp::Issue(op) => Some(op.public_inputs_as(note_root, SpendKind::Issue)),
        }
    }

    /// Notes this operation consumes. Empty for Shield, which creates only.
    pub fn spend_inputs(&self) -> &[PrivateInput] {
        match self {
            PrivateNoteOp::Shield(_) => &[],
            PrivateNoteOp::Transfer(op)
            | PrivateNoteOp::Settlement(op)
            | PrivateNoteOp::Issue(op) => &op.inputs,
            PrivateNoteOp::Unshield(op) => &op.inputs,
        }
    }

    /// Notes this operation creates, including unshield change.
    pub fn spend_outputs(&self) -> &[PrivateOutput] {
        match self {
            PrivateNoteOp::Shield(op) => std::slice::from_ref(&op.output),
            PrivateNoteOp::Transfer(op)
            | PrivateNoteOp::Settlement(op)
            | PrivateNoteOp::Issue(op) => &op.outputs,
            PrivateNoteOp::Unshield(op) => &op.outputs,
        }
    }

    /// Fee paid out of the shielded value balance rather than from a
    /// transparent account.
    ///
    /// Shield has none: its payer is transparent by construction, so it pays
    /// the ordinary per-transaction fee. Transfer and Unshield carry the fee
    /// inside the proven value equation instead, which is what lets a spender
    /// pay without a funded transparent account.
    pub fn in_band_fee(&self) -> Option<u64> {
        match self {
            PrivateNoteOp::Shield(_) => None,
            PrivateNoteOp::Transfer(op)
            | PrivateNoteOp::Settlement(op)
            | PrivateNoteOp::Issue(op) => Some(op.fee),
            PrivateNoteOp::Unshield(op) => Some(op.fee),
        }
    }
    /// Serialized proof length for mempool admission accounting. Shield has none.
    pub fn proof_byte_len(&self) -> usize {
        match self {
            PrivateNoteOp::Shield(_) => 0,
            PrivateNoteOp::Transfer(op)
            | PrivateNoteOp::Settlement(op)
            | PrivateNoteOp::Issue(op) => op.proof.proof.len(),
            PrivateNoteOp::Unshield(op) => op.proof.proof.len(),
        }
    }

    /// Asset spent by a Transfer/Unshield, if any.
    pub fn spend_asset_id(&self) -> Option<PrivateAssetId> {
        match self {
            PrivateNoteOp::Shield(_) => None,
            PrivateNoteOp::Transfer(op)
            | PrivateNoteOp::Settlement(op)
            | PrivateNoteOp::Issue(op) => Some(op.asset_id),
            PrivateNoteOp::Unshield(op) => Some(op.asset_id),
        }
    }

    /// Conservative structural validation before signature/proof checks.
    pub fn validate_shape(&self) -> Result<(), String> {
        match self {
            PrivateNoteOp::Shield(op) => {
                if op.asset_id.is_hidden() {
                    return Err(
                        "shield asset id is the reserved value meaning no asset is named".into(),
                    );
                }
                if !is_private_note_denomination(op.public_amount) {
                    return Err(format!(
                        "shield amount {} is not a permitted denomination; an exact amount \
                         would link the deposit to a later withdrawal",
                        op.public_amount
                    ));
                }
                // Bind the new note to the amount consensus actually debits.
                if compute_note_commitment(
                    op.asset_id,
                    op.public_amount,
                    op.owner_commitment,
                    op.rho,
                    op.rseed,
                ) != op.output.commitment
                {
                    return Err(
                        "shield commitment does not open to the debited public amount".into(),
                    );
                }
                validate_output(&op.output)
            }
            PrivateNoteOp::Transfer(op) => validate_spend(
                op.asset_id,
                &op.inputs,
                &op.outputs,
                op.fee,
                &op.proof,
                "private transfer",
            ),
            PrivateNoteOp::Settlement(op) => {
                require_instrument_circuit(&op.proof)?;
                validate_spend(
                    op.asset_id,
                    &op.inputs,
                    &op.outputs,
                    op.fee,
                    &op.proof,
                    "instrument settlement",
                )
            }
            PrivateNoteOp::Issue(op) => {
                require_instrument_circuit(&op.proof)?;
                validate_spend(
                    op.asset_id,
                    &op.inputs,
                    &op.outputs,
                    op.fee,
                    &op.proof,
                    "instrument issue",
                )
            }
            PrivateNoteOp::Unshield(op) => {
                // Unshield may return real change or a dummy in the second
                // slot; the circuit is fixed at two outputs either way. Value
                // leaving the pool is what distinguishes it from a transfer.
                validate_spend(
                    op.asset_id,
                    &op.inputs,
                    &op.outputs,
                    op.fee,
                    &op.proof,
                    "unshield",
                )?;
                if !is_private_note_denomination(op.public_amount) {
                    return Err(format!(
                        "unshield amount {} is not a permitted denomination; an exact amount \
                         would link the withdrawal to an earlier deposit",
                        op.public_amount
                    ));
                }
                Ok(())
            }
        }
    }
}

/// Shape rules shared by both spend kinds. Transfers and unshields differ only
/// in whether value leaves the pool, so their arity, uniqueness, fee and proof
/// rules must not drift apart.
///
/// Arity is fixed at [`PRIVATE_NOTE_MAX_INPUTS`] / [`PRIVATE_NOTE_MAX_OUTPUTS`].
/// Unused slots are filled with indistinguishable dummy notes that still carry
/// real nullifiers and commitments — zero padding is refused here and again by
/// the STARK verifier, so a one-note spend must pad at proving time.
fn require_instrument_circuit(proof: &PrivateNoteProof) -> Result<(), String> {
    if ace_private_note::circuit_settles_instrument(&proof.circuit_id) {
        Ok(())
    } else {
        Err("instrument spend requires the settlement circuit".into())
    }
}

fn validate_spend(
    asset_id: PrivateAssetId,
    inputs: &[PrivateInput],
    outputs: &[PrivateOutput],
    fee: u64,
    proof: &PrivateNoteProof,
    label: &str,
) -> Result<(), String> {
    if asset_id.is_hidden() {
        return Err(format!(
            "{label} asset id is the reserved value meaning no asset is named"
        ));
    }
    if inputs.len() != PRIVATE_NOTE_MAX_INPUTS {
        return Err(format!(
            "{label} must carry exactly {PRIVATE_NOTE_MAX_INPUTS} inputs (pad unused slots with \
             dummy notes that still retire nullifiers)"
        ));
    }
    if outputs.len() != PRIVATE_NOTE_MAX_OUTPUTS {
        return Err(format!(
            "{label} must carry exactly {PRIVATE_NOTE_MAX_OUTPUTS} outputs (pad unused slots with \
             dummy notes that still produce commitments)"
        ));
    }
    if fee != PRIVATE_NOTE_FEE {
        return Err(format!(
            "{label} fee must be exactly {PRIVATE_NOTE_FEE}; a chosen fee would fingerprint it"
        ));
    }
    validate_proof(proof)?;
    let mut nullifiers = std::collections::BTreeSet::new();
    for input in inputs {
        if input.nullifier.0 == [0u8; 32] {
            return Err(format!(
                "{label} carries a zero nullifier, which is padding"
            ));
        }
        if !nullifiers.insert(input.nullifier.0) {
            return Err(format!("{label} repeats an input nullifier"));
        }
    }
    let mut commitments = std::collections::BTreeSet::new();
    for output in outputs {
        validate_output(output)?;
        if output.commitment.0 == [0u8; 32] {
            return Err(format!(
                "{label} carries a zero commitment, which is padding"
            ));
        }
        if !commitments.insert(output.commitment.0) {
            return Err(format!("{label} repeats an output commitment"));
        }
    }
    Ok(())
}

fn validate_proof(proof: &PrivateNoteProof) -> Result<(), String> {
    if proof.system != PrivateNoteProofSystem::ZkAceCircleStark {
        return Err("private note v1 requires ZK-ACE Circle STARK".into());
    }
    if !supported_private_note_circuit(&proof.circuit_id) {
        return Err("unsupported private note circuit_id".into());
    }
    if proof.proof.is_empty() {
        return Err("private note proof bytes must be non-empty".into());
    }
    if proof.proof.len() > PRIVATE_NOTE_MAX_PROOF_BYTES {
        return Err("private note proof exceeds maximum size".into());
    }
    Ok(())
}

fn validate_output(output: &PrivateOutput) -> Result<(), String> {
    if output.encrypted_notes.is_empty() {
        return Err("private output must include at least one encrypted note".into());
    }
    for note in &output.encrypted_notes {
        if note.envelope_version != PRIVATE_NOTE_VERSION {
            return Err(format!(
                "unsupported encrypted note version {}",
                note.envelope_version
            ));
        }
        if note.envelope.is_empty() {
            return Err("encrypted note envelope must be non-empty".into());
        }
    }
    Ok(())
}

/// Compute the consensus note commitment from the spend-relevant opening.
///
/// Metadata such as invoice id or memo must not enter this hash; it belongs in
/// the encrypted wallet note.
pub fn compute_note_commitment(
    asset_id: PrivateAssetId,
    amount: u64,
    owner_commitment: [u8; 32],
    rho: [u8; 32],
    rseed: [u8; 32],
) -> NoteCommitment {
    NoteCommitment(note_commitment(
        asset_id.0,
        amount,
        owner_commitment,
        rho,
        rseed,
    ))
}

/// Compute a one-time nullifier for a note spend.
///
/// Keyed by the commitment to the period nullifier key, not by the spending
/// authority: the latter is period-independent, so binding the nullifier to it
/// would make any disclosure of spend visibility permanent. The raw-key
/// derivation lives only in the wallet/prover build; runtime sees its public
/// commitment only.
pub fn compute_nullifier(
    nullifier_key_commitment: [u8; 32],
    commitment: NoteCommitment,
    position: u64,
) -> Nullifier {
    Nullifier(nullifier(nullifier_key_commitment, commitment.0, position))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn output(byte: u8) -> PrivateOutput {
        PrivateOutput {
            commitment: NoteCommitment([byte; 32]),
            encrypted_notes: vec![EncryptedNote {
                recipient_hint: [0u8; 32],
                envelope_version: PRIVATE_NOTE_VERSION,
                envelope: vec![1],
            }],
        }
    }

    /// A shield whose commitment genuinely opens to `amount`.
    fn shield(asset_id: PrivateAssetId, amount: u64) -> Shield {
        let (owner_commitment, rho, rseed) = ([9u8; 32], [10u8; 32], [11u8; 32]);
        let commitment = compute_note_commitment(asset_id, amount, owner_commitment, rho, rseed);
        Shield {
            from_idcom: [1u8; 32],
            asset_id,
            public_amount: amount,
            output: PrivateOutput {
                commitment,
                encrypted_notes: vec![EncryptedNote {
                    recipient_hint: [0u8; 32],
                    envelope_version: PRIVATE_NOTE_VERSION,
                    envelope: vec![1],
                }],
            },
            owner_commitment,
            rho,
            rseed,
        }
    }

    fn proof() -> PrivateNoteProof {
        PrivateNoteProof {
            system: PrivateNoteProofSystem::ZkAceCircleStark,
            circuit_id: PRIVATE_NOTE_ZKACE_STARK_CIRCUIT_ID,
            batch_id: None,
            proof: vec![1],
        }
    }

    #[test]
    fn private_note_v9_delivery_digest_binds_output_and_viewer_order_and_all_fields() {
        let mut original = vec![output(1), output(2)];
        original[0].encrypted_notes.push(EncryptedNote {
            recipient_hint: [3; 32], envelope_version: 1, envelope: vec![4, 5],
        });
        let digest = output_delivery_digest(&original);
        let mut variants = Vec::new();
        let mut changed = original.clone();
        changed.swap(0, 1);
        variants.push(changed);
        let mut changed = original.clone();
        changed[0].encrypted_notes.swap(0, 1);
        variants.push(changed);
        let mut changed = original.clone();
        changed[0].encrypted_notes[0].recipient_hint[31] ^= 1;
        variants.push(changed);
        let mut changed = original.clone();
        changed[0].encrypted_notes[1].envelope_version ^= 1;
        variants.push(changed);
        let mut changed = original.clone();
        changed[0].encrypted_notes[1].envelope[1] ^= 1;
        variants.push(changed);
        let mut changed = original.clone();
        let extra = changed[0].encrypted_notes.pop().unwrap();
        changed[1].encrypted_notes.push(extra);
        variants.push(changed);
        let mut changed = original;
        changed[0].commitment.0[0] ^= 1;
        variants.push(changed);
        for variant in variants {
            assert_ne!(output_delivery_digest(&variant), digest);
        }
    }

    #[test]
    fn shape_validation_is_asset_agnostic() {
        // Which assets may be shielded is a consensus decision about whether a
        // transparent ledger and supply invariant stand behind them, so it is
        // enforced by the stateful admission gate, not here. Shape validation
        // must therefore accept a well-formed operation for any asset - and
        // still bind the shield opening to the amount for each of them.
        for asset in [PrivateAssetId::NATIVE_ACE, PrivateAssetId([7u8; 32])] {
            assert!(PrivateNoteOp::Shield(shield(asset, 1))
                .validate_shape()
                .is_ok());

            let mut inflated = shield(asset, 1_000);
            inflated.public_amount = 1;
            assert!(PrivateNoteOp::Shield(inflated).validate_shape().is_err());
        }
    }

    #[test]
    fn shield_commitment_must_open_to_the_debited_amount() {
        let honest = shield(PrivateAssetId::NATIVE_ACE, 1_000);
        assert!(PrivateNoteOp::Shield(honest.clone())
            .validate_shape()
            .is_ok());

        // Claim a note worth far more than the balance actually debited.
        let mut inflated = honest.clone();
        inflated.public_amount = 1;
        assert!(PrivateNoteOp::Shield(inflated).validate_shape().is_err());

        // Swap in an unrelated commitment.
        let mut foreign = honest.clone();
        foreign.output.commitment = NoteCommitment([42u8; 32]);
        assert!(PrivateNoteOp::Shield(foreign).validate_shape().is_err());

        // Every opening field is bound.
        for mutate in [
            (|s: &mut Shield| s.owner_commitment = [0xAA; 32]) as fn(&mut Shield),
            |s: &mut Shield| s.rho = [0xAA; 32],
            |s: &mut Shield| s.rseed = [0xAA; 32],
        ] {
            let mut tampered = honest.clone();
            mutate(&mut tampered);
            assert!(PrivateNoteOp::Shield(tampered).validate_shape().is_err());
        }

        // A zero-amount shield is still rejected before the binding check.
        let mut empty = shield(PrivateAssetId::NATIVE_ACE, 0);
        empty.public_amount = 0;
        assert!(PrivateNoteOp::Shield(empty).validate_shape().is_err());
    }

    #[test]
    fn transfer_rejects_duplicate_nullifier_and_commitment() {
        let input = PrivateInput {
            nullifier: Nullifier([2u8; 32]),
            merkle_root: [3u8; 32],
        };
        let pad = PrivateInput {
            nullifier: Nullifier([9u8; 32]),
            merkle_root: [3u8; 32],
        };
        let duplicate_nullifier = PrivateNoteOp::Transfer(PrivateTransfer {
            asset_id: PrivateAssetId::NATIVE_ACE,
            inputs: vec![input.clone(), input],
            outputs: vec![output(4), output(5)],
            fee: PRIVATE_NOTE_FEE,
            proof: proof(),
            policy_pseudonym: [0u8; 32],
            attribute_gate: [0u8; 32],
            policy_epoch: 0,
            operation_class: 0,
            trusted_issuer_root: [0u8; 32],
        });
        assert!(duplicate_nullifier.validate_shape().is_err());

        let duplicate_output = PrivateNoteOp::Transfer(PrivateTransfer {
            asset_id: PrivateAssetId::NATIVE_ACE,
            inputs: vec![
                PrivateInput {
                    nullifier: Nullifier([2u8; 32]),
                    merkle_root: [3u8; 32],
                },
                pad,
            ],
            outputs: vec![output(4), output(4)],
            fee: PRIVATE_NOTE_FEE,
            proof: proof(),
            policy_pseudonym: [0u8; 32],
            attribute_gate: [0u8; 32],
            policy_epoch: 0,
            operation_class: 0,
            trusted_issuer_root: [0u8; 32],
        });
        assert!(duplicate_output.validate_shape().is_err());
    }

    #[test]
    fn derived_statement_binds_the_credited_destination() {
        let unshield = Unshield {
            asset_id: PrivateAssetId::NATIVE_ACE,
            inputs: vec![
                PrivateInput {
                    nullifier: Nullifier([2u8; 32]),
                    merkle_root: [3u8; 32],
                },
                PrivateInput {
                    nullifier: Nullifier([7u8; 32]),
                    merkle_root: [3u8; 32],
                },
            ],
            outputs: vec![output(5), output(6)],
            to_idcom: [0xEE; 32],
            public_amount: 500,
            fee: PRIVATE_NOTE_FEE,
            proof: proof(),
            policy_pseudonym: [0u8; 32],
            attribute_gate: [0u8; 32],
            policy_epoch: 0,
            operation_class: 0,
            trusted_issuer_root: [0u8; 32],
        };
        let public = unshield.public_inputs([3u8; 32]);

        // The statement must name the account consensus will credit, so a
        // proof cannot be replayed against a different recipient.
        assert_eq!(public.transparent_destination, unshield.to_idcom);
        assert_eq!(public.kind, SpendKind::Unshield);
        assert_eq!(public.public_amount, 500);
        // Fixed 2/2 arity: both claimed slots are filled (dummies only pad short ops).
        assert_eq!(public.input_count(), Some(2));
        assert_eq!(public.nullifiers[0], [2u8; 32]);
        assert_eq!(public.nullifiers[1], [7u8; 32]);
        assert_eq!(public.output_count(), Some(2));
        assert_ne!(public.output_commitments[1], [0u8; 32]);

        // Redirecting the payout changes the public-input bundle consensus
        // records. The STARK statement binds `transparent_destination`, so a
        // proof over the original statement does not verify against the
        // redirected op.
        let mut redirected = unshield.clone();
        redirected.to_idcom = [0x11; 32];
        assert_ne!(redirected.public_inputs([3u8; 32]), public);
    }

    #[test]
    fn a_transfer_never_names_a_transparent_destination() {
        let transfer = PrivateTransfer {
            asset_id: PrivateAssetId::NATIVE_ACE,
            inputs: vec![
                PrivateInput {
                    nullifier: Nullifier([2u8; 32]),
                    merkle_root: [3u8; 32],
                },
                PrivateInput {
                    nullifier: Nullifier([8u8; 32]),
                    merkle_root: [3u8; 32],
                },
            ],
            outputs: vec![output(4), output(5)],
            fee: PRIVATE_NOTE_FEE,
            proof: proof(),
            policy_pseudonym: [0u8; 32],
            attribute_gate: [0u8; 32],
            policy_epoch: 0,
            operation_class: 0,
            trusted_issuer_root: [0u8; 32],
        };
        let public = transfer.public_inputs([3u8; 32]);
        assert_eq!(public.kind, SpendKind::Transfer);
        assert_eq!(public.transparent_destination, [0u8; 32]);
        assert_eq!(public.public_amount, 0);
        assert_eq!(public.fee, PRIVATE_NOTE_FEE);
        // Dummy padding fills inactive slots, so arity is no longer readable.
        assert_eq!(public.input_count(), Some(2));
        assert_eq!(public.output_count(), Some(2));

        // Shield carries no proof, so it has no statement at all.
        assert!(PrivateNoteOp::Shield(shield(PrivateAssetId::NATIVE_ACE, 1))
            .public_inputs([0u8; 32])
            .is_none());
    }

    fn unshield(inputs: usize, outputs: usize, fee: u64) -> Unshield {
        Unshield {
            asset_id: PrivateAssetId::NATIVE_ACE,
            inputs: (0..inputs)
                .map(|i| PrivateInput {
                    nullifier: Nullifier([(i as u8) + 1; 32]),
                    merkle_root: [3u8; 32],
                })
                .collect(),
            outputs: (0..outputs).map(|i| output((i as u8) + 40)).collect(),
            to_idcom: [0xEE; 32],
            public_amount: 500,
            fee,
            proof: proof(),
            policy_pseudonym: [0u8; 32],
            attribute_gate: [0u8; 32],
            policy_epoch: 0,
            operation_class: 0,
            trusted_issuer_root: [0u8; 32],
        }
    }

    #[test]
    fn a_spend_may_only_pay_the_one_fixed_fee() {
        // A freely chosen fee is a public fingerprint, so the value is pinned.
        assert!(PrivateNoteOp::Unshield(unshield(2, 2, PRIVATE_NOTE_FEE))
            .validate_shape()
            .is_ok());
        for wrong in [0, 1, PRIVATE_NOTE_FEE - 1, PRIVATE_NOTE_FEE + 1] {
            let error = PrivateNoteOp::Unshield(unshield(2, 2, wrong))
                .validate_shape()
                .unwrap_err();
            assert!(error.contains("fee must be exactly"), "{error}");
        }
    }

    #[test]
    fn unshield_shares_the_transfer_shape() {
        // Fixed 2-in/2-out: unused slots are dummy notes, not omitted.
        let combined = unshield(2, 2, PRIVATE_NOTE_FEE);
        assert!(PrivateNoteOp::Unshield(combined.clone())
            .validate_shape()
            .is_ok());
        let public = combined.public_inputs([3u8; 32]);
        assert_eq!(public.input_count(), Some(2));
        // Change slot plus one dummy output — both non-zero under D1 padding.
        assert_eq!(public.output_count(), Some(2));

        // Omitting a slot (arity short of 2/2) is refused — pad with dummies.
        assert!(PrivateNoteOp::Unshield(unshield(1, 2, PRIVATE_NOTE_FEE))
            .validate_shape()
            .is_err());
        assert!(PrivateNoteOp::Unshield(unshield(2, 1, PRIVATE_NOTE_FEE))
            .validate_shape()
            .is_err());
        assert!(PrivateNoteOp::Unshield(unshield(0, 2, PRIVATE_NOTE_FEE))
            .validate_shape()
            .is_err());
        assert!(PrivateNoteOp::Unshield(unshield(3, 2, PRIVATE_NOTE_FEE))
            .validate_shape()
            .is_err());
        assert!(PrivateNoteOp::Unshield(unshield(2, 3, PRIVATE_NOTE_FEE))
            .validate_shape()
            .is_err());
    }

    #[test]
    fn a_zero_slot_is_padding_and_may_not_be_claimed_as_a_note() {
        // Zero marks an inactive claimed note, so a real note may never use it.
        // Dummy padding fills unused *statement* slots with non-zero values
        // instead; claimed inputs/outputs in the operation still reject zero.
        // Shape still requires fixed 2/2 claimed arity before dummy padding.
        let mut zero_nullifier = unshield(2, 2, PRIVATE_NOTE_FEE);
        zero_nullifier.inputs[0].nullifier = Nullifier([0u8; 32]);
        assert!(PrivateNoteOp::Unshield(zero_nullifier)
            .validate_shape()
            .is_err());

        let mut zero_commitment = unshield(2, 2, PRIVATE_NOTE_FEE);
        zero_commitment.outputs[0].commitment = NoteCommitment([0u8; 32]);
        assert!(PrivateNoteOp::Unshield(zero_commitment)
            .validate_shape()
            .is_err());
    }

    #[test]
    fn spend_accessors_agree_with_the_derived_statement() {
        // The mempool and RPC read reservations through these accessors, so a
        // divergence from the statement would reserve the wrong slots.
        let op = PrivateNoteOp::Unshield(unshield(2, 2, PRIVATE_NOTE_FEE));
        let public = op.public_inputs([3u8; 32]).unwrap();
        for (slot, input) in public.nullifiers.iter().zip(op.spend_inputs()) {
            assert_eq!(*slot, input.nullifier.0);
        }
        for (slot, output) in public.output_commitments.iter().zip(op.spend_outputs()) {
            assert_eq!(*slot, output.commitment.0);
        }
        // Shield creates one note and consumes none.
        let shield_op = PrivateNoteOp::Shield(shield(PrivateAssetId::NATIVE_ACE, 5));
        assert!(shield_op.spend_inputs().is_empty());
        assert_eq!(shield_op.spend_outputs().len(), 1);
    }

    #[test]
    fn pool_boundaries_only_admit_banknote_denominations() {
        // The ladder that survives: 1, 2, 5 and every power of ten of them.
        for good in [1, 2, 5, 10, 20, 50, 100, 500, 1_000, 200_000, 5_000_000_000] {
            assert!(is_private_note_denomination(good), "{good} should be valid");
        }
        // Anything that would identify a specific transfer does not.
        for bad in [0, 3, 4, 7, 11, 137, 1_370, 99_999, 100_001] {
            assert!(
                !is_private_note_denomination(bad),
                "{bad} should be invalid"
            );
        }
    }

    #[test]
    fn an_exact_amount_may_not_cross_the_pool_boundary() {
        // Entry and exit are public, so an exact amount on either side links
        // one to the other regardless of what happens in between.
        let mut odd_shield = shield(PrivateAssetId::NATIVE_ACE, 137_000_000);
        assert!(PrivateNoteOp::Shield(odd_shield.clone())
            .validate_shape()
            .is_err());
        odd_shield = shield(PrivateAssetId::NATIVE_ACE, 100_000_000);
        assert!(PrivateNoteOp::Shield(odd_shield).validate_shape().is_ok());

        let mut odd_exit = unshield(2, 2, PRIVATE_NOTE_FEE);
        odd_exit.public_amount = 137;
        assert!(PrivateNoteOp::Unshield(odd_exit.clone())
            .validate_shape()
            .is_err());
        odd_exit.public_amount = 100;
        assert!(PrivateNoteOp::Unshield(odd_exit).validate_shape().is_ok());

        // Internal transfers keep arbitrary amounts: they are already hidden,
        // so restricting them would cost usability and buy nothing.
        let transfer = PrivateTransfer {
            asset_id: PrivateAssetId::NATIVE_ACE,
            inputs: vec![
                PrivateInput {
                    nullifier: Nullifier([2u8; 32]),
                    merkle_root: [3u8; 32],
                },
                PrivateInput {
                    nullifier: Nullifier([8u8; 32]),
                    merkle_root: [3u8; 32],
                },
            ],
            outputs: vec![output(4), output(5)],
            fee: PRIVATE_NOTE_FEE,
            proof: proof(),
            policy_pseudonym: [0u8; 32],
            attribute_gate: [0u8; 32],
            policy_epoch: 0,
            operation_class: 0,
            trusted_issuer_root: [0u8; 32],
        };
        assert!(PrivateNoteOp::Transfer(transfer).validate_shape().is_ok());
    }
}
