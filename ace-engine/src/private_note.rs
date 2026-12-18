//! Private note execution hook.
//!
//! This module is the consensus boundary for ACE's dual-mode confidential
//! asset pool. It mutates transparent balances only on shield/unshield edges
//! and relies on an injected verifier for private amount-conservation proofs.
//!
//! # Verifier gating
//!
//! Two gaps that kept every verifier here fail-closed are now shut in
//! `vendor/zk-ace`: the AIR chains digests across Poseidon roles, so an
//! absorption names the role that produced what it absorbs, and it binds the
//! public statement, so a proof of one spend no longer verifies against
//! another's. [`ZkAceStarkPrivateNoteProofVerifier`] is therefore a real
//! verifier: it validates the statement consensus derived, then checks a
//! Circle STARK against it.
//!
//! [`PrivateNoteControls`] still **defaults** to every switch off (fail-closed
//! when uninitialized). Shared testnet genesis may open the pool explicitly;
//! that is a separate consensus act from wiring the verifier. Verifying a
//! proof is one of several things the pool needs; the rest — wallet prover
//! wiring, transparent-supply reconciliation behind each admitted asset, and
//! statement fields the circuit cannot bind — are tracked by
//! [`private_note_pool_readiness`]. With the pool closed, wiring an accepting
//! verifier changes nothing a user can reach; leaving it unwired would mean
//! the first thing exercised on the path is the path itself.
//!
//! [`StatementGatePrivateNoteProofVerifier`] remains for builds without the
//! `stark` feature and for any wire that wants the statement checked and the
//! proof refused regardless.

use ace_model::account::{Account, AccountId};
use ace_model::state_tree::StateTree;
use ace_runtime::types::private_note::{
    PrivateAssetId, PrivateNoteOp, PrivateNoteProof, PrivateNoteProofSystem,
    PrivateNotePublicInputs, PrivateTransfer, Shield, SpendKind, Unshield,
    PRIVATE_NOTE_MAX_PROOF_BYTES, PRIVATE_NOTE_ZKACE_STARK_CIRCUIT_ID, PRIVATE_NOTE_V9_CIRCUIT_ID,
    PRIVATE_NOTE_V10_CIRCUIT_ID, PRIVATE_NOTE_V11_CIRCUIT_ID, PRIVATE_NOTE_V12_CIRCUIT_ID,
    supported_private_note_circuit,
};
use serde::{Deserialize, Serialize};

use sha2::{Digest, Sha256};

use crate::error::EngineError;
use crate::receipt::StateChange;

/// Synthetic account owning the confidential pool's consensus switches.
pub fn private_note_authority_id() -> AccountId {
    let mut hasher = Sha256::new();
    hasher.update(b"ace:private-note:authority:v1");
    AccountId::from_bytes(hasher.finalize().into())
}

fn controls_slot(tag: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"ace:private-note:controls:v1:");
    hasher.update(tag);
    hasher.finalize().into()
}

/// Consensus switches for the confidential pool.
///
/// Every field defaults to the closed position, and an uninitialized record
/// reads as this default. Partial JSON (e.g. only `enabled`) fills the rest
/// from [`Default`]. Opening Shield while Transfer/Unshield stay paused is
/// refused by [`validate_private_note_controls`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PrivateNoteControls {
    /// Pool authority (Bech32m native address or id_com hex in genesis JSON).
    #[serde(with = "account_id_hex")]
    pub authority: AccountId,
    pub enabled: bool,
    pub shield_paused: bool,
    pub transfer_paused: bool,
    pub unshield_paused: bool,
}

mod account_id_hex {
    use super::AccountId;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(id: &AccountId, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&hex::encode(id.as_bytes()))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<AccountId, D::Error> {
        let raw = String::deserialize(deserializer)?;
        let id = ace_runtime::crypto::parse_account_id_loose(raw.trim())
            .map_err(serde::de::Error::custom)?;
        Ok(AccountId::from_bytes(id))
    }
}

impl Default for PrivateNoteControls {
    fn default() -> Self {
        Self {
            authority: AccountId::ZERO,
            enabled: false,
            shield_paused: true,
            transfer_paused: true,
            unshield_paused: true,
        }
    }
}

pub fn private_note_controls(state: &StateTree) -> Option<PrivateNoteControls> {
    let owner = private_note_authority_id();
    let flags = state.get_storage(&owner, &controls_slot(b"flags"));
    if flags[0] != 1 {
        return None;
    }
    Some(PrivateNoteControls {
        authority: AccountId::from_bytes(state.get_storage(&owner, &controls_slot(b"authority"))),
        enabled: flags[1] == 1,
        shield_paused: flags[2] == 1,
        transfer_paused: flags[3] == 1,
        unshield_paused: flags[4] == 1,
    })
}

/// Open the pool for controlled devnet/test harnesses.
///
/// Still requires explicit consensus controls in production builds; callers
/// must only invoke this from devnet-gated startup paths.
pub fn open_private_note_pool_for_test(state: &mut StateTree, authority: AccountId) {
    set_private_note_controls(
        state,
        &PrivateNoteControls {
            authority,
            enabled: true,
            shield_paused: false,
            transfer_paused: false,
            // PNS02 binds `transparent_destination`; open all three pause
            // domains together (see [`validate_private_note_controls`]).
            unshield_paused: false,
        },
    );
    admit_private_asset(state, PrivateAssetId::NATIVE_ACE, true)
        .expect("native ACE admission is always valid");
}

/// Reject unsafe enable configurations that would strand shielded value.
///
/// Opening Shield while Transfer or Unshield remains paused lets funds enter a
/// pool they cannot leave. When the pool is enabled and Shield is open, all
/// three pause flags must be false together.
pub fn validate_private_note_controls(controls: &PrivateNoteControls) -> Result<(), EngineError> {
    if controls.enabled
        && !controls.shield_paused
        && (controls.transfer_paused || controls.unshield_paused)
    {
        return Err(EngineError::InvalidPayload(
            "private-note controls refuse Shield open while Transfer/Unshield paused; \
                 open all three pause domains together or keep Shield paused"
                .into(),
        ));
    }
    Ok(())
}

pub fn set_private_note_controls(state: &mut StateTree, controls: &PrivateNoteControls) {
    let owner = private_note_authority_id();
    if !state.contains(&owner) {
        state.insert(Account::with_balance(owner, 0));
    }
    let mut flags = [0u8; 32];
    flags[0] = 1;
    flags[1] = u8::from(controls.enabled);
    flags[2] = u8::from(controls.shield_paused);
    flags[3] = u8::from(controls.transfer_paused);
    flags[4] = u8::from(controls.unshield_paused);
    state.set_storage(&owner, controls_slot(b"flags"), flags);
    state.set_storage(&owner, controls_slot(b"authority"), controls.authority.0);
}

/// Store the v9 fork point exactly once. Disjoint from advisory VK rotation records:
/// historical governance messages and old genesis files keep their original roots.
pub fn set_v9_activation_slot(state: &mut StateTree, slot: u64) -> Result<(), EngineError> {
    let owner = private_note_authority_id();
    let key = controls_slot(b"v9_activation");
    let mut encoded = [0u8; 32];
    encoded[0] = 1; // distinguishes genesis activation from an absent setting
    encoded[1..9].copy_from_slice(&slot.to_le_bytes());
    let existing = state.get_storage(&owner, &key);
    if existing == encoded {
        return Ok(());
    }
    if existing != [0; 32] {
        return Err(EngineError::InvalidPayload("private-note v9 activation is immutable".into()));
    }
    if !state.contains(&owner) {
        state.insert(Account::with_balance(owner, 0));
    }
    state.set_storage(&owner, key, encoded);
    Ok(())
}

pub fn private_note_circuit_at(state: &StateTree, slot: u64) -> [u8; 32] {
    // The latest rotation in force at `slot` decides; earlier blocks keep the circuit they had.
    for rotation in vk_rotations(state).iter().rev() {
        if rotation_rank(&rotation.circuit_id).is_some() && slot >= rotation.activation_slot {
            return rotation.circuit_id;
        }
    }
    let value = state.get_storage(&private_note_authority_id(), &controls_slot(b"v9_activation"));
    let activation = u64::from_le_bytes(value[1..9].try_into().expect("eight bytes"));
    if value[0] == 1 && slot >= activation {
        PRIVATE_NOTE_V9_CIRCUIT_ID
    } else {
        PRIVATE_NOTE_ZKACE_STARK_CIRCUIT_ID
    }
}

pub fn check_private_note_circuit(
    state: &StateTree, op: &PrivateNoteOp, slot: u64,
) -> Result<(), EngineError> {
    let proof = match op {
        PrivateNoteOp::Shield(shield) => {
            if !private_note_proofs_available() {
                return Err(EngineError::InvalidPayload(
                    "Shield requires a confidentiality-safe private-note spend verifier".into(),
                ));
            }
            // The node encodes a Shield's opening itself. Under PNS10 it has
            // one encoding, as the circuit's public inputs do: otherwise an
            // admitted asset id with a word FF FF FF 7F would mint notes of
            // the id with 00 00 00 00 in that word.
            if ace_private_note::circuit_has_canonical_amounts(&private_note_circuit_at(state, slot))
                && ![shield.asset_id.0, shield.owner_commitment, shield.rho, shield.rseed]
                    .iter()
                    .all(ace_private_note::bytes32_is_canonical)
            {
                return Err(EngineError::InvalidPayload(
                    "Shield opening is not canonically encodable: a 32-bit word has all low 31 \
                     bits set, which is zero in M31"
                        .into(),
                ));
            }
            return Ok(());
        }
        PrivateNoteOp::Transfer(op)
        | PrivateNoteOp::Settlement(op)
        | PrivateNoteOp::Issue(op) => &op.proof,
        PrivateNoteOp::Unshield(op) => &op.proof,
    };
    if proof.circuit_id != private_note_circuit_at(state, slot) {
        return Err(EngineError::InvalidPayload("inactive private-note circuit for this block".into()));
    }
    Ok(())
}

/// Private-note circuit / VK rotation (scaffolding).
///
/// Activation is recorded on-chain; clients must refuse proofs against the new
/// `circuit_id` until `activation_slot`. [`private_note_circuit_at`] honours a
/// rotation to a circuit of [`ROTATION_SEQUENCE`]; any other id stays a signal
/// only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PendingVkRotation {
    pub circuit_id: [u8; 32],
    pub activation_slot: u64,
}

/// Circuits a rotation can switch to, in the only order they may follow one
/// another. A new circuit is appended at the end.
const ROTATION_SEQUENCE: [[u8; 32]; 3] = [
    PRIVATE_NOTE_V10_CIRCUIT_ID,
    PRIVATE_NOTE_V11_CIRCUIT_ID,
    PRIVATE_NOTE_V12_CIRCUIT_ID,
];

fn rotation_rank(circuit_id: &[u8; 32]) -> Option<usize> {
    ROTATION_SEQUENCE.iter().position(|c| c == circuit_id)
}

/// Storage keys of the `index`-th rotation record. The first keeps the keys of
/// the single PNS10 rotation, so a chain that recorded it reads it unchanged.
fn rotation_keys(index: usize) -> ([u8; 32], [u8; 32]) {
    if index == 0 {
        return (controls_slot(b"vk_circuit"), controls_slot(b"vk_slot"));
    }
    let suffix = (index as u64).to_le_bytes();
    (
        controls_slot(&[b"vk_circuit".as_slice(), &suffix].concat()),
        controls_slot(&[b"vk_slot".as_slice(), &suffix].concat()),
    )
}

/// Every recorded rotation, oldest first.
fn vk_rotations(state: &StateTree) -> Vec<PendingVkRotation> {
    let owner = private_note_authority_id();
    let mut records = Vec::new();
    loop {
        let (circuit_key, slot_key) = rotation_keys(records.len());
        let circuit = state.get_storage(&owner, &circuit_key);
        if circuit == [0u8; 32] {
            return records;
        }
        let slot_bytes = state.get_storage(&owner, &slot_key);
        let mut le = [0u8; 8];
        le.copy_from_slice(&slot_bytes[..8]);
        records.push(PendingVkRotation {
            circuit_id: circuit,
            activation_slot: u64::from_le_bytes(le),
        });
    }
}

/// The most recently recorded rotation.
pub fn pending_vk_rotation(state: &StateTree) -> Option<PendingVkRotation> {
    vk_rotations(state).pop()
}

/// Record a rotation.
///
/// Rotations to circuits of [`ROTATION_SEQUENCE`] are append-only. After one
/// is recorded, a new record must name a later circuit of the sequence, from a
/// slot no earlier than the latest record's; moving, cancelling or reverting a
/// switch would let an earlier circuit back in. An
/// identical resubmission of the latest record is a no-op. Until a sequence
/// circuit is recorded, a record naming any other id is a signal and may be
/// overwritten.
pub fn schedule_vk_rotation(
    state: &mut StateTree,
    circuit_id: [u8; 32],
    activation_slot: u64,
) -> Result<(), EngineError> {
    if circuit_id == [0u8; 32] {
        return Err(EngineError::InvalidPayload(
            "PrivateNoteScheduleVkRotation: circuit_id must be non-zero".into(),
        ));
    }
    let requested = PendingVkRotation { circuit_id, activation_slot };
    let records = vk_rotations(state);
    let index = match records.last() {
        Some(latest) if *latest == requested => return Ok(()),
        Some(latest) => match rotation_rank(&latest.circuit_id) {
            Some(latest_rank) => {
                if !rotation_rank(&circuit_id).is_some_and(|rank| rank > latest_rank)
                    || activation_slot < latest.activation_slot
                {
                    return Err(EngineError::InvalidPayload(
                        "private-note circuit rotation is append-only: a new rotation must name a later circuit from a slot no earlier than the latest rotation"
                            .into(),
                    ));
                }
                records.len()
            }
            None => 0,
        },
        None => 0,
    };
    let owner = private_note_authority_id();
    if !state.contains(&owner) {
        state.insert(Account::with_balance(owner, 0));
    }
    let (circuit_key, slot_key) = rotation_keys(index);
    state.set_storage(&owner, circuit_key, circuit_id);
    let mut slot_bytes = [0u8; 32];
    slot_bytes[..8].copy_from_slice(&activation_slot.to_le_bytes());
    state.set_storage(&owner, slot_key, slot_bytes);
    Ok(())
}

/// Admit a canonical asset into the confidential pool.
///
/// An asset must not be shieldable until a transparent ledger and a supply
/// invariant stand behind it: shielding moves value into an escrow the pool
/// controls, and without accounting on the other side the asset's total supply
/// stops reconciling. Admission is therefore a deliberate consensus act, and
/// the registry starts empty - including for native ACE.
///
/// Native ACE debits [`Account::balance`] on shield; other admitted assets debit
/// per-user storage under [`pn_user_asset_balance_slot`]. Both credit transparent
/// escrow under [`private_note_authority_id`].
pub fn admit_private_asset(
    state: &mut StateTree,
    asset: PrivateAssetId,
    admitted: bool,
) -> Result<(), EngineError> {
    let owner = private_note_authority_id();
    if !state.contains(&owner) {
        state.insert(Account::with_balance(owner, 0));
    }
    let was = is_private_asset_admitted(state, asset);
    let mut value = [0u8; 32];
    value[0] = u8::from(admitted);
    state.set_storage(&owner, admitted_asset_slot(&asset), value);
    if was != admitted {
        // Kept here rather than at the caller so the count cannot drift from
        // the flags it summarises.
        let count = admitted_private_asset_count(state);
        let next = if admitted {
            count.saturating_add(1)
        } else {
            count.saturating_sub(1)
        };
        let mut encoded = [0u8; 32];
        encoded[..8].copy_from_slice(&next.to_le_bytes());
        state.set_storage(&owner, admitted_asset_count_slot(), encoded);
    }
    Ok(())
}

fn admitted_asset_count_slot() -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"ace:private-note:admitted-asset-count:v1");
    hasher.finalize().into()
}

/// How many assets the confidential pool currently admits.
///
/// Maintained inside [`admit_private_asset`] rather than derived by scanning,
/// because the per-asset flags are storage keys and cannot be enumerated. It
/// gated admitting a second asset while a transfer's asset label was unproven;
/// the statement now names the asset, so the gate is gone and this is left as
/// an operator-visible count.
pub fn admitted_private_asset_count(state: &StateTree) -> u64 {
    let raw = state.get_storage(&private_note_authority_id(), &admitted_asset_count_slot());
    u64::from_le_bytes(raw[..8].try_into().unwrap_or([0u8; 8]))
}

pub fn is_private_asset_admitted(state: &StateTree, asset: PrivateAssetId) -> bool {
    state.get_storage(&private_note_authority_id(), &admitted_asset_slot(&asset))[0] == 1
}

fn admitted_asset_slot(asset: &PrivateAssetId) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"ace:private-note:admitted-asset:v1:");
    hasher.update(asset.0);
    hasher.finalize().into()
}

fn pn_escrow_balance_slot(asset: &PrivateAssetId) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"ace:private-note:escrow-balance:v1:");
    hasher.update(asset.0);
    hasher.finalize().into()
}

fn pn_user_asset_balance_slot(asset: &PrivateAssetId) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"ace:private-note:user-asset-balance:v1:");
    hasher.update(asset.0);
    hasher.finalize().into()
}

/// How many past note roots stay valid as spend anchors.
///
/// A wallet proves against the tip it can see, then has to survive until its
/// transaction is included. Every commitment appended in between — anyone's
/// shield, anyone's transfer — moves the root. Without a window a spend is
/// invalidated by any note that lands ahead of it, which caps the pool at one
/// commitment-appending transaction per block and lets anyone who can influence
/// ordering fail every confidential spend by placing a shield in front of them.
///
/// Measured in appended notes rather than blocks, because that is the event
/// that actually moves the root, and because recording it inside the append
/// keeps any future execution path from forgetting to.
pub const PRIVATE_NOTE_ANCHOR_WINDOW: u64 = 4096;

fn note_anchor_ring_slot(index: u64) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"ace:private-note:anchor-ring:v1:");
    hasher.update((index % PRIVATE_NOTE_ANCHOR_WINDOW).to_le_bytes());
    hasher.finalize().into()
}

/// Keyed by the root itself, so recognising an anchor is one lookup rather than
/// a walk of the window.
fn note_anchor_seen_slot(root: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"ace:private-note:anchor-seen:v1:");
    hasher.update(root);
    hasher.finalize().into()
}

fn note_anchor_head_slot() -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"ace:private-note:anchor-head:v1");
    hasher.finalize().into()
}

/// Record the note root as a spend anchor, evicting the oldest past the window.
///
/// Called once per operation, after its outputs are appended, rather than once
/// per append. `private_note_root` rebuilds the tree on every call, so recording
/// per append would double that cost for a two-output spend; and the roots worth
/// anchoring to are exactly the ones a wallet can observe, which are the ones a
/// transaction leaves behind. A mid-transaction root is never served to anyone.
///
/// Every operation that appends must call this, and each one has a test that
/// fails if it stops.
fn record_note_anchor(state: &mut StateTree) {
    ensure_private_note_authority_account(state);
    let owner = private_note_authority_id();
    let root = state.private_note_root();
    let head = read_u64_storage(state, &owner, &note_anchor_head_slot());

    if head >= PRIVATE_NOTE_ANCHOR_WINDOW {
        let evicted_seq = head - PRIVATE_NOTE_ANCHOR_WINDOW;
        let evicted = state.get_storage(&owner, &note_anchor_ring_slot(evicted_seq));
        // Only clear the entry this eviction actually owns. Roots are unique
        // per leaf count so a re-record cannot happen, and checking makes that
        // assumption fail safe instead of silently un-anchoring a live root.
        if read_u64_storage(state, &owner, &note_anchor_seen_slot(&evicted)) == evicted_seq + 1 {
            state.set_storage(&owner, note_anchor_seen_slot(&evicted), [0u8; 32]);
        }
    }

    state.set_storage(&owner, note_anchor_ring_slot(head), root);
    write_u64_storage(state, &owner, note_anchor_seen_slot(&root), head + 1);
    write_u64_storage(state, &owner, note_anchor_head_slot(), head + 1);
}

/// Whether a spend may be proved against `root`.
///
/// Membership under an older root is still membership: the tree is append-only,
/// so a note proved against a past root is in the current one too. Nothing about
/// double spending relies on the anchor — that is the live nullifier set, which
/// an old anchor cannot rewind.
pub fn is_recognized_note_anchor(state: &StateTree, root: &[u8; 32]) -> bool {
    read_u64_storage(
        state,
        &private_note_authority_id(),
        &note_anchor_seen_slot(root),
    ) != 0
}

/// The root a spend says it was proved against.
///
/// Every input must name the same one: a spend proved against two different
/// trees is not a spend anyone can check.
fn spend_anchor(
    inputs: &[ace_runtime::types::private_note::PrivateInput],
) -> Result<[u8; 32], EngineError> {
    let Some(first) = inputs.first() else {
        return Err(EngineError::InvalidPayload(
            "a private-note spend must consume at least one note".into(),
        ));
    };
    if inputs
        .iter()
        .any(|input| input.merkle_root != first.merkle_root)
    {
        return Err(EngineError::InvalidPayload(
            "PrivateNote inputs disagree about the anchor they were proved against".into(),
        ));
    }
    Ok(first.merkle_root)
}

/// Resolve and authorise the anchor a spend names, before its proof is checked.
pub(crate) fn checked_spend_anchor_for_block(
    state: &StateTree,
    inputs: &[ace_runtime::types::private_note::PrivateInput],
) -> Result<[u8; 32], EngineError> {
    checked_spend_anchor(state, inputs)
}

fn checked_spend_anchor(
    state: &StateTree,
    inputs: &[ace_runtime::types::private_note::PrivateInput],
) -> Result<[u8; 32], EngineError> {
    let anchor = spend_anchor(inputs)?;
    if !is_recognized_note_anchor(state, &anchor) {
        return Err(EngineError::InvalidPayload(
            "PrivateNote spend is anchored to a note root outside the accepted window".into(),
        ));
    }
    Ok(anchor)
}

fn read_u64_storage(state: &StateTree, owner: &AccountId, slot: &[u8; 32]) -> u64 {
    let value = state.get_storage(owner, slot);
    u64::from_le_bytes(value[0..8].try_into().expect("32-byte slot"))
}

fn write_u64_storage(
    state: &mut StateTree,
    owner: &AccountId,
    slot: [u8; 32],
    value: u64,
) -> ([u8; 32], [u8; 32]) {
    let old_value = state.get_storage(owner, &slot);
    let mut new_value = [0u8; 32];
    new_value[0..8].copy_from_slice(&value.to_le_bytes());
    state.set_storage(owner, slot, new_value);
    (old_value, new_value)
}

fn ensure_private_note_authority_account(state: &mut StateTree) {
    let owner = private_note_authority_id();
    if !state.contains(&owner) {
        state.insert(Account::with_balance(owner, 0));
    }
}

/// Transparent escrow balance held under [`private_note_authority_id`] for an admitted asset.
pub fn pn_escrow_balance(state: &StateTree, asset: PrivateAssetId) -> u64 {
    read_u64_storage(
        state,
        &private_note_authority_id(),
        &pn_escrow_balance_slot(&asset),
    )
}

/// Transparent supply view for an admitted private-note asset.
///
/// Escrow must equal the cumulative shielded amount tracked on the transparent
/// side. Consensus already updates both on shield/unshield edges; this helper
/// exposes the invariant for readiness checks and audits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PrivateNoteSupplySnapshot {
    pub escrow_balance: u64,
    pub shielded_supply: u64,
}

fn pn_shielded_supply_slot(asset: &PrivateAssetId) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"ace:private-note:shielded-supply:v1:");
    hasher.update(asset.0);
    hasher.finalize().into()
}

/// Cumulative value moved into the pool for `asset` (shield − unshield).
pub fn pn_shielded_supply(state: &StateTree, asset: PrivateAssetId) -> u64 {
    read_u64_storage(
        state,
        &private_note_authority_id(),
        &pn_shielded_supply_slot(&asset),
    )
}

fn write_pn_shielded_supply(
    state: &mut StateTree,
    asset: PrivateAssetId,
    value: u64,
) -> ([u8; 32], [u8; 32]) {
    ensure_private_note_authority_account(state);
    write_u64_storage(
        state,
        &private_note_authority_id(),
        pn_shielded_supply_slot(&asset),
        value,
    )
}

/// Escrow and shielded-supply counters for an admitted asset.
pub fn pn_supply_snapshot(state: &StateTree, asset: PrivateAssetId) -> PrivateNoteSupplySnapshot {
    PrivateNoteSupplySnapshot {
        escrow_balance: pn_escrow_balance(state, asset),
        shielded_supply: pn_shielded_supply(state, asset),
    }
}

/// Fail closed when transparent escrow and the shielded-supply counter diverge.
pub fn assert_pn_supply_consistent(
    state: &StateTree,
    asset: PrivateAssetId,
) -> Result<(), EngineError> {
    let snap = pn_supply_snapshot(state, asset);
    if snap.escrow_balance != snap.shielded_supply {
        return Err(EngineError::InvalidPayload(format!(
            "private-note supply invariant broken for asset: escrow={} shielded={}",
            snap.escrow_balance, snap.shielded_supply
        )));
    }
    Ok(())
}

/// Preconditions for opening the confidential pool.
///
/// Every field is derived from something actually checkable — a build feature,
/// the deployed circuit id, or live state. Nothing here is hardcoded `true`: a
/// checklist that always reports ready is worse than no checklist, because it
/// reads like evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrivateNotePoolReadiness {
    /// This build carries a real proof verifier.
    ///
    /// Without `stark`, [`StatementGatePrivateNoteProofVerifier`] refuses every
    /// Transfer and Unshield. That is harmless while the pool is closed — it is
    /// unreachable — but an open pool turns it into a consensus fork against
    /// every node that does verify.
    pub proof_verifier_available: bool,
    /// The deployed circuit id binds `transparent_destination` (PNS02 or later),
    /// so an Unshield cannot be re-pointed after proving.
    pub unshield_destination_bound: bool,
    /// Native ACE escrow reconciles with the shielded-supply counter.
    pub native_supply_consistent: bool,
    /// Controls currently refuse the pool.
    pub controls_closed: bool,
}

impl PrivateNotePoolReadiness {
    /// Whether the pool is open *and* every precondition for opening it holds.
    pub fn all_clear(&self) -> bool {
        self.may_open().is_ok() && !self.controls_closed
    }

    /// Preconditions for *opening* the pool.
    ///
    /// Deliberately independent of `controls_closed`: this answers "may it be
    /// opened", which is what genesis and startup need to decide.
    pub fn may_open(&self) -> Result<(), EngineError> {
        if !self.proof_verifier_available {
            return Err(EngineError::InvalidPayload(
                "refusing to open the private-note pool: this build has no private-note proof \
                 verifier available with witness confidentiality, so Transfer/Unshield cannot redeem deposits"
                    .into(),
            ));
        }
        if !self.unshield_destination_bound {
            return Err(EngineError::InvalidPayload(
                "refusing to open the private-note pool: the deployed circuit id does not bind \
                 transparent_destination (needs PNS02 or later)"
                    .into(),
            ));
        }
        if !self.native_supply_consistent {
            return Err(EngineError::InvalidPayload(
                "refusing to open the private-note pool: native ACE escrow and the shielded \
                 supply counter disagree"
                    .into(),
            ));
        }
        Ok(())
    }
}

/// Whether the deployed private-note circuit id binds `transparent_destination`.
///
/// PNS02 introduced the binding and later ids keep it, so this compares the
/// version byte numerically rather than matching one exact id.
fn unshield_destination_is_circuit_bound() -> bool {
    let id = ace_runtime::types::private_note::PRIVATE_NOTE_ZKACE_STARK_CIRCUIT_ID;
    id[..3] == *b"PNS" && id[3] >= 0x02
}

/// Feature presence alone does not establish that the proof backend can redeem a note.
pub const fn private_note_proofs_available() -> bool {
    #[cfg(feature = "stark")]
    { zk_ace::stwo::private_note_prover::private_note_proofs_available() }
    #[cfg(not(feature = "stark"))]
    { false }
}

/// Evaluate the pool-opening preconditions against live state.
pub fn private_note_pool_readiness(state: &StateTree) -> PrivateNotePoolReadiness {
    let controls = private_note_controls(state).unwrap_or_default();
    PrivateNotePoolReadiness {
        proof_verifier_available: private_note_proofs_available(),
        unshield_destination_bound: unshield_destination_is_circuit_bound(),
        native_supply_consistent: assert_pn_supply_consistent(state, PrivateAssetId::NATIVE_ACE)
            .is_ok(),
        controls_closed: !controls.enabled,
    }
}

/// Validate controls *and*, when they open the pool, the preconditions for
/// opening it. Genesis and node startup both go through here.
///
/// `opened_under` is the domain of the genesis or controls transaction that
/// sets `controls` and the slot it executes in (the block slot, 0 at genesis);
/// a restart passes `None`, since a block or genesis already accepted them.
/// Opening then also needs PNS10 in force at the execution slot, the slot
/// spends select their circuit by: the earlier circuits accept an amount or
/// public bytes32 word whose low 31 bits are all ones, zero in M31, so one note
/// can be spent twice or for more than it holds. The signed slot
/// may precede the block slot, so it could open the pool before the rotation.
/// The testnet opened its pool at genesis before that rule, so it applies
/// there from the 2026-11-20 rules.
pub fn ensure_private_note_controls_openable(
    state: &StateTree,
    controls: &PrivateNoteControls,
    opened_under: Option<(&ace_runtime::types::attestation::Domain, u64)>,
) -> Result<(), EngineError> {
    validate_private_note_controls(controls)?;
    if controls.enabled {
        private_note_pool_readiness(state).may_open()?;
        if let Some((domain, execution_slot)) = opened_under {
            if ace_runtime::config::rules_2026_11_20_active(domain)
                && !ace_private_note::circuit_has_canonical_amounts(&private_note_circuit_at(
                    state,
                    execution_slot,
                ))
            {
                return Err(EngineError::InvalidPayload(
                    "refusing to open the private-note pool: circuit PNS10 or later is not in \
                     force at this slot (schedule its rotation first)"
                        .into(),
                ));
            }
        }
    }
    Ok(())
}

/// Credit a user's transparent balance available for shielding a non-native asset.
///
/// Native ACE continues to settle against [`Account::balance`]; other admitted assets
/// debit this per-user storage on shield and credit it on unshield.
pub fn credit_pn_user_asset_balance(
    state: &mut StateTree,
    owner: AccountId,
    asset: PrivateAssetId,
    amount: u64,
) -> Result<(), EngineError> {
    if amount == 0 {
        return Ok(());
    }
    if !state.contains(&owner) {
        state.insert(Account::with_balance(owner, 0));
    }
    let slot = pn_user_asset_balance_slot(&asset);
    let have = read_u64_storage(state, &owner, &slot);
    let new = have
        .checked_add(amount)
        .ok_or(EngineError::BalanceOverflow {
            balance: have,
            amount,
        })?;
    write_u64_storage(state, &owner, slot, new);
    Ok(())
}

pub fn pn_user_asset_balance(state: &StateTree, owner: AccountId, asset: PrivateAssetId) -> u64 {
    read_u64_storage(state, &owner, &pn_user_asset_balance_slot(&asset))
}

/// Fail-closed admission check applied before any private-note state change.
pub fn check_private_note_enabled(
    state: &StateTree,
    op: &PrivateNoteOp,
) -> Result<(), EngineError> {
    // Local denset only: honor the env toggle without writing consensus controls.
    #[cfg(all(feature = "devnet", not(test)))]
    if std::env::var("ACE_PRIVATE_NOTE_OPEN_FOR_TEST").as_deref() == Ok("1")
        && std::env::var("ACE_PUBLIC_NETWORK").as_deref() != Ok("1")
    {
        return Ok(());
    }
    let controls = private_note_controls(state).unwrap_or_default();
    if !controls.enabled {
        return Err(EngineError::InvalidPayload(
            "private notes are disabled by consensus until a proof verifier is configured".into(),
        ));
    }
    let paused = match op {
        PrivateNoteOp::Shield(_) => controls.shield_paused,
        PrivateNoteOp::Transfer(_) | PrivateNoteOp::Settlement(_) | PrivateNoteOp::Issue(_) => {
            controls.transfer_paused
        }
        PrivateNoteOp::Unshield(_) => controls.unshield_paused,
    };
    if paused {
        return Err(EngineError::InvalidPayload(
            "private note operation is paused by consensus".into(),
        ));
    }
    let asset = match op {
        PrivateNoteOp::Shield(op) => op.asset_id,
        PrivateNoteOp::Transfer(op)
        | PrivateNoteOp::Settlement(op)
        | PrivateNoteOp::Issue(op) => op.asset_id,
        PrivateNoteOp::Unshield(op) => op.asset_id,
    };
    if !is_private_asset_admitted(state, asset) {
        return Err(EngineError::InvalidPayload(format!(
            "asset {} is not admitted to the confidential pool",
            hex_id(&asset)
        )));
    }
    Ok(())
}

fn hex_id(asset: &PrivateAssetId) -> String {
    asset.0.iter().map(|b| format!("{b:02x}")).collect()
}

/// Real private-note proof verifier supplied by the node/prover integration.
///
/// Implementations must verify note membership, nullifier correctness, output
/// commitment correctness, amount conservation, and public bridge amounts. The
/// engine only performs deterministic state checks around an accepted proof.
pub trait PrivateNoteProofVerifier {
    /// Verify one spend against the statement consensus derived for it.
    ///
    /// The operation itself is deliberately not passed in. A verifier that
    /// received it could check the proof against fields other than the ones
    /// consensus acts on - most importantly the transparent destination.
    fn verify_private_note(
        &self,
        public: &PrivateNotePublicInputs,
        proof: &PrivateNoteProof,
    ) -> Result<(), String>;

    fn verify_private_note_batch(
        &self,
        requests: &[PrivateNoteProofRequest<'_>],
    ) -> Result<(), String> {
        for request in requests {
            self.verify_private_note(&request.public, request.proof)?;
        }
        Ok(())
    }
}

/// One spend awaiting verification against a stable anchor root.
///
/// The executor builds these before applying any private-note state change,
/// enabling batch verification. Proving remains outside validator execution.
pub struct PrivateNoteProofRequest<'a> {
    pub tx_hash: [u8; 32],
    pub public: PrivateNotePublicInputs,
    pub proof: &'a PrivateNoteProof,
}

/// Fail-closed verifier. Every path uses this until a real one is wired in.
pub struct RejectingPrivateNoteProofVerifier;

impl PrivateNoteProofVerifier for RejectingPrivateNoteProofVerifier {
    fn verify_private_note(
        &self,
        _public: &PrivateNotePublicInputs,
        _proof: &PrivateNoteProof,
    ) -> Result<(), String> {
        Err("private note proof verifier is not configured".into())
    }
}

/// Validates the public statement's role binding, then refuses the proof.
///
/// The fail-closed wire for builds that carry no prover or verifier: it
/// exercises the statement surface a STARK is bound against and stops short of
/// the cryptography. Every refusal names the statement rule that failed first,
/// so a malformed operation is distinguishable from a well-formed one that
/// simply cannot be verified here.
pub struct StatementGatePrivateNoteProofVerifier;

/// The name this gate carried while digest chaining was the open gap.
///
/// Kept because it is what existing wiring names. It is the same fail-closed
/// gate; the gap it was named for is closed, and
/// [`ZkAceStarkPrivateNoteProofVerifier`] is what actually verifies.
#[deprecated(
    note = "digests chain and the statement binds; use ZkAceStarkPrivateNoteProofVerifier to \
            verify, or StatementGatePrivateNoteProofVerifier to refuse"
)]
pub struct DigestChainingPrivateNoteProofVerifier;

/// Validate the consensus-visible statement rules that any future verifier must
/// check before accepting a proof. Returns `Ok(())` only when kind / boundary /
/// amount / padding are mutually consistent.
pub fn validate_public_role_binding(public: &PrivateNotePublicInputs) -> Result<(), String> {
    let inputs = public
        .input_count()
        .ok_or_else(|| "private-note nullifier padding is not canonical".to_string())?;
    let outputs = public
        .output_count()
        .ok_or_else(|| "private-note commitment padding is not canonical".to_string())?;
    if inputs == 0 {
        return Err("private-note spend requires at least one nullifier".into());
    }
    // Both kinds name the asset they move. A transfer used to be required to
    // omit it, on the reading that it shares one anonymity set across assets —
    // but the asset is a public field of the operation either way, so the set
    // never existed, and omitting it left a label the proof did not cover while
    // consensus used it to choose whose escrow paid the fee.
    if public.boundary_asset == [0u8; 32] {
        return Err("private-note spend must name the asset it moves".into());
    }
    match public.kind {
        SpendKind::Transfer | SpendKind::Settlement | SpendKind::Issue => {
            if outputs == 0 {
                return Err("private-note transfer requires at least one output".into());
            }
            if public.public_amount != 0 {
                return Err("private-note transfer must have public_amount == 0".into());
            }
            if public.transparent_destination != [0u8; 32] {
                return Err("private-note transfer must omit transparent_destination".into());
            }
        }
        SpendKind::Unshield => {
            if public.public_amount == 0 {
                return Err("private-note unshield requires non-zero public_amount".into());
            }
            if public.transparent_destination == [0u8; 32] {
                return Err("private-note unshield must name transparent_destination".into());
            }
        }
    }
    Ok(())
}

impl PrivateNoteProofVerifier for StatementGatePrivateNoteProofVerifier {
    fn verify_private_note(
        &self,
        public: &PrivateNotePublicInputs,
        proof: &PrivateNoteProof,
    ) -> Result<(), String> {
        validate_statement_shape(public, proof)?;
        Err("private-note proof verification is not configured on this build".into())
    }
}

#[allow(deprecated)]
impl PrivateNoteProofVerifier for DigestChainingPrivateNoteProofVerifier {
    fn verify_private_note(
        &self,
        public: &PrivateNotePublicInputs,
        proof: &PrivateNoteProof,
    ) -> Result<(), String> {
        StatementGatePrivateNoteProofVerifier.verify_private_note(public, proof)
    }
}

/// Everything checkable about a statement and its proof envelope before any
/// cryptography runs.
///
/// Shared by the fail-closed gate and the accepting verifier so the two cannot
/// diverge: a refusal from one has to mean the same thing as a refusal from
/// the other, or the gate stops being a rehearsal for the real path.
fn validate_statement_shape(
    public: &PrivateNotePublicInputs,
    proof: &PrivateNoteProof,
) -> Result<(), String> {
    validate_public_role_binding(public)?;
    if proof.system != PrivateNoteProofSystem::ZkAceCircleStark {
        return Err("unsupported private-note proof system".into());
    }
    if !supported_private_note_circuit(&proof.circuit_id) {
        // Pinned by consensus: a transaction that could name its circuit could
        // name a statement nobody agreed to verify.
        return Err("unsupported private-note circuit_id".into());
    }
    if proof.batch_id.is_some() {
        // Batch proofs share one statement commitment, which this path does
        // not compute. Accepting one here would verify a single-spend
        // statement against a proof about several.
        return Err("batched private-note proofs are not verifiable on this path".into());
    }
    if proof.proof.len() > PRIVATE_NOTE_MAX_PROOF_BYTES {
        return Err(format!(
            "private-note proof exceeds {PRIVATE_NOTE_MAX_PROOF_BYTES} bytes"
        ));
    }
    Ok(())
}

/// Verifies a private-note spend against the ZK-ACE Circle STARK circuit.
///
/// # What acceptance means
///
/// The proof satisfies the whole private-note AIR - the Poseidon roles ran and
/// chain, each spent note's path climbs to the anchor, the amounts conserve
/// within 64 bits - and it was produced for *this* statement: the note root,
/// both nullifiers, both output commitments, the fee, the public amount, and
/// `transparent_destination` are bound (Fiat–Shamir of the statement + AIR
/// block 9 for fields with witness columns).
///
/// # What it does not mean
///
/// Role-binding checks still run first so a malformed statement is refused by
/// name: transfers omit destination and boundary asset; unshields name both.
/// `kind` and `boundary_asset` are circuit-bound as before. The verifier is
/// not handed the operation: a verifier that could see the operation could
/// check the proof against fields other than the ones consensus derived.
///
/// Nor does it mean the spend is applicable. Whether each nullifier is
/// unspent, whether the anchor is the current note root, and whether the asset
/// is admitted are state facts the executor checks around this call.
///
/// # Arity
///
/// The circuit is fixed at two inputs and two outputs. Unused slots are filled
/// with indistinguishable dummy notes that still retire nullifiers and output
/// commitments, so zero-padding in the statement is refused. A spend whose
/// public inputs leave canonical zero slots cannot be proven.
#[cfg(feature = "stark")]
pub struct ZkAceStarkPrivateNoteProofVerifier;

#[cfg(feature = "stark")]
impl PrivateNoteProofVerifier for ZkAceStarkPrivateNoteProofVerifier {
    fn verify_private_note(
        &self,
        public: &PrivateNotePublicInputs,
        proof: &PrivateNoteProof,
    ) -> Result<(), String> {
        use ace_runtime::types::private_note::PrivateNoteProofSystem;

        validate_statement_shape(public, proof)?;

        if public
            .nullifiers
            .iter()
            .any(|nullifier| *nullifier == [0u8; 32])
        {
            return Err(
                "zero nullifier padding is not allowed; unused input slots must be \
                 indistinguishable dummies with real nullifiers"
                    .into(),
            );
        }
        if public
            .output_commitments
            .iter()
            .any(|commitment| *commitment == [0u8; 32])
        {
            return Err(
                "zero commitment padding is not allowed; unused output slots must be \
                 indistinguishable dummies with real commitments"
                    .into(),
            );
        }
        if public.input_count().is_none() || public.output_count().is_none() {
            return Err("non-canonical nullifier or commitment padding".into());
        }
        if proof.system != PrivateNoteProofSystem::ZkAceCircleStark {
            return Err("unsupported private note proof system".into());
        }
        if !supported_private_note_circuit(&proof.circuit_id) {
            return Err("unsupported private note circuit_id".into());
        }
        if proof.proof.is_empty() {
            return Err("empty private note proof".into());
        }

        if public.output_delivery.is_some()
            != ace_private_note::circuit_binds_output_delivery(&proof.circuit_id)
        {
            return Err("private note delivery binding does not match circuit version".into());
        }
        let circuit_pi = protocol_pi_to_circuit(public, &proof.circuit_id);
        match zk_ace::stwo::private_note_prover::verify_private_note(&proof.proof, &circuit_pi) {
            Ok(true) => Ok(()),
            Ok(false) => Err("private-note proof verification returned no result".into()),
            Err(e) => Err(format!("private-note proof rejected: {e}")),
        }
    }

    /// Parallel independent STARK verifies against the shared note root.
    fn verify_private_note_batch(
        &self,
        requests: &[PrivateNoteProofRequest<'_>],
    ) -> Result<(), String> {
        use rayon::prelude::*;

        requests
            .par_iter()
            .map(|request| self.verify_private_note(&request.public, request.proof))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(())
    }
}

/// Alias used by the embedded-wallet VC branch.
#[cfg(feature = "stark")]
pub type ZkAcePrivateNoteProofVerifier = ZkAceStarkPrivateNoteProofVerifier;

/// Fill the private-note STARK preprocessed-root cache before consensus starts.
#[cfg(feature = "stark")]
pub fn warmup_private_note_stark_verifier() {
    zk_ace::stwo::private_note_prover::warmup_private_note_verifier();
}

#[cfg(feature = "stark")]
fn protocol_pi_to_circuit(
    public: &PrivateNotePublicInputs,
    circuit_id: &[u8; 32],
) -> zk_ace::stwo::private_note::PrivateNotePublicInputs {
    use stwo::core::fields::m31::M31;
    use zk_ace::stwo::types::{bytes_to_elements, u64_to_domain_elements};

    zk_ace::stwo::private_note::PrivateNotePublicInputs {
        output_delivery: public.output_delivery,
        canonical_amounts: ace_private_note::circuit_has_canonical_amounts(circuit_id),
        two_bit_outflow_carry: ace_private_note::circuit_has_two_bit_outflow_carry(circuit_id),
        instrument_settlement: ace_private_note::circuit_settles_instrument(circuit_id),
        kind: M31(public.kind as u8 as u32),
        boundary_asset: bytes_to_elements(&public.boundary_asset),
        note_root: bytes_to_elements(&public.note_root),
        nullifiers: std::array::from_fn(|i| bytes_to_elements(&public.nullifiers[i])),
        output_commitments: std::array::from_fn(|i| {
            bytes_to_elements(&public.output_commitments[i])
        }),
        fee: u64_to_domain_elements(public.fee),
        public_amount: u64_to_domain_elements(public.public_amount),
        transparent_destination: bytes_to_elements(&public.transparent_destination),
        policy_pseudonym: bytes_to_elements(&public.policy_pseudonym),
        attribute_gate: bytes_to_elements(&public.attribute_gate),
        policy_epoch: u64_to_domain_elements(public.policy_epoch),
        operation_class: M31(public.operation_class),
        trusted_issuer_root: bytes_to_elements(&public.trusted_issuer_root),
    }
}

pub fn execute_private_note_op(
    state: &mut StateTree,
    sender: AccountId,
    tx_hash: [u8; 32],
    op: PrivateNoteOp,
    verifier: &dyn PrivateNoteProofVerifier,
    at_slot: u64,
) -> Result<Vec<StateChange>, EngineError> {
    let snapshot = state.snapshot();
    let result = (|| {
        check_private_note_enabled(state, &op)?;
        check_private_note_circuit(state, &op, at_slot)?;
        op.validate_shape()
            .map_err(|e| EngineError::InvalidPayload(format!("PrivateNote shape: {e}")))?;

        match op {
            PrivateNoteOp::Shield(op) => execute_shield(state, sender, op),
            PrivateNoteOp::Transfer(op) => {
                execute_pool_spend(state, tx_hash, op, SpendKind::Transfer, verifier, at_slot)
            }
            PrivateNoteOp::Settlement(op) => {
                execute_pool_spend(state, tx_hash, op, SpendKind::Settlement, verifier, at_slot)
            }
            PrivateNoteOp::Issue(op) => {
                execute_pool_spend(state, tx_hash, op, SpendKind::Issue, verifier, at_slot)
            }
            PrivateNoteOp::Unshield(op) => execute_unshield(state, tx_hash, op, verifier, at_slot),
        }
    })();
    if result.is_err() {
        state.rollback(snapshot);
    }
    result
}

/// Apply a private-note op whose proof was already verified for `note_root`.
///
/// This is the batch path: validators verify proofs once for a group and then
/// only perform deterministic nullifier/commitment state transitions here.
pub fn execute_private_note_op_preverified(
    state: &mut StateTree,
    sender: AccountId,
    tx_hash: [u8; 32],
    op: PrivateNoteOp,
    note_root: [u8; 32],
    at_slot: u64,
) -> Result<Vec<StateChange>, EngineError> {
    let snapshot = state.snapshot();
    let result = (|| {
        check_private_note_enabled(state, &op)?;
        check_private_note_circuit(state, &op, at_slot)?;
        op.validate_shape()
            .map_err(|e| EngineError::InvalidPayload(format!("PrivateNote shape: {e}")))?;

        match op {
            PrivateNoteOp::Shield(op) => execute_shield(state, sender, op),
            PrivateNoteOp::Transfer(op) => {
                execute_pool_spend_preverified(state, tx_hash, op, SpendKind::Transfer, note_root, at_slot)
            }
            PrivateNoteOp::Settlement(op) => execute_pool_spend_preverified(
                state, tx_hash, op, SpendKind::Settlement, note_root, at_slot,
            ),
            PrivateNoteOp::Issue(op) => {
                execute_pool_spend_preverified(state, tx_hash, op, SpendKind::Issue, note_root, at_slot)
            }
            PrivateNoteOp::Unshield(op) => {
                execute_unshield_preverified(state, tx_hash, op, note_root, at_slot)
            }
        }
    })();
    if result.is_err() {
        state.rollback(snapshot);
    }
    result
}

fn execute_shield(
    state: &mut StateTree,
    sender: AccountId,
    op: Shield,
) -> Result<Vec<StateChange>, EngineError> {
    if op.from_idcom != sender.0 {
        return Err(EngineError::InvalidPayload(
            "Shield from_idcom must equal transaction sender".into(),
        ));
    }

    // Reject before touching the transparent balance.  This keeps the hook
    // atomic even when it is called outside the node-level snapshot wrapper.
    if state.private_note_commitment_contains(&op.output.commitment.0) {
        return Err(EngineError::InvalidPayload(
            "PrivateNote commitment already exists".into(),
        ));
    }

    ensure_private_note_authority_account(state);
    let authority = private_note_authority_id();
    let mut changes = Vec::with_capacity(3);

    if op.asset_id.is_native_ace() {
        let account = state
            .get_mut(&sender)
            .ok_or(EngineError::AccountNotFound(sender.0))?;
        if account.balance < op.public_amount {
            return Err(EngineError::InsufficientBalance {
                have: account.balance,
                need: op.public_amount,
            });
        }
        let old_balance = account.balance;
        account.balance -= op.public_amount;
        changes.push(StateChange::BalanceChange {
            account: sender,
            old: old_balance,
            new: account.balance,
        });
    } else {
        let slot = pn_user_asset_balance_slot(&op.asset_id);
        let have = read_u64_storage(state, &sender, &slot);
        if have < op.public_amount {
            return Err(EngineError::InsufficientBalance {
                have,
                need: op.public_amount,
            });
        }
        let (old_value, new_value) =
            write_u64_storage(state, &sender, slot, have - op.public_amount);
        changes.push(StateChange::StorageChange {
            account: sender,
            slot,
            old_value,
            new_value,
        });
    }

    let escrow_slot = pn_escrow_balance_slot(&op.asset_id);
    let escrow_have = read_u64_storage(state, &authority, &escrow_slot);
    let escrow_new =
        escrow_have
            .checked_add(op.public_amount)
            .ok_or(EngineError::BalanceOverflow {
                balance: escrow_have,
                amount: op.public_amount,
            })?;
    let (old_escrow, new_escrow) = write_u64_storage(state, &authority, escrow_slot, escrow_new);
    changes.push(StateChange::StorageChange {
        account: authority,
        slot: escrow_slot,
        old_value: old_escrow,
        new_value: new_escrow,
    });

    let supply_have = pn_shielded_supply(state, op.asset_id);
    let supply_new =
        supply_have
            .checked_add(op.public_amount)
            .ok_or(EngineError::BalanceOverflow {
                balance: supply_have,
                amount: op.public_amount,
            })?;
    let (old_supply, new_supply) = write_pn_shielded_supply(state, op.asset_id, supply_new);
    changes.push(StateChange::StorageChange {
        account: authority,
        slot: pn_shielded_supply_slot(&op.asset_id),
        old_value: old_supply,
        new_value: new_supply,
    });

    let position = state
        .private_note_commitment_append(op.output.commitment.0)
        .map_err(EngineError::InvalidPayload)?;
    changes.push(StateChange::PrivateNoteCommitmentCreated {
        commitment: op.output.commitment.0,
        position,
    });
    record_note_anchor(state);

    Ok(changes)
}

fn execute_pool_spend(
    state: &mut StateTree,
    tx_hash: [u8; 32],
    op: PrivateTransfer,
    kind: SpendKind,
    verifier: &dyn PrivateNoteProofVerifier,
    at_slot: u64,
) -> Result<Vec<StateChange>, EngineError> {
    // The anchor is the root the spend says it was proved against, not the
    // live one. They differ as soon as any note is appended between the wallet
    // reading the tip and the transaction being executed.
    let anchor = checked_spend_anchor(state, &op.inputs)?;
    verifier
        .verify_private_note(&op.public_inputs_as(anchor, kind), &op.proof)
        .map_err(|e| EngineError::InvalidPayload(format!("PrivateNote proof: {e}")))?;

    execute_pool_spend_preverified(state, tx_hash, op, kind, anchor, at_slot)
}

#[cfg_attr(not(test), allow(dead_code))]
fn execute_private_transfer_preverified(
    state: &mut StateTree,
    tx_hash: [u8; 32],
    op: PrivateTransfer,
    note_root: [u8; 32],
    at_slot: u64,
) -> Result<Vec<StateChange>, EngineError> {
    execute_pool_spend_preverified(state, tx_hash, op, SpendKind::Transfer, note_root, at_slot)
}

fn execute_pool_spend_preverified(
    state: &mut StateTree,
    tx_hash: [u8; 32],
    op: PrivateTransfer,
    kind: SpendKind,
    note_root: [u8; 32],
    at_slot: u64,
) -> Result<Vec<StateChange>, EngineError> {
    enforce_vc_attribute_gate(state, op.asset_id, &op.public_inputs_as(note_root, kind), at_slot)?;
    // Same precondition set as Unshield: re-check the recognized-anchor window
    // here so a preverified caller cannot apply a spend against an evicted root.
    check_spend_preconditions(state, &op.inputs, &op.outputs, note_root)?;

    let mut changes = Vec::new();
    for input in &op.inputs {
        if !state.private_note_nullifier_consume(input.nullifier.0, tx_hash) {
            return Err(EngineError::InvalidPayload(
                "PrivateNote nullifier already consumed".into(),
            ));
        }
        changes.push(StateChange::PrivateNoteNullifierConsumed {
            nullifier: input.nullifier.0,
        });
    }

    for output in &op.outputs {
        let position = state
            .private_note_commitment_append(output.commitment.0)
            .map_err(EngineError::InvalidPayload)?;
        changes.push(StateChange::PrivateNoteCommitmentCreated {
            commitment: output.commitment.0,
            position,
        });
    }
    record_note_anchor(state);

    changes.extend(debit_pn_escrow(state, op.asset_id, op.fee)?);

    Ok(changes)
}

fn execute_unshield(
    state: &mut StateTree,
    tx_hash: [u8; 32],
    op: Unshield,
    verifier: &dyn PrivateNoteProofVerifier,
    at_slot: u64,
) -> Result<Vec<StateChange>, EngineError> {
    let anchor = checked_spend_anchor(state, &op.inputs)?;
    verifier
        .verify_private_note(&op.public_inputs(anchor), &op.proof)
        .map_err(|e| EngineError::InvalidPayload(format!("PrivateNote proof: {e}")))?;
    execute_unshield_preverified(state, tx_hash, op, anchor, at_slot)
}

fn execute_unshield_preverified(
    state: &mut StateTree,
    tx_hash: [u8; 32],
    op: Unshield,
    note_root: [u8; 32],
    at_slot: u64,
) -> Result<Vec<StateChange>, EngineError> {
    enforce_vc_attribute_gate(state, op.asset_id, &op.public_inputs(note_root), at_slot)?;
    apply_unshield_state_changes(state, tx_hash, op, note_root)
}

/// Accounting path shared by verified Unshield execution and tests.

/// Debit private-note escrow by `amount`.
///
/// In-band fees and unshielded public value leave the note pool in the circuit
/// equation; escrow must shrink by the same amount or value overhangs while
/// native ACE fee credits are still minted into epoch rewards.
///
/// Both the escrow slot and the shielded-supply counter are mutated and both
/// `StateChange`s are returned — omitting the supply change used to leave the
/// live tree consistent while any WriteSet-only persistence path would diverge
/// on restart, which then fails [`ensure_private_note_controls_openable`].
fn debit_pn_escrow(
    state: &mut StateTree,
    asset_id: PrivateAssetId,
    amount: u64,
) -> Result<Vec<StateChange>, EngineError> {
    if amount == 0 {
        return Ok(Vec::new());
    }
    ensure_private_note_authority_account(state);
    let authority = private_note_authority_id();
    let escrow_slot = pn_escrow_balance_slot(&asset_id);
    let escrow_have = read_u64_storage(state, &authority, &escrow_slot);
    if escrow_have < amount {
        return Err(EngineError::InsufficientBalance {
            have: escrow_have,
            need: amount,
        });
    }
    // Keep the shielded-supply counter in lockstep with escrow so readiness
    // checks can reconcile transparent supply without scanning notes.
    let supply_have = pn_shielded_supply(state, asset_id);
    if supply_have < amount {
        return Err(EngineError::InsufficientBalance {
            have: supply_have,
            need: amount,
        });
    }
    let (old_escrow, new_escrow) =
        write_u64_storage(state, &authority, escrow_slot, escrow_have - amount);
    let (old_supply, new_supply) = write_pn_shielded_supply(state, asset_id, supply_have - amount);
    Ok(vec![
        StateChange::StorageChange {
            account: authority,
            slot: escrow_slot,
            old_value: old_escrow,
            new_value: new_escrow,
        },
        StateChange::StorageChange {
            account: authority,
            slot: pn_shielded_supply_slot(&asset_id),
            old_value: old_supply,
            new_value: new_supply,
        },
    ])
}

fn apply_unshield_state_changes(
    state: &mut StateTree,
    tx_hash: [u8; 32],
    op: Unshield,
    note_root: [u8; 32],
) -> Result<Vec<StateChange>, EngineError> {
    // Validate the whole transition before consuming anything, so the hook is
    // atomic even without an outer rollback.
    check_spend_preconditions(state, &op.inputs, &op.outputs, note_root)?;

    ensure_private_note_authority_account(state);
    let authority = private_note_authority_id();
    let escrow_slot = pn_escrow_balance_slot(&op.asset_id);
    let escrow_have = read_u64_storage(state, &authority, &escrow_slot);
    let escrow_need = op
        .public_amount
        .checked_add(op.fee)
        .ok_or(EngineError::BalanceOverflow {
            balance: op.public_amount,
            amount: op.fee,
        })?;
    if escrow_have < escrow_need {
        return Err(EngineError::InsufficientBalance {
            have: escrow_have,
            need: escrow_need,
        });
    }

    let to = AccountId::from_bytes(op.to_idcom);
    // Inserting over a stub would erase it and make the account unrecoverable.
    if state.is_stubbed(&to) {
        return Err(EngineError::AccountExpired(to.0));
    }
    // Mirror native Transfer: do not birth zero-key funded accounts here.
    // Implicit create blocked CreateAccount and forced the claim/SetAuthPubkey path.
    if !state.contains(&to) {
        return Err(EngineError::RecipientAccountNotFound(to.0));
    }
    // Unshield has no transparent sender — the spender is anonymous. Do not
    // pretend the private-note system authority is the credit source (that
    // forced AllowlistOnly recipients to allowlist a synthetic account). Still
    // enforce DenyAll so locked accounts cannot be credited from the pool.
    crate::receive_policy::check_anonymous_credit(state, &to)?;

    let mut changes = Vec::with_capacity(op.inputs.len() + op.outputs.len() + 3);
    for input in &op.inputs {
        if !state.private_note_nullifier_consume(input.nullifier.0, tx_hash) {
            return Err(EngineError::InvalidPayload(
                "PrivateNote nullifier already consumed".into(),
            ));
        }
        changes.push(StateChange::PrivateNoteNullifierConsumed {
            nullifier: input.nullifier.0,
        });
    }
    for output in &op.outputs {
        let position = state
            .private_note_commitment_append(output.commitment.0)
            .map_err(EngineError::InvalidPayload)?;
        changes.push(StateChange::PrivateNoteCommitmentCreated {
            commitment: output.commitment.0,
            position,
        });
    }
    record_note_anchor(state);

    if op.asset_id.is_native_ace() {
        let account = state.get_mut(&to).unwrap();
        let old_balance = account.balance;
        account.balance =
            account
                .balance
                .checked_add(op.public_amount)
                .ok_or(EngineError::BalanceOverflow {
                    balance: old_balance,
                    amount: op.public_amount,
                })?;
        changes.push(StateChange::BalanceChange {
            account: to,
            old: old_balance,
            new: account.balance,
        });
    } else {
        let slot = pn_user_asset_balance_slot(&op.asset_id);
        let have = read_u64_storage(state, &to, &slot);
        let new = have
            .checked_add(op.public_amount)
            .ok_or(EngineError::BalanceOverflow {
                balance: have,
                amount: op.public_amount,
            })?;
        let (old_value, new_value) = write_u64_storage(state, &to, slot, new);
        changes.push(StateChange::StorageChange {
            account: to,
            slot,
            old_value,
            new_value,
        });
    }

    let supply_have = pn_shielded_supply(state, op.asset_id);
    if supply_have < escrow_need {
        return Err(EngineError::InsufficientBalance {
            have: supply_have,
            need: escrow_need,
        });
    }

    let (old_escrow, new_escrow) =
        write_u64_storage(state, &authority, escrow_slot, escrow_have - escrow_need);
    changes.push(StateChange::StorageChange {
        account: authority,
        slot: escrow_slot,
        old_value: old_escrow,
        new_value: new_escrow,
    });

    // Mirror shield: public value + fee leave the pool, so the supply counter
    // must drop with escrow. Skipping this left escrow < supply after any
    // successful Unshield and blocked pool reopen on restart.
    let (old_supply, new_supply) =
        write_pn_shielded_supply(state, op.asset_id, supply_have - escrow_need);
    changes.push(StateChange::StorageChange {
        account: authority,
        slot: pn_shielded_supply_slot(&op.asset_id),
        old_value: old_supply,
        new_value: new_supply,
    });

    Ok(changes)
}

/// Every input must be anchored to the verified root and unspent, and every
/// output commitment must be new.
fn check_spend_preconditions(
    state: &StateTree,
    inputs: &[ace_runtime::types::private_note::PrivateInput],
    outputs: &[ace_runtime::types::private_note::PrivateOutput],
    note_root: [u8; 32],
) -> Result<(), EngineError> {
    // The preverified entry point takes its anchor from the caller, so the
    // window is enforced here as well as before proof verification. Otherwise a
    // caller could authorise a spend against a root consensus never recorded.
    if !is_recognized_note_anchor(state, &note_root) {
        return Err(EngineError::InvalidPayload(
            "PrivateNote spend is anchored to a note root outside the accepted window".into(),
        ));
    }
    for input in inputs {
        if input.merkle_root != note_root {
            return Err(EngineError::InvalidPayload(
                "PrivateNote input merkle_root does not match verified note root".into(),
            ));
        }
        if state.private_note_nullifier_contains(&input.nullifier.0) {
            return Err(EngineError::InvalidPayload(
                "PrivateNote nullifier already consumed".into(),
            ));
        }
    }
    for output in outputs {
        if state.private_note_commitment_contains(&output.commitment.0) {
            return Err(EngineError::InvalidPayload(
                "PrivateNote commitment already exists".into(),
            ));
        }
    }
    Ok(())
}

fn enforce_vc_attribute_gate(
    state: &StateTree,
    asset: PrivateAssetId,
    public: &PrivateNotePublicInputs,
    at_slot: u64,
) -> Result<(), EngineError> {
    use crate::vc_issuer_registry::{
        allowed_attribute_gate, asset_requires_vc_gate, compute_vc_attestation_leaf,
        trusted_issuer_set_root, vc_attestation_valid_at,
    };

    if !asset_requires_vc_gate(state, &asset.0) {
        return Ok(());
    }
    if public.attribute_gate == [0u8; 32] || public.operation_class == 0 {
        return Err(EngineError::InvalidPayload(
            "asset requires a non-zero VC attribute gate on this private-note spend".into(),
        ));
    }
    // Keyed by the spend's own kind, which the statement carries and the proof
    // binds. Without it the operation class is a claim the spender makes about
    // what they are doing and nothing checks it: a credential issued for in-pool
    // transfers would equally authorise leaving the pool.
    let allowed =
        allowed_attribute_gate(state, &asset.0, public.kind as u8, public.operation_class);
    if allowed == [0u8; 32] {
        return Err(EngineError::InvalidPayload(
            "asset requires VC gate but no allowed attribute-gate template is published".into(),
        ));
    }
    if allowed != public.attribute_gate {
        return Err(EngineError::InvalidPayload(
            "private-note attribute gate does not match the allowed template for this asset".into(),
        ));
    }
    if let Some(root) = trusted_issuer_set_root(state) {
        if root == [0u8; 32] {
            return Err(EngineError::InvalidPayload(
                "asset requires VC gate but trusted_issuer_root is unpublished (zero)".into(),
            ));
        }
        if public.trusted_issuer_root != root {
            return Err(EngineError::InvalidPayload(
                "private-note trusted_issuer_root does not match on-chain issuer set root".into(),
            ));
        }
    } else {
        // Fail closed: a gate-required asset must have a published issuer root.
        return Err(EngineError::InvalidPayload(
            "asset requires VC gate but trusted_issuer_root is unpublished on chain".into(),
        ));
    }
    // Issuer attestation leaf: Poseidon binds (policy_pseudonym, attribute_gate,
    // epoch, op_class). The spend AIR already binds policy_pseudonym to REV, so
    // leaf membership closes public-input theater without an AIR schedule bump.
    let leaf = compute_vc_attestation_leaf(
        public.policy_pseudonym,
        public.attribute_gate,
        public.policy_epoch,
        public.operation_class,
    );
    if !vc_attestation_valid_at(state, &leaf, at_slot) {
        return Err(EngineError::InvalidPayload(
            "asset requires VC gate but no registered, unexpired issuer attestation leaf matches this spend".into(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod control_tests {
    use super::*;
    use ace_runtime::types::private_note::{
        compute_note_commitment, EncryptedNote, PrivateAssetId, PrivateOutput, PRIVATE_NOTE_VERSION,
    };

    fn shield_op(amount: u64) -> PrivateNoteOp {
        let (owner_commitment, rho, rseed) = ([9u8; 32], [10u8; 32], [11u8; 32]);
        PrivateNoteOp::Shield(Shield {
            from_idcom: [1u8; 32],
            asset_id: PrivateAssetId::NATIVE_ACE,
            public_amount: amount,
            output: PrivateOutput {
                commitment: compute_note_commitment(
                    PrivateAssetId::NATIVE_ACE,
                    amount,
                    owner_commitment,
                    rho,
                    rseed,
                ),
                encrypted_notes: vec![EncryptedNote {
                    recipient_hint: [0u8; 32],
                    envelope_version: PRIVATE_NOTE_VERSION,
                    envelope: vec![1],
                }],
            },
            owner_commitment,
            rho,
            rseed,
        })
    }

    #[test]
    fn uninitialized_controls_close_the_pool() {
        let state = StateTree::new();
        assert_eq!(private_note_controls(&state), None);
        assert!(check_private_note_enabled(&state, &shield_op(10)).is_err());
    }

    #[test]
    fn shield_cannot_open_while_spends_are_closed() {
        // The hazard this guards: with the fail-closed verifier no spend can
        // succeed, so enabling deposits alone would trap funds in the pool.
        let mut state = StateTree::new();
        let sender = AccountId::from_bytes([1u8; 32]);
        state.insert(Account::with_balance(sender, 1_000));

        set_private_note_controls(
            &mut state,
            &PrivateNoteControls {
                authority: AccountId::from_bytes([2u8; 32]),
                enabled: true,
                shield_paused: false,
                transfer_paused: true,
                unshield_paused: true,
            },
        );
        admit_private_asset(&mut state, PrivateAssetId::NATIVE_ACE, true).unwrap();
        // Shield is admitted once explicitly opened...
        assert!(check_private_note_enabled(&state, &shield_op(10)).is_ok());
        // ...but the master switch still overrides everything.
        set_private_note_controls(
            &mut state,
            &PrivateNoteControls {
                enabled: false,
                shield_paused: false,
                ..PrivateNoteControls::default()
            },
        );
        assert!(check_private_note_enabled(&state, &shield_op(10)).is_err());
    }

    #[test]
    fn rejecting_verifier_stays_fail_closed() {
        use ace_runtime::types::private_note::{
            PrivateNoteProof, PrivateNoteProofSystem, PrivateNotePublicInputs, SpendKind,
            PRIVATE_NOTE_MAX_INPUTS, PRIVATE_NOTE_MAX_OUTPUTS,
        };
        let public = PrivateNotePublicInputs {
            output_delivery: None,
            kind: SpendKind::Transfer,
            boundary_asset: PrivateAssetId::NATIVE_ACE.0,
            note_root: [0u8; 32],
            nullifiers: [[0u8; 32]; PRIVATE_NOTE_MAX_INPUTS],
            output_commitments: [[0u8; 32]; PRIVATE_NOTE_MAX_OUTPUTS],
            fee: 0,
            public_amount: 0,
            transparent_destination: [0u8; 32],
            policy_pseudonym: [0u8; 32],
            attribute_gate: [0u8; 32],
            policy_epoch: 0,
            operation_class: 0,
            trusted_issuer_root: [0u8; 32],
        };
        let proof = PrivateNoteProof {
            system: PrivateNoteProofSystem::ZkAceCircleStark,
            circuit_id: [0u8; 32],
            batch_id: None,
            proof: vec![],
        };
        let err = RejectingPrivateNoteProofVerifier
            .verify_private_note(&public, &proof)
            .unwrap_err();
        assert!(err.contains("not configured"), "{err}");
    }

    #[test]
    fn the_statement_gate_validates_role_binding_then_fails_closed() {
        use ace_runtime::types::private_note::{
            PrivateNoteProof, PrivateNoteProofSystem, PrivateNotePublicInputs, SpendKind,
            PRIVATE_NOTE_MAX_INPUTS, PRIVATE_NOTE_MAX_OUTPUTS,
        };
        let mut nullifiers = [[0u8; 32]; PRIVATE_NOTE_MAX_INPUTS];
        nullifiers[0] = [0x11; 32];
        let mut outputs = [[0u8; 32]; PRIVATE_NOTE_MAX_OUTPUTS];
        outputs[0] = [0x22; 32];
        let public = PrivateNotePublicInputs {
            output_delivery: None,
            kind: SpendKind::Transfer,
            boundary_asset: PrivateAssetId::NATIVE_ACE.0,
            note_root: [0x33; 32],
            nullifiers,
            output_commitments: outputs,
            fee: 200_000,
            public_amount: 0,
            transparent_destination: [0u8; 32],
            policy_pseudonym: [0u8; 32],
            attribute_gate: [0u8; 32],
            policy_epoch: 0,
            operation_class: 0,
            trusted_issuer_root: [0u8; 32],
        };
        validate_public_role_binding(&public).expect("transfer binding");
        let proof = PrivateNoteProof {
            system: PrivateNoteProofSystem::ZkAceCircleStark,
            circuit_id: PRIVATE_NOTE_ZKACE_STARK_CIRCUIT_ID,
            batch_id: None,
            proof: vec![1, 2, 3],
        };
        let err = StatementGatePrivateNoteProofVerifier
            .verify_private_note(&public, &proof)
            .unwrap_err();
        assert!(err.contains("not configured on this build"), "{err}");

        // A statement the circuit could not be bound against is refused
        // before the build question arises.
        let mut wrong_circuit = proof.clone();
        wrong_circuit.circuit_id = [0u8; 32];
        assert!(StatementGatePrivateNoteProofVerifier
            .verify_private_note(&public, &wrong_circuit)
            .unwrap_err()
            .contains("circuit_id"));

        // A batch proof carries one commitment for several spends, which this
        // path does not compute.
        let mut batched = proof.clone();
        batched.batch_id = Some([7u8; 32]);
        assert!(StatementGatePrivateNoteProofVerifier
            .verify_private_note(&public, &batched)
            .unwrap_err()
            .contains("batched"));

        let mut bad = public.clone();
        bad.boundary_asset = [0u8; 32];
        assert!(validate_public_role_binding(&bad)
            .unwrap_err()
            .contains("must name the asset it moves"));
    }

    #[test]
    fn unshield_role_binding_requires_public_amount_and_destination() {
        use ace_runtime::types::private_note::{
            PrivateNoteProof, PrivateNoteProofSystem, PrivateNotePublicInputs, SpendKind,
            PRIVATE_NOTE_MAX_INPUTS, PRIVATE_NOTE_MAX_OUTPUTS,
        };
        let mut nullifiers = [[0u8; 32]; PRIVATE_NOTE_MAX_INPUTS];
        nullifiers[0] = [0x41; 32];
        let public = PrivateNotePublicInputs {
            output_delivery: None,
            kind: SpendKind::Unshield,
            boundary_asset: [0xAC; 32],
            note_root: [0x55; 32],
            nullifiers,
            output_commitments: [[0u8; 32]; PRIVATE_NOTE_MAX_OUTPUTS],
            fee: 200_000,
            public_amount: 1_000,
            transparent_destination: [0x77; 32],
            policy_pseudonym: [0u8; 32],
            attribute_gate: [0u8; 32],
            policy_epoch: 0,
            operation_class: 0,
            trusted_issuer_root: [0u8; 32],
        };
        validate_public_role_binding(&public).expect("unshield binding");

        let mut zero_amount = public.clone();
        zero_amount.public_amount = 0;
        assert!(validate_public_role_binding(&zero_amount)
            .unwrap_err()
            .contains("public_amount"));

        let mut no_dest = public.clone();
        no_dest.transparent_destination = [0u8; 32];
        assert!(validate_public_role_binding(&no_dest)
            .unwrap_err()
            .contains("transparent_destination"));

        let proof = PrivateNoteProof {
            system: PrivateNoteProofSystem::ZkAceCircleStark,
            circuit_id: PRIVATE_NOTE_ZKACE_STARK_CIRCUIT_ID,
            batch_id: None,
            proof: vec![9],
        };
        let err = StatementGatePrivateNoteProofVerifier
            .verify_private_note(&public, &proof)
            .unwrap_err();
        assert!(err.contains("not configured on this build"), "{err}");
    }

    /// The accepting verifier refuses a spend the circuit cannot express.
    ///
    /// Two things are checked because both are silent failures otherwise. A
    /// padded slot is not a smaller spend to this AIR - it has no dummy notes,
    /// so a one-input statement names a nullifier no role can produce - and a
    /// nullifier that is not a canonical Poseidon digest cannot be bound at
    /// all. Refusing each with its own reason is what keeps "the pool is not
    /// open" distinguishable from "this proof is invalid".
    #[cfg(feature = "stark")]
    #[test]
    fn the_accepting_verifier_refuses_what_the_circuit_cannot_express() {
        use ace_runtime::types::private_note::{
            PrivateNoteProof, PrivateNoteProofSystem, PrivateNotePublicInputs, SpendKind,
            PRIVATE_NOTE_MAX_INPUTS, PRIVATE_NOTE_MAX_OUTPUTS,
        };

        let digest = |byte: u8| {
            let mut value = [byte; 32];
            for word in 0..8 {
                value[word * 4 + 3] &= 0x7F;
            }
            value
        };
        let mut nullifiers = [[0u8; 32]; PRIVATE_NOTE_MAX_INPUTS];
        nullifiers[0] = digest(0x11);
        let mut outputs = [[0u8; 32]; PRIVATE_NOTE_MAX_OUTPUTS];
        outputs[0] = digest(0x22);
        outputs[1] = digest(0x23);
        let padded_with_zeros = PrivateNotePublicInputs {
            output_delivery: None,
            kind: SpendKind::Transfer,
            boundary_asset: PrivateAssetId::NATIVE_ACE.0,
            note_root: digest(0x33),
            nullifiers,
            output_commitments: outputs,
            fee: 200_000,
            public_amount: 0,
            transparent_destination: [0u8; 32],
            policy_pseudonym: [0u8; 32],
            attribute_gate: [0u8; 32],
            policy_epoch: 0,
            operation_class: 0,
            trusted_issuer_root: [0u8; 32],
        };
        let proof = PrivateNoteProof {
            system: PrivateNoteProofSystem::ZkAceCircleStark,
            circuit_id: PRIVATE_NOTE_ZKACE_STARK_CIRCUIT_ID,
            batch_id: None,
            proof: vec![1, 2, 3],
        };
        let err = ZkAceStarkPrivateNoteProofVerifier
            .verify_private_note(&padded_with_zeros, &proof)
            .unwrap_err();
        assert!(err.contains("zero nullifier padding"), "{err}");

        // Canonical zero padding in the middle is still refused.
        let mut non_canonical = padded_with_zeros.clone();
        non_canonical.nullifiers[0] = [0u8; 32];
        non_canonical.nullifiers[1] = digest(0x14);
        let err = ZkAceStarkPrivateNoteProofVerifier
            .verify_private_note(&non_canonical, &proof)
            .unwrap_err();
        assert!(err.contains("not canonical"), "{err}");

        // Every slot filled, but the values are not digests: the high bit of a
        // 32-bit word is set, which no canonical M31 digest element has.
        let mut full = padded_with_zeros.clone();
        full.nullifiers = [[0xFFu8; 32]; PRIVATE_NOTE_MAX_INPUTS];
        full.output_commitments = [[0x22u8; 32]; PRIVATE_NOTE_MAX_OUTPUTS];
        let err = ZkAceStarkPrivateNoteProofVerifier
            .verify_private_note(&full, &proof)
            .unwrap_err();
        // Non-canonical digests used to fail at PrivateNoteStatement::from_bytes
        // ("not bindable"); the PublicInputs path rejects at proof verify instead.
        assert!(
            err.contains("not bindable")
                || err.contains("proof rejected")
                || err.contains("VerificationFailed")
                || err.contains("deserialization"),
            "{err}"
        );
    }

    /// A well-shaped statement with a proof that is not one is refused by the
    /// verifier rather than by a shape check.
    ///
    /// This is the path a hostile transaction takes, and the thing worth
    /// pinning is that it reaches the cryptography and is refused there: the
    /// engine no longer stops short of it.
    #[cfg(feature = "stark")]
    #[test]
    fn the_accepting_verifier_rejects_a_proof_that_is_not_one() {
        use ace_runtime::types::private_note::{
            PrivateNoteProof, PrivateNoteProofSystem, PrivateNotePublicInputs, SpendKind,
            PRIVATE_NOTE_MAX_INPUTS, PRIVATE_NOTE_MAX_OUTPUTS,
        };

        // Digest-shaped: the top bit of each word clear, so every value binds.
        let digest = |byte: u8| {
            let mut value = [byte; 32];
            for word in 0..8 {
                value[word * 4 + 3] &= 0x7F;
            }
            value
        };
        let public = PrivateNotePublicInputs {
            output_delivery: None,
            kind: SpendKind::Transfer,
            boundary_asset: PrivateAssetId::NATIVE_ACE.0,
            note_root: digest(0x33),
            nullifiers: [digest(0x11), digest(0x12)],
            output_commitments: [digest(0x21), digest(0x22)],
            fee: 200_000,
            public_amount: 0,
            transparent_destination: [0u8; 32],
            policy_pseudonym: [0u8; 32],
            attribute_gate: [0u8; 32],
            policy_epoch: 0,
            operation_class: 0,
            trusted_issuer_root: [0u8; 32],
        };
        assert_eq!(public.input_count(), Some(PRIVATE_NOTE_MAX_INPUTS));
        assert_eq!(public.output_count(), Some(PRIVATE_NOTE_MAX_OUTPUTS));

        let proof = PrivateNoteProof {
            system: PrivateNoteProofSystem::ZkAceCircleStark,
            circuit_id: PRIVATE_NOTE_ZKACE_STARK_CIRCUIT_ID,
            batch_id: None,
            proof: vec![0xAB; 64],
        };
        let err = ZkAceStarkPrivateNoteProofVerifier
            .verify_private_note(&public, &proof)
            .unwrap_err();
        assert!(err.contains("proof rejected"), "{err}");
    }

    #[test]
    fn execution_is_refused_while_the_pool_is_closed() {
        let mut state = StateTree::new();
        let sender = AccountId::from_bytes([1u8; 32]);
        state.insert(Account::with_balance(sender, 1_000));
        let before = state.get(&sender).unwrap().balance;

        let error = execute_private_note_op(
            &mut state,
            sender,
            [3u8; 32],
            shield_op(10),
            &RejectingPrivateNoteProofVerifier,
            1,
        )
        .unwrap_err();
        assert!(error.to_string().contains("disabled by consensus"));
        // The balance must be untouched: the gate runs before any mutation.
        assert_eq!(state.get(&sender).unwrap().balance, before);
        assert_eq!(state.private_note_commitment_count(), 0);
    }

    #[test]
    fn controls_round_trip_through_state() {
        let mut state = StateTree::new();
        let controls = PrivateNoteControls {
            authority: AccountId::from_bytes([7u8; 32]),
            enabled: true,
            shield_paused: false,
            transfer_paused: true,
            unshield_paused: false,
        };
        set_private_note_controls(&mut state, &controls);
        assert_eq!(private_note_controls(&state), Some(controls));
    }

    /// Opening the pool on a build with no proof verifier used to be a silent
    /// consensus fork: this node refuses every Transfer/Unshield while nodes
    /// with `stark` accept them. It has to fail at genesis/startup instead.
    #[test]
    fn opening_the_pool_requires_a_build_that_can_verify() {
        let state = StateTree::new();
        let open = PrivateNoteControls {
            authority: AccountId::from_bytes([1u8; 32]),
            enabled: true,
            shield_paused: false,
            transfer_paused: false,
            unshield_paused: false,
        };
        let readiness = private_note_pool_readiness(&state);
        // Nothing in the checklist is hardcoded: each field is a build feature,
        // the deployed circuit id, or live state.
        assert_eq!(readiness.proof_verifier_available, private_note_proofs_available());
        assert!(
            readiness.unshield_destination_bound,
            "deployed id is PNS02+"
        );
        assert!(readiness.native_supply_consistent, "empty state reconciles");
        assert!(
            readiness.controls_closed,
            "uninitialized controls stay closed"
        );

        let result = ensure_private_note_controls_openable(&state, &open, None);
        if private_note_proofs_available() {
            result.expect("a verifying build may open the pool");
        } else {
            let error = result.expect_err("a non-verifying build must refuse to open the pool");
            assert!(
                error.to_string().contains("no private-note proof verifier"),
                "unexpected error: {error}"
            );
        }

        // A closed configuration is always allowed, on any build.
        let closed = PrivateNoteControls::default();
        ensure_private_note_controls_openable(&state, &closed, None)
            .expect("keeping the pool closed needs no verifier");
    }

    /// Opening the pool is refused until PNS10 is in force at the
    /// opening slot; restarts are not.
    #[cfg(feature = "stark")]
    #[test]
    fn opening_the_pool_requires_pns10_in_force() {
        use ace_runtime::types::attestation::Domain;
        let mut state = StateTree::new();
        let open = PrivateNoteControls {
            authority: AccountId::from_bytes([1u8; 32]),
            enabled: true,
            shield_paused: false,
            transfer_paused: false,
            unshield_paused: false,
        };
        let domain = Domain::new(1, 100);
        let err = ensure_private_note_controls_openable(&state, &open, Some((&domain, 100)))
            .expect_err("no PNS10 rotation");
        assert!(err.to_string().contains("PNS10"), "{err}");
        // Closing needs nothing.
        ensure_private_note_controls_openable(
            &state,
            &PrivateNoteControls::default(),
            Some((&domain, 100)),
        )
        .unwrap();
        // The testnet (chain 122766) applies the 2026-11-20 rules from genesis; a restart is not refused.
        assert!(ensure_private_note_controls_openable(&state, &open, Some((&Domain::new(122_766, 0), 0))).is_err());
        ensure_private_note_controls_openable(&state, &open, None).unwrap();

        // The execution slot decides, whatever slot the domain was signed at.
        schedule_vk_rotation(&mut state, PRIVATE_NOTE_V10_CIRCUIT_ID, 200).unwrap();
        let signed_at = Domain::new(1, 200);
        assert!(ensure_private_note_controls_openable(&state, &open, Some((&signed_at, 199))).is_err());
        let signed_at = Domain::new(1, 199);
        ensure_private_note_controls_openable(&state, &open, Some((&signed_at, 200))).unwrap();
    }

    #[test]
    fn controls_json_accepts_partial_and_hex_authority() {
        let closed: PrivateNoteControls =
            serde_json::from_str(r#"{"enabled": false}"#).expect("partial closed");
        assert!(!closed.enabled);
        assert!(closed.shield_paused && closed.transfer_paused && closed.unshield_paused);
        assert_eq!(closed.authority, AccountId::ZERO);

        let open: PrivateNoteControls = serde_json::from_str(
            r#"{
              "authority": "530eb8d74006bfaa7131200441752b01ca3e33d50cc240a2801e5c7de065e2b2",
              "enabled": true,
              "shield_paused": false,
              "transfer_paused": false,
              "unshield_paused": false
            }"#,
        )
        .expect("open controls");
        assert!(open.enabled);
        assert!(!open.shield_paused && !open.transfer_paused && !open.unshield_paused);
        validate_private_note_controls(&open).expect("open config must validate");
        let encoded = serde_json::to_value(open).expect("serialize");
        assert_eq!(
            encoded["authority"],
            "530eb8d74006bfaa7131200441752b01ca3e33d50cc240a2801e5c7de065e2b2"
        );
    }

    #[test]
    fn an_asset_cannot_be_shielded_until_consensus_admits_it() {
        let mut state = StateTree::new();
        set_private_note_controls(
            &mut state,
            &PrivateNoteControls {
                enabled: true,
                shield_paused: false,
                transfer_paused: false,
                unshield_paused: false,
                ..PrivateNoteControls::default()
            },
        );

        // The registry starts empty, so even native ACE is refused: shielding
        // moves value into an escrow, and nothing may enter the pool before
        // the accounting on the other side exists.
        let error = check_private_note_enabled(&state, &shield_op(10)).unwrap_err();
        assert!(error.to_string().contains("not admitted"), "{error}");

        admit_private_asset(&mut state, PrivateAssetId::NATIVE_ACE, true).unwrap();
        assert!(check_private_note_enabled(&state, &shield_op(10)).is_ok());

        // Admission is per asset. Non-native assets settle through per-user
        // transparent storage and authority escrow once admitted.
        let obtc = PrivateAssetId([0xB7; 32]);
        admit_private_asset(&mut state, obtc, true).unwrap();
        assert!(is_private_asset_admitted(&state, obtc));

        // Revocation is always available, which is how a pool whose ledger
        // breaks is stopped without pausing every other switch.
        admit_private_asset(&mut state, PrivateAssetId::NATIVE_ACE, false).unwrap();
        assert!(!is_private_asset_admitted(
            &state,
            PrivateAssetId::NATIVE_ACE
        ));
    }

    fn open_pool(state: &mut StateTree) {
        set_private_note_controls(
            state,
            &PrivateNoteControls {
                enabled: true,
                shield_paused: false,
                transfer_paused: false,
                unshield_paused: false,
                ..PrivateNoteControls::default()
            },
        );
    }

    fn shield_op_for_asset(sender: AccountId, asset: PrivateAssetId, amount: u64) -> PrivateNoteOp {
        let (owner_commitment, rho, rseed) = ([9u8; 32], [10u8; 32], [11u8; 32]);
        PrivateNoteOp::Shield(Shield {
            from_idcom: sender.0,
            asset_id: asset,
            public_amount: amount,
            output: PrivateOutput {
                commitment: compute_note_commitment(asset, amount, owner_commitment, rho, rseed),
                encrypted_notes: vec![EncryptedNote {
                    recipient_hint: [0u8; 32],
                    envelope_version: PRIVATE_NOTE_VERSION,
                    envelope: vec![1],
                }],
            },
            owner_commitment,
            rho,
            rseed,
        })
    }

    #[test]
    fn native_shield_still_debits_account_balance_and_credits_escrow() {
        let mut state = StateTree::new();
        let sender = AccountId::from_bytes([1u8; 32]);
        state.insert(Account::with_balance(sender, 1_000));
        open_pool(&mut state);
        admit_private_asset(&mut state, PrivateAssetId::NATIVE_ACE, true).unwrap();

        let amount = 100u64;
        execute_shield(
            &mut state,
            sender,
            match shield_op_for_asset(sender, PrivateAssetId::NATIVE_ACE, amount) {
                PrivateNoteOp::Shield(op) => op,
                _ => unreachable!(),
            },
        )
        .unwrap();

        assert_eq!(state.get(&sender).unwrap().balance, 900);
        assert_eq!(
            pn_escrow_balance(&state, PrivateAssetId::NATIVE_ACE),
            amount
        );
        assert_eq!(state.private_note_commitment_count(), 1);
    }

    #[test]
    fn non_native_asset_shields_via_user_storage_and_escrow_round_trip() {
        use ace_runtime::types::private_note::{
            Nullifier, PrivateInput, PrivateNoteProof, PrivateNoteProofSystem, Unshield,
            PRIVATE_NOTE_FEE, PRIVATE_NOTE_MAX_INPUTS, PRIVATE_NOTE_MAX_OUTPUTS,
        };

        let mut state = StateTree::new();
        let sender = AccountId::from_bytes([1u8; 32]);
        let recipient = AccountId::from_bytes([2u8; 32]);
        state.insert(Account::with_balance(sender, 0));
        state.insert(Account::with_balance(recipient, 0));
        open_pool(&mut state);

        let obtc = PrivateAssetId([0xB7; 32]);
        admit_private_asset(&mut state, obtc, true).unwrap();
        let amount = 100u64;
        // Shield enough to cover the later unshield public amount plus the
        // in-band fee that escrow must also release.
        let shielded = amount + PRIVATE_NOTE_FEE;
        credit_pn_user_asset_balance(&mut state, sender, obtc, shielded + 400).unwrap();
        execute_shield(
            &mut state,
            sender,
            match shield_op_for_asset(sender, obtc, shielded) {
                PrivateNoteOp::Shield(op) => op,
                _ => unreachable!(),
            },
        )
        .unwrap();

        assert_eq!(pn_user_asset_balance(&state, sender, obtc), 400);
        assert_eq!(pn_escrow_balance(&state, obtc), shielded);

        let note_root = state.private_note_root();
        let mut inputs = Vec::with_capacity(PRIVATE_NOTE_MAX_INPUTS);
        for byte in 0xA1..=0xA2 {
            inputs.push(PrivateInput {
                nullifier: Nullifier([byte; 32]),
                merkle_root: note_root,
            });
        }
        let mut outputs = Vec::with_capacity(PRIVATE_NOTE_MAX_OUTPUTS);
        for byte in 0xB1..=0xB2 {
            outputs.push(PrivateOutput {
                commitment: compute_note_commitment(
                    obtc,
                    1,
                    [byte; 32],
                    [byte + 1; 32],
                    [byte + 2; 32],
                ),
                encrypted_notes: vec![EncryptedNote {
                    recipient_hint: [0u8; 32],
                    envelope_version: PRIVATE_NOTE_VERSION,
                    envelope: vec![1],
                }],
            });
        }
        let unshield = Unshield {
            asset_id: obtc,
            inputs,
            outputs,
            to_idcom: recipient.0,
            public_amount: amount,
            fee: PRIVATE_NOTE_FEE,
            proof: PrivateNoteProof {
                system: PrivateNoteProofSystem::ZkAceCircleStark,
                circuit_id: PRIVATE_NOTE_ZKACE_STARK_CIRCUIT_ID,
                batch_id: None,
                proof: vec![1],
            },
            policy_pseudonym: [0u8; 32],
            attribute_gate: [0u8; 32],
            policy_epoch: 0,
            operation_class: 0,
            trusted_issuer_root: [0u8; 32],
        };

        execute_unshield(
            &mut state,
            [3u8; 32],
            unshield.clone(),
            &RejectingPrivateNoteProofVerifier,
            1,
        )
        .expect_err("unshield must stay refuse-closed until destination is circuit-bound");

        // Accounting path (post-binding) still credits the recipient from escrow.
        apply_unshield_state_changes(&mut state, [3u8; 32], unshield, note_root).unwrap();

        assert_eq!(pn_escrow_balance(&state, obtc), 0);
        assert_eq!(pn_shielded_supply(&state, obtc), 0);
        assert_pn_supply_consistent(&state, obtc).unwrap();
        assert_eq!(pn_user_asset_balance(&state, recipient, obtc), amount);
    }

    #[test]
    fn transfer_debits_escrow_by_in_band_fee() {
        use ace_runtime::types::private_note::{
            Nullifier, PrivateInput, PrivateNoteProof, PrivateNoteProofSystem, PrivateTransfer,
            PRIVATE_NOTE_FEE, PRIVATE_NOTE_MAX_INPUTS, PRIVATE_NOTE_MAX_OUTPUTS,
        };

        let mut state = StateTree::new();
        let sender = AccountId::from_bytes([9u8; 32]);
        state.insert(Account::with_balance(sender, 0));
        open_pool(&mut state);

        let obtc = PrivateAssetId([0xC1; 32]);
        admit_private_asset(&mut state, obtc, true).unwrap();
        let shielded = 100u64 + PRIVATE_NOTE_FEE;
        credit_pn_user_asset_balance(&mut state, sender, obtc, shielded).unwrap();
        execute_shield(
            &mut state,
            sender,
            match shield_op_for_asset(sender, obtc, shielded) {
                PrivateNoteOp::Shield(op) => op,
                _ => unreachable!(),
            },
        )
        .unwrap();
        assert_eq!(pn_escrow_balance(&state, obtc), shielded);

        let note_root = state.private_note_root();
        let mut inputs = Vec::with_capacity(PRIVATE_NOTE_MAX_INPUTS);
        for byte in 0x11..=0x12 {
            inputs.push(PrivateInput {
                nullifier: Nullifier([byte; 32]),
                merkle_root: note_root,
            });
        }
        let mut outputs = Vec::with_capacity(PRIVATE_NOTE_MAX_OUTPUTS);
        for byte in 0x21..=0x22 {
            outputs.push(PrivateOutput {
                commitment: compute_note_commitment(
                    obtc,
                    1,
                    [byte; 32],
                    [byte + 1; 32],
                    [byte + 2; 32],
                ),
                encrypted_notes: vec![EncryptedNote {
                    recipient_hint: [0u8; 32],
                    envelope_version: PRIVATE_NOTE_VERSION,
                    envelope: vec![1],
                }],
            });
        }
        let transfer = PrivateTransfer {
            asset_id: obtc,
            inputs,
            outputs,
            fee: PRIVATE_NOTE_FEE,
            proof: PrivateNoteProof {
                system: PrivateNoteProofSystem::ZkAceCircleStark,
                circuit_id: PRIVATE_NOTE_ZKACE_STARK_CIRCUIT_ID,
                batch_id: None,
                proof: vec![1],
            },
            policy_pseudonym: [0u8; 32],
            attribute_gate: [0u8; 32],
            policy_epoch: 0,
            operation_class: 0,
            trusted_issuer_root: [0u8; 32],
        };

        // Accounting path (post-proof) must release the in-band fee from escrow.
        execute_private_transfer_preverified(&mut state, [0x77; 32], transfer, note_root, 1)
            .unwrap();
        assert_eq!(pn_escrow_balance(&state, obtc), 100);
        assert_eq!(pn_shielded_supply(&state, obtc), 100);
        assert_pn_supply_consistent(&state, obtc).unwrap();
    }

    #[test]
    fn private_note_v9_replay_boundary_is_immutable_and_uses_the_execution_slot() {
        let (mut state, _, _, transfer) = funded_transfer(&[[1; 32], [2; 32]], &[3, 4]);
        let old = PrivateNoteOp::Transfer(transfer.clone());
        let new = PrivateNoteOp::Transfer(PrivateTransfer {
            proof: PrivateNoteProof { circuit_id: PRIVATE_NOTE_V9_CIRCUIT_ID, ..transfer.proof.clone() },
            ..transfer
        });
        assert!(check_private_note_circuit(&state, &old, u64::MAX).is_ok());
        assert!(check_private_note_circuit(&state, &new, 0).is_err());
        set_v9_activation_slot(&mut state, 25).unwrap();
        assert!(check_private_note_circuit(&state, &old, 24).is_ok());
        assert!(check_private_note_circuit(&state, &new, 24).is_err());
        assert!(check_private_note_circuit(&state, &old, 25).is_err());
        assert!(check_private_note_circuit(&state, &new, 25).is_ok());
        set_v9_activation_slot(&mut state, 25).unwrap();
        assert!(set_v9_activation_slot(&mut state, 26).is_err());
        assert!(set_v9_activation_slot(&mut state, 1).is_err());
        schedule_vk_rotation(&mut state, PRIVATE_NOTE_ZKACE_STARK_CIRCUIT_ID, 26).unwrap();
        assert!(check_private_note_circuit(&state, &old, 26).is_err());
    }

    /// Raw bytes: native ACE's second word is 00 00 00 00, and the
    /// id with FF FF FF 7F there encodes alike, so its Shield mints notes that
    /// spend as native ACE. From the PNS10 slot the opening must be canonical.
    #[cfg(feature = "stark")]
    #[test]
    fn pns10_refuses_a_shield_opening_word_that_encodes_as_zero() {
        let sender = AccountId::from_bytes([1u8; 32]);
        let mut aliased = PrivateAssetId::NATIVE_ACE;
        aliased.0[4..8].copy_from_slice(&0x7FFF_FFFFu32.to_le_bytes());
        let honest = shield_op_for_asset(sender, PrivateAssetId::NATIVE_ACE, 100);
        let forged = shield_op_for_asset(sender, aliased, 100);
        let (PrivateNoteOp::Shield(h), PrivateNoteOp::Shield(f)) = (&honest, &forged) else {
            unreachable!()
        };
        assert_eq!(h.output.commitment, f.output.commitment);

        let mut state = StateTree::new();
        schedule_vk_rotation(&mut state, PRIVATE_NOTE_V10_CIRCUIT_ID, 40).unwrap();
        // Blocks before the rotation slot replay as they were.
        check_private_note_circuit(&state, &forged, 39).unwrap();
        let err = check_private_note_circuit(&state, &forged, 40).unwrap_err();
        assert!(err.to_string().contains("not canonically encodable"), "{err}");
        check_private_note_circuit(&state, &honest, 40).unwrap();
    }

    #[test]
    fn private_note_v10_rotation_switches_circuit_at_its_slot() {
        let (mut state, _, _, transfer) = funded_transfer(&[[1; 32], [2; 32]], &[3, 4]);
        let with = |circuit_id| {
            PrivateNoteOp::Transfer(PrivateTransfer {
                proof: PrivateNoteProof { circuit_id, ..transfer.proof.clone() },
                ..transfer.clone()
            })
        };
        let (v9, v10) = (with(PRIVATE_NOTE_V9_CIRCUIT_ID), with(PRIVATE_NOTE_V10_CIRCUIT_ID));
        set_v9_activation_slot(&mut state, 10).unwrap();
        schedule_vk_rotation(&mut state, PRIVATE_NOTE_V10_CIRCUIT_ID, 40).unwrap();
        // Blocks before the rotation slot replay with the circuit they had.
        assert!(check_private_note_circuit(&state, &v9, 39).is_ok());
        assert!(check_private_note_circuit(&state, &v10, 39).is_err());
        // From the rotation slot only the canonical-amount circuit is accepted.
        assert!(check_private_note_circuit(&state, &v9, 40).is_err());
        assert!(check_private_note_circuit(&state, &v10, 40).is_ok());
        // Once scheduled, the switch can be neither moved nor replaced.
        schedule_vk_rotation(&mut state, PRIVATE_NOTE_V10_CIRCUIT_ID, 40).unwrap();
        assert!(schedule_vk_rotation(&mut state, PRIVATE_NOTE_V10_CIRCUIT_ID, 41).is_err());
        assert!(schedule_vk_rotation(&mut state, PRIVATE_NOTE_V9_CIRCUIT_ID, 41).is_err());
        assert!(check_private_note_circuit(&state, &v10, 40).is_ok());
        // A genesis that rotates at slot 0 never accepts the older circuits.
        let (mut fresh, _, _, _) = funded_transfer(&[[1; 32], [2; 32]], &[3, 4]);
        schedule_vk_rotation(&mut fresh, PRIVATE_NOTE_V10_CIRCUIT_ID, 0).unwrap();
        assert_eq!(private_note_circuit_at(&fresh, 0), PRIVATE_NOTE_V10_CIRCUIT_ID);
    }

    #[test]
    fn private_note_v12_follows_v11_and_stays_there() {
        let mut state = StateTree::new();
        set_v9_activation_slot(&mut state, 0).unwrap();
        schedule_vk_rotation(&mut state, PRIVATE_NOTE_V11_CIRCUIT_ID, 10).unwrap();
        assert!(schedule_vk_rotation(&mut state, PRIVATE_NOTE_V12_CIRCUIT_ID, 9).is_err());
        schedule_vk_rotation(&mut state, PRIVATE_NOTE_V12_CIRCUIT_ID, 10).unwrap();
        assert_eq!(private_note_circuit_at(&state, 9), PRIVATE_NOTE_V9_CIRCUIT_ID);
        assert_eq!(private_note_circuit_at(&state, 10), PRIVATE_NOTE_V12_CIRCUIT_ID);
        assert!(schedule_vk_rotation(&mut state, PRIVATE_NOTE_V11_CIRCUIT_ID, 11).is_err());
    }

    /// Rotations are append-only along the circuit sequence, and
    /// a later rotation keeps the earlier one in force up to its own slot.
    #[test]
    fn private_note_rotation_after_pns10_only_moves_forward() {
        let (mut state, _, _, _) = funded_transfer(&[[1; 32], [2; 32]], &[3, 4]);
        set_v9_activation_slot(&mut state, 10).unwrap();
        schedule_vk_rotation(&mut state, PRIVATE_NOTE_V10_CIRCUIT_ID, 40).unwrap();
        // PNS11 from a slot before the PNS10 rotation would move that switch.
        assert!(schedule_vk_rotation(&mut state, PRIVATE_NOTE_V11_CIRCUIT_ID, 39).is_err());
        schedule_vk_rotation(&mut state, PRIVATE_NOTE_V11_CIRCUIT_ID, 60).unwrap();
        assert_eq!(private_note_circuit_at(&state, 39), PRIVATE_NOTE_V9_CIRCUIT_ID);
        assert_eq!(private_note_circuit_at(&state, 40), PRIVATE_NOTE_V10_CIRCUIT_ID);
        assert_eq!(private_note_circuit_at(&state, 59), PRIVATE_NOTE_V10_CIRCUIT_ID);
        assert_eq!(private_note_circuit_at(&state, 60), PRIVATE_NOTE_V11_CIRCUIT_ID);
        assert_eq!(
            pending_vk_rotation(&state),
            Some(PendingVkRotation { circuit_id: PRIVATE_NOTE_V11_CIRCUIT_ID, activation_slot: 60 })
        );
        // The latest record resubmitted is a no-op; anything else is refused.
        schedule_vk_rotation(&mut state, PRIVATE_NOTE_V11_CIRCUIT_ID, 60).unwrap();
        assert!(schedule_vk_rotation(&mut state, PRIVATE_NOTE_V11_CIRCUIT_ID, 61).is_err());
        assert!(schedule_vk_rotation(&mut state, PRIVATE_NOTE_V10_CIRCUIT_ID, 70).is_err());
        assert!(schedule_vk_rotation(&mut state, [0x55; 32], 70).is_err());
        assert_eq!(private_note_circuit_at(&state, 60), PRIVATE_NOTE_V11_CIRCUIT_ID);

        // A genesis that rotates straight to PNS11, after a signal, uses it from slot 0.
        let (mut fresh, _, _, _) = funded_transfer(&[[1; 32], [2; 32]], &[3, 4]);
        schedule_vk_rotation(&mut fresh, [0x55; 32], 5).unwrap();
        schedule_vk_rotation(&mut fresh, PRIVATE_NOTE_V11_CIRCUIT_ID, 0).unwrap();
        assert_eq!(private_note_circuit_at(&fresh, 0), PRIVATE_NOTE_V11_CIRCUIT_ID);
        assert!(schedule_vk_rotation(&mut fresh, PRIVATE_NOTE_V10_CIRCUIT_ID, 0).is_err());
    }

    /// A funded pool plus a transfer spending `nullifiers` at `note_root`.
    #[cfg(test)]
    fn funded_transfer(
        nullifiers: &[[u8; 32]],
        commitments: &[u8],
    ) -> (StateTree, PrivateAssetId, [u8; 32], PrivateTransfer) {
        use ace_runtime::types::private_note::{
            Nullifier, PrivateInput, PrivateNoteProof, PrivateNoteProofSystem, PrivateTransfer,
            PRIVATE_NOTE_FEE,
        };

        let mut state = StateTree::new();
        let sender = AccountId::from_bytes([9u8; 32]);
        state.insert(Account::with_balance(sender, 0));
        open_pool(&mut state);

        let asset = PrivateAssetId([0xC1; 32]);
        admit_private_asset(&mut state, asset, true).unwrap();
        let shielded = 100u64 + PRIVATE_NOTE_FEE;
        credit_pn_user_asset_balance(&mut state, sender, asset, shielded).unwrap();
        execute_shield(
            &mut state,
            sender,
            match shield_op_for_asset(sender, asset, shielded) {
                PrivateNoteOp::Shield(op) => op,
                _ => unreachable!(),
            },
        )
        .unwrap();

        let note_root = state.private_note_root();
        let transfer = PrivateTransfer {
            asset_id: asset,
            inputs: nullifiers
                .iter()
                .map(|n| PrivateInput {
                    nullifier: Nullifier(*n),
                    merkle_root: note_root,
                })
                .collect(),
            outputs: commitments
                .iter()
                .map(|byte| PrivateOutput {
                    commitment: compute_note_commitment(
                        asset,
                        1,
                        [*byte; 32],
                        [byte.wrapping_add(1); 32],
                        [byte.wrapping_add(2); 32],
                    ),
                    encrypted_notes: vec![EncryptedNote {
                        recipient_hint: [0u8; 32],
                        envelope_version: PRIVATE_NOTE_VERSION,
                        envelope: vec![1],
                    }],
                })
                .collect(),
            fee: PRIVATE_NOTE_FEE,
            proof: PrivateNoteProof {
                system: PrivateNoteProofSystem::ZkAceCircleStark,
                circuit_id: PRIVATE_NOTE_ZKACE_STARK_CIRCUIT_ID,
                batch_id: None,
                proof: vec![1],
            },
            policy_pseudonym: [0u8; 32],
            attribute_gate: [0u8; 32],
            policy_epoch: 0,
            operation_class: 0,
            trusted_issuer_root: [0u8; 32],
        };
        (state, asset, note_root, transfer)
    }

    #[test]
    fn a_nullifier_retires_a_note_exactly_once() {
        // Double-spend is the failure the whole nullifier set exists to stop.
        // The second attempt must be refused even though its proof, root and
        // shape are all still valid.
        let (mut state, _asset, note_root, transfer) = funded_transfer(&[[0x11; 32]], &[0x21]);
        let replay = PrivateTransfer {
            outputs: vec![PrivateOutput {
                commitment: compute_note_commitment(
                    transfer.asset_id,
                    1,
                    [0x31; 32],
                    [0x32; 32],
                    [0x33; 32],
                ),
                encrypted_notes: transfer.outputs[0].encrypted_notes.clone(),
            }],
            ..transfer.clone()
        };

        execute_private_transfer_preverified(&mut state, [0x77; 32], transfer, note_root, 1)
            .expect("first spend lands");
        assert!(state.private_note_nullifier_contains(&[0x11; 32]));

        let err =
            execute_private_transfer_preverified(&mut state, [0x88; 32], replay, note_root, 1)
                .expect_err("the same nullifier must not retire a second note");
        assert!(format!("{err}").contains("already consumed"));
    }

    #[test]
    fn a_repeated_nullifier_inside_one_spend_is_refused_before_execution() {
        // Execution's pre-check compares against committed state, where neither
        // copy is present yet, so this has to be caught at decode. It is the
        // reason execution can claim to need no outer rollback: were a repeat
        // to reach it, the first copy would be consumed and the second would
        // fail, leaving a nullifier burned by a transaction that never applied.
        // Exactly the arity consensus requires, so the repeat is what fails
        // rather than the shape.
        let (_state, _asset, _root, transfer) =
            funded_transfer(&[[0x11; 32], [0x11; 32]], &[0x21, 0x22]);
        let err = PrivateNoteOp::Transfer(transfer)
            .validate_shape()
            .expect_err("a spend may not list one nullifier twice");
        assert!(err.contains("repeats an input nullifier"), "got: {err}");
    }

    #[test]
    fn both_entry_points_refuse_a_malformed_spend() {
        // Execution consumes the first nullifier before it can notice a
        // repeat, so it is safe only because nothing malformed reaches it. That
        // is a property of two separate call paths — decode for a single
        // transaction, an explicit check for the batch path — and neither is
        // visible from the code that depends on it. Pinned here so removing
        // either is a failing test rather than a burned nullifier.
        let (mut state, _asset, root, transfer) =
            funded_transfer(&[[0x11; 32], [0x11; 32]], &[0x21, 0x22]);
        let op = PrivateNoteOp::Transfer(transfer);

        // Batch path.
        let err = execute_private_note_op_preverified(
            &mut state,
            AccountId::from_bytes([9u8; 32]),
            [0x77; 32],
            op.clone(),
            root,
            1,
        )
        .expect_err("the batch path must not apply a malformed spend");
        assert!(format!("{err}").contains("shape"), "got: {err}");

        // Single-transaction path: `encode` refuses to build this at all, so
        // the wire form is assembled directly, the way a hostile peer would.
        let mut payload = vec![crate::executor::OP_PRIVATE_NOTE];
        payload.extend_from_slice(&bincode::serialize(&op).unwrap());
        let err = crate::executor::TransactionOp::decode(&payload)
            .expect_err("decode must not hand execution a malformed spend");
        assert!(
            format!("{err}").contains("repeats an input nullifier"),
            "got: {err}"
        );

        assert!(!state.private_note_nullifier_contains(&[0x11; 32]));
    }

    #[test]
    fn a_rejected_spend_leaves_the_pool_exactly_as_it_was() {
        // The rollback claim in this module, stated as a test: a spend that
        // fails partway must consume nothing and create nothing.
        let (mut state, asset, note_root, transfer) = funded_transfer(&[[0x11; 32]], &[0x21]);
        let good_commitment = transfer.outputs[0].commitment.0;

        // Second input's root disagrees with the verified one.
        let mut tampered = transfer.clone();
        tampered
            .inputs
            .push(ace_runtime::types::private_note::PrivateInput {
                nullifier: ace_runtime::types::private_note::Nullifier([0x12; 32]),
                merkle_root: [0xFF; 32],
            });

        let escrow_before = pn_escrow_balance(&state, asset);
        let root_before = state.private_note_root();

        let err =
            execute_private_transfer_preverified(&mut state, [0x77; 32], tampered, note_root, 1)
                .expect_err("an input rooted elsewhere must not spend");
        assert!(format!("{err}").contains("merkle_root"));

        assert!(!state.private_note_nullifier_contains(&[0x11; 32]));
        assert!(!state.private_note_nullifier_contains(&[0x12; 32]));
        assert!(!state.private_note_commitment_contains(&good_commitment));
        assert_eq!(pn_escrow_balance(&state, asset), escrow_before);
        assert_eq!(state.private_note_root(), root_before);
    }

    #[test]
    fn a_commitment_already_in_the_tree_cannot_be_appended_again() {
        // Positions are the tree's identity for a note. Re-appending an
        // existing commitment would give one note two of them, and a spend
        // proved against either would retire the other.
        let (mut state, _asset, note_root, transfer) = funded_transfer(&[[0x11; 32]], &[0x21]);
        execute_private_transfer_preverified(
            &mut state,
            [0x77; 32],
            transfer.clone(),
            note_root,
            1,
        )
        .expect("first spend lands");

        let root = state.private_note_root();
        let mut again = transfer;
        again.inputs[0].nullifier = ace_runtime::types::private_note::Nullifier([0x13; 32]);
        again.inputs[0].merkle_root = root;

        let err = execute_private_transfer_preverified(&mut state, [0x99; 32], again, root, 1)
            .expect_err("a commitment may enter the tree once");
        assert!(format!("{err}").contains("already exists"));
    }

    #[test]
    fn relabelling_a_transfer_changes_the_statement_it_must_prove() {
        // The root of RED-1. A transfer's statement used to set `boundary_asset`
        // to HIDDEN, and with the mandatory 2-in/2-out arity the asset reached
        // `pack_nullifiers`/`pack_commitments` only through dummy slots that a
        // well-formed spend does not have — so two different labels produced
        // byte-identical statements and one proof stood for both, while
        // consensus used the label to choose whose escrow paid the fee and
        // whether that fee minted ACE.
        let (_state, asset_x, note_root, transfer) =
            funded_transfer(&[[0x11; 32], [0x12; 32]], &[0x21, 0x22]);
        let asset_y = PrivateAssetId([0xD2; 32]);
        assert_ne!(asset_x, asset_y);

        let relabelled = PrivateTransfer {
            asset_id: asset_y,
            ..transfer.clone()
        };

        assert_ne!(
            transfer.public_inputs(note_root),
            relabelled.public_inputs(note_root),
            "a relabelled transfer must be a different statement, or one proof \
             stands for both and the label is unproven again"
        );
        assert_eq!(transfer.public_inputs(note_root).boundary_asset, asset_x.0);
        assert_eq!(
            relabelled.public_inputs(note_root).boundary_asset,
            asset_y.0
        );
    }

    #[test]
    fn the_fee_reward_path_can_no_longer_be_steered_by_a_label() {
        // The escalation: labelling a worthless asset as NATIVE_ACE made
        // `private_note_in_band_fee_for_rewards` mint real ACE into the epoch
        // pot against value that was never ACE. The guard reads the same label,
        // so what protects it is that the label is now part of the statement:
        // the relabelled operation needs its own proof, which the attacker
        // cannot produce for notes of another asset.
        use ace_runtime::types::private_note::PRIVATE_NOTE_FEE;

        let cheap = PrivateAssetId([0xD3; 32]);
        let (_state, _asset, root, base) =
            funded_transfer(&[[0x11; 32], [0x12; 32]], &[0x21, 0x22]);
        let honest = PrivateTransfer {
            asset_id: cheap,
            ..base
        };
        let relabelled = PrivateTransfer {
            asset_id: PrivateAssetId::NATIVE_ACE,
            ..honest.clone()
        };

        assert_ne!(
            honest.public_inputs(root),
            relabelled.public_inputs(root),
            "the mint decision must not turn on a value outside the statement"
        );

        let encode = |t: &PrivateTransfer| {
            crate::executor::TransactionOp::PrivateNote {
                op: PrivateNoteOp::Transfer(t.clone()),
            }
            .encode()
        };
        // The reward guard itself is unchanged and still correct: it mints for
        // native ACE and refuses otherwise. It is now fed a label a proof binds.
        assert_eq!(
            crate::executor::private_note_in_band_fee_for_rewards(&encode(&honest)),
            None
        );
        assert_eq!(
            crate::executor::private_note_in_band_fee_for_rewards(&encode(&relabelled)),
            Some(PRIVATE_NOTE_FEE)
        );
    }

    #[test]
    fn two_assets_can_be_admitted_now_that_the_label_is_proven() {
        // The interlock that used to stand here refused a second admitted asset,
        // because a transfer's asset label chose whose escrow paid the fee while
        // no proof covered it. The statement names the asset now, so a
        // relabelled spend is a different statement and its proof does not
        // verify — the hazard is gone at the root and the configuration is safe.
        let mut state = StateTree::new();
        open_private_note_pool_for_test(&mut state, AccountId::from_bytes([1u8; 32]));
        assert_eq!(admitted_private_asset_count(&state), 1);

        let second = PrivateAssetId([0xD4; 32]);
        admit_private_asset(&mut state, second, true).unwrap();
        assert!(is_private_asset_admitted(&state, second));
        assert_eq!(admitted_private_asset_count(&state), 2);
    }

    #[test]
    fn blue_the_admitted_count_tracks_admission_both_ways() {
        // The gate is only as good as the count behind it, and the count cannot
        // be rebuilt by scanning — the per-asset flags are not enumerable — so
        // a drift here would silently re-open the hazard.
        let mut state = StateTree::new();
        let a = PrivateAssetId([0xE1; 32]);
        let b = PrivateAssetId([0xE2; 32]);
        assert_eq!(admitted_private_asset_count(&state), 0);

        admit_private_asset(&mut state, a, true).unwrap();
        assert_eq!(admitted_private_asset_count(&state), 1);
        // Idempotent: admitting twice must not double-count, or withdrawing
        // once would leave the count above the truth and the gate shut forever.
        admit_private_asset(&mut state, a, true).unwrap();
        assert_eq!(admitted_private_asset_count(&state), 1);

        admit_private_asset(&mut state, b, true).unwrap();
        assert_eq!(admitted_private_asset_count(&state), 2);

        admit_private_asset(&mut state, b, false).unwrap();
        assert_eq!(admitted_private_asset_count(&state), 1);
        // Withdrawing something never admitted must not underflow into a huge
        // count, which would shut the gate permanently.
        admit_private_asset(&mut state, PrivateAssetId([0xE9; 32]), false).unwrap();
        assert_eq!(admitted_private_asset_count(&state), 1);

        admit_private_asset(&mut state, a, false).unwrap();
        assert_eq!(admitted_private_asset_count(&state), 0);
    }

    /// Accepts every proof except one carrying a poison marker, so a block can
    /// hold a genuinely invalid spend alongside genuinely valid ones.
    #[cfg(test)]
    struct PoisonAwarePrivateNoteProofVerifier;

    #[cfg(test)]
    impl PrivateNoteProofVerifier for PoisonAwarePrivateNoteProofVerifier {
        fn verify_private_note(
            &self,
            _public: &PrivateNotePublicInputs,
            proof: &PrivateNoteProof,
        ) -> Result<(), String> {
            if proof.proof.first() == Some(&0xBA) {
                return Err("poisoned proof".into());
            }
            Ok(())
        }
    }

    #[cfg(test)]
    fn anonymous_private_note_tx(
        op: PrivateNoteOp,
    ) -> ace_runtime::types::transaction::Transaction {
        use ace_runtime::crypto::attestation::make_credential;
        use ace_runtime::types::attestation::{Attestation, Domain};
        use ace_runtime::types::transaction::Transaction;

        let payload = crate::executor::TransactionOp::PrivateNote { op }.encode();
        let mut obj_hash = [0u8; 32];
        obj_hash.copy_from_slice(&Sha256::digest(&payload));
        let domain = Domain::new(122_766, 0);
        let idcom = crate::executor::ANONYMOUS_SPENDER;
        Transaction::new(
            payload,
            Attestation {
                obj_hash,
                idcom,
                domain,
                context_tag: [0u8; 16],
                credential: make_credential(&[3u8; 32], &obj_hash, &idcom, &domain, &[0u8; 16]),
            },
        )
    }

    #[test]
    fn one_bad_proof_must_not_fail_every_confidential_spend_in_the_block() {
        // A block verifies its private-note proofs as one batch. A single Err
        // used to fail *every* non-shield spend in the block, and the mempool
        // does not verify proofs at admission — only shape and size — so one
        // anonymous transaction carrying random bytes of the right length, which
        // costs nothing and names no sender, would take down every honest
        // confidential transfer and unshield it shared a block with. Repeat once
        // per block and the pool is unusable for free.
        use ace_runtime::types::private_note::{Nullifier, PrivateTransfer};

        let (mut state, asset, _root, honest) =
            funded_transfer(&[[0x11; 32], [0x12; 32]], &[0x21, 0x22]);
        // Second honest spend, disjoint from the first.
        let (_, _, _, other) = funded_transfer(&[[0x31; 32], [0x32; 32]], &[0x41, 0x42]);
        let mut other = PrivateTransfer {
            asset_id: asset,
            ..other
        };
        let root = state.private_note_root();
        for t in [&mut other] {
            for input in t.inputs.iter_mut() {
                input.merkle_root = root;
            }
        }
        let mut honest = honest;
        for input in honest.inputs.iter_mut() {
            input.merkle_root = root;
        }

        // Escrow enough for every fee in the block, so a shortfall cannot be
        // mistaken for the isolation failing.
        let topper = AccountId::from_bytes([0x6F; 32]);
        state.insert(Account::with_balance(topper, 0));
        credit_pn_user_asset_balance(&mut state, topper, asset, 1_000_000).unwrap();
        execute_shield(
            &mut state,
            topper,
            match shield_op_for_asset(topper, asset, 1_000_000) {
                PrivateNoteOp::Shield(op) => op,
                _ => unreachable!(),
            },
        )
        .unwrap();
        let root = state.private_note_root();
        for input in honest.inputs.iter_mut() {
            input.merkle_root = root;
        }
        for input in other.inputs.iter_mut() {
            input.merkle_root = root;
        }

        // The attacker's spend: well-formed, unverifiable, free to submit.
        let mut poison = PrivateTransfer {
            asset_id: asset,
            ..honest.clone()
        };
        poison.inputs[0].nullifier = Nullifier([0x51; 32]);
        poison.inputs[1].nullifier = Nullifier([0x52; 32]);
        poison.outputs = (0x61u8..=0x62)
            .map(|b| PrivateOutput {
                commitment: compute_note_commitment(asset, 1, [b; 32], [b + 1; 32], [b + 2; 32]),
                encrypted_notes: honest.outputs[0].encrypted_notes.clone(),
            })
            .collect();
        poison.proof.proof = vec![0xBA; 8];

        let txs = vec![
            anonymous_private_note_tx(PrivateNoteOp::Transfer(poison)),
            anonymous_private_note_tx(PrivateNoteOp::Transfer(honest)),
            anonymous_private_note_tx(PrivateNoteOp::Transfer(other)),
        ];

        let receipts = crate::executor::execute_private_note_block_with_verifier(
            &mut state,
            &txs,
            &crate::executor::ExecutionPolicy::default(),
            &PoisonAwarePrivateNoteProofVerifier,
            1,
        );

        assert_eq!(receipts.len(), 3);
        assert!(!receipts[0].success, "the unverifiable spend must fail");
        assert!(
            receipts[1].success && receipts[2].success,
            "honest spends must survive a neighbour's bad proof: {:?} {:?}",
            receipts[1].error,
            receipts[2].error
        );
    }

    /// Refuses only as a batch: every individual verify passes. Stands in for
    /// an aggregation-level failure that no single proof accounts for.
    #[cfg(test)]
    struct BatchOnlyRejectingVerifier;

    #[cfg(test)]
    impl PrivateNoteProofVerifier for BatchOnlyRejectingVerifier {
        fn verify_private_note(
            &self,
            _public: &PrivateNotePublicInputs,
            _proof: &PrivateNoteProof,
        ) -> Result<(), String> {
            Ok(())
        }

        fn verify_private_note_batch(
            &self,
            _requests: &[PrivateNoteProofRequest<'_>],
        ) -> Result<(), String> {
            Err("aggregate check failed".into())
        }
    }

    #[test]
    fn isolating_a_batch_failure_must_never_turn_it_into_an_acceptance() {
        // Isolation exists so one bad spend cannot fail the rest. It must not
        // become a way to launder a rejection: when the batch refuses and no
        // single spend accounts for it, nothing here can tell which one is at
        // fault, so all of them are refused. Getting this backwards would make
        // every batch-level check bypassable by triggering it.
        let (mut state, asset, _root, honest) =
            funded_transfer(&[[0x11; 32], [0x12; 32]], &[0x21, 0x22]);
        let root = state.private_note_root();
        let mut honest = honest;
        for input in honest.inputs.iter_mut() {
            input.merkle_root = root;
        }
        let _ = asset;

        let txs = vec![anonymous_private_note_tx(PrivateNoteOp::Transfer(honest))];
        let receipts = crate::executor::execute_private_note_block_with_verifier(
            &mut state,
            &txs,
            &crate::executor::ExecutionPolicy::default(),
            &BatchOnlyRejectingVerifier,
            1,
        );

        assert_eq!(receipts.len(), 1);
        assert!(
            !receipts[0].success,
            "a batch-only refusal must still refuse"
        );
        assert!(
            receipts[0]
                .error
                .as_deref()
                .unwrap_or_default()
                .contains("aggregate check failed"),
            "and must say what refused it: {:?}",
            receipts[0].error
        );
    }

    #[test]
    fn a_spend_survives_notes_appended_ahead_of_it() {
        // The property the anchor window exists for. A wallet can only prove
        // against the tip it can see, and every commitment appended before its
        // transaction executes — anyone's shield, anyone's transfer — moves the
        // live root. Requiring an exact match capped the pool at one
        // commitment-appending transaction per block and let anyone who could
        // influence ordering fail every confidential spend behind a single
        // cheap shield.
        let (mut state, asset, anchored_root, transfer) =
            funded_transfer(&[[0x11; 32], [0x12; 32]], &[0x21, 0x22]);
        assert_eq!(transfer.inputs[0].merkle_root, anchored_root);

        // Someone else's notes land first. The amounts differ because the
        // fixture derives rho and rseed from constants, so the amount is what
        // keeps each commitment distinct.
        for (tag, amount) in [(0x7Bu8, 1_000_000u64), (0x7C, 2_000_000), (0x7D, 5_000_000)] {
            let other = AccountId::from_bytes([tag; 32]);
            state.insert(Account::with_balance(other, 0));
            credit_pn_user_asset_balance(&mut state, other, asset, amount).unwrap();
            execute_shield(
                &mut state,
                other,
                match shield_op_for_asset(other, asset, amount) {
                    PrivateNoteOp::Shield(op) => op,
                    _ => unreachable!(),
                },
            )
            .unwrap();
        }
        assert_ne!(
            state.private_note_root(),
            anchored_root,
            "the live root must have moved, or this proves nothing"
        );

        execute_private_note_op(
            &mut state,
            AccountId::from_bytes(crate::executor::ANONYMOUS_SPENDER),
            [0x77; 32],
            PrivateNoteOp::Transfer(transfer),
            &PoisonAwarePrivateNoteProofVerifier,
            1,
        )
        .expect("a spend anchored inside the window still settles");
    }

    #[test]
    fn a_spend_anchored_outside_the_window_is_refused() {
        // The window is what makes an old anchor safe, so an anchor nobody
        // recognises must be refused rather than waved through — otherwise a
        // spend could name a root that never existed and prove membership in a
        // tree of its own choosing.
        let (mut state, _asset, _root, transfer) =
            funded_transfer(&[[0x11; 32], [0x12; 32]], &[0x21, 0x22]);

        let mut forged = transfer;
        for input in forged.inputs.iter_mut() {
            input.merkle_root = [0xAB; 32];
        }

        let err = execute_private_note_op(
            &mut state,
            AccountId::from_bytes(crate::executor::ANONYMOUS_SPENDER),
            [0x77; 32],
            PrivateNoteOp::Transfer(forged),
            &PoisonAwarePrivateNoteProofVerifier,
            1,
        )
        .expect_err("an unrecognised anchor must not authorise a spend");
        assert!(
            format!("{err}").contains("outside the accepted window"),
            "got: {err}"
        );
    }

    #[test]
    fn inputs_must_agree_on_the_anchor_they_were_proved_against() {
        // A spend proved against two different trees is not a spend anyone can
        // check. Taking the first input's root and ignoring the rest would let
        // one input ride on an anchor the other never proved against.
        let (mut state, _asset, root, transfer) =
            funded_transfer(&[[0x11; 32], [0x12; 32]], &[0x21, 0x22]);

        let mut split = transfer;
        split.inputs[0].merkle_root = root;
        split.inputs[1].merkle_root = [0xCD; 32];

        let err = execute_private_note_op(
            &mut state,
            AccountId::from_bytes(crate::executor::ANONYMOUS_SPENDER),
            [0x77; 32],
            PrivateNoteOp::Transfer(split),
            &PoisonAwarePrivateNoteProofVerifier,
            1,
        )
        .expect_err("inputs must name one anchor");
        assert!(
            format!("{err}").contains("disagree about the anchor"),
            "got: {err}"
        );
    }

    #[test]
    fn every_operation_that_appends_leaves_an_anchor_behind() {
        // Recording is once per operation, not once per append, because
        // `private_note_root` rebuilds the tree on every call. That trades the
        // "impossible to forget" property of putting it in the append for cost,
        // so each operation that appends is pinned here: if one stops
        // recording, the root it leaves is unanchorable and every spend built on
        // it fails.
        let (mut state, asset, _root, transfer) =
            funded_transfer(&[[0x11; 32], [0x12; 32]], &[0x21, 0x22]);

        // Shield left one behind — `funded_transfer` shields to fund escrow.
        assert!(
            is_recognized_note_anchor(&state, &state.private_note_root()),
            "a shield must leave its root anchorable"
        );

        let root = state.private_note_root();
        let mut transfer = transfer;
        for input in transfer.inputs.iter_mut() {
            input.merkle_root = root;
        }
        execute_private_transfer_preverified(&mut state, [0x77; 32], transfer, root, 1).unwrap();
        assert!(
            is_recognized_note_anchor(&state, &state.private_note_root()),
            "a transfer must leave its root anchorable"
        );

        let _ = asset;
    }

    #[test]
    fn the_window_forgets_oldest_first() {
        // Forgetting a live anchor would strand wallets holding a proof against
        // it. Eviction is driven off the head counter, so the counter is moved
        // rather than the window filled: `private_note_root` rebuilds the whole
        // tree on every call, which makes recording 4096 anchors quadratic and
        // is a property of the tree, not of what this test is checking.
        let mut state = StateTree::new();
        let owner = private_note_authority_id();
        state.insert(Account::with_balance(owner, 0));

        state.private_note_commitment_append([1u8; 32]).unwrap();
        record_note_anchor(&mut state);
        let oldest = state.private_note_root();
        assert!(is_recognized_note_anchor(&state, &oldest));

        // Stand exactly one record away from evicting it.
        write_u64_storage(
            &mut state,
            &owner,
            note_anchor_head_slot(),
            PRIVATE_NOTE_ANCHOR_WINDOW,
        );

        state.private_note_commitment_append([2u8; 32]).unwrap();
        record_note_anchor(&mut state);
        let newest = state.private_note_root();

        assert!(
            !is_recognized_note_anchor(&state, &oldest),
            "the anchor a full window back is forgotten"
        );
        assert!(
            is_recognized_note_anchor(&state, &newest),
            "and the one that replaced it is live"
        );
    }

    #[test]
    fn an_operation_class_cannot_be_borrowed_across_spend_kinds() {
        // RED: `operation_class` is chosen by the spender and decides which
        // attribute-gate template the spend is measured against, but nothing
        // compares it to what the spend actually does. The statement carries
        // `kind` (Transfer or Unshield) and it is proof-bound, yet the template
        // lookup ignores it.
        //
        // So an operator publishing a lenient class for in-pool transfers and a
        // strict one for leaving the pool gets neither: a holder of the lenient
        // credential declares that class while performing an unshield, the gate
        // finds the lenient template, matches their registered leaf, and lets
        // them exit.
        use crate::vc_issuer_registry::{
            compute_vc_attestation_leaf, register_vc_attestation, set_allowed_attribute_gate,
            set_asset_requires_vc_gate, set_trusted_issuer, set_trusted_issuer_set_root,
            TrustedIssuerRecord,
        };
        use ace_runtime::types::private_note::SpendKind;

        let mut state = StateTree::new();
        let asset = PrivateAssetId::NATIVE_ACE;
        set_asset_requires_vc_gate(&mut state, asset.0, true);
        set_trusted_issuer_set_root(&mut state, [0x77; 32]);

        let issuer = [0x42u8; 32];
        set_trusted_issuer(
            &mut state,
            issuer,
            TrustedIssuerRecord {
                active: true,
                valid_from_slot: 0,
                valid_until_slot: u64::MAX,
            },
        );

        // Class 1 for in-pool transfers, lenient. Class 2 for leaving the pool,
        // strict. Templates are filed under the kind they govern.
        let lenient = [0xA1u8; 32];
        let strict = [0xA2u8; 32];
        let transfer_kind = SpendKind::Transfer as u8;
        let unshield_kind = SpendKind::Unshield as u8;
        set_allowed_attribute_gate(&mut state, asset.0, transfer_kind, 1, lenient);
        set_allowed_attribute_gate(&mut state, asset.0, unshield_kind, 2, strict);

        // The spender holds only the lenient credential.
        let pseudonym = [0x11u8; 32];
        let held = compute_vc_attestation_leaf(pseudonym, lenient, 7, 1);
        register_vc_attestation(&mut state, held, issuer, u64::MAX).unwrap();

        let statement = |kind: SpendKind, gate: [u8; 32], class: u32| PrivateNotePublicInputs {
            output_delivery: None,
            kind,
            boundary_asset: asset.0,
            note_root: [0u8; 32],
            nullifiers: [[1u8; 32], [2u8; 32]],
            output_commitments: [[3u8; 32], [4u8; 32]],
            fee: 0,
            public_amount: if matches!(kind, SpendKind::Unshield) {
                5
            } else {
                0
            },
            transparent_destination: if matches!(kind, SpendKind::Unshield) {
                [9u8; 32]
            } else {
                [0u8; 32]
            },
            policy_pseudonym: pseudonym,
            attribute_gate: gate,
            policy_epoch: 7,
            operation_class: class,
            trusted_issuer_root: [0x77; 32],
        };

        // The credential works for what it was issued for.
        enforce_vc_attribute_gate(
            &state,
            asset,
            &statement(SpendKind::Transfer, lenient, 1),
            1,
        )
        .expect("a transfer credential authorises a transfer");

        // The strict class is out of reach: no leaf the spender holds matches it.
        assert!(
            enforce_vc_attribute_gate(&state, asset, &statement(SpendKind::Unshield, strict, 2), 1)
                .is_err(),
            "the credential they hold must not satisfy the strict class"
        );

        // And the attack: the same unshield declaring the lenient class. Before
        // the kind entered the lookup key this was admitted, because the class
        // was a claim about what the spend was doing and nothing compared it to
        // what the spend did.
        let err = enforce_vc_attribute_gate(
            &state,
            asset,
            &statement(SpendKind::Unshield, lenient, 1),
            1,
        )
        .expect_err("a transfer credential must not authorise leaving the pool");
        assert!(
            format!("{err}").contains("no allowed attribute-gate template"),
            "and it is the missing template that refuses it: {err}"
        );
    }

    #[test]
    fn unshield_to_a_missing_account_is_refused_before_consuming_anything() {
        use ace_runtime::types::private_note::{
            Nullifier, PrivateInput, PrivateNoteProof, PrivateNoteProofSystem, Unshield,
            PRIVATE_NOTE_FEE,
        };

        let mut state = StateTree::new();
        let sender = AccountId::from_bytes([1u8; 32]);
        let missing = AccountId::from_bytes([3u8; 32]);
        state.insert(Account::with_balance(sender, 0));
        open_pool(&mut state);

        let obtc = PrivateAssetId([0xB7; 32]);
        admit_private_asset(&mut state, obtc, true).unwrap();
        credit_pn_user_asset_balance(&mut state, sender, obtc, 1_000_000).unwrap();
        execute_shield(
            &mut state,
            sender,
            match shield_op_for_asset(sender, obtc, 1_000_000) {
                PrivateNoteOp::Shield(op) => op,
                _ => unreachable!(),
            },
        )
        .unwrap();

        let note_root = state.private_note_root();
        let inputs = (0xE1..=0xE2)
            .map(|byte| PrivateInput {
                nullifier: Nullifier([byte; 32]),
                merkle_root: note_root,
            })
            .collect();
        let outputs = (0xF1..=0xF2)
            .map(|byte| PrivateOutput {
                commitment: compute_note_commitment(obtc, 1, [byte; 32], [byte - 1; 32], [byte - 2; 32]),
                encrypted_notes: vec![EncryptedNote {
                    recipient_hint: [0u8; 32],
                    envelope_version: PRIVATE_NOTE_VERSION,
                    envelope: vec![1],
                }],
            })
            .collect();
        let unshield = Unshield {
            asset_id: obtc,
            inputs,
            outputs,
            to_idcom: missing.0,
            public_amount: 100,
            fee: PRIVATE_NOTE_FEE,
            proof: PrivateNoteProof {
                system: PrivateNoteProofSystem::ZkAceCircleStark,
                circuit_id: PRIVATE_NOTE_ZKACE_STARK_CIRCUIT_ID,
                batch_id: None,
                proof: vec![1],
            },
            policy_pseudonym: [0u8; 32],
            attribute_gate: [0u8; 32],
            policy_epoch: 0,
            operation_class: 0,
            trusted_issuer_root: [0u8; 32],
        };

        // Called without the snapshot wrapper: the hook itself must leave the pool untouched.
        let error =
            apply_unshield_state_changes(&mut state, [5u8; 32], unshield, note_root).unwrap_err();
        assert!(matches!(error, EngineError::RecipientAccountNotFound(id) if id == missing.0), "{error}");
        assert!(!state.contains(&missing));
        assert!(!state.private_note_nullifier_contains(&[0xE1; 32]));
        assert!(!state.private_note_commitment_contains(&compute_note_commitment(
            obtc, 1, [0xF1; 32], [0xF0; 32], [0xEF; 32]
        ).0));
        assert_eq!(state.private_note_root(), note_root);
    }

    #[test]
    fn unshield_refuses_when_escrow_is_insufficient() {
        use ace_runtime::types::private_note::{
            Nullifier, PrivateInput, PrivateNoteProof, PrivateNoteProofSystem, Unshield,
            PRIVATE_NOTE_FEE, PRIVATE_NOTE_MAX_INPUTS, PRIVATE_NOTE_MAX_OUTPUTS,
        };

        let mut state = StateTree::new();
        let sender = AccountId::from_bytes([1u8; 32]);
        let recipient = AccountId::from_bytes([2u8; 32]);
        state.insert(Account::with_balance(sender, 0));
        open_pool(&mut state);

        let obtc = PrivateAssetId([0xB7; 32]);
        admit_private_asset(&mut state, obtc, true).unwrap();
        credit_pn_user_asset_balance(&mut state, sender, obtc, 100).unwrap();
        execute_shield(
            &mut state,
            sender,
            match shield_op_for_asset(sender, obtc, 100) {
                PrivateNoteOp::Shield(op) => op,
                _ => unreachable!(),
            },
        )
        .unwrap();

        let note_root = state.private_note_root();
        let mut inputs = Vec::with_capacity(PRIVATE_NOTE_MAX_INPUTS);
        for byte in 0xC1..=0xC2 {
            inputs.push(PrivateInput {
                nullifier: Nullifier([byte; 32]),
                merkle_root: note_root,
            });
        }
        let mut outputs = Vec::with_capacity(PRIVATE_NOTE_MAX_OUTPUTS);
        for byte in 0xD1..=0xD2 {
            outputs.push(PrivateOutput {
                commitment: compute_note_commitment(
                    obtc,
                    1,
                    [byte; 32],
                    [byte + 1; 32],
                    [byte + 2; 32],
                ),
                encrypted_notes: vec![EncryptedNote {
                    recipient_hint: [0u8; 32],
                    envelope_version: PRIVATE_NOTE_VERSION,
                    envelope: vec![1],
                }],
            });
        }
        let unshield = Unshield {
            asset_id: obtc,
            inputs,
            outputs,
            to_idcom: recipient.0,
            public_amount: 200,
            fee: PRIVATE_NOTE_FEE,
            proof: PrivateNoteProof {
                system: PrivateNoteProofSystem::ZkAceCircleStark,
                circuit_id: PRIVATE_NOTE_ZKACE_STARK_CIRCUIT_ID,
                batch_id: None,
                proof: vec![1],
            },
            policy_pseudonym: [0u8; 32],
            attribute_gate: [0u8; 32],
            policy_epoch: 0,
            operation_class: 0,
            trusted_issuer_root: [0u8; 32],
        };

        let error =
            apply_unshield_state_changes(&mut state, [4u8; 32], unshield, note_root).unwrap_err();
        assert!(
            matches!(
                error,
                EngineError::InsufficientBalance {
                    have: 100,
                    need
                } if need == 200 + PRIVATE_NOTE_FEE
            ),
            "{error}"
        );
        assert_eq!(pn_escrow_balance(&state, obtc), 100);
        assert_eq!(pn_user_asset_balance(&state, recipient, obtc), 0);
    }

    #[test]
    fn batch_verification_fails_closed_when_any_proof_is_rejected() {
        use ace_runtime::types::private_note::{
            PrivateNoteProof, PrivateNoteProofSystem, PrivateNotePublicInputs, SpendKind,
            PRIVATE_NOTE_MAX_INPUTS, PRIVATE_NOTE_MAX_OUTPUTS,
        };

        let mut nullifiers = [[0u8; 32]; PRIVATE_NOTE_MAX_INPUTS];
        nullifiers[0] = [0x11; 32];
        nullifiers[1] = [0x12; 32];
        let mut outputs = [[0u8; 32]; PRIVATE_NOTE_MAX_OUTPUTS];
        outputs[0] = [0x21; 32];
        outputs[1] = [0x22; 32];
        let good_public = PrivateNotePublicInputs {
            output_delivery: None,
            kind: SpendKind::Transfer,
            boundary_asset: PrivateAssetId::NATIVE_ACE.0,
            note_root: [0x33; 32],
            nullifiers,
            output_commitments: outputs,
            fee: 200_000,
            public_amount: 0,
            transparent_destination: [0u8; 32],
            policy_pseudonym: [0u8; 32],
            attribute_gate: [0u8; 32],
            policy_epoch: 0,
            operation_class: 0,
            trusted_issuer_root: [0u8; 32],
        };
        let good_proof = PrivateNoteProof {
            system: PrivateNoteProofSystem::ZkAceCircleStark,
            circuit_id: PRIVATE_NOTE_ZKACE_STARK_CIRCUIT_ID,
            batch_id: None,
            proof: vec![1, 2, 3],
        };
        let bad_proof = PrivateNoteProof {
            circuit_id: [0u8; 32],
            ..good_proof.clone()
        };

        let requests = [
            PrivateNoteProofRequest {
                tx_hash: [2u8; 32],
                public: good_public.clone(),
                proof: &bad_proof,
            },
            PrivateNoteProofRequest {
                tx_hash: [1u8; 32],
                public: good_public,
                proof: &good_proof,
            },
        ];

        let err = StatementGatePrivateNoteProofVerifier
            .verify_private_note_batch(&requests)
            .unwrap_err();
        assert!(err.contains("circuit_id"), "{err}");

        let err = RejectingPrivateNoteProofVerifier
            .verify_private_note_batch(&requests[..1])
            .unwrap_err();
        assert!(err.contains("not configured"), "{err}");
    }
}
