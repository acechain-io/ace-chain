//! Transaction executor: validates and applies state transitions.
//!
//! Replaces ace-runtime's simplified `execute_transactions` with real
//! account state changes. The executor decodes transaction payloads
//! into operations and applies them against the state tree.

use ace_model::account::{Account, AccountId};
use ace_model::state_tree::StateTree;
use ace_runtime::crypto::legacy::{idcom_xid, register_address_message, xaddress_hash};
use ace_runtime::crypto::sig_algo::{
    verify_signature, SignatureAlgorithm, TaggedPubkey, TaggedSignature,
};
use ace_runtime::types::private_note::PrivateNoteOp;
use ace_runtime::types::transaction::Transaction;

use crate::error::EngineError;
use crate::private_note::{
    admit_private_asset, execute_private_note_op, execute_private_note_op_preverified,
    ensure_private_note_controls_openable, private_note_controls, set_private_note_controls,
    PrivateNoteProofRequest, PrivateNoteProofVerifier,
};
use crate::receipt::{ExecutionReceipt, StateChange};
use crate::receive_policy;
use crate::transfer;
use crate::vc_issuer_registry;

/// Chain-level execution policy threaded from genesis into the executor.
#[derive(Debug, Clone, Copy, Default)]
pub struct ExecutionPolicy {
    /// When set, only this account may send `OP_APPROVE_VALIDATOR`.
    pub founder_id_com: Option<AccountId>,
}

/// Fail closed on validator admission at execution time (not just mempool).
pub fn validate_approve_validator_sender(
    policy: &ExecutionPolicy,
    sender: AccountId,
) -> Result<(), EngineError> {
    let founder = policy.founder_id_com.ok_or_else(|| {
        EngineError::InvalidPayload(
            "validator admission is disabled (no founder_id_com in genesis)".into(),
        )
    })?;
    if sender != founder {
        return Err(EngineError::InvalidPayload(format!(
            "OP_APPROVE_VALIDATOR sender {} is not the founder",
            hex::encode(sender.0)
        )));
    }
    Ok(())
}

/// Founder may exit any seat; a validator may exit only their own seat.
pub fn validate_exit_validator_sender(
    policy: &ExecutionPolicy,
    sender: AccountId,
    target: AccountId,
) -> Result<(), EngineError> {
    if sender == target {
        return Ok(());
    }
    let founder = policy.founder_id_com.ok_or_else(|| {
        EngineError::InvalidPayload(
            "validator exit by third party requires founder_id_com in genesis".into(),
        )
    })?;
    if sender != founder {
        return Err(EngineError::InvalidPayload(format!(
            "OP_EXIT_VALIDATOR sender {} is neither the target nor the founder",
            hex::encode(sender.0)
        )));
    }
    Ok(())
}

/// Native operations a ZK-ACE identity proof may authorize.
///
/// The proof binds REV to `attestation.idcom` and `chain_id`. Replay is
/// consumed via `rp_com` at execution. Other opcodes stay credential-only so
/// they cannot skip their own nonce or hook-specific replay accounting.
pub fn zk_identity_authorizes(op: &TransactionOp) -> bool {
    matches!(
        op,
        TransactionOp::Transfer { .. }
            | TransactionOp::CreateAccount { .. }
            | TransactionOp::SetAuthPubkey { .. }
            | TransactionOp::AddAuthKey { .. }
            | TransactionOp::AtomicBatch { .. }
    )
}

/// On-chain key that must verify a credential-signed native transaction.
///
/// A zero-key account has no cryptographic owner. Installing the first key
/// requires a ZK-ACE proof of the identity root, not a signature by the key
/// being installed.
pub fn credential_verify_pubkey(
    account: &Account,
    sender: AccountId,
    op: &TransactionOp,
    sig_alg: SignatureAlgorithm,
) -> Result<TaggedPubkey, EngineError> {
    match op {
        TransactionOp::SetAuthPubkey { .. } | TransactionOp::AddAuthKey { .. } => {
            match account.auth_key_for_algorithm(sig_alg) {
                Some(k) if !k.is_zero() => Ok(k.clone()),
                _ => {
                    if !account.has_provisioned_auth_key() {
                        return Err(EngineError::InvalidCredential(sender.0));
                    }
                    if !account.auth_pubkey.is_zero() {
                        Ok(account.auth_pubkey.clone())
                    } else if let Some(k) = account.auth_keys.iter().find(|k| !k.is_zero()) {
                        Ok(k.clone())
                    } else {
                        Err(EngineError::InvalidCredential(sender.0))
                    }
                }
            }
        }
        _ => Ok(account
            .auth_key_for_algorithm(sig_alg)
            .cloned()
            .unwrap_or_else(|| account.auth_pubkey.clone())),
    }
}

fn auth_key_update_preamble(
    state: &mut StateTree,
    tx: &Transaction,
    sender: AccountId,
) -> Result<Vec<StateChange>, EngineError> {
    if tx.is_zk_auth() {
        consume_zk_replay(state, tx, sender)
    } else {
        let account = state
            .get(&sender)
            .ok_or(EngineError::AccountNotFound(sender.0))?;
        if !account.has_provisioned_auth_key() {
            return Err(EngineError::InvalidCredential(tx.attestation.idcom));
        }
        Ok(Vec::new())
    }
}

fn apply_create_account(
    state: &mut StateTree,
    tx: &Transaction,
    sponsor: AccountId,
    nonce: u64,
    id_com: AccountId,
    initial_credit: u64,
    auth_pubkey: TaggedPubkey,
) -> Result<Vec<StateChange>, EngineError> {
    if id_com == sponsor {
        return Err(EngineError::InvalidPayload(
            "CreateAccount cannot create the sponsor's own account".into(),
        ));
    }
    if !tx.is_zk_auth() {
        return Err(EngineError::InvalidPayload(
            "CreateAccount requires a ZK-ACE identity proof".into(),
        ));
    }
    if auth_pubkey.is_zero() {
        return Err(EngineError::InvalidPayload(
            "CreateAccount auth_pubkey must be non-zero".into(),
        ));
    }
    if state.contains(&id_com) {
        return Err(EngineError::AccountAlreadyExists(id_com.0));
    }
    let sponsor_account = state
        .get(&sponsor)
        .ok_or(EngineError::AccountNotFound(sponsor.0))?;
    if !sponsor_account.has_provisioned_auth_key() {
        return Err(EngineError::InvalidCredential(sponsor.0));
    }
    if sponsor_account.balance < initial_credit {
        return Err(EngineError::InsufficientBalance {
            have: sponsor_account.balance,
            need: initial_credit,
        });
    }
    let mut changes = consume_zk_replay(state, tx, id_com)?;
    let sponsor_mut = state
        .get_mut(&sponsor)
        .ok_or(EngineError::AccountNotFound(sponsor.0))?;
    let old_sponsor_balance = sponsor_mut.balance;
    let nonce_change = consume_account_nonce(sponsor_mut, &sponsor, nonce)?;
    sponsor_mut.balance -= initial_credit;
    let new_sponsor_balance = sponsor_mut.balance;
    changes.push(nonce_change);
    changes.push(StateChange::BalanceChange {
        account: sponsor,
        old: old_sponsor_balance,
        new: new_sponsor_balance,
    });
    state.insert(Account::with_auth(id_com, initial_credit, auth_pubkey));
    changes.push(StateChange::AccountCreated { account: id_com });
    if initial_credit > 0 {
        changes.push(StateChange::BalanceChange {
            account: id_com,
            old: 0,
            new: initial_credit,
        });
    }
    Ok(changes)
}

fn apply_set_auth_pubkey(
    state: &mut StateTree,
    tx: &Transaction,
    sender: AccountId,
    nonce: u64,
    auth_pubkey: TaggedPubkey,
) -> Result<Vec<StateChange>, EngineError> {
    if auth_pubkey.is_zero() {
        return Err(EngineError::InvalidPayload(
            "auth_pubkey must be non-zero".into(),
        ));
    }
    let mut changes = auth_key_update_preamble(state, tx, sender)?;
    let account = state
        .get_mut(&sender)
        .ok_or(EngineError::AccountNotFound(sender.0))?;
    let nonce_change = consume_account_nonce(account, &sender, nonce)?;
    let algorithm = auth_pubkey.algorithm as u8;
    if account.auth_pubkey.is_zero() {
        if let Some(pos) = account
            .auth_keys
            .iter()
            .position(|k| k.algorithm == auth_pubkey.algorithm)
        {
            account.auth_keys.remove(pos);
        }
        account.auth_pubkey = auth_pubkey;
    } else if auth_pubkey.algorithm == account.auth_pubkey.algorithm {
        account.auth_pubkey = auth_pubkey;
    } else if let Some(pos) = account
        .auth_keys
        .iter()
        .position(|k| k.algorithm == auth_pubkey.algorithm)
    {
        account.auth_keys[pos] = auth_pubkey;
    } else {
        account
            .add_auth_key(auth_pubkey)
            .map_err(EngineError::InvalidPayload)?;
    }
    changes.push(nonce_change);
    changes.push(StateChange::AuthKeyUpdated {
        account: sender,
        algorithm,
    });
    Ok(changes)
}

fn apply_add_auth_key(
    state: &mut StateTree,
    tx: &Transaction,
    sender: AccountId,
    nonce: u64,
    auth_pubkey: TaggedPubkey,
) -> Result<Vec<StateChange>, EngineError> {
    if auth_pubkey.is_zero() {
        return Err(EngineError::InvalidPayload(
            "auth_pubkey must be non-zero".into(),
        ));
    }
    let mut changes = auth_key_update_preamble(state, tx, sender)?;
    let account = state
        .get_mut(&sender)
        .ok_or(EngineError::AccountNotFound(sender.0))?;
    let nonce_change = consume_account_nonce(account, &sender, nonce)?;
    let algorithm = auth_pubkey.algorithm as u8;
    account
        .add_auth_key(auth_pubkey)
        .map_err(EngineError::InvalidPayload)?;
    changes.push(nonce_change);
    changes.push(StateChange::AuthKeyUpdated {
        account: sender,
        algorithm,
    });
    Ok(changes)
}

/// Owner-signed receive-policy mutation: apply, then consume the sender nonce.
fn apply_receive_policy(
    state: &mut StateTree,
    sender: AccountId,
    nonce: u64,
    mutate: impl FnOnce(&mut StateTree) -> Result<Vec<StateChange>, EngineError>,
) -> Result<Vec<StateChange>, EngineError> {
    // Validate the nonce and run the fallible mutation before touching the
    // nonce, so a rejected policy change never burns it.
    let expected = state
        .get(&sender)
        .ok_or(EngineError::AccountNotFound(sender.0))?
        .nonce;
    if expected != nonce {
        return Err(EngineError::InvalidNonce { expected, got: nonce });
    }
    let mut changes = mutate(state)?;
    let account = state
        .get_mut(&sender)
        .ok_or(EngineError::AccountNotFound(sender.0))?;
    changes.push(consume_account_nonce(account, &sender, nonce)?);
    Ok(changes)
}

fn apply_approve_validator_nonce(
    state: &mut StateTree,
    tx_hash: [u8; 32],
    sender: AccountId,
    nonce: u64,
    policy: &ExecutionPolicy,
) -> Result<ExecutionReceipt, EngineError> {
    validate_approve_validator_sender(policy, sender)?;
    let account = state
        .get_mut(&sender)
        .ok_or(EngineError::AccountNotFound(sender.0))?;
    let nonce_change = consume_account_nonce(account, &sender, nonce)?;
    Ok(ExecutionReceipt {
        tx_hash,
        sender,
        success: true,
        state_changes: vec![nonce_change],
        error: None,
    })
}

/// Consume sender nonce without founder gate (governance votes, etc.).
fn apply_sender_nonce_only(
    state: &mut StateTree,
    tx_hash: [u8; 32],
    sender: AccountId,
    nonce: u64,
) -> Result<ExecutionReceipt, EngineError> {
    let account = state
        .get_mut(&sender)
        .ok_or(EngineError::AccountNotFound(sender.0))?;
    let nonce_change = consume_account_nonce(account, &sender, nonce)?;
    Ok(ExecutionReceipt {
        tx_hash,
        sender,
        success: true,
        state_changes: vec![nonce_change],
        error: None,
    })
}

fn apply_exit_validator_nonce(
    state: &mut StateTree,
    tx_hash: [u8; 32],
    sender: AccountId,
    nonce: u64,
    target: AccountId,
    policy: &ExecutionPolicy,
) -> Result<ExecutionReceipt, EngineError> {
    validate_exit_validator_sender(policy, sender, target)?;
    let account = state
        .get_mut(&sender)
        .ok_or(EngineError::AccountNotFound(sender.0))?;
    let nonce_change = consume_account_nonce(account, &sender, nonce)?;
    Ok(ExecutionReceipt {
        tx_hash,
        sender,
        success: true,
        state_changes: vec![nonce_change],
        error: None,
    })
}

/// Founder-gated VC trust-anchor / asset-gate mutation. Consumes nonce after
/// applying the registry write so a failed mutation does not advance nonce.

/// Non-founder VC attestation registration: consumes sender nonce after the
/// issuer-signature-checked registry write.
fn apply_vc_attestation_register(
    state: &mut StateTree,
    tx_hash: [u8; 32],
    sender: AccountId,
    nonce: u64,
    mutate: impl FnOnce(&mut StateTree) -> Result<(), EngineError>,
) -> Result<ExecutionReceipt, EngineError> {
    // Reject a stale nonce before the mutation so a replayed tx changes nothing.
    let expected = state
        .get(&sender)
        .ok_or(EngineError::AccountNotFound(sender.0))?
        .nonce;
    if expected != nonce {
        return Err(EngineError::InvalidNonce { expected, got: nonce });
    }
    mutate(state)?;
    let account = state
        .get_mut(&sender)
        .ok_or(EngineError::AccountNotFound(sender.0))?;
    let nonce_change = consume_account_nonce(account, &sender, nonce)?;
    Ok(ExecutionReceipt {
        tx_hash,
        sender,
        success: true,
        state_changes: vec![nonce_change],
        error: None,
    })
}

fn apply_vc_trusted_issuer(
    state: &mut StateTree,
    tx_hash: [u8; 32],
    sender: AccountId,
    nonce: u64,
    policy: &ExecutionPolicy,
    mutate: impl FnOnce(&mut StateTree) -> Result<(), EngineError>,
) -> Result<ExecutionReceipt, EngineError> {
    // Same founder gate as ApproveValidator: only genesis founder may publish
    // production trust anchors.
    validate_approve_validator_sender(policy, sender)?;
    // Reject a stale nonce before the mutation so a replayed tx changes nothing.
    let expected = state
        .get(&sender)
        .ok_or(EngineError::AccountNotFound(sender.0))?
        .nonce;
    if expected != nonce {
        return Err(EngineError::InvalidNonce { expected, got: nonce });
    }
    mutate(state)?;
    let account = state
        .get_mut(&sender)
        .ok_or(EngineError::AccountNotFound(sender.0))?;
    let nonce_change = consume_account_nonce(account, &sender, nonce)?;
    Ok(ExecutionReceipt {
        tx_hash,
        sender,
        success: true,
        state_changes: vec![nonce_change],
        error: None,
    })
}

/// Founder or the currently published private-note `authority` may mutate pool
/// controls / asset admission. Transferring `authority` remains founder-gated so
/// a compromised delegated key cannot permanently seize governance.
fn apply_private_note_ctrl(
    state: &mut StateTree,
    tx_hash: [u8; 32],
    sender: AccountId,
    nonce: u64,
    policy: &ExecutionPolicy,
    founder_only: bool,
    mutate: impl FnOnce(&mut StateTree) -> Result<(), EngineError>,
) -> Result<ExecutionReceipt, EngineError> {
    let founder_ok = validate_approve_validator_sender(policy, sender).is_ok();
    if founder_only {
        validate_approve_validator_sender(policy, sender)?;
    } else if !founder_ok {
        let controls = private_note_controls(state).unwrap_or_default();
        if controls.authority.0 == [0u8; 32] || controls.authority != sender {
            return Err(EngineError::InvalidPayload(
                "private-note controls require the founder or the published authority".into(),
            ));
        }
    }
    // Reject a stale nonce before the mutation so a replayed tx changes nothing.
    let expected = state
        .get(&sender)
        .ok_or(EngineError::AccountNotFound(sender.0))?
        .nonce;
    if expected != nonce {
        return Err(EngineError::InvalidNonce { expected, got: nonce });
    }
    mutate(state)?;
    let account = state
        .get_mut(&sender)
        .ok_or(EngineError::AccountNotFound(sender.0))?;
    let nonce_change = consume_account_nonce(account, &sender, nonce)?;
    Ok(ExecutionReceipt {
        tx_hash,
        sender,
        success: true,
        state_changes: vec![nonce_change],
        error: None,
    })
}

/// MVP transaction payload opcodes.
///
/// Encoded as: `opcode(1 byte) || args`
///
/// This is a simple format for the MVP. A production implementation
/// would use a richer instruction set or EVM bytecode.
const OP_TRANSFER: u8 = 0x01;
const OP_CREATE_ACCOUNT: u8 = 0x02;
const OP_SET_AUTH_PUBKEY: u8 = 0x03;
const OP_ADD_AUTH_KEY: u8 = 0x04;
/// Historical collision: `0x05` is reserved by DeFi `OP_CROSS_VM_SETTLE`.
/// RegisterAddresses remapped to `0x64` at protocol_version >= 3.
pub const OP_REGISTER_ADDRESSES: u8 = 0x64;
/// HFI Pay: claim a funded **owner-less** intent (identity_commitment = 0).
/// Portal email-pay never uses this opcode — quotes always park a non-zero
/// owner and settle via 0x0B. Retained for private-handle / AR-ACE / Groth16
/// claim (Claim.tsx + claim-relay). On-chain execution requires `HfiPayHook`.
pub const OP_HFI_PAY_CLAIM: u8 = 0x06;
/// HFI Pay: create a new intent in `Created` state. Authorized by the owner.
pub const OP_HFI_PAY_CREATE: u8 = 0x07;
/// HFI Pay: mark a `Created` intent as `Funded` after on-chain deposit.
pub const OP_HFI_PAY_FUND: u8 = 0x08;
/// HFI Pay: permissionless transition `Funded` → `Expired` once past `expiry`.
pub const OP_HFI_PAY_EXPIRE: u8 = 0x09;
/// HFI Pay: transition `Expired` → `Refunded`, signed by `refund_authorizer`.
pub const OP_HFI_PAY_REFUND: u8 = 0x0A;
/// HFI Pay: register (or refresh) a recipient binding so subsequent intents
/// addressed to the same identifier hash auto-route via `direct_deposit`.
/// Idempotent — the latest registration overwrites the previous record. Variable
/// length: see `decode_hfi_pay_register_recipient`.
/// Breaking wire (attest_len suffix): ship with genesis
/// `hfi_identifier_issuer_pubkey` and a testnet state reset; not a rolling upgrade.
pub const OP_HFI_PAY_REGISTER_RECIPIENT: u8 = 0x0B;
/// Approve a new validator for admission after the containing block commits.
/// Payload: 0x0C || nonce(8 LE) || candidate_id_com(32) || candidate_authorization ||
/// signing_pubkey(32 or 1312) [|| kem_registration], where `candidate_authorization` is
/// [`CandidateAuthorization`] (`expires_at_slot(8 LE) ‖ TaggedSignature wire bytes`) and the
/// optional suffix, allowed only after a 1312-byte ML-DSA-44 key, is the candidate's
/// `RegisterKemKey` encoding (`0x6A ‖ validator ‖ period ‖ ek ‖ u32 len ‖ signature`).
/// Only effective when the sender is the designated founder account.
pub const OP_APPROVE_VALIDATOR: u8 = 0x0C;
/// Exit / remove a validator from the active set after the containing block commits.
/// Payload: `0x63 || nonce(8 LE) || target_id_com(32)`.
/// Sender must be the founder **or** the target validator (self-exit).
/// Note: `0x0D`/`0x0E` are ACE DeFi bridge opcodes — do not reuse.
pub const OP_EXIT_VALIDATOR: u8 = 0x63;
/// Bootstrap seat admit: founder-gated dual-layer campus Bootstrap.
/// Payload: `0x65 || nonce(8 LE) || candidate(32) || candidate_authorization || pk_len(2 LE) ||
/// signing_pubkey || tier(1) || term_epochs(8 LE)` `[|| kem_registration]`, the authorization and
/// the optional suffix as for [`OP_APPROVE_VALIDATOR`].
pub const OP_BOOTSTRAP_ADMIT: u8 = 0x65;

/// The candidate's consent to an admission that locks its bond: a signature by an auth key of the candidate account over
/// [`validator_admission_message`], valid while the admitting block's slot is at most
/// `expires_at_slot`. Wire form: `expires_at_slot(8 LE) ‖ TaggedSignature wire bytes`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CandidateAuthorization {
    pub expires_at_slot: u64,
    pub signature: TaggedSignature,
}

impl CandidateAuthorization {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = self.expires_at_slot.to_le_bytes().to_vec();
        out.extend_from_slice(&self.signature.to_wire_bytes());
        out
    }

    /// Decode from the front of `bytes`; returns the authorization and the bytes consumed.
    fn decode(bytes: &[u8], what: &str) -> Result<(Self, usize), EngineError> {
        let invalid = |e: &str| EngineError::InvalidPayload(format!("{what}: candidate authorization: {e}"));
        let expiry: [u8; 8] = bytes
            .get(..8)
            .ok_or_else(|| invalid("too short"))?
            .try_into()
            .unwrap();
        let (signature, used) = TaggedSignature::from_wire_bytes(&bytes[8..]).map_err(invalid)?;
        Ok((
            Self {
                expires_at_slot: u64::from_le_bytes(expiry),
                signature,
            },
            8 + used,
        ))
    }
}

/// The 32-byte message a validator candidate signs with its account auth key to consent to
/// its admission: `SHA-256("ACE-VALIDATOR-ADMISSION-V1" ‖ chain_id(4 LE) ‖
/// genesis_hash ‖ candidate ‖ len(signing_pubkey)(2 LE) ‖ signing_pubkey ‖ kem_flag(1)
/// [‖ kem_registration encoding] ‖ expires_at_slot(8 LE))`.
pub fn validator_admission_message(
    chain_id: u32,
    genesis_hash: &[u8; 32],
    candidate: &AccountId,
    signing_pubkey: &[u8],
    kem_key: Option<&ace_runtime::types::RegisterKemKey>,
    expires_at_slot: u64,
) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(b"ACE-VALIDATOR-ADMISSION-V1");
    hasher.update(chain_id.to_le_bytes());
    hasher.update(genesis_hash);
    hasher.update(candidate.0);
    hasher.update((signing_pubkey.len() as u16).to_le_bytes());
    hasher.update(signing_pubkey);
    match kem_key {
        Some(registration) => {
            hasher.update([1u8]);
            hasher.update(registration.encode_payload());
        }
        None => hasher.update([0u8]),
    }
    hasher.update(expires_at_slot.to_le_bytes());
    hasher.finalize().into()
}
/// Bootstrap seat recycle / unseat (founder or term-expiry executor).
/// Payload: `0x66 || nonce(8 LE) || target(32)`
pub const OP_BOOTSTRAP_RECYCLE: u8 = 0x66;
/// On-chain governance proposal scaffold.
/// Format: `0x67 || sub_op(1) || nonce(8 LE) || args…`
/// Sub-ops: propose(0x01), vote(0x02), execute(0x03), cancel(0x04).
pub const OP_GOVERNANCE: u8 = 0x67;
/// Dual-mode confidential asset operation. The payload after the opcode is
/// `bincode(PrivateNoteOp)`.
///
/// `0x0D` is reserved by ACE DeFi bridge deposits.  Private notes use a
/// dedicated native extension opcode so that consensus routing can never
/// mistake a confidential transfer for a bridge system transaction.
pub const OP_PRIVATE_NOTE: u8 = 0x60;
/// On-chain trusted VC issuer registry (EUDI trust anchors).
///
/// Format: `0x61 || sub_op(1) || nonce(8 LE) || args…`
/// Sub-ops: register(0x01), revoke(0x02), set_root(0x03), set_asset_vc_gate(0x04),
/// register_attestation(0x05), revoke_attestation(0x06),
/// apply_issuer(0x07), approve_application(0x08), reject_application(0x09).
/// Founder-gated for registry mutations except apply + attestation register.
/// Never carries raw VC/PII.
pub const OP_VC_TRUSTED_ISSUER: u8 = 0x61;
/// Founder-gated private-note pool controls and asset admission.
///
/// Format: `0x62 || sub_op(1) || nonce(8 LE) || args…`
/// Sub-ops: set_controls(0x01), admit_asset(0x02), set_authority(0x03).
pub const OP_PRIVATE_NOTE_CTRL: u8 = 0x62;

/// Owner-controlled inbound policy.
///
/// Format: `0x68 || sub_op(1) || nonce(8 LE) || args…`
/// Sub-ops: set_mode(0x01, mode(1)), set_allowed(0x02, sender(32), allowed(1)),
/// claim_stake(0x03).
/// Credential-signed by the account itself; never founder-gated.
pub const OP_RECEIVE_POLICY: u8 = 0x68;

/// Atomic cross-VM batch.
///
/// Format: `0x69 || version(1)=0x01 || nonce(8 LE) || count(1) || { len(4 LE) || call }×count`.
/// The n-VM dispatcher runs the calls in order in one state snapshot; any failure rolls back all of them.
pub const OP_ATOMIC_BATCH: u8 = 0x69;
/// Register a validator's ML-KEM-768 key for the next key period.
/// Payload: `0x6A || nonce(8 LE) || validator(32) || period(8 BE) || ek(1184) ||
/// sig_len(4 BE) || signature`: the sender's account nonce, then the body of
/// `ace_runtime::types::RegisterKemKey::encode_payload` after its opcode byte. Any
/// funded account may submit it; the validator's ML-DSA-44 signature inside
/// authorizes it. Execution charges the fee and burns the sender nonce; node.rs
/// applies the registration to governance after execution.
pub const OP_REGISTER_KEM_KEY: u8 = ace_runtime::types::OP_REGISTER_KEM_KEY;
const ATOMIC_BATCH_VERSION: u8 = 0x01;
/// Most calls one atomic batch may carry.
pub const MAX_ATOMIC_BATCH_CALLS: usize = 16;

/// Whether a call may run inside an atomic batch: EVM and TVM calls, SVM invokes and Move calls. Native operations
/// keep their own nonce and ZK-ACE rules and are excluded, as are system payloads the node intercepts by first byte.
pub fn atomic_batch_call_allowed(call: &[u8]) -> bool {
    matches!(call.first(), Some(0x10..=0x12 | 0x20 | 0x40..=0x42 | 0x50..=0x5F))
}
const RP_SUB_SET_MODE: u8 = 0x01;
const RP_SUB_SET_ALLOWED: u8 = 0x02;
const RP_SUB_CLAIM_STAKE: u8 = 0x03;

const VC_SUB_REGISTER: u8 = 0x01;
const VC_SUB_REVOKE: u8 = 0x02;
const VC_SUB_SET_ROOT: u8 = 0x03;
const VC_SUB_SET_ASSET_GATE: u8 = 0x04;
const VC_SUB_REGISTER_ATTESTATION: u8 = 0x05;
const VC_SUB_REVOKE_ATTESTATION: u8 = 0x06;
const VC_SUB_APPLY_ISSUER: u8 = 0x07;
const VC_SUB_APPROVE_APPLICATION: u8 = 0x08;
const VC_SUB_REJECT_APPLICATION: u8 = 0x09;
/// Issuer application carrying a proof of possession of the proposed key.
const VC_SUB_APPLY_ISSUER_PROVEN: u8 = 0x0A;

const PN_CTRL_SUB_SET_CONTROLS: u8 = 0x01;
const PN_CTRL_SUB_ADMIT_ASSET: u8 = 0x02;
const PN_CTRL_SUB_SET_AUTHORITY: u8 = 0x03;
/// Schedule a private-note circuit / VK rotation (scaffolding).
const PN_CTRL_SUB_SCHEDULE_VK: u8 = 0x04;
const PN_CTRL_SUB_SET_V9_ACTIVATION: u8 = 0x05;

const GOV_SUB_PROPOSE: u8 = 0x01;
const GOV_SUB_VOTE: u8 = 0x02;
const GOV_SUB_EXECUTE: u8 = 0x03;
const GOV_SUB_CANCEL: u8 = 0x04;

/// Bootstrap seat tier tags (on-wire / genesis).
pub const BOOTSTRAP_TIER_CORE: u8 = 0x01;
pub const BOOTSTRAP_TIER_STUDENT: u8 = 0x02;
pub const BOOTSTRAP_TIER_OPEN: u8 = 0x03;

/// Address type tags for RegisterAddresses bindings.
pub const ADDR_TYPE_EVM: u8 = 0x01;
pub const ADDR_TYPE_TRON: u8 = 0x02;
pub const ADDR_TYPE_SOLANA: u8 = 0x03;
pub const ADDR_TYPE_BTC: u8 = 0x04;
pub const ADDR_TYPE_XID: u8 = 0x10;
pub const ADDR_TYPE_XADDRESS: u8 = 0x11;

/// A single address binding with ownership proof.
#[derive(Debug, Clone)]
pub struct AddressBinding {
    pub address_type: u8,
    pub address: Vec<u8>,
    pub proof_pubkey: Option<Vec<u8>>,
    pub proof_sig: TaggedSignature,
}

/// Circle-STARK self-claim attached to `HfiPayClaim`.
///
/// `identity_commitment` is public (IDcom). The proof shows knowledge of REV
/// for that commitment and binds `auth_commitment` plus the claim-message
/// digest (destination, amount, intent).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HfiPayClaimZk {
    pub identity_commitment: [u8; 32],
    pub proof: Vec<u8>,
}

/// Decoded transaction operation.
#[derive(Debug, Clone)]
pub enum TransactionOp {
    /// Transfer `amount` from the sender (attestation.idcom) to `to`.
    Transfer {
        nonce: u64,
        to: AccountId,
        amount: u64,
    },
    /// Sponsored native account birth. Sender is an existing keyed account.
    /// Payload: 0x02 || nonce(8 LE) || id_com(32) || credit(8 LE) || tagged_pubkey
    ///
    /// Requires a ZK-ACE proof for `id_com` (not the sponsor) plus the sponsor's
    /// credential. The new account is created with `auth_pubkey` and `credit`.
    CreateAccount {
        nonce: u64,
        id_com: AccountId,
        initial_credit: u64,
        auth_pubkey: TaggedPubkey,
    },
    /// Update the sender's auth_pubkey (e.g., after HFI Pay bind with Yallet).
    /// Payload: 0x03 || nonce(8 bytes LE) || new_auth_pubkey_bytes
    /// Legacy payloads without a nonce decode with implicit nonce 0.
    /// First-key install on a zero-key account requires ZK-ACE authorization;
    /// a credential signature by the payload key is not ownership of the idcom.
    SetAuthPubkey {
        nonce: u64,
        auth_pubkey: TaggedPubkey,
    },
    /// Add an additional auth key of a different algorithm.
    /// Payload: 0x04 || nonce(8 bytes LE) || tagged_pubkey_wire_bytes
    /// Legacy payloads without a nonce decode with implicit nonce 0; see
    /// [`Self::SetAuthPubkey`] for the authorization rule.
    AddAuthKey {
        nonce: u64,
        auth_pubkey: TaggedPubkey,
    },
    /// Register one or more address bindings with ownership proofs.
    /// Payload: 0x64 || nonce(8 LE) || count(1) || [binding]*
    /// (protocol_version >= 3; historical 0x05 is DeFi CrossVmSettle only)
    RegisterAddresses {
        nonce: u64,
        bindings: Vec<AddressBinding>,
    },
    /// HFI Pay AR-ACE claim. Variable-length. Not applied by
    /// `ace_engine::execute_transaction` — n-VM routes this to the HFI hook.
    ///
    /// When `claim_zk` is set, validators verify the HFI-Pay Circle STARK and
    /// the destination is bound by the claim-message digest — no relay is
    /// required. Legacy claims omit `claim_zk` and must be submitted by the
    /// configured claim relay.
    HfiPayClaim {
        intent_id: [u8; 32],
        /// Raw destination bytes (same as hex-decoded `destination` in RPC).
        destination: Vec<u8>,
        /// Optional `TaggedPubkey` for Native/SVM/BVM claim destinations.
        destination_auth: Option<TaggedPubkey>,
        /// auth_commitment = Poseidon2(rev, binding_epoch) encoded as 32 bytes.
        auth_commitment: [u8; 32],
        /// Privacy-mode self-claim: recipient identity commitment + STARK proof.
        claim_zk: Option<HfiPayClaimZk>,
    },
    /// HFI Pay: create a new intent in `Created` state.
    /// Sender (attestation.idcom) is the intent owner.
    HfiPayCreate {
        nonce: u64,
        intent_id: [u8; 32],
        blinded_binding: [u8; 32],
        amount: u64,
        chain_id: u8,
        /// 32-byte mint (all zeros = native balance).
        mint: [u8; 32],
        /// Deposit AccountId (deterministic from intent_id by convention).
        deposit_address: [u8; 32],
        binding_epoch: u64,
        expiry_slot: u64,
        /// Optional AccountId (all zeros = none).
        refund_dest: [u8; 32],
        /// Optional AccountId (all zeros = none).
        refund_authorizer: [u8; 32],
        /// Recipient's identifier hash (`onchain_id_hash(Norm(e_B))`), not
        /// the recipient account. The chain looks it up in
        /// the on-chain recipient registry: when registered, the intent is
        /// delivered to the recorded account (auto-claim); otherwise it is
        /// parked under this hash until `0x0B`. All-zeros means no recipient
        /// hint, so the intent takes the regular create / fund / claim path.
        identity_commitment: [u8; 32],
    },
    /// HFI Pay: mark a `Created` intent as `Funded` after the deposit lands.
    HfiPayFund {
        nonce: u64,
        intent_id: [u8; 32],
        /// Tx hash (or equivalent evidence) of the deposit.
        deposit_evidence: [u8; 32],
        deposit_amount: u64,
    },
    /// HFI Pay: permissionless `Funded` → `Expired` once past expiry.
    HfiPayExpire { intent_id: [u8; 32] },
    /// HFI Pay: `Expired` → `Refunded`, signed by refund_authorizer.
    HfiPayRefund {
        nonce: u64,
        intent_id: [u8; 32],
        /// Pre-signed refund authorization from the refund_authorizer (ML-DSA-44).
        /// When present, `handle_refund` verifies this instead of checking
        /// `tx.sender == refund_authorizer`, enabling relay-submitted auto-refunds.
        /// Format: (pubkey_bytes 1312B, signature_bytes 2420B).
        refund_auth: Option<(Vec<u8>, Vec<u8>)>,
    },
    /// Approve a new validator for admission after the containing block commits.
    /// Must be signed by the founder account. Executed by all nodes identically.
    ApproveValidator {
        nonce: u64,
        /// Identity commitment of the candidate validator.
        candidate_id_com: AccountId,
        /// The candidate account's consent.
        authorization: CandidateAuthorization,
        /// Signing public key bytes (Ed25519 = 32 bytes, ML-DSA-44 = 1312 bytes).
        signing_pubkey: Vec<u8>,
        /// The candidate's ML-KEM key registration, required when the encrypted
        /// lane is on; only with an ML-DSA-44 `signing_pubkey`.
        kem_key: Option<ace_runtime::types::RegisterKemKey>,
    },
    /// Remove a validator from the consensus set after the containing block commits.
    /// Sender must be the founder or the target identity (self-exit).
    ExitValidator {
        nonce: u64,
        target_id_com: AccountId,
    },
    /// HFI Pay: register a recipient binding so subsequent intents whose
    /// `identity_commitment` matches `identity_commitment` are routed directly
    /// to the recipient's account (auto-claim). Recipient signs a deterministic
    /// message over `(xid || id_hash || identity_commitment ||
    /// claim_binding_handle || binding_epoch)` with `pubkey`. Sender of this
    /// transaction may be a relay (the recipient's signature, not the tx
    /// sender, authorizes the registration).
    HfiPayRegisterRecipient {
        nonce: u64,
        /// 32-byte ACE-GF wallet fingerprint of the recipient. Drives the
        /// derived `account_id` that auto-routed deposits will be credited to.
        xid: [u8; 32],
        /// `onchain_id_hash(Norm(identifier))`. The cleartext identifier never
        /// appears on chain; the OTP issuer normalizes it and signs this hash.
        id_hash: [u8; 32],
        /// Public commitment derived from the recipient's secret `rev`.
        /// Used as the secondary index for auto-routing.
        identity_commitment: [u8; 32],
        /// Public commitment derived from `(rev, binding_epoch)`.
        claim_binding_handle: [u8; 32],
        binding_epoch: u64,
        /// Tag of the chain that should accept this registration
        /// (`ChainId::Native = 0` for ACE-native). Domain-separates against
        /// cross-chain replay between EVM/SVM/BVM bridges.
        chain_tag: u8,
        /// Latest block slot at which the chain will accept this registration.
        /// Bounds bearer-credential lifetime — a leaked signed registration
        /// becomes inert once the chain advances past `valid_until_slot`.
        valid_until_slot: u64,
        /// Recipient's tagged pubkey (ed25519 / ML-DSA-44) — wire format.
        pubkey: Vec<u8>,
        /// Tagged signature over the registration message — wire format.
        signature: Vec<u8>,
        /// Issuer attestation that the identifier (email) was OTP-verified.
        /// Tagged Ed25519 signature over
        /// `SHA-256("hfipay:id-attest:v3" || ace_chain_id_le || id_hash || xid || identity_commitment || valid_until_slot_le)`.
        identifier_attestation: Vec<u8>,
    },
    /// ACE private-note operation. Execution is routed to the private asset
    /// engine once commitment/nullifier storage and amount-conservation proof
    /// verification are enabled.
    PrivateNote { op: PrivateNoteOp },
    /// Register (or refresh) a trusted VC issuer pubkey. Founder-gated.
    VcRegisterTrustedIssuer {
        nonce: u64,
        issuer_pubkey: [u8; 32],
        valid_from_slot: u64,
        valid_until_slot: u64,
    },
    /// Revoke a trusted VC issuer. Founder-gated.
    VcRevokeTrustedIssuer { nonce: u64, issuer_pubkey: [u8; 32] },
    /// Publish the trusted-issuer set accumulator root for ZK membership.
    VcSetTrustedIssuerSetRoot { nonce: u64, root: [u8; 32] },
    /// Configure per-asset VC attribute-gate requirements for private notes.
    VcSetAssetVcGate {
        nonce: u64,
        asset: [u8; 32],
        required: bool,
        /// Which spend this template governs: 0 = Transfer, 1 = Unshield.
        ///
        /// A template used to cover both, so a class published for in-pool
        /// transfers was equally a licence to leave the pool — the spender
        /// chose the class and nothing compared it to what the spend did.
        spend_kind: u8,
        operation_class: u32,
        /// Expected gate digest; all-zero means any non-zero gate is accepted.
        allowed_gate: [u8; 32],
    },

    /// Register a Poseidon VC attestation leaf signed by a trusted issuer.
    /// Not founder-gated: the issuer Ed25519 signature authorizes the leaf.
    VcRegisterAttestation {
        nonce: u64,
        policy_pseudonym: [u8; 32],
        attribute_gate: [u8; 32],
        policy_epoch: u64,
        operation_class: u32,
        valid_until_slot: u64,
        issuer_pubkey: [u8; 32],
        /// Raw Ed25519 signature (64 bytes) over the registration message.
        signature: [u8; 64],
    },
    /// Founder-gated clear of a VC attestation leaf.
    VcRevokeAttestation { nonce: u64, leaf: [u8; 32] },
    /// Anyone: file an on-chain trusted-issuer application (pending).
    /// `profile`: optional UTF-8 institution profile (≤ 512 bytes), wire
    /// `[u16 LE len][bytes]` after the pubkey; the 42-byte form means empty.
    /// `possession_signature`: Ed25519 signature by `issuer_pubkey` over
    /// `vc_issuer_registry::issuer_application_possession_message`, carried
    /// between the pubkey and the profile under sub-op 0x0A. Required once the
    /// 2026-11-20 rules apply; the legacy sub-op 0x07 carries none.
    VcApplyTrustedIssuer {
        nonce: u64,
        issuer_pubkey: [u8; 32],
        profile: Vec<u8>,
        possession_signature: Option<[u8; 64]>,
    },
    /// Founder: approve a pending application → register trusted issuer.
    VcApproveIssuerApplication {
        nonce: u64,
        issuer_pubkey: [u8; 32],
        valid_from_slot: u64,
        valid_until_slot: u64,
    },
    /// Founder: reject a pending application (applicant may re-apply).
    VcRejectIssuerApplication { nonce: u64, issuer_pubkey: [u8; 32] },
    /// Founder-gated private-note pool enable / pause flags.
    PrivateNoteSetControls {
        nonce: u64,
        enabled: bool,
        shield_paused: bool,
        transfer_paused: bool,
        unshield_paused: bool,
    },
    /// Founder-gated admission of an asset into the confidential pool.
    PrivateNoteAdmitAsset {
        nonce: u64,
        asset: [u8; 32],
        admitted: bool,
    },
    /// Optional: set the private-note authority account id recorded in controls.
    PrivateNoteSetAuthority { nonce: u64, authority: [u8; 32] },
    /// Commit the immutable output-delivery fork point on an existing chain.
    PrivateNoteSetV9Activation { nonce: u64, activation_slot: u64 },
    /// Schedule a private-note circuit_id / VK rotation at `activation_slot`.
    /// Founder / private-note authority gated (scaffolding).
    PrivateNoteScheduleVkRotation {
        nonce: u64,
        circuit_id: [u8; 32],
        activation_slot: u64,
    },
    /// Founder-gated Bootstrap seat admit (campus dual-layer).
    BootstrapAdmit {
        nonce: u64,
        candidate_id_com: AccountId,
        /// As for `ApproveValidator`.
        authorization: CandidateAuthorization,
        signing_pubkey: Vec<u8>,
        tier: u8,
        term_epochs: u64,
        /// As for `ApproveValidator`.
        kem_key: Option<ace_runtime::types::RegisterKemKey>,
    },
    /// Register a validator's ML-KEM-768 key ([`OP_REGISTER_KEM_KEY`]).
    RegisterKemKey {
        nonce: u64,
        registration: ace_runtime::types::RegisterKemKey,
    },
    /// Founder-gated (or term-expiry) Bootstrap seat recycle.
    BootstrapRecycle {
        nonce: u64,
        target_id_com: AccountId,
    },
    /// Governance propose: `kind` names the parameter class; `payload` is opaque bytes.
    GovernancePropose {
        nonce: u64,
        proposal_id: [u8; 32],
        kind: u8,
        payload: Vec<u8>,
    },
    /// Governance vote: `support` true = yes.
    GovernanceVote {
        nonce: u64,
        proposal_id: [u8; 32],
        support: bool,
    },
    /// Governance execute a passed proposal (founder or quorum path).
    GovernanceExecute {
        nonce: u64,
        proposal_id: [u8; 32],
    },
    /// Governance cancel a pending proposal (proposer or founder).
    GovernanceCancel {
        nonce: u64,
        proposal_id: [u8; 32],
    },
    /// Set the sender's own receive mode (see `receive_policy`).
    ReceivePolicySetMode { nonce: u64, mode: u8 },
    /// Release the sender's receive-policy deposit after the unbonding window.
    ReceivePolicyClaimStake { nonce: u64 },
    /// Add/remove `allowed_sender` on the sender's own receive allowlist.
    ReceivePolicySetAllowed {
        nonce: u64,
        allowed_sender: [u8; 32],
        allowed: bool,
    },
    /// Calls on several VMs that succeed or fail together (`OP_ATOMIC_BATCH`). Executed by the n-VM dispatcher.
    AtomicBatch { nonce: u64, calls: Vec<Vec<u8>> },
}

impl TransactionOp {
    /// Decode a transaction payload into an operation.
    ///
    /// Format:
    /// - Transfer: `0x01 || nonce(8 bytes LE) || to(32 bytes) || amount(8 bytes LE)` = 49 bytes
    /// - CreateAccount: `0x02 || nonce(8 LE) || id_com(32) || credit(8 LE) || tagged_pubkey`
    pub fn decode(payload: &[u8]) -> Result<Self, EngineError> {
        if payload.is_empty() {
            return Err(EngineError::InvalidPayload("empty payload".into()));
        }

        match payload[0] {
            OP_TRANSFER => {
                if payload.len() != 49 {
                    return Err(EngineError::InvalidPayload(
                        "transfer payload must be exactly 49 bytes".into(),
                    ));
                }
                let nonce = u64::from_le_bytes(payload[1..9].try_into().unwrap());
                let mut to = [0u8; 32];
                to.copy_from_slice(&payload[9..41]);
                let amount = u64::from_le_bytes([
                    payload[41],
                    payload[42],
                    payload[43],
                    payload[44],
                    payload[45],
                    payload[46],
                    payload[47],
                    payload[48],
                ]);
                Ok(TransactionOp::Transfer {
                    nonce,
                    to: AccountId::from_bytes(to),
                    amount,
                })
            }
            OP_CREATE_ACCOUNT => {
                // 0x02 || nonce(8) || id_com(32) || credit(8) || tagged_pubkey_wire
                if payload.len() < 52 {
                    return Err(EngineError::InvalidPayload(
                        "create_account payload too short".into(),
                    ));
                }
                let nonce = u64::from_le_bytes(payload[1..9].try_into().unwrap());
                let mut id_com = [0u8; 32];
                id_com.copy_from_slice(&payload[9..41]);
                let initial_credit = u64::from_le_bytes(payload[41..49].try_into().unwrap());
                let (auth_pubkey, consumed) = TaggedPubkey::from_wire_bytes(&payload[49..])
                    .map_err(|e| {
                        EngineError::InvalidPayload(format!("CreateAccount pubkey: {e}"))
                    })?;
                if 49 + consumed != payload.len() {
                    return Err(EngineError::InvalidPayload(
                        "CreateAccount: trailing bytes after pubkey".into(),
                    ));
                }
                if auth_pubkey.is_zero() {
                    return Err(EngineError::InvalidPayload(
                        "create_account auth_pubkey must be non-zero".into(),
                    ));
                }
                Ok(TransactionOp::CreateAccount {
                    nonce,
                    id_com: AccountId::from_bytes(id_com),
                    initial_credit,
                    auth_pubkey,
                })
            }
            OP_SET_AUTH_PUBKEY => {
                // Accepted payload shapes (opcode byte not counted in key sizes):
                //   33 bytes  = opcode(1) + ed25519_key(32)            [legacy, no nonce]
                //   41 bytes  = opcode(1) + nonce(8) + ed25519_key(32) [nonce-bearing]
                //   1313 bytes = opcode(1) + ml_dsa_44_raw(1312)       [legacy, no nonce]
                //   1321 bytes = opcode(1) + nonce(8) + ml_dsa_44_raw(1312) [nonce-bearing]
                //   ≥12 bytes (other) = opcode(1) + nonce(8) + tagged_wire [nonce-bearing]
                //
                // Exact length dispatch eliminates the speculative-parse ambiguity
                // where payload[1..9] would be misinterpreted as a nonce when the
                // payload is actually a legacy no-nonce format.
                match payload.len() {
                    33 => {
                        // Legacy Ed25519, no nonce.
                        let mut pk = [0u8; 32];
                        pk.copy_from_slice(&payload[1..33]);
                        Ok(TransactionOp::SetAuthPubkey {
                            nonce: 0,
                            auth_pubkey: TaggedPubkey::ed25519(pk),
                        })
                    }
                    41 => {
                        // Nonce-bearing Ed25519.
                        let nonce = u64::from_le_bytes(payload[1..9].try_into().unwrap());
                        let mut pk = [0u8; 32];
                        pk.copy_from_slice(&payload[9..41]);
                        Ok(TransactionOp::SetAuthPubkey {
                            nonce,
                            auth_pubkey: TaggedPubkey::ed25519(pk),
                        })
                    }
                    1313 => {
                        // Legacy ML-DSA-44 raw, no nonce.
                        Ok(TransactionOp::SetAuthPubkey {
                            nonce: 0,
                            auth_pubkey: TaggedPubkey::ml_dsa_44(payload[1..].to_vec()),
                        })
                    }
                    1321 => {
                        // Nonce-bearing ML-DSA-44 raw.
                        let nonce = u64::from_le_bytes(payload[1..9].try_into().unwrap());
                        Ok(TransactionOp::SetAuthPubkey {
                            nonce,
                            auth_pubkey: TaggedPubkey::ml_dsa_44(payload[9..].to_vec()),
                        })
                    }
                    n if n >= 12 => {
                        // Nonce-bearing tagged wire format: nonce(8) + alg_tag(1) + len(2) + key.
                        let nonce = u64::from_le_bytes(payload[1..9].try_into().unwrap());
                        let key_bytes = &payload[9..];
                        let (auth_pubkey, consumed) = TaggedPubkey::from_wire_bytes(key_bytes)
                            .map_err(|e| {
                                EngineError::InvalidPayload(format!("SetAuthPubkey: {e}"))
                            })?;
                        if consumed != key_bytes.len() {
                            return Err(EngineError::InvalidPayload(
                                "SetAuthPubkey: trailing bytes after pubkey".into(),
                            ));
                        }
                        Ok(TransactionOp::SetAuthPubkey { nonce, auth_pubkey })
                    }
                    _ => Err(EngineError::InvalidPayload(
                        "SetAuthPubkey: invalid payload length".into(),
                    )),
                }
            }
            OP_ADD_AUTH_KEY => {
                // AddAuthKey payload shapes (tagged wire = alg_tag(1) + len(2) + key(N)):
                //   Legacy (no nonce): opcode(1) + tagged_wire(≥3)
                //   Nonce-bearing:     opcode(1) + nonce(8) + tagged_wire(≥3)
                //
                // Disambiguate by checking if the bytes starting at offset 9 parse as
                // a complete tagged wire pubkey with no trailing bytes. If so, treat it
                // as nonce-bearing. Otherwise treat the entire payload[1..] as legacy.
                // This avoids the speculative fallback that could misparse a legacy
                // payload whose first 8 bytes happen to decode as a plausible nonce.
                //
                // Minimum nonce-bearing size: 1 + 8 + 3 = 12 bytes.
                let parse_tagged = |key_bytes: &[u8]| -> Result<TaggedPubkey, EngineError> {
                    let (auth_pubkey, consumed) = TaggedPubkey::from_wire_bytes(key_bytes)
                        .map_err(|e| EngineError::InvalidPayload(format!("AddAuthKey: {e}")))?;
                    if consumed != key_bytes.len() {
                        return Err(EngineError::InvalidPayload(
                            "AddAuthKey: trailing bytes after pubkey".into(),
                        ));
                    }
                    Ok(auth_pubkey)
                };

                if payload.len() >= 12 {
                    // Check whether bytes[9..] is a self-contained tagged wire pubkey.
                    // If yes, this is the nonce-bearing format. If no, fall through to legacy.
                    if let Ok((pk, consumed)) = TaggedPubkey::from_wire_bytes(&payload[9..]) {
                        if consumed == payload.len() - 9 {
                            let nonce = u64::from_le_bytes(payload[1..9].try_into().unwrap());
                            return Ok(TransactionOp::AddAuthKey {
                                nonce,
                                auth_pubkey: pk,
                            });
                        }
                    }
                }

                // Legacy (no nonce): entire payload[1..] is the tagged wire pubkey.
                let auth_pubkey = parse_tagged(&payload[1..])?;
                Ok(TransactionOp::AddAuthKey {
                    nonce: 0,
                    auth_pubkey,
                })
            }
            OP_REGISTER_ADDRESSES => {
                if payload.len() < 10 {
                    return Err(EngineError::InvalidPayload(
                        "RegisterAddresses payload too short".into(),
                    ));
                }
                let nonce = u64::from_le_bytes(payload[1..9].try_into().unwrap());
                let count = payload[9] as usize;
                if count == 0 || count > 6 {
                    return Err(EngineError::InvalidPayload(
                        "RegisterAddresses binding count must be 1..=6".into(),
                    ));
                }
                let mut offset = 10;
                let mut bindings = Vec::with_capacity(count);
                for _ in 0..count {
                    let binding = Self::decode_binding(payload, &mut offset)?;
                    bindings.push(binding);
                }
                Ok(TransactionOp::RegisterAddresses { nonce, bindings })
            }
            OP_HFI_PAY_CLAIM => Self::decode_hfi_pay_claim(payload),
            OP_HFI_PAY_CREATE => Self::decode_hfi_pay_create(payload),
            OP_HFI_PAY_FUND => Self::decode_hfi_pay_fund(payload),
            OP_HFI_PAY_EXPIRE => Self::decode_hfi_pay_expire(payload),
            OP_HFI_PAY_REFUND => Self::decode_hfi_pay_refund(payload),
            OP_HFI_PAY_REGISTER_RECIPIENT => Self::decode_hfi_pay_register_recipient(payload),
            OP_APPROVE_VALIDATOR => Self::decode_approve_validator(payload),
            OP_EXIT_VALIDATOR => Self::decode_exit_validator(payload),
            OP_BOOTSTRAP_ADMIT => Self::decode_bootstrap_admit(payload),
            OP_REGISTER_KEM_KEY => Self::decode_register_kem_key(payload),
            OP_BOOTSTRAP_RECYCLE => Self::decode_bootstrap_recycle(payload),
            OP_GOVERNANCE => Self::decode_governance(payload),
            OP_PRIVATE_NOTE => Self::decode_private_note(payload),
            OP_VC_TRUSTED_ISSUER => Self::decode_vc_trusted_issuer(payload),
            OP_PRIVATE_NOTE_CTRL => Self::decode_private_note_ctrl(payload),
            OP_RECEIVE_POLICY => Self::decode_receive_policy(payload),
            OP_ATOMIC_BATCH => Self::decode_atomic_batch(payload),
            other => Err(EngineError::InvalidPayload(format!(
                "unknown opcode: 0x{other:02x}"
            ))),
        }
    }

    /// Decode `OP_ATOMIC_BATCH`: the encoding must use every byte, and every call must be allowed.
    fn decode_atomic_batch(payload: &[u8]) -> Result<Self, EngineError> {
        let bad = |msg: &str| EngineError::InvalidPayload(format!("atomic batch: {msg}"));
        if payload.len() < 11 {
            return Err(bad("payload too short"));
        }
        if payload[1] != ATOMIC_BATCH_VERSION {
            return Err(bad("unknown version"));
        }
        let nonce = u64::from_le_bytes(payload[2..10].try_into().unwrap());
        let count = payload[10] as usize;
        if count == 0 || count > MAX_ATOMIC_BATCH_CALLS {
            return Err(bad(&format!("must carry 1 to {MAX_ATOMIC_BATCH_CALLS} calls")));
        }
        let mut calls = Vec::with_capacity(count);
        let mut offset = 11usize;
        for _ in 0..count {
            let len_bytes = payload.get(offset..offset + 4).ok_or_else(|| bad("truncated call length"))?;
            let len = u32::from_le_bytes(len_bytes.try_into().unwrap()) as usize;
            offset += 4;
            let call = payload
                .get(offset..offset.checked_add(len).ok_or_else(|| bad("call length overflows"))?)
                .ok_or_else(|| bad("truncated call"))?;
            if !atomic_batch_call_allowed(call) {
                return Err(bad(&format!(
                    "call opcode 0x{:02x} is not allowed in a batch",
                    call.first().copied().unwrap_or(0)
                )));
            }
            calls.push(call.to_vec());
            offset += len;
        }
        if offset != payload.len() {
            return Err(bad("trailing bytes"));
        }
        Ok(TransactionOp::AtomicBatch { nonce, calls })
    }

    /// Decode `OP_RECEIVE_POLICY`.
    fn decode_receive_policy(payload: &[u8]) -> Result<TransactionOp, EngineError> {
        if payload.len() < 10 {
            return Err(EngineError::InvalidPayload(format!(
                "ReceivePolicy payload too short: {} bytes",
                payload.len()
            )));
        }
        let nonce = u64::from_le_bytes(payload[2..10].try_into().unwrap());
        match payload[1] {
            RP_SUB_SET_MODE if payload.len() == 11 => Ok(TransactionOp::ReceivePolicySetMode {
                nonce,
                mode: payload[10],
            }),
            RP_SUB_SET_ALLOWED if payload.len() == 43 => {
                let mut allowed_sender = [0u8; 32];
                allowed_sender.copy_from_slice(&payload[10..42]);
                Ok(TransactionOp::ReceivePolicySetAllowed {
                    nonce,
                    allowed_sender,
                    allowed: payload[42] != 0,
                })
            }
            RP_SUB_CLAIM_STAKE if payload.len() == 10 => {
                Ok(TransactionOp::ReceivePolicyClaimStake { nonce })
            }
            RP_SUB_SET_MODE | RP_SUB_SET_ALLOWED | RP_SUB_CLAIM_STAKE => Err(EngineError::InvalidPayload(
                "ReceivePolicy: invalid payload length".into(),
            )),
            other => Err(EngineError::InvalidPayload(format!(
                "ReceivePolicy unknown sub-op: 0x{other:02x}"
            ))),
        }
    }

    /// Decode `OP_PRIVATE_NOTE_CTRL`.
    /// Format: `0x62 || sub_op(1) || nonce(8 LE) || args…`
    fn decode_private_note_ctrl(payload: &[u8]) -> Result<TransactionOp, EngineError> {
        if payload.len() < 10 {
            return Err(EngineError::InvalidPayload(format!(
                "PrivateNoteCtrl payload too short: {} bytes",
                payload.len()
            )));
        }
        let sub = payload[1];
        let nonce = u64::from_le_bytes(payload[2..10].try_into().unwrap());
        match sub {
            PN_CTRL_SUB_SET_CONTROLS => {
                // + enabled + shield_paused + transfer_paused + unshield_paused
                if payload.len() != 14 {
                    return Err(EngineError::InvalidPayload(format!(
                        "PrivateNoteSetControls payload must be 14 bytes, got {}",
                        payload.len()
                    )));
                }
                Ok(TransactionOp::PrivateNoteSetControls {
                    nonce,
                    enabled: payload[10] != 0,
                    shield_paused: payload[11] != 0,
                    transfer_paused: payload[12] != 0,
                    unshield_paused: payload[13] != 0,
                })
            }
            PN_CTRL_SUB_ADMIT_ASSET => {
                if payload.len() != 43 {
                    return Err(EngineError::InvalidPayload(format!(
                        "PrivateNoteAdmitAsset payload must be 43 bytes, got {}",
                        payload.len()
                    )));
                }
                let mut asset = [0u8; 32];
                asset.copy_from_slice(&payload[10..42]);
                Ok(TransactionOp::PrivateNoteAdmitAsset {
                    nonce,
                    asset,
                    admitted: payload[42] != 0,
                })
            }
            PN_CTRL_SUB_SET_AUTHORITY => {
                if payload.len() != 42 {
                    return Err(EngineError::InvalidPayload(format!(
                        "PrivateNoteSetAuthority payload must be 42 bytes, got {}",
                        payload.len()
                    )));
                }
                let mut authority = [0u8; 32];
                authority.copy_from_slice(&payload[10..42]);
                Ok(TransactionOp::PrivateNoteSetAuthority { nonce, authority })
            }
            PN_CTRL_SUB_SET_V9_ACTIVATION => {
                if payload.len() != 18 {
                    return Err(EngineError::InvalidPayload("private-note v9 activation requires 18 bytes".into()));
                }
                let activation_slot = u64::from_le_bytes(payload[10..18].try_into().unwrap());
                Ok(TransactionOp::PrivateNoteSetV9Activation { nonce, activation_slot })
            }
            PN_CTRL_SUB_SCHEDULE_VK => {
                // + circuit_id(32) + activation_slot(8) = 50
                if payload.len() != 50 {
                    return Err(EngineError::InvalidPayload(format!(
                        "PrivateNoteScheduleVkRotation payload must be 50 bytes, got {}",
                        payload.len()
                    )));
                }
                let mut circuit_id = [0u8; 32];
                circuit_id.copy_from_slice(&payload[10..42]);
                let activation_slot = u64::from_le_bytes(payload[42..50].try_into().unwrap());
                Ok(TransactionOp::PrivateNoteScheduleVkRotation {
                    nonce,
                    circuit_id,
                    activation_slot,
                })
            }
            other => Err(EngineError::InvalidPayload(format!(
                "PrivateNoteCtrl unknown sub-op: 0x{other:02x}"
            ))),
        }
    }

    /// Decode `OP_VC_TRUSTED_ISSUER`.
    /// Format: `0x61 || sub_op(1) || nonce(8 LE) || args…`
    fn decode_vc_trusted_issuer(payload: &[u8]) -> Result<TransactionOp, EngineError> {
        // minimum: opcode + sub + nonce
        if payload.len() < 10 {
            return Err(EngineError::InvalidPayload(format!(
                "VcTrustedIssuer payload too short: {} bytes",
                payload.len()
            )));
        }
        let sub = payload[1];
        let nonce = u64::from_le_bytes(payload[2..10].try_into().unwrap());
        match sub {
            VC_SUB_REGISTER => {
                // + issuer(32) + from(8) + until(8) = 58
                if payload.len() != 58 {
                    return Err(EngineError::InvalidPayload(format!(
                        "VcRegisterTrustedIssuer payload must be 58 bytes, got {}",
                        payload.len()
                    )));
                }
                let mut issuer_pubkey = [0u8; 32];
                issuer_pubkey.copy_from_slice(&payload[10..42]);
                let valid_from_slot = u64::from_le_bytes(payload[42..50].try_into().unwrap());
                let valid_until_slot = u64::from_le_bytes(payload[50..58].try_into().unwrap());
                Ok(TransactionOp::VcRegisterTrustedIssuer {
                    nonce,
                    issuer_pubkey,
                    valid_from_slot,
                    valid_until_slot,
                })
            }
            VC_SUB_REVOKE => {
                if payload.len() != 42 {
                    return Err(EngineError::InvalidPayload(format!(
                        "VcRevokeTrustedIssuer payload must be 42 bytes, got {}",
                        payload.len()
                    )));
                }
                let mut issuer_pubkey = [0u8; 32];
                issuer_pubkey.copy_from_slice(&payload[10..42]);
                Ok(TransactionOp::VcRevokeTrustedIssuer {
                    nonce,
                    issuer_pubkey,
                })
            }
            VC_SUB_SET_ROOT => {
                if payload.len() != 42 {
                    return Err(EngineError::InvalidPayload(format!(
                        "VcSetTrustedIssuerSetRoot payload must be 42 bytes, got {}",
                        payload.len()
                    )));
                }
                let mut root = [0u8; 32];
                root.copy_from_slice(&payload[10..42]);
                Ok(TransactionOp::VcSetTrustedIssuerSetRoot { nonce, root })
            }
            VC_SUB_SET_ASSET_GATE => {
                // + asset(32) + required(1) + spend_kind(1) + op_class(4) + gate(32) = 80
                if payload.len() != 80 {
                    return Err(EngineError::InvalidPayload(format!(
                        "VcSetAssetVcGate payload must be 80 bytes, got {}",
                        payload.len()
                    )));
                }
                let mut asset = [0u8; 32];
                asset.copy_from_slice(&payload[10..42]);
                let required = payload[42] != 0;
                let spend_kind = payload[43];
                if spend_kind > 1 {
                    // Only Transfer and Unshield exist. A template filed under
                    // anything else would be unreachable, and an operator would
                    // have no way to tell it from one that is simply not matched.
                    return Err(EngineError::InvalidPayload(format!(
                        "VcSetAssetVcGate spend_kind must be 0 (transfer) or 1 (unshield), got {spend_kind}"
                    )));
                }
                let operation_class = u32::from_le_bytes(payload[44..48].try_into().unwrap());
                let mut allowed_gate = [0u8; 32];
                allowed_gate.copy_from_slice(&payload[48..80]);
                Ok(TransactionOp::VcSetAssetVcGate {
                    nonce,
                    asset,
                    required,
                    spend_kind,
                    operation_class,
                    allowed_gate,
                })
            }
            VC_SUB_REGISTER_ATTESTATION => {
                if payload.len() != 190 {
                    return Err(EngineError::InvalidPayload(format!(
                        "VcRegisterAttestation payload must be 190 bytes, got {}",
                        payload.len()
                    )));
                }
                let mut policy_pseudonym = [0u8; 32];
                policy_pseudonym.copy_from_slice(&payload[10..42]);
                let mut attribute_gate = [0u8; 32];
                attribute_gate.copy_from_slice(&payload[42..74]);
                let policy_epoch = u64::from_le_bytes(payload[74..82].try_into().unwrap());
                let operation_class = u32::from_le_bytes(payload[82..86].try_into().unwrap());
                let valid_until_slot = u64::from_le_bytes(payload[86..94].try_into().unwrap());
                let mut issuer_pubkey = [0u8; 32];
                issuer_pubkey.copy_from_slice(&payload[94..126]);
                let mut signature = [0u8; 64];
                signature.copy_from_slice(&payload[126..190]);
                Ok(TransactionOp::VcRegisterAttestation {
                    nonce,
                    policy_pseudonym,
                    attribute_gate,
                    policy_epoch,
                    operation_class,
                    valid_until_slot,
                    issuer_pubkey,
                    signature,
                })
            }
            VC_SUB_REVOKE_ATTESTATION => {
                if payload.len() != 42 {
                    return Err(EngineError::InvalidPayload(format!(
                        "VcRevokeAttestation payload must be 42 bytes, got {}",
                        payload.len()
                    )));
                }
                let mut leaf = [0u8; 32];
                leaf.copy_from_slice(&payload[10..42]);
                Ok(TransactionOp::VcRevokeAttestation { nonce, leaf })
            }
            VC_SUB_APPLY_ISSUER | VC_SUB_APPLY_ISSUER_PROVEN => {
                let head = if sub == VC_SUB_APPLY_ISSUER_PROVEN { 106 } else { 42 };
                if payload.len() < head {
                    return Err(EngineError::InvalidPayload(format!(
                        "VcApplyTrustedIssuer payload must be at least {head} bytes, got {}",
                        payload.len()
                    )));
                }
                let mut issuer_pubkey = [0u8; 32];
                issuer_pubkey.copy_from_slice(&payload[10..42]);
                let possession_signature = (sub == VC_SUB_APPLY_ISSUER_PROVEN)
                    .then(|| payload[42..106].try_into().unwrap());
                let profile = if payload.len() == head {
                    Vec::new()
                } else {
                    if payload.len() < head + 2 {
                        return Err(EngineError::InvalidPayload(
                            "VcApplyTrustedIssuer profile length prefix truncated".into(),
                        ));
                    }
                    let len = usize::from(u16::from_le_bytes([payload[head], payload[head + 1]]));
                    // An empty profile has exactly one encoding: no length prefix.
                    if len == 0 || head + 2 + len != payload.len() {
                        return Err(EngineError::InvalidPayload(format!(
                            "VcApplyTrustedIssuer profile length {len} does not match payload"
                        )));
                    }
                    if len > vc_issuer_registry::MAX_ISSUER_PROFILE_LEN {
                        return Err(EngineError::InvalidPayload(format!(
                            "VcApplyTrustedIssuer profile exceeds {} bytes",
                            vc_issuer_registry::MAX_ISSUER_PROFILE_LEN
                        )));
                    }
                    payload[head + 2..].to_vec()
                };
                Ok(TransactionOp::VcApplyTrustedIssuer {
                    nonce,
                    issuer_pubkey,
                    profile,
                    possession_signature,
                })
            }
            VC_SUB_APPROVE_APPLICATION => {
                if payload.len() != 58 {
                    return Err(EngineError::InvalidPayload(format!(
                        "VcApproveIssuerApplication payload must be 58 bytes, got {}",
                        payload.len()
                    )));
                }
                let mut issuer_pubkey = [0u8; 32];
                issuer_pubkey.copy_from_slice(&payload[10..42]);
                let valid_from_slot = u64::from_le_bytes(payload[42..50].try_into().unwrap());
                let valid_until_slot = u64::from_le_bytes(payload[50..58].try_into().unwrap());
                Ok(TransactionOp::VcApproveIssuerApplication {
                    nonce,
                    issuer_pubkey,
                    valid_from_slot,
                    valid_until_slot,
                })
            }
            VC_SUB_REJECT_APPLICATION => {
                if payload.len() != 42 {
                    return Err(EngineError::InvalidPayload(format!(
                        "VcRejectIssuerApplication payload must be 42 bytes, got {}",
                        payload.len()
                    )));
                }
                let mut issuer_pubkey = [0u8; 32];
                issuer_pubkey.copy_from_slice(&payload[10..42]);
                Ok(TransactionOp::VcRejectIssuerApplication {
                    nonce,
                    issuer_pubkey,
                })
            }

            other => Err(EngineError::InvalidPayload(format!(
                "VcTrustedIssuer unknown sub-op: 0x{other:02x}"
            ))),
        }
    }

    /// Decode `OP_PRIVATE_NOTE`.
    /// Format: `0x60 || bincode(PrivateNoteOp)`.
    fn decode_private_note(payload: &[u8]) -> Result<TransactionOp, EngineError> {
        if payload.len() < 2 {
            return Err(EngineError::InvalidPayload(
                "PrivateNote payload must include bincode body".into(),
            ));
        }
        let op: PrivateNoteOp = bincode::deserialize(&payload[1..])
            .map_err(|e| EngineError::InvalidPayload(format!("PrivateNote decode: {e}")))?;
        op.validate_shape()
            .map_err(|e| EngineError::InvalidPayload(format!("PrivateNote shape: {e}")))?;
        Ok(TransactionOp::PrivateNote { op })
    }

    /// `0x07 || nonce(8) || intent_id(32) || blinded_binding(32) || amount(8)
    ///   || chain_id(1) || mint(32) || deposit_address(32) || binding_epoch(8)
    ///   || expiry_slot(8) || refund_dest(32) || refund_authorizer(32)
    ///   || identity_commitment(32)` = 258 bytes
    fn decode_hfi_pay_create(payload: &[u8]) -> Result<TransactionOp, EngineError> {
        const LEN: usize = 1 + 8 + 32 + 32 + 8 + 1 + 32 + 32 + 8 + 8 + 32 + 32 + 32;
        if payload.len() != LEN {
            return Err(EngineError::InvalidPayload(format!(
                "HfiPayCreate payload must be {LEN} bytes"
            )));
        }
        let mut p = 1;
        let nonce = u64::from_le_bytes(payload[p..p + 8].try_into().unwrap());
        p += 8;
        let mut intent_id = [0u8; 32];
        intent_id.copy_from_slice(&payload[p..p + 32]);
        p += 32;
        let mut blinded_binding = [0u8; 32];
        blinded_binding.copy_from_slice(&payload[p..p + 32]);
        p += 32;
        let amount = u64::from_le_bytes(payload[p..p + 8].try_into().unwrap());
        p += 8;
        let chain_id = payload[p];
        p += 1;
        let mut mint = [0u8; 32];
        mint.copy_from_slice(&payload[p..p + 32]);
        p += 32;
        let mut deposit_address = [0u8; 32];
        deposit_address.copy_from_slice(&payload[p..p + 32]);
        p += 32;
        let binding_epoch = u64::from_le_bytes(payload[p..p + 8].try_into().unwrap());
        p += 8;
        let expiry_slot = u64::from_le_bytes(payload[p..p + 8].try_into().unwrap());
        p += 8;
        let mut refund_dest = [0u8; 32];
        refund_dest.copy_from_slice(&payload[p..p + 32]);
        p += 32;
        let mut refund_authorizer = [0u8; 32];
        refund_authorizer.copy_from_slice(&payload[p..p + 32]);
        p += 32;
        let mut identity_commitment = [0u8; 32];
        identity_commitment.copy_from_slice(&payload[p..p + 32]);
        Ok(TransactionOp::HfiPayCreate {
            nonce,
            intent_id,
            blinded_binding,
            amount,
            chain_id,
            mint,
            deposit_address,
            binding_epoch,
            expiry_slot,
            refund_dest,
            refund_authorizer,
            identity_commitment,
        })
    }

    /// `0x08 || nonce(8) || intent_id(32) || deposit_evidence(32) || deposit_amount(8)` = 81 bytes
    fn decode_hfi_pay_fund(payload: &[u8]) -> Result<TransactionOp, EngineError> {
        const LEN: usize = 1 + 8 + 32 + 32 + 8;
        if payload.len() != LEN {
            return Err(EngineError::InvalidPayload(format!(
                "HfiPayFund payload must be {LEN} bytes"
            )));
        }
        let nonce = u64::from_le_bytes(payload[1..9].try_into().unwrap());
        let mut intent_id = [0u8; 32];
        intent_id.copy_from_slice(&payload[9..41]);
        let mut deposit_evidence = [0u8; 32];
        deposit_evidence.copy_from_slice(&payload[41..73]);
        let deposit_amount = u64::from_le_bytes(payload[73..81].try_into().unwrap());
        Ok(TransactionOp::HfiPayFund {
            nonce,
            intent_id,
            deposit_evidence,
            deposit_amount,
        })
    }

    /// `0x09 || intent_id(32)` = 33 bytes
    fn decode_hfi_pay_expire(payload: &[u8]) -> Result<TransactionOp, EngineError> {
        if payload.len() != 33 {
            return Err(EngineError::InvalidPayload(
                "HfiPayExpire payload must be 33 bytes".into(),
            ));
        }
        let mut intent_id = [0u8; 32];
        intent_id.copy_from_slice(&payload[1..33]);
        Ok(TransactionOp::HfiPayExpire { intent_id })
    }

    /// `0x0A || nonce(8) || intent_id(32)` = 41 bytes
    fn decode_hfi_pay_refund(payload: &[u8]) -> Result<TransactionOp, EngineError> {
        // Minimum: 0x0A(1) + nonce(8) + intent_id(32) = 41 bytes.
        // Extended: + auth_present(1) + pubkey_len(2 LE) + pubkey + sig_len(2 LE) + sig.
        if payload.len() < 41 {
            return Err(EngineError::InvalidPayload(
                "HfiPayRefund payload must be at least 41 bytes".into(),
            ));
        }
        let nonce = u64::from_le_bytes(payload[1..9].try_into().unwrap());
        let mut intent_id = [0u8; 32];
        intent_id.copy_from_slice(&payload[9..41]);

        // Legacy format is exactly 41 bytes — no refund_auth.
        if payload.len() == 41 {
            return Ok(TransactionOp::HfiPayRefund {
                nonce,
                intent_id,
                refund_auth: None,
            });
        }

        // Extended format: auth_present must be exactly 1 (not any non-zero).
        let auth_present = payload[41];
        if auth_present != 1 {
            return Err(EngineError::InvalidPayload(
                "HfiPayRefund extended: auth_present must be 0x01".into(),
            ));
        }
        // pubkey_len(2 LE) + pubkey + sig_len(2 LE) + sig
        if payload.len() < 44 {
            return Err(EngineError::InvalidPayload(
                "HfiPayRefund extended: truncated".into(),
            ));
        }
        let pk_len = u16::from_le_bytes([payload[42], payload[43]]) as usize;
        if payload.len() < 44 + pk_len + 2 {
            return Err(EngineError::InvalidPayload(
                "HfiPayRefund extended: pubkey truncated".into(),
            ));
        }
        let pk = payload[44..44 + pk_len].to_vec();
        let sig_offset = 44 + pk_len;
        let sig_len = u16::from_le_bytes([payload[sig_offset], payload[sig_offset + 1]]) as usize;
        let expected_total = sig_offset + 2 + sig_len;
        if payload.len() < expected_total {
            return Err(EngineError::InvalidPayload(
                "HfiPayRefund extended: sig truncated".into(),
            ));
        }
        // Reject trailing bytes — payload must be exactly consumed.
        if payload.len() != expected_total {
            return Err(EngineError::InvalidPayload(
                "HfiPayRefund extended: trailing bytes after sig".into(),
            ));
        }
        let sig = payload[sig_offset + 2..expected_total].to_vec();
        Ok(TransactionOp::HfiPayRefund {
            nonce,
            intent_id,
            refund_auth: Some((pk, sig)),
        })
    }

    /// Decode an embedded `RegisterKemKey` encoding; it must use every byte.
    fn decode_kem_registration(
        bytes: &[u8],
        what: &str,
    ) -> Result<ace_runtime::types::RegisterKemKey, EngineError> {
        ace_runtime::types::RegisterKemKey::decode_payload(bytes)
            .map_err(|e| EngineError::InvalidPayload(format!("{what}: kem registration: {e}")))
    }

    /// Decode `OP_REGISTER_KEM_KEY`: `0x6A || nonce(8 LE) || RegisterKemKey body`.
    fn decode_register_kem_key(payload: &[u8]) -> Result<TransactionOp, EngineError> {
        if payload.len() < 9 {
            return Err(EngineError::InvalidPayload(format!(
                "RegisterKemKey payload too short: {} bytes",
                payload.len()
            )));
        }
        let nonce = u64::from_le_bytes(payload[1..9].try_into().unwrap());
        let mut body = Vec::with_capacity(payload.len() - 8);
        body.push(OP_REGISTER_KEM_KEY);
        body.extend_from_slice(&payload[9..]);
        Ok(TransactionOp::RegisterKemKey {
            nonce,
            registration: Self::decode_kem_registration(&body, "RegisterKemKey")?,
        })
    }

    /// Decode `OP_APPROVE_VALIDATOR` payload.
    /// Format: `0x0C || nonce(8 LE) || candidate_id_com(32) || candidate_authorization ||
    /// signing_pubkey(32 or 1312) [|| kem_registration]`, the suffix only after a 1312-byte key.
    fn decode_approve_validator(payload: &[u8]) -> Result<TransactionOp, EngineError> {
        if payload.len() < 41 {
            return Err(EngineError::InvalidPayload(format!(
                "ApproveValidator payload too short: {} bytes",
                payload.len()
            )));
        }
        let nonce = u64::from_le_bytes(payload[1..9].try_into().unwrap());
        let mut id = [0u8; 32];
        id.copy_from_slice(&payload[9..41]);
        let (authorization, used) =
            CandidateAuthorization::decode(&payload[41..], "ApproveValidator")?;
        let tail = &payload[41 + used..];
        let (signing_pubkey, kem_key) = match tail.len() {
            32 | 1312 => (tail.to_vec(), None),
            len if len > 1312 => (
                tail[..1312].to_vec(),
                Some(Self::decode_kem_registration(&tail[1312..], "ApproveValidator")?),
            ),
            pk_len => {
                return Err(EngineError::InvalidPayload(format!(
                    "ApproveValidator: signing_pubkey must be 32 or 1312 bytes, got {pk_len}"
                )))
            }
        };
        Ok(TransactionOp::ApproveValidator {
            nonce,
            candidate_id_com: AccountId(id),
            authorization,
            signing_pubkey,
            kem_key,
        })
    }

    /// Decode `OP_EXIT_VALIDATOR` payload.
    /// Format: `0x63 || nonce(8 LE) || target_id_com(32)`
    fn decode_exit_validator(payload: &[u8]) -> Result<TransactionOp, EngineError> {
        if payload.len() != 41 {
            return Err(EngineError::InvalidPayload(format!(
                "ExitValidator payload must be 41 bytes, got {}",
                payload.len()
            )));
        }
        let nonce = u64::from_le_bytes(payload[1..9].try_into().unwrap());
        let mut id = [0u8; 32];
        id.copy_from_slice(&payload[9..41]);
        Ok(TransactionOp::ExitValidator {
            nonce,
            target_id_com: AccountId(id),
        })
    }

    /// Decode `OP_BOOTSTRAP_ADMIT`.
    /// Format: `0x65 || nonce(8) || candidate(32) || candidate_authorization || pk_len(2 LE) ||
    /// pubkey || tier(1) || term_epochs(8) [|| kem_registration]`
    fn decode_bootstrap_admit(payload: &[u8]) -> Result<TransactionOp, EngineError> {
        if payload.len() < 41 {
            return Err(EngineError::InvalidPayload(format!(
                "BootstrapAdmit payload too short: {} bytes",
                payload.len()
            )));
        }
        let nonce = u64::from_le_bytes(payload[1..9].try_into().unwrap());
        let mut id = [0u8; 32];
        id.copy_from_slice(&payload[9..41]);
        let (authorization, used) =
            CandidateAuthorization::decode(&payload[41..], "BootstrapAdmit")?;
        let payload = &payload[used..];
        if payload.len() < 52 {
            return Err(EngineError::InvalidPayload(format!(
                "BootstrapAdmit payload too short: {} bytes after the authorization",
                payload.len()
            )));
        }
        let pk_len = u16::from_le_bytes(payload[41..43].try_into().unwrap()) as usize;
        if pk_len != 32 && pk_len != 1312 {
            return Err(EngineError::InvalidPayload(format!(
                "BootstrapAdmit: signing_pubkey must be 32 or 1312 bytes, got {pk_len}"
            )));
        }
        let pk_end = 43 + pk_len;
        let term_end = pk_end + 1 + 8;
        if payload.len() < term_end {
            return Err(EngineError::InvalidPayload(format!(
                "BootstrapAdmit payload length mismatch: got {}, expected {term_end}",
                payload.len()
            )));
        }
        let kem_key = if payload.len() > term_end {
            Some(Self::decode_kem_registration(&payload[term_end..], "BootstrapAdmit")?)
        } else {
            None
        };
        let signing_pubkey = payload[43..pk_end].to_vec();
        let tier = payload[pk_end];
        if !matches!(
            tier,
            BOOTSTRAP_TIER_CORE | BOOTSTRAP_TIER_STUDENT
        ) {
            return Err(EngineError::InvalidPayload(format!(
                "BootstrapAdmit: unsupported or disabled tier 0x{tier:02x}"
            )));
        }
        let term_epochs = u64::from_le_bytes(payload[pk_end + 1..term_end].try_into().unwrap());
        Ok(TransactionOp::BootstrapAdmit {
            nonce,
            candidate_id_com: AccountId(id),
            authorization,
            signing_pubkey,
            tier,
            term_epochs,
            kem_key,
        })
    }

    /// Decode `OP_BOOTSTRAP_RECYCLE`.
    fn decode_bootstrap_recycle(payload: &[u8]) -> Result<TransactionOp, EngineError> {
        if payload.len() != 41 {
            return Err(EngineError::InvalidPayload(format!(
                "BootstrapRecycle payload must be 41 bytes, got {}",
                payload.len()
            )));
        }
        let nonce = u64::from_le_bytes(payload[1..9].try_into().unwrap());
        let mut id = [0u8; 32];
        id.copy_from_slice(&payload[9..41]);
        Ok(TransactionOp::BootstrapRecycle {
            nonce,
            target_id_com: AccountId(id),
        })
    }

    /// Decode `OP_GOVERNANCE`.
    fn decode_governance(payload: &[u8]) -> Result<TransactionOp, EngineError> {
        if payload.len() < 10 {
            return Err(EngineError::InvalidPayload(format!(
                "Governance payload too short: {} bytes",
                payload.len()
            )));
        }
        let sub = payload[1];
        let nonce = u64::from_le_bytes(payload[2..10].try_into().unwrap());
        match sub {
            GOV_SUB_PROPOSE => {
                // + proposal_id(32) + kind(1) + payload_len(2 LE) + payload
                if payload.len() < 45 {
                    return Err(EngineError::InvalidPayload(
                        "GovernancePropose payload too short".into(),
                    ));
                }
                let mut proposal_id = [0u8; 32];
                proposal_id.copy_from_slice(&payload[10..42]);
                let kind = payload[42];
                let plen = u16::from_le_bytes(payload[43..45].try_into().unwrap()) as usize;
                if plen > 1024 {
                    return Err(EngineError::InvalidPayload(
                        "GovernancePropose payload exceeds 1024 bytes".into(),
                    ));
                }
                if payload.len() != 45 + plen {
                    return Err(EngineError::InvalidPayload(format!(
                        "GovernancePropose length mismatch: got {}, expected {}",
                        payload.len(),
                        45 + plen
                    )));
                }
                Ok(TransactionOp::GovernancePropose {
                    nonce,
                    proposal_id,
                    kind,
                    payload: payload[45..].to_vec(),
                })
            }
            GOV_SUB_VOTE => {
                if payload.len() != 43 {
                    return Err(EngineError::InvalidPayload(format!(
                        "GovernanceVote payload must be 43 bytes, got {}",
                        payload.len()
                    )));
                }
                let mut proposal_id = [0u8; 32];
                proposal_id.copy_from_slice(&payload[10..42]);
                Ok(TransactionOp::GovernanceVote {
                    nonce,
                    proposal_id,
                    support: payload[42] != 0,
                })
            }
            GOV_SUB_EXECUTE | GOV_SUB_CANCEL => {
                if payload.len() != 42 {
                    return Err(EngineError::InvalidPayload(format!(
                        "GovernanceExecute/Cancel payload must be 42 bytes, got {}",
                        payload.len()
                    )));
                }
                let mut proposal_id = [0u8; 32];
                proposal_id.copy_from_slice(&payload[10..42]);
                if sub == GOV_SUB_EXECUTE {
                    Ok(TransactionOp::GovernanceExecute {
                        nonce,
                        proposal_id,
                    })
                } else {
                    Ok(TransactionOp::GovernanceCancel {
                        nonce,
                        proposal_id,
                    })
                }
            }
            other => Err(EngineError::InvalidPayload(format!(
                "Governance unknown sub-op: 0x{other:02x}"
            ))),
        }
    }

    /// Decode `OP_HFI_PAY_REGISTER_RECIPIENT` payload.
    /// Format: `0x0B || nonce(8) || xid(32) || id_hash(32)
    ///    || identity_commitment(32) || claim_binding_handle(32) || binding_epoch(8)
    ///    || chain_tag(1) || valid_until_slot(8)
    ///    || pubkey_len(2) || pubkey || sig_len(2) || sig
    ///    || attest_len(2) || identifier_attestation`
    ///
    /// Breaking vs pre-attestation 0x0B: historical payloads without the
    /// `attest_len` suffix fail decode (`trailing or truncated identifier
    /// attestation`). Testnets must reset; this is not a rolling upgrade.
    /// Ship together with genesis `hfi_identifier_issuer_pubkey` (validators
    /// must share the issuer or 0x0B validity forks).
    fn decode_hfi_pay_register_recipient(payload: &[u8]) -> Result<TransactionOp, EngineError> {
        // Minimum: 1 + 8 + 32 + 32 + 32 + 32 + 8 + 1 + 8 + 2 + 0 + 2 + 0 + 2 + 0
        // (empty pk/sig/attestation).
        const MIN_LEN: usize = 1 + 8 + 32 + 32 + 32 + 32 + 8 + 1 + 8 + 2 + 2 + 2;
        if payload.len() < MIN_LEN {
            return Err(EngineError::InvalidPayload(format!(
                "HfiPayRegisterRecipient payload must be at least {MIN_LEN} bytes"
            )));
        }
        let mut p = 1;
        let nonce = u64::from_le_bytes(payload[p..p + 8].try_into().unwrap());
        p += 8;
        let mut xid = [0u8; 32];
        xid.copy_from_slice(&payload[p..p + 32]);
        p += 32;
        let mut id_hash = [0u8; 32];
        id_hash.copy_from_slice(&payload[p..p + 32]);
        p += 32;
        let mut identity_commitment = [0u8; 32];
        identity_commitment.copy_from_slice(&payload[p..p + 32]);
        p += 32;
        let mut claim_binding_handle = [0u8; 32];
        claim_binding_handle.copy_from_slice(&payload[p..p + 32]);
        p += 32;
        let binding_epoch = u64::from_le_bytes(payload[p..p + 8].try_into().unwrap());
        p += 8;
        let chain_tag = payload[p];
        p += 1;
        let valid_until_slot = u64::from_le_bytes(payload[p..p + 8].try_into().unwrap());
        p += 8;
        let pk_len = u16::from_le_bytes([payload[p], payload[p + 1]]) as usize;
        p += 2;
        if payload.len() < p + pk_len + 2 {
            return Err(EngineError::InvalidPayload(
                "HfiPayRegisterRecipient: pubkey truncated".into(),
            ));
        }
        let pubkey = payload[p..p + pk_len].to_vec();
        p += pk_len;
        let sig_len = u16::from_le_bytes([payload[p], payload[p + 1]]) as usize;
        p += 2;
        if payload.len() < p + sig_len + 2 {
            return Err(EngineError::InvalidPayload(
                "HfiPayRegisterRecipient: signature truncated".into(),
            ));
        }
        let signature = payload[p..p + sig_len].to_vec();
        p += sig_len;
        let att_len = u16::from_le_bytes([payload[p], payload[p + 1]]) as usize;
        p += 2;
        let expected = p + att_len;
        if payload.len() != expected {
            return Err(EngineError::InvalidPayload(
                "HfiPayRegisterRecipient: trailing or truncated identifier attestation".into(),
            ));
        }
        let identifier_attestation = payload[p..expected].to_vec();
        Ok(TransactionOp::HfiPayRegisterRecipient {
            nonce,
            xid,
            id_hash,
            identity_commitment,
            claim_binding_handle,
            binding_epoch,
            chain_tag,
            valid_until_slot,
            pubkey,
            signature,
            identifier_attestation,
        })
    }

    /// AR-ACE short format: `0x06 || intent_id(32) || dest_len(1) || dest || has_auth(1) || [u16+pk]? || auth_commitment(32)`
    fn decode_hfi_pay_claim(payload: &[u8]) -> Result<TransactionOp, EngineError> {
        if payload.len() < 1 + 32 + 1 + 1 + 32 {
            return Err(EngineError::InvalidPayload(
                "HFI claim payload too short".into(),
            ));
        }
        let mut p = 1;
        let mut intent_id = [0u8; 32];
        intent_id.copy_from_slice(&payload[p..p + 32]);
        p += 32;
        let dest_len = payload[p] as usize;
        p += 1;
        if dest_len > 32 || p + dest_len + 1 + 32 > payload.len() {
            return Err(EngineError::InvalidPayload(
                "HFI claim: invalid dest_len or truncated payload".into(),
            ));
        }
        let destination = payload[p..p + dest_len].to_vec();
        p += dest_len;
        let has_auth = payload[p];
        p += 1;
        let destination_auth = if has_auth == 0 {
            None
        } else if has_auth != 1 {
            return Err(EngineError::InvalidPayload(
                "HFI claim: has_auth must be 0 or 1".into(),
            ));
        } else {
            if p + 2 > payload.len() {
                return Err(EngineError::InvalidPayload(
                    "HFI claim: truncated dest auth length".into(),
                ));
            }
            let auth_len = u16::from_le_bytes([payload[p], payload[p + 1]]) as usize;
            p += 2;
            if p + auth_len + 32 > payload.len() {
                return Err(EngineError::InvalidPayload(
                    "HFI claim: truncated dest auth pubkey".into(),
                ));
            }
            let (pk, consumed) = TaggedPubkey::from_wire_bytes(&payload[p..p + auth_len])
                .map_err(|e| EngineError::InvalidPayload(format!("HFI claim dest auth: {e}")))?;
            if consumed != auth_len {
                return Err(EngineError::InvalidPayload(
                    "HFI claim: dest auth wire format mismatch".into(),
                ));
            }
            p += auth_len;
            Some(pk)
        };
        if p + 32 > payload.len() {
            return Err(EngineError::InvalidPayload(
                "HFI claim: truncated auth_commitment".into(),
            ));
        }
        let mut auth_commitment = [0u8; 32];
        auth_commitment.copy_from_slice(&payload[p..p + 32]);
        p += 32;
        let claim_zk = if p == payload.len() {
            None
        } else {
            if payload[p] != 1 {
                return Err(EngineError::InvalidPayload(
                    "HFI claim: unknown trailing claim-zk flag".into(),
                ));
            }
            p += 1;
            if p + 32 + 4 > payload.len() {
                return Err(EngineError::InvalidPayload(
                    "HFI claim: truncated claim-zk header".into(),
                ));
            }
            let mut identity_commitment = [0u8; 32];
            identity_commitment.copy_from_slice(&payload[p..p + 32]);
            p += 32;
            let proof_len = u32::from_le_bytes(payload[p..p + 4].try_into().unwrap()) as usize;
            p += 4;
            if p + proof_len != payload.len() {
                return Err(EngineError::InvalidPayload(
                    "HFI claim: claim-zk proof length mismatch".into(),
                ));
            }
            if proof_len == 0 || proof_len > 4 * 1024 * 1024 {
                return Err(EngineError::InvalidPayload(
                    "HFI claim: invalid claim-zk proof size".into(),
                ));
            }
            let proof = payload[p..].to_vec();
            Some(HfiPayClaimZk {
                identity_commitment,
                proof,
            })
        };
        Ok(TransactionOp::HfiPayClaim {
            intent_id,
            destination,
            destination_auth,
            auth_commitment,
            claim_zk,
        })
    }

    /// Decode a single address binding from the payload at the given offset.
    fn decode_binding(payload: &[u8], offset: &mut usize) -> Result<AddressBinding, EngineError> {
        if payload.len().saturating_sub(*offset) < 4 {
            return Err(EngineError::InvalidPayload(
                "binding: truncated header".into(),
            ));
        }
        let address_type = payload[*offset];
        let address_len =
            u16::from_le_bytes(payload[*offset + 1..*offset + 3].try_into().unwrap()) as usize;
        *offset += 3;
        if payload.len().saturating_sub(*offset) < address_len {
            return Err(EngineError::InvalidPayload(
                "binding: truncated address".into(),
            ));
        }
        let address = payload[*offset..*offset + address_len].to_vec();
        *offset += address_len;

        if *offset >= payload.len() {
            return Err(EngineError::InvalidPayload(
                "binding: missing has_pubkey flag".into(),
            ));
        }
        let has_pubkey = payload[*offset] != 0;
        *offset += 1;

        let proof_pubkey = if has_pubkey {
            let (pk, consumed) = TaggedPubkey::from_wire_bytes(&payload[*offset..])
                .map_err(|e| EngineError::InvalidPayload(format!("binding proof_pubkey: {e}")))?;
            *offset += consumed;
            Some(pk.bytes)
        } else {
            None
        };

        let (proof_sig, consumed) = TaggedSignature::from_wire_bytes(&payload[*offset..])
            .map_err(|e| EngineError::InvalidPayload(format!("binding proof_sig: {e}")))?;
        *offset += consumed;

        Ok(AddressBinding {
            address_type,
            address,
            proof_pubkey,
            proof_sig,
        })
    }

    /// Encode a TransactionOp into payload bytes.
    pub fn encode(&self) -> Vec<u8> {
        match self {
            TransactionOp::Transfer { nonce, to, amount } => {
                let mut buf = Vec::with_capacity(49);
                buf.push(OP_TRANSFER);
                buf.extend_from_slice(&nonce.to_le_bytes());
                buf.extend_from_slice(to.as_bytes());
                buf.extend_from_slice(&amount.to_le_bytes());
                buf
            }
            TransactionOp::CreateAccount {
                nonce,
                id_com,
                initial_credit,
                auth_pubkey,
            } => {
                let wire = auth_pubkey.to_wire_bytes();
                let mut buf = Vec::with_capacity(49 + wire.len());
                buf.push(OP_CREATE_ACCOUNT);
                buf.extend_from_slice(&nonce.to_le_bytes());
                buf.extend_from_slice(id_com.as_bytes());
                buf.extend_from_slice(&initial_credit.to_le_bytes());
                buf.extend_from_slice(&wire);
                buf
            }
            TransactionOp::SetAuthPubkey { nonce, auth_pubkey } => {
                // Always encode with the tagged wire format so secp256k1 /
                // HMAC / future algorithms round-trip through decode. Exact
                // legacy lengths (Ed25519=41, ML-DSA raw=1321) remain accepted
                // by the decoder for backwards compatibility with historically
                // encoded payloads.
                let wire = auth_pubkey.to_wire_bytes();
                let mut buf = Vec::with_capacity(9 + wire.len());
                buf.push(OP_SET_AUTH_PUBKEY);
                buf.extend_from_slice(&nonce.to_le_bytes());
                buf.extend_from_slice(&wire);
                buf
            }
            TransactionOp::AddAuthKey { nonce, auth_pubkey } => {
                let wire = auth_pubkey.to_wire_bytes();
                let mut buf = Vec::with_capacity(9 + wire.len());
                buf.push(OP_ADD_AUTH_KEY);
                buf.extend_from_slice(&nonce.to_le_bytes());
                buf.extend_from_slice(&wire);
                buf
            }
            TransactionOp::RegisterAddresses { nonce, bindings } => {
                let mut buf = Vec::with_capacity(256);
                buf.push(OP_REGISTER_ADDRESSES);
                buf.extend_from_slice(&nonce.to_le_bytes());
                buf.push(bindings.len() as u8);
                for b in bindings {
                    buf.push(b.address_type);
                    buf.extend_from_slice(&(b.address.len() as u16).to_le_bytes());
                    buf.extend_from_slice(&b.address);
                    if let Some(ref pk_bytes) = b.proof_pubkey {
                        buf.push(1);
                        // Re-derive the algorithm from address_type for wire encoding.
                        let alg = match b.address_type {
                            ADDR_TYPE_EVM | ADDR_TYPE_TRON | ADDR_TYPE_BTC => {
                                SignatureAlgorithm::Secp256k1
                            }
                            ADDR_TYPE_SOLANA => SignatureAlgorithm::Ed25519,
                            ADDR_TYPE_XADDRESS => SignatureAlgorithm::MlDsa44,
                            _ => SignatureAlgorithm::Ed25519,
                        };
                        let pk = TaggedPubkey {
                            algorithm: alg,
                            bytes: pk_bytes.clone(),
                        };
                        buf.extend_from_slice(&pk.to_wire_bytes());
                    } else {
                        buf.push(0);
                    }
                    buf.extend_from_slice(&b.proof_sig.to_wire_bytes());
                }
                buf
            }
            TransactionOp::HfiPayClaim {
                intent_id,
                destination,
                destination_auth,
                auth_commitment,
                claim_zk,
            } => {
                let mut buf = vec![];
                buf.push(OP_HFI_PAY_CLAIM);
                buf.extend_from_slice(intent_id);
                let dest_len = destination.len();
                if dest_len > 32 {
                    panic!("HfiPayClaim encode: destination > 32 bytes");
                }
                buf.push(dest_len as u8);
                buf.extend_from_slice(destination);
                match destination_auth {
                    None => {
                        buf.push(0);
                    }
                    Some(pk) => {
                        buf.push(1);
                        let wire = pk.to_wire_bytes();
                        let ln =
                            u16::try_from(wire.len()).expect("HfiPayClaim: dest auth wire length");
                        buf.extend_from_slice(&ln.to_le_bytes());
                        buf.extend_from_slice(&wire);
                    }
                }
                buf.extend_from_slice(auth_commitment);
                if let Some(zk) = claim_zk {
                    buf.push(1);
                    buf.extend_from_slice(&zk.identity_commitment);
                    let proof_len = u32::try_from(zk.proof.len()).expect("HfiPayClaim proof len");
                    buf.extend_from_slice(&proof_len.to_le_bytes());
                    buf.extend_from_slice(&zk.proof);
                }
                buf
            }
            TransactionOp::HfiPayCreate {
                nonce,
                intent_id,
                blinded_binding,
                amount,
                chain_id,
                mint,
                deposit_address,
                binding_epoch,
                expiry_slot,
                refund_dest,
                refund_authorizer,
                identity_commitment,
            } => {
                let mut buf = Vec::with_capacity(258);
                buf.push(OP_HFI_PAY_CREATE);
                buf.extend_from_slice(&nonce.to_le_bytes());
                buf.extend_from_slice(intent_id);
                buf.extend_from_slice(blinded_binding);
                buf.extend_from_slice(&amount.to_le_bytes());
                buf.push(*chain_id);
                buf.extend_from_slice(mint);
                buf.extend_from_slice(deposit_address);
                buf.extend_from_slice(&binding_epoch.to_le_bytes());
                buf.extend_from_slice(&expiry_slot.to_le_bytes());
                buf.extend_from_slice(refund_dest);
                buf.extend_from_slice(refund_authorizer);
                buf.extend_from_slice(identity_commitment);
                buf
            }
            TransactionOp::HfiPayFund {
                nonce,
                intent_id,
                deposit_evidence,
                deposit_amount,
            } => {
                let mut buf = Vec::with_capacity(81);
                buf.push(OP_HFI_PAY_FUND);
                buf.extend_from_slice(&nonce.to_le_bytes());
                buf.extend_from_slice(intent_id);
                buf.extend_from_slice(deposit_evidence);
                buf.extend_from_slice(&deposit_amount.to_le_bytes());
                buf
            }
            TransactionOp::HfiPayExpire { intent_id } => {
                let mut buf = Vec::with_capacity(33);
                buf.push(OP_HFI_PAY_EXPIRE);
                buf.extend_from_slice(intent_id);
                buf
            }
            TransactionOp::HfiPayRefund {
                nonce,
                intent_id,
                refund_auth,
            } => {
                match refund_auth {
                    None => {
                        let mut buf = Vec::with_capacity(41);
                        buf.push(OP_HFI_PAY_REFUND);
                        buf.extend_from_slice(&nonce.to_le_bytes());
                        buf.extend_from_slice(intent_id);
                        buf
                    }
                    Some((pk, sig)) => {
                        let mut buf = Vec::with_capacity(41 + 1 + 2 + pk.len() + 2 + sig.len());
                        buf.push(OP_HFI_PAY_REFUND);
                        buf.extend_from_slice(&nonce.to_le_bytes());
                        buf.extend_from_slice(intent_id);
                        buf.push(1u8); // auth_present
                        buf.extend_from_slice(&(pk.len() as u16).to_le_bytes());
                        buf.extend_from_slice(pk);
                        buf.extend_from_slice(&(sig.len() as u16).to_le_bytes());
                        buf.extend_from_slice(sig);
                        buf
                    }
                }
            }
            TransactionOp::HfiPayRegisterRecipient {
                nonce,
                xid,
                id_hash,
                identity_commitment,
                claim_binding_handle,
                binding_epoch,
                chain_tag,
                valid_until_slot,
                pubkey,
                signature,
                identifier_attestation,
            } => {
                let mut buf = Vec::with_capacity(
                    1 + 8
                        + 32
                        + 32
                        + 32
                        + 32
                        + 8
                        + 1
                        + 8
                        + 2
                        + pubkey.len()
                        + 2
                        + signature.len()
                        + 2
                        + identifier_attestation.len(),
                );
                buf.push(OP_HFI_PAY_REGISTER_RECIPIENT);
                buf.extend_from_slice(&nonce.to_le_bytes());
                buf.extend_from_slice(xid);
                buf.extend_from_slice(id_hash);
                buf.extend_from_slice(identity_commitment);
                buf.extend_from_slice(claim_binding_handle);
                buf.extend_from_slice(&binding_epoch.to_le_bytes());
                buf.push(*chain_tag);
                buf.extend_from_slice(&valid_until_slot.to_le_bytes());
                buf.extend_from_slice(&(pubkey.len() as u16).to_le_bytes());
                buf.extend_from_slice(pubkey);
                buf.extend_from_slice(&(signature.len() as u16).to_le_bytes());
                buf.extend_from_slice(signature);
                buf.extend_from_slice(&(identifier_attestation.len() as u16).to_le_bytes());
                buf.extend_from_slice(identifier_attestation);
                buf
            }
            TransactionOp::ApproveValidator {
                nonce,
                candidate_id_com,
                authorization,
                signing_pubkey,
                kem_key,
            } => {
                let mut buf = Vec::with_capacity(41 + signing_pubkey.len());
                buf.push(OP_APPROVE_VALIDATOR);
                buf.extend_from_slice(&nonce.to_le_bytes());
                buf.extend_from_slice(candidate_id_com.as_bytes());
                buf.extend_from_slice(&authorization.encode());
                buf.extend_from_slice(signing_pubkey);
                if let Some(registration) = kem_key {
                    buf.extend_from_slice(&registration.encode_payload());
                }
                buf
            }
            TransactionOp::RegisterKemKey {
                nonce,
                registration,
            } => {
                let body = registration.encode_payload();
                let mut buf = Vec::with_capacity(8 + body.len());
                buf.push(OP_REGISTER_KEM_KEY);
                buf.extend_from_slice(&nonce.to_le_bytes());
                buf.extend_from_slice(&body[1..]);
                buf
            }
            TransactionOp::ExitValidator {
                nonce,
                target_id_com,
            } => {
                let mut buf = Vec::with_capacity(41);
                buf.push(OP_EXIT_VALIDATOR);
                buf.extend_from_slice(&nonce.to_le_bytes());
                buf.extend_from_slice(target_id_com.as_bytes());
                buf
            }
            TransactionOp::PrivateNote { op } => {
                op.validate_shape()
                    .expect("PrivateNote encode: invalid private note op shape");
                let body = bincode::serialize(op).expect("PrivateNote encode: bincode failed");
                let mut buf = Vec::with_capacity(1 + body.len());
                buf.push(OP_PRIVATE_NOTE);
                buf.extend_from_slice(&body);
                buf
            }
            TransactionOp::VcRegisterTrustedIssuer {
                nonce,
                issuer_pubkey,
                valid_from_slot,
                valid_until_slot,
            } => {
                let mut buf = Vec::with_capacity(58);
                buf.push(OP_VC_TRUSTED_ISSUER);
                buf.push(VC_SUB_REGISTER);
                buf.extend_from_slice(&nonce.to_le_bytes());
                buf.extend_from_slice(issuer_pubkey);
                buf.extend_from_slice(&valid_from_slot.to_le_bytes());
                buf.extend_from_slice(&valid_until_slot.to_le_bytes());
                buf
            }
            TransactionOp::VcRevokeTrustedIssuer {
                nonce,
                issuer_pubkey,
            } => {
                let mut buf = Vec::with_capacity(42);
                buf.push(OP_VC_TRUSTED_ISSUER);
                buf.push(VC_SUB_REVOKE);
                buf.extend_from_slice(&nonce.to_le_bytes());
                buf.extend_from_slice(issuer_pubkey);
                buf
            }
            TransactionOp::VcSetTrustedIssuerSetRoot { nonce, root } => {
                let mut buf = Vec::with_capacity(42);
                buf.push(OP_VC_TRUSTED_ISSUER);
                buf.push(VC_SUB_SET_ROOT);
                buf.extend_from_slice(&nonce.to_le_bytes());
                buf.extend_from_slice(root);
                buf
            }
            TransactionOp::VcSetAssetVcGate {
                nonce,
                asset,
                required,
                spend_kind,
                operation_class,
                allowed_gate,
            } => {
                let mut buf = Vec::with_capacity(80);
                buf.push(OP_VC_TRUSTED_ISSUER);
                buf.push(VC_SUB_SET_ASSET_GATE);
                buf.extend_from_slice(&nonce.to_le_bytes());
                buf.extend_from_slice(asset);
                buf.push(u8::from(*required));
                buf.push(*spend_kind);
                buf.extend_from_slice(&operation_class.to_le_bytes());
                buf.extend_from_slice(allowed_gate);
                buf
            }

            TransactionOp::VcRegisterAttestation {
                nonce,
                policy_pseudonym,
                attribute_gate,
                policy_epoch,
                operation_class,
                valid_until_slot,
                issuer_pubkey,
                signature,
            } => {
                let mut buf = Vec::with_capacity(190);
                buf.push(OP_VC_TRUSTED_ISSUER);
                buf.push(VC_SUB_REGISTER_ATTESTATION);
                buf.extend_from_slice(&nonce.to_le_bytes());
                buf.extend_from_slice(policy_pseudonym);
                buf.extend_from_slice(attribute_gate);
                buf.extend_from_slice(&policy_epoch.to_le_bytes());
                buf.extend_from_slice(&operation_class.to_le_bytes());
                buf.extend_from_slice(&valid_until_slot.to_le_bytes());
                buf.extend_from_slice(issuer_pubkey);
                buf.extend_from_slice(signature);
                buf
            }
            TransactionOp::VcRevokeAttestation { nonce, leaf } => {
                let mut buf = Vec::with_capacity(42);
                buf.push(OP_VC_TRUSTED_ISSUER);
                buf.push(VC_SUB_REVOKE_ATTESTATION);
                buf.extend_from_slice(&nonce.to_le_bytes());
                buf.extend_from_slice(leaf);
                buf
            }
            TransactionOp::VcApplyTrustedIssuer {
                nonce,
                issuer_pubkey,
                profile,
                possession_signature,
            } => {
                let mut buf = Vec::with_capacity(108 + profile.len());
                buf.push(OP_VC_TRUSTED_ISSUER);
                buf.push(if possession_signature.is_some() {
                    VC_SUB_APPLY_ISSUER_PROVEN
                } else {
                    VC_SUB_APPLY_ISSUER
                });
                buf.extend_from_slice(&nonce.to_le_bytes());
                buf.extend_from_slice(issuer_pubkey);
                if let Some(signature) = possession_signature {
                    buf.extend_from_slice(signature);
                }
                if !profile.is_empty() {
                    buf.extend_from_slice(&(profile.len() as u16).to_le_bytes());
                    buf.extend_from_slice(profile);
                }
                buf
            }
            TransactionOp::VcApproveIssuerApplication {
                nonce,
                issuer_pubkey,
                valid_from_slot,
                valid_until_slot,
            } => {
                let mut buf = Vec::with_capacity(58);
                buf.push(OP_VC_TRUSTED_ISSUER);
                buf.push(VC_SUB_APPROVE_APPLICATION);
                buf.extend_from_slice(&nonce.to_le_bytes());
                buf.extend_from_slice(issuer_pubkey);
                buf.extend_from_slice(&valid_from_slot.to_le_bytes());
                buf.extend_from_slice(&valid_until_slot.to_le_bytes());
                buf
            }
            TransactionOp::VcRejectIssuerApplication {
                nonce,
                issuer_pubkey,
            } => {
                let mut buf = Vec::with_capacity(42);
                buf.push(OP_VC_TRUSTED_ISSUER);
                buf.push(VC_SUB_REJECT_APPLICATION);
                buf.extend_from_slice(&nonce.to_le_bytes());
                buf.extend_from_slice(issuer_pubkey);
                buf
            }
            TransactionOp::PrivateNoteSetControls {
                nonce,
                enabled,
                shield_paused,
                transfer_paused,
                unshield_paused,
            } => {
                let mut buf = Vec::with_capacity(14);
                buf.push(OP_PRIVATE_NOTE_CTRL);
                buf.push(PN_CTRL_SUB_SET_CONTROLS);
                buf.extend_from_slice(&nonce.to_le_bytes());
                buf.push(u8::from(*enabled));
                buf.push(u8::from(*shield_paused));
                buf.push(u8::from(*transfer_paused));
                buf.push(u8::from(*unshield_paused));
                buf
            }
            TransactionOp::PrivateNoteAdmitAsset {
                nonce,
                asset,
                admitted,
            } => {
                let mut buf = Vec::with_capacity(43);
                buf.push(OP_PRIVATE_NOTE_CTRL);
                buf.push(PN_CTRL_SUB_ADMIT_ASSET);
                buf.extend_from_slice(&nonce.to_le_bytes());
                buf.extend_from_slice(asset);
                buf.push(u8::from(*admitted));
                buf
            }
            TransactionOp::PrivateNoteSetAuthority { nonce, authority } => {
                let mut buf = Vec::with_capacity(42);
                buf.push(OP_PRIVATE_NOTE_CTRL);
                buf.push(PN_CTRL_SUB_SET_AUTHORITY);
                buf.extend_from_slice(&nonce.to_le_bytes());
                buf.extend_from_slice(authority);
                buf
            }
            TransactionOp::PrivateNoteSetV9Activation { nonce, activation_slot } => {
                let mut buf = Vec::with_capacity(18);
                buf.extend_from_slice(&[OP_PRIVATE_NOTE_CTRL, PN_CTRL_SUB_SET_V9_ACTIVATION]);
                buf.extend_from_slice(&nonce.to_le_bytes());
                buf.extend_from_slice(&activation_slot.to_le_bytes());
                buf
            }
            TransactionOp::PrivateNoteScheduleVkRotation {
                nonce,
                circuit_id,
                activation_slot,
            } => {
                let mut buf = Vec::with_capacity(50);
                buf.push(OP_PRIVATE_NOTE_CTRL);
                buf.push(PN_CTRL_SUB_SCHEDULE_VK);
                buf.extend_from_slice(&nonce.to_le_bytes());
                buf.extend_from_slice(circuit_id);
                buf.extend_from_slice(&activation_slot.to_le_bytes());
                buf
            }
            TransactionOp::BootstrapAdmit {
                nonce,
                candidate_id_com,
                authorization,
                signing_pubkey,
                tier,
                term_epochs,
                kem_key,
            } => {
                let mut buf = Vec::with_capacity(52 + signing_pubkey.len());
                buf.push(OP_BOOTSTRAP_ADMIT);
                buf.extend_from_slice(&nonce.to_le_bytes());
                buf.extend_from_slice(&candidate_id_com.0);
                buf.extend_from_slice(&authorization.encode());
                let pk_len = u16::try_from(signing_pubkey.len()).unwrap_or(0);
                buf.extend_from_slice(&pk_len.to_le_bytes());
                buf.extend_from_slice(signing_pubkey);
                buf.push(*tier);
                buf.extend_from_slice(&term_epochs.to_le_bytes());
                if let Some(registration) = kem_key {
                    buf.extend_from_slice(&registration.encode_payload());
                }
                buf
            }
            TransactionOp::BootstrapRecycle {
                nonce,
                target_id_com,
            } => {
                let mut buf = Vec::with_capacity(41);
                buf.push(OP_BOOTSTRAP_RECYCLE);
                buf.extend_from_slice(&nonce.to_le_bytes());
                buf.extend_from_slice(&target_id_com.0);
                buf
            }
            TransactionOp::GovernancePropose {
                nonce,
                proposal_id,
                kind,
                payload,
            } => {
                let mut buf = Vec::with_capacity(45 + payload.len());
                buf.push(OP_GOVERNANCE);
                buf.push(GOV_SUB_PROPOSE);
                buf.extend_from_slice(&nonce.to_le_bytes());
                buf.extend_from_slice(proposal_id);
                buf.push(*kind);
                let plen = u16::try_from(payload.len()).unwrap_or(0);
                buf.extend_from_slice(&plen.to_le_bytes());
                buf.extend_from_slice(payload);
                buf
            }
            TransactionOp::GovernanceVote {
                nonce,
                proposal_id,
                support,
            } => {
                let mut buf = Vec::with_capacity(43);
                buf.push(OP_GOVERNANCE);
                buf.push(GOV_SUB_VOTE);
                buf.extend_from_slice(&nonce.to_le_bytes());
                buf.extend_from_slice(proposal_id);
                buf.push(u8::from(*support));
                buf
            }
            TransactionOp::GovernanceExecute {
                nonce,
                proposal_id,
            } => {
                let mut buf = Vec::with_capacity(42);
                buf.push(OP_GOVERNANCE);
                buf.push(GOV_SUB_EXECUTE);
                buf.extend_from_slice(&nonce.to_le_bytes());
                buf.extend_from_slice(proposal_id);
                buf
            }
            TransactionOp::GovernanceCancel {
                nonce,
                proposal_id,
            } => {
                let mut buf = Vec::with_capacity(42);
                buf.push(OP_GOVERNANCE);
                buf.push(GOV_SUB_CANCEL);
                buf.extend_from_slice(&nonce.to_le_bytes());
                buf.extend_from_slice(proposal_id);
                buf
            }
            TransactionOp::ReceivePolicySetMode { nonce, mode } => {
                let mut buf = Vec::with_capacity(11);
                buf.push(OP_RECEIVE_POLICY);
                buf.push(RP_SUB_SET_MODE);
                buf.extend_from_slice(&nonce.to_le_bytes());
                buf.push(*mode);
                buf
            }
            TransactionOp::ReceivePolicyClaimStake { nonce } => {
                let mut buf = Vec::with_capacity(10);
                buf.push(OP_RECEIVE_POLICY);
                buf.push(RP_SUB_CLAIM_STAKE);
                buf.extend_from_slice(&nonce.to_le_bytes());
                buf
            }
            TransactionOp::ReceivePolicySetAllowed {
                nonce,
                allowed_sender,
                allowed,
            } => {
                let mut buf = Vec::with_capacity(43);
                buf.push(OP_RECEIVE_POLICY);
                buf.push(RP_SUB_SET_ALLOWED);
                buf.extend_from_slice(&nonce.to_le_bytes());
                buf.extend_from_slice(allowed_sender);
                buf.push(u8::from(*allowed));
                buf
            }
            TransactionOp::AtomicBatch { nonce, calls } => {
                let mut buf = vec![OP_ATOMIC_BATCH, ATOMIC_BATCH_VERSION];
                buf.extend_from_slice(&nonce.to_le_bytes());
                buf.push(calls.len() as u8);
                for call in calls {
                    buf.extend_from_slice(&(call.len() as u32).to_le_bytes());
                    buf.extend_from_slice(call);
                }
                buf
            }
        }
    }
}

/// Compute HASH160 (SHA-256 then RIPEMD-160) of data — standard Bitcoin digest.
fn btc_hash160(data: &[u8]) -> [u8; 20] {
    use ripemd::Ripemd160;
    use sha2::Digest as _;
    let sha = sha2::Sha256::digest(data);
    let r = Ripemd160::digest(sha);
    let mut out = [0u8; 20];
    out.copy_from_slice(&r);
    out
}

/// Derive a standard Keccak-256 EVM address from a compressed secp256k1 public key.
fn evm_address_from_secp256k1(compressed_pubkey: &[u8]) -> Result<[u8; 20], EngineError> {
    use k256::elliptic_curve::sec1::ToEncodedPoint;
    use sha3::{Digest as _, Keccak256};

    let pk = k256::PublicKey::from_sec1_bytes(compressed_pubkey)
        .map_err(|_| EngineError::InvalidPayload("invalid secp256k1 pubkey".into()))?;
    let uncompressed = pk.to_encoded_point(false);
    // Skip the 0x04 prefix byte, hash the 64 raw bytes.
    let hash = Keccak256::digest(&uncompressed.as_bytes()[1..]);
    let mut addr = [0u8; 20];
    addr.copy_from_slice(&hash[12..32]);
    Ok(addr)
}

/// Verify a single address binding proof and apply it to the account.
///
/// Returns the StateChange on success. The caller must call `state.insert()`
/// after all bindings are applied so indexes are updated atomically.
fn verify_and_apply_binding(
    state: &StateTree,
    account: &mut Account,
    sender_idcom: &[u8; 32],
    binding: &AddressBinding,
) -> Result<StateChange, EngineError> {
    let msg = register_address_message(sender_idcom, binding.address_type, &binding.address);

    match binding.address_type {
        ADDR_TYPE_EVM => {
            let pk_bytes = binding
                .proof_pubkey
                .as_ref()
                .ok_or(EngineError::InvalidBindingProof(ADDR_TYPE_EVM))?;
            // Verify signature with the secp256k1 key.
            let pk33: [u8; 33] = pk_bytes
                .as_slice()
                .try_into()
                .map_err(|_| EngineError::InvalidBindingProof(ADDR_TYPE_EVM))?;
            let tagged_pk = TaggedPubkey::secp256k1(pk33);
            if !verify_signature(&tagged_pk, &msg, &binding.proof_sig) {
                return Err(EngineError::InvalidBindingProof(ADDR_TYPE_EVM));
            }
            // Derive EVM address from pubkey and check it matches.
            let derived_addr = evm_address_from_secp256k1(pk_bytes)?;
            let declared: [u8; 20] =
                binding.address.as_slice().try_into().map_err(|_| {
                    EngineError::InvalidPayload("EVM address must be 20 bytes".into())
                })?;
            if derived_addr != declared {
                return Err(EngineError::InvalidBindingProof(ADDR_TYPE_EVM));
            }
            // Check for conflicts.
            if let Some(existing) = state.resolve_evm(&declared) {
                if *existing != account.id_com {
                    return Err(EngineError::AddressAlreadyBound(existing.0));
                }
            }
            account.evm_address = Some(declared);
        }
        ADDR_TYPE_TRON => {
            let pk_bytes = binding
                .proof_pubkey
                .as_ref()
                .ok_or(EngineError::InvalidBindingProof(ADDR_TYPE_TRON))?;
            let pk33: [u8; 33] = pk_bytes
                .as_slice()
                .try_into()
                .map_err(|_| EngineError::InvalidBindingProof(ADDR_TYPE_TRON))?;
            let tagged_pk = TaggedPubkey::secp256k1(pk33);
            if !verify_signature(&tagged_pk, &msg, &binding.proof_sig) {
                return Err(EngineError::InvalidBindingProof(ADDR_TYPE_TRON));
            }
            let derived_addr = evm_address_from_secp256k1(pk_bytes)?;
            let declared: [u8; 20] =
                binding.address.as_slice().try_into().map_err(|_| {
                    EngineError::InvalidPayload("TRON address must be 20 bytes".into())
                })?;
            if derived_addr != declared {
                return Err(EngineError::InvalidBindingProof(ADDR_TYPE_TRON));
            }
            if let Some(existing) = state.resolve_tron(&declared) {
                if *existing != account.id_com {
                    return Err(EngineError::AddressAlreadyBound(existing.0));
                }
            }
            account.tron_address = Some(declared);
        }
        ADDR_TYPE_SOLANA => {
            // Solana address IS the Ed25519 pubkey.
            let sol_pk: [u8; 32] = binding.address.as_slice().try_into().map_err(|_| {
                EngineError::InvalidPayload("Solana address must be 32 bytes".into())
            })?;
            let tagged_pk = TaggedPubkey::ed25519(sol_pk);
            if !verify_signature(&tagged_pk, &msg, &binding.proof_sig) {
                return Err(EngineError::InvalidBindingProof(ADDR_TYPE_SOLANA));
            }
            if let Some(existing) = state.resolve_solana(&sol_pk) {
                if *existing != account.id_com {
                    return Err(EngineError::AddressAlreadyBound(existing.0));
                }
            }
            account.solana_address = Some(sol_pk);
        }
        ADDR_TYPE_BTC => {
            let pk_bytes = binding
                .proof_pubkey
                .as_ref()
                .ok_or(EngineError::InvalidBindingProof(ADDR_TYPE_BTC))?;
            let pk33: [u8; 33] = pk_bytes
                .as_slice()
                .try_into()
                .map_err(|_| EngineError::InvalidBindingProof(ADDR_TYPE_BTC))?;
            let tagged_pk = TaggedPubkey::secp256k1(pk33);
            if !verify_signature(&tagged_pk, &msg, &binding.proof_sig) {
                return Err(EngineError::InvalidBindingProof(ADDR_TYPE_BTC));
            }
            // Verify that the provided pubkey actually corresponds to the declared
            // script address. We check the two most common script formats:
            //   P2PKH  (25 bytes): 76 a9 14 <hash160:20> 88 ac
            //   P2WPKH (22 bytes): 00 14 <hash160:20>
            // Other script types (P2SH, P2TR, P2WSH) involve indirect key
            // relationships that cannot be verified with just the compressed key,
            // so we reject them — callers using those formats must bind without a
            // proof_pubkey and rely on committee approval instead.
            let pk_hash = btc_hash160(pk_bytes);
            let addr = &binding.address;
            let valid_script = if addr.len() == 25
                && addr[0] == 0x76
                && addr[1] == 0xa9
                && addr[2] == 0x14
                && addr[23] == 0x88
                && addr[24] == 0xac
            {
                addr[3..23] == pk_hash
            } else if addr.len() == 22 && addr[0] == 0x00 && addr[1] == 0x14 {
                addr[2..22] == pk_hash
            } else {
                return Err(EngineError::InvalidPayload(
                    "BTC binding with proof_pubkey requires P2PKH or P2WPKH script".into(),
                ));
            };
            if !valid_script {
                return Err(EngineError::InvalidBindingProof(ADDR_TYPE_BTC));
            }
            if let Some(existing) = state.resolve_btc(&binding.address) {
                if *existing != account.id_com {
                    return Err(EngineError::AddressAlreadyBound(existing.0));
                }
            }
            account.btc_address = Some(binding.address.clone());
        }
        ADDR_TYPE_XID => {
            // XID binding: verify that idcom_xid(xid) == sender's idcom.
            let xid: [u8; 32] = binding
                .address
                .as_slice()
                .try_into()
                .map_err(|_| EngineError::InvalidPayload("XID must be 32 bytes".into()))?;
            if idcom_xid(&xid) != *sender_idcom {
                return Err(EngineError::InvalidBindingProof(ADDR_TYPE_XID));
            }
            if let Some(existing) = state.resolve_xid(&xid) {
                if *existing != account.id_com {
                    return Err(EngineError::AddressAlreadyBound(existing.0));
                }
            }
            account.xid = Some(xid);
        }
        ADDR_TYPE_XADDRESS => {
            let pk_bytes = binding
                .proof_pubkey
                .as_ref()
                .ok_or(EngineError::InvalidBindingProof(ADDR_TYPE_XADDRESS))?;
            // Verify that hash of the ML-DSA-44 pubkey matches the declared xaddress.
            let declared: [u8; 32] = binding
                .address
                .as_slice()
                .try_into()
                .map_err(|_| EngineError::InvalidPayload("xaddress must be 32 bytes".into()))?;
            if xaddress_hash(pk_bytes) != declared {
                return Err(EngineError::InvalidBindingProof(ADDR_TYPE_XADDRESS));
            }
            let tagged_pk = TaggedPubkey {
                algorithm: SignatureAlgorithm::MlDsa44,
                bytes: pk_bytes.clone(),
            };
            if !verify_signature(&tagged_pk, &msg, &binding.proof_sig) {
                return Err(EngineError::InvalidBindingProof(ADDR_TYPE_XADDRESS));
            }
            if let Some(existing) = state.resolve_xaddress(&declared) {
                if *existing != account.id_com {
                    return Err(EngineError::AddressAlreadyBound(existing.0));
                }
            }
            account.xaddress = Some(declared);
        }
        other => {
            return Err(EngineError::InvalidPayload(format!(
                "unknown address type: 0x{other:02x}"
            )));
        }
    }

    Ok(StateChange::AddressBound {
        account: account.id_com,
        address_type: binding.address_type,
    })
}

/// Execute a single transaction against the state tree.
///
/// The sender is identified by `tx.attestation.idcom`.
/// Verifies the sender's attestation signature before executing.
pub fn execute_transaction(
    state: &mut StateTree,
    tx: &Transaction,
    policy: &ExecutionPolicy,
) -> Result<ExecutionReceipt, EngineError> {
    let sender = AccountId::from_bytes(tx.attestation.idcom);
    let tx_hash = tx.tx_hash();

    let op = TransactionOp::decode(&tx.payload)?;

    if matches!(&op, TransactionOp::CreateAccount { .. }) {
        let TransactionOp::CreateAccount {
            nonce,
            id_com,
            initial_credit,
            auth_pubkey,
        } = op
        else {
            unreachable!();
        };
        let zk = tx.zk_auth.as_ref().ok_or(EngineError::InvalidPayload(
            "CreateAccount requires a ZK-ACE identity proof".into(),
        ))?;
        ace_runtime::crypto::verify_zk_auth_for_idcom(tx, zk, id_com.0)
            .map_err(|_| EngineError::InvalidCredential(id_com.0))?;
        let sponsor_account = state
            .get(&sender)
            .ok_or(EngineError::AccountNotFound(sender.0))?;
        let verify_pubkey = credential_verify_pubkey(
            sponsor_account,
            sender,
            &TransactionOp::CreateAccount {
                nonce,
                id_com,
                initial_credit,
                auth_pubkey: auth_pubkey.clone(),
            },
            tx.attestation.credential.algorithm,
        )?;
        if !ace_runtime::crypto::attestation::verify_credential(
            &tx.attestation,
            &tx.payload,
            &verify_pubkey,
        ) {
            return Err(EngineError::InvalidCredential(tx.attestation.idcom));
        }
        let state_changes = apply_create_account(
            state,
            tx,
            sender,
            nonce,
            id_com,
            initial_credit,
            auth_pubkey,
        )?;
        return Ok(ExecutionReceipt {
            tx_hash,
            success: true,
            sender,
            state_changes,
            error: None,
        });
    }

    // ZK-ACE proves knowledge of the REV behind idcom. Replay is consumed
    // per-op via rp_com for the identity-authorized native opcodes.
    if tx.is_zk_auth() && !zk_identity_authorizes(&op) {
        return Err(EngineError::InvalidPayload(
            "ZK-ACE authorization is only permitted for Transfer, CreateAccount, SetAuthPubkey, AddAuthKey, and AtomicBatch".into(),
        ));
    }

    // ZK-ACE: re-verify the proof as defense-in-depth even though the mempool
    // and NVm dispatcher already checked it.  Closes the gap where
    // execute_transaction is called directly without prior ZK validation.
    if tx.is_zk_auth() {
        let zk = tx
            .zk_auth
            .as_ref()
            .ok_or(EngineError::InvalidCredential(tx.attestation.idcom))?;
        ace_runtime::crypto::verify_zk_auth(tx, zk)
            .map_err(|_| EngineError::InvalidCredential(tx.attestation.idcom))?;
    } else {
        // For auth-key updates: verify with a key already on-chain. A zero-key
        // account has no owner; first-key install is ZK-ACE only.
        let verify_pubkey = match &op {
            TransactionOp::SetAuthPubkey { .. } | TransactionOp::AddAuthKey { .. } => {
                let sender_account = state
                    .get(&sender)
                    .ok_or(EngineError::AccountNotFound(sender.0))?;
                credential_verify_pubkey(
                    sender_account,
                    sender,
                    &op,
                    tx.attestation.credential.algorithm,
                )?
            }
            _ => {
                if let Some(sender_account) = state.get(&sender) {
                    credential_verify_pubkey(
                        sender_account,
                        sender,
                        &op,
                        tx.attestation.credential.algorithm,
                    )?
                } else {
                    return Err(EngineError::AccountNotFound(sender.0));
                }
            }
        };

        if !ace_runtime::crypto::attestation::verify_credential(
            &tx.attestation,
            &tx.payload,
            &verify_pubkey,
        ) {
            return Err(EngineError::InvalidCredential(tx.attestation.idcom));
        }
    }

    let state_changes = match op {
        TransactionOp::HfiPayClaim { .. }
        | TransactionOp::HfiPayCreate { .. }
        | TransactionOp::HfiPayFund { .. }
        | TransactionOp::HfiPayExpire { .. }
        | TransactionOp::HfiPayRefund { .. }
        | TransactionOp::HfiPayRegisterRecipient { .. } => {
            return Err(EngineError::InvalidPayload(
                "HFI Pay opcode (0x06..=0x0B) is executed by the n-VM HFI hook".into(),
            ));
        }
        TransactionOp::ApproveValidator { nonce, .. } => {
            // Governance hook executed after block commit by node.rs.
            return apply_approve_validator_nonce(state, tx_hash, sender, nonce, policy);
        }
        TransactionOp::ExitValidator {
            nonce,
            target_id_com,
        } => {
            return apply_exit_validator_nonce(
                state,
                tx_hash,
                sender,
                nonce,
                target_id_com,
                policy,
            );
        }
        TransactionOp::VcRegisterTrustedIssuer {
            nonce,
            issuer_pubkey,
            valid_from_slot,
            valid_until_slot,
        } => {
            return apply_vc_trusted_issuer(state, tx_hash, sender, nonce, policy, |st| {
                vc_issuer_registry::register_trusted_issuer(
                    st,
                    issuer_pubkey,
                    valid_from_slot,
                    valid_until_slot,
                )
            });
        }
        TransactionOp::VcRevokeTrustedIssuer {
            nonce,
            issuer_pubkey,
        } => {
            return apply_vc_trusted_issuer(state, tx_hash, sender, nonce, policy, |st| {
                vc_issuer_registry::revoke_trusted_issuer(st, issuer_pubkey)
            });
        }
        TransactionOp::VcSetTrustedIssuerSetRoot { nonce, root } => {
            return apply_vc_trusted_issuer(state, tx_hash, sender, nonce, policy, |st| {
                vc_issuer_registry::set_trusted_issuer_set_root(st, root);
                Ok(())
            });
        }
        TransactionOp::VcRegisterAttestation {
            nonce,
            policy_pseudonym,
            attribute_gate,
            policy_epoch,
            operation_class,
            valid_until_slot,
            issuer_pubkey,
            signature,
        } => {
            let leaf = vc_issuer_registry::compute_vc_attestation_leaf(
                policy_pseudonym,
                attribute_gate,
                policy_epoch,
                operation_class,
            );
            let msg = vc_issuer_registry::vc_attestation_registration_message(
                &tx.attestation.domain,
                &leaf,
                &issuer_pubkey,
                valid_until_slot,
            );
            let pk = TaggedPubkey::ed25519(issuer_pubkey);
            let sig = TaggedSignature::ed25519(signature);
            if !verify_signature(&pk, &msg, &sig) {
                return Err(EngineError::InvalidPayload(
                    "VC attestation issuer signature is invalid".into(),
                ));
            }
            return apply_vc_attestation_register(state, tx_hash, sender, nonce, |st| {
                vc_issuer_registry::register_vc_attestation(
                    st,
                    leaf,
                    issuer_pubkey,
                    valid_until_slot,
                )
            });
        }
        TransactionOp::VcRevokeAttestation { nonce, leaf } => {
            return apply_vc_trusted_issuer(state, tx_hash, sender, nonce, policy, |st| {
                vc_issuer_registry::revoke_vc_attestation(st, leaf)
            });
        }
        TransactionOp::VcApplyTrustedIssuer {
            nonce,
            issuer_pubkey,
            profile,
            possession_signature,
        } => {
            vc_issuer_registry::check_issuer_application_possession(
                &tx.attestation.domain,
                &sender.0,
                &issuer_pubkey,
                &profile,
                nonce,
                possession_signature.as_ref(),
            )?;
            return apply_vc_attestation_register(state, tx_hash, sender, nonce, |st| {
                vc_issuer_registry::apply_issuer_application(st, sender.0, issuer_pubkey, &profile)
            });
        }
        TransactionOp::VcApproveIssuerApplication {
            nonce,
            issuer_pubkey,
            valid_from_slot,
            valid_until_slot,
        } => {
            return apply_vc_trusted_issuer(state, tx_hash, sender, nonce, policy, |st| {
                vc_issuer_registry::approve_issuer_application(
                    st,
                    issuer_pubkey,
                    valid_from_slot,
                    valid_until_slot,
                )
            });
        }
        TransactionOp::VcRejectIssuerApplication {
            nonce,
            issuer_pubkey,
        } => {
            return apply_vc_trusted_issuer(state, tx_hash, sender, nonce, policy, |st| {
                vc_issuer_registry::reject_issuer_application(st, issuer_pubkey)
            });
        }
        TransactionOp::VcSetAssetVcGate {
            nonce,
            asset,
            required,
            spend_kind,
            operation_class,
            allowed_gate,
        } => {
            return apply_vc_trusted_issuer(state, tx_hash, sender, nonce, policy, |st| {
                // `required = true` is safe once spends must present a registered
                // Poseidon attestation leaf (see `enforce_vc_attribute_gate`).
                if required && allowed_gate == [0u8; 32] {
                    return Err(EngineError::InvalidPayload(
                        "asset VC-gate requirement needs a non-zero allowed attribute-gate template".into(),
                    ));
                }
                vc_issuer_registry::set_asset_requires_vc_gate(st, asset, required);
                vc_issuer_registry::set_allowed_attribute_gate(
                    st,
                    asset,
                    spend_kind,
                    operation_class,
                    allowed_gate,
                );
                Ok(())
            });
        }
        TransactionOp::PrivateNoteSetControls {
            nonce,
            enabled,
            shield_paused,
            transfer_paused,
            unshield_paused,
        } => {
            return apply_private_note_ctrl(state, tx_hash, sender, nonce, policy, false, |st| {
                let mut controls = private_note_controls(st).unwrap_or_default();
                if controls.authority.0 == [0u8; 32] {
                    controls.authority = sender;
                }
                controls.enabled = enabled;
                controls.shield_paused = shield_paused;
                controls.transfer_paused = transfer_paused;
                controls.unshield_paused = unshield_paused;
                ensure_private_note_controls_openable(
                    st,
                    &controls,
                    Some((&tx.attestation.domain, st.block_slot())),
                )?;
                set_private_note_controls(st, &controls);
                Ok(())
            });
        }
        TransactionOp::PrivateNoteAdmitAsset {
            nonce,
            asset,
            admitted,
        } => {
            return apply_private_note_ctrl(state, tx_hash, sender, nonce, policy, false, |st| {
                let asset = ace_runtime::types::private_note::PrivateAssetId(asset);
                admit_private_asset(st, asset, admitted)?;
                Ok(())
            });
        }
        TransactionOp::PrivateNoteSetAuthority { nonce, authority } => {
            return apply_vc_trusted_issuer(state, tx_hash, sender, nonce, policy, |st| {
                let mut controls = private_note_controls(st).unwrap_or_default();
                controls.authority = AccountId::from_bytes(authority);
                set_private_note_controls(st, &controls);
                Ok(())
            });
        }
        TransactionOp::PrivateNoteSetV9Activation { nonce, activation_slot } => {
            return apply_private_note_ctrl(state, tx_hash, sender, nonce, policy, false, |st| {
                crate::private_note::set_v9_activation_slot(st, activation_slot)
            });
        }
        TransactionOp::PrivateNoteScheduleVkRotation {
            nonce,
            circuit_id,
            activation_slot,
        } => {
            return apply_private_note_ctrl(state, tx_hash, sender, nonce, policy, false, |st| {
                crate::private_note::schedule_vk_rotation(st, circuit_id, activation_slot)?;
                Ok(())
            });
        }
        TransactionOp::BootstrapAdmit { nonce, .. }
        | TransactionOp::GovernancePropose { nonce, .. }
        | TransactionOp::GovernanceExecute { nonce, .. }
        | TransactionOp::GovernanceCancel { nonce, .. } => {
            // Post-commit effects applied by node.rs / RuntimeGovernance.
            return apply_approve_validator_nonce(state, tx_hash, sender, nonce, policy);
        }
        TransactionOp::GovernanceVote { nonce, .. }
        | TransactionOp::RegisterKemKey { nonce, .. } => {
            // RegisterKemKey: the validator's signature, the period and the key are
            // checked post-execution by node.rs / RuntimeGovernance::register_kem_key.
            return apply_sender_nonce_only(state, tx_hash, sender, nonce);
        }
        TransactionOp::BootstrapRecycle { nonce, .. } => {
            // Authorization (founder / term-expiry) is enforced post-commit in
            // RuntimeGovernance::bootstrap_recycle; execution only burns nonce.
            return apply_sender_nonce_only(state, tx_hash, sender, nonce);
        }
        TransactionOp::PrivateNote { .. } => {
            return Err(EngineError::InvalidPayload(
                "PrivateNote opcode (0x60) requires the private asset execution hook".into(),
            ));
        }
        TransactionOp::AtomicBatch { .. } => {
            return Err(EngineError::InvalidPayload(
                "atomic batch opcode (0x69) is executed by the n-VM dispatcher".into(),
            ));
        }
        TransactionOp::ReceivePolicySetMode { nonce, mode } => {
            let now = u64::from(tx.attestation.domain.slot);
            apply_receive_policy(state, sender, nonce, |st| {
                receive_policy::set_mode(
                    st,
                    &sender,
                    mode,
                    now,
                    &receive_policy::StakeParams::DEFAULT,
                )
            })?
        }
        TransactionOp::ReceivePolicyClaimStake { nonce } => {
            let now = u64::from(tx.attestation.domain.slot);
            apply_receive_policy(state, sender, nonce, |st| {
                receive_policy::claim_stake(st, &sender, now)
            })?
        }
        TransactionOp::ReceivePolicySetAllowed {
            nonce,
            allowed_sender,
            allowed,
        } => apply_receive_policy(state, sender, nonce, |st| {
            receive_policy::set_allowed(st, &sender, &AccountId::from_bytes(allowed_sender), allowed)
        })?,
        TransactionOp::Transfer { nonce, to, amount } => {
            if tx.is_zk_auth() {
                let mut changes = consume_zk_replay(state, tx, sender)?;
                changes.extend(transfer::transfer_with_nonce_policy(
                    state, &sender, &to, amount, None, false,
                )?);
                changes
            } else {
                transfer::transfer(state, &sender, &to, amount, Some(nonce))?
            }
        }
        TransactionOp::CreateAccount {
            nonce,
            id_com,
            initial_credit,
            auth_pubkey,
        } => apply_create_account(
            state,
            tx,
            sender,
            nonce,
            id_com,
            initial_credit,
            auth_pubkey,
        )?,
        TransactionOp::SetAuthPubkey { nonce, auth_pubkey } => {
            apply_set_auth_pubkey(state, tx, sender, nonce, auth_pubkey)?
        }
        TransactionOp::AddAuthKey { nonce, auth_pubkey } => {
            apply_add_auth_key(state, tx, sender, nonce, auth_pubkey)?
        }
        TransactionOp::RegisterAddresses { nonce, bindings } => {
            let account = state
                .get_mut(&sender)
                .ok_or(EngineError::AccountNotFound(sender.0))?;
            let nonce_change = consume_account_nonce(account, &sender, nonce)?;
            // Clone account for binding verification (needs immutable state for conflict checks).
            let mut updated = account.clone();
            let mut changes = vec![nonce_change];
            for binding in &bindings {
                let change = verify_and_apply_binding(state, &mut updated, &sender.0, binding)?;
                changes.push(change);
            }
            state.insert(updated);
            changes
        }
    };

    Ok(ExecutionReceipt {
        tx_hash,
        success: true,
        sender,
        state_changes,
        error: None,
    })
}

/// Execute a private-note transaction with an explicitly supplied proof verifier.
///
/// This is intentionally separate from [`execute_transaction`]: private assets
/// must never execute unless the node has wired a real amount-conservation
/// verifier into this call path.
/// Reserved sender for a spend that carries no identity.
///
/// Anonymity has to be structural rather than optional: if a spend were merely
/// *allowed* to omit its sender, a wallet that filled the field in anyway
/// would silently deanonymize its user. Spends must therefore carry exactly
/// this value, so there is no way to leak an identity through the field.
pub const ANONYMOUS_SPENDER: [u8; 32] = [0u8; 32];

/// True for a confidential spend, which authorizes itself.
///
/// Transfer and Unshield need no account credential: the circuit already proves
/// knowledge of the spending key behind the note, so the proof *is* the
/// authorization. Requiring a transparent sender would publish exactly what the
/// pool exists to hide. Shield is excluded because it debits a transparent
/// account, whose owner must still authorize the debit.
pub fn is_self_authorizing_private_note(payload: &[u8]) -> bool {
    matches!(
        TransactionOp::decode(payload),
        Ok(TransactionOp::PrivateNote {
            op: PrivateNoteOp::Transfer(_)
                | PrivateNoteOp::Unshield(_)
                | PrivateNoteOp::Settlement(_)
                | PrivateNoteOp::Issue(_)
        })
    )
}

/// True for any confidential-pool payload, including Shield.
pub fn is_private_note_payload(payload: &[u8]) -> bool {
    payload.first() == Some(&OP_PRIVATE_NOTE)
}

/// In-band fee for a private-note payload, or `None` for anything else.
///
/// Callers use this to decide whether a transaction pays the flat transparent
/// fee or settles its fee inside the proven value equation instead. A spend
/// declaring anything other than the one canonical fee is not exempted: it is
/// going to be refused, and it should not get a free ride to that refusal.
pub fn private_note_in_band_fee(payload: &[u8]) -> Option<u64> {
    match TransactionOp::decode(payload) {
        Ok(TransactionOp::PrivateNote { op }) => op
            .in_band_fee()
            .filter(|fee| *fee == ace_runtime::types::private_note::PRIVATE_NOTE_FEE),
        _ => None,
    }
}

/// In-band fee that should credit the epoch fee pot (native ACE only).
///
/// Non-native private-note fees are burned from that asset's escrow and must
/// not mint ACE into validator rewards.
pub fn private_note_in_band_fee_for_rewards(payload: &[u8]) -> Option<u64> {
    match TransactionOp::decode(payload) {
        Ok(TransactionOp::PrivateNote { op }) => {
            let fee = op
                .in_band_fee()
                .filter(|fee| *fee == ace_runtime::types::private_note::PRIVATE_NOTE_FEE)?;
            let asset = op.spend_asset_id()?;
            if asset.is_native_ace() {
                Some(fee)
            } else {
                None
            }
        }
        _ => None,
    }
}

pub fn execute_private_note_transaction_with_verifier(
    state: &mut StateTree,
    tx: &Transaction,
    verifier: &dyn PrivateNoteProofVerifier,
    block_slot: u64,
) -> Result<ExecutionReceipt, EngineError> {
    if tx.is_zk_auth() || tx.is_raw_chain() {
        return Err(EngineError::InvalidPayload(
            "PrivateNote transactions carry their own authorization".into(),
        ));
    }

    let tx_hash = tx.tx_hash();
    let op = TransactionOp::decode(&tx.payload)?;
    let TransactionOp::PrivateNote { op } = op else {
        return Err(EngineError::InvalidPayload(
            "expected PrivateNote transaction".into(),
        ));
    };

    let sender = if matches!(op, PrivateNoteOp::Shield(_)) {
        // A shield debits a transparent account, so its owner must authorize.
        let sender = AccountId::from_bytes(tx.attestation.idcom);
        let sender_account = state
            .get(&sender)
            .ok_or(EngineError::AccountNotFound(sender.0))?;
        let sig_alg = tx.attestation.credential.algorithm;
        let verify_pubkey = sender_account
            .auth_key_for_algorithm(sig_alg)
            .cloned()
            .unwrap_or_else(|| sender_account.auth_pubkey.clone());
        if !ace_runtime::crypto::attestation::verify_credential(
            &tx.attestation,
            &tx.payload,
            &verify_pubkey,
        ) {
            return Err(EngineError::InvalidCredential(tx.attestation.idcom));
        }
        sender
    } else {
        // A spend proves knowledge of the spending key inside the circuit, so
        // there is nothing left for an account credential to establish - and
        // requiring one would publish exactly what the pool exists to hide.
        if tx.attestation.idcom != ANONYMOUS_SPENDER {
            return Err(EngineError::InvalidPayload(
                "a confidential spend must not name a sender".into(),
            ));
        }
        AccountId::from_bytes(ANONYMOUS_SPENDER)
    };

    let state_changes = execute_private_note_op(state, sender, tx_hash, op, verifier, block_slot)?;

    Ok(ExecutionReceipt {
        tx_hash,
        success: true,
        sender,
        state_changes,
        error: None,
    })
}

struct PrivateNoteCandidate {
    sender: AccountId,
    tx_hash: [u8; 32],
    op: PrivateNoteOp,
}

/// Execute a block with zk-ace style private-note proof batching.
///
/// Private note spend proofs are verified once against the block's initial
/// note root, then applied without re-running the verifier. Proof generation is
/// expected to happen asynchronously in wallets or enterprise prover services.
pub fn execute_private_note_block_with_verifier(
    state: &mut StateTree,
    txs: &[Transaction],
    policy: &ExecutionPolicy,
    verifier: &dyn PrivateNoteProofVerifier,
    block_slot: u64,
) -> Vec<ExecutionReceipt> {
    if txs.is_empty() {
        return Vec::new();
    }

    let private_candidates: Vec<Option<Result<PrivateNoteCandidate, EngineError>>> = txs
        .iter()
        .map(|tx| {
            let op = match TransactionOp::decode(&tx.payload) {
                Ok(TransactionOp::PrivateNote { op }) => op,
                Ok(_) => return None,
                Err(e) => return Some(Err(e)),
            };
            Some(verify_private_note_candidate(state, tx, op))
        })
        .collect();

    // Each spend is verified against the root it says it was proved against,
    // resolved and authorised here. One root for the whole block would refuse
    // every spend behind the first note appended in it.
    let mut proof_requests = Vec::new();
    let mut unanchored: std::collections::HashMap<[u8; 32], String> =
        std::collections::HashMap::new();
    for candidate in private_candidates
        .iter()
        .flatten()
        .filter_map(|r| r.as_ref().ok())
    {
        let inputs = match &candidate.op {
            PrivateNoteOp::Transfer(op)
            | PrivateNoteOp::Settlement(op)
            | PrivateNoteOp::Issue(op) => &op.inputs,
            PrivateNoteOp::Unshield(op) => &op.inputs,
            PrivateNoteOp::Shield(_) => continue,
        };
        let anchor = match crate::private_note::checked_spend_anchor_for_block(state, inputs) {
            Ok(anchor) => anchor,
            Err(e) => {
                unanchored.insert(candidate.tx_hash, e.to_string());
                continue;
            }
        };
        // Statements are derived here, never supplied by the transaction.
        match &candidate.op {
            PrivateNoteOp::Transfer(op) => proof_requests.push(PrivateNoteProofRequest {
                tx_hash: candidate.tx_hash,
                public: op.public_inputs(anchor),
                proof: &op.proof,
            }),
            PrivateNoteOp::Settlement(op) => proof_requests.push(PrivateNoteProofRequest {
                tx_hash: candidate.tx_hash,
                public: op.public_inputs_as(anchor, ace_runtime::types::private_note::SpendKind::Settlement),
                proof: &op.proof,
            }),
            PrivateNoteOp::Issue(op) => proof_requests.push(PrivateNoteProofRequest {
                tx_hash: candidate.tx_hash,
                public: op.public_inputs_as(anchor, ace_runtime::types::private_note::SpendKind::Issue),
                proof: &op.proof,
            }),
            PrivateNoteOp::Unshield(op) => proof_requests.push(PrivateNoteProofRequest {
                tx_hash: candidate.tx_hash,
                public: op.public_inputs(anchor),
                proof: &op.proof,
            }),
            PrivateNoteOp::Shield(_) => unreachable!("shields were skipped above"),
        }
    }

    // Batch verification is all-or-nothing, and the mempool admits an anonymous
    // spend on shape and size alone — the full verify happens here, against the
    // live note root. So one transaction carrying random bytes of the right
    // length, which costs nothing and names no sender, would fail every honest
    // confidential spend that shared its block. Repeat once per block and the
    // pool is unusable for free.
    //
    // On failure the batch is re-verified one spend at a time, so only the
    // spends that genuinely do not verify are refused. That second pass is paid
    // only when a bad proof is present, and the batch verifier is itself a
    // parallel fan-out of the same single verify, so it costs at most one extra
    // pass over a block that was going to be rejected anyway.
    let mut failed_proofs: std::collections::HashMap<[u8; 32], String> =
        std::collections::HashMap::new();
    let mut batch_wide_failure: Option<EngineError> = None;
    if !proof_requests.is_empty() {
        if let Err(batch_error) = verifier.verify_private_note_batch(&proof_requests) {
            for request in &proof_requests {
                if let Err(e) = verifier.verify_private_note(&request.public, request.proof) {
                    failed_proofs.insert(request.tx_hash, e);
                }
            }
            if failed_proofs.is_empty() {
                // The batch refused but no single spend does. Nothing here can
                // tell which one is at fault, so every spend in it is refused:
                // isolating must never turn a rejection into an acceptance.
                batch_wide_failure = Some(EngineError::InvalidPayload(format!(
                    "PrivateNote batch proof: {batch_error}"
                )));
            }
        }
    }

    let mut receipts = Vec::with_capacity(txs.len());
    for (idx, tx) in txs.iter().enumerate() {
        let receipt = match &private_candidates[idx] {
            Some(Err(e)) => private_note_failure_receipt(tx, e.to_string()),
            Some(Ok(candidate)) => {
                if !matches!(candidate.op, PrivateNoteOp::Shield(_)) {
                    if let Some(e) = unanchored.get(&candidate.tx_hash) {
                        receipts.push(private_note_failure_receipt(tx, e.clone()));
                        continue;
                    }
                    if let Some(e) = &batch_wide_failure {
                        receipts.push(private_note_failure_receipt(tx, e.to_string()));
                        continue;
                    }
                    if let Some(e) = failed_proofs.get(&candidate.tx_hash) {
                        receipts.push(private_note_failure_receipt(
                            tx,
                            format!("PrivateNote proof: {e}"),
                        ));
                        continue;
                    }
                }
                let anchor = match &candidate.op {
                    PrivateNoteOp::Transfer(op)
                    | PrivateNoteOp::Settlement(op)
                    | PrivateNoteOp::Issue(op) => op.inputs.first().map(|i| i.merkle_root),
                    PrivateNoteOp::Unshield(op) => op.inputs.first().map(|i| i.merkle_root),
                    PrivateNoteOp::Shield(_) => None,
                }
                .unwrap_or_default();
                match execute_private_note_op_preverified(
                    state,
                    candidate.sender,
                    candidate.tx_hash,
                    candidate.op.clone(),
                    anchor,
                    block_slot,
                ) {
                    Ok(state_changes) => ExecutionReceipt {
                        tx_hash: candidate.tx_hash,
                        success: true,
                        sender: candidate.sender,
                        state_changes,
                        error: None,
                    },
                    Err(e) => private_note_failure_receipt(tx, e.to_string()),
                }
            }
            None => match execute_transaction(state, tx, policy) {
                Ok(r) => r,
                Err(e) => ExecutionReceipt {
                    tx_hash: tx.tx_hash(),
                    success: false,
                    sender: AccountId::from_bytes(tx.attestation.idcom),
                    state_changes: vec![],
                    error: Some(e.to_string()),
                },
            },
        };
        receipts.push(receipt);
    }
    receipts
}

fn verify_private_note_candidate(
    state: &StateTree,
    tx: &Transaction,
    op: PrivateNoteOp,
) -> Result<PrivateNoteCandidate, EngineError> {
    if tx.is_zk_auth() || tx.is_raw_chain() {
        return Err(EngineError::InvalidPayload(
            "PrivateNote transactions carry their own authorization".into(),
        ));
    }

    op.validate_shape()
        .map_err(|e| EngineError::InvalidPayload(format!("PrivateNote shape: {e}")))?;

    let sender = match &op {
        PrivateNoteOp::Shield(shield) => {
            let sender = AccountId::from_bytes(tx.attestation.idcom);
            if sender.0 != shield.from_idcom {
                return Err(EngineError::InvalidPayload(
                    "shield attestation idcom must match from_idcom".into(),
                ));
            }
            let sender_account = state
                .get(&sender)
                .ok_or(EngineError::AccountNotFound(sender.0))?;
            let sig_alg = tx.attestation.credential.algorithm;
            let verify_pubkey = sender_account
                .auth_key_for_algorithm(sig_alg)
                .cloned()
                .unwrap_or_else(|| sender_account.auth_pubkey.clone());
            if !ace_runtime::crypto::attestation::verify_credential(
                &tx.attestation,
                &tx.payload,
                &verify_pubkey,
            ) {
                return Err(EngineError::InvalidCredential(tx.attestation.idcom));
            }
            sender
        }
        PrivateNoteOp::Transfer(_)
        | PrivateNoteOp::Unshield(_)
        | PrivateNoteOp::Settlement(_)
        | PrivateNoteOp::Issue(_) => {
            if tx.attestation.idcom != ANONYMOUS_SPENDER {
                return Err(EngineError::InvalidPayload(
                    "a confidential spend must not name a sender".into(),
                ));
            }
            AccountId::from_bytes(ANONYMOUS_SPENDER)
        }
    };

    Ok(PrivateNoteCandidate {
        sender,
        tx_hash: tx.tx_hash(),
        op,
    })
}

fn private_note_failure_receipt(tx: &Transaction, error: String) -> ExecutionReceipt {
    ExecutionReceipt {
        tx_hash: tx.tx_hash(),
        success: false,
        sender: AccountId::from_bytes(tx.attestation.idcom),
        state_changes: vec![],
        error: Some(error),
    }
}

fn consume_account_nonce(
    account: &mut Account,
    sender: &AccountId,
    nonce: u64,
) -> Result<StateChange, EngineError> {
    if account.nonce != nonce {
        return Err(EngineError::InvalidNonce {
            expected: account.nonce,
            got: nonce,
        });
    }
    account.nonce = account
        .nonce
        .checked_add(1)
        .ok_or(EngineError::NonceOverflow(sender.0))?;
    Ok(StateChange::NonceIncrement {
        account: *sender,
        new_nonce: account.nonce,
    })
}

fn consume_zk_replay(
    state: &mut StateTree,
    tx: &Transaction,
    sender: AccountId,
) -> Result<Vec<StateChange>, EngineError> {
    let zk_auth = tx
        .zk_auth
        .as_ref()
        .ok_or(EngineError::InvalidCredential(tx.attestation.idcom))?;
    if !state.zk_replay_consume(zk_auth.rp_com, sender.0) {
        return Err(EngineError::InvalidPayload(
            "ZK-ACE replay commitment already consumed".into(),
        ));
    }
    Ok(vec![StateChange::ZkReplayConsumed {
        rp_com: zk_auth.rp_com,
        account: sender,
    }])
}

/// Execute a block of transactions, collecting receipts.
///
/// Transactions that fail produce a failure receipt but do not
/// halt execution of subsequent transactions.
///
/// Phase 1 (parallel): verify all signatures using rayon.
/// Phase 2 (sequential): apply state changes for verified transactions.
pub fn execute_block(
    state: &mut StateTree,
    txs: &[Transaction],
    policy: &ExecutionPolicy,
) -> Vec<ExecutionReceipt> {
    use rayon::prelude::*;

    if txs.is_empty() {
        return Vec::new();
    }

    // ── Phase 1: parallel signature pre-verification ──────────────
    // Resolve the verification pubkey for each tx.  For most txs
    // (Transfer) this reads the sender's on-chain key which is cheap.
    // CreateAccount verifies the sponsor's on-chain key. We snapshot pubkeys from
    // the *current* state — this is safe because Phase 2 may only
    // invalidate a few edge-case reorderings (SetAuthPubkey during the
    // same block), which will fail at nonce check anyway.
    let pre_results: Vec<Option<TaggedPubkey>> = txs
        .iter()
        .map(|tx| {
            let sender = AccountId::from_bytes(tx.attestation.idcom);
            let op = match TransactionOp::decode(&tx.payload) {
                Ok(op) => op,
                Err(_) => return None,
            };
            match &op {
                TransactionOp::CreateAccount { .. } => state.get(&sender).and_then(|acct| {
                    credential_verify_pubkey(acct, sender, &op, tx.attestation.credential.algorithm)
                        .ok()
                }),
                TransactionOp::SetAuthPubkey { .. } | TransactionOp::AddAuthKey { .. } => {
                    if tx.is_zk_auth() {
                        return None;
                    }
                    state.get(&sender).and_then(|acct| {
                        credential_verify_pubkey(
                            acct,
                            sender,
                            &op,
                            tx.attestation.credential.algorithm,
                        )
                        .ok()
                    })
                }
                _ => state.get(&sender).map(|acct| {
                    let sig_alg = tx.attestation.credential.algorithm;
                    acct.auth_key_for_algorithm(sig_alg)
                        .cloned()
                        .unwrap_or_else(|| acct.auth_pubkey.clone())
                }),
            }
        })
        .collect();

    // Parallel signature / ZK pre-verification — the expensive part.
    let sig_ok: Vec<bool> = txs
        .par_iter()
        .zip(pre_results.par_iter())
        .map(|(tx, maybe_pk)| {
            if tx.is_zk_auth() {
                return match (tx.zk_auth.as_ref(), TransactionOp::decode(&tx.payload)) {
                    (Some(zk), Ok(TransactionOp::CreateAccount { id_com, .. })) => {
                        let zk_ok =
                            ace_runtime::crypto::verify_zk_auth_for_idcom(tx, zk, id_com.0).is_ok();
                        let cred_ok = maybe_pk.as_ref().is_some_and(|pk| {
                            !pk.is_zero()
                                && ace_runtime::crypto::attestation::verify_credential(
                                    &tx.attestation,
                                    &tx.payload,
                                    pk,
                                )
                        });
                        zk_ok && cred_ok
                    }
                    (Some(zk), _) => ace_runtime::crypto::verify_zk_auth(tx, zk).is_ok(),
                    _ => false,
                };
            }
            let Some(pk) = maybe_pk else { return false };
            if pk.is_zero() {
                return false;
            }
            ace_runtime::crypto::attestation::verify_credential(&tx.attestation, &tx.payload, pk)
        })
        .collect();

    // ── Phase 2: sequential state application ─────────────────────
    let mut receipts = Vec::with_capacity(txs.len());
    for (i, tx) in txs.iter().enumerate() {
        let receipt = if sig_ok[i] {
            match execute_transaction_presigned(state, tx, policy) {
                Ok(r) => r,
                Err(e) => ExecutionReceipt {
                    tx_hash: tx.tx_hash(),
                    success: false,
                    sender: AccountId::from_bytes(tx.attestation.idcom),
                    state_changes: vec![],
                    error: Some(e.to_string()),
                },
            }
        } else {
            ExecutionReceipt {
                tx_hash: tx.tx_hash(),
                success: false,
                sender: AccountId::from_bytes(tx.attestation.idcom),
                state_changes: vec![],
                error: Some("Invalid attestation signature".to_string()),
            }
        };
        receipts.push(receipt);
    }
    receipts
}

/// Execute a transaction whose signature / ZK proof has already been verified
/// by a trusted caller (e.g. node Phase 2 parallel pre-verify, or
/// [`execute_block`]'s parallel path).
///
/// Skips `verify_credential` and ZK proof verification. Still enforces
/// opcode allowlists, nonce, balance, and permissions during apply.
pub fn execute_transaction_presigned(
    state: &mut StateTree,
    tx: &Transaction,
    policy: &ExecutionPolicy,
) -> Result<ExecutionReceipt, EngineError> {
    let sender = AccountId::from_bytes(tx.attestation.idcom);
    let tx_hash = tx.tx_hash();
    let op = TransactionOp::decode(&tx.payload)?;

    if tx.is_zk_auth() && !zk_identity_authorizes(&op) {
        return Err(EngineError::InvalidPayload(
            "ZK-ACE authorization is only permitted for Transfer, CreateAccount, SetAuthPubkey, AddAuthKey, and AtomicBatch".into(),
        ));
    }

    let state_changes = match op {
        TransactionOp::HfiPayClaim { .. }
        | TransactionOp::HfiPayCreate { .. }
        | TransactionOp::HfiPayFund { .. }
        | TransactionOp::HfiPayExpire { .. }
        | TransactionOp::HfiPayRefund { .. }
        | TransactionOp::HfiPayRegisterRecipient { .. } => {
            return Err(EngineError::InvalidPayload(
                "HFI Pay opcode (0x06..=0x0B) is executed by the n-VM HFI hook".into(),
            ));
        }
        TransactionOp::ApproveValidator { nonce, .. } => {
            return apply_approve_validator_nonce(state, tx_hash, sender, nonce, policy);
        }
        TransactionOp::ExitValidator {
            nonce,
            target_id_com,
        } => {
            return apply_exit_validator_nonce(
                state,
                tx_hash,
                sender,
                nonce,
                target_id_com,
                policy,
            );
        }
        TransactionOp::VcRegisterTrustedIssuer {
            nonce,
            issuer_pubkey,
            valid_from_slot,
            valid_until_slot,
        } => {
            return apply_vc_trusted_issuer(state, tx_hash, sender, nonce, policy, |st| {
                vc_issuer_registry::register_trusted_issuer(
                    st,
                    issuer_pubkey,
                    valid_from_slot,
                    valid_until_slot,
                )
            });
        }
        TransactionOp::VcRevokeTrustedIssuer {
            nonce,
            issuer_pubkey,
        } => {
            return apply_vc_trusted_issuer(state, tx_hash, sender, nonce, policy, |st| {
                vc_issuer_registry::revoke_trusted_issuer(st, issuer_pubkey)
            });
        }
        TransactionOp::VcSetTrustedIssuerSetRoot { nonce, root } => {
            return apply_vc_trusted_issuer(state, tx_hash, sender, nonce, policy, |st| {
                vc_issuer_registry::set_trusted_issuer_set_root(st, root);
                Ok(())
            });
        }
        TransactionOp::VcRegisterAttestation {
            nonce,
            policy_pseudonym,
            attribute_gate,
            policy_epoch,
            operation_class,
            valid_until_slot,
            issuer_pubkey,
            signature,
        } => {
            let leaf = vc_issuer_registry::compute_vc_attestation_leaf(
                policy_pseudonym,
                attribute_gate,
                policy_epoch,
                operation_class,
            );
            let msg = vc_issuer_registry::vc_attestation_registration_message(
                &tx.attestation.domain,
                &leaf,
                &issuer_pubkey,
                valid_until_slot,
            );
            let pk = TaggedPubkey::ed25519(issuer_pubkey);
            let sig = TaggedSignature::ed25519(signature);
            if !verify_signature(&pk, &msg, &sig) {
                return Err(EngineError::InvalidPayload(
                    "VC attestation issuer signature is invalid".into(),
                ));
            }
            return apply_vc_attestation_register(state, tx_hash, sender, nonce, |st| {
                vc_issuer_registry::register_vc_attestation(
                    st,
                    leaf,
                    issuer_pubkey,
                    valid_until_slot,
                )
            });
        }
        TransactionOp::VcRevokeAttestation { nonce, leaf } => {
            return apply_vc_trusted_issuer(state, tx_hash, sender, nonce, policy, |st| {
                vc_issuer_registry::revoke_vc_attestation(st, leaf)
            });
        }
        TransactionOp::VcApplyTrustedIssuer {
            nonce,
            issuer_pubkey,
            profile,
            possession_signature,
        } => {
            vc_issuer_registry::check_issuer_application_possession(
                &tx.attestation.domain,
                &sender.0,
                &issuer_pubkey,
                &profile,
                nonce,
                possession_signature.as_ref(),
            )?;
            return apply_vc_attestation_register(state, tx_hash, sender, nonce, |st| {
                vc_issuer_registry::apply_issuer_application(st, sender.0, issuer_pubkey, &profile)
            });
        }
        TransactionOp::VcApproveIssuerApplication {
            nonce,
            issuer_pubkey,
            valid_from_slot,
            valid_until_slot,
        } => {
            return apply_vc_trusted_issuer(state, tx_hash, sender, nonce, policy, |st| {
                vc_issuer_registry::approve_issuer_application(
                    st,
                    issuer_pubkey,
                    valid_from_slot,
                    valid_until_slot,
                )
            });
        }
        TransactionOp::VcRejectIssuerApplication {
            nonce,
            issuer_pubkey,
        } => {
            return apply_vc_trusted_issuer(state, tx_hash, sender, nonce, policy, |st| {
                vc_issuer_registry::reject_issuer_application(st, issuer_pubkey)
            });
        }
        TransactionOp::VcSetAssetVcGate {
            nonce,
            asset,
            required,
            spend_kind,
            operation_class,
            allowed_gate,
        } => {
            return apply_vc_trusted_issuer(state, tx_hash, sender, nonce, policy, |st| {
                // `required = true` is safe once spends must present a registered
                // Poseidon attestation leaf (see `enforce_vc_attribute_gate`).
                if required && allowed_gate == [0u8; 32] {
                    return Err(EngineError::InvalidPayload(
                        "asset VC-gate requirement needs a non-zero allowed attribute-gate template".into(),
                    ));
                }
                vc_issuer_registry::set_asset_requires_vc_gate(st, asset, required);
                vc_issuer_registry::set_allowed_attribute_gate(
                    st,
                    asset,
                    spend_kind,
                    operation_class,
                    allowed_gate,
                );
                Ok(())
            });
        }
        TransactionOp::PrivateNoteSetControls {
            nonce,
            enabled,
            shield_paused,
            transfer_paused,
            unshield_paused,
        } => {
            return apply_private_note_ctrl(state, tx_hash, sender, nonce, policy, false, |st| {
                let mut controls = private_note_controls(st).unwrap_or_default();
                if controls.authority.0 == [0u8; 32] {
                    controls.authority = sender;
                }
                controls.enabled = enabled;
                controls.shield_paused = shield_paused;
                controls.transfer_paused = transfer_paused;
                controls.unshield_paused = unshield_paused;
                ensure_private_note_controls_openable(
                    st,
                    &controls,
                    Some((&tx.attestation.domain, st.block_slot())),
                )?;
                set_private_note_controls(st, &controls);
                Ok(())
            });
        }
        TransactionOp::PrivateNoteAdmitAsset {
            nonce,
            asset,
            admitted,
        } => {
            return apply_private_note_ctrl(state, tx_hash, sender, nonce, policy, false, |st| {
                let asset = ace_runtime::types::private_note::PrivateAssetId(asset);
                admit_private_asset(st, asset, admitted)?;
                Ok(())
            });
        }
        TransactionOp::PrivateNoteSetAuthority { nonce, authority } => {
            return apply_vc_trusted_issuer(state, tx_hash, sender, nonce, policy, |st| {
                let mut controls = private_note_controls(st).unwrap_or_default();
                controls.authority = AccountId::from_bytes(authority);
                set_private_note_controls(st, &controls);
                Ok(())
            });
        }
        TransactionOp::PrivateNoteSetV9Activation { nonce, activation_slot } => {
            return apply_private_note_ctrl(state, tx_hash, sender, nonce, policy, false, |st| {
                crate::private_note::set_v9_activation_slot(st, activation_slot)
            });
        }
        TransactionOp::PrivateNoteScheduleVkRotation {
            nonce,
            circuit_id,
            activation_slot,
        } => {
            return apply_private_note_ctrl(state, tx_hash, sender, nonce, policy, false, |st| {
                crate::private_note::schedule_vk_rotation(st, circuit_id, activation_slot)?;
                Ok(())
            });
        }
        TransactionOp::BootstrapAdmit { nonce, .. }
        | TransactionOp::GovernancePropose { nonce, .. }
        | TransactionOp::GovernanceExecute { nonce, .. }
        | TransactionOp::GovernanceCancel { nonce, .. } => {
            // Post-commit effects applied by node.rs / RuntimeGovernance.
            return apply_approve_validator_nonce(state, tx_hash, sender, nonce, policy);
        }
        TransactionOp::GovernanceVote { nonce, .. }
        | TransactionOp::RegisterKemKey { nonce, .. } => {
            // RegisterKemKey: the validator's signature, the period and the key are
            // checked post-execution by node.rs / RuntimeGovernance::register_kem_key.
            return apply_sender_nonce_only(state, tx_hash, sender, nonce);
        }
        TransactionOp::BootstrapRecycle { nonce, .. } => {
            // Authorization (founder / term-expiry) is enforced post-commit in
            // RuntimeGovernance::bootstrap_recycle; execution only burns nonce.
            return apply_sender_nonce_only(state, tx_hash, sender, nonce);
        }
        TransactionOp::PrivateNote { .. } => {
            return Err(EngineError::InvalidPayload(
                "PrivateNote opcode (0x60) requires the private asset execution hook".into(),
            ));
        }
        TransactionOp::AtomicBatch { .. } => {
            return Err(EngineError::InvalidPayload(
                "atomic batch opcode (0x69) is executed by the n-VM dispatcher".into(),
            ));
        }
        TransactionOp::ReceivePolicySetMode { nonce, mode } => {
            let now = u64::from(tx.attestation.domain.slot);
            apply_receive_policy(state, sender, nonce, |st| {
                receive_policy::set_mode(
                    st,
                    &sender,
                    mode,
                    now,
                    &receive_policy::StakeParams::DEFAULT,
                )
            })?
        }
        TransactionOp::ReceivePolicyClaimStake { nonce } => {
            let now = u64::from(tx.attestation.domain.slot);
            apply_receive_policy(state, sender, nonce, |st| {
                receive_policy::claim_stake(st, &sender, now)
            })?
        }
        TransactionOp::ReceivePolicySetAllowed {
            nonce,
            allowed_sender,
            allowed,
        } => apply_receive_policy(state, sender, nonce, |st| {
            receive_policy::set_allowed(st, &sender, &AccountId::from_bytes(allowed_sender), allowed)
        })?,
        TransactionOp::Transfer { nonce, to, amount } => {
            if tx.is_zk_auth() {
                let mut changes = consume_zk_replay(state, tx, sender)?;
                changes.extend(transfer::transfer_with_nonce_policy(
                    state, &sender, &to, amount, None, false,
                )?);
                changes
            } else {
                transfer::transfer(state, &sender, &to, amount, Some(nonce))?
            }
        }
        TransactionOp::CreateAccount {
            nonce,
            id_com,
            initial_credit,
            auth_pubkey,
        } => apply_create_account(
            state,
            tx,
            sender,
            nonce,
            id_com,
            initial_credit,
            auth_pubkey,
        )?,
        TransactionOp::SetAuthPubkey { nonce, auth_pubkey } => {
            apply_set_auth_pubkey(state, tx, sender, nonce, auth_pubkey)?
        }
        TransactionOp::AddAuthKey { nonce, auth_pubkey } => {
            apply_add_auth_key(state, tx, sender, nonce, auth_pubkey)?
        }
        TransactionOp::RegisterAddresses { nonce, bindings } => {
            let account = state
                .get_mut(&sender)
                .ok_or(EngineError::AccountNotFound(sender.0))?;
            let nonce_change = consume_account_nonce(account, &sender, nonce)?;
            let mut updated = account.clone();
            let mut changes = vec![nonce_change];
            for binding in &bindings {
                let change = verify_and_apply_binding(state, &mut updated, &sender.0, binding)?;
                changes.push(change);
            }
            state.insert(updated);
            changes
        }
    };

    Ok(ExecutionReceipt {
        tx_hash,
        success: true,
        sender,
        state_changes,
        error: None,
    })
}

/// Execute an already-authorized, already-sequenced native payload: the
/// decrypted inner transaction of an encrypted-lane envelope. The envelope credential authorized it and its
/// inclusion consumed the sender's nonce, so this neither checks nor changes
/// the account nonce and consumes no replay key; balance, recipient and
/// receive-policy rules are those of a plaintext `Transfer`. Only `Transfer`
/// executes here; an `AtomicBatch` is executed by the n-VM dispatcher.
pub fn execute_sequenced_transaction(
    state: &mut StateTree,
    tx: &Transaction,
) -> Result<ExecutionReceipt, EngineError> {
    let sender = AccountId::from_bytes(tx.attestation.idcom);
    let TransactionOp::Transfer { to, amount, .. } = TransactionOp::decode(&tx.payload)? else {
        return Err(EngineError::InvalidPayload(
            "only Transfer executes as an already-sequenced native payload".into(),
        ));
    };
    let state_changes = transfer::transfer_with_nonce_policy(state, &sender, &to, amount, None, false)?;
    Ok(ExecutionReceipt {
        tx_hash: tx.tx_hash(),
        success: true,
        sender,
        state_changes,
        error: None,
    })
}

#[cfg(test)]
mod anonymous_spender_tests {
    use super::*;
    use crate::private_note::{
        admit_private_asset, set_private_note_controls, PrivateNoteControls,
        RejectingPrivateNoteProofVerifier,
    };
    use ace_model::account::{Account, AccountId};
    use ace_model::state_tree::StateTree;
    use ace_runtime::crypto::attestation::{auth_public_key_from_seed, make_credential};
    use ace_runtime::types::attestation::{Attestation, Domain};
    use ace_runtime::types::private_note::{
        EncryptedNote, NoteCommitment, Nullifier, PrivateAssetId, PrivateInput, PrivateNoteOp,
        PrivateNoteProof, PrivateNoteProofSystem, PrivateOutput, PrivateTransfer, Unshield,
        PRIVATE_NOTE_FEE, PRIVATE_NOTE_VERSION, PRIVATE_NOTE_ZKACE_STARK_CIRCUIT_ID,
    };
    use ace_runtime::types::transaction::Transaction;
    use sha2::{Digest, Sha256};

    fn make_tx(idcom: [u8; 32], seed: [u8; 32], payload: Vec<u8>) -> Transaction {
        let mut obj_hash = [0u8; 32];
        obj_hash.copy_from_slice(&Sha256::digest(&payload));
        let domain = Domain::new(1, 0);
        Transaction::new(
            payload,
            Attestation {
                obj_hash,
                idcom,
                domain,
                context_tag: [0u8; 16],
                credential: make_credential(&seed, &obj_hash, &idcom, &domain, &[0u8; 16]),
            },
        )
    }

    fn enc_note() -> EncryptedNote {
        EncryptedNote {
            recipient_hint: [0u8; 32],
            envelope_version: PRIVATE_NOTE_VERSION,
            envelope: vec![1],
        }
    }

    fn transfer_op() -> PrivateNoteOp {
        PrivateNoteOp::Transfer(PrivateTransfer {
            asset_id: PrivateAssetId::NATIVE_ACE,
            inputs: vec![
                PrivateInput {
                    nullifier: Nullifier([2u8; 32]),
                    merkle_root: [0u8; 32],
                },
                PrivateInput {
                    nullifier: Nullifier([7u8; 32]),
                    merkle_root: [0u8; 32],
                },
            ],
            outputs: vec![
                PrivateOutput {
                    commitment: NoteCommitment([4u8; 32]),
                    encrypted_notes: vec![enc_note()],
                },
                PrivateOutput {
                    commitment: NoteCommitment([8u8; 32]),
                    encrypted_notes: vec![enc_note()],
                },
            ],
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
        })
    }

    fn unshield_op(to: [u8; 32]) -> PrivateNoteOp {
        PrivateNoteOp::Unshield(Unshield {
            asset_id: PrivateAssetId::NATIVE_ACE,
            inputs: vec![
                PrivateInput {
                    nullifier: Nullifier([5u8; 32]),
                    merkle_root: [0u8; 32],
                },
                PrivateInput {
                    nullifier: Nullifier([7u8; 32]),
                    merkle_root: [0u8; 32],
                },
            ],
            outputs: vec![
                PrivateOutput {
                    commitment: NoteCommitment([6u8; 32]),
                    encrypted_notes: vec![enc_note()],
                },
                PrivateOutput {
                    commitment: NoteCommitment([8u8; 32]),
                    encrypted_notes: vec![enc_note()],
                },
            ],
            to_idcom: to,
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
        })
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
        admit_private_asset(state, PrivateAssetId::NATIVE_ACE, true)
            .expect("native ACE is admissible");
    }

    #[test]
    fn transfer_with_named_idcom_is_rejected() {
        let mut state = StateTree::new();
        let seed = [0x41u8; 32];
        state.insert(Account::with_auth(
            AccountId::from_bytes(seed),
            1_000_000,
            auth_public_key_from_seed(&seed),
        ));
        open_pool(&mut state);
        let payload = TransactionOp::PrivateNote { op: transfer_op() }.encode();
        let tx = make_tx(seed, seed, payload);
        let err = execute_private_note_transaction_with_verifier(
            &mut state,
            &tx,
            &RejectingPrivateNoteProofVerifier,
            1,
        )
        .unwrap_err();
        assert!(err.to_string().contains("must not name a sender"), "{err}");
    }

    #[test]
    fn unshield_with_named_idcom_is_rejected() {
        let mut state = StateTree::new();
        let seed = [0x42u8; 32];
        state.insert(Account::with_auth(
            AccountId::from_bytes(seed),
            1_000_000,
            auth_public_key_from_seed(&seed),
        ));
        open_pool(&mut state);
        let payload = TransactionOp::PrivateNote {
            op: unshield_op(seed),
        }
        .encode();
        let tx = make_tx(seed, seed, payload);
        let err = execute_private_note_transaction_with_verifier(
            &mut state,
            &tx,
            &RejectingPrivateNoteProofVerifier,
            1,
        )
        .unwrap_err();
        assert!(err.to_string().contains("must not name a sender"), "{err}");
    }

    #[test]
    fn anonymous_transfer_is_accepted_through_auth_and_reaches_verifier() {
        let mut state = StateTree::new();
        // No funded transparent account for ANONYMOUS_SPENDER — spends must not need one.
        open_pool(&mut state);
        let payload = TransactionOp::PrivateNote { op: transfer_op() }.encode();
        let tx = make_tx(ANONYMOUS_SPENDER, [0x7u8; 32], payload);
        let err = execute_private_note_transaction_with_verifier(
            &mut state,
            &tx,
            &RejectingPrivateNoteProofVerifier,
            1,
        )
        .unwrap_err();
        // Auth passed; the rejecting verifier (or proof shape) is what fails.
        assert!(!err.to_string().contains("must not name a sender"), "{err}");
        assert!(
            !err.to_string().contains("AccountNotFound"),
            "anonymous spend must not require a transparent account: {err}"
        );
        assert!(
            !err.to_string().contains("InvalidCredential"),
            "anonymous spend must not require a credential: {err}"
        );
    }

    #[test]
    fn anonymous_transfer_survives_block_candidate_auth() {
        let mut state = StateTree::new();
        open_pool(&mut state);
        let payload = TransactionOp::PrivateNote { op: transfer_op() }.encode();
        let tx = make_tx(ANONYMOUS_SPENDER, [0x8u8; 32], payload);
        let receipts = execute_private_note_block_with_verifier(
            &mut state,
            &[tx],
            &ExecutionPolicy::default(),
            &RejectingPrivateNoteProofVerifier,
            1,
        );
        assert_eq!(receipts.len(), 1);
        assert!(!receipts[0].success);
        let err = receipts[0].error.as_deref().unwrap_or("");
        assert!(
            !err.contains("must not name a sender") && !err.contains("AccountNotFound"),
            "{err}"
        );
    }

    #[test]
    fn named_transfer_fails_block_candidate_auth() {
        let mut state = StateTree::new();
        let seed = [0x43u8; 32];
        state.insert(Account::with_auth(
            AccountId::from_bytes(seed),
            1_000_000,
            auth_public_key_from_seed(&seed),
        ));
        open_pool(&mut state);
        let payload = TransactionOp::PrivateNote { op: transfer_op() }.encode();
        let tx = make_tx(seed, seed, payload);
        let receipts = execute_private_note_block_with_verifier(
            &mut state,
            &[tx],
            &ExecutionPolicy::default(),
            &RejectingPrivateNoteProofVerifier,
            1,
        );
        assert_eq!(receipts.len(), 1);
        assert!(!receipts[0].success);
        assert!(receipts[0]
            .error
            .as_deref()
            .unwrap_or("")
            .contains("must not name a sender"));
    }
}

#[cfg(test)]
mod vc_apply_issuer_wire_tests {
    use super::*;

    #[test]
    fn apply_issuer_profile_round_trips_and_legacy_form_decodes() {
        let op = TransactionOp::VcApplyTrustedIssuer {
            nonce: 7,
            issuer_pubkey: [0x42; 32],
            profile: br#"{"type":"bank","name":"Test Bank"}"#.to_vec(),
            possession_signature: None,
        };
        let bytes = op.encode();
        match TransactionOp::decode(&bytes).unwrap() {
            TransactionOp::VcApplyTrustedIssuer {
                nonce,
                issuer_pubkey,
                profile,
                ..
            } => {
                assert_eq!(nonce, 7);
                assert_eq!(issuer_pubkey, [0x42; 32]);
                assert_eq!(profile, br#"{"type":"bank","name":"Test Bank"}"#.to_vec());
            }
            other => panic!("unexpected op {other:?}"),
        }

        let legacy = &bytes[..42];
        match TransactionOp::decode(legacy).unwrap() {
            TransactionOp::VcApplyTrustedIssuer { profile, .. } => assert!(profile.is_empty()),
            other => panic!("unexpected op {other:?}"),
        }

        let mut bad_len = bytes.clone();
        bad_len[42] = bad_len[42].wrapping_add(1);
        assert!(TransactionOp::decode(&bad_len).is_err());

        let mut empty_tail = legacy.to_vec();
        empty_tail.extend_from_slice(&[0, 0]);
        assert!(TransactionOp::decode(&empty_tail).is_err());
    }
}
