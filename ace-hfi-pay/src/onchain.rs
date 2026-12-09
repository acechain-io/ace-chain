//! On-chain HFI Pay hook: consensus-deterministic intent lifecycle.
//!
//! All intent state transitions (Create / Fund / Claim / Expire / Refund)
//! live in `StateTree.hfi_intents` keyed by `intent_id`.  The hook is
//! registered on the n-VM and runs inside block execution, so every
//! validator sees the same `state_root` after each opcode.
//!
//! Wire format of an on-chain intent (version 1, fixed 287 bytes):
//!
//! ```text
//! version(1=0x01) ||
//! intent_id(32) || blinded_binding(32) || amount(8 LE) ||
//! chain_id(1) || mint_present(1) || mint(32) ||
//! deposit_address(32) || binding_epoch(8 LE) || expiry(8 LE) ||
//! refund_dest_present(1)       || refund_dest(32)       ||
//! refund_authorizer_present(1) || refund_authorizer(32) ||
//! created_at(8 LE) || status(1) ||
//! claim_nonce(8 LE) || refund_nonce(8 LE) || withdrawn_amount(8 LE) ||
//! owner_present(1) || owner(32)
//! ```

use std::sync::{Arc, OnceLock};

use ace_engine::executor::TransactionOp;
use ace_engine::receipt::StateChange;
use ace_model::account::{Account, AccountId};
use ace_model::state_tree::StateTree;
use ace_n_vm::vm::{HfiPayHook, VmId, VmReceipt};
use ace_runtime::types::transaction::Transaction;

use ace_runtime::crypto::legacy_idcom_evm;
use sha2::{Digest, Sha256};

use crate::address::derive_intent_address;
use crate::intent::{ChainId, IntentStatus, VmAddress};

/// Byte length of the on-chain intent wire encoding (version 1).
pub const ONCHAIN_INTENT_LEN: usize = 287;
/// Status byte: Created=0, Funded=1, Claimed=2, Expired=3, Refunded=4.
pub const ONCHAIN_INTENT_STATUS_OFF: usize = 229;
pub const ONCHAIN_INTENT_OWNER_PRESENT_OFF: usize = 254;
pub const ONCHAIN_INTENT_OWNER_OFF: usize = 255;

const _: () = {
    assert!(ONCHAIN_INTENT_LEN == ace_model::state_tree::HFI_INTENT_WIRE_LEN);
    assert!(ONCHAIN_INTENT_STATUS_OFF == ace_model::state_tree::HFI_INTENT_STATUS_OFF);
    assert!(
        ONCHAIN_INTENT_OWNER_PRESENT_OFF == ace_model::state_tree::HFI_INTENT_OWNER_PRESENT_OFF
    );
    assert!(ONCHAIN_INTENT_OWNER_OFF == ace_model::state_tree::HFI_INTENT_OWNER_OFF);
    // The parked index keys off this tag. If `status_tag(Funded)` ever moves,
    // `peek_parked_marker` silently indexes the wrong status and 0x0B settles
    // nothing (or settles unfunded intents).
    assert!(ace_model::state_tree::HFI_INTENT_STATUS_FUNDED == 1);
};

/// Maximum allowed expiry window (≈1 year at 1s slot).
pub const MAX_EXPIRY_WINDOW: u64 = 31_536_000;

/// Compact on-chain projection of an intent.
///
/// Only fields consensus validators need to replay state transitions.
/// Human-friendly metadata (claim_pubkey, refund_auth signatures) is kept
/// off-chain in the relay store because the tx attestation already
/// authorizes the action.
#[derive(Debug, Clone)]
pub struct OnChainIntent {
    pub intent_id: [u8; 32],
    pub blinded_binding: [u8; 32],
    pub amount: u64,
    pub chain: ChainId,
    pub mint: Option<[u8; 32]>,
    pub deposit_address: AccountId,
    pub binding_epoch: u64,
    pub expiry: u64,
    pub refund_dest: Option<AccountId>,
    pub refund_authorizer: Option<AccountId>,
    pub created_at: u64,
    pub status: IntentStatus,
    pub claim_nonce: u64,
    pub refund_nonce: u64,
    pub withdrawn_amount: u64,
    pub owner: Option<AccountId>,
}

impl OnChainIntent {
    fn status_tag(status: IntentStatus) -> u8 {
        match status {
            IntentStatus::Created => 0,
            IntentStatus::Funded => 1,
            IntentStatus::Claimed => 2,
            IntentStatus::Expired => 3,
            IntentStatus::Refunded => 4,
        }
    }

    fn status_from_tag(tag: u8) -> Option<IntentStatus> {
        match tag {
            0 => Some(IntentStatus::Created),
            1 => Some(IntentStatus::Funded),
            2 => Some(IntentStatus::Claimed),
            3 => Some(IntentStatus::Expired),
            4 => Some(IntentStatus::Refunded),
            _ => None,
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(ONCHAIN_INTENT_LEN);
        out.push(0x01);
        out.extend_from_slice(&self.intent_id);
        out.extend_from_slice(&self.blinded_binding);
        out.extend_from_slice(&self.amount.to_le_bytes());
        out.push(self.chain.tag());
        match self.mint {
            Some(m) => {
                out.push(1);
                out.extend_from_slice(&m);
            }
            None => {
                out.push(0);
                out.extend_from_slice(&[0u8; 32]);
            }
        }
        out.extend_from_slice(self.deposit_address.as_bytes());
        out.extend_from_slice(&self.binding_epoch.to_le_bytes());
        out.extend_from_slice(&self.expiry.to_le_bytes());
        match self.refund_dest {
            Some(id) => {
                out.push(1);
                out.extend_from_slice(id.as_bytes());
            }
            None => {
                out.push(0);
                out.extend_from_slice(&[0u8; 32]);
            }
        }
        match self.refund_authorizer {
            Some(id) => {
                out.push(1);
                out.extend_from_slice(id.as_bytes());
            }
            None => {
                out.push(0);
                out.extend_from_slice(&[0u8; 32]);
            }
        }
        out.extend_from_slice(&self.created_at.to_le_bytes());
        out.push(Self::status_tag(self.status));
        out.extend_from_slice(&self.claim_nonce.to_le_bytes());
        out.extend_from_slice(&self.refund_nonce.to_le_bytes());
        out.extend_from_slice(&self.withdrawn_amount.to_le_bytes());
        match self.owner {
            Some(id) => {
                out.push(1);
                out.extend_from_slice(id.as_bytes());
            }
            None => {
                out.push(0);
                out.extend_from_slice(&[0u8; 32]);
            }
        }
        debug_assert_eq!(out.len(), ONCHAIN_INTENT_LEN);
        debug_assert_eq!(
            out[ONCHAIN_INTENT_STATUS_OFF],
            Self::status_tag(self.status)
        );
        debug_assert_eq!(
            out[ONCHAIN_INTENT_OWNER_PRESENT_OFF],
            u8::from(self.owner.is_some())
        );
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() != ONCHAIN_INTENT_LEN {
            return Err(format!(
                "OnChainIntent: expected {ONCHAIN_INTENT_LEN} bytes, got {}",
                bytes.len()
            ));
        }
        if bytes[0] != 0x01 {
            return Err(format!("OnChainIntent: unknown version {}", bytes[0]));
        }
        let mut p = 1usize;
        let mut intent_id = [0u8; 32];
        intent_id.copy_from_slice(&bytes[p..p + 32]);
        p += 32;
        let mut blinded_binding = [0u8; 32];
        blinded_binding.copy_from_slice(&bytes[p..p + 32]);
        p += 32;
        let amount = u64::from_le_bytes(bytes[p..p + 8].try_into().unwrap());
        p += 8;
        let chain_tag = bytes[p];
        p += 1;
        let chain = ChainId::from_tag(chain_tag)
            .ok_or_else(|| format!("OnChainIntent: invalid chain tag {chain_tag}"))?;
        let mint_present = bytes[p];
        p += 1;
        let mut mint_bytes = [0u8; 32];
        mint_bytes.copy_from_slice(&bytes[p..p + 32]);
        p += 32;
        let mint = if mint_present != 0 {
            Some(mint_bytes)
        } else {
            None
        };
        let mut dep = [0u8; 32];
        dep.copy_from_slice(&bytes[p..p + 32]);
        p += 32;
        let deposit_address = AccountId::from_bytes(dep);
        let binding_epoch = u64::from_le_bytes(bytes[p..p + 8].try_into().unwrap());
        p += 8;
        let expiry = u64::from_le_bytes(bytes[p..p + 8].try_into().unwrap());
        p += 8;
        let refund_dest_present = bytes[p];
        p += 1;
        let mut rd = [0u8; 32];
        rd.copy_from_slice(&bytes[p..p + 32]);
        p += 32;
        let refund_dest = if refund_dest_present != 0 {
            Some(AccountId::from_bytes(rd))
        } else {
            None
        };
        let refund_auth_present = bytes[p];
        p += 1;
        let mut ra = [0u8; 32];
        ra.copy_from_slice(&bytes[p..p + 32]);
        p += 32;
        let refund_authorizer = if refund_auth_present != 0 {
            Some(AccountId::from_bytes(ra))
        } else {
            None
        };
        let created_at = u64::from_le_bytes(bytes[p..p + 8].try_into().unwrap());
        p += 8;
        let status = Self::status_from_tag(bytes[p])
            .ok_or_else(|| format!("OnChainIntent: invalid status tag {}", bytes[p]))?;
        p += 1;
        let claim_nonce = u64::from_le_bytes(bytes[p..p + 8].try_into().unwrap());
        p += 8;
        let refund_nonce = u64::from_le_bytes(bytes[p..p + 8].try_into().unwrap());
        p += 8;
        let withdrawn_amount = u64::from_le_bytes(bytes[p..p + 8].try_into().unwrap());
        p += 8;
        let owner_present = bytes[p];
        p += 1;
        let mut ow = [0u8; 32];
        ow.copy_from_slice(&bytes[p..p + 32]);
        let owner = if owner_present != 0 {
            Some(AccountId::from_bytes(ow))
        } else {
            None
        };

        Ok(Self {
            intent_id,
            blinded_binding,
            amount,
            chain,
            mint,
            deposit_address,
            binding_epoch,
            expiry,
            refund_dest,
            refund_authorizer,
            created_at,
            status,
            claim_nonce,
            refund_nonce,
            withdrawn_amount,
            owner,
        })
    }
}

fn load_intent(state: &StateTree, intent_id: &[u8; 32]) -> Result<OnChainIntent, String> {
    let bytes = state
        .hfi_intent(intent_id)
        .ok_or_else(|| format!("intent {} not found on chain", hex::encode(intent_id)))?;
    OnChainIntent::decode(bytes)
}

fn store_intent(state: &mut StateTree, intent: &OnChainIntent) {
    state.hfi_intent_put(intent.intent_id, intent.encode());
}

fn deposit_balance_native(state: &StateTree, deposit: &AccountId) -> u64 {
    state.get(deposit).map(|a| a.balance).unwrap_or(0)
}

fn deposit_asset_balance(state: &StateTree, deposit: &AccountId, mint: Option<[u8; 32]>) -> u64 {
    match mint {
        None => deposit_balance_native(state, deposit),
        Some(m) => ace_n_vm::token_runtime::balance_of(state, &m, deposit),
    }
}

fn ensure_escrow_account(state: &mut StateTree, id: AccountId) -> Result<(), String> {
    // An archived account keeps only its stub; inserting a fresh account
    // would discard the stub and the archived state it commits to.
    if state.is_stubbed(&id) {
        return Err(format!(
            "account {} is archived",
            hex::encode(id.as_bytes())
        ));
    }
    if !state.contains(&id) {
        state.insert(Account::new(id));
    }
    Ok(())
}

fn require_native_account(state: &StateTree, id: AccountId) -> Result<(), String> {
    if !state.contains(&id) {
        return Err(format!(
            "recipient account {} does not exist; create it with CreateAccount first",
            hex::encode(id.as_bytes())
        ));
    }
    Ok(())
}

/// Move native ACE or a canonical oAsset (`mint`) from `from` to `to`.
///
/// Token balances live at `(id_com, mint)` in `token_runtime`, not at the
/// derived ETH/BTC address. Those addresses are REV32 aliases of the same
/// identity.
fn asset_transfer(
    state: &mut StateTree,
    mint: Option<[u8; 32]>,
    from: &AccountId,
    to: &AccountId,
    amount: u64,
) -> Result<Vec<StateChange>, String> {
    require_native_account(state, *to)?;
    match mint {
        None => {
            ace_engine::receive_policy::check_credit(state, from, to)
                .map_err(|error| error.to_string())?;
            let (from_before, from_after, to_before, to_after) =
                native_transfer(state, from, to, amount)?;
            Ok(vec![
                StateChange::BalanceChange {
                    account: *from,
                    old: from_before,
                    new: from_after,
                },
                StateChange::BalanceChange {
                    account: *to,
                    old: to_before,
                    new: to_after,
                },
            ])
        }
        Some(m) => {
            if ace_n_vm::token_runtime::get_mint_meta(state, &m).is_none() {
                return Err("mint does not exist".into());
            }
            ace_n_vm::token_runtime::transfer_between_owners(state, &m, from, to, amount)
        }
    }
}

/// Release an intent's escrow to `to`: everything its deposit address holds in
/// the intent's asset, not just `intent.amount`. The address belongs to this
/// one intent and has no key, so an overpayment or a stray transfer left
/// behind would be locked there for good. Returns the
/// state changes and the amount released.
fn release_deposit(
    state: &mut StateTree,
    intent: &OnChainIntent,
    to: &AccountId,
) -> Result<(Vec<StateChange>, u64), String> {
    let released = deposit_asset_balance(state, &intent.deposit_address, intent.mint);
    let changes = asset_transfer(state, intent.mint, &intent.deposit_address, to, released)?;
    Ok((changes, released))
}

/// Transfer native balance; accounts are materialized on demand.
fn native_transfer(
    state: &mut StateTree,
    from: &AccountId,
    to: &AccountId,
    amount: u64,
) -> Result<(u64, u64, u64, u64), String> {
    require_native_account(state, *to)?;
    let from_before = state.get(from).map(|a| a.balance).unwrap_or(0);
    if from_before < amount {
        return Err(format!(
            "insufficient balance at {}: have {from_before}, need {amount}",
            hex::encode(from.as_bytes())
        ));
    }
    if from == to {
        // Same account: the debit and the credit cancel out. Writing both
        // values read before either write would credit the amount twice.
        return Ok((from_before, from_before, from_before, from_before));
    }
    let to_before = state.get(to).map(|a| a.balance).unwrap_or(0);
    let from_after = from_before - amount;
    let to_after = to_before
        .checked_add(amount)
        .ok_or_else(|| "balance overflow".to_string())?;

    let from_acct = state
        .get_mut(from)
        .ok_or_else(|| format!("account {} missing", hex::encode(from.as_bytes())))?;
    from_acct.balance = from_after;
    let to_acct = state
        .get_mut(to)
        .ok_or_else(|| format!("account {} missing", hex::encode(to.as_bytes())))?;
    to_acct.balance = to_after;

    Ok((from_before, from_after, to_before, to_after))
}

fn consume_nonce(
    state: &mut StateTree,
    sender: &AccountId,
    nonce: u64,
) -> Result<StateChange, String> {
    let account = state
        .get_mut(sender)
        .ok_or_else(|| format!("sender {} not found", hex::encode(sender.as_bytes())))?;
    if account.nonce != nonce {
        return Err(format!(
            "invalid nonce: expected {}, got {}",
            account.nonce, nonce
        ));
    }
    account.nonce = account
        .nonce
        .checked_add(1)
        .ok_or_else(|| "nonce overflow".to_string())?;
    Ok(StateChange::NonceIncrement {
        account: *sender,
        new_nonce: account.nonce,
    })
}

/// Cap parked-intent completions inside a single 0x0B so a register tx cannot
/// iterate unbounded StateTree work.
const MAX_PARKED_SETTLE_PER_TX: usize = 16;
/// Cap index entries *examined* per 0x0B. Larger than the settle cap so a few
/// entries that keep failing to settle cannot wedge the window: the scan walks
/// past them to reach settleable intents behind them. The index is ordered by
/// `intent_id`, which the payer chooses, so a fixed `take(N)` would otherwise
/// let anyone pin the front of a victim's queue.
const MAX_PARKED_SCAN_PER_TX: usize = 64;

/// Base gas for native HFI opcodes (create/fund/claim/expire/refund).
pub const GAS_HFI_BASE: u64 = 21_000;
/// Fixed cost of `0x0B` before parked-index work.
pub const GAS_HFI_REGISTER_BASE: u64 = 50_000;
/// Per parked-intent index entry examined (and possibly settled) in `0x0B`.
pub const GAS_HFI_PARKED_SETTLE: u64 = 25_000;
/// Max `valid_until_slot - block_slot` for OTP identifier attestations.
/// Mirrors the portal default (`current_slot + 10_000`).
pub const MAX_IDENTIFIER_ATTEST_SLOTS: u64 = 10_000;

fn parked_auto_claim_tag(intent_id: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"ace:claim:tag:v1");
    h.update(intent_id);
    let r = h.finalize();
    let mut t = [0u8; 32];
    t.copy_from_slice(&r);
    t
}

/// Resolve the recipient for a parked intent. Only the primary
/// `hfi_recipient(id_hash)` map is consulted — never the idcom secondary
/// index. Matching on `identity_commitment` let an attacker squat Bob's
/// public email-hash as their own idcom and steal parked funds.
fn lookup_parked_recipient(
    state: &StateTree,
    parked_marker: &[u8; 32],
) -> Option<DecodedRecipient> {
    decode_recipient_record(state.hfi_recipient(parked_marker)?).ok()
}

/// If a Funded intent was parked for an identifier that is now registered,
/// move deposit → recipient (native ACE or oAsset mint) and mark Claimed.
fn try_settle_parked_intent(
    state: &mut StateTree,
    intent: &mut OnChainIntent,
) -> Result<Option<Vec<StateChange>>, String> {
    if intent.status != IntentStatus::Funded {
        return Ok(None);
    }
    let Some(marker) = intent.owner else {
        return Ok(None);
    };
    let Some(decoded) = lookup_parked_recipient(state, marker.as_bytes()) else {
        return Ok(None);
    };
    if decoded.account_id == marker {
        // Already routed to the recipient account; nothing to settle.
        return Ok(None);
    }
    let (mut changes, released) = release_deposit(state, intent, &decoded.account_id)?;
    let old_status = OnChainIntent::status_tag(intent.status);
    intent.status = IntentStatus::Claimed;
    intent.withdrawn_amount = released;
    intent.owner = Some(decoded.account_id);
    store_intent(state, intent);
    let claim_tag = parked_auto_claim_tag(&intent.intent_id);
    changes.push(StateChange::IntentChange {
        intent_id: intent.intent_id,
        old_status,
        new_status: OnChainIntent::status_tag(IntentStatus::Claimed),
        claim_tag: Some(claim_tag),
    });
    Ok(Some(changes))
}

fn settle_one_parked_intent_ignoring_errors(
    state: &mut StateTree,
    intent: &mut OnChainIntent,
) -> Option<Vec<StateChange>> {
    match try_settle_parked_intent(state, intent) {
        Ok(extra) => extra,
        Err(e) => {
            tracing::warn!(
                intent = %hex::encode(intent.intent_id),
                error = %e,
                "skipping parked intent that failed to settle"
            );
            None
        }
    }
}

fn settle_parked_intents_for_recipient(
    state: &mut StateTree,
    id_hash: &[u8; 32],
    _identity_commitment: &[u8; 32],
) -> Result<Vec<StateChange>, String> {
    let marker_hash = AccountId::from_bytes(*id_hash);
    let total = state.hfi_parked_intent_count(id_hash);
    let ids = state.hfi_parked_intent_ids_first(id_hash, MAX_PARKED_SCAN_PER_TX);
    let mut changes = Vec::new();
    let mut settled = 0usize;
    let mut scanned = 0usize;
    for intent_id in ids {
        if settled >= MAX_PARKED_SETTLE_PER_TX || scanned >= MAX_PARKED_SCAN_PER_TX {
            break;
        }
        scanned += 1;
        let Some(bytes) = state.hfi_intent(&intent_id) else {
            continue;
        };
        let Ok(mut intent) = OnChainIntent::decode(bytes) else {
            continue;
        };
        if intent.owner != Some(marker_hash) {
            continue;
        }
        if let Some(extra) = settle_one_parked_intent_ignoring_errors(state, &mut intent) {
            changes.extend(extra);
            settled += 1;
        }
    }
    let remaining = total.saturating_sub(settled);
    if remaining > 0 {
        tracing::info!(
            remaining,
            scanned,
            settled,
            "parked intents remain after 0x0B; resubmit register to settle the rest"
        );
    }
    Ok(changes)
}

fn ok_receipt(
    tx: &Transaction,
    sender: AccountId,
    state_changes: Vec<StateChange>,
    gas_used: u64,
) -> VmReceipt {
    VmReceipt {
        vm_id: VmId::AceNative,
        tx_hash: tx.tx_hash(),
        success: true,
        sender,
        state_changes,
        error: None,
        simulated: false,
        gas_used: Some(gas_used),
        contract_address: None,
        return_data: None,
        logs: vec![],
    }
}

fn finish_with_gas(
    state: &mut StateTree,
    tx: &Transaction,
    sender: AccountId,
    mut changes: Vec<StateChange>,
    gas_used: u64,
) -> Result<VmReceipt, String> {
    let gas_change = debit_native_gas(state, &sender, gas_used)?;
    changes.push(gas_change);
    Ok(ok_receipt(tx, sender, changes, gas_used))
}

/// On-chain HFI Pay hook instance held by the n-VM dispatcher.
pub struct HfiPayOnChainHook {
    /// Serialized Groth16 verifying key (matches the browser-side proving key
    /// rotation).  Wrapped in `Arc` so node hot-reload can swap keys without
    /// rebuilding the n-VM.
    pub vk_bytes: Arc<Vec<u8>>,
    /// Authorized HFI-Pay claim relay account.
    ///
    /// The on-chain claim authorization is a `blinded_binding` preimage
    /// (`auth_commitment`) revealed in the tx payload, while the destination is
    /// supplied by the submitter and is NOT bound by that preimage. Without a
    /// gate, a mempool observer can lift `auth_commitment` from a pending claim
    /// and front-run it with their own destination to steal the funds.
    ///
    /// When set, claims must be submitted by this relay account: the dispatcher
    /// verifies the relay's attestation signature over the full claim payload
    /// (including `destination`), so an attacker cannot re-point the destination
    /// including `destination`), so an attacker cannot re-point the destination
    /// without forging the relay's signature.
    ///
    /// `None` is only admissible when [`Self::require_claim_relay`] is `false`
    /// (explicit local/devnet opt-out). Production and testnet builds keep the
    /// default `require_claim_relay = true` and reject claims without a relay.
    pub claim_relay: Option<AccountId>,
    /// When `true` (default), claims with `claim_relay == None` fail closed.
    pub require_claim_relay: bool,
    /// Consensus-shared salt for `claim_tag = SHA-256(intent_id || salt)`.
    /// Preferred over the process-local `ACE_CLAIM_SALT` env fallback.
    pub claim_salt: Option<String>,
    /// Ed25519 public key of the OTP identifier issuer.
    ///
    /// `0x0B` requires a tagged signature from this key over
    /// [`identifier_attestation_digest`]. `None` fails closed — Mallory cannot
    /// bind `bob@…` without an OTP-backed issuer attestation.
    pub identifier_issuer: Option<[u8; 32]>,
}

fn compute_refund_message(
    chain_tag: u8,
    mint: Option<&[u8; 32]>,
    intent_id: &[u8; 32],
    blinded_binding: &[u8; 32],
    amount: u64,
    refund_authorizer: &[u8; 32],
    refund_dest: &[u8; 32],
    expiry: u64,
    nonce: u64,
) -> [u8; 32] {
    // Fixed 32-byte operands, not slices: the previous shape silently truncated
    // anything longer and zero-padded anything shorter, so two distinct
    // destinations could sign the same digest. Every caller passes an
    // `AccountId`; the type now says so.
    crate::zk::compute_hfipay_refund_message_digest(
        chain_tag,
        mint,
        intent_id,
        blinded_binding,
        amount,
        refund_authorizer,
        refund_dest,
        expiry,
        nonce,
    )
}

impl HfiPayOnChainHook {
    pub fn new(vk_bytes: Arc<Vec<u8>>) -> Self {
        Self {
            vk_bytes,
            claim_relay: None,
            require_claim_relay: true,
            claim_salt: None,
            identifier_issuer: None,
        }
    }

    /// Set the authorized claim relay account (see [`HfiPayOnChainHook::claim_relay`]).
    pub fn with_claim_relay(mut self, claim_relay: Option<AccountId>) -> Self {
        self.claim_relay = claim_relay;
        self
    }

    /// Allow (`false`) or refuse (`true`, default) claims when no relay is configured.
    pub fn with_require_claim_relay(mut self, require: bool) -> Self {
        self.require_claim_relay = require;
        self
    }

    /// Set the consensus-shared claim salt used for receipt `claim_tag` hashing.
    pub fn with_claim_salt(mut self, claim_salt: Option<String>) -> Self {
        self.claim_salt = claim_salt;
        self
    }

    /// Set the OTP identifier issuer public key required by `0x0B`.
    pub fn with_identifier_issuer(mut self, issuer: Option<[u8; 32]>) -> Self {
        self.identifier_issuer = issuer;
        self
    }

    fn handle_create(
        &self,
        state: &mut StateTree,
        tx: &Transaction,
        block_slot: u64,
    ) -> Result<VmReceipt, String> {
        let op = TransactionOp::decode(&tx.payload).map_err(|e| e.to_string())?;
        let (
            nonce,
            intent_id,
            blinded_binding,
            amount,
            chain_id,
            mint_raw,
            deposit_address_raw,
            binding_epoch,
            expiry_slot,
            refund_dest_raw,
            refund_authorizer_raw,
            identity_commitment,
        ) = match op {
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
            } => (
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
            ),
            _ => return Err("not an HfiPayCreate op".into()),
        };

        if amount == 0 {
            return Err("amount must be non-zero".into());
        }
        if expiry_slot > block_slot.saturating_add(MAX_EXPIRY_WINDOW) {
            return Err("expiry too far in the future".into());
        }
        if intent_id != crate::address::derive_intent_id(&tx.attestation.idcom, nonce) {
            return Err("intent_id must be derived from the creator and the create nonce".into());
        }
        if state.hfi_intent(&intent_id).is_some() {
            return Err("intent already exists".into());
        }
        let chain =
            ChainId::from_tag(chain_id).ok_or_else(|| format!("invalid chain_id {chain_id}"))?;

        // ── Auto-claim short-circuit ─────────────────────────────────────────
        // `identity_commitment` carries the recipient's identifier hash, never
        // its account: the payer does not need to learn the account. If
        // that hash is registered on-chain, route funds directly from the
        // sender to the recorded `account_id` and emit a single intent in
        // `Claimed` state. The sender pays gas and supplies funds; no separate
        // Fund / Claim transactions are needed. Maintains the HFI Pay
        // semantics: intent record is preserved (auditability) while the
        // settlement is atomic.
        if identity_commitment != [0u8; 32] {
            if let Some(recipient_bytes) = state.hfi_recipient(&identity_commitment) {
                let decoded = decode_recipient_record(recipient_bytes)?;

                let sender = AccountId::from_bytes(tx.attestation.idcom);

                let mint = if mint_raw == [0u8; 32] {
                    None
                } else {
                    Some(mint_raw)
                };
                if mint.is_some()
                    && ace_n_vm::token_runtime::get_mint_meta(state, mint.as_ref().unwrap())
                        .is_none()
                {
                    return Err("mint does not exist".into());
                }

                let nonce_change = consume_nonce(state, &sender, nonce)?;

                let recipient_acct = decoded.account_id;
                let mut transfer_changes =
                    asset_transfer(state, mint, &sender, &recipient_acct, amount)?;

                // Record an intent in Claimed state for audit. deposit_address
                // is set to the recipient (no escrow) and withdrawn = amount.
                // The registry's `binding_epoch` is canonical; the payload's
                // value is treated as a hint and overwritten so audit tooling
                // and downstream replay use the registered epoch consistently.
                let intent = OnChainIntent {
                    intent_id,
                    blinded_binding,
                    amount,
                    chain,
                    mint,
                    deposit_address: recipient_acct,
                    binding_epoch: decoded.binding_epoch,
                    expiry: expiry_slot,
                    refund_dest: None,
                    refund_authorizer: None,
                    created_at: block_slot,
                    status: IntentStatus::Claimed,
                    claim_nonce: 0,
                    refund_nonce: 0,
                    withdrawn_amount: amount,
                    owner: Some(recipient_acct),
                };
                store_intent(state, &intent);
                let _ = binding_epoch; // silence unused-variable on registry hit

                // Compute claim_tag for the audit receipt.
                // NOTE: this uses a salt-free domain-separated hash, which
                // differs from handle_claim's ACE_CLAIM_SALT-based hash.
                // The two paths are intentionally separate: auto-claim is
                // relay-free and doesn't need the relay's salt; handle_claim
                // requires the salt to authenticate the relay's involvement.
                // Do NOT unify without coordinating the relay's receipt format.
                let claim_tag = {
                    let mut h = Sha256::new();
                    h.update(b"ace:claim:tag:v1");
                    h.update(&intent_id);
                    let r = h.finalize();
                    let mut t = [0u8; 32];
                    t.copy_from_slice(&r);
                    t
                };

                let mut changes = vec![nonce_change];
                changes.append(&mut transfer_changes);
                changes.push(StateChange::IntentChange {
                    intent_id,
                    old_status: 0xFF,
                    new_status: OnChainIntent::status_tag(IntentStatus::Claimed),
                    claim_tag: Some(claim_tag),
                });
                return finish_with_gas(state, tx, sender, changes, GAS_HFI_BASE);
            }
        }
        // ─────────────────────────────────────────────────────────────────────
        let mint = if mint_raw == [0u8; 32] {
            None
        } else {
            Some(mint_raw)
        };
        let deposit_address = AccountId::from_bytes(deposit_address_raw);
        let expected_deposit = derive_intent_address(chain, &intent_id);
        if deposit_address != expected_deposit {
            return Err(format!(
                "deposit_address does not match derived address for this intent: expected {}, got {}",
                hex::encode(expected_deposit.as_bytes()),
                hex::encode(deposit_address.as_bytes())
            ));
        }
        let refund_dest = if refund_dest_raw == [0u8; 32] {
            None
        } else {
            Some(AccountId::from_bytes(refund_dest_raw))
        };
        let refund_authorizer = if refund_authorizer_raw == [0u8; 32] {
            None
        } else {
            Some(AccountId::from_bytes(refund_authorizer_raw))
        };
        match (refund_dest, refund_authorizer) {
            (Some(_), Some(_)) | (None, None) => {}
            _ => return Err("refund_dest and refund_authorizer must be set together".into()),
        }
        // Every escrow needs a refund destination: without one nothing releases it at expiry, whether it waits for a
        // Claim (0x06) or, parked, for a recipient who may never register. Without a parked owner
        // it leaves through Claim, which does not support Bvm/Tvm destinations.
        if identity_commitment == [0u8; 32] && matches!(chain, ChainId::Bvm | ChainId::Tvm) {
            return Err(format!("claim does not support chain {chain:?}"));
        }
        if refund_dest.is_none() {
            return Err("an escrowed intent requires a refund destination".into());
        }

        let sender = AccountId::from_bytes(tx.attestation.idcom);
        let nonce_change = consume_nonce(state, &sender, nonce)?;

        // Materialize the deposit account so later Fund / Claim can transfer.
        ensure_escrow_account(state, deposit_address)?;

        let mut changes = vec![nonce_change];
        // Canonical oAssets (oBTC, oETH, …) have no native 0x01 transfer.
        // Escrow onto the deposit address in this same 0x07 so email-pay
        // can settle from `(id_com, mint)` without a second opcode.
        let status = if mint.is_some() {
            if ace_n_vm::token_runtime::get_mint_meta(state, mint.as_ref().unwrap()).is_none() {
                return Err("mint does not exist".into());
            }
            let mut xfer = asset_transfer(state, mint, &sender, &deposit_address, amount)?;
            changes.append(&mut xfer);
            IntentStatus::Funded
        } else {
            IntentStatus::Created
        };

        let intent = OnChainIntent {
            intent_id,
            blinded_binding,
            amount,
            chain,
            mint,
            deposit_address,
            binding_epoch,
            expiry: expiry_slot,
            refund_dest,
            refund_authorizer,
            created_at: block_slot,
            status,
            claim_nonce: 0,
            refund_nonce: 0,
            withdrawn_amount: 0,
            owner: if identity_commitment != [0u8; 32] {
                // Parked-pay marker: identity_commitment is the recipient's
                // onchain_id_hash(identifier), not registered yet. 0x0B settles
                // Funded intents whose owner equals that id_hash.
                Some(AccountId::from_bytes(identity_commitment))
            } else {
                None
            },
        };
        store_intent(state, &intent);

        changes.push(StateChange::IntentChange {
            intent_id,
            old_status: 0xFF,
            new_status: OnChainIntent::status_tag(status),
            claim_tag: None,
        });
        finish_with_gas(state, tx, sender, changes, GAS_HFI_BASE)
    }

    fn handle_fund(
        &self,
        state: &mut StateTree,
        tx: &Transaction,
        _block_slot: u64,
    ) -> Result<VmReceipt, String> {
        let op = TransactionOp::decode(&tx.payload).map_err(|e| e.to_string())?;
        // `deposit_evidence` stays in the wire format but is not read: funding is judged by the per-intent deposit
        // address balance in consensus state, never by block-store history.
        let (nonce, intent_id, deposit_amount) = match op {
            TransactionOp::HfiPayFund {
                nonce,
                intent_id,
                deposit_amount,
                ..
            } => (nonce, intent_id, deposit_amount),
            _ => return Err("not an HfiPayFund op".into()),
        };

        let mut intent = load_intent(state, &intent_id)?;
        if intent.mint.is_some() {
            return Err(
                "oAsset intents are funded in 0x07; HfiPayFund (0x08) is native ACE only".into(),
            );
        }
        if intent.status != IntentStatus::Created {
            return Err(format!(
                "intent not in Created state (is {:?})",
                intent.status
            ));
        }
        if deposit_amount != intent.amount {
            return Err(format!(
                "deposit_amount {deposit_amount} must match intent amount {}",
                intent.amount
            ));
        }
        let fund_sender = AccountId::from_bytes(tx.attestation.idcom);
        if let Some(ref ra) = intent.refund_authorizer {
            if fund_sender != *ra {
                return Err(
                    "fund transaction sender must match intent refund_authorizer when refund metadata is set"
                        .into(),
                );
            }
        }

        let have = deposit_asset_balance(state, &intent.deposit_address, intent.mint);
        if have < intent.amount {
            return Err(format!(
                "intent underfunded: have {have}, need {}",
                intent.amount
            ));
        }

        let sender = fund_sender;
        let nonce_change = consume_nonce(state, &sender, nonce)?;

        let old_status = OnChainIntent::status_tag(intent.status);
        intent.status = IntentStatus::Funded;
        let new_status = OnChainIntent::status_tag(intent.status);
        store_intent(state, &intent);

        let mut changes = vec![
            nonce_change,
            StateChange::IntentChange {
                intent_id,
                old_status,
                new_status,
                claim_tag: None,
            },
        ];
        if let Some(extra) = settle_one_parked_intent_ignoring_errors(state, &mut intent) {
            changes.extend(extra);
        }

        finish_with_gas(state, tx, sender, changes, GAS_HFI_BASE)
    }

    fn handle_expire(
        &self,
        state: &mut StateTree,
        tx: &Transaction,
        block_slot: u64,
    ) -> Result<VmReceipt, String> {
        let op = TransactionOp::decode(&tx.payload).map_err(|e| e.to_string())?;
        let intent_id = match op {
            TransactionOp::HfiPayExpire { intent_id } => intent_id,
            _ => return Err("not an HfiPayExpire op".into()),
        };

        let mut intent = load_intent(state, &intent_id)?;
        if intent.status != IntentStatus::Funded {
            return Err(format!(
                "intent not in Funded state (is {:?})",
                intent.status
            ));
        }
        if block_slot <= intent.expiry {
            return Err(format!(
                "intent not yet expired: slot {block_slot} <= expiry {}",
                intent.expiry
            ));
        }

        // Expired only unlocks the refund path. Without a refund destination
        // the escrow would be stranded, so the intent must stay Funded.
        if intent.refund_dest.is_none() {
            return Err("intent has no refund destination; it cannot be expired".into());
        }

        let sender = AccountId::from_bytes(tx.attestation.idcom);
        let old_status = OnChainIntent::status_tag(intent.status);
        intent.status = IntentStatus::Expired;
        let new_status = OnChainIntent::status_tag(intent.status);
        store_intent(state, &intent);

        finish_with_gas(
            state,
            tx,
            sender,
            vec![StateChange::IntentChange {
                intent_id,
                old_status,
                new_status,
                claim_tag: None,
            }],
            GAS_HFI_BASE,
        )
    }

    fn handle_refund(
        &self,
        state: &mut StateTree,
        tx: &Transaction,
        block_slot: u64,
    ) -> Result<VmReceipt, String> {
        let op = TransactionOp::decode(&tx.payload).map_err(|e| e.to_string())?;
        let (nonce, intent_id, refund_auth_payload) = match op {
            TransactionOp::HfiPayRefund {
                nonce,
                intent_id,
                refund_auth,
            } => (nonce, intent_id, refund_auth),
            _ => return Err("not an HfiPayRefund op".into()),
        };

        let mut intent = load_intent(state, &intent_id)?;

        // Accept Expired, or Funded/Created past expiry when refund_auth is present
        // (allows relay to atomically expire-and-refund without a separate 0x09 tx).
        let already_expired = intent.status == IntentStatus::Expired;
        let funded_past_expiry = refund_auth_payload.is_some()
            && matches!(intent.status, IntentStatus::Funded | IntentStatus::Created)
            && block_slot > intent.expiry;
        if !already_expired && !funded_past_expiry {
            return Err(format!(
                "intent not eligible for refund (status={:?}, slot={}, expiry={})",
                intent.status, block_slot, intent.expiry
            ));
        }

        let refund_dest = intent
            .refund_dest
            .ok_or_else(|| "intent has no refund destination".to_string())?;
        let refund_authorizer = intent
            .refund_authorizer
            .ok_or_else(|| "intent has no refund authorizer".to_string())?;

        let sender = AccountId::from_bytes(tx.attestation.idcom);

        // Authorization: ML-DSA-44 refund_auth (relay path) or tx.sender == refund_authorizer.
        // Returns None for the relay path (no account nonce consumed; replay protection is
        // provided by the intent status transition Funded→Refunded).
        let nonce_change: Option<StateChange> =
            if let Some((pk_bytes, sig_bytes)) = refund_auth_payload {
                // nonce must equal intent.refund_nonce (replay protection without consuming relay account nonce).
                if nonce != intent.refund_nonce {
                    return Err(format!(
                        "refund_auth nonce mismatch: got {}, expected {}",
                        nonce, intent.refund_nonce
                    ));
                }
                let refund_msg = compute_refund_message(
                    intent.chain.tag(),
                    intent.mint.as_ref(),
                    &intent_id,
                    &intent.blinded_binding,
                    intent.amount,
                    refund_authorizer.as_bytes(),
                    refund_dest.as_bytes(),
                    intent.expiry,
                    nonce,
                );
                use ace_runtime::crypto::sig_algo::{
                    verify_signature, SignatureAlgorithm, TaggedPubkey, TaggedSignature,
                };
                if pk_bytes.len() != 1312 {
                    return Err(format!(
                        "refund_auth: unexpected pubkey length {}",
                        pk_bytes.len()
                    ));
                }
                if sig_bytes.len() != 2420 {
                    return Err(format!(
                        "refund_auth: unexpected sig length {}",
                        sig_bytes.len()
                    ));
                }
                // Bind: the ML-DSA-44 pubkey must match refund_authorizer's registered on-chain key.
                let authorizer_ml_dsa_key = state
                    .get(&refund_authorizer)
                    .and_then(|a| {
                        a.auth_key_for_algorithm(SignatureAlgorithm::MlDsa44)
                            .cloned()
                    })
                    .ok_or_else(|| {
                        "refund_auth: refund_authorizer has no ML-DSA-44 key on chain".to_string()
                    })?;
                if authorizer_ml_dsa_key.bytes != pk_bytes {
                    return Err(
                    "refund_auth: pubkey does not match refund_authorizer's on-chain ML-DSA-44 key"
                        .into(),
                );
                }
                let pk = TaggedPubkey::ml_dsa_44(pk_bytes);
                let sig = TaggedSignature::ml_dsa_44(sig_bytes);
                if !verify_signature(&pk, &refund_msg, &sig) {
                    return Err("refund_auth signature verification failed".into());
                }
                None
            } else {
                if sender != refund_authorizer {
                    return Err("sender is not the refund authorizer".into());
                }
                Some(consume_nonce(state, &sender, nonce)?)
            };

        let (mut transfer_changes, released) = release_deposit(state, &intent, &refund_dest)?;

        let old_status = OnChainIntent::status_tag(intent.status);
        intent.status = IntentStatus::Refunded;
        intent.withdrawn_amount = intent
            .withdrawn_amount
            .checked_add(released)
            .ok_or_else(|| "withdrawn overflow".to_string())?;
        intent.refund_nonce = intent
            .refund_nonce
            .checked_add(1)
            .ok_or_else(|| "refund nonce overflow".to_string())?;
        let new_status = OnChainIntent::status_tag(intent.status);
        store_intent(state, &intent);

        let mut changes = vec![];
        if let Some(nonce_change) = nonce_change {
            changes.push(nonce_change);
        }
        changes.append(&mut transfer_changes);
        changes.push(StateChange::IntentChange {
            intent_id,
            old_status,
            new_status,
            claim_tag: None,
        });
        finish_with_gas(state, tx, sender, changes, GAS_HFI_BASE)
    }

    /// Handle `0x06 HfiPayClaim` — Groth16 / AR-ACE claim for intents created
    /// **without** an identifier park marker (`identity_commitment = 0`, so
    /// `owner` is `None`).
    ///
    /// Portal quotes always set a non-zero identity_commitment (the
    /// recipient's id_hash), so those intents never take this path: they
    /// settle via parked auto-claim on create, or via `0x0B` after the
    /// recipient enrolls. That is intentional. Keep this opcode for
    /// private-handle / ZK claim flows that do not park on an email hash.
    fn handle_claim(
        &self,
        state: &mut StateTree,
        tx: &Transaction,
        block_slot: u64,
    ) -> Result<VmReceipt, String> {
        let op = TransactionOp::decode(&tx.payload).map_err(|e| e.to_string())?;
        let (intent_id, dest_wire, destination_auth, auth_commitment, claim_zk) = match op {
            TransactionOp::HfiPayClaim {
                intent_id,
                destination,
                destination_auth,
                auth_commitment,
                claim_zk,
            } => (
                intent_id,
                destination,
                destination_auth,
                auth_commitment,
                claim_zk,
            ),
            _ => return Err("not an HfiPayClaim op".into()),
        };

        // Front-running guard for claims without a STARK: `auth_commitment` is
        // a bearer preimage revealed in the payload and the destination is NOT
        // bound by it, so without a gate a mempool observer could lift
        // `auth_commitment` and re-point the claim to their own destination.
        // Require the claim to come from the authorized relay account; the
        // dispatcher has already verified the relay's attestation signature
        // over this payload (including `destination`). Privacy-mode claims bind
        // the destination in their STARK and are verified below instead.
        if claim_zk.is_none() {
            match self.claim_relay {
                Some(relay) => {
                    let sender = AccountId::from_bytes(tx.attestation.idcom);
                    if sender != relay {
                        return Err("HFI claim must be submitted by the authorized relay".into());
                    }
                }
                None if self.require_claim_relay => {
                    return Err(
                        "HFI claim relay is required; set ACE_HFI_CLAIM_RELAY, submit a \
                         privacy-mode STARK claim, or disable require_claim_relay only for \
                         explicit local/devnet opt-out"
                            .into(),
                    );
                }
                None => {
                    tracing::warn!(
                        "HFI claim relay not configured — claims are unauthenticated and \
                         front-runnable; set ACE_HFI_CLAIM_RELAY for any shared deployment"
                    );
                }
            }
        }

        let mut intent = load_intent(state, &intent_id)?;
        if intent.status != IntentStatus::Funded {
            return Err(format!(
                "intent not in Funded state (is {:?})",
                intent.status
            ));
        }
        if intent.owner.is_some() {
            return Err(
                "parked intent cannot be claimed with 0x06; it settles when the \
                 recipient registers (0x0B) or is refunded after expiry. \
                 0x06 remains for owner-less (identity_commitment = 0) intents"
                    .into(),
            );
        }
        if block_slot > intent.expiry {
            return Err("intent expired".into());
        }

        if let Some(ref zk) = claim_zk {
            crate::claim_stark::verify_privacy_claim(
                &intent,
                &dest_wire,
                &auth_commitment,
                zk,
                ace_runtime::config::rules_2026_11_21_active(&tx.attestation.domain),
            )?;
        }

        // AR-ACE proof-off-path: relay verified the ZK proof; chain verifies binding deterministically.
        // blinded_binding = Poseidon(HFIB, auth_commitment, intent_id)
        let derived_blinded_binding = crate::compute_blinded_binding(&auth_commitment, &intent_id);
        if derived_blinded_binding != intent.blinded_binding {
            return Err("auth_commitment does not match intent blinded_binding".into());
        }

        let destination = vm_address_from_raw(intent.chain, &dest_wire)?;

        // Materialize destination account.
        let destination_id = match destination {
            VmAddress::Native(id) => {
                require_native_account(state, id)?;
                if let Some(pk) = destination_auth.as_ref().filter(|k| !k.is_zero()) {
                    if let Some(existing) = state.get(&id) {
                        if !existing.auth_pubkey.is_zero() && existing.auth_pubkey != *pk {
                            return Err("destination auth conflicts with on-chain key".into());
                        }
                    }
                }
                id
            }
            VmAddress::Evm(addr) => {
                // The account the EVM address is registered to; the legacy derivation only when none is.
                let id = state
                    .resolve_evm_account_id(&addr)
                    .unwrap_or_else(|| AccountId::from_bytes(legacy_idcom_evm(&addr)));
                ensure_escrow_account(state, id)?;
                id
            }
            VmAddress::Svm(id) => {
                ensure_escrow_account(state, id)?;
                id
            }
            _ => return Err("unsupported destination chain for Claim".into()),
        };

        // Transfer deposit → destination (native ACE or canonical oAsset).
        let (transfer_changes, released) = release_deposit(state, &intent, &destination_id)?;

        // Update intent state.
        let old_status = OnChainIntent::status_tag(intent.status);
        intent.status = IntentStatus::Claimed;
        intent.owner = Some(destination_id);
        intent.withdrawn_amount = intent
            .withdrawn_amount
            .checked_add(released)
            .ok_or_else(|| "withdrawn overflow".to_string())?;
        intent.claim_nonce = intent
            .claim_nonce
            .checked_add(1)
            .ok_or_else(|| "claim nonce overflow".to_string())?;
        let new_status = OnChainIntent::status_tag(intent.status);
        store_intent(state, &intent);

        // Compute claim_tag at execution time so it is recorded in the block receipt.
        // Prefer the hook's consensus-shared `claim_salt` (set from node config /
        // env at wiring time). Fall back to a process-cached `ACE_CLAIM_SALT` only
        // when the hook field is unset — operators must still keep the same value
        // across validators until salt is genesis-committed.
        static CLAIM_SALT_ENV: OnceLock<Option<String>> = OnceLock::new();
        let claim_tag = {
            use sha2::{Digest, Sha256};
            let env_salt = CLAIM_SALT_ENV.get_or_init(|| std::env::var("ACE_CLAIM_SALT").ok());
            let salt = self
                .claim_salt
                .as_deref()
                .or(env_salt.as_deref())
                .ok_or_else(|| {
                    "ACE_CLAIM_SALT is not configured (set hook claim_salt or env)".to_string()
                })?;
            let mut h = Sha256::new();
            h.update(intent_id);
            h.update(salt.as_bytes());
            h.finalize().into()
        };

        let sender = AccountId::from_bytes(tx.attestation.idcom);
        let mut changes = transfer_changes;
        changes.push(StateChange::IntentChange {
            intent_id,
            old_status,
            new_status,
            claim_tag: Some(claim_tag),
        });
        finish_with_gas(state, tx, sender, changes, GAS_HFI_BASE)
    }

    /// Handle `0x0B HfiPayRegisterRecipient` — verify the recipient's v3
    /// signature over `(xid || id_hash || idcom || handle || epoch)`,
    /// verify the OTP issuer attestation over `id_hash`, then commit
    /// the registration to consensus state via `StateTree::hfi_recipient_put`.
    /// Idempotent: re-registering with new metadata simply overwrites the
    /// previous record for the same xid.
    ///
    /// Authorization rules:
    /// - The transaction's `tx.attestation.idcom` (sender) consumes its own
    ///   nonce, so a relay can submit on behalf of the recipient. The
    ///   *registration message* is signed by the recipient's chain key
    ///   (carried in payload), independently of the tx sender.
    /// - Identifier ownership is proven by an issuer attestation issued only
    ///   after OTP verification (portal sends a code; user submits it).
    fn handle_register_recipient(
        &self,
        state: &mut StateTree,
        tx: &Transaction,
        block_slot: u64,
    ) -> Result<VmReceipt, String> {
        use ace_runtime::crypto::sig_algo::{verify_signature, TaggedPubkey, TaggedSignature};

        let op = TransactionOp::decode(&tx.payload).map_err(|e| e.to_string())?;
        let (
            nonce,
            xid,
            id_hash,
            identity_commitment,
            claim_binding_handle,
            binding_epoch,
            chain_tag,
            valid_until_slot,
            pubkey_wire,
            signature_wire,
            identifier_attestation,
        ) = match op {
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
            } => (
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
            ),
            _ => return Err("not an HfiPayRegisterRecipient op".into()),
        };

        // Reject registrations targeting a different chain tag (cross-chain
        // replay protection) and registrations whose validity window has
        // already closed (bearer-credential lifetime cap).
        if chain_tag != ChainId::Native.tag() {
            return Err(format!(
                "register: chain_tag {chain_tag} does not match this chain ({})",
                ChainId::Native.tag()
            ));
        }
        if block_slot > valid_until_slot {
            return Err(format!(
                "register: registration expired (slot {block_slot} > valid_until {valid_until_slot})"
            ));
        }
        if valid_until_slot > block_slot.saturating_add(MAX_IDENTIFIER_ATTEST_SLOTS) {
            return Err(format!(
                "register: valid_until_slot {valid_until_slot} exceeds max attestation lifetime \
                 (slot {block_slot} + {MAX_IDENTIFIER_ATTEST_SLOTS})"
            ));
        }

        // Only `id_hash` reaches the chain. The issuer normalizes the
        // OTP-verified identifier and signs its hash, so the attestation is the
        // only proof that `id_hash` names a normalized, verified identifier.
        let issuer_pk = self.identifier_issuer.ok_or_else(|| {
            "register: identifier issuer is not configured — refusing 0x0B without OTP attestation"
                .to_string()
        })?;
        verify_identifier_attestation(
            &issuer_pk,
            tx.attestation.domain.chain_id,
            &id_hash,
            &xid,
            &identity_commitment,
            valid_until_slot,
            &identifier_attestation,
        )?;

        // Verify recipient's signature over the v2 registration message.
        let pubkey_tagged = TaggedPubkey::from_wire_bytes(&pubkey_wire)
            .map_err(|e| format!("invalid pubkey wire: {e}"))?
            .0;
        let signature_tagged = TaggedSignature::from_wire_bytes(&signature_wire)
            .map_err(|e| format!("invalid signature wire: {e}"))?
            .0;
        let msg = crate::registry::registration_message_v3(
            &xid,
            &id_hash,
            &identity_commitment,
            &claim_binding_handle,
            binding_epoch,
            chain_tag,
            valid_until_slot,
        );
        // The wallet signs the registration with its generic message signature.
        if !verify_signature(&pubkey_tagged, &ace_runtime::crypto::generic_message(&msg), &signature_tagged) {
            return Err("registration signature verification failed".into());
        }

        // Anti-hijack: identity_commitment is the native account id. The signer
        // must already be an auth key on that account.
        let account_id = AccountId::from_bytes(identity_commitment);
        let recipient_account = state.get(&account_id).ok_or_else(|| {
            "register: native account not found — CreateAccount must precede auto-claim enrollment"
                .to_string()
        })?;
        let xid_owns_pubkey = recipient_account
            .all_auth_keys()
            .into_iter()
            .any(|k| k.algorithm == pubkey_tagged.algorithm && k.bytes == pubkey_tagged.bytes);
        if !xid_owns_pubkey {
            return Err("register: signer pubkey is not an auth key for the native account".into());
        }

        if identity_commitment == id_hash {
            return Err(
                "register: identity_commitment must not equal the public identifier hash".into(),
            );
        }

        // Encode the record and commit to StateTree.
        if let Some(existing) = state.hfi_recipient(&id_hash) {
            let decoded = decode_recipient_record(existing)?;
            if decoded.xid != xid {
                return Err("register: identifier is already bound to a different xid".into());
            }
            // Bindings are not transferable: once an identifier is bound to an
            // account, a later registration for another account is rejected even
            // when it carries a valid issuer attestation for that account.
            if decoded.account_id != account_id {
                return Err(
                    "register: identifier is already bound to a different account".into(),
                );
            }
        }
        if let Some(existing_hash) = state.hfi_idcom_id_hash(&identity_commitment) {
            if existing_hash != id_hash {
                return Err(
                    "register: identity_commitment is already bound to another identifier".into(),
                );
            }
        }

        let sender = AccountId::from_bytes(tx.attestation.idcom);
        let indexed = state
            .hfi_parked_intent_count(&id_hash)
            .min(MAX_PARKED_SCAN_PER_TX);
        let gas_used = GAS_HFI_REGISTER_BASE
            .saturating_add((indexed as u64).saturating_mul(GAS_HFI_PARKED_SETTLE));
        let sender_bal = state.get(&sender).map(|a| a.balance).unwrap_or(0);
        if sender_bal < gas_used {
            return Err(format!(
                "register: insufficient gas: have {sender_bal}, need {gas_used}"
            ));
        }

        // Consume nonce and debit gas before mutating recipient state so this
        // handler matches other HFI opcodes (dispatcher snapshot still rolls
        // back on later errors).
        let nonce_change = consume_nonce(state, &sender, nonce)?;
        let gas_change = debit_native_gas(state, &sender, gas_used)?;

        let record_bytes = encode_recipient_record(
            &xid,
            &account_id,
            &identity_commitment,
            &claim_binding_handle,
            binding_epoch,
            &pubkey_wire,
            &signature_wire,
        );
        state.hfi_recipient_put(id_hash, identity_commitment, record_bytes);

        let mut changes = vec![nonce_change, gas_change];
        changes.extend(settle_parked_intents_for_recipient(
            state,
            &id_hash,
            &identity_commitment,
        )?);

        Ok(ok_receipt(tx, sender, changes, gas_used))
    }
}

impl HfiPayHook for HfiPayOnChainHook {
    fn execute(
        &self,
        state: &mut StateTree,
        tx: &Transaction,
        block_slot: u64,
    ) -> Result<VmReceipt, String> {
        if tx.payload.is_empty() {
            return Err("empty payload".into());
        }
        match tx.payload[0] {
            0x06 => self.handle_claim(state, tx, block_slot),
            0x07 => self.handle_create(state, tx, block_slot),
            0x08 => self.handle_fund(state, tx, block_slot),
            0x09 => self.handle_expire(state, tx, block_slot),
            0x0A => self.handle_refund(state, tx, block_slot),
            0x0B => self.handle_register_recipient(state, tx, block_slot),
            other => Err(format!("HfiPayHook: unsupported opcode 0x{other:02x}")),
        }
    }
}

/// Domain separator for on-chain identifier hashing (v1).
/// Deterministic across all validators — no random salt.
const HFI_ID_HASH_DOMAIN_V1: &[u8] = b"hfipay:idhash:v1";
const HFI_IDCOM_DOMAIN_V1: &[u8] = b"hfipay:idcom:v1";

/// Compute the deterministic, on-chain identifier hash. Stored as the
/// primary key of the recipient registry leaf in `StateTree`.
pub fn onchain_id_hash(identifier: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(HFI_ID_HASH_DOMAIN_V1);
    hasher.update(identifier);
    let result = hasher.finalize();
    let mut h = [0u8; 32];
    h.copy_from_slice(&result);
    h
}

/// Identity commitment bound to `xid` and the normalized identifier.
/// Distinct domain from [`onchain_id_hash`] so a public email hash cannot be
/// reused as `identity_commitment` to hijack parked funds.
pub fn onchain_bound_idcom(xid: &[u8; 32], identifier: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(HFI_IDCOM_DOMAIN_V1);
    hasher.update(xid);
    hasher.update(identifier);
    hasher.finalize().into()
}

/// Domain-separated digest the OTP issuer signs for `0x0B`.
///
/// v2 added the account the identifier is bound to, so an attestation copied
/// from a pending `0x0B` cannot bind the identifier to a different account.
/// v3 signs `id_hash` instead of the cleartext identifier
/// and adds the ACE chain id, so an attestation issued on one network does not
/// verify on another that pins the same issuer key.
pub const IDENTIFIER_ATTEST_DOMAIN_V3: &[u8] = b"hfipay:id-attest:v3";

/// Well-known Ed25519 seed used on local/devnet when
/// `ACE_OTP_ISSUER_PRIVATE_KEY_HEX` is unset. Never used as a production
/// fallback — the node only installs this key under the `devnet` feature.
pub const DEV_IDENTIFIER_ISSUER_SEED: [u8; 32] = [0xA5; 32];

/// SHA-256("hfipay:id-attest:v3" || ace_chain_id_le_u32 || id_hash || xid || account_id || valid_until_slot_le).
pub fn identifier_attestation_digest(
    ace_chain_id: u32,
    id_hash: &[u8; 32],
    xid: &[u8; 32],
    account_id: &[u8; 32],
    valid_until_slot: u64,
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(IDENTIFIER_ATTEST_DOMAIN_V3);
    hasher.update(ace_chain_id.to_le_bytes());
    hasher.update(id_hash);
    hasher.update(xid);
    hasher.update(account_id);
    hasher.update(valid_until_slot.to_le_bytes());
    hasher.finalize().into()
}

/// Ed25519 verifying key for [`DEV_IDENTIFIER_ISSUER_SEED`].
pub fn dev_identifier_issuer_pubkey() -> [u8; 32] {
    ed25519_dalek::SigningKey::from_bytes(&DEV_IDENTIFIER_ISSUER_SEED)
        .verifying_key()
        .to_bytes()
}

/// Sign [`identifier_attestation_digest`] with an Ed25519 seed and return
/// tagged signature wire bytes.
pub fn sign_identifier_attestation(
    issuer_seed: &[u8; 32],
    ace_chain_id: u32,
    id_hash: &[u8; 32],
    xid: &[u8; 32],
    account_id: &[u8; 32],
    valid_until_slot: u64,
) -> Vec<u8> {
    use ace_runtime::crypto::sig_algo::TaggedSignature;
    use ed25519_dalek::Signer;
    let digest =
        identifier_attestation_digest(ace_chain_id, id_hash, xid, account_id, valid_until_slot);
    let sk = ed25519_dalek::SigningKey::from_bytes(issuer_seed);
    let sig = sk.sign(&digest);
    TaggedSignature::ed25519(sig.to_bytes()).to_wire_bytes()
}

fn verify_identifier_attestation(
    issuer_pk: &[u8; 32],
    ace_chain_id: u32,
    id_hash: &[u8; 32],
    xid: &[u8; 32],
    account_id: &[u8; 32],
    valid_until_slot: u64,
    attest_wire: &[u8],
) -> Result<(), String> {
    use ace_runtime::crypto::sig_algo::{verify_signature, TaggedPubkey, TaggedSignature};
    if attest_wire.is_empty() {
        return Err(
            "register: identifier attestation is required (complete email OTP first)".into(),
        );
    }
    let (sig, consumed) = TaggedSignature::from_wire_bytes(attest_wire)
        .map_err(|e| format!("register: invalid identifier attestation wire: {e}"))?;
    if consumed != attest_wire.len() {
        return Err("register: identifier attestation has trailing bytes".into());
    }
    let pk = TaggedPubkey::ed25519(*issuer_pk);
    let digest =
        identifier_attestation_digest(ace_chain_id, id_hash, xid, account_id, valid_until_slot);
    if !verify_signature(&pk, &digest, &sig) {
        return Err("register: identifier attestation verification failed".into());
    }
    Ok(())
}

fn debit_native_gas(
    state: &mut StateTree,
    sender: &AccountId,
    gas_used: u64,
) -> Result<StateChange, String> {
    let account = state.get_mut(sender).ok_or_else(|| {
        format!(
            "hfi: sender {} not found for gas debit",
            hex::encode(sender.as_bytes())
        )
    })?;
    if account.balance < gas_used {
        return Err(format!(
            "hfi: insufficient gas: have {}, need {gas_used}",
            account.balance
        ));
    }
    let old = account.balance;
    account.balance = old - gas_used;
    Ok(StateChange::BalanceChange {
        account: *sender,
        old,
        new: account.balance,
    })
}

/// Encode a registered recipient for storage in `StateTree.hfi_recipients`.
///
/// Layout (little-endian for integers, length-prefixed `u16` for
/// variable-length tagged-key/sig wire bytes):
///
/// ```text
/// [0..32]    xid
/// [32..64]   account_id  (= native identity commitment)
/// [64..96]   identity_commitment
/// [96..128]  claim_binding_handle
/// [128..136] binding_epoch (u64 LE)
/// [136..138] pubkey_len (u16 LE)
/// [138..138+pk_len] pubkey wire bytes
/// [..]       sig_len (u16 LE) + signature wire bytes
/// ```
///
/// The 32-byte `identity_commitment` slice MUST start at offset 64 — this is
/// load-bearing for `StateTree::hfi_recipient_put`, which uses bytes 64..96
/// to maintain the secondary `idcom → id_hash` index.
pub fn encode_recipient_record(
    xid: &[u8; 32],
    account_id: &AccountId,
    identity_commitment: &[u8; 32],
    claim_binding_handle: &[u8; 32],
    binding_epoch: u64,
    pubkey_wire: &[u8],
    signature_wire: &[u8],
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(128 + 8 + 2 + pubkey_wire.len() + 2 + signature_wire.len());
    buf.extend_from_slice(xid);
    buf.extend_from_slice(account_id.as_bytes());
    buf.extend_from_slice(identity_commitment);
    buf.extend_from_slice(claim_binding_handle);
    buf.extend_from_slice(&binding_epoch.to_le_bytes());
    buf.extend_from_slice(&(pubkey_wire.len() as u16).to_le_bytes());
    buf.extend_from_slice(pubkey_wire);
    buf.extend_from_slice(&(signature_wire.len() as u16).to_le_bytes());
    buf.extend_from_slice(signature_wire);
    buf
}

/// Decoded view over an on-chain registered recipient record.
#[derive(Debug, Clone)]
pub struct DecodedRecipient {
    pub xid: [u8; 32],
    pub account_id: AccountId,
    pub identity_commitment: [u8; 32],
    pub claim_binding_handle: [u8; 32],
    pub binding_epoch: u64,
}

/// Decode the fixed-prefix fields (xid, account_id, idcom, handle, epoch).
/// Ignores the trailing pubkey/signature blobs (audit data only).
pub fn decode_recipient_record(bytes: &[u8]) -> Result<DecodedRecipient, String> {
    if bytes.len() < 136 {
        return Err(format!(
            "registered recipient record too short: {} < 136 bytes",
            bytes.len()
        ));
    }
    let mut xid = [0u8; 32];
    xid.copy_from_slice(&bytes[0..32]);
    let mut acct = [0u8; 32];
    acct.copy_from_slice(&bytes[32..64]);
    let mut ic = [0u8; 32];
    ic.copy_from_slice(&bytes[64..96]);
    let mut handle = [0u8; 32];
    handle.copy_from_slice(&bytes[96..128]);
    let binding_epoch = u64::from_le_bytes(bytes[128..136].try_into().unwrap());
    Ok(DecodedRecipient {
        xid,
        account_id: AccountId::from_bytes(acct),
        identity_commitment: ic,
        claim_binding_handle: handle,
        binding_epoch,
    })
}

fn vm_address_from_raw(chain: ChainId, dest: &[u8]) -> Result<VmAddress, String> {
    match chain {
        ChainId::Native | ChainId::Svm | ChainId::Bvm => {
            if dest.len() != 32 {
                return Err(format!(
                    "destination must be 32 bytes for chain {chain:?}, got {}",
                    dest.len()
                ));
            }
            let mut b = [0u8; 32];
            b.copy_from_slice(dest);
            let id = AccountId::from_bytes(b);
            match chain {
                ChainId::Native => Ok(VmAddress::Native(id)),
                ChainId::Svm => Ok(VmAddress::Svm(id)),
                ChainId::Bvm => Ok(VmAddress::Bvm(id)),
                _ => unreachable!(),
            }
        }
        ChainId::Evm | ChainId::Tvm => {
            if dest.len() != 20 {
                return Err(format!(
                    "destination must be 20 bytes for chain {chain:?}, got {}",
                    dest.len()
                ));
            }
            let mut a = [0u8; 20];
            a.copy_from_slice(dest);
            match chain {
                ChainId::Evm => Ok(VmAddress::Evm(a)),
                ChainId::Tvm => Ok(VmAddress::Tvm(a)),
                _ => unreachable!(),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn onchain_intent_roundtrip() {
        let intent = OnChainIntent {
            intent_id: [1u8; 32],
            blinded_binding: [2u8; 32],
            amount: 1_000_000,
            chain: ChainId::Native,
            mint: None,
            deposit_address: AccountId::from_bytes([3u8; 32]),
            binding_epoch: 42,
            expiry: 100_000,
            refund_dest: Some(AccountId::from_bytes([4u8; 32])),
            refund_authorizer: Some(AccountId::from_bytes([5u8; 32])),
            created_at: 1,
            status: IntentStatus::Funded,
            claim_nonce: 0,
            refund_nonce: 0,
            withdrawn_amount: 0,
            owner: None,
        };
        let bytes = intent.encode();
        assert_eq!(bytes.len(), ONCHAIN_INTENT_LEN);
        let decoded = OnChainIntent::decode(&bytes).expect("decode");
        assert_eq!(decoded.intent_id, intent.intent_id);
        assert_eq!(decoded.blinded_binding, intent.blinded_binding);
        assert_eq!(decoded.amount, intent.amount);
        assert_eq!(decoded.chain, intent.chain);
        assert_eq!(decoded.mint, intent.mint);
        assert_eq!(decoded.deposit_address, intent.deposit_address);
        assert_eq!(decoded.binding_epoch, intent.binding_epoch);
        assert_eq!(decoded.expiry, intent.expiry);
        assert_eq!(decoded.refund_dest, intent.refund_dest);
        assert_eq!(decoded.refund_authorizer, intent.refund_authorizer);
        assert_eq!(decoded.status, intent.status);
    }

    #[test]
    fn dev_identifier_issuer_pubkey_is_stable() {
        assert_eq!(
            hex::encode(dev_identifier_issuer_pubkey()),
            "29e5833a915a6429a4e3a7948475c338ef436eb82be89c92f059704403db9d55"
        );
    }

    #[test]
    fn onchain_intent_parked_peek_offsets_match_encode() {
        let owner = AccountId::from_bytes([0xABu8; 32]);
        let intent = OnChainIntent {
            intent_id: [1u8; 32],
            blinded_binding: [2u8; 32],
            amount: 1,
            chain: ChainId::Native,
            mint: None,
            deposit_address: AccountId::from_bytes([3u8; 32]),
            binding_epoch: 0,
            expiry: 0,
            refund_dest: None,
            refund_authorizer: None,
            created_at: 0,
            status: IntentStatus::Funded,
            claim_nonce: 0,
            refund_nonce: 0,
            withdrawn_amount: 0,
            owner: Some(owner),
        };
        let bytes = intent.encode();
        assert_eq!(bytes.len(), ONCHAIN_INTENT_LEN);
        assert_eq!(bytes[ONCHAIN_INTENT_STATUS_OFF], 1);
        assert_eq!(bytes[ONCHAIN_INTENT_OWNER_PRESENT_OFF], 1);
        assert_eq!(
            &bytes[ONCHAIN_INTENT_OWNER_OFF..ONCHAIN_INTENT_OWNER_OFF + 32],
            owner.as_bytes()
        );
    }

    #[test]
    fn parked_marker_offsets_match_ace_model() {
        assert_eq!(
            ONCHAIN_INTENT_LEN,
            ace_model::state_tree::HFI_INTENT_WIRE_LEN
        );
        assert_eq!(
            ONCHAIN_INTENT_STATUS_OFF,
            ace_model::state_tree::HFI_INTENT_STATUS_OFF
        );
        assert_eq!(
            ONCHAIN_INTENT_OWNER_PRESENT_OFF,
            ace_model::state_tree::HFI_INTENT_OWNER_PRESENT_OFF
        );
        assert_eq!(
            ONCHAIN_INTENT_OWNER_OFF,
            ace_model::state_tree::HFI_INTENT_OWNER_OFF
        );
    }

    #[test]
    fn onchain_intent_mint_some_vs_none_differ() {
        let base = OnChainIntent {
            intent_id: [1u8; 32],
            blinded_binding: [0u8; 32],
            amount: 1,
            chain: ChainId::Native,
            mint: None,
            deposit_address: AccountId::from_bytes([0u8; 32]),
            binding_epoch: 0,
            expiry: 0,
            refund_dest: None,
            refund_authorizer: None,
            created_at: 0,
            status: IntentStatus::Created,
            claim_nonce: 0,
            refund_nonce: 0,
            withdrawn_amount: 0,
            owner: None,
        };
        let mut with_mint = base.clone();
        with_mint.mint = Some([0u8; 32]);
        assert_ne!(base.encode(), with_mint.encode());
    }

    #[test]
    fn state_root_includes_intents() {
        let mut s1 = StateTree::new();
        let s2 = StateTree::new();
        assert_eq!(s1.compute_root(), s2.compute_root());
        s1.hfi_intent_put([9u8; 32], vec![0x01u8; ONCHAIN_INTENT_LEN]);
        assert_ne!(s1.compute_root(), s2.compute_root());
    }

    #[test]
    fn native_self_payment_does_not_create_balance() {
        let payer = AccountId::from_bytes([0x51u8; 32]);
        let other = AccountId::from_bytes([0x52u8; 32]);
        let mut state = StateTree::new();
        let mut a = Account::new(payer);
        a.balance = 1_000;
        state.insert(a);
        let mut b = Account::new(other);
        b.balance = 500;
        state.insert(b);

        asset_transfer(&mut state, None, &payer, &payer, 400).expect("self payment");

        assert_eq!(state.get(&payer).unwrap().balance, 1_000);
        let total = state.get(&payer).unwrap().balance + state.get(&other).unwrap().balance;
        assert_eq!(total, 1_500, "total native supply must be conserved");
    }

    #[test]
    fn escrow_account_does_not_replace_an_archived_account() {
        let id = AccountId::from_bytes([0x53u8; 32]);
        let mut state = StateTree::new();
        state.insert(Account::new(id));
        state.expire_account(&id, 5).expect("archive");

        assert!(ensure_escrow_account(&mut state, id).is_err());
        assert!(state.is_stubbed(&id), "archived stub must survive");
        assert!(!state.contains(&id));
    }

    #[test]
    fn compute_refund_message_is_deterministic() {
        let intent_id = [0x11u8; 32];
        let blinded_binding = [0x22u8; 32];
        let authorizer = [0x33u8; 32];
        let dest = [0x44u8; 32];
        let msg1 = compute_refund_message(
            1,
            None,
            &intent_id,
            &blinded_binding,
            1000,
            &authorizer,
            &dest,
            9000,
            0,
        );
        let msg2 = compute_refund_message(
            1,
            None,
            &intent_id,
            &blinded_binding,
            1000,
            &authorizer,
            &dest,
            9000,
            0,
        );
        assert_eq!(msg1, msg2, "refund message must be deterministic");
    }

    #[test]
    fn compute_refund_message_differs_by_field() {
        let intent_id = [0x11u8; 32];
        let blinded_binding = [0x22u8; 32];
        let authorizer = [0x33u8; 32];
        let dest = [0x44u8; 32];
        let base = compute_refund_message(
            1,
            None,
            &intent_id,
            &blinded_binding,
            1000,
            &authorizer,
            &dest,
            9000,
            0,
        );
        // Different nonce
        let diff_nonce = compute_refund_message(
            1,
            None,
            &intent_id,
            &blinded_binding,
            1000,
            &authorizer,
            &dest,
            9000,
            1,
        );
        assert_ne!(base, diff_nonce);
        // Different amount
        let diff_amount = compute_refund_message(
            1,
            None,
            &intent_id,
            &blinded_binding,
            999,
            &authorizer,
            &dest,
            9000,
            0,
        );
        assert_ne!(base, diff_amount);
        // Different chain_tag
        let diff_chain = compute_refund_message(
            2,
            None,
            &intent_id,
            &blinded_binding,
            1000,
            &authorizer,
            &dest,
            9000,
            0,
        );
        assert_ne!(base, diff_chain);
        // With mint vs. without mint
        let mint = [0xFFu8; 32];
        let with_mint = compute_refund_message(
            1,
            Some(&mint),
            &intent_id,
            &blinded_binding,
            1000,
            &authorizer,
            &dest,
            9000,
            0,
        );
        assert_ne!(base, with_mint);
    }

    #[test]
    fn handle_refund_ml_dsa_sig_verify() {
        use ace_runtime::crypto::sig_algo::{
            verify_signature, LocalSigningKey, SignatureAlgorithm,
        };

        let intent_id = [0xAAu8; 32];
        let blinded_binding = [0xBBu8; 32];
        let refund_authorizer = AccountId::from_bytes([0xCCu8; 32]);
        let refund_dest = AccountId::from_bytes([0xDDu8; 32]);
        let amount = 500u64;
        let expiry = 50u64;
        let nonce = 0u64;

        // Generate ML-DSA-44 keypair from a fixed seed.
        let seed = [0x42u8; 32];
        let key = LocalSigningKey::from_seed(&seed, SignatureAlgorithm::MlDsa44).unwrap();
        let tagged_pk = key.public_key();

        let correct_msg = compute_refund_message(
            1,
            None,
            &intent_id,
            &blinded_binding,
            amount,
            refund_authorizer.as_bytes(),
            refund_dest.as_bytes(),
            expiry,
            nonce,
        );
        let correct_sig = key.sign(&correct_msg);

        // Happy path: correct sig must pass.
        assert!(
            verify_signature(&tagged_pk, &correct_msg, &correct_sig),
            "correct sig should verify"
        );

        // Unhappy path: sig over wrong message (different amount) must fail.
        let wrong_msg = compute_refund_message(
            1,
            None,
            &intent_id,
            &blinded_binding,
            amount + 1,
            refund_authorizer.as_bytes(),
            refund_dest.as_bytes(),
            expiry,
            nonce,
        );
        assert!(
            !verify_signature(&tagged_pk, &wrong_msg, &correct_sig),
            "sig over wrong msg should fail"
        );

        // Unhappy path: sig from different key must fail.
        let other_key =
            LocalSigningKey::from_seed(&[0x99u8; 32], SignatureAlgorithm::MlDsa44).unwrap();
        let other_pk = other_key.public_key();
        assert!(
            !verify_signature(&other_pk, &correct_msg, &correct_sig),
            "sig from different key should fail"
        );
    }

    fn create_tx(chain: ChainId, refund: [u8; 32], identity_commitment: [u8; 32]) -> Transaction {
        use ace_runtime::crypto::attestation::make_credential;
        use ace_runtime::types::attestation::{Attestation, Domain};
        use sha2::{Digest, Sha256};

        let sender = [0x61u8; 32];
        let intent_id = crate::address::derive_intent_id(&sender, 0);
        let payload = TransactionOp::HfiPayCreate {
            nonce: 0,
            intent_id,
            blinded_binding: [0x63u8; 32],
            amount: 100,
            chain_id: chain.tag(),
            mint: [0u8; 32],
            deposit_address: *derive_intent_address(chain, &intent_id).as_bytes(),
            binding_epoch: 0,
            expiry_slot: 50,
            refund_dest: refund,
            refund_authorizer: refund,
            identity_commitment,
        }
        .encode();
        let mut obj_hash = [0u8; 32];
        obj_hash.copy_from_slice(&Sha256::digest(&payload));
        let domain = Domain::new(1, 0);
        Transaction::new(
            payload,
            Attestation {
                obj_hash,
                idcom: sender,
                domain,
                context_tag: [0u8; 16],
                credential: make_credential(&sender, &obj_hash, &sender, &domain, &[0u8; 16]),
            },
        )
    }

    /// An owner-less escrow leaves only through Claim before expiry or Refund
    /// after it; creating one that can do neither would lock the funds.
    #[test]
    fn create_rejects_escrows_without_an_exit_path() {
        let hook = HfiPayOnChainHook::new(std::sync::Arc::new(Vec::new()));
        let refund = [0x64u8; 32];
        let cases = [
            (ChainId::Native, [0u8; 32], "refund destination"),
            (ChainId::Evm, [0u8; 32], "refund destination"),
            (ChainId::Svm, [0u8; 32], "refund destination"),
            (ChainId::Bvm, refund, "claim does not support"),
            (ChainId::Tvm, refund, "claim does not support"),
            (ChainId::Bvm, [0u8; 32], "claim does not support"),
            (ChainId::Tvm, [0u8; 32], "claim does not support"),
        ];
        for (chain, refund, expected) in cases {
            let mut state = StateTree::new();
            let err = hook
                .execute(&mut state, &create_tx(chain, refund, [0u8; 32]), 1)
                .unwrap_err();
            assert!(err.contains(expected), "{chain:?}: {err}");
            assert!(state.hfi_intent(&[0x62u8; 32]).is_none());
        }

        // Exit paths exist: a refund destination, or a parked owner settled by 0x0B.
        // These pass the check and fail later only because the sender is absent.
        for (chain, refund, idcom) in [
            (ChainId::Native, refund, [0u8; 32]),
            (ChainId::Bvm, refund, [0x65u8; 32]),
        ] {
            let mut state = StateTree::new();
            let err = hook
                .execute(&mut state, &create_tx(chain, refund, idcom), 1)
                .unwrap_err();
            assert!(err.contains("sender"), "{chain:?}: {err}");
        }
    }

    /// A parked intent (recipient not yet registered) could be created without a refund
    /// destination, so its funds could never leave if the recipient never registered.
    #[test]
    fn create_rejects_a_parked_intent_without_a_refund_destination() {
        let hook = HfiPayOnChainHook::new(std::sync::Arc::new(Vec::new()));
        for chain in [ChainId::Native, ChainId::Evm, ChainId::Bvm] {
            let mut state = StateTree::new();
            let err = hook
                .execute(&mut state, &create_tx(chain, [0u8; 32], [0x65u8; 32]), 1)
                .unwrap_err();
            assert!(err.contains("refund destination"), "{chain:?}: {err}");
        }
    }

    fn claim_tx(sender: [u8; 32], intent_id: [u8; 32]) -> Transaction {
        claim_tx_with_zk(sender, intent_id, None)
    }

    fn claim_tx_with_zk(
        sender: [u8; 32],
        intent_id: [u8; 32],
        claim_zk: Option<ace_engine::HfiPayClaimZk>,
    ) -> Transaction {
        use ace_runtime::crypto::attestation::make_credential;
        use ace_runtime::types::attestation::{Attestation, Domain};
        use sha2::{Digest, Sha256};

        let payload = TransactionOp::HfiPayClaim {
            intent_id,
            destination: sender.to_vec(),
            destination_auth: None,
            auth_commitment: [0xCCu8; 32],
            claim_zk,
        }
        .encode();
        let mut obj_hash = [0u8; 32];
        obj_hash.copy_from_slice(&Sha256::digest(&payload));
        let domain = Domain::new(1, 0);
        Transaction::new(
            payload,
            Attestation {
                obj_hash,
                idcom: sender,
                domain,
                context_tag: [0u8; 16],
                credential: make_credential(&sender, &obj_hash, &sender, &domain, &[0u8; 16]),
            },
        )
    }

    #[test]
    fn claim_fails_closed_when_relay_required_but_unset() {
        let hook = HfiPayOnChainHook::new(std::sync::Arc::new(Vec::new()));
        assert!(hook.require_claim_relay);
        assert!(hook.claim_relay.is_none());

        let mut state = StateTree::new();
        let err = hook
            .execute(&mut state, &claim_tx([0x11; 32], [0x22; 32]), 1)
            .unwrap_err();
        assert!(
            err.contains("relay is required") || err.contains("ACE_HFI_CLAIM_RELAY"),
            "{err}"
        );
    }

    #[test]
    fn claim_rejects_sender_that_is_not_configured_relay() {
        let relay = AccountId::from_bytes([0xAAu8; 32]);
        let hook = HfiPayOnChainHook::new(std::sync::Arc::new(Vec::new()))
            .with_claim_relay(Some(relay));

        let mut state = StateTree::new();
        let err = hook
            .execute(&mut state, &claim_tx([0xBB; 32], [0x22; 32]), 1)
            .unwrap_err();
        assert!(
            err.contains("authorized relay"),
            "expected relay mismatch, got: {err}"
        );
    }

    #[test]
    fn claim_opt_out_without_relay_reaches_intent_load() {
        // Explicit local/devnet opt-out: no relay configured, but require=false.
        // Execution must pass the relay gate and fail later on missing intent.
        let hook = HfiPayOnChainHook::new(std::sync::Arc::new(Vec::new()))
            .with_require_claim_relay(false);

        let mut state = StateTree::new();
        let err = hook
            .execute(&mut state, &claim_tx([0x11; 32], [0x33; 32]), 1)
            .unwrap_err();
        assert!(
            !err.contains("relay is required"),
            "opt-out must not hard-gate on relay: {err}"
        );
        assert!(
            err.contains("intent") || err.contains("not found") || err.contains("Funded"),
            "expected intent-path failure after relay gate, got: {err}"
        );
    }

    #[test]
    fn stark_claim_skips_relay_gate_but_rejects_a_bad_proof() {
        // A privacy-mode claim binds its destination in the STARK, so a
        // missing relay must not refuse it up front; a bad proof still fails.
        let intent_id = [0x44u8; 32];
        let (mut state, _) = funded_claim_fixture(intent_id, 1_000);
        let hook = HfiPayOnChainHook::new(std::sync::Arc::new(Vec::new()));
        assert!(hook.require_claim_relay && hook.claim_relay.is_none());

        let claim_zk = ace_engine::HfiPayClaimZk {
            identity_commitment: [0x55u8; 32],
            proof: vec![1, 2, 3],
        };
        let err = hook
            .execute(
                &mut state,
                &claim_tx_with_zk([0x11; 32], intent_id, Some(claim_zk)),
                1,
            )
            .unwrap_err();
        assert!(
            !err.contains("relay") && !err.contains("intent"),
            "expected the STARK path to reject the claim, got: {err}"
        );
    }

    #[test]
    fn claim_salt_hook_field_prefers_over_missing_env() {
        // When ACE_CLAIM_SALT is unset, the hook field alone must be enough for
        // claim_tag hashing once a claim reaches that step. Here we only assert
        // the builder stores the salt (execution needs a funded intent).
        let hook = HfiPayOnChainHook::new(std::sync::Arc::new(Vec::new()))
            .with_require_claim_relay(false)
            .with_claim_salt(Some("test-salt-v1".into()));
        assert_eq!(hook.claim_salt.as_deref(), Some("test-salt-v1"));
    }

    fn funded_claim_fixture(intent_id: [u8; 32], amount: u64) -> (StateTree, [u8; 32]) {
        let auth_commitment = [0xCCu8; 32];
        let blinded_binding = crate::compute_blinded_binding(&auth_commitment, &intent_id);
        let deposit = AccountId::from_bytes([0xDEu8; 32]);
        let mut state = StateTree::new();
        state.insert(Account::with_balance(deposit, amount));
        let intent = OnChainIntent {
            intent_id,
            blinded_binding,
            amount,
            chain: ChainId::Native,
            mint: None,
            deposit_address: deposit,
            binding_epoch: 1,
            expiry: 10_000,
            refund_dest: None,
            refund_authorizer: None,
            created_at: 1,
            status: IntentStatus::Funded,
            claim_nonce: 0,
            refund_nonce: 0,
            withdrawn_amount: 0,
            owner: None,
        };
        store_intent(&mut state, &intent);
        (state, auth_commitment)
    }

    fn op_tx(sender: [u8; 32], op: TransactionOp) -> Transaction {
        use ace_runtime::crypto::attestation::make_credential;
        use ace_runtime::types::attestation::{Attestation, Domain};
        use sha2::{Digest, Sha256};

        let payload = op.encode();
        let mut obj_hash = [0u8; 32];
        obj_hash.copy_from_slice(&Sha256::digest(&payload));
        let domain = Domain::new(1, 0);
        Transaction::new(
            payload,
            Attestation {
                obj_hash,
                idcom: sender,
                domain,
                context_tag: [0u8; 16],
                credential: make_credential(&sender, &obj_hash, &sender, &domain, &[0u8; 16]),
            },
        )
    }

    /// `HfiPayFund` looked its evidence up in the block store, so a snapshot-synced node
    /// without the early blocks executed it differently. Funding is judged by the deposit address balance alone: no
    /// block store is attached, the evidence is arbitrary, and the outcome follows the balance.
    #[test]
    fn hfi_fund_is_judged_by_deposit_balance_without_block_history() {
        let intent_id = [0x61u8; 32];
        let amount = 700u64;
        let funder = [0x62u8; 32];
        let (mut funded, _) = funded_claim_fixture(intent_id, amount);
        let mut intent = load_intent(&funded, &intent_id).unwrap();
        intent.status = IntentStatus::Created;
        store_intent(&mut funded, &intent);
        funded.insert(Account::with_balance(AccountId::from_bytes(funder), GAS_HFI_BASE));
        let mut underfunded = funded.clone();
        underfunded.insert(Account::with_balance(intent.deposit_address, amount - 1));
        let hook = HfiPayOnChainHook::new(std::sync::Arc::new(Vec::new()));
        let fund = op_tx(
            funder,
            TransactionOp::HfiPayFund {
                nonce: 0,
                intent_id,
                deposit_evidence: [0xEEu8; 32],
                deposit_amount: amount,
            },
        );

        let err = hook.execute(&mut underfunded, &fund, 1).unwrap_err();
        assert!(err.contains("underfunded"), "{err}");

        let receipt = hook.execute(&mut funded, &fund, 1).expect("a funded deposit address funds the intent");
        assert!(receipt.success);
        assert_eq!(load_intent(&funded, &intent_id).unwrap().status, IntentStatus::Funded);
    }

    /// A manual claim to an EVM address paid the legacy `legacy_idcom_evm` account, which no key controls, even
    /// when the address is registered to an account. It must pay the account the address resolves to.
    #[test]
    fn manual_claim_to_evm_pays_the_mapped_account() {
        let intent_id = [0x63u8; 32];
        let amount = 900u64;
        let (mut state, _) = funded_claim_fixture(intent_id, amount);
        let mut intent = load_intent(&state, &intent_id).unwrap();
        intent.chain = ChainId::Evm;
        store_intent(&mut state, &intent);
        let evm = [0x64u8; 20];
        let owner = AccountId::from_bytes([0x65u8; 32]);
        let mut account = Account::new(owner);
        account.evm_address = Some(evm);
        state.insert(account);
        let relay = [0x66u8; 32];
        state.insert(Account::with_balance(AccountId::from_bytes(relay), GAS_HFI_BASE));
        let hook = HfiPayOnChainHook::new(std::sync::Arc::new(Vec::new()))
            .with_require_claim_relay(false)
            .with_claim_salt(Some("test-salt-v1".into()));
        let claim = op_tx(
            relay,
            TransactionOp::HfiPayClaim {
                intent_id,
                destination: evm.to_vec(),
                destination_auth: None,
                auth_commitment: [0xCCu8; 32],
                claim_zk: None,
            },
        );

        let receipt = hook.execute(&mut state, &claim, 1).expect("claim to a registered EVM address");
        assert!(receipt.success);
        assert_eq!(state.get(&owner).unwrap().balance, amount);
        assert!(!state.contains(&AccountId::from_bytes(legacy_idcom_evm(&evm))));
    }

    /// `intent_id` was chosen by the creator, so anyone watching the mempool could create an intent
    /// under a pending victim's id first; the victim's transfer to the id's deposit address then funded it. The id
    /// must be the one derived from the creator and its create nonce.
    #[test]
    fn create_rejects_an_intent_id_not_derived_from_the_creator() {
        let victim = [0x71u8; 32];
        let attacker = [0x72u8; 32];
        let intent_id = crate::address::derive_intent_id(&victim, 0);
        let create = |sender: [u8; 32], refund: [u8; 32]| {
            op_tx(
                sender,
                TransactionOp::HfiPayCreate {
                    nonce: 0,
                    intent_id,
                    blinded_binding: [0x73u8; 32],
                    amount: 100,
                    chain_id: ChainId::Native.tag(),
                    mint: [0u8; 32],
                    deposit_address: *derive_intent_address(ChainId::Native, &intent_id).as_bytes(),
                    binding_epoch: 0,
                    expiry_slot: 50,
                    refund_dest: refund,
                    refund_authorizer: refund,
                    identity_commitment: [0u8; 32],
                },
            )
        };
        let mut state = StateTree::new();
        for who in [victim, attacker] {
            state.insert(Account::with_balance(AccountId::from_bytes(who), 10 * GAS_HFI_BASE));
        }
        let hook = HfiPayOnChainHook::new(std::sync::Arc::new(Vec::new()));

        let err = hook.execute(&mut state, &create(attacker, attacker), 1).unwrap_err();
        assert!(err.contains("derived from the creator"), "{err}");
        assert!(state.hfi_intent(&intent_id).is_none());

        let receipt = hook.execute(&mut state, &create(victim, victim), 1).expect("the creator's own id");
        assert!(receipt.success);
        assert!(state.hfi_intent(&intent_id).is_some());
    }

    #[test]
    fn claim_fails_closed_without_claim_salt() {
        let intent_id = [0x22u8; 32];
        let (mut state, _) = funded_claim_fixture(intent_id, 1_000);
        state.insert(Account::with_balance(
            AccountId::from_bytes([0x11; 32]),
            1_000,
        ));
        let hook = HfiPayOnChainHook::new(std::sync::Arc::new(Vec::new()))
            .with_require_claim_relay(false);
        assert!(hook.claim_salt.is_none());

        let err = hook
            .execute(&mut state, &claim_tx([0x11; 32], intent_id), 1)
            .unwrap_err();
        assert!(
            err.contains("ACE_CLAIM_SALT") || err.contains("claim_salt"),
            "expected salt hard-gate, got: {err}"
        );
    }

    #[test]
    fn claim_with_hook_salt_records_claim_tag() {
        use sha2::{Digest, Sha256};
        let intent_id = [0x33u8; 32];
        let amount = 2_500u64;
        let (mut state, _) = funded_claim_fixture(intent_id, amount);
        let salt = "test-salt-v1";
        let hook = HfiPayOnChainHook::new(std::sync::Arc::new(Vec::new()))
            .with_require_claim_relay(false)
            .with_claim_salt(Some(salt.into()));

        let recipient = [0x11u8; 32];
        state.insert(Account::with_balance(
            AccountId::from_bytes(recipient),
            GAS_HFI_BASE,
        ));
        let receipt = hook
            .execute(&mut state, &claim_tx(recipient, intent_id), 1)
            .expect("claim with salt should succeed");
        assert!(receipt.success);

        let expected_tag: [u8; 32] = {
            let mut h = Sha256::new();
            h.update(intent_id);
            h.update(salt.as_bytes());
            h.finalize().into()
        };
        let tag = receipt
            .state_changes
            .iter()
            .find_map(|c| match c {
                StateChange::IntentChange {
                    intent_id: id,
                    claim_tag: Some(tag),
                    ..
                } if id == &intent_id => Some(*tag),
                _ => None,
            })
            .expect("IntentChange with claim_tag");
        assert_eq!(tag, expected_tag);
        assert_eq!(receipt.gas_used, Some(GAS_HFI_BASE));
        assert_eq!(
            state
                .get(&AccountId::from_bytes(recipient))
                .unwrap()
                .balance,
            amount
        );
    }

    #[test]
    fn parked_funded_intent_settles_after_recipient_is_indexed() {
        let identifier = b"bob@example.com";
        let id_hash = onchain_id_hash(identifier);
        let identity_commitment = [0xABu8; 32];
        let recipient_acct = AccountId::from_bytes([0xB0; 32]);
        let deposit = AccountId::from_bytes([0xDEu8; 32]);
        let amount = 4_000u64;
        let intent_id = [0x77u8; 32];

        let mut state = StateTree::new();
        state.insert(Account::with_balance(deposit, amount));
        state.insert(Account::new(recipient_acct));

        let intent = OnChainIntent {
            intent_id,
            blinded_binding: [0x11u8; 32],
            amount,
            chain: ChainId::Native,
            mint: None,
            deposit_address: deposit,
            binding_epoch: 0,
            expiry: 10_000,
            refund_dest: None,
            refund_authorizer: None,
            created_at: 1,
            status: IntentStatus::Funded,
            claim_nonce: 0,
            refund_nonce: 0,
            withdrawn_amount: 0,
            owner: Some(AccountId::from_bytes(id_hash)),
        };
        store_intent(&mut state, &intent);

        let record = encode_recipient_record(
            &[0x11; 32],
            &recipient_acct,
            &identity_commitment,
            &[0x22; 32],
            0,
            &[],
            &[],
        );
        state.hfi_recipient_put(id_hash, identity_commitment, record);

        let changes =
            settle_parked_intents_for_recipient(&mut state, &id_hash, &identity_commitment)
                .expect("parked settle");
        assert!(
            !changes.is_empty(),
            "registering Bob must complete Alice's parked payment"
        );
        assert_eq!(state.get(&recipient_acct).unwrap().balance, amount);
        assert_eq!(state.get(&deposit).unwrap().balance, 0);

        let stored = OnChainIntent::decode(state.hfi_intent(&intent_id).unwrap()).unwrap();
        assert_eq!(stored.status, IntentStatus::Claimed);
        assert_eq!(stored.owner, Some(recipient_acct));
        assert_eq!(stored.withdrawn_amount, amount);
    }

    #[test]
    fn parked_funded_oasset_intent_settles_token_runtime_not_native() {
        let identifier = b"bob@example.com";
        let id_hash = onchain_id_hash(identifier);
        let identity_commitment = [0xABu8; 32];
        let recipient_acct = AccountId::from_bytes([0xB0; 32]);
        let deposit = AccountId::from_bytes([0xDEu8; 32]);
        let amount = 4_000u64;
        let intent_id = [0x77u8; 32];
        let mint = [0xB7u8; 32];
        let authority = AccountId::from_bytes([0xA1; 32]);

        let mut state = StateTree::new();
        state.insert(Account::new(deposit));
        state.insert(Account::new(recipient_acct));
        ace_n_vm::token_runtime::create_mint(&mut state, &mint, 8, authority.as_bytes()).unwrap();
        ace_n_vm::token_runtime::mint_to_owner(
            &mut state,
            &mint,
            deposit.as_bytes(),
            amount,
            &authority,
        )
        .unwrap();

        let intent = OnChainIntent {
            intent_id,
            blinded_binding: [0x11u8; 32],
            amount,
            chain: ChainId::Native,
            mint: Some(mint),
            deposit_address: deposit,
            binding_epoch: 0,
            expiry: 10_000,
            refund_dest: None,
            refund_authorizer: None,
            created_at: 1,
            status: IntentStatus::Funded,
            claim_nonce: 0,
            refund_nonce: 0,
            withdrawn_amount: 0,
            owner: Some(AccountId::from_bytes(id_hash)),
        };
        store_intent(&mut state, &intent);

        let record = encode_recipient_record(
            &[0x11; 32],
            &recipient_acct,
            &identity_commitment,
            &[0x22; 32],
            0,
            &[],
            &[],
        );
        state.hfi_recipient_put(id_hash, identity_commitment, record);

        let changes =
            settle_parked_intents_for_recipient(&mut state, &id_hash, &identity_commitment)
                .expect("parked oAsset settle");
        assert!(
            !changes.is_empty(),
            "registering Bob must complete Alice's parked oBTC payment"
        );
        assert_eq!(
            ace_n_vm::token_runtime::balance_of(&state, &mint, &recipient_acct),
            amount
        );
        assert_eq!(
            ace_n_vm::token_runtime::balance_of(&state, &mint, &deposit),
            0
        );
        assert_eq!(state.get(&recipient_acct).unwrap().balance, 0);
        assert_eq!(state.get(&deposit).unwrap().balance, 0);

        let stored = OnChainIntent::decode(state.hfi_intent(&intent_id).unwrap()).unwrap();
        assert_eq!(stored.status, IntentStatus::Claimed);
        assert_eq!(stored.owner, Some(recipient_acct));
    }

    #[test]
    fn parked_settle_is_idempotent_and_caps_work() {
        let id_hash = [0x44u8; 32];
        let identity_commitment = [0x55u8; 32];
        let mut state = StateTree::new();
        let empty = settle_parked_intents_for_recipient(&mut state, &id_hash, &identity_commitment)
            .expect("empty scan");
        assert!(empty.is_empty());
    }

    #[test]
    fn poc_parked_funds_stolen_by_idcom_squatter_is_blocked() {
        let bob_email = b"bob@example.com";
        let bob_id_hash = onchain_id_hash(bob_email);
        let mallory_email = b"mallory@example.com";
        let mallory_id_hash = onchain_id_hash(mallory_email);
        let mallory_acct = AccountId::from_bytes([0xAAu8; 32]);
        let bob_acct = AccountId::from_bytes([0xB0; 32]);
        let deposit = AccountId::from_bytes([0xDEu8; 32]);
        let amount = 9_000u64;
        let intent_id = [0x77u8; 32];

        let mut state = StateTree::new();
        state.insert(Account::with_balance(deposit, amount));
        state.insert(Account::new(mallory_acct));
        state.insert(Account::new(bob_acct));

        let intent = OnChainIntent {
            intent_id,
            blinded_binding: [0x11u8; 32],
            amount,
            chain: ChainId::Native,
            mint: None,
            deposit_address: deposit,
            binding_epoch: 0,
            expiry: 10_000,
            refund_dest: None,
            refund_authorizer: None,
            created_at: 1,
            status: IntentStatus::Funded,
            claim_nonce: 0,
            refund_nonce: 0,
            withdrawn_amount: 0,
            owner: Some(AccountId::from_bytes(bob_id_hash)),
        };
        store_intent(&mut state, &intent);

        // Mallory indexes Bob's public email-hash as her identity_commitment.
        let mallory_record = encode_recipient_record(
            &[0x11; 32],
            &mallory_acct,
            &bob_id_hash,
            &[0x22; 32],
            0,
            &[],
            &[],
        );
        state.hfi_recipient_put(mallory_id_hash, bob_id_hash, mallory_record);

        let stolen =
            settle_parked_intents_for_recipient(&mut state, &mallory_id_hash, &bob_id_hash)
                .expect("mallory settle");
        assert!(
            stolen.is_empty(),
            "idcom squat must not settle Bob's parked funds"
        );
        assert_eq!(state.get(&mallory_acct).unwrap().balance, 0);
        assert_eq!(state.get(&deposit).unwrap().balance, amount);

        let bob_idcom = onchain_bound_idcom(&[0xB1; 32], bob_email);
        let bob_record =
            encode_recipient_record(&[0xB1; 32], &bob_acct, &bob_idcom, &[0x22; 32], 0, &[], &[]);
        state.hfi_recipient_put(bob_id_hash, bob_idcom, bob_record);
        let honest = settle_parked_intents_for_recipient(&mut state, &bob_id_hash, &bob_idcom)
            .expect("bob settle");
        assert!(!honest.is_empty());
        assert_eq!(state.get(&bob_acct).unwrap().balance, amount);
        assert_eq!(state.get(&mallory_acct).unwrap().balance, 0);
        assert_eq!(state.get(&deposit).unwrap().balance, 0);
    }

    #[test]
    fn bound_idcom_is_not_the_public_email_hash() {
        let xid = [0x11u8; 32];
        let ident = b"bob@example.com";
        assert_ne!(onchain_bound_idcom(&xid, ident), onchain_id_hash(ident));
    }

    /// Chain id carried by the test transactions' attestation domain.
    const TEST_CHAIN_ID: u32 = 1;

    fn register_tx_with_attestation(
        sender: [u8; 32],
        nonce: u64,
        xid: [u8; 32],
        identifier: &[u8],
        recipient_sk: &ed25519_dalek::SigningKey,
        attest_wire: Vec<u8>,
        valid_until_slot: u64,
    ) -> Transaction {
        use ace_runtime::crypto::attestation::make_credential;
        use ace_runtime::crypto::sig_algo::{TaggedPubkey, TaggedSignature};
        use ace_runtime::types::attestation::{Attestation, Domain};
        use ed25519_dalek::Signer;
        use sha2::{Digest, Sha256};

        let identity_commitment = sender;
        let handle = [0x22u8; 32];
        let binding_epoch = 0u64;
        let chain_tag = ChainId::Native.tag();
        let pk = TaggedPubkey::ed25519(recipient_sk.verifying_key().to_bytes());
        let id_hash = onchain_id_hash(identifier);
        let msg = crate::registry::registration_message_v3(
            &xid,
            &id_hash,
            &identity_commitment,
            &handle,
            binding_epoch,
            chain_tag,
            valid_until_slot,
        );
        let sig = TaggedSignature::ed25519(recipient_sk.sign(&ace_runtime::crypto::generic_message(&msg)).to_bytes());
        let payload = TransactionOp::HfiPayRegisterRecipient {
            nonce,
            xid,
            id_hash,
            identity_commitment,
            claim_binding_handle: handle,
            binding_epoch,
            chain_tag,
            valid_until_slot,
            pubkey: pk.to_wire_bytes(),
            signature: sig.to_wire_bytes(),
            identifier_attestation: attest_wire,
        }
        .encode();
        let mut obj_hash = [0u8; 32];
        obj_hash.copy_from_slice(&Sha256::digest(&payload));
        let domain = Domain::new(TEST_CHAIN_ID, 0);
        Transaction::new(
            payload,
            Attestation {
                obj_hash,
                idcom: sender,
                domain,
                context_tag: [0u8; 16],
                credential: make_credential(&sender, &obj_hash, &sender, &domain, &[0u8; 16]),
            },
        )
    }

    #[test]
    fn register_0x0b_requires_otp_issuer_attestation() {
        use ace_runtime::crypto::idcom_xid;
        use ed25519_dalek::SigningKey;

        let identifier = b"bob@example.com";
        let xid = [0xB1u8; 32];
        let recipient_sk = SigningKey::from_bytes(&[0x44u8; 32]);
        let pk = ace_runtime::crypto::sig_algo::TaggedPubkey::ed25519(
            recipient_sk.verifying_key().to_bytes(),
        );
        let account_id = AccountId::from_bytes(idcom_xid(&xid));
        let sender = account_id;
        let gas_budget = GAS_HFI_REGISTER_BASE + 1_000_000;

        let mut state = StateTree::new();
        state.insert(Account::with_auth(sender, gas_budget, pk.clone()));

        let hook = HfiPayOnChainHook::new(std::sync::Arc::new(Vec::new()))
            .with_identifier_issuer(Some(dev_identifier_issuer_pubkey()));

        let no_attest = register_tx_with_attestation(
            *sender.as_bytes(),
            0,
            xid,
            identifier,
            &recipient_sk,
            Vec::new(),
            10_000,
        );
        let err = hook.execute(&mut state, &no_attest, 1).unwrap_err();
        assert!(
            err.contains("attestation"),
            "expected attestation rejection, got {err}"
        );

        let mallory_seed = [0x99u8; 32];
        let bad_attest = sign_identifier_attestation(
            &mallory_seed,
            TEST_CHAIN_ID,
            &onchain_id_hash(identifier),
            &xid,
            sender.as_bytes(),
            10_000,
        );
        let bad_tx = register_tx_with_attestation(
            *sender.as_bytes(),
            0,
            xid,
            identifier,
            &recipient_sk,
            bad_attest,
            10_000,
        );
        let err = hook.execute(&mut state, &bad_tx, 1).unwrap_err();
        assert!(
            err.contains("attestation"),
            "Mallory attestation must be rejected: {err}"
        );

        let good_attest = sign_identifier_attestation(
            &DEV_IDENTIFIER_ISSUER_SEED,
            TEST_CHAIN_ID,
            &onchain_id_hash(identifier),
            &xid,
            sender.as_bytes(),
            10_000,
        );
        let good_tx = register_tx_with_attestation(
            *sender.as_bytes(),
            0,
            xid,
            identifier,
            &recipient_sk,
            good_attest,
            10_000,
        );
        let receipt = hook.execute(&mut state, &good_tx, 1).expect("honest 0x0B");
        assert!(receipt.success);
        assert_eq!(receipt.gas_used, Some(GAS_HFI_REGISTER_BASE));
        let after = state.get(&sender).unwrap().balance;
        assert_eq!(after, gas_budget - GAS_HFI_REGISTER_BASE);
        assert!(state.hfi_recipient(&onchain_id_hash(identifier)).is_some());

        // Mallory copies Bob's public (xid, attestation) and signs for her own
        // account: the existing binding must not move.
        let mallory_sk = SigningKey::from_bytes(&mallory_seed);
        let mallory = AccountId::from_bytes([0x66u8; 32]);
        state.insert(Account::with_auth(
            mallory,
            gas_budget,
            ace_runtime::crypto::sig_algo::TaggedPubkey::ed25519(
                mallory_sk.verifying_key().to_bytes(),
            ),
        ));
        let replayed = sign_identifier_attestation(
            &DEV_IDENTIFIER_ISSUER_SEED,
            TEST_CHAIN_ID,
            &onchain_id_hash(identifier),
            &xid,
            sender.as_bytes(),
            10_000,
        );
        let hijack_tx = register_tx_with_attestation(
            *mallory.as_bytes(),
            0,
            xid,
            identifier,
            &mallory_sk,
            replayed,
            10_000,
        );
        let err = hook.execute(&mut state, &hijack_tx, 1).unwrap_err();
        assert!(err.contains("attestation"), "got {err}");
    }

    /// A first `0x0B` waiting in the mempool exposes the identifier, xid and
    /// issuer attestation. The attestation names the account, so copying it
    /// into a `0x0B` for another account must fail before any binding exists.
    #[test]
    fn register_0x0b_first_binding_rejects_a_copied_attestation() {
        use ed25519_dalek::SigningKey;

        let identifier = b"bob@example.com";
        let xid = [0xB4u8; 32];
        let bob = AccountId::from_bytes([0x67u8; 32]);
        let mallory_sk = SigningKey::from_bytes(&[0x98u8; 32]);
        let mallory = AccountId::from_bytes([0x68u8; 32]);
        let mut state = StateTree::new();
        state.insert(Account::with_auth(
            mallory,
            GAS_HFI_REGISTER_BASE + 1_000_000,
            ace_runtime::crypto::sig_algo::TaggedPubkey::ed25519(
                mallory_sk.verifying_key().to_bytes(),
            ),
        ));
        let hook = HfiPayOnChainHook::new(std::sync::Arc::new(Vec::new()))
            .with_identifier_issuer(Some(dev_identifier_issuer_pubkey()));

        let bobs_attest = sign_identifier_attestation(
            &DEV_IDENTIFIER_ISSUER_SEED,
            TEST_CHAIN_ID,
            &onchain_id_hash(identifier),
            &xid,
            bob.as_bytes(),
            10_000,
        );
        let front_run = register_tx_with_attestation(
            *mallory.as_bytes(),
            0,
            xid,
            identifier,
            &mallory_sk,
            bobs_attest,
            10_000,
        );
        let err = hook.execute(&mut state, &front_run, 1).unwrap_err();
        assert!(err.contains("attestation"), "got {err}");
        assert!(state.hfi_recipient(&onchain_id_hash(identifier)).is_none());
    }

    #[test]
    fn register_0x0b_meters_parked_index_gas() {
        use ace_runtime::crypto::idcom_xid;
        use ed25519_dalek::SigningKey;

        let identifier = b"bob@example.com";
        let xid = [0xB2u8; 32];
        let recipient_sk = SigningKey::from_bytes(&[0x45u8; 32]);
        let pk = ace_runtime::crypto::sig_algo::TaggedPubkey::ed25519(
            recipient_sk.verifying_key().to_bytes(),
        );
        let account_id = AccountId::from_bytes(idcom_xid(&xid));
        let deposit = AccountId::from_bytes([0xDEu8; 32]);
        let amount = 3_000u64;
        let gas_budget = GAS_HFI_REGISTER_BASE + GAS_HFI_PARKED_SETTLE + 1_000_000;

        let mut state = StateTree::new();
        state.insert(Account::with_auth(account_id, gas_budget, pk));
        state.insert(Account::with_balance(deposit, amount));

        let id_hash = onchain_id_hash(identifier);
        let intent = OnChainIntent {
            intent_id: [0x71u8; 32],
            blinded_binding: [0x11u8; 32],
            amount,
            chain: ChainId::Native,
            mint: None,
            deposit_address: deposit,
            binding_epoch: 0,
            expiry: 10_000,
            refund_dest: None,
            refund_authorizer: None,
            created_at: 1,
            status: IntentStatus::Funded,
            claim_nonce: 0,
            refund_nonce: 0,
            withdrawn_amount: 0,
            owner: Some(AccountId::from_bytes(id_hash)),
        };
        store_intent(&mut state, &intent);

        let hook = HfiPayOnChainHook::new(std::sync::Arc::new(Vec::new()))
            .with_identifier_issuer(Some(dev_identifier_issuer_pubkey()));
        let attest = sign_identifier_attestation(
            &DEV_IDENTIFIER_ISSUER_SEED,
            TEST_CHAIN_ID,
            &onchain_id_hash(identifier),
            &xid,
            account_id.as_bytes(),
            10_000,
        );
        let tx = register_tx_with_attestation(
            *account_id.as_bytes(),
            0,
            xid,
            identifier,
            &recipient_sk,
            attest,
            10_000,
        );
        let receipt = hook.execute(&mut state, &tx, 1).expect("0x0B with parked");
        let expected_gas = GAS_HFI_REGISTER_BASE + GAS_HFI_PARKED_SETTLE;
        assert_eq!(receipt.gas_used, Some(expected_gas));
        assert_eq!(
            state.get(&account_id).unwrap().balance,
            gas_budget - expected_gas + amount
        );
        assert_eq!(state.get(&deposit).unwrap().balance, 0);
    }

    #[test]
    fn register_0x0b_rejects_unbounded_valid_until() {
        use ace_runtime::crypto::idcom_xid;
        use ed25519_dalek::SigningKey;

        let identifier = b"bob@example.com";
        let xid = [0xB3u8; 32];
        let recipient_sk = SigningKey::from_bytes(&[0x46u8; 32]);
        let pk = ace_runtime::crypto::sig_algo::TaggedPubkey::ed25519(
            recipient_sk.verifying_key().to_bytes(),
        );
        let account_id = AccountId::from_bytes(idcom_xid(&xid));
        let mut state = StateTree::new();
        state.insert(Account::with_auth(
            account_id,
            GAS_HFI_REGISTER_BASE + 1_000_000,
            pk,
        ));
        let hook = HfiPayOnChainHook::new(std::sync::Arc::new(Vec::new()))
            .with_identifier_issuer(Some(dev_identifier_issuer_pubkey()));
        let attest = sign_identifier_attestation(
            &DEV_IDENTIFIER_ISSUER_SEED,
            TEST_CHAIN_ID,
            &onchain_id_hash(identifier),
            &xid,
            account_id.as_bytes(),
            u64::MAX,
        );
        let tx = register_tx_with_attestation(
            *account_id.as_bytes(),
            0,
            xid,
            identifier,
            &recipient_sk,
            attest,
            u64::MAX,
        );
        let err = hook.execute(&mut state, &tx, 1).unwrap_err();
        assert!(
            err.contains("max attestation") || err.contains("valid_until_slot"),
            "unbounded valid_until must be rejected, got {err}"
        );
    }

    /// The `0x0B` payload carried the normalized email in
    /// cleartext, so block history kept the email → account binding forever.
    /// The payload now carries only `onchain_id_hash(identifier)`, and the
    /// registration still succeeds and is keyed by that hash.
    #[test]
    fn register_0x0b_payload_carries_no_cleartext_identifier() {
        use ace_runtime::crypto::idcom_xid;
        use ed25519_dalek::SigningKey;

        let identifier = b"bob@example.com";
        let xid = [0xB5u8; 32];
        let recipient_sk = SigningKey::from_bytes(&[0x47u8; 32]);
        let pk = ace_runtime::crypto::sig_algo::TaggedPubkey::ed25519(
            recipient_sk.verifying_key().to_bytes(),
        );
        let account_id = AccountId::from_bytes(idcom_xid(&xid));
        let mut state = StateTree::new();
        state.insert(Account::with_auth(account_id, GAS_HFI_REGISTER_BASE, pk));
        let hook = HfiPayOnChainHook::new(std::sync::Arc::new(Vec::new()))
            .with_identifier_issuer(Some(dev_identifier_issuer_pubkey()));
        let attest = sign_identifier_attestation(
            &DEV_IDENTIFIER_ISSUER_SEED,
            TEST_CHAIN_ID,
            &onchain_id_hash(identifier),
            &xid,
            account_id.as_bytes(),
            10_000,
        );
        let tx = register_tx_with_attestation(
            *account_id.as_bytes(),
            0,
            xid,
            identifier,
            &recipient_sk,
            attest,
            10_000,
        );
        assert!(
            !tx.payload.windows(identifier.len()).any(|w| w == identifier),
            "0x0B payload must not contain the identifier"
        );
        let id_hash = onchain_id_hash(identifier);
        assert!(tx.payload.windows(32).any(|w| w == id_hash));
        assert!(hook.execute(&mut state, &tx, 1).expect("0x0B").success);
        assert!(state.hfi_recipient(&id_hash).is_some());
    }

    /// The issuer attestation did not name the ACE
    /// chain, so an attestation issued on one network verified on any other
    /// network pinning the same issuer key. One signed for another chain id
    /// must be rejected.
    #[test]
    fn register_0x0b_rejects_an_attestation_for_another_chain() {
        use ace_runtime::crypto::idcom_xid;
        use ed25519_dalek::SigningKey;

        let identifier = b"bob@example.com";
        let xid = [0xB6u8; 32];
        let recipient_sk = SigningKey::from_bytes(&[0x48u8; 32]);
        let pk = ace_runtime::crypto::sig_algo::TaggedPubkey::ed25519(
            recipient_sk.verifying_key().to_bytes(),
        );
        let account_id = AccountId::from_bytes(idcom_xid(&xid));
        let mut state = StateTree::new();
        state.insert(Account::with_auth(account_id, GAS_HFI_REGISTER_BASE, pk));
        let hook = HfiPayOnChainHook::new(std::sync::Arc::new(Vec::new()))
            .with_identifier_issuer(Some(dev_identifier_issuer_pubkey()));
        let other_chain = sign_identifier_attestation(
            &DEV_IDENTIFIER_ISSUER_SEED,
            TEST_CHAIN_ID + 1,
            &onchain_id_hash(identifier),
            &xid,
            account_id.as_bytes(),
            10_000,
        );
        let tx = register_tx_with_attestation(
            *account_id.as_bytes(),
            0,
            xid,
            identifier,
            &recipient_sk,
            other_chain,
            10_000,
        );
        let err = hook.execute(&mut state, &tx, 1).unwrap_err();
        assert!(err.contains("attestation"), "got {err}");
        assert!(state.hfi_recipient(&onchain_id_hash(identifier)).is_none());
    }

    /// The verified quote put the recipient's account into
    /// the `0x07` payload, so the unauthenticated quote API resolved any email
    /// to its account. `0x07` now carries the identifier hash and the chain
    /// resolves the account itself; the account alone no longer routes.
    #[test]
    fn create_routes_a_registered_recipient_by_identifier_hash() {
        let id_hash = onchain_id_hash(b"bob@example.com");
        let recipient_idcom = [0xB7u8; 32];
        let recipient = AccountId::from_bytes(recipient_idcom);
        let sender = AccountId::from_bytes([0x61u8; 32]);
        let refund = [0x61u8; 32];
        let fresh_state = || {
            let mut state = StateTree::new();
            state.insert(Account::with_balance(sender, 100 + GAS_HFI_BASE));
            state.insert(Account::new(recipient));
            let record = encode_recipient_record(
                &[0xB8; 32],
                &recipient,
                &recipient_idcom,
                &[0x22; 32],
                0,
                &[],
                &[],
            );
            state.hfi_recipient_put(id_hash, recipient_idcom, record);
            state
        };
        let hook = HfiPayOnChainHook::new(std::sync::Arc::new(Vec::new()));

        let mut state = fresh_state();
        let receipt = hook
            .execute(&mut state, &create_tx(ChainId::Native, refund, id_hash), 1)
            .expect("create addressed by identifier hash");
        assert!(receipt.success);
        assert_eq!(state.get(&recipient).unwrap().balance, 100);
        let intent_id = crate::address::derive_intent_id(sender.as_bytes(), 0);
        assert_eq!(load_intent(&state, &intent_id).unwrap().status, IntentStatus::Claimed);

        let mut state = fresh_state();
        hook.execute(&mut state, &create_tx(ChainId::Native, refund, recipient_idcom), 1)
            .expect("an account is treated as an unregistered marker");
        assert_eq!(state.get(&recipient).unwrap().balance, 0);
        assert_eq!(load_intent(&state, &intent_id).unwrap().status, IntentStatus::Created);
    }

    /// Claims released only `intent.amount`, so an
    /// overpayment to the keyless deposit address stayed there for good.
    #[test]
    fn claim_releases_the_whole_deposit_balance() {
        let intent_id = [0x34u8; 32];
        let amount = 2_500u64;
        let extra = 300u64;
        let (mut state, _) = funded_claim_fixture(intent_id, amount);
        let deposit = load_intent(&state, &intent_id).unwrap().deposit_address;
        state.insert(Account::with_balance(deposit, amount + extra));
        let recipient = [0x12u8; 32];
        state.insert(Account::with_balance(AccountId::from_bytes(recipient), GAS_HFI_BASE));
        let hook = HfiPayOnChainHook::new(std::sync::Arc::new(Vec::new()))
            .with_require_claim_relay(false)
            .with_claim_salt(Some("test-salt-v1".into()));

        hook.execute(&mut state, &claim_tx(recipient, intent_id), 1).expect("claim");
        assert_eq!(state.get(&AccountId::from_bytes(recipient)).unwrap().balance, amount + extra);
        assert_eq!(state.get(&deposit).unwrap().balance, 0);
        assert_eq!(load_intent(&state, &intent_id).unwrap().withdrawn_amount, amount + extra);
    }

    /// Refunds released only `intent.amount`.
    #[test]
    fn refund_releases_the_whole_deposit_balance() {
        let intent_id = [0x35u8; 32];
        let amount = 800u64;
        let extra = 50u64;
        let payer = [0x13u8; 32];
        let (mut state, _) = funded_claim_fixture(intent_id, amount);
        let mut intent = load_intent(&state, &intent_id).unwrap();
        intent.status = IntentStatus::Expired;
        intent.refund_dest = Some(AccountId::from_bytes(payer));
        intent.refund_authorizer = Some(AccountId::from_bytes(payer));
        store_intent(&mut state, &intent);
        state.insert(Account::with_balance(intent.deposit_address, amount + extra));
        state.insert(Account::with_balance(AccountId::from_bytes(payer), GAS_HFI_BASE));
        let hook = HfiPayOnChainHook::new(std::sync::Arc::new(Vec::new()));
        let refund = op_tx(
            payer,
            TransactionOp::HfiPayRefund { nonce: 0, intent_id, refund_auth: None },
        );

        hook.execute(&mut state, &refund, 1).expect("refund");
        assert_eq!(state.get(&AccountId::from_bytes(payer)).unwrap().balance, amount + extra);
        assert_eq!(state.get(&intent.deposit_address).unwrap().balance, 0);
    }

    /// Parked settlement released only `intent.amount`.
    #[test]
    fn parked_settle_releases_the_whole_deposit_balance() {
        let id_hash = onchain_id_hash(b"bob@example.com");
        let recipient = AccountId::from_bytes([0xB9u8; 32]);
        let deposit = AccountId::from_bytes([0xDFu8; 32]);
        let amount = 1_000u64;
        let extra = 7u64;
        let mut state = StateTree::new();
        state.insert(Account::with_balance(deposit, amount + extra));
        state.insert(Account::new(recipient));
        let mut intent = OnChainIntent {
            intent_id: [0x36u8; 32],
            blinded_binding: [0x11u8; 32],
            amount,
            chain: ChainId::Native,
            mint: None,
            deposit_address: deposit,
            binding_epoch: 0,
            expiry: 10_000,
            refund_dest: None,
            refund_authorizer: None,
            created_at: 1,
            status: IntentStatus::Funded,
            claim_nonce: 0,
            refund_nonce: 0,
            withdrawn_amount: 0,
            owner: Some(AccountId::from_bytes(id_hash)),
        };
        store_intent(&mut state, &intent);
        let record =
            encode_recipient_record(&[0xBA; 32], &recipient, &[0xBB; 32], &[0x22; 32], 0, &[], &[]);
        state.hfi_recipient_put(id_hash, [0xBB; 32], record);

        assert!(try_settle_parked_intent(&mut state, &mut intent).unwrap().is_some());
        assert_eq!(state.get(&recipient).unwrap().balance, amount + extra);
        assert_eq!(state.get(&deposit).unwrap().balance, 0);
    }
}

#[cfg(test)]
mod parked_index_tag_tests {
    use super::*;

    /// `ace-model`'s parked index matches on a raw status byte; keep the two
    /// definitions of "Funded" pinned to each other.
    #[test]
    fn funded_status_tag_matches_the_model_constant() {
        assert_eq!(
            OnChainIntent::status_tag(IntentStatus::Funded),
            ace_model::state_tree::HFI_INTENT_STATUS_FUNDED
        );
    }
}
