//! Per-account inbound (receive) policy.
//!
//! An account owner may restrict who can credit it: native balance, fungible
//! tokens and NFTs all pass through [`check_credit`]. Policy is stored in the
//! storage of a synthetic system account so it needs no `Account` schema
//! change and accounts without a policy keep their existing state root.
//!
//! Modes:
//! - `Open` (default, nothing stored): anyone may credit the account.
//! - `AllowlistOnly`: only senders the owner explicitly allowed may credit it.
//!   A private-note Unshield has no transparent sender to match and is accepted
//!   ([`check_anonymous_credit`]), so the owner can still withdraw notes to it.
//! - `DenyAll`: no third party may credit it.
//!
//! A credit where `from == to` is never restricted. Only the owner can change
//! their policy (credential-signed `OP_RECEIVE_POLICY`).
//!
//! # Stake
//!
//! Turning a restriction on from `Open` locks [`StakeParams::stake`] native
//! units. The deposit moves out of the owner's balance into the balance of the
//! policy system account (escrow), so no spend path can touch it and no
//! "available balance" rule is needed elsewhere. Going back to `Open` starts
//! an unbonding window; the deposit is released by `claim_stake` once the
//! window has passed. Re-enabling during the window cancels the release.
//! Adding allowlist entries requires an enabled policy (or a stake in
//! unbonding), so allowlist storage always has a deposit behind it.
//!
//! Accounts that had a restriction before staking existed keep it without a
//! deposit; they only owe one if they switch back to `Open` and later re-enable.
//!
//! `now` is the transaction `domain.slot`, which the node bounds to a small
//! window around the block slot.

use ace_model::account::{Account, AccountId};
use ace_model::state_tree::StateTree;
use sha2::{Digest, Sha256};

use crate::error::EngineError;
use crate::receipt::StateChange;

pub const MODE_OPEN: u8 = 0;
pub const MODE_ALLOWLIST_ONLY: u8 = 1;
pub const MODE_DENY_ALL: u8 = 2;

/// Deposit parameters. The defaults are placeholders pending a product decision
/// on amounts; they are code constants (not genesis) so existing chains need no
/// reset to adopt them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StakeParams {
    /// Native units locked when a restriction is first turned on.
    pub stake: u64,
    /// Slots between switching back to `Open` and the deposit being claimable.
    pub unbond_slots: u64,
}

impl StakeParams {
    /// PLACEHOLDER: 100 ACE (9 decimals), 7 days at 400 ms slots.
    pub const DEFAULT: Self = Self {
        stake: 100_000_000_000,
        unbond_slots: 1_512_000,
    };
}

impl Default for StakeParams {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Upper bound on allowlist entries per owner, so a policy cannot be used to
/// grow state without limit.
pub const MAX_ALLOWLIST_ENTRIES: u64 = 1024;

/// Synthetic account holding every owner's receive policy.
pub fn receive_policy_account_id() -> AccountId {
    let mut h = Sha256::new();
    h.update(b"ace:receive-policy:v1");
    AccountId::from_bytes(h.finalize().into())
}

fn slot(tag: &[u8], owner: &AccountId, sender: Option<&AccountId>) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"ace:receive-policy:slot:v1:");
    h.update(tag);
    h.update(owner.as_bytes());
    if let Some(s) = sender {
        h.update(s.as_bytes());
    }
    h.finalize().into()
}

fn ensure_account(state: &mut StateTree) {
    let id = receive_policy_account_id();
    if !state.contains(&id) {
        state.insert(Account::with_balance(id, 0));
    }
    // State expiry sweeps zero-balance accounts without a code hash. This
    // account holds every owner's policy, so it must never be eligible.
    if let Some(account) = state.get_mut(&id) {
        if account.code_hash.is_none() {
            account.code_hash = Some(Sha256::digest(b"ace:receive-policy:v1:system").into());
        }
    }
}

/// Current mode for `owner` (`MODE_OPEN` when none is stored).
pub fn mode_of(state: &StateTree, owner: &AccountId) -> u8 {
    state.get_storage(&receive_policy_account_id(), &slot(b"mode", owner, None))[0]
}

pub fn is_allowed(state: &StateTree, owner: &AccountId, sender: &AccountId) -> bool {
    state.get_storage(
        &receive_policy_account_id(),
        &slot(b"allow", owner, Some(sender)),
    )[0]
        == 1
}

fn count_of(state: &StateTree, owner: &AccountId) -> u64 {
    let v = state.get_storage(&receive_policy_account_id(), &slot(b"count", owner, None));
    u64::from_le_bytes(v[0..8].try_into().unwrap())
}

/// Enforce `to`'s receive policy for a credit coming from `from`.
pub fn check_credit(
    state: &StateTree,
    from: &AccountId,
    to: &AccountId,
) -> Result<(), EngineError> {
    if from == to {
        return Ok(());
    }
    match mode_of(state, to) {
        MODE_OPEN => Ok(()),
        MODE_ALLOWLIST_ONLY if is_allowed(state, to, from) => Ok(()),
        _ => Err(EngineError::ReceivePolicyRejected {
            from: from.0,
            to: to.0,
        }),
    }
}

/// Enforce receive policy for a credit with no identifiable transparent sender
/// (private-note Unshield). Open stays open; DenyAll still blocks; AllowlistOnly
/// is treated as open for this path because there is no real `from` to match —
/// requiring allowlisting the synthetic note-pool authority was a footgun.
pub fn check_anonymous_credit(state: &StateTree, to: &AccountId) -> Result<(), EngineError> {
    match mode_of(state, to) {
        MODE_DENY_ALL => Err(EngineError::ReceivePolicyRejected {
            from: [0u8; 32],
            to: to.0,
        }),
        _ => Ok(()),
    }
}

fn write(
    state: &mut StateTree,
    s: [u8; 32],
    new_value: [u8; 32],
    changes: &mut Vec<StateChange>,
) {
    let account = receive_policy_account_id();
    let old_value = state.get_storage(&account, &s);
    state.set_storage(&account, s, new_value);
    changes.push(StateChange::StorageChange {
        account,
        slot: s,
        old_value,
        new_value,
    });
}

/// Deposit currently locked for `owner` (0 when none).
pub fn stake_of(state: &StateTree, owner: &AccountId) -> u64 {
    let v = state.get_storage(&receive_policy_account_id(), &slot(b"stake", owner, None));
    u64::from_le_bytes(v[0..8].try_into().unwrap())
}

/// Slot at which the deposit becomes claimable (0 = no unbonding in progress).
pub fn unlock_slot_of(state: &StateTree, owner: &AccountId) -> u64 {
    let v = state.get_storage(&receive_policy_account_id(), &slot(b"unlock", owner, None));
    u64::from_le_bytes(v[0..8].try_into().unwrap())
}

fn u64_word(v: u64) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[0..8].copy_from_slice(&v.to_le_bytes());
    w
}

/// A restriction is on, or a deposit is still held (allowlist edits allowed).
fn is_enabled(state: &StateTree, owner: &AccountId) -> bool {
    mode_of(state, owner) != MODE_OPEN || stake_of(state, owner) > 0
}

/// Move `amount` between two accounts' balances (escrow bookkeeping).
fn move_balance(
    state: &mut StateTree,
    from: &AccountId,
    to: &AccountId,
    amount: u64,
    changes: &mut Vec<StateChange>,
) -> Result<(), EngineError> {
    let from_old = state
        .get(from)
        .ok_or(EngineError::AccountNotFound(from.0))?
        .balance;
    let to_old = state
        .get(to)
        .ok_or(EngineError::AccountNotFound(to.0))?
        .balance;
    let from_new = from_old
        .checked_sub(amount)
        .ok_or(EngineError::InsufficientBalance {
            have: from_old,
            need: amount,
        })?;
    let to_new = to_old
        .checked_add(amount)
        .ok_or(EngineError::BalanceOverflow {
            balance: to_old,
            amount,
        })?;
    state.get_mut(from).unwrap().balance = from_new;
    state.get_mut(to).unwrap().balance = to_new;
    changes.push(StateChange::BalanceChange {
        account: *from,
        old: from_old,
        new: from_new,
    });
    changes.push(StateChange::BalanceChange {
        account: *to,
        old: to_old,
        new: to_new,
    });
    Ok(())
}

pub fn set_mode(
    state: &mut StateTree,
    owner: &AccountId,
    mode: u8,
    now: u64,
    params: &StakeParams,
) -> Result<Vec<StateChange>, EngineError> {
    if mode > MODE_DENY_ALL {
        return Err(EngineError::InvalidPayload(format!(
            "receive policy: unknown mode {mode}"
        )));
    }
    let old_mode = mode_of(state, owner);
    let locked = stake_of(state, owner);
    // Fail before touching state: a refused enable must not leave the escrow
    // account behind.
    if mode != MODE_OPEN && old_mode == MODE_OPEN && locked == 0 && params.stake > 0 {
        let have = state
            .get(owner)
            .ok_or(EngineError::AccountNotFound(owner.0))?
            .balance;
        if have < params.stake {
            return Err(EngineError::InvalidPayload(format!(
                "receive policy: enabling requires a {} deposit, balance is {have}",
                params.stake
            )));
        }
    }
    ensure_account(state);
    let escrow = receive_policy_account_id();
    let mut changes = Vec::new();

    if mode != MODE_OPEN && old_mode == MODE_OPEN {
        if locked == 0 {
            // Fresh enable: take the deposit.
            if params.stake > 0 {
                move_balance(state, owner, &escrow, params.stake, &mut changes)?;
                write(
                    state,
                    slot(b"stake", owner, None),
                    u64_word(params.stake),
                    &mut changes,
                );
            }
        } else if unlock_slot_of(state, owner) != 0 {
            // Re-enabled while unbonding: keep the deposit, cancel the release.
            write(state, slot(b"unlock", owner, None), [0u8; 32], &mut changes);
        }
    } else if mode == MODE_OPEN && old_mode != MODE_OPEN && locked > 0 {
        let unlock_at = now
            .checked_add(params.unbond_slots)
            .ok_or_else(|| EngineError::InvalidPayload("receive policy: slot overflow".into()))?;
        write(
            state,
            slot(b"unlock", owner, None),
            u64_word(unlock_at),
            &mut changes,
        );
    }

    let mut v = [0u8; 32];
    v[0] = mode;
    write(state, slot(b"mode", owner, None), v, &mut changes);
    Ok(changes)
}

/// Release the deposit once the unbonding window has passed.
pub fn claim_stake(
    state: &mut StateTree,
    owner: &AccountId,
    now: u64,
) -> Result<Vec<StateChange>, EngineError> {
    let locked = stake_of(state, owner);
    if locked == 0 {
        return Err(EngineError::InvalidPayload(
            "receive policy: no deposit to claim".into(),
        ));
    }
    if mode_of(state, owner) != MODE_OPEN {
        return Err(EngineError::InvalidPayload(
            "receive policy: switch to Open before claiming the deposit".into(),
        ));
    }
    let unlock_at = unlock_slot_of(state, owner);
    if unlock_at == 0 || now < unlock_at {
        return Err(EngineError::InvalidPayload(format!(
            "receive policy: deposit unlocks at slot {unlock_at}, now {now}"
        )));
    }
    let escrow = receive_policy_account_id();
    let mut changes = Vec::new();
    move_balance(state, &escrow, owner, locked, &mut changes)?;
    write(state, slot(b"stake", owner, None), [0u8; 32], &mut changes);
    write(state, slot(b"unlock", owner, None), [0u8; 32], &mut changes);
    Ok(changes)
}

pub fn set_allowed(
    state: &mut StateTree,
    owner: &AccountId,
    sender: &AccountId,
    allowed: bool,
) -> Result<Vec<StateChange>, EngineError> {
    if allowed && !is_enabled(state, owner) {
        return Err(EngineError::InvalidPayload(
            "receive policy: enable a restriction (and its deposit) before adding allowlist entries"
                .into(),
        ));
    }
    let was = is_allowed(state, owner, sender);
    if was == allowed {
        ensure_account(state);
        return Ok(Vec::new());
    }
    let count = count_of(state, owner);
    let new_count = if allowed {
        if count >= MAX_ALLOWLIST_ENTRIES {
            return Err(EngineError::InvalidPayload(
                "receive policy: allowlist is full".into(),
            ));
        }
        count + 1
    } else {
        count - 1
    };
    ensure_account(state);
    let mut changes = Vec::new();
    let mut entry = [0u8; 32];
    entry[0] = u8::from(allowed);
    write(state, slot(b"allow", owner, Some(sender)), entry, &mut changes);
    write(state, slot(b"count", owner, None), u64_word(new_count), &mut changes);
    Ok(changes)
}

#[cfg(test)]
mod tests {
    use super::*;

    const P: StakeParams = StakeParams {
        stake: 1_000,
        unbond_slots: 100,
    };

    fn acct(b: u8) -> AccountId {
        AccountId::from_bytes([b; 32])
    }

    fn funded(owner: u8, balance: u64) -> (StateTree, AccountId) {
        let mut st = StateTree::new();
        let id = acct(owner);
        st.insert(Account::with_balance(id, balance));
        (st, id)
    }

    fn bal(st: &StateTree, id: &AccountId) -> u64 {
        st.get(id).unwrap().balance
    }

    #[test]
    fn open_by_default() {
        let st = StateTree::new();
        assert!(check_credit(&st, &acct(1), &acct(2)).is_ok());
    }

    #[test]
    fn allowlist_and_deny_all() {
        let (mut st, owner) = funded(1, 10_000);
        let (friend, stranger) = (acct(2), acct(3));
        set_mode(&mut st, &owner, MODE_ALLOWLIST_ONLY, 0, &P).unwrap();
        set_allowed(&mut st, &owner, &friend, true).unwrap();
        assert!(check_credit(&st, &friend, &owner).is_ok());
        assert!(check_credit(&st, &stranger, &owner).is_err());
        assert!(check_credit(&st, &owner, &owner).is_ok());
        set_allowed(&mut st, &owner, &friend, false).unwrap();
        assert!(check_credit(&st, &friend, &owner).is_err());
        set_mode(&mut st, &owner, MODE_DENY_ALL, 0, &P).unwrap();
        set_allowed(&mut st, &owner, &friend, true).unwrap();
        assert!(check_credit(&st, &friend, &owner).is_err());
        set_mode(&mut st, &owner, MODE_OPEN, 0, &P).unwrap();
        assert!(check_credit(&st, &stranger, &owner).is_ok());
    }

    #[test]
    fn anonymous_credit_respects_deny_all_only() {
        let (mut st, owner) = funded(1, 10_000);
        // AllowlistOnly has no transparent sender to match — anonymous Unshield stays open.
        set_mode(&mut st, &owner, MODE_ALLOWLIST_ONLY, 0, &P).unwrap();
        assert!(check_anonymous_credit(&st, &owner).is_ok());
        set_mode(&mut st, &owner, MODE_DENY_ALL, 0, &P).unwrap();
        assert!(check_anonymous_credit(&st, &owner).is_err());
        set_mode(&mut st, &owner, MODE_OPEN, 0, &P).unwrap();
        assert!(check_anonymous_credit(&st, &owner).is_ok());
    }

    #[test]
    fn bad_mode_rejected() {
        let (mut st, owner) = funded(1, 10_000);
        assert!(set_mode(&mut st, &owner, 9, 0, &P).is_err());
        assert_eq!(bal(&st, &owner), 10_000);
    }

    #[test]
    fn enabling_locks_deposit_and_needs_balance() {
        let (mut st, poor) = funded(1, 999);
        assert!(set_mode(&mut st, &poor, MODE_DENY_ALL, 0, &P).is_err());
        assert_eq!(bal(&st, &poor), 999);
        assert_eq!(mode_of(&st, &poor), MODE_OPEN);

        let (mut st, owner) = funded(2, 5_000);
        set_mode(&mut st, &owner, MODE_DENY_ALL, 0, &P).unwrap();
        assert_eq!(bal(&st, &owner), 4_000);
        assert_eq!(stake_of(&st, &owner), 1_000);
        assert_eq!(bal(&st, &receive_policy_account_id()), 1_000);
        // Restricted -> restricted does not take a second deposit.
        set_mode(&mut st, &owner, MODE_ALLOWLIST_ONLY, 0, &P).unwrap();
        assert_eq!(bal(&st, &owner), 4_000);
    }

    #[test]
    fn unbonding_then_claim() {
        let (mut st, owner) = funded(1, 5_000);
        set_mode(&mut st, &owner, MODE_DENY_ALL, 10, &P).unwrap();
        set_mode(&mut st, &owner, MODE_OPEN, 50, &P).unwrap();
        assert_eq!(unlock_slot_of(&st, &owner), 150);
        // Too early, and the deposit is not spendable meanwhile.
        assert!(claim_stake(&mut st, &owner, 149).is_err());
        assert_eq!(bal(&st, &owner), 4_000);
        claim_stake(&mut st, &owner, 150).unwrap();
        assert_eq!(bal(&st, &owner), 5_000);
        assert_eq!(bal(&st, &receive_policy_account_id()), 0);
        assert_eq!(stake_of(&st, &owner), 0);
        // Nothing left to claim; re-enabling needs a fresh deposit.
        assert!(claim_stake(&mut st, &owner, 1_000).is_err());
        set_mode(&mut st, &owner, MODE_DENY_ALL, 200, &P).unwrap();
        assert_eq!(bal(&st, &owner), 4_000);
    }

    #[test]
    fn cannot_claim_while_restricted_and_reenable_cancels_unbonding() {
        let (mut st, owner) = funded(1, 5_000);
        set_mode(&mut st, &owner, MODE_DENY_ALL, 0, &P).unwrap();
        assert!(claim_stake(&mut st, &owner, 10_000).is_err());
        set_mode(&mut st, &owner, MODE_OPEN, 0, &P).unwrap();
        set_mode(&mut st, &owner, MODE_ALLOWLIST_ONLY, 10, &P).unwrap();
        assert_eq!(unlock_slot_of(&st, &owner), 0);
        assert_eq!(bal(&st, &owner), 4_000, "no second deposit on re-enable");
        assert!(claim_stake(&mut st, &owner, 10_000).is_err());
        // Repeated Open is idempotent and does not restart the window.
        set_mode(&mut st, &owner, MODE_OPEN, 20, &P).unwrap();
        set_mode(&mut st, &owner, MODE_OPEN, 90, &P).unwrap();
        assert_eq!(unlock_slot_of(&st, &owner), 120);
    }

    #[test]
    fn allowlist_additions_need_enabled_policy() {
        let (mut st, owner) = funded(1, 5_000);
        assert!(set_allowed(&mut st, &owner, &acct(2), true).is_err());
        set_mode(&mut st, &owner, MODE_ALLOWLIST_ONLY, 0, &P).unwrap();
        set_allowed(&mut st, &owner, &acct(2), true).unwrap();
        // Removal is always possible, even after switching to Open.
        set_mode(&mut st, &owner, MODE_OPEN, 0, &P).unwrap();
        set_allowed(&mut st, &owner, &acct(2), false).unwrap();
    }

    #[test]
    fn grandfathered_restriction_keeps_working_without_deposit() {
        // A restriction written before staking existed: mode set, no stake.
        let (mut st, owner) = funded(1, 5_000);
        ensure_account(&mut st);
        let mut v = [0u8; 32];
        v[0] = MODE_ALLOWLIST_ONLY;
        st.set_storage(
            &receive_policy_account_id(),
            slot(b"mode", &owner, None),
            v,
        );
        set_allowed(&mut st, &owner, &acct(2), true).unwrap();
        set_mode(&mut st, &owner, MODE_DENY_ALL, 0, &P).unwrap();
        assert_eq!(bal(&st, &owner), 5_000, "no deposit for the grandfathered account");
        // Going Open has nothing to unbond; re-enabling then owes a deposit.
        set_mode(&mut st, &owner, MODE_OPEN, 0, &P).unwrap();
        assert_eq!(unlock_slot_of(&st, &owner), 0);
        set_mode(&mut st, &owner, MODE_DENY_ALL, 0, &P).unwrap();
        assert_eq!(bal(&st, &owner), 4_000);
    }

    #[test]
    fn policy_account_is_exempt_from_state_expiry() {
        let (mut st, owner) = funded(1, 5_000);
        set_mode(&mut st, &owner, MODE_DENY_ALL, 0, &P).unwrap();
        set_mode(&mut st, &owner, MODE_OPEN, 0, &P).unwrap();
        claim_stake(&mut st, &owner, 1_000).unwrap();
        // Escrow is empty again but must still carry a code hash.
        let escrow = st.get(&receive_policy_account_id()).unwrap();
        assert_eq!(escrow.balance, 0);
        assert!(escrow.code_hash.is_some());
    }
}
