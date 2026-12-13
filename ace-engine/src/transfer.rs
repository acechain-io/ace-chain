//! Native balance transfer logic.
//!
//! Implements the core balance transfer between two accounts,
//! including balance checks and nonce management.

use ace_model::account::{Account, AccountId};
use ace_model::state_tree::StateTree;

use crate::error::EngineError;
use crate::receipt::StateChange;

/// Least amount, in base units (1 ACE), of a transfer that opens the recipient's account.
pub const MIN_ACCOUNT_OPENING_TRANSFER: u64 = 1_000_000_000;

/// Execute a balance transfer between two accounts.
///
/// 1. Verify sender exists and has sufficient balance
/// 2. Open the receiver with no key if it does not exist (at least `MIN_ACCOUNT_OPENING_TRANSFER`)
/// 3. Deduct from sender, credit to receiver
/// 4. Increment sender nonce
///
/// Returns the list of state changes applied.
pub fn transfer(
    state: &mut StateTree,
    from: &AccountId,
    to: &AccountId,
    amount: u64,
    expected_nonce: Option<u64>,
) -> Result<Vec<StateChange>, EngineError> {
    transfer_with_nonce_policy(state, from, to, amount, expected_nonce, true)
}

/// Execute a balance transfer with explicit control over account-nonce mutation.
pub fn transfer_with_nonce_policy(
    state: &mut StateTree,
    from: &AccountId,
    to: &AccountId,
    amount: u64,
    expected_nonce: Option<u64>,
    increment_nonce: bool,
) -> Result<Vec<StateChange>, EngineError> {
    // Check sender is not expired
    if state.is_stubbed(from) {
        return Err(EngineError::AccountExpired(from.0));
    }

    // Check sender exists
    let sender = state
        .get(from)
        .ok_or(EngineError::AccountNotFound(from.0))?;

    // Validate nonce if provided
    if let Some(nonce) = expected_nonce {
        if sender.nonce != nonce {
            return Err(EngineError::InvalidNonce {
                expected: sender.nonce,
                got: nonce,
            });
        }
    }

    // Check sufficient balance
    if sender.balance < amount {
        return Err(EngineError::InsufficientBalance {
            have: sender.balance,
            need: amount,
        });
    }

    // Check receiver is not expired
    if state.is_stubbed(to) {
        return Err(EngineError::AccountExpired(to.0));
    }

    // A payment to an address with no account opens it with no key, as on
    // common chains: the owner installs the first key with a ZK-ACE proof of
    // the identity root (`SetAuthPubkey` + `zk_auth`), paying the fee from
    // this balance. The minimum prices the state an opening adds
    // (docs/plans/RECEIVE_BEFORE_ACCOUNT_OPENING_2026-12-11_zh.md).
    let opens_recipient = !state.contains(to);
    if opens_recipient && amount < MIN_ACCOUNT_OPENING_TRANSFER {
        return Err(EngineError::AccountOpeningTransferTooSmall {
            to: to.0,
            amount,
            minimum: MIN_ACCOUNT_OPENING_TRANSFER,
        });
    }

    crate::receive_policy::check_credit(state, from, to)?;

    let old_sender_balance = state.get(from).unwrap().balance;

    if from == to {
        // Self-transfer: balance unchanged; signed-account mode consumes nonce.
        if !increment_nonce {
            return Ok(Vec::new());
        }
        let account = state.get_mut(from).unwrap();
        account.nonce = account
            .nonce
            .checked_add(1)
            .ok_or(EngineError::NonceOverflow(from.0))?;
        let new_nonce = account.nonce;

        return Ok(vec![StateChange::NonceIncrement {
            account: *from,
            new_nonce,
        }]);
    }

    let old_receiver_balance = state.get(to).map_or(0, |account| account.balance);

    // Check receiver balance won't overflow
    if old_receiver_balance.checked_add(amount).is_none() {
        return Err(EngineError::BalanceOverflow {
            balance: old_receiver_balance,
            amount,
        });
    }

    // Deduct from sender (already validated sufficient balance above).
    let sender_mut = state.get_mut(from).unwrap();
    let nonce_change = if increment_nonce {
        let new_nonce = sender_mut
            .nonce
            .checked_add(1)
            .ok_or(EngineError::NonceOverflow(from.0))?;
        sender_mut.nonce = new_nonce;
        Some(StateChange::NonceIncrement {
            account: *from,
            new_nonce,
        })
    } else {
        None
    };
    sender_mut.balance -= amount;
    let new_sender_balance = sender_mut.balance;

    // Credit receiver, opening it last so no error above leaves it behind.
    if opens_recipient {
        state.insert(Account::new(*to));
    }
    let receiver_mut = state.get_mut(to).unwrap();
    receiver_mut.balance += amount; // safe: checked above
    let new_receiver_balance = receiver_mut.balance;

    let mut changes = vec![StateChange::BalanceChange {
        account: *from,
        old: old_sender_balance,
        new: new_sender_balance,
    }];
    if let Some(change) = nonce_change {
        changes.push(change);
    }
    if opens_recipient {
        changes.push(StateChange::AccountCreated { account: *to });
    }
    changes.push(StateChange::BalanceChange {
        account: *to,
        old: old_receiver_balance,
        new: new_receiver_balance,
    });
    Ok(changes)
}
