use ace_engine::error::EngineError;
use ace_engine::receipt::StateChange;
use ace_engine::transfer::{transfer, MIN_ACCOUNT_OPENING_TRANSFER};
use ace_model::account::{Account, AccountId};
use ace_model::state_tree::StateTree;

fn setup_tree() -> (StateTree, AccountId, AccountId) {
    let mut tree = StateTree::new();
    let alice = AccountId::from_bytes([1u8; 32]);
    let bob = AccountId::from_bytes([2u8; 32]);
    tree.insert(Account::with_balance(alice, 1000));
    tree.insert(Account::with_balance(bob, 500));
    (tree, alice, bob)
}

#[test]
fn successful_transfer() {
    let (mut tree, alice, bob) = setup_tree();
    let changes = transfer(&mut tree, &alice, &bob, 100, None).unwrap();

    assert_eq!(tree.get(&alice).unwrap().balance, 900);
    assert_eq!(tree.get(&bob).unwrap().balance, 600);
    assert_eq!(tree.get(&alice).unwrap().nonce, 1);
    assert!(!changes.is_empty());
}

#[test]
fn insufficient_balance() {
    let (mut tree, alice, bob) = setup_tree();
    let result = transfer(&mut tree, &alice, &bob, 1001, None);
    assert!(matches!(
        result,
        Err(EngineError::InsufficientBalance { .. })
    ));
    // State unchanged
    assert_eq!(tree.get(&alice).unwrap().balance, 1000);
}

#[test]
fn sender_not_found() {
    let (mut tree, _, bob) = setup_tree();
    let unknown = AccountId::from_bytes([99u8; 32]);
    let result = transfer(&mut tree, &unknown, &bob, 100, None);
    assert!(matches!(result, Err(EngineError::AccountNotFound(_))));
}

/// A new wallet's address receives a payment without being opened first: the
/// payment opens the account with no key (2026-12-11; it was refused before).
#[test]
fn payment_opens_a_new_address_with_no_key() {
    let mut tree = StateTree::new();
    let alice = AccountId::from_bytes([1u8; 32]);
    tree.insert(Account::with_balance(alice, 5 * MIN_ACCOUNT_OPENING_TRANSFER));
    let fresh = AccountId::from_bytes([99u8; 32]);
    let changes = transfer(&mut tree, &alice, &fresh, MIN_ACCOUNT_OPENING_TRANSFER, None).unwrap();

    let opened = tree.get(&fresh).unwrap();
    assert_eq!(opened.balance, MIN_ACCOUNT_OPENING_TRANSFER);
    assert_eq!(opened.nonce, 0);
    assert!(!opened.has_provisioned_auth_key());
    assert_eq!(tree.get(&alice).unwrap().balance, 4 * MIN_ACCOUNT_OPENING_TRANSFER);
    assert!(changes.iter().any(|c| matches!(c, StateChange::AccountCreated { account } if *account == fresh)));
}

#[test]
fn payment_below_the_opening_minimum_to_a_new_address_is_refused() {
    let mut tree = StateTree::new();
    let alice = AccountId::from_bytes([1u8; 32]);
    tree.insert(Account::with_balance(alice, 5 * MIN_ACCOUNT_OPENING_TRANSFER));
    let fresh = AccountId::from_bytes([99u8; 32]);
    let result = transfer(&mut tree, &alice, &fresh, MIN_ACCOUNT_OPENING_TRANSFER - 1, None);
    assert!(matches!(
        result,
        Err(EngineError::AccountOpeningTransferTooSmall { minimum: MIN_ACCOUNT_OPENING_TRANSFER, .. })
    ));
    assert!(!tree.contains(&fresh));
    assert_eq!(tree.get(&alice).unwrap().balance, 5 * MIN_ACCOUNT_OPENING_TRANSFER);
    assert_eq!(tree.get(&alice).unwrap().nonce, 0);
    // An existing account takes any amount.
    let bob = AccountId::from_bytes([2u8; 32]);
    tree.insert(Account::with_balance(bob, 0));
    transfer(&mut tree, &alice, &bob, 1, None).unwrap();
    assert_eq!(tree.get(&bob).unwrap().balance, 1);
}

#[test]
fn transfer_to_self() {
    let (mut tree, alice, _) = setup_tree();
    let changes = transfer(&mut tree, &alice, &alice, 100, None).unwrap();

    // Balance unchanged (deducted then credited to same account)
    assert_eq!(tree.get(&alice).unwrap().balance, 1000);
    // Nonce still increments
    assert_eq!(tree.get(&alice).unwrap().nonce, 1);
    assert!(!changes.is_empty());
}

#[test]
fn zero_amount_transfer() {
    let (mut tree, alice, bob) = setup_tree();
    let _ = transfer(&mut tree, &alice, &bob, 0, None).unwrap();
    assert_eq!(tree.get(&alice).unwrap().balance, 1000);
    assert_eq!(tree.get(&bob).unwrap().balance, 500);
    assert_eq!(tree.get(&alice).unwrap().nonce, 1);
}

#[test]
fn nonce_validation() {
    let (mut tree, alice, bob) = setup_tree();
    // Correct nonce
    transfer(&mut tree, &alice, &bob, 10, Some(0)).unwrap();
    // Wrong nonce
    let result = transfer(&mut tree, &alice, &bob, 10, Some(0));
    assert!(matches!(result, Err(EngineError::InvalidNonce { .. })));
    // Correct nonce again
    transfer(&mut tree, &alice, &bob, 10, Some(1)).unwrap();
    assert_eq!(tree.get(&alice).unwrap().nonce, 2);
}
