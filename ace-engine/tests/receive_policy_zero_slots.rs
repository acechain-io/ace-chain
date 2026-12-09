//! Removing an allowlist entry deletes its storage slots under the
//! 2026-11-20 rules, so the state root no longer carries the removed history.

use ace_engine::receive_policy::{
    receive_policy_account_id, set_allowed, set_mode, StakeParams, MODE_ALLOWLIST_ONLY,
};
use ace_model::account::{Account, AccountId};
use ace_model::state_tree::StateTree;

const P: StakeParams = StakeParams {
    stake: 1_000,
    unbond_slots: 100,
};

fn enabled_owner() -> (StateTree, AccountId) {
    let mut st = StateTree::new();
    st.set_block_storage_rules(1, 0);
    let owner = AccountId::from_bytes([1; 32]);
    st.insert(Account::with_balance(owner, 10_000));
    set_mode(&mut st, &owner, MODE_ALLOWLIST_ONLY, 0, &P).unwrap();
    (st, owner)
}

#[test]
fn allowlist_add_then_remove_leaves_no_slot() {
    let (clean, _) = enabled_owner();
    let (mut st, owner) = enabled_owner();
    let slots_before = st
        .get_account_storage(&receive_policy_account_id())
        .unwrap()
        .len();
    for b in 2..10u8 {
        let sender = AccountId::from_bytes([b; 32]);
        set_allowed(&mut st, &owner, &sender, true).unwrap();
        st.commit();
        set_allowed(&mut st, &owner, &sender, false).unwrap();
    }
    assert_eq!(
        st.get_account_storage(&receive_policy_account_id())
            .unwrap()
            .len(),
        slots_before
    );
    assert_eq!(st.compute_root(), clean.compute_root());
}
