//! The parked-pay index feeds `0x0B` settlement, so what it holds is a
//! security property, not a performance detail.

use ace_model::state_tree::{
    StateTree, HFI_INTENT_OWNER_OFF, HFI_INTENT_OWNER_PRESENT_OFF, HFI_INTENT_STATUS_FUNDED,
    HFI_INTENT_STATUS_OFF, HFI_INTENT_WIRE_LEN,
};

const STATUS_CREATED: u8 = 0;
const STATUS_CLAIMED: u8 = 2;

fn intent_bytes(status: u8, owner: [u8; 32]) -> Vec<u8> {
    let mut bytes = vec![0u8; HFI_INTENT_WIRE_LEN];
    bytes[HFI_INTENT_STATUS_OFF] = status;
    bytes[HFI_INTENT_OWNER_PRESENT_OFF] = 1;
    bytes[HFI_INTENT_OWNER_OFF..HFI_INTENT_OWNER_OFF + 32].copy_from_slice(&owner);
    bytes
}

/// `0x07` is permissionless and the payer picks both `intent_id` and the parked
/// marker, so indexing `Created` intents let anyone fill the front of a
/// victim's settle window with intents that can never settle: a `Created`
/// intent with no `refund_dest` reaches neither `Expired` nor `Refunded`, so it
/// would sit there permanently and every real payment to that address would
/// stay stuck.
#[test]
fn unfunded_intents_never_occupy_a_settle_slot() {
    let marker = [0x77u8; 32];
    let mut tree = StateTree::new();

    // 16 attacker intents, chosen to sort ahead of anything real.
    for i in 0u8..16 {
        let mut id = [0u8; 32];
        id[31] = i;
        tree.hfi_intent_put(id, intent_bytes(STATUS_CREATED, marker));
    }
    assert!(
        tree.hfi_parked_intent_ids(&marker).is_empty(),
        "unfunded intents must not be indexed"
    );

    let real = [0xF0u8; 32];
    tree.hfi_intent_put(real, intent_bytes(HFI_INTENT_STATUS_FUNDED, marker));
    assert_eq!(
        tree.hfi_parked_intent_ids(&marker),
        vec![real],
        "a funded intent must still be reachable behind the spam"
    );
}

#[test]
fn settling_an_intent_frees_its_index_slot() {
    let marker = [0x21u8; 32];
    let id = [0x22u8; 32];
    let mut tree = StateTree::new();

    tree.hfi_intent_put(id, intent_bytes(HFI_INTENT_STATUS_FUNDED, marker));
    assert_eq!(tree.hfi_parked_intent_ids(&marker), vec![id]);

    // Funded -> Claimed is what `try_settle_parked_intent` writes back.
    tree.hfi_intent_put(id, intent_bytes(STATUS_CLAIMED, marker));
    assert!(
        tree.hfi_parked_intent_ids(&marker).is_empty(),
        "a settled intent must leave the index so the next 0x0B makes progress"
    );
}

#[test]
fn removing_an_intent_unindexes_it() {
    let marker = [0x31u8; 32];
    let id = [0x32u8; 32];
    let mut tree = StateTree::new();
    tree.hfi_intent_put(id, intent_bytes(HFI_INTENT_STATUS_FUNDED, marker));
    tree.hfi_intent_remove(&id);
    assert!(tree.hfi_parked_intent_ids(&marker).is_empty());
}

/// `0x0B` prices gas from this count; it must track the index exactly.
#[test]
fn parked_intent_count_matches_the_index() {
    let marker = [0x41u8; 32];
    let mut tree = StateTree::new();
    assert_eq!(tree.hfi_parked_intent_count(&marker), 0);
    for i in 0u8..3 {
        let mut id = [0x42u8; 32];
        id[31] = i;
        tree.hfi_intent_put(id, intent_bytes(HFI_INTENT_STATUS_FUNDED, marker));
    }
    tree.hfi_intent_put([0x43u8; 32], intent_bytes(STATUS_CREATED, marker));
    assert_eq!(tree.hfi_parked_intent_count(&marker), 3);
    assert_eq!(
        tree.hfi_parked_intent_count(&marker),
        tree.hfi_parked_intent_ids(&marker).len()
    );
}

/// `0x0B` scans at most a fixed number of parked intents; the bounded read
/// must return exactly the first ids of the full index, in the same order.
#[test]
fn bounded_parked_read_returns_the_first_ids_in_order() {
    let marker = [0x51u8; 32];
    let mut tree = StateTree::new();
    for i in (0u8..10).rev() {
        let mut id = [0x52u8; 32];
        id[31] = i;
        tree.hfi_intent_put(id, intent_bytes(HFI_INTENT_STATUS_FUNDED, marker));
    }
    let all = tree.hfi_parked_intent_ids(&marker);
    assert_eq!(all.len(), 10);
    assert_eq!(tree.hfi_parked_intent_ids_first(&marker, 4), all[..4].to_vec());
    assert_eq!(tree.hfi_parked_intent_ids_first(&marker, 64), all);
    assert!(tree.hfi_parked_intent_ids_first(&[0x53u8; 32], 4).is_empty());
}
