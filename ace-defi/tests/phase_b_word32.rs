//! Phase B for a 32-byte-word destination (Solana), through the same indexing ACE runs.
//!
//! Nothing here may disturb the built-in families: the golden tests freeze those. This file
//! covers the new path: before a profile is registered Solana assets leave no trace, and after
//! it they get leaves, roots and proofs a vault can verify.

use ace_defi::phase_b_accumulator::*;
use ace_defi::phase_b_egress::*;
use ace_defi::types::{DepositRecord, ExternalAsset, ExternalChain, WithdrawalRecord};
use ace_defi::wire::index_withdrawal_record;
use ace_defi::{DestinationProfile, DestinationRegistry};
use ace_model::account::AccountId;
use ace_model::state_tree::StateTree;
use tiny_keccak::{Hasher, Keccak};

const MINT: [u8; 32] = [0x47; 32];

fn keccak(data: &[u8]) -> [u8; 32] {
    let mut hasher = Keccak::v256();
    hasher.update(data);
    let mut out = [0u8; 32];
    hasher.finalize(&mut out);
    out
}

fn profile() -> DestinationProfile {
    DestinationProfile {
        chain_name: "solana".into(),
        address_len: 32,
        leaf_scheme: ace_defi::destination::LEAF_SCHEME_WORD32,
        statement_domain: keccak(b"ACE-SOL-L2-COMMIT-V1"),
        sig_scheme: ace_defi::destination::SIG_SCHEME_ED25519,
        tx_hash_scheme: ace_defi::destination::TX_HASH_SCHEME_SHA256_SIGNATURE,
        deposit_tree: true,
    }
}

fn sol_domain() -> [u8; 32] {
    phase_b_destination_domain("solana")
}

fn withdrawal(id: u64, amount: u128, dest: Vec<u8>) -> WithdrawalRecord {
    WithdrawalRecord {
        withdrawal_id: id,
        intent_id: [0x11; 32],
        asset: ExternalAsset::SplToken(MINT),
        amount,
        sender: AccountId::from_bytes([0x22; 32]),
        external_dest: dest,
        requested_at: 1,
        completed: false,
    }
}

fn sol_deposit(intent: u8, depositor: u8, amount: u128) -> DepositRecord {
    let (intent, depositor, recipient) = ([intent; 32], [depositor; 32], AccountId::from_bytes([0x44; 32]));
    DepositRecord {
        deposit_id: word32_deposit_id("solana", &[0x63; 32], &intent, &depositor, &MINT, amount, recipient.as_bytes()).unwrap(),
        intent_id: intent,
        asset: ExternalAsset::SplToken(MINT),
        amount,
        recipient,
        processed_at: 7,
        source_sender: depositor.to_vec(),
        source_chain_id: 0,
        source_contract: vec![0x63; 32],
        source_nonce: 0,
    }
}

fn hex32(value: &str) -> [u8; 32] {
    hex::decode(value.trim_start_matches("0x")).unwrap().try_into().unwrap()
}

#[test]
fn before_registration_solana_assets_leave_no_trace() {
    let mut state = StateTree::new();
    index_withdrawal_record(&mut state, &withdrawal(0, 5, vec![0x51; 32])).unwrap();
    assert_eq!(phase_b_word32_destination(&state, &ExternalAsset::SplToken(MINT)).unwrap(), None);
    assert_eq!(leaf_count(&state, &sol_domain()), 0);
    assert_eq!(withdrawals_root(&state, &sol_domain()), phase_b_empty_root());
    assert!(withdrawal_proof(&state, 0).unwrap().is_none());
    // A vault deposit cannot mint without a deposits-tree leaf, or its depositor could unbond it later.
    assert!(record_deposit(&mut state, &sol_deposit(1, 2, 9)).is_err());
    DestinationRegistry::register(&mut state, &DestinationProfile { deposit_tree: false, ..profile() }).unwrap();
    assert!(record_deposit(&mut state, &sol_deposit(1, 2, 9)).is_err());
    assert_eq!(deposit_leaf_count(&state, &sol_domain()), 0);
}

#[test]
fn registered_withdrawals_get_leaves_roots_and_vault_verifiable_proofs() {
    let mut state = StateTree::new();
    DestinationRegistry::register(&mut state, &profile()).unwrap();
    let recipients = [[0x51u8; 32], [0x52; 32], [0x53; 32]];
    for (id, recipient) in recipients.iter().enumerate() {
        index_withdrawal_record(&mut state, &withdrawal(id as u64, 1_000 + id as u128, recipient.to_vec())).unwrap();
    }
    assert_eq!(leaf_count(&state, &sol_domain()), 3);
    let root = withdrawals_root(&state, &sol_domain());
    assert_ne!(root, phase_b_empty_root());

    // Indexing again does not add a second leaf.
    index_withdrawal_record(&mut state, &withdrawal(0, 1_000, recipients[0].to_vec())).unwrap();
    assert_eq!(leaf_count(&state, &sol_domain()), 3);

    for (id, recipient) in recipients.iter().enumerate() {
        let proof = withdrawal_proof(&state, id as u64).unwrap().expect("proof");
        assert_eq!(proof.destination, "solana");
        assert_eq!(hex32(&proof.token), MINT);
        assert_eq!(hex32(&proof.recipient), *recipient);
        assert_eq!(proof.proof.len(), PHASE_B_TREE_DEPTH);
        // Recompute the leaf independently, as the vault program does, and fold the proof.
        let key = phase_b_withdrawal_key(&sol_domain(), &[0u8; 32], id as u64);
        assert_eq!(hex32(&proof.withdrawal_key), key);
        let leaf = word32_withdrawal_leaf(&key, &MINT, recipient, 1_000 + id as u128);
        assert_eq!(hex32(&proof.leaf), leaf);
        let siblings: Vec<[u8; 32]> = proof.proof.iter().map(|n| hex32(n)).collect();
        assert_eq!(phase_b_merkle_root(leaf, &siblings, proof.leaf_index), root);
        assert_eq!(hex32(&proof.withdrawals_root), root);
    }
}

#[test]
fn a_historical_withdrawal_proof_reproduces_the_committed_root() {
    let mut state = StateTree::new();
    DestinationRegistry::register(&mut state, &profile()).unwrap();
    index_withdrawal_record(&mut state, &withdrawal(0, 10, vec![0x51; 32])).unwrap();
    let committed_root = withdrawals_root(&state, &sol_domain());
    let committed_count = leaf_count(&state, &sol_domain());
    index_withdrawal_record(&mut state, &withdrawal(1, 20, vec![0x52; 32])).unwrap();
    assert_ne!(withdrawals_root(&state, &sol_domain()), committed_root);

    let proof = withdrawal_proof_at(&state, 0, Some(committed_root), Some(committed_count)).unwrap().unwrap();
    let key = phase_b_withdrawal_key(&sol_domain(), &[0u8; 32], 0);
    let leaf = word32_withdrawal_leaf(&key, &MINT, &[0x51; 32], 10);
    let siblings: Vec<[u8; 32]> = proof.proof.iter().map(|n| hex32(n)).collect();
    assert_eq!(phase_b_merkle_root(leaf, &siblings, proof.leaf_index), committed_root);
    // A leaf that did not exist yet has no proof at that checkpoint.
    assert!(withdrawal_proof_at(&state, 1, Some(committed_root), Some(committed_count)).unwrap().is_none());
}

#[test]
fn a_withdrawal_to_a_non_32_byte_address_is_refused() {
    let mut state = StateTree::new();
    DestinationRegistry::register(&mut state, &profile()).unwrap();
    let err = index_withdrawal_record(&mut state, &withdrawal(0, 5, vec![0x51; 20])).unwrap_err();
    assert!(err.to_string().contains("20-byte destination"), "{err}");
}

#[test]
fn deposits_are_checked_against_the_vault_preimage_and_provable() {
    let mut state = StateTree::new();
    DestinationRegistry::register(&mut state, &profile()).unwrap();
    let first = sol_deposit(1, 2, 25_000_000);
    assert_eq!(record_deposit(&mut state, &first).unwrap(), Some(0));
    assert_eq!(record_deposit(&mut state, &first).unwrap(), None, "idempotent");
    assert_eq!(deposit_leaf_count(&state, &sol_domain()), 1);
    let first_root = deposits_root(&state, &sol_domain());
    assert_ne!(first_root, phase_b_deposit_empty_root());

    // Inclusion proof, recomputed independently the way the vault's `mark_minted` does.
    let proof = deposit_proof(&state, first.deposit_id).unwrap().expect("proof");
    assert!(proof.occupied);
    assert_eq!(proof.destination, "solana");
    assert_eq!(hex32(&proof.token), MINT);
    assert_eq!(hex32(&proof.depositor), [2u8; 32]);
    let leaf = word32_deposit_leaf(&first.deposit_id, &MINT, &[2; 32], 25_000_000, first.recipient.as_bytes());
    assert_eq!(hex32(&proof.leaf), leaf);
    let siblings: Vec<[u8; 32]> = proof.proof.iter().map(|n| hex32(n)).collect();
    let path = deposit_smt_index(&first.deposit_id);
    assert_eq!(phase_b_merkle_root_be(leaf, &siblings, &path), first_root);

    // A second deposit moves the root; the first one is still provable against the old root.
    let second = sol_deposit(3, 4, 1_000_000);
    record_deposit(&mut state, &second).unwrap();
    assert_ne!(deposits_root(&state, &sol_domain()), first_root);
    let old = deposit_proof_at(&state, first.deposit_id, first_root).unwrap().expect("historical proof");
    let old_siblings: Vec<[u8; 32]> = old.proof.iter().map(|n| hex32(n)).collect();
    assert_eq!(phase_b_merkle_root_be(leaf, &old_siblings, &path), first_root);
    // The second deposit is absent from the old root.
    assert!(deposit_proof_at(&state, second.deposit_id, first_root).unwrap().is_none());

    // Exclusion proof for an id that was never deposited folds an empty leaf to the live root.
    let absent = [0x99u8; 32];
    let live = deposits_root(&state, &sol_domain());
    let exclusion = deposit_exclusion_proof(&state, absent).unwrap().expect("exclusion proof");
    assert!(!exclusion.occupied);
    assert_eq!(exclusion.destination, "solana");
    let ex_siblings: Vec<[u8; 32]> = exclusion.proof.iter().map(|n| hex32(n)).collect();
    assert_eq!(phase_b_merkle_root_be([0u8; 32], &ex_siblings, &deposit_smt_index(&absent)), live);
}

#[test]
fn a_deposit_whose_id_is_not_the_vault_preimage_is_refused() {
    let mut state = StateTree::new();
    DestinationRegistry::register(&mut state, &profile()).unwrap();
    let mut forged = sol_deposit(1, 2, 25_000_000);
    forged.amount += 1; // the id was derived for the real amount
    let err = record_deposit(&mut state, &forged).unwrap_err();
    assert!(err.to_string().contains("does not match vault preimage"), "{err}");

    for mutate in [
        (|d: &mut DepositRecord| d.source_sender = vec![1; 20]) as fn(&mut DepositRecord),
        |d| d.source_sender.clear(),
        |d| d.source_contract = vec![1; 20],
    ] {
        let mut bad = sol_deposit(1, 2, 25_000_000);
        mutate(&mut bad);
        assert!(record_deposit(&mut state, &bad).is_err());
    }
    assert_eq!(deposit_leaf_count(&state, &sol_domain()), 0);
}

#[test]
fn registering_solana_does_not_move_any_built_in_tree() {
    let mut plain = StateTree::new();
    let mut registered = StateTree::new();
    DestinationRegistry::register(&mut registered, &profile()).unwrap();
    for state in [&mut plain, &mut registered] {
        index_withdrawal_record(
            state,
            &WithdrawalRecord {
                withdrawal_id: 0,
                intent_id: [0x11; 32],
                asset: ExternalAsset::Erc20([0x44; 20]),
                amount: 7,
                sender: AccountId::from_bytes([0x22; 32]),
                external_dest: vec![0x33; 20],
                requested_at: 1,
                completed: false,
            },
        )
        .unwrap();
    }
    for chain in ["ethereum", "bsc", "base", "tron"] {
        let d = phase_b_destination_domain(chain);
        assert_eq!(withdrawals_root(&plain, &d), withdrawals_root(&registered, &d), "{chain}");
        assert_eq!(deposits_root(&plain, &d), deposits_root(&registered, &d), "{chain}");
    }
    assert_eq!(ExternalChain::Solana.builtin_name(), Some("solana"));
}

// ───────────────────────── Aptos ─────────────────────────

fn aptos_profile() -> DestinationProfile {
    DestinationProfile {
        chain_name: "aptos".into(),
        address_len: 32,
        leaf_scheme: ace_defi::destination::LEAF_SCHEME_WORD32,
        statement_domain: keccak(b"ACE-APT-L2-COMMIT-V1"),
        sig_scheme: ace_defi::destination::SIG_SCHEME_ED25519,
        // Aptos transaction hashes are 32 bytes, so ACE records them as they are.
        tx_hash_scheme: ace_defi::destination::TX_HASH_SCHEME_RAW,
        deposit_tree: true,
    }
}

#[test]
fn aptos_withdrawals_and_deposits_use_their_own_trees() {
    let metadata = [0x47u8; 32];
    let domain = phase_b_destination_domain("aptos");
    let mut state = StateTree::new();
    // Nothing is recorded before the profile exists.
    let asset = ExternalAsset::AptosFa(metadata);
    assert_eq!(phase_b_word32_destination(&state, &asset).unwrap(), None);

    DestinationRegistry::register(&mut state, &aptos_profile()).unwrap();
    DestinationRegistry::register(&mut state, &profile()).unwrap(); // Solana alongside

    // A withdrawal to an Aptos address.
    let record = WithdrawalRecord {
        withdrawal_id: 0,
        intent_id: [0x11; 32],
        asset: asset.clone(),
        amount: 7_000_000,
        sender: AccountId::from_bytes([0x22; 32]),
        external_dest: vec![0x55; 32],
        requested_at: 1,
        completed: false,
    };
    index_withdrawal_record(&mut state, &record).unwrap();
    assert_eq!(leaf_count(&state, &domain), 1);
    assert_eq!(leaf_count(&state, &sol_domain()), 0, "the Solana tree is untouched");
    let proof = withdrawal_proof(&state, 0).unwrap().expect("proof");
    assert_eq!(proof.destination, "aptos");
    let key = phase_b_withdrawal_key(&domain, &[0u8; 32], 0);
    let leaf = word32_withdrawal_leaf(&key, &metadata, &[0x55; 32], 7_000_000);
    assert_eq!(hex32(&proof.leaf), leaf);
    let siblings: Vec<[u8; 32]> = proof.proof.iter().map(|n| hex32(n)).collect();
    assert_eq!(phase_b_merkle_root(leaf, &siblings, proof.leaf_index), withdrawals_root(&state, &domain));

    // A deposit: ACE re-derives the id with the Aptos tag, so a Solana-tagged id is refused.
    let (intent, depositor, recipient) = ([0x22u8; 32], [0x11u8; 32], AccountId::from_bytes([0x44; 32]));
    let deposit = |id: [u8; 32]| DepositRecord {
        deposit_id: id,
        intent_id: intent,
        asset: asset.clone(),
        amount: 25_000_000,
        recipient,
        processed_at: 1,
        source_sender: depositor.to_vec(),
        source_chain_id: 0,
        source_contract: vec![0xCA; 32],
        source_nonce: 0,
    };
    let solana_tagged = word32_deposit_id("solana", &[0xCA; 32], &intent, &depositor, &metadata, 25_000_000, recipient.as_bytes()).unwrap();
    assert!(record_deposit(&mut state, &deposit(solana_tagged)).is_err());
    // The id binds the source vault, so an id derived for another vault is refused.
    let other_vault = word32_deposit_id("aptos", &[0xCB; 32], &intent, &depositor, &metadata, 25_000_000, recipient.as_bytes()).unwrap();
    assert!(record_deposit(&mut state, &deposit(other_vault)).is_err());
    let aptos_id = word32_deposit_id("aptos", &[0xCA; 32], &intent, &depositor, &metadata, 25_000_000, recipient.as_bytes()).unwrap();
    assert_ne!(aptos_id, solana_tagged);
    assert_eq!(record_deposit(&mut state, &deposit(aptos_id)).unwrap(), Some(0));
    assert_eq!(deposit_leaf_count(&state, &domain), 1);
    assert_eq!(deposit_leaf_count(&state, &sol_domain()), 0);
    let dp = deposit_proof(&state, aptos_id).unwrap().expect("proof");
    assert_eq!(dp.destination, "aptos");
    let leaf = word32_deposit_leaf(&aptos_id, &metadata, &depositor, 25_000_000, recipient.as_bytes());
    let siblings: Vec<[u8; 32]> = dp.proof.iter().map(|n| hex32(n)).collect();
    assert_eq!(phase_b_merkle_root_be(leaf, &siblings, &deposit_smt_index(&aptos_id)), deposits_root(&state, &domain));
}

#[test]
fn an_aptos_asset_does_not_borrow_the_solana_profile() {
    let mut state = StateTree::new();
    DestinationRegistry::register(&mut state, &profile()).unwrap(); // only Solana registered
    assert_eq!(
        phase_b_word32_destination(&state, &ExternalAsset::AptosFa([1; 32])).unwrap(),
        None,
        "an Aptos asset needs the Aptos profile"
    );
}
