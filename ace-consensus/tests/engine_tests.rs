use ace_consensus::engine::ConsensusEngine;
use ace_consensus::leader_schedule::LeaderSchedule;
use ace_consensus::poh::PohChain;
use ace_consensus::validator_set::{Validator, ValidatorSet};
use ace_model::account::AccountId;
use ace_model::sharded_state::ShardedState;
use ace_n_vm::NVm;
use ace_runtime::crypto::TaggedPubkey;
use ace_runtime::types::capability::ValidatorCapabilities;

fn make_engine() -> (ConsensusEngine, AccountId) {
    let local_id = AccountId([1u8; 32]);
    let validators = vec![Validator {
        id_com: local_id,
        stake: 100,
        index: 0,
        signing_pubkey: TaggedPubkey::ed25519([0u8; 32]),
        capabilities: ValidatorCapabilities::default(),
    }];
    let vs = ValidatorSet::new(validators);

    // With a single validator, any seed works
    let seed = [0u8; 32];
    let schedule = LeaderSchedule::new(seed);
    // With a single validator, any seed works
    assert_eq!(schedule.leader_for_slot(0, &vs), local_id);

    let poh = PohChain::new([0u8; 32]);
    let n_vm = NVm::with_defaults();
    let engine = ConsensusEngine::new(local_id, schedule, vs, poh, n_vm, [0u8; 32]);
    (engine, local_id)
}

fn make_state_with_account(id: AccountId, balance: u64) -> ShardedState {
    use ace_model::account::Account;
    let mut state = ShardedState::new();
    let account = Account {
        id_com: id,
        balance,
        nonce: 0,
        code_hash: None,
        code: None,
        storage_root: [0u8; 32],
        xid: None,
        xaddress: None,
        evm_address: None,
        tron_address: None,
        solana_address: None,
        btc_address: None,
        auth_pubkey: TaggedPubkey::ed25519([0u8; 32]),
        auth_keys: Vec::new(),
        last_touched_slot: 0,
    };
    state.insert(account);
    state
}

#[test]
fn is_leader_single_validator() {
    let (engine, _) = make_engine();
    // Single validator is always the leader
    assert!(engine.is_leader(0));
    assert!(engine.is_leader(1));
    assert!(engine.is_leader(100));
}

#[test]
fn rebuild_full_validator_set_rejects_invalid_persisted_admission() {
    let (mut engine, local_id) = make_engine();
    let duplicate = Validator {
        id_com: local_id,
        stake: 100,
        index: 1,
        signing_pubkey: TaggedPubkey::ed25519([1u8; 32]),
        capabilities: ValidatorCapabilities::default(),
    };
    let err = engine.rebuild_full_validator_set(&[duplicate]).unwrap_err();
    assert!(err.contains("invalid persisted validator admission"));
}

#[test]
fn finality_state_nonexistent_slot() {
    let (engine, _) = make_engine();
    assert!(engine.finality_state(999).is_none());
}

#[test]
fn cleanup_finalized_drops_snapshots_past_rollback_window() {
    let (mut engine, local_id) = make_engine();
    let state = make_state_with_account(local_id, 1_000_000);

    engine.store_snapshot(1, state.snapshot());
    engine.cleanup_finalized(20, 50);

    assert!(
        engine.take_snapshot(1).is_none(),
        "snapshot older than the rollback window should be released"
    );
}

#[test]
fn cleanup_finalized_keeps_recent_unresolved_snapshot() {
    let (mut engine, local_id) = make_engine();
    let state = make_state_with_account(local_id, 1_000_000);

    engine.store_snapshot(15, state.snapshot());
    engine.cleanup_finalized(20, 50);

    assert!(
        engine.take_snapshot(15).is_some(),
        "recent unresolved snapshot should remain available for rollback"
    );
}

/// 2026-12-02: a new full node replaying or syncing blocks faster than slots pass kept a full state clone
/// per block until the next periodic cleanup and ran out of memory after about 2,000 blocks. Storing a
/// snapshot now drops those past the rollback window without waiting for a cleanup.
#[test]
fn store_snapshot_drops_snapshots_past_rollback_window_without_cleanup() {
    let (mut engine, local_id) = make_engine();
    let state = make_state_with_account(local_id, 1_000_000);

    for slot in 1..=100 {
        engine.store_snapshot(slot, state.snapshot());
    }

    assert!(engine.take_snapshot(1).is_none(), "an old snapshot was kept until a cleanup");
    assert!(engine.take_snapshot(91).is_none(), "a snapshot past the window was kept");
    assert!(engine.take_snapshot(92).is_some(), "a snapshot inside the window was dropped");
    assert!(engine.take_snapshot(100).is_some(), "the newest snapshot was dropped");
}

/// Three equal validators at height 1, round 0: the local one has the proposal and has prevoted it.
fn engine_in_prevote() -> (ConsensusEngine, [u8; 32]) {
    use ace_consensus::{RoundStep, TendermintAction};
    let validators = (1..=3u8)
        .map(|n| Validator {
            id_com: AccountId([n; 32]),
            stake: 100,
            index: u32::from(n) - 1,
            signing_pubkey: TaggedPubkey::ed25519([n; 32]),
            capabilities: ValidatorCapabilities::default(),
        })
        .collect();
    let mut engine = ConsensusEngine::new(
        AccountId([1; 32]),
        LeaderSchedule::new([0; 32]),
        ValidatorSet::new(validators),
        PohChain::new([0; 32]),
        NVm::with_defaults(),
        [0; 32],
    );
    let hash = [0xAA; 32];
    assert!(matches!(
        engine.tendermint.on_proposal(1, 0, hash, None),
        TendermintAction::BroadcastPrevote { .. }
    ));
    engine.on_prevote(1, 0, hash, AccountId([1; 32]), 100);
    engine.round_timer.start_step(0, RoundStep::Prevote);
    (engine, hash)
}

/// The prevote timeout is for a round whose votes are split, so it starts once more than 2/3 have prevoted (Tendermint
/// line 34), not at the node's own prevote. Two of three equal validators must wait for the third, whose late prevote
/// still commits the block in this round.
#[test]
fn prevote_timeout_waits_for_two_thirds_of_the_prevotes() {
    use ace_consensus::{RoundStep, TendermintAction};
    let (mut engine, hash) = engine_in_prevote();
    engine.on_prevote(1, 0, hash, AccountId([2; 32]), 100);
    assert!(engine.round_timer.step_deadline().is_none(), "timing out with 200 of 300 prevoted");
    assert!(matches!(
        engine.on_prevote(1, 0, hash, AccountId([3; 32]), 100),
        TendermintAction::BroadcastPrecommit { block_hash, .. } if block_hash == hash
    ));
    assert_eq!(engine.current_step(), RoundStep::Precommit);
}

/// With more than 2/3 of the prevotes but no block among them above 2/3, the prevote timeout starts, and later
/// prevotes or loop turns do not start it again.
#[test]
fn prevote_timeout_starts_once_on_split_prevotes() {
    use ace_consensus::{RoundStep, TendermintAction};
    let (mut engine, hash) = engine_in_prevote();
    engine.on_prevote(1, 0, hash, AccountId([2; 32]), 100);
    engine.start_prevote_timeout_at_two_thirds();
    assert!(engine.round_timer.step_deadline().is_none(), "200 of 300 is not more than 2/3");

    engine.on_prevote(1, 0, [0; 32], AccountId([3; 32]), 100);
    assert_eq!(engine.current_step(), RoundStep::Prevote);
    engine.start_prevote_timeout_at_two_thirds();
    let deadline = engine.round_timer.step_deadline().expect("split prevotes must time out");
    std::thread::sleep(std::time::Duration::from_millis(5));
    engine.start_prevote_timeout_at_two_thirds();
    assert_eq!(engine.round_timer.step_deadline(), Some(deadline), "the timeout started again");
    assert!(matches!(
        engine.on_timeout(),
        TendermintAction::BroadcastPrecommit { block_hash: [0, ..], .. }
    ));
}

/// With one validator offline the prevote timeout never starts, but the wall-clock round still moves the node on.
#[test]
fn a_prevote_step_without_its_timeout_still_follows_the_wall_clock_round() {
    use ace_consensus::{RoundStep, TendermintAction};
    let (mut engine, hash) = engine_in_prevote();
    engine.on_prevote(1, 0, hash, AccountId([2; 32]), 100);
    engine.start_prevote_timeout_at_two_thirds();
    assert!(engine.round_timer.step_deadline().is_none());
    assert_eq!(
        engine.tendermint.align_to_scheduled_round(1),
        TendermintAction::ScheduleProposal { height: 1, round: 1 }
    );
    assert_eq!((engine.current_round(), engine.current_step()), (1, RoundStep::Propose));
}
