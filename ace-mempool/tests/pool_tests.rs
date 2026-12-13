use ace_engine::executor::{TransactionOp, ANONYMOUS_SPENDER};
use ace_mempool::error::MempoolError;
use ace_mempool::pool::{Mempool, MempoolConfig, MempoolStateCounts};
use ace_model::account::AccountId;
use ace_model::sharded_state::ShardedState;
use ace_runtime::crypto::attestation::{auth_public_key_from_seed, make_credential};
use ace_runtime::crypto::sig_algo::SignatureAlgorithm;
use ace_runtime::crypto::TaggedSignature;
use ace_runtime::types::attestation::{Attestation, Domain};
use ace_runtime::types::transaction::{RawChainKind, Transaction};
use ed25519_dalek::{Signer, SigningKey};
use parking_lot::RwLock;
use sha2::{Digest, Sha256};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

fn make_valid_tx(payload: &[u8]) -> Transaction {
    let mut hasher = Sha256::new();
    hasher.update(payload);
    let result = hasher.finalize();
    let mut obj_hash = [0u8; 32];
    obj_hash.copy_from_slice(&result);

    Transaction::new(
        payload.to_vec(),
        Attestation {
            obj_hash,
            idcom: [1u8; 32],
            domain: Domain::new(122_766, 0),
            context_tag: [0u8; 16],
            credential: TaggedSignature::ed25519([0u8; 64]),
        },
    )
}

fn make_signed_create_account_tx(sender_seed: [u8; 32], sender: AccountId) -> Transaction {
    let payload = TransactionOp::CreateAccount {
        nonce: 0,
        id_com: AccountId([0x99; 32]),
        initial_credit: 0,
        auth_pubkey: auth_public_key_from_seed(&sender_seed),
    }
    .encode();
    let mut obj_hash = [0u8; 32];
    obj_hash.copy_from_slice(&Sha256::digest(&payload));
    let domain = Domain::new(122_766, 0);
    Transaction::new(
        payload,
        Attestation {
            obj_hash,
            idcom: sender.0,
            domain,
            context_tag: [0u8; 16],
            credential: make_credential(&sender_seed, &obj_hash, &sender.0, &domain, &[0u8; 16]),
        },
    )
}

fn make_signed_transfer_tx(
    sender_seed: [u8; 32],
    sender: AccountId,
    nonce: u64,
    recipient: AccountId,
    amount: u64,
) -> Transaction {
    let payload = TransactionOp::Transfer {
        nonce,
        to: recipient,
        amount,
    }
    .encode();
    let mut obj_hash = [0u8; 32];
    obj_hash.copy_from_slice(&Sha256::digest(&payload));
    let domain = Domain::new(122_766, 0);
    Transaction::new(
        payload,
        Attestation {
            obj_hash,
            idcom: sender.0,
            domain,
            context_tag: [0u8; 16],
            credential: make_credential(&sender_seed, &obj_hash, &sender.0, &domain, &[0u8; 16]),
        },
    )
}

fn make_bridge_deposit_tx(signing_key: &SigningKey) -> Transaction {
    let deposit = ace_defi::DepositRecord {
        deposit_id: [0xA1; 32],
        intent_id: [0xA2; 32],
        asset: ace_defi::ExternalAsset::Native(ace_defi::ExternalChain::Ethereum),
        amount: 100,
        recipient: AccountId([0xA3; 32]),
        processed_at: 10,
        source_sender: vec![],
        source_chain_id: 0,
        source_contract: vec![],
        source_nonce: 0,
    };
    let signature = signing_key.sign(&ace_defi::hash_deposit_record(&deposit, 122_766));
    let signed = ace_defi::SignedDepositRecord {
        deposit,
        relayer_pubkey: signing_key.verifying_key().to_bytes(),
        mint_deadline: 0,
        relayer_signature: signature.to_bytes(),
    };
    let payload = ace_defi::encode_signed_deposit_payload(&signed).unwrap();
    let mut obj_hash = [0u8; 32];
    obj_hash.copy_from_slice(&Sha256::digest(&payload));
    Transaction::new(
        payload,
        Attestation {
            obj_hash,
            idcom: ace_defi::bridge_deposit_tx_idcom(&signed),
            domain: Domain::new(122_766, 0),
            context_tag: [0u8; 16],
            credential: TaggedSignature::ed25519([0u8; 64]),
        },
    )
}

fn make_signed_add_auth_key_tx(
    sender_seed: [u8; 32],
    sender: AccountId,
    nonce: u64,
    auth_pubkey: ace_runtime::crypto::TaggedPubkey,
) -> Transaction {
    let payload = TransactionOp::AddAuthKey { nonce, auth_pubkey }.encode();
    let mut obj_hash = [0u8; 32];
    obj_hash.copy_from_slice(&Sha256::digest(&payload));
    let domain = Domain::new(122_766, 0);
    Transaction::new(
        payload,
        Attestation {
            obj_hash,
            idcom: sender.0,
            domain,
            context_tag: [0u8; 16],
            credential: make_credential(&sender_seed, &obj_hash, &sender.0, &domain, &[0u8; 16]),
        },
    )
}

#[test]
fn insert_and_get() {
    let pool = Mempool::new(MempoolConfig::default());
    let tx = make_valid_tx(b"hello");
    let hash = pool.insert(tx.clone()).unwrap();

    assert!(pool.contains(&hash));
    assert_eq!(pool.pending_count(), 1);
    assert_eq!(pool.get(&hash).unwrap().payload, b"hello");
}

/// An ACE Liquid payload shorter than
/// opcode + sub-opcode + nonce has no nonce to consume, so it is refused.
#[test]
fn reject_liquid_payload_without_nonce() {
    let pool = Mempool::new(MempoolConfig::default());
    for len in 1..10 {
        let mut payload = vec![0u8; len];
        payload[0] = 0x0F;
        let result = pool.insert(make_valid_tx(&payload));
        assert!(matches!(result, Err(MempoolError::InvalidFormat(_))), "len {len}: {result:?}");
    }
    let mut payload = vec![0u8; 10];
    payload[0] = 0x0F;
    assert!(pool.insert(make_valid_tx(&payload)).is_ok());
}

#[test]
fn reject_duplicate() {
    let pool = Mempool::new(MempoolConfig::default());
    let tx = make_valid_tx(b"hello");
    pool.insert(tx.clone()).unwrap();
    let result = pool.insert(tx);
    assert!(matches!(result, Err(MempoolError::DuplicateTransaction(_))));
}

#[test]
fn reject_when_full() {
    let pool = Mempool::new(MempoolConfig {
        max_size: 2,
        ..MempoolConfig::default()
    });
    pool.insert(make_valid_tx(b"tx1")).unwrap();
    pool.insert(make_valid_tx(b"tx2")).unwrap();
    let result = pool.insert(make_valid_tx(b"tx3"));
    assert!(matches!(result, Err(MempoolError::PoolFull { .. })));
}

#[test]
fn drain_batch_fifo() {
    let pool = Mempool::new(MempoolConfig::default());
    pool.insert(make_valid_tx(b"first")).unwrap();
    pool.insert(make_valid_tx(b"second")).unwrap();
    pool.insert(make_valid_tx(b"third")).unwrap();

    let batch = pool.drain_batch(2);
    assert_eq!(batch.len(), 2);
    assert_eq!(batch[0].payload, b"first");
    assert_eq!(batch[1].payload, b"second");
    assert_eq!(pool.pending_count(), 1);
}

#[test]
fn drain_batch_more_than_available() {
    let pool = Mempool::new(MempoolConfig::default());
    pool.insert(make_valid_tx(b"only")).unwrap();

    let batch = pool.drain_batch(100);
    assert_eq!(batch.len(), 1);
    assert_eq!(pool.pending_count(), 0);
}

#[test]
fn requeue_after_drain() {
    let pool = Mempool::new(MempoolConfig::default());
    pool.insert(make_valid_tx(b"tx1")).unwrap();
    pool.insert(make_valid_tx(b"tx2")).unwrap();

    let batch = pool.drain_batch(2);
    assert_eq!(pool.pending_count(), 0);

    pool.requeue(batch);
    assert_eq!(pool.pending_count(), 2);

    // Requeued txs should be drained again
    let batch2 = pool.drain_batch(2);
    assert_eq!(batch2.len(), 2);
}

#[test]
fn drain_releases_sender_quota() {
    let pool = Mempool::new(MempoolConfig {
        max_size: 256,
        ..MempoolConfig::default()
    });

    for i in 0..100 {
        let payload = format!("sender-quota-{i}");
        pool.insert(make_valid_tx(payload.as_bytes())).unwrap();
    }

    let drained = pool.drain_batch(100);
    assert_eq!(drained.len(), 100);
    assert_eq!(pool.pending_count(), 0);

    let hash = pool
        .insert(make_valid_tx(b"sender-quota-after-drain"))
        .expect("drained sender quota should be released");
    assert!(pool.contains(&hash));
}

#[test]
fn requeue_restores_sender_quota() {
    let pool = Mempool::new(MempoolConfig {
        max_size: 256,
        ..MempoolConfig::default()
    });

    for i in 0..100 {
        let payload = format!("sender-requeue-{i}");
        pool.insert(make_valid_tx(payload.as_bytes())).unwrap();
    }

    let drained = pool.drain_batch(100);
    assert_eq!(drained.len(), 100);

    pool.requeue(drained);
    assert_eq!(pool.pending_count(), 100);

    let hash = pool
        .insert(make_valid_tx(b"sender-requeue-overflow"))
        .expect("requeued transactions should remain present and not corrupt sender accounting");
    assert!(pool.contains(&hash));
}

#[test]
fn remove_transaction() {
    let pool = Mempool::new(MempoolConfig::default());
    let tx = make_valid_tx(b"removeme");
    let hash = pool.insert(tx).unwrap();

    let removed = pool.remove(&hash);
    assert!(removed.is_some());
    assert!(!pool.contains(&hash));
    assert_eq!(pool.pending_count(), 0);
}

#[test]
fn remove_many_updates_counts_once() {
    let pool = Mempool::new(MempoolConfig::default());
    let hash_a = pool.insert(make_valid_tx(b"remove-many-a")).unwrap();
    let hash_b = pool.insert(make_valid_tx(b"remove-many-b")).unwrap();
    let hash_c = pool.insert(make_valid_tx(b"remove-many-c")).unwrap();
    assert_eq!(pool.pending_count(), 3);
    assert_eq!(
        pool.state_counts().ready_executable + pool.state_counts().unordered_executable,
        3
    );

    let missing = [9u8; 32];
    let removed = pool.remove_many(&[hash_a, missing, hash_b, hash_c]);
    assert_eq!(removed, 3);
    assert_eq!(pool.pending_count(), 0);
    assert_eq!(pool.ready_count(), 0);
    assert_eq!(
        pool.state_counts(),
        MempoolStateCounts {
            pending_total: 0,
            ..MempoolStateCounts::default()
        }
    );
    assert_eq!(pool.remove_many(&[]), 0);
}

#[test]
fn ready_count_ignores_lazily_removed_hashes() {
    let pool = Mempool::new(MempoolConfig::default());
    let hash1 = pool.insert(make_valid_tx(b"ready-1")).unwrap();
    pool.insert(make_valid_tx(b"ready-2")).unwrap();

    let removed = pool.remove(&hash1);
    assert!(removed.is_some());
    assert_eq!(pool.ready_count(), 1);

    let ready = pool.ready_transactions();
    assert_eq!(ready.len(), 1);
    assert_eq!(ready[0].payload, b"ready-2");

    let drained = pool.drain_batch(10);
    assert_eq!(drained.len(), 1);
    assert_eq!(drained[0].payload, b"ready-2");
}

#[test]
fn insert_rejects_self_create_account_for_unknown_sender() {
    // An account that does not exist has no balance and so cannot pay the fee.
    // Admitting a self-signed CreateAccount here made permanent state growth
    // free — one new account per transaction, at no cost to the sender.
    let state = Arc::new(RwLock::new(ShardedState::new()));
    let pool = Mempool::with_slot_and_state(
        MempoolConfig::default(),
        Arc::new(std::sync::atomic::AtomicU64::new(0)),
        state,
    );
    let sender = AccountId([0x44; 32]);
    let tx = make_signed_create_account_tx([0x55; 32], sender);

    let err = pool
        .insert(tx)
        .expect_err("an unfunded account must not be able to create itself");
    assert!(
        matches!(err, MempoolError::UnknownSender(id) if id == sender.0),
        "{err:?}"
    );
}

/// A public RPC node gossips what it admits; validators must judge the gossip
/// copy of a sponsored CreateAccount (ML-DSA-44 sponsor + ZK-ACE proof) exactly
/// as the public node judged the original. Stripping the sponsor credential made
/// validators drop every CreateAccount submitted through a public node.
#[test]
fn sponsored_create_account_gossip_copy_is_admitted_like_the_original() {
    use ace_runtime::crypto::attestation::{
        auth_public_key_from_ml_dsa_44_seed, make_credential_for_algorithm,
    };
    use ace_runtime::types::transaction::ZkAuth;

    let sponsor_seed = [0x5c; 32];
    let sponsor = AccountId([0x5d; 32]);
    let payload = TransactionOp::CreateAccount {
        nonce: 0,
        id_com: AccountId([0x99; 32]),
        initial_credit: 0,
        auth_pubkey: auth_public_key_from_seed(&[0x5e; 32]),
    }
    .encode();
    let mut obj_hash = [0u8; 32];
    obj_hash.copy_from_slice(&Sha256::digest(&payload));
    let domain = Domain::new(122_766, 0);
    let credential = make_credential_for_algorithm(
        &sponsor_seed,
        &obj_hash,
        &sponsor.0,
        &domain,
        &[0u8; 16],
        SignatureAlgorithm::MlDsa44,
    )
    .unwrap();
    let mut tx = Transaction::new(
        payload,
        Attestation {
            obj_hash,
            idcom: sponsor.0,
            domain,
            context_tag: [0u8; 16],
            credential,
        },
    );
    tx.zk_auth = Some(ZkAuth {
        proof: vec![0x01],
        target: [0u8; 32],
        rp_com: [0x11; 32],
        nonce: 0,
    });

    let node_pool = || {
        let mut state = ShardedState::new();
        state.insert(ace_model::account::Account::with_auth(
            sponsor,
            1_000_000_000,
            auth_public_key_from_ml_dsa_44_seed(&sponsor_seed),
        ));
        Mempool::with_slot_and_state(
            MempoolConfig::default(),
            Arc::new(AtomicU64::new(0)),
            Arc::new(RwLock::new(state)),
        )
    };
    let public_node = node_pool();
    let validator = node_pool();

    // No prover in this crate: the placeholder proof fails verification, so
    // both nodes must reach the same ZK-ACE verdict past the sponsor check.
    let at_public_node = public_node.insert(tx.clone()).unwrap_err().to_string();
    let at_validator = validator
        .insert_relay(tx.stripped_for_gossip())
        .unwrap_err()
        .to_string();
    assert!(at_public_node.contains("ZK-ACE"), "{at_public_node}");
    assert_eq!(at_validator, at_public_node);
}

#[test]
fn bridge_deposit_relay_requires_state_approved_relayer() {
    let signing_key = SigningKey::from_bytes(&[0xB1; 32]);
    let tx = make_bridge_deposit_tx(&signing_key);
    let state = Arc::new(RwLock::new(ShardedState::new()));
    let pool = Mempool::with_slot_and_state(
        MempoolConfig::default(),
        Arc::new(AtomicU64::new(0)),
        state.clone(),
    );

    let err = pool
        .insert_relay(tx.clone())
        .expect_err("unapproved bridge relayer must be rejected");
    assert!(err.to_string().contains("state-approved"));

    ace_defi::approve_relayer_in_state(
        state.write().default_shard_mut(),
        signing_key.verifying_key().to_bytes(),
    );
    ace_defi::set_bridge_chain_id(state.write().default_shard_mut(), 122_766);
    pool.insert_relay(tx)
        .expect("approved bridge relayer should be admitted");
}

/// A processed deposit must not re-enter the mempool, however the outer transaction is re-wrapped.
#[test]
fn processed_bridge_deposit_cannot_be_replayed_into_the_mempool() {
    let signing_key = SigningKey::from_bytes(&[0xB2; 32]);
    let tx = make_bridge_deposit_tx(&signing_key);
    let state = Arc::new(RwLock::new(ShardedState::new()));
    ace_defi::approve_relayer_in_state(
        state.write().default_shard_mut(),
        signing_key.verifying_key().to_bytes(),
    );
    ace_defi::set_bridge_chain_id(state.write().default_shard_mut(), 122_766);
    let pool = Mempool::with_slot_and_state(
        MempoolConfig::default(),
        Arc::new(AtomicU64::new(0)),
        state.clone(),
    );
    pool.insert_relay(tx.clone()).expect("a fresh deposit is admitted");

    let signed = ace_defi::decode_signed_deposit_payload(&tx.payload).unwrap();
    let mut marker = [0u8; 32];
    marker[0] = 0x01;
    state
        .write()
        .default_shard_mut()
        .set_storage(&ace_defi::bridge_authority_id(), signed.deposit.deposit_id, marker);

    // Same payload, new slot: a different transaction hash, so only the processed marker can stop it.
    let mut replay = tx.clone();
    replay.attestation.domain = Domain::new(122_766, 7);
    let err = pool
        .insert_relay(replay)
        .expect_err("a processed deposit must be refused at admission");
    assert!(err.to_string().contains("already processed"), "{err}");
}

/// Two differently wrapped transactions for the same unprocessed deposit must not coexist in the mempool.
#[test]
fn pending_bridge_deposit_cannot_be_replayed_into_the_mempool() {
    let signing_key = SigningKey::from_bytes(&[0xB3; 32]);
    let tx = make_bridge_deposit_tx(&signing_key);
    let state = Arc::new(RwLock::new(ShardedState::new()));
    ace_defi::approve_relayer_in_state(
        state.write().default_shard_mut(),
        signing_key.verifying_key().to_bytes(),
    );
    ace_defi::set_bridge_chain_id(state.write().default_shard_mut(), 122_766);
    let pool = Mempool::with_slot_and_state(
        MempoolConfig::default(),
        Arc::new(AtomicU64::new(0)),
        state,
    );
    let first_hash = pool.insert_relay(tx.clone()).expect("a fresh deposit is admitted").tx_hash;

    let mut replay = tx.clone();
    replay.attestation.domain = Domain::new(122_766, 7);
    let err = pool
        .insert_relay(replay.clone())
        .expect_err("a pending deposit id must be reserved independently of its transaction hash");
    assert!(err.to_string().contains("already reserved"), "{err}");

    pool.remove(&first_hash);
    pool.insert_relay(replay)
        .expect("removing the original transaction must release the deposit reservation");
}

#[test]
fn stale_nonce_is_rejected_before_entering_ready_queue() {
    let sender_seed = [0x11; 32];
    let sender = AccountId([0x21; 32]);
    let recipient = AccountId([0x22; 32]);
    let mut state = ShardedState::new();
    let mut account = ace_model::account::Account::with_auth(
        sender,
        1_000,
        auth_public_key_from_seed(&sender_seed),
    );
    account.nonce = 1;
    state.insert(account);
    let pool = Mempool::with_slot_and_state(
        MempoolConfig::default(),
        Arc::new(std::sync::atomic::AtomicU64::new(0)),
        Arc::new(RwLock::new(state)),
    );

    let tx = make_signed_transfer_tx(sender_seed, sender, 0, recipient, 1);
    let err = pool.insert(tx).expect_err("stale nonce should be rejected");
    assert!(matches!(
        err,
        MempoolError::StaleNonce {
            expected: 1,
            got: 0,
            ..
        }
    ));
}

#[test]
fn future_nonce_promotes_when_gap_is_filled() {
    let sender_seed = [0x31; 32];
    let sender = AccountId([0x41; 32]);
    let recipient = AccountId([0x42; 32]);
    let mut state = ShardedState::new();
    state.insert(ace_model::account::Account::with_auth(
        sender,
        1_000,
        auth_public_key_from_seed(&sender_seed),
    ));
    let pool = Mempool::with_slot_and_state(
        MempoolConfig::default(),
        Arc::new(std::sync::atomic::AtomicU64::new(0)),
        Arc::new(RwLock::new(state)),
    );

    let tx1 = make_signed_transfer_tx(sender_seed, sender, 1, recipient, 1);
    let tx0 = make_signed_transfer_tx(sender_seed, sender, 0, recipient, 1);
    let future_outcome = pool
        .insert_with_ready_transition(tx1.clone())
        .expect("future tx should be tracked");
    assert!(!future_outcome.became_ready);
    assert_eq!(pool.ready_count(), 0);

    let gap_fill_outcome = pool
        .insert_with_ready_transition(tx0.clone())
        .expect("gap-filling tx should be admitted");
    assert!(gap_fill_outcome.became_ready);
    let ready = pool.ready_transactions();
    assert_eq!(ready.len(), 2);
    assert_eq!(ready[0].tx_hash(), tx0.tx_hash());
    assert_eq!(ready[1].tx_hash(), tx1.tx_hash());
}

#[test]
fn auth_key_updates_follow_sender_nonce_ordering() {
    let sender_seed = [0x51; 32];
    let sender = AccountId([0x61; 32]);
    let recipient = AccountId([0x62; 32]);
    let mut state = ShardedState::new();
    state.insert(ace_model::account::Account::with_auth(
        sender,
        1_000,
        auth_public_key_from_seed(&sender_seed),
    ));
    let pool = Mempool::with_slot_and_state(
        MempoolConfig::default(),
        Arc::new(std::sync::atomic::AtomicU64::new(0)),
        Arc::new(RwLock::new(state)),
    );

    let future_auth_update = make_signed_add_auth_key_tx(
        sender_seed,
        sender,
        1,
        ace_runtime::crypto::TaggedPubkey::secp256k1([0x33; 33]),
    );
    let gap_fill = make_signed_transfer_tx(sender_seed, sender, 0, recipient, 1);

    let future_outcome = pool
        .insert_with_ready_transition(future_auth_update.clone())
        .expect("future auth update should be tracked");
    assert!(!future_outcome.became_ready);
    assert_eq!(pool.ready_count(), 0);

    let gap_fill_outcome = pool
        .insert_with_ready_transition(gap_fill.clone())
        .expect("gap-filling transfer should be admitted");
    assert!(gap_fill_outcome.became_ready);
    let ready = pool.ready_transactions();
    assert_eq!(ready.len(), 2);
    assert_eq!(ready[0].tx_hash(), gap_fill.tx_hash());
    assert_eq!(ready[1].tx_hash(), future_auth_update.tx_hash());
}

#[test]
fn overload_watermark_rejects_before_pool_is_full() {
    let pool = Mempool::new(MempoolConfig {
        max_size: 10,
        admission_high_watermark: 4,
        admission_low_watermark: 2,
        ..MempoolConfig::default()
    });
    // Below low watermark: always accepted
    for i in 0..2 {
        let payload = format!("overload-{i}");
        pool.insert(make_valid_tx(payload.as_bytes()))
            .expect("pool should admit below low watermark");
    }
    // Fill up to high watermark (some may be probabilistically rejected)
    let mut admitted = 2;
    for i in 2..20 {
        let payload = format!("overload-{i}");
        match pool.insert(make_valid_tx(payload.as_bytes())) {
            Ok(_) => admitted += 1,
            Err(MempoolError::Overloaded { .. }) => {}
            Err(e) => panic!("unexpected error: {e}"),
        }
        if admitted >= 4 {
            break;
        }
    }
    assert_eq!(pool.pending_count(), 4);

    // At high watermark: must reject (100% probability)
    let err = pool
        .insert(make_valid_tx(b"overload-reject-at-high"))
        .expect_err("pool should reject at/above the high watermark");
    assert!(matches!(err, MempoolError::Overloaded { .. }));
}

// ── AR-ACE stripped-tx regression tests ───────────────────────────────────

/// Build a gossip-stripped fat-PQC transaction (empty credential bytes).
/// The sender idcom and nonce are embedded so nonce-lane logic applies.
fn make_stripped_transfer_tx_with_algo(
    sender: [u8; 32],
    nonce: u64,
    algorithm: SignatureAlgorithm,
) -> Transaction {
    assert!(
        algorithm.is_ar_ace_stripable(),
        "stripped helpers only cover AR-ACE stripable algorithms"
    );
    let recipient = AccountId([2u8; 32]);
    let payload = TransactionOp::Transfer {
        nonce,
        to: recipient,
        amount: 1,
    }
    .encode();
    let mut obj_hash = [0u8; 32];
    obj_hash.copy_from_slice(&Sha256::digest(&payload));
    let domain = Domain::new(122_766, 0);
    let stripped_cred = TaggedSignature {
        algorithm,
        bytes: vec![],
    };
    Transaction::new(
        payload,
        Attestation {
            obj_hash,
            idcom: sender,
            domain,
            context_tag: [0u8; 16],
            credential: stripped_cred,
        },
    )
}

/// Build a gossip-stripped ML-DSA-44 transaction (empty credential bytes).
fn make_stripped_transfer_tx(sender: [u8; 32], nonce: u64) -> Transaction {
    make_stripped_transfer_tx_with_algo(sender, nonce, SignatureAlgorithm::MlDsa44)
}

/// Build a gossip-stripped SLH-DSA-SHA2-128s transaction.
fn make_stripped_slh_transfer_tx(sender: [u8; 32], nonce: u64) -> Transaction {
    make_stripped_transfer_tx_with_algo(sender, nonce, SignatureAlgorithm::SlhDsaSha2128s)
}

/// Build a full-credential ed25519 transfer tx for the same sender/nonce.
/// Used in the upgrade test to replace a previously parked stripped entry.
fn make_full_transfer_tx(sender_seed: [u8; 32], sender: [u8; 32], nonce: u64) -> Transaction {
    let sender_id = AccountId(sender);
    let recipient = AccountId([2u8; 32]);
    make_signed_transfer_tx(sender_seed, sender_id, nonce, recipient, 1)
}

/// Regression: stripped relay txs are parked and never enter the executable
/// ready queue before their full credential arrives.
#[test]
fn stripped_relay_txs_are_parked_not_ready() {
    let pool = Mempool::new(MempoolConfig::default());
    let sender = [10u8; 32];

    let tx0 = make_stripped_transfer_tx(sender, 0);
    let tx1 = make_stripped_transfer_tx(sender, 1);
    pool.insert_preverified(tx0).unwrap();
    pool.insert_preverified(tx1).unwrap();

    assert_eq!(pool.ready_count(), 0, "stripped txs are not executable");
    assert_eq!(pool.pending_count(), 2);
    assert_eq!(
        pool.state_counts(),
        MempoolStateCounts {
            pending_total: 2,
            parked_stripped_credential: 2,
            ..MempoolStateCounts::default()
        }
    );

    let batch = pool.drain_batch(100);
    assert_eq!(batch.len(), 0, "stripped txs must not be drained");
    assert_eq!(pool.pending_count(), 2, "parked txs remain fetchable");
}

/// Regression: a stripped tx at nonce 0 must block promotion of nonce 1 from future.
///
/// Insert order matters: nonce 1 (full) first so it lands in future (expected=0,
/// gap=1>0). Then insert nonce 0 (stripped) which satisfies expected=0 and parks,
/// after which promote_future_ready_locked fires — it must NOT promote nonce 1
/// because nonce 0 in lane.ready is stripped.
#[test]
fn stripped_nonce_blocks_future_promotion() {
    let pool = Mempool::new(MempoolConfig::default());
    let sender_seed = [20u8; 32];
    let sender = [20u8; 32];
    let sender_id = AccountId(sender);
    let recipient = AccountId([2u8; 32]);

    // Insert nonce 1 first → expected=0, nonce 1 > expected → future.
    let tx1_full = make_signed_transfer_tx(sender_seed, sender_id, 1, recipient, 1);
    pool.insert_preverified(tx1_full).unwrap();
    assert_eq!(
        pool.ready_count(),
        0,
        "nonce-1 should be in future, not ready"
    );

    // Insert nonce 0 stripped → satisfies expected=0, parks,
    // then promote_future_ready_locked is called and must stop here.
    let tx0_stripped = make_stripped_transfer_tx(sender, 0);
    pool.insert_preverified(tx0_stripped).unwrap();

    // Nonce 0 is parked; nonce 1 must remain in future.
    assert_eq!(
        pool.ready_count(),
        0,
        "stripped nonce-0 is parked; nonce-1 must stay future"
    );

    let batch = pool.drain_batch(100);
    assert_eq!(batch.len(), 0, "stripped tx must not be drained");
    assert_eq!(
        pool.ready_count(),
        0,
        "nonce-0 parked; nonce-1 still future"
    );
}

/// A locally verified tx evicts an unauthenticated stripped placeholder that
/// squats its nonce under a different hash.
#[test]
fn verified_tx_displaces_stripped_nonce_squatter() {
    let pool = Mempool::new(MempoolConfig::default());
    let sender = [41u8; 32];
    pool.insert_preverified(make_stripped_transfer_tx(sender, 0))
        .unwrap();
    let real = make_signed_transfer_tx([41u8; 32], AccountId(sender), 0, AccountId([3u8; 32]), 7);
    pool.insert_preverified_with_key(real, ace_runtime::crypto::TaggedPubkey::ed25519([0u8; 32]))
        .unwrap();
    assert_eq!(pool.pending_count(), 1);
    assert_eq!(pool.ready_count(), 1);
}

/// A raw-chain tx carries no ACE key mark but still evicts a stripped
/// placeholder squatting its nonce (otherwise an unsigned placeholder at an
/// EVM alias's nonce censors that wallet).
#[test]
fn raw_chain_tx_displaces_stripped_nonce_squatter() {
    let pool = Mempool::new(MempoolConfig::default());
    let sender = [43u8; 32];
    pool.insert_preverified(make_stripped_transfer_tx(sender, 0))
        .unwrap();
    // Legacy RLP list of nine empty items: nonce 0.
    let mut raw = vec![0xc9];
    raw.extend([0x80; 9]);
    let mut payload = vec![0x12];
    payload.extend([0u8; 28]);
    let mut obj_hash = [0u8; 32];
    obj_hash.copy_from_slice(&Sha256::digest(&payload));
    let tx = Transaction::with_raw_chain(
        payload,
        Attestation {
            obj_hash,
            idcom: sender,
            domain: Domain::new(122_766, 0),
            context_tag: [0u8; 16],
            credential: TaggedSignature::ed25519([0u8; 64]),
        },
        RawChainKind::Evm,
        raw,
    );
    pool.insert_preverified(tx).unwrap();
    assert_eq!(pool.pending_count(), 1);
}

/// A full-credential tx arriving behind a stripped predecessor must not be
/// proposable until the predecessor is.
#[test]
fn full_tx_behind_stripped_predecessor_is_not_ready() {
    let pool = Mempool::new(MempoolConfig::default());
    let sender = [42u8; 32];
    pool.insert_preverified(make_stripped_transfer_tx(sender, 0))
        .unwrap();
    pool.insert_preverified(make_full_transfer_tx([42u8; 32], sender, 1))
        .unwrap();
    assert_eq!(pool.ready_count(), 0);
    assert_eq!(pool.drain_batch(100).len(), 0);
    assert_eq!(pool.pending_count(), 2);
}

/// SLH-DSA stripped relay txs follow the same parked-not-ready contract as ML-DSA.
#[test]
fn slh_dsa_stripped_relay_txs_are_parked_not_ready() {
    let pool = Mempool::new(MempoolConfig::default());
    let sender = [11u8; 32];

    let tx0 = make_stripped_slh_transfer_tx(sender, 0);
    let tx1 = make_stripped_slh_transfer_tx(sender, 1);
    assert!(tx0.is_credential_stripped());
    assert_eq!(
        tx0.attestation.credential.algorithm,
        SignatureAlgorithm::SlhDsaSha2128s
    );

    pool.insert_preverified(tx0).unwrap();
    pool.insert_preverified(tx1).unwrap();

    assert_eq!(pool.ready_count(), 0, "stripped SLH txs are not executable");
    assert_eq!(pool.pending_count(), 2);
    assert_eq!(
        pool.state_counts(),
        MempoolStateCounts {
            pending_total: 2,
            parked_stripped_credential: 2,
            ..MempoolStateCounts::default()
        }
    );
    assert_eq!(pool.drain_batch(100).len(), 0);
}

/// Upgrade path for SLH-DSA: parked stripped placeholder → full credential drain.
#[test]
fn slh_dsa_stripped_parked_then_upgraded_to_full_drains_correctly() {
    use ace_runtime::crypto::attestation::{
        auth_public_key_from_slh_dsa_sha2_128s_seed, make_credential_slh_dsa_sha2_128s,
    };

    let pool = Mempool::new(MempoolConfig::default());
    let sender_seed = [31u8; 32];
    let sender = [31u8; 32];
    let recipient = AccountId([2u8; 32]);

    let tx_stripped = make_stripped_slh_transfer_tx(sender, 0);
    pool.insert_preverified(tx_stripped).unwrap();
    assert_eq!(pool.ready_count(), 0);

    let payload = TransactionOp::Transfer {
        nonce: 0,
        to: recipient,
        amount: 1,
    }
    .encode();
    let mut obj_hash = [0u8; 32];
    obj_hash.copy_from_slice(&Sha256::digest(&payload));
    let domain = Domain::new(122_766, 0);
    let tx_full = Transaction::new(
        payload,
        Attestation {
            obj_hash,
            idcom: sender,
            domain,
            context_tag: [0u8; 16],
            credential: make_credential_slh_dsa_sha2_128s(
                &sender_seed,
                &obj_hash,
                &sender,
                &domain,
                &[0u8; 16],
            ),
        },
    );
    // Sanity: full credential verifies and shares tx_hash with stripped form.
    let pk = auth_public_key_from_slh_dsa_sha2_128s_seed(&sender_seed);
    assert!(ace_runtime::crypto::attestation::verify_credential(
        &tx_full.attestation,
        &tx_full.payload,
        &pk
    ));
    assert_eq!(
        tx_full.tx_hash(),
        make_stripped_slh_transfer_tx(sender, 0).tx_hash()
    );

    pool.insert_preverified(tx_full).unwrap();
    let batch = pool.drain_batch(100);
    assert_eq!(batch.len(), 1);
    assert!(!batch[0].is_credential_stripped());
    assert_eq!(
        batch[0].attestation.credential.algorithm,
        SignatureAlgorithm::SlhDsaSha2128s
    );
}

/// Upgrade path: stripped tx parked by relay admission can enter ready when
/// the full-credential variant arrives (insert_preverified upgrade branch).
#[test]
fn stripped_parked_then_upgraded_to_full_drains_correctly() {
    let pool = Mempool::new(MempoolConfig::default());
    let sender_seed = [30u8; 32];
    let sender = [30u8; 32];

    // Step 1: gossip-stripped tx at nonce 0 enters pool as parked.
    let tx_stripped = make_stripped_transfer_tx(sender, 0);
    pool.insert_preverified(tx_stripped).unwrap();
    assert_eq!(pool.ready_count(), 0);

    // Step 2: full-credential tx with same hash arrives (originating node relay
    // or tx_fetch response). insert_preverified should detect the stripped entry,
    // upgrade it in-place, and re-admit to ready_members.
    let tx_full = make_full_transfer_tx(sender_seed, sender, 0);
    // The two txs must share the same tx_hash (payload identical).
    // insert_preverified returns Ok (upgrade, not duplicate).
    pool.insert_preverified(tx_full.clone()).unwrap();

    // Step 3: now drain_batch must return the full-credential tx.
    let batch = pool.drain_batch(100);
    assert_eq!(
        batch.len(),
        1,
        "full-credential tx must be drained after upgrade"
    );
    assert!(
        !batch[0].is_credential_stripped(),
        "drained tx must carry full credential"
    );
}

fn drained_nonces(batch: &[Transaction]) -> Vec<u64> {
    batch
        .iter()
        .map(|tx| match TransactionOp::decode(&tx.payload).unwrap() {
            TransactionOp::Transfer { nonce, .. } => nonce,
            _ => unreachable!("transfer payload"),
        })
        .collect()
}

/// Regression: when nonce 1's full credential arrives before nonce 0's, the
/// upgrade of nonce 0 promotes nonce 1 into the ready queue ahead of nonce 0.
/// The drain must still yield the sender's nonces in order.
#[test]
fn upgrade_out_of_order_drains_in_nonce_order() {
    let pool = Mempool::new(MempoolConfig::default());
    let sender_seed = [32u8; 32];
    let sender = [32u8; 32];

    pool.insert_preverified(make_stripped_transfer_tx(sender, 0))
        .unwrap();
    pool.insert_preverified(make_stripped_transfer_tx(sender, 1))
        .unwrap();
    pool.insert_preverified(make_full_transfer_tx(sender_seed, sender, 1))
        .unwrap();
    pool.insert_preverified(make_full_transfer_tx(sender_seed, sender, 0))
        .unwrap();

    assert_eq!(drained_nonces(&pool.drain_batch(10)), vec![0, 1]);
}

/// Regression: a drained tx requeued while the sender's next nonce is still
/// queued lands behind it; the drain must still yield the nonces in order.
#[test]
fn requeue_behind_higher_nonce_drains_in_nonce_order() {
    let pool = Mempool::new(MempoolConfig::default());
    let sender_seed = [33u8; 32];
    let sender = [33u8; 32];

    pool.insert_preverified(make_full_transfer_tx(sender_seed, sender, 0))
        .unwrap();
    pool.insert_preverified(make_full_transfer_tx(sender_seed, sender, 1))
        .unwrap();
    let first = pool.drain_batch(1);
    assert_eq!(drained_nonces(&first), vec![0]);
    pool.requeue(first);

    assert_eq!(drained_nonces(&pool.drain_batch(10)), vec![0, 1]);
}

/// Regression: nonce 0 parked for a committee certificate stays in the lane, so
/// nonce 1 becomes ready behind it. A drain that meets nonce 1 first must keep
/// it queued; otherwise it leaves the queue while still counted ready and is
/// never proposed after nonce 0 is promoted.
#[test]
fn a_tx_behind_a_parked_lower_nonce_is_proposed_after_it() {
    use ace_mempool::pool::ParkedTxReason;

    let pool = Mempool::new(MempoolConfig::default());
    let sender_seed = [34u8; 32];
    let sender = [34u8; 32];

    let tx0 = make_full_transfer_tx(sender_seed, sender, 0);
    let hash0 = tx0.tx_hash();
    pool.insert_preverified(tx0).unwrap();
    let first = pool.drain_batch(1);
    assert_eq!(drained_nonces(&first), vec![0]);
    pool.requeue_parked(first, ParkedTxReason::MissingCommitteeCertificate);
    pool.insert_preverified(make_full_transfer_tx(sender_seed, sender, 1))
        .unwrap();

    assert!(pool.drain_batch(10).is_empty(), "nonce 1 waits behind parked nonce 0");
    assert!(pool.promote_parked_committee(&hash0));
    assert_eq!(drained_nonces(&pool.drain_batch(10)), vec![0, 1]);
}

// ── GC (evict_stale_future_txs) regression tests ──────────────────────────

/// GC must not evict parked stripped txs; they are retained as credential-fetch
/// placeholders and nonce blockers until upgraded or committed elsewhere.
#[test]
fn gc_does_not_evict_parked_stripped_or_dependent_futures() {
    let current_slot = Arc::new(AtomicU64::new(0));
    let pool = Mempool::with_slot(MempoolConfig::default(), Arc::clone(&current_slot));
    let sender_seed = [40u8; 32];
    let sender = [40u8; 32];
    let sender_id = AccountId(sender);
    let recipient = AccountId([2u8; 32]);

    // nonce 1 (full) goes to future first.
    let tx1 = make_signed_transfer_tx(sender_seed, sender_id, 1, recipient, 1);
    pool.insert_preverified(tx1).unwrap();

    // nonce 0 (stripped) parks, blocks nonce 1 promotion.
    let tx0_stripped = make_stripped_transfer_tx(sender, 0);
    pool.insert_preverified(tx0_stripped).unwrap();

    assert_eq!(pool.ready_count(), 0);
    assert_eq!(
        pool.pending_count(),
        2,
        "parked stripped tx and dependent future remain before GC"
    );

    current_slot.store(11, Ordering::Relaxed);
    pool.evict_stale_future_txs();

    assert_eq!(pool.pending_count(), 2, "GC must preserve parked lane");
    assert_eq!(pool.ready_count(), 0);
}

/// Parked stripped lanes do not prevent unrelated senders from draining.
#[test]
fn parked_stripped_lane_does_not_block_unrelated_sender() {
    let pool = Mempool::new(MempoolConfig::default());
    let sender_seed = [50u8; 32];
    let sender = [50u8; 32];
    let recipient = AccountId([2u8; 32]);

    let tx0_stripped = make_stripped_transfer_tx(sender, 0);
    pool.insert_preverified(tx0_stripped).unwrap();

    let new_sender_seed = [51u8; 32];
    let new_sender = [51u8; 32];
    let new_sender_id = AccountId(new_sender);
    let fresh_tx = make_signed_transfer_tx(new_sender_seed, new_sender_id, 0, recipient, 1);
    pool.insert_preverified(fresh_tx).unwrap();

    assert_eq!(pool.ready_count(), 1, "fresh tx must be ready");
    let batch = pool.drain_batch(100);
    assert_eq!(batch.len(), 1, "fresh tx must drain normally");
    assert_eq!(pool.pending_count(), 1, "parked stripped tx remains");
    let _ = sender_seed;
}

#[test]
fn stale_future_only_lanes_clear_admission_backpressure() {
    let current_slot = Arc::new(AtomicU64::new(0));
    let pool = Mempool::with_slot(
        MempoolConfig {
            max_size: 10,
            admission_high_watermark: 4,
            admission_low_watermark: 3,
            ..MempoolConfig::default()
        },
        Arc::clone(&current_slot),
    );
    let recipient = AccountId([2u8; 32]);

    // Four senders each contribute a future-only tx.  This is not drainable:
    // there is no nonce-0 gap filler for any sender.
    for i in 0..4u8 {
        let sender_seed = [70 + i; 32];
        let sender = AccountId([70 + i; 32]);
        let tx = make_signed_transfer_tx(sender_seed, sender, 1, recipient, 1);
        pool.insert_preverified(tx).unwrap();
    }
    assert_eq!(pool.pending_count(), 4);
    assert_eq!(pool.ready_count(), 0);

    let extra = make_signed_transfer_tx([90u8; 32], AccountId([90u8; 32]), 1, recipient, 1);
    assert!(matches!(
        pool.insert_preverified(extra),
        Err(MempoolError::Overloaded { .. })
    ));

    current_slot.store(11, Ordering::Relaxed);
    pool.evict_stale_future_txs();
    assert_eq!(pool.pending_count(), 0);
    assert_eq!(pool.ready_count(), 0);

    let fresh = make_signed_transfer_tx([91u8; 32], AccountId([91u8; 32]), 0, recipient, 1);
    pool.insert_preverified(fresh).unwrap();
    assert_eq!(pool.ready_count(), 1);
}

/// A ready native tx that no proposer includes is evicted once its
/// domain.slot falls behind the freshness cutoff (current_slot - 80). The
/// non-validator loop publishes current_slot as the synced head + 1, so the
/// sweep must evict against that value.
#[test]
fn gc_evicts_ready_native_tx_past_freshness_cutoff_at_synced_head_plus_one() {
    let tx_slot: u64 = 120;
    let current_slot = Arc::new(AtomicU64::new(tx_slot));
    let pool = Mempool::with_slot(MempoolConfig::default(), Arc::clone(&current_slot));
    let sender_seed = [60u8; 32];
    let sender = AccountId([60u8; 32]);
    let payload = TransactionOp::Transfer {
        nonce: 0,
        to: AccountId([2u8; 32]),
        amount: 1,
    }
    .encode();
    let mut obj_hash = [0u8; 32];
    obj_hash.copy_from_slice(&Sha256::digest(&payload));
    let domain = Domain::new(122_766, tx_slot as _);
    let tx = Transaction::new(
        payload,
        Attestation {
            obj_hash,
            idcom: sender.0,
            domain,
            context_tag: [0u8; 16],
            credential: make_credential(&sender_seed, &obj_hash, &sender.0, &domain, &[0u8; 16]),
        },
    );
    pool.insert_preverified(tx).unwrap();
    assert_eq!(pool.ready_count(), 1);

    // Synced head 199 -> current_slot 200 -> cutoff 120: the tx is still fresh.
    current_slot.store(199 + 1, Ordering::Relaxed);
    pool.evict_stale_future_txs();
    assert_eq!(pool.ready_count(), 1, "tx at the cutoff must stay ready");

    // Synced head 200 -> current_slot 201 -> cutoff 121: the tx is stale.
    current_slot.store(200 + 1, Ordering::Relaxed);
    pool.evict_stale_future_txs();
    assert_eq!(pool.ready_count(), 0, "stale ready tx must be evicted");
    assert_eq!(pool.pending_count(), 0, "stale ready tx must leave the pool");
}

/// Regression: a raw EVM tx that no proposer includes (one its sender cannot
/// pay for is left out of every block) stayed ready on a node that never
/// proposes, holding the sender's pending nonce until restart. Block execution
/// holds raw EVM txs to the domain.slot window like native ones, but the sweep
/// exempted every raw-chain tx.
#[test]
fn gc_evicts_ready_raw_evm_tx_past_freshness_cutoff() {
    let tx_slot: u64 = 120;
    let current_slot = Arc::new(AtomicU64::new(tx_slot));
    let pool = Mempool::with_slot(MempoolConfig::default(), Arc::clone(&current_slot));
    // Legacy RLP list of nine empty items: nonce 0.
    let mut raw = vec![0xc9];
    raw.extend([0x80; 9]);
    let mut payload = vec![0x12];
    payload.extend([0u8; 28]);
    let mut obj_hash = [0u8; 32];
    obj_hash.copy_from_slice(&Sha256::digest(&payload));
    let tx = Transaction::with_raw_chain(
        payload,
        Attestation {
            obj_hash,
            idcom: [61u8; 32],
            domain: Domain::new(122_766, tx_slot as _),
            context_tag: [0u8; 16],
            credential: TaggedSignature::ed25519([0u8; 64]),
        },
        RawChainKind::Evm,
        raw,
    );
    pool.insert_preverified(tx).unwrap();
    assert_eq!(pool.ready_count(), 1);
    assert_eq!(pool.pending_nonce(&[61u8; 32]), Some(1));

    current_slot.store(200, Ordering::Relaxed);
    pool.evict_stale_future_txs();
    assert_eq!(pool.ready_count(), 1, "tx at the cutoff must stay ready");

    current_slot.store(201, Ordering::Relaxed);
    pool.evict_stale_future_txs();
    assert_eq!(pool.pending_count(), 0, "stale raw EVM tx must leave the pool");
    assert_eq!(pool.pending_nonce(&[61u8; 32]), None, "its nonce must be released");
}

/// Regression: raw txs of the kinds execution does not hold to the slot
/// window (Tron, Solana, Bitcoin) had no expiry at all, so one no proposer
/// includes stayed in a public node's pool until restart. They now expire
/// from the slot they entered the pool; their `domain.slot` (here a Tron
/// hash-derived tag far in the past) is not used.
#[test]
fn gc_evicts_a_slot_free_raw_tx_a_lifetime_after_it_entered_the_pool() {
    let entry_slot: u64 = 120;
    let current_slot = Arc::new(AtomicU64::new(entry_slot));
    let pool = Mempool::with_slot(MempoolConfig::default(), Arc::clone(&current_slot));
    let payload = vec![0x12, 0x34];
    let mut obj_hash = [0u8; 32];
    obj_hash.copy_from_slice(&Sha256::digest(&payload));
    let tx = Transaction::with_raw_chain(
        payload,
        Attestation {
            obj_hash,
            idcom: [62u8; 32],
            domain: Domain::new(122_766, 5),
            context_tag: [0u8; 16],
            credential: TaggedSignature::ed25519([0u8; 64]),
        },
        RawChainKind::Tron,
        vec![0x0a, 0x01],
    );
    pool.insert_preverified(tx).unwrap();
    assert_eq!(pool.pending_count(), 1);

    current_slot.store(200, Ordering::Relaxed);
    pool.evict_stale_future_txs();
    assert_eq!(pool.pending_count(), 1, "a tx within its lifetime must stay");

    current_slot.store(201, Ordering::Relaxed);
    pool.evict_stale_future_txs();
    assert_eq!(pool.pending_count(), 0, "a slot-free raw tx must leave the pool after its lifetime");
}

#[test]
fn ready_starvation_admits_immediately_ready_tx_despite_pending_backlog() {
    let pool = Mempool::new(MempoolConfig {
        max_size: 10,
        admission_high_watermark: 4,
        admission_low_watermark: 3,
        ..MempoolConfig::default()
    });
    let recipient = AccountId([2u8; 32]);

    for i in 0..4u8 {
        let sender_seed = [100 + i; 32];
        let sender = AccountId([100 + i; 32]);
        let tx = make_signed_transfer_tx(sender_seed, sender, 1, recipient, 1);
        pool.insert_preverified(tx).unwrap();
    }
    assert_eq!(pool.pending_count(), 4);
    assert_eq!(pool.ready_count(), 0);

    let future = make_signed_transfer_tx([110u8; 32], AccountId([110u8; 32]), 1, recipient, 1);
    assert!(matches!(
        pool.insert_preverified(future),
        Err(MempoolError::Overloaded { .. })
    ));

    let ready = make_signed_transfer_tx([111u8; 32], AccountId([111u8; 32]), 0, recipient, 1);
    pool.insert_preverified(ready).unwrap();
    assert_eq!(pool.pending_count(), 5);
    assert_eq!(pool.ready_count(), 1);
}

/// Second input/output of the two-in/two-out fixture, derived from the first.
///
/// A fixed constant here would give every fixture transaction the same second
/// nullifier and commitment, so the pool's reservation check would reject the
/// second admit of any test regardless of what that test is asserting. The two
/// flipped bytes are outside the range the callers vary, so `companion` never
/// collides with another transaction's primary value.
fn companion(seed: [u8; 32]) -> [u8; 32] {
    let mut out = seed;
    out[30] ^= 0x5A;
    out[31] ^= 0xA5;
    out
}

fn private_note_transfer_op(
    nullifier: [u8; 32],
    commitment: [u8; 32],
) -> ace_runtime::types::private_note::PrivateNoteOp {
    use ace_runtime::types::private_note::*;
    PrivateNoteOp::Transfer(PrivateTransfer {
        asset_id: PrivateAssetId::NATIVE_ACE,
        inputs: vec![
            PrivateInput {
                nullifier: Nullifier(nullifier),
                merkle_root: [0u8; 32],
            },
            PrivateInput {
                nullifier: Nullifier(companion(nullifier)),
                merkle_root: [0u8; 32],
            },
        ],
        outputs: vec![
            PrivateOutput {
                commitment: NoteCommitment(commitment),
                encrypted_notes: vec![EncryptedNote {
                    recipient_hint: [0u8; 32],
                    envelope_version: PRIVATE_NOTE_VERSION,
                    envelope: vec![1],
                }],
            },
            PrivateOutput {
                commitment: NoteCommitment(companion(commitment)),
                encrypted_notes: vec![EncryptedNote {
                    recipient_hint: [0u8; 32],
                    envelope_version: PRIVATE_NOTE_VERSION,
                    envelope: vec![1],
                }],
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

/// Build a confidential Transfer for mempool admission tests.
///
/// A Transfer authorizes itself in-circuit, so admission requires the
/// attestation to name `ANONYMOUS_SPENDER` rather than a real account — naming
/// a sender would deanonymize the spend and is rejected. The credential is a
/// placeholder for the same reason: the self-authorizing path never checks it.
fn make_private_note_tx(nullifier: [u8; 32], commitment: [u8; 32]) -> Transaction {
    make_private_note_tx_for_sender(ANONYMOUS_SPENDER, nullifier, commitment)
}

/// Same, but lets a test name an arbitrary sender so the anonymity rule itself
/// can be exercised. The credential is always a placeholder: the
/// self-authorizing path never reaches credential verification.
fn make_private_note_tx_for_sender(
    sender_idcom: [u8; 32],
    nullifier: [u8; 32],
    commitment: [u8; 32],
) -> Transaction {
    let payload = TransactionOp::PrivateNote {
        op: private_note_transfer_op(nullifier, commitment),
    }
    .encode();
    let mut obj_hash = [0u8; 32];
    obj_hash.copy_from_slice(&Sha256::digest(&payload));
    Transaction::new(
        payload,
        Attestation {
            obj_hash,
            idcom: sender_idcom,
            domain: Domain::new(122_766, 0),
            context_tag: [0u8; 16],
            credential: TaggedSignature::ed25519([0xAA; 64]),
        },
    )
}

#[test]
fn private_note_nullifier_reservation_rejects_conflict() {
    let pool = Mempool::new(MempoolConfig::default());
    let nf = [0xA1; 32];
    let c1 = [0xB1; 32];
    let c2 = [0xB2; 32];

    pool.insert_preverified(make_private_note_tx(nf, c1))
        .expect("first private-note admit");
    let err = pool
        .insert_preverified(make_private_note_tx(nf, c2))
        .expect_err("duplicate nullifier must be reserved");
    assert!(
        matches!(err, MempoolError::ValidationError(ref msg) if msg.contains("nullifier")),
        "{err:?}"
    );
}

#[test]
fn private_note_commitment_reservation_rejects_conflict() {
    let pool = Mempool::new(MempoolConfig::default());
    let commitment = [0xC1; 32];

    pool.insert_preverified(make_private_note_tx([0xD1; 32], commitment))
        .expect("first private-note admit");
    let err = pool
        .insert_preverified(make_private_note_tx([0xD2; 32], commitment))
        .expect_err("duplicate commitment must be reserved");
    assert!(
        matches!(err, MempoolError::ValidationError(ref msg) if msg.contains("commitment")),
        "{err:?}"
    );
}

#[test]
fn private_note_reservation_is_released_on_drain() {
    let pool = Mempool::new(MempoolConfig::default());
    let nf = [0xA1; 32];
    pool.insert_preverified(make_private_note_tx(nf, [0xB1; 32]))
        .expect("first private-note admit");
    let drained = pool.drain_batch(8);
    assert_eq!(drained.len(), 1);
    pool.insert_preverified(make_private_note_tx(nf, [0xB2; 32]))
        .expect("nullifier must be free after drain");
}

#[test]
fn private_note_reservation_scan_scales_near_linearly() {
    // Relative cost guard: HashSet reservation lookup must stay near-constant
    // as pending private-note count grows (not a linear scan of the pool).
    fn timed_conflict_scan(n: usize) -> std::time::Duration {
        let pool = Mempool::new(MempoolConfig {
            max_size: n + 8,
            max_anonymous_private_note_txs: n + 8,
            max_anonymous_private_note_proof_bytes: usize::MAX / 4,
            ..MempoolConfig::default()
        });
        let first_nf = {
            let mut nf = [0u8; 32];
            nf[0] = 1;
            nf
        };
        for i in 0..n {
            let mut nf = [0u8; 32];
            let mut cm = [0u8; 32];
            // Never use the all-zero padding sentinel.
            nf[0] = ((i + 1) & 0xff) as u8;
            nf[1] = (((i + 1) >> 8) & 0xff) as u8;
            nf[2] = 0x11;
            cm[0] = 0x80;
            cm[1] = ((i + 1) & 0xff) as u8;
            cm[2] = (((i + 1) >> 8) & 0xff) as u8;
            if i == 0 {
                nf = first_nf;
            }
            pool.insert_preverified(make_private_note_tx(nf, cm))
                .unwrap_or_else(|e| panic!("admit {i}: {e:?}"));
        }
        let conflicting = make_private_note_tx(first_nf, [0xFE; 32]);
        let t0 = std::time::Instant::now();
        for _ in 0..64 {
            let err = pool
                .insert_preverified(conflicting.clone())
                .expect_err("nullifier reserved");
            assert!(matches!(err, MempoolError::ValidationError(_)));
        }
        t0.elapsed()
    }

    let t_small = timed_conflict_scan(32);
    let t_large = timed_conflict_scan(512);
    let ratio = t_large.as_secs_f64() / t_small.as_secs_f64().max(1e-9);
    assert!(
            ratio < 10.0,
            "private-note reservation lookup grew too fast: small={t_small:?} large={t_large:?} ratio={ratio:.2}"
        );
}

#[test]
fn anonymous_private_note_transfer_skips_credential_validation() {
    let state = Arc::new(RwLock::new(ShardedState::new()));
    let pool =
        Mempool::with_slot_and_state(MempoolConfig::default(), Arc::new(AtomicU64::new(0)), state);

    let anonymous = make_private_note_tx([0xE1; 32], [0xE2; 32]);
    pool.insert_with_ready_transition(anonymous)
        .expect("anonymous transfer must not require a sender credential");

    let named = make_private_note_tx_for_sender([0x42; 32], [0xF1; 32], [0xF2; 32]);
    let err = pool
        .insert_with_ready_transition(named)
        .expect_err("named transfer with bogus credential must be rejected");
    assert!(matches!(err, MempoolError::ValidationError(_)), "{err:?}");
}

/// Regression: a private-note operation that already took effect (its
/// nullifier consumed or its output commitment present in committed state) used
/// to be admitted again: a gossip copy reaching a validator after it committed
/// the block, a replay, or a drained transaction requeued after another
/// proposer included it. It was then included a second time, failed at
/// execution for free, and its failed receipt replaced the successful one under
/// the same tx hash.
fn pool_over_committed(nullifier: Option<[u8; 32]>, commitment: Option<[u8; 32]>) -> Mempool {
    let mut committed = ShardedState::new();
    if let Some(nullifier) = nullifier {
        assert!(committed
            .default_shard_mut()
            .private_note_nullifier_consume(nullifier, [0x01; 32]));
    }
    if let Some(commitment) = commitment {
        committed
            .default_shard_mut()
            .private_note_commitment_append(commitment)
            .unwrap();
    }
    Mempool::with_slot_and_state(
        MempoolConfig::default(),
        Arc::new(AtomicU64::new(0)),
        Arc::new(RwLock::new(committed)),
    )
}

fn assert_took_effect(err: MempoolError) {
    assert!(
        matches!(err, MempoolError::ValidationError(ref msg) if msg.contains("already took effect")),
        "{err:?}"
    );
}

#[test]
fn a_private_note_spend_whose_nullifier_is_consumed_is_refused() {
    let pool = pool_over_committed(Some([0xE5; 32]), None);
    assert_took_effect(
        pool.insert_with_ready_transition(make_private_note_tx([0xE5; 32], [0xE6; 32]))
            .expect_err("a spend whose nullifier is already consumed must not be admitted"),
    );
    assert_eq!(pool.pending_count(), 0);
    // A spend of an unconsumed nullifier is still admitted.
    pool.insert_with_ready_transition(make_private_note_tx([0xE7; 32], [0xE8; 32]))
        .expect("an unspent nullifier is admitted");
}

#[test]
fn a_private_note_operation_whose_commitment_exists_is_refused() {
    let pool = pool_over_committed(None, Some([0xF6; 32]));
    assert_took_effect(
        pool.insert_with_ready_transition(make_private_note_tx([0xF5; 32], [0xF6; 32]))
            .expect_err("an operation whose output commitment exists must not be admitted"),
    );
    assert_eq!(pool.pending_count(), 0);
}

#[test]
fn a_requeued_private_note_spend_that_took_effect_is_dropped() {
    // The proposer drained the spend, another proposer included it, then the
    // stale local proposal requeues it.
    let pool = pool_over_committed(Some([0xD5; 32]), None);
    pool.requeue(vec![make_private_note_tx([0xD5; 32], [0xD6; 32])]);
    assert_eq!(pool.pending_count(), 0);
    pool.requeue(vec![make_private_note_tx([0xD7; 32], [0xD8; 32])]);
    assert_eq!(pool.pending_count(), 1, "an operation that has not taken effect is requeued");
}

/// Regression: after a block commits, the pool removed only the block's own
/// tx hashes. Another pending operation on the same nullifier under a different
/// hash (admitted after the first was drained for the proposal) stayed, was
/// packed into a later block and failed at execution for free.
#[test]
fn a_pending_private_note_twin_is_removed_when_its_nullifier_commits() {
    let state = Arc::new(RwLock::new(ShardedState::new()));
    let pool = Mempool::with_slot_and_state(
        MempoolConfig::default(),
        Arc::new(AtomicU64::new(0)),
        Arc::clone(&state),
    );
    let included = make_private_note_tx([0xC5; 32], [0xC6; 32]);
    pool.insert_with_ready_transition(included.clone()).unwrap();
    assert_eq!(pool.drain_batch(8).len(), 1, "the proposer drains the spend");
    // The drain released the nullifier, so a re-signed twin is admitted.
    let twin = make_private_note_tx([0xC5; 32], [0xC7; 32]);
    let twin_hash = pool.insert_with_ready_transition(twin).unwrap().tx_hash;
    let unrelated = make_private_note_tx([0xC8; 32], [0xC9; 32]);
    let unrelated_hash = pool.insert_with_ready_transition(unrelated).unwrap().tx_hash;

    // The block with the drained spend commits.
    assert!(state
        .write()
        .default_shard_mut()
        .private_note_nullifier_consume([0xC5; 32], [0x01; 32]));
    let committed = vec![included];
    let hashes: Vec<[u8; 32]> = committed.iter().map(|tx| tx.tx_hash()).collect();
    pool.sync_committed_senders(&committed);
    pool.remove_many(&hashes);
    pool.remove_settled_private_notes(&committed);

    assert!(!pool.contains(&twin_hash), "the twin can only fail at execution");
    assert!(pool.contains(&unrelated_hash), "an unrelated spend stays");
    assert_eq!(pool.ready_count(), 1);
}

#[test]
fn anonymous_private_note_mempool_caps_concurrent_spends() {
    let pool = Mempool::new(MempoolConfig {
        max_anonymous_private_note_txs: 2,
        max_anonymous_private_note_proof_bytes: 1024 * 1024,
        ..MempoolConfig::default()
    });

    pool.insert_preverified(make_private_note_tx([0xA1; 32], [0xB1; 32]))
        .expect("first anonymous spend");
    pool.insert_preverified(make_private_note_tx([0xA2; 32], [0xB2; 32]))
        .expect("second anonymous spend");
    let err = pool
        .insert_preverified(make_private_note_tx([0xA3; 32], [0xB3; 32]))
        .expect_err("third anonymous spend must hit the concurrent cap");
    assert!(
        matches!(
            err,
            MempoolError::ValidationError(ref msg)
                if msg.contains("anonymous private-note mempool cap")
        ),
        "{err:?}"
    );

    // Releasing a parked spend frees budget for a new one.
    let hashes: Vec<[u8; 32]> = pool
        .pending_transactions()
        .into_iter()
        .map(|tx| tx.tx_hash())
        .collect();
    assert_eq!(hashes.len(), 2);
    assert!(
        pool.remove(&hashes[0]).is_some(),
        "remove first parked spend"
    );
    pool.insert_preverified(make_private_note_tx([0xA3; 32], [0xB3; 32]))
        .expect("anonymous spend after release");
}

fn make_signed_amm_create_pool_tx(sender_seed: [u8; 32], sender: AccountId, nonce: u64) -> Transaction {
    let payload = ace_defi::build_amm_payload(
        ace_defi::OP_AMM_CREATE_POOL,
        &ace_defi::AmmCreatePoolRequest {
            nonce,
            token_a: AccountId([0x31; 32]),
            token_b: AccountId([0x32; 32]),
        },
    )
    .unwrap();
    let mut obj_hash = [0u8; 32];
    obj_hash.copy_from_slice(&Sha256::digest(&payload));
    let domain = Domain::new(122_766, 0);
    Transaction::new(
        payload,
        Attestation {
            obj_hash,
            idcom: sender.0,
            domain,
            context_tag: [0u8; 16],
            credential: make_credential(&sender_seed, &obj_hash, &sender.0, &domain, &[0u8; 16]),
        },
    )
}

/// AMM requests are length-framed (`[op][u32 len][bincode]`) and share their opcode byte with SVM ops; the
/// mempool must read the bincode nonce, not the length bytes, or every AMM tx looks "far in the future".
#[test]
fn amm_requests_are_ordered_by_their_framed_nonce() {
    let sender_seed = [0x41; 32];
    let sender = AccountId(sender_seed);
    let mut state = ShardedState::new();
    state.insert(ace_model::account::Account::with_auth(
        sender,
        1_000,
        auth_public_key_from_seed(&sender_seed),
    ));
    let pool = Mempool::with_slot_and_state(
        MempoolConfig::default(),
        Arc::new(AtomicU64::new(0)),
        Arc::new(RwLock::new(state)),
    );

    pool.insert(make_signed_amm_create_pool_tx(sender_seed, sender, 0)).unwrap();
    pool.insert(make_signed_amm_create_pool_tx(sender_seed, sender, 1)).unwrap();
    assert_eq!(pool.ready_count(), 2);
}

/// A rollback lowers the sender's account nonce. Requeuing the rolled-back
/// transaction must refill the lane from that nonce instead of refusing it
/// against the nonce the lane cached before the rollback.
#[test]
fn requeue_after_rollback_follows_the_lowered_account_nonce() {
    let sender_seed = [0x71; 32];
    let sender = AccountId([0x72; 32]);
    let recipient = AccountId([0x73; 32]);
    let mut state = ShardedState::new();
    state.insert(ace_model::account::Account::with_auth(
        sender,
        1_000,
        auth_public_key_from_seed(&sender_seed),
    ));
    let state = Arc::new(RwLock::new(state));
    let pool = Mempool::with_slot_and_state(
        MempoolConfig::default(),
        Arc::new(AtomicU64::new(0)),
        Arc::clone(&state),
    );

    let tx0 = make_signed_transfer_tx(sender_seed, sender, 0, recipient, 1);
    let tx1 = make_signed_transfer_tx(sender_seed, sender, 1, recipient, 1);
    pool.insert(tx0.clone()).unwrap();
    pool.insert(tx1.clone()).unwrap();

    // tx0 commits: the account nonce advances and tx0 leaves the pool.
    state.write().get_mut(&sender).unwrap().nonce = 1;
    pool.remove_many(&[tx0.tx_hash()]);
    pool.sync_committed_senders(&[tx0.clone()]);
    assert_eq!(pool.ready_count(), 1);

    // The block is rolled back: the account nonce returns to 0 and tx0 is requeued.
    state.write().get_mut(&sender).unwrap().nonce = 0;
    pool.requeue(vec![tx0.clone()]);

    let drained: Vec<[u8; 32]> = pool.drain_batch(10).iter().map(|tx| tx.tx_hash()).collect();
    assert_eq!(drained, vec![tx0.tx_hash(), tx1.tx_hash()]);
}

/// Stripped placeholders skip the signature check, so they have their own cap
/// and cannot take the pool from verified transactions.
#[test]
fn stripped_placeholders_are_capped_and_leave_room_for_verified_txs() {
    let pool = Mempool::new(MempoolConfig::default());
    let max = ace_mempool::pool::MAX_PENDING_STRIPPED_TXS;
    for i in 0..max {
        let mut sender = [0u8; 32];
        sender[..8].copy_from_slice(&(i as u64).to_le_bytes());
        sender[31] = 0x77;
        pool.insert_preverified(make_stripped_transfer_tx(sender, 0)).unwrap();
    }
    let mut extra = [0u8; 32];
    extra[31] = 0x78;
    assert!(matches!(
        pool.insert_preverified(make_stripped_transfer_tx(extra, 0)),
        Err(MempoolError::PoolFull { max: m }) if m == max
    ));
    let real = make_signed_transfer_tx([41u8; 32], AccountId([41u8; 32]), 0, AccountId([3u8; 32]), 7);
    pool.insert_preverified_with_key(real, ace_runtime::crypto::TaggedPubkey::ed25519([0u8; 32]))
        .unwrap();
}

/// Control ops that consume the account nonce report it, so a failed one keeps
/// its fee under the 2026-11-21 rules, which the testnet applies from genesis.
#[test]
fn control_ops_report_their_account_nonce() {
    let payload = TransactionOp::GovernanceVote { nonce: 7, proposal_id: [1; 32], support: true }.encode();
    let tx_on = |chain_id: u32| {
        let mut obj_hash = [0u8; 32];
        obj_hash.copy_from_slice(&Sha256::digest(&payload));
        Transaction::new(
            payload.clone(),
            Attestation {
                obj_hash,
                idcom: [5; 32],
                domain: Domain::new(chain_id, 10),
                context_tag: [0u8; 16],
                credential: TaggedSignature::ed25519([0u8; 64]),
            },
        )
    };
    assert_eq!(ace_mempool::pool::sender_sequence_nonce(&tx_on(122_776)).unwrap(), Some(7));
    assert_eq!(ace_mempool::pool::sender_sequence_nonce(&tx_on(122_766)).unwrap(), Some(7));
}

#[test]
fn an_atomic_batch_is_admitted_on_every_admission_path_after_activation() {
    // An EVM transfer (0x12) in a batch on the testnet, which applies batches from slot 0 (decided 2026-12-12).
    let mut call = vec![0x12];
    call.extend_from_slice(&[0u8; 20]);
    call.extend_from_slice(&0u64.to_le_bytes());
    let payload = TransactionOp::AtomicBatch { nonce: 0, calls: vec![call] }.encode();
    let tx = make_valid_tx(&payload);
    for path in ["local", "preverified", "relay"] {
        let pool = Mempool::new(MempoolConfig::default());
        let result = match path {
            "local" => pool.insert(tx.clone()).map(|_| ()),
            "preverified" => pool.insert_preverified(tx.clone()).map(|_| ()),
            _ => pool.insert_relay(tx.clone()).map(|_| ()),
        };
        result.unwrap_or_else(|err| panic!("{path}: {err}"));
    }
}

// ── Encrypted mempool ──

const ENVELOPE_LIMITS: ace_mempool::pool::EnvelopeLimits = ace_mempool::pool::EnvelopeLimits {
    max_pending_per_payer: 16,
    max_total_bytes: 1 << 20,
};

fn envelope(payer: AccountId, nonce: u64, root: [u8; 32]) -> ace_runtime::types::block::EncryptedEnvelope {
    ace_runtime::types::block::EncryptedEnvelope {
        envelope: ace_te::Envelope {
            header: ace_te::Header {
                chain_id: 122_766,
                committee_root: root,
                payer: payer.0,
                nonce,
                size_bucket: 0,
            },
            entries: vec![],
            body: vec![0u8; 528],
        },
        credential: TaggedSignature::ed25519([0u8; 64]),
    }
}

fn signed_envelope(
    seed: &[u8; 32],
    payer: AccountId,
    nonce: u64,
    root: [u8; 32],
) -> ace_runtime::types::block::EncryptedEnvelope {
    let mut env = envelope(payer, nonce, root);
    let signature = SigningKey::from_bytes(seed).sign(&env.envelope.signing_message());
    env.credential = TaggedSignature::ed25519(signature.to_bytes());
    env
}

fn pool_with_account(sender_seed: [u8; 32], sender: AccountId, balance: u64) -> (Mempool, Arc<RwLock<ShardedState>>) {
    let mut state = ShardedState::new();
    state.insert(ace_model::account::Account::with_auth(
        sender,
        balance,
        auth_public_key_from_seed(&sender_seed),
    ));
    let state = Arc::new(RwLock::new(state));
    let pool = Mempool::with_slot_and_state(
        MempoolConfig::default(),
        Arc::new(std::sync::atomic::AtomicU64::new(0)),
        Arc::clone(&state),
    );
    (pool, state)
}

/// The proposer takes envelope candidates in the order
/// `pending_envelopes` returns while the block has room, so the order is
/// admission order across payers, not the payer's `id_com`; a payer's
/// envelopes stay in nonce order.
#[test]
fn pending_envelopes_follow_admission_order_across_payers() {
    let pool = Mempool::new(MempoolConfig::default());
    let root = [9; 32];
    let early = AccountId([0xF0; 32]);
    let late_a = AccountId([0x01; 32]);
    let late_b = AccountId([0x02; 32]);

    pool.insert_envelope(envelope(early, 0, root), 0, ENVELOPE_LIMITS).unwrap();
    pool.insert_envelope(envelope(early, 1, root), 0, ENVELOPE_LIMITS).unwrap();
    pool.insert_envelope(envelope(late_a, 0, root), 0, ENVELOPE_LIMITS).unwrap();
    pool.insert_envelope(envelope(late_b, 0, root), 0, ENVELOPE_LIMITS).unwrap();
    pool.insert_envelope(envelope(early, 2, root), 0, ENVELOPE_LIMITS).unwrap();

    let order: Vec<([u8; 32], u64)> = pool
        .pending_envelopes()
        .iter()
        .map(|e| (e.envelope.header.payer, e.envelope.header.nonce))
        .collect();
    assert_eq!(
        order,
        vec![(early.0, 0), (early.0, 1), (late_a.0, 0), (late_b.0, 0), (early.0, 2)]
    );
    // A block with room for three candidates takes the payer that arrived first.
    assert!(order[..3].contains(&(early.0, 0)) && !order[..3].contains(&(late_b.0, 0)));
}

/// An unauthenticated stripped placeholder on `(payer, nonce)` does not
/// block the payer's envelope for that nonce; the envelope displaces it, as a
/// verified plaintext transaction does.
#[test]
fn envelope_displaces_stripped_nonce_squatter() {
    let pool = Mempool::new(MempoolConfig::default());
    let payer = [0x44u8; 32];
    pool.insert_preverified(make_stripped_transfer_tx(payer, 0)).unwrap();
    assert_eq!(pool.pending_count(), 1);
    pool.insert_envelope(envelope(AccountId(payer), 0, [9; 32]), 0, ENVELOPE_LIMITS)
        .expect("the envelope takes the placeholder's nonce");
    assert_eq!(pool.pending_count(), 0);
    assert_eq!(pool.state_counts().parked_stripped_credential, 0);
    assert_eq!(pool.pending_envelopes().len(), 1);
    assert_eq!(pool.pending_nonce(&payer), Some(1));
}

/// `ace_getMempoolInfo` reports the encrypted mempool from `envelope_stats`.
#[test]
fn envelope_stats_count_the_encrypted_mempool() {
    let pool = Mempool::new(MempoolConfig::default());
    assert_eq!(pool.envelope_stats(), (0, 0));
    let first = envelope(AccountId([0x01; 32]), 0, [9; 32]);
    let bytes = first.encoded_len() * 2;
    pool.insert_envelope(first, 0, ENVELOPE_LIMITS).unwrap();
    pool.insert_envelope(envelope(AccountId([0x02; 32]), 0, [9; 32]), 0, ENVELOPE_LIMITS).unwrap();
    assert_eq!(pool.envelope_stats(), (2, bytes));
}

/// A plaintext transaction and an envelope share the account nonce
/// space. The second item for the same `(payer, nonce)` is refused from
/// either side, and nonces that continue across the two pools are all kept:
/// the plaintext transaction after an envelope is ready.
#[test]
fn plaintext_and_envelopes_share_one_nonce_space() {
    let seed = [0x71; 32];
    let sender = AccountId([0x72; 32]);
    let recipient = AccountId([0x73; 32]);
    let (pool, _) = pool_with_account(seed, sender, 1_000);
    let root = [9; 32];

    pool.insert_envelope(envelope(sender, 0, root), 10, ENVELOPE_LIMITS).unwrap();
    assert_eq!(pool.pending_nonce(&sender.0), Some(1), "the account's pending nonce counts envelopes");
    let err = pool
        .insert(make_signed_transfer_tx(seed, sender, 0, recipient, 1))
        .expect_err("the envelope holds nonce 0");
    assert!(matches!(err, MempoolError::SenderNonceConflict { nonce: 0, .. }), "{err}");

    let tx1 = make_signed_transfer_tx(seed, sender, 1, recipient, 1);
    pool.insert(tx1.clone()).unwrap();
    let ready = pool.ready_transactions();
    assert_eq!(ready.len(), 1, "nonce 1 follows the envelope's nonce 0");
    assert_eq!(ready[0].tx_hash(), tx1.tx_hash());

    let err = pool
        .insert_envelope(envelope(sender, 1, root), 10, ENVELOPE_LIMITS)
        .expect_err("the plaintext transaction holds nonce 1");
    assert!(matches!(err, MempoolError::SenderNonceConflict { nonce: 1, .. }), "{err}");
    pool.insert_envelope(envelope(sender, 2, root), 10, ENVELOPE_LIMITS).unwrap();
    assert_eq!(pool.pending_envelopes().len(), 2);
}

/// Bug B (local four-validator run): payer transactions alternate between
/// the pools, 28 an envelope, 29 plaintext, 30 an envelope, 31 plaintext.
/// While plaintext 29 is drained into a proposal that is not committed, the
/// pool no longer holds it: envelope 30 is still admitted (it was refused
/// with "expected 29, got 30, max gap 0"), plaintext 31 waits in `future`
/// and GC keeps it, since the lane's envelopes hold nonces in the shared
/// nonce space (it was evicted as a stale future-only lane). Once 28 and 29
/// are committed, 31 follows envelope 30 and is ready.
#[test]
fn alternating_envelopes_and_plaintext_survive_an_uncommitted_proposal() {
    let seed = [0xB1; 32];
    let sender = AccountId([0xB2; 32]);
    let recipient = AccountId([0xB3; 32]);
    let mut state = ShardedState::new();
    let mut account =
        ace_model::account::Account::with_auth(sender, 1_000, auth_public_key_from_seed(&seed));
    account.nonce = 28;
    state.insert(account);
    let state = Arc::new(RwLock::new(state));
    let current_slot = Arc::new(AtomicU64::new(1));
    let pool = Mempool::with_slot_and_state(MempoolConfig::default(), Arc::clone(&current_slot), Arc::clone(&state));
    let root = [9; 32];

    let env28 = pool.insert_envelope(signed_envelope(&seed, sender, 28, root), 10, ENVELOPE_LIMITS).unwrap();
    let tx29 = make_signed_transfer_tx(seed, sender, 29, recipient, 1);
    pool.insert(tx29.clone()).unwrap();
    let drained = pool.drain_batch(8);
    assert_eq!(drained.len(), 1);
    assert_eq!(drained[0].tx_hash(), tx29.tx_hash());

    let env30 = pool
        .insert_envelope(signed_envelope(&seed, sender, 30, root), 10, ENVELOPE_LIMITS)
        .expect("envelope 30 follows plaintext 29, which a proposal holds");
    let tx31 = make_signed_transfer_tx(seed, sender, 31, recipient, 1);
    pool.insert(tx31.clone()).unwrap();
    assert_eq!(pool.ready_count(), 0, "31 waits for 29 and 30");

    current_slot.store(20, Ordering::Relaxed);
    pool.evict_stale_future_txs();
    assert!(pool.contains(&Mempool::tx_hash(&tx31)), "GC keeps plaintext queued behind envelopes");

    // The block with envelope 28 and plaintext 29 is committed.
    state.write().get_mut(&sender).unwrap().nonce = 30;
    assert!(pool.reconcile_envelopes().is_empty());
    assert!(!pool.contains_envelope(&env28));
    assert!(pool.contains_envelope(&env30));
    let ready = pool.ready_transactions();
    assert_eq!(ready.len(), 1);
    assert_eq!(ready[0].tx_hash(), tx31.tx_hash());
}

/// An envelope's nonce must continue the payer's sequence with no gap.
/// A plaintext transaction behind a gap does not continue it.
#[test]
fn gapped_envelope_is_rejected() {
    let seed = [0xC1; 32];
    let sender = AccountId([0xC2; 32]);
    let recipient = AccountId([0xC3; 32]);
    let (pool, _) = pool_with_account(seed, sender, 1_000);
    let root = [9; 32];

    let err = pool
        .insert_envelope(envelope(sender, 1, root), 10, ENVELOPE_LIMITS)
        .expect_err("nonce 0 is missing");
    assert!(
        matches!(err, MempoolError::FutureNonceGap { expected: 0, got: 1, max_gap: 0, .. }),
        "{err}"
    );
    pool.insert_envelope(envelope(sender, 0, root), 10, ENVELOPE_LIMITS).unwrap();
    pool.insert(make_signed_transfer_tx(seed, sender, 2, recipient, 1)).unwrap();
    let err = pool
        .insert_envelope(envelope(sender, 3, root), 10, ENVELOPE_LIMITS)
        .expect_err("plaintext 2 waits behind the missing nonce 1");
    assert!(matches!(err, MempoolError::FutureNonceGap { expected: 1, got: 3, .. }), "{err}");
    assert_eq!(pool.pending_envelopes().len(), 1);
}

/// An envelope following the payer's pending plaintext transactions is
/// admitted.
#[test]
fn envelope_following_pending_plaintext_is_accepted() {
    let seed = [0xD1; 32];
    let sender = AccountId([0xD2; 32]);
    let recipient = AccountId([0xD3; 32]);
    let (pool, _) = pool_with_account(seed, sender, 1_000);
    let root = [9; 32];

    pool.insert(make_signed_transfer_tx(seed, sender, 0, recipient, 1)).unwrap();
    pool.insert(make_signed_transfer_tx(seed, sender, 1, recipient, 1)).unwrap();
    pool.insert_envelope(envelope(sender, 2, root), 10, ENVELOPE_LIMITS)
        .expect("envelope 2 follows pending plaintext 0 and 1");
    assert_eq!(pool.pending_nonce(&sender.0), Some(3));
}

/// A plaintext transaction drained into an uncommitted proposal still
/// continues the payer's sequence for envelope admission.
#[test]
fn envelope_following_plaintext_in_an_uncommitted_proposal_is_accepted() {
    let seed = [0xE1; 32];
    let sender = AccountId([0xE2; 32]);
    let recipient = AccountId([0xE3; 32]);
    let (pool, _) = pool_with_account(seed, sender, 1_000);

    pool.insert(make_signed_transfer_tx(seed, sender, 0, recipient, 1)).unwrap();
    assert_eq!(pool.drain_batch(8).len(), 1);
    assert_eq!(pool.pending_count(), 0, "the drained transaction left the pool");
    pool.insert_envelope(envelope(sender, 1, [9; 32]), 10, ENVELOPE_LIMITS)
        .expect("envelope 1 follows plaintext 0, which a proposal holds");
}

/// A wallet asking for the pending nonce while its transaction is in an
/// uncommitted proposal gets the nonce after it, not the drained one.
#[test]
fn pending_nonce_counts_transactions_in_a_proposal() {
    let seed = [0xE4; 32];
    let sender = AccountId([0xE5; 32]);
    let recipient = AccountId([0xE6; 32]);
    let (pool, _) = pool_with_account(seed, sender, 1_000);

    pool.insert(make_signed_transfer_tx(seed, sender, 0, recipient, 1)).unwrap();
    pool.insert(make_signed_transfer_tx(seed, sender, 1, recipient, 1)).unwrap();
    assert_eq!(pool.drain_batch(1).len(), 1);
    assert_eq!(pool.pending_nonce(&sender.0), Some(2));
    assert_eq!(pool.drain_batch(1).len(), 1);
    assert_eq!(pool.pending_nonce(&sender.0), Some(2), "both are in the proposal");
}

/// A drained transaction that is neither requeued nor included (the node
/// dropped it) no longer holds its nonce once the next block is committed:
/// that block finishes the proposals for its height.
#[test]
fn dropped_proposal_record_is_cleared_when_the_next_block_commits() {
    let seed = [0xE7; 32];
    let sender = AccountId([0xE8; 32]);
    let recipient = AccountId([0xE9; 32]);
    let (pool, _) = pool_with_account(seed, sender, 1_000);

    pool.insert(make_signed_transfer_tx(seed, sender, 0, recipient, 1)).unwrap();
    assert_eq!(pool.drain_batch(8).len(), 1);
    assert_eq!(pool.pending_nonce(&sender.0), Some(1));

    // A block without it is committed; the account nonce stays 0.
    pool.sync_committed_senders(&[]);
    assert_eq!(pool.pending_nonce(&sender.0), None, "the lane is gone");
    let err = pool
        .insert_envelope(envelope(sender, 1, [9; 32]), 10, ENVELOPE_LIMITS)
        .expect_err("nonce 0 is neither pending nor in a proposal");
    assert!(matches!(err, MempoolError::FutureNonceGap { expected: 0, got: 1, .. }), "{err}");
}

/// An envelope admitted contiguous becomes gapped when the
/// plaintext before it leaves the pool uncommitted (here slot expiry). The
/// proposer never includes it, so once the lane has held nothing includable
/// for `FUTURE_ONLY_EVICT_AFTER_SLOTS` it is evicted with the plaintext
/// futures, and its bytes and reserved inclusion fee are released.
#[test]
fn envelope_gapped_by_slot_eviction_is_evicted_after_the_window() {
    let seed = [0xC1; 32];
    let sender = AccountId([0xC2; 32]);
    let recipient = AccountId([0xC3; 32]);
    let mut state = ShardedState::new();
    state.insert(ace_model::account::Account::with_auth(
        sender,
        40,
        auth_public_key_from_seed(&seed),
    ));
    let state = Arc::new(RwLock::new(state));
    let current_slot = Arc::new(AtomicU64::new(1));
    let pool = Mempool::with_slot_and_state(MempoolConfig::default(), Arc::clone(&current_slot), Arc::clone(&state));
    let root = [9; 32];

    let tx0 = make_signed_transfer_tx(seed, sender, 0, recipient, 1);
    pool.insert(tx0.clone()).unwrap();
    pool.insert_envelope(envelope(sender, 1, root), 10, ENVELOPE_LIMITS).unwrap();
    let tx2 = make_signed_transfer_tx(seed, sender, 2, recipient, 1);
    pool.insert(tx2.clone()).unwrap();

    // tx0 (domain.slot 0) expires; envelope 1 and plaintext 2 are now gapped.
    current_slot.store(101, Ordering::Relaxed);
    pool.evict_stale_future_txs();
    assert!(!pool.contains(&Mempool::tx_hash(&tx0)));
    assert_eq!(pool.pending_envelopes().len(), 1);
    // The next sweep finds the lane with nothing includable and starts the window.
    pool.evict_stale_future_txs();

    current_slot.store(110, Ordering::Relaxed);
    pool.evict_stale_future_txs();
    assert_eq!(pool.pending_envelopes().len(), 1, "kept inside the window");

    current_slot.store(111, Ordering::Relaxed);
    pool.evict_stale_future_txs();
    assert!(pool.pending_envelopes().is_empty(), "the gapped envelope is evicted");
    assert!(!pool.contains(&Mempool::tx_hash(&tx2)), "plaintext futures are evicted");
    assert_eq!(pool.envelope_stats(), (0, 0));
    assert_eq!(pool.pending_nonce(&sender.0), None);
    // The reserved fee is free again: an envelope reserving the whole balance is admitted.
    pool.insert_envelope(envelope(sender, 0, root), 40, ENVELOPE_LIMITS).unwrap();
}

/// The payer's reserved inclusion fees may not exceed its balance;
/// when the balance falls, envelopes are evicted from the highest nonce down.
#[test]
fn envelopes_are_evicted_from_the_highest_nonce_when_the_balance_falls() {
    let seed = [0x81; 32];
    let sender = AccountId([0x82; 32]);
    let (pool, state) = pool_with_account(seed, sender, 100);
    let root = [9; 32];
    let hashes: Vec<[u8; 32]> = (0..3)
        .map(|n| pool.insert_envelope(signed_envelope(&seed, sender, n, root), 30, ENVELOPE_LIMITS).unwrap())
        .collect();
    let err = pool
        .insert_envelope(envelope(sender, 3, root), 30, ENVELOPE_LIMITS)
        .expect_err("120 reserved exceeds the balance of 100");
    assert!(
        matches!(err, MempoolError::InsufficientEnvelopeBalance { balance: 100, reserved: 90, fee: 30 }),
        "{err}"
    );

    state.write().get_mut(&sender).unwrap().balance = 65;
    let evicted = pool.reconcile_envelopes();
    assert_eq!(evicted, vec![hashes[2]]);
    assert!(pool.contains_envelope(&hashes[0]) && pool.contains_envelope(&hashes[1]));

    state.write().get_mut(&sender).unwrap().balance = 29;
    assert_eq!(pool.reconcile_envelopes(), vec![hashes[1], hashes[0]]);
    assert!(pool.pending_envelopes().is_empty());
}

/// After the committee root changes, envelopes encrypted to
/// the old committee leave the mempool.
#[test]
fn envelopes_of_an_old_committee_are_evicted() {
    let seed = [0x91; 32];
    let sender = AccountId([0x92; 32]);
    let other = AccountId([0x93; 32]);
    let (pool, state) = pool_with_account(seed, sender, 1_000);
    state.write().insert(ace_model::account::Account::with_auth(
        other,
        1_000,
        auth_public_key_from_seed(&[0x94; 32]),
    ));
    let old = pool.insert_envelope(envelope(sender, 0, [1; 32]), 10, ENVELOPE_LIMITS).unwrap();
    let new = pool.insert_envelope(envelope(other, 0, [2; 32]), 10, ENVELOPE_LIMITS).unwrap();
    assert_eq!(pool.evict_envelopes_outside_committee(&[2; 32]), vec![old]);
    assert!(!pool.contains_envelope(&old));
    assert!(pool.contains_envelope(&new));
    // The freed nonce can be used again.
    pool.insert_envelope(envelope(sender, 0, [2; 32]), 10, ENVELOPE_LIMITS).unwrap();
}

/// An envelope whose nonce the chain consumed (it was included) leaves the
/// mempool when the payer's lane follows the chain.
#[test]
fn included_envelopes_leave_the_mempool() {
    let seed = [0xA1; 32];
    let sender = AccountId([0xA2; 32]);
    let (pool, state) = pool_with_account(seed, sender, 1_000);
    let first = pool.insert_envelope(signed_envelope(&seed, sender, 0, [1; 32]), 10, ENVELOPE_LIMITS).unwrap();
    let second = pool.insert_envelope(signed_envelope(&seed, sender, 1, [1; 32]), 10, ENVELOPE_LIMITS).unwrap();
    state.write().get_mut(&sender).unwrap().nonce = 1;
    assert!(pool.reconcile_envelopes().is_empty());
    assert!(!pool.contains_envelope(&first));
    assert!(pool.contains_envelope(&second));
}

/// A key rotation commits the envelope's nonce under a new key. The envelope
/// was signed by the old key, so it can never be included, and it must leave
/// the nonce free for the next transaction.
#[test]
fn envelope_signed_by_a_replaced_key_is_evicted() {
    let old_seed = [0xB4; 32];
    let new_seed = [0xB5; 32];
    let sender = AccountId([0xB6; 32]);
    let recipient = AccountId([0xB7; 32]);
    let (pool, state) = pool_with_account(old_seed, sender, 1_000);
    let root = [9; 32];
    let hash = pool
        .insert_envelope(signed_envelope(&old_seed, sender, 0, root), 10, ENVELOPE_LIMITS)
        .unwrap();

    state.write().get_mut(&sender).unwrap().auth_pubkey = auth_public_key_from_seed(&new_seed);
    let evicted = pool.reconcile_envelopes();
    assert_eq!(evicted, vec![hash]);
    assert!(!pool.contains_envelope(&hash));
    pool.insert(make_signed_transfer_tx(new_seed, sender, 0, recipient, 1))
        .expect("the nonce is free after the stale envelope leaves");
}

/// `RegisterKemKey` (0x6A) consumes the sender's account nonce, so a failed
/// registration keeps its fee and cannot be included again for free.
#[test]
fn register_kem_key_carries_the_sender_nonce() {
    let registration = ace_runtime::types::RegisterKemKey {
        validator: [3; 32],
        period: 1,
        ek: [0u8; ace_te::EK_LEN],
        signature: ace_runtime::types::block::MevAceSignature::new(vec![1; 4]).unwrap(),
    };
    let body = registration.encode_payload();
    let mut payload = vec![ace_runtime::types::OP_REGISTER_KEM_KEY];
    payload.extend_from_slice(&7u64.to_le_bytes());
    payload.extend_from_slice(&body[1..]);
    let tx = make_valid_tx(&payload);
    assert_eq!(ace_mempool::pool::sender_sequence_nonce(&tx).unwrap(), Some(7));
}
