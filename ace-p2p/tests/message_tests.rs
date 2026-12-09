use ace_p2p::messages::{
    CompactNetworkProposal, MevAceNetworkMessage, NetworkMessage, NetworkPrevote, NetworkProposal,
    MAX_MESSAGE_BYTES,
};
use ace_runtime::config::MAX_TXS_PER_BLOCK;
use ace_runtime::crypto::TaggedSignature;
use ace_runtime::types::block::{
    Block, BlockHeader, DecryptionResponse, EncryptedEnvelope, EncryptedLaneResolution,
    EnvelopeVerdict, MevAceSignature, MEV_ACE_MAX_SIGNATURE_BYTES,
};
use ace_runtime::types::transaction::Transaction;

fn make_dummy_tx() -> Transaction {
    use ace_runtime::types::attestation::{Attestation, Domain};
    Transaction {
        payload: vec![0x01, 0x00],
        attestation: Attestation {
            obj_hash: [0u8; 32],
            idcom: [1u8; 32],
            domain: Domain {
                chain_id: 1,
                slot: 0,
            },
            context_tag: [0u8; 16],
            credential: TaggedSignature::ed25519([0u8; 64]),
        },
        raw_chain: None,
        zk_auth: None,
        local_verified_auth_key: None,
    }
}

fn make_dummy_block() -> Block {
    Block {
        header: BlockHeader {
            slot: 42,
            parent_hash: [0x11; 32],
            state_root: [0x22; 32],
            tx_merkle_root: [0x33; 32],
            attest_merkle_root: [0x44; 32],
            poh_hash: [0x55; 32],
            leader_idcom: [0x66; 32],
            timestamp: 1234,
            tx_count: 0,
            round: 2,
            next_committee_root: [0u8; 32],
            mev_ace_material_hash: [0u8; 32],
        },
        transactions: vec![],
        mev_ace: Default::default(),
        encrypted: vec![],
        round_timeouts: Vec::new(),
    }
}

#[test]
fn transaction_message_roundtrip() {
    let tx = make_dummy_tx();
    let msg = NetworkMessage::NewTransaction {
        tx,
        credential_commitment: None,
        source_peer_id: None,
    };
    let bytes = msg.to_bytes().unwrap();
    let decoded = NetworkMessage::from_bytes(&bytes).unwrap();

    match decoded {
        NetworkMessage::NewTransaction { tx: t, .. } => {
            assert_eq!(t.payload, vec![0x01, 0x00]);
        }
        _ => panic!("expected NewTransaction"),
    }
}

#[test]
fn proposal_message_roundtrip() {
    let msg = NetworkMessage::Proposal(NetworkProposal {
        height: 42,
        round: 2,
        block: make_dummy_block(),
        valid_round: Some(1),
        proposer: [1u8; 32],
        signature: TaggedSignature::default(),
        chain_id: 122766,
    });
    let bytes = msg.to_bytes().unwrap();
    let decoded = NetworkMessage::from_bytes(&bytes).unwrap();

    match decoded {
        NetworkMessage::Proposal(p) => {
            assert_eq!(p.height, 42);
            assert_eq!(p.round, 2);
            assert_eq!(p.valid_round, Some(1));
        }
        _ => panic!("expected Proposal"),
    }
}

#[test]
fn compact_proposal_roundtrip_skips_local_peer_id() {
    let block = make_dummy_block();
    let tx = make_dummy_tx();
    let msg = NetworkMessage::CompactProposal(CompactNetworkProposal {
        height: 42,
        round: 2,
        header: block.header.clone(),
        tx_hashes: vec![tx.tx_hash()],
        tx_wire_hashes: vec![tx.wire_hash()],
        valid_round: Some(1),
        proposer: [1u8; 32],
        signature: TaggedSignature::default(),
        chain_id: 122766,
        proposer_peer_id: Some("12D3KooW-test".to_string()),
        mev_ace: Default::default(),
        encrypted_hashes: vec![],
        round_timeouts: vec![],
    });
    let bytes = msg.to_bytes().unwrap();
    let decoded = NetworkMessage::from_bytes(&bytes).unwrap();

    match decoded {
        NetworkMessage::CompactProposal(p) => {
            assert_eq!(p.height, 42);
            assert_eq!(p.tx_hashes.len(), 1);
            assert_eq!(p.tx_wire_hashes.len(), 1);
            assert!(p.proposer_peer_id.is_none());
        }
        _ => panic!("expected CompactProposal"),
    }
}

#[test]
fn topic_mapping() {
    let tx_msg = NetworkMessage::NewTransaction {
        tx: make_dummy_tx(),
        credential_commitment: None,
        source_peer_id: None,
    };
    assert_eq!(tx_msg.topic(), "txs");

    let prevote_msg = NetworkMessage::Prevote(NetworkPrevote {
        height: 0,
        round: 0,
        block_hash: [0; 32],
        voter: [0; 32],
        voter_stake: 0,
        signature: TaggedSignature::default(),
        chain_id: 0,
    });
    assert_eq!(prevote_msg.topic(), "prevotes");
}

#[test]
fn stripped_ml_dsa_44_tx_survives_network_roundtrip() {
    // End-to-end regression guard for the AR-ACE relay path.  The stripped
    // placeholder must:
    //   1. not panic during construction;
    //   2. serialize through bincode (the gossipsub transport format);
    //   3. deserialize back into an equal transaction whose `tx_hash` matches
    //      the full-credential counterpart so mempool dedup works;
    //   4. report `is_credential_stripped() == true` on the receiving side so
    //      `ready_transactions()` can exclude it from block production.
    use ace_runtime::types::attestation::{Attestation, Domain};

    let full_tx = Transaction {
        payload: b"pqc-payload".to_vec(),
        attestation: Attestation {
            obj_hash: [0x77; 32],
            idcom: [0x88; 32],
            domain: Domain {
                chain_id: 42,
                slot: 7,
            },
            context_tag: [0x03; 16],
            credential: TaggedSignature::ml_dsa_44(vec![0xAA; 2420]),
        },
        raw_chain: None,
        zk_auth: None,
        local_verified_auth_key: None,
    };
    let stripped = full_tx.stripped_for_gossip();
    assert!(stripped.is_credential_stripped());
    assert_eq!(stripped.tx_hash(), full_tx.tx_hash());

    let msg = NetworkMessage::NewTransaction {
        tx: stripped.clone(),
        credential_commitment: None,
        source_peer_id: None,
    };
    let bytes = msg.to_bytes().expect("stripped NewTransaction must encode");
    let decoded = NetworkMessage::from_bytes(&bytes).expect("stripped NewTransaction must decode");

    let rx_tx = match decoded {
        NetworkMessage::NewTransaction { tx, .. } => tx,
        other => panic!("expected NewTransaction, got {:?}", other),
    };
    assert_eq!(rx_tx, stripped);
    assert!(rx_tx.is_credential_stripped());
    assert_eq!(rx_tx.tx_hash(), full_tx.tx_hash());

    // Sanity check on the bandwidth win: the 3-byte placeholder must encode
    // into a wire payload noticeably smaller than the full 2,420-byte sig.
    let full_bytes = NetworkMessage::NewTransaction {
        tx: full_tx,
        credential_commitment: None,
        source_peer_id: None,
    }
    .to_bytes()
    .expect("full tx must encode");
    assert!(
        bytes.len() + 2000 < full_bytes.len(),
        "stripped bytes ({}) should be at least ~2KB smaller than full ({})",
        bytes.len(),
        full_bytes.len()
    );
}

#[test]
fn oversized_message_is_rejected() {
    use ace_runtime::types::attestation::{Attestation, Domain};

    let tx = Transaction {
        payload: vec![0u8; MAX_MESSAGE_BYTES],
        attestation: Attestation {
            obj_hash: [0u8; 32],
            idcom: [1u8; 32],
            domain: Domain {
                chain_id: 1,
                slot: 0,
            },
            context_tag: [0u8; 16],
            credential: TaggedSignature::ed25519([0u8; 64]),
        },
        raw_chain: None,
        zk_auth: None,
        local_verified_auth_key: None,
    };
    let msg = NetworkMessage::NewTransaction {
        tx,
        credential_commitment: None,
        source_peer_id: None,
    };
    assert!(msg.to_bytes().is_err());
}

// ── MEV-ACE encrypted lane ──

fn make_envelope() -> EncryptedEnvelope {
    EncryptedEnvelope {
        envelope: ace_te::Envelope {
            header: ace_te::Header {
                chain_id: 122766,
                committee_root: [0x71; 32],
                payer: [0x72; 32],
                nonce: 5,
                size_bucket: 0,
            },
            entries: vec![
                ace_te::Entry {
                    ct: [0x73; ace_te::CT_LEN],
                    w: [0x74; 32],
                    c: [0x75; 32],
                };
                4
            ],
            body: vec![0x76; 48],
        },
        credential: TaggedSignature::ed25519([0x77; 64]),
    }
}

fn make_response(items: Vec<ace_te::ShareItem>) -> DecryptionResponse {
    DecryptionResponse {
        chain_id: 122766,
        height: 41,
        block_hash: [0x81; 32],
        position: 1,
        items,
        signature: MevAceSignature::new(vec![0x82; 2420]).unwrap(),
    }
}

fn make_resolution() -> EncryptedLaneResolution {
    EncryptedLaneResolution {
        verdicts: vec![
            EnvelopeVerdict::Valid { k: [0x91; 32] },
            EnvelopeVerdict::Invalid {
                shares: vec![(1, [0x92; 32]), (2, [0x93; 32])],
            },
            EnvelopeVerdict::Undecryptable,
        ],
        responses: vec![make_response(vec![
            ace_te::ShareItem::Share([0x94; 32]),
            ace_te::ShareItem::Unavailable,
            ace_te::ShareItem::Unavailable,
        ])],
    }
}

#[test]
fn decryption_response_message_roundtrip() {
    let response = make_response(vec![
        ace_te::ShareItem::Share([0x83; 32]),
        ace_te::ShareItem::Unavailable,
    ]);
    let msg = NetworkMessage::MevAce(MevAceNetworkMessage::DecryptionResponse(response.clone()));
    assert_eq!(msg.topic(), ace_p2p::config::TOPIC_MEV_ACE);
    assert!(msg.is_consensus());
    let decoded = NetworkMessage::from_bytes(&msg.to_bytes().unwrap()).unwrap();
    match decoded {
        NetworkMessage::MevAce(MevAceNetworkMessage::DecryptionResponse(r)) => {
            assert_eq!(r, response)
        }
        _ => panic!("expected DecryptionResponse"),
    }
}

#[test]
fn decryption_response_request_message_roundtrip() {
    let request = MevAceNetworkMessage::DecryptionResponseRequest {
        height: 41,
        block_hash: [0x84; 32],
    };
    let msg = NetworkMessage::MevAce(request.clone());
    assert_eq!(msg.topic(), ace_p2p::config::TOPIC_MEV_ACE);
    assert!(msg.is_consensus());
    let decoded = NetworkMessage::from_bytes(&msg.to_bytes().unwrap()).unwrap();
    match decoded {
        NetworkMessage::MevAce(r) => assert_eq!(r, request),
        _ => panic!("expected DecryptionResponseRequest"),
    }
}

/// A gossiped envelope is user-submitted traffic: it travels on the
/// transaction topic (and its size cap) and is not routed or rate-limited as consensus traffic.
#[test]
fn envelope_gossip_message_roundtrip() {
    let envelope = MevAceNetworkMessage::Envelope(make_envelope());
    let msg = NetworkMessage::MevAce(envelope.clone());
    assert_eq!(msg.topic(), ace_p2p::config::TOPIC_TRANSACTIONS);
    assert!(!msg.is_consensus());
    let decoded = NetworkMessage::from_bytes(&msg.to_bytes().unwrap()).unwrap();
    match decoded {
        NetworkMessage::MevAce(e) => assert_eq!(e, envelope),
        _ => panic!("expected Envelope"),
    }
}

#[test]
fn decryption_response_with_too_many_items_is_rejected() {
    let response = make_response(vec![ace_te::ShareItem::Unavailable; MAX_TXS_PER_BLOCK + 1]);
    let msg = NetworkMessage::MevAce(MevAceNetworkMessage::DecryptionResponse(response));
    let bytes = msg.to_bytes().unwrap();
    assert!(NetworkMessage::from_bytes(&bytes).is_err());
}

#[test]
fn decryption_response_with_oversized_signature_is_rejected() {
    let response = make_response(vec![ace_te::ShareItem::Unavailable]);
    let good = response.encode();
    let msg = NetworkMessage::MevAce(MevAceNetworkMessage::DecryptionResponse(response));
    let bytes = msg.to_bytes().unwrap();
    // The response's canonical bytes are the last field, preceded by bincode's
    // u64 length. Replace them with a signature one byte over the limit.
    let prefix = &bytes[..bytes.len() - good.len() - 8];
    let sig_len_at = good.len() - 2420 - 4;
    let mut bad = good[..sig_len_at].to_vec();
    bad.extend_from_slice(&((MEV_ACE_MAX_SIGNATURE_BYTES + 1) as u32).to_be_bytes());
    bad.extend_from_slice(&vec![0x82; MEV_ACE_MAX_SIGNATURE_BYTES + 1]);
    let mut forged = prefix.to_vec();
    forged.extend_from_slice(&(bad.len() as u64).to_le_bytes());
    forged.extend_from_slice(&bad);
    assert!(NetworkMessage::from_bytes(&forged).is_err());

    // The same splice with the original bytes decodes, so the rejection above
    // comes from the signature limit.
    let mut control = prefix.to_vec();
    control.extend_from_slice(&(good.len() as u64).to_le_bytes());
    control.extend_from_slice(&good);
    assert!(NetworkMessage::from_bytes(&control).is_ok());
}

#[test]
fn proposal_carries_encrypted_lane() {
    let mut block = make_dummy_block();
    block.encrypted = vec![make_envelope(), make_envelope()];
    block.mev_ace = make_resolution();
    let msg = NetworkMessage::Proposal(NetworkProposal {
        height: 42,
        round: 2,
        block: block.clone(),
        valid_round: None,
        proposer: [1u8; 32],
        signature: TaggedSignature::default(),
        chain_id: 122766,
    });
    let decoded = NetworkMessage::from_bytes(&msg.to_bytes().unwrap()).unwrap();
    match decoded {
        NetworkMessage::Proposal(p) => assert_eq!(p.block, block),
        _ => panic!("expected Proposal"),
    }
}

#[test]
fn compact_proposal_carries_encrypted_lane() {
    let block = make_dummy_block();
    let encrypted_hashes = vec![make_envelope().env_hash()];
    let resolution = make_resolution();
    let msg = NetworkMessage::CompactProposal(CompactNetworkProposal {
        height: 42,
        round: 2,
        header: block.header.clone(),
        tx_hashes: vec![],
        tx_wire_hashes: vec![],
        valid_round: None,
        proposer: [1u8; 32],
        signature: TaggedSignature::default(),
        chain_id: 122766,
        proposer_peer_id: None,
        mev_ace: resolution.clone(),
        encrypted_hashes: encrypted_hashes.clone(),
        round_timeouts: vec![],
    });
    let decoded = NetworkMessage::from_bytes(&msg.to_bytes().unwrap()).unwrap();
    match decoded {
        NetworkMessage::CompactProposal(p) => {
            assert_eq!(p.mev_ace, resolution);
            assert_eq!(p.encrypted_hashes, encrypted_hashes);
        }
        _ => panic!("expected CompactProposal"),
    }
}

#[test]
fn compact_proposal_with_too_many_responses_is_rejected() {
    let block = make_dummy_block();
    let mut resolution = make_resolution();
    resolution.responses = vec![
        make_response(vec![ace_te::ShareItem::Unavailable; 3]);
        ace_te::MAX_COMMITTEE_SIZE + 1
    ];
    let msg = NetworkMessage::CompactProposal(CompactNetworkProposal {
        height: 42,
        round: 2,
        header: block.header.clone(),
        tx_hashes: vec![],
        tx_wire_hashes: vec![],
        valid_round: None,
        proposer: [1u8; 32],
        signature: TaggedSignature::default(),
        chain_id: 122766,
        proposer_peer_id: None,
        mev_ace: resolution,
        encrypted_hashes: vec![],
        round_timeouts: vec![],
    });
    let bytes = msg.to_bytes().unwrap();
    assert!(NetworkMessage::from_bytes(&bytes).is_err());
}
