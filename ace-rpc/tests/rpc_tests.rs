use ace_rpc::types::{RpcAccount, RpcBlock, RpcFinalityStatus};

#[test]
fn rpc_account_serialization() {
    let account = RpcAccount {
        id_com: "ab".repeat(32),
        balance: 1000,
        nonce: 5,
        pending_nonce: 5,
        has_auth_pubkey: false,
        auth_algorithms: vec![],
        auth_pubkeys_hex: vec![],
        code_hash: None,
        storage_root: "00".repeat(32),
        xid: None,
        xaddress: None,
        evm_address: None,
        tron_address: None,
        solana_address: None,
        btc_address: None,
    };

    let json = serde_json::to_string(&account).unwrap();
    let decoded: RpcAccount = serde_json::from_str(&json).unwrap();
    assert_eq!(decoded.balance, 1000);
    // Balances above 2^53 must reach JavaScript clients exactly: a decimal string.
    let large = RpcAccount { balance: 100_000_000_000_000_001, ..decoded.clone() };
    let wire: serde_json::Value = serde_json::to_value(&large).unwrap();
    assert_eq!(wire["balance"], serde_json::json!("100000000000000001"));
    assert_eq!(decoded.nonce, 5);
    assert!(decoded.code_hash.is_none());
}

#[test]
fn rpc_block_serialization() {
    let block = RpcBlock {
        slot: 42,
        parent_hash: "00".repeat(32),
        state_root: "11".repeat(32),
        tx_merkle_root: "22".repeat(32),
        attest_merkle_root: "33".repeat(32),
        poh_hash: "44".repeat(32),
        leader_idcom: "55".repeat(32),
        timestamp: 1700000000,
        tx_count: 10,
        round: 2,
        next_committee_root: "77".repeat(32),
        mev_ace_material_hash: "66".repeat(32),
        hash: "ff".repeat(32),
    };

    let json = serde_json::to_string(&block).unwrap();
    let decoded: RpcBlock = serde_json::from_str(&json).unwrap();
    assert_eq!(decoded.slot, 42);
    assert_eq!(decoded.tx_count, 10);
}

/// A refunding depositor rebuilds the 292-byte ACE header from `ace_getBlock*` to prove the block's time to
/// `AceEvmVault.unbond`. The RPC block must carry every header field, so the rebuilt preimage hashes to `hash`.
#[test]
fn rpc_block_fields_rebuild_the_header_preimage() {
    use sha2::Digest;
    let header = ace_runtime::types::block::BlockHeader {
        slot: 77,
        parent_hash: [1; 32],
        state_root: [2; 32],
        tx_merkle_root: [3; 32],
        attest_merkle_root: [4; 32],
        poh_hash: [5; 32],
        leader_idcom: [6; 32],
        timestamp: 1_790_000_000_123,
        tx_count: 3,
        round: 9,
        next_committee_root: [7; 32],
        mev_ace_material_hash: [8; 32],
    };
    let block = ace_runtime::types::block::Block {
        header,
        transactions: vec![],
        mev_ace: Default::default(),
        encrypted: vec![],
        round_timeouts: Vec::new(),
    };
    let rpc = RpcBlock::from_block(&block, 122_776);

    let (leader, _) = ace_runtime::crypto::native_identity::decode_native_address_any(&rpc.leader_idcom).unwrap();
    let mut preimage = b"ACE-BLOCK-V1".to_vec();
    preimage.extend_from_slice(&rpc.slot.to_le_bytes());
    for root in [&rpc.parent_hash, &rpc.state_root, &rpc.tx_merkle_root, &rpc.attest_merkle_root, &rpc.poh_hash] {
        preimage.extend_from_slice(&hex::decode(root).unwrap());
    }
    preimage.extend_from_slice(&leader);
    preimage.extend_from_slice(&rpc.timestamp.to_le_bytes());
    preimage.extend_from_slice(&rpc.tx_count.to_le_bytes());
    preimage.extend_from_slice(&rpc.round.to_le_bytes());
    preimage.extend_from_slice(&hex::decode(&rpc.next_committee_root).unwrap());
    preimage.extend_from_slice(&hex::decode(&rpc.mev_ace_material_hash).unwrap());
    assert_eq!(preimage.len(), 292);
    assert_eq!(hex::encode(sha2::Sha256::digest(&preimage)), rpc.hash);
}

#[test]
fn rpc_finality_status_serialization() {
    let status = RpcFinalityStatus {
        slot: 10,
        state: "soft".to_string(),
    };

    let json = serde_json::to_string(&status).unwrap();
    let decoded: RpcFinalityStatus = serde_json::from_str(&json).unwrap();
    assert_eq!(decoded.slot, 10);
    assert_eq!(decoded.state, "soft");
}
