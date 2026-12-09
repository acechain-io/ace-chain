//! Apply / serve helpers for P2P state-sync snapshots.
//!
//! Two ways to trust a snapshot:
//! - **Tip-anchored**: the snapshot matches a block this node already verified.
//! - **Far-behind**: the response carries the block and a commit certificate
//!   with a quorum under this node's current validator set (weak
//!   subjectivity: the set changed by less than 1/3 meanwhile). The state
//!   must rebuild the block's `state_root`. Governance is not committed in
//!   the state root, so its hash must be attested by validators holding more
//!   than 1/3 of stake (at least one honest one) before the snapshot applies.

use std::collections::BTreeMap;
use std::sync::Arc;

use ace_consensus::validator_set::ValidatorSet;
use ace_model::account::AccountId;
use ace_model::block_store::BlockStore;
use ace_model::sharded_state::ShardedState;
use ace_p2p::messages::{
    precommit_sign_message, state_sync_attestation_message, CommitCertificate,
    StateSyncAttestation, StateSyncRequest, StateSyncResponse,
};
#[cfg(test)]
use ace_p2p::StateSyncWireV1;
use ace_p2p::{StateSyncWireV2, STATE_SYNC_MAX_BYTES};
use ace_runtime::crypto::sig_algo::{self, LocalSigningKey};
use ace_runtime::types::block::Block;
use sha2::{Digest, Sha256};

/// Proof material a serving node attaches to its tip snapshot.
#[derive(Default)]
pub struct SnapshotProof {
    pub commit_certificate: Option<CommitCertificate>,
    pub governance_checkpoint: Vec<u8>,
    /// Validator id and consensus key used to attest the snapshot.
    pub signer: Option<([u8; 32], Arc<LocalSigningKey>)>,
    pub chain_id: u32,
}

pub fn governance_hash(checkpoint: &[u8]) -> [u8; 32] {
    Sha256::digest(checkpoint).into()
}

fn attest(
    signer: &Option<([u8; 32], Arc<LocalSigningKey>)>,
    chain_id: u32,
    height: u64,
    block_hash: &[u8; 32],
    state_root: &[u8; 32],
    governance_hash: &[u8; 32],
) -> Option<StateSyncAttestation> {
    let (validator, key) = signer.as_ref()?;
    let message =
        state_sync_attestation_message(chain_id, height, block_hash, state_root, governance_hash);
    Some(StateSyncAttestation {
        validator: *validator,
        signature: key.sign(&message),
    })
}

/// Build a state-sync response from the local tip, if available.
pub fn build_state_sync_response<B: BlockStore>(
    block_store: &B,
    state: &ShardedState,
    request: &StateSyncRequest,
) -> Option<StateSyncResponse> {
    let tip_slot = block_store.latest_slot();
    let tip_block = block_store.get_block_by_slot(tip_slot);
    build_state_sync_response_for_tip(
        tip_slot,
        tip_block.as_ref(),
        state,
        request,
        SnapshotProof::default(),
    )
}

/// Like [`build_state_sync_response`] with the tip already read, so callers
/// can release the block-store lock before the expensive encode.
pub fn build_state_sync_response_for_tip(
    tip_slot: u64,
    tip_block: Option<&Block>,
    state: &ShardedState,
    request: &StateSyncRequest,
    proof: SnapshotProof,
) -> Option<StateSyncResponse> {
    if tip_slot == 0 || request.attest_only {
        return None;
    }
    let height = if request.target_height == 0 {
        tip_slot
    } else {
        request.target_height.min(tip_slot)
    };
    let block = tip_block.filter(|block| block.header.slot == height)?;
    let block_hash = block.hash();
    // Only the live state (the tip) can be served as a full snapshot.
    if height != tip_slot {
        tracing::debug!(
            requested = height,
            tip = tip_slot,
            "state sync only serves tip snapshots; ignoring historical request"
        );
        return None;
    }
    let state_root = state.compute_root();
    let estimate = StateSyncWireV2::encoded_len_estimate(state);
    if estimate > STATE_SYNC_MAX_BYTES {
        tracing::warn!(
            estimate,
            accounts = state.total_account_count(),
            stubs = state.stub_count(),
            "refusing to build oversized state sync snapshot (estimate)"
        );
        return None;
    }
    let wire = StateSyncWireV2::from_state(state);
    let state_data = match wire.encode_capped(STATE_SYNC_MAX_BYTES) {
        Ok(bytes) => bytes,
        Err(e) => {
            tracing::warn!(error = %e, "refusing to serve oversized or failed state sync snapshot");
            return None;
        }
    };
    let governance_hash = governance_hash(&proof.governance_checkpoint);
    let attestation = attest(
        &proof.signer,
        proof.chain_id,
        height,
        &block_hash,
        &state_root,
        &governance_hash,
    );
    Some(StateSyncResponse {
        height,
        block_hash,
        state_root,
        state_data,
        block: Some(block.clone()),
        commit_certificate: proof
            .commit_certificate
            .filter(|cert| cert.height == height && cert.block_hash == block_hash),
        governance_checkpoint: proof.governance_checkpoint,
        governance_hash,
        attestation,
        attest_only: false,
        requester_peer_id: request.requester_peer_id.clone(),
    })
}

/// Sign an attestation for a block this node has, without state data.
pub fn build_attestation_response(
    request: &StateSyncRequest,
    block: &Block,
    governance_checkpoint: &[u8],
    signer: &Option<([u8; 32], Arc<LocalSigningKey>)>,
    chain_id: u32,
) -> Option<StateSyncResponse> {
    if !request.attest_only || block.header.slot != request.target_height {
        return None;
    }
    let height = block.header.slot;
    let block_hash = block.hash();
    let state_root = block.header.state_root;
    let governance_hash = governance_hash(governance_checkpoint);
    let attestation = attest(
        signer,
        chain_id,
        height,
        &block_hash,
        &state_root,
        &governance_hash,
    )?;
    Some(StateSyncResponse {
        height,
        block_hash,
        state_root,
        state_data: Vec::new(),
        block: None,
        commit_certificate: None,
        governance_checkpoint: Vec::new(),
        governance_hash,
        attestation: Some(attestation),
        attest_only: true,
        requester_peer_id: request.requester_peer_id.clone(),
    })
}

/// A far-behind snapshot whose block, commit quorum and state root verified,
/// still waiting for enough governance attestations.
pub struct VerifiedSnapshot {
    pub height: u64,
    pub block: Block,
    /// The commit certificate verified for `block`, stored with it on apply.
    pub commit_certificate: CommitCertificate,
    pub state: ShardedState,
    pub governance_checkpoint: Vec<u8>,
    pub governance_hash: [u8; 32],
    pub state_root: [u8; 32],
    attesters: BTreeMap<[u8; 32], u64>,
}

impl VerifiedSnapshot {
    /// Count a matching attestation; returns whether it was new and valid.
    pub fn add_attestation(
        &mut self,
        response: &StateSyncResponse,
        validator_set: &ValidatorSet,
        chain_id: u32,
    ) -> bool {
        if response.height != self.height
            || response.block_hash != self.block.hash()
            || response.state_root != self.state_root
            || response.governance_hash != self.governance_hash
        {
            return false;
        }
        let Some(attestation) = &response.attestation else {
            return false;
        };
        if self.attesters.contains_key(&attestation.validator) {
            return false;
        }
        let Some(validator) = validator_set.get_by_id(&AccountId(attestation.validator)) else {
            return false;
        };
        let message = state_sync_attestation_message(
            chain_id,
            self.height,
            &response.block_hash,
            &self.state_root,
            &self.governance_hash,
        );
        if !sig_algo::verify_signature(&validator.signing_pubkey, &message, &attestation.signature)
        {
            return false;
        }
        self.attesters
            .insert(attestation.validator, validator.stake);
        true
    }

    /// Attested by validators holding strictly more than 1/3 of stake.
    pub fn has_attestation_quorum(&self, validator_set: &ValidatorSet) -> bool {
        let attested: u64 = self.attesters.values().sum();
        u128::from(attested) * 3 > u128::from(validator_set.total_stake())
    }
}

/// Whether `cert` carries correctly signed precommits for its own height,
/// round and block hash from validators holding a quorum of `validator_set`.
/// Callers check that the certificate names the block they hold.
pub fn commit_certificate_has_quorum(
    cert: &CommitCertificate,
    validator_set: &ValidatorSet,
    chain_id: u32,
) -> bool {
    let mut seen = std::collections::HashSet::new();
    let mut stake = 0u64;
    for precommit in &cert.precommits {
        if precommit.height != cert.height
            || precommit.round != cert.round
            || precommit.block_hash != cert.block_hash
            || precommit.chain_id != chain_id
            || !seen.insert(precommit.voter)
        {
            continue;
        }
        let Some(validator) = validator_set.get_by_id(&AccountId(precommit.voter)) else {
            continue;
        };
        let message = precommit_sign_message(
            precommit.height,
            precommit.round,
            &cert.block_hash,
            &precommit.voter,
            chain_id,
        );
        if sig_algo::verify_signature(&validator.signing_pubkey, &message, &precommit.signature) {
            stake = stake.saturating_add(validator.stake);
        }
    }
    cert.chain_id == chain_id && ace_runtime::config::has_quorum(stake, validator_set.total_stake())
}

/// Verify a snapshot for a height this node has not reached (see module docs).
///
/// Decoding is the expensive part; call it off the event loop.
pub fn verify_far_snapshot(
    response: &StateSyncResponse,
    validator_set: &ValidatorSet,
    chain_id: u32,
) -> Result<VerifiedSnapshot, String> {
    let block = response.block.as_ref().ok_or("snapshot carries no block")?;
    let block_hash = block.hash();
    if response.height == 0
        || block.header.slot != response.height
        || block_hash != response.block_hash
        || block.header.state_root != response.state_root
    {
        return Err("snapshot block does not match advertised height/hash/root".into());
    }
    // The certificate signs the header only; bind the body to it, the
    // encrypted-lane material (`Block.mev_ace`, `Block.encrypted`) included:
    // the encrypted lane answers for the stored block's envelopes.
    if block.header.tx_count != block.transactions.len() as u32
        || block.header.tx_merkle_root
            != ace_runtime::types::block::compute_tx_merkle_root(&block.transactions)
        || block.header.attest_merkle_root
            != ace_runtime::types::block::compute_attest_merkle_root(&block.transactions)
        || block.header.mev_ace_material_hash != block.material_hash()
    {
        return Err("snapshot block body does not match its header".into());
    }
    let cert = response
        .commit_certificate
        .as_ref()
        .ok_or("snapshot carries no commit certificate")?;
    if cert.height != response.height || cert.block_hash != block_hash || cert.chain_id != chain_id
    {
        return Err("commit certificate does not match the snapshot block".into());
    }
    if !commit_certificate_has_quorum(cert, validator_set, chain_id) {
        return Err("commit certificate lacks a quorum under the local validator set".into());
    }
    if response.governance_checkpoint.is_empty()
        || governance_hash(&response.governance_checkpoint) != response.governance_hash
    {
        return Err("snapshot governance checkpoint does not match its hash".into());
    }
    let state = decode_state_sync_response(response)?;
    let mut verified = VerifiedSnapshot {
        height: response.height,
        block: block.clone(),
        commit_certificate: cert.clone(),
        state,
        governance_checkpoint: response.governance_checkpoint.clone(),
        governance_hash: response.governance_hash,
        state_root: response.state_root,
        attesters: BTreeMap::new(),
    };
    verified.add_attestation(response, validator_set, chain_id);
    Ok(verified)
}

/// Decode and apply a state-sync response into a new [`ShardedState`].
///
/// Returns `Ok(state)` only when the rebuilt root matches the advertised
/// `state_root`. Callers must still reconcile block-store tip / engine height.
pub fn apply_state_sync_response<B: BlockStore>(
    block_store: &B,
    response: &StateSyncResponse,
) -> Result<ShardedState, String> {
    if response.height == 0 || response.height != block_store.latest_slot() {
        return Err("state sync snapshot must match the locally verified tip".into());
    }
    let block = block_store
        .get_block_by_slot(response.height)
        .ok_or("state sync snapshot has no locally verified block")?;
    if block.hash() != response.block_hash || block.header.state_root != response.state_root {
        return Err("state sync snapshot does not match the locally verified block".into());
    }
    decode_state_sync_response(response)
}

fn decode_state_sync_response(response: &StateSyncResponse) -> Result<ShardedState, String> {
    if response.state_data.len() > STATE_SYNC_MAX_BYTES {
        return Err(format!(
            "state sync payload too large: {} > {}",
            response.state_data.len(),
            STATE_SYNC_MAX_BYTES
        ));
    }
    let state = StateSyncWireV2::decode_state(&response.state_data)?;
    let root = state.compute_root();
    if root != response.state_root {
        return Err(format!(
            "state sync root mismatch: advertised {}, rebuilt {}",
            hex::encode(response.state_root),
            hex::encode(root)
        ));
    }
    Ok(state)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ace_model::account::{Account, AccountId};
    use ace_model::block_store::InMemoryBlockStore;
    use ace_runtime::types::block::BlockHeader;

    fn request(target_height: u64) -> StateSyncRequest {
        StateSyncRequest {
            target_height,
            attest_only: false,
            requester_peer_id: None,
        }
    }

    fn empty_response() -> StateSyncResponse {
        StateSyncResponse {
            height: 0,
            block_hash: [0u8; 32],
            state_root: [0u8; 32],
            state_data: Vec::new(),
            block: None,
            commit_certificate: None,
            governance_checkpoint: Vec::new(),
            governance_hash: [0u8; 32],
            attestation: None,
            attest_only: false,
            requester_peer_id: None,
        }
    }

    fn dummy_block(slot: u64) -> Block {
        let mut block = Block {
            header: BlockHeader {
                slot,
                parent_hash: [0u8; 32],
                state_root: [0u8; 32],
                tx_merkle_root: [0u8; 32],
                attest_merkle_root: [0u8; 32],
                poh_hash: [0u8; 32],
                leader_idcom: [0u8; 32],
                timestamp: 1,
                tx_count: 0,
                round: 0,
                next_committee_root: [0u8; 32],
                mev_ace_material_hash: [0u8; 32],
            },
            transactions: vec![],
            mev_ace: Default::default(),
            encrypted: vec![],
            round_timeouts: Vec::new(),
        };
        block.header.mev_ace_material_hash = block.material_hash();
        block
    }

    #[test]
    fn serve_and_apply_roundtrip() {
        let mut store = InMemoryBlockStore::new();
        let block = dummy_block(5);
        let hash = block.hash();
        store.put_block(block).unwrap();

        let mut state = ShardedState::new();
        state.insert(Account::new(AccountId([0xAB; 32])));
        let root = state.compute_root();

        let response = build_state_sync_response(&store, &state, &request(0)).expect("serve tip");
        assert_eq!(response.height, 5);
        assert_eq!(response.block_hash, hash);
        assert_eq!(response.state_root, root);

        let applied = decode_state_sync_response(&response).expect("apply");
        assert_eq!(applied.compute_root(), root);
        assert_eq!(applied.total_account_count(), 1);
    }

    #[test]
    fn apply_rejects_tampered_root() {
        let mut state = ShardedState::new();
        state.insert(Account::new(AccountId([0x01; 32])));
        let wire = StateSyncWireV1::from_state(&state);
        let response = StateSyncResponse {
            height: 1,
            block_hash: [0u8; 32],
            state_root: [0xFF; 32],
            state_data: wire.encode().unwrap(),
            ..empty_response()
        };
        assert!(decode_state_sync_response(&response).is_err());
    }

    #[test]
    fn serve_ignores_historical_height_and_empty_tip() {
        let mut store = InMemoryBlockStore::new();
        // Empty tip: nothing to serve.
        assert!(build_state_sync_response(&store, &ShardedState::new(), &request(0),).is_none());

        store.put_block(dummy_block(3)).unwrap();
        store.put_block(dummy_block(4)).unwrap();
        store.put_block(dummy_block(5)).unwrap();
        let state = ShardedState::new();
        // Historical request must not return a stale snapshot in v1.
        assert!(build_state_sync_response(&store, &state, &request(3),).is_none());
        // Tip request still works.
        let tip = build_state_sync_response(&store, &state, &request(0)).expect("tip");
        assert_eq!(tip.height, 5);
    }

    #[test]
    fn apply_rejects_truncated_and_garbage_payload() {
        let mut state = ShardedState::new();
        state.insert(Account::new(AccountId([0x02; 32])));
        let full = StateSyncWireV1::from_state(&state).encode().unwrap();
        let truncated = &full[..full.len().saturating_sub(8).max(1)];
        let bad = StateSyncResponse {
            height: 1,
            block_hash: [0u8; 32],
            state_root: state.compute_root(),
            state_data: truncated.to_vec(),
            ..empty_response()
        };
        assert!(decode_state_sync_response(&bad).is_err());

        let garbage = StateSyncResponse {
            height: 1,
            block_hash: [0u8; 32],
            state_root: [0u8; 32],
            state_data: vec![0xDE, 0xAD, 0xBE, 0xEF],
            ..empty_response()
        };
        assert!(decode_state_sync_response(&garbage).is_err());
    }

    #[test]
    fn apply_rejects_wrong_wire_version_and_partial_reorg_shape() {
        let mut state = ShardedState::new();
        state.insert(Account::new(AccountId([0x03; 32])));
        let mut wire = StateSyncWireV1::from_state(&state);
        wire.version = 99;
        let response = StateSyncResponse {
            height: 7,
            block_hash: [0x11; 32],
            state_root: state.compute_root(),
            state_data: wire.encode().unwrap(),
            ..empty_response()
        };
        let err = decode_state_sync_response(&response).unwrap_err();
        assert!(err.contains("unsupported state sync wire version"), "{err}");

        // Partial reorg fixture: advertised root matches a different account
        // set than the payload (same as tampered root, but with a realistic
        // alternate tip root).
        let mut other = ShardedState::new();
        other.insert(Account::new(AccountId([0x04; 32])));
        let reorg = StateSyncResponse {
            height: 8,
            block_hash: [0x22; 32],
            state_root: other.compute_root(),
            state_data: StateSyncWireV1::from_state(&state).encode().unwrap(),
            ..empty_response()
        };
        assert!(decode_state_sync_response(&reorg).is_err());
    }

    #[test]
    fn apply_rejects_oversized_payload_before_decode() {
        let response = StateSyncResponse {
            height: 1,
            block_hash: [0u8; 32],
            state_root: [0u8; 32],
            state_data: vec![0u8; STATE_SYNC_MAX_BYTES + 1],
            ..empty_response()
        };
        let err = decode_state_sync_response(&response).unwrap_err();
        assert!(err.contains("too large"), "{err}");
    }

    #[test]
    fn security_snapshot_requires_local_tip_anchor() {
        let mut store = InMemoryBlockStore::new();
        let mut state = ShardedState::new();
        state.insert(Account::new(AccountId([7; 32])));
        let mut block = dummy_block(5);
        block.header.state_root = state.compute_root();
        store.put_block(block).unwrap();
        let response = build_state_sync_response(&store, &state, &request(0)).unwrap();
        assert!(apply_state_sync_response(&store, &response).is_ok());
        let mut forged = response.clone();
        forged.height += 1;
        assert!(apply_state_sync_response(&store, &forged).is_err());
        forged = response.clone();
        forged.block_hash = [9; 32];
        assert!(apply_state_sync_response(&store, &forged).is_err());
        forged = response.clone();
        let other = ShardedState::new();
        forged.state_root = other.compute_root();
        forged.state_data = StateSyncWireV1::from_state(&other).encode().unwrap();
        assert!(decode_state_sync_response(&forged).is_ok());
        assert!(apply_state_sync_response(&store, &forged).is_err());
        assert!(apply_state_sync_response(&InMemoryBlockStore::new(), &response).is_err());
    }

    fn signing_validators(n: u8) -> (ValidatorSet, Vec<([u8; 32], Arc<LocalSigningKey>)>) {
        use ace_consensus::validator_set::Validator;
        let mut validators = Vec::new();
        let mut keys = Vec::new();
        for i in 0..n {
            let id = [i + 1; 32];
            let key = Arc::new(
                LocalSigningKey::from_seed(
                    &[i + 100; 32],
                    ace_runtime::crypto::SignatureAlgorithm::Ed25519,
                )
                .unwrap(),
            );
            validators.push(Validator {
                id_com: AccountId(id),
                stake: 100,
                index: u32::from(i),
                signing_pubkey: key.public_key(),
                capabilities: ace_runtime::types::capability::ValidatorCapabilities::default(),
            });
            keys.push((id, key));
        }
        (ValidatorSet::new(validators), keys)
    }

    fn commit_certificate(
        block: &Block,
        keys: &[([u8; 32], Arc<LocalSigningKey>)],
        chain_id: u32,
    ) -> CommitCertificate {
        let hash = block.hash();
        CommitCertificate {
            height: block.header.slot,
            round: 0,
            block_hash: hash,
            chain_id,
            precommits: keys
                .iter()
                .map(|(id, key)| ace_p2p::messages::NetworkPrecommit {
                    height: block.header.slot,
                    round: 0,
                    block_hash: hash,
                    voter: *id,
                    voter_stake: 100,
                    signature: key.sign(&precommit_sign_message(
                        block.header.slot,
                        0,
                        &hash,
                        id,
                        chain_id,
                    )),
                    chain_id,
                })
                .collect(),
        }
    }

    #[test]
    fn far_snapshot_needs_commit_quorum_and_governance_attestations() {
        const CHAIN: u32 = 7;
        let (set, keys) = signing_validators(4);
        let mut state = ShardedState::new();
        state.insert(Account::new(AccountId([0xAB; 32])));
        let mut block = dummy_block(40);
        block.header.state_root = state.compute_root();
        let governance = b"{\"epoch\":1}".to_vec();

        let serve = |cert_keys: &[([u8; 32], Arc<LocalSigningKey>)]| {
            build_state_sync_response_for_tip(
                40,
                Some(&block),
                &state,
                &request(0),
                SnapshotProof {
                    commit_certificate: Some(commit_certificate(&block, cert_keys, CHAIN)),
                    governance_checkpoint: governance.clone(),
                    signer: Some(keys[0].clone()),
                    chain_id: CHAIN,
                },
            )
            .unwrap()
        };

        // Two of four signatures is not a commit quorum.
        assert!(verify_far_snapshot(&serve(&keys[..2]), &set, CHAIN).is_err());

        let response = serve(&keys[..3]);
        let mut verified = verify_far_snapshot(&response, &set, CHAIN).expect("verified");
        assert_eq!(verified.state.compute_root(), block.header.state_root);
        // The server alone (1/4 of stake) cannot vouch for governance.
        assert!(!verified.has_attestation_quorum(&set));

        let attest_request = StateSyncRequest {
            target_height: 40,
            attest_only: true,
            requester_peer_id: None,
        };
        let from = |signer: usize, checkpoint: &[u8]| {
            build_attestation_response(
                &attest_request,
                &block,
                checkpoint,
                &Some(keys[signer].clone()),
                CHAIN,
            )
            .unwrap()
        };
        // A different governance view does not count; repeats do not count twice.
        assert!(!verified.add_attestation(&from(1, b"{}"), &set, CHAIN));
        assert!(!verified.add_attestation(&from(0, &governance), &set, CHAIN));
        assert!(verified.add_attestation(&from(1, &governance), &set, CHAIN));
        assert!(verified.has_attestation_quorum(&set));

        // Tampered governance bytes fail before decoding.
        let mut tampered = response.clone();
        tampered.governance_checkpoint = b"{}".to_vec();
        assert!(verify_far_snapshot(&tampered, &set, CHAIN).is_err());
        // Wrong chain id on the certificate.
        assert!(verify_far_snapshot(&response, &set, CHAIN + 1).is_err());
        // Encrypted-lane material the header does not commit to.
        let mut tampered = response.clone();
        tampered.block.as_mut().unwrap().mev_ace.verdicts =
            vec![ace_runtime::types::block::EnvelopeVerdict::Undecryptable];
        let error = verify_far_snapshot(&tampered, &set, CHAIN).err().expect("rejected");
        assert!(error.contains("body does not match its header"), "{error}");
    }
}
