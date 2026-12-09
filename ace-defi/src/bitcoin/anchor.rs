//! Bitcoin-confirmed ACE state commitments.

use ace_model::state_tree::StateTree;
use bitcoin::hashes::Hash as _;
use bitcoin::script::PushBytesBuf;
use bitcoin::ScriptBuf;
use serde::{Deserialize, Serialize};

use crate::canonical::{domain_slot, get_record, put_record};
use crate::error::BridgeError;

use super::deposit::verify_transaction_inclusion;
use super::BitcoinNetwork;

const LATEST_ANCHOR_DOMAIN: &[u8] = b"btc:anchor:latest:v1";
const ANCHOR_HEIGHT_DOMAIN: &[u8] = b"btc:anchor:height:v1:";
pub const ANCHOR_PROTOCOL_VERSION: u8 = 1;
pub const ANCHOR_PAYLOAD_LEN: usize = 77;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnchorCommitment {
    pub protocol_version: u8,
    pub ace_chain_id: u32,
    pub ace_height: u64,
    pub state_root: [u8; 32],
    pub prev_anchor_txid: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BitcoinAnchorProof {
    pub network: BitcoinNetwork,
    pub block_hash: [u8; 32],
    pub tx_index: u32,
    pub merkle_branch: Vec<[u8; 32]>,
    pub raw_transaction: Vec<u8>,
    pub commitment: AnchorCommitment,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfirmedAnchor {
    pub bitcoin_txid: [u8; 32],
    pub bitcoin_block_hash: [u8; 32],
    pub bitcoin_height: u32,
    pub commitment: AnchorCommitment,
}

pub fn anchor_payload(commitment: &AnchorCommitment) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(ANCHOR_PAYLOAD_LEN);
    bytes.push(commitment.protocol_version);
    bytes.extend_from_slice(&commitment.ace_chain_id.to_le_bytes());
    bytes.extend_from_slice(&commitment.ace_height.to_le_bytes());
    bytes.extend_from_slice(&commitment.state_root);
    bytes.extend_from_slice(&commitment.prev_anchor_txid);
    bytes
}

pub fn latest_anchor(state: &StateTree) -> Result<Option<ConfirmedAnchor>, BridgeError> {
    get_record(state, &domain_slot(LATEST_ANCHOR_DOMAIN, &[]))
}

pub fn anchor_at_height(
    state: &StateTree,
    height: u64,
) -> Result<Option<ConfirmedAnchor>, BridgeError> {
    get_record(
        state,
        &domain_slot(ANCHOR_HEIGHT_DOMAIN, &height.to_le_bytes()),
    )
}

pub fn accept_anchor(
    state: &mut StateTree,
    proof: &BitcoinAnchorProof,
    expected_chain_id: u32,
    expected_state_root: [u8; 32],
) -> Result<ConfirmedAnchor, BridgeError> {
    let commitment = &proof.commitment;
    if commitment.protocol_version != ANCHOR_PROTOCOL_VERSION
        || commitment.ace_chain_id != expected_chain_id
        || commitment.state_root != expected_state_root
    {
        return Err(BridgeError::InvalidDepositProof(
            "anchor domain or ACE state root does not match local finalized history".into(),
        ));
    }
    if anchor_at_height(state, commitment.ace_height)?.is_some() {
        return Err(BridgeError::DepositAlreadyProcessed(format!(
            "anchor height {}",
            commitment.ace_height
        )));
    }
    let anchor_header =
        super::BitcoinLightClient::header(state, &proof.block_hash)?.ok_or_else(|| {
            BridgeError::InvalidDepositProof("anchor Bitcoin header is unknown".into())
        })?;
    let previous = latest_anchor(state)?;
    if previous
        .as_ref()
        .is_some_and(|anchor| commitment.ace_height <= anchor.commitment.ace_height)
    {
        return Err(BridgeError::InvalidDepositProof(
            "anchor heights must increase strictly".into(),
        ));
    }
    if previous
        .as_ref()
        .is_some_and(|anchor| anchor_header.height <= anchor.bitcoin_height)
    {
        return Err(BridgeError::InvalidDepositProof(
            "anchor Bitcoin heights must increase strictly".into(),
        ));
    }
    let expected_prev = previous
        .map(|anchor| anchor.bitcoin_txid)
        .unwrap_or([0; 32]);
    if commitment.prev_anchor_txid != expected_prev {
        return Err(BridgeError::InvalidDepositProof(
            "anchor does not extend the latest confirmed anchor".into(),
        ));
    }
    let tx = verify_transaction_inclusion(
        state,
        proof.network,
        proof.block_hash,
        proof.tx_index,
        &proof.merkle_branch,
        &proof.raw_transaction,
    )?;
    let push = PushBytesBuf::try_from(anchor_payload(commitment))
        .map_err(|e| BridgeError::Serialization(e.to_string()))?;
    let expected_script = ScriptBuf::new_op_return(push);
    if tx
        .output
        .iter()
        .filter(|output| output.script_pubkey == expected_script)
        .count()
        != 1
    {
        return Err(BridgeError::InvalidDepositProof(
            "anchor transaction must contain exactly one matching OP_RETURN".into(),
        ));
    }
    let anchor = ConfirmedAnchor {
        bitcoin_txid: tx.compute_txid().to_byte_array(),
        bitcoin_block_hash: proof.block_hash,
        bitcoin_height: anchor_header.height,
        commitment: commitment.clone(),
    };
    put_record(
        state,
        &domain_slot(ANCHOR_HEIGHT_DOMAIN, &commitment.ace_height.to_le_bytes()),
        &anchor,
    )?;
    put_record(state, &domain_slot(LATEST_ANCHOR_DOMAIN, &[]), &anchor)?;
    Ok(anchor)
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::absolute::LockTime;
    use bitcoin::block::{Header, Version as BlockVersion};
    use bitcoin::consensus::serialize;
    use bitcoin::hash_types::TxMerkleNode;
    use bitcoin::pow::CompactTarget;
    use bitcoin::transaction::Version;
    use bitcoin::{Amount, Transaction, TxOut};

    use crate::bitcoin::{BitcoinLightClient, BitcoinLightClientConfig};

    #[test]
    fn only_confirmed_linked_local_state_root_is_accepted() {
        let mut state = StateTree::new();
        BitcoinLightClient::initialize(
            &mut state,
            BitcoinLightClientConfig {
                network: BitcoinNetwork::Regtest,
                confirmation_depth: 1,
                max_reorg_depth: 5,
                checkpoint: None,
            },
        )
        .unwrap();
        let commitment = AnchorCommitment {
            protocol_version: ANCHOR_PROTOCOL_VERSION,
            ace_chain_id: 7,
            ace_height: 9,
            state_root: [4; 32],
            prev_anchor_txid: [0; 32],
        };
        let tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![],
            output: vec![TxOut {
                value: Amount::ZERO,
                script_pubkey: ScriptBuf::new_op_return(
                    PushBytesBuf::try_from(anchor_payload(&commitment)).unwrap(),
                ),
            }],
        };
        let genesis = bitcoin::constants::genesis_block(bitcoin::Network::Regtest).header;
        let mut header = Header {
            version: BlockVersion::ONE,
            prev_blockhash: genesis.block_hash(),
            merkle_root: TxMerkleNode::from_byte_array(tx.compute_txid().to_byte_array()),
            time: genesis.time + 1,
            bits: CompactTarget::from_consensus(genesis.bits.to_consensus()),
            nonce: 0,
        };
        while header.validate_pow(header.target()).is_err() {
            header.nonce += 1;
        }
        BitcoinLightClient::submit_headers(&mut state, &[serialize(&header)], header.time.into())
            .unwrap();
        let proof = BitcoinAnchorProof {
            network: BitcoinNetwork::Regtest,
            block_hash: header.block_hash().to_byte_array(),
            tx_index: 0,
            merkle_branch: vec![],
            raw_transaction: serialize(&tx),
            commitment,
        };
        assert!(accept_anchor(&mut state.clone(), &proof, 7, [3; 32]).is_err());
        let accepted = accept_anchor(&mut state, &proof, 7, [4; 32]).unwrap();
        assert_eq!(latest_anchor(&state).unwrap(), Some(accepted));
        assert!(accept_anchor(&mut state, &proof, 7, [4; 32]).is_err());
    }
}
