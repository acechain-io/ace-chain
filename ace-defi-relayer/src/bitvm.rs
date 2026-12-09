//! ACE-to-BitVM2 proof-input adapter.
//!
//! This code builds a deterministic statement; it does not decide finality.
//! The operator must obtain the headers from an independently verified hard-
//! finalized ACE block before passing the resulting inputs to the prover.

use ace_bitvm_exit::{BitcoinDepthEvidence, PegOutPublicInputs, PROTOCOL_VERSION};
use ace_defi::bitcoin::{bitcoin_withdrawal_commitment, BitcoinWithdrawal};
use ace_runtime::types::block::BlockHeader;
use ace_runtime::types::finality::{
    btc_bitvm_validator_set_commitment, BtcHardFinalityCertificate, BtcPayoutFinalityCertificate,
};
use bitcoin::block::Block;
use bitcoin::consensus::deserialize;
use bitcoin::hashes::{sha256, Hash as _};
use bitcoin::Transaction;

use crate::error::{RelayerError, Result};

/// Convert the host/Bitcoin protocol statement into the zkVM-safe statement.
/// The two encodings are intentionally tested for commitment equality.
pub fn proof_public_inputs(inputs: &PegOutPublicInputs) -> ace_bitvm_proof::PegOutPublicInputs {
    ace_bitvm_proof::PegOutPublicInputs {
        protocol_version: inputs.protocol_version,
        ace_chain_id: inputs.ace_chain_id,
        bitcoin_network: inputs.bitcoin_network,
        ace_height: inputs.ace_height,
        ace_block_hash: inputs.ace_block_hash,
        ace_finality_certificate_hash: inputs.ace_finality_certificate_hash,
        ace_validator_set_commitment: inputs.ace_validator_set_commitment,
        bridge_account_id: inputs.bridge_account_id,
        pre_state_root: inputs.pre_state_root,
        post_state_root: inputs.post_state_root,
        withdrawal_id: inputs.withdrawal_id,
        withdrawal_record_hash: inputs.withdrawal_record_hash,
        recipient_script_hash: inputs.recipient_script_hash,
        gross_amount_sats: inputs.gross_amount_sats,
        operator_payout_txid: inputs.operator_payout_txid,
        operator_payout_vout: inputs.operator_payout_vout,
        operator_payout_sats: inputs.operator_payout_sats,
        operator_payout_block_hash: inputs.operator_payout_block_hash,
        operator_payout_block_height: inputs.operator_payout_block_height,
        operator_payout_tx_index: inputs.operator_payout_tx_index,
        data_availability_commitment: inputs.data_availability_commitment,
        ace_tx_count: inputs.ace_tx_count,
    }
}

pub fn proof_withdrawal(withdrawal: &BitcoinWithdrawal) -> ace_bitvm_proof::WithdrawalRecord {
    ace_bitvm_proof::WithdrawalRecord {
        withdrawal_id: withdrawal.withdrawal_id,
        sender: *withdrawal.sender.as_bytes(),
        destination_script: withdrawal.destination_script.clone(),
        amount_sats: withdrawal.amount_sats,
        fee_budget_sats: withdrawal.fee_budget_sats,
        vault_version: withdrawal.vault_version,
        requested_at: withdrawal.requested_at,
    }
}

pub fn proof_finality_witness(
    certificate: &BtcHardFinalityCertificate,
) -> ace_bitvm_proof::FinalityWitness {
    ace_bitvm_proof::FinalityWitness {
        runtime_finality_certificate_hash: certificate.runtime_finality_certificate_hash,
        validators: certificate
            .validators
            .iter()
            .map(|validator| ace_bitvm_proof::FinalityValidator {
                id: validator.id,
                stake: validator.stake,
                signing_pubkey: validator.signing_pubkey.clone(),
            })
            .collect(),
        precommits: certificate
            .attestations
            .iter()
            .map(|attestation| ace_bitvm_proof::FinalityPrecommit {
                voter: attestation.voter,
                signature: attestation.signature.clone(),
            })
            .collect(),
    }
}

pub fn proof_payout_finality_witness(
    certificate: &BtcPayoutFinalityCertificate,
) -> ace_bitvm_proof::BitcoinPayoutFinalityWitness {
    ace_bitvm_proof::BitcoinPayoutFinalityWitness {
        observed_tip_hash: certificate.observed_tip_hash,
        observed_tip_height: certificate.observed_tip_height,
        validators: certificate
            .validators
            .iter()
            .map(|validator| ace_bitvm_proof::FinalityValidator {
                id: validator.id,
                stake: validator.stake,
                signing_pubkey: validator.signing_pubkey.clone(),
            })
            .collect(),
        attestations: certificate
            .attestations
            .iter()
            .map(|attestation| ace_bitvm_proof::FinalityPrecommit {
                voter: attestation.voter,
                signature: attestation.signature.clone(),
            })
            .collect(),
    }
}

/// Assemble the in-circuit header span: the payout block header followed by
/// the confirmations built on top of it.
pub fn proof_header_chain_witness(
    payout_block: &Block,
    confirmation_headers: &[Vec<u8>],
) -> ace_bitvm_proof::BitcoinHeaderChainWitness {
    let mut headers = vec![bitcoin::consensus::serialize(&payout_block.header)];
    headers.extend(confirmation_headers.iter().cloned());
    ace_bitvm_proof::BitcoinHeaderChainWitness { headers }
}

/// The same span in the host encoding `ace-bitvm-exit` verifies with the
/// Bitcoin library, including difficulty rules for the claimed network.
pub fn depth_evidence(
    bitcoin_network: u8,
    payout_block: &Block,
    confirmation_headers: &[Vec<u8>],
) -> BitcoinDepthEvidence {
    BitcoinDepthEvidence {
        bitcoin_network,
        payout_header: bitcoin::consensus::serialize(&payout_block.header),
        descendant_headers: confirmation_headers.to_vec(),
    }
}

fn payout_witness(block: &Block, tx_index: usize) -> Result<ace_bitvm_proof::BitcoinPayoutWitness> {
    if tx_index >= block.txdata.len() {
        return Err(RelayerError::ValidationError(
            "operator payout transaction index is out of range".into(),
        ));
    }
    let mut index = tx_index;
    let mut level: Vec<[u8; 32]> = block
        .txdata
        .iter()
        .map(|tx| tx.compute_txid().to_byte_array())
        .collect();
    let mut branch = Vec::new();
    while level.len() > 1 {
        let sibling = if index & 1 == 0 {
            *level.get(index + 1).unwrap_or(&level[index])
        } else {
            level[index - 1]
        };
        branch.push(sibling);
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        for pair in level.chunks(2) {
            let right = pair.get(1).unwrap_or(&pair[0]);
            let bytes = [pair[0].as_slice(), right.as_slice()].concat();
            next.push(bitcoin::hashes::sha256d::Hash::hash(&bytes).to_byte_array());
        }
        index /= 2;
        level = next;
    }
    Ok(ace_bitvm_proof::BitcoinPayoutWitness {
        raw_transaction: bitcoin::consensus::serialize(&block.txdata[tx_index]),
        block_header: bitcoin::consensus::serialize(&block.header),
        merkle_branch: branch,
    })
}

pub fn build_pegout_public_inputs(
    ace_chain_id: u32,
    parent: &BlockHeader,
    finalized: &BlockHeader,
    finality_certificate: &BtcHardFinalityCertificate,
    payout_finality_certificate: &BtcPayoutFinalityCertificate,
    withdrawal: &BitcoinWithdrawal,
    raw_operator_payout_block: &[u8],
    payout_block_height: u32,
    payout_txid: bitcoin::Txid,
    payout_vout: u32,
    confirmation_headers: &[Vec<u8>],
) -> Result<PegOutPublicInputs> {
    if finality_certificate.chain_id != ace_chain_id
        || finality_certificate.height != finalized.slot
        || finality_certificate.block_hash != finalized.hash()
    {
        return Err(RelayerError::ValidationError(
            "BTC hard-finality certificate does not match the requested ACE block".into(),
        ));
    }
    // Both certificates are aggregated against a node's *live* validator set,
    // while the statement is verified against the graph-pinned set. If the two
    // certificates were produced under different snapshots, the claim can
    // never prove, so it is refused here with the actual reason rather than as
    // an opaque quorum failure later.
    if btc_bitvm_validator_set_commitment(&finality_certificate.validators)
        != btc_bitvm_validator_set_commitment(&payout_finality_certificate.validators)
    {
        return Err(RelayerError::ValidationError(
            "hard-finality and payout-finality certificates were produced by different \
             validator sets; a set change requires a new graph and vault version"
                .into(),
        ));
    }
    let finality_witness = proof_finality_witness(finality_certificate);
    let validator_set_commitment = finality_witness
        .validator_set_commitment()
        .map_err(|e| RelayerError::ValidationError(e.to_string()))?;
    let payout_block: Block = deserialize(raw_operator_payout_block).map_err(|e| {
        RelayerError::ValidationError(format!("invalid operator payout block: {e}"))
    })?;
    if !payout_block.check_merkle_root() {
        return Err(RelayerError::ValidationError(
            "operator payout block has an invalid transaction Merkle root".into(),
        ));
    }
    let payout_tx_index = payout_block
        .txdata
        .iter()
        .position(|tx| tx.compute_txid() == payout_txid)
        .ok_or_else(|| {
            RelayerError::ValidationError("operator payout is not included in the block".into())
        })?;
    let payout: &Transaction = &payout_block.txdata[payout_tx_index];
    if payout_finality_certificate.ace_chain_id != ace_chain_id
        || payout_finality_certificate.payout_block_hash
            != payout_block.block_hash().to_byte_array()
        || payout_finality_certificate.payout_block_height != payout_block_height
    {
        return Err(RelayerError::ValidationError(
            "Bitcoin payout-finality certificate does not match the payout block".into(),
        ));
    }
    let output = payout.output.get(payout_vout as usize).ok_or_else(|| {
        RelayerError::ValidationError("operator payout vout does not exist".into())
    })?;
    let minimum_payout = withdrawal
        .amount_sats
        .checked_sub(withdrawal.fee_budget_sats)
        .ok_or_else(|| RelayerError::ValidationError("invalid withdrawal fee budget".into()))?;
    if output.script_pubkey.as_bytes() != withdrawal.destination_script
        || output.value.to_sat() < minimum_payout
        || output.value.to_sat() > withdrawal.amount_sats
    {
        return Err(RelayerError::ValidationError(
            "operator payout does not satisfy the user-authorized destination and fee range".into(),
        ));
    }
    let inputs = PegOutPublicInputs {
        protocol_version: PROTOCOL_VERSION,
        ace_chain_id,
        bitcoin_network: payout_finality_certificate.bitcoin_network,
        ace_height: finalized.slot,
        ace_block_hash: finalized.hash(),
        ace_finality_certificate_hash: finality_certificate.runtime_finality_certificate_hash,
        ace_validator_set_commitment: validator_set_commitment,
        bridge_account_id: *ace_defi::bridge_authority_id().as_bytes(),
        pre_state_root: parent.state_root,
        post_state_root: finalized.state_root,
        withdrawal_id: withdrawal.withdrawal_id,
        withdrawal_record_hash: bitcoin_withdrawal_commitment(withdrawal),
        recipient_script_hash: sha256::Hash::hash(&withdrawal.destination_script).to_byte_array(),
        gross_amount_sats: withdrawal.amount_sats,
        operator_payout_txid: payout.compute_txid().to_byte_array(),
        operator_payout_vout: payout_vout,
        operator_payout_sats: output.value.to_sat(),
        operator_payout_block_hash: payout_block.block_hash().to_byte_array(),
        operator_payout_block_height: payout_block_height,
        operator_payout_tx_index: payout_tx_index as u32,
        // The block transaction Merkle root is the canonical data-availability
        // commitment needed to reproduce this exact transition.
        data_availability_commitment: finalized.tx_merkle_root,
        ace_tx_count: finalized.tx_count,
    };
    inputs
        .validate()
        .map_err(|e| RelayerError::ValidationError(e.to_string()))?;
    let host_commitment = inputs
        .commitment()
        .map_err(|e| RelayerError::ValidationError(e.to_string()))?;
    let proof_inputs = proof_public_inputs(&inputs);
    proof_inputs
        .verify_ace_headers(parent, finalized)
        .map_err(|e| RelayerError::ValidationError(e.to_string()))?;
    let proof_commitment = proof_inputs
        .commitment()
        .map_err(|e| RelayerError::ValidationError(e.to_string()))?;
    if host_commitment != proof_commitment {
        return Err(RelayerError::ValidationError(
            "host and zkVM public-input encodings diverged".into(),
        ));
    }
    payout_witness(&payout_block, payout_tx_index)?
        .verify(&proof_public_inputs(&inputs))
        .map_err(|e| RelayerError::ValidationError(e.to_string()))?;
    finality_witness
        .verify(&proof_public_inputs(&inputs))
        .map_err(|e| RelayerError::ValidationError(e.to_string()))?;
    proof_payout_finality_witness(payout_finality_certificate)
        .verify(&proof_public_inputs(&inputs))
        .map_err(|e| RelayerError::ValidationError(e.to_string()))?;
    // The guest requires proof-of-work backing for the attested depth, so a
    // claim is only worth building when the operator can supply the span. Both
    // encodings are checked: the host one knows the network's difficulty
    // rules, the guest one is what the proof will actually evaluate.
    depth_evidence(inputs.bitcoin_network, &payout_block, confirmation_headers)
        .verify_anchored(
            &inputs,
            ace_bitvm_proof::MIN_PAYOUT_CONFIRMATIONS,
            payout_finality_certificate.observed_tip_hash,
            payout_finality_certificate.observed_tip_height,
        )
        .map_err(|e| {
            RelayerError::ValidationError(format!("Bitcoin payout depth evidence: {e}"))
        })?;
    proof_header_chain_witness(&payout_block, confirmation_headers)
        .verify(
            &proof_public_inputs(&inputs),
            payout_finality_certificate.observed_tip_hash,
            payout_finality_certificate.observed_tip_height,
        )
        .map_err(|e| RelayerError::ValidationError(format!("in-circuit header chain: {e}")))?;
    Ok(inputs)
}

/// Regtest header mining, shared by the claim-path tests in this crate.
///
/// Confirmation spans are part of the statement now, so the tests build real
/// proof-of-work headers instead of asserting against stub hashes.
#[cfg(test)]
pub(crate) mod test_support {
    use bitcoin::block::Header;
    use bitcoin::hashes::Hash as _;

    /// Network byte for regtest, whose difficulty limit makes mining instant.
    pub const REGTEST_NETWORK: u8 = 4;

    pub fn mine_header(header: &mut Header) {
        while header.validate_pow(header.target()).is_err() {
            header.nonce = header.nonce.checked_add(1).expect("regtest nonce space");
        }
    }

    /// The `MIN_PAYOUT_CONFIRMATIONS - 1` headers that bury a payout block.
    pub fn confirmation_span(payout: &Header) -> Vec<Vec<u8>> {
        let mut parent = *payout;
        let mut span = Vec::new();
        for salt in 1..ace_bitvm_proof::MIN_PAYOUT_CONFIRMATIONS {
            let mut header = Header {
                version: bitcoin::block::Version::ONE,
                prev_blockhash: parent.block_hash(),
                merkle_root: bitcoin::hash_types::TxMerkleNode::from_byte_array([salt as u8; 32]),
                time: parent.time + 600,
                bits: parent.bits,
                nonce: 0,
            };
            mine_header(&mut header);
            span.push(bitcoin::consensus::serialize(&header));
            parent = header;
        }
        span
    }

    pub fn span_tip(span: &[Vec<u8>]) -> [u8; 32] {
        let header: Header =
            bitcoin::consensus::deserialize(span.last().expect("non-empty span")).unwrap();
        header.block_hash().to_byte_array()
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::{confirmation_span, mine_header, span_tip, REGTEST_NETWORK};
    use super::*;
    use ace_defi::bitcoin::BitcoinWithdrawalStatus;
    use ace_model::account::AccountId;
    use ace_runtime::crypto::sig_algo::{TaggedPubkey, TaggedSignature};
    use ace_runtime::types::finality::{
        btc_hard_finality_signing_message, btc_payout_finality_signing_message,
        BtcHardFinalityAttestation, BtcHardFinalityValidator,
    };
    use bitcoin::absolute::LockTime;
    use bitcoin::block::{Header, Version as BlockVersion};
    use bitcoin::hash_types::TxMerkleNode;
    use bitcoin::pow::CompactTarget;
    use bitcoin::transaction::Version;
    use bitcoin::{Amount, ScriptBuf, TxIn, TxOut};
    use ed25519_dalek::{Signer, SigningKey};

    fn header(slot: u64, parent_hash: [u8; 32], state_root: [u8; 32]) -> BlockHeader {
        BlockHeader {
            slot,
            parent_hash,
            state_root,
            tx_merkle_root: [4; 32],
            attest_merkle_root: [5; 32],
            poh_hash: [6; 32],
            leader_idcom: [7; 32],
            timestamp: slot,
            tx_count: 1,
            round: 0,
            next_committee_root: [0; 32],
            mev_ace_material_hash: [8; 32],
        }
    }

    fn hard_finality_certificate(block: &BlockHeader) -> BtcHardFinalityCertificate {
        let key = SigningKey::from_bytes(&[42; 32]);
        let voter = [15; 32];
        let runtime_hash = [13; 32];
        let message =
            btc_hard_finality_signing_message(7, block.slot, &block.hash(), &runtime_hash, &voter);
        BtcHardFinalityCertificate {
            chain_id: 7,
            height: block.slot,
            block_hash: block.hash(),
            runtime_finality_certificate_hash: runtime_hash,
            validators: vec![BtcHardFinalityValidator {
                id: voter,
                stake: 1,
                signing_pubkey: TaggedPubkey::ed25519(key.verifying_key().to_bytes()),
            }],
            attestations: vec![BtcHardFinalityAttestation {
                voter,
                signature: TaggedSignature::ed25519(key.sign(&message).to_bytes()),
            }],
        }
    }

    fn payout_finality_certificate(
        block: &Block,
        height: u32,
        span: &[Vec<u8>],
    ) -> BtcPayoutFinalityCertificate {
        let key = SigningKey::from_bytes(&[42; 32]);
        let voter = [15; 32];
        // Validators attest the tip of the span the operator also proves.
        let observed_tip_hash = span_tip(span);
        let observed_tip_height = height + ace_bitvm_proof::MIN_PAYOUT_CONFIRMATIONS - 1;
        let payout_block_hash = block.block_hash().to_byte_array();
        let message = btc_payout_finality_signing_message(
            7,
            REGTEST_NETWORK,
            &payout_block_hash,
            height,
            &observed_tip_hash,
            observed_tip_height,
            &voter,
        );
        BtcPayoutFinalityCertificate {
            ace_chain_id: 7,
            bitcoin_network: REGTEST_NETWORK,
            payout_block_hash,
            payout_block_height: height,
            observed_tip_hash,
            observed_tip_height,
            validators: vec![BtcHardFinalityValidator {
                id: voter,
                stake: 1,
                signing_pubkey: TaggedPubkey::ed25519(key.verifying_key().to_bytes()),
            }],
            attestations: vec![BtcHardFinalityAttestation {
                voter,
                signature: TaggedSignature::ed25519(key.sign(&message).to_bytes()),
            }],
        }
    }

    #[test]
    fn statement_binds_contiguous_state_and_exact_user_payout() {
        let destination = ScriptBuf::new_p2wpkh(&bitcoin::WPubkeyHash::from_byte_array([9; 20]));
        let withdrawal = BitcoinWithdrawal {
            withdrawal_id: 3,
            sender: AccountId::from_bytes([10; 32]),
            destination_script: destination.as_bytes().to_vec(),
            amount_sats: 50_000,
            fee_budget_sats: 1_000,
            vault_version: 4,
            requested_at: 12,
            status: BitcoinWithdrawalStatus::Requested,
            batch_txid: None,
        };
        let parent = header(20, [0; 32], [1; 32]);
        let child = header(21, parent.hash(), [2; 32]);
        let mut payout_input = TxIn::default();
        payout_input.witness.push([1, 2, 3]);
        let payout = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![payout_input],
            output: vec![TxOut {
                value: Amount::from_sat(49_000),
                script_pubkey: destination,
            }],
        };
        let payout_txid = payout.compute_txid();
        let mut payout_block = Block {
            header: Header {
                version: BlockVersion::ONE,
                prev_blockhash: bitcoin::BlockHash::from_byte_array([12; 32]),
                merkle_root: TxMerkleNode::from_byte_array(payout_txid.to_byte_array()),
                time: 1_700_000_000,
                bits: CompactTarget::from_consensus(0x207f_ffff),
                nonce: 0,
            },
            txdata: vec![payout],
        };
        mine_header(&mut payout_block.header);
        let span = confirmation_span(&payout_block.header);
        let raw = bitcoin::consensus::serialize(&payout_block);
        let finality = hard_finality_certificate(&child);
        let payout_finality = payout_finality_certificate(&payout_block, 100, &span);
        let inputs = build_pegout_public_inputs(
            7,
            &parent,
            &child,
            &finality,
            &payout_finality,
            &withdrawal,
            &raw,
            100,
            payout_txid,
            0,
            &span,
        )
        .unwrap();
        assert_eq!(inputs.operator_payout_sats, 49_000);
        assert_eq!(inputs.pre_state_root, [1; 32]);
        assert_eq!(
            proof_withdrawal(&withdrawal).commitment(),
            bitcoin_withdrawal_commitment(&withdrawal)
        );

        let mut wrong_parent = parent.clone();
        wrong_parent.state_root = [11; 32];
        assert!(build_pegout_public_inputs(
            7,
            &wrong_parent,
            &child,
            &finality,
            &payout_finality,
            &withdrawal,
            &raw,
            100,
            payout_txid,
            0,
            &span,
        )
        .is_err());

        // A shallower span than the protocol depth cannot back the claim, and
        // neither can headers from a chain the quorum did not attest.
        assert!(build_pegout_public_inputs(
            7,
            &parent,
            &child,
            &finality,
            &payout_finality,
            &withdrawal,
            &raw,
            100,
            payout_txid,
            0,
            &span[..span.len() - 1],
        )
        .is_err());
        let mut forked = payout_block.clone();
        forked.header.time += 1;
        mine_header(&mut forked.header);
        assert!(build_pegout_public_inputs(
            7,
            &parent,
            &child,
            &finality,
            &payout_finality,
            &withdrawal,
            &raw,
            100,
            payout_txid,
            0,
            &confirmation_span(&forked.header),
        )
        .is_err());
    }

    #[test]
    fn certificates_from_two_different_validator_sets_are_refused() {
        let destination = ScriptBuf::new_p2wpkh(&bitcoin::WPubkeyHash::from_byte_array([9; 20]));
        let withdrawal = BitcoinWithdrawal {
            withdrawal_id: 3,
            sender: AccountId::from_bytes([10; 32]),
            destination_script: destination.as_bytes().to_vec(),
            amount_sats: 50_000,
            fee_budget_sats: 1_000,
            vault_version: 4,
            requested_at: 12,
            status: BitcoinWithdrawalStatus::Requested,
            batch_txid: None,
        };
        let parent = header(20, [0; 32], [1; 32]);
        let child = header(21, parent.hash(), [2; 32]);
        let mut payout_input = TxIn::default();
        payout_input.witness.push([1, 2, 3]);
        let payout = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![payout_input],
            output: vec![TxOut {
                value: Amount::from_sat(49_000),
                script_pubkey: destination,
            }],
        };
        let payout_txid = payout.compute_txid();
        let mut payout_block = Block {
            header: Header {
                version: BlockVersion::ONE,
                prev_blockhash: bitcoin::BlockHash::from_byte_array([12; 32]),
                merkle_root: TxMerkleNode::from_byte_array(payout_txid.to_byte_array()),
                time: 1_700_000_000,
                bits: CompactTarget::from_consensus(0x207f_ffff),
                nonce: 0,
            },
            txdata: vec![payout],
        };
        mine_header(&mut payout_block.header);
        let span = confirmation_span(&payout_block.header);
        let raw = bitcoin::consensus::serialize(&payout_block);
        let finality = hard_finality_certificate(&child);
        let mut payout_finality = payout_finality_certificate(&payout_block, 100, &span);

        // The payout certificate now carries an extra validator: the two
        // certificates describe different snapshots, so no single graph-pinned
        // commitment can cover both.
        payout_finality.validators.push(BtcHardFinalityValidator {
            id: [16; 32],
            stake: 1,
            signing_pubkey: TaggedPubkey::ed25519([17; 32]),
        });
        let error = build_pegout_public_inputs(
            7,
            &parent,
            &child,
            &finality,
            &payout_finality,
            &withdrawal,
            &raw,
            100,
            payout_txid,
            0,
            &span,
        )
        .unwrap_err()
        .to_string();
        assert!(
            error.contains("different validator sets"),
            "unexpected error: {error}"
        );
    }
}
