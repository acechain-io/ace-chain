//! Consensus-independent core of ACE's BitVM2 reimbursement protocol.
//!
//! The crate deliberately contains no "verifier returned true" escape hatch.
//! Every claim is bound to immutable ACE public inputs, an operator payment,
//! and a versioned Bitcoin transaction-graph/program commitment.  Actual
//! Bitcoin scripts are produced by the separately pinned BitVM2 toolchain;
//! this crate validates the manifest that ACE nodes, operators and watchers
//! must agree on before any value is assigned to that graph.

use ace_model::account::AccountId;
use ace_model::sharded_state::ShardedAccountProof;
use ace_model::state_tree::StorageProof;
use ace_runtime::crypto::attestation::verify_credential;
use ace_runtime::crypto::sig_algo::{verify_signature, TaggedPubkey, TaggedSignature};
use ace_runtime::types::transaction::Transaction as AceTransaction;
use bitcoin::consensus::{deserialize, serialize};
use bitcoin::hashes::Hash as _;
use bitcoin::Transaction;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;

pub const PROTOCOL_VERSION: u16 = 3;
pub const GROTH16_BN254: u16 = 1;
pub const MAX_GRAPH_TRANSACTIONS: usize = 16_384;
pub const MAX_CHUNKS: u32 = 16_384;
pub const PINNED_BITVM_COMPILER_COMMIT: [u8; 20] = [
    0x7d, 0x1c, 0xa3, 0x66, 0x0c, 0xac, 0x08, 0xaa, 0xb6, 0x2e, 0x76, 0xf3, 0xaa, 0x4d, 0xae, 0xc0,
    0xd7, 0x40, 0x3e, 0xcc,
];

/// Explicit binding between a validator snapshot, a rotation epoch and the
/// isolated BitVM vault version that snapshot is allowed to spend.
///
/// The graph freezes `ace_validator_set_commitment` at setup time, so a
/// validator-set change (stake movement included) invalidates the vault version
/// instead of migrating it. Making the epoch a first-class object lets nodes,
/// operators and watchers state *which* snapshot they are bound to and refuse
/// as soon as the live set diverges, rather than discovering the divergence as
/// an opaque proof failure. See "Validator rotation" in `docs/btc-L2-bitvm2.md`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidatorSetEpoch {
    /// Monotonic rotation counter. Epoch 0 is the initial setup.
    pub epoch: u64,
    /// `ace/bitvm2/validator-set/v1` commitment frozen into the graph setup.
    pub commitment: [u8; 32],
    /// Isolated vault version that this snapshot may spend.
    pub vault_version: u32,
}

impl ValidatorSetEpoch {
    pub fn validate(&self) -> Result<(), ProtocolError> {
        if self.commitment == [0; 32] || self.vault_version == 0 {
            return Err(ProtocolError::InvalidValidatorSetEpoch);
        }
        Ok(())
    }

    /// Fail-closed binding to the graph the claim will be paid from.
    pub fn bind(&self, graph: &GraphManifest) -> Result<(), ProtocolError> {
        self.validate()?;
        if self.commitment != graph.verifier_set_commitment
            || self.vault_version != graph.vault_version
        {
            return Err(ProtocolError::ValidatorSetMismatch);
        }
        Ok(())
    }

    /// Refuse as soon as the live validator snapshot differs from the pinned
    /// one. There is no in-place rotation: a different live set means the vault
    /// version must be retired through the documented hand-off.
    pub fn assert_live_commitment(&self, live: [u8; 32]) -> Result<(), ProtocolError> {
        self.validate()?;
        if live != self.commitment {
            return Err(ProtocolError::ValidatorSetRotated);
        }
        Ok(())
    }
}

/// Announcement of the successor vault a frozen graph family hands off to.
///
/// This is deliberately only an announcement: it authorizes no state
/// migration. Collateral leaves the predecessor vault through an ordinary,
/// fully accounted Bitcoin withdrawal and enters the successor as a new
/// deposit, which is why `migrates_existing_utxos` must be false.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SuccessorVaultAnnouncement {
    pub predecessor: ValidatorSetEpoch,
    pub successor: ValidatorSetEpoch,
    /// Bitcoin height from which the predecessor vault accepts no new deposit
    /// and opens no new claim.
    pub freeze_at_bitcoin_height: u32,
    pub successor_setup_id: [u8; 32],
    pub successor_graph_id: [u8; 32],
    /// Must be false for every announcement.
    pub migrates_existing_utxos: bool,
}

impl SuccessorVaultAnnouncement {
    pub fn validate(&self) -> Result<(), ProtocolError> {
        self.predecessor.validate()?;
        self.successor.validate()?;
        if self.migrates_existing_utxos
            || self.successor.epoch != self.predecessor.epoch.saturating_add(1)
            || self.successor.vault_version <= self.predecessor.vault_version
            || self.successor.commitment == self.predecessor.commitment
            || self.successor_setup_id == [0; 32]
            || self.successor_graph_id == [0; 32]
            || self.freeze_at_bitcoin_height == 0
        {
            return Err(ProtocolError::InvalidHandoff);
        }
        Ok(())
    }

    /// True once the predecessor graph family must stop opening claims.
    pub fn is_frozen_at(&self, bitcoin_height: u32) -> bool {
        bitcoin_height >= self.freeze_at_bitcoin_height
    }

    /// Bind the announcement to the successor graph that operators must have
    /// generated and fully pre-signed before the hand-off completes.
    pub fn bind_successor(&self, graph: &GraphManifest) -> Result<(), ProtocolError> {
        self.validate()?;
        if graph.setup_id != self.successor_setup_id || graph.id()? != self.successor_graph_id {
            return Err(ProtocolError::InvalidHandoff);
        }
        self.successor.bind(graph)
    }
}

/// Descriptor for funds committed to a BitVM2 reimbursement graph. This is a
/// different type and storage namespace from ACE's threshold-FROST vault, so
/// existing UTXOs cannot be relabelled as BitVM collateral.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BitVmVaultDescriptor {
    pub version: u32,
    pub network: u8,
    pub script_pubkey: Vec<u8>,
    pub setup_id: [u8; 32],
    pub graph_id: [u8; 32],
    pub program_commitment: [u8; 32],
    pub max_collateral_sats: u64,
    pub activation_height: u32,
}

impl BitVmVaultDescriptor {
    pub fn validate(&self, graph: &GraphManifest) -> Result<(), ProtocolError> {
        if self.version != graph.vault_version
            || self.network != graph.network
            || self.setup_id != graph.setup_id
            || self.graph_id != graph.id()?
            || self.program_commitment != graph.program.commitment()?
            || self.max_collateral_sats == 0
            || self.script_pubkey.is_empty()
            || self.script_pubkey.len() > 10_000
        {
            return Err(ProtocolError::InvalidVault);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BitVmVaultUtxo {
    pub txid: [u8; 32],
    pub vout: u32,
    pub value_sats: u64,
    pub vault_version: u32,
    /// Must be false for every import. Collateral is recognized only from a
    /// new Bitcoin deposit to the descriptor's exact script.
    pub imported_from_frost_vault: bool,
}

impl BitVmVaultUtxo {
    pub fn validate(&self, vault: &BitVmVaultDescriptor) -> Result<(), ProtocolError> {
        if self.txid == [0; 32]
            || self.value_sats == 0
            || self.value_sats > vault.max_collateral_sats
            || self.vault_version != vault.version
            || self.imported_from_frost_vault
        {
            return Err(ProtocolError::InvalidVault);
        }
        Ok(())
    }
}

fn tagged_hash(tag: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(tag);
    for part in parts {
        h.update(part);
    }
    h.finalize().into()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PegOutPublicInputs {
    pub protocol_version: u16,
    pub ace_chain_id: u32,
    pub bitcoin_network: u8,
    pub ace_height: u64,
    pub ace_block_hash: [u8; 32],
    pub ace_finality_certificate_hash: [u8; 32],
    pub ace_validator_set_commitment: [u8; 32],
    pub bridge_account_id: [u8; 32],
    pub pre_state_root: [u8; 32],
    pub post_state_root: [u8; 32],
    pub withdrawal_id: u64,
    pub withdrawal_record_hash: [u8; 32],
    pub recipient_script_hash: [u8; 32],
    pub gross_amount_sats: u64,
    pub operator_payout_txid: [u8; 32],
    pub operator_payout_vout: u32,
    pub operator_payout_sats: u64,
    pub operator_payout_block_hash: [u8; 32],
    pub operator_payout_block_height: u32,
    pub operator_payout_tx_index: u32,
    pub data_availability_commitment: [u8; 32],
    pub ace_tx_count: u32,
}

impl PegOutPublicInputs {
    pub fn validate(&self) -> Result<(), ProtocolError> {
        if self.protocol_version != PROTOCOL_VERSION {
            return Err(ProtocolError::UnsupportedVersion);
        }
        if self.gross_amount_sats == 0
            || self.operator_payout_sats == 0
            || self.operator_payout_sats > self.gross_amount_sats
        {
            return Err(ProtocolError::InvalidAmount);
        }
        if self.pre_state_root == self.post_state_root
            || self.ace_block_hash == [0; 32]
            || self.ace_finality_certificate_hash == [0; 32]
            || self.ace_validator_set_commitment == [0; 32]
            || self.bridge_account_id != *ace_defi::bridge_authority_id().as_bytes()
            || self.withdrawal_record_hash == [0; 32]
            || self.recipient_script_hash == [0; 32]
            || self.operator_payout_txid == [0; 32]
            || self.operator_payout_block_hash == [0; 32]
            || self.data_availability_commitment == [0; 32]
            || self.ace_tx_count == 0
        {
            return Err(ProtocolError::IncompleteCommitment);
        }
        Ok(())
    }

    pub fn commitment(&self) -> Result<[u8; 32], ProtocolError> {
        self.validate()?;
        let encoded = bincode::serialize(self).map_err(|_| ProtocolError::Encoding)?;
        Ok(tagged_hash(b"ace/bitvm2/public-inputs/v3", &[&encoded]))
    }
}

/// An ACE withdrawal transaction and its authentication path in the finalized
/// block. The full transaction is intentional: the guest verifies both the
/// user's credential and the exact withdrawal fields, rather than trusting a
/// relayer-supplied transaction hash.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WithdrawalAuthorizationWitness {
    pub sender_account: ShardedAccountProof,
    pub transaction: AceTransaction,
    pub tx_index: u32,
    pub merkle_branch: Vec<[u8; 32]>,
    pub withdrawal: ace_defi::bitcoin::BitcoinWithdrawal,
}

impl WithdrawalAuthorizationWitness {
    pub fn verify(&self, public: &PegOutPublicInputs) -> Result<(), ProtocolError> {
        if self.tx_index >= public.ace_tx_count
            || self.transaction.attestation.idcom != *self.withdrawal.sender.as_bytes()
            || self.transaction.attestation.domain.chain_id != public.ace_chain_id
            || u64::from(self.transaction.attestation.domain.slot) > public.ace_height
            || self.withdrawal.withdrawal_id != public.withdrawal_id
            || self.withdrawal.amount_sats != public.gross_amount_sats
            || self.withdrawal.requested_at != public.ace_height
            || ace_defi::bitcoin::bitcoin_withdrawal_commitment(&self.withdrawal)
                != public.withdrawal_record_hash
        {
            return Err(ProtocolError::InvalidAuthorization);
        }
        let request = ace_defi::decode_bitcoin_withdraw_payload(&self.transaction.payload)
            .map_err(|_| ProtocolError::InvalidAuthorization)?;
        if request.amount_sats != self.withdrawal.amount_sats
            || request.fee_budget_sats != self.withdrawal.fee_budget_sats
            || request.destination_script != self.withdrawal.destination_script
            || plain_hash(&self.withdrawal.destination_script) != public.recipient_script_hash
            || self
                .withdrawal
                .amount_sats
                .checked_sub(self.withdrawal.fee_budget_sats)
                .map_or(true, |floor| public.operator_payout_sats < floor)
        {
            return Err(ProtocolError::InvalidAuthorization);
        }
        let sender = self
            .sender_account
            .account()
            .ok_or(ProtocolError::InvalidAuthorization)?;
        if sender.id_com != self.withdrawal.sender
            || !self.sender_account.verify(&public.pre_state_root)
            || self.transaction.zk_auth.is_some()
            || self.transaction.raw_chain.is_some()
        {
            return Err(ProtocolError::InvalidAuthorization);
        }
        let key = sender
            .auth_key_for_algorithm(self.transaction.attestation.credential.algorithm)
            .unwrap_or(&sender.auth_pubkey);
        if !verify_credential(
            &self.transaction.attestation,
            &self.transaction.payload,
            key,
        ) {
            return Err(ProtocolError::InvalidAuthorization);
        }
        verify_ace_merkle_path(
            self.transaction.wire_hash(),
            self.tx_index,
            public.ace_tx_count,
            &self.merkle_branch,
            public.data_availability_commitment,
        )
    }
}

fn verify_ace_merkle_path(
    mut hash: [u8; 32],
    mut index: u32,
    mut width: u32,
    branch: &[[u8; 32]],
    expected_root: [u8; 32],
) -> Result<(), ProtocolError> {
    let mut branch_index = 0usize;
    while width > 1 {
        if index % 2 == 1 {
            let sibling = *branch
                .get(branch_index)
                .ok_or(ProtocolError::InvalidMerkleProof)?;
            hash = plain_hash(&[sibling.as_slice(), hash.as_slice()].concat());
            branch_index += 1;
        } else if index + 1 < width {
            let sibling = *branch
                .get(branch_index)
                .ok_or(ProtocolError::InvalidMerkleProof)?;
            hash = plain_hash(&[hash.as_slice(), sibling.as_slice()].concat());
            branch_index += 1;
        }
        index /= 2;
        width = width.div_ceil(2);
    }
    if branch_index != branch.len() || hash != expected_root {
        return Err(ProtocolError::InvalidMerkleProof);
    }
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FinalityValidator {
    pub id: [u8; 32],
    pub stake: u64,
    pub signing_pubkey: TaggedPubkey,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FinalityPrecommit {
    pub voter: [u8; 32],
    pub signature: TaggedSignature,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FinalityWitness {
    pub runtime_finality_certificate_hash: [u8; 32],
    pub validators: Vec<FinalityValidator>,
    pub precommits: Vec<FinalityPrecommit>,
}

impl FinalityWitness {
    pub fn validator_set_commitment(&self) -> Result<[u8; 32], ProtocolError> {
        let mut validators = self.validators.clone();
        validators.sort_by_key(|validator| validator.id);
        let encoded = bincode::serialize(&validators).map_err(|_| ProtocolError::Encoding)?;
        Ok(tagged_hash(b"ace/bitvm2/validator-set/v1", &[&encoded]))
    }

    pub fn certificate_hash(&self) -> Result<[u8; 32], ProtocolError> {
        if self.runtime_finality_certificate_hash == [0; 32] {
            return Err(ProtocolError::InvalidFinality);
        }
        Ok(self.runtime_finality_certificate_hash)
    }

    pub fn verify(&self, public: &PegOutPublicInputs) -> Result<(), ProtocolError> {
        if self.validators.is_empty() || self.precommits.is_empty() {
            return Err(ProtocolError::InvalidFinality);
        }
        let mut validators = self.validators.clone();
        validators.sort_by_key(|validator| validator.id);
        if validators.windows(2).any(|pair| pair[0].id == pair[1].id)
            || validators.iter().any(|validator| validator.stake == 0)
        {
            return Err(ProtocolError::InvalidFinality);
        }
        if self.validator_set_commitment()? != public.ace_validator_set_commitment {
            return Err(ProtocolError::InvalidFinality);
        }
        if self.certificate_hash()? != public.ace_finality_certificate_hash {
            return Err(ProtocolError::InvalidFinality);
        }
        let total: u128 = validators
            .iter()
            .map(|validator| u128::from(validator.stake))
            .sum();
        let by_id: BTreeMap<_, _> = validators
            .iter()
            .map(|validator| (validator.id, validator))
            .collect();
        let mut seen = BTreeSet::new();
        let mut signed = 0u128;
        for precommit in &self.precommits {
            if !seen.insert(precommit.voter) {
                return Err(ProtocolError::InvalidFinality);
            }
            let validator = by_id
                .get(&precommit.voter)
                .ok_or(ProtocolError::InvalidFinality)?;
            let message = ace_runtime::types::finality::btc_hard_finality_signing_message(
                public.ace_chain_id,
                public.ace_height,
                &public.ace_block_hash,
                &self.runtime_finality_certificate_hash,
                &precommit.voter,
            );
            if !verify_signature(&validator.signing_pubkey, &message, &precommit.signature) {
                return Err(ProtocolError::InvalidFinality);
            }
            signed += u128::from(validator.stake);
        }
        if signed * 3 <= total * 2 {
            return Err(ProtocolError::InvalidFinality);
        }
        Ok(())
    }
}

/// Network byte carried by `GraphManifest::network` and
/// `PegOutPublicInputs::bitcoin_network`.
///
/// The byte is a graph-bound tag everywhere else in the protocol. Depth
/// evidence is the one place that has to know which Bitcoin difficulty rules
/// apply, so the mapping is defined once here and pinned to the same order as
/// `ace_defi::bitcoin::BitcoinNetwork` (see the test at the bottom of this
/// file, which fails if the two ever drift apart).
pub fn bitcoin_network_from_byte(network: u8) -> Result<bitcoin::Network, ProtocolError> {
    Ok(match network {
        0 => bitcoin::Network::Bitcoin,
        1 => bitcoin::Network::Testnet,
        2 => bitcoin::Network::Testnet4,
        3 => bitcoin::Network::Signet,
        4 => bitcoin::Network::Regtest,
        _ => return Err(ProtocolError::UnsupportedBitcoinNetwork),
    })
}

/// Upper bound on a depth-evidence span, so a claim cannot force unbounded
/// header verification work.
pub const MAX_DEPTH_EVIDENCE_HEADERS: usize = 4_032;

/// Bitcoin difficulty retarget interval.
const RETARGET_INTERVAL: u32 = 2_016;

/// Proof-of-work evidence that the operator payout block is buried under real
/// Bitcoin work, checked on ACE rather than merely attested by validators.
///
/// The span starts at the payout block header itself and continues with the
/// headers built on top of it. Verification checks, for every header: the
/// exact 80-byte encoding, a canonical difficulty target, that the hash meets
/// that target, parent linkage, and that difficulty only changes where
/// Bitcoin's rules allow it to.
///
/// What this does *not* establish is that the span is Bitcoin's most-work
/// chain: an isolated verifier cannot know that without the whole history.
/// That is why depth evidence supplements the validator-attested anchor rather
/// than replacing it — the attested anchor says "this is the chain we see",
/// the evidence says "and it carries this much work".
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BitcoinDepthEvidence {
    /// Must equal the claim's `bitcoin_network`.
    pub bitcoin_network: u8,
    /// 80-byte header of the block containing the operator payout.
    pub payout_header: Vec<u8>,
    /// 80-byte headers descending from the payout header, oldest first.
    pub descendant_headers: Vec<Vec<u8>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BitcoinDepthSummary {
    pub payout_block_hash: [u8; 32],
    pub tip_hash: [u8; 32],
    pub tip_height: u32,
    /// Payout block inclusive, matching `MIN_BTC_PAYOUT_CONFIRMATIONS`.
    pub confirmations: u32,
    /// Cumulative work of the verified span, big-endian.
    pub span_chainwork: [u8; 32],
    /// Block hashes of the span, starting at the payout block height.
    pub hashes: Vec<[u8; 32]>,
}

impl BitcoinDepthEvidence {
    /// Verify the span against the claim statement and a required depth.
    pub fn verify(
        &self,
        public: &PegOutPublicInputs,
        min_confirmations: u32,
    ) -> Result<BitcoinDepthSummary, ProtocolError> {
        if min_confirmations == 0 {
            return Err(ProtocolError::InvalidDepthEvidence);
        }
        if self.bitcoin_network != public.bitcoin_network {
            return Err(ProtocolError::InvalidDepthEvidence);
        }
        let network = bitcoin_network_from_byte(self.bitcoin_network)?;
        let params = bitcoin::consensus::Params::new(network);
        let span = 1usize.saturating_add(self.descendant_headers.len());
        if span < min_confirmations as usize || span > MAX_DEPTH_EVIDENCE_HEADERS {
            return Err(ProtocolError::InsufficientDepthEvidence);
        }
        let pow_limit = params.max_attainable_target.to_compact_lossy();

        let mut previous = self.parse_header(&self.payout_header, &params)?;
        if previous.hash != public.operator_payout_block_hash {
            return Err(ProtocolError::InvalidDepthEvidence);
        }
        let mut last_full_difficulty_bits = if previous.header.bits == pow_limit {
            None
        } else {
            Some(previous.header.bits)
        };
        let mut chainwork = previous.header.target().to_work();
        let mut hashes = vec![previous.hash];

        for (offset, encoded) in self.descendant_headers.iter().enumerate() {
            let current = self.parse_header(encoded, &params)?;
            let height = public
                .operator_payout_block_height
                .checked_add(offset as u32 + 1)
                .ok_or(ProtocolError::HeightOverflow)?;
            if current.header.prev_blockhash.to_byte_array() != previous.hash {
                return Err(ProtocolError::InvalidDepthEvidence);
            }
            let allowed = if params.no_pow_retargeting {
                current.header.bits == previous.header.bits
            } else if height % RETARGET_INTERVAL == 0 {
                // A retarget may move the target, but never by more than the
                // factor-four bound Bitcoin's consensus rules impose.
                let target = current.header.target();
                let parent = previous.header.target();
                target >= parent.min_transition_threshold()
                    && target <= parent.max_transition_threshold(&params)
            } else if params.allow_min_difficulty_blocks {
                // Testnet-style chains may drop to the pow limit after a long
                // gap and then return to the last full-difficulty target.
                let long_gap = u64::from(current.header.time)
                    > u64::from(previous.header.time)
                        .saturating_add(params.pow_target_spacing.saturating_mul(2));
                current.header.bits == previous.header.bits
                    || (current.header.bits == pow_limit && long_gap)
                    || Some(current.header.bits) == last_full_difficulty_bits
            } else {
                current.header.bits == previous.header.bits
            };
            if !allowed {
                return Err(ProtocolError::InvalidDepthEvidence);
            }
            if current.header.bits != pow_limit {
                last_full_difficulty_bits = Some(current.header.bits);
            }
            chainwork = chainwork + current.header.target().to_work();
            hashes.push(current.hash);
            previous = current;
        }

        let tip_height = public
            .operator_payout_block_height
            .checked_add(self.descendant_headers.len() as u32)
            .ok_or(ProtocolError::HeightOverflow)?;
        Ok(BitcoinDepthSummary {
            payout_block_hash: public.operator_payout_block_hash,
            tip_hash: previous.hash,
            tip_height,
            confirmations: span as u32,
            span_chainwork: chainwork.to_be_bytes(),
            hashes,
        })
    }

    /// Verify the span and require it to contain the validator-attested
    /// anchor at the attested height.
    ///
    /// This is the check that makes attestation and proof-of-work evidence
    /// reinforce each other: a quorum that attests a depth Bitcoin never
    /// produced cannot also produce headers meeting the payout block's target,
    /// and an operator that mines a private low-work fork cannot make the
    /// quorum sign its tip.
    pub fn verify_anchored(
        &self,
        public: &PegOutPublicInputs,
        min_confirmations: u32,
        attested_anchor_hash: [u8; 32],
        attested_anchor_height: u32,
    ) -> Result<BitcoinDepthSummary, ProtocolError> {
        let summary = self.verify(public, min_confirmations)?;
        let offset = attested_anchor_height
            .checked_sub(public.operator_payout_block_height)
            .ok_or(ProtocolError::InvalidDepthEvidence)?;
        if summary.hashes.get(offset as usize) != Some(&attested_anchor_hash) {
            return Err(ProtocolError::DepthEvidenceAnchorMismatch);
        }
        Ok(summary)
    }

    fn parse_header(
        &self,
        encoded: &[u8],
        params: &bitcoin::consensus::Params,
    ) -> Result<ParsedHeader, ProtocolError> {
        if encoded.len() != 80 {
            return Err(ProtocolError::InvalidDepthEvidence);
        }
        let header: bitcoin::block::Header =
            deserialize(encoded).map_err(|_| ProtocolError::InvalidDepthEvidence)?;
        let target = header.target();
        if target == bitcoin::pow::Target::ZERO
            || target > params.max_attainable_target
            || target.to_compact_lossy() != header.bits
        {
            return Err(ProtocolError::InvalidDepthEvidence);
        }
        header
            .validate_pow(target)
            .map_err(|_| ProtocolError::InsufficientDepthWork)?;
        Ok(ParsedHeader {
            hash: header.block_hash().to_byte_array(),
            header,
        })
    }
}

struct ParsedHeader {
    hash: [u8; 32],
    header: bitcoin::block::Header,
}

/// Cross-check depth evidence against the Bitcoin light client that ACE
/// consensus already maintains in state (`ace_defi::bitcoin::light_client`).
///
/// The light client validates proof of work, parent linkage, median time past,
/// difficulty retargeting and reorg bounds for every header it accepts, and it
/// picks the most-work chain it has been shown. Requiring the payout block to
/// be canonical *there*, at the configured depth, means an operator's evidence
/// has to agree with the chain ACE nodes themselves track, which is a stronger
/// statement than an isolated span of headers can make on its own.
pub fn verify_depth_against_ace_light_client(
    state: &ace_model::state_tree::StateTree,
    summary: &BitcoinDepthSummary,
    min_confirmations: u32,
) -> Result<(), ProtocolError> {
    use ace_defi::bitcoin::BitcoinLightClient;

    let confirmations = BitcoinLightClient::confirmations(state, &summary.payout_block_hash)
        .map_err(|_| ProtocolError::LightClientMismatch)?
        .ok_or(ProtocolError::LightClientMismatch)?;
    if confirmations < min_confirmations {
        return Err(ProtocolError::InsufficientDepthEvidence);
    }
    // Every header of the span must be one the light client accepted, so a
    // valid-PoW-but-unrelated fork cannot pass this check.
    for hash in &summary.hashes {
        if BitcoinLightClient::header(state, hash)
            .map_err(|_| ProtocolError::LightClientMismatch)?
            .is_none()
        {
            return Err(ProtocolError::LightClientMismatch);
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExitAccumulatorSnapshot {
    pub sequence: u64,
    pub pending_sats: u64,
    pub finalized_sats: u64,
    pub root: [u8; 32],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExitAccumulatorAction {
    Request,
    Finalize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExitAccumulatorTransitionWitness {
    pub pre_account: ShardedAccountProof,
    pub post_account: ShardedAccountProof,
    pub pre_slots: [StorageProof; 4],
    pub post_slots: [StorageProof; 4],
    pub action: ExitAccumulatorAction,
}

impl ExitAccumulatorTransitionWitness {
    pub fn verify(&self, public: &PegOutPublicInputs) -> Result<(), ProtocolError> {
        public.validate()?;
        let bridge_id = AccountId::from_bytes(public.bridge_account_id);
        if self.pre_account.account().map(|account| account.id_com) != Some(bridge_id)
            || self.post_account.account().map(|account| account.id_com) != Some(bridge_id)
            || !self.pre_account.verify(&public.pre_state_root)
            || !self.post_account.verify(&public.post_state_root)
        {
            return Err(ProtocolError::InvalidStateProof);
        }
        let pre_storage = self
            .pre_account
            .storage_root()
            .ok_or(ProtocolError::InvalidStateProof)?;
        let post_storage = self
            .post_account
            .storage_root()
            .ok_or(ProtocolError::InvalidStateProof)?;
        let slots = accumulator_slots();
        for (index, proof) in self.pre_slots.iter().enumerate() {
            if proof.account != bridge_id
                || proof.slot != slots[index]
                || !proof.verify(&pre_storage)
            {
                return Err(ProtocolError::InvalidStateProof);
            }
        }
        for (index, proof) in self.post_slots.iter().enumerate() {
            if proof.account != bridge_id
                || proof.slot != slots[index]
                || !proof.verify(&post_storage)
            {
                return Err(ProtocolError::InvalidStateProof);
            }
        }
        let pre = snapshot_from_proofs(&self.pre_slots)?;
        let post = snapshot_from_proofs(&self.post_slots)?;
        let action_tag = match self.action {
            ExitAccumulatorAction::Request => 0,
            ExitAccumulatorAction::Finalize => 1,
        };
        let expected_root = exit_transition_root(
            pre.root,
            action_tag,
            public.withdrawal_id,
            public.withdrawal_record_hash,
            public.gross_amount_sats,
        );
        let valid_accounting = match self.action {
            ExitAccumulatorAction::Request => {
                post.sequence == pre.sequence.checked_add(1).ok_or(ProtocolError::Overflow)?
                    && post.pending_sats
                        == pre
                            .pending_sats
                            .checked_add(public.gross_amount_sats)
                            .ok_or(ProtocolError::Overflow)?
                    && post.finalized_sats == pre.finalized_sats
            }
            ExitAccumulatorAction::Finalize => {
                post.sequence == pre.sequence
                    && post.pending_sats
                        == pre
                            .pending_sats
                            .checked_sub(public.gross_amount_sats)
                            .ok_or(ProtocolError::Overflow)?
                    && post.finalized_sats
                        == pre
                            .finalized_sats
                            .checked_add(public.gross_amount_sats)
                            .ok_or(ProtocolError::Overflow)?
            }
        };
        if !valid_accounting || post.root != expected_root {
            return Err(ProtocolError::InvalidStateTransition);
        }
        Ok(())
    }
}

fn accumulator_slots() -> [[u8; 32]; 4] {
    [
        plain_hash(b"btc:exit-accumulator:sequence:v1"),
        plain_hash(b"btc:exit-accumulator:pending:v1"),
        plain_hash(b"btc:exit-accumulator:finalized:v1"),
        plain_hash(b"btc:exit-accumulator:root:v1"),
    ]
}

fn plain_hash(value: &[u8]) -> [u8; 32] {
    Sha256::digest(value).into()
}

fn snapshot_from_proofs(
    proofs: &[StorageProof; 4],
) -> Result<ExitAccumulatorSnapshot, ProtocolError> {
    Ok(ExitAccumulatorSnapshot {
        sequence: proof_u64(&proofs[0])?,
        pending_sats: proof_u64(&proofs[1])?,
        finalized_sats: proof_u64(&proofs[2])?,
        root: proofs[3].value_or_zero(),
    })
}

fn proof_u64(proof: &StorageProof) -> Result<u64, ProtocolError> {
    let value = proof.value_or_zero();
    if value[8..].iter().any(|byte| *byte != 0) {
        return Err(ProtocolError::InvalidStateProof);
    }
    Ok(u64::from_le_bytes(
        value[..8]
            .try_into()
            .map_err(|_| ProtocolError::InvalidStateProof)?,
    ))
}

fn exit_transition_root(
    previous_root: [u8; 32],
    action: u8,
    withdrawal_id: u64,
    withdrawal_commitment: [u8; 32],
    amount_sats: u64,
) -> [u8; 32] {
    tagged_hash(
        b"ace/bitcoin/exit-accumulator/v1",
        &[
            &previous_root,
            &[action],
            &withdrawal_id.to_le_bytes(),
            &withdrawal_commitment,
            &amount_sats.to_le_bytes(),
        ],
    )
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProofProgram {
    pub proof_system: u16,
    pub verifying_key_hash: [u8; 32],
    pub verifier_program_hash: [u8; 32],
    pub chunk_count: u32,
    pub chunk_merkle_root: [u8; 32],
}

impl ProofProgram {
    pub fn validate(&self) -> Result<(), ProtocolError> {
        if self.proof_system != GROTH16_BN254 {
            return Err(ProtocolError::UnsupportedProofSystem);
        }
        if self.chunk_count == 0 || self.chunk_count > MAX_CHUNKS {
            return Err(ProtocolError::InvalidGraph);
        }
        if self.verifying_key_hash == [0; 32]
            || self.verifier_program_hash == [0; 32]
            || self.chunk_merkle_root == [0; 32]
        {
            return Err(ProtocolError::IncompleteCommitment);
        }
        Ok(())
    }

    pub fn commitment(&self) -> Result<[u8; 32], ProtocolError> {
        self.validate()?;
        let encoded = bincode::serialize(self).map_err(|_| ProtocolError::Encoding)?;
        Ok(tagged_hash(b"ace/bitvm2/program/v1", &[&encoded]))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransactionTemplate {
    /// Stable semantic name, e.g. `kickoff`, `challenge`, or `disprove/42`.
    pub label: String,
    /// SHA256 of the consensus-serialized transaction with empty witnesses.
    pub template_hash: [u8; 32],
    /// Templates this transaction is allowed to spend.
    pub spends: Vec<u32>,
    /// Relative delay required by the spending path.
    pub csv_blocks: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphManifest {
    pub protocol_version: u16,
    pub network: u8,
    pub vault_version: u32,
    pub setup_id: [u8; 32],
    pub operator_key: [u8; 32],
    pub verifier_set_commitment: [u8; 32],
    /// Commitment to the complete upstream graph JSON, including MuSig2
    /// nonces and partial signatures (not only unsigned transaction bytes).
    pub upstream_graph_commitment: [u8; 32],
    pub program: ProofProgram,
    pub challenge_window_blocks: u32,
    pub response_window_blocks: u32,
    pub transactions: Vec<TransactionTemplate>,
}

/// Canonical transactions exported by the pinned BitVM2 graph compiler.
/// Keeping bytes outside `GraphManifest` lets nodes retain the small manifest
/// while operators/watchers independently reproduce and audit every template.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphArtifact {
    pub graph_id: [u8; 32],
    pub compiler_commit: [u8; 20],
    pub raw_transactions: Vec<Vec<u8>>,
    /// Exact upstream serialization required to reconstruct executable
    /// pre-signed paths. Legacy synthetic fixtures omit it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream_graph_json: Option<Vec<u8>>,
}

/// Commit to the exact upstream `PegOutGraph` JSON bytes. The setup manifest
/// must be built from this value before importing the executable artifact.
pub fn upstream_graph_commitment(json: &[u8]) -> [u8; 32] {
    tagged_hash(b"ace/bitvm2/upstream-graph-json/v1", &[json])
}

impl GraphArtifact {
    /// Import the canonical transaction bytes from the JSON serialization of
    /// the pinned upstream BitVM `PegOutGraph`. Production setup must use this
    /// path; hand-authored transaction bytes are only suitable for unit tests.
    pub fn from_upstream_peg_out_json(
        manifest: &GraphManifest,
        json: &[u8],
    ) -> Result<Self, ProtocolError> {
        let graph: serde_json::Value =
            serde_json::from_slice(json).map_err(|_| ProtocolError::InvalidGraph)?;
        if graph
            .get("n_of_n_presigned")
            .and_then(|value| value.as_bool())
            != Some(true)
        {
            return Err(ProtocolError::IncompleteSetup);
        }
        const FIELDS: [(&str, &str); 15] = [
            ("peg_out_confirm", "peg_out_confirm_transaction"),
            ("assert_initial", "assert_initial_transaction"),
            ("assert_commit_1", "assert_commit_1_transaction"),
            ("assert_commit_2", "assert_commit_2_transaction"),
            ("assert_final", "assert_final_transaction"),
            ("challenge", "challenge_transaction"),
            ("disprove_chain", "disprove_chain_transaction"),
            ("disprove", "disprove_transaction"),
            ("kick_off_1", "kick_off_1_transaction"),
            ("kick_off_2", "kick_off_2_transaction"),
            ("kick_off_timeout", "kick_off_timeout_transaction"),
            ("start_time", "start_time_transaction"),
            ("start_time_timeout", "start_time_timeout_transaction"),
            ("take_1", "take_1_transaction"),
            ("take_2", "take_2_transaction"),
        ];
        if manifest.transactions.len() != FIELDS.len() {
            return Err(ProtocolError::InvalidGraph);
        }
        const PRESIGNED: [&str; 8] = [
            "assert_initial",
            "assert_final",
            "disprove_chain",
            "disprove",
            "kick_off_timeout",
            "start_time_timeout",
            "take_1",
            "take_2",
        ];
        let mut raw_transactions = Vec::with_capacity(FIELDS.len());
        for template in &manifest.transactions {
            let field = FIELDS
                .iter()
                .find_map(|(label, field)| (*label == template.label).then_some(*field))
                .ok_or(ProtocolError::InvalidGraph)?;
            let wrapper = graph.get(field).ok_or(ProtocolError::InvalidGraph)?;
            if PRESIGNED.contains(&template.label.as_str())
                && [
                    "musig2_nonces",
                    "musig2_nonce_signatures",
                    "musig2_signatures",
                ]
                .iter()
                .any(|name| {
                    wrapper
                        .get(name)
                        .and_then(|value| value.as_object())
                        .is_none_or(|entries| entries.is_empty())
                })
            {
                return Err(ProtocolError::IncompleteSetup);
            }
            let raw_hex = wrapper
                .get("tx")
                .and_then(|value| value.as_str())
                .ok_or(ProtocolError::InvalidGraph)?;
            raw_transactions.push(hex::decode(raw_hex).map_err(|_| ProtocolError::InvalidGraph)?);
        }
        let artifact = Self {
            graph_id: manifest.id()?,
            compiler_commit: PINNED_BITVM_COMPILER_COMMIT,
            raw_transactions,
            upstream_graph_json: Some(json.to_vec()),
        };
        artifact.validate(manifest)?;
        Ok(artifact)
    }

    pub fn validate(&self, manifest: &GraphManifest) -> Result<Vec<Transaction>, ProtocolError> {
        if self.graph_id != manifest.id()?
            || self.compiler_commit != PINNED_BITVM_COMPILER_COMMIT
            || self.raw_transactions.len() != manifest.transactions.len()
        {
            return Err(ProtocolError::GraphMismatch);
        }
        let is_upstream = manifest
            .transactions
            .iter()
            .any(|transaction| transaction.label == "kick_off_1");
        if is_upstream {
            let json = self
                .upstream_graph_json
                .as_deref()
                .ok_or(ProtocolError::IncompleteSetup)?;
            if upstream_graph_commitment(json) != manifest.upstream_graph_commitment {
                return Err(ProtocolError::GraphMismatch);
            }
        }
        let mut decoded = Vec::with_capacity(self.raw_transactions.len());
        for (template, raw) in manifest.transactions.iter().zip(&self.raw_transactions) {
            let tx: Transaction =
                deserialize(raw).map_err(|_| ProtocolError::InvalidTransaction)?;
            if serialize(&tx) != *raw
                || tagged_hash(b"ace/bitvm2/tx-template/v1", &[raw]) != template.template_hash
            {
                return Err(ProtocolError::InvalidTransaction);
            }
            decoded.push(tx);
        }
        for (index, (template, tx)) in manifest.transactions.iter().zip(&decoded).enumerate() {
            let actual_internal_parents: Vec<u32> = tx
                .input
                .iter()
                .filter_map(|input| {
                    decoded[..index]
                        .iter()
                        .position(|parent| parent.compute_txid() == input.previous_output.txid)
                        .map(|position| position as u32)
                })
                .collect();
            for parent in &template.spends {
                if !actual_internal_parents.contains(parent) {
                    return Err(ProtocolError::InvalidTransaction);
                }
            }
            if actual_internal_parents
                .iter()
                .any(|parent| !template.spends.contains(parent))
            {
                return Err(ProtocolError::InvalidTransaction);
            }
            if template.csv_blocks > 0
                && !tx.input.iter().any(|input| {
                    let sequence = input.sequence.to_consensus_u32();
                    sequence & (1 << 31) == 0
                        && sequence & (1 << 22) == 0
                        && sequence & 0xffff == template.csv_blocks
                })
            {
                return Err(ProtocolError::InvalidTransaction);
            }
        }
        Ok(decoded)
    }
}

impl GraphManifest {
    pub fn validate(&self) -> Result<(), ProtocolError> {
        if self.protocol_version != PROTOCOL_VERSION {
            return Err(ProtocolError::UnsupportedVersion);
        }
        self.program.validate()?;
        if self.setup_id == [0; 32]
            || self.operator_key == [0; 32]
            || self.verifier_set_commitment == [0; 32]
            || self.upstream_graph_commitment == [0; 32]
            || self.challenge_window_blocks == 0
            || self.response_window_blocks == 0
            || self.transactions.len() < 4
            || self.transactions.len() > MAX_GRAPH_TRANSACTIONS
        {
            return Err(ProtocolError::InvalidGraph);
        }
        let mut labels = BTreeSet::new();
        let mut hashes = BTreeSet::new();
        for (index, tx) in self.transactions.iter().enumerate() {
            if tx.label.is_empty() || tx.label.len() > 96 || tx.template_hash == [0; 32] {
                return Err(ProtocolError::InvalidGraph);
            }
            if !labels.insert(tx.label.as_str()) || !hashes.insert(tx.template_hash) {
                return Err(ProtocolError::InvalidGraph);
            }
            if tx.spends.iter().any(|parent| *parent as usize >= index) {
                return Err(ProtocolError::InvalidGraph);
            }
        }
        let find = |label: &str| {
            self.transactions
                .iter()
                .position(|tx| tx.label == label)
                .map(|index| index as u32)
        };
        if let Some(kickoff) = find("kickoff") {
            // Legacy synthetic fixtures remain readable, but cannot be imported
            // through `from_upstream_peg_out_json` or used for production setup.
            let challenge = find("challenge").ok_or(ProtocolError::InvalidGraph)?;
            let reimburse = find("reimburse").ok_or(ProtocolError::InvalidGraph)?;
            if !self.transactions[challenge as usize]
                .spends
                .contains(&kickoff)
                || !self.transactions[reimburse as usize]
                    .spends
                    .contains(&kickoff)
                || self.transactions[reimburse as usize].csv_blocks < self.challenge_window_blocks
            {
                return Err(ProtocolError::InvalidGraph);
            }
            for chunk in 0..self.program.chunk_count {
                let disprove =
                    find(&format!("disprove/{chunk}")).ok_or(ProtocolError::InvalidGraph)?;
                if !self.transactions[disprove as usize]
                    .spends
                    .contains(&challenge)
                {
                    return Err(ProtocolError::InvalidGraph);
                }
            }
        } else {
            const UPSTREAM_LABELS: [&str; 15] = [
                "peg_out_confirm",
                "assert_initial",
                "assert_commit_1",
                "assert_commit_2",
                "assert_final",
                "challenge",
                "disprove_chain",
                "disprove",
                "kick_off_1",
                "kick_off_2",
                "kick_off_timeout",
                "start_time",
                "start_time_timeout",
                "take_1",
                "take_2",
            ];
            if self.transactions.len() != UPSTREAM_LABELS.len()
                || UPSTREAM_LABELS.iter().any(|label| find(label).is_none())
                || self.transactions[find("kick_off_timeout").unwrap() as usize].csv_blocks == 0
                || self.transactions[find("start_time_timeout").unwrap() as usize].csv_blocks == 0
                || self.transactions[find("take_1").unwrap() as usize].csv_blocks
                    < self.challenge_window_blocks
                || self.transactions[find("take_2").unwrap() as usize].csv_blocks
                    < self.challenge_window_blocks
            {
                return Err(ProtocolError::InvalidGraph);
            }
        }
        Ok(())
    }

    pub fn id(&self) -> Result<[u8; 32], ProtocolError> {
        self.validate()?;
        let encoded = bincode::serialize(self).map_err(|_| ProtocolError::Encoding)?;
        Ok(tagged_hash(b"ace/bitvm2/graph-manifest/v1", &[&encoded]))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReimbursementClaim {
    pub public_inputs: PegOutPublicInputs,
    pub public_inputs_hash: [u8; 32],
    pub proof_hash: [u8; 32],
    pub graph_id: [u8; 32],
    pub operator_bond_sats: u64,
    pub opened_at_bitcoin_height: u32,
    pub challenge_deadline: u32,
    pub response_deadline: Option<u32>,
    pub challenger_key: Option<[u8; 32]>,
    pub challenger_bond_sats: u64,
    pub status: ClaimStatus,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ClaimStatus {
    Open,
    Challenged,
    OperatorProved,
    Disproved,
    OperatorTimedOut,
    Reimbursable,
}

impl ReimbursementClaim {
    pub fn open(
        public_inputs: PegOutPublicInputs,
        proof_hash: [u8; 32],
        graph: &GraphManifest,
        operator_bond_sats: u64,
        bitcoin_height: u32,
    ) -> Result<Self, ProtocolError> {
        let public_inputs_hash = public_inputs.commitment()?;
        let graph_id = graph.id()?;
        if public_inputs.ace_validator_set_commitment != graph.verifier_set_commitment {
            return Err(ProtocolError::ValidatorSetMismatch);
        }
        if public_inputs.bitcoin_network != graph.network {
            return Err(ProtocolError::InvalidGraph);
        }
        if proof_hash == [0; 32] || operator_bond_sats < public_inputs.gross_amount_sats {
            return Err(ProtocolError::InsufficientBond);
        }
        if bitcoin_height < public_inputs.operator_payout_block_height {
            return Err(ProtocolError::InvalidTransition);
        }
        let challenge_deadline = bitcoin_height
            .checked_add(graph.challenge_window_blocks)
            .ok_or(ProtocolError::HeightOverflow)?;
        Ok(Self {
            public_inputs,
            public_inputs_hash,
            proof_hash,
            graph_id,
            operator_bond_sats,
            opened_at_bitcoin_height: bitcoin_height,
            challenge_deadline,
            response_deadline: None,
            challenger_key: None,
            challenger_bond_sats: 0,
            status: ClaimStatus::Open,
        })
    }

    pub fn challenge(
        &mut self,
        graph: &GraphManifest,
        bitcoin_height: u32,
        challenger_key: [u8; 32],
        challenger_bond_sats: u64,
    ) -> Result<(), ProtocolError> {
        self.assert_graph(graph)?;
        if self.status != ClaimStatus::Open || bitcoin_height > self.challenge_deadline {
            return Err(ProtocolError::InvalidTransition);
        }
        if challenger_key == [0; 32] || challenger_bond_sats == 0 {
            return Err(ProtocolError::InsufficientBond);
        }
        self.response_deadline = Some(
            bitcoin_height
                .checked_add(graph.response_window_blocks)
                .ok_or(ProtocolError::HeightOverflow)?,
        );
        self.challenger_key = Some(challenger_key);
        self.challenger_bond_sats = challenger_bond_sats;
        self.status = ClaimStatus::Challenged;
        Ok(())
    }

    /// Records a Bitcoin-adjudicated outcome.  Callers must supply the
    /// confirmed transaction template hash, not a local boolean verdict.
    pub fn record_adjudication(
        &mut self,
        graph: &GraphManifest,
        confirmed_template_hash: [u8; 32],
    ) -> Result<(), ProtocolError> {
        self.assert_graph(graph)?;
        if self.status != ClaimStatus::Challenged {
            return Err(ProtocolError::InvalidTransition);
        }
        let label = graph
            .transactions
            .iter()
            .find(|tx| tx.template_hash == confirmed_template_hash)
            .map(|tx| tx.label.as_str())
            .ok_or(ProtocolError::UnknownTransaction)?;
        if label == "reimburse" || label == "take_1" || label == "take_2" {
            self.status = ClaimStatus::OperatorProved;
        } else if label.starts_with("disprove/")
            || label == "disprove"
            || label == "disprove_chain"
            || label == "kick_off_timeout"
            || label == "start_time_timeout"
        {
            self.status = ClaimStatus::Disproved;
        } else {
            return Err(ProtocolError::InvalidTransition);
        }
        Ok(())
    }

    pub fn record_operator_timeout(&mut self, bitcoin_height: u32) -> Result<(), ProtocolError> {
        if self.status != ClaimStatus::Challenged
            || bitcoin_height
                <= self
                    .response_deadline
                    .ok_or(ProtocolError::InvalidTransition)?
        {
            return Err(ProtocolError::InvalidTransition);
        }
        self.status = ClaimStatus::OperatorTimedOut;
        Ok(())
    }

    pub fn mature_unchallenged(&mut self, bitcoin_height: u32) -> Result<(), ProtocolError> {
        if self.status != ClaimStatus::Open || bitcoin_height <= self.challenge_deadline {
            return Err(ProtocolError::InvalidTransition);
        }
        self.status = ClaimStatus::Reimbursable;
        Ok(())
    }

    fn assert_graph(&self, graph: &GraphManifest) -> Result<(), ProtocolError> {
        if graph.id()? != self.graph_id {
            return Err(ProtocolError::GraphMismatch);
        }
        Ok(())
    }

    pub fn id(&self) -> Result<[u8; 32], ProtocolError> {
        Ok(tagged_hash(
            b"ace/bitvm2/reimbursement-claim/v1",
            &[&self.public_inputs_hash, &self.proof_hash, &self.graph_id],
        ))
    }
}

/// Replay protection shared by operators and independent watchers. A Bitcoin
/// payout outpoint and an ACE withdrawal may each back at most one claim,
/// regardless of graph or operator identity.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ClaimRegistry {
    claims: BTreeMap<[u8; 32], ReimbursementClaim>,
    withdrawal_ids: BTreeSet<(u32, u64)>,
    payout_outpoints: BTreeSet<([u8; 32], u32)>,
}

/// The registry serializes as the ordered list of claims; the replay-protection
/// indexes are rebuilt on load, so a persisted registry that no longer enforces
/// uniqueness fails to deserialize instead of silently dropping the guard.
impl Serialize for ClaimRegistry {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(self.claims.values())
    }
}

impl<'de> Deserialize<'de> for ClaimRegistry {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let claims = Vec::<ReimbursementClaim>::deserialize(deserializer)?;
        let mut registry = Self::default();
        for claim in claims {
            registry.insert(claim).map_err(serde::de::Error::custom)?;
        }
        Ok(registry)
    }
}

impl ClaimRegistry {
    pub fn insert(&mut self, claim: ReimbursementClaim) -> Result<[u8; 32], ProtocolError> {
        let id = claim.id()?;
        let withdrawal = (
            claim.public_inputs.ace_chain_id,
            claim.public_inputs.withdrawal_id,
        );
        let payout = (
            claim.public_inputs.operator_payout_txid,
            claim.public_inputs.operator_payout_vout,
        );
        if self.claims.contains_key(&id)
            || self.withdrawal_ids.contains(&withdrawal)
            || self.payout_outpoints.contains(&payout)
        {
            return Err(ProtocolError::DuplicateClaim);
        }
        self.withdrawal_ids.insert(withdrawal);
        self.payout_outpoints.insert(payout);
        self.claims.insert(id, claim);
        Ok(id)
    }

    pub fn get(&self, id: &[u8; 32]) -> Option<&ReimbursementClaim> {
        self.claims.get(id)
    }

    pub fn get_mut(&mut self, id: &[u8; 32]) -> Option<&mut ReimbursementClaim> {
        self.claims.get_mut(id)
    }

    pub fn len(&self) -> usize {
        self.claims.len()
    }

    pub fn is_empty(&self) -> bool {
        self.claims.is_empty()
    }
}

/// The reviewed upstream BitVM2 toolchain pin, compiled into every binary that
/// can open a claim so the gate cannot be bypassed by editing a file at runtime.
const PINNED_TOOLCHAIN_LOCK: &str = include_str!("../bitvm2-toolchain.lock");

/// Parsed `bitvm2-toolchain.lock`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolchainLock {
    pub repository: String,
    pub commit: [u8; 20],
    /// False for every reviewed developer-preview pin so far. While false, no
    /// claim may be opened in production mode.
    pub production_allowed: bool,
}

impl ToolchainLock {
    /// Parse the `key=value` lock format, ignoring `#` comments.
    pub fn parse(text: &str) -> Result<Self, ProtocolError> {
        let mut repository = None;
        let mut commit = None;
        let mut production_allowed = None;
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((key, value)) = line.split_once('=') else {
                return Err(ProtocolError::InvalidToolchainLock);
            };
            match key.trim() {
                "repository" => repository = Some(value.trim().to_string()),
                "commit" => {
                    let bytes: [u8; 20] = hex::decode(value.trim())
                        .map_err(|_| ProtocolError::InvalidToolchainLock)?
                        .try_into()
                        .map_err(|_| ProtocolError::InvalidToolchainLock)?;
                    commit = Some(bytes);
                }
                "production_allowed" => {
                    production_allowed = Some(match value.trim() {
                        "true" => true,
                        "false" => false,
                        _ => return Err(ProtocolError::InvalidToolchainLock),
                    });
                }
                _ => {}
            }
        }
        let commit = commit.ok_or(ProtocolError::InvalidToolchainLock)?;
        if commit != PINNED_BITVM_COMPILER_COMMIT {
            return Err(ProtocolError::InvalidToolchainLock);
        }
        Ok(Self {
            repository: repository.ok_or(ProtocolError::InvalidToolchainLock)?,
            commit,
            // A lock without the field is treated as "not cleared for production".
            production_allowed: production_allowed.unwrap_or(false),
        })
    }

    /// The compiled-in pin for the audited compiler commit.
    pub fn pinned() -> Self {
        Self::parse(PINNED_TOOLCHAIN_LOCK).expect("the compiled-in toolchain lock must parse")
    }
}

/// Which deployment the operator claims to be running against.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClaimMode {
    /// Isolated developer-preview vault. Never holds user funds.
    DeveloperPreview,
    /// Production vault. Refused while the pinned toolchain says
    /// `production_allowed=false`.
    Production,
}

/// Everything a claim must satisfy beyond the graph and the statement itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClaimSecurityPolicy {
    pub mode: ClaimMode,
    /// The validator snapshot and vault version this deployment is bound to.
    pub epoch: ValidatorSetEpoch,
    /// Bitcoin confirmations required, payout block inclusive.
    pub min_confirmations: u32,
    /// When set, a claim may only be opened together with proof-of-work depth
    /// evidence for the payout block. Validator attestation still supplies the
    /// canonical-chain statement; this adds the work the attested span carries.
    pub require_depth_evidence: bool,
    /// When set, the predecessor vault stops opening claims at the announced
    /// freeze height.
    pub handoff: Option<SuccessorVaultAnnouncement>,
}

impl ClaimSecurityPolicy {
    /// Developer-preview policy: pinned epoch, attested depth, no proof-of-work
    /// evidence required. This is what the isolated preview vault runs with.
    pub fn developer_preview(epoch: ValidatorSetEpoch) -> Self {
        Self {
            mode: ClaimMode::DeveloperPreview,
            epoch,
            min_confirmations: ace_runtime::types::finality::MIN_BTC_PAYOUT_CONFIRMATIONS,
            require_depth_evidence: false,
            handoff: None,
        }
    }

    /// The policy a production vault would have to run with: proof-of-work
    /// depth evidence in addition to the attested anchor. It is still refused
    /// while the pinned toolchain forbids production.
    pub fn production(epoch: ValidatorSetEpoch) -> Self {
        Self {
            mode: ClaimMode::Production,
            epoch,
            min_confirmations: ace_runtime::types::finality::MIN_BTC_PAYOUT_CONFIRMATIONS,
            require_depth_evidence: true,
            handoff: None,
        }
    }
}

/// When `ACE_BITVM_REQUIRE_DEPTH=1`, developer-preview claims must carry
/// `BitcoinDepthEvidence` just like production would.
pub fn apply_optional_depth_requirement(policy: &mut ClaimSecurityPolicy) {
    if std::env::var("ACE_BITVM_REQUIRE_DEPTH").as_deref() == Ok("1") {
        policy.require_depth_evidence = true;
    }
}

/// Open one reimbursement claim through the shared replay-protection registry.
///
/// This is the only helper operators and watchers should use. In order, it
/// applies the pinned-toolchain production gate, the pinned validator-set
/// epoch and vault version, any announced vault freeze, and the configured
/// Bitcoin depth requirement — all before the registry is touched, so a
/// refused claim records nothing.
pub fn open_reimbursement_claim(
    registry: &mut ClaimRegistry,
    lock: &ToolchainLock,
    policy: &ClaimSecurityPolicy,
    public_inputs: PegOutPublicInputs,
    proof_hash: [u8; 32],
    graph: &GraphManifest,
    operator_bond_sats: u64,
    bitcoin_height: u32,
    depth_evidence: Option<&BitcoinDepthEvidence>,
) -> Result<[u8; 32], ProtocolError> {
    if policy.mode == ClaimMode::Production && !lock.production_allowed {
        return Err(ProtocolError::ProductionDisallowed);
    }
    policy.epoch.bind(graph)?;
    if public_inputs.ace_validator_set_commitment != policy.epoch.commitment {
        return Err(ProtocolError::ValidatorSetMismatch);
    }
    if let Some(handoff) = &policy.handoff {
        handoff.validate()?;
        if handoff.predecessor.epoch != policy.epoch.epoch
            || handoff.predecessor.commitment != policy.epoch.commitment
        {
            return Err(ProtocolError::InvalidHandoff);
        }
        if handoff.is_frozen_at(bitcoin_height) {
            return Err(ProtocolError::VaultFrozen);
        }
    }
    match (policy.require_depth_evidence, depth_evidence) {
        (true, None) => return Err(ProtocolError::MissingDepthEvidence),
        (_, Some(evidence)) => {
            evidence.verify(&public_inputs, policy.min_confirmations)?;
        }
        (false, None) => {}
    }
    let claim = ReimbursementClaim::open(
        public_inputs,
        proof_hash,
        graph,
        operator_bond_sats,
        bitcoin_height,
    )?;
    registry.insert(claim)
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ProtocolError {
    #[error("unsupported protocol version")]
    UnsupportedVersion,
    #[error("unsupported proof system")]
    UnsupportedProofSystem,
    #[error("invalid amount")]
    InvalidAmount,
    #[error("required commitment is zero")]
    IncompleteCommitment,
    #[error("invalid BitVM transaction graph")]
    InvalidGraph,
    #[error("bond is below the amount at risk")]
    InsufficientBond,
    #[error("invalid state transition")]
    InvalidTransition,
    #[error("Bitcoin height overflow")]
    HeightOverflow,
    #[error("graph commitment mismatch")]
    GraphMismatch,
    #[error("transaction is not committed by the graph")]
    UnknownTransaction,
    #[error("transaction graph artifact is invalid")]
    InvalidTransaction,
    #[error("withdrawal or operator payout already backs another claim")]
    DuplicateClaim,
    #[error("canonical encoding failed")]
    Encoding,
    #[error("invalid ACE state membership proof")]
    InvalidStateProof,
    #[error("invalid ACE withdrawal authorization")]
    InvalidAuthorization,
    #[error("invalid ACE transaction Merkle proof")]
    InvalidMerkleProof,
    #[error("invalid ACE finality certificate")]
    InvalidFinality,
    #[error("invalid ACE Bitcoin accumulator transition")]
    InvalidStateTransition,
    #[error("invalid or non-isolated BitVM vault")]
    InvalidVault,
    #[error("claim validator set is not the one committed by the graph setup")]
    ValidatorSetMismatch,
    #[error("validator-set epoch is incomplete")]
    InvalidValidatorSetEpoch,
    #[error(
        "live validator set no longer matches the pinned epoch; the vault version must be retired"
    )]
    ValidatorSetRotated,
    #[error("successor vault announcement is not a valid hand-off")]
    InvalidHandoff,
    #[error("vault is frozen for hand-off to its successor version")]
    VaultFrozen,
    #[error("unsupported Bitcoin network byte")]
    UnsupportedBitcoinNetwork,
    #[error("Bitcoin depth evidence is missing, malformed, or does not describe the payout block")]
    InvalidDepthEvidence,
    #[error("Bitcoin depth evidence header does not meet its own proof-of-work target")]
    InsufficientDepthWork,
    #[error("Bitcoin depth evidence is shallower than the required confirmation depth")]
    InsufficientDepthEvidence,
    #[error("Bitcoin depth evidence does not contain the validator-attested anchor")]
    DepthEvidenceAnchorMismatch,
    #[error("policy requires Bitcoin proof-of-work depth evidence, none was supplied")]
    MissingDepthEvidence,
    #[error("Bitcoin depth evidence disagrees with the ACE Bitcoin light client")]
    LightClientMismatch,
    #[error("arithmetic overflow")]
    Overflow,
    #[error("BitVM graph setup has not collected every required pre-signature")]
    IncompleteSetup,
    #[error("BitVM toolchain lock is missing, malformed, or pins another compiler commit")]
    InvalidToolchainLock,
    #[error("pinned BitVM toolchain is not cleared for production (production_allowed=false)")]
    ProductionDisallowed,
}

#[cfg(test)]
mod tests {
    use super::*;
    use ace_model::account::Account;
    use ace_runtime::crypto::sig_algo::TaggedPubkey;
    use ace_runtime::types::attestation::{Attestation, Domain};
    use ace_runtime::types::transaction::Transaction as RuntimeTransaction;
    use bitcoin::absolute::LockTime;
    use bitcoin::hashes::Hash as _;
    use bitcoin::transaction::Version;
    use bitcoin::{Amount, OutPoint, ScriptBuf, Sequence, TxIn, TxOut, Witness};
    use ed25519_dalek::{Signer, SigningKey};

    fn inputs() -> PegOutPublicInputs {
        PegOutPublicInputs {
            protocol_version: PROTOCOL_VERSION,
            ace_chain_id: 7,
            bitcoin_network: 3,
            ace_height: 42,
            ace_block_hash: [1; 32],
            ace_finality_certificate_hash: [23; 32],
            ace_validator_set_commitment: [24; 32],
            bridge_account_id: *ace_defi::bridge_authority_id().as_bytes(),
            pre_state_root: [2; 32],
            post_state_root: [3; 32],
            withdrawal_id: 9,
            withdrawal_record_hash: [4; 32],
            recipient_script_hash: [5; 32],
            gross_amount_sats: 50_000,
            operator_payout_txid: [6; 32],
            operator_payout_vout: 0,
            operator_payout_sats: 49_000,
            operator_payout_block_hash: [20; 32],
            operator_payout_block_height: 90,
            operator_payout_tx_index: 0,
            data_availability_commitment: [7; 32],
            ace_tx_count: 1,
        }
    }

    fn graph() -> GraphManifest {
        let raws = graph_transactions();
        GraphManifest {
            protocol_version: PROTOCOL_VERSION,
            network: 3,
            vault_version: 2,
            setup_id: [8; 32],
            operator_key: [9; 32],
            verifier_set_commitment: [24; 32],
            upstream_graph_commitment: [25; 32],
            program: ProofProgram {
                proof_system: GROTH16_BN254,
                verifying_key_hash: [11; 32],
                verifier_program_hash: [12; 32],
                chunk_count: 1,
                chunk_merkle_root: [13; 32],
            },
            challenge_window_blocks: 144,
            response_window_blocks: 12,
            transactions: vec![
                TransactionTemplate {
                    label: "kickoff".into(),
                    template_hash: tagged_hash(b"ace/bitvm2/tx-template/v1", &[&raws[0]]),
                    spends: vec![],
                    csv_blocks: 0,
                },
                TransactionTemplate {
                    label: "challenge".into(),
                    template_hash: tagged_hash(b"ace/bitvm2/tx-template/v1", &[&raws[1]]),
                    spends: vec![0],
                    csv_blocks: 0,
                },
                TransactionTemplate {
                    label: "disprove/0".into(),
                    template_hash: tagged_hash(b"ace/bitvm2/tx-template/v1", &[&raws[2]]),
                    spends: vec![1],
                    csv_blocks: 0,
                },
                TransactionTemplate {
                    label: "reimburse".into(),
                    template_hash: tagged_hash(b"ace/bitvm2/tx-template/v1", &[&raws[3]]),
                    spends: vec![0],
                    csv_blocks: 144,
                },
            ],
        }
    }

    fn graph_transactions() -> Vec<Vec<u8>> {
        let external = bitcoin::Txid::from_byte_array([21; 32]);
        let make = |previous_output: OutPoint, value| Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output,
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(value),
                script_pubkey: ScriptBuf::new(),
            }],
        };
        let kickoff = make(OutPoint::new(external, 0), 10_000);
        let challenge = make(OutPoint::new(kickoff.compute_txid(), 0), 9_000);
        let disprove = make(OutPoint::new(challenge.compute_txid(), 0), 8_000);
        let mut reimburse = make(OutPoint::new(kickoff.compute_txid(), 0), 8_500);
        reimburse.input[0].sequence = Sequence::from_height(144);
        vec![kickoff, challenge, disprove, reimburse]
            .into_iter()
            .map(|tx| serialize(&tx))
            .collect()
    }

    #[test]
    fn public_inputs_bind_operator_payment_and_state_transition() {
        let first = inputs().commitment().unwrap();
        let mut changed = inputs();
        changed.operator_payout_vout = 1;
        assert_ne!(first, changed.commitment().unwrap());
        changed = inputs();
        changed.pre_state_root = changed.post_state_root;
        assert_eq!(
            changed.commitment(),
            Err(ProtocolError::IncompleteCommitment)
        );
    }

    #[test]
    fn claim_rejects_operator_selected_validator_set() {
        let graph = graph();
        let mut public = inputs();
        public.ace_validator_set_commitment = [99; 32];
        assert_eq!(
            ReimbursementClaim::open(public, [1; 32], &graph, 50_000, 100),
            Err(ProtocolError::ValidatorSetMismatch)
        );
    }

    #[test]
    fn graph_rejects_forward_edges_and_missing_disprove_path() {
        let mut bad = graph();
        bad.transactions[0].spends = vec![1];
        assert_eq!(bad.id(), Err(ProtocolError::InvalidGraph));
        bad = graph();
        bad.transactions[2].label = "assert".into();
        assert_eq!(bad.id(), Err(ProtocolError::InvalidGraph));
    }

    #[test]
    fn upstream_graph_import_rejects_incomplete_presigning() {
        let error =
            GraphArtifact::from_upstream_peg_out_json(&graph(), br#"{"n_of_n_presigned":false}"#)
                .unwrap_err();
        assert_eq!(error, ProtocolError::IncompleteSetup);
    }

    #[test]
    fn upstream_graph_commitment_binds_exact_serialization() {
        let json = br#"{"n_of_n_presigned":true}"#;
        assert_eq!(
            upstream_graph_commitment(json),
            upstream_graph_commitment(json)
        );
        assert_ne!(
            upstream_graph_commitment(json),
            upstream_graph_commitment(br#"{ "n_of_n_presigned": true }"#)
        );
    }

    #[test]
    fn bitvm_vault_is_graph_bound_and_rejects_frost_imports() {
        let graph = graph();
        let vault = BitVmVaultDescriptor {
            version: graph.vault_version,
            network: graph.network,
            script_pubkey: vec![0x51, 0x20, 1],
            setup_id: graph.setup_id,
            graph_id: graph.id().unwrap(),
            program_commitment: graph.program.commitment().unwrap(),
            max_collateral_sats: 100_000,
            activation_height: 200,
        };
        vault.validate(&graph).unwrap();
        let mut utxo = BitVmVaultUtxo {
            txid: [77; 32],
            vout: 0,
            value_sats: 50_000,
            vault_version: vault.version,
            imported_from_frost_vault: false,
        };
        utxo.validate(&vault).unwrap();
        utxo.imported_from_frost_vault = true;
        assert_eq!(utxo.validate(&vault), Err(ProtocolError::InvalidVault));
    }

    #[test]
    fn permissionless_challenge_is_bound_to_graph_adjudication() {
        let graph = graph();
        let mut claim = ReimbursementClaim::open(inputs(), [18; 32], &graph, 50_000, 100).unwrap();
        claim.challenge(&graph, 120, [19; 32], 1_000).unwrap();
        assert_eq!(claim.status, ClaimStatus::Challenged);
        assert_eq!(
            claim.record_adjudication(&graph, [99; 32]),
            Err(ProtocolError::UnknownTransaction)
        );
        claim
            .record_adjudication(&graph, graph.transactions[2].template_hash)
            .unwrap();
        assert_eq!(claim.status, ClaimStatus::Disproved);
    }

    #[test]
    fn artifact_bytes_must_match_manifest_and_declared_edges() {
        let graph = graph();
        let artifact = GraphArtifact {
            graph_id: graph.id().unwrap(),
            compiler_commit: PINNED_BITVM_COMPILER_COMMIT,
            raw_transactions: graph_transactions(),
            upstream_graph_json: None,
        };
        assert_eq!(artifact.validate(&graph).unwrap().len(), 4);

        let mut tampered = artifact.clone();
        tampered.raw_transactions[1][0] ^= 1;
        assert_eq!(
            tampered.validate(&graph),
            Err(ProtocolError::InvalidTransaction)
        );
        let mut wrong_edge = graph;
        let mut wrong_raws = graph_transactions();
        let mut wrong_tx: Transaction = deserialize(&wrong_raws[3]).unwrap();
        wrong_tx.input[0].previous_output.txid = bitcoin::Txid::from_byte_array([30; 32]);
        wrong_raws[3] = serialize(&wrong_tx);
        wrong_edge.transactions[3].template_hash =
            tagged_hash(b"ace/bitvm2/tx-template/v1", &[&wrong_raws[3]]);
        let artifact = GraphArtifact {
            graph_id: wrong_edge.id().unwrap(),
            compiler_commit: PINNED_BITVM_COMPILER_COMMIT,
            raw_transactions: wrong_raws,
            upstream_graph_json: None,
        };
        assert_eq!(
            artifact.validate(&wrong_edge),
            Err(ProtocolError::InvalidTransaction)
        );
    }

    #[test]
    fn operator_timeout_and_unchallenged_maturity_are_strict() {
        let graph = graph();
        let mut challenged =
            ReimbursementClaim::open(inputs(), [18; 32], &graph, 50_000, 100).unwrap();
        challenged.challenge(&graph, 120, [19; 32], 1_000).unwrap();
        assert!(challenged.record_operator_timeout(132).is_err());
        challenged.record_operator_timeout(133).unwrap();
        assert_eq!(challenged.status, ClaimStatus::OperatorTimedOut);

        let mut clean = ReimbursementClaim::open(inputs(), [18; 32], &graph, 50_000, 100).unwrap();
        assert!(clean.mature_unchallenged(244).is_err());
        clean.mature_unchallenged(245).unwrap();
        assert_eq!(clean.status, ClaimStatus::Reimbursable);
    }

    #[test]
    fn registry_prevents_withdrawal_and_payout_reimbursement_replay() {
        let graph = graph();
        let claim = ReimbursementClaim::open(inputs(), [18; 32], &graph, 50_000, 100).unwrap();
        let mut registry = ClaimRegistry::default();
        registry.insert(claim.clone()).unwrap();
        assert_eq!(registry.insert(claim), Err(ProtocolError::DuplicateClaim));

        let mut reused_payout = inputs();
        reused_payout.withdrawal_id += 1;
        reused_payout.withdrawal_record_hash = [25; 32];
        let claim = ReimbursementClaim::open(reused_payout, [26; 32], &graph, 50_000, 100).unwrap();
        assert_eq!(registry.insert(claim), Err(ProtocolError::DuplicateClaim));
    }

    #[test]
    fn pinned_toolchain_lock_is_not_cleared_for_production() {
        let lock = ToolchainLock::pinned();
        assert_eq!(lock.commit, PINNED_BITVM_COMPILER_COMMIT);
        assert!(
            !lock.production_allowed,
            "clearing production requires the release gates in docs/btc-L2-bitvm2.md"
        );
        assert_eq!(
            ToolchainLock::parse("commit=00\nrepository=x\n"),
            Err(ProtocolError::InvalidToolchainLock)
        );
        assert_eq!(
            ToolchainLock::parse("repository=x\ncommit=7d1ca3660cac08aab62e76f3aa4daec0d7403ecc\nproduction_allowed=maybe\n"),
            Err(ProtocolError::InvalidToolchainLock)
        );
        // A lock that simply omits the field is not a production clearance.
        assert!(
            !ToolchainLock::parse(
                "repository=x\ncommit=7d1ca3660cac08aab62e76f3aa4daec0d7403ecc\n"
            )
            .unwrap()
            .production_allowed
        );
    }

    fn epoch(graph: &GraphManifest) -> ValidatorSetEpoch {
        ValidatorSetEpoch {
            epoch: 0,
            commitment: graph.verifier_set_commitment,
            vault_version: graph.vault_version,
        }
    }

    #[test]
    fn claim_helper_refuses_production_and_survives_registry_round_trip() {
        let graph = graph();
        let lock = ToolchainLock::pinned();
        let policy = ClaimSecurityPolicy::developer_preview(epoch(&graph));
        let mut registry = ClaimRegistry::default();

        assert_eq!(
            open_reimbursement_claim(
                &mut registry,
                &lock,
                &ClaimSecurityPolicy::production(epoch(&graph)),
                inputs(),
                [18; 32],
                &graph,
                50_000,
                100,
                None,
            ),
            Err(ProtocolError::ProductionDisallowed)
        );
        // The refusal must not have recorded anything.
        assert!(registry.is_empty());

        let id = open_reimbursement_claim(
            &mut registry,
            &lock,
            &policy,
            inputs(),
            [18; 32],
            &graph,
            50_000,
            100,
            None,
        )
        .unwrap();
        assert_eq!(registry.len(), 1);
        assert_eq!(registry.get(&id).unwrap().status, ClaimStatus::Open);

        // Replay protection has to persist: an operator that reloads the
        // registry from disk between invocations must still refuse the payout.
        let encoded = serde_json::to_vec(&registry).unwrap();
        let mut reloaded: ClaimRegistry = serde_json::from_slice(&encoded).unwrap();
        assert_eq!(reloaded, registry);
        assert_eq!(
            open_reimbursement_claim(
                &mut reloaded,
                &lock,
                &policy,
                inputs(),
                [18; 32],
                &graph,
                50_000,
                140,
                None,
            ),
            Err(ProtocolError::DuplicateClaim)
        );
        assert_eq!(reloaded.len(), 1);
    }

    #[test]
    fn v2_statements_and_graphs_cannot_authorize_v3_claims() {
        let mut legacy_inputs = inputs();
        let mut legacy_graph = graph();
        legacy_inputs.protocol_version = 2;
        legacy_graph.protocol_version = 2;
        assert_eq!(
            legacy_inputs.commitment(),
            Err(ProtocolError::UnsupportedVersion)
        );
        assert_eq!(
            legacy_graph.validate(),
            Err(ProtocolError::UnsupportedVersion)
        );
    }

    #[test]
    fn claim_is_refused_when_the_pinned_epoch_does_not_match_the_graph() {
        let graph = graph();
        let lock = ToolchainLock::pinned();
        let mut registry = ClaimRegistry::default();

        // A rotated validator snapshot: same vault version, different set.
        let mut rotated = epoch(&graph);
        rotated.commitment = [77; 32];
        assert_eq!(
            open_reimbursement_claim(
                &mut registry,
                &lock,
                &ClaimSecurityPolicy::developer_preview(rotated),
                inputs(),
                [18; 32],
                &graph,
                50_000,
                100,
                None,
            ),
            Err(ProtocolError::ValidatorSetMismatch)
        );

        // A new vault version that the graph was not set up for.
        let mut wrong_vault = epoch(&graph);
        wrong_vault.vault_version += 1;
        assert_eq!(
            open_reimbursement_claim(
                &mut registry,
                &lock,
                &ClaimSecurityPolicy::developer_preview(wrong_vault),
                inputs(),
                [18; 32],
                &graph,
                50_000,
                100,
                None,
            ),
            Err(ProtocolError::ValidatorSetMismatch)
        );
        assert!(registry.is_empty());

        // And the live-set guard nodes use before signing anything.
        assert_eq!(
            epoch(&graph).assert_live_commitment([78; 32]),
            Err(ProtocolError::ValidatorSetRotated)
        );
        epoch(&graph)
            .assert_live_commitment(graph.verifier_set_commitment)
            .unwrap();
    }

    #[test]
    fn bitvm_validator_set_commitment_matches_the_runtime_helper() {
        use ace_runtime::types::finality::{
            btc_bitvm_validator_set_commitment, BtcHardFinalityValidator,
        };

        let keys = [[61u8; 32], [62; 32]];
        let witness = FinalityWitness {
            runtime_finality_certificate_hash: [23; 32],
            validators: keys
                .iter()
                .enumerate()
                .map(|(index, seed)| FinalityValidator {
                    id: [index as u8 + 1; 32],
                    stake: index as u64 + 1,
                    signing_pubkey: TaggedPubkey::ed25519(*seed),
                })
                .collect(),
            precommits: Vec::new(),
        };
        let runtime: Vec<_> = keys
            .iter()
            .enumerate()
            .map(|(index, seed)| BtcHardFinalityValidator {
                id: [index as u8 + 1; 32],
                stake: index as u64 + 1,
                signing_pubkey: TaggedPubkey::ed25519(*seed),
            })
            .collect();
        assert_eq!(
            witness.validator_set_commitment().unwrap(),
            btc_bitvm_validator_set_commitment(&runtime),
            "a node must be able to compare its live set against a graph pin \
             without linking the BitVM crates"
        );
    }

    #[test]
    fn successor_announcement_only_describes_a_withdraw_and_redeposit_handoff() {
        let graph = graph();
        let mut successor_graph = graph.clone();
        successor_graph.vault_version = graph.vault_version + 1;
        successor_graph.setup_id = [66; 32];
        successor_graph.verifier_set_commitment = [67; 32];
        let announcement = SuccessorVaultAnnouncement {
            predecessor: epoch(&graph),
            successor: ValidatorSetEpoch {
                epoch: 1,
                commitment: successor_graph.verifier_set_commitment,
                vault_version: successor_graph.vault_version,
            },
            freeze_at_bitcoin_height: 900_000,
            successor_setup_id: successor_graph.setup_id,
            successor_graph_id: successor_graph.id().unwrap(),
            migrates_existing_utxos: false,
        };
        announcement.validate().unwrap();
        announcement.bind_successor(&successor_graph).unwrap();
        assert!(!announcement.is_frozen_at(899_999));
        assert!(announcement.is_frozen_at(900_000));

        // No announcement may claim to move collateral in place.
        let mut migrating = announcement.clone();
        migrating.migrates_existing_utxos = true;
        assert_eq!(migrating.validate(), Err(ProtocolError::InvalidHandoff));

        // The successor must be a strictly newer vault version and a
        // different validator snapshot, one epoch later.
        let mut reused_vault = announcement.clone();
        reused_vault.successor.vault_version = graph.vault_version;
        assert_eq!(reused_vault.validate(), Err(ProtocolError::InvalidHandoff));
        let mut same_set = announcement.clone();
        same_set.successor.commitment = announcement.predecessor.commitment;
        assert_eq!(same_set.validate(), Err(ProtocolError::InvalidHandoff));
        let mut skipped = announcement;
        skipped.successor.epoch = 5;
        assert_eq!(skipped.validate(), Err(ProtocolError::InvalidHandoff));
    }

    #[test]
    fn a_frozen_vault_opens_no_further_claims() {
        let graph = graph();
        let mut successor_graph = graph.clone();
        successor_graph.vault_version = graph.vault_version + 1;
        successor_graph.setup_id = [66; 32];
        successor_graph.verifier_set_commitment = [67; 32];
        let mut policy = ClaimSecurityPolicy::developer_preview(epoch(&graph));
        policy.handoff = Some(SuccessorVaultAnnouncement {
            predecessor: epoch(&graph),
            successor: ValidatorSetEpoch {
                epoch: 1,
                commitment: successor_graph.verifier_set_commitment,
                vault_version: successor_graph.vault_version,
            },
            freeze_at_bitcoin_height: 100,
            successor_setup_id: successor_graph.setup_id,
            successor_graph_id: successor_graph.id().unwrap(),
            migrates_existing_utxos: false,
        });
        let mut registry = ClaimRegistry::default();
        assert_eq!(
            open_reimbursement_claim(
                &mut registry,
                &ToolchainLock::pinned(),
                &policy,
                inputs(),
                [18; 32],
                &graph,
                50_000,
                100,
                None,
            ),
            Err(ProtocolError::VaultFrozen)
        );
        // Before the freeze height the predecessor still works.
        open_reimbursement_claim(
            &mut registry,
            &ToolchainLock::pinned(),
            &policy,
            inputs(),
            [18; 32],
            &graph,
            50_000,
            99,
            None,
        )
        .unwrap();
    }

    /// Regtest headers are cheap to mine, so tests exercise the real
    /// proof-of-work path instead of stubbing it out.
    fn mine(parent: &bitcoin::block::Header, salt: u8) -> bitcoin::block::Header {
        let mut header = bitcoin::block::Header {
            version: bitcoin::block::Version::ONE,
            prev_blockhash: parent.block_hash(),
            merkle_root: bitcoin::hash_types::TxMerkleNode::from_byte_array([salt; 32]),
            time: parent.time + 600,
            bits: parent.bits,
            nonce: 0,
        };
        while header.validate_pow(header.target()).is_err() {
            header.nonce = header.nonce.checked_add(1).expect("regtest nonce space");
        }
        header
    }

    fn regtest_chain(len: usize) -> Vec<bitcoin::block::Header> {
        let mut chain = vec![bitcoin::constants::genesis_block(bitcoin::Network::Regtest).header];
        for index in 1..=len {
            let parent = chain[index - 1];
            chain.push(mine(&parent, index as u8));
        }
        chain
    }

    const REGTEST_NETWORK_BYTE: u8 = 4;

    /// Public inputs whose payout block is `chain[payout_index]`.
    fn depth_inputs(chain: &[bitcoin::block::Header], payout_index: usize) -> PegOutPublicInputs {
        let mut public = inputs();
        public.bitcoin_network = REGTEST_NETWORK_BYTE;
        public.operator_payout_block_hash = chain[payout_index].block_hash().to_byte_array();
        public.operator_payout_block_height = payout_index as u32;
        public
    }

    fn depth_evidence(
        chain: &[bitcoin::block::Header],
        payout_index: usize,
        span: usize,
    ) -> BitcoinDepthEvidence {
        BitcoinDepthEvidence {
            bitcoin_network: REGTEST_NETWORK_BYTE,
            payout_header: serialize(&chain[payout_index]),
            descendant_headers: chain[payout_index + 1..payout_index + span]
                .iter()
                .map(|header| serialize(header))
                .collect(),
        }
    }

    #[test]
    fn network_byte_mapping_tracks_the_ace_bitcoin_light_client_enum() {
        // The byte is the bincode discriminant of the light client's network
        // enum, so a node, a graph and depth evidence cannot disagree on which
        // Bitcoin chain's difficulty rules apply.
        for (byte, network) in [
            (0u8, ace_defi::bitcoin::BitcoinNetwork::Mainnet),
            (1, ace_defi::bitcoin::BitcoinNetwork::Testnet3),
            (2, ace_defi::bitcoin::BitcoinNetwork::Testnet4),
            (3, ace_defi::bitcoin::BitcoinNetwork::Signet),
            (4, ace_defi::bitcoin::BitcoinNetwork::Regtest),
        ] {
            let encoded = bincode::serialize(&network).unwrap();
            assert_eq!(encoded[0], byte);
            assert!(bitcoin_network_from_byte(byte).is_ok());
        }
        assert_eq!(
            bitcoin_network_from_byte(5),
            Err(ProtocolError::UnsupportedBitcoinNetwork)
        );
    }

    #[test]
    fn depth_evidence_proves_work_and_contains_the_attested_anchor() {
        let chain = regtest_chain(8);
        let public = depth_inputs(&chain, 1);
        let evidence = depth_evidence(&chain, 1, 6);
        let summary = evidence.verify(&public, 6).unwrap();

        assert_eq!(summary.confirmations, 6);
        assert_eq!(summary.tip_height, 6);
        assert_eq!(summary.tip_hash, chain[6].block_hash().to_byte_array());
        assert_ne!(summary.span_chainwork, [0; 32]);

        // The anchor validators attest is the block six deep, which must be
        // the same block the evidence carries at that height.
        evidence
            .verify_anchored(&public, 6, chain[6].block_hash().to_byte_array(), 6)
            .unwrap();
        assert_eq!(
            evidence.verify_anchored(&public, 6, [9; 32], 6),
            Err(ProtocolError::DepthEvidenceAnchorMismatch)
        );
        // An anchor below the payout block cannot bury it.
        assert_eq!(
            evidence.verify_anchored(&public, 6, chain[1].block_hash().to_byte_array(), 0),
            Err(ProtocolError::InvalidDepthEvidence)
        );
    }

    #[test]
    fn forged_or_shallow_depth_evidence_is_refused() {
        let chain = regtest_chain(8);
        let public = depth_inputs(&chain, 1);

        // Five confirmations where six are required.
        assert_eq!(
            depth_evidence(&chain, 1, 5).verify(&public, 6),
            Err(ProtocolError::InsufficientDepthEvidence)
        );

        // A header whose hash does not meet its own target.
        let mut forged_pow = depth_evidence(&chain, 1, 6);
        let mut broken = chain[3];
        broken.nonce = broken.nonce.wrapping_add(1);
        while broken.validate_pow(broken.target()).is_ok() {
            broken.nonce = broken.nonce.wrapping_add(1);
        }
        forged_pow.descendant_headers[1] = serialize(&broken);
        assert_eq!(
            forged_pow.verify(&public, 6),
            Err(ProtocolError::InsufficientDepthWork)
        );

        // Valid headers that do not chain to the payout block.
        let mut unlinked = depth_evidence(&chain, 1, 6);
        unlinked.descendant_headers.remove(1);
        unlinked
            .descendant_headers
            .push(serialize(&mine(&chain[6], 99)));
        assert_eq!(
            unlinked.verify(&public, 6),
            Err(ProtocolError::InvalidDepthEvidence)
        );

        // A span that starts at some other block than the claimed payout.
        assert_eq!(
            depth_evidence(&chain, 2, 6).verify(&public, 6),
            Err(ProtocolError::InvalidDepthEvidence)
        );

        // Evidence for another Bitcoin network.
        let mut wrong_network = depth_evidence(&chain, 1, 6);
        wrong_network.bitcoin_network = 0;
        assert_eq!(
            wrong_network.verify(&public, 6),
            Err(ProtocolError::InvalidDepthEvidence)
        );

        // A truncated header is not a header.
        let mut truncated = depth_evidence(&chain, 1, 6);
        truncated.descendant_headers[0].truncate(79);
        assert_eq!(
            truncated.verify(&public, 6),
            Err(ProtocolError::InvalidDepthEvidence)
        );
    }

    #[test]
    fn depth_evidence_must_agree_with_the_ace_bitcoin_light_client() {
        use ace_defi::bitcoin::{
            BitcoinLightClient, BitcoinLightClientConfig, BitcoinNetwork as LcNetwork,
        };
        use ace_model::state_tree::StateTree;

        let chain = regtest_chain(8);
        let mut state = StateTree::new();
        BitcoinLightClient::initialize(
            &mut state,
            BitcoinLightClientConfig {
                network: LcNetwork::Regtest,
                confirmation_depth: 6,
                max_reorg_depth: 6,
                checkpoint: None,
            },
        )
        .unwrap();
        let submitted: Vec<Vec<u8>> = chain[1..=6].iter().map(|h| serialize(h)).collect();
        BitcoinLightClient::submit_headers(&mut state, &submitted, u64::from(chain[6].time))
            .unwrap();

        let public = depth_inputs(&chain, 1);
        let summary = depth_evidence(&chain, 1, 6).verify(&public, 6).unwrap();
        verify_depth_against_ace_light_client(&state, &summary, 6).unwrap();
        // The light client only has six blocks, so it cannot support a deeper
        // claim than it has actually seen.
        assert_eq!(
            verify_depth_against_ace_light_client(&state, &summary, 7),
            Err(ProtocolError::InsufficientDepthEvidence)
        );

        // A competing chain with genuine regtest work that ACE nodes never
        // accepted is not evidence of anything.
        let mut fork = vec![chain[1]];
        for index in 1..6 {
            let parent = fork[index - 1];
            fork.push(mine(&parent, 200 + index as u8));
        }
        let fork_evidence = BitcoinDepthEvidence {
            bitcoin_network: REGTEST_NETWORK_BYTE,
            payout_header: serialize(&fork[0]),
            descendant_headers: fork[1..].iter().map(|h| serialize(h)).collect(),
        };
        let fork_summary = fork_evidence.verify(&public, 6).unwrap();
        assert_eq!(
            verify_depth_against_ace_light_client(&state, &fork_summary, 6),
            Err(ProtocolError::LightClientMismatch)
        );
    }

    #[test]
    fn a_production_policy_claim_needs_depth_evidence() {
        let chain = regtest_chain(8);
        let graph = graph();
        let mut public = depth_inputs(&chain, 1);
        public.ace_validator_set_commitment = graph.verifier_set_commitment;
        public.bitcoin_network = graph.network;
        let mut policy = ClaimSecurityPolicy::developer_preview(epoch(&graph));
        policy.require_depth_evidence = true;
        let mut registry = ClaimRegistry::default();

        assert_eq!(
            open_reimbursement_claim(
                &mut registry,
                &ToolchainLock::pinned(),
                &policy,
                public.clone(),
                [18; 32],
                &graph,
                50_000,
                100,
                None,
            ),
            Err(ProtocolError::MissingDepthEvidence)
        );

        // The graph's network byte and the evidence's must be the same chain,
        // so evidence mined on another network cannot satisfy the policy.
        let evidence = depth_evidence(&chain, 1, 6);
        assert_eq!(
            open_reimbursement_claim(
                &mut registry,
                &ToolchainLock::pinned(),
                &policy,
                public.clone(),
                [18; 32],
                &graph,
                50_000,
                100,
                Some(&evidence),
            ),
            Err(ProtocolError::InvalidDepthEvidence)
        );

        public.bitcoin_network = REGTEST_NETWORK_BYTE;
        let mut regtest_graph = graph.clone();
        regtest_graph.network = REGTEST_NETWORK_BYTE;
        let mut regtest_policy = ClaimSecurityPolicy::developer_preview(epoch(&regtest_graph));
        regtest_policy.require_depth_evidence = true;
        open_reimbursement_claim(
            &mut registry,
            &ToolchainLock::pinned(),
            &regtest_policy,
            public,
            [18; 32],
            &regtest_graph,
            50_000,
            100,
            Some(&evidence),
        )
        .unwrap();
        assert_eq!(registry.len(), 1);
    }

    #[test]
    fn developer_preview_honors_ace_bitvm_require_depth_env() {
        let chain = regtest_chain(8);
        let graph = graph();
        let mut public = depth_inputs(&chain, 1);
        public.ace_validator_set_commitment = graph.verifier_set_commitment;
        public.bitcoin_network = REGTEST_NETWORK_BYTE;
        let mut policy = ClaimSecurityPolicy::developer_preview(epoch(&graph));
        std::env::set_var("ACE_BITVM_REQUIRE_DEPTH", "1");
        apply_optional_depth_requirement(&mut policy);
        let mut registry = ClaimRegistry::default();
        assert_eq!(
            open_reimbursement_claim(
                &mut registry,
                &ToolchainLock::pinned(),
                &policy,
                public.clone(),
                [18; 32],
                &graph,
                50_000,
                100,
                None,
            ),
            Err(ProtocolError::MissingDepthEvidence)
        );
        let evidence = depth_evidence(&chain, 1, 6);
        let mut regtest_graph = graph.clone();
        regtest_graph.network = REGTEST_NETWORK_BYTE;
        open_reimbursement_claim(
            &mut registry,
            &ToolchainLock::pinned(),
            &policy,
            public,
            [18; 32],
            &regtest_graph,
            50_000,
            100,
            Some(&evidence),
        )
        .unwrap();
        assert_eq!(registry.len(), 1);
        std::env::remove_var("ACE_BITVM_REQUIRE_DEPTH");
    }

    #[test]
    fn state_witness_proves_real_accumulator_membership_and_transition() {
        let bridge = ace_defi::bridge_authority_id();
        let mut state = ace_model::ShardedState::new();
        state.default_shard_mut().insert(Account::new(bridge));
        let slots = ace_defi::bitcoin::accumulator_slots();
        let pre_root = state.compute_root();
        let pre_account = state.account_proof(&bridge);
        let pre_slots = slots.map(|slot| state.storage_proof(&bridge, &slot));

        let commitment = [33; 32];
        ace_defi::bitcoin::record_exit_requested(state.default_shard_mut(), 9, commitment, 50_000)
            .unwrap();
        let post_root = state.compute_root();
        let post_account = state.account_proof(&bridge);
        let post_slots = slots.map(|slot| state.storage_proof(&bridge, &slot));

        let mut public = inputs();
        public.pre_state_root = pre_root;
        public.post_state_root = post_root;
        public.bridge_account_id = *bridge.as_bytes();
        public.withdrawal_id = 9;
        public.withdrawal_record_hash = commitment;
        public.gross_amount_sats = 50_000;
        let witness = ExitAccumulatorTransitionWitness {
            pre_account,
            post_account,
            pre_slots,
            post_slots,
            action: ExitAccumulatorAction::Request,
        };
        witness.verify(&public).unwrap();

        public.gross_amount_sats += 1;
        assert_eq!(
            witness.verify(&public),
            Err(ProtocolError::InvalidStateTransition)
        );
    }

    #[test]
    fn finality_witness_requires_unique_valid_two_thirds_quorum() {
        let keys = [
            SigningKey::from_bytes(&[41; 32]),
            SigningKey::from_bytes(&[42; 32]),
            SigningKey::from_bytes(&[43; 32]),
        ];
        let validators: Vec<_> = keys
            .iter()
            .enumerate()
            .map(|(index, key)| FinalityValidator {
                id: [index as u8 + 1; 32],
                stake: 1,
                signing_pubkey: TaggedPubkey::ed25519(key.verifying_key().to_bytes()),
            })
            .collect();
        let mut public = inputs();
        let runtime_finality_certificate_hash = [23; 32];
        let precommits: Vec<_> = keys
            .iter()
            .enumerate()
            .map(|(index, key)| {
                let voter = [index as u8 + 1; 32];
                let message = ace_runtime::types::finality::btc_hard_finality_signing_message(
                    public.ace_chain_id,
                    public.ace_height,
                    &public.ace_block_hash,
                    &runtime_finality_certificate_hash,
                    &voter,
                );
                FinalityPrecommit {
                    voter,
                    signature: TaggedSignature::ed25519(key.sign(&message).to_bytes()),
                }
            })
            .collect();
        let witness = FinalityWitness {
            runtime_finality_certificate_hash,
            validators,
            precommits,
        };
        public.ace_validator_set_commitment = witness.validator_set_commitment().unwrap();
        public.ace_finality_certificate_hash = witness.certificate_hash().unwrap();
        witness.verify(&public).unwrap();

        let mut duplicate = witness.clone();
        duplicate.precommits[2] = duplicate.precommits[1].clone();
        public.ace_finality_certificate_hash = duplicate.certificate_hash().unwrap();
        assert_eq!(
            duplicate.verify(&public),
            Err(ProtocolError::InvalidFinality)
        );
    }

    #[test]
    fn authorization_witness_binds_signature_payload_and_merkle_root() {
        let signing_key = SigningKey::from_bytes(&[51; 32]);
        let sender = AccountId::from_bytes([52; 32]);
        let mut account = Account::new(sender);
        account.auth_pubkey = TaggedPubkey::ed25519(signing_key.verifying_key().to_bytes());
        let mut state = ace_model::ShardedState::new();
        state.insert(account);

        let destination = ScriptBuf::new_p2wpkh(&bitcoin::WPubkeyHash::from_byte_array([53; 20]));
        let request = ace_defi::BitcoinWithdrawRequest {
            nonce: 0,
            intent_id: [54; 32],
            canonical_asset: ace_defi::CanonicalAssetId([55; 32]),
            amount_sats: 50_000,
            fee_budget_sats: 1_000,
            destination_script: destination.as_bytes().to_vec(),
        };
        let payload =
            ace_defi::build_bitcoin_system_payload(ace_defi::OP_BITCOIN_WITHDRAW, &request)
                .unwrap();
        let obj_hash = plain_hash(&payload);
        let domain = Domain::new(7, 42);
        let context_tag = [0; 16];
        let credential = ace_runtime::crypto::attestation::make_credential(
            &[51; 32],
            &obj_hash,
            sender.as_bytes(),
            &domain,
            &context_tag,
        );
        let transaction = RuntimeTransaction::new(
            payload,
            Attestation {
                obj_hash,
                idcom: *sender.as_bytes(),
                domain,
                context_tag,
                credential,
            },
        );
        let withdrawal = ace_defi::bitcoin::BitcoinWithdrawal {
            withdrawal_id: 9,
            sender,
            destination_script: request.destination_script,
            amount_sats: request.amount_sats,
            fee_budget_sats: request.fee_budget_sats,
            vault_version: 2,
            requested_at: 42,
            status: ace_defi::bitcoin::BitcoinWithdrawalStatus::Requested,
            batch_txid: None,
        };
        let mut public = inputs();
        public.pre_state_root = state.compute_root();
        public.data_availability_commitment = transaction.wire_hash();
        public.withdrawal_record_hash =
            ace_defi::bitcoin::bitcoin_withdrawal_commitment(&withdrawal);
        public.recipient_script_hash = plain_hash(&withdrawal.destination_script);
        let witness = WithdrawalAuthorizationWitness {
            sender_account: state.account_proof(&sender),
            transaction,
            tx_index: 0,
            merkle_branch: vec![],
            withdrawal,
        };
        witness.verify(&public).unwrap();

        let mut tampered = witness.clone();
        tampered.withdrawal.amount_sats += 1;
        assert_eq!(
            tampered.verify(&public),
            Err(ProtocolError::InvalidAuthorization)
        );
    }
}
