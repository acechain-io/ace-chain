//! Minimal, zkVM-safe verification kernel for ACE BitVM2 peg-outs.
//!
//! This crate intentionally has no Bitcoin parser, node, relayer, or VM
//! dependency. It is the complete statement evaluated inside SP1.

use ace_model::account::AccountId;
use ace_model::sharded_state::ShardedAccountProof;
use ace_model::state_tree::StorageProof;
use ace_runtime::crypto::attestation::verify_credential;
use ace_runtime::crypto::sig_algo::{verify_signature, TaggedPubkey, TaggedSignature};
use ace_runtime::types::block::BlockHeader;
use ace_runtime::types::transaction::Transaction;
use bincode::Options;
use core::cmp::Ordering;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;

pub const PROTOCOL_VERSION: u16 = 3;
/// Single source of truth shared with the node-side attestation gate, so a
/// certificate can never be aggregated at a depth the guest would reject.
pub const MIN_PAYOUT_CONFIRMATIONS: u32 =
    ace_runtime::types::finality::MIN_BTC_PAYOUT_CONFIRMATIONS;
const OP_BITCOIN_WITHDRAW: u8 = 0x17;
const MAX_PAYLOAD_BYTES: u64 = 4 * 1024 * 1024;

fn hash(value: &[u8]) -> [u8; 32] {
    Sha256::digest(value).into()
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
    pub fn validate(&self) -> Result<(), ProofError> {
        if self.protocol_version != PROTOCOL_VERSION {
            return Err(ProofError::Version);
        }
        if self.gross_amount_sats == 0
            || self.operator_payout_sats == 0
            || self.operator_payout_sats > self.gross_amount_sats
        {
            return Err(ProofError::Amount);
        }
        if self.pre_state_root == self.post_state_root
            || self.bridge_account_id != hash(b"ace-bridge-authority")
            || self.ace_tx_count == 0
            || [
                self.ace_block_hash,
                self.ace_finality_certificate_hash,
                self.ace_validator_set_commitment,
                self.withdrawal_record_hash,
                self.recipient_script_hash,
                self.operator_payout_txid,
                self.operator_payout_block_hash,
                self.data_availability_commitment,
            ]
            .contains(&[0; 32])
        {
            return Err(ProofError::Commitment);
        }
        Ok(())
    }
    pub fn commitment(&self) -> Result<[u8; 32], ProofError> {
        self.validate()?;
        let bytes = bincode::serialize(self).map_err(|_| ProofError::Encoding)?;
        Ok(tagged_hash(b"ace/bitvm2/public-inputs/v3", &[&bytes]))
    }

    /// Bind state proofs and the transaction branch to the same header as the Hard certificate.
    pub fn verify_ace_headers(
        &self,
        parent: &BlockHeader,
        finalized: &BlockHeader,
    ) -> Result<(), ProofError> {
        if finalized.hash() != self.ace_block_hash
            || finalized.slot != self.ace_height
            || finalized.parent_hash != parent.hash()
            || parent.slot >= finalized.slot
            || parent.state_root != self.pre_state_root
            || finalized.state_root != self.post_state_root
            || finalized.tx_merkle_root != self.data_availability_commitment
            || finalized.tx_count != self.ace_tx_count
        {
            return Err(ProofError::AceHeaders);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WithdrawalRecord {
    pub withdrawal_id: u64,
    pub sender: [u8; 32],
    pub destination_script: Vec<u8>,
    pub amount_sats: u64,
    pub fee_budget_sats: u64,
    pub vault_version: u32,
    pub requested_at: u64,
}

impl WithdrawalRecord {
    pub fn commitment(&self) -> [u8; 32] {
        tagged_hash(
            b"ace/bitcoin/withdrawal/v1",
            &[
                &self.withdrawal_id.to_le_bytes(),
                &self.sender,
                &(self.destination_script.len() as u64).to_le_bytes(),
                &self.destination_script,
                &self.amount_sats.to_le_bytes(),
                &self.fee_budget_sats.to_le_bytes(),
                &self.vault_version.to_le_bytes(),
                &self.requested_at.to_le_bytes(),
            ],
        )
    }
}

#[derive(Deserialize)]
struct WithdrawalRequest {
    nonce: u64,
    intent_id: [u8; 32],
    canonical_asset: [u8; 32],
    amount_sats: u64,
    fee_budget_sats: u64,
    destination_script: Vec<u8>,
}

fn decode_request(payload: &[u8]) -> Result<WithdrawalRequest, ProofError> {
    if payload.len() < 5 || payload[0] != OP_BITCOIN_WITHDRAW {
        return Err(ProofError::Authorization);
    }
    let len = u32::from_le_bytes(
        payload[1..5]
            .try_into()
            .map_err(|_| ProofError::Authorization)?,
    ) as usize;
    if payload.len() != 5 + len {
        return Err(ProofError::Authorization);
    }
    bincode::options()
        .with_fixint_encoding()
        .with_limit(MAX_PAYLOAD_BYTES)
        .reject_trailing_bytes()
        .deserialize(&payload[5..])
        .map_err(|_| ProofError::Authorization)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WithdrawalAuthorizationWitness {
    pub sender_account: ShardedAccountProof,
    pub transaction: Transaction,
    pub tx_index: u32,
    pub merkle_branch: Vec<[u8; 32]>,
    pub withdrawal: WithdrawalRecord,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BitcoinPayoutWitness {
    pub raw_transaction: Vec<u8>,
    pub block_header: Vec<u8>,
    pub merkle_branch: Vec<[u8; 32]>,
}

impl BitcoinPayoutWitness {
    pub fn verify(&self, public: &PegOutPublicInputs) -> Result<(), ProofError> {
        if self.block_header.len() != 80
            || sha256d(&self.block_header) != public.operator_payout_block_hash
        {
            return Err(ProofError::Payout);
        }
        let (txid, outputs) = parse_bitcoin_transaction(&self.raw_transaction)?;
        if txid != public.operator_payout_txid {
            return Err(ProofError::Payout);
        }
        let (value, script) = outputs
            .get(public.operator_payout_vout as usize)
            .ok_or(ProofError::Payout)?;
        if *value != public.operator_payout_sats || hash(script) != public.recipient_script_hash {
            return Err(ProofError::Payout);
        }
        let mut node = txid;
        let mut index = public.operator_payout_tx_index;
        for sibling in &self.merkle_branch {
            node = if index & 1 == 0 {
                sha256d(&[node.as_slice(), sibling.as_slice()].concat())
            } else {
                sha256d(&[sibling.as_slice(), node.as_slice()].concat())
            };
            index >>= 1;
        }
        let mut committed_root = [0; 32];
        committed_root.copy_from_slice(&self.block_header[36..68]);
        if index != 0 || node != committed_root {
            return Err(ProofError::Payout);
        }
        Ok(())
    }
}

fn sha256d(value: &[u8]) -> [u8; 32] {
    hash(&hash(value))
}

fn read_varint(bytes: &[u8], cursor: &mut usize) -> Result<u64, ProofError> {
    let tag = *bytes.get(*cursor).ok_or(ProofError::Payout)?;
    *cursor += 1;
    let (length, minimum) = match tag {
        0x00..=0xfc => return Ok(u64::from(tag)),
        0xfd => (2, 0xfdu64),
        0xfe => (4, 0x1_0000u64),
        _ => (8, 0x1_0000_0000u64),
    };
    let end = cursor.checked_add(length).ok_or(ProofError::Payout)?;
    let slice = bytes.get(*cursor..end).ok_or(ProofError::Payout)?;
    let mut encoded = [0; 8];
    encoded[..length].copy_from_slice(slice);
    *cursor = end;
    let value = u64::from_le_bytes(encoded);
    if value < minimum {
        return Err(ProofError::Payout);
    }
    Ok(value)
}

fn take<'a>(bytes: &'a [u8], cursor: &mut usize, length: usize) -> Result<&'a [u8], ProofError> {
    let end = cursor.checked_add(length).ok_or(ProofError::Payout)?;
    let value = bytes.get(*cursor..end).ok_or(ProofError::Payout)?;
    *cursor = end;
    Ok(value)
}

/// Parse enough of Bitcoin's consensus transaction format to calculate the
/// non-witness txid and inspect outputs. Canonical varints and complete input
/// consumption are required; allocation counts are bounded by the byte length.
fn parse_bitcoin_transaction(bytes: &[u8]) -> Result<([u8; 32], Vec<(u64, Vec<u8>)>), ProofError> {
    if bytes.len() < 10 || bytes.len() > 4_000_000 {
        return Err(ProofError::Payout);
    }
    let mut cursor = 0;
    let version = take(bytes, &mut cursor, 4)?;
    let segwit = bytes.get(cursor..cursor + 2) == Some(&[0, 1]);
    if segwit {
        cursor += 2;
    }
    let inputs_start = cursor;
    let input_count = read_varint(bytes, &mut cursor)?;
    if input_count == 0 || input_count > bytes.len() as u64 {
        return Err(ProofError::Payout);
    }
    for _ in 0..input_count {
        take(bytes, &mut cursor, 36)?;
        let script_len =
            usize::try_from(read_varint(bytes, &mut cursor)?).map_err(|_| ProofError::Payout)?;
        take(bytes, &mut cursor, script_len)?;
        take(bytes, &mut cursor, 4)?;
    }
    let inputs_end = cursor;
    let outputs_start = cursor;
    let output_count = read_varint(bytes, &mut cursor)?;
    if output_count == 0 || output_count > bytes.len() as u64 {
        return Err(ProofError::Payout);
    }
    let mut outputs = Vec::with_capacity(output_count as usize);
    for _ in 0..output_count {
        let value = u64::from_le_bytes(
            take(bytes, &mut cursor, 8)?
                .try_into()
                .map_err(|_| ProofError::Payout)?,
        );
        let script_len =
            usize::try_from(read_varint(bytes, &mut cursor)?).map_err(|_| ProofError::Payout)?;
        outputs.push((value, take(bytes, &mut cursor, script_len)?.to_vec()));
    }
    let outputs_end = cursor;
    if segwit {
        for _ in 0..input_count {
            let items = read_varint(bytes, &mut cursor)?;
            if items > bytes.len() as u64 {
                return Err(ProofError::Payout);
            }
            for _ in 0..items {
                let length = usize::try_from(read_varint(bytes, &mut cursor)?)
                    .map_err(|_| ProofError::Payout)?;
                take(bytes, &mut cursor, length)?;
            }
        }
    }
    let lock_time = take(bytes, &mut cursor, 4)?;
    if cursor != bytes.len() {
        return Err(ProofError::Payout);
    }
    let txid = if segwit {
        let mut legacy =
            Vec::with_capacity(8 + inputs_end - inputs_start + outputs_end - outputs_start);
        legacy.extend_from_slice(version);
        legacy.extend_from_slice(&bytes[inputs_start..inputs_end]);
        legacy.extend_from_slice(&bytes[outputs_start..outputs_end]);
        legacy.extend_from_slice(lock_time);
        sha256d(&legacy)
    } else {
        sha256d(bytes)
    };
    Ok((txid, outputs))
}

impl WithdrawalAuthorizationWitness {
    pub fn verify(&self, public: &PegOutPublicInputs) -> Result<(), ProofError> {
        let request = decode_request(&self.transaction.payload)?;
        let _replay_bindings = (request.nonce, request.intent_id, request.canonical_asset);
        if self.tx_index >= public.ace_tx_count
            || self.transaction.attestation.idcom != self.withdrawal.sender
            || self.transaction.attestation.domain.chain_id != public.ace_chain_id
            || u64::from(self.transaction.attestation.domain.slot) > public.ace_height
            || self.withdrawal.withdrawal_id != public.withdrawal_id
            || self.withdrawal.amount_sats != public.gross_amount_sats
            || self.withdrawal.requested_at != public.ace_height
            || self.withdrawal.commitment() != public.withdrawal_record_hash
            || request.amount_sats != self.withdrawal.amount_sats
            || request.fee_budget_sats != self.withdrawal.fee_budget_sats
            || request.destination_script != self.withdrawal.destination_script
            || hash(&self.withdrawal.destination_script) != public.recipient_script_hash
            || self
                .withdrawal
                .amount_sats
                .checked_sub(self.withdrawal.fee_budget_sats)
                .map_or(true, |floor| public.operator_payout_sats < floor)
        {
            return Err(ProofError::Authorization);
        }
        let sender_id = AccountId::from_bytes(self.withdrawal.sender);
        let sender = self
            .sender_account
            .account()
            .ok_or(ProofError::Authorization)?;
        if sender.id_com != sender_id
            || !self.sender_account.verify(&public.pre_state_root)
            || self.transaction.zk_auth.is_some()
            || self.transaction.raw_chain.is_some()
        {
            return Err(ProofError::Authorization);
        }
        let key = sender
            .auth_key_for_algorithm(self.transaction.attestation.credential.algorithm)
            .unwrap_or(&sender.auth_pubkey);
        if !verify_credential(
            &self.transaction.attestation,
            &self.transaction.payload,
            key,
        ) {
            return Err(ProofError::Authorization);
        }
        verify_merkle(
            self.transaction.wire_hash(),
            self.tx_index,
            public.ace_tx_count,
            &self.merkle_branch,
            public.data_availability_commitment,
        )
    }
}

fn verify_merkle(
    mut node: [u8; 32],
    mut index: u32,
    mut width: u32,
    branch: &[[u8; 32]],
    root: [u8; 32],
) -> Result<(), ProofError> {
    let mut used = 0;
    while width > 1 {
        if index % 2 == 1 {
            let sibling = branch.get(used).ok_or(ProofError::Merkle)?;
            node = tagged_hash(&[], &[sibling, &node]);
            used += 1;
        } else if index + 1 < width {
            let sibling = branch.get(used).ok_or(ProofError::Merkle)?;
            node = tagged_hash(&[], &[&node, sibling]);
            used += 1;
        }
        index /= 2;
        width = width.div_ceil(2);
    }
    if used != branch.len() || node != root {
        return Err(ProofError::Merkle);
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
    /// Hash of the runtime FinalityCertificate after validators locally
    /// verified it and moved the block to Hard.
    pub runtime_finality_certificate_hash: [u8; 32],
    pub validators: Vec<FinalityValidator>,
    pub precommits: Vec<FinalityPrecommit>,
}

impl FinalityWitness {
    pub fn validator_set_commitment(&self) -> Result<[u8; 32], ProofError> {
        let mut validators = self.validators.clone();
        validators.sort_by_key(|v| v.id);
        Ok(tagged_hash(
            b"ace/bitvm2/validator-set/v1",
            &[&bincode::serialize(&validators).map_err(|_| ProofError::Encoding)?],
        ))
    }
    pub fn certificate_hash(&self) -> Result<[u8; 32], ProofError> {
        if self.runtime_finality_certificate_hash == [0; 32] {
            return Err(ProofError::Finality);
        }
        Ok(self.runtime_finality_certificate_hash)
    }
    pub fn verify(&self, public: &PegOutPublicInputs) -> Result<(), ProofError> {
        let mut validators = self.validators.clone();
        validators.sort_by_key(|v| v.id);
        if validators.is_empty()
            || validators.windows(2).any(|p| p[0].id == p[1].id)
            || validators.iter().any(|v| v.stake == 0)
            || self.validator_set_commitment()? != public.ace_validator_set_commitment
            || self.certificate_hash()? != public.ace_finality_certificate_hash
        {
            return Err(ProofError::Finality);
        }
        let total: u128 = validators.iter().map(|v| u128::from(v.stake)).sum();
        let by_id: BTreeMap<_, _> = validators.iter().map(|v| (v.id, v)).collect();
        let mut seen = BTreeSet::new();
        let mut signed = 0u128;
        for pc in &self.precommits {
            if !seen.insert(pc.voter) {
                return Err(ProofError::Finality);
            }
            let v = by_id.get(&pc.voter).ok_or(ProofError::Finality)?;
            let message = ace_runtime::types::finality::btc_hard_finality_signing_message(
                public.ace_chain_id,
                public.ace_height,
                &public.ace_block_hash,
                &self.runtime_finality_certificate_hash,
                &pc.voter,
            );
            if !verify_signature(&v.signing_pubkey, &message, &pc.signature) {
                return Err(ProofError::Finality);
            }
            signed += u128::from(v.stake);
        }
        if signed * 3 <= total * 2 {
            return Err(ProofError::Finality);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BitcoinPayoutFinalityWitness {
    pub observed_tip_hash: [u8; 32],
    pub observed_tip_height: u32,
    pub validators: Vec<FinalityValidator>,
    pub attestations: Vec<FinalityPrecommit>,
}

impl BitcoinPayoutFinalityWitness {
    pub fn verify(&self, public: &PegOutPublicInputs) -> Result<(), ProofError> {
        let confirmations = self
            .observed_tip_height
            .checked_sub(public.operator_payout_block_height)
            .and_then(|depth| depth.checked_add(1))
            .ok_or(ProofError::BitcoinFinality)?;
        if confirmations < MIN_PAYOUT_CONFIRMATIONS
            || self.observed_tip_hash == [0; 32]
            || self.validators.is_empty()
        {
            return Err(ProofError::BitcoinFinality);
        }

        let mut validators = self.validators.clone();
        validators.sort_by_key(|validator| validator.id);
        if validators.windows(2).any(|pair| pair[0].id == pair[1].id)
            || validators.iter().any(|validator| validator.stake == 0)
        {
            return Err(ProofError::BitcoinFinality);
        }
        let commitment = tagged_hash(
            b"ace/bitvm2/validator-set/v1",
            &[&bincode::serialize(&validators).map_err(|_| ProofError::Encoding)?],
        );
        if commitment != public.ace_validator_set_commitment {
            return Err(ProofError::BitcoinFinality);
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
        for attestation in &self.attestations {
            if !seen.insert(attestation.voter) {
                return Err(ProofError::BitcoinFinality);
            }
            let validator = by_id
                .get(&attestation.voter)
                .ok_or(ProofError::BitcoinFinality)?;
            let message = ace_runtime::types::finality::btc_payout_finality_signing_message(
                public.ace_chain_id,
                public.bitcoin_network,
                &public.operator_payout_block_hash,
                public.operator_payout_block_height,
                &self.observed_tip_hash,
                self.observed_tip_height,
                &attestation.voter,
            );
            if !verify_signature(&validator.signing_pubkey, &message, &attestation.signature) {
                return Err(ProofError::BitcoinFinality);
            }
            signed += u128::from(validator.stake);
        }
        if signed * 3 <= total * 2 {
            return Err(ProofError::BitcoinFinality);
        }
        Ok(())
    }
}

/// Upper bound on the header span the guest will verify, so a witness cannot
/// force unbounded proving work.
pub const MAX_HEADER_CHAIN: usize = 4_032;

/// Bitcoin difficulty retarget interval.
const RETARGET_INTERVAL: u32 = 2_016;

/// In-circuit proof-of-work evidence for the operator payout's confirmation
/// depth.
///
/// The span starts at the payout block header and continues with the headers
/// built on top of it. The guest checks every header's proof of work against
/// its own difficulty target, parent linkage, and that the difficulty only
/// changes at a retarget boundary and then only within Bitcoin's factor-four
/// bound. It also requires the span to contain the anchor the validator quorum
/// attested, at the attested height.
///
/// This does not turn the statement into a Bitcoin light client: nothing here
/// establishes that the span is the most-work chain, and the difficulty
/// baseline is the payout header's own `bits`, which is itself an attested
/// value. What it does establish is that the attested burial depth is backed
/// by that much real work, so a colluding quorum can no longer attest a depth
/// nobody paid for. Testnet-style minimum-difficulty spans are refused rather
/// than modelled.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BitcoinHeaderChainWitness {
    /// 80-byte headers, payout block first, each child following its parent.
    pub headers: Vec<Vec<u8>>,
}

impl BitcoinHeaderChainWitness {
    /// Verify the span and return the confirmation count it proves.
    ///
    /// `attested_anchor_*` is the anchor from
    /// [`BitcoinPayoutFinalityWitness`], which is what ties the proven work to
    /// the chain the validator quorum says is canonical.
    pub fn verify(
        &self,
        public: &PegOutPublicInputs,
        attested_anchor_hash: [u8; 32],
        attested_anchor_height: u32,
    ) -> Result<u32, ProofError> {
        if self.headers.len() < MIN_PAYOUT_CONFIRMATIONS as usize
            || self.headers.len() > MAX_HEADER_CHAIN
        {
            return Err(ProofError::HeaderChain);
        }
        let mut previous_hash = [0u8; 32];
        let mut previous_bits = 0u32;
        let mut previous_target = [0u8; 32];
        for (offset, header) in self.headers.iter().enumerate() {
            if header.len() != 80 {
                return Err(ProofError::HeaderChain);
            }
            let bits = u32::from_le_bytes(
                header[72..76]
                    .try_into()
                    .map_err(|_| ProofError::HeaderChain)?,
            );
            let target = target_from_compact(bits)?;
            let hash = sha256d(header);
            if !meets_target(&hash, &target) {
                return Err(ProofError::HeaderWork);
            }
            if offset == 0 {
                if hash != public.operator_payout_block_hash {
                    return Err(ProofError::HeaderChain);
                }
            } else {
                if header[4..36] != previous_hash[..] {
                    return Err(ProofError::HeaderChain);
                }
                let height = public
                    .operator_payout_block_height
                    .checked_add(offset as u32)
                    .ok_or(ProofError::HeaderChain)?;
                if bits != previous_bits {
                    // Difficulty may only move at a retarget boundary, and
                    // never by more than a factor of four in either direction.
                    if height % RETARGET_INTERVAL != 0
                        || compare(&target, &shift_right_two(&previous_target)) == Ordering::Less
                        || compare(&target, &shift_left_two(&previous_target)) == Ordering::Greater
                    {
                        return Err(ProofError::HeaderChain);
                    }
                }
            }
            previous_hash = hash;
            previous_bits = bits;
            previous_target = target;
        }

        let anchor_offset = attested_anchor_height
            .checked_sub(public.operator_payout_block_height)
            .ok_or(ProofError::HeaderChain)?;
        let anchor = self
            .headers
            .get(anchor_offset as usize)
            .ok_or(ProofError::HeaderChain)?;
        if sha256d(anchor) != attested_anchor_hash {
            return Err(ProofError::HeaderChain);
        }
        Ok(self.headers.len() as u32)
    }
}

/// Decode Bitcoin's compact difficulty encoding into a 32-byte big-endian
/// target, rejecting non-canonical and negative encodings.
///
/// Public because a witness producer has to reproduce exactly this decoding to
/// know which headers the guest will accept.
pub fn target_from_compact(bits: u32) -> Result<[u8; 32], ProofError> {
    let exponent = (bits >> 24) as usize;
    let mantissa = bits & 0x007f_ffff;
    // Canonical compact encoding: the mantissa's top byte is non-zero, or it
    // is zero precisely because Bitcoin shifted the value one byte right to
    // keep the sign bit clear (so the second byte is >= 0x80).
    let canonical = if mantissa & 0x00ff_0000 != 0 {
        true
    } else {
        mantissa & 0x0000_ff00 >= 0x0000_8000
    };
    if bits & 0x0080_0000 != 0 || !canonical || exponent < 3 || exponent > 32 {
        return Err(ProofError::HeaderChain);
    }
    let mut target = [0u8; 32];
    let lsb = 31 - (exponent - 3);
    target[lsb] = (mantissa & 0xff) as u8;
    target[lsb - 1] = ((mantissa >> 8) & 0xff) as u8;
    target[lsb - 2] = ((mantissa >> 16) & 0xff) as u8;
    Ok(target)
}

/// Bitcoin block hashes are compared as little-endian 256-bit integers.
pub fn meets_target(hash: &[u8; 32], target: &[u8; 32]) -> bool {
    let mut big_endian = *hash;
    big_endian.reverse();
    compare(&big_endian, target) != Ordering::Greater
}

fn compare(left: &[u8; 32], right: &[u8; 32]) -> Ordering {
    left.iter().cmp(right.iter())
}

fn shift_left_two(value: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut carry = 0u8;
    for index in (0..32).rev() {
        out[index] = (value[index] << 2) | carry;
        carry = value[index] >> 6;
    }
    if carry != 0 {
        // Saturate: a target four times larger than this cannot be encoded,
        // so no candidate target may exceed the bound.
        return [0xff; 32];
    }
    out
}

fn shift_right_two(value: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut carry = 0u8;
    for index in 0..32 {
        out[index] = (value[index] >> 2) | carry;
        carry = (value[index] & 0b11) << 6;
    }
    out
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub enum ExitAccumulatorAction {
    Request,
    Finalize,
}
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct ExitAccumulatorItem {
    pub action: ExitAccumulatorAction,
    pub withdrawal_id: u64,
    pub withdrawal_record_hash: [u8; 32],
    pub amount_sats: u64,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExitAccumulatorTransitionWitness {
    pub pre_account: ShardedAccountProof,
    pub post_account: ShardedAccountProof,
    pub pre_slots: [StorageProof; 4],
    pub post_slots: [StorageProof; 4],
    pub actions: Vec<ExitAccumulatorItem>,
}

impl ExitAccumulatorTransitionWitness {
    pub fn verify(&self, public: &PegOutPublicInputs) -> Result<(), ProofError> {
        let bridge = AccountId::from_bytes(public.bridge_account_id);
        if self.pre_account.account().map(|account| account.id_com) != Some(bridge)
            || self.post_account.account().map(|account| account.id_com) != Some(bridge)
            || !self.pre_account.verify(&public.pre_state_root)
            || !self.post_account.verify(&public.post_state_root)
        {
            return Err(ProofError::State);
        }
        let pre_storage = self.pre_account.storage_root().ok_or(ProofError::State)?;
        let post_storage = self.post_account.storage_root().ok_or(ProofError::State)?;
        let slots = [
            hash(b"btc:exit-accumulator:sequence:v1"),
            hash(b"btc:exit-accumulator:pending:v1"),
            hash(b"btc:exit-accumulator:finalized:v1"),
            hash(b"btc:exit-accumulator:root:v1"),
        ];
        for (i, proof) in self.pre_slots.iter().enumerate() {
            if proof.account != bridge || proof.slot != slots[i] || !proof.verify(&pre_storage) {
                return Err(ProofError::State);
            }
        }
        for (i, proof) in self.post_slots.iter().enumerate() {
            if proof.account != bridge || proof.slot != slots[i] || !proof.verify(&post_storage) {
                return Err(ProofError::State);
            }
        }
        let u64_at = |proof: &StorageProof| -> Result<u64, ProofError> {
            let value = proof.value_or_zero();
            if value[8..].iter().any(|b| *b != 0) {
                return Err(ProofError::State);
            }
            Ok(u64::from_le_bytes(
                value[..8].try_into().map_err(|_| ProofError::State)?,
            ))
        };
        let (pre_seq, pre_pending, pre_finalized) = (
            u64_at(&self.pre_slots[0])?,
            u64_at(&self.pre_slots[1])?,
            u64_at(&self.pre_slots[2])?,
        );
        let (post_seq, post_pending, post_finalized) = (
            u64_at(&self.post_slots[0])?,
            u64_at(&self.post_slots[1])?,
            u64_at(&self.post_slots[2])?,
        );
        if self.actions.is_empty() || self.actions.len() > 4096 {
            return Err(ProofError::Transition);
        }
        let mut sequence = pre_seq;
        let mut pending = pre_pending;
        let mut finalized = pre_finalized;
        let mut root = self.pre_slots[3].value_or_zero();
        let mut target_count = 0u32;
        for item in &self.actions {
            if item.amount_sats == 0 || item.withdrawal_record_hash == [0; 32] {
                return Err(ProofError::Transition);
            }
            if item.withdrawal_id == public.withdrawal_id {
                if item.withdrawal_record_hash != public.withdrawal_record_hash
                    || item.amount_sats != public.gross_amount_sats
                {
                    return Err(ProofError::Transition);
                }
                target_count += 1;
            }
            let tag = match item.action {
                ExitAccumulatorAction::Request => {
                    sequence = sequence.checked_add(1).ok_or(ProofError::Overflow)?;
                    pending = pending
                        .checked_add(item.amount_sats)
                        .ok_or(ProofError::Overflow)?;
                    0u8
                }
                ExitAccumulatorAction::Finalize => {
                    pending = pending
                        .checked_sub(item.amount_sats)
                        .ok_or(ProofError::Overflow)?;
                    finalized = finalized
                        .checked_add(item.amount_sats)
                        .ok_or(ProofError::Overflow)?;
                    1u8
                }
            };
            root = tagged_hash(
                b"ace/bitcoin/exit-accumulator/v1",
                &[
                    &root,
                    &[tag],
                    &item.withdrawal_id.to_le_bytes(),
                    &item.withdrawal_record_hash,
                    &item.amount_sats.to_le_bytes(),
                ],
            );
        }
        if target_count != 1
            || sequence != post_seq
            || pending != post_pending
            || finalized != post_finalized
            || root != self.post_slots[3].value_or_zero()
        {
            return Err(ProofError::Transition);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PegOutProofWitness {
    pub parent_header: BlockHeader,
    pub finalized_header: BlockHeader,
    pub authorization: WithdrawalAuthorizationWitness,
    pub payout: BitcoinPayoutWitness,
    pub payout_finality: BitcoinPayoutFinalityWitness,
    /// Proof-of-work backing for the attested burial depth. Required: a
    /// witness without it does not verify, so no proof can be produced for a
    /// payout depth that carries no Bitcoin work.
    pub header_chain: BitcoinHeaderChainWitness,
    pub finality: FinalityWitness,
    pub transition: ExitAccumulatorTransitionWitness,
}
impl PegOutProofWitness {
    pub fn verify(&self, public: &PegOutPublicInputs) -> Result<(), ProofError> {
        public.validate()?;
        public.verify_ace_headers(&self.parent_header, &self.finalized_header)?;
        self.authorization.verify(public)?;
        self.payout.verify(public)?;
        self.payout_finality.verify(public)?;
        let confirmations = self.header_chain.verify(
            public,
            self.payout_finality.observed_tip_hash,
            self.payout_finality.observed_tip_height,
        )?;
        if confirmations < MIN_PAYOUT_CONFIRMATIONS {
            return Err(ProofError::HeaderChain);
        }
        self.finality.verify(public)?;
        self.transition.verify(public)
    }
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ProofError {
    #[error("ACE headers do not bind the certified block, state roots and transaction commitment")]
    AceHeaders,
    #[error("unsupported protocol version")]
    Version,
    #[error("invalid amount")]
    Amount,
    #[error("missing commitment")]
    Commitment,
    #[error("encoding failed")]
    Encoding,
    #[error("invalid user authorization")]
    Authorization,
    #[error("invalid transaction Merkle proof")]
    Merkle,
    #[error("invalid Bitcoin operator payout proof")]
    Payout,
    #[error("Bitcoin payout is not certified final on the canonical chain")]
    BitcoinFinality,
    #[error("Bitcoin header chain is malformed, too shallow, or misses the attested anchor")]
    HeaderChain,
    #[error("Bitcoin header does not meet its own proof-of-work target")]
    HeaderWork,
    #[error("invalid finality certificate")]
    Finality,
    #[error("invalid state proof")]
    State,
    #[error("invalid state transition")]
    Transition,
    #[error("arithmetic overflow")]
    Overflow,
}

#[cfg(test)]
mod tests {
    use super::*;
    use ace_runtime::crypto::sig_algo::{TaggedPubkey, TaggedSignature};
    use ed25519_dalek::{Signer, SigningKey};

    fn payout_finality_fixture() -> (PegOutPublicInputs, BitcoinPayoutFinalityWitness) {
        let key = SigningKey::from_bytes(&[7; 32]);
        let voter = [8; 32];
        let validators = vec![FinalityValidator {
            id: voter,
            stake: 1,
            signing_pubkey: TaggedPubkey::ed25519(key.verifying_key().to_bytes()),
        }];
        let validator_set_commitment = tagged_hash(
            b"ace/bitvm2/validator-set/v1",
            &[&bincode::serialize(&validators).unwrap()],
        );
        let public = PegOutPublicInputs {
            protocol_version: PROTOCOL_VERSION,
            ace_chain_id: 7,
            bitcoin_network: 0,
            ace_height: 9,
            ace_block_hash: [1; 32],
            ace_finality_certificate_hash: [2; 32],
            ace_validator_set_commitment: validator_set_commitment,
            bridge_account_id: hash(b"ace-bridge-authority"),
            pre_state_root: [4; 32],
            post_state_root: [5; 32],
            withdrawal_id: 1,
            withdrawal_record_hash: [6; 32],
            recipient_script_hash: [7; 32],
            gross_amount_sats: 10_000,
            operator_payout_txid: [9; 32],
            operator_payout_vout: 0,
            operator_payout_sats: 9_000,
            operator_payout_block_hash: [10; 32],
            operator_payout_block_height: 100,
            operator_payout_tx_index: 0,
            data_availability_commitment: [11; 32],
            ace_tx_count: 1,
        };
        public.validate().unwrap();
        let observed_tip_hash = [12; 32];
        let observed_tip_height = 105;
        let message = ace_runtime::types::finality::btc_payout_finality_signing_message(
            public.ace_chain_id,
            public.bitcoin_network,
            &public.operator_payout_block_hash,
            public.operator_payout_block_height,
            &observed_tip_hash,
            observed_tip_height,
            &voter,
        );
        let witness = BitcoinPayoutFinalityWitness {
            observed_tip_hash,
            observed_tip_height,
            validators,
            attestations: vec![FinalityPrecommit {
                voter,
                signature: TaggedSignature::ed25519(key.sign(&message).to_bytes()),
            }],
        };
        (public, witness)
    }

    #[test]
    fn isolated_self_consistent_header_requires_canonical_finality_certificate() {
        let (public, witness) = payout_finality_fixture();
        witness.verify(&public).unwrap();

        let mut forged = public.clone();
        forged.operator_payout_block_hash = [99; 32];
        assert_eq!(witness.verify(&forged), Err(ProofError::BitcoinFinality));
    }

    #[test]
    fn payout_certificate_requires_six_confirmations() {
        let (public, mut witness) = payout_finality_fixture();
        witness.observed_tip_height = 104;
        assert_eq!(witness.verify(&public), Err(ProofError::BitcoinFinality));
    }

    /// Mine an 80-byte header at the regtest difficulty limit. The guest has
    /// no Bitcoin library, so the test builds the bytes the same way a witness
    /// producer has to.
    fn header(parent_hash: [u8; 32], bits: u32, time: u32, salt: u8) -> Vec<u8> {
        let mut bytes = vec![0u8; 80];
        bytes[..4].copy_from_slice(&4i32.to_le_bytes());
        bytes[4..36].copy_from_slice(&parent_hash);
        bytes[36..68].copy_from_slice(&[salt; 32]);
        bytes[68..72].copy_from_slice(&time.to_le_bytes());
        bytes[72..76].copy_from_slice(&bits.to_le_bytes());
        let target = target_from_compact(bits).expect("valid regtest bits");
        for nonce in 0u32..u32::MAX {
            bytes[76..80].copy_from_slice(&nonce.to_le_bytes());
            if meets_target(&sha256d(&bytes), &target) {
                return bytes;
            }
        }
        panic!("regtest nonce space exhausted");
    }

    const REGTEST_BITS: u32 = 0x207f_ffff;

    fn header_chain(len: usize) -> Vec<Vec<u8>> {
        let mut chain = vec![header([0; 32], REGTEST_BITS, 1_000, 0)];
        for index in 1..len {
            let parent = sha256d(&chain[index - 1]);
            chain.push(header(
                parent,
                REGTEST_BITS,
                1_000 + index as u32 * 600,
                index as u8,
            ));
        }
        chain
    }

    fn header_chain_fixture_at(
        payout_height: u32,
    ) -> (PegOutPublicInputs, BitcoinHeaderChainWitness, [u8; 32], u32) {
        let chain = header_chain(MIN_PAYOUT_CONFIRMATIONS as usize);
        let (mut public, _) = payout_finality_fixture();
        public.operator_payout_block_hash = sha256d(&chain[0]);
        public.operator_payout_block_height = payout_height;
        let anchor_height = payout_height + MIN_PAYOUT_CONFIRMATIONS - 1;
        let anchor_hash = sha256d(chain.last().unwrap());
        (
            public,
            BitcoinHeaderChainWitness { headers: chain },
            anchor_hash,
            anchor_height,
        )
    }

    fn header_chain_fixture() -> (PegOutPublicInputs, BitcoinHeaderChainWitness, [u8; 32], u32) {
        header_chain_fixture_at(100)
    }

    #[test]
    fn header_chain_proves_the_attested_depth_with_real_work() {
        let (public, witness, anchor_hash, anchor_height) = header_chain_fixture();
        assert_eq!(
            witness.verify(&public, anchor_hash, anchor_height).unwrap(),
            MIN_PAYOUT_CONFIRMATIONS
        );

        // The attested anchor has to be the block the headers actually reach.
        assert_eq!(
            witness.verify(&public, [77; 32], anchor_height),
            Err(ProofError::HeaderChain)
        );
        // An anchor above the span is not covered by it.
        assert_eq!(
            witness.verify(&public, anchor_hash, anchor_height + 1),
            Err(ProofError::HeaderChain)
        );
    }

    #[test]
    fn header_chain_rejects_forged_work_broken_links_and_short_spans() {
        let (public, witness, anchor_hash, anchor_height) = header_chain_fixture();

        // A header whose hash is above its own target.
        let mut forged = witness.clone();
        let target = target_from_compact(REGTEST_BITS).unwrap();
        for nonce in 0u32..u32::MAX {
            forged.headers[3][76..80].copy_from_slice(&nonce.to_le_bytes());
            if !meets_target(&sha256d(&forged.headers[3]), &target) {
                break;
            }
        }
        assert_eq!(
            forged.verify(&public, anchor_hash, anchor_height),
            Err(ProofError::HeaderWork)
        );

        // A valid header that does not descend from its predecessor.
        let mut unlinked = witness.clone();
        unlinked.headers[2] = header([9; 32], REGTEST_BITS, 2_000, 9);
        assert_eq!(
            unlinked.verify(&public, anchor_hash, anchor_height),
            Err(ProofError::HeaderChain)
        );

        // Fewer confirmations than the protocol minimum.
        let mut shallow = witness.clone();
        shallow.headers.pop();
        assert_eq!(
            shallow.verify(&public, anchor_hash, anchor_height),
            Err(ProofError::HeaderChain)
        );

        // A span that starts at some block other than the payout block.
        let mut wrong_start = public.clone();
        wrong_start.operator_payout_block_hash = [88; 32];
        assert_eq!(
            witness.verify(&wrong_start, anchor_hash, anchor_height),
            Err(ProofError::HeaderChain)
        );

        // Difficulty may not move away from a retarget boundary. Height 101 is
        // not a boundary, so any change is refused outright.
        let mut retargeted = witness.clone();
        retargeted.headers[1] = header(sha256d(&witness.headers[0]), 0x2040_0000, 1_600, 1);
        assert_eq!(
            retargeted.verify(&public, anchor_hash, anchor_height),
            Err(ProofError::HeaderChain)
        );
    }

    #[test]
    fn difficulty_may_retarget_at_a_boundary_within_the_factor_four_bound() {
        // The payout block sits at 2015, so its child is a retarget block.
        let (public, witness, _, anchor_height) = header_chain_fixture_at(2_015);
        let rebuild = |bits: u32| {
            let mut headers = vec![witness.headers[0].clone()];
            for index in 1..witness.headers.len() {
                let parent = sha256d(&headers[index - 1]);
                headers.push(header(
                    parent,
                    bits,
                    3_000 + index as u32 * 600,
                    index as u8,
                ));
            }
            BitcoinHeaderChainWitness { headers }
        };

        // Roughly a factor of two harder: allowed at the boundary.
        let allowed = rebuild(0x2040_0000);
        let anchor = sha256d(allowed.headers.last().unwrap());
        assert_eq!(
            allowed.verify(&public, anchor, anchor_height).unwrap(),
            MIN_PAYOUT_CONFIRMATIONS
        );

        // A factor of eight is outside Bitcoin's retarget bound.
        let refused = rebuild(0x2010_0000);
        let anchor = sha256d(refused.headers.last().unwrap());
        assert_eq!(
            refused.verify(&public, anchor, anchor_height),
            Err(ProofError::HeaderChain)
        );
    }

    #[test]
    fn compact_targets_reject_non_canonical_and_negative_encodings() {
        // Sign bit set.
        assert!(target_from_compact(0x2080_0000).is_err());
        // Non-canonical mantissa (leading zero byte).
        assert!(target_from_compact(0x2000_00ff).is_err());
        // Exponent out of range.
        assert!(target_from_compact(0x0100_ffff).is_err());
        assert!(target_from_compact(0x2100_ffff).is_err());

        // Mainnet's maximum target: 0xffff * 256^26.
        let target = target_from_compact(0x1d00_ffff).unwrap();
        let mut expected = [0u8; 32];
        expected[4] = 0xff;
        expected[5] = 0xff;
        assert_eq!(target, expected);
        assert_eq!(shift_right_two(&shift_left_two(&target)), target);
    }
}
