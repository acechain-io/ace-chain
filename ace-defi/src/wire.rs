//! Consensus wire formats for ACE DeFi system transactions and indexes.

use ace_model::account::AccountId;
use ace_model::state_tree::StateTree;
use bincode::Options;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::BridgeError;
use crate::types::{
    bridge_authority_id, hash_withdrawal_completion, signed_deposit_digest, SignedDepositRecord,
    WithdrawalCompletionRecord, WithdrawalRecord,
};

pub const OP_BRIDGE_DEPOSIT: u8 = 0x0D;
pub const OP_WITHDRAWAL_COMPLETED: u8 = 0x0E;
pub const OP_OASSET_WITHDRAW: u8 = 0x13;
pub const OP_BITCOIN_HEADERS: u8 = 0x15;
pub const OP_BITCOIN_DEPOSIT: u8 = 0x16;
pub const OP_BITCOIN_WITHDRAW: u8 = 0x17;
pub const OP_BITCOIN_BUILD_BATCH: u8 = 0x18;
pub const OP_BITCOIN_BATCH_STATUS: u8 = 0x19;
pub const OP_BITCOIN_WITHDRAWAL_PROOF: u8 = 0x1A;
pub const OP_BITCOIN_REPLACE_BATCH: u8 = 0x1B;
pub const OP_OBTC_TO_BVM: u8 = 0x1C;
pub const OP_BVM_TO_OBTC: u8 = 0x1D;
pub const OP_BITCOIN_ANCHOR: u8 = 0x1E;
pub const OP_BITCOIN_CONTROLS: u8 = 0x1F;
pub const OP_BITCOIN_VAULT_ROTATION: u8 = 0x20;
/// Founder registration and pause for every external chain the binary already
/// understands. Length-prefixed like the other system envelopes so it cannot
/// be mistaken for a VM payload that shares a first byte.
pub const OP_BRIDGE_ADMIN: u8 = 0x43;
/// Bitcoin bridge control authority only: move the light client's finalized checkpoint back after a Bitcoin reorg
/// deeper than finality. Length-prefixed.
pub const OP_BITCOIN_REWIND_FINALITY: u8 = 0x44;
pub const BRIDGE_ADMIN_SET_FLAGS: u8 = 1;
pub const BRIDGE_ADMIN_REGISTER: u8 = 2;
pub const BRIDGE_ADMIN_MAP: u8 = 3;
/// Founder-only: approve an Ed25519 relayer pubkey for `ace_submitDeposit`.
pub const BRIDGE_ADMIN_APPROVE_RELAYER: u8 = 4;
/// Founder-only: replace an existing mapping's limits (`risk`) and keep its switches. A mapping's risk is set once
/// by `BRIDGE_ADMIN_MAP`; this is how its deposit and withdrawal limits are raised or lowered on a live chain.
pub const BRIDGE_ADMIN_SET_RISK: u8 = 13;
/// Founder-only: withdraw a relayer's approval. Deposit admission and withdrawal completion read the
/// approval at execution, so records the relayer signed earlier are refused as well.
pub const BRIDGE_ADMIN_REVOKE_RELAYER: u8 = 14;
/// Founder-only: register a destination profile (`destination::DestinationAdminRequest`).
pub const BRIDGE_ADMIN_REGISTER_DESTINATION: u8 =
    crate::destination::BRIDGE_ADMIN_REGISTER_DESTINATION;
pub const MAX_BITCOIN_HEADERS_PER_TX: usize = 256;
pub const MAX_BITCOIN_DEPOSIT_PROOF_BYTES: usize = 1_000_000;

const BRIDGE_DEPOSIT_DOMAIN: &[u8] = b"ace-defi:bridge-deposit:v1:";
const WITHDRAWAL_COMPLETED_DOMAIN: &[u8] = b"ace-defi:withdrawal-completed:v1:";
const WITHDRAWAL_INDEX_COUNT_DOMAIN: &[u8] = b"ace-defi:withdrawal-index-count:v1";
const WITHDRAWAL_INDEX_ID_DOMAIN: &[u8] = b"ace-defi:withdrawal-index-id:v1:";
const WITHDRAWAL_RECORD_CHUNKS_DOMAIN: &[u8] = b"ace-defi:withdrawal-record-chunks:v1:";
const WITHDRAWAL_RECORD_LEN_DOMAIN: &[u8] = b"ace-defi:withdrawal-record-len:v1:";
const WITHDRAWAL_RECORD_CHUNK_DOMAIN: &[u8] = b"ace-defi:withdrawal-record-chunk:v1:";
const RELAYER_APPROVAL_DOMAIN: &[u8] = b"ace-defi:relayer-approved:v1:";
const MAX_PENDING_WITHDRAWAL_SCAN: u64 = 10_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OAssetWithdrawRequest {
    pub nonce: u64,
    pub intent_id: [u8; 32],
    pub canonical_asset: crate::CanonicalAssetId,
    pub amount: u64,
    pub target_asset: crate::ExternalAsset,
    pub external_dest: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BitcoinHeadersSubmission {
    pub nonce: u64,
    pub headers: Vec<Vec<u8>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BitcoinDepositSubmission {
    pub nonce: u64,
    pub proof: crate::bitcoin::BtcDepositProof,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BitcoinWithdrawRequest {
    pub nonce: u64,
    pub intent_id: [u8; 32],
    pub canonical_asset: crate::CanonicalAssetId,
    pub amount_sats: u64,
    pub fee_budget_sats: u64,
    pub destination_script: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BitcoinBuildBatchRequest {
    pub nonce: u64,
    pub vault_version: u32,
    pub withdrawal_ids: Vec<u64>,
    pub fee_sats: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BitcoinBatchStatusRequest {
    pub nonce: u64,
    pub txid: [u8; 32],
    pub status: crate::bitcoin::BitcoinWithdrawalStatus,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BitcoinWithdrawalProofRequest {
    pub nonce: u64,
    pub txid: [u8; 32],
    pub proof: crate::bitcoin::BtcWithdrawalProof,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BitcoinReplaceBatchRequest {
    pub nonce: u64,
    pub previous_txid: [u8; 32],
    pub new_fee_sats: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObtcToBvmRequest {
    pub nonce: u64,
    pub canonical_asset: crate::CanonicalAssetId,
    pub amount_sats: u64,
    pub script_pubkey: Vec<u8>,
    pub conversion_id: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BvmToObtcRequest {
    pub nonce: u64,
    pub canonical_asset: crate::CanonicalAssetId,
    pub txid: [u8; 32],
    pub vout: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScriptAuthorizedBvmRedemption {
    pub request: BvmToObtcRequest,
    pub signed_transaction: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BitcoinAnchorRequest {
    pub nonce: u64,
    pub proof: crate::bitcoin::BitcoinAnchorProof,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BitcoinControlsRequest {
    pub nonce: u64,
    pub controls: crate::bitcoin::BitcoinBridgeControls,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BitcoinVaultRotationRequest {
    pub nonce: u64,
    pub descriptor: crate::bitcoin::BitcoinVaultDescriptor,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BitcoinRewindFinalityRequest {
    pub nonce: u64,
    pub height: u32,
    /// Internal byte order, as the light client stores it.
    pub hash: [u8; 32],
}

/// Founder-only administration of canonical assets and external-chain mappings.
///
/// `kind` 1 updates pause and mint flags on an existing mapping. `kind` 2
/// registers a new canonical asset. `kind` 3 maps an external asset the node
/// binary already knows onto an existing canonical asset. Unused fields are
/// ignored for the selected kind.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BridgeAdminRequest {
    pub nonce: u64,
    pub kind: u8,
    pub symbol: String,
    pub decimals: u8,
    pub asset: crate::ExternalAsset,
    pub external_decimals: u8,
    pub deposit_paused: bool,
    pub withdraw_paused: bool,
    pub mint_enabled: bool,
    pub withdraw_enabled: bool,
    pub risk_tier: crate::RiskTier,
    pub risk: crate::RiskConfig,
    /// Hex-encoded 32-byte Ed25519 public key (`BRIDGE_ADMIN_APPROVE_RELAYER` and `BRIDGE_ADMIN_REVOKE_RELAYER` only).
    #[serde(default)]
    pub relayer_pubkey_hex: String,
}

pub fn build_bitcoin_system_payload<T: Serialize>(
    opcode: u8,
    request: &T,
) -> Result<Vec<u8>, BridgeError> {
    if !matches!(
        opcode,
        OP_BITCOIN_WITHDRAW
            | OP_BITCOIN_BUILD_BATCH
            | OP_BITCOIN_BATCH_STATUS
            | OP_BITCOIN_WITHDRAWAL_PROOF
            | OP_BITCOIN_REPLACE_BATCH
            | OP_OBTC_TO_BVM
            | OP_BVM_TO_OBTC
            | OP_BITCOIN_ANCHOR
            | OP_BITCOIN_CONTROLS
            | OP_BITCOIN_VAULT_ROTATION
            | OP_BRIDGE_ADMIN
            | OP_BITCOIN_REWIND_FINALITY
    ) {
        return Err(BridgeError::Serialization(
            "invalid Bitcoin system opcode".into(),
        ));
    }
    let encoded = bincode::options()
        .with_fixint_encoding()
        .with_limit(MAX_BITCOIN_DEPOSIT_PROOF_BYTES as u64)
        .serialize(request)
        .map_err(|e| BridgeError::Serialization(e.to_string()))?;
    let mut payload = Vec::with_capacity(5 + encoded.len());
    payload.push(opcode);
    payload.extend_from_slice(&(encoded.len() as u32).to_le_bytes());
    payload.extend_from_slice(&encoded);
    Ok(payload)
}

pub(crate) fn decode_bitcoin_system_payload<T: serde::de::DeserializeOwned>(
    payload: &[u8],
    opcode: u8,
) -> Result<T, BridgeError> {
    if payload.len() < 5 || payload[0] != opcode {
        return Err(BridgeError::Serialization(
            "wrong Bitcoin system opcode".into(),
        ));
    }
    let len = u32::from_le_bytes(payload[1..5].try_into().unwrap()) as usize;
    if len > MAX_BITCOIN_DEPOSIT_PROOF_BYTES || payload.len() != 5 + len {
        return Err(BridgeError::Serialization(
            "invalid Bitcoin system payload length".into(),
        ));
    }
    bincode::options()
        .with_fixint_encoding()
        .with_limit(MAX_BITCOIN_DEPOSIT_PROOF_BYTES as u64)
        .reject_trailing_bytes()
        .deserialize(&payload[5..])
        .map_err(|e| BridgeError::Serialization(e.to_string()))
}

pub fn is_bitcoin_withdraw_payload(payload: &[u8]) -> bool {
    payload.first() == Some(&OP_BITCOIN_WITHDRAW)
}
pub fn is_bitcoin_build_batch_payload(payload: &[u8]) -> bool {
    payload.first() == Some(&OP_BITCOIN_BUILD_BATCH)
}
pub fn is_bitcoin_batch_status_payload(payload: &[u8]) -> bool {
    payload.first() == Some(&OP_BITCOIN_BATCH_STATUS)
}
pub fn is_bitcoin_withdrawal_proof_payload(payload: &[u8]) -> bool {
    payload.first() == Some(&OP_BITCOIN_WITHDRAWAL_PROOF)
}
pub fn is_bitcoin_replace_batch_payload(payload: &[u8]) -> bool {
    payload.first() == Some(&OP_BITCOIN_REPLACE_BATCH)
}
pub fn decode_bitcoin_withdraw_payload(
    payload: &[u8],
) -> Result<BitcoinWithdrawRequest, BridgeError> {
    decode_bitcoin_system_payload(payload, OP_BITCOIN_WITHDRAW)
}
pub fn decode_bitcoin_build_batch_payload(
    payload: &[u8],
) -> Result<BitcoinBuildBatchRequest, BridgeError> {
    decode_bitcoin_system_payload(payload, OP_BITCOIN_BUILD_BATCH)
}
pub fn decode_bitcoin_batch_status_payload(
    payload: &[u8],
) -> Result<BitcoinBatchStatusRequest, BridgeError> {
    decode_bitcoin_system_payload(payload, OP_BITCOIN_BATCH_STATUS)
}
pub fn decode_bitcoin_withdrawal_proof_payload(
    payload: &[u8],
) -> Result<BitcoinWithdrawalProofRequest, BridgeError> {
    decode_bitcoin_system_payload(payload, OP_BITCOIN_WITHDRAWAL_PROOF)
}
pub fn decode_bitcoin_replace_batch_payload(
    payload: &[u8],
) -> Result<BitcoinReplaceBatchRequest, BridgeError> {
    decode_bitcoin_system_payload(payload, OP_BITCOIN_REPLACE_BATCH)
}
pub fn is_obtc_to_bvm_payload(payload: &[u8]) -> bool {
    payload.first() == Some(&OP_OBTC_TO_BVM)
}
pub fn is_bvm_to_obtc_payload(payload: &[u8]) -> bool {
    payload.first() == Some(&OP_BVM_TO_OBTC)
}
pub fn decode_obtc_to_bvm_payload(payload: &[u8]) -> Result<ObtcToBvmRequest, BridgeError> {
    decode_bitcoin_system_payload(payload, OP_OBTC_TO_BVM)
}
pub fn decode_bvm_to_obtc_payload(payload: &[u8]) -> Result<BvmToObtcRequest, BridgeError> {
    decode_bitcoin_system_payload(payload, OP_BVM_TO_OBTC)
}
pub fn decode_bvm_redemption(
    payload: &[u8],
) -> Result<(BvmToObtcRequest, Option<Vec<u8>>), BridgeError> {
    // Both formats use strict, length-delimited envelopes. The original
    // fixed-width body cannot contain a signature or a trailing extension.
    if payload.len() == 5 + 8 + 32 + 32 + 4 {
        return Ok((decode_bvm_to_obtc_payload(payload)?, None));
    }
    let spend: ScriptAuthorizedBvmRedemption =
        decode_bitcoin_system_payload(payload, OP_BVM_TO_OBTC)?;
    Ok((spend.request, Some(spend.signed_transaction)))
}
pub fn is_bitcoin_anchor_payload(payload: &[u8]) -> bool {
    payload.first() == Some(&OP_BITCOIN_ANCHOR)
}
pub fn decode_bitcoin_anchor_payload(payload: &[u8]) -> Result<BitcoinAnchorRequest, BridgeError> {
    decode_bitcoin_system_payload(payload, OP_BITCOIN_ANCHOR)
}
pub fn is_bitcoin_controls_payload(payload: &[u8]) -> bool {
    payload.first() == Some(&OP_BITCOIN_CONTROLS)
}
pub fn decode_bitcoin_controls_payload(
    payload: &[u8],
) -> Result<BitcoinControlsRequest, BridgeError> {
    decode_bitcoin_system_payload(payload, OP_BITCOIN_CONTROLS)
}
/// Length-prefixed Bitcoin system envelope: `[opcode][u32 LE len][body]`.
/// Opcode `0x20` is also SVM invoke, so first-byte matching is not enough.
fn is_length_prefixed_bitcoin_system_payload(payload: &[u8], opcode: u8) -> bool {
    if payload.len() < 5 || payload[0] != opcode {
        return false;
    }
    let len = u32::from_le_bytes(payload[1..5].try_into().unwrap()) as usize;
    len > 0 && len <= MAX_BITCOIN_DEPOSIT_PROOF_BYTES && payload.len() == 5 + len
}

pub fn is_bitcoin_vault_rotation_payload(payload: &[u8]) -> bool {
    is_length_prefixed_bitcoin_system_payload(payload, OP_BITCOIN_VAULT_ROTATION)
}
pub fn is_bridge_admin_payload(payload: &[u8]) -> bool {
    is_length_prefixed_bitcoin_system_payload(payload, OP_BRIDGE_ADMIN)
}
pub fn decode_bridge_admin_payload(payload: &[u8]) -> Result<BridgeAdminRequest, BridgeError> {
    decode_bitcoin_system_payload(payload, OP_BRIDGE_ADMIN)
}
pub fn decode_bitcoin_vault_rotation_payload(
    payload: &[u8],
) -> Result<BitcoinVaultRotationRequest, BridgeError> {
    decode_bitcoin_system_payload(payload, OP_BITCOIN_VAULT_ROTATION)
}
pub fn is_bitcoin_rewind_finality_payload(payload: &[u8]) -> bool {
    is_length_prefixed_bitcoin_system_payload(payload, OP_BITCOIN_REWIND_FINALITY)
}
pub fn decode_bitcoin_rewind_finality_payload(
    payload: &[u8],
) -> Result<BitcoinRewindFinalityRequest, BridgeError> {
    decode_bitcoin_system_payload(payload, OP_BITCOIN_REWIND_FINALITY)
}

pub fn is_bitcoin_deposit_payload(payload: &[u8]) -> bool {
    payload.first() == Some(&OP_BITCOIN_DEPOSIT)
}

pub fn build_bitcoin_deposit_payload(
    nonce: u64,
    proof: &crate::bitcoin::BtcDepositProof,
) -> Result<Vec<u8>, BridgeError> {
    let encoded = bincode::options()
        .with_fixint_encoding()
        .with_limit(MAX_BITCOIN_DEPOSIT_PROOF_BYTES as u64)
        .serialize(proof)
        .map_err(|error| BridgeError::Serialization(error.to_string()))?;
    let len = u32::try_from(encoded.len())
        .map_err(|_| BridgeError::Serialization("Bitcoin deposit proof is too large".into()))?;
    let mut payload = Vec::with_capacity(13 + encoded.len());
    payload.push(OP_BITCOIN_DEPOSIT);
    payload.extend_from_slice(&nonce.to_le_bytes());
    payload.extend_from_slice(&len.to_le_bytes());
    payload.extend_from_slice(&encoded);
    Ok(payload)
}

pub fn decode_bitcoin_deposit_payload(
    payload: &[u8],
) -> Result<BitcoinDepositSubmission, BridgeError> {
    if payload.len() < 13 || payload[0] != OP_BITCOIN_DEPOSIT {
        return Err(BridgeError::InvalidDepositProof(
            "not a Bitcoin deposit proof payload".into(),
        ));
    }
    let nonce = u64::from_le_bytes(payload[1..9].try_into().unwrap());
    let len = u32::from_le_bytes(payload[9..13].try_into().unwrap()) as usize;
    if len > MAX_BITCOIN_DEPOSIT_PROOF_BYTES || payload.len() != 13 + len {
        return Err(BridgeError::InvalidDepositProof(
            "invalid Bitcoin deposit proof length".into(),
        ));
    }
    let proof = bincode::options()
        .with_fixint_encoding()
        .with_limit(MAX_BITCOIN_DEPOSIT_PROOF_BYTES as u64)
        .reject_trailing_bytes()
        .deserialize(&payload[13..])
        .map_err(|error| BridgeError::InvalidDepositProof(error.to_string()))?;
    Ok(BitcoinDepositSubmission { nonce, proof })
}

pub fn is_bitcoin_headers_payload(payload: &[u8]) -> bool {
    payload.first() == Some(&OP_BITCOIN_HEADERS)
}

pub fn build_bitcoin_headers_payload(
    nonce: u64,
    headers: &[Vec<u8>],
) -> Result<Vec<u8>, BridgeError> {
    if headers.is_empty() || headers.len() > MAX_BITCOIN_HEADERS_PER_TX {
        return Err(BridgeError::BitcoinLightClient(format!(
            "header count must be between 1 and {MAX_BITCOIN_HEADERS_PER_TX}"
        )));
    }
    if headers.iter().any(|header| header.len() != 80) {
        return Err(BridgeError::BitcoinLightClient(
            "every Bitcoin header must be exactly 80 bytes".into(),
        ));
    }
    let count = u16::try_from(headers.len()).expect("header limit fits u16");
    let mut payload = Vec::with_capacity(1 + 8 + 2 + headers.len() * 80);
    payload.push(OP_BITCOIN_HEADERS);
    payload.extend_from_slice(&nonce.to_le_bytes());
    payload.extend_from_slice(&count.to_le_bytes());
    for header in headers {
        payload.extend_from_slice(header);
    }
    Ok(payload)
}

pub fn decode_bitcoin_headers_payload(
    payload: &[u8],
) -> Result<BitcoinHeadersSubmission, BridgeError> {
    if payload.len() < 11 || payload[0] != OP_BITCOIN_HEADERS {
        return Err(BridgeError::BitcoinLightClient(
            "not a Bitcoin header submission payload".into(),
        ));
    }
    let nonce = u64::from_le_bytes(payload[1..9].try_into().unwrap());
    let count = u16::from_le_bytes(payload[9..11].try_into().unwrap()) as usize;
    if count == 0 || count > MAX_BITCOIN_HEADERS_PER_TX {
        return Err(BridgeError::BitcoinLightClient(format!(
            "header count must be between 1 and {MAX_BITCOIN_HEADERS_PER_TX}"
        )));
    }
    let expected = 11usize
        .checked_add(count.checked_mul(80).ok_or_else(|| {
            BridgeError::BitcoinLightClient("header payload length overflow".into())
        })?)
        .ok_or_else(|| BridgeError::BitcoinLightClient("header payload length overflow".into()))?;
    if payload.len() != expected {
        return Err(BridgeError::BitcoinLightClient(format!(
            "invalid header payload length: expected {expected}, got {}",
            payload.len()
        )));
    }
    Ok(BitcoinHeadersSubmission {
        nonce,
        headers: payload[11..]
            .chunks_exact(80)
            .map(|header| header.to_vec())
            .collect(),
    })
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingWithdrawalsPage {
    pub withdrawals: Vec<WithdrawalRecord>,
    pub next_index: u64,
    pub total_indexed: u64,
}

pub fn encode_signed_deposit_payload(signed: &SignedDepositRecord) -> Result<Vec<u8>, BridgeError> {
    let bytes =
        bincode::serialize(signed).map_err(|e| BridgeError::Serialization(e.to_string()))?;
    let len = u32::try_from(bytes.len()).map_err(|_| {
        BridgeError::Serialization("signed deposit payload exceeds u32 length".into())
    })?;
    let mut payload = Vec::with_capacity(1 + 4 + bytes.len());
    payload.push(OP_BRIDGE_DEPOSIT);
    payload.extend_from_slice(&len.to_le_bytes());
    payload.extend_from_slice(&bytes);
    Ok(payload)
}

pub fn is_bridge_deposit_payload(payload: &[u8]) -> bool {
    payload.first() == Some(&OP_BRIDGE_DEPOSIT)
}

pub fn decode_signed_deposit_payload(payload: &[u8]) -> Result<SignedDepositRecord, BridgeError> {
    if payload.len() < 5 || payload[0] != OP_BRIDGE_DEPOSIT {
        return Err(BridgeError::InvalidDepositProof(
            "not an ACE DeFi bridge deposit payload".into(),
        ));
    }
    let len = u32::from_le_bytes(payload[1..5].try_into().unwrap()) as usize;
    let end = 5usize.checked_add(len).ok_or_else(|| {
        BridgeError::InvalidDepositProof("deposit payload length overflow".into())
    })?;
    if payload.len() != end {
        return Err(BridgeError::InvalidDepositProof(format!(
            "invalid deposit payload length: expected {end}, got {}",
            payload.len()
        )));
    }
    // A record encoded before the mint deadline existed lacks that last field; read it as 0.
    let bytes = &payload[5..end];
    bincode::deserialize(bytes).or_else(|_| bincode::deserialize(&[bytes, &[0u8; 8]].concat())).map_err(|e| {
        BridgeError::InvalidDepositProof(format!("invalid signed deposit encoding: {e}"))
    })
}

pub fn bridge_deposit_tx_idcom(signed: &SignedDepositRecord) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(BRIDGE_DEPOSIT_DOMAIN);
    hasher.update(signed.relayer_pubkey);
    let result = hasher.finalize();
    let mut id = [0u8; 32];
    id.copy_from_slice(&result);
    id
}

pub fn encode_withdrawal_completion_payload(
    completion: &WithdrawalCompletionRecord,
) -> Result<Vec<u8>, BridgeError> {
    let bytes =
        bincode::serialize(completion).map_err(|e| BridgeError::Serialization(e.to_string()))?;
    let len = u32::try_from(bytes.len()).map_err(|_| {
        BridgeError::Serialization("withdrawal completion payload exceeds u32 length".into())
    })?;
    let mut payload = Vec::with_capacity(1 + 4 + bytes.len());
    payload.push(OP_WITHDRAWAL_COMPLETED);
    payload.extend_from_slice(&len.to_le_bytes());
    payload.extend_from_slice(&bytes);
    Ok(payload)
}

pub fn is_withdrawal_completion_payload(payload: &[u8]) -> bool {
    payload.first() == Some(&OP_WITHDRAWAL_COMPLETED)
}

pub fn is_oasset_withdraw_payload(payload: &[u8]) -> bool {
    payload.first() == Some(&OP_OASSET_WITHDRAW)
}

pub fn build_oasset_withdraw_payload(
    nonce: u64,
    intent_id: [u8; 32],
    canonical_asset: crate::CanonicalAssetId,
    amount: u64,
    target_asset: &crate::ExternalAsset,
    external_dest: &[u8],
) -> Result<Vec<u8>, BridgeError> {
    let dest_len = u16::try_from(external_dest.len())
        .map_err(|_| BridgeError::Serialization("external destination too long".into()))?;
    let encoded_asset = crate::runtime::encode_asset(target_asset);
    let mut payload =
        Vec::with_capacity(1 + 8 + 32 + 32 + 8 + encoded_asset.len() + 2 + external_dest.len());
    payload.push(OP_OASSET_WITHDRAW);
    payload.extend_from_slice(&nonce.to_le_bytes());
    payload.extend_from_slice(&intent_id);
    payload.extend_from_slice(canonical_asset.as_bytes());
    payload.extend_from_slice(&amount.to_le_bytes());
    payload.extend_from_slice(&encoded_asset);
    payload.extend_from_slice(&dest_len.to_le_bytes());
    payload.extend_from_slice(external_dest);
    Ok(payload)
}

pub fn decode_oasset_withdraw_payload(
    payload: &[u8],
) -> Result<OAssetWithdrawRequest, BridgeError> {
    if payload.len() < 1 + 8 + 32 + 32 + 8 + 2 || payload[0] != OP_OASSET_WITHDRAW {
        return Err(BridgeError::InvalidDepositProof(
            "not an OmniLiquid oAsset withdrawal payload".into(),
        ));
    }
    let mut cursor = 1;
    let nonce = u64::from_le_bytes(payload[cursor..cursor + 8].try_into().unwrap());
    cursor += 8;
    let mut intent_id = [0u8; 32];
    intent_id.copy_from_slice(&payload[cursor..cursor + 32]);
    cursor += 32;
    let mut canonical = [0u8; 32];
    canonical.copy_from_slice(&payload[cursor..cursor + 32]);
    cursor += 32;
    let amount = u64::from_le_bytes(payload[cursor..cursor + 8].try_into().unwrap());
    cursor += 8;
    let (target_asset, consumed) = decode_asset_for_wire(&payload[cursor..])?;
    cursor += consumed;
    if cursor + 2 > payload.len() {
        return Err(BridgeError::InvalidDepositProof(
            "missing external destination length".into(),
        ));
    }
    let dest_len = u16::from_le_bytes(payload[cursor..cursor + 2].try_into().unwrap()) as usize;
    cursor += 2;
    if cursor + dest_len != payload.len() {
        return Err(BridgeError::InvalidDepositProof(
            "invalid external destination length".into(),
        ));
    }
    Ok(OAssetWithdrawRequest {
        nonce,
        intent_id,
        canonical_asset: crate::CanonicalAssetId(canonical),
        amount,
        target_asset,
        external_dest: payload[cursor..].to_vec(),
    })
}

pub fn decode_withdrawal_completion_payload(
    payload: &[u8],
) -> Result<WithdrawalCompletionRecord, BridgeError> {
    if payload.len() < 5 || payload[0] != OP_WITHDRAWAL_COMPLETED {
        return Err(BridgeError::InvalidDepositProof(
            "not an ACE DeFi withdrawal completion payload".into(),
        ));
    }
    let len = u32::from_le_bytes(payload[1..5].try_into().unwrap()) as usize;
    let end = 5usize.checked_add(len).ok_or_else(|| {
        BridgeError::InvalidDepositProof("withdrawal completion payload length overflow".into())
    })?;
    if payload.len() != end {
        return Err(BridgeError::InvalidDepositProof(format!(
            "invalid withdrawal completion payload length: expected {end}, got {}",
            payload.len()
        )));
    }
    bincode::deserialize(&payload[5..end]).map_err(|e| {
        BridgeError::InvalidDepositProof(format!("invalid withdrawal completion encoding: {e}"))
    })
}

pub fn withdrawal_completion_tx_idcom(completion: &WithdrawalCompletionRecord) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(WITHDRAWAL_COMPLETED_DOMAIN);
    hasher.update(completion.relayer_pubkey);
    let result = hasher.finalize();
    let mut id = [0u8; 32];
    id.copy_from_slice(&result);
    id
}

pub fn approve_relayer_in_state(state: &mut StateTree, relayer_pubkey: [u8; 32]) {
    let mut marker = [0u8; 32];
    marker[0] = 0x01;
    state.set_storage(
        &bridge_authority_id(),
        relayer_approval_slot(&relayer_pubkey),
        marker,
    );
}

pub fn revoke_relayer_in_state(state: &mut StateTree, relayer_pubkey: [u8; 32]) {
    state.set_storage(
        &bridge_authority_id(),
        relayer_approval_slot(&relayer_pubkey),
        [0u8; 32],
    );
}

pub fn is_relayer_approved_in_state(state: &StateTree, relayer_pubkey: &[u8; 32]) -> bool {
    let stored = state.get_storage(
        &bridge_authority_id(),
        &relayer_approval_slot(relayer_pubkey),
    );
    stored[0] == 0x01
}

/// Public deterministic testnet relayer key that was historically admitted by
/// genesis. It is permanently revoked at verification time so upgraded nodes
/// fail closed even before the chain state is reset or migrated.
const REVOKED_PUBLIC_TESTNET_RELAYER: [u8; 32] = [
    0xb9, 0x66, 0xf1, 0x62, 0xa9, 0x70, 0x92, 0x78, 0xe9, 0xf2, 0x06, 0x01, 0x08, 0x2d, 0x6a, 0xce,
    0x2e, 0x2b, 0x8f, 0xcd, 0x54, 0x9d, 0xa6, 0xe6, 0x90, 0xb0, 0x2d, 0x8a, 0x40, 0x49, 0x18, 0x02,
];

fn reject_revoked_relayer(relayer_pubkey: &[u8; 32]) -> Result<(), BridgeError> {
    if relayer_pubkey == &REVOKED_PUBLIC_TESTNET_RELAYER {
        return Err(BridgeError::InvalidDepositProof(
            "relayer key is permanently revoked".into(),
        ));
    }
    Ok(())
}

pub fn verify_signed_deposit_against_state(
    state: &StateTree,
    signed: &SignedDepositRecord,
) -> Result<(), BridgeError> {
    crate::deposit::ensure_relayer_deposit_asset(&signed.deposit.asset)?;
    reject_revoked_relayer(&signed.relayer_pubkey)?;
    if !is_relayer_approved_in_state(state, &signed.relayer_pubkey) {
        return Err(BridgeError::InvalidDepositProof(
            "relayer not in state-approved set".into(),
        ));
    }
    // A vault refunds an unminted deposit only with an attested ACE block later than its mint deadline,
    // so a vault deposit without a deadline could never be proven unminted and closed.
    if !signed.deposit.source_contract.is_empty() && signed.mint_deadline == 0 {
        return Err(BridgeError::InvalidDepositProof(
            "vault deposit must carry a mint deadline".into(),
        ));
    }
    let ace_chain_id = bridge_chain_id(state).ok_or_else(|| {
        BridgeError::InvalidDepositProof("bridge ACE chain id is not initialized".into())
    })?;
    verify_signed_deposit_signature(signed, ace_chain_id)
}

/// The ACE chain id this state's bridge mints for. Written at genesis or by
/// the deterministic consensus migration; deposit signatures are bound to it.
pub fn bridge_chain_id(state: &StateTree) -> Option<u64> {
    let stored = state.get_storage(&bridge_authority_id(), &bridge_chain_id_slot());
    (stored[8] == 0x01).then(|| u64::from_le_bytes(stored[..8].try_into().expect("8 bytes")))
}

pub fn set_bridge_chain_id(state: &mut StateTree, ace_chain_id: u64) {
    let mut value = [0u8; 32];
    value[..8].copy_from_slice(&ace_chain_id.to_le_bytes());
    value[8] = 0x01;
    state.set_storage(&bridge_authority_id(), bridge_chain_id_slot(), value);
}

fn bridge_chain_id_slot() -> [u8; 32] {
    domain_slot(b"ace-defi:bridge-chain-id:v1", &[])
}

pub fn verify_signed_deposit_signature(
    signed: &SignedDepositRecord,
    ace_chain_id: u64,
) -> Result<(), BridgeError> {
    let deposit_hash = signed_deposit_digest(&signed.deposit, signed.mint_deadline, ace_chain_id);
    let verifying_key = ed25519_dalek::VerifyingKey::from_bytes(&signed.relayer_pubkey)
        .map_err(|e| BridgeError::InvalidDepositProof(format!("invalid relayer pubkey: {e}")))?;
    let signature = ed25519_dalek::Signature::from_bytes(&signed.relayer_signature);
    verifying_key
        .verify_strict(&deposit_hash, &signature)
        .map_err(|e| BridgeError::InvalidDepositProof(format!("invalid signature: {e}")))
}

pub fn verify_withdrawal_completion_against_state(
    state: &StateTree,
    completion: &WithdrawalCompletionRecord,
) -> Result<(), BridgeError> {
    reject_revoked_relayer(&completion.relayer_pubkey)?;
    if !is_relayer_approved_in_state(state, &completion.relayer_pubkey) {
        return Err(BridgeError::InvalidDepositProof(
            "relayer not in state-approved set".into(),
        ));
    }
    let Some(record) = load_indexed_withdrawal_record(state, completion.withdrawal_id)? else {
        return Err(BridgeError::InvalidDepositProof(format!(
            "withdrawal {} not found",
            completion.withdrawal_id
        )));
    };
    if record.completed {
        return Err(BridgeError::InvalidDepositProof(format!(
            "withdrawal {} already completed",
            completion.withdrawal_id
        )));
    }
    // Bitcoin peg-outs complete only by an SPV proof of the federated batch.
    if record.asset.chain() == crate::types::ExternalChain::Bitcoin {
        return Err(BridgeError::InvalidDepositProof(format!(
            "withdrawal {} is a Bitcoin peg-out and completes only by SPV",
            completion.withdrawal_id
        )));
    }
    if record.asset.chain() != completion.destination_chain {
        return Err(BridgeError::InvalidDepositProof(format!(
            "withdrawal chain mismatch: record {}, completion {}",
            record.asset.chain(),
            completion.destination_chain
        )));
    }
    if record.asset != completion.released_asset {
        return Err(BridgeError::InvalidDepositProof(format!(
            "withdrawal {} released asset mismatch",
            completion.withdrawal_id
        )));
    }
    if record.external_dest != completion.released_recipient {
        return Err(BridgeError::InvalidDepositProof(format!(
            "withdrawal {} released recipient mismatch",
            completion.withdrawal_id
        )));
    }
    if record.amount != completion.released_amount {
        return Err(BridgeError::InvalidDepositProof(format!(
            "withdrawal {} released amount mismatch",
            completion.withdrawal_id
        )));
    }
    let expected_record_hash = crate::withdraw::hash_withdrawal_record(&record);
    if completion.withdrawal_record_hash != expected_record_hash {
        return Err(BridgeError::InvalidDepositProof(format!(
            "withdrawal {} record hash mismatch",
            completion.withdrawal_id
        )));
    }

    let ace_chain_id = bridge_chain_id(state).ok_or_else(|| {
        BridgeError::InvalidDepositProof(
            "bridge ACE chain id is not initialized; refusing withdrawal completion".to_string(),
        )
    })?;
    let completion_hash = hash_withdrawal_completion(completion, ace_chain_id);
    let verifying_key = ed25519_dalek::VerifyingKey::from_bytes(&completion.relayer_pubkey)
        .map_err(|e| BridgeError::InvalidDepositProof(format!("invalid relayer pubkey: {e}")))?;
    let signature = ed25519_dalek::Signature::from_bytes(&completion.relayer_signature);
    verifying_key
        .verify_strict(&completion_hash, &signature)
        .map_err(|e| BridgeError::InvalidDepositProof(format!("invalid signature: {e}")))
}

pub fn index_withdrawal_record(
    state: &mut StateTree,
    record: &WithdrawalRecord,
) -> Result<(), BridgeError> {
    let owner = bridge_authority_id();
    let existing = load_indexed_withdrawal_record(state, record.withdrawal_id)?;
    if existing.is_none() {
        let index = read_u64_slot(state, &owner, withdrawal_index_count_slot());
        write_u64_slot(
            state,
            &owner,
            withdrawal_index_id_slot(index),
            record.withdrawal_id,
        );
        write_u64_slot(state, &owner, withdrawal_index_count_slot(), index + 1);
        // The Phase B accumulator is append-only, so it is fed exactly once,
        // on first index. Later writes only flip `completed`.
        crate::phase_b_accumulator::record_withdrawal(state, record)?;
    }
    write_withdrawal_record(state, &owner, record)
}

pub fn mark_indexed_withdrawal_completed(
    state: &mut StateTree,
    withdrawal_id: u64,
) -> Result<(), BridgeError> {
    if let Some(mut record) = load_indexed_withdrawal_record(state, withdrawal_id)? {
        record.completed = true;
        write_withdrawal_record(state, &bridge_authority_id(), &record)?;
    }
    Ok(())
}

pub fn complete_indexed_withdrawal(
    state: &mut StateTree,
    completion: &WithdrawalCompletionRecord,
) -> Result<WithdrawalRecord, BridgeError> {
    let snapshot = state.snapshot();
    match complete_indexed_withdrawal_inner(state, completion) {
        Ok(record) => Ok(record),
        Err(error) => {
            state.rollback(snapshot);
            Err(error)
        }
    }
}

fn complete_indexed_withdrawal_inner(
    state: &mut StateTree,
    completion: &WithdrawalCompletionRecord,
) -> Result<WithdrawalRecord, BridgeError> {
    verify_withdrawal_completion_against_state(state, completion)?;
    let mut record = load_indexed_withdrawal_record(state, completion.withdrawal_id)?
        .ok_or_else(|| BridgeError::InvalidDepositProof("withdrawal not found".into()))?;
    record.completed = true;
    write_withdrawal_record(state, &bridge_authority_id(), &record)?;
    // Only an oAsset withdrawal reserved a reserve position; a legacy wrapped one of a mapped asset did not.
    let mapping = if crate::withdraw::is_legacy_wrapped_withdrawal(state, &record) {
        None
    } else {
        crate::canonical::CanonicalAssetRegistry::get_mapping(state, &record.asset)?
    };
    if let Some(mapping) = mapping {
        let canonical_amount = u64::try_from(crate::canonical::normalize_amount(
            record.amount,
            mapping.external_decimals,
            mapping.canonical_decimals,
        )?)
        .map_err(|_| BridgeError::ArithmeticOverflow)?;
        crate::reserve::ReserveAccounting::finalize_withdrawal(
            state,
            &record.asset,
            canonical_amount,
            record.requested_at,
        )?;
    }
    let mut marker = [0u8; 32];
    marker[0] = 0x01;
    state.set_storage(
        &bridge_authority_id(),
        crate::withdraw::withdrawal_completed_slot(completion.withdrawal_id),
        marker,
    );
    Ok(record)
}

pub fn list_pending_withdrawals(
    state: &StateTree,
    since_slot: u64,
) -> Result<Vec<WithdrawalRecord>, BridgeError> {
    let owner = bridge_authority_id();
    let count = read_u64_slot(state, &owner, withdrawal_index_count_slot());
    if count > MAX_PENDING_WITHDRAWAL_SCAN {
        return Err(BridgeError::Serialization(
            "pending withdrawal history exceeds the legacy RPC scan budget; use the paged API"
                .into(),
        ));
    }
    let mut out = Vec::new();

    for index in 0..count {
        let withdrawal_id = read_u64_slot(state, &owner, withdrawal_index_id_slot(index));
        if let Some(record) = load_indexed_withdrawal_record(state, withdrawal_id)? {
            if !record.completed && record.requested_at >= since_slot {
                out.push(record);
            }
        }
    }
    out.sort_by_key(|record| record.withdrawal_id);
    Ok(out)
}

pub fn list_pending_withdrawals_page(
    state: &StateTree,
    start_index: u64,
    limit: u64,
) -> Result<PendingWithdrawalsPage, BridgeError> {
    let owner = bridge_authority_id();
    let count = read_u64_slot(state, &owner, withdrawal_index_count_slot());
    let limit = limit.clamp(1, 1_000);
    let scan_limit = limit
        .saturating_mul(16)
        .clamp(256, MAX_PENDING_WITHDRAWAL_SCAN);
    let mut out = Vec::new();
    let mut index = start_index.min(count);
    let scan_end = index.saturating_add(scan_limit).min(count);
    while index < scan_end && (out.len() as u64) < limit {
        let withdrawal_id = read_u64_slot(state, &owner, withdrawal_index_id_slot(index));
        if let Some(record) = load_indexed_withdrawal_record(state, withdrawal_id)? {
            if !record.completed {
                out.push(record);
            }
        }
        index += 1;
    }
    Ok(PendingWithdrawalsPage {
        withdrawals: out,
        next_index: index,
        total_indexed: count,
    })
}

pub fn load_indexed_withdrawal_record(
    state: &StateTree,
    withdrawal_id: u64,
) -> Result<Option<WithdrawalRecord>, BridgeError> {
    let owner = bridge_authority_id();
    let chunks = read_u64_slot(
        state,
        &owner,
        withdrawal_record_chunk_count_slot(withdrawal_id),
    );
    if chunks == 0 {
        return Ok(None);
    }
    let byte_len = read_u64_slot(state, &owner, withdrawal_record_len_slot(withdrawal_id));
    let mut bytes = Vec::with_capacity(chunks as usize * 32);
    for idx in 0..chunks {
        let chunk = state.get_storage(&owner, &withdrawal_record_chunk_slot(withdrawal_id, idx));
        bytes.extend_from_slice(&chunk);
    }
    let byte_len = usize::try_from(byte_len)
        .map_err(|_| BridgeError::Serialization("withdrawal byte length overflow".into()))?;
    if byte_len > bytes.len() {
        return Err(BridgeError::Serialization(
            "withdrawal byte length exceeds stored chunks".into(),
        ));
    }
    bytes.truncate(byte_len);
    let record = bincode::deserialize(&bytes)
        .map_err(|e| BridgeError::Serialization(format!("withdrawal decode failed: {e}")))?;
    Ok(Some(record))
}

fn write_withdrawal_record(
    state: &mut StateTree,
    owner: &AccountId,
    record: &WithdrawalRecord,
) -> Result<(), BridgeError> {
    let bytes =
        bincode::serialize(record).map_err(|e| BridgeError::Serialization(e.to_string()))?;
    let chunks = bytes.len().div_ceil(32) as u64;
    write_u64_slot(
        state,
        owner,
        withdrawal_record_chunk_count_slot(record.withdrawal_id),
        chunks,
    );
    write_u64_slot(
        state,
        owner,
        withdrawal_record_len_slot(record.withdrawal_id),
        bytes.len() as u64,
    );
    for (idx, chunk) in bytes.chunks(32).enumerate() {
        let mut slot_value = [0u8; 32];
        slot_value[..chunk.len()].copy_from_slice(chunk);
        state.set_storage(
            owner,
            withdrawal_record_chunk_slot(record.withdrawal_id, idx as u64),
            slot_value,
        );
    }
    Ok(())
}

fn read_u64_slot(state: &StateTree, owner: &AccountId, slot: [u8; 32]) -> u64 {
    let value = state.get_storage(owner, &slot);
    u64::from_le_bytes(value[0..8].try_into().unwrap())
}

fn write_u64_slot(state: &mut StateTree, owner: &AccountId, slot: [u8; 32], value: u64) {
    let mut encoded = [0u8; 32];
    encoded[0..8].copy_from_slice(&value.to_le_bytes());
    state.set_storage(owner, slot, encoded);
}

fn withdrawal_index_count_slot() -> [u8; 32] {
    domain_slot(WITHDRAWAL_INDEX_COUNT_DOMAIN, &[])
}

fn withdrawal_index_id_slot(index: u64) -> [u8; 32] {
    domain_slot(WITHDRAWAL_INDEX_ID_DOMAIN, &index.to_le_bytes())
}

fn relayer_approval_slot(relayer_pubkey: &[u8; 32]) -> [u8; 32] {
    domain_slot(RELAYER_APPROVAL_DOMAIN, relayer_pubkey)
}

fn withdrawal_record_chunk_count_slot(withdrawal_id: u64) -> [u8; 32] {
    domain_slot(
        WITHDRAWAL_RECORD_CHUNKS_DOMAIN,
        &withdrawal_id.to_le_bytes(),
    )
}

fn withdrawal_record_len_slot(withdrawal_id: u64) -> [u8; 32] {
    domain_slot(WITHDRAWAL_RECORD_LEN_DOMAIN, &withdrawal_id.to_le_bytes())
}

fn withdrawal_record_chunk_slot(withdrawal_id: u64, chunk_index: u64) -> [u8; 32] {
    let mut data = Vec::with_capacity(16);
    data.extend_from_slice(&withdrawal_id.to_le_bytes());
    data.extend_from_slice(&chunk_index.to_le_bytes());
    domain_slot(WITHDRAWAL_RECORD_CHUNK_DOMAIN, &data)
}

fn domain_slot(domain: &[u8], data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(domain);
    hasher.update(data);
    let result = hasher.finalize();
    let mut slot = [0u8; 32];
    slot.copy_from_slice(&result);
    slot
}

fn decode_asset_for_wire(data: &[u8]) -> Result<(crate::ExternalAsset, usize), BridgeError> {
    use crate::ExternalChain;
    if data.is_empty() {
        return Err(BridgeError::InvalidDepositProof("empty asset tag".into()));
    }
    match data[0] {
        0x01 => {
            if data.len() < 2 {
                return Err(BridgeError::InvalidDepositProof("missing chain id".into()));
            }
            let chain = ExternalChain::from_builtin_id(u32::from(data[1])).ok_or_else(|| {
                BridgeError::InvalidDepositProof(format!("unknown native chain id {}", data[1]))
            })?;
            Ok((crate::ExternalAsset::Native(chain), 2))
        }
        0x02 => {
            if data.len() < 21 {
                return Err(BridgeError::InvalidDepositProof(
                    "truncated ERC20 asset".into(),
                ));
            }
            let mut addr = [0u8; 20];
            addr.copy_from_slice(&data[1..21]);
            Ok((crate::ExternalAsset::Erc20(addr), 21))
        }
        0x03 => {
            if data.len() < 33 {
                return Err(BridgeError::InvalidDepositProof(
                    "truncated SPL asset".into(),
                ));
            }
            let mut mint = [0u8; 32];
            mint.copy_from_slice(&data[1..33]);
            Ok((crate::ExternalAsset::SplToken(mint), 33))
        }
        0x04 => {
            if data.len() < 21 {
                return Err(BridgeError::InvalidDepositProof(
                    "truncated TRC20 asset".into(),
                ));
            }
            let mut addr = [0u8; 20];
            addr.copy_from_slice(&data[1..21]);
            Ok((crate::ExternalAsset::Trc20(addr), 21))
        }
        0x05 => {
            if data.len() < 21 {
                return Err(BridgeError::InvalidDepositProof(
                    "truncated BEP20 asset".into(),
                ));
            }
            let mut addr = [0u8; 20];
            addr.copy_from_slice(&data[1..21]);
            Ok((crate::ExternalAsset::Bep20(addr), 21))
        }
        0x06 => {
            if data.len() < 33 {
                return Err(BridgeError::InvalidDepositProof(
                    "truncated Aptos fungible asset".into(),
                ));
            }
            let mut metadata = [0u8; 32];
            metadata.copy_from_slice(&data[1..33]);
            Ok((crate::ExternalAsset::AptosFa(metadata), 33))
        }
        0x07 | 0x08 => crate::chain_registry::decode_registered_asset(data)
            .map_err(BridgeError::InvalidDepositProof)?
            .ok_or_else(|| BridgeError::InvalidDepositProof("unknown asset tag".into())),
        other => Err(BridgeError::InvalidDepositProof(format!(
            "unknown asset tag {other}"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ace_model::state_tree::StateTree;
    use ed25519_dalek::{Signer, SigningKey};

    use crate::types::{
        hash_deposit_record, hash_withdrawal_completion, DepositRecord, ExternalAsset,
        ExternalChain, SignedDepositRecord, WithdrawalCompletionRecord,
    };

    #[test]
    fn withdrawal_index_round_trips_and_filters_completed() {
        let mut state = StateTree::new();
        let mut record = WithdrawalRecord {
            withdrawal_id: 7,
            intent_id: [1u8; 32],
            asset: ExternalAsset::Native(ExternalChain::Ethereum),
            amount: 42,
            sender: AccountId::from_bytes([2u8; 32]),
            external_dest: vec![3u8; 20],
            requested_at: 10,
            completed: false,
        };

        index_withdrawal_record(&mut state, &record).unwrap();
        assert_eq!(
            list_pending_withdrawals(&state, 0).unwrap(),
            vec![record.clone()]
        );
        assert!(list_pending_withdrawals(&state, 11).unwrap().is_empty());

        record.completed = true;
        index_withdrawal_record(&mut state, &record).unwrap();
        assert!(list_pending_withdrawals(&state, 0).unwrap().is_empty());
    }

    #[test]
    fn signed_deposit_requires_state_approved_relayer() {
        let mut state = StateTree::new();
        set_bridge_chain_id(&mut state, 122_766);
        let signing_key = SigningKey::from_bytes(&[9u8; 32]);
        let deposit = DepositRecord {
            deposit_id: [1u8; 32],
            intent_id: [2u8; 32],
            asset: ExternalAsset::Native(ExternalChain::Ethereum),
            amount: 10,
            recipient: AccountId::from_bytes([3u8; 32]),
            processed_at: 4,
            source_sender: vec![],
            source_chain_id: 0,
            source_contract: vec![],
            source_nonce: 0,
        };
        let signature = signing_key.sign(&hash_deposit_record(&deposit, 122_766));
        let signed = SignedDepositRecord {
            deposit,
            relayer_pubkey: signing_key.verifying_key().to_bytes(),
            mint_deadline: 0,
            relayer_signature: signature.to_bytes(),
        };

        assert!(verify_signed_deposit_against_state(&state, &signed).is_err());
        approve_relayer_in_state(&mut state, signed.relayer_pubkey);
        assert!(verify_signed_deposit_against_state(&state, &signed).is_ok());
        let mut bitcoin = signed;
        bitcoin.deposit.asset = ExternalAsset::Native(ExternalChain::Bitcoin);
        bitcoin.relayer_signature = signing_key.sign(&hash_deposit_record(&bitcoin.deposit, 122_766)).to_bytes();
        assert!(matches!(verify_signed_deposit_against_state(&state, &bitcoin),
            Err(BridgeError::InvalidDepositProof(reason)) if reason.contains("SPV")));
    }

    /// A vault deposit (non-empty `source_contract`) without a mint deadline is refused, because the
    /// vault could never prove it unminted for a refund; the same deposit with a deadline is accepted.
    #[test]
    fn vault_deposit_without_a_mint_deadline_is_refused() {
        let mut state = StateTree::new();
        set_bridge_chain_id(&mut state, 122_766);
        let signing_key = SigningKey::from_bytes(&[9u8; 32]);
        approve_relayer_in_state(&mut state, signing_key.verifying_key().to_bytes());
        let deposit = DepositRecord {
            deposit_id: [1u8; 32],
            intent_id: [2u8; 32],
            asset: ExternalAsset::Erc20([0x11; 20]),
            amount: 10,
            recipient: AccountId::from_bytes([3u8; 32]),
            processed_at: 4,
            source_sender: vec![0x22; 20],
            source_chain_id: 1,
            source_contract: vec![0x33; 20],
            source_nonce: 1,
        };
        let sign = |mint_deadline: u64| SignedDepositRecord {
            relayer_pubkey: signing_key.verifying_key().to_bytes(),
            mint_deadline,
            relayer_signature: signing_key
                .sign(&signed_deposit_digest(&deposit, mint_deadline, 122_766))
                .to_bytes(),
            deposit: deposit.clone(),
        };

        let error = verify_signed_deposit_against_state(&state, &sign(0)).unwrap_err();
        assert!(error.to_string().contains("mint deadline"), "{error}");
        assert!(verify_signed_deposit_against_state(&state, &sign(1_700_000_000)).is_ok());
    }

    #[test]
    fn a_signature_made_for_another_ace_network_is_refused() {
        let signing_key = SigningKey::from_bytes(&[9u8; 32]);
        let deposit = DepositRecord {
            deposit_id: [1u8; 32],
            intent_id: [2u8; 32],
            asset: ExternalAsset::Native(ExternalChain::Ethereum),
            amount: 10,
            recipient: AccountId::from_bytes([3u8; 32]),
            processed_at: 4,
            source_sender: vec![],
            source_chain_id: 0,
            source_contract: vec![],
            source_nonce: 0,
        };
        // The same relayer key is approved on both networks, which is exactly when a replay would work.
        let signed_for_other = SignedDepositRecord {
            relayer_pubkey: signing_key.verifying_key().to_bytes(),
            mint_deadline: 0,
            relayer_signature: signing_key
                .sign(&hash_deposit_record(&deposit, 42))
                .to_bytes(),
            deposit,
        };

        let mut state = StateTree::new();
        approve_relayer_in_state(&mut state, signed_for_other.relayer_pubkey);
        // A bridge that was never given a chain id fails closed.
        assert!(verify_signed_deposit_against_state(&state, &signed_for_other).is_err());
        set_bridge_chain_id(&mut state, 122_766);
        assert!(verify_signed_deposit_against_state(&state, &signed_for_other).is_err());
        set_bridge_chain_id(&mut state, 42);
        assert!(verify_signed_deposit_against_state(&state, &signed_for_other).is_ok());
        assert_eq!(bridge_chain_id(&state), Some(42));
    }

    #[test]
    fn publicly_derived_testnet_relayer_stays_revoked_even_if_state_approved() {
        let mut state = StateTree::new();
        approve_relayer_in_state(&mut state, REVOKED_PUBLIC_TESTNET_RELAYER);
        let signed = SignedDepositRecord {
            deposit: DepositRecord {
                deposit_id: [1u8; 32],
                intent_id: [2u8; 32],
                asset: ExternalAsset::Native(ExternalChain::Ethereum),
                amount: 10,
                recipient: AccountId::from_bytes([3u8; 32]),
                processed_at: 4,
                source_sender: vec![],
                source_chain_id: 0,
                source_contract: vec![],
                source_nonce: 0,
            },
            relayer_pubkey: REVOKED_PUBLIC_TESTNET_RELAYER,
            mint_deadline: 0,
            relayer_signature: [0u8; 64],
        };

        let error = verify_signed_deposit_against_state(&state, &signed).unwrap_err();
        assert!(error.to_string().contains("permanently revoked"));
    }

    #[test]
    fn oasset_withdraw_payload_round_trips_evm_assets() {
        let canonical = crate::CanonicalAssetId([9u8; 32]);
        let intent_id = [7u8; 32];
        let external_dest = vec![6u8; 20];

        for target_asset in [
            ExternalAsset::Erc20([1u8; 20]),
            ExternalAsset::Bep20([2u8; 20]),
        ] {
            let payload = build_oasset_withdraw_payload(
                11,
                intent_id,
                canonical,
                1_000_000,
                &target_asset,
                &external_dest,
            )
            .unwrap();
            assert!(is_oasset_withdraw_payload(&payload));

            let decoded = decode_oasset_withdraw_payload(&payload).unwrap();
            assert_eq!(decoded.nonce, 11);
            assert_eq!(decoded.intent_id, intent_id);
            assert_eq!(decoded.canonical_asset, canonical);
            assert_eq!(decoded.amount, 1_000_000);
            assert_eq!(decoded.target_asset, target_asset);
            assert_eq!(decoded.external_dest, external_dest);
        }
    }

    #[test]
    fn bitcoin_header_payload_is_bounded_and_round_trips() {
        let headers = vec![vec![1u8; 80], vec![2u8; 80]];
        let payload = build_bitcoin_headers_payload(9, &headers).unwrap();
        assert!(is_bitcoin_headers_payload(&payload));
        assert_eq!(
            decode_bitcoin_headers_payload(&payload).unwrap(),
            BitcoinHeadersSubmission { nonce: 9, headers }
        );

        assert!(build_bitcoin_headers_payload(0, &[]).is_err());
        assert!(build_bitcoin_headers_payload(0, &[vec![0u8; 79]]).is_err());
        let mut trailing = payload;
        trailing.push(0);
        assert!(decode_bitcoin_headers_payload(&trailing).is_err());
    }

    #[test]
    fn bitcoin_deposit_payload_round_trips_and_rejects_trailing_data() {
        let proof = crate::bitcoin::BtcDepositProof {
            network: crate::bitcoin::BitcoinNetwork::Regtest,
            vault_version: 1,
            block_hash: [1; 32],
            tx_index: 2,
            merkle_branch: vec![[3; 32]],
            raw_transaction: vec![4; 100],
            vout: 5,
            deposit_intent: [6; 32],
            recipient: AccountId::from_bytes([7; 32]),
            refund_xonly: [0; 32],
            sweep_block_hash: [0; 32],
            sweep_tx_index: 0,
            sweep_merkle_branch: vec![],
            sweep_raw_transaction: vec![],
            sweep_vin: 0,
            coinbase_raw_transaction: vec![9; 60],
            coinbase_merkle_branch: vec![[10; 32]],
        };
        let payload = build_bitcoin_deposit_payload(8, &proof).unwrap();
        assert_eq!(
            decode_bitcoin_deposit_payload(&payload).unwrap(),
            BitcoinDepositSubmission { nonce: 8, proof }
        );
        let mut trailing = payload;
        trailing.push(0);
        assert!(decode_bitcoin_deposit_payload(&trailing).is_err());
    }

    #[test]
    fn withdrawal_completion_requires_approved_relayer_and_marks_index() {
        let mut state = StateTree::new();
        set_bridge_chain_id(&mut state, 122_766);
        let record = WithdrawalRecord {
            withdrawal_id: 9,
            intent_id: [1u8; 32],
            asset: ExternalAsset::Native(ExternalChain::Ethereum),
            amount: 42,
            sender: AccountId::from_bytes([2u8; 32]),
            external_dest: vec![3u8; 20],
            requested_at: 10,
            completed: false,
        };
        index_withdrawal_record(&mut state, &record).unwrap();

        let signing_key = SigningKey::from_bytes(&[8u8; 32]);
        let mut completion = WithdrawalCompletionRecord {
            withdrawal_id: record.withdrawal_id,
            destination_chain: ExternalChain::Ethereum,
            external_tx_hash: [4u8; 32],
            withdrawal_record_hash: crate::withdraw::hash_withdrawal_record(&record),
            released_asset: record.asset.clone(),
            released_recipient: record.external_dest.clone(),
            released_amount: record.amount,
            gateway_address: vec![5u8; 20],
            relayer_pubkey: signing_key.verifying_key().to_bytes(),
            relayer_signature: [0u8; 64],
        };
        let signature = signing_key.sign(&hash_withdrawal_completion(&completion, 122_766));
        completion.relayer_signature = signature.to_bytes();

        assert!(verify_withdrawal_completion_against_state(&state, &completion).is_err());
        approve_relayer_in_state(&mut state, completion.relayer_pubkey);
        completion.relayer_signature = signing_key
            .sign(&hash_withdrawal_completion(&completion, 42))
            .to_bytes();
        assert!(
            verify_withdrawal_completion_against_state(&state, &completion).is_err(),
            "a completion signed for another ACE network must not replay"
        );
        completion.relayer_signature = signing_key
            .sign(&hash_withdrawal_completion(&completion, 122_766))
            .to_bytes();
        assert!(verify_withdrawal_completion_against_state(&state, &completion).is_ok());

        let completed = complete_indexed_withdrawal(&mut state, &completion).unwrap();
        assert!(completed.completed);
        assert!(list_pending_withdrawals(&state, 0).unwrap().is_empty());
        assert!(verify_withdrawal_completion_against_state(&state, &completion).is_err());
    }

    #[test]
    fn svm_invoke_is_not_bitcoin_vault_rotation() {
        // NFT/SVM invoke: `[0x20][program_id:32][num_accounts][accounts...][data]`
        let mut svm = vec![0x20];
        svm.extend_from_slice(&[0u8; 32]);
        svm.push(1);
        svm.extend_from_slice(&[0x11u8; 32]);
        svm.extend_from_slice(&[0x00, 0x02]);
        assert!(!is_bitcoin_vault_rotation_payload(&svm));

        let encoded = vec![1u8, 2, 3, 4];
        let mut bitcoin = vec![OP_BITCOIN_VAULT_ROTATION];
        bitcoin.extend_from_slice(&(encoded.len() as u32).to_le_bytes());
        bitcoin.extend_from_slice(&encoded);
        assert!(is_bitcoin_vault_rotation_payload(&bitcoin));
    }
}
