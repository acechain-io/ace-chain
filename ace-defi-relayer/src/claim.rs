//! Operator/watcher helper: turn an ACE withdrawal plus the two ACE
//! certificates into a BitVM2 reimbursement claim.
//!
//! The claim this module produces is the local bookkeeping object an operator
//! opens and a watcher independently reproduces. It is *not* a Bitcoin
//! transaction and it does not release funds: an actual reimbursement still
//! requires the pinned BitVM2 graph, a real Groth16 proof and the on-chain
//! challenge/disprove paths described in `docs/btc-L2-bitvm2.md`.
//!
//! Everything here is deterministic, so an operator and an unrelated watcher
//! that see the same ACE data derive byte-identical public inputs, the same
//! claim id, and therefore the same replay-protection keys.

use ace_bitvm_exit::{
    ClaimMode, ClaimRegistry, GraphManifest, PegOutPublicInputs, ReimbursementClaim, ToolchainLock,
    ValidatorSetEpoch,
};
use ace_defi::bitcoin::BitcoinWithdrawal;
use ace_runtime::types::block::BlockHeader;
use ace_runtime::types::finality::{BtcHardFinalityCertificate, BtcPayoutFinalityCertificate};
use bitcoin::hashes::Hash as _;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::bitvm::build_pegout_public_inputs;
use crate::error::{RelayerError, Result};

/// Everything needed to reproduce a claim from ACE data.
///
/// `raw_operator_payout_block_hex` is the full Bitcoin block that contains the
/// operator's payout, so the operator and any watcher validate the same bytes
/// rather than trusting an index server.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClaimRequest {
    pub ace_chain_id: u32,
    pub parent_header: BlockHeader,
    pub finalized_header: BlockHeader,
    pub withdrawal: BitcoinWithdrawal,
    pub raw_operator_payout_block_hex: String,
    pub payout_block_height: u32,
    /// Display (big-endian) txid hex, as printed by `bitcoin-cli`.
    pub payout_txid: String,
    pub payout_vout: u32,
    /// 80-byte headers descending from the payout block, oldest first, as hex.
    /// The payout block's own header comes from the raw block above, so this
    /// list carries `MIN_PAYOUT_CONFIRMATIONS - 1` entries at minimum.
    #[serde(default)]
    pub payout_confirmation_headers_hex: Vec<String>,
    /// The frozen validator snapshot and vault version this claim belongs to.
    /// Absent means "unstated", which is refused rather than guessed.
    #[serde(default)]
    pub validator_set_epoch: Option<ValidatorSetEpoch>,
    pub operator_bond_sats: u64,
    /// Bitcoin height at which the claim is opened (starts the challenge window).
    pub bitcoin_height: u32,
    /// Supplied inline, or fetched from `ace_rpc_url` when absent.
    #[serde(default)]
    pub hard_finality_certificate: Option<BtcHardFinalityCertificate>,
    #[serde(default)]
    pub payout_finality_certificate: Option<BtcPayoutFinalityCertificate>,
    #[serde(default)]
    pub ace_rpc_url: Option<String>,
}

/// Canonical commitment to the proof bytes recorded in the claim.
pub fn proof_bytes_hash(proof: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"ace/bitvm2/proof-bytes/v1");
    hasher.update((proof.len() as u64).to_le_bytes());
    hasher.update(proof);
    hasher.finalize().into()
}

fn decode_display_hash(value: &str) -> Result<[u8; 32]> {
    let bytes = hex::decode(value.trim_start_matches("0x"))
        .map_err(|_| RelayerError::ValidationError(format!("invalid hex hash: {value}")))?;
    let mut hash: [u8; 32] = bytes
        .try_into()
        .map_err(|_| RelayerError::ValidationError(format!("hash is not 32 bytes: {value}")))?;
    hash.reverse();
    Ok(hash)
}

async fn ace_rpc_call(rpc_url: &str, method: &str, params: Value) -> Result<Value> {
    let response: Value = crate::http_client()
        .post(rpc_url)
        .json(&json!({"jsonrpc": "2.0", "id": 1u64, "method": method, "params": params}))
        .send()
        .await
        .map_err(|e| RelayerError::AceError(e.to_string()))?
        .json()
        .await
        .map_err(|e| RelayerError::AceError(e.to_string()))?;
    if let Some(error) = response.get("error") {
        if !error.is_null() {
            return Err(RelayerError::AceError(format!("{method} failed: {error}")));
        }
    }
    Ok(response.get("result").cloned().unwrap_or(Value::Null))
}

/// Fetch the >2/3 post-Hard-finality certificate for an ACE height.
pub async fn fetch_hard_finality_certificate(
    rpc_url: &str,
    height: u64,
) -> Result<BtcHardFinalityCertificate> {
    let result = ace_rpc_call(
        rpc_url,
        "ace_getBtcHardFinalityCertificate",
        json!([height]),
    )
    .await?;
    serde_json::from_value(result).map_err(|e| {
        RelayerError::AceError(format!("no BTC hard-finality certificate at {height}: {e}"))
    })
}

/// Fetch the >2/3 Bitcoin payout-finality certificate for a payout block.
///
/// `payout_block_display_hash` is display (big-endian) hex.
pub async fn fetch_payout_finality_certificate(
    rpc_url: &str,
    payout_block_display_hash: &str,
) -> Result<BtcPayoutFinalityCertificate> {
    let result = ace_rpc_call(
        rpc_url,
        "ace_getBtcPayoutFinalityCertificate",
        json!([payout_block_display_hash]),
    )
    .await?;
    serde_json::from_value(result).map_err(|e| {
        RelayerError::AceError(format!(
            "no BTC payout-finality certificate for {payout_block_display_hash}: {e}"
        ))
    })
}

/// Resolve both certificates, fetching what the request did not inline.
///
/// Fail-closed: a claim is never built from a missing or partial certificate.
pub async fn resolve_certificates(
    request: &ClaimRequest,
) -> Result<(BtcHardFinalityCertificate, BtcPayoutFinalityCertificate)> {
    let payout_block_display_hash = payout_block_display_hash(request)?;
    let hard = match &request.hard_finality_certificate {
        Some(cert) => cert.clone(),
        None => {
            let url = request.ace_rpc_url.as_deref().ok_or_else(|| {
                RelayerError::ValidationError(
                    "hard_finality_certificate or ace_rpc_url is required".into(),
                )
            })?;
            fetch_hard_finality_certificate(url, request.finalized_header.slot).await?
        }
    };
    let payout = match &request.payout_finality_certificate {
        Some(cert) => cert.clone(),
        None => {
            let url = request.ace_rpc_url.as_deref().ok_or_else(|| {
                RelayerError::ValidationError(
                    "payout_finality_certificate or ace_rpc_url is required".into(),
                )
            })?;
            fetch_payout_finality_certificate(url, &payout_block_display_hash).await?
        }
    };
    Ok((hard, payout))
}

fn payout_block_display_hash(request: &ClaimRequest) -> Result<String> {
    let raw = hex::decode(request.raw_operator_payout_block_hex.trim())
        .map_err(|e| RelayerError::ValidationError(format!("invalid payout block hex: {e}")))?;
    let block: bitcoin::block::Block = bitcoin::consensus::deserialize(&raw)
        .map_err(|e| RelayerError::ValidationError(format!("invalid payout block: {e}")))?;
    Ok(block.block_hash().to_string())
}

/// Build the peg-out statement and the corresponding reimbursement claim.
///
/// Every consistency rule lives in [`build_pegout_public_inputs`] and
/// [`ReimbursementClaim::open`]; this function only wires the operator's
/// bookkeeping inputs (bond, proof, graph) into them.
pub fn build_claim(
    request: &ClaimRequest,
    hard_finality_certificate: &BtcHardFinalityCertificate,
    payout_finality_certificate: &BtcPayoutFinalityCertificate,
    graph: &GraphManifest,
    proof: &[u8],
) -> Result<(PegOutPublicInputs, ReimbursementClaim)> {
    if proof.is_empty() {
        return Err(RelayerError::ValidationError(
            "a reimbursement claim requires proof bytes".into(),
        ));
    }
    // An operator has to state which frozen validator snapshot and vault
    // version it is claiming against, and the graph has to agree. A rotated
    // set is a retired vault version, not a claim that quietly still works.
    let epoch = request.validator_set_epoch.ok_or_else(|| {
        RelayerError::ValidationError(
            "validator_set_epoch is required: state the frozen snapshot and vault version \
             this claim belongs to (see docs/btc-L2-bitvm2.md)"
                .into(),
        )
    })?;
    epoch
        .bind(graph)
        .map_err(|e| RelayerError::ValidationError(format!("validator-set epoch: {e}")))?;
    let raw_block = hex::decode(request.raw_operator_payout_block_hex.trim())
        .map_err(|e| RelayerError::ValidationError(format!("invalid payout block hex: {e}")))?;
    let confirmation_headers = request
        .payout_confirmation_headers_hex
        .iter()
        .map(|header| {
            hex::decode(header.trim()).map_err(|e| {
                RelayerError::ValidationError(format!("invalid confirmation header hex: {e}"))
            })
        })
        .collect::<Result<Vec<Vec<u8>>>>()?;
    let payout_txid = bitcoin::Txid::from_raw_hash(
        bitcoin::hashes::sha256d::Hash::from_byte_array(decode_display_hash(&request.payout_txid)?),
    );
    let inputs = build_pegout_public_inputs(
        request.ace_chain_id,
        &request.parent_header,
        &request.finalized_header,
        hard_finality_certificate,
        payout_finality_certificate,
        &request.withdrawal,
        &raw_block,
        request.payout_block_height,
        payout_txid,
        request.payout_vout,
        &confirmation_headers,
    )?;
    let claim = ReimbursementClaim::open(
        inputs.clone(),
        proof_bytes_hash(proof),
        graph,
        request.operator_bond_sats,
        request.bitcoin_height,
    )
    .map_err(|e| RelayerError::ValidationError(e.to_string()))?;
    Ok((inputs, claim))
}

/// Insert a claim into the shared registry, enforcing replay protection and
/// the pinned-toolchain production gate.
///
/// One ACE withdrawal and one Bitcoin payout outpoint may each back at most
/// one claim, whichever operator or graph submits it. `ClaimMode::Production`
/// is refused while `bitvm2-toolchain.lock` says `production_allowed=false`,
/// which is the case for every reviewed pin so far.
pub fn register_claim(
    registry: &mut ClaimRegistry,
    claim: ReimbursementClaim,
    mode: ClaimMode,
) -> Result<[u8; 32]> {
    let lock = ToolchainLock::pinned();
    if mode == ClaimMode::Production && !lock.production_allowed {
        return Err(RelayerError::ValidationError(
            "pinned BitVM toolchain is not cleared for production (production_allowed=false); \
             see docs/btc-L2-bitvm2.md"
                .into(),
        ));
    }
    registry
        .insert(claim)
        .map_err(|e| RelayerError::ValidationError(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bitvm::test_support::{confirmation_span, mine_header, span_tip, REGTEST_NETWORK};
    use ace_bitvm_exit::{ProofProgram, TransactionTemplate, GROTH16_BN254, PROTOCOL_VERSION};
    use ace_defi::bitcoin::BitcoinWithdrawalStatus;
    use ace_model::account::AccountId;
    use ace_runtime::crypto::sig_algo::{TaggedPubkey, TaggedSignature};
    use ace_runtime::types::finality::{
        btc_hard_finality_signing_message, btc_payout_finality_signing_message,
        BtcHardFinalityAttestation, BtcHardFinalityValidator,
    };
    use bitcoin::absolute::LockTime;
    use bitcoin::block::{Block, Header, Version as BlockVersion};
    use bitcoin::hash_types::TxMerkleNode;
    use bitcoin::pow::CompactTarget;
    use bitcoin::transaction::Version;
    use bitcoin::{Amount, ScriptBuf, Transaction, TxIn, TxOut};
    use ed25519_dalek::{Signer, SigningKey};

    const CHAIN_ID: u32 = 7;
    const NETWORK: u8 = REGTEST_NETWORK;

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

    fn validator(key: &SigningKey) -> BtcHardFinalityValidator {
        BtcHardFinalityValidator {
            id: [15; 32],
            stake: 1,
            signing_pubkey: TaggedPubkey::ed25519(key.verifying_key().to_bytes()),
        }
    }

    fn hard_certificate(block: &BlockHeader, key: &SigningKey) -> BtcHardFinalityCertificate {
        let runtime_hash = [13; 32];
        let message = btc_hard_finality_signing_message(
            CHAIN_ID,
            block.slot,
            &block.hash(),
            &runtime_hash,
            &[15; 32],
        );
        BtcHardFinalityCertificate {
            chain_id: CHAIN_ID,
            height: block.slot,
            block_hash: block.hash(),
            runtime_finality_certificate_hash: runtime_hash,
            validators: vec![validator(key)],
            attestations: vec![BtcHardFinalityAttestation {
                voter: [15; 32],
                signature: TaggedSignature::ed25519(key.sign(&message).to_bytes()),
            }],
        }
    }

    fn payout_certificate(
        block: &Block,
        height: u32,
        key: &SigningKey,
        span: &[Vec<u8>],
    ) -> BtcPayoutFinalityCertificate {
        let payout_block_hash = block.block_hash().to_byte_array();
        let observed_tip_height = height + ace_bitvm_proof::MIN_PAYOUT_CONFIRMATIONS - 1;
        let observed_tip_hash = span_tip(span);
        let message = btc_payout_finality_signing_message(
            CHAIN_ID,
            NETWORK,
            &payout_block_hash,
            height,
            &observed_tip_hash,
            observed_tip_height,
            &[15; 32],
        );
        BtcPayoutFinalityCertificate {
            ace_chain_id: CHAIN_ID,
            bitcoin_network: NETWORK,
            payout_block_hash,
            payout_block_height: height,
            observed_tip_hash,
            observed_tip_height,
            validators: vec![validator(key)],
            attestations: vec![BtcHardFinalityAttestation {
                voter: [15; 32],
                signature: TaggedSignature::ed25519(key.sign(&message).to_bytes()),
            }],
        }
    }

    fn graph(verifier_set_commitment: [u8; 32]) -> GraphManifest {
        GraphManifest {
            protocol_version: PROTOCOL_VERSION,
            network: NETWORK,
            vault_version: 2,
            setup_id: [8; 32],
            operator_key: [9; 32],
            verifier_set_commitment,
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
                    template_hash: [31; 32],
                    spends: vec![],
                    csv_blocks: 0,
                },
                TransactionTemplate {
                    label: "challenge".into(),
                    template_hash: [32; 32],
                    spends: vec![0],
                    csv_blocks: 0,
                },
                TransactionTemplate {
                    label: "disprove/0".into(),
                    template_hash: [33; 32],
                    spends: vec![1],
                    csv_blocks: 0,
                },
                TransactionTemplate {
                    label: "reimburse".into(),
                    template_hash: [34; 32],
                    spends: vec![0],
                    csv_blocks: 144,
                },
            ],
        }
    }

    struct Fixture {
        request: ClaimRequest,
        hard: BtcHardFinalityCertificate,
        payout: BtcPayoutFinalityCertificate,
        graph: GraphManifest,
    }

    fn fixture(withdrawal_id: u64, payout_marker: u8) -> Fixture {
        let key = SigningKey::from_bytes(&[42; 32]);
        let destination = ScriptBuf::new_p2wpkh(&bitcoin::WPubkeyHash::from_byte_array([9; 20]));
        let withdrawal = BitcoinWithdrawal {
            withdrawal_id,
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
        let finalized = header(21, parent.hash(), [2; 32]);
        let mut payout_input = TxIn::default();
        // The marker must change the txid, so it goes in the spent outpoint
        // rather than the witness.
        payout_input.previous_output.vout = u32::from(payout_marker);
        payout_input.witness.push([1, 2, 3]);
        let payout_tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![payout_input],
            output: vec![TxOut {
                value: Amount::from_sat(49_000),
                script_pubkey: destination,
            }],
        };
        let txid = payout_tx.compute_txid();
        let mut block = Block {
            header: Header {
                version: BlockVersion::ONE,
                prev_blockhash: bitcoin::BlockHash::from_byte_array([12; 32]),
                merkle_root: TxMerkleNode::from_byte_array(txid.to_byte_array()),
                time: 1_700_000_000,
                bits: CompactTarget::from_consensus(0x207f_ffff),
                nonce: 0,
            },
            txdata: vec![payout_tx],
        };
        mine_header(&mut block.header);
        let span = confirmation_span(&block.header);
        let hard = hard_certificate(&finalized, &key);
        let payout = payout_certificate(&block, 100, &key, &span);
        let validator_set_commitment = crate::bitvm::proof_finality_witness(&hard)
            .validator_set_commitment()
            .unwrap();
        let graph = graph(validator_set_commitment);
        Fixture {
            request: ClaimRequest {
                ace_chain_id: CHAIN_ID,
                parent_header: parent,
                finalized_header: finalized,
                withdrawal,
                raw_operator_payout_block_hex: hex::encode(bitcoin::consensus::serialize(&block)),
                payout_block_height: 100,
                payout_txid: txid.to_string(),
                payout_vout: 0,
                payout_confirmation_headers_hex: span.iter().map(hex::encode).collect(),
                validator_set_epoch: Some(ValidatorSetEpoch {
                    epoch: 0,
                    commitment: graph.verifier_set_commitment,
                    vault_version: graph.vault_version,
                }),
                operator_bond_sats: 50_000,
                bitcoin_height: 800_000,
                hard_finality_certificate: None,
                payout_finality_certificate: None,
                ace_rpc_url: None,
            },
            hard,
            payout,
            graph,
        }
    }

    #[test]
    fn claim_is_deterministic_and_binds_the_operator_payout() {
        let f = fixture(3, 1);
        let (inputs, claim) =
            build_claim(&f.request, &f.hard, &f.payout, &f.graph, b"proof").unwrap();
        let (inputs_again, claim_again) =
            build_claim(&f.request, &f.hard, &f.payout, &f.graph, b"proof").unwrap();

        assert_eq!(
            inputs.commitment().unwrap(),
            inputs_again.commitment().unwrap()
        );
        assert_eq!(claim.id().unwrap(), claim_again.id().unwrap());
        assert_eq!(claim.public_inputs.withdrawal_id, 3);
        assert_eq!(claim.proof_hash, proof_bytes_hash(b"proof"));
        assert_eq!(claim.challenge_deadline, 800_000 + 144);
    }

    #[test]
    fn claim_without_proof_bytes_is_refused() {
        let f = fixture(3, 1);
        assert!(build_claim(&f.request, &f.hard, &f.payout, &f.graph, b"").is_err());
    }

    #[test]
    fn claim_without_a_stated_validator_epoch_is_refused() {
        let mut f = fixture(3, 1);
        f.request.validator_set_epoch = None;
        let error = build_claim(&f.request, &f.hard, &f.payout, &f.graph, b"proof")
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("validator_set_epoch is required"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn claim_with_a_rotated_or_mismatched_epoch_is_refused() {
        // A snapshot the graph was not set up for.
        let mut rotated = fixture(3, 1);
        rotated.request.validator_set_epoch = Some(ValidatorSetEpoch {
            epoch: 1,
            commitment: [77; 32],
            vault_version: rotated.graph.vault_version,
        });
        assert!(build_claim(
            &rotated.request,
            &rotated.hard,
            &rotated.payout,
            &rotated.graph,
            b"proof"
        )
        .is_err());

        // The right snapshot, but bound to a different vault version.
        let mut wrong_vault = fixture(3, 1);
        wrong_vault.request.validator_set_epoch = Some(ValidatorSetEpoch {
            epoch: 0,
            commitment: wrong_vault.graph.verifier_set_commitment,
            vault_version: wrong_vault.graph.vault_version + 1,
        });
        assert!(build_claim(
            &wrong_vault.request,
            &wrong_vault.hard,
            &wrong_vault.payout,
            &wrong_vault.graph,
            b"proof"
        )
        .is_err());
    }

    #[test]
    fn claim_without_the_confirmation_header_span_is_refused() {
        let mut missing = fixture(3, 1);
        missing.request.payout_confirmation_headers_hex.clear();
        let error = build_claim(
            &missing.request,
            &missing.hard,
            &missing.payout,
            &missing.graph,
            b"proof",
        )
        .unwrap_err()
        .to_string();
        assert!(
            error.contains("depth evidence"),
            "unexpected error: {error}"
        );

        // A span that is long enough but does not descend from the payout
        // block is not evidence either.
        let mut forged = fixture(3, 1);
        forged.request.payout_confirmation_headers_hex = forged
            .request
            .payout_confirmation_headers_hex
            .iter()
            .rev()
            .cloned()
            .collect();
        assert!(build_claim(
            &forged.request,
            &forged.hard,
            &forged.payout,
            &forged.graph,
            b"proof"
        )
        .is_err());
    }

    #[test]
    fn registry_rejects_a_second_claim_for_the_same_withdrawal() {
        let f = fixture(3, 1);
        let (_, claim) = build_claim(&f.request, &f.hard, &f.payout, &f.graph, b"proof").unwrap();
        let mut registry = ClaimRegistry::default();
        register_claim(&mut registry, claim.clone(), ClaimMode::DeveloperPreview).unwrap();

        // Same withdrawal, different proof bytes and a different payout: still
        // a replay, because the ACE withdrawal may back only one claim.
        let other = fixture(3, 2);
        let (_, replay) = build_claim(
            &other.request,
            &other.hard,
            &other.payout,
            &other.graph,
            b"other",
        )
        .unwrap();
        assert_ne!(replay.id().unwrap(), claim.id().unwrap());
        assert!(register_claim(&mut registry, replay, ClaimMode::DeveloperPreview).is_err());
        assert_eq!(registry.len(), 1);
    }

    #[test]
    fn registry_rejects_a_second_claim_for_the_same_payout_outpoint() {
        let f = fixture(3, 1);
        let (_, claim) = build_claim(&f.request, &f.hard, &f.payout, &f.graph, b"proof").unwrap();
        let mut registry = ClaimRegistry::default();
        register_claim(&mut registry, claim, ClaimMode::DeveloperPreview).unwrap();

        // Different ACE withdrawal id, identical Bitcoin payout outpoint.
        let mut reused = fixture(4, 1);
        reused.request.withdrawal.withdrawal_id = 4;
        let (_, replay) = build_claim(
            &reused.request,
            &reused.hard,
            &reused.payout,
            &reused.graph,
            b"proof",
        )
        .unwrap();
        assert!(register_claim(&mut registry, replay, ClaimMode::DeveloperPreview).is_err());
        assert_eq!(registry.len(), 1);
    }

    #[test]
    fn production_claims_are_refused_while_the_toolchain_pin_forbids_production() {
        let f = fixture(3, 1);
        let (_, claim) = build_claim(&f.request, &f.hard, &f.payout, &f.graph, b"proof").unwrap();
        let mut registry = ClaimRegistry::default();
        assert!(!ToolchainLock::pinned().production_allowed);
        assert!(register_claim(&mut registry, claim.clone(), ClaimMode::Production).is_err());
        assert!(registry.is_empty());
        register_claim(&mut registry, claim, ClaimMode::DeveloperPreview).unwrap();
        assert_eq!(registry.len(), 1);
    }

    #[test]
    fn distinct_withdrawals_and_payouts_both_register() {
        let first = fixture(3, 1);
        let second = fixture(4, 2);
        let mut registry = ClaimRegistry::default();
        let (_, a) = build_claim(
            &first.request,
            &first.hard,
            &first.payout,
            &first.graph,
            b"proof",
        )
        .unwrap();
        let (_, b) = build_claim(
            &second.request,
            &second.hard,
            &second.payout,
            &second.graph,
            b"proof",
        )
        .unwrap();
        register_claim(&mut registry, a, ClaimMode::DeveloperPreview).unwrap();
        register_claim(&mut registry, b, ClaimMode::DeveloperPreview).unwrap();
        assert_eq!(registry.len(), 2);
    }
}
