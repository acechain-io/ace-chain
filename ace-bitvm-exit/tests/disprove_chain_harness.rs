//! Adversarial `disprove_chain` harness.
//!
//! An operator that lies about Bitcoin has two ways to be stopped: ACE refuses
//! the claim outright when it can check the payout depth itself, and Bitcoin
//! settles it through the graph's `disprove_chain` path when it cannot. This
//! harness exercises both on the same forged header chain, driving the claim
//! state machine from `Open` through `Challenged` to `Disproved` against a
//! graph imported through the production upstream schema.
//!
//! The transaction bytes here are hand-built regtest transactions wired into
//! the upstream `PegOutGraph` JSON layout that
//! `GraphArtifact::from_upstream_peg_out_json` accepts, including the
//! `n_of_n_presigned` flag and the MuSig2 nonce/signature maps every
//! pre-signed template must carry. That makes the import path and the
//! adjudication mapping real; it does not make the scripts real.
//!
//! ## Running this against bitcoind regtest
//!
//! This harness stops at the manifest/claim layer because generating spendable
//! BitVM2 scripts requires the pinned upstream toolchain. To run the same flow
//! against a real node once that toolchain is cleared:
//!
//! 1. `bitcoind -regtest -txindex=1 -fallbackfee=0.0002`, then
//!    `bitcoin-cli -regtest -generate 101` to fund the operator wallet.
//! 2. Generate the graph with the commit pinned in
//!    `ace-bitvm-exit/bitvm2-toolchain.lock` and complete n-of-n pre-signing;
//!    export `PegOutGraph` JSON with `n_of_n_presigned: true`.
//! 3. `ace-bitvm-exit upstream-graph-commitment upstream-peg-out.json`, copy
//!    the value into the manifest, then `import-upstream-graph` and
//!    `validate-artifact`.
//! 4. Fund the vault descriptor with a fresh deposit (never a FROST-vault
//!    UTXO), broadcast `peg_out_confirm` and `kick_off_1`, and mine one block.
//! 5. Pay the withdrawal from a chain the honest quorum does not attest, so
//!    the claim's header span is forged, and open the claim.
//! 6. As an unrelated watcher, broadcast `challenge`, then the
//!    `disprove_chain` transaction, and mine until it confirms.
//! 7. Feed the confirmed template hash into `record_adjudication`; the claim
//!    must land in `Disproved` and the challenger must hold the bond.
//!
//! Record the block heights, txids and the resulting claim state; that log is
//! the evidence the release gates in `docs/btc-L2-bitvm2.md` ask for.

use ace_bitvm_exit::{
    open_reimbursement_claim, upstream_graph_commitment, BitcoinDepthEvidence, ClaimSecurityPolicy,
    ClaimStatus, GraphArtifact, GraphManifest, PegOutPublicInputs, ProofProgram, ProtocolError,
    ReimbursementClaim, ToolchainLock, TransactionTemplate, ValidatorSetEpoch, GROTH16_BN254,
    PROTOCOL_VERSION,
};
use bitcoin::absolute::LockTime;
use bitcoin::block::{Header, Version as BlockVersion};
use bitcoin::consensus::serialize;
use bitcoin::hashes::Hash as _;
use bitcoin::pow::CompactTarget;
use bitcoin::transaction::Version;
use bitcoin::{Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

const REGTEST_NETWORK: u8 = 4;
const VAULT_VERSION: u32 = 7;
const VERIFIER_SET_COMMITMENT: [u8; 32] = [24; 32];
const PAYOUT_HEIGHT: u32 = 500;

fn template_hash(raw: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"ace/bitvm2/tx-template/v1");
    hasher.update(raw);
    hasher.finalize().into()
}

/// One node of the upstream graph: label, the templates it spends, and the
/// relative timelock its spending path requires.
struct Edge {
    label: &'static str,
    spends: &'static [u32],
    csv_blocks: u32,
}

/// The upstream peg-out graph in topological order, so every `spends` index
/// refers to an earlier template, which is what the manifest requires.
const EDGES: [Edge; 15] = [
    Edge {
        label: "peg_out_confirm",
        spends: &[],
        csv_blocks: 0,
    },
    Edge {
        label: "kick_off_1",
        spends: &[],
        csv_blocks: 0,
    },
    Edge {
        label: "start_time",
        spends: &[1],
        csv_blocks: 0,
    },
    Edge {
        label: "start_time_timeout",
        spends: &[1],
        csv_blocks: 6,
    },
    Edge {
        label: "kick_off_2",
        spends: &[1],
        csv_blocks: 0,
    },
    Edge {
        label: "kick_off_timeout",
        spends: &[4],
        csv_blocks: 6,
    },
    Edge {
        label: "challenge",
        spends: &[1],
        csv_blocks: 0,
    },
    Edge {
        label: "assert_initial",
        spends: &[4],
        csv_blocks: 0,
    },
    Edge {
        label: "assert_commit_1",
        spends: &[7],
        csv_blocks: 0,
    },
    Edge {
        label: "assert_commit_2",
        spends: &[7],
        csv_blocks: 0,
    },
    Edge {
        label: "assert_final",
        spends: &[8, 9],
        csv_blocks: 0,
    },
    Edge {
        label: "disprove",
        spends: &[10],
        csv_blocks: 0,
    },
    Edge {
        label: "disprove_chain",
        spends: &[7],
        csv_blocks: 0,
    },
    Edge {
        label: "take_1",
        spends: &[0, 4],
        csv_blocks: 144,
    },
    Edge {
        label: "take_2",
        spends: &[0, 10],
        csv_blocks: 144,
    },
];

/// Upstream JSON field name for each template label.
fn upstream_field(label: &str) -> String {
    format!("{label}_transaction")
}

/// Templates whose MuSig2 nonces and partial signatures the import path
/// requires before any value may be assigned to the graph.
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

fn build_transactions() -> Vec<Transaction> {
    let external = Txid::from_byte_array([21; 32]);
    let mut built: Vec<Transaction> = Vec::with_capacity(EDGES.len());
    for (index, edge) in EDGES.iter().enumerate() {
        let mut input = Vec::new();
        if edge.spends.is_empty() {
            input.push(TxIn {
                previous_output: OutPoint::new(external, index as u32),
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: bitcoin::Witness::new(),
            });
        } else {
            for parent in edge.spends {
                input.push(TxIn {
                    previous_output: OutPoint::new(built[*parent as usize].compute_txid(), 0),
                    script_sig: ScriptBuf::new(),
                    sequence: if edge.csv_blocks > 0 {
                        Sequence::from_height(edge.csv_blocks as u16)
                    } else {
                        Sequence::ENABLE_RBF_NO_LOCKTIME
                    },
                    witness: bitcoin::Witness::new(),
                });
            }
        }
        built.push(Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input,
            // Two outputs so a child can spend vout 0 while a sibling path
            // still has an output of its own to consume.
            output: vec![
                TxOut {
                    value: Amount::from_sat(100_000 - index as u64 * 1_000),
                    script_pubkey: ScriptBuf::new(),
                },
                TxOut {
                    value: Amount::from_sat(1_000),
                    script_pubkey: ScriptBuf::new(),
                },
            ],
        });
    }
    built
}

/// Manifest and the exact upstream JSON it commits to.
fn upstream_graph() -> (GraphManifest, Vec<u8>) {
    let transactions = build_transactions();
    let raws: Vec<Vec<u8>> = transactions.iter().map(serialize).collect();
    let templates: Vec<TransactionTemplate> = EDGES
        .iter()
        .zip(&raws)
        .map(|(edge, raw)| TransactionTemplate {
            label: edge.label.to_string(),
            template_hash: template_hash(raw),
            spends: edge.spends.to_vec(),
            csv_blocks: edge.csv_blocks,
        })
        .collect();

    let mut json = Map::new();
    json.insert("n_of_n_presigned".into(), Value::Bool(true));
    for (edge, raw) in EDGES.iter().zip(&raws) {
        let mut wrapper = Map::new();
        wrapper.insert("tx".into(), Value::String(hex::encode(raw)));
        if PRESIGNED.contains(&edge.label) {
            for field in [
                "musig2_nonces",
                "musig2_nonce_signatures",
                "musig2_signatures",
            ] {
                wrapper.insert(field.into(), json!({ "0": hex::encode([1u8; 32]) }));
            }
        }
        json.insert(upstream_field(edge.label), Value::Object(wrapper));
    }
    let bytes = serde_json::to_vec(&Value::Object(json)).expect("upstream JSON");

    let manifest = GraphManifest {
        protocol_version: PROTOCOL_VERSION,
        network: REGTEST_NETWORK,
        vault_version: VAULT_VERSION,
        setup_id: [8; 32],
        operator_key: [9; 32],
        verifier_set_commitment: VERIFIER_SET_COMMITMENT,
        upstream_graph_commitment: upstream_graph_commitment(&bytes),
        program: ProofProgram {
            proof_system: GROTH16_BN254,
            verifying_key_hash: [11; 32],
            verifier_program_hash: [12; 32],
            chunk_count: 1,
            chunk_merkle_root: [13; 32],
        },
        challenge_window_blocks: 144,
        response_window_blocks: 12,
        transactions: templates,
    };
    (manifest, bytes)
}

fn mine(header: &mut Header) {
    while header.validate_pow(header.target()).is_err() {
        header.nonce = header.nonce.checked_add(1).expect("regtest nonce space");
    }
}

/// A chain of regtest headers. `salt` separates the honest chain from the
/// operator's private fork.
fn header_chain(len: usize, salt: u8) -> Vec<Header> {
    let mut header = Header {
        version: BlockVersion::ONE,
        prev_blockhash: bitcoin::BlockHash::from_byte_array([12; 32]),
        merkle_root: bitcoin::hash_types::TxMerkleNode::from_byte_array([salt; 32]),
        time: 1_700_000_000,
        bits: CompactTarget::from_consensus(0x207f_ffff),
        nonce: 0,
    };
    mine(&mut header);
    let mut chain = vec![header];
    for index in 1..len {
        let parent = chain[index - 1];
        let mut next = Header {
            version: BlockVersion::ONE,
            prev_blockhash: parent.block_hash(),
            merkle_root: bitcoin::hash_types::TxMerkleNode::from_byte_array(
                [salt.wrapping_add(index as u8); 32],
            ),
            time: parent.time + 600,
            bits: parent.bits,
            nonce: 0,
        };
        mine(&mut next);
        chain.push(next);
    }
    chain
}

fn public_inputs(payout_block_hash: [u8; 32]) -> PegOutPublicInputs {
    PegOutPublicInputs {
        protocol_version: PROTOCOL_VERSION,
        ace_chain_id: 7,
        bitcoin_network: REGTEST_NETWORK,
        ace_height: 42,
        ace_block_hash: [1; 32],
        ace_finality_certificate_hash: [23; 32],
        ace_validator_set_commitment: VERIFIER_SET_COMMITMENT,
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
        operator_payout_block_hash: payout_block_hash,
        operator_payout_block_height: PAYOUT_HEIGHT,
        operator_payout_tx_index: 0,
        data_availability_commitment: [7; 32],
        ace_tx_count: 1,
    }
}

fn evidence(chain: &[Header]) -> BitcoinDepthEvidence {
    BitcoinDepthEvidence {
        bitcoin_network: REGTEST_NETWORK,
        payout_header: serialize(&chain[0]),
        descendant_headers: chain[1..].iter().map(serialize).collect(),
    }
}

fn epoch() -> ValidatorSetEpoch {
    ValidatorSetEpoch {
        epoch: 0,
        commitment: VERIFIER_SET_COMMITMENT,
        vault_version: VAULT_VERSION,
    }
}

fn template(manifest: &GraphManifest, label: &str) -> [u8; 32] {
    manifest
        .transactions
        .iter()
        .find(|template| template.label == label)
        .unwrap_or_else(|| panic!("graph has no {label} template"))
        .template_hash
}

#[test]
fn upstream_graph_imports_with_a_complete_disprove_chain_path() {
    let (manifest, json) = upstream_graph();
    let artifact = GraphArtifact::from_upstream_peg_out_json(&manifest, &json).unwrap();
    assert_eq!(artifact.validate(&manifest).unwrap().len(), EDGES.len());
    assert_eq!(
        artifact.upstream_graph_json.as_deref(),
        Some(json.as_slice())
    );

    // Dropping the pre-signing evidence for the header-chain challenge is the
    // difference between an executable path and a promise, so the import must
    // refuse it.
    let mut incomplete: Value = serde_json::from_slice(&json).unwrap();
    incomplete["disprove_chain_transaction"]["musig2_signatures"] = json!({});
    assert_eq!(
        GraphArtifact::from_upstream_peg_out_json(
            &manifest,
            &serde_json::to_vec(&incomplete).unwrap()
        ),
        Err(ProtocolError::IncompleteSetup)
    );
}

#[test]
fn a_forged_header_chain_never_opens_a_claim_where_ace_can_check_depth() {
    let (manifest, _) = upstream_graph();
    let honest = header_chain(6, 1);
    let public = public_inputs(honest[0].block_hash().to_byte_array());
    let mut policy = ClaimSecurityPolicy::developer_preview(epoch());
    policy.require_depth_evidence = true;
    let mut registry = ace_bitvm_exit::ClaimRegistry::default();

    // The operator rewrites one header's nonce so the span no longer carries
    // the work it claims.
    let mut forged = evidence(&honest);
    let mut broken = honest[3];
    broken.nonce = broken.nonce.wrapping_add(1);
    while broken.validate_pow(broken.target()).is_ok() {
        broken.nonce = broken.nonce.wrapping_add(1);
    }
    forged.descendant_headers[2] = serialize(&broken);
    assert_eq!(
        open_reimbursement_claim(
            &mut registry,
            &ToolchainLock::pinned(),
            &policy,
            public.clone(),
            [18; 32],
            &manifest,
            50_000,
            PAYOUT_HEIGHT,
            Some(&forged),
        ),
        Err(ProtocolError::InsufficientDepthWork)
    );

    // Mining a private fork instead is real work over the wrong block: the
    // payout block hash in the statement does not match its first header.
    let fork = header_chain(6, 99);
    assert_eq!(
        open_reimbursement_claim(
            &mut registry,
            &ToolchainLock::pinned(),
            &policy,
            public,
            [18; 32],
            &manifest,
            50_000,
            PAYOUT_HEIGHT,
            Some(&evidence(&fork)),
        ),
        Err(ProtocolError::InvalidDepthEvidence)
    );
    assert!(registry.is_empty());
}

#[test]
fn disprove_chain_drives_a_forged_chain_claim_to_disproved() {
    let (manifest, json) = upstream_graph();
    let artifact = GraphArtifact::from_upstream_peg_out_json(&manifest, &json).unwrap();
    let decoded = artifact.validate(&manifest).unwrap();

    // The operator's private fork: valid regtest work, but not the chain the
    // honest quorum sees. A deployment that only checks attested depth cannot
    // tell the difference, so the claim opens.
    let forged_chain = header_chain(6, 42);
    let public = public_inputs(forged_chain[0].block_hash().to_byte_array());
    let mut registry = ace_bitvm_exit::ClaimRegistry::default();
    let claim_id = open_reimbursement_claim(
        &mut registry,
        &ToolchainLock::pinned(),
        &ClaimSecurityPolicy::developer_preview(epoch()),
        public.clone(),
        [18; 32],
        &manifest,
        50_000,
        PAYOUT_HEIGHT,
        Some(&evidence(&forged_chain)),
    )
    .unwrap();
    assert_eq!(
        registry.get(&claim_id).unwrap().status,
        ClaimStatus::Open,
        "an attested-only deployment cannot reject a well-formed private fork"
    );

    // Any watcher may challenge; no operator consent is involved.
    let claim = registry.get_mut(&claim_id).unwrap();
    claim
        .challenge(&manifest, PAYOUT_HEIGHT + 10, [19; 32], 1_000)
        .unwrap();
    assert_eq!(claim.status, ClaimStatus::Challenged);

    // Bitcoin, not a local boolean, settles the header-chain dispute: the
    // watcher's confirmed `disprove_chain` transaction is what the claim
    // records.
    let disprove_chain_index = EDGES
        .iter()
        .position(|edge| edge.label == "disprove_chain")
        .unwrap();
    let confirmed = template_hash(&serialize(&decoded[disprove_chain_index]));
    assert_eq!(confirmed, template(&manifest, "disprove_chain"));
    claim.record_adjudication(&manifest, confirmed).unwrap();
    assert_eq!(claim.status, ClaimStatus::Disproved);

    // A disproved claim is terminal: neither the operator's take path nor a
    // second challenge may move it afterwards.
    assert_eq!(
        claim.record_adjudication(&manifest, template(&manifest, "take_2")),
        Err(ProtocolError::InvalidTransition)
    );
    assert_eq!(
        claim.challenge(&manifest, PAYOUT_HEIGHT + 11, [20; 32], 1_000),
        Err(ProtocolError::InvalidTransition)
    );
}

#[test]
fn an_honest_operator_still_reaches_the_take_path() {
    let (manifest, _) = upstream_graph();
    let chain = header_chain(6, 7);
    let public = public_inputs(chain[0].block_hash().to_byte_array());
    let mut claim =
        ReimbursementClaim::open(public, [18; 32], &manifest, 50_000, PAYOUT_HEIGHT).unwrap();
    claim
        .challenge(&manifest, PAYOUT_HEIGHT + 10, [19; 32], 1_000)
        .unwrap();
    claim
        .record_adjudication(&manifest, template(&manifest, "take_2"))
        .unwrap();
    assert_eq!(claim.status, ClaimStatus::OperatorProved);

    // A transaction that is not in this graph decides nothing.
    let mut other = ReimbursementClaim::open(
        public_inputs(chain[1].block_hash().to_byte_array()),
        [18; 32],
        &manifest,
        50_000,
        PAYOUT_HEIGHT,
    )
    .unwrap();
    other
        .challenge(&manifest, PAYOUT_HEIGHT + 10, [19; 32], 1_000)
        .unwrap();
    assert_eq!(
        other.record_adjudication(&manifest, [123; 32]),
        Err(ProtocolError::UnknownTransaction)
    );
}
