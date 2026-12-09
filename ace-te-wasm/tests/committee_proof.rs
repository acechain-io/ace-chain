//! Wallet-side committee verification.
//!
//! Headers are `ace_runtime::types::block::BlockHeader`s hashed by the node's own
//! `BlockHeader::hash`; precommits are signed by `ace_runtime`'s `LocalSigningKey` (ML-DSA-44)
//! over `ace_p2p::messages::precommit_sign_message`; the JSON follows ace-rpc
//! `encrypted_lane.rs` (`RpcProofHeader`, `RpcCommitCertificate`, `RpcCommitteeProof`).

use ace_p2p::messages::{precommit_sign_message, CommitCertificate, NetworkPrecommit};
use ace_runtime::crypto::sig_algo::{verify_signature, LocalSigningKey, SignatureAlgorithm, TaggedSignature};
use ace_runtime::types::block::BlockHeader;
use ace_te::{derive_member_keypair, Committee, Member};
use ace_te_wasm::committee_to_json;
use ace_te_wasm::proof::{
    parse_checkpoint, verify_committee_proof, Header, ProofError, HEADER_PREIMAGE_LEN, WALLET_CHECKPOINT_MAX_AGE_MS,
    WALLET_HEAD_FRESHNESS_MS,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const GENESIS: [u8; 32] = [0x6e; 32];
const OTHER_RESET: [u8; 32] = [0x7f; 32];
const CHAIN_ID: u32 = 122_756;
/// Local clock of the tests; the chain head is one block (500 ms) older.
const NOW: u64 = 1_800_000_000_000;
const HEAD: u64 = 8;

/// Genesis size-bucket table of a checkpoint (gas caps of the mainnet genesis template).
fn size_buckets() -> Value {
    json!([
        { "bytes": 512, "gasLimit": 1_000_000 },
        { "bytes": 2048, "gasLimit": 3_000_000 },
        { "bytes": 8192, "gasLimit": 10_000_000 },
        { "bytes": 32768, "gasLimit": 30_000_000 },
        { "bytes": 131072, "gasLimit": 30_000_000 },
    ])
}

/// The checkpoint carries the bucket gas caps; byte lengths other than
/// `ace_te::SIZE_BUCKETS` and a missing table are refused.
#[test]
fn checkpoint_carries_the_genesis_size_buckets() {
    let chain = Chain::new(GENESIS);
    let checkpoint = parse_checkpoint(&chain.checkpoint()).unwrap();
    assert_eq!(checkpoint.gas_caps, vec![1_000_000, 3_000_000, 10_000_000, 30_000_000, 30_000_000]);
    let mut doc: Value = serde_json::from_str(&chain.checkpoint()).unwrap();
    doc["sizeBuckets"][1]["bytes"] = json!(4096);
    assert!(parse_checkpoint(&doc.to_string()).is_err());
    doc.as_object_mut().unwrap().remove("sizeBuckets");
    assert!(parse_checkpoint(&doc.to_string()).is_err());
}

/// The checkpoint carries the inclusion fee terms of `ace_getEncryptedLaneParams`;
/// each of them is required.
#[test]
fn checkpoint_carries_the_inclusion_fee_terms() {
    let chain = Chain::new(GENESIS);
    let checkpoint = parse_checkpoint(&chain.checkpoint()).unwrap();
    assert_eq!((checkpoint.tx_fee, checkpoint.encrypted_byte_fee, checkpoint.evm_gas_price), (20_000, 10, 1));
    for field in ["txFee", "encryptedByteFee", "evmGasPrice"] {
        let mut doc: Value = serde_json::from_str(&chain.checkpoint()).unwrap();
        doc.as_object_mut().unwrap().remove(field);
        assert!(parse_checkpoint(&doc.to_string()).is_err(), "{field}");
        doc[field] = json!(-1);
        assert!(parse_checkpoint(&doc.to_string()).is_err(), "{field}");
    }
}

fn sha(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

struct Validator {
    id_com: [u8; 32],
    key: LocalSigningKey,
}

fn validator(i: u8) -> Validator {
    let seed = sha(&[b"a2-signing-seed", &[i]]);
    Validator {
        id_com: sha(&[b"a2-id_com", &[i]]),
        key: LocalSigningKey::from_seed(&seed, SignatureAlgorithm::MlDsa44).unwrap(),
    }
}

/// The committee of validators `ids` (key period `period`) on the chain reset `genesis`.
fn committee(genesis: [u8; 32], ids: &[u8], period: u64) -> Committee {
    let members = ids
        .iter()
        .map(|&i| {
            let v = validator(i);
            let (ek, _) = derive_member_keypair(&sha(&[b"a2-root", &[i]]), &genesis, CHAIN_ID, period);
            Member { id_com: v.id_com, signing_pubkey: v.key.public_key().bytes, ek, key_period: period }
        })
        .collect();
    Committee::new(genesis, CHAIN_ID, members).unwrap()
}

fn header(slot: u64, parent_hash: [u8; 32], next_committee_root: [u8; 32]) -> BlockHeader {
    BlockHeader {
        slot,
        parent_hash,
        state_root: sha(&[b"state", &slot.to_le_bytes()]),
        tx_merkle_root: sha(&[b"tx", &slot.to_le_bytes()]),
        attest_merkle_root: sha(&[b"attest", &slot.to_le_bytes()]),
        poh_hash: sha(&[b"poh", &slot.to_le_bytes()]),
        leader_idcom: validator(slot as u8 % 3).id_com,
        timestamp: NOW - (HEAD + 1 - slot) * 500,
        tx_count: slot as u32,
        round: 1,
        next_committee_root,
        mev_ace_material_hash: sha(&[b"material", &slot.to_le_bytes()]),
    }
}

/// `RpcProofHeader::from_header`.
fn header_json(h: &BlockHeader) -> Value {
    json!({
        "slot": h.slot,
        "parentHash": hex::encode(h.parent_hash),
        "stateRoot": hex::encode(h.state_root),
        "txMerkleRoot": hex::encode(h.tx_merkle_root),
        "attestMerkleRoot": hex::encode(h.attest_merkle_root),
        "pohHash": hex::encode(h.poh_hash),
        "leaderIdcom": hex::encode(h.leader_idcom),
        "timestamp": h.timestamp,
        "txCount": h.tx_count,
        "round": h.round,
        "nextCommitteeRoot": hex::encode(h.next_committee_root),
        "mevAceMaterialHash": hex::encode(h.mev_ace_material_hash),
        "hash": hex::encode(h.hash()),
    })
}

/// A commit certificate for `h` in round 2 (the header's round is 1: a re-proposal) signed by
/// validators `signers`.
fn certificate(h: &BlockHeader, signers: &[u8]) -> CommitCertificate {
    let block_hash = h.hash();
    CommitCertificate {
        height: h.slot,
        round: 2,
        block_hash,
        chain_id: CHAIN_ID,
        precommits: signers
            .iter()
            .map(|&i| {
                let v = validator(i);
                NetworkPrecommit {
                    height: h.slot,
                    round: 2,
                    block_hash,
                    voter: v.id_com,
                    voter_stake: 100,
                    signature: v.key.sign(&precommit_sign_message(h.slot, 2, &block_hash, &v.id_com, CHAIN_ID)),
                    chain_id: CHAIN_ID,
                }
            })
            .collect(),
    }
}

/// `RpcCommitCertificate::from_certificate`.
fn certificate_json(c: &CommitCertificate) -> Value {
    json!({
        "height": c.height,
        "round": c.round,
        "blockHash": hex::encode(c.block_hash),
        "chainId": c.chain_id,
        "precommits": c.precommits.iter().map(|p| json!({
            "height": p.height,
            "round": p.round,
            "blockHash": hex::encode(p.block_hash),
            "chainId": p.chain_id,
            "voter": hex::encode(p.voter),
            "algorithm": p.signature.algorithm.metric_label(),
            "signature": hex::encode(&p.signature.bytes),
        })).collect::<Vec<_>>(),
    })
}

/// Validators of the four committees: A = {0, 1, 2}; B admits 3; C is B after 0 exits; D is C
/// with every member's key of period 1.
const IDS: [&[u8]; 4] = [&[0, 1, 2], &[0, 1, 2, 3], &[1, 2, 3], &[1, 2, 3]];
const PERIODS: [u64; 4] = [0, 0, 0, 1];
/// Block `CHANGES[i]` changes committee `i` to `i + 1`.
const CHANGES: [u64; 3] = [2, 4, 6];

/// Blocks 0..=HEAD of one chain reset. Block 0 is the checkpoint block; the committee of
/// block `s + 1` is the one whose root is block `s`'s `next_committee_root`.
struct Chain {
    committees: Vec<Committee>,
    headers: Vec<BlockHeader>,
}

impl Chain {
    fn new(genesis: [u8; 32]) -> Self {
        let committees: Vec<Committee> = (0..4).map(|i| committee(genesis, IDS[i], PERIODS[i])).collect();
        let mut headers: Vec<BlockHeader> = Vec::new();
        let mut parent_hash = [0u8; 32];
        for slot in 0..=HEAD {
            let epoch = CHANGES.iter().filter(|&&c| c <= slot).count();
            let h = header(slot, parent_hash, committees[epoch].root());
            parent_hash = h.hash();
            headers.push(h);
        }
        Chain { committees, headers }
    }

    /// The validators of the committee that certifies block `slot` (the parent's committee).
    fn signers(&self, slot: u64) -> &'static [u8] {
        IDS[CHANGES.iter().filter(|&&c| c < slot).count()]
    }

    fn checkpoint(&self) -> String {
        json!({
            "height": 0,
            "timestampMs": self.headers[0].timestamp,
            "committee": committee_to_json(&self.committees[0]),
            "sizeBuckets": size_buckets(), "txFee": 20_000, "encryptedByteFee": 10, "evmGasPrice": 1,
        })
        .to_string()
    }

    fn change(&self, slot: u64) -> Value {
        let s = slot as usize;
        let epoch = CHANGES.iter().filter(|&&c| c <= slot).count();
        json!({
            "parent": header_json(&self.headers[s - 1]),
            "header": header_json(&self.headers[s]),
            "certificate": certificate_json(&certificate(&self.headers[s], self.signers(slot))),
            "committee": committee_to_json(&self.committees[epoch]),
        })
    }

    fn head(&self, slot: u64) -> Value {
        let s = slot as usize;
        json!({
            "parent": header_json(&self.headers[s - 1]),
            "header": header_json(&self.headers[s]),
            "certificate": certificate_json(&certificate(&self.headers[s], self.signers(slot))),
        })
    }

    /// One `ace_getCommitteeProof(1)` page.
    fn proof(&self, changes: &[u64], head: Option<u64>) -> Value {
        json!({
            "fromHeight": 1,
            "changes": changes.iter().map(|&c| self.change(c)).collect::<Vec<_>>(),
            "head": head.map(|h| self.head(h)),
            "nextFromHeight": if head.is_none() { json!(changes.last().unwrap() + 1) } else { Value::Null },
        })
    }

    fn honest(&self) -> Value {
        self.proof(&CHANGES, Some(HEAD))
    }
}

fn verify(checkpoint: &str, pages: &[Value], now_ms: u64) -> Result<Committee, ProofError> {
    let pages: Vec<String> = pages.iter().map(Value::to_string).collect();
    let pages: Vec<&str> = pages.iter().map(String::as_str).collect();
    verify_committee_proof(&parse_checkpoint(checkpoint)?, &pages, now_ms).map(|v| v.committee)
}

fn hex_flip(s: &str) -> String {
    let mut b = hex::decode(s).unwrap();
    b[0] ^= 1;
    hex::encode(b)
}

/// Rewrites a committee JSON so that its own `committeeRoot` matches its (altered) members:
/// the parser accepts it, and only the root in the certified header can expose it.
fn reroot(committee: &mut Value) {
    let hex32 = |v: &Value| -> [u8; 32] { hex::decode(v.as_str().unwrap()).unwrap().try_into().unwrap() };
    let members = committee["members"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| Member {
            id_com: hex32(&m["idCom"]),
            signing_pubkey: hex::decode(m["signingPubkey"].as_str().unwrap()).unwrap(),
            ek: hex::decode(m["ek"].as_str().unwrap()).unwrap().try_into().unwrap(),
            key_period: m["keyPeriod"].as_u64().unwrap(),
        })
        .collect();
    *committee = committee_to_json(&Committee::new(hex32(&committee["genesisHash"]), CHAIN_ID, members).unwrap());
}

// ── Cross-checks against the node ──────────────────────────────────────────────────────

/// The wallet's header hash equals `BlockHeader::hash` byte for byte, over a 292-byte
/// preimage, and every field is hashed.
#[test]
fn header_hash_matches_the_node() {
    let chain = Chain::new(GENESIS);
    for h in &chain.headers {
        let w = Header {
            slot: h.slot,
            parent_hash: h.parent_hash,
            state_root: h.state_root,
            tx_merkle_root: h.tx_merkle_root,
            attest_merkle_root: h.attest_merkle_root,
            poh_hash: h.poh_hash,
            leader_idcom: h.leader_idcom,
            timestamp: h.timestamp,
            tx_count: h.tx_count,
            round: h.round,
            next_committee_root: h.next_committee_root,
            mev_ace_material_hash: h.mev_ace_material_hash,
        };
        assert_eq!(w.preimage().len(), HEADER_PREIMAGE_LEN);
        assert_eq!(w.hash(), h.hash());
        let mutations: [fn(&mut Header); 12] = [
            |h| h.slot ^= 1,
            |h| h.parent_hash[31] ^= 1,
            |h| h.state_root[0] ^= 1,
            |h| h.tx_merkle_root[0] ^= 1,
            |h| h.attest_merkle_root[0] ^= 1,
            |h| h.poh_hash[0] ^= 1,
            |h| h.leader_idcom[0] ^= 1,
            |h| h.timestamp ^= 1,
            |h| h.tx_count ^= 1,
            |h| h.round ^= 1,
            |h| h.next_committee_root[0] ^= 1,
            |h| h.mev_ace_material_hash[0] ^= 1,
        ];
        for m in mutations {
            let mut changed = w.clone();
            m(&mut changed);
            assert_ne!(changed.hash(), w.hash());
        }
    }
}

/// The precommit signing message equals ace-p2p's, chain id included, and an ML-DSA-44
/// signature by the node's signing key verifies in both the node and the wallet.
#[test]
fn precommit_message_and_ml_dsa_44_match_the_node() {
    let v = validator(5);
    let block_hash = sha(&[b"block"]);
    for (height, round, chain_id) in [(0u64, 0u32, CHAIN_ID), (u64::MAX, u32::MAX, 0), (77, 3, 122_766)] {
        assert_eq!(
            ace_te_wasm::proof::precommit_sign_message(height, round, &block_hash, &v.id_com, chain_id),
            precommit_sign_message(height, round, &block_hash, &v.id_com, chain_id)
        );
    }
    assert_ne!(
        precommit_sign_message(1, 1, &block_hash, &v.id_com, CHAIN_ID),
        precommit_sign_message(1, 1, &block_hash, &v.id_com, CHAIN_ID + 10)
    );

    // The wallet's verifier accepts exactly what the node's accepts.
    let msg = precommit_sign_message(1, 2, &block_hash, &v.id_com, CHAIN_ID);
    let sig = v.key.sign(&msg);
    let pk = v.key.public_key();
    assert!(verify_signature(&pk, &msg, &sig));
    assert!(ace_te_wasm::proof::verify_ml_dsa_44(&pk.bytes, &msg, &sig.bytes));
    let mut bad = sig.bytes.clone();
    bad[100] ^= 1;
    let bad_sig = TaggedSignature { algorithm: SignatureAlgorithm::MlDsa44, bytes: bad.clone() };
    assert!(!verify_signature(&pk, &msg, &bad_sig));
    assert!(!ace_te_wasm::proof::verify_ml_dsa_44(&pk.bytes, &msg, &bad));
    let other = precommit_sign_message(1, 2, &block_hash, &v.id_com, CHAIN_ID + 10);
    assert!(!ace_te_wasm::proof::verify_ml_dsa_44(&pk.bytes, &other, &sig.bytes));
}

// ── Accepted proofs ──────────────────────────────────────────────────────────────────

/// An honest proof over three committee changes (an admission, an exit and a key period
/// change) is accepted, in one page and split across pages, and yields the latest committee.
#[test]
fn honest_proof_chain_over_several_changes_is_accepted() {
    let chain = Chain::new(GENESIS);
    let got = verify(&chain.checkpoint(), &[chain.honest()], NOW).unwrap();
    assert_eq!(got.root(), chain.committees[3].root());
    assert_eq!(got.root(), chain.headers[HEAD as usize].next_committee_root);

    let pages = [chain.proof(&[2], None), chain.proof(&[4, 6], None), chain.proof(&[], Some(HEAD))];
    assert_eq!(verify(&chain.checkpoint(), &pages, NOW).unwrap().root(), chain.committees[3].root());

    // No change since the checkpoint: the checkpoint committee itself, with a fresh head.
    let quiet = Chain::new(GENESIS);
    let checkpoint = json!({
        "height": 6, "timestampMs": quiet.headers[6].timestamp, "committee": committee_to_json(&quiet.committees[3]),
        "sizeBuckets": size_buckets(), "txFee": 20_000, "encryptedByteFee": 10, "evmGasPrice": 1,
    })
    .to_string();
    assert_eq!(verify(&checkpoint, &[quiet.proof(&[], Some(HEAD))], NOW).unwrap().root(), quiet.committees[3].root());

    // The committee JSON handed back to the wallet carries the new root.
    let result = ace_te_wasm::committee_to_json(&got);
    assert_eq!(result["committeeRoot"], hex::encode(chain.committees[3].root()));
}

// ── Rejected proofs (9.1, A2) ───────────────────────────────────────────────────────

/// The RPC returns a committee with a forged ML-KEM key (its own committeeRoot
/// recomputed), either for a change or as the final committee.
#[test]
fn forged_key_is_rejected() {
    let chain = Chain::new(GENESIS);
    for (i, &height) in CHANGES.iter().enumerate() {
        let mut proof = chain.honest();
        let ek = proof["changes"][i]["committee"]["members"][1]["ek"].as_str().unwrap().to_string();
        let (forged, _) = derive_member_keypair(&[0xee; 32], &GENESIS, CHAIN_ID, 0);
        assert_ne!(ek, hex::encode(forged));
        proof["changes"][i]["committee"]["members"][1]["ek"] = json!(hex::encode(forged));
        reroot(&mut proof["changes"][i]["committee"]);
        assert_eq!(
            verify(&chain.checkpoint(), &[proof], NOW).err(),
            Some(ProofError::CommitteeRoot { height })
        );
    }

    // Moving the header's root to the forged committee changes the header hash, which the
    // certificate does not name; re-pointing the certificate breaks every signature.
    let mut proof = chain.honest();
    let (forged, _) = derive_member_keypair(&[0xee; 32], &GENESIS, CHAIN_ID, 0);
    proof["changes"][2]["committee"]["members"][0]["ek"] = json!(hex::encode(forged));
    reroot(&mut proof["changes"][2]["committee"]);
    let forged_root = proof["changes"][2]["committee"]["committeeRoot"].clone();
    proof["changes"][2]["header"]["nextCommitteeRoot"] = forged_root;
    assert_eq!(verify(&chain.checkpoint(), &[proof.clone()], NOW).err(), Some(ProofError::CertificateTarget { height: 6 }));
    let mut h = chain.headers[6].clone();
    h.next_committee_root = hex::decode(proof["changes"][2]["header"]["nextCommitteeRoot"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    proof["changes"][2]["certificate"]["blockHash"] = json!(hex::encode(h.hash()));
    for p in proof["changes"][2]["certificate"]["precommits"].as_array_mut().unwrap() {
        p["blockHash"] = json!(hex::encode(h.hash()));
    }
    assert!(matches!(verify(&chain.checkpoint(), &[proof], NOW), Err(ProofError::NoQuorum { height: 6, valid: 0, .. })));
}

/// A forged committee change, certified by an attacker's own keys or by exactly two
/// thirds (not more) of the known committee.
#[test]
fn forged_set_change_is_rejected() {
    let chain = Chain::new(GENESIS);
    let attacker = committee(GENESIS, &[10, 11, 12], 0);
    let forged = header(2, chain.headers[1].hash(), attacker.root());
    let change = |signers: &[u8]| {
        json!({
            "parent": header_json(&chain.headers[1]),
            "header": header_json(&forged),
            "certificate": certificate_json(&certificate(&forged, signers)),
            "committee": committee_to_json(&attacker),
        })
    };
    let proof = |signers: &[u8]| json!({ "fromHeight": 1, "changes": [change(signers)], "head": null, "nextFromHeight": 3 });
    let rest = chain.proof(&[], Some(HEAD));

    assert_eq!(
        verify(&chain.checkpoint(), &[proof(&[10, 11, 12]), rest.clone()], NOW).err(),
        Some(ProofError::NoQuorum { height: 2, valid: 0, n: 3 })
    );
    // Two of three is exactly 2/3, not more (has_quorum); n = 3 needs all three.
    assert_eq!(
        verify(&chain.checkpoint(), &[proof(&[0, 1, 10]), rest.clone()], NOW).err(),
        Some(ProofError::NoQuorum { height: 2, valid: 2, n: 3 })
    );
    // With all three honest signatures the certificate holds, and only then does the forged
    // committee get as far as the rest of the chain, which it does not certify.
    assert!(matches!(
        verify(&chain.checkpoint(), &[proof(&[0, 1, 2]), rest], NOW),
        Err(ProofError::MissingChange { height: HEAD })
    ));
}

/// Forged commit certificates.
#[test]
fn forged_commit_certificate_is_rejected() {
    let chain = Chain::new(GENESIS);
    let checkpoint = chain.checkpoint();
    let at = |f: &dyn Fn(&mut Value)| {
        let mut proof = chain.honest();
        f(&mut proof["changes"][0]["certificate"]);
        verify(&checkpoint, &[proof], NOW).err()
    };
    // One signature byte flipped: 2 of 3 valid.
    assert_eq!(
        at(&|c| {
            let s = c["precommits"][1]["signature"].as_str().unwrap().to_string();
            c["precommits"][1]["signature"] = json!(hex_flip(&s));
        }),
        Some(ProofError::NoQuorum { height: 2, valid: 2, n: 3 })
    );
    // One voter's precommit repeated to fill the certificate counts once.
    assert_eq!(
        at(&|c| {
            let p = c["precommits"][0].clone();
            c["precommits"] = json!([p.clone(), p.clone(), p]);
        }),
        Some(ProofError::NoQuorum { height: 2, valid: 1, n: 3 })
    );
    // A valid signature attributed to another member.
    assert_eq!(
        at(&|c| {
            let other = c["precommits"][1]["voter"].clone();
            c["precommits"][0]["voter"] = other;
        }),
        Some(ProofError::NoQuorum { height: 2, valid: 2, n: 3 })
    );
    // A precommit for another round or algorithm is not counted.
    assert_eq!(at(&|c| c["precommits"][2]["round"] = json!(9)), Some(ProofError::NoQuorum { height: 2, valid: 2, n: 3 }));
    assert_eq!(
        at(&|c| c["precommits"][2]["algorithm"] = json!("ed25519")),
        Some(ProofError::NoQuorum { height: 2, valid: 2, n: 3 })
    );
    // A certificate for another block, height or chain.
    assert_eq!(
        at(&|c| {
            let s = c["blockHash"].as_str().unwrap().to_string();
            c["blockHash"] = json!(hex_flip(&s));
        }),
        Some(ProofError::CertificateTarget { height: 2 })
    );
    assert_eq!(at(&|c| c["height"] = json!(3)), Some(ProofError::CertificateTarget { height: 2 }));
    assert_eq!(at(&|c| c["chainId"] = json!(CHAIN_ID + 10)), Some(ProofError::CertificateTarget { height: 2 }));
    // Signed for another chain id: the signatures do not verify for this one.
    let mut proof = chain.honest();
    let h = &chain.headers[2];
    let other_chain: Vec<Value> = [0u8, 1, 2]
        .iter()
        .map(|&i| {
            let v = validator(i);
            let sig = v.key.sign(&precommit_sign_message(h.slot, 2, &h.hash(), &v.id_com, CHAIN_ID + 10));
            json!({
                "height": h.slot, "round": 2, "blockHash": hex::encode(h.hash()), "chainId": CHAIN_ID,
                "voter": hex::encode(v.id_com), "algorithm": "ml-dsa-44", "signature": hex::encode(&sig.bytes),
            })
        })
        .collect();
    proof["changes"][0]["certificate"]["precommits"] = json!(other_chain);
    assert_eq!(verify(&checkpoint, &[proof], NOW).err(), Some(ProofError::NoQuorum { height: 2, valid: 0, n: 3 }));
    // The head's certificate is checked the same way.
    let mut proof = chain.honest();
    proof["head"]["certificate"]["precommits"] = json!([]);
    assert_eq!(verify(&checkpoint, &[proof], NOW).err(), Some(ProofError::NoQuorum { height: HEAD, valid: 0, n: 3 }));
}

/// The RPC omits a committee change, implicit or not; the next parent link exposes it.
#[test]
fn omitted_committee_change_is_rejected() {
    let chain = Chain::new(GENESIS);
    let checkpoint = chain.checkpoint();
    for (changes, height) in [(&[4u64, 6][..], 4), (&[2, 6][..], 6), (&[2, 4][..], HEAD), (&[][..], HEAD)] {
        assert_eq!(
            verify(&checkpoint, &[chain.proof(changes, Some(HEAD))], NOW).err(),
            Some(ProofError::MissingChange { height }),
            "{changes:?}"
        );
    }
    // Changes out of order or repeated.
    assert_eq!(
        verify(&checkpoint, &[chain.proof(&[2, 2, 4, 6], Some(HEAD))], NOW).err(),
        Some(ProofError::HeightOrder { height: 2, after: 2 })
    );
}

/// The head is itself a committee-changing block that the proof leaves out of the
/// changes.
#[test]
fn head_that_changes_the_committee_is_rejected() {
    let chain = Chain::new(GENESIS);
    assert_eq!(
        verify(&chain.checkpoint(), &[chain.proof(&[2, 4], Some(6))], NOW).err(),
        Some(ProofError::HeadChangesCommittee { height: 6 })
    );
    // A proof without a head, or with a head before its last page, is refused.
    assert_eq!(verify(&chain.checkpoint(), &[chain.proof(&CHANGES, None)], NOW).err(), Some(ProofError::MissingHead));
    assert_eq!(
        verify(&chain.checkpoint(), &[chain.proof(&[2], Some(3)), chain.proof(&[4, 6], Some(HEAD))], NOW).err(),
        Some(ProofError::MissingHead)
    );
    assert_eq!(verify(&chain.checkpoint(), &[], NOW).err(), Some(ProofError::MissingHead));
}

/// Cross-reset replay: headers and certificates of another reset of the chain (other
/// genesis_hash, same chain id and validator keys) do not extend this checkpoint.
#[test]
fn cross_reset_replay_is_rejected() {
    let ours = Chain::new(GENESIS);
    let other = Chain::new(OTHER_RESET);
    assert_ne!(ours.committees[0].root(), other.committees[0].root());
    assert_eq!(
        verify(&ours.checkpoint(), &[other.honest()], NOW).err(),
        Some(ProofError::MissingChange { height: 2 })
    );
    // A committee of the other reset inside an otherwise honest proof.
    let mut proof = ours.honest();
    proof["changes"][0]["committee"] = committee_to_json(&other.committees[1]);
    assert_eq!(verify(&ours.checkpoint(), &[proof], NOW).err(), Some(ProofError::CommitteeRoot { height: 2 }));
    // The other reset's proof verifies against its own checkpoint.
    assert!(verify(&other.checkpoint(), &[other.honest()], NOW).is_ok());
}

/// A head older than wallet_head_freshness_ms by the local clock.
#[test]
fn stale_head_is_rejected() {
    let chain = Chain::new(GENESIS);
    let head_ts = chain.headers[HEAD as usize].timestamp;
    assert!(verify(&chain.checkpoint(), &[chain.honest()], head_ts + WALLET_HEAD_FRESHNESS_MS).is_ok());
    assert_eq!(
        verify(&chain.checkpoint(), &[chain.honest()], head_ts + WALLET_HEAD_FRESHNESS_MS + 1).err(),
        Some(ProofError::StaleHead { timestamp_ms: head_ts, now_ms: head_ts + WALLET_HEAD_FRESHNESS_MS + 1 })
    );
}

/// A checkpoint older than wallet_checkpoint_max_age (7 days) is refused before the
/// proof is looked at.
#[test]
fn too_old_checkpoint_is_rejected() {
    let chain = Chain::new(GENESIS);
    let with_age = |age: u64| {
        json!({
            "height": 0, "timestampMs": NOW - age, "committee": committee_to_json(&chain.committees[0]),
            "sizeBuckets": size_buckets(), "txFee": 20_000, "encryptedByteFee": 10, "evmGasPrice": 1,
        })
            .to_string()
    };
    assert_eq!(WALLET_CHECKPOINT_MAX_AGE_MS, 7 * 24 * 3600 * 1000);
    assert!(verify(&with_age(WALLET_CHECKPOINT_MAX_AGE_MS), &[chain.honest()], NOW).is_ok());
    assert_eq!(
        verify(&with_age(WALLET_CHECKPOINT_MAX_AGE_MS + 1), &[chain.honest()], NOW).err(),
        Some(ProofError::CheckpointTooOld)
    );
    assert_eq!(verify(&with_age(WALLET_CHECKPOINT_MAX_AGE_MS + 1), &[], NOW).err(), Some(ProofError::CheckpointTooOld));
}

/// A seven-member committee and a proof that verifies it at `NOW`: the checkpoint is block 0
/// and the head is block 1, certified by all seven. The wasm encryption tests obtain their
/// `VerifiedCommittee` handle from it; `tests/wasm_fixture.rs` derives the
/// members' decapsulation keys from the same identity roots (`a2-root`, period 0).
fn encryption_target() -> Value {
    let ids: Vec<u8> = (0..7).collect();
    let c = committee(GENESIS, &ids, 0);
    let h0 = header(0, [0u8; 32], c.root());
    let h1 = header(1, h0.hash(), c.root());
    json!({
        "checkpoint": {
            "height": 0,
            "timestampMs": h0.timestamp,
            "committee": committee_to_json(&c),
            "sizeBuckets": size_buckets(), "txFee": 20_000, "encryptedByteFee": 10, "evmGasPrice": 1,
        },
        "pages": [{
            "fromHeight": 1,
            "changes": [],
            "head": {
                "parent": header_json(&h0),
                "header": header_json(&h1),
                "certificate": certificate_json(&certificate(&h1, &ids)),
            },
            "nextFromHeight": null,
        }],
    })
}

/// Writes `tests/fixtures/committee_proof.json` for `tests/committee_proof_wasm.mjs`, which
/// runs the same verification in the shipped wasm package. ML-DSA-44 signing is hedged, so the
/// file differs on every run and is only written on request:
/// `ACE_TE_WRITE_PROOF=1 cargo test --test committee_proof`, then
/// `node tests/committee_proof_wasm.mjs`.
#[test]
fn write_wasm_fixture() {
    let chain = Chain::new(GENESIS);
    let mut forged_key = chain.honest();
    let (forged, _) = derive_member_keypair(&[0xee; 32], &GENESIS, CHAIN_ID, 0);
    forged_key["changes"][1]["committee"]["members"][0]["ek"] = json!(hex::encode(forged));
    reroot(&mut forged_key["changes"][1]["committee"]);
    let fixture = json!({
        "checkpoint": serde_json::from_str::<Value>(&chain.checkpoint()).unwrap(),
        "nowMs": NOW,
        "expectedRoot": hex::encode(chain.committees[3].root()),
        "expectedHeadHeight": HEAD,
        "honest": [chain.honest()],
        "paginated": [chain.proof(&[2], None), chain.proof(&[4, 6], Some(HEAD))],
        "omittedChange": [chain.proof(&[2, 6], Some(HEAD))],
        "headChangesCommittee": [chain.proof(&[2, 4], Some(6))],
        "forgedKey": [forged_key],
        "otherReset": [Chain::new(OTHER_RESET).honest()],
        "encryptionTarget": encryption_target(),
    });
    for case in ["honest", "omittedChange", "headChangesCommittee", "forgedKey", "otherReset"] {
        let pages: Vec<String> = fixture[case].as_array().unwrap().iter().map(Value::to_string).collect();
        let pages: Vec<&str> = pages.iter().map(String::as_str).collect();
        let checkpoint = parse_checkpoint(&chain.checkpoint()).unwrap();
        assert_eq!(verify_committee_proof(&checkpoint, &pages, NOW).is_ok(), case == "honest", "{case}");
    }
    let target = &fixture["encryptionTarget"];
    let pages = [target["pages"][0].to_string()];
    let verified = verify_committee_proof(&parse_checkpoint(&target["checkpoint"].to_string()).unwrap(), &[&pages[0]], NOW).unwrap();
    assert_eq!(verified.committee.n(), 7);
    if std::env::var_os("ACE_TE_WRITE_PROOF").is_some() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/committee_proof.json");
        std::fs::write(path, serde_json::to_string(&fixture).unwrap()).unwrap();
    }
}
