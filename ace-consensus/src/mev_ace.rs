//! MEV-ACE integration boundary for ACE consensus.
//!
//! `mev-ace-core` is kept as an external protocol library. This module adapts
//! ACE consensus types to the library trait surface without duplicating the
//! protocol state machine inside `ace-consensus`.

use ace_runtime::types::transaction::Transaction;
use mev_ace_core::shuffle::fisher_yates;
use mev_ace_core::traits::{self, Hasher};
use mev_ace_core::types::Hash32;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

/// SHA-256 hasher matching the MEV-ACE reference deployment.
#[derive(Debug, Default, Clone, Copy)]
pub struct AceMevHasher;

impl traits::Hasher for AceMevHasher {
    fn hash(&self, input: &[u8]) -> Hash32 {
        let digest = Sha256::digest(input);
        let mut out = [0u8; 32];
        out.copy_from_slice(&digest);
        Hash32(out)
    }
}

/// Return the deterministic MEV-ACE fair-ordering for a candidate transaction set.
///
/// This is the chain-side ordering hook used by ACE block proposals. It uses
/// MEV-ACE's canonical Fisher-Yates permutation while preserving per-identity
/// transaction lanes, so a proposer cannot arbitrarily arrange cross-identity
/// transactions but same-identity nonce order is not disrupted.
///
/// Scope: this enforces fair proposal ordering for the transactions included in
/// a block. It is not the full commit/open/receipt/VDF lifecycle from
/// `mev-ace-core::state::SlotState`.
///
/// With `lane_keyed` (the 2026-11-21 rules) each identity's lane is placed by a
/// key of its own, `H("ace/mev-fair-order-v2" || parent_hash || slot || idcom)`,
/// so nothing the proposer includes moves the lanes relative to each other. The
/// v1 seed hashed the included transactions, so a proposer could add or drop
/// lanes of its own until the permutation suited it.
pub fn fair_order_transactions(
    parent_hash: [u8; 32],
    slot: u64,
    txs: Vec<Transaction>,
    lane_keyed: bool,
) -> Vec<Transaction> {
    if txs.len() < 2 {
        return txs;
    }
    if lane_keyed {
        let mut lanes: BTreeMap<([u8; 32], [u8; 32]), Vec<Transaction>> = BTreeMap::new();
        for tx in txs {
            let idcom = tx.attestation.idcom;
            lanes.entry((lane_key(parent_hash, slot, &idcom), idcom)).or_default().push(tx);
        }
        return lanes.into_values().flatten().collect();
    }

    let seed = fair_order_seed(parent_hash, slot, &txs);
    let hasher = AceMevHasher;

    let mut lanes: BTreeMap<[u8; 32], Vec<Transaction>> = BTreeMap::new();
    for tx in txs {
        lanes.entry(tx.attestation.idcom).or_default().push(tx);
    }

    let mut lane_entries: Vec<([u8; 32], Vec<Transaction>)> = lanes.into_iter().collect();
    let sigma = fisher_yates(&seed, lane_entries.len() as u32, &hasher);

    let mut ordered = Vec::with_capacity(lane_entries.iter().map(|(_, lane)| lane.len()).sum());
    for idx in sigma {
        let (_, lane) = &mut lane_entries[idx as usize];
        ordered.append(lane);
    }
    ordered
}

/// Check whether a proposed block already follows ACE's MEV-ACE fair ordering.
pub fn is_fair_ordered(
    parent_hash: [u8; 32],
    slot: u64,
    txs: &[Transaction],
    lane_keyed: bool,
) -> bool {
    if txs.len() < 2 {
        return true;
    }
    let expected_hashes: Vec<[u8; 32]> = fair_order_transactions(parent_hash, slot, txs.to_vec(), lane_keyed)
        .into_iter()
        .map(|tx| tx.tx_hash())
        .collect();
    txs.iter().map(|tx| tx.tx_hash()).eq(expected_hashes)
}

fn lane_key(parent_hash: [u8; 32], slot: u64, idcom: &[u8; 32]) -> [u8; 32] {
    let mut input = Vec::with_capacity(21 + 32 + 8 + 32);
    input.extend_from_slice(b"ace/mev-fair-order-v2");
    input.extend_from_slice(&parent_hash);
    input.extend_from_slice(&slot.to_be_bytes());
    input.extend_from_slice(idcom);
    AceMevHasher.hash(&input).0
}

fn fair_order_seed(parent_hash: [u8; 32], slot: u64, txs: &[Transaction]) -> Hash32 {
    let mut lane_hashes: BTreeMap<[u8; 32], Vec<[u8; 32]>> = BTreeMap::new();
    for tx in txs {
        lane_hashes
            .entry(tx.attestation.idcom)
            .or_default()
            .push(tx.tx_hash());
    }

    let mut input = Vec::with_capacity(32 + 8 + txs.len() * 32);
    input.extend_from_slice(b"ace/mev-fair-order-v1");
    input.extend_from_slice(&parent_hash);
    input.extend_from_slice(&slot.to_be_bytes());
    for (idcom, hashes) in lane_hashes {
        input.extend_from_slice(&idcom);
        for hash in hashes {
            input.extend_from_slice(&hash);
        }
    }
    AceMevHasher.hash(&input)
}

#[cfg(test)]
mod tests {
    use ace_runtime::crypto::sig_algo::{SignatureAlgorithm, TaggedSignature};
    use ace_runtime::types::attestation::{Attestation, Domain, DEFAULT_CONTEXT_TAG};

    use super::*;

    #[test]
    fn hasher_returns_sha256_digest() {
        let hash = AceMevHasher.hash(b"abc");
        assert_eq!(
            hex::encode(hash.0),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    /// Under lane keys, lanes a proposer adds do not move the other lanes
    /// relative to each other; under v1 they changed the whole permutation.
    #[test]
    fn added_lanes_do_not_reorder_other_lanes_when_lane_keyed() {
        let parent_hash = [0x42; 32];
        let base = vec![tx([0x01; 32], b"a"), tx([0x02; 32], b"b"), tx([0x03; 32], b"c")];
        let order_of = |txs: Vec<Transaction>| -> Vec<[u8; 32]> {
            fair_order_transactions(parent_hash, 7, txs, true)
                .iter()
                .map(|tx| tx.attestation.idcom)
                .filter(|idcom| idcom[0] <= 0x03)
                .collect()
        };
        let expected = order_of(base.clone());
        for extra in 0x10u8..0x40 {
            let mut txs = base.clone();
            txs.push(tx([extra; 32], b"dummy"));
            assert_eq!(order_of(txs), expected);
        }
        let ordered = fair_order_transactions(parent_hash, 7, base, true);
        assert!(is_fair_ordered(parent_hash, 7, &ordered, true));
    }

    #[test]
    fn fair_order_is_deterministic_and_preserves_identity_lanes() {
        let parent_hash = [0x42; 32];
        let txs = vec![
            tx([0x02; 32], b"a0"),
            tx([0x01; 32], b"b0"),
            tx([0x02; 32], b"a1"),
            tx([0x03; 32], b"c0"),
        ];

        let ordered_a = fair_order_transactions(parent_hash, 7, txs.clone(), false);
        let ordered_b = fair_order_transactions(parent_hash, 7, txs.clone(), false);
        assert_eq!(hashes(&ordered_a), hashes(&ordered_b));
        assert!(is_fair_ordered(parent_hash, 7, &ordered_a, false));

        let lane_two: Vec<Vec<u8>> = ordered_a
            .iter()
            .filter(|tx| tx.attestation.idcom == [0x02; 32])
            .map(|tx| tx.payload.clone())
            .collect();
        assert_eq!(lane_two, vec![b"a0".to_vec(), b"a1".to_vec()]);
    }

    #[test]
    fn fair_order_verifier_rejects_manual_reordering() {
        let parent_hash = [0x11; 32];
        let txs = vec![
            tx([0x01; 32], b"a"),
            tx([0x02; 32], b"b"),
            tx([0x03; 32], b"c"),
            tx([0x04; 32], b"d"),
        ];
        let ordered = fair_order_transactions(parent_hash, 9, txs, false);
        let tampered: Vec<_> = ordered.iter().cloned().rev().collect();
        assert!(is_fair_ordered(parent_hash, 9, &ordered, false));
        assert!(!is_fair_ordered(parent_hash, 9, &tampered, false));
    }
    fn tx(idcom: [u8; 32], payload: &[u8]) -> Transaction {
        let obj_hash = AceMevHasher.hash(payload).0;
        Transaction::new(
            payload.to_vec(),
            Attestation {
                obj_hash,
                idcom,
                domain: Domain::new(122766, 0),
                context_tag: DEFAULT_CONTEXT_TAG,
                credential: TaggedSignature {
                    algorithm: SignatureAlgorithm::Ed25519,
                    bytes: vec![0xAA; 64],
                },
            },
        )
    }

    fn hashes(txs: &[Transaction]) -> Vec<[u8; 32]> {
        txs.iter().map(|tx| tx.tx_hash()).collect()
    }
}
