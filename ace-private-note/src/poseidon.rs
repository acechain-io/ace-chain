//! Canonical Poseidon2 encodings for the private-note protocol.
//!
//! Every consensus participant - AIR, state tree, node and wallet - must call
//! these functions. The element sequence is deliberately explicit so a future
//! implementation in another language has a target to match.
//!
//! Two choices here are what keep the circuit affordable, and both show up
//! directly in the permutation count the AIR pays for.
//!
//! Domains are numbered, not spelled. Absorbing a label one byte per field
//! element costs three to four permutations per hash to restate a constant,
//! while one tag element separates the domains exactly as well.
//!
//! Merkle nodes are compressed, not absorbed. A digest is eight elements and
//! the permutation state is sixteen, so two children fill it exactly: one
//! permutation instead of six, against thirty-two levels per spent note.

use stwo::core::fields::m31::M31;
use zk_ace::stwo::native::hash::{poseidon2_compress, poseidon2_hash, private_note_tag};
use zk_ace::stwo::types::{
    bytes_to_elements, bytes_to_hash_elements, elements_to_bytes, u64_to_domain_elements,
    ELEMENTS_PER_BYTES32, ELEMENTS_PER_DOMAIN, ELEMENTS_PER_HASH,
};

/// Domain separator for a hashed value.
///
/// These numbers are consensus constants. Reusing or renumbering one silently
/// makes a value produced for one role acceptable in another.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum Domain {
    NoteCommitment = 1,
    Nullifier = 2,
    Leaf = 3,
    EmptyLeaf = 4,
    Owner = 5,
    SpendKey = 6,
    Policy = 7,
    Capability = 8,
    Viewing = 9,
    ViewingCommitment = 10,
    ViewingDiversifier = 11,
    ViewingCapability = 12,
    NullifierKey = 13,
    NullifierKeyCommitment = 14,
    /// Deterministic Sapling-style dummy slot material (arity padding).
    DummySlot = 15,
    /// Instrument note. Same opening layout as [`Self::NoteCommitment`], different
    /// tag, so a face amount cannot be opened as pool money. `rho` is the
    /// document commitment.
    InstrumentNote = 17,
    /// On-chain VC issuer attestation leaf (not absorbed by the spend AIR).
    ///
    /// `Poseidon(VcAttestation, policy_pseudonym, attribute_gate, epoch, op_class)`.
    /// Consensus stores membership of this leaf; the circuit already binds
    /// `policy_pseudonym` to REV, so a registered leaf closes attribute-gate
    /// public-input theater without a Merkle membership gadget in-circuit.
    VcAttestation = 16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PoseidonError {
    #[error("private-note field encoding is not canonical")]
    NonCanonical,
}

/// Hash a domain-separated sequence of exact 32-byte values and `u64`s.
///
/// Bytes use the ZK-ACE lossless nine-element encoding. The sponge frames its
/// own input length, and the domain is the sponge's relation tag in
/// the capacity (`zk_ace::stwo::native::hash::private_note_tag`); only the
/// values are absorbed.
pub(crate) fn hash(domain: Domain, bytes: &[[u8; 32]], scalars: &[u64]) -> [u8; 32] {
    let mut input = Vec::with_capacity(
        bytes.len() * ELEMENTS_PER_BYTES32 + scalars.len() * ELEMENTS_PER_DOMAIN,
    );
    for value in bytes {
        input.extend_from_slice(&bytes_to_elements(value));
    }
    for value in scalars {
        input.extend_from_slice(&u64_to_domain_elements(*value));
    }
    elements_to_bytes(&poseidon2_hash(private_note_tag(domain as u32), &input))
}

/// Whether `bytes` has exactly one limb encoding.
///
/// The nine-limb encoding keeps each 32-bit word's low 31 bits as they are, so a word whose
/// low 31 bits are all ones becomes 2^31 - 1, which is zero in M31, and hashes
/// like the same word with those bits clear. From PNS10 the pool refuses any
/// other bytes32 it encodes, as the circuit does for its public inputs.
pub fn bytes32_is_canonical(bytes: &[u8; 32]) -> bool {
    bytes_to_elements(bytes)
        .iter()
        .all(|limb| zk_ace::stwo::types::is_valid_m31_value(limb.0))
}

/// Poseidon2 commitment to a private note opening.
pub fn note_commitment(
    asset_id: [u8; 32],
    amount: u64,
    owner_commitment: [u8; 32],
    rho: [u8; 32],
    rseed: [u8; 32],
) -> [u8; 32] {
    hash(
        Domain::NoteCommitment,
        &[asset_id, owner_commitment, rho, rseed],
        &[amount],
    )
}

/// Commitment of an instrument note.
///
/// The element order matches [`note_commitment`]. Only the domain tag differs.
/// `document` occupies the `rho` position: it stays in the opening, and the
/// public statement sees only this digest. Its first field limb must be
/// nonzero; that is the limb the circuit checks.
pub fn instrument_note_commitment(
    asset_id: [u8; 32],
    amount: u64,
    owner_commitment: [u8; 32],
    document: [u8; 32],
    rseed: [u8; 32],
) -> [u8; 32] {
    hash(
        Domain::InstrumentNote,
        &[asset_id, owner_commitment, document, rseed],
        &[amount],
    )
}

/// Poseidon2 nullifier binding the period nullifier key, note commitment and
/// position.
///
/// Bound to a period key rather than to the account's spending authority,
/// which is what lets an audit see *which notes were spent* within a disclosed
/// period without seeing that for any other period. Deriving it from the
/// spending authority - which is deliberately period-independent so one key
/// covers every receiving identity - would mean disclosing spend visibility
/// once disclosed it forever.
///
/// Publishing a nullifier still requires a valid proof, so an auditor able to
/// compute one gains no power to retire a note.
pub fn nullifier(
    nullifier_key_commitment: [u8; 32],
    commitment: [u8; 32],
    position: u64,
) -> [u8; 32] {
    hash(
        Domain::Nullifier,
        &[nullifier_key_commitment, commitment],
        &[position],
    )
}

/// Domain-separated empty tree leaf.
pub fn private_note_empty_leaf() -> [u8; 32] {
    hash(Domain::EmptyLeaf, &[], &[])
}

/// Leaf hash binding the append position to the commitment.
///
/// The tag and position ride in the left half, which the compression has room
/// for. That half carries four fixed zero elements, so for an inner node to
/// collide with a leaf its left child would have to be a digest matching over
/// a hundred fixed bits.
pub fn private_note_leaf(position: u64, commitment: [u8; 32]) -> [u8; 32] {
    let mut tagged = [M31(0); ELEMENTS_PER_HASH];
    tagged[0] = M31(Domain::Leaf as u32);
    tagged[1..1 + ELEMENTS_PER_DOMAIN].copy_from_slice(&u64_to_domain_elements(position));
    elements_to_bytes(&poseidon2_compress(
        &tagged,
        &bytes_to_hash_elements(&commitment),
    ))
}

/// Binary Merkle parent.
///
/// Both children are digests, so they invert exactly to their element form and
/// fill the state without framing. One permutation.
pub fn private_note_parent(left: [u8; 32], right: [u8; 32]) -> [u8; 32] {
    elements_to_bytes(&poseidon2_compress(
        &bytes_to_hash_elements(&left),
        &bytes_to_hash_elements(&right),
    ))
}

/// Poseidon2 leaf an issuer attests for a VC-gated private-note spend.
///
/// `leaf = Poseidon(VcAttestation, policy_pseudonym, attribute_gate, epoch, op_class)`.
/// Wallets register the leaf on-chain under a trusted issuer signature; spends
/// that publish matching public inputs must present a registered leaf. The
/// spend AIR already binds `policy_pseudonym` to REV, so leaf membership turns
/// the forgeable attribute-gate template into an issuer-backed fact without
/// enlarging the AIR schedule.
pub fn vc_attestation_leaf(
    policy_pseudonym: [u8; 32],
    attribute_gate: [u8; 32],
    policy_epoch: u64,
    operation_class: u32,
) -> [u8; 32] {
    hash(
        Domain::VcAttestation,
        &[policy_pseudonym, attribute_gate],
        &[policy_epoch, u64::from(operation_class)],
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn poseidon_hashes_are_domain_separated_and_deterministic() {
        let c = note_commitment([0; 32], 42, [1; 32], [2; 32], [3; 32]);
        assert_eq!(c, note_commitment([0; 32], 42, [1; 32], [2; 32], [3; 32]));
        assert_ne!(c, nullifier([1; 32], c, 0));
        assert_ne!(private_note_leaf(0, c), private_note_leaf(1, c));
    }

    #[test]
    fn vc_attestation_leaf_is_domain_separated_and_deterministic() {
        let a = vc_attestation_leaf([1u8; 32], [2u8; 32], 7, 1);
        let b = vc_attestation_leaf([1u8; 32], [2u8; 32], 7, 1);
        let c = vc_attestation_leaf([1u8; 32], [2u8; 32], 8, 1);
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert_ne!(
            a,
            note_commitment([1u8; 32], 7, [2u8; 32], [3u8; 32], [4u8; 32])
        );
    }

    #[test]
    fn tree_hashes_stay_separated_under_compression() {
        // Compression has no capacity to hold a tag, so leaf and parent are
        // separated by the fixed zeros in a leaf's left half. Check the roles
        // really do disagree on the same inputs.
        let a = note_commitment([0; 32], 1, [1; 32], [2; 32], [3; 32]);
        let b = note_commitment([0; 32], 2, [1; 32], [2; 32], [3; 32]);
        assert_ne!(private_note_leaf(0, a), private_note_parent(a, b));
        assert_ne!(private_note_parent(a, b), private_note_parent(b, a));
        assert_ne!(private_note_empty_leaf(), private_note_leaf(0, a));
        assert_eq!(private_note_parent(a, b), private_note_parent(a, b));
    }

    #[test]
    fn digest_bytes_round_trip_through_their_element_form() {
        // Compression relies on this: a node is always a digest, so inverting
        // its byte form must be exact or the tree would silently diverge.
        let digest = note_commitment([7; 32], 9, [1; 32], [2; 32], [3; 32]);
        assert_eq!(elements_to_bytes(&bytes_to_hash_elements(&digest)), digest);
    }

    /// `[i * 37 + seed]` for i in 0..32, so several words have their high bit set
    /// and the nine-limb overflow element is exercised.
    fn pattern(seed: u8) -> [u8; 32] {
        std::array::from_fn(|i| (i as u8).wrapping_mul(37).wrapping_add(seed))
    }

    fn hex(bytes: &[u8; 32]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn domain_hash_matches_the_cross_language_vectors() {
        // The same cases and digests are pinned in
        // ace-portal/src/lib/crypto/poseidon2M31.domainHash.test.ts. Absorbed lengths
        // (bytes32 = 9 elements, u64 = 3) are 0, 3, 9, 24 and 48 (multiples of the
        // rate 8) and 30.
        let cases: [(Domain, Vec<[u8; 32]>, Vec<u64>, &str); 6] = [
            (
                Domain::NoteCommitment,
                vec![],
                vec![],
                "82f1aa4d0579db1a34e3e955a317242bef2bb86d6687eb71cc5aac4adcc89f27",
            ),
            (
                Domain::Nullifier,
                vec![],
                vec![42],
                "54ad7c7d9c41815a806f0c6ce9bc0976212252620dd9055404979f3974352336",
            ),
            (
                Domain::Owner,
                vec![pattern(0x11)],
                vec![],
                "69179e28bd80584d055275574b894226b7bfe55e79cea53a9055fa7e2ee2532f",
            ),
            (
                Domain::VcAttestation,
                vec![pattern(1), pattern(2)],
                vec![7, 1],
                "d94f8b3b81d5bf6d56b03904be4d97216dace909d4ce395861736247d1af9908",
            ),
            (
                Domain::Policy,
                vec![pattern(3), pattern(0x80), pattern(0xfe)],
                vec![u64::MAX],
                "88d85134505e6f135778b247d164ec2217370d68ac2a745d0969947934a9570b",
            ),
            (
                Domain::Capability,
                vec![pattern(4), pattern(5), pattern(6), pattern(7)],
                vec![0, 1, 1 << 31, (1 << 63) | 0x8000_0001],
                "19a09a75ae10b0271d2b86409dd66f2629f6f65437a0c27842076916af42534c",
            ),
        ];
        for (domain, bytes, scalars, expected) in cases {
            assert_eq!(hex(&hash(domain, &bytes, &scalars)), expected, "{domain:?}");
        }
    }
}
