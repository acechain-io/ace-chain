//! Pinned public outputs of every REV-taking computation and the acceptance of
//! every proof kind. First recorded when the zk-ace prover moved into ace-gf;
//! regenerated on 2026-11-23 for the standard Poseidon2
//! Mersenne-31 instance with capacity relation tags (`zk_ace::stwo::native::hash`). Any later change to
//! these values changes every account id and needs a chain reset or a
//! scheduled activation.

use sha2::{Digest, Sha256};
use stwo::core::fields::m31::M31;
use zk_ace::serde_utils::serialize_public_inputs;
use zk_ace::stwo::batch::{compute_batch_pi_commitment, verify_batch};
use zk_ace::stwo::hfipay_claim::{encode_claim_limbs, verify_hfipay_claim};
use zk_ace::stwo::types::*;

use crate::zk_prover::batch::{prove_batch, BatchEntry};
use crate::zk_prover::commitment::compute_public_inputs;
use crate::zk_prover::hfipay_claim::{
    compute_public_inputs as hfi_public, prove_hfipay_claim, HfiPayClaimWitness,
};
use crate::zk_prover::private_note_prover::public_inputs_from_witness;
use crate::zk_prover::private_note_trace::{
    directions_for_position, CreatedNote, SpendWitness, SpentNote,
};
use crate::zk_prover::types::ZkAceWitness;

fn el<const N: usize>(seed: u32) -> [M31; N] {
    std::array::from_fn(|i| M31((seed * 131 + i as u32 * 17 + 3) % ((1 << 31) - 1)))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn sha(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

/// A 32-byte encoding whose overflow limb is a byte, as `bytes_to_elements` produces.
fn bytes32_el(seed: u32) -> [M31; ELEMENTS_PER_BYTES32] {
    let mut limbs: [M31; ELEMENTS_PER_BYTES32] = el(seed);
    limbs[ELEMENTS_PER_BYTES32 - 1] = M31(limbs[ELEMENTS_PER_BYTES32 - 1].0 & 0xff);
    limbs
}

fn auth_witness(tag: u32) -> ZkAceWitness {
    ZkAceWitness {
        rev: bytes32_el(tag),
        salt: bytes32_el(tag + 1),
        ctx: DerivationContext { alg_id: M31(1), domain: M31(1), index: M31(tag) },
        nonce: u64_to_domain_elements(5 + tag as u64),
    }
}

fn auth_public(tag: u32) -> ZkAcePublicInputs {
    let tx: [M31; ELEMENTS_PER_BYTES32] = el(tag + 50);
    compute_public_inputs(&auth_witness(tag), &tx, &u64_to_domain_elements(1), ReplayMode::NonceRegistry)
}

fn spend_witness() -> SpendWitness {
    let asset: [M31; ELEMENTS_PER_BYTES32] = el(1);
    SpendWitness {
        asset,
        inputs: (0..2u32)
            .map(|i| SpentNote {
                rev: el(i + 2),
                period: u64_to_domain_elements(1),
                diversifier: el(i + 4),
                asset,
                amount: u64_to_domain_elements(500),
                rho: el(i + 6),
                rseed: el(i + 8),
                position: u64_to_domain_elements(i as u64),
                siblings: std::array::from_fn(|d| el(100 + d as u32)),
                directions: directions_for_position(i as u64),
            })
            .collect(),
        outputs: (0..2u32)
            .map(|i| CreatedNote {
                asset,
                amount: u64_to_domain_elements(450),
                owner_commitment: el(50 + i),
                rho: el(60 + i),
                rseed: el(70 + i),
            })
            .collect(),
        fee: 100,
        public_amount: 0,
        kind: 1,
        note_root: el(90),
        policy_pseudonym: [M31(0); ELEMENTS_PER_BYTES32],
        attribute_gate: [M31(0); ELEMENTS_PER_BYTES32],
        policy_epoch: [M31(0); ELEMENTS_PER_DOMAIN],
        operation_class: M31(0),
        trusted_issuer_root: [M31(0); ELEMENTS_PER_BYTES32],
    }
}

fn hfi_witness() -> HfiPayClaimWitness {
    let claim_limbs =
        encode_claim_limbs(1, None, 7, &[0x11; 32], &[0x22; 32], 1_000, &[0x33; 20], 99, 3).unwrap();
    HfiPayClaimWitness { rev: bytes32_el(30), claim_limbs }
}

/// Public outputs of every REV-taking computation, in one line each.
fn vectors() -> Vec<String> {
    let mut out = Vec::new();
    for tag in [0u32, 1] {
        let pi = auth_public(tag);
        out.push(format!("auth{tag}.id_com={}", hex(&elements_to_bytes(&pi.id_com))));
        out.push(format!("auth{tag}.target={}", hex(&elements_to_bytes(&pi.target))));
        out.push(format!("auth{tag}.rp_com={}", hex(&elements_to_bytes(&pi.rp_com))));
        out.push(format!("auth{tag}.pi_wire_sha256={}", sha(&serialize_public_inputs(&pi))));
    }
    out.push(format!(
        "batch.pi_commitment={}",
        hex(&compute_batch_pi_commitment(&[auth_public(0), auth_public(1)]))
    ));
    let note = public_inputs_from_witness(&spend_witness());
    for i in 0..2 {
        out.push(format!("note.nullifier{i}={}", hex(&bytes32_from_elements(&note.nullifiers[i]))));
        out.push(format!(
            "note.output_commitment{i}={}",
            hex(&bytes32_from_elements(&note.output_commitments[i]))
        ));
    }
    out.push(format!("note.note_root={}", hex(&bytes32_from_elements(&note.note_root))));
    let hfi = hfi_public(&hfi_witness(), 7);
    out.push(format!("hfipay.pi_wire={}", hex(&hfi.to_wire_bytes())));
    out
}

/// Computed with the standard Poseidon2 instance (2026-11-23); the
/// construction is the one zk-ace used on f2b30736 (`stwo::native::commitment`,
/// `stwo::batch`, `stwo::hfipay_claim` and `stwo::private_note_prover`).
const PRE_MOVE: &str = "\
auth0.id_com=9b09e45e7d74be552ac48a5098befe632d20c37f9b722a44dc7e9f687b46e976\n\
auth0.target=9f537232a1293d0b3da53212532ace3b76ad2d36f7e31a4e3d81310b61bed322\n\
auth0.rp_com=06e9411ee5833f52c1e8a921265e0461cdbd5764e6ef7c3802ad244aa57ae834\n\
auth0.pi_wire_sha256=51af8458dfb7e8ef6e0136a93b9e86cdf432f6cdd5b39f7270be2aabe1d56742\n\
auth1.id_com=e293e31b4e48ef2b972f667ccfe01a7b867d3139a4fc760fcf93fa36b8a1ab0d\n\
auth1.target=6cafc2539f631a161ed9662779d9d60dbf177753cb21b333dfc8390398538a32\n\
auth1.rp_com=ee942f70b3f0156600ebe905d14849317e96b629200c3d5562dc3a78147afb1b\n\
auth1.pi_wire_sha256=f13fe9e0d4351a41204c1c05d1cf53f56a4ab775eee23c62612a269152e41eb8\n\
batch.pi_commitment=f558336d549ea5be6e4643894a41f7a7d7bf1530b79c68d197e1db9eb6c403d0\n\
note.nullifier0=e9b85521af2ec77063096a14f3bdf96b44455d50531457315d1c8c446885757c\n\
note.output_commitment0=20856471c322712b9d7f720474c149689aa0ef62079c747776d1443ad1ced20a\n\
note.nullifier1=6977d64bc06b6a5395aef3169bd7bd58929eef11bc53cb1cad3dbf7938d3ec43\n\
note.output_commitment1=4de78c0b489895256cd2772d8f032849c4a0bd334eed6c1fb5354833bf572a19\n\
note.note_root=112e0080222e0000332e0000442e0080552e0080662e0000772e0000882e0080\n\
hfipay.pi_wire=ebddda16637a791acf42442896a6640d06734b41bcb0d832633d3b5be8cfc11f214a8f40ed653e6671a1383a3736c85a3767496ed2efaa27106461296d381812070000000000000000000000475aea001dc1021021d0095e95dfdf08bfee584fce57cb7565b3f161bbce194700000000\n\
";

#[test]
fn public_outputs_match_the_pre_move_prover() {
    let expected: Vec<&str> = PRE_MOVE.lines().collect();
    let actual = vectors();
    assert_eq!(actual.iter().map(String::as_str).collect::<Vec<_>>(), expected);
}

#[test]
fn moved_provers_produce_proofs_the_zk_ace_verifiers_accept() {
    let pi = auth_public(0);
    let proof = crate::zk_prover::prover::prove(&auth_witness(0), &pi, ReplayMode::NonceRegistry)
        .unwrap();
    assert!(zk_ace::stwo::verifier::verify(&proof, &pi, ReplayMode::NonceRegistry).unwrap());

    let entries: Vec<BatchEntry> = (0..2)
        .map(|t| BatchEntry {
            witness: auth_witness(t),
            public_inputs: auth_public(t),
            replay_mode: ReplayMode::NonceRegistry,
        })
        .collect();
    let (batch, commitment) = prove_batch(&entries).unwrap();
    let pis = [auth_public(0), auth_public(1)];
    assert_eq!(commitment, compute_batch_pi_commitment(&pis));
    assert!(verify_batch(&batch, &pis, &[ReplayMode::NonceRegistry; 2], 2, Some(commitment)).unwrap());

    let hfi = hfi_public(&hfi_witness(), 7);
    let claim = prove_hfipay_claim(&hfi_witness(), &hfi).unwrap();
    assert!(verify_hfipay_claim(&claim, &hfi).unwrap());
}

/// `id_com` and native address for a fixed example REV: `id_com = Poseidon2_{TAG_ID_COM}(REV || ACE_NATIVE_ID_DOMAIN ||
/// chain_id)`, encoded as Bech32m with the network's prefix. Any change here
/// changes every native address on the chain.
#[test]
fn example_rev_gives_the_pinned_id_com_and_addresses() {
    use ace_runtime::crypto::{encode_native_address, network_for_chain_id, ACE_NATIVE_ID_DOMAIN};
    let rev: [u8; 32] = std::array::from_fn(|i| i as u8 + 1);
    let mut out = Vec::new();
    for chain_id in [122_776u32, 122_766] {
        let id = elements_to_bytes(&crate::zk_prover::commitment::compute_id_com(
            &bytes_to_elements(&rev),
            &bytes_to_elements(&ACE_NATIVE_ID_DOMAIN),
            &u64_to_domain_elements(chain_id as u64),
        ));
        out.push(format!("{chain_id}.id_com={}", hex(&id)));
        out.push(format!(
            "{chain_id}.address={}",
            encode_native_address(&id, network_for_chain_id(chain_id))
        ));
    }
    assert_eq!(
        out,
        [
            "122776.id_com=64daa07e8e18db180d45b535ce0b220f10e5dc29c763c27fc190244b15ff1706",
            "122776.address=ace1qpjd4gr73cvdkxqdgk6ntnstyg83pewu98rk8snlcxgzgjc4lutsvenqz5f",
            "122766.id_com=7d93fb67c5c92942a573c954534cd844436d036885b099162dd19950dc1a4c76",
            "122766.address=acet1qp7e87m8chyjjs49w0y4g56vmpzyxmgrdzzmpxgk9hgej5xurfx8vdkq7c6",
        ]
    );
}
