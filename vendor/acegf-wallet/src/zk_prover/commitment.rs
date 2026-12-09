use stwo::core::fields::m31::M31;

use zk_ace::stwo::native::hash::{
    poseidon2_hash, poseidon2_hash_squeeze2, TAG_AUTH, TAG_DERIVE, TAG_ID_COM,
};
use zk_ace::ZkAceError;
use zk_ace::stwo::types::{DerivationContext, ReplayMode, ZkAcePublicInputs, ELEMENTS_PER_BYTES32, ELEMENTS_PER_DOMAIN, ELEMENTS_PER_HASH};

use crate::zk_prover::types::ZkAceWitness;

/// C1: id_com = Poseidon2(REV || salt || domain)
pub(crate) fn compute_id_com(
    rev: &[M31; ELEMENTS_PER_BYTES32],
    salt: &[M31; ELEMENTS_PER_BYTES32],
    domain: &[M31; ELEMENTS_PER_DOMAIN],
) -> [M31; ELEMENTS_PER_HASH] {
    let mut inputs = Vec::with_capacity(ELEMENTS_PER_BYTES32 * 2 + ELEMENTS_PER_DOMAIN);
    inputs.extend_from_slice(rev);
    inputs.extend_from_slice(salt);
    inputs.extend_from_slice(domain);
    poseidon2_hash(TAG_ID_COM, &inputs)
}

/// C2: (derived_internal, target) = squeeze2(REV || AlgID || Domain || Index)
///
/// Single sponge call; second squeeze output is the public target.
pub(crate) fn compute_target(
    rev: &[M31; ELEMENTS_PER_BYTES32],
    ctx: &DerivationContext,
) -> [M31; ELEMENTS_PER_HASH] {
    let mut inputs = Vec::with_capacity(ELEMENTS_PER_BYTES32 + 3);
    inputs.extend_from_slice(rev);
    inputs.push(ctx.alg_id);
    inputs.push(ctx.domain);
    inputs.push(ctx.index);
    let (_derived_internal, target) = poseidon2_hash_squeeze2(TAG_DERIVE, &inputs);
    target
}

/// C3+C4: (auth, rp_com) = squeeze2(REV || AlgID || Domain || Index || TxHash || domain || nonce)
///
/// Single sponge call replaces the previous C3 hash + separate C4 hash.
#[cfg_attr(
    not(any(
        all(feature = "native-prove", not(target_arch = "wasm32")),
        all(target_arch = "wasm32", not(feature = "private-note-prove"))
    )),
    allow(dead_code)
)]
pub(crate) fn compute_auth_and_rp_com(
    rev: &[M31; ELEMENTS_PER_BYTES32],
    ctx: &DerivationContext,
    tx_hash: &[M31; ELEMENTS_PER_BYTES32],
    domain: &[M31; ELEMENTS_PER_DOMAIN],
    nonce: &[M31; ELEMENTS_PER_DOMAIN],
) -> ([M31; ELEMENTS_PER_HASH], [M31; ELEMENTS_PER_HASH]) {
    let mut inputs = Vec::with_capacity(ELEMENTS_PER_BYTES32 * 2 + 3 + ELEMENTS_PER_DOMAIN * 2);
    inputs.extend_from_slice(rev);
    inputs.push(ctx.alg_id);
    inputs.push(ctx.domain);
    inputs.push(ctx.index);
    inputs.extend_from_slice(tx_hash);
    inputs.extend_from_slice(domain);
    inputs.extend_from_slice(nonce);
    poseidon2_hash_squeeze2(TAG_AUTH, &inputs)
}

/// C3 auth only (for callers that need auth without rp_com).
#[allow(dead_code)]
pub(crate) fn compute_auth(
    rev: &[M31; ELEMENTS_PER_BYTES32],
    ctx: &DerivationContext,
    tx_hash: &[M31; ELEMENTS_PER_BYTES32],
    domain: &[M31; ELEMENTS_PER_DOMAIN],
    nonce: &[M31; ELEMENTS_PER_DOMAIN],
) -> [M31; ELEMENTS_PER_HASH] {
    compute_auth_and_rp_com(rev, ctx, tx_hash, domain, nonce).0
}

/// Compute all public inputs from witness, tx_hash, and domain.
#[cfg_attr(
    not(any(
        all(feature = "native-prove", not(target_arch = "wasm32")),
        all(target_arch = "wasm32", not(feature = "private-note-prove"))
    )),
    allow(dead_code)
)]
pub(crate) fn compute_public_inputs(
    witness: &ZkAceWitness,
    tx_hash: &[M31; ELEMENTS_PER_BYTES32],
    domain: &[M31; ELEMENTS_PER_DOMAIN],
    _replay_mode: ReplayMode,
) -> ZkAcePublicInputs {
    let id_com = compute_id_com(&witness.rev, &witness.salt, domain);
    let target = compute_target(&witness.rev, &witness.ctx);
    let (_auth, rp_com) =
        compute_auth_and_rp_com(&witness.rev, &witness.ctx, tx_hash, domain, &witness.nonce);
    // ReplayMode is enforced off-chain (nonce registry vs nullifier set). The STARK
    // binds the same rp_com for both modes; on-chain replay policy is separate.

    ZkAcePublicInputs {
        id_com,
        tx_hash: *tx_hash,
        domain: *domain,
        target,
        rp_com,
    }
}

/// Ensure supplied public inputs match what the witness actually derives.
#[cfg_attr(
    not(any(
        all(feature = "native-prove", not(target_arch = "wasm32")),
        all(target_arch = "wasm32", not(feature = "private-note-prove"))
    )),
    allow(dead_code)
)]
pub(crate) fn validate_public_inputs(
    witness: &ZkAceWitness,
    supplied: &ZkAcePublicInputs,
    tx_hash: &[M31; ELEMENTS_PER_BYTES32],
    domain: &[M31; ELEMENTS_PER_DOMAIN],
    replay_mode: ReplayMode,
) -> Result<(), ZkAceError> {
    if witness.ctx.domain != domain[0] {
        return Err(ZkAceError::InvalidInput(
            "witness ctx.domain does not match public domain[0]".into(),
        ));
    }
    let expected = compute_public_inputs(witness, tx_hash, domain, replay_mode);
    if expected != *supplied {
        return Err(ZkAceError::InvalidInput(
            "supplied public inputs do not match witness".into(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_witness() -> ZkAceWitness {
        ZkAceWitness {
            rev: [
                M31(42),
                M31(43),
                M31(44),
                M31(45),
                M31(46),
                M31(47),
                M31(48),
                M31(49),
                M31(0),
            ],
            salt: [
                M31(100),
                M31(101),
                M31(102),
                M31(103),
                M31(104),
                M31(105),
                M31(106),
                M31(107),
                M31(0),
            ],
            ctx: DerivationContext {
                alg_id: M31(0),
                domain: M31(1),
                index: M31(0),
            },
            nonce: [M31(7), M31(0), M31(0)],
        }
    }

    fn test_tx_hash() -> [M31; ELEMENTS_PER_BYTES32] {
        [
            M31(999),
            M31(998),
            M31(997),
            M31(996),
            M31(995),
            M31(994),
            M31(993),
            M31(992),
            M31(0),
        ]
    }

    fn test_domain() -> [M31; ELEMENTS_PER_DOMAIN] {
        [M31(1), M31(0), M31(0)]
    }

    #[test]
    fn public_inputs_are_deterministic() {
        let w = test_witness();
        let tx = test_tx_hash();
        let domain = test_domain();
        let pi1 = compute_public_inputs(&w, &tx, &domain, ReplayMode::NonceRegistry);
        let pi2 = compute_public_inputs(&w, &tx, &domain, ReplayMode::NonceRegistry);
        assert_eq!(pi1, pi2);
    }

    #[test]
    fn replay_modes_produce_same_rp_com() {
        // Both modes now share the squeeze2 path: rp_com = second output of C3 sponge.
        let w = test_witness();
        let tx = test_tx_hash();
        let domain = test_domain();
        let pi_nonce = compute_public_inputs(&w, &tx, &domain, ReplayMode::NonceRegistry);
        let pi_null = compute_public_inputs(&w, &tx, &domain, ReplayMode::NullifierSet);
        assert_eq!(pi_nonce.id_com, pi_null.id_com);
        assert_eq!(pi_nonce.target, pi_null.target);
        assert_eq!(pi_nonce.rp_com, pi_null.rp_com);
    }

    #[test]
    fn poseidon_public_hashes_pack_as_canonical_m31_bytes() {
        use zk_ace::stwo::types::{elements_to_bytes, try_bytes32_to_hash_elements};
        for i in 0..64u8 {
            let mut w = test_witness();
            w.rev[0] = M31(i as u32);
            let pi = compute_public_inputs(
                &w,
                &test_tx_hash(),
                &test_domain(),
                ReplayMode::NonceRegistry,
            );
            for (label, hash) in [
                ("id_com", pi.id_com),
                ("target", pi.target),
                ("rp_com", pi.rp_com),
            ] {
                assert!(
                    try_bytes32_to_hash_elements(&elements_to_bytes(&hash)).is_some(),
                    "{label} limb packing was not canonical for rev[0]={i}"
                );
            }
        }
    }

    #[test]
    fn all_public_inputs_are_nonzero() {
        let w = test_witness();
        let tx = test_tx_hash();
        let domain = test_domain();
        let pi = compute_public_inputs(&w, &tx, &domain, ReplayMode::NonceRegistry);
        let zero = [M31(0); ELEMENTS_PER_HASH];
        assert_ne!(pi.id_com, zero);
        assert_ne!(pi.target, zero);
        assert_ne!(pi.rp_com, zero);
    }
}
