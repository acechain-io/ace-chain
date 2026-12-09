//! On-chain HFI Pay privacy claim: Circle STARK verification.
//!
//! When a claim carries `HfiPayClaimZk`, any account may submit it. The STARK
//! binds identity, auth commitment, and an in-circuit Poseidon2 digest of the
//! claim transcript (including destination), so a mempool observer cannot
//! redirect funds.

use ace_engine::executor::HfiPayClaimZk;

use crate::onchain::OnChainIntent;

/// Verify a self-claim STARK against intent + destination.
///
/// With `canonical_destination` (the 2026-11-21 rules) the destination must
/// have one M31 encoding. The transcript carries each 32-bit word's low 31
/// bits, so a word with all of them set equals the all-zero word in M31: a
/// mempool observer could swap one for the other and the proof still held,
/// paying an address nobody controls.
pub fn verify_privacy_claim(
    intent: &OnChainIntent,
    dest_wire: &[u8],
    auth_commitment: &[u8; 32],
    zk: &HfiPayClaimZk,
    canonical_destination: bool,
) -> Result<(), String> {
    #[cfg(not(feature = "stark"))]
    {
        let _ = (intent, dest_wire, auth_commitment, zk, canonical_destination);
        return Err("HFI privacy-mode claim requires a node built with the 'stark' feature".into());
    }

    #[cfg(feature = "stark")]
    {
        use zk_ace::stwo::hfipay_claim::{
            claim_digest_as_pi_limbs, claim_poseidon_digest, encode_claim_limbs,
            verify_hfipay_claim, HfiPayClaimPublicInputs,
        };
        use zk_ace::stwo::types::{try_bytes32_to_hash_elements, u64_to_domain_elements};

        let identity_commitment = try_bytes32_to_hash_elements(&zk.identity_commitment)
            .ok_or_else(|| {
                "HFI claim identity_commitment is not a canonical Poseidon2 hash encoding"
                    .to_string()
            })?;
        let auth_pi = try_bytes32_to_hash_elements(auth_commitment).ok_or_else(|| {
            "HFI claim auth_commitment is not a canonical Poseidon2 hash encoding".to_string()
        })?;

        if canonical_destination && dest_wire.len() <= 32 {
            let mut dest = [0u8; 32];
            dest[..dest_wire.len()].copy_from_slice(dest_wire);
            if !zk_ace::stwo::types::bytes_to_elements(&dest)
                .iter()
                .all(|limb| zk_ace::stwo::types::is_valid_m31_value(limb.0))
            {
                return Err("HFI claim destination has no unique M31 encoding".into());
            }
        }
        let claim_limbs = encode_claim_limbs(
            intent.chain.tag(),
            intent.mint.as_ref(),
            intent.binding_epoch,
            &intent.intent_id,
            &intent.blinded_binding,
            intent.amount,
            dest_wire,
            intent.expiry,
            intent.claim_nonce,
        )
        .map_err(|e| format!("HFI claim transcript encode error: {e}"))?;
        let digest = claim_poseidon_digest(&claim_limbs);

        let pi = HfiPayClaimPublicInputs {
            identity_commitment,
            auth_commitment: auth_pi,
            binding_epoch: u64_to_domain_elements(intent.binding_epoch),
            claim_message_digest: claim_digest_as_pi_limbs(&digest),
        };

        match verify_hfipay_claim(&zk.proof, &pi) {
            Ok(true) => Ok(()),
            Ok(false) => Err("HFI privacy claim STARK is invalid".into()),
            Err(e) => Err(format!("HFI privacy claim STARK error: {e}")),
        }
    }
}

#[cfg(all(test, feature = "stark"))]
mod tests {
    use super::*;
    use crate::intent::{ChainId, IntentStatus};
    use ace_model::account::AccountId;

    /// A destination word whose low 31 bits are all set equals the zero word in
    /// M31; under the 2026-11-21 rules such a destination is refused before the
    /// proof is checked.
    #[test]
    fn destination_without_a_unique_encoding_is_refused() {
        let intent = OnChainIntent {
            intent_id: [1; 32],
            blinded_binding: [2; 32],
            amount: 10,
            chain: ChainId::Evm,
            mint: None,
            deposit_address: AccountId([3; 32]),
            binding_epoch: 0,
            expiry: 100,
            refund_dest: None,
            refund_authorizer: None,
            created_at: 0,
            status: IntentStatus::Funded,
            claim_nonce: 0,
            refund_nonce: 0,
            withdrawn_amount: 0,
            owner: None,
        };
        let zk = HfiPayClaimZk { identity_commitment: [0; 32], proof: vec![] };
        let mut dest = [0x11u8; 20];
        dest[..4].copy_from_slice(&0x7FFF_FFFFu32.to_le_bytes());
        let err = verify_privacy_claim(&intent, &dest, &[0; 32], &zk, true).unwrap_err();
        assert!(err.contains("unique M31 encoding"), "{err}");
        let err = verify_privacy_claim(&intent, &dest, &[0; 32], &zk, false).unwrap_err();
        assert!(!err.contains("unique M31 encoding"), "{err}");
    }
}
