//! ZK-ACE per-transaction authorization verification.
//!
//! Verifies a [`ZkAuth`] proof carried by a [`Transaction`] using the stwo
//! Circle STARK backend.  The proof proves knowledge of the Root Entropy Value
//! (REV) behind the identity commitment without revealing the REV, and binds
//! the proof to the specific (id_com, tx_hash, domain, target, rp_com) tuple.
//!
//! This replaces raw ML-DSA-44 / Ed25519 credential verification on the hot
//! paths (mempool admission, Phase-2 pre-verification), eliminating the PQC
//! performance penalty.

use crate::types::attestation::Domain;
use crate::types::transaction::{Transaction, ZkAuth};

/// Encode the attestation [`Domain`] into the single `u64` the ZK-ACE circuit binds
/// as `domain` (into both `id_com` and `rp_com`).
///
/// Only `chain_id` is bound; the per-tx `slot` is deliberately excluded so that
/// `id_com = Poseidon2(REV || salt || domain)` — which is the on-chain account
/// identity — stays stable across slots. Replay is enforced separately via `rp_com`
/// (`tx_hash` + `nonce`). The proof producer must use this identical encoding.
pub fn zk_domain_u64(domain: &Domain) -> u64 {
    domain.chain_id as u64
}

/// Native `CreateAccount` opcode (`ace_engine::executor::OP_CREATE_ACCOUNT`).
/// Duplicated here so `ace-runtime` does not depend on `ace-engine`.
const OP_CREATE_ACCOUNT: u8 = 0x02;

/// Public `id_com` the ZK-ACE circuit actually binds for `tx`.
///
/// Sponsored `CreateAccount` proves the newborn Poseidon identity in the
/// payload (`opcode || nonce || id_com || …`). The fee-paying sponsor in
/// `attestation.idcom` is often a SHA-256 faucet id, which is not a canonical
/// 8-M31 Poseidon digest and must not be fed to the verifier as `id_com`.
pub fn zk_bound_id_com(tx: &Transaction) -> [u8; 32] {
    if tx.payload.first() == Some(&OP_CREATE_ACCOUNT) && tx.payload.len() >= 41 {
        let mut id = [0u8; 32];
        id.copy_from_slice(&tx.payload[9..41]);
        id
    } else {
        tx.attestation.idcom
    }
}

/// Verify the ZK-ACE proof carried in `zk_auth` against `tx`.
///
/// Returns `Ok(())` if the proof is valid, `Err(String)` with a human-readable
/// reason otherwise.
///
/// # Feature gate
/// Requires the `stark` feature.  Without it the function always returns an
/// error so that callers that somehow receive a ZK-ACE tx on a non-stark build
/// reject it safely rather than silently accepting it.
pub fn verify_zk_auth(tx: &Transaction, zk_auth: &ZkAuth) -> Result<(), String> {
    verify_zk_auth_for_idcom(tx, zk_auth, zk_bound_id_com(tx))
}

/// Most transactions one ACBP batch proof in `zk_auth` may cover; also the
/// limit of `ace_submitZkBatch`.
pub const MAX_ZK_AUTH_BATCH_TXS: usize = 64;

/// Verify a ZK-ACE proof whose public `id_com` is `id_com`, not necessarily the
/// fee-paying sender in `tx.attestation.idcom`.
///
/// Used by sponsored `CreateAccount`: the sponsor pays, the newborn identity
/// is what the proof authorizes.
pub fn verify_zk_auth_for_idcom(
    tx: &Transaction,
    zk_auth: &ZkAuth,
    id_com: [u8; 32],
) -> Result<(), String> {
    #[cfg(not(feature = "stark"))]
    {
        let _ = (tx, zk_auth, id_com);
        return Err("ZK-ACE requires the 'stark' feature to be enabled".into());
    }

    #[cfg(feature = "stark")]
    {
        use sha2::{Digest, Sha256};
        use std::collections::{HashMap, VecDeque};
        use std::sync::Mutex;
        use zk_ace::stwo::types::{
            bytes32_from_elements, domain_elements_to_u64, elements_to_bytes, ZkAcePublicInputs,
        };
        use zk_ace::{PublicInputs, ReplayMode, StwoEngine, ZkAceEngine};

        let domain_u64 = zk_domain_u64(&tx.attestation.domain);
        let pi = PublicInputs {
            id_com,
            tx_hash: tx.zk_bound_hash(),
            domain: domain_u64,
            target: zk_auth.target,
            rp_com: zk_auth.rp_com,
        };

        fn core_pi_from_internal(emb: &ZkAcePublicInputs) -> PublicInputs {
            PublicInputs {
                id_com: elements_to_bytes(&emb.id_com),
                tx_hash: bytes32_from_elements(&emb.tx_hash),
                domain: domain_elements_to_u64(&emb.domain),
                target: elements_to_bytes(&emb.target),
                rp_com: elements_to_bytes(&emb.rp_com),
            }
        }

        // ACBP batch proofs: one STARK covers N public-input sets. Accept when
        // this tx's PI is among the embedded sets. Cache digests so N txs that
        // share one ACBP do not re-verify the same proof N times.
        if zk_ace::batch::is_batch_proof(&zk_auth.proof) {
            let (_raw, embedded, _modes, n) = zk_ace::batch::decode_batch_proof(&zk_auth.proof)
                .ok_or_else(|| "malformed ACBP batch proof".to_string())?;
            // Checking a batch costs work in proportion to its size before
            // anything else can fail, and one transaction carries it.
            if n > MAX_ZK_AUTH_BATCH_TXS {
                return Err(format!(
                    "ACBP batch proof covers {n} transactions (max {MAX_ZK_AUTH_BATCH_TXS})"
                ));
            }
            if !embedded.iter().any(|emb| core_pi_from_internal(emb) == pi) {
                return Err("ZK-ACE batch proof does not cover this transaction".into());
            }

            static CACHE: Mutex<Option<(HashMap<[u8; 32], ()>, VecDeque<[u8; 32]>)>> =
                Mutex::new(None);
            let digest: [u8; 32] = Sha256::digest(&zk_auth.proof).into();
            {
                let mut guard = CACHE.lock().unwrap_or_else(|e| e.into_inner());
                let cache = guard.get_or_insert_with(|| (HashMap::new(), VecDeque::new()));
                if cache.0.contains_key(&digest) {
                    return Ok(());
                }
            }

            // Every covered tx must use the account replay model, as on the
            // single-proof path below.
            let modes = vec![ReplayMode::NonceRegistry; n];
            match StwoEngine::verify_batch(&zk_auth.proof, &[], &modes, None) {
                Ok(true) => {
                    let mut guard = CACHE.lock().unwrap_or_else(|e| e.into_inner());
                    let cache = guard.get_or_insert_with(|| (HashMap::new(), VecDeque::new()));
                    if cache.0.len() >= 256 {
                        if let Some(old) = cache.1.pop_front() {
                            cache.0.remove(&old);
                        }
                    }
                    cache.0.insert(digest, ());
                    cache.1.push_back(digest);
                    Ok(())
                }
                Ok(false) => Err("ZK-ACE batch proof is invalid".into()),
                Err(e) => Err(format!("ZK-ACE batch verification error: {e}")),
            }
        } else {
            match StwoEngine::verify(&zk_auth.proof, &pi, ReplayMode::NonceRegistry) {
                Ok(true) => Ok(()),
                Ok(false) => Err("ZK-ACE proof is invalid".into()),
                Err(e) => Err(format!("ZK-ACE verification error: {e}")),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zk_domain_is_slot_independent() {
        // id_com = Poseidon2(REV || salt || domain) is the on-chain account identity,
        // so the ZK domain binding must NOT vary with the per-tx slot.
        let chain_id = 7;
        let d0 = Domain::new(chain_id, 0);
        let d1 = Domain::new(chain_id, 12_345);
        let d2 = Domain::new(chain_id, u32::MAX);
        assert_eq!(zk_domain_u64(&d0), zk_domain_u64(&d1));
        assert_eq!(zk_domain_u64(&d0), zk_domain_u64(&d2));
        assert_eq!(zk_domain_u64(&d0), chain_id as u64);
    }

    #[test]
    fn zk_domain_binds_chain_id() {
        assert_ne!(
            zk_domain_u64(&Domain::new(1, 5)),
            zk_domain_u64(&Domain::new(2, 5))
        );
    }

    #[test]
    fn zk_bound_id_com_uses_create_account_payload_not_sponsor() {
        use crate::crypto::TaggedSignature;
        use crate::types::attestation::Attestation;
        use crate::types::transaction::Transaction;

        let newborn = [0x46u8; 32];
        let sponsor = [0x53u8; 32];
        let mut payload = vec![0x02];
        payload.extend_from_slice(&0u64.to_le_bytes());
        payload.extend_from_slice(&newborn);
        payload.extend_from_slice(&1u64.to_le_bytes());
        payload.extend_from_slice(&[1, 2, 3]); // pubkey bytes — layout only
        let tx = Transaction::new(
            payload,
            Attestation {
                obj_hash: [0u8; 32],
                idcom: sponsor,
                domain: Domain::new(122766, 1),
                context_tag: [0u8; 16],
                credential: TaggedSignature::ed25519([0u8; 64]),
            },
        );
        assert_eq!(zk_bound_id_com(&tx), newborn);
        assert_ne!(zk_bound_id_com(&tx), tx.attestation.idcom);
    }

    /// A batch proof covering more transactions than `ace_submitZkBatch` makes
    /// is refused before its preprocessed root is built.
    #[cfg(feature = "stark")]
    #[test]
    fn oversized_batch_proof_is_refused_before_verification() {
        use crate::crypto::TaggedSignature;
        use crate::types::attestation::Attestation;
        use zk_ace::stwo::types::{
            bytes_to_elements, bytes_to_hash_elements, u64_to_domain_elements, ZkAcePublicInputs,
        };

        let mut tx = Transaction::new(
            vec![0x01; 8],
            Attestation {
                obj_hash: [0u8; 32],
                idcom: [0x11; 32],
                domain: Domain::new(122766, 1),
                context_tag: [0u8; 16],
                credential: TaggedSignature::ed25519([0u8; 64]),
            },
        );
        let zk_auth = ZkAuth { proof: vec![], target: [0x22; 32], rp_com: [0x33; 32], nonce: 0 };
        let own = ZkAcePublicInputs {
            id_com: bytes_to_hash_elements(&zk_bound_id_com(&tx)),
            tx_hash: bytes_to_elements(&tx.zk_bound_hash()),
            domain: u64_to_domain_elements(zk_domain_u64(&tx.attestation.domain)),
            target: bytes_to_hash_elements(&zk_auth.target),
            rp_com: bytes_to_hash_elements(&zk_auth.rp_com),
        };
        let n = MAX_ZK_AUTH_BATCH_TXS + 1;
        let proof = zk_ace::batch::encode_batch_proof(
            &[0u8; 8],
            &vec![own; n],
            &vec![zk_ace::stwo::types::ReplayMode::NonceRegistry; n],
        );
        tx.zk_auth = Some(ZkAuth { proof, ..zk_auth });
        let err = verify_zk_auth(&tx, tx.zk_auth.as_ref().unwrap()).unwrap_err();
        assert!(err.contains("max"), "{err}");
    }

    /// A batch proof whose embedded replay modes are not
    /// all `NonceRegistry` is refused, as on the single-proof path.
    #[cfg(feature = "stark")]
    #[test]
    fn batch_proof_with_non_nonce_registry_mode_is_refused() {
        use crate::crypto::TaggedSignature;
        use crate::types::attestation::Attestation;
        use zk_ace::stwo::types::{
            bytes_to_elements, bytes_to_hash_elements, u64_to_domain_elements, ReplayMode,
            ZkAcePublicInputs,
        };

        let mut tx = Transaction::new(
            vec![0x01; 8],
            Attestation {
                obj_hash: [0u8; 32],
                idcom: [0x12; 32],
                domain: Domain::new(122766, 1),
                context_tag: [0u8; 16],
                credential: TaggedSignature::ed25519([0u8; 64]),
            },
        );
        let zk_auth = ZkAuth { proof: vec![], target: [0x23; 32], rp_com: [0x34; 32], nonce: 0 };
        let own = ZkAcePublicInputs {
            id_com: bytes_to_hash_elements(&zk_bound_id_com(&tx)),
            tx_hash: bytes_to_elements(&tx.zk_bound_hash()),
            domain: u64_to_domain_elements(zk_domain_u64(&tx.attestation.domain)),
            target: bytes_to_hash_elements(&zk_auth.target),
            rp_com: bytes_to_hash_elements(&zk_auth.rp_com),
        };
        let proof = zk_ace::batch::encode_batch_proof(
            &[0u8; 8],
            &[own.clone(), own],
            &[ReplayMode::NonceRegistry, ReplayMode::NullifierSet],
        );
        tx.zk_auth = Some(ZkAuth { proof, ..zk_auth });
        let err = verify_zk_auth(&tx, tx.zk_auth.as_ref().unwrap()).unwrap_err();
        assert!(err.contains("replay modes"), "{err}");
    }
}
