//! Native STARK proving: mnemonic → REV (crate-private) → proof.
//!
//! ace-runtime verifies only. REV never leaves this module.

use ace_runtime::config::{MAX_PROOF_BUNDLE_ENTRIES, MOCK_PROOF_BYTES};
use ace_runtime::crypto::proof::{
    compute_provable_idcom_commitment, compute_statement_root, PrivateWitness, ProofProducer,
    ProofReplayMode, ProofVerifier, PublicInputs, StarkVerifierOnly,
};
use ace_runtime::types::attestation::Domain;
use ace_runtime::types::block::Block;
use ace_runtime::types::finality::{FinalityCertificate, FinalityProofMode, ZkProof};
use zk_ace::serde_utils as zk_serde;
use zk_ace::stwo::types::{
    bytes_to_elements, elements_to_bytes, try_u64_to_element, u64_to_domain_elements,
    DerivationContext as ZkDerivationContext, ReplayMode as ZkReplayMode, ZkAcePublicInputs,
};

use crate::zk_prover::commitment::compute_public_inputs as zk_compute_public_inputs;
use crate::zk_prover::types::ZkAceWitness;
use crate::zk_prover::{commitment, engine, prover as zk_prover, types as zk_types};

use crate::private_note_wallet::recover_rev;

const PROOF_BUNDLE_MAGIC: [u8; 4] = *b"ACPS";
const PROOF_BUNDLE_VERSION: u8 = 3;
const PUBLIC_INPUTS_ENCODED_BYTES: usize = ZkAcePublicInputs::NUM_ELEMENTS * 4;

#[derive(Clone)]
struct StarkBundleEntry {
    proof_bytes: Vec<u8>,
    public_inputs: ZkAcePublicInputs,
}

/// STARK prover that Recover's REV from ACE-GF words + Cred inside ace-gf.
#[derive(Clone)]
pub struct GfStarkProver {
    replay_mode: ZkReplayMode,
}

impl GfStarkProver {
    pub fn new(replay_mode: ZkReplayMode) -> Self {
        Self { replay_mode }
    }

    pub fn new_nonce_registry() -> Self {
        Self::new(ZkReplayMode::NonceRegistry)
    }

    pub fn new_nullifier_set() -> Self {
        Self::new(ZkReplayMode::NullifierSet)
    }

    fn invalid_proof() -> ZkProof {
        ZkProof::from_bytes(vec![0u8; MOCK_PROOF_BYTES])
    }
}

/// Poseidon `id_com` from mnemonic + Cred. REV is recovered and discarded here.
pub fn id_com_from_mnemonic(
    mnemonic: &str,
    passphrase: &str,
    salt: &[u8; 32],
    domain: Domain,
) -> Result<[u8; 32], String> {
    let rev = recover_rev(mnemonic, passphrase)?;
    let root_elems = bytes_to_elements(&rev);
    let salt_elems = bytes_to_elements(salt);
    let domain_u64 = u64::from_le_bytes(domain.to_bytes());
    let domain_elems = u64_to_domain_elements(domain_u64);
    let idcom = commitment::compute_id_com(&root_elems, &salt_elems, &domain_elems);
    Ok(elements_to_bytes(&idcom))
}

/// Native identity `id_com` from mnemonic + Cred + chain id. REV stays in this crate.
pub fn native_identity_id_from_mnemonic(
    mnemonic: &str,
    passphrase: &str,
    chain_id: u32,
) -> Result<[u8; 32], String> {
    let rev = recover_rev(mnemonic, passphrase)?;
    let root_elems = bytes_to_elements(&rev);
    let salt_elems = bytes_to_elements(&ace_runtime::crypto::ACE_NATIVE_ID_DOMAIN);
    let domain_elems = u64_to_domain_elements(chain_id as u64);
    let id_com = commitment::compute_id_com(&root_elems, &salt_elems, &domain_elems);
    Ok(elements_to_bytes(&id_com))
}

/// Per-transaction ZK-ACE authorization for `Transaction::zk_auth`: the native
/// counterpart of the WASM `native_authorize`.
pub struct NativeAuthorization {
    /// Serialized ZK-ACE proof (`zk_ace::serde_utils::serialize_proof`).
    pub proof: Vec<u8>,
    pub target: [u8; 32],
    pub rp_com: [u8; 32],
}

/// Prove the native identity of `mnemonic` for a transaction whose
/// `Transaction::zk_bound_hash` is `zk_bound_hash`, with replay nonce `nonce`:
/// the WASM `native_authorize` statement (native salt, context alg 0 / domain
/// chain id / index 0, domain chain id, nonce registry).
pub fn native_authorize_from_mnemonic(
    mnemonic: &str,
    passphrase: &str,
    chain_id: u32,
    zk_bound_hash: [u8; 32],
    nonce: u64,
) -> Result<NativeAuthorization, String> {
    let rev = recover_rev(mnemonic, passphrase)?;
    let element = |v: u64| try_u64_to_element(v).ok_or_else(|| format!("{v} is not a canonical M31 element"));
    let witness = ZkAceWitness {
        rev: bytes_to_elements(&rev),
        salt: bytes_to_elements(&ace_runtime::crypto::ACE_NATIVE_ID_DOMAIN),
        ctx: ZkDerivationContext {
            alg_id: element(0)?,
            domain: element(chain_id as u64)?,
            index: element(0)?,
        },
        nonce: u64_to_domain_elements(nonce),
    };
    let public = zk_compute_public_inputs(
        &witness,
        &bytes_to_elements(&zk_bound_hash),
        &u64_to_domain_elements(chain_id as u64),
        ZkReplayMode::NonceRegistry,
    );
    let proof = zk_prover::prove(&witness, &public, ZkReplayMode::NonceRegistry)
        .map_err(|e| format!("ZK-ACE proving failed: {e}"))?;
    Ok(NativeAuthorization {
        proof: zk_serde::serialize_proof(&proof),
        target: elements_to_bytes(&public.target),
        rp_com: elements_to_bytes(&public.rp_com),
    })
}

/// Runtime public inputs with real `target` / `rp_com` (mnemonic → REV here).
pub fn derive_public_inputs(
    tx_hash: [u8; 32],
    idcom: [u8; 32],
    domain: [u8; 8],
    witness: &PrivateWitness,
    replay_mode: ProofReplayMode,
) -> PublicInputs {
    let zk_mode = match replay_mode {
        ProofReplayMode::NonceRegistry => ZkReplayMode::NonceRegistry,
        ProofReplayMode::NullifierSet => ZkReplayMode::NullifierSet,
    };
    let placeholder = PublicInputs {
        idcom,
        tx_hash,
        domain,
        target: [0u8; 32],
        rp_com: [0u8; 32],
    };
    if let Some((_, pi)) = build_zk_witness_and_inputs(&placeholder, witness, zk_mode) {
        return PublicInputs {
            idcom: elements_to_bytes(&pi.id_com),
            tx_hash,
            domain,
            target: elements_to_bytes(&pi.target),
            rp_com: elements_to_bytes(&pi.rp_com),
        };
    }
    placeholder
}

/// Prove a block: mnemonic witnesses in, finality certificate out.
pub fn prove_block_from_mnemonics(
    block: &Block,
    witnesses: &[PrivateWitness],
) -> Result<FinalityCertificate, String> {
    let prover = GfStarkProver::new_nonce_registry();
    ace_runtime::pipeline::prove::prove_block(block, &prover, witnesses)
}

fn build_zk_witness_and_inputs(
    public: &PublicInputs,
    witness: &PrivateWitness,
    replay_mode: ZkReplayMode,
) -> Option<(ZkAceWitness, ZkAcePublicInputs)> {
    if witness.is_legacy_dummy() {
        return None;
    }
    let rev_bytes = recover_rev(&witness.mnemonic, &witness.passphrase).ok()?;
    let rev = bytes_to_elements(&rev_bytes);
    let salt = bytes_to_elements(&witness.salt);
    let nonce_elems = u64_to_domain_elements(witness.nonce);
    let domain_val = u64::from_le_bytes(public.domain);
    let chain_domain = u64_to_domain_elements(domain_val);
    let deriv_domain = try_u64_to_element((domain_val as u32) as u64)?;
    let alg_id = try_u64_to_element(witness.alg_id)?;
    let index = try_u64_to_element(witness.index)?;
    let ctx = ZkDerivationContext {
        alg_id,
        domain: deriv_domain,
        index,
    };
    let zk_witness = ZkAceWitness {
        rev,
        salt,
        ctx,
        nonce: nonce_elems,
    };
    let tx_hash_elems = bytes_to_elements(&public.tx_hash);
    let zk_public =
        zk_compute_public_inputs(&zk_witness, &tx_hash_elems, &chain_domain, replay_mode);
    Some((zk_witness, zk_public))
}

fn runtime_binding_matches(runtime: &PublicInputs, zk: &ZkAcePublicInputs) -> bool {
    let zk_idcom_bytes = elements_to_bytes(&zk.id_com);
    let runtime_tx_hash = bytes_to_elements(&runtime.tx_hash);
    let runtime_domain = u64_to_domain_elements(u64::from_le_bytes(runtime.domain));
    zk_idcom_bytes == runtime.idcom && runtime_tx_hash == zk.tx_hash && runtime_domain == zk.domain
}

fn encode_public_inputs(pi: &ZkAcePublicInputs) -> [u8; PUBLIC_INPUTS_ENCODED_BYTES] {
    let bytes = zk_serde::serialize_public_inputs(pi);
    let mut out = [0u8; PUBLIC_INPUTS_ENCODED_BYTES];
    out.copy_from_slice(&bytes);
    out
}

fn decode_public_inputs_bytes(bytes: &[u8]) -> Option<ZkAcePublicInputs> {
    zk_serde::deserialize_public_inputs(bytes).ok()
}

fn encode_proof_bundle(entries: &[StarkBundleEntry]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&PROOF_BUNDLE_MAGIC);
    out.push(PROOF_BUNDLE_VERSION);
    out.extend_from_slice(&(entries.len() as u32).to_le_bytes());
    for entry in entries {
        out.extend_from_slice(&(entry.proof_bytes.len() as u32).to_le_bytes());
        out.extend_from_slice(&entry.proof_bytes);
        out.extend_from_slice(&encode_public_inputs(&entry.public_inputs));
    }
    out
}

fn decode_proof_bundle(bytes: &[u8]) -> Option<Vec<StarkBundleEntry>> {
    if bytes.len() < 9 {
        return None;
    }
    if bytes[0..4] != PROOF_BUNDLE_MAGIC || bytes[4] != PROOF_BUNDLE_VERSION {
        return None;
    }
    let count = u32::from_le_bytes(bytes[5..9].try_into().ok()?) as usize;
    if count > MAX_PROOF_BUNDLE_ENTRIES {
        return None;
    }
    let mut offset = 9usize;
    let mut entries = Vec::with_capacity(count);
    if count == 0 {
        if offset != bytes.len() {
            return None;
        }
        return Some(entries);
    }
    for _ in 0..count {
        if offset + 4 > bytes.len() {
            return None;
        }
        let proof_len = u32::from_le_bytes(bytes[offset..offset + 4].try_into().ok()?) as usize;
        offset += 4;
        if offset + proof_len + PUBLIC_INPUTS_ENCODED_BYTES > bytes.len() {
            return None;
        }
        let proof_bytes = bytes[offset..offset + proof_len].to_vec();
        offset += proof_len;
        let public_inputs =
            decode_public_inputs_bytes(&bytes[offset..offset + PUBLIC_INPUTS_ENCODED_BYTES])?;
        offset += PUBLIC_INPUTS_ENCODED_BYTES;
        entries.push(StarkBundleEntry {
            proof_bytes,
            public_inputs,
        });
    }
    if offset != bytes.len() {
        return None;
    }
    Some(entries)
}

impl ProofVerifier for GfStarkProver {
    fn verify(&self, proof: &ZkProof, public: &PublicInputs) -> bool {
        StarkVerifierOnly.verify(proof, public)
    }

    fn verify_finality_certificate(&self, fc: &FinalityCertificate) -> bool {
        StarkVerifierOnly.verify_finality_certificate(fc)
    }
}

impl ProofProducer for GfStarkProver {
    fn replay_mode(&self) -> ProofReplayMode {
        match self.replay_mode {
            ZkReplayMode::NonceRegistry => ProofReplayMode::NonceRegistry,
            ZkReplayMode::NullifierSet => ProofReplayMode::NullifierSet,
        }
    }

    fn prove(&self, public: &PublicInputs, witness: &PrivateWitness) -> ZkProof {
        let Some((zk_witness, zk_public)) =
            build_zk_witness_and_inputs(public, witness, self.replay_mode)
        else {
            return Self::invalid_proof();
        };
        // Caller PublicInputs may have placeholder target/rp_com; bind on idcom/tx/domain.
        if !runtime_binding_matches(public, &zk_public) {
            return Self::invalid_proof();
        }
        let proof_bytes = match zk_prover::prove(&zk_witness, &zk_public, self.replay_mode) {
            Ok(p) => p,
            Err(_) => return Self::invalid_proof(),
        };
        ZkProof::from_bytes(encode_proof_bundle(&[StarkBundleEntry {
            proof_bytes,
            public_inputs: zk_public,
        }]))
    }

    fn aggregate(&self, left: &ZkProof, right: &ZkProof) -> ZkProof {
        let Some(mut left_entries) = decode_proof_bundle(&left.data) else {
            return Self::invalid_proof();
        };
        let Some(right_entries) = decode_proof_bundle(&right.data) else {
            return Self::invalid_proof();
        };
        left_entries.extend(right_entries);
        ZkProof::from_bytes(encode_proof_bundle(&left_entries))
    }

    fn prove_block_certificate(
        &self,
        block: &Block,
        witnesses: &[PrivateWitness],
    ) -> Result<Option<FinalityCertificate>, String> {
        // Prove exactly the transactions and public inputs the verifier binds
        // (`compute_provable_idcom_commitment` and `zk_public_inputs_match_tx`
        // in ace-runtime): ZK-authorized transactions only, with
        // `zk_bound_hash` as tx_hash and the chain id as domain. Every one of
        // them needs a witness that opens its `zk_auth` statement; a missing,
        // dummy or mismatched witness is an error, not a certificate that
        // cannot verify.
        let provable: Vec<(&ace_runtime::types::transaction::Transaction, &PrivateWitness)> = block
            .transactions
            .iter()
            .zip(witnesses.iter())
            .filter(|(tx, _)| ace_runtime::crypto::proof::is_provable_tx(tx))
            .collect();

        if provable.is_empty() {
            return Ok(None);
        }

        let entries: Result<
            Vec<(zk_types::Witness, zk_ace::PublicInputs, zk_ace::ReplayMode)>,
            String,
        > = provable
            .iter()
            .map(|(tx, witness)| {
                let public = derive_public_inputs(
                    tx.zk_bound_hash(),
                    ace_runtime::crypto::zk_auth::zk_bound_id_com(tx),
                    ace_runtime::crypto::zk_auth::zk_domain_u64(&tx.attestation.domain)
                        .to_le_bytes(),
                    witness,
                    ProofProducer::replay_mode(self),
                );
                // The public inputs the verifier binds for this transaction
                // (`zk_public_inputs_match_tx`); tx_hash and domain come from
                // the transaction above, and rp_com commits to the nonce.
                let zk_auth = tx.zk_auth.as_ref().ok_or("provable tx without zk_auth")?;
                if public.idcom != ace_runtime::crypto::zk_auth::zk_bound_id_com(tx)
                    || public.target != zk_auth.target
                    || public.rp_com != zk_auth.rp_com
                {
                    return Err(format!(
                        "witness does not open the zk_auth statement of transaction {}",
                        hex::encode(tx.tx_hash())
                    ));
                }
                let rev = recover_rev(&witness.mnemonic, &witness.passphrase)?;
                let domain_val = u64::from_le_bytes(public.domain);
                let zk_witness = zk_types::Witness {
                    rev: *rev,
                    salt: witness.salt,
                    alg_id: witness.alg_id,
                    domain: (domain_val as u32) as u64,
                    index: witness.index,
                    nonce: witness.nonce,
                };
                let zk_pi = zk_ace::PublicInputs {
                    id_com: public.idcom,
                    tx_hash: public.tx_hash,
                    domain: domain_val,
                    target: public.target,
                    rp_com: public.rp_com,
                };
                let zk_mode = match self.replay_mode {
                    ZkReplayMode::NonceRegistry => zk_ace::ReplayMode::NonceRegistry,
                    ZkReplayMode::NullifierSet => zk_ace::ReplayMode::NullifierSet,
                };
                Ok((zk_witness, zk_pi, zk_mode))
            })
            .collect();
        let entries = entries?;

        let (proof_bytes, _pi_commitment) = engine::prove_batch(&entries)
            .map_err(|e| format!("batch prove failed: {e}"))?;

        Ok(Some(FinalityCertificate {
            block_hash: block.hash(),
            slot: block.header.slot,
            proof: ZkProof::from_bytes(proof_bytes),
            id_com_commitment: compute_provable_idcom_commitment(block),
            proof_mode: FinalityProofMode::StarkV1,
            statement_root: compute_statement_root(block),
            tx_count: block.transactions.len() as u32,
        }))
    }
}
