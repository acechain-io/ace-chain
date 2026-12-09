//! ZK proof system abstraction and implementations.
//!
//! The runtime supports:
//! - `MockProver` (test-only) for deterministic fast proofs
//! - `StarkProver` / `StarkVerifierOnly` (feature `stark`) for verifying
//!   Circle STARK bundles. Native proving (mnemonic → REV → proof) lives in
//!   ace-gf (`GfStarkProver`); this crate never sees REV bytes.
//! - `AlwaysInvalidProver` as a strict production-safe fallback

use sha2::{Digest, Sha256};
#[cfg(feature = "test-utils")]
use std::time::Duration;

#[cfg(feature = "stark")]
use zk_ace::serde_utils as zk_serde;
#[cfg(feature = "stark")]
use zk_ace::stwo::types::{
    bytes_to_elements, bytes_to_hash_elements, elements_to_bytes, u64_to_domain_elements,
    ReplayMode as ZkReplayMode, ZkAcePublicInputs,
};
#[cfg(feature = "stark")]
use zk_ace::verifier as zk_verifier;

#[cfg(feature = "stark")]
use crate::config::MAX_PROOF_BUNDLE_ENTRIES;
#[cfg(any(feature = "stark", feature = "test-utils"))]
use crate::config::MOCK_PROOF_BYTES;
use crate::types::block::Block;
use crate::types::transaction::Transaction;
#[cfg(any(feature = "stark", feature = "test-utils"))]
use crate::types::finality::EMPTY_FC_PROOF_HEADER;
use crate::types::finality::{FinalityCertificate, FinalityProofMode, ZkProof};

/// Compute the deterministic binding hash for a finality certificate.
///
/// `SHA-256("FC_BIND_V2" || block_hash || slot_le || id_com_commitment || proof_mode || statement_root || tx_count_le)`
#[cfg(feature = "test-utils")]
pub(crate) fn compute_fc_binding_hash(fc: &FinalityCertificate) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"FC_BIND_V2");
    hasher.update(fc.block_hash);
    hasher.update(fc.slot.to_le_bytes());
    hasher.update(fc.id_com_commitment);
    hasher.update([match fc.proof_mode {
        FinalityProofMode::StarkV1 => 3,
    }]);
    hasher.update(fc.statement_root);
    hasher.update(fc.tx_count.to_le_bytes());
    let result = hasher.finalize();
    let mut hash = [0u8; 32];
    hash.copy_from_slice(&result);
    hash
}

/// Compute a Merkle-style commitment to ordered identity commitments.
pub fn compute_idcom_commitment(values: &[[u8; 32]]) -> [u8; 32] {
    if values.is_empty() {
        return [0u8; 32];
    }

    let mut hashes: Vec<[u8; 32]> = values
        .iter()
        .map(|idcom| {
            let mut hasher = Sha256::new();
            hasher.update(idcom);
            let digest = hasher.finalize();
            let mut out = [0u8; 32];
            out.copy_from_slice(&digest);
            out
        })
        .collect();

    while hashes.len() > 1 {
        let mut next = Vec::with_capacity(hashes.len().div_ceil(2));
        for pair in hashes.chunks(2) {
            let mut hasher = Sha256::new();
            hasher.update(pair[0]);
            if pair.len() == 2 {
                hasher.update(pair[1]);
            } else {
                hasher.update(pair[0]);
            }
            let digest = hasher.finalize();
            let mut out = [0u8; 32];
            out.copy_from_slice(&digest);
            next.push(out);
        }
        hashes = next;
    }

    hashes[0]
}

/// Compute the ordered authorization-statement root for a block.
///
/// The leaf commits only to block-visible authorization data so validators can
/// recompute it without private witnesses:
/// `SHA-256("ACE-AUTH-STMT-V1" || obj_hash || idcom || domain || index_le || raw_kind_tag)`.
pub fn compute_statement_root(block: &Block) -> [u8; 32] {
    if block.transactions.is_empty() {
        return [0u8; 32];
    }

    let mut hashes: Vec<[u8; 32]> = block
        .transactions
        .iter()
        .enumerate()
        .map(|(index, tx)| {
            let mut hasher = Sha256::new();
            hasher.update(b"ACE-AUTH-STMT-V1");
            hasher.update(tx.attestation.obj_hash);
            hasher.update(tx.attestation.idcom);
            hasher.update(tx.attestation.domain.to_bytes());
            hasher.update((index as u32).to_le_bytes());
            hasher.update([tx.raw_chain.as_ref().map(|raw| raw.kind.tag()).unwrap_or(0)]);
            let digest = hasher.finalize();
            let mut out = [0u8; 32];
            out.copy_from_slice(&digest);
            out
        })
        .collect();

    while hashes.len() > 1 {
        let mut next = Vec::with_capacity(hashes.len().div_ceil(2));
        for pair in hashes.chunks(2) {
            let mut hasher = Sha256::new();
            hasher.update(pair[0]);
            if pair.len() == 2 {
                hasher.update(pair[1]);
            } else {
                hasher.update(pair[0]);
            }
            let digest = hasher.finalize();
            let mut out = [0u8; 32];
            out.copy_from_slice(&digest);
            next.push(out);
        }
        hashes = next;
    }

    hashes[0]
}

/// Compute the commitment to the list of identity commitments present in a block.
pub fn compute_block_idcom_commitment(block: &Block) -> [u8; 32] {
    let idcoms: Vec<[u8; 32]> = block
        .transactions
        .iter()
        .map(|tx| tx.attestation.idcom)
        .collect();
    compute_idcom_commitment(&idcoms)
}

/// A transaction is ZK-provable when it is authorized by a ZK-ACE proof.
///
/// Every other transaction is authorized by a credential that each validator
/// verifies itself: raw-chain transactions (EVM/Solana/BTC) by their chain-native
/// signature, and ACE-native transactions by their ML-DSA / Ed25519 attestation
/// (relayer bridge transactions by the relayer's signature over the payload).
/// Finality certificates carry STARK proofs only for provable transactions; the
/// statement root commits to every transaction in the block.
pub fn is_provable_tx(tx: &Transaction) -> bool {
    tx.is_zk_auth()
}

/// True when the block holds at least one ZK-provable transaction, i.e. its
/// finality certificate needs a real STARK proof bundle.
pub fn block_has_provable_txs(block: &Block) -> bool {
    block.transactions.iter().any(is_provable_tx)
}

/// Compute the idcom commitment covering only ZK-provable transactions.
///
/// Transactions authorized by a verifier-checked credential (see
/// [`is_provable_tx`]) are excluded; the statement root still commits to all
/// transactions in the block.
pub fn compute_provable_idcom_commitment(block: &Block) -> [u8; 32] {
    let idcoms: Vec<[u8; 32]> = block
        .transactions
        .iter()
        .filter(|tx| is_provable_tx(tx))
        .map(|tx| crate::crypto::zk_auth::zk_bound_id_com(tx))
        .collect();
    compute_idcom_commitment(&idcoms)
}

/// Replay prevention mode (feature-independent mirror of `zk_ace::types::ReplayMode`).
///
/// Available regardless of `stark` feature so that `derive_public_inputs` can
/// compute replay-mode-dependent fields without requiring `zk-ace` at the API
/// boundary.
#[cfg(any(feature = "stark", feature = "test-utils"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProofReplayMode {
    NonceRegistry,
    NullifierSet,
}

/// Public inputs for a single ZK-ACE proof.
#[derive(Debug, Clone)]
pub struct PublicInputs {
    /// Identity commitment.
    pub idcom: [u8; 32],
    /// Transaction hash.
    pub tx_hash: [u8; 32],
    /// Domain binding (chain_id || slot, little-endian).
    pub domain: [u8; 8],
    /// Target binding.
    pub target: [u8; 32],
    /// Replay commitment.
    pub rp_com: [u8; 32],
}

#[cfg(any(feature = "stark", feature = "test-utils"))]
/// Private witness for a single ZK-ACE proof.
///
/// The wallet secret is ACE-GF words + Cred. REV is Recover'd only inside
/// ace-gf (`GfStarkProver`). Mock / raw-chain paths never convert the mnemonic.
#[derive(Clone)]
pub struct PrivateWitness {
    /// ACE-GF 24-word sealed encoding of SA. Empty for [`Self::legacy_dummy`].
    pub mnemonic: String,
    /// Cred that unseals SA. Empty for [`Self::legacy_dummy`].
    pub passphrase: String,
    /// Salt used in identity commitment.
    pub salt: [u8; 32],
    /// Algorithm identifier in derivation context.
    pub alg_id: u64,
    /// Derivation index in derivation context.
    pub index: u64,
    /// Replay-prevention nonce.
    pub nonce: u64,
}

#[cfg(any(feature = "stark", feature = "test-utils"))]
impl std::fmt::Debug for PrivateWitness {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PrivateWitness")
            .field("mnemonic", &"<redacted>")
            .field("passphrase", &"<redacted>")
            .field("salt", &self.salt)
            .field("alg_id", &self.alg_id)
            .field("index", &self.index)
            .field("nonce", &self.nonce)
            .finish()
    }
}

#[cfg(any(feature = "stark", feature = "test-utils"))]
/// Sentinel alg_id for legacy (raw chain) txs: no secret witness binding; proof only binds (idcom, tx_hash, domain).
pub const LEGACY_WITNESS_ALG_ID: u64 = u64::MAX;

#[cfg(any(feature = "stark", feature = "test-utils"))]
impl PrivateWitness {
    /// Helper for tests/benchmarks: set context to (alg_id=0, index=0, nonce=0).
    pub fn with_defaults(mnemonic: impl Into<String>, salt: [u8; 32]) -> Self {
        Self {
            mnemonic: mnemonic.into(),
            passphrase: String::new(),
            salt,
            alg_id: 0,
            index: 0,
            nonce: 0,
        }
    }

    /// Dummy witness for raw-chain txs (EVM/Solana/BTC). No mnemonic; prover binds (idcom, tx_hash, domain) only.
    /// Use this when building witnesses for prove_block for txs that have raw_chain set.
    pub fn legacy_dummy() -> Self {
        Self {
            mnemonic: String::new(),
            passphrase: String::new(),
            salt: [0u8; 32],
            alg_id: LEGACY_WITNESS_ALG_ID,
            index: 0,
            nonce: 0,
        }
    }

    /// True if this witness is the legacy dummy (raw chain tx).
    pub fn is_legacy_dummy(&self) -> bool {
        self.alg_id == LEGACY_WITNESS_ALG_ID
    }
}

/// Derive runtime public inputs from witness + tx fields.
///
/// Runtime never hashes REV. `target` / `rp_com` stay placeholders here;
/// ace-gf `GfStarkProver` fills the real values while proving.
#[cfg(any(feature = "stark", feature = "test-utils"))]
pub fn derive_public_inputs(
    tx_hash: [u8; 32],
    idcom: [u8; 32],
    domain: [u8; 8],
    _witness: &PrivateWitness,
    _replay_mode: ProofReplayMode,
) -> PublicInputs {
    PublicInputs {
        idcom,
        tx_hash,
        domain,
        target: [0u8; 32],
        rp_com: [0u8; 32],
    }
}

/// Verification interface used by consensus and runtime finality tracking.
pub trait ProofVerifier: Send + Sync {
    /// Verify a proof against public inputs.
    fn verify(&self, proof: &ZkProof, public: &PublicInputs) -> bool;

    /// Verify a finality certificate.
    fn verify_finality_certificate(&self, fc: &FinalityCertificate) -> bool;

    /// Verify a finality certificate against a concrete block context.
    ///
    /// This is the preferred path for node/sync code because it binds the FC to
    /// the actual block contents instead of trusting only self-contained proof
    /// payloads.
    ///
    /// # Security note
    ///
    /// Block-context checks (slot, block_hash, id_com_commitment, statement_root,
    /// tx_count) bind the FC to the concrete block, but they do NOT substitute
    /// for cryptographic proof verification.  A malicious builder could craft a
    /// valid-looking FC with garbage proofs that passes all context checks.
    /// Therefore, this method always delegates to `verify_finality_certificate`
    /// for full STARK proof re-verification after context checks pass.
    ///
    /// O(1) verification will be enabled once recursive STARK aggregation
    /// produces a single proof that is cryptographically self-sufficient.
    /// Check that the proof payload's own public inputs bind to this block.
    ///
    /// This is specific to the payload *format*, which is a property of the
    /// prover that produced it, not of the build. STARK verifiers decode the
    /// bundle and match its per-transaction public inputs against the block;
    /// the default does exactly that, so any verifier added later is covered
    /// unless it deliberately opts out.
    ///
    /// A verifier whose proofs are not STARK bundles must override this — the
    /// decode would fail and reject a certificate that is perfectly valid in
    /// its own format.
    fn verify_proof_payload_binds_to_block(&self, fc: &FinalityCertificate, block: &Block) -> bool {
        #[cfg(feature = "stark")]
        {
            verify_stark_public_inputs_bind_to_block(fc, block)
        }
        #[cfg(not(feature = "stark"))]
        {
            let _ = (fc, block);
            true
        }
    }

    fn verify_finality_certificate_for_block(
        &self,
        fc: &FinalityCertificate,
        block: &Block,
    ) -> bool {
        if fc.slot != block.header.slot || fc.block_hash != block.hash() {
            return false;
        }

        // ZK proof bundle covers only provable (non-raw-chain) txs.
        // Raw-chain txs are covered by the statement_root instead.
        if fc.id_com_commitment != compute_provable_idcom_commitment(block) {
            return false;
        }

        // tx_count and statement_root are mandatory: they bind the FC to the
        // full set of block transactions (including raw-chain txs that are not
        // covered by the ZK proof bundle).
        let expected_tx_count = block.transactions.len() as u32;
        if fc.tx_count != expected_tx_count {
            return false;
        }

        match fc.proof_mode {
            FinalityProofMode::StarkV1 => {
                if fc.statement_root != compute_statement_root(block) {
                    return false;
                }
                if !self.verify_proof_payload_binds_to_block(fc, block) {
                    return false;
                }
            }
        }

        self.verify_finality_certificate(fc)
    }
}

/// True when `pi` are the public inputs `verify_zk_auth` derives for `tx`: the
/// proof the sender attached is the proof the certificate carries.
#[cfg(feature = "stark")]
fn zk_public_inputs_match_tx(pi: &ZkAcePublicInputs, tx: &Transaction) -> bool {
    let Some(zk_auth) = &tx.zk_auth else {
        return false;
    };
    elements_to_bytes(&pi.id_com) == crate::crypto::zk_auth::zk_bound_id_com(tx)
        && zk_ace::stwo::types::bytes32_from_elements(&pi.tx_hash) == tx.zk_bound_hash()
        && zk_ace::stwo::types::domain_elements_to_u64(&pi.domain)
            == crate::crypto::zk_auth::zk_domain_u64(&tx.attestation.domain)
        && elements_to_bytes(&pi.target) == zk_auth.target
        && elements_to_bytes(&pi.rp_com) == zk_auth.rp_com
}

/// Build the block's finality certificate from the proofs its `zk_auth`
/// transactions already carry. No witness is needed: every attached proof was
/// verified against the transaction at admission, and the certificate re-binds
/// each one to the block's transaction list.
///
/// Fails for a block without ZK-provable transactions (use
/// [`create_stark_fc_for_block`]) and for ACBP batch proofs, which share one
/// STARK across several transactions and are not attachable per-transaction.
#[cfg(feature = "stark")]
pub fn certificate_from_attached_proofs(block: &Block) -> Result<FinalityCertificate, String> {
    let mut entries = Vec::new();
    for tx in block.transactions.iter().filter(|tx| is_provable_tx(tx)) {
        let zk_auth = tx.zk_auth.as_ref().ok_or("provable tx without zk_auth")?;
        if zk_ace::batch::is_batch_proof(&zk_auth.proof) {
            return Err("ACBP batch proofs cannot be attached to a finality certificate".into());
        }
        entries.push(StarkBundleEntry {
            proof_bytes: zk_auth.proof.clone(),
            public_inputs: ZkAcePublicInputs {
                id_com: bytes_to_hash_elements(&crate::crypto::zk_auth::zk_bound_id_com(tx)),
                tx_hash: bytes_to_elements(&tx.zk_bound_hash()),
                domain: u64_to_domain_elements(crate::crypto::zk_auth::zk_domain_u64(
                    &tx.attestation.domain,
                )),
                target: bytes_to_hash_elements(&zk_auth.target),
                rp_com: bytes_to_hash_elements(&zk_auth.rp_com),
            },
        });
    }
    if entries.is_empty() {
        return Err("block has no ZK-provable transactions".into());
    }
    let fc = FinalityCertificate {
        block_hash: block.hash(),
        slot: block.header.slot,
        proof: ZkProof::from_bytes(encode_proof_bundle(&entries)),
        id_com_commitment: compute_provable_idcom_commitment(block),
        proof_mode: FinalityProofMode::StarkV1,
        statement_root: compute_statement_root(block),
        tx_count: block.transactions.len() as u32,
    };
    if !verify_finality_certificate_stark(&fc) || !verify_stark_public_inputs_bind_to_block(&fc, block)
    {
        return Err("attached proofs do not verify against the block".into());
    }
    Ok(fc)
}

#[cfg(feature = "stark")]
fn verify_stark_public_inputs_bind_to_block(fc: &FinalityCertificate, block: &Block) -> bool {
    let provable_txs: Vec<_> = block
        .transactions
        .iter()
        .filter(|tx| is_provable_tx(tx))
        .collect();

    if zk_ace::batch::is_batch_proof(&fc.proof.data) {
        let Some((_raw, pis, _modes, _n)) = zk_ace::batch::decode_batch_proof(&fc.proof.data)
        else {
            return false;
        };
        if pis.len() != provable_txs.len() {
            return false;
        }
        for (pi, tx) in pis.iter().zip(provable_txs.iter()) {
            if !zk_public_inputs_match_tx(pi, tx) {
                return false;
            }
        }
        return true;
    }

    let Some(entries) = decode_proof_bundle(&fc.proof.data) else {
        // Can be empty bundle
        return provable_txs.is_empty();
    };
    if entries.is_empty() && !provable_txs.is_empty() {
        if fc.proof.data.as_slice() != EMPTY_FC_PROOF_HEADER {
            return false;
        }
        // Never accept an empty proof bundle for blocks that still have
        // ZK-provable txs — that would make Hard finality forgeable. Local
        // mock/dev flows must supply the txs' real proofs.
        return false;
    }
    if entries.len() != provable_txs.len() {
        return false;
    }
    for (entry, tx) in entries.iter().zip(provable_txs.iter()) {
        if !zk_public_inputs_match_tx(&entry.public_inputs, tx) {
            return false;
        }
    }

    true
}

#[cfg(any(feature = "stark", feature = "test-utils"))]
/// Proof production interface kept out of validator/runtime default builds.
pub trait ProofProducer: Send + Sync {
    /// The replay prevention mode used by this prover.
    ///
    /// Defaults to `NonceRegistry` for provers that do not distinguish modes
    /// (e.g. MockProver).
    fn replay_mode(&self) -> ProofReplayMode {
        ProofReplayMode::NonceRegistry
    }

    /// Generate a proof for a single transaction.
    fn prove(&self, public: &PublicInputs, witness: &PrivateWitness) -> ZkProof;

    /// Aggregate two proofs into one.
    fn aggregate(&self, left: &ZkProof, right: &ZkProof) -> ZkProof;

    /// Produce a complete block-level finality certificate directly.
    ///
    /// Backends that can emit a single outer proof without first
    /// materializing legacy proof bundles use this. Default returns `Ok(None)`.
    fn prove_block_certificate(
        &self,
        _block: &Block,
        _witnesses: &[PrivateWitness],
    ) -> Result<Option<FinalityCertificate>, String> {
        Ok(None)
    }
}

// ===========================================================================
// Mock prover (test-utils)
// ===========================================================================

#[cfg(feature = "test-utils")]
#[derive(Debug, Clone, Default)]
pub struct MockProver {
    prove_delay: Duration,
    aggregate_delay: Duration,
    verify_delay: Duration,
}

#[cfg(feature = "test-utils")]
impl MockProver {
    pub fn new() -> Self {
        Self::default()
    }

    /// Create a mock prover with fixed delays.
    pub fn with_fixed_delays(
        prove_delay: Duration,
        aggregate_delay: Duration,
        verify_delay: Duration,
    ) -> Self {
        Self {
            prove_delay,
            aggregate_delay,
            verify_delay,
        }
    }

    /// Create a mock prover from environment variables (milliseconds):
    /// - `ACE_MOCK_PROVE_DELAY_MS`
    /// - `ACE_MOCK_AGGREGATE_DELAY_MS`
    /// - `ACE_MOCK_VERIFY_DELAY_MS`
    pub fn from_env() -> Self {
        let prove_delay = Self::parse_delay_ms("ACE_MOCK_PROVE_DELAY_MS").unwrap_or_default();
        let aggregate_delay =
            Self::parse_delay_ms("ACE_MOCK_AGGREGATE_DELAY_MS").unwrap_or_default();
        let verify_delay = Self::parse_delay_ms("ACE_MOCK_VERIFY_DELAY_MS").unwrap_or_default();

        Self::with_fixed_delays(prove_delay, aggregate_delay, verify_delay)
    }

    fn compute_proof_hash(public: &PublicInputs) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(b"MOCK_PROOF_V1");
        hasher.update(public.idcom);
        hasher.update(public.tx_hash);
        hasher.update(public.domain);
        hasher.update(public.target);
        hasher.update(public.rp_com);
        let result = hasher.finalize();
        let mut hash = [0u8; 32];
        hash.copy_from_slice(&result);
        hash
    }

    fn parse_delay_ms(var: &str) -> Option<Duration> {
        match std::env::var(var) {
            Err(_) => None, // env var not set — expected, not an error
            Ok(raw) => match raw.trim().parse::<u64>() {
                Ok(ms) => Some(Duration::from_millis(ms)),
                Err(e) => {
                    eprintln!(
                        "warning: {var}={:?} is not a valid u64: {e}, ignoring",
                        raw.trim()
                    );
                    None
                }
            },
        }
    }

    #[inline]
    fn maybe_sleep(delay: Duration) {
        if !delay.is_zero() {
            std::thread::sleep(delay);
        }
    }

    /// Create a well-formed mock finality certificate with a valid proof.
    pub fn create_mock_fc(
        block_hash: [u8; 32],
        slot: u64,
        id_com_commitment: [u8; 32],
    ) -> FinalityCertificate {
        let mut fc = FinalityCertificate {
            block_hash,
            slot,
            proof: ZkProof::from_bytes(vec![0u8; MOCK_PROOF_BYTES]),
            id_com_commitment,
            proof_mode: FinalityProofMode::StarkV1,
            statement_root: [0u8; 32],
            tx_count: 0,
        };
        let hash = compute_fc_binding_hash(&fc);
        fc.proof.data[..32].copy_from_slice(&hash);
        fc
    }

    /// Create a mock finality certificate whose public metadata matches a block.
    pub fn create_mock_fc_with_block(block: &Block) -> FinalityCertificate {
        let mut fc = Self::create_mock_fc(
            block.hash(),
            block.header.slot,
            compute_provable_idcom_commitment(block),
        );
        fc.statement_root = compute_statement_root(block);
        fc.tx_count = block.transactions.len() as u32;
        let binding = compute_fc_binding_hash(&fc);
        fc.proof.data[..32].copy_from_slice(&binding);
        fc
    }
}

/// Create a finality certificate using the real STARK proof bundle format.
///
/// Only valid for blocks without ZK-provable transactions: it produces the
/// canonical 0-entry bundle (`EMPTY_FC_PROOF_HEADER`), which `StarkVerifierOnly`
/// accepts exactly when [`block_has_provable_txs`] is false, with `statement_root`
/// and `id_com_commitment` binding the certificate to the concrete block. A
/// block with ZK-provable txs needs [`certificate_from_attached_proofs`];
/// callers must check [`block_has_provable_txs`] first.
#[cfg(feature = "stark")]
pub fn create_stark_fc_for_block(block: &Block) -> FinalityCertificate {
    debug_assert!(
        !block_has_provable_txs(block),
        "create_stark_fc_for_block is only valid for blocks without ZK-provable txs"
    );
    let id_com_commitment = compute_provable_idcom_commitment(block);
    FinalityCertificate {
        block_hash: block.hash(),
        slot: block.header.slot,
        proof: ZkProof::from_bytes(EMPTY_FC_PROOF_HEADER.to_vec()),
        id_com_commitment,
        proof_mode: FinalityProofMode::StarkV1,
        statement_root: compute_statement_root(block),
        tx_count: block.transactions.len() as u32,
    }
}

#[cfg(feature = "test-utils")]
impl ProofVerifier for MockProver {
    fn verify(&self, proof: &ZkProof, public: &PublicInputs) -> bool {
        use subtle::ConstantTimeEq;
        Self::maybe_sleep(self.verify_delay);
        if !proof.is_well_formed() {
            return false;
        }
        let expected_hash = Self::compute_proof_hash(public);
        proof.data[..32].ct_eq(&expected_hash).into()
    }

    fn verify_finality_certificate(&self, fc: &FinalityCertificate) -> bool {
        use subtle::ConstantTimeEq;
        if !fc.is_well_formed() {
            return false;
        }
        // Canonical 0-entry bundles are used when a block has no ZK-provable
        // transactions, so they cannot carry a binding hash.
        if fc.proof.data.len() < 32 {
            return fc.id_com_commitment == [0u8; 32]
                && fc.proof.data.as_slice() == EMPTY_FC_PROOF_HEADER;
        }
        let expected = compute_fc_binding_hash(fc);
        fc.proof.data[..32].ct_eq(&expected).into()
    }

    /// Mock proofs are not STARK bundles, so there are no per-transaction
    /// public inputs to decode and match against the block — attempting it
    /// would reject every mock certificate whenever the `stark` feature
    /// happens to be enabled somewhere in the build.
    ///
    /// Skipping it loses nothing here: `compute_fc_binding_hash` already
    /// commits to `block_hash`, `slot`, `id_com_commitment`, `proof_mode`,
    /// `statement_root` and `tx_count`, and `verify_finality_certificate`
    /// still checks it. `MockProver` is test-only (`test-utils`), so no
    /// production verifier takes this path.
    fn verify_proof_payload_binds_to_block(
        &self,
        _fc: &FinalityCertificate,
        _block: &Block,
    ) -> bool {
        true
    }
}

#[cfg(feature = "test-utils")]
impl ProofProducer for MockProver {
    fn prove(&self, public: &PublicInputs, _witness: &PrivateWitness) -> ZkProof {
        Self::maybe_sleep(self.prove_delay);
        let hash = Self::compute_proof_hash(public);
        let mut data = Vec::with_capacity(MOCK_PROOF_BYTES);
        for _ in 0..8 {
            data.extend_from_slice(&hash);
        }
        ZkProof::from_bytes(data)
    }

    fn aggregate(&self, left: &ZkProof, right: &ZkProof) -> ZkProof {
        Self::maybe_sleep(self.aggregate_delay);
        let mut hasher = Sha256::new();
        hasher.update(b"MOCK_AGGREGATE_V1");
        hasher.update(&left.data);
        hasher.update(&right.data);
        let result = hasher.finalize();
        let mut hash = [0u8; 32];
        hash.copy_from_slice(&result);
        let mut data = Vec::with_capacity(MOCK_PROOF_BYTES);
        for _ in 0..8 {
            data.extend_from_slice(&hash);
        }
        ZkProof::from_bytes(data)
    }

    fn prove_block_certificate(
        &self,
        block: &Block,
        _witnesses: &[PrivateWitness],
    ) -> Result<Option<FinalityCertificate>, String> {
        Ok(Some(Self::create_mock_fc_with_block(block)))
    }
}

// ===========================================================================
// STARK proof bundle format (ACPS)
// ===========================================================================
//
// Magic: ACPS (4 bytes)
// Version: 3 (1 byte) -- v3 uses lossless M31 encoding (9 elements for bytes32, 3 for domain)
// Entry count: u32 LE (4 bytes)
// Per entry:
//   proof_len: u32 LE (4 bytes)
//   proof_bytes: [u8; proof_len]
//   public_inputs: 36 * 4 = 144 bytes (36 M31 elements, LE u32)

#[cfg(feature = "stark")]
const PROOF_BUNDLE_MAGIC: [u8; 4] = *b"ACPS";
#[cfg(feature = "stark")]
const PROOF_BUNDLE_VERSION: u8 = 3;
#[cfg(feature = "stark")]
const PUBLIC_INPUTS_ENCODED_BYTES: usize = ZkAcePublicInputs::NUM_ELEMENTS * 4; // 36 * 4 = 144

#[cfg(feature = "stark")]
#[derive(Clone)]
struct StarkBundleEntry {
    proof_bytes: Vec<u8>,
    public_inputs: ZkAcePublicInputs,
}

/// STARK verifier kept under the historical `StarkProver` name.
///
/// Native proving moved to ace-gf (`GfStarkProver`): mnemonic stays a client
/// input, REV never enters this crate.
#[cfg(feature = "stark")]
#[derive(Clone)]
pub struct StarkProver;

#[cfg(feature = "stark")]
impl StarkProver {
    pub fn new(_replay_mode: ZkReplayMode) -> Self {
        Self
    }

    pub fn new_nonce_registry() -> Self {
        Self
    }

    pub fn new_nullifier_set() -> Self {
        Self
    }
}

#[cfg(feature = "stark")]
impl ProofVerifier for StarkProver {
    fn verify(&self, proof: &ZkProof, public: &PublicInputs) -> bool {
        verify_single_bundle_entry(proof, public)
    }

    fn verify_finality_certificate(&self, fc: &FinalityCertificate) -> bool {
        verify_finality_certificate_stark(fc)
    }
}

#[cfg(feature = "stark")]
#[derive(Clone)]
pub struct StarkVerifierOnly;

#[cfg(feature = "stark")]
impl Default for StarkVerifierOnly {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(feature = "stark")]
impl StarkVerifierOnly {
    pub fn new() -> Self {
        Self
    }
}

#[cfg(feature = "stark")]
impl ProofVerifier for StarkVerifierOnly {
    fn verify(&self, proof: &ZkProof, public: &PublicInputs) -> bool {
        verify_single_bundle_entry(proof, public)
    }

    fn verify_finality_certificate(&self, fc: &FinalityCertificate) -> bool {
        verify_finality_certificate_stark(fc)
    }
}

// ===========================================================================
// STARK verifier helpers
// ===========================================================================
#[cfg(feature = "stark")]
fn runtime_binding_matches(runtime: &PublicInputs, zk: &ZkAcePublicInputs) -> bool {
    // Check only the caller-provided binding fields: idcom, tx_hash, domain.
    // target and rp_com are derived by the prover and may not be in the caller's PublicInputs.
    let zk_idcom_bytes = elements_to_bytes(&zk.id_com);
    let runtime_tx_hash = bytes_to_elements(&runtime.tx_hash);
    let runtime_domain = u64_to_domain_elements(u64::from_le_bytes(runtime.domain));

    zk_idcom_bytes == runtime.idcom && runtime_tx_hash == zk.tx_hash && runtime_domain == zk.domain
}

#[cfg(feature = "stark")]
fn runtime_public_matches(runtime: &PublicInputs, zk: &ZkAcePublicInputs) -> bool {
    // Full check: all fields must match (used during verification).
    let zk_target_bytes = elements_to_bytes(&zk.target);
    let zk_rpcom_bytes = elements_to_bytes(&zk.rp_com);

    runtime_binding_matches(runtime, zk)
        && zk_target_bytes == runtime.target
        && zk_rpcom_bytes == runtime.rp_com
}

#[cfg(feature = "stark")]
fn encode_public_inputs(pi: &ZkAcePublicInputs) -> [u8; PUBLIC_INPUTS_ENCODED_BYTES] {
    let bytes = zk_serde::serialize_public_inputs(pi);
    let mut out = [0u8; PUBLIC_INPUTS_ENCODED_BYTES];
    out.copy_from_slice(&bytes);
    out
}

#[cfg(feature = "stark")]
fn decode_public_inputs_bytes(bytes: &[u8]) -> Option<ZkAcePublicInputs> {
    match zk_serde::deserialize_public_inputs(bytes) {
        Ok(pi) => Some(pi),
        Err(e) => {
            eprintln!("warning: failed to decode STARK public inputs: {e}");
            None
        }
    }
}

#[cfg(feature = "stark")]
#[allow(dead_code)]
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

#[cfg(feature = "stark")]
fn decode_proof_bundle(bytes: &[u8]) -> Option<Vec<StarkBundleEntry>> {
    if bytes.len() < 9 {
        return None;
    }

    if bytes[0..4] != PROOF_BUNDLE_MAGIC {
        return None;
    }

    if bytes[4] != PROOF_BUNDLE_VERSION {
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
            return None; // reject trailing bytes on empty bundle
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

#[cfg(feature = "stark")]
fn verify_single_bundle_entry(proof: &ZkProof, public: &PublicInputs) -> bool {
    let Some(entries) = decode_proof_bundle(&proof.data) else {
        return false;
    };

    if entries.len() != 1 {
        return false;
    }

    let entry = &entries[0];
    if !runtime_public_matches(public, &entry.public_inputs) {
        return false;
    }

    verify_bundle_entry(entry)
}

#[cfg(feature = "stark")]
fn verify_finality_certificate_stark(fc: &FinalityCertificate) -> bool {
    if !fc.is_well_formed() {
        return false;
    }

    if fc.proof_mode != FinalityProofMode::StarkV1 {
        return false;
    }

    // ── Batch proof path (ACBP format) — O(1) verification ──
    if zk_ace::batch::is_batch_proof(&fc.proof.data) {
        let Some((raw_proof, pis, modes, num_txs)) =
            zk_ace::batch::decode_batch_proof(&fc.proof.data)
        else {
            return false;
        };
        match zk_ace::batch::verify_batch(&raw_proof, &pis, &modes, num_txs, None) {
            Ok(true) => {
                // Verify idcom commitment matches
                let idcoms: Vec<[u8; 32]> =
                    pis.iter().map(|pi| elements_to_bytes(&pi.id_com)).collect();
                if compute_idcom_commitment(&idcoms) != fc.id_com_commitment {
                    return false;
                }
                // `fc.tx_count` is the full block size (incl. raw-chain txs) for
                // statement-root binding — it must NOT be compared to `num_txs`,
                // which only covers ZK-provable entries. Block-context verification
                // (`verify_stark_public_inputs_bind_to_block`) checks that
                // `pis.len()` matches the provable tx count.
                // Decode integrity: encoded count must match the public-input vector.
                if (num_txs as u32) != pis.len() as u32 {
                    return false;
                }
                return true;
            }
            _ => return false,
        }
    }

    // ── Legacy ACPS bundle path (per-tx proofs) ──
    let Some(entries) = decode_proof_bundle(&fc.proof.data) else {
        return false;
    };

    // Canonical 0-entry bundles are used when a block has no ZK-provable
    // transactions. Block-context verification is responsible for checking
    // tx_count and statement_root against the concrete block.
    if entries.is_empty() {
        if fc.proof.data.as_slice() != EMPTY_FC_PROOF_HEADER {
            return false;
        }
        // Empty bundles only prove "no ZK-provable txs". A non-zero
        // id_com_commitment would claim native/ZK idcoms without proofs.
        return fc.id_com_commitment == [0u8; 32];
    }

    use rayon::prelude::*;
    let all_valid = entries.par_iter().all(verify_bundle_entry);
    if !all_valid {
        return false;
    }

    let idcoms: Vec<[u8; 32]> = entries
        .iter()
        .map(|entry| elements_to_bytes(&entry.public_inputs.id_com))
        .collect();

    compute_idcom_commitment(&idcoms) == fc.id_com_commitment
}

#[cfg(feature = "stark")]
fn verify_bundle_entry(entry: &StarkBundleEntry) -> bool {
    // Try both replay modes; the correct one will verify.
    if let Ok(true) = zk_verifier::verify(
        &entry.proof_bytes,
        &entry.public_inputs,
        ZkReplayMode::NonceRegistry,
    ) {
        return true;
    }
    zk_verifier::verify(
        &entry.proof_bytes,
        &entry.public_inputs,
        ZkReplayMode::NullifierSet,
    )
    .unwrap_or_default()
}

/// A strict verifier/prover stub that rejects all proofs.
#[derive(Debug, Clone, Default)]
pub struct AlwaysInvalidProver;

impl ProofVerifier for AlwaysInvalidProver {
    fn verify(&self, _proof: &ZkProof, _public: &PublicInputs) -> bool {
        false
    }

    fn verify_finality_certificate(&self, _fc: &FinalityCertificate) -> bool {
        false
    }
}

#[cfg(any(feature = "stark", feature = "test-utils"))]
impl ProofProducer for AlwaysInvalidProver {
    fn prove(&self, _public: &PublicInputs, _witness: &PrivateWitness) -> ZkProof {
        ZkProof::from_bytes(vec![0u8; MOCK_PROOF_BYTES])
    }

    fn aggregate(&self, _left: &ZkProof, _right: &ZkProof) -> ZkProof {
        ZkProof::from_bytes(vec![0u8; MOCK_PROOF_BYTES])
    }
}
