//! Isolated FROST Taproot signing primitives for the ACE Bitcoin vault.
//!
//! The node and relayer must never load a [`KeyPackage`]. A signer receives an
//! exact transaction policy, independently derives the BIP-341 sighash, and
//! consumes each nonce even when round two fails.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::Path;

use bitcoin::consensus::deserialize;
use bitcoin::hashes::Hash as _;
use bitcoin::sighash::{Prevouts, SighashCache, TapSighashType};
use bitcoin::{ScriptBuf, Transaction, TxOut};
use frost_secp256k1_tr as frost;
use rand::rngs::OsRng;
use sha2::{Digest, Sha256};
use thiserror::Error;

/// Authenticated multi-round DKG protocol types/functions supplied by the
/// audited FROST implementation. Secret packages must never cross signer
/// process boundaries; round-two packages require confidential authenticated
/// transport.
pub mod dkg {
    pub use frost_secp256k1_tr::keys::dkg::{part1, part2, part3, round1, round2};
    pub use frost_secp256k1_tr::{
        keys::{KeyPackage, PublicKeyPackage},
        Identifier,
    };
}

#[derive(Debug, Error)]
pub enum SignerError {
    #[error("invalid signing policy: {0}")]
    InvalidPolicy(String),
    #[error("signing session was already used")]
    SessionAlreadyUsed,
    #[error("signing session is unknown or already consumed")]
    UnknownSession,
    #[error("signing package changed after nonce commitment")]
    PackageChanged,
    #[error("FROST error: {0}")]
    Frost(String),
    #[error("nonce journal error: {0}")]
    Journal(String),
}

#[derive(Debug, Clone)]
pub struct InputSigningPolicy {
    pub canonical_unsigned_transaction: Vec<u8>,
    pub prevouts: Vec<TxOut>,
    pub input_index: usize,
    /// Pooled FROST P2TR. Change and hatch sweeps must pay this script.
    pub vault_script_pubkey: ScriptBuf,
    pub max_fee_sats: u64,
    /// Vault `taproot_output_key` (BIP-341 internal key for hatch trees).
    pub taproot_internal_key: [u8; 32],
    pub reclaim_csv_delta: u16,
    /// Per prevout: `None` is a pooled UTXO; `Some(refund_xonly)` is a hatch.
    pub input_hatch_refunds: Vec<Option<[u8; 32]>>,
}

impl InputSigningPolicy {
    pub fn pooled(
        canonical_unsigned_transaction: Vec<u8>,
        prevouts: Vec<TxOut>,
        input_index: usize,
        vault_script_pubkey: ScriptBuf,
        max_fee_sats: u64,
    ) -> Self {
        let n = prevouts.len();
        Self {
            canonical_unsigned_transaction,
            prevouts,
            input_index,
            vault_script_pubkey,
            max_fee_sats,
            taproot_internal_key: [0; 32],
            reclaim_csv_delta: 0,
            input_hatch_refunds: vec![None; n],
        }
    }
}

/// FROST `sign_with_tweak` merkle root for the input being signed.
pub fn frost_merkle_tweak(policy: &InputSigningPolicy) -> Result<Option<Vec<u8>>, SignerError> {
    let refund = policy
        .input_hatch_refunds
        .get(policy.input_index)
        .copied()
        .flatten();
    match refund {
        None => Ok(None),
        Some(refund_xonly) => {
            if policy.reclaim_csv_delta == 0 {
                return Err(SignerError::InvalidPolicy(
                    "pooled vault (reclaim_csv_delta = 0) cannot sign a hatch tweak".into(),
                ));
            }
            let root = ace_defi::bitcoin::hatch_merkle_root(
                &policy.taproot_internal_key,
                &refund_xonly,
                policy.reclaim_csv_delta,
            )
            .map_err(|e| SignerError::InvalidPolicy(e.to_string()))?;
            Ok(Some(root.to_vec()))
        }
    }
}

/// Validate the entire transaction and independently derive the exact Taproot
/// key-spend digest. A coordinator cannot substitute an input, payout, change,
/// fee, or sighash flag after the signer approves this policy.
pub fn authorize_key_spend(policy: &InputSigningPolicy) -> Result<[u8; 32], SignerError> {
    let tx: Transaction = deserialize(&policy.canonical_unsigned_transaction)
        .map_err(|e| SignerError::InvalidPolicy(e.to_string()))?;
    if tx.input.len() != policy.prevouts.len() || policy.input_index >= tx.input.len() {
        return Err(SignerError::InvalidPolicy(
            "prevout/input count mismatch".into(),
        ));
    }
    if policy.input_hatch_refunds.len() != policy.prevouts.len() {
        return Err(SignerError::InvalidPolicy(
            "hatch origin vector must match prevouts".into(),
        ));
    }
    if policy.reclaim_csv_delta == 0 && policy.input_hatch_refunds.iter().any(Option::is_some) {
        return Err(SignerError::InvalidPolicy(
            "circulating pooled oBTC has no hatch key-path; use request_bitcoin_withdrawal".into(),
        ));
    }
    if policy.reclaim_csv_delta > 0 {
        let expected_pool =
            ace_defi::bitcoin::pooled_key_path_script_pubkey(&policy.taproot_internal_key)
                .map_err(|e| SignerError::InvalidPolicy(e.to_string()))?;
        if policy.vault_script_pubkey != expected_pool {
            return Err(SignerError::InvalidPolicy(
                "vault script must be BIP-341 P2TR of the FROST internal key".into(),
            ));
        }
    }
    for (prevout, refund) in policy.prevouts.iter().zip(&policy.input_hatch_refunds) {
        let expected = match refund {
            None => policy.vault_script_pubkey.clone(),
            Some(refund_xonly) => ace_defi::bitcoin::hatch_script_pubkey_parts(
                &policy.taproot_internal_key,
                refund_xonly,
                policy.reclaim_csv_delta,
            )
            .map_err(|e| SignerError::InvalidPolicy(e.to_string()))?,
        };
        if prevout.script_pubkey != expected {
            return Err(SignerError::InvalidPolicy(
                "input is not owned by the configured vault or hatch".into(),
            ));
        }
    }
    // A transaction is *either* a hatch sweep — exactly one input, which is the
    // hatch, paying exactly one pooled output — or a pooled batch with no hatch
    // inputs at all. The two categories must stay disjoint: if a hatch input
    // could ride along in a pooled batch, a coordinator could point
    // `input_index` at a pooled input and thereby skip both this shape check and
    // the daemon's `verify_consensus_batch` cross-check, which is the only thing
    // binding a pooled spend to an ACE-authorized withdrawal.
    if policy.input_hatch_refunds.iter().any(Option::is_some) {
        if tx.input.len() != 1 || policy.input_hatch_refunds[0].is_none() {
            return Err(SignerError::InvalidPolicy(
                "hatch sweep must be a single-input spend of the hatch outpoint; a transaction \
                 must not mix hatch and pooled inputs"
                    .into(),
            ));
        }
        let hatch_sats = policy.prevouts[0].value.to_sat();
        let pool_outs: Vec<_> = tx
            .output
            .iter()
            .filter(|output| output.script_pubkey == policy.vault_script_pubkey)
            .collect();
        if tx.output.len() != 1 || pool_outs.len() != 1 {
            return Err(SignerError::InvalidPolicy(
                "hatch sweep must create exactly one pooled vault output".into(),
            ));
        }
        let paid = pool_outs[0].value.to_sat();
        if paid > hatch_sats || paid < hatch_sats.saturating_sub(policy.max_fee_sats) {
            return Err(SignerError::InvalidPolicy(
                "hatch sweep does not pay the pooled vault".into(),
            ));
        }
    }
    let input_total = policy.prevouts.iter().try_fold(0u64, |sum, output| {
        sum.checked_add(output.value.to_sat())
            .ok_or(SignerError::InvalidPolicy("input amount overflow".into()))
    })?;
    let output_total = tx.output.iter().try_fold(0u64, |sum, output| {
        sum.checked_add(output.value.to_sat())
            .ok_or(SignerError::InvalidPolicy("output amount overflow".into()))
    })?;
    let fee = input_total
        .checked_sub(output_total)
        .ok_or_else(|| SignerError::InvalidPolicy("outputs exceed inputs".into()))?;
    if fee > policy.max_fee_sats {
        return Err(SignerError::InvalidPolicy(format!(
            "fee {fee} exceeds authorized maximum {}",
            policy.max_fee_sats
        )));
    }
    let sighash = SighashCache::new(&tx)
        .taproot_key_spend_signature_hash(
            policy.input_index,
            &Prevouts::All(&policy.prevouts),
            TapSighashType::Default,
        )
        .map_err(|e| SignerError::InvalidPolicy(e.to_string()))?;
    Ok(sighash.to_byte_array())
}

/// Round-one nonces held at most; when full, the oldest is dropped.
/// Every held nonce is one whose signature share was never sent,
/// because round two removes its entry first, so dropping one only fails that
/// session; its id stays journaled and cannot be reused.
const MAX_PENDING_SESSIONS: usize = 1024;

struct PendingNonce {
    /// Insertion order, used to find the oldest entry when the table is full.
    seq: u64,
    digest: [u8; 32],
    merkle_root: Option<Vec<u8>>,
    nonces: frost::round1::SigningNonces,
}

pub trait SessionJournal: Send {
    /// Atomically reserve a never-before-used session id.
    fn reserve(&mut self, session_id: [u8; 32]) -> Result<bool, SignerError>;
}

#[derive(Default)]
pub struct MemorySessionJournal(HashSet<[u8; 32]>);

impl SessionJournal for MemorySessionJournal {
    fn reserve(&mut self, session_id: [u8; 32]) -> Result<bool, SignerError> {
        Ok(self.0.insert(session_id))
    }
}

/// Append-only, fsync-backed nonce-session journal. The file contains no key
/// material, but must live on durable local storage to prevent session reuse
/// after a signer restart.
pub struct FileSessionJournal {
    used: HashSet<[u8; 32]>,
    file: File,
}

impl FileSessionJournal {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, SignerError> {
        let path = path.as_ref();
        let mut used = HashSet::new();
        if path.exists() {
            let file = File::open(path).map_err(|e| SignerError::Journal(e.to_string()))?;
            for line in BufReader::new(file).lines() {
                let line = line.map_err(|e| SignerError::Journal(e.to_string()))?;
                let bytes =
                    hex::decode(line.trim()).map_err(|e| SignerError::Journal(e.to_string()))?;
                let id: [u8; 32] = bytes.try_into().map_err(|v: Vec<u8>| {
                    SignerError::Journal(format!("invalid session id length {}", v.len()))
                })?;
                used.insert(id);
            }
        }
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .map_err(|e| SignerError::Journal(e.to_string()))?;
        Ok(Self { used, file })
    }
}

impl SessionJournal for FileSessionJournal {
    fn reserve(&mut self, session_id: [u8; 32]) -> Result<bool, SignerError> {
        if self.used.contains(&session_id) {
            return Ok(false);
        }
        writeln!(self.file, "{}", hex::encode(session_id))
            .and_then(|_| self.file.sync_data())
            .map_err(|e| SignerError::Journal(e.to_string()))?;
        self.used.insert(session_id);
        Ok(true)
    }
}

/// Secret-share holder. In production this object belongs in a separate
/// process backed by encrypted storage or an HSM adapter.
pub struct VaultSigner {
    key_package: frost::keys::KeyPackage,
    merkle_root: Option<Vec<u8>>,
    pending: HashMap<[u8; 32], PendingNonce>,
    next_seq: u64,
    journal: Box<dyn SessionJournal>,
    vault_script_pubkey: ScriptBuf,
    taproot_internal_key: [u8; 32],
    reclaim_csv_delta: u16,
    absolute_max_fee_sats: u64,
}

impl VaultSigner {
    pub fn new(
        key_package: frost::keys::KeyPackage,
        merkle_root: Option<Vec<u8>>,
        vault_script_pubkey: ScriptBuf,
        absolute_max_fee_sats: u64,
    ) -> Self {
        Self::with_hatch(
            key_package,
            merkle_root,
            vault_script_pubkey,
            [0; 32],
            0,
            absolute_max_fee_sats,
            Box::<MemorySessionJournal>::default(),
        )
    }

    pub fn with_hatch(
        key_package: frost::keys::KeyPackage,
        merkle_root: Option<Vec<u8>>,
        vault_script_pubkey: ScriptBuf,
        taproot_internal_key: [u8; 32],
        reclaim_csv_delta: u16,
        absolute_max_fee_sats: u64,
        journal: Box<dyn SessionJournal>,
    ) -> Self {
        Self {
            key_package,
            merkle_root,
            pending: HashMap::new(),
            next_seq: 0,
            journal,
            vault_script_pubkey,
            taproot_internal_key,
            reclaim_csv_delta,
            absolute_max_fee_sats,
        }
    }

    pub fn with_journal(
        key_package: frost::keys::KeyPackage,
        merkle_root: Option<Vec<u8>>,
        vault_script_pubkey: ScriptBuf,
        absolute_max_fee_sats: u64,
        journal: Box<dyn SessionJournal>,
    ) -> Self {
        Self::with_hatch(
            key_package,
            merkle_root,
            vault_script_pubkey,
            [0; 32],
            0,
            absolute_max_fee_sats,
            journal,
        )
    }

    pub fn identifier(&self) -> frost::Identifier {
        *self.key_package.identifier()
    }

    pub fn vault_script_pubkey(&self) -> &ScriptBuf {
        &self.vault_script_pubkey
    }

    pub fn reclaim_csv_delta(&self) -> u16 {
        self.reclaim_csv_delta
    }

    pub fn taproot_internal_key(&self) -> [u8; 32] {
        self.taproot_internal_key
    }

    pub fn round1(
        &mut self,
        session_id: [u8; 32],
        policy: &InputSigningPolicy,
    ) -> Result<frost::round1::SigningCommitments, SignerError> {
        if policy.vault_script_pubkey != self.vault_script_pubkey
            || policy.max_fee_sats > self.absolute_max_fee_sats
            || policy.reclaim_csv_delta != self.reclaim_csv_delta
            || (policy.reclaim_csv_delta > 0
                && policy.taproot_internal_key != self.taproot_internal_key)
        {
            return Err(SignerError::InvalidPolicy(
                "request exceeds signer-local vault or fee policy".into(),
            ));
        }
        let authorized_digest = authorize_key_spend(policy)?;
        let tweak = frost_merkle_tweak(policy)?;
        self.round1_for_digest(session_id, authorized_digest, tweak)
    }

    fn round1_for_digest(
        &mut self,
        session_id: [u8; 32],
        authorized_digest: [u8; 32],
        merkle_root: Option<Vec<u8>>,
    ) -> Result<frost::round1::SigningCommitments, SignerError> {
        if self.pending.contains_key(&session_id) || !self.journal.reserve(session_id)? {
            return Err(SignerError::SessionAlreadyUsed);
        }
        // Bound nonces held for sessions that never reach round 2.
        if self.pending.len() >= MAX_PENDING_SESSIONS {
            let oldest = self
                .pending
                .iter()
                .min_by_key(|(_, pending)| pending.seq)
                .map(|(id, _)| *id);
            if let Some(oldest) = oldest {
                self.pending.remove(&oldest);
            }
        }
        let (nonces, commitments) =
            frost::round1::commit(self.key_package.signing_share(), &mut OsRng);
        let seq = self.next_seq;
        self.next_seq += 1;
        self.pending.insert(
            session_id,
            PendingNonce {
                seq,
                digest: authorized_digest,
                merkle_root,
                nonces,
            },
        );
        Ok(commitments)
    }

    pub fn round2(
        &mut self,
        session_id: [u8; 32],
        signing_package: &frost::SigningPackage,
    ) -> Result<frost::round2::SignatureShare, SignerError> {
        // Remove before any validation/signing: a failed attempt burns the nonce.
        let pending = self
            .pending
            .remove(&session_id)
            .ok_or(SignerError::UnknownSession)?;
        if signing_package.message().as_slice() != pending.digest {
            return Err(SignerError::PackageChanged);
        }
        frost::round2::sign_with_tweak(
            signing_package,
            &pending.nonces,
            &self.key_package,
            pending
                .merkle_root
                .as_deref()
                .or(self.merkle_root.as_deref()),
        )
        .map_err(|e| SignerError::Frost(e.to_string()))
    }
}

/// The peg-in a hatch sweep spends commits to `intent` and `recipient`: its
/// txid and output are the swept prevout, and it carries the OP_RETURN
/// commitment `claim_deposit` requires. Signers use this to learn the
/// recipient without trusting the coordinator.
pub fn verify_hatch_deposit(
    sweep: &Transaction,
    prevout: &TxOut,
    raw_deposit: &[u8],
    intent: &[u8; 32],
    recipient: &ace_model::account::AccountId,
) -> Result<(), SignerError> {
    let deposit: Transaction = deserialize(raw_deposit)
        .map_err(|e| SignerError::InvalidPolicy(format!("invalid hatch deposit transaction: {e}")))?;
    let spent = sweep
        .input
        .first()
        .ok_or_else(|| SignerError::InvalidPolicy("hatch sweep has no input".into()))?
        .previous_output;
    if deposit.compute_txid() != spent.txid || deposit.output.get(spent.vout as usize) != Some(prevout) {
        return Err(SignerError::InvalidPolicy(
            "hatch deposit transaction is not the swept peg-in".into(),
        ));
    }
    let commitment = ScriptBuf::new_op_return(
        bitcoin::script::PushBytesBuf::try_from(
            ace_defi::bitcoin::deposit_intent_commitment(intent, recipient).to_vec(),
        )
        .expect("32-byte commitment is pushable"),
    );
    if !deposit
        .output
        .iter()
        .any(|o| o.value.to_sat() == 0 && o.script_pubkey == commitment)
    {
        return Err(SignerError::InvalidPolicy(
            "hatch deposit does not commit to the stated intent and recipient".into(),
        ));
    }
    Ok(())
}

pub fn signing_session_id(vault_version: u32, txid: [u8; 32], input_index: usize) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"ace-btc-frost-session-v1:");
    h.update(vault_version.to_le_bytes());
    h.update(txid);
    h.update((input_index as u64).to_le_bytes());
    h.finalize().into()
}

pub fn signing_package(
    commitments: BTreeMap<frost::Identifier, frost::round1::SigningCommitments>,
    digest: [u8; 32],
) -> frost::SigningPackage {
    frost::SigningPackage::new(commitments, &digest)
}

pub fn aggregate_taproot_signature(
    package: &frost::SigningPackage,
    shares: &BTreeMap<frost::Identifier, frost::round2::SignatureShare>,
    public_key_package: &frost::keys::PublicKeyPackage,
    merkle_root: Option<&[u8]>,
) -> Result<frost::Signature, SignerError> {
    frost::aggregate_with_tweak(package, shares, public_key_package, merkle_root)
        .map_err(|e| SignerError::Frost(e.to_string()))
}

pub fn serialize_taproot_signature(signature: &frost::Signature) -> Result<[u8; 64], SignerError> {
    signature
        .serialize()
        .map_err(|e| SignerError::Frost(e.to_string()))?
        .try_into()
        .map_err(|bytes: Vec<u8>| {
            SignerError::Frost(format!(
                "expected 64-byte BIP340 signature, got {}",
                bytes.len()
            ))
        })
}

pub fn attach_key_spend_signatures(
    unsigned_transaction: &[u8],
    signatures: &[[u8; 64]],
) -> Result<Transaction, SignerError> {
    let mut tx: Transaction =
        deserialize(unsigned_transaction).map_err(|e| SignerError::InvalidPolicy(e.to_string()))?;
    if tx.input.len() != signatures.len() {
        return Err(SignerError::InvalidPolicy(
            "one Taproot signature is required for every input".into(),
        ));
    }
    for (input, signature) in tx.input.iter_mut().zip(signatures) {
        if !input.script_sig.is_empty() || !input.witness.is_empty() {
            return Err(SignerError::InvalidPolicy(
                "canonical batch transaction must be unsigned".into(),
            ));
        }
        input.witness.push(signature);
    }
    Ok(tx)
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::absolute::LockTime;
    use bitcoin::transaction::Version;
    use bitcoin::{Amount, OutPoint, Sequence, TxIn, Txid, Witness};

    /// The signer prechecks the recipient's account, so it
    /// must learn the recipient from the peg-in, not from the coordinator.
    #[test]
    fn signer_refuses_a_sweep_whose_recipient_is_not_committed() {
        use ace_model::account::AccountId;
        let (intent, recipient) = ([9; 32], AccountId::from_bytes([0x11; 32]));
        let hatch = TxOut { value: Amount::from_sat(50_000), script_pubkey: ScriptBuf::from_bytes(vec![0x51, 0x20, 1]) };
        let commitment = ace_defi::bitcoin::deposit_intent_commitment(&intent, &recipient);
        let deposit = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint { txid: Txid::from_byte_array([3; 32]), vout: 0 },
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output: vec![
                hatch.clone(),
                TxOut {
                    value: Amount::ZERO,
                    script_pubkey: ScriptBuf::new_op_return(
                        bitcoin::script::PushBytesBuf::try_from(commitment.to_vec()).unwrap(),
                    ),
                },
            ],
        };
        let sweep = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint { txid: deposit.compute_txid(), vout: 0 },
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output: vec![],
        };
        let raw = bitcoin::consensus::serialize(&deposit);
        verify_hatch_deposit(&sweep, &hatch, &raw, &intent, &recipient).unwrap();
        let other = AccountId::from_bytes([0x22; 32]);
        assert!(verify_hatch_deposit(&sweep, &hatch, &raw, &intent, &other).is_err());
        let mut elsewhere = sweep.clone();
        elsewhere.input[0].previous_output.txid = Txid::from_byte_array([4; 32]);
        assert!(verify_hatch_deposit(&elsewhere, &hatch, &raw, &intent, &recipient).is_err());
    }

    /// Abandoned round-one sessions used to fill the
    /// table and then refuse every new signing session. A full table now drops
    /// its oldest unsent nonce and keeps accepting sessions.
    #[test]
    fn full_pending_table_drops_the_oldest_session() {
        let (shares, _) = frost::keys::generate_with_dealer(
            3,
            2,
            frost::keys::IdentifierList::Default,
            &mut OsRng,
        )
        .unwrap();
        let share = shares.into_values().next().unwrap();
        let mut signer = VaultSigner::new(
            frost::keys::KeyPackage::try_from(share).unwrap(),
            None,
            ScriptBuf::new(),
            0,
        );
        let session = |i: usize| {
            let mut id = [0u8; 32];
            id[..8].copy_from_slice(&(i as u64).to_le_bytes());
            id
        };
        for i in 0..MAX_PENDING_SESSIONS {
            signer.round1_for_digest(session(i), [9; 32], None).unwrap();
        }
        signer
            .round1_for_digest(session(MAX_PENDING_SESSIONS), [9; 32], None)
            .unwrap();
        assert_eq!(signer.pending.len(), MAX_PENDING_SESSIONS);
        assert!(!signer.pending.contains_key(&session(0)), "the oldest session is dropped");
        assert!(signer.pending.contains_key(&session(1)));
        assert!(signer.pending.contains_key(&session(MAX_PENDING_SESSIONS)));
        assert!(matches!(
            signer.round1_for_digest(session(0), [9; 32], None),
            Err(SignerError::SessionAlreadyUsed)
        ));
    }

    #[test]
    fn threshold_is_required_and_nonce_cannot_be_reused() {
        let (shares, public) = frost::keys::generate_with_dealer(
            3,
            2,
            frost::keys::IdentifierList::Default,
            &mut OsRng,
        )
        .unwrap();
        let mut signers: Vec<_> = shares
            .into_values()
            .map(|share| {
                VaultSigner::new(
                    frost::keys::KeyPackage::try_from(share).unwrap(),
                    None,
                    ScriptBuf::new(),
                    0,
                )
            })
            .collect();
        let digest = [9u8; 32];
        let session = [7u8; 32];
        let mut commitments = BTreeMap::new();
        for signer in signers.iter_mut().take(2) {
            commitments.insert(
                signer.identifier(),
                signer.round1_for_digest(session, digest, None).unwrap(),
            );
        }
        let package = signing_package(commitments, digest);
        let mut signature_shares = BTreeMap::new();
        for signer in signers.iter_mut().take(2) {
            signature_shares.insert(
                signer.identifier(),
                signer.round2(session, &package).unwrap(),
            );
            assert!(matches!(
                signer.round2(session, &package),
                Err(SignerError::UnknownSession)
            ));
        }
        assert!(aggregate_taproot_signature(&package, &signature_shares, &public, None).is_ok());
        let signature =
            aggregate_taproot_signature(&package, &signature_shares, &public, None).unwrap();
        assert_eq!(serialize_taproot_signature(&signature).unwrap().len(), 64);
        let only_one = signature_shares.into_iter().take(1).collect();
        assert!(aggregate_taproot_signature(&package, &only_one, &public, None).is_err());
    }

    #[test]
    fn signer_derives_digest_and_rejects_excessive_fee() {
        let vault = ScriptBuf::from_bytes(vec![0x51]);
        let prevout = TxOut {
            value: Amount::from_sat(10_000),
            script_pubkey: vault.clone(),
        };
        let tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint {
                    txid: Txid::from_byte_array([1; 32]),
                    vout: 0,
                },
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(9_000),
                script_pubkey: ScriptBuf::from_bytes(vec![0x51]),
            }],
        };
        let mut policy = InputSigningPolicy::pooled(
            bitcoin::consensus::serialize(&tx),
            vec![prevout],
            0,
            vault,
            1_000,
        );
        assert!(authorize_key_spend(&policy).is_ok());
        let (shares, _) = frost::keys::generate_with_dealer(
            2,
            2,
            frost::keys::IdentifierList::Default,
            &mut OsRng,
        )
        .unwrap();
        let key = frost::keys::KeyPackage::try_from(shares.into_values().next().unwrap()).unwrap();
        let mut signer = VaultSigner::new(key, None, policy.vault_script_pubkey.clone(), 999);
        assert!(matches!(
            signer.round1([3; 32], &policy),
            Err(SignerError::InvalidPolicy(_))
        ));
        policy.max_fee_sats = 999;
        assert!(authorize_key_spend(&policy).is_err());
    }

    #[test]
    fn pooled_vault_rejects_hatch_origins() {
        let vault = ScriptBuf::from_bytes(vec![0x51, 0x20]);
        let prevout = TxOut {
            value: Amount::from_sat(10_000),
            script_pubkey: vault.clone(),
        };
        let tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint {
                    txid: Txid::from_byte_array([1; 32]),
                    vout: 0,
                },
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::new(),
            }],
            output: vec![prevout.clone()],
        };
        let mut policy = InputSigningPolicy::pooled(
            bitcoin::consensus::serialize(&tx),
            vec![prevout],
            0,
            vault,
            1_000,
        );
        policy.input_hatch_refunds = vec![Some([2; 32])];
        assert!(authorize_key_spend(&policy).is_err());
    }

    /// A hatch input must never ride along in a pooled batch. `authorize_key_spend`
    /// does not constrain the outputs of a pooled spend — that binding comes from
    /// the daemon's `verify_consensus_batch` — so if a hatch marker on input 0
    /// could put the daemon on the hatch branch while `input_index` pointed at a
    /// pooled input, the whole reserve could be signed away to any address.
    #[test]
    fn mixed_hatch_and_pooled_inputs_are_refused() {
        let internal = {
            let secp = bitcoin::secp256k1::Secp256k1::new();
            let sk = bitcoin::secp256k1::SecretKey::from_slice(&[21u8; 32]).unwrap();
            bitcoin::secp256k1::Keypair::from_secret_key(&secp, &sk)
                .x_only_public_key()
                .0
                .serialize()
        };
        let refund = {
            let secp = bitcoin::secp256k1::Secp256k1::new();
            let sk = bitcoin::secp256k1::SecretKey::from_slice(&[22u8; 32]).unwrap();
            bitcoin::secp256k1::Keypair::from_secret_key(&secp, &sk)
                .x_only_public_key()
                .0
                .serialize()
        };
        let csv = 144u16;
        let pool = ace_defi::bitcoin::pooled_key_path_script_pubkey(&internal).unwrap();
        let hatch = ace_defi::bitcoin::hatch_script_pubkey_parts(&internal, &refund, csv).unwrap();
        let thief = ScriptBuf::from_bytes(
            vec![0x51u8, 0x20]
                .into_iter()
                .chain([0xAAu8; 32])
                .collect::<Vec<u8>>(),
        );
        let input = |n: u8| TxIn {
            previous_output: OutPoint {
                txid: Txid::from_byte_array([n; 32]),
                vout: 0,
            },
            script_sig: ScriptBuf::new(),
            sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
            witness: Witness::new(),
        };
        let tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![input(1), input(2)],
            output: vec![TxOut {
                value: Amount::from_sat(9_999_500),
                script_pubkey: thief,
            }],
        };
        let mut policy = InputSigningPolicy {
            canonical_unsigned_transaction: bitcoin::consensus::serialize(&tx),
            prevouts: vec![
                TxOut {
                    value: Amount::from_sat(50_000),
                    script_pubkey: hatch,
                },
                TxOut {
                    value: Amount::from_sat(9_950_000),
                    script_pubkey: pool.clone(),
                },
            ],
            // Sign the *pooled* input while input 0 carries the hatch marker.
            input_index: 1,
            vault_script_pubkey: pool,
            max_fee_sats: 1_000,
            taproot_internal_key: internal,
            reclaim_csv_delta: csv,
            input_hatch_refunds: vec![Some(refund), None],
        };
        assert!(
            authorize_key_spend(&policy).is_err(),
            "signer authorized a pooled-reserve spend to an arbitrary output"
        );
        // The same refusal must hold when the hatch input is the one being signed.
        policy.input_index = 0;
        assert!(authorize_key_spend(&policy).is_err());
    }

    #[test]
    fn hatch_key_path_uses_per_deposit_merkle_tweak() {
        use bitcoin::secp256k1::Secp256k1;
        use bitcoin::XOnlyPublicKey;

        let (shares, public) = frost::keys::generate_with_dealer(
            2,
            2,
            frost::keys::IdentifierList::Default,
            &mut OsRng,
        )
        .unwrap();
        let vk = public.verifying_key().serialize().expect("vk");
        let internal: [u8; 32] = if vk.len() == 32 {
            vk.try_into().unwrap()
        } else if vk.len() == 33 {
            vk[1..].try_into().unwrap()
        } else {
            panic!("unexpected frost verifying key length {}", vk.len());
        };
        let _ = XOnlyPublicKey::from_slice(&internal).expect("frost key is x-only");
        let csv = 144u16;
        let refund = {
            let secp = Secp256k1::new();
            let sk = bitcoin::secp256k1::SecretKey::from_slice(&[22u8; 32]).unwrap();
            bitcoin::secp256k1::Keypair::from_secret_key(&secp, &sk)
                .x_only_public_key()
                .0
                .serialize()
        };
        let hatch_spk =
            ace_defi::bitcoin::hatch_script_pubkey_parts(&internal, &refund, csv).unwrap();
        let pool = ace_defi::bitcoin::pooled_key_path_script_pubkey(&internal).unwrap();
        let hatch_value = Amount::from_sat(50_000);
        let prevout = TxOut {
            value: hatch_value,
            script_pubkey: hatch_spk,
        };
        let tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint {
                    txid: Txid::from_byte_array([9; 32]),
                    vout: 0,
                },
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: hatch_value,
                script_pubkey: pool.clone(),
            }],
        };
        let policy = InputSigningPolicy {
            canonical_unsigned_transaction: bitcoin::consensus::serialize(&tx),
            prevouts: vec![prevout],
            input_index: 0,
            vault_script_pubkey: pool,
            max_fee_sats: 1_000,
            taproot_internal_key: internal,
            reclaim_csv_delta: csv,
            input_hatch_refunds: vec![Some(refund)],
        };
        let digest = authorize_key_spend(&policy).unwrap();
        let tweak = frost_merkle_tweak(&policy).unwrap();
        assert!(tweak.is_some());
        let mut signers: Vec<_> = shares
            .into_values()
            .map(|share| {
                VaultSigner::with_hatch(
                    frost::keys::KeyPackage::try_from(share).unwrap(),
                    None,
                    policy.vault_script_pubkey.clone(),
                    internal,
                    csv,
                    1_000,
                    Box::<MemorySessionJournal>::default(),
                )
            })
            .collect();
        let session = [4u8; 32];
        let mut commitments = BTreeMap::new();
        for signer in signers.iter_mut() {
            commitments.insert(
                signer.identifier(),
                signer.round1(session, &policy).unwrap(),
            );
        }
        let package = signing_package(commitments, digest);
        let mut signature_shares = BTreeMap::new();
        for signer in signers.iter_mut() {
            signature_shares.insert(
                signer.identifier(),
                signer.round2(session, &package).unwrap(),
            );
        }
        assert!(aggregate_taproot_signature(
            &package,
            &signature_shares,
            &public,
            tweak.as_deref()
        )
        .is_ok());
    }

    #[test]
    fn three_party_dkg_produces_one_group_key_without_a_dealer() {
        let mut round1_secrets = BTreeMap::new();
        let mut received_round1: BTreeMap<_, BTreeMap<_, _>> = BTreeMap::new();
        for index in 1u16..=3 {
            let id = frost::Identifier::try_from(index).unwrap();
            let (secret, package) = frost::keys::dkg::part1(id, 3, 2, &mut OsRng).unwrap();
            round1_secrets.insert(id, secret);
            for receiver in 1u16..=3 {
                let receiver = frost::Identifier::try_from(receiver).unwrap();
                if receiver != id {
                    received_round1
                        .entry(receiver)
                        .or_default()
                        .insert(id, package.clone());
                }
            }
        }
        let mut round2_secrets = BTreeMap::new();
        let mut received_round2: BTreeMap<_, BTreeMap<_, _>> = BTreeMap::new();
        for index in 1u16..=3 {
            let id = frost::Identifier::try_from(index).unwrap();
            let (secret, packages) =
                frost::keys::dkg::part2(round1_secrets.remove(&id).unwrap(), &received_round1[&id])
                    .unwrap();
            round2_secrets.insert(id, secret);
            for (receiver, package) in packages {
                received_round2
                    .entry(receiver)
                    .or_default()
                    .insert(id, package);
            }
        }
        let mut group_key = None;
        for index in 1u16..=3 {
            let id = frost::Identifier::try_from(index).unwrap();
            let (key, _) = frost::keys::dkg::part3(
                &round2_secrets[&id],
                &received_round1[&id],
                &received_round2[&id],
            )
            .unwrap();
            if let Some(expected) = group_key {
                assert_eq!(expected, *key.verifying_key());
            }
            group_key = Some(*key.verifying_key());
        }
    }
}
