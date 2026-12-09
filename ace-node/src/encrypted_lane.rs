//! The encrypted lane on the node: committees, the encrypted mempool's
//! admission checks, and decryption responses.
//!
//! It also holds the block-level rules that need no node state:
//! checking and assembling the resolution, the execution order,
//! inclusion processing and the inner-payload whitelist. The node
//! runs them in its block execution function.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Arc, OnceLock};

use ace_mempool::pool::EnvelopeLimits;
use ace_mempool::Mempool;
use ace_model::account::{Account, AccountId};
use ace_model::block_store::{BlockStore, CommitteeStore};
use ace_model::sharded_state::ShardedState;
use ace_model::state_tree::StateTree;
use ace_p2p::messages::{CommitCertificate, MevAceNetworkMessage, NetworkMessage};
use ace_rpc::encrypted_lane::{EncryptedLaneProvider, EncryptedTxStatus, EnvelopeOutcome};
use ace_rpc::methods::TxReceiptStore;
use ace_rpc::error::RpcError;
use ace_runtime::crypto::sig_algo::{self, LocalSigningKey, SignatureAlgorithm, TaggedPubkey, TaggedSignature};
use ace_runtime::types::block::{
    Block, BlockHeader, DecryptionResponse, EncryptedEnvelope, EncryptedLaneResolution, EnvelopeVerdict, MevAceSignature,
};
use parking_lot::{Mutex, RwLock};
use tokio::sync::mpsc;
use zeroize::Zeroizing;

use crate::genesis::MevAceEncryptedParams;

/// How long a committee stays retrievable by root after it was last in force:
/// the wallet checkpoint's maximum age (`wallet_checkpoint_max_age`).
/// Committees are kept in the block database.
pub const COMMITTEE_RETENTION_MS: u64 = 7 * 24 * 60 * 60 * 1000;

/// Encoding of a committee in the [`CommitteeStore`]: `n` (u8), then per member in position
/// order `id_com ‖ u32 len ‖ signing_pubkey ‖ ek ‖ key_period` (big-endian integers).
fn encode_committee(committee: &ace_te::Committee) -> Vec<u8> {
    let mut out = vec![committee.n() as u8];
    for m in committee.members() {
        out.extend_from_slice(&m.id_com);
        out.extend_from_slice(&(m.signing_pubkey.len() as u32).to_be_bytes());
        out.extend_from_slice(&m.signing_pubkey);
        out.extend_from_slice(&m.ek);
        out.extend_from_slice(&m.key_period.to_be_bytes());
    }
    out
}

/// Inverse of [`encode_committee`]; `None` unless the bytes decode to a committee whose root is `root`.
fn decode_committee(genesis_hash: [u8; 32], chain_id: u32, root: &[u8; 32], bytes: &[u8]) -> Option<ace_te::Committee> {
    fn take<'a>(bytes: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
        let (head, rest) = (bytes.get(..n)?, bytes.get(n..)?);
        *bytes = rest;
        Some(head)
    }
    let mut rest = bytes;
    let n = take(&mut rest, 1)?[0];
    let mut members = Vec::with_capacity(usize::from(n));
    for _ in 0..n {
        let id_com = take(&mut rest, 32)?.try_into().ok()?;
        let len = u32::from_be_bytes(take(&mut rest, 4)?.try_into().ok()?) as usize;
        let signing_pubkey = take(&mut rest, len)?.to_vec();
        let ek = take(&mut rest, ace_te::EK_LEN)?.try_into().ok()?;
        let key_period = u64::from_be_bytes(take(&mut rest, 8)?.try_into().ok()?);
        members.push(ace_te::Member { id_com, signing_pubkey, ek, key_period });
    }
    if !rest.is_empty() {
        return None;
    }
    let committee = ace_te::Committee::new(genesis_hash, chain_id, members).ok()?;
    (committee.root() == *root).then_some(committee)
}

/// Parse `validator_kem_root`: the 32-byte ACE-GF REV32 identity root, as 64 hex
/// digits, from which this validator's ML-KEM keys derive. A validator needs it when genesis has
/// `mev_ace_encrypted`.
pub fn parse_validator_kem_root(hex_root: Option<&str>) -> anyhow::Result<Zeroizing<[u8; 32]>> {
    let hex_root = hex_root.ok_or_else(|| {
        anyhow::anyhow!(
            "genesis enables mev_ace_encrypted: a validator needs validator_kem_root \
             (config file, --validator-kem-root or ACE_VALIDATOR_KEM_ROOT)"
        )
    })?;
    let bytes = Zeroizing::new(
        hex::decode(hex_root).map_err(|e| anyhow::anyhow!("invalid validator_kem_root hex: {e}"))?,
    );
    let mut root = Zeroizing::new([0u8; 32]);
    if bytes.len() != root.len() {
        anyhow::bail!("validator_kem_root must be 32 bytes, got {}", bytes.len());
    }
    root.copy_from_slice(&bytes);
    Ok(root)
}

/// Inclusion fee of an envelope: `TX_FEE + encrypted_byte_fee ×
/// encoded bytes + gas_limit(size_bucket) × EVM_GAS_PRICE`, the last term
/// being the execution fee of the bucket's gas cap. The mempool reserves it
/// and inclusion charges it. `None` for an undefined bucket.
pub fn envelope_inclusion_fee(params: &MevAceEncryptedParams, envelope: &EncryptedEnvelope) -> Option<u64> {
    let bucket = params
        .size_buckets
        .get(usize::from(envelope.envelope.header.size_bucket))?;
    Some(
        ace_consensus::rewards::TX_FEE
            .saturating_add(params.encrypted_byte_fee.saturating_mul(envelope.encoded_len() as u64))
            .saturating_add(bucket.gas_limit.saturating_mul(ace_n_vm::evm::engine::EVM_GAS_PRICE)),
    )
}

/// Gas cap of the envelope's size bucket. `None` for an
/// undefined bucket.
pub fn bucket_gas_cap(params: &MevAceEncryptedParams, envelope: &EncryptedEnvelope) -> Option<u64> {
    params
        .size_buckets
        .get(usize::from(envelope.envelope.header.size_bucket))
        .map(|bucket| bucket.gas_limit)
}

/// The encrypted-lane record of the last executed block: its slot, its timestamp and the `env_hash` of each of its
/// envelopes in block order, everything the next block needs to compute its
/// committee `CR(N+1)` and to know which envelopes it must resolve. Block
/// execution writes it to the storage of a system account that has an
/// account entry, so `state_root` commits it; writing it also refreshes the
/// account, which therefore never expires. The envelope bodies come from the
/// block itself ([`Self::envelopes_from`]), which every node holds: a node
/// that state-synced to the block stored it as the snapshot anchor, whose
/// `mev_ace_material_hash` binds the bodies. The state before the first block
/// holds no record; [`Self::read`] then gives the genesis state's: slot 0,
/// the genesis time and no envelopes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaneRecord {
    pub slot: u64,
    pub timestamp_ms: u64,
    pub env_hashes: Vec<[u8; 32]>,
}

impl LaneRecord {
    /// The system account whose storage holds the record.
    pub fn account() -> AccountId {
        use sha2::{Digest, Sha256};
        AccountId(Sha256::digest(b"ace:te:lane-record:v1").into())
    }

    /// Storage slot `index`: 0 holds `u64(slot) ‖ u64(timestamp_ms) ‖ u32(B)`
    /// zero-padded, `1..=B` the envelope hashes.
    fn slot_key(index: u64) -> [u8; 32] {
        use sha2::{Digest, Sha256};
        Sha256::digest([&b"ace:te:lane-record:slot:v1"[..], &index.to_be_bytes()].concat()).into()
    }

    fn count_of(header: &[u8; 32]) -> u64 {
        u64::from(u32::from_be_bytes(header[16..20].try_into().expect("4 bytes")))
    }

    /// The record of the block `state` was left by, or the genesis state's
    /// when no block has run (see the type's documentation).
    pub fn read(state: &StateTree, genesis_time_ms: u64) -> Self {
        let account = Self::account();
        let header = state.get_storage(&account, &Self::slot_key(0));
        if header == [0u8; 32] {
            return Self {
                slot: 0,
                timestamp_ms: genesis_time_ms,
                env_hashes: Vec::new(),
            };
        }
        Self {
            slot: u64::from_be_bytes(header[..8].try_into().expect("8 bytes")),
            timestamp_ms: u64::from_be_bytes(header[8..16].try_into().expect("8 bytes")),
            env_hashes: (1..=Self::count_of(&header))
                .map(|index| state.get_storage(&account, &Self::slot_key(index)))
                .collect(),
        }
    }

    /// Replace the stored record with this one, clearing the hashes of a
    /// longer previous record, and refresh the record's account (creating it
    /// before the first block) so that its storage is in `state_root`.
    pub fn write(&self, state: &mut StateTree) {
        let account = Self::account();
        if state.get(&account).is_none() {
            state.insert(Account::new(account));
        }
        if let Some(entry) = state.get_mut(&account) {
            entry.last_touched_slot = self.slot;
        }
        let old_count = Self::count_of(&state.get_storage(&account, &Self::slot_key(0)));
        for (index, hash) in (1u64..).zip(&self.env_hashes) {
            state.set_storage(&account, Self::slot_key(index), *hash);
        }
        for index in self.env_hashes.len() as u64 + 1..=old_count {
            state.set_storage(&account, Self::slot_key(index), [0u8; 32]);
        }
        let mut header = [0u8; 32];
        header[..8].copy_from_slice(&self.slot.to_be_bytes());
        header[8..16].copy_from_slice(&self.timestamp_ms.to_be_bytes());
        header[16..20].copy_from_slice(&(self.env_hashes.len() as u32).to_be_bytes());
        state.set_storage(&account, Self::slot_key(0), header);
    }

    /// The bodies of the recorded envelopes, in block order, from `block`, the
    /// recorded block as the local block store holds it; `block` is called only
    /// when the record names envelopes. Fails unless the block is held and its
    /// envelopes have exactly the recorded hashes, so a body that is not the
    /// one the state committed to is never used.
    pub fn envelopes_from(&self, block: impl FnOnce() -> Option<Block>) -> Result<Vec<EncryptedEnvelope>, String> {
        if self.env_hashes.is_empty() {
            return Ok(Vec::new());
        }
        let block = block().ok_or_else(|| {
            format!("the block at slot {} with the parent's envelopes is not held", self.slot)
        })?;
        let hashes: Vec<[u8; 32]> = block.encrypted.iter().map(EncryptedEnvelope::env_hash).collect();
        if block.header.slot != self.slot || hashes != self.env_hashes {
            return Err(format!(
                "the envelopes of the held block at slot {} are not the ones the state records",
                self.slot
            ));
        }
        Ok(block.encrypted)
    }
}

/// Whether `envelope.credential` is the payer's signature over the envelope,
/// checked with the payer account's key for the credential's
/// algorithm (Ed25519 or ML-DSA-44).
pub fn envelope_credential_is_valid(state: &ShardedState, envelope: &EncryptedEnvelope) -> bool {
    credential_matches(state.get(&AccountId(envelope.envelope.header.payer)), envelope)
}

/// Whether the envelope's credential is the signature of `account`, its payer.
pub fn credential_matches(account: Option<&Account>, envelope: &EncryptedEnvelope) -> bool {
    account.is_some_and(|account| {
        ace_mempool::pool::envelope_credential_matches(account, envelope)
    })
}

/// Whether `payload` may run as the inner transaction of an envelope with
/// `nonce`: the payload of a native transfer,
/// without a signature, whose nonce field equals the envelope nonce; or the
/// canonical unsigned EVM call `0x10 ‖ to(20) ‖ value(u64 LE) ‖
/// gas_limit(u64 LE) ‖ data`, which has no nonce field.
/// Everything else is outside the whitelist and judged `Invalid`: atomic
/// batches, nested envelopes, `RegisterKemKey` (0x6A), governance and
/// validator operations, evidence transactions, EVM contract creation
/// (`0x11`), the EVM simple transfer (`0x12`) and every other system
/// payload. ZK-ACE and external raw transactions cannot be expressed as an
/// inner payload at all.
pub fn inner_payload_allowed(payload: &[u8], nonce: u64) -> bool {
    if payload.first() == Some(&ace_n_vm::evm::OP_EVM_CALL) {
        return payload.len() >= 1 + 20 + 8 + 8;
    }
    match ace_engine::executor::TransactionOp::decode(payload) {
        Ok(ace_engine::executor::TransactionOp::Transfer { nonce: n, .. }) => n == nonce,
        _ => false,
    }
}

/// Whether `response` carries the ML-DSA-44 signature of the member at its
/// position in `committee`.
fn response_signed_by_committee(committee: &ace_te::Committee, response: &DecryptionResponse) -> bool {
    let Some(member) = usize::from(response.position)
        .checked_sub(1)
        .and_then(|i| committee.members().get(i))
    else {
        return false;
    };
    let signature = TaggedSignature {
        algorithm: SignatureAlgorithm::MlDsa44,
        bytes: response.signature.as_bytes().to_vec(),
    };
    sig_algo::verify_signature(
        &TaggedPubkey::ml_dsa_44(member.signing_pubkey.clone()),
        &response.signing_message(),
        &signature,
    )
}

/// A verdict of block N+1 for one envelope of block N, checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CheckedVerdict {
    /// `Valid(k)` with the inner payload to execute.
    Valid { k: [u8; 32], payload: Vec<u8> },
    Invalid,
    Undecryptable,
}

/// Inputs that determine the outcome of [`check_resolution`]: `CR(N)`'s
/// root, the parent's height and hash, and the material hash of the
/// resolution over the parent's envelopes.
type ResolutionKey = ([u8; 32], u64, [u8; 32], [u8; 32]);

/// The resolution [`check_resolution`] verified last and its verdicts. The
/// proposer's builds and every validation of the same block N+1 check the
/// same resolution, and each check re-encapsulates `B_N × n` entries; the
/// result is a function of the key alone, so it is verified once.
/// A node has one: its [`crate::governance::RuntimeGovernance`] holds it, and
/// the preview copies of that governance share it.
#[derive(Default)]
pub struct VerifiedResolution(Mutex<Option<(ResolutionKey, Vec<CheckedVerdict>)>>);

/// Check `resolution`, the verdicts block N+1 carries for the envelopes of
/// its parent, block N at `parent_height` with `parent_hash`, against
/// `committee`, which is `CR(N)`. Every envelope has a verdict;
/// the response set `R` is empty unless a verdict is `Undecryptable`, and
/// then each of its responses names block N, has one item per envelope,
/// comes from a distinct position and carries that member's
/// signature. An envelope's payload must pass [`inner_payload_allowed`] at
/// `parent_height`. Any failure makes the block invalid. A
/// verified resolution is reused from `verified`.
pub fn check_resolution(
    verified: &VerifiedResolution,
    committee: &ace_te::Committee,
    parent_height: u64,
    parent_hash: &[u8; 32],
    envelopes: &[EncryptedEnvelope],
    resolution: &EncryptedLaneResolution,
) -> Result<Vec<CheckedVerdict>, String> {
    let key = (committee.root(), parent_height, *parent_hash, resolution.material_hash(envelopes));
    if let Some((cached, verdicts)) = verified.0.lock().as_ref() {
        if *cached == key {
            return Ok(verdicts.clone());
        }
    }
    let verdicts = verify_resolution(committee, parent_height, parent_hash, envelopes, resolution)?;
    *verified.0.lock() = Some((key, verdicts.clone()));
    Ok(verdicts)
}

fn verify_resolution(
    committee: &ace_te::Committee,
    parent_height: u64,
    parent_hash: &[u8; 32],
    envelopes: &[EncryptedEnvelope],
    resolution: &EncryptedLaneResolution,
) -> Result<Vec<CheckedVerdict>, String> {
    let inner_ok = |env: &EncryptedEnvelope, payload: &[u8]| {
        inner_payload_allowed(payload, env.envelope.header.nonce)
    };
    if resolution.verdicts.len() != envelopes.len() {
        return Err(format!(
            "the block carries {} verdicts for the {} envelopes of its parent",
            resolution.verdicts.len(),
            envelopes.len()
        ));
    }
    let any_undecryptable = resolution
        .verdicts
        .iter()
        .any(|v| matches!(v, EnvelopeVerdict::Undecryptable));
    if !any_undecryptable && !resolution.responses.is_empty() {
        return Err("the response set must be empty without an Undecryptable verdict".into());
    }
    let mut positions = BTreeSet::new();
    for response in &resolution.responses {
        if response.chain_id != committee.chain_id()
            || response.height != parent_height
            || response.block_hash != *parent_hash
            || response.items.len() != envelopes.len()
        {
            return Err("a response does not answer the parent block".into());
        }
        if !positions.insert(response.position) {
            return Err(format!("two responses for position {}", response.position));
        }
        if !response_signed_by_committee(committee, response) {
            return Err(format!(
                "the response for position {} is not signed by that member",
                response.position
            ));
        }
    }
    envelopes
        .iter()
        .zip(&resolution.verdicts)
        .enumerate()
        .map(|(i, (env, verdict))| match verdict {
            EnvelopeVerdict::Valid { k } => {
                ace_te::check_valid(committee, &env.envelope, k, |p| inner_ok(env, p))
                    .map(|payload| CheckedVerdict::Valid { k: *k, payload })
                    .map_err(|reject| format!("envelope {i}: Valid verdict rejected: {reject:?}"))
            }
            EnvelopeVerdict::Invalid { shares } => {
                if ace_te::check_invalid(committee, &env.envelope, shares, |p| inner_ok(env, p)) {
                    Ok(CheckedVerdict::Invalid)
                } else {
                    Err(format!("envelope {i}: Invalid verdict rejected"))
                }
            }
            EnvelopeVerdict::Undecryptable => {
                let answers: Vec<(u8, ace_te::ShareItem)> = resolution
                    .responses
                    .iter()
                    .map(|r| (r.position, r.items[i]))
                    .collect();
                if ace_te::check_undecryptable(committee, &env.envelope, &answers) {
                    Ok(CheckedVerdict::Undecryptable)
                } else {
                    Err(format!("envelope {i}: Undecryptable verdict rejected"))
                }
            }
        })
        .collect()
}

/// The proposer's resolution for the envelopes of the parent block from the
/// verified responses it holds, one per position:
/// `ace_te::resolve` for each envelope, and the responses as the shared set
/// `R` when a verdict is `Undecryptable`, otherwise an empty `R`. Fails while
/// some envelope has fewer than `t` valid shares and no quorum of responses.
pub fn assemble_resolution(
    committee: &ace_te::Committee,
    envelopes: &[EncryptedEnvelope],
    responses: &[DecryptionResponse],
    inner_ok: impl Fn(&EncryptedEnvelope, &[u8]) -> bool,
) -> Result<EncryptedLaneResolution, String> {
    let mut by_position: BTreeMap<u8, DecryptionResponse> = BTreeMap::new();
    for response in responses.iter().filter(|r| r.items.len() == envelopes.len()) {
        by_position.entry(response.position).or_insert_with(|| response.clone());
    }
    let responses: Vec<DecryptionResponse> = by_position.into_values().collect();
    let mut verdicts = Vec::with_capacity(envelopes.len());
    for (i, env) in envelopes.iter().enumerate() {
        let answers: Vec<(u8, ace_te::ShareItem)> =
            responses.iter().map(|r| (r.position, r.items[i])).collect();
        verdicts.push(
            match ace_te::resolve(committee, &env.envelope, &answers, |p| inner_ok(env, p)) {
                Some(ace_te::Verdict::Valid { k, .. }) => EnvelopeVerdict::Valid { k },
                Some(ace_te::Verdict::Invalid { shares }) => EnvelopeVerdict::Invalid { shares },
                Some(ace_te::Verdict::Undecryptable) => EnvelopeVerdict::Undecryptable,
                None => {
                    return Err(format!(
                        "envelope {i} has fewer than t shares and no quorum of responses yet"
                    ))
                }
            },
        );
    }
    let any_undecryptable = verdicts
        .iter()
        .any(|v| matches!(v, EnvelopeVerdict::Undecryptable));
    Ok(EncryptedLaneResolution {
        verdicts,
        responses: if any_undecryptable { responses } else { Vec::new() },
    })
}

/// `seed_N` of block N at `height`: over the `k` of its Valid
/// envelopes, in ascending `env_hash` order whatever their order in the block.
pub fn ordering_seed_of(height: u64, envelopes: &[EncryptedEnvelope], verdicts: &[CheckedVerdict]) -> [u8; 32] {
    let valid: Vec<([u8; 32], [u8; 32])> = envelopes
        .iter()
        .zip(verdicts)
        .filter_map(|(env, verdict)| match verdict {
            CheckedVerdict::Valid { k, .. } => Some((env.env_hash(), *k)),
            _ => None,
        })
        .collect();
    ace_te::ordering_seed(height, &valid)
}

/// Indices of block N's Valid envelopes in execution order:
/// `ace_te::execution_order` under `seed_N`, so one payer's envelopes run
/// consecutively by nonce.
pub fn valid_execution_order(height: u64, envelopes: &[EncryptedEnvelope], verdicts: &[CheckedVerdict]) -> Vec<usize> {
    let seed = ordering_seed_of(height, envelopes, verdicts);
    let valid: Vec<usize> = verdicts
        .iter()
        .enumerate()
        .filter(|(_, v)| matches!(v, CheckedVerdict::Valid { .. }))
        .map(|(i, _)| i)
        .collect();
    let keys: Vec<([u8; 32], u64)> = valid
        .iter()
        .map(|&i| (envelopes[i].envelope.header.payer, envelopes[i].envelope.header.nonce))
        .collect();
    ace_te::execution_order(&seed, &keys)
        .into_iter()
        .map(|j| valid[j])
        .collect()
}

/// Inclusion processing of block N's envelopes, in block
/// order on the state after the parent's decrypted transactions ran: each
/// envelope fits `committee` (`CR(N)`: `chain_id`, `committee_root`, entry
/// count, bucket, body length), its credential is the payer's signature, its
/// nonce is the payer's account nonce and the payer can pay the inclusion
/// fee. The fee is charged and the nonce consumed here, whatever the
/// envelope's later verdict. Any failure makes the block invalid. Returns the
/// fees charged.
pub fn include_envelopes(
    state: &mut StateTree,
    committee: &ace_te::Committee,
    params: &MevAceEncryptedParams,
    envelopes: &[EncryptedEnvelope],
    slot: u64,
) -> Result<u64, String> {
    let mut fees = 0u64;
    for (i, env) in envelopes.iter().enumerate() {
        ace_te::check_envelope(committee, &env.envelope).map_err(|e| format!("envelope {i}: {e}"))?;
        let fee = envelope_inclusion_fee(params, env)
            .ok_or_else(|| format!("envelope {i}: size bucket is not defined"))?;
        let payer = AccountId(env.envelope.header.payer);
        if !credential_matches(state.get(&payer), env) {
            return Err(format!("envelope {i}: credential is not the payer's signature"));
        }
        let account = state
            .get_mut(&payer)
            .ok_or_else(|| format!("envelope {i}: payer account not found"))?;
        if account.nonce != env.envelope.header.nonce {
            return Err(format!(
                "envelope {i}: nonce {} is not the payer's nonce {}",
                env.envelope.header.nonce, account.nonce
            ));
        }
        if account.balance < fee {
            return Err(format!(
                "envelope {i}: payer balance {} cannot pay the inclusion fee {fee}",
                account.balance
            ));
        }
        account.balance -= fee;
        account.nonce = account
            .nonce
            .checked_add(1)
            .ok_or_else(|| format!("envelope {i}: payer nonce overflows"))?;
        account.last_touched_slot = slot;
        fees = fees.saturating_add(fee);
    }
    Ok(fees)
}

/// What the proposer of the block after `parent` takes from the lane: the
/// cached responses for the parent's envelopes and the encrypted mempool's
/// envelopes in admission order, each payer's in nonce order.
#[derive(Default)]
pub struct LaneProposalInputs {
    pub responses: Vec<DecryptionResponse>,
    pub envelopes: Vec<EncryptedEnvelope>,
}

/// This validator's ACE-GF identity roots (REV32) its ML-KEM keys derive from:
/// `validator_kem_root` for the key periods before
/// `next.0`, and while a rotation is under way `validator_kem_root_next` for
/// the key periods from `next.0` on. A committee entry's
/// `key_period` selects the root ([`Self::for_period`]).
pub struct KemRoots {
    pub current: Zeroizing<[u8; 32]>,
    pub next: Option<(u64, Zeroizing<[u8; 32]>)>,
}

impl std::fmt::Debug for KemRoots {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KemRoots")
            .field("next_period", &self.next.as_ref().map(|(period, _)| period))
            .finish_non_exhaustive()
    }
}

impl KemRoots {
    /// The root of the keys registered for `key_period`.
    pub fn for_period(&self, key_period: u64) -> &[u8; 32] {
        match &self.next {
            Some((from, root)) if key_period >= *from => root,
            _ => &self.current,
        }
    }
}

/// Parse the configured roots: `validator_kem_root`,
/// and optionally `validator_kem_root_next` with
/// `validator_kem_root_next_period`, the first key period it serves; the two
/// are set together.
pub fn parse_validator_kem_roots(
    current: Option<&str>,
    next: Option<&str>,
    next_period: Option<u64>,
) -> anyhow::Result<KemRoots> {
    let current = parse_validator_kem_root(current)?;
    let next = match (next, next_period) {
        (None, None) => None,
        (Some(root), Some(period)) => Some((
            period,
            parse_validator_kem_root(Some(root))
                .map_err(|e| anyhow::anyhow!("validator_kem_root_next: {e}"))?,
        )),
        _ => anyhow::bail!(
            "validator_kem_root_next and validator_kem_root_next_period must be set together \
             (config file, --validator-kem-root-next/--validator-kem-root-next-period or \
             ACE_VALIDATOR_KEM_ROOT_NEXT/ACE_VALIDATOR_KEM_ROOT_NEXT_PERIOD)"
        ),
    };
    Ok(KemRoots { current, next })
}

/// This validator's committee identity: its consensus key, which signs its
/// responses, and the ACE-GF identity roots its ML-KEM keys derive from.
pub struct LaneMember {
    pub id_com: [u8; 32],
    pub signing_key: LocalSigningKey,
    pub kem_roots: KemRoots,
}

/// A committed block's envelopes, kept until the next block is noted.
struct CommittedEnvelopes {
    height: u64,
    block_hash: [u8; 32],
    /// `CR(N)`: the committee the envelopes were encrypted to.
    committee: ace_te::Committee,
    envelopes: Vec<EncryptedEnvelope>,
    /// Verified responses of the committee, one per position.
    responses: BTreeMap<u8, DecryptionResponse>,
}

/// An envelope the lane saw in a noted block, for `ace_getEncryptedTxStatus`.
/// It is kept in the block database ([`CommitteeStore::put_envelope_record`])
/// for [`COMMITTEE_RETENTION_MS`], so the status survives a restart.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct EnvelopeRecord {
    included_height: u64,
    included_ms: u64,
    /// Height of the block that carried its verdict, and the verdict.
    resolved: Option<(u64, EnvelopeOutcome)>,
}

impl EnvelopeRecord {
    /// `u64 included_height ‖ u64 included_ms ‖ u8 verdict ‖ u64
    /// resolved_height` (big-endian), the verdict 0 while unresolved, then 1
    /// Valid, 2 Invalid, 3 Undecryptable.
    fn encode(&self) -> Vec<u8> {
        let (verdict, resolved_height) = match self.resolved {
            None => (0u8, 0u64),
            Some((height, EnvelopeOutcome::Valid)) => (1, height),
            Some((height, EnvelopeOutcome::Invalid)) => (2, height),
            Some((height, EnvelopeOutcome::Undecryptable)) => (3, height),
        };
        let mut out = Vec::with_capacity(25);
        out.extend_from_slice(&self.included_height.to_be_bytes());
        out.extend_from_slice(&self.included_ms.to_be_bytes());
        out.push(verdict);
        out.extend_from_slice(&resolved_height.to_be_bytes());
        out
    }

    fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != 25 {
            return None;
        }
        let u64_at = |at: usize| u64::from_be_bytes(bytes[at..at + 8].try_into().expect("8 bytes"));
        let resolved_height = u64_at(17);
        let resolved = match bytes[16] {
            0 => None,
            1 => Some((resolved_height, EnvelopeOutcome::Valid)),
            2 => Some((resolved_height, EnvelopeOutcome::Invalid)),
            3 => Some((resolved_height, EnvelopeOutcome::Undecryptable)),
            _ => return None,
        };
        Some(Self {
            included_height: u64_at(0),
            included_ms: u64_at(8),
            resolved,
        })
    }
}

/// A response for a block after the noted one, received before that block
/// was noted, with the root of the committee its signature was
/// checked against.
struct EarlyResponse {
    committee_root: [u8; 32],
    response: DecryptionResponse,
}

struct LaneInner {
    /// The committee for the next block: the tip's `next_committee_root`.
    current: Option<ace_te::Committee>,
    committed: Option<CommittedEnvelopes>,
    /// This validator's response for `committed`.
    own_response: Option<DecryptionResponse>,
    /// Height and hash of the last noted block.
    noted: Option<(u64, [u8; 32])>,
    /// Responses for the block after the noted one, at most one per position
    /// of `current` and signed by that member, taken once the block is noted.
    early: BTreeMap<u8, EarlyResponse>,
    /// The consensus `(height, round)` of this node in which `own_response`
    /// was last given out for broadcast ([`EncryptedLane::send_response`]).
    sent: Option<(u64, u32)>,
    /// The `(block_hash, round)` this node last sent a request for.
    requested: Option<([u8; 32], u32)>,
}

/// Whether `cert` carries precommits for its block from more than 2/3 of
/// `committee`, `CR(N)` of the block it names: each counted precommit names
/// the certificate's height, round, block and chain, comes from a distinct
/// member and verifies with that member's ML-DSA-44 key. Members have equal
/// voting power when the lane is on, so counting members is the
/// consensus quorum. A certificate with more
/// precommits than the committee has members is refused before any signature
/// is checked, so a gossiped certificate cannot make the consensus thread
/// verify an unbounded number of signatures.
fn certificate_has_committee_quorum(committee: &ace_te::Committee, cert: &CommitCertificate) -> bool {
    if cert.precommits.len() > committee.n() || cert.chain_id != committee.chain_id() {
        return false;
    }
    let mut signers = BTreeSet::new();
    for precommit in &cert.precommits {
        if precommit.height != cert.height
            || precommit.round != cert.round
            || precommit.block_hash != cert.block_hash
            || precommit.chain_id != cert.chain_id
            || signers.contains(&precommit.voter)
        {
            continue;
        }
        let Some(member) = committee.position_of(&precommit.voter).map(|p| &committee.members()[usize::from(p) - 1])
        else {
            continue;
        };
        let message = ace_p2p::messages::precommit_sign_message(
            precommit.height,
            precommit.round,
            &cert.block_hash,
            &precommit.voter,
            cert.chain_id,
        );
        if sig_algo::verify_signature(
            &TaggedPubkey::ml_dsa_44(member.signing_pubkey.clone()),
            &message,
            &precommit.signature,
        ) {
            signers.insert(precommit.voter);
        }
    }
    signers.len() >= ace_te::quorum_size(committee.n())
}

/// Node-side encrypted-lane state. Present only when genesis has
/// `mev_ace_encrypted`.
pub struct EncryptedLane {
    genesis_hash: [u8; 32],
    chain_id: u32,
    params: MevAceEncryptedParams,
    mempool: Arc<Mempool>,
    state: Arc<RwLock<ShardedState>>,
    /// Committees by root and the envelope records, in the block database.
    committees: Arc<dyn CommitteeStore>,
    member: OnceLock<LaneMember>,
    /// Queue of gossiped envelopes for the admission thread
    /// ([`Self::start_gossip_admission`]).
    gossip_admission: OnceLock<std::sync::mpsc::Sender<EncryptedEnvelope>>,
    /// Encoded bytes of the envelopes in that queue. The queue holds at most
    /// `max_encrypted_bytes_per_block` of them; further envelopes are dropped
    /// (a bound by count let large envelopes queue gigabytes).
    gossip_admission_bytes: std::sync::atomic::AtomicUsize,
    /// The P2P table gossip intake verifies `DecryptionResponse`s against
    /// ([`Self::publish_response_committees`]).
    response_committees: OnceLock<ace_p2p::service::ResponseCommittees>,
    inner: Mutex<LaneInner>,
}

impl EncryptedLane {
    /// A lane with no committee yet; [`Self::start`] sets it. `committees` is
    /// the block store's [`BlockStore::committee_store`].
    pub fn new(
        genesis_hash: [u8; 32],
        chain_id: u32,
        params: MevAceEncryptedParams,
        mempool: Arc<Mempool>,
        state: Arc<RwLock<ShardedState>>,
        committees: Arc<dyn CommitteeStore>,
    ) -> Self {
        Self {
            genesis_hash,
            chain_id,
            params,
            mempool,
            state,
            committees,
            member: OnceLock::new(),
            gossip_admission: OnceLock::new(),
            gossip_admission_bytes: std::sync::atomic::AtomicUsize::new(0),
            response_committees: OnceLock::new(),
            inner: Mutex::new(LaneInner {
                current: None,
                committed: None,
                own_response: None,
                noted: None,
                early: BTreeMap::new(),
                sent: None,
                requested: None,
            }),
        }
    }

    /// Set the committee for the block after the local tip (`None` before
    /// the first block, when it is the genesis committee). The tip itself is
    /// not marked as noted: the first [`Self::note_block`] after start notes
    /// it with its envelopes, so a restarted validator still answers for the
    /// tip block's envelopes from its stored commit certificate.
    pub fn start(&self, current: Option<ace_te::Committee>) {
        let mut inner = self.inner.lock();
        if let Some(c) = &current {
            self.store_committee(c);
        }
        inner.current = current;
        self.write_response_committees(&inner);
    }

    /// Keep `table` equal to the committees that sign the responses this
    /// lane takes: the committed block's committee at its height and the
    /// current committee at the height after the noted block. Gossip intake
    /// verifies every `DecryptionResponse` against it, the only signature
    /// check of a gossiped response.
    pub fn publish_response_committees(&self, table: ace_p2p::service::ResponseCommittees) {
        if self.response_committees.set(table).is_ok() {
            self.write_response_committees(&self.inner.lock());
        }
    }

    fn write_response_committees(&self, inner: &LaneInner) {
        let Some(table) = self.response_committees.get() else {
            return;
        };
        let keys = |committee: &ace_te::Committee| -> Vec<TaggedPubkey> {
            committee
                .members()
                .iter()
                .map(|member| TaggedPubkey::ml_dsa_44(member.signing_pubkey.clone()))
                .collect()
        };
        let mut committees = HashMap::new();
        if let Some(committed) = &inner.committed {
            committees.insert(committed.height, keys(&committed.committee));
        }
        if let (Some(current), Some((noted, _))) = (&inner.current, inner.noted) {
            committees.insert(noted.saturating_add(1), keys(current));
        }
        *table.write().unwrap_or_else(std::sync::PoisonError::into_inner) = committees;
    }

    /// Admit gossiped envelopes on a thread of their own, in arrival order,
    /// so the credential checks of [`Self::submit_envelope`] do not run on the
    /// consensus thread (M2). [`Self::admit_gossiped_envelope`] queues them.
    pub fn start_gossip_admission(self: &Arc<Self>) {
        let (tx, rx) = std::sync::mpsc::channel::<EncryptedEnvelope>();
        if self.gossip_admission.set(tx).is_err() {
            return;
        }
        let lane = Arc::downgrade(self);
        std::thread::Builder::new()
            .name("envelope-admission".into())
            .spawn(move || {
                while let Ok(envelope) = rx.recv() {
                    let Some(lane) = lane.upgrade() else {
                        return;
                    };
                    lane.gossip_admission_bytes
                        .fetch_sub(envelope.encoded_len(), std::sync::atomic::Ordering::SeqCst);
                    if let Err(error) = lane.submit_envelope(envelope) {
                        tracing::debug!(%error, "Gossiped envelope not admitted");
                    }
                }
            })
            .expect("spawn the envelope admission thread");
    }

    /// Queue a gossiped envelope for the admission thread; dropped while the
    /// queue's bytes would pass `max_encrypted_bytes_per_block` or the thread
    /// is not started.
    pub fn admit_gossiped_envelope(&self, envelope: EncryptedEnvelope) {
        use std::sync::atomic::Ordering::SeqCst;
        match self.gossip_admission.get() {
            Some(tx) => {
                let bytes = envelope.encoded_len();
                let limit = usize::try_from(self.params.max_encrypted_bytes_per_block)
                    .unwrap_or(usize::MAX);
                let reserved = self.gossip_admission_bytes.fetch_update(SeqCst, SeqCst, |queued| {
                    queued.checked_add(bytes).filter(|total| *total <= limit)
                });
                if reserved.is_err() {
                    tracing::debug!("Gossiped envelope dropped: the admission queue is full");
                } else if tx.send(envelope).is_err() {
                    self.gossip_admission_bytes.fetch_sub(bytes, SeqCst);
                }
            }
            None => tracing::debug!("Gossiped envelope dropped: envelope admission is not started"),
        }
    }

    /// Make this node a committee member: it answers for its position in
    /// every committee that contains `member.id_com`. `registered` lists the
    /// keys the governance registry holds for this validator by period. Fails
    /// when a configured root does not derive the key registered for a period
    /// it serves: the key of this validator's entry
    /// in the current committee, and every key registered for a later period.
    /// A misconfigured validator thus does not start and answer every entry
    /// as unavailable.
    pub fn set_member(&self, member: LaneMember, registered: &[(u64, [u8; ace_te::EK_LEN])]) -> anyhow::Result<()> {
        if let Some(committee) = self.inner.lock().current.as_ref() {
            if let Some(position) = committee.position_of(&member.id_com) {
                let entry = &committee.members()[usize::from(position) - 1];
                let later = registered.iter().filter(|(period, _)| *period > entry.key_period);
                for (period, ek) in std::iter::once((entry.key_period, entry.ek)).chain(later.copied()) {
                    let (derived, _) = ace_te::derive_member_keypair(
                        member.kem_roots.for_period(period),
                        &self.genesis_hash,
                        self.chain_id,
                        period,
                    );
                    if derived != ek {
                        anyhow::bail!(
                            "the configured kem root for period {period} does not derive the ML-KEM key \
                             registered for validator {} (validator_kem_root, validator_kem_root_next)",
                            hex::encode(member.id_com),
                        );
                    }
                }
            }
        }
        let _ = self.member.set(member);
        Ok(())
    }

    fn envelope_record(&self, env_hash: &[u8; 32]) -> Option<EnvelopeRecord> {
        match self.committees.get_envelope_record(env_hash) {
            Ok(encoded) => EnvelopeRecord::decode(&encoded?),
            Err(error) => {
                tracing::error!(%error, "Encrypted lane: envelope record not readable");
                None
            }
        }
    }

    fn store_envelope_record(&self, env_hash: &[u8; 32], record: &EnvelopeRecord) {
        if let Err(error) = self
            .committees
            .put_envelope_record(env_hash, record.included_ms, &record.encode())
        {
            tracing::error!(%error, "Encrypted lane: envelope record not stored");
        }
    }

    fn store_committee(&self, committee: &ace_te::Committee) {
        if let Err(error) = self.committees.put_committee(&committee.root(), &encode_committee(committee)) {
            tracing::error!(%error, "Encrypted lane: committee not stored");
        }
    }

    /// Height and hash of the last noted block.
    pub fn noted_tip(&self) -> Option<(u64, [u8; 32])> {
        self.inner.lock().noted
    }

    /// Root of the committee for the next block, the root an envelope must
    /// name to enter the mempool.
    pub fn current_root(&self) -> Option<[u8; 32]> {
        self.inner.lock().current.as_ref().map(ace_te::Committee::root)
    }

    /// Record a block that was committed, synced or replayed, with its
    /// envelopes, its resolution and the committee its execution put in force.
    /// A block that included envelopes left its committee unchanged, so
    /// that committee is also `CR(N)`, the one its envelopes were encrypted to;
    /// no earlier block is needed, which a node that state-synced to the block
    /// does not hold. The verdicts resolve the
    /// envelopes of the previously noted block when it is the parent. Responses
    /// for the block that arrived before it was noted are taken. A
    /// committee change evicts the
    /// mempool envelopes of the old committee; the payers'
    /// reservations are checked against their new balances. Noting a
    /// block never opens an entry: only [`Self::on_commit_certificate`] does.
    pub fn note_block(
        &self,
        header: &BlockHeader,
        block_hash: [u8; 32],
        encrypted: &[EncryptedEnvelope],
        resolution: &EncryptedLaneResolution,
        next_committee: Option<ace_te::Committee>,
    ) {
        let changed = {
            let mut inner = self.inner.lock();
            let resolved: Vec<([u8; 32], EnvelopeOutcome)> = inner
                .committed
                .as_ref()
                .filter(|c| c.block_hash == header.parent_hash)
                .map(|c| {
                    c.envelopes
                        .iter()
                        .zip(&resolution.verdicts)
                        .map(|(env, verdict)| {
                            let outcome = match verdict {
                                EnvelopeVerdict::Valid { .. } => EnvelopeOutcome::Valid,
                                EnvelopeVerdict::Invalid { .. } => EnvelopeOutcome::Invalid,
                                EnvelopeVerdict::Undecryptable => EnvelopeOutcome::Undecryptable,
                            };
                            (env.env_hash(), outcome)
                        })
                        .collect()
                })
                .unwrap_or_default();
            for (hash, outcome) in resolved {
                if let Some(mut record) = self.envelope_record(&hash) {
                    record.resolved = Some((header.slot, outcome));
                    self.store_envelope_record(&hash, &record);
                }
            }
            for env in encrypted {
                self.store_envelope_record(
                    &env.env_hash(),
                    &EnvelopeRecord {
                        included_height: header.slot,
                        included_ms: header.timestamp,
                        resolved: None,
                    },
                );
            }
            // A committee change keeps the new committee in the block database
            // and starts the retention window of the replaced one.
            let old_root = inner.current.as_ref().map(ace_te::Committee::root);
            let changed = old_root != next_committee.as_ref().map(ace_te::Committee::root);
            let cutoff = header.timestamp.saturating_sub(COMMITTEE_RETENTION_MS);
            if changed {
                if let Some(old) = old_root {
                    if let Err(error) = self.committees.mark_replaced(&old, header.timestamp) {
                        tracing::error!(%error, "Encrypted lane: committee replacement not stored");
                    }
                }
                if let Some(c) = &next_committee {
                    self.store_committee(c);
                }
                if let Err(error) = self.committees.prune_replaced_before(cutoff) {
                    tracing::error!(%error, "Encrypted lane: replaced committees not pruned");
                }
            }
            // `CR(N)`, the committee block N's envelopes were encrypted to.
            let block_committee = next_committee.clone();
            inner.current = next_committee;
            if let Err(error) = self.committees.prune_envelope_records_before(cutoff) {
                tracing::error!(%error, "Encrypted lane: envelope records not pruned");
            }
            // Block N+1 is committed: block N's responses are no longer needed.
            inner.own_response = None;
            inner.noted = Some((header.slot, block_hash));
            let (later, early): (BTreeMap<u8, EarlyResponse>, BTreeMap<u8, EarlyResponse>) =
                std::mem::take(&mut inner.early)
                    .into_iter()
                    .partition(|(_, e)| e.response.height > header.slot);
            inner.early = later;
            let mut committed = if encrypted.is_empty() {
                None
            } else if let Some(committee) = block_committee {
                Some(CommittedEnvelopes {
                    height: header.slot,
                    block_hash,
                    committee,
                    envelopes: encrypted.to_vec(),
                    responses: BTreeMap::new(),
                })
            } else {
                tracing::warn!(height = header.slot, "Encrypted lane: the committee of the block is not known; its entries are not answered");
                None
            };
            if let Some(c) = committed.as_mut() {
                let root = c.committee.root();
                for (position, e) in early {
                    if e.committee_root == root
                        && e.response.height == c.height
                        && e.response.block_hash == c.block_hash
                        && e.response.items.len() == c.envelopes.len()
                    {
                        c.responses.insert(position, e.response);
                    }
                }
            }
            inner.committed = committed;
            self.write_response_committees(&inner);
            changed
        };
        if changed {
            if let Some(root) = self.current_root() {
                self.mempool.evict_envelopes_outside_committee(&root);
            }
        }
        self.mempool.reconcile_envelopes();
    }

    /// Open this validator's entries of the committed block that `cert`
    /// names, once `cert` carries precommits of more than 2/3 of that block's
    /// committee `CR(N)`, checked with the members' own ML-DSA-44 keys,
    /// so no validator set of the node is needed:
    /// the node may hold none for an old height after a restart or a state
    /// sync. The quorum is checked before anything else, so a certificate
    /// without one never reaches this validator's response. Returns
    /// this validator's signed response for the block, built once and kept;
    /// it is broadcast only through [`Self::send_response`]. `None` when
    /// the certificate does not name the noted committed block, lacks a
    /// quorum, the block carries no envelopes, or this node is not a member
    /// of its committee.
    pub fn on_commit_certificate(&self, cert: &CommitCertificate) -> Option<DecryptionResponse> {
        let member = self.member.get()?;
        let mut inner = self.inner.lock();
        let committed = inner.committed.as_ref()?;
        if committed.height != cert.height
            || committed.block_hash != cert.block_hash
            || !certificate_has_committee_quorum(&committed.committee, cert)
        {
            return None;
        }
        if let Some(own) = &inner.own_response {
            if own.height == cert.height && own.block_hash == cert.block_hash {
                return Some(own.clone());
            }
        }
        let committee = committed.committee.clone();
        let position = committee.position_of(&member.id_com)?;
        let entry = &committee.members()[usize::from(position) - 1];
        // A key registered for a later period need not derive from the
        // configured roots; this validator then cannot open
        // entries under it.
        let dk = {
            let (ek, dk) = ace_te::derive_member_keypair(
                member.kem_roots.for_period(entry.key_period),
                &self.genesis_hash,
                self.chain_id,
                entry.key_period,
            );
            (ek == entry.ek).then_some(dk)
        };
        let items: Vec<ace_te::ShareItem> = committed
            .envelopes
            .iter()
            .map(|env| match &dk {
                Some(dk) => ace_te::decrypt_share(&committee, position, dk, &env.envelope)
                    .unwrap_or(ace_te::ShareItem::Unavailable),
                None => ace_te::ShareItem::Unavailable,
            })
            .collect();
        let message = ace_te::response_signing_message(
            self.chain_id,
            cert.height,
            &cert.block_hash,
            position,
            &items,
        );
        let signature = MevAceSignature::new(member.signing_key.sign(&message).bytes).ok()?;
        let response = DecryptionResponse {
            chain_id: self.chain_id,
            height: cert.height,
            block_hash: cert.block_hash,
            position,
            items,
            signature,
        };
        if let Some(committed) = inner.committed.as_mut() {
            committed.responses.insert(position, response.clone());
        }
        inner.own_response = Some(response.clone());
        inner.sent = None;
        Some(response)
    }

    /// This validator's own response for the noted committed block, to
    /// broadcast while this node is at consensus `(height, round)`. It is the
    /// only source of the responses the node broadcasts, whether a verified
    /// commit certificate, a new round or a `DecryptionResponseRequest`
    /// triggers the broadcast, and it is given at most once per `(height,
    /// round)`, so the response reaches the network once per round however
    /// often those triggers repeat. Only the
    /// own response is given, never the other members' cached ones. `send`
    /// returns whether the response was handed on; the round counts as sent
    /// only then, so a failed send leaves it to the next trigger in the same
    /// round. Returns whether it was sent.
    pub fn send_response(&self, height: u64, round: u32, send: impl FnOnce(DecryptionResponse) -> bool) -> bool {
        let mut inner = self.inner.lock();
        let Some(own) = inner.own_response.clone() else {
            return false;
        };
        if inner.sent == Some((height, round)) || !send(own) {
            return false;
        }
        inner.sent = Some((height, round));
        true
    }

    /// The request for the responses this proposer lacks for the parent
    /// block `parent_hash`, after building its proposal failed in `round`:
    /// `Some` when the noted committed block is the
    /// parent and some position of its committee has no cached response, at
    /// most once per parent and round.
    pub fn response_request(&self, parent_hash: &[u8; 32], round: u32) -> Option<MevAceNetworkMessage> {
        let mut inner = self.inner.lock();
        let committed = inner.committed.as_ref()?;
        if committed.block_hash != *parent_hash
            || committed.responses.len() >= committed.committee.n()
            || inner.requested == Some((*parent_hash, round))
        {
            return None;
        }
        let request = MevAceNetworkMessage::DecryptionResponseRequest {
            height: committed.height,
            block_hash: committed.block_hash,
        };
        inner.requested = Some((*parent_hash, round));
        Some(request)
    }

    /// Cache another member's response: it names the noted
    /// committed block and has one item per envelope. Its member's ML-DSA-44
    /// signature at its position of `CR(N)` was checked at gossip intake
    /// against [`Self::publish_response_committees`]. A response for the block
    /// after the noted one, which may arrive before this node notes that
    /// block, is kept, signed by a member of the current committee, which a
    /// block including envelopes leaves in force; it is taken when
    /// the block is noted. Responses for blocks further ahead are
    /// dropped, so they cannot take the place of the next block's. A position
    /// keeps its first response; a duplicate or conflicting one is dropped.
    /// Returns whether it was kept.
    pub fn accept_response(&self, response: DecryptionResponse) -> bool {
        let mut inner = self.inner.lock();
        if response.chain_id != self.chain_id {
            return false;
        }
        let noted_height = inner.noted.map(|(height, _)| height);
        if noted_height.is_some_and(|noted| response.height > noted) {
            if noted_height.and_then(|noted| noted.checked_add(1)) != Some(response.height) {
                return false;
            }
            let Some(current) = inner.current.as_ref() else {
                return false;
            };
            if inner.early.contains_key(&response.position) {
                return false;
            }
            let committee_root = current.root();
            inner.early.insert(response.position, EarlyResponse { committee_root, response });
            return true;
        }
        let Some(committed) = inner.committed.as_ref() else {
            return false;
        };
        if response.height != committed.height
            || response.block_hash != committed.block_hash
            || response.items.len() != committed.envelopes.len()
            || committed.responses.contains_key(&response.position)
        {
            return false;
        }
        let position = response.position;
        if let Some(committed) = inner.committed.as_mut() {
            committed.responses.insert(position, response);
        }
        true
    }

    /// Admission checks of an envelope from RPC or gossip: `chain_id`, `committee_root` equal to the current committee root,
    /// entry count, size bucket and body length, the payer's credential, then
    /// the mempool's nonce, balance-reservation and size limits.
    pub fn submit_envelope(&self, envelope: EncryptedEnvelope) -> Result<[u8; 32], RpcError> {
        let committee = self
            .inner
            .lock()
            .current
            .clone()
            .ok_or_else(|| RpcError::ServerError("the encrypted lane has no committee".into()))?;
        ace_te::check_envelope(&committee, &envelope.envelope)
            .map_err(|e| RpcError::InvalidParameter(format!("envelope rejected: {e}")))?;
        let fee = envelope_inclusion_fee(&self.params, &envelope)
            .ok_or_else(|| RpcError::InvalidParameter("envelope size bucket is not defined".into()))?;
        if !envelope_credential_is_valid(&self.state.read(), &envelope) {
            return Err(RpcError::InvalidParameter("envelope credential is not the payer's signature".into()));
        }
        let limits = EnvelopeLimits {
            max_pending_per_payer: self.params.max_pending_envelopes_per_payer as usize,
            max_total_bytes: usize::try_from(self.params.max_encrypted_mempool_bytes).unwrap_or(usize::MAX),
        };
        self.mempool
            .insert_envelope(envelope, fee, limits)
            .map_err(RpcError::from_mempool_error)
    }

    /// The cached responses and the encrypted mempool's envelopes for the
    /// proposer of the block after `parent_hash`.
    pub fn proposal_inputs(&self, parent_hash: &[u8; 32]) -> LaneProposalInputs {
        LaneProposalInputs {
            responses: self.proposal_responses(parent_hash),
            envelopes: self.mempool.pending_envelopes(),
        }
    }

    /// The decryption responses for the envelopes of `parent_hash`, without
    /// the pending envelopes: an empty proposal includes none of those.
    pub fn proposal_responses(&self, parent_hash: &[u8; 32]) -> Vec<DecryptionResponse> {
        self.inner
            .lock()
            .committed
            .as_ref()
            .filter(|c| c.block_hash == *parent_hash)
            .map(|c| c.responses.values().cloned().collect())
            .unwrap_or_default()
    }

    /// Status of an envelope the lane saw in a noted block: `Included`, or
    /// `Resolved` with the verdict and, for a Valid verdict, the outcome of
    /// its inner transaction from `success`.
    fn recorded_status(&self, env_hash: &[u8; 32], success: impl FnOnce() -> Option<bool>) -> Option<EncryptedTxStatus> {
        let record = self.envelope_record(env_hash)?;
        Some(match record.resolved {
            None => EncryptedTxStatus::Included {
                included_height: record.included_height,
            },
            Some((resolved_height, verdict)) => EncryptedTxStatus::Resolved {
                included_height: record.included_height,
                resolved_height,
                verdict,
                success: if verdict == EnvelopeOutcome::Valid { success() } else { None },
            },
        })
    }

    /// The genesis `mev_ace_encrypted` parameters the lane runs with.
    pub fn params(&self) -> &MevAceEncryptedParams {
        &self.params
    }

    /// The committee whose root is `root`, while it is current or was in
    /// force within [`COMMITTEE_RETENTION_MS`], from the block database.
    pub fn committee_by_root(&self, root: &[u8; 32]) -> Option<ace_te::Committee> {
        match self.committees.get_committee(root) {
            Ok(encoded) => decode_committee(self.genesis_hash, self.chain_id, root, &encoded?),
            Err(error) => {
                tracing::error!(%error, "Encrypted lane: committee not readable");
                None
            }
        }
    }
}

/// The node's [`EncryptedLaneProvider`] for the RPC server: lane queries, the
/// block store's committee-change index, and gossip of admitted envelopes to
/// the validators.
pub struct LaneRpcProvider<B: BlockStore + ?Sized> {
    pub lane: Arc<EncryptedLane>,
    pub block_store: Arc<RwLock<B>>,
    pub outbound: mpsc::Sender<NetworkMessage>,
    /// The node's receipts; an inner transaction's receipt is stored under
    /// its envelope's `env_hash`.
    pub receipts: Arc<RwLock<TxReceiptStore>>,
}

impl<B: BlockStore + ?Sized> EncryptedLaneProvider for LaneRpcProvider<B> {
    fn committee_by_root(&self, root: &[u8; 32]) -> Option<ace_te::Committee> {
        self.lane.committee_by_root(root)
    }

    /// The block store's index.
    fn committee_change_heights(&self, from: u64, to: u64) -> Result<Vec<u64>, String> {
        self.block_store.read().committee_change_slots(from, to)
    }

    /// The outbound slot is reserved before admission: an envelope the node
    /// cannot forward is refused as overloaded and never enters the local
    /// encrypted mempool, where nothing would gossip it later.
    fn submit_envelope(&self, envelope: EncryptedEnvelope) -> Result<(), RpcError> {
        let slot = self
            .outbound
            .try_reserve()
            .map_err(|_| RpcError::Overloaded("the network outbound queue is full; retry the envelope".into()))?;
        self.lane.submit_envelope(envelope.clone())?;
        slot.send(NetworkMessage::MevAce(MevAceNetworkMessage::Envelope(envelope)));
        Ok(())
    }

    /// `Pending` in the encrypted mempool; `Included` or `Resolved` for an
    /// envelope of a block noted within [`COMMITTEE_RETENTION_MS`]; otherwise
    /// `Unknown`. A Valid envelope's `success` is the status of its inner
    /// transaction's receipt.
    fn envelope_status(&self, env_hash: &[u8; 32]) -> EncryptedTxStatus {
        if self.lane.mempool.contains_envelope(env_hash) {
            return EncryptedTxStatus::Pending;
        }
        self.lane
            .recorded_status(env_hash, || {
                let receipts = self.receipts.read();
                receipts
                    .get_location(env_hash)
                    .and_then(|(slot, index)| receipts.get_receipt(slot, index))
                    .map(|receipt| receipt.status)
            })
            .unwrap_or(EncryptedTxStatus::Unknown)
    }

    fn size_buckets(&self) -> Vec<ace_rpc::encrypted_lane::RpcSizeBucket> {
        self.lane
            .params()
            .size_buckets
            .iter()
            .map(|bucket| ace_rpc::encrypted_lane::RpcSizeBucket {
                bytes: bucket.bytes,
                gas_limit: bucket.gas_limit,
            })
            .collect()
    }

    fn tx_fee(&self) -> u64 {
        ace_consensus::rewards::TX_FEE
    }

    fn encrypted_byte_fee(&self) -> u64 {
        self.lane.params().encrypted_byte_fee
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ace_mempool::MempoolConfig;
    use ace_model::account::Account;
    use ace_p2p::messages::{precommit_sign_message, NetworkPrecommit};
    use ace_runtime::types::block::{Block, BlockBuilder};

    const GENESIS: [u8; 32] = [7; 32];
    const CHAIN: u32 = 122_756;
    const PAYER: [u8; 32] = [0xAA; 32];
    const PAYER_SEED: [u8; 32] = [0xAB; 32];

    fn signing_key(i: u8) -> LocalSigningKey {
        LocalSigningKey::from_seed(&[0x40 + i; 32], SignatureAlgorithm::MlDsa44).unwrap()
    }

    fn identity_root(i: u8) -> [u8; 32] {
        [0x80 + i; 32]
    }

    /// Committee of validators `ids` (id `[i; 32]`), each with its period-0 key.
    fn committee(ids: &[u8]) -> ace_te::Committee {
        let members = ids
            .iter()
            .map(|&i| ace_te::Member {
                id_com: [i; 32],
                signing_pubkey: signing_key(i).public_key().bytes,
                ek: ace_te::derive_member_keypair(&identity_root(i), &GENESIS, CHAIN, 0).0,
                key_period: 0,
            })
            .collect();
        ace_te::Committee::new(GENESIS, CHAIN, members).unwrap()
    }

    /// Validator `i` with its period-0 root.
    fn member(i: u8) -> LaneMember {
        LaneMember {
            id_com: [i; 32],
            signing_key: signing_key(i),
            kem_roots: KemRoots {
                current: Zeroizing::new(identity_root(i)),
                next: None,
            },
        }
    }

    fn params() -> MevAceEncryptedParams {
        crate::genesis::encrypted_test_support::template_params()
    }

    /// A verified resolution is taken from the cache, not
    /// verified again. The cache entry for this key is replaced by a verdict
    /// list that verification never yields for a parent without envelopes,
    /// and the next check returns it. The cache is the test's own.
    #[test]
    fn a_verified_resolution_is_not_verified_again() {
        let verified = VerifiedResolution::default();
        let committee = committee(&[1, 2, 3, 4]);
        let (height, parent_hash) = (0x4C31, [0x4C; 32]);
        let resolution = EncryptedLaneResolution::default();
        assert_eq!(check_resolution(&verified, &committee, height, &parent_hash, &[], &resolution), Ok(vec![]));
        let key = (committee.root(), height, parent_hash, resolution.material_hash(&[]));
        *verified.0.lock() = Some((key, vec![CheckedVerdict::Invalid]));
        assert_eq!(
            check_resolution(&verified, &committee, height, &parent_hash, &[], &resolution),
            Ok(vec![CheckedVerdict::Invalid])
        );
        // Another resolution for the same parent is verified on its own.
        let other = EncryptedLaneResolution {
            verdicts: vec![EnvelopeVerdict::Undecryptable],
            responses: Vec::new(),
        };
        assert!(check_resolution(&verified, &committee, height, &parent_hash, &[], &other).is_err());
    }

    /// Lane of validator `member` (or a non-member), its mempool and a funded payer.
    fn lane(member: Option<u8>, current: &ace_te::Committee) -> (Arc<EncryptedLane>, Arc<Mempool>) {
        let payer_key = LocalSigningKey::from_seed(&PAYER_SEED, SignatureAlgorithm::Ed25519).unwrap();
        let mut state = ShardedState::new();
        state.insert(Account::with_auth(AccountId(PAYER), 10_000_000_000, payer_key.public_key()));
        let state = Arc::new(RwLock::new(state));
        let mempool = Arc::new(Mempool::with_slot_and_state(
            MempoolConfig::default(),
            Arc::new(std::sync::atomic::AtomicU64::new(0)),
            Arc::clone(&state),
        ));
        let committees = ace_model::block_store::InMemoryBlockStore::new().committee_store();
        let lane = Arc::new(EncryptedLane::new(GENESIS, CHAIN, params(), Arc::clone(&mempool), state, committees));
        lane.start(Some(current.clone()));
        if let Some(i) = member {
            lane.set_member(self::member(i), &[]).unwrap();
        }
        (lane, mempool)
    }

    fn envelope(committee: &ace_te::Committee, nonce: u64) -> EncryptedEnvelope {
        let envelope =
            ace_te::encrypt(committee, PAYER, nonce, 0, &[nonce as u8 + 1; 32], b"inner payload").unwrap();
        let payer_key = LocalSigningKey::from_seed(&PAYER_SEED, SignatureAlgorithm::Ed25519).unwrap();
        let credential = payer_key.sign(&envelope.signing_message());
        EncryptedEnvelope { envelope, credential }
    }

    fn block(height: u64, next_committee_root: [u8; 32], encrypted: &[EncryptedEnvelope]) -> Block {
        let mut builder = BlockBuilder::new(height, [height as u8; 32], [0; 32], [1; 32])
            .with_next_committee_root(next_committee_root);
        for env in encrypted {
            builder.add_envelope(env.clone()).unwrap();
        }
        builder.build([0; 32], 1_000 + height)
    }

    fn certificate(height: u64, block_hash: [u8; 32], voters: &[u8]) -> CommitCertificate {
        CommitCertificate {
            height,
            round: 0,
            block_hash,
            chain_id: CHAIN,
            precommits: voters
                .iter()
                .map(|&i| NetworkPrecommit {
                    height,
                    round: 0,
                    block_hash,
                    voter: [i; 32],
                    voter_stake: 100,
                    signature: signing_key(i)
                        .sign(&precommit_sign_message(height, 0, &block_hash, &[i; 32], CHAIN)),
                    chain_id: CHAIN,
                })
                .collect(),
        }
    }

    /// The response the lane gives for broadcast at `(height, round)` to a
    /// send that succeeds.
    fn sent_response(lane: &EncryptedLane, height: u64, round: u32) -> Option<DecryptionResponse> {
        let mut given = None;
        lane.send_response(height, round, |response| {
            given = Some(response);
            true
        });
        given
    }

    /// The responses the lane caches for the committed block `hash`.
    fn cached(lane: &EncryptedLane, hash: &[u8; 32]) -> Vec<DecryptionResponse> {
        lane.proposal_inputs(hash).responses
    }

    /// Storing, applying or syncing a block (noting it) never opens an
    /// entry, nor does a certificate for another block hash (a block that was
    /// precommitted but not committed); only a verified certificate for the
    /// committed block's hash does.
    #[test]
    fn only_a_commit_certificate_for_the_block_opens_entries() {
        let c = committee(&[1, 2, 3, 4]);
        let (lane, _) = lane(Some(2), &c);
        let envs = vec![envelope(&c, 0), envelope(&c, 1)];
        let b = block(5, c.root(), &envs);
        lane.note_block(&b.header, b.hash(), &b.encrypted, &b.mev_ace, Some(c.clone()));
        assert!(cached(&lane, &b.hash()).is_empty());
        assert!(sent_response(&lane, 6, 0).is_none());

        let other = block(5, [9; 32], &envs);
        assert!(lane.on_commit_certificate(&certificate(5, other.hash(), &[1, 2, 3])).is_none());
        assert!(cached(&lane, &b.hash()).is_empty());

        let response = lane
            .on_commit_certificate(&certificate(5, b.hash(), &[1, 2, 3]))
            .expect("the certificate for the committed block opens the entries");
        assert_eq!(response.position, c.position_of(&[2; 32]).unwrap());
        assert_eq!(response.items.len(), 2);
        assert!(response.items.iter().all(|item| matches!(item, ace_te::ShareItem::Share(_))));
    }

    /// A certificate is checked against the members of
    /// `CR(N)` with their own keys, counted with equal weight. Precommits of
    /// validators outside the block's committee, which a lagging node's
    /// engine set would count, do not make a quorum, nor do two precommits of
    /// one member or a precommit under another member's key.
    #[test]
    fn certificates_are_verified_against_the_committee_of_the_block() {
        let c = committee(&[1, 2, 3, 4]);
        let (lane, _) = lane(Some(1), &c);
        let b = block(5, c.root(), &[envelope(&c, 0)]);
        lane.note_block(&b.header, b.hash(), &b.encrypted, &b.mev_ace, Some(c.clone()));
        assert!(lane.on_commit_certificate(&certificate(5, b.hash(), &[1, 2, 5, 6])).is_none());
        let mut doubled = certificate(5, b.hash(), &[1, 2]);
        doubled.precommits.push(doubled.precommits[1].clone());
        assert!(lane.on_commit_certificate(&doubled).is_none());
        let mut forged = certificate(5, b.hash(), &[1, 2, 3]);
        forged.precommits[2].signature = signing_key(4).sign(&precommit_sign_message(5, 0, &b.hash(), &[3; 32], CHAIN));
        assert!(lane.on_commit_certificate(&forged).is_none());
        assert!(lane.on_commit_certificate(&certificate(5, b.hash(), &[1, 2, 4])).is_some());
    }

    /// A gossiped certificate reaches the quorum check unbounded: one stuffed
    /// with forged precommits of one voter made the consensus thread verify a
    /// signature for each of them. A certificate with more precommits than
    /// the committee has members is now refused before any signature is
    /// checked, even when it also carries a valid quorum.
    #[test]
    fn a_certificate_with_more_precommits_than_members_is_refused() {
        let c = committee(&[1, 2, 3, 4]);
        let (lane, _) = lane(Some(1), &c);
        let b = block(5, c.root(), &[envelope(&c, 0)]);
        lane.note_block(&b.header, b.hash(), &b.encrypted, &b.mev_ace, Some(c.clone()));
        let mut stuffed = certificate(5, b.hash(), &[1, 2, 3]);
        let mut junk = stuffed.precommits[0].clone();
        junk.signature = signing_key(4).sign(&precommit_sign_message(5, 0, &b.hash(), &[1; 32], CHAIN));
        stuffed.precommits.splice(0..0, std::iter::repeat_n(junk, 2));
        assert_eq!(stuffed.precommits.len(), c.n() + 1);
        assert!(lane.on_commit_certificate(&stuffed).is_none());
        stuffed.precommits.remove(0);
        assert!(lane.on_commit_certificate(&stuffed).is_some(), "n precommits with a quorum still open the entries");
    }

    /// The cached own response was returned for any certificate that
    /// named the committed block, before its quorum was checked, so a gossiped
    /// certificate without precommits made the validator broadcast its
    /// response. The quorum is now checked first.
    #[test]
    fn a_certificate_without_a_quorum_does_not_return_the_cached_response() {
        let c = committee(&[1, 2, 3, 4]);
        let (lane, _) = lane(Some(1), &c);
        let b = block(5, c.root(), &[envelope(&c, 0)]);
        lane.note_block(&b.header, b.hash(), &b.encrypted, &b.mev_ace, Some(c.clone()));
        let own = lane.on_commit_certificate(&certificate(5, b.hash(), &[1, 2, 3])).unwrap();
        assert!(lane.on_commit_certificate(&certificate(5, b.hash(), &[])).is_none());
        assert_eq!(lane.on_commit_certificate(&certificate(5, b.hash(), &[2, 3, 4])), Some(own));
    }

    /// After a restart the lane is rebuilt from the block database.
    /// It does not mark the stored tip as noted, so the first sync notes the
    /// tip with its envelopes, and the commit certificate stored with the tip
    /// still yields this validator's response; it needs no validator set from
    /// governance rollback snapshots, which a restart does not keep.
    #[test]
    fn a_restarted_validator_answers_for_the_tip_from_its_stored_certificate() {
        let c = committee(&[1, 2, 3]);
        let b = block(5, c.root(), &[envelope(&c, 0)]);
        let cert = certificate(5, b.hash(), &[1, 2, 3]);
        let (before, _) = lane(Some(3), &c);
        before.note_block(&b.header, b.hash(), &b.encrypted, &b.mev_ace, Some(c.clone()));
        let expected = before.on_commit_certificate(&cert).unwrap();

        let (restarted, _) = lane(Some(3), &c);
        assert_eq!(restarted.noted_tip(), None, "start does not mark the tip as noted");
        restarted.note_block(&b.header, b.hash(), &b.encrypted, &b.mev_ace, Some(c.clone()));
        let answered = restarted.on_commit_certificate(&cert).expect("the stored certificate yields the response");
        assert_eq!((answered.position, &answered.items), (expected.position, &expected.items));
        assert!(response_signed_by_committee(&c, &answered));
        assert_eq!(sent_response(&restarted, 6, 0), Some(answered));
    }

    /// The check gossip intake makes against the published table
    /// (`decryption_response_acceptance` in ace-p2p, which is private there).
    fn gossip_intake_accepts(table: &ace_p2p::service::ResponseCommittees, response: &DecryptionResponse) -> bool {
        let table = table.read().unwrap();
        let Some(member) = table
            .get(&response.height)
            .and_then(|keys| usize::from(response.position).checked_sub(1).and_then(|i| keys.get(i)))
        else {
            return false;
        };
        let signature = TaggedSignature { algorithm: member.algorithm, bytes: response.signature.as_bytes().to_vec() };
        sig_algo::verify_signature(member, &response.signing_message(), &signature)
    }

    /// The lane publishes the committees gossip intake checks
    /// responses with, on every node role, and follows the noted block: a
    /// correctly signed member response passes intake and is delivered to the
    /// lane, a forged one does not pass.
    #[test]
    fn published_response_committees_admit_member_responses_only() {
        let c = committee(&[1, 2, 3, 4]);
        let (member, _) = lane(Some(3), &c);
        let (listener, _) = lane(None, &c);
        let table = ace_p2p::service::ResponseCommittees::default();
        listener.publish_response_committees(Arc::clone(&table));
        let b = block(8, c.root(), &[envelope(&c, 0)]);
        for l in [&member, &listener] {
            l.note_block(&b.header, b.hash(), &b.encrypted, &b.mev_ace, Some(c.clone()));
        }
        {
            let published = table.read().unwrap();
            let expected: Vec<TaggedPubkey> =
                c.members().iter().map(|m| TaggedPubkey::ml_dsa_44(m.signing_pubkey.clone())).collect();
            assert_eq!(published.get(&8), Some(&expected));
            assert_eq!(published.get(&9), Some(&expected));
        }
        let response = member.on_commit_certificate(&certificate(8, b.hash(), &[1, 2, 3])).unwrap();
        let mut forged = response.clone();
        forged.position = c.position_of(&[1; 32]).unwrap();
        assert!(!gossip_intake_accepts(&table, &forged));
        assert!(gossip_intake_accepts(&table, &response));
        assert!(listener.accept_response(response.clone()));
        assert_eq!(cached(&listener, &b.hash()), vec![response]);

        let next = block(9, c.root(), &[]);
        listener.note_block(&next.header, next.hash(), &[], &Default::default(), Some(c.clone()));
        let published = table.read().unwrap();
        assert!(published.get(&8).is_none(), "block 8's committee is dropped once block 9 is noted");
        assert!(published.get(&10).is_some());
    }

    /// The response is resent on every round of the next height until
    /// that height commits, other members cache it after checking it against
    /// `CR(N)`, and a request in a later round returns it again.
    #[test]
    fn responses_are_rebroadcast_cached_and_served_on_request() {
        let c = committee(&[1, 2, 3, 4]);
        let (lane_a, _) = lane(Some(3), &c);
        let (lane_b, _) = lane(Some(4), &c);
        let b = block(8, c.root(), &[envelope(&c, 0)]);
        for l in [&lane_a, &lane_b] {
            l.note_block(&b.header, b.hash(), &b.encrypted, &b.mev_ace, Some(c.clone()));
        }
        let response = lane_a.on_commit_certificate(&certificate(8, b.hash(), &[1, 2, 3])).unwrap();
        assert_eq!(sent_response(&lane_a, 9, 0), Some(response.clone()));
        assert_eq!(sent_response(&lane_a, 9, 1), Some(response.clone()));

        let table = ace_p2p::service::ResponseCommittees::default();
        lane_b.publish_response_committees(Arc::clone(&table));
        let mut forged = response.clone();
        forged.position = c.position_of(&[1; 32]).unwrap();
        assert!(!gossip_intake_accepts(&table, &forged), "a response signed for another position is refused");
        assert!(gossip_intake_accepts(&table, &response));
        assert!(lane_b.accept_response(response.clone()));
        assert!(!lane_b.accept_response(response.clone()), "one response per position");
        assert_eq!(sent_response(&lane_a, 9, 2), Some(response.clone()));

        let next = block(9, c.root(), &[]);
        lane_a.note_block(&next.header, next.hash(), &[], &Default::default(), Some(c.clone()));
        assert_eq!(sent_response(&lane_a, 10, 0), None);
    }

    /// A response that arrives before this node notes its
    /// block is kept, checked against the current committee, and used once
    /// the block is noted; one per position, and none signed by another
    /// member.
    #[test]
    fn a_response_arriving_before_its_block_is_noted_is_used_after_noting() {
        let c = committee(&[1, 2, 3, 4]);
        let (member, _) = lane(Some(3), &c);
        let (late, _) = lane(None, &c);
        let parent = block(7, c.root(), &[]);
        late.note_block(&parent.header, parent.hash(), &[], &Default::default(), Some(c.clone()));
        let b = block(8, c.root(), &[envelope(&c, 0)]);
        member.note_block(&b.header, b.hash(), &b.encrypted, &b.mev_ace, Some(c.clone()));
        let response = member.on_commit_certificate(&certificate(8, b.hash(), &[1, 2, 3])).unwrap();

        let table = ace_p2p::service::ResponseCommittees::default();
        late.publish_response_committees(Arc::clone(&table));
        let mut forged = response.clone();
        forged.position = c.position_of(&[1; 32]).unwrap();
        assert!(!gossip_intake_accepts(&table, &forged), "an early response must carry its member's signature");
        assert!(gossip_intake_accepts(&table, &response), "the current committee signs the next block's responses");
        let (ahead, _) = lane(Some(3), &c);
        let far = block(9, c.root(), &[envelope(&c, 0)]);
        ahead.note_block(&far.header, far.hash(), &far.encrypted, &far.mev_ace, Some(c.clone()));
        let far_response = ahead.on_commit_certificate(&certificate(9, far.hash(), &[1, 2, 3])).unwrap();
        assert!(!late.accept_response(far_response), "only the block after the noted one is buffered");
        assert!(late.accept_response(response.clone()), "kept before block 8 is noted");
        assert!(!late.accept_response(response.clone()), "one early response per position");
        late.note_block(&b.header, b.hash(), &b.encrypted, &b.mev_ace, Some(c.clone()));
        assert_eq!(cached(&late, &b.hash()), vec![response]);
    }

    /// A proposer that cannot resolve the parent's envelopes
    /// requests the missing responses once per round; a member answers a
    /// request from its cache in the same round, and repeated requests in
    /// that round do not make it broadcast the responses again.
    #[test]
    fn missing_responses_are_requested_and_answered_once_per_round() {
        let c = committee(&[1, 2, 3, 4]);
        let (proposer, _) = lane(Some(1), &c);
        let (holder, _) = lane(Some(2), &c);
        let b = block(8, c.root(), &[envelope(&c, 0)]);
        for l in [&proposer, &holder] {
            l.note_block(&b.header, b.hash(), &b.encrypted, &b.mev_ace, Some(c.clone()));
        }
        let cert = certificate(8, b.hash(), &[1, 2, 3]);
        let own = proposer.on_commit_certificate(&cert).unwrap();
        let other = holder.on_commit_certificate(&cert).unwrap();

        let request = proposer.response_request(&b.hash(), 0).expect("positions 2–4 are missing");
        assert!(proposer.response_request(&b.hash(), 0).is_none(), "one request per round");
        assert!(proposer.response_request(&[9; 32], 1).is_none(), "only for the noted parent");
        let MevAceNetworkMessage::DecryptionResponseRequest { height, block_hash } = request else {
            panic!("a response request");
        };
        assert_eq!((height, block_hash), (8, b.hash()));
        let answer = sent_response(&holder, height + 1, 0);
        assert_eq!(answer, Some(other.clone()));
        for _ in 0..3 {
            assert!(sent_response(&holder, height + 1, 0).is_none(), "no repeated broadcast");
        }
        assert_eq!(sent_response(&holder, height + 1, 1), Some(other.clone()), "next round");
        assert!(proposer.accept_response(answer.unwrap()));
        assert_eq!(cached(&proposer, &b.hash()), vec![own, other]);
        assert!(proposer.response_request(&b.hash(), 1).is_some(), "positions 3 and 4 are still missing");
    }

    /// A validator answers a request only with its own
    /// response, not with the other members' responses it cached, so one request
    /// causes at most one response per validator; a member without its own
    /// response does not answer.
    #[test]
    fn a_request_is_answered_only_with_the_own_response() {
        let c = committee(&[1, 2, 3, 4]);
        let lanes: Vec<_> = [1, 2, 3].iter().map(|&i| lane(Some(i), &c).0).collect();
        let (listener, _) = lane(Some(4), &c);
        let b = block(8, c.root(), &[envelope(&c, 0)]);
        for l in lanes.iter().chain([&listener]) {
            l.note_block(&b.header, b.hash(), &b.encrypted, &b.mev_ace, Some(c.clone()));
        }
        let cert = certificate(8, b.hash(), &[1, 2, 3]);
        let responses: Vec<_> = lanes.iter().map(|l| l.on_commit_certificate(&cert).unwrap()).collect();
        let holder = &lanes[0];
        for response in &responses[1..] {
            assert!(holder.accept_response(response.clone()));
            assert!(listener.accept_response(response.clone()));
        }
        assert_eq!(cached(holder, &b.hash()).len(), 3);
        assert_eq!(sent_response(&holder, 9, 0), Some(responses[0].clone()));
        assert_eq!(sent_response(&listener, 9, 0), None, "no own response, no answer");
    }

    /// A node that state-synced to block N holds neither block
    /// N−1 nor its committee; it takes `CR(N)` from the committee block N put
    /// in force, so it caches the responses for block N's envelopes, which it
    /// needs to propose block N+1.
    #[test]
    fn a_block_noted_without_its_parent_has_its_committee() {
        let c = committee(&[1, 2, 3, 4]);
        let stale = committee(&[1, 2, 3]);
        let (member, _) = lane(Some(3), &c);
        let (synced, _) = lane(None, &stale);
        let b = block(8, c.root(), &[envelope(&c, 0)]);
        for l in [&member, &synced] {
            l.note_block(&b.header, b.hash(), &b.encrypted, &b.mev_ace, Some(c.clone()));
        }
        let response = member.on_commit_certificate(&certificate(8, b.hash(), &[1, 2, 3])).unwrap();
        assert!(synced.accept_response(response.clone()));
        assert_eq!(synced.proposal_inputs(&b.hash()).responses, vec![response]);
    }

    /// An envelope must name the current committee root;
    /// after the committee changes, the mempool's envelopes of the old one are
    /// evicted and report `unknown`.
    #[test]
    fn committee_change_invalidates_mempool_envelopes() {
        let old = committee(&[1, 2, 3, 4]);
        let new = committee(&[1, 2, 3, 4, 5]);
        let (lane, _) = lane(None, &old);
        let (outbound, _outbound_rx) = mpsc::channel(4);
        let provider = LaneRpcProvider {
            lane: Arc::clone(&lane),
            block_store: Arc::new(RwLock::new(ace_model::block_store::InMemoryBlockStore::new())),
            outbound,
            receipts: Arc::new(RwLock::new(TxReceiptStore::new())),
        };
        assert!(lane.submit_envelope(envelope(&new, 0)).is_err(), "not the current committee");
        let env = envelope(&old, 0);
        let hash = env.env_hash();
        provider.submit_envelope(env).unwrap();
        assert_eq!(provider.envelope_status(&hash), EncryptedTxStatus::Pending);

        let b = block(3, new.root(), &[]);
        lane.note_block(&b.header, b.hash(), &[], &Default::default(), Some(new.clone()));
        assert_eq!(provider.envelope_status(&hash), EncryptedTxStatus::Unknown);
        assert!(lane.committee_by_root(&old.root()).is_some(), "kept for the wallet checkpoint window");
        lane.submit_envelope(envelope(&new, 0)).unwrap();
    }

    /// The RPC gets typed errors, and an
    /// envelope the node cannot forward because the outbound queue is full is
    /// refused as overloaded (-32005) and not left in the local mempool.
    #[test]
    fn rpc_submission_is_typed_and_refused_when_it_cannot_be_forwarded() {
        let c = committee(&[1, 2, 3, 4]);
        let (lane, _) = lane(None, &c);
        let (outbound, _outbound_rx) = mpsc::channel(1);
        outbound
            .try_send(NetworkMessage::MevAce(MevAceNetworkMessage::Envelope(envelope(&c, 1))))
            .unwrap();
        let provider = LaneRpcProvider {
            lane: Arc::clone(&lane),
            block_store: Arc::new(RwLock::new(ace_model::block_store::InMemoryBlockStore::new())),
            outbound,
            receipts: Arc::new(RwLock::new(TxReceiptStore::new())),
        };
        let env = envelope(&c, 0);
        let hash = env.env_hash();
        assert!(matches!(provider.submit_envelope(env.clone()), Err(RpcError::Overloaded(_))));
        assert_eq!(provider.envelope_status(&hash), EncryptedTxStatus::Unknown);

        let mut forged = env.clone();
        forged.credential = LocalSigningKey::from_seed(&[0xEE; 32], SignatureAlgorithm::Ed25519)
            .unwrap()
            .sign(&forged.envelope.signing_message());
        assert!(matches!(lane.submit_envelope(forged), Err(RpcError::InvalidParameter(_))));
        lane.submit_envelope(env.clone()).unwrap();
        assert!(matches!(lane.submit_envelope(env), Err(RpcError::InvalidParameter(_))), "duplicate");
    }

    /// The RPC lists a block's decrypted inner
    /// transactions from the parent's envelopes and the block's verdicts
    /// alone; the list is in the node's execution order.
    #[test]
    fn rpc_decrypted_tx_hashes_follow_the_execution_order() {
        let c = committee(&[1, 2, 3, 4]);
        let payer_key = LocalSigningKey::from_seed(&PAYER_SEED, SignatureAlgorithm::Ed25519).unwrap();
        let envs: Vec<EncryptedEnvelope> = (0..6u8)
            .map(|i| {
                let envelope =
                    ace_te::encrypt(&c, [i % 3 + 1; 32], u64::from(i / 3), 0, &[i + 1; 32], b"inner payload").unwrap();
                EncryptedEnvelope { credential: payer_key.sign(&envelope.signing_message()), envelope }
            })
            .collect();
        let parent = block(9, c.root(), &envs);
        let verdicts: Vec<CheckedVerdict> = (0..6u8)
            .map(|i| match i {
                2 => CheckedVerdict::Invalid,
                _ => CheckedVerdict::Valid { k: [i + 10; 32], payload: Vec::new() },
            })
            .collect();
        let mut child = block(10, c.root(), &[]);
        child.mev_ace.verdicts = verdicts
            .iter()
            .map(|verdict| match verdict {
                CheckedVerdict::Valid { k, .. } => EnvelopeVerdict::Valid { k: *k },
                _ => EnvelopeVerdict::Undecryptable,
            })
            .collect();
        let expected: Vec<[u8; 32]> = valid_execution_order(parent.header.slot, &parent.encrypted, &verdicts)
            .into_iter()
            .map(|i| parent.encrypted[i].env_hash())
            .collect();
        assert_eq!(expected.len(), 5);
        assert_eq!(ace_rpc::encrypted_lane::decrypted_tx_hashes(&child, &parent), expected);
    }

    /// An envelope whose credential is not the payer's signature is refused.
    #[test]
    fn envelope_credential_is_checked() {
        let c = committee(&[1, 2, 3, 4]);
        let (lane, _) = lane(None, &c);
        let mut env = envelope(&c, 0);
        env.credential = LocalSigningKey::from_seed(&[0xEE; 32], SignatureAlgorithm::Ed25519)
            .unwrap()
            .sign(&env.envelope.signing_message());
        assert!(lane.submit_envelope(env).unwrap_err().to_string().contains("credential"));
    }

    /// Gossiped envelopes are admitted on the admission thread, in
    /// arrival order, so consecutive nonces of one payer are all admitted.
    #[test]
    fn gossiped_envelopes_are_admitted_off_the_caller_thread_in_order() {
        let c = committee(&[1, 2, 3, 4]);
        let (lane, mempool) = lane(None, &c);
        lane.start_gossip_admission();
        let envs: Vec<EncryptedEnvelope> = (0..4).map(|nonce| envelope(&c, nonce)).collect();
        for env in &envs {
            lane.admit_gossiped_envelope(env.clone());
        }
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        while !envs.iter().all(|env| mempool.contains_envelope(&env.env_hash())) {
            assert!(std::time::Instant::now() < deadline, "the envelopes were not admitted");
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }

    /// The gossip admission queue is bounded by encoded bytes, at
    /// `max_encrypted_bytes_per_block`, not by envelope count.
    #[test]
    fn gossip_admission_queue_is_bounded_by_bytes() {
        let c = committee(&[1, 2, 3, 4]);
        let (lane, _) = lane(None, &c);
        let (tx, rx) = std::sync::mpsc::channel();
        lane.gossip_admission.set(tx).unwrap();
        let env = envelope(&c, 0);
        let limit = usize::try_from(params().max_encrypted_bytes_per_block).unwrap();
        let fits = limit / env.encoded_len();
        for _ in 0..=fits {
            lane.admit_gossiped_envelope(env.clone());
        }
        assert_eq!(rx.try_iter().count(), fits);
        assert_eq!(
            lane.gossip_admission_bytes.load(std::sync::atomic::Ordering::SeqCst),
            fits * env.encoded_len()
        );
    }

    /// A validator configured with its `validator_kem_root`
    /// (64 hex digits, as in the node config) decapsulates its entries, and
    /// `t` members' responses open the envelope to its inner payload.
    #[test]
    fn a_validator_with_its_kem_root_opens_its_entries_end_to_end() {
        let c = committee(&[1, 2, 3, 4]);
        let envs = vec![envelope(&c, 0)];
        let b = block(5, c.root(), &envs);
        let cert = certificate(5, b.hash(), &[1, 2, 3]);
        let mut answers = Vec::new();
        for i in [1u8, 3] {
            let (lane, _) = lane(None, &c);
            lane.set_member(
                LaneMember {
                    id_com: [i; 32],
                    signing_key: signing_key(i),
                    kem_roots: parse_validator_kem_roots(Some(&hex::encode(identity_root(i))), None, None).unwrap(),
                },
                &[],
            )
            .unwrap();
            lane.note_block(&b.header, b.hash(), &b.encrypted, &b.mev_ace, Some(c.clone()));
            let response = lane.on_commit_certificate(&cert).unwrap();
            assert!(matches!(response.items[0], ace_te::ShareItem::Share(_)));
            answers.push((response.position, response.items[0]));
        }
        assert_eq!(c.t(), 2);
        match ace_te::resolve(&c, &envs[0].envelope, &answers, |_| true) {
            Some(ace_te::Verdict::Valid { payload, .. }) => assert_eq!(payload, b"inner payload"),
            _ => panic!("two members' shares open the envelope"),
        }
    }

    /// With the encrypted lane enabled a validator does not
    /// start without its `validator_kem_root`, nor with a root that does not
    /// derive its registered key, instead of answering every entry as
    /// unavailable.
    #[test]
    fn a_validator_without_its_kem_root_does_not_start() {
        let missing = parse_validator_kem_root(None).unwrap_err().to_string();
        assert!(missing.contains("validator_kem_root") && missing.contains("mev_ace_encrypted"), "{missing}");
        assert!(parse_validator_kem_root(Some("zz")).unwrap_err().to_string().contains("hex"));
        assert!(parse_validator_kem_root(Some(&"ab".repeat(31))).unwrap_err().to_string().contains("32 bytes"));

        let c = committee(&[1, 2, 3, 4]);
        let (lane, _) = lane(None, &c);
        let mut wrong = member(2);
        wrong.kem_roots.current = Zeroizing::new(identity_root(3));
        let error = lane.set_member(wrong, &[]).unwrap_err().to_string();
        assert!(error.contains("does not derive the ML-KEM key"), "{error}");
        assert!(lane.member.get().is_none());
    }

    /// A validator rotating its ACE-GF root configures the
    /// current root and the next one with the first key period it serves.
    /// The committee entry's `key_period` selects the root, so after the
    /// period switch the validator opens its entries with the next root
    /// without a restart; a configured root that does not derive the key
    /// registered for a period it serves fails startup, and the next root
    /// needs its period.
    #[test]
    fn a_validator_rotating_its_kem_root_uses_the_root_of_each_key_period() {
        let next_root = [0xC3; 32];
        let next_ek = ace_te::derive_member_keypair(&next_root, &GENESIS, CHAIN, 4).0;
        let roots = |next: [u8; 32]| {
            parse_validator_kem_roots(
                Some(&hex::encode(identity_root(3))),
                Some(&hex::encode(next)),
                Some(4),
            )
            .unwrap()
        };
        assert!(parse_validator_kem_roots(Some(&hex::encode(identity_root(3))), Some(&hex::encode(next_root)), None)
            .unwrap_err()
            .to_string()
            .contains("set together"));

        let c = committee(&[1, 2, 3, 4]);
        let (lane, _) = lane(None, &c);
        let rotating = |next: [u8; 32]| LaneMember {
            id_com: [3; 32],
            signing_key: signing_key(3),
            kem_roots: roots(next),
        };
        let error = lane.set_member(rotating([0xC4; 32]), &[(0, c.members()[2].ek), (4, next_ek)]).unwrap_err();
        assert!(error.to_string().contains("period 4"), "{error}");
        lane.set_member(rotating(next_root), &[(0, c.members()[2].ek), (4, next_ek)]).unwrap();

        // After the switch the entry carries the period-4 key.
        let mut members = c.members().to_vec();
        members[2].ek = next_ek;
        members[2].key_period = 4;
        let switched = ace_te::Committee::new(GENESIS, CHAIN, members).unwrap();
        let b = block(9, switched.root(), &[envelope(&switched, 0)]);
        lane.note_block(&b.header, b.hash(), &b.encrypted, &b.mev_ace, Some(switched.clone()));
        let response = lane.on_commit_certificate(&certificate(9, b.hash(), &[1, 2, 3])).unwrap();
        assert!(matches!(response.items[0], ace_te::ShareItem::Share(_)), "opened with the next root");
    }

    /// The lane record is in `state_root`. Its account
    /// has an entry, so changing any recorded field, including one envelope
    /// hash, changes the root; the record reads back as written.
    #[test]
    fn the_lane_record_is_committed_by_the_state_root() {
        let record = LaneRecord {
            slot: 9,
            timestamp_ms: 1_009,
            env_hashes: vec![[1; 32], [2; 32]],
        };
        let root_of = |record: &LaneRecord| {
            let mut state = StateTree::new();
            record.write(&mut state);
            assert_eq!(LaneRecord::read(&state, 0), *record);
            state.compute_root()
        };
        let root = root_of(&record);
        for changed in [
            LaneRecord { slot: 10, ..record.clone() },
            LaneRecord { timestamp_ms: 1_010, ..record.clone() },
            LaneRecord { env_hashes: vec![[1; 32], [3; 32]], ..record.clone() },
            LaneRecord { env_hashes: vec![[1; 32]], ..record.clone() },
        ] {
            assert_ne!(root_of(&changed), root, "{changed:?}");
        }
        // A shorter record clears the hashes of the longer one it replaces.
        let mut state = StateTree::new();
        record.write(&mut state);
        let shorter = LaneRecord { env_hashes: vec![[1; 32]], ..record.clone() };
        shorter.write(&mut state);
        assert_eq!(LaneRecord::read(&state, 0), shorter);
        assert_eq!(state.get_storage(&LaneRecord::account(), &LaneRecord::slot_key(2)), [0u8; 32]);
    }

    /// The bodies of the recorded envelopes come from the
    /// held block only when its envelopes have exactly the recorded hashes;
    /// a tampered body, a missing block or another block is refused.
    #[test]
    fn recorded_envelopes_are_taken_only_from_a_matching_block() {
        let c = committee(&[1, 2, 3, 4]);
        let envs = vec![envelope(&c, 0), envelope(&c, 1)];
        let b = block(5, c.root(), &envs);
        let record = LaneRecord {
            slot: 5,
            timestamp_ms: b.header.timestamp,
            env_hashes: envs.iter().map(EncryptedEnvelope::env_hash).collect(),
        };
        assert_eq!(record.envelopes_from(|| Some(b.clone())).unwrap(), envs);
        assert!(record.envelopes_from(|| None).unwrap_err().contains("not held"));
        let mut tampered = b.clone();
        tampered.encrypted[1].envelope.body[0] ^= 1;
        assert!(record.envelopes_from(|| Some(tampered)).unwrap_err().contains("not the ones"));
        assert!(record.envelopes_from(|| Some(block(6, c.root(), &envs))).is_err());
        let empty = LaneRecord { env_hashes: Vec::new(), ..record };
        assert!(empty.envelopes_from(|| panic!("no block is read without envelopes")).unwrap().is_empty());
    }

    /// The envelope status comes from the block database, so after
    /// the node restarts (the database is reopened and a new lane starts on
    /// it) an included envelope still reports `Included`, and one whose
    /// verdict a later block carried reports `Resolved`.
    #[test]
    fn envelope_status_survives_a_restart() {
        use ace_model::RocksDbBlockStore;
        let c = committee(&[1, 2, 3, 4]);
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("blocks");
        let status = |store: RocksDbBlockStore, hash: &[u8; 32]| {
            let committees = store.committee_store();
            let (scratch, _) = lane(None, &c);
            let lane = Arc::new(EncryptedLane::new(
                GENESIS,
                CHAIN,
                params(),
                Arc::clone(&scratch.mempool),
                Arc::clone(&scratch.state),
                committees,
            ));
            lane.start(Some(c.clone()));
            let provider = LaneRpcProvider {
                lane,
                block_store: Arc::new(RwLock::new(store)),
                outbound: mpsc::channel(4).0,
                receipts: Arc::new(RwLock::new(TxReceiptStore::new())),
            };
            provider.envelope_status(hash)
        };
        let (resolved_env, included_env) = (envelope(&c, 0), envelope(&c, 1));
        let b5 = block(5, c.root(), &[resolved_env.clone()]);
        let mut b6 = BlockBuilder::new(6, b5.hash(), [0; 32], [1; 32])
            .with_next_committee_root(c.root());
        b6.add_envelope(included_env.clone()).unwrap();
        let mut b6 = b6.build([0; 32], 1_006);
        b6.mev_ace.verdicts = vec![EnvelopeVerdict::Undecryptable];
        {
            let store = RocksDbBlockStore::open(&path).unwrap();
            let (scratch, _) = lane(None, &c);
            let lane = EncryptedLane::new(
                GENESIS,
                CHAIN,
                params(),
                Arc::clone(&scratch.mempool),
                Arc::clone(&scratch.state),
                store.committee_store(),
            );
            lane.start(Some(c.clone()));
            for b in [&b5, &b6] {
                lane.note_block(&b.header, b.hash(), &b.encrypted, &b.mev_ace, Some(c.clone()));
            }
        }
        assert_eq!(
            status(RocksDbBlockStore::open(&path).unwrap(), &resolved_env.env_hash()),
            EncryptedTxStatus::Resolved {
                included_height: 5,
                resolved_height: 6,
                verdict: EnvelopeOutcome::Undecryptable,
                success: None,
            }
        );
        assert_eq!(
            status(RocksDbBlockStore::open(&path).unwrap(), &included_env.env_hash()),
            EncryptedTxStatus::Included { included_height: 6 }
        );
    }

    /// The committee encoding of the block database round-trips and is bound
    /// to its root.
    #[test]
    fn stored_committees_decode_only_under_their_root() {
        let c = committee(&[1, 2, 3, 4, 5]);
        let encoded = encode_committee(&c);
        assert_eq!(decode_committee(GENESIS, CHAIN, &c.root(), &encoded).unwrap().root(), c.root());
        assert!(decode_committee(GENESIS, CHAIN, &[0; 32], &encoded).is_none());
        assert!(decode_committee(GENESIS, CHAIN + 1, &c.root(), &encoded).is_none());
        assert!(decode_committee(GENESIS, CHAIN, &c.root(), &encoded[..encoded.len() - 1]).is_none());
    }

    /// The committees by root and the committee-change index
    /// live in the block database, so after the node restarts (the database
    /// is reopened and a new lane starts on it) `ace_getCommitteeProof`
    /// returns the same proof, including the change and the committee
    /// replaced before the restart.
    #[test]
    fn committee_proof_survives_a_restart() {
        use ace_model::RocksDbBlockStore;
        let old = committee(&[1, 2, 3, 4]);
        let new = committee(&[1, 2, 3, 4, 5]);
        // Blocks 1..=4 under the old committee, block 5 changes it, blocks 6..=8 under the new one.
        let mut blocks = Vec::new();
        let mut parent = [0u8; 32];
        for h in 1..=8u64 {
            let root = if h < 5 { old.root() } else { new.root() };
            let block = BlockBuilder::new(h, parent, [0; 32], [1; 32])
                .with_next_committee_root(root)
                .build([0; 32], 1_000 + h);
            parent = block.hash();
            blocks.push(block);
        }
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("blocks");
        let open_lane = |store: &Arc<RwLock<RocksDbBlockStore>>, current: &ace_te::Committee| {
            let (scratch, _) = lane(None, current);
            let lane = Arc::new(EncryptedLane::new(
                GENESIS,
                CHAIN,
                params(),
                Arc::clone(&scratch.mempool),
                Arc::clone(&scratch.state),
                store.read().committee_store(),
            ));
            let provider = LaneRpcProvider {
                lane: Arc::clone(&lane),
                block_store: Arc::clone(store),
                outbound: mpsc::channel(4).0,
                receipts: Arc::new(RwLock::new(TxReceiptStore::new())),
            };
            (lane, provider)
        };
        let proof = |store: &Arc<RwLock<RocksDbBlockStore>>, provider: &dyn EncryptedLaneProvider| {
            serde_json::to_value(
                ace_rpc::encrypted_lane::committee_proof(&**store, Some(provider), 1).unwrap(),
            )
            .unwrap()
        };
        let before = {
            let store = Arc::new(RwLock::new(RocksDbBlockStore::open(&path).unwrap()));
            let (lane, provider) = open_lane(&store, &old);
            lane.start(Some(old.clone()));
            for block in &blocks {
                let voters = if block.header.slot < 5 { vec![1, 2, 3] } else { vec![1, 2, 3, 4] };
                let cert = certificate(block.header.slot, block.hash(), &voters);
                let mut s = store.write();
                s.put_block(block.clone()).unwrap();
                s.put_commit_certificate(block.header.slot, bincode::serialize(&cert).unwrap());
                drop(s);
                let next = if block.header.slot < 5 { old.clone() } else { new.clone() };
                lane.note_block(&block.header, block.hash(), &[], &Default::default(), Some(next));
            }
            assert_eq!(provider.committee_change_heights(0, 100).unwrap(), vec![5]);
            proof(&store, &provider)
        };
        assert_eq!(before["changes"].as_array().unwrap().len(), 1);
        assert_eq!(before["changes"][0]["header"]["slot"], 5);

        let store = Arc::new(RwLock::new(RocksDbBlockStore::open(&path).unwrap()));
        let (lane, provider) = open_lane(&store, &new);
        lane.start(Some(new.clone()));
        assert!(lane.committee_by_root(&old.root()).is_some(), "the replaced committee survives the restart");
        assert_eq!(provider.committee_change_heights(0, 100).unwrap(), vec![5]);
        assert_eq!(proof(&store, &provider), before);
    }
}
