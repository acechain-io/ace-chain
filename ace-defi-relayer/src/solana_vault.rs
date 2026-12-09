//! Solana L2 vault (`ace-sol-vault`) client for the relayer.
//!
//! The Solana counterpart of `evm_vault.rs`: scan the vault program's events at
//! a rooted (finalized) commitment, send `pool` / `commit` / `mark_minted`, and
//! read the vault account.
//!
//! This talks JSON-RPC directly and builds legacy transactions by hand instead
//! of using `solana-sdk`: that crate pins `curve25519-dalek 3` and `zeroize`
//! versions which cannot coexist with `ed25519-dalek 2` in this workspace.

use std::collections::HashMap;

use base64_engine::decode_base64;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tiny_keccak::{Hasher, Keccak};
use tracing::debug;

use crate::error::{RelayerError, Result};

pub const DEPOSIT_TREE_DEPTH: usize = 160;
pub const MAX_TX_BYTES: usize = 1232;

const STATEMENT_DOMAIN: &[u8] = b"ACE-SOL-L2-COMMIT-V1";
const ATTESTATION_DOMAIN: &[u8] = b"ACE-PHASE-B-ATTESTATION-V2";

fn rpc_err(msg: impl Into<String>) -> RelayerError {
    RelayerError::RpcError(msg.into())
}

/// Minimal standard-alphabet base64 decoder (no padding required to be exact).
mod base64_engine {
    pub fn decode_base64(input: &str) -> Option<Vec<u8>> {
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut lookup = [255u8; 256];
        for (i, c) in TABLE.iter().enumerate() {
            lookup[*c as usize] = i as u8;
        }
        let mut out = Vec::with_capacity(input.len() * 3 / 4);
        let mut buf = 0u32;
        let mut bits = 0u32;
        for c in input.bytes() {
            if c == b'=' || c == b'\n' || c == b'\r' {
                continue;
            }
            let v = lookup[c as usize];
            if v == 255 {
                return None;
            }
            buf = (buf << 6) | v as u32;
            bits += 6;
            if bits >= 8 {
                bits -= 8;
                out.push((buf >> bits) as u8);
                buf &= (1 << bits) - 1;
            }
        }
        Some(out)
    }

    pub fn encode_base64(input: &[u8]) -> String {
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
        for chunk in input.chunks(3) {
            let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
            let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
            out.push(TABLE[(n >> 18) as usize & 63] as char);
            out.push(TABLE[(n >> 12) as usize & 63] as char);
            out.push(if chunk.len() > 1 { TABLE[(n >> 6) as usize & 63] as char } else { '=' });
            out.push(if chunk.len() > 2 { TABLE[n as usize & 63] as char } else { '=' });
        }
        out
    }
}

pub use base64_engine::encode_base64;

// ───────────────────────── hashing and encoding ─────────────────────────

fn keccak(parts: &[&[u8]]) -> [u8; 32] {
    let mut hasher = Keccak::v256();
    for part in parts {
        hasher.update(part);
    }
    let mut out = [0u8; 32];
    hasher.finalize(&mut out);
    out
}

fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize().into()
}

fn u256_be(v: u64) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[24..].copy_from_slice(&v.to_be_bytes());
    out
}

/// Anchor instruction discriminator: `sha256("global:<name>")[..8]`.
pub fn ix_discriminator(name: &str) -> [u8; 8] {
    sha256(&[format!("global:{name}").as_bytes()])[..8].try_into().unwrap()
}

/// Anchor event discriminator: `sha256("event:<Name>")[..8]`.
pub fn event_discriminator(name: &str) -> [u8; 8] {
    sha256(&[format!("event:{name}").as_bytes()])[..8].try_into().unwrap()
}

pub fn pubkey(s: &str) -> Result<[u8; 32]> {
    bs58::decode(s)
        .into_vec()
        .ok()
        .and_then(|v| <[u8; 32]>::try_from(v).ok())
        .ok_or_else(|| RelayerError::ConfigError(format!("invalid Solana address {s:?}")))
}

pub fn pubkey_str(key: &[u8; 32]) -> String {
    bs58::encode(key).into_string()
}

/// `findProgramAddress`: the first bump from 255 down whose hash is off the curve.
pub fn find_program_address(seeds: &[&[u8]], program_id: &[u8; 32]) -> ([u8; 32], u8) {
    for bump in (0..=255u8).rev() {
        let mut parts: Vec<&[u8]> = seeds.to_vec();
        let bump_arr = [bump];
        parts.push(&bump_arr);
        parts.push(program_id);
        parts.push(b"ProgramDerivedAddress");
        let hash = sha256(&parts);
        // A valid public key must decompress to a curve point; a PDA must not.
        if VerifyingKey::from_bytes(&hash).is_err() {
            return (hash, bump);
        }
    }
    unreachable!("no off-curve PDA found for any bump")
}

pub fn vault_pda(program_id: &[u8; 32]) -> [u8; 32] {
    find_program_address(&[b"vault"], program_id).0
}

/// The vault instance's identity: `phase_b_vault_id(programId, vaultPda)`, as the program
/// binds it into every statement and the founder registers it for `solana` on ACE.
pub fn vault_id(program_id: &[u8; 32]) -> [u8; 32] {
    ace_defi::phase_b_vault_id(program_id, &vault_pda(program_id))
}

pub fn lock_pda(program_id: &[u8; 32], deposit_id: &[u8; 32]) -> [u8; 32] {
    find_program_address(&[b"deposit", deposit_id], program_id).0
}

/// The `__event_authority` PDA that signs the program's `emit_cpi!` self-invocations. Every instruction that emits an
/// event takes it, followed by the program account, after its own accounts (Anchor's `#[event_cpi]`).
pub fn event_authority_pda(program_id: &[u8; 32]) -> [u8; 32] {
    find_program_address(&[b"__event_authority"], program_id).0
}

fn event_cpi_accounts(program_id: &[u8; 32]) -> [AccountMeta; 2] {
    [
        AccountMeta::readonly(event_authority_pda(program_id), false),
        AccountMeta::readonly(*program_id, false),
    ]
}

// ───────────────────────── transactions ─────────────────────────

#[derive(Debug, Clone)]
pub struct AccountMeta {
    pub pubkey: [u8; 32],
    pub is_signer: bool,
    pub is_writable: bool,
}

impl AccountMeta {
    pub fn new(pubkey: [u8; 32], is_signer: bool) -> Self {
        Self { pubkey, is_signer, is_writable: true }
    }
    pub fn readonly(pubkey: [u8; 32], is_signer: bool) -> Self {
        Self { pubkey, is_signer, is_writable: false }
    }
}

#[derive(Debug, Clone)]
pub struct Instruction {
    pub program_id: [u8; 32],
    pub accounts: Vec<AccountMeta>,
    pub data: Vec<u8>,
}

fn shortvec(len: usize, out: &mut Vec<u8>) {
    let mut rem = len as u16;
    loop {
        let mut byte = (rem & 0x7f) as u8;
        rem >>= 7;
        if rem != 0 {
            byte |= 0x80;
            out.push(byte);
        } else {
            out.push(byte);
            break;
        }
    }
}

/// Compile `ixs` into a signed legacy transaction. `signers[0]` pays the fee.
pub fn build_legacy_tx(
    signers: &[&SigningKey],
    ixs: &[Instruction],
    recent_blockhash: [u8; 32],
) -> Vec<u8> {
    // key -> (signer, writable)
    let mut flags: HashMap<[u8; 32], (bool, bool)> = HashMap::new();
    let payer = signers[0].verifying_key().to_bytes();
    flags.insert(payer, (true, true));
    for ix in ixs {
        for meta in &ix.accounts {
            let entry = flags.entry(meta.pubkey).or_insert((false, false));
            entry.0 |= meta.is_signer;
            entry.1 |= meta.is_writable;
        }
        flags.entry(ix.program_id).or_insert((false, false));
    }
    let class = |key: &[u8; 32]| -> u8 {
        let (signer, writable) = flags[key];
        match (signer, writable) {
            (true, true) => 0,
            (true, false) => 1,
            (false, true) => 2,
            (false, false) => 3,
        }
    };
    let mut keys: Vec<[u8; 32]> = flags.keys().cloned().collect();
    // The fee payer must be first; otherwise order by class, then by key for determinism.
    keys.sort_by_key(|k| (if *k == payer { 0 } else { 1 }, class(k), *k));
    let num_signers = keys.iter().filter(|k| flags[*k].0).count() as u8;
    let ro_signed = keys.iter().filter(|k| class(k) == 1).count() as u8;
    let ro_unsigned = keys.iter().filter(|k| class(k) == 3).count() as u8;

    let mut message = vec![num_signers, ro_signed, ro_unsigned];
    shortvec(keys.len(), &mut message);
    for key in &keys {
        message.extend_from_slice(key);
    }
    message.extend_from_slice(&recent_blockhash);
    shortvec(ixs.len(), &mut message);
    for ix in ixs {
        let index = |key: &[u8; 32]| keys.iter().position(|k| k == key).unwrap() as u8;
        message.push(index(&ix.program_id));
        shortvec(ix.accounts.len(), &mut message);
        for meta in &ix.accounts {
            message.push(index(&meta.pubkey));
        }
        shortvec(ix.data.len(), &mut message);
        message.extend_from_slice(&ix.data);
    }

    let mut tx = Vec::new();
    shortvec(num_signers as usize, &mut tx);
    for key in keys.iter().take(num_signers as usize) {
        let signer = signers
            .iter()
            .find(|s| s.verifying_key().to_bytes() == *key)
            .expect("every required signer key was supplied");
        tx.extend_from_slice(&signer.sign(&message).to_bytes());
    }
    tx.extend_from_slice(&message);
    tx
}

// ───────────────────────── program-specific encoders ─────────────────────────

/// `Certificate` as the program deserializes it (Borsh).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SolCertificate {
    pub epoch: u64,
    pub height: u64,
    pub block_hash: [u8; 32],
    pub state_root: [u8; 32],
    pub withdrawals_root: [u8; 32],
    pub deposits_root: [u8; 32],
    /// The attested ACE block's header time, Unix milliseconds.
    pub ace_timestamp_ms: u64,
}

impl SolCertificate {
    pub fn borsh(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(24 + 32 * 4);
        out.extend_from_slice(&self.epoch.to_le_bytes());
        out.extend_from_slice(&self.height.to_le_bytes());
        out.extend_from_slice(&self.block_hash);
        out.extend_from_slice(&self.state_root);
        out.extend_from_slice(&self.withdrawals_root);
        out.extend_from_slice(&self.deposits_root);
        out.extend_from_slice(&self.ace_timestamp_ms.to_le_bytes());
        out
    }
}

/// `keccak256(abi.encode(STATEMENT_DOMAIN, aceChainId, aceGenesisHash, destinationDomain, vaultId, epoch,
/// height, blockHash, stateRoot, withdrawalsRoot, depositsRoot, aceTimestampMs))`, as the program computes it.
pub fn header_digest(
    ace_chain_id: u64,
    ace_genesis_hash: &[u8; 32],
    destination_domain: &[u8; 32],
    vault_id: &[u8; 32],
    c: &SolCertificate,
) -> [u8; 32] {
    keccak(&[
        &keccak(&[STATEMENT_DOMAIN]),
        &u256_be(ace_chain_id),
        ace_genesis_hash,
        destination_domain,
        vault_id,
        &u256_be(c.epoch),
        &u256_be(c.height),
        &c.block_hash,
        &c.state_root,
        &c.withdrawals_root,
        &c.deposits_root,
        &u256_be(c.ace_timestamp_ms),
    ])
}

/// `keccak256(abi.encode(ATTESTATION_DOMAIN, headerDigest, voter))`.
pub fn attestation_digest(header: &[u8; 32], voter: &[u8; 32]) -> [u8; 32] {
    keccak(&[&keccak(&[ATTESTATION_DOMAIN]), header, voter])
}

/// One committee signature over a voter's attestation digest.
#[derive(Debug, Clone)]
pub struct SolAttestation {
    pub attestor: [u8; 32],
    pub message: [u8; 32],
    pub signature: [u8; 64],
}

/// A single native Ed25519-program instruction carrying every attestation.
///
/// Layout: `[count, 0]`, then `count` 14-byte offset records, then for each
/// signature `pubkey(32) ‖ signature(64) ‖ message(32)`. All indices are
/// `u16::MAX`, i.e. the data lives in this instruction.
pub fn ed25519_instruction(attestations: &[SolAttestation]) -> Instruction {
    let n = attestations.len();
    let base = 2 + 14 * n;
    let mut data = vec![n as u8, 0];
    for i in 0..n {
        let at = (base + i * 128) as u16;
        for field in [at + 32, u16::MAX, at, u16::MAX, at + 96, 32, u16::MAX] {
            data.extend_from_slice(&field.to_le_bytes());
        }
    }
    for a in attestations {
        data.extend_from_slice(&a.attestor);
        data.extend_from_slice(&a.signature);
        data.extend_from_slice(&a.message);
    }
    Instruction {
        program_id: pubkey("Ed25519SigVerify111111111111111111111111111").unwrap(),
        accounts: vec![],
        data,
    }
}

pub fn compute_budget_instruction(units: u32) -> Instruction {
    let mut data = vec![2u8];
    data.extend_from_slice(&units.to_le_bytes());
    Instruction {
        program_id: pubkey("ComputeBudget111111111111111111111111111111").unwrap(),
        accounts: vec![],
        data,
    }
}

pub fn pool_instruction(program_id: &[u8; 32], deposit_id: &[u8; 32]) -> Instruction {
    let mut data = ix_discriminator("pool").to_vec();
    data.extend_from_slice(deposit_id);
    Instruction {
        program_id: *program_id,
        accounts: vec![
            AccountMeta::readonly(vault_pda(program_id), false),
            AccountMeta::new(lock_pda(program_id, deposit_id), false),
        ]
        .into_iter()
        .chain(event_cpi_accounts(program_id))
        .collect(),
        data,
    }
}

pub fn commit_instruction(program_id: &[u8; 32], cert: &SolCertificate) -> Instruction {
    let mut data = ix_discriminator("commit").to_vec();
    data.extend_from_slice(&cert.borsh());
    Instruction {
        program_id: *program_id,
        accounts: vec![
            AccountMeta::new(vault_pda(program_id), false),
            AccountMeta::readonly(
                pubkey("Sysvar1nstructions1111111111111111111111111").unwrap(),
                false,
            ),
        ]
        .into_iter()
        .chain(event_cpi_accounts(program_id))
        .collect(),
        data,
    }
}

/// Sparse-tree proof in the compressed form the program takes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompressedProof {
    pub bitmap: [u8; 20],
    pub siblings: Vec<[u8; 32]>,
}

/// Empty-subtree hashes: `zeros[0] = 0`, `zeros[i + 1] = keccak(zeros[i] ‖ zeros[i])`.
pub fn zero_hashes(depth: usize) -> Vec<[u8; 32]> {
    let mut zeros = vec![[0u8; 32]];
    for i in 0..depth {
        zeros.push(keccak(&[&zeros[i], &zeros[i]]));
    }
    zeros
}

/// Compress a full 160-sibling proof by dropping empty-subtree siblings.
pub fn compress_proof(full: &[[u8; 32]]) -> Result<CompressedProof> {
    if full.len() != DEPOSIT_TREE_DEPTH {
        return Err(RelayerError::DepositError(format!(
            "deposit proof must have {DEPOSIT_TREE_DEPTH} siblings, got {}",
            full.len()
        )));
    }
    let zeros = zero_hashes(DEPOSIT_TREE_DEPTH);
    let mut bitmap = [0u8; 20];
    let mut siblings = Vec::new();
    for (i, sibling) in full.iter().enumerate() {
        if *sibling != zeros[i] {
            bitmap[i / 8] |= 1 << (i % 8);
            siblings.push(*sibling);
        }
    }
    Ok(CompressedProof { bitmap, siblings })
}

pub fn mark_minted_instruction(
    program_id: &[u8; 32],
    deposit_id: &[u8; 32],
    proof: &CompressedProof,
) -> Instruction {
    let mut data = ix_discriminator("mark_minted").to_vec();
    data.extend_from_slice(deposit_id);
    data.extend_from_slice(&proof.bitmap);
    data.extend_from_slice(&(proof.siblings.len() as u32).to_le_bytes());
    for sibling in &proof.siblings {
        data.extend_from_slice(sibling);
    }
    Instruction {
        program_id: *program_id,
        accounts: vec![
            AccountMeta::readonly(vault_pda(program_id), false),
            AccountMeta::new(lock_pda(program_id, deposit_id), false),
        ]
        .into_iter()
        .chain(event_cpi_accounts(program_id))
        .collect(),
        data,
    }
}

pub const TOKEN_PROGRAM: &str = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA";
pub const ASSOCIATED_TOKEN_PROGRAM: &str = "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL";
pub const UPGRADEABLE_LOADER: &str = "BPFLoaderUpgradeab1e11111111111111111111111";
pub const WITHDRAWAL_TREE_DEPTH: usize = 20;

/// The upgradeable loader's `ProgramData` account of `program_id`, which records its upgrade authority.
pub fn program_data_address(program_id: &[u8; 32]) -> [u8; 32] {
    find_program_address(&[program_id], &pubkey(UPGRADEABLE_LOADER).unwrap()).0
}

pub fn released_pda(program_id: &[u8; 32], withdrawal_id: &[u8; 32]) -> [u8; 32] {
    find_program_address(&[b"released", withdrawal_id], program_id).0
}

pub fn associated_token_address(owner: &[u8; 32], mint: &[u8; 32]) -> [u8; 32] {
    find_program_address(
        &[owner, &pubkey(TOKEN_PROGRAM).unwrap(), mint],
        &pubkey(ASSOCIATED_TOKEN_PROGRAM).unwrap(),
    )
    .0
}

/// Creates the recipient's token account if it does not exist; a no-op if it does.
pub fn create_ata_idempotent_instruction(
    payer: &[u8; 32],
    owner: &[u8; 32],
    mint: &[u8; 32],
) -> Instruction {
    Instruction {
        program_id: pubkey(ASSOCIATED_TOKEN_PROGRAM).unwrap(),
        accounts: vec![
            AccountMeta::new(*payer, true),
            AccountMeta::new(associated_token_address(owner, mint), false),
            AccountMeta::readonly(*owner, false),
            AccountMeta::readonly(*mint, false),
            AccountMeta::readonly([0u8; 32], false),
            AccountMeta::readonly(pubkey(TOKEN_PROGRAM).unwrap(), false),
        ],
        data: vec![1],
    }
}

/// `ReleaseArgs` plus the Merkle proof, as `ace_sol_vault::release` takes them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseCall {
    pub withdrawal_id: [u8; 32],
    pub mint: [u8; 32],
    pub recipient: [u8; 32],
    pub amount: u64,
    pub proof: Vec<[u8; 32]>,
    pub proof_index: u64,
}

pub fn release_instruction(program_id: &[u8; 32], payer: &[u8; 32], call: &ReleaseCall) -> Instruction {
    let mut data = ix_discriminator("release").to_vec();
    data.extend_from_slice(&call.withdrawal_id);
    data.extend_from_slice(&call.mint);
    data.extend_from_slice(&call.recipient);
    data.extend_from_slice(&call.amount.to_le_bytes());
    data.extend_from_slice(&(call.proof.len() as u32).to_le_bytes());
    for node in &call.proof {
        data.extend_from_slice(node);
    }
    data.extend_from_slice(&call.proof_index.to_le_bytes());
    Instruction {
        program_id: *program_id,
        accounts: vec![
            AccountMeta::readonly(vault_pda(program_id), false),
            AccountMeta::new(released_pda(program_id, &call.withdrawal_id), false),
            AccountMeta::new(associated_token_address(&vault_pda(program_id), &call.mint), false),
            AccountMeta::readonly(call.mint, false),
            AccountMeta::new(associated_token_address(&call.recipient, &call.mint), false),
            AccountMeta::new(*payer, true),
            AccountMeta::readonly(pubkey(TOKEN_PROGRAM).unwrap(), false),
            AccountMeta::readonly([0u8; 32], false),
        ]
        .into_iter()
        .chain(event_cpi_accounts(program_id))
        .collect(),
        data,
    }
}

/// `keccak256("ACE-PHASE-B-DESTINATION-V1" ‖ destination)`: what the vault stores as its destination domain.
pub fn destination_domain_for(destination: &str) -> [u8; 32] {
    keccak(&[b"ACE-PHASE-B-DESTINATION-V1", destination.as_bytes()])
}

/// Constructor arguments of `ace_sol_vault::initialize`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InitializeCall {
    pub ace_chain_id: u64,
    pub ace_genesis_hash: [u8; 32],
    pub destination: String,
    pub rotation_delay: i64,
    pub hatch_delay: i64,
    pub unbond_delay: i64,
    pub escape_delay: i64,
    pub epoch: u64,
    pub quorum_bps: u64,
    pub validators: Vec<CommitteeMember>,
}

/// `initialize`: creates the vault PDA; `governor` must be the program's upgrade authority, becomes the governor and
/// pays the rent.
pub fn initialize_instruction(program_id: &[u8; 32], governor: &[u8; 32], call: &InitializeCall) -> Instruction {
    let mut data = ix_discriminator("initialize").to_vec();
    data.extend_from_slice(&call.ace_chain_id.to_le_bytes());
    data.extend_from_slice(&call.ace_genesis_hash);
    data.extend_from_slice(&(call.destination.len() as u32).to_le_bytes());
    data.extend_from_slice(call.destination.as_bytes());
    for delay in [call.rotation_delay, call.hatch_delay, call.unbond_delay, call.escape_delay] {
        data.extend_from_slice(&delay.to_le_bytes());
    }
    data.extend_from_slice(&call.epoch.to_le_bytes());
    data.extend_from_slice(&call.quorum_bps.to_le_bytes());
    data.extend_from_slice(&(call.validators.len() as u32).to_le_bytes());
    for v in &call.validators {
        data.extend_from_slice(&v.ace_id);
        data.extend_from_slice(&v.attestor);
        data.extend_from_slice(&v.stake.to_le_bytes());
    }
    Instruction {
        program_id: *program_id,
        accounts: vec![
            AccountMeta::new(vault_pda(program_id), false),
            AccountMeta::new(*governor, true),
            AccountMeta::readonly([0u8; 32], false),
            AccountMeta::readonly(*program_id, false),
            AccountMeta::readonly(program_data_address(program_id), false),
        ],
        data,
    }
}

pub fn token_config_pda(program_id: &[u8; 32], mint: &[u8; 32]) -> [u8; 32] {
    find_program_address(&[b"token", mint], program_id).0
}

/// `set_token_scale`: enables `mint` (one-time) and creates the vault's token account for it.
pub fn set_token_scale_instruction(
    program_id: &[u8; 32],
    governor: &[u8; 32],
    mint: &[u8; 32],
    scale: u64,
) -> Instruction {
    let vault = vault_pda(program_id);
    let mut data = ix_discriminator("set_token_scale").to_vec();
    data.extend_from_slice(&scale.to_le_bytes());
    Instruction {
        program_id: *program_id,
        accounts: vec![
            AccountMeta::readonly(vault, false),
            AccountMeta::new(token_config_pda(program_id, mint), false),
            AccountMeta::readonly(*mint, false),
            AccountMeta::new(associated_token_address(&vault, mint), false),
            AccountMeta::new(*governor, true),
            AccountMeta::readonly(pubkey(TOKEN_PROGRAM).unwrap(), false),
            AccountMeta::readonly(pubkey(ASSOCIATED_TOKEN_PROGRAM).unwrap(), false),
            AccountMeta::readonly([0u8; 32], false),
        ],
        data,
    }
}

/// `transfer_governance`: hands the governor role to `next` (the multisig).
pub fn transfer_governance_instruction(program_id: &[u8; 32], governor: &[u8; 32], next: &[u8; 32]) -> Instruction {
    let mut data = ix_discriminator("transfer_governance").to_vec();
    data.extend_from_slice(next);
    Instruction {
        program_id: *program_id,
        accounts: vec![AccountMeta::new(vault_pda(program_id), false), AccountMeta::new(*governor, true)],
        data,
    }
}

/// The upgrade authority a `ProgramData` account records, `None` once it was set to final.
/// Layout (bincode `UpgradeableLoaderState::ProgramData`): tag 3 (u32 LE), slot (u64 LE), `Option<Pubkey>`.
pub fn program_data_upgrade_authority(data: &[u8]) -> Result<Option<[u8; 32]>> {
    let bad = || RelayerError::ConfigError("not a ProgramData account".into());
    if data.get(..4) != Some(&3u32.to_le_bytes()[..]) {
        return Err(bad());
    }
    match data.get(12) {
        Some(0) => Ok(None),
        Some(1) => Ok(Some(data.get(13..45).ok_or_else(bad)?.try_into().expect("32 bytes"))),
        _ => Err(bad()),
    }
}

/// `keccak256(withdrawalId ‖ mint ‖ recipient ‖ amount(u256))`, the leaf the program verifies.
pub fn withdrawal_leaf(withdrawal_id: &[u8; 32], mint: &[u8; 32], recipient: &[u8; 32], amount: u64) -> [u8; 32] {
    keccak(&[withdrawal_id, mint, recipient, &u256_be(amount)])
}

/// Fold a withdrawals-tree proof (`keccak(left ‖ right)`, bit `i` of `index` picks the side at level `i`).
pub fn withdrawal_root(leaf: [u8; 32], proof: &[[u8; 32]], index: u64) -> [u8; 32] {
    let mut node = leaf;
    for (i, sibling) in proof.iter().enumerate() {
        node = if (index >> i) & 1 == 0 {
            keccak(&[&node, sibling])
        } else {
            keccak(&[sibling, &node])
        };
    }
    node
}

/// ACE records the 32-byte `external_tx_hash` of a completed withdrawal, but a Solana
/// signature is 64 bytes. This is the commitment recorded in its place; the signature
/// itself stays findable through the withdrawal's `released` account.
pub fn signature_digest(signature: &[u8; 64]) -> [u8; 32] {
    sha256(&[b"ACE-SOL-TX-V1", signature])
}

// ───────────────────────── vault account ─────────────────────────

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitteeMember {
    pub ace_id: [u8; 32],
    pub attestor: [u8; 32],
    pub stake: u64,
}

/// The fields of the `Vault` account the relayer needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultState {
    pub governor: [u8; 32],
    pub ace_chain_id: u64,
    pub ace_genesis_hash: [u8; 32],
    pub destination_domain: [u8; 32],
    pub rotation_delay: i64,
    pub hatch_delay: i64,
    pub unbond_delay: i64,
    pub escape_delay: i64,
    pub deployed_at: i64,
    pub epoch: u64,
    pub quorum_bps: u64,
    pub total_stake: u64,
    pub validators: Vec<CommitteeMember>,
    pub last_commit_at: i64,
    pub last_commit_height: u64,
    pub last_withdrawals_root: [u8; 32],
    pub last_deposits_root: [u8; 32],
}

struct Cursor<'a> {
    data: &'a [u8],
    at: usize,
}

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self.at.checked_add(n).filter(|e| *e <= self.data.len());
        let end = end.ok_or_else(|| rpc_err("vault account is truncated"))?;
        let slice = &self.data[self.at..end];
        self.at = end;
        Ok(slice)
    }
    fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }
    fn i64(&mut self) -> Result<i64> {
        Ok(i64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }
    fn b32(&mut self) -> Result<[u8; 32]> {
        Ok(self.take(32)?.try_into().unwrap())
    }
}

impl VaultState {
    /// Parse an Anchor `Vault` account (8-byte discriminator, then Borsh).
    pub fn parse(data: &[u8]) -> Result<Self> {
        let mut c = Cursor { data, at: 0 };
        if c.take(8)? != &sha256(&[b"account:Vault"])[..8] {
            return Err(rpc_err("account is not an ace-sol-vault Vault"));
        }
        c.take(1)?; // bump
        let governor = c.b32()?;
        let ace_chain_id = c.u64()?;
        let ace_genesis_hash = c.b32()?;
        let destination_domain = c.b32()?;
        let rotation_delay = c.i64()?;
        let hatch_delay = c.i64()?;
        let unbond_delay = c.i64()?;
        let escape_delay = c.i64()?;
        let deployed_at = c.i64()?;
        let epoch = c.u64()?;
        let quorum_bps = c.u64()?;
        let total_stake = c.u64()?;
        let count = u32::from_le_bytes(c.take(4)?.try_into().unwrap()) as usize;
        let mut validators = Vec::with_capacity(count.min(64));
        for _ in 0..count {
            validators.push(CommitteeMember {
                ace_id: c.b32()?,
                attestor: c.b32()?,
                stake: c.u64()?,
            });
        }
        c.u64()?; // deposit_nonce
        let last_commit_at = c.i64()?;
        c.u64()?; // last_commit_epoch
        let last_commit_height = c.u64()?;
        c.b32()?; // last_block_hash
        c.b32()?; // last_state_root
        let last_withdrawals_root = c.b32()?;
        let last_deposits_root = c.b32()?;
        Ok(Self {
            governor,
            ace_chain_id,
            ace_genesis_hash,
            destination_domain,
            rotation_delay,
            hatch_delay,
            unbond_delay,
            escape_delay,
            deployed_at,
            epoch,
            quorum_bps,
            total_stake,
            validators,
            last_commit_at,
            last_commit_height,
            last_withdrawals_root,
            last_deposits_root,
        })
    }

    /// The vault freezes when no commit has landed for `escape_delay`.
    pub fn frozen(&self, now: i64) -> bool {
        let anchor = if self.last_commit_at == 0 { self.deployed_at } else { self.last_commit_at };
        now >= anchor.saturating_add(self.escape_delay)
    }

    /// Whether `signed_stake` clears the strict quorum the program enforces.
    pub fn meets_quorum(&self, signed_stake: u128) -> bool {
        signed_stake * 10_000 > self.total_stake as u128 * self.quorum_bps as u128
    }
}

/// The `scale` of an Anchor `TokenConfig` account (8-byte discriminator, mint, scale).
pub fn token_config_scale(data: &[u8]) -> Result<u64> {
    let mut c = Cursor { data, at: 0 };
    if c.take(8)? != &sha256(&[b"account:TokenConfig"])[..8] {
        return Err(rpc_err("account is not an ace-sol-vault TokenConfig"));
    }
    c.b32()?; // mint
    c.u64()
}

/// Pick committee signatures for `cert`, highest stake first, until the quorum is
/// met, verifying each one against the digest the program will recompute.
///
/// Fewer signatures keep the transaction under the 1232-byte limit; the program
/// only needs a quorum, not every vote. `vault_id` is the vault's own [`vault_id`].
pub fn select_attestations(
    state: &VaultState,
    vault_id: &[u8; 32],
    cert: &SolCertificate,
    votes: &[([u8; 32], [u8; 64])], // (voter ACE id, signature)
) -> Result<Vec<SolAttestation>> {
    if cert.epoch != state.epoch {
        return Err(RelayerError::FinalityError(format!(
            "certificate epoch {} does not match vault epoch {}",
            cert.epoch, state.epoch
        )));
    }
    let header = header_digest(state.ace_chain_id, &state.ace_genesis_hash, &state.destination_domain, vault_id, cert);
    let mut candidates = Vec::new();
    for member in &state.validators {
        let Some((_, signature)) = votes.iter().find(|(voter, _)| *voter == member.ace_id) else {
            continue;
        };
        let message = attestation_digest(&header, &member.ace_id);
        let key = VerifyingKey::from_bytes(&member.attestor)
            .map_err(|e| RelayerError::FinalityError(format!("bad committee key: {e}")))?;
        if key.verify(&message, &Signature::from_bytes(signature)).is_err() {
            // A vote over a different statement (for example a different
            // destination domain) is no use here; leave it out.
            debug!(voter = hex::encode(member.ace_id), "attestation does not verify for the Solana statement");
            continue;
        }
        candidates.push((member.stake, SolAttestation {
            attestor: member.attestor,
            message,
            signature: *signature,
        }));
    }
    candidates.sort_by(|a, b| b.0.cmp(&a.0));
    let mut chosen = Vec::new();
    let mut stake = 0u128;
    for (member_stake, attestation) in candidates {
        chosen.push(attestation);
        stake += member_stake as u128;
        if state.meets_quorum(stake) {
            return Ok(chosen);
        }
    }
    Err(RelayerError::FinalityError(
        "certificate does not carry a quorum of valid Solana-statement attestations".into(),
    ))
}

// ───────────────────────── events ─────────────────────────

/// `DepositEvent` / `PooledEvent` payload (identical layout).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockEvent {
    pub deposit_id: [u8; 32],
    pub intent_id: [u8; 32],
    pub user: [u8; 32],
    pub mint: [u8; 32],
    pub amount: u64,
    pub ace_recipient: [u8; 32],
    pub timestamp: i64,
    pub nonce: u64,
}

/// `ReleasedEvent`: what a `release` actually paid.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleasedEvent {
    pub withdrawal_id: [u8; 32],
    pub mint: [u8; 32],
    pub recipient: [u8; 32],
    pub amount: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VaultEvent {
    Deposit(LockEvent),
    Pooled(LockEvent),
    Released(ReleasedEvent),
}

fn parse_released_event(body: &[u8]) -> Option<ReleasedEvent> {
    let mut c = Cursor { data: body, at: 0 };
    let event = ReleasedEvent {
        withdrawal_id: c.b32().ok()?,
        mint: c.b32().ok()?,
        recipient: c.b32().ok()?,
        amount: c.u64().ok()?,
    };
    c.u64().ok()?; // epoch
    c.u64().ok()?; // ace_height
    c.b32().ok()?; // withdrawals_root
    (c.at == body.len()).then_some(event)
}

fn parse_lock_event(body: &[u8]) -> Option<LockEvent> {
    let mut c = Cursor { data: body, at: 0 };
    let event = LockEvent {
        deposit_id: c.b32().ok()?,
        intent_id: c.b32().ok()?,
        user: c.b32().ok()?,
        mint: c.b32().ok()?,
        amount: c.u64().ok()?,
        ace_recipient: c.b32().ok()?,
        timestamp: c.i64().ok()?,
        nonce: c.u64().ok()?,
    };
    (c.at == body.len()).then_some(event)
}

/// Anchor's `EVENT_IX_TAG_LE`: the data prefix of an `emit_cpi!` self-invocation.
pub(crate) const EVENT_IX_TAG_LE: [u8; 8] = 0x1d9acb512ea545e4u64.to_le_bytes();

/// Extract vault events from a `getTransaction` result (`jsonParsed` encoding).
///
/// The program emits events with `emit_cpi!`, so each is an inner instruction of the vault program whose data is
/// `EVENT_IX_TAG_LE ‖ event discriminator ‖ body`. Inner instructions are recorded in full, unlike logs, which the
/// runtime truncates and which anyone can make long. Only the program can make such an
/// instruction succeed: Anchor requires it to be signed by the program's `__event_authority` PDA, so an event
/// instruction of another program, or a forged one, does not count. Missing inner instructions are an error: the
/// events they hide would be read as absent.
pub fn parse_events(result: &Value, signature: &str, program_id: &[u8; 32]) -> Result<Vec<VaultEvent>> {
    let groups = result["meta"]["innerInstructions"]
        .as_array()
        .ok_or_else(|| rpc_err(format!("transaction {signature} has no inner instructions")))?;
    let program = pubkey_str(program_id);
    let deposit = event_discriminator("DepositEvent");
    let pooled = event_discriminator("PooledEvent");
    let released = event_discriminator("ReleasedEvent");
    let mut events = Vec::new();
    for ix in groups.iter().flat_map(|group| group["instructions"].as_array().into_iter().flatten()) {
        if ix["programId"].as_str() != Some(program.as_str()) {
            continue;
        }
        let Some(data) = ix["data"].as_str().and_then(|d| bs58::decode(d).into_vec().ok()) else { continue };
        let Some(event) = data.strip_prefix(&EVENT_IX_TAG_LE[..]) else { continue };
        if event.len() < 8 {
            continue;
        }
        let (disc, body) = event.split_at(8);
        if disc == deposit {
            events.extend(parse_lock_event(body).map(VaultEvent::Deposit));
        } else if disc == pooled {
            events.extend(parse_lock_event(body).map(VaultEvent::Pooled));
        } else if disc == released {
            events.extend(parse_released_event(body).map(VaultEvent::Released));
        }
    }
    Ok(events)
}

// ───────────────────────── RPC client ─────────────────────────

#[derive(Debug, Clone)]
pub struct SignatureInfo {
    pub signature: String,
    pub slot: u64,
    pub failed: bool,
}

#[derive(Debug, Clone)]
pub struct SolanaVaultClient {
    http: reqwest::Client,
    url: String,
    /// Commitment used to read events and state: `finalized` is Solana's
    /// rooted level and cannot be rolled back.
    pub read_commitment: String,
    pub program_id: [u8; 32],
}

impl SolanaVaultClient {
    pub fn new(url: impl Into<String>, program_id: [u8; 32], read_commitment: &str) -> Self {
        Self {
            http: crate::http_client(),
            url: url.into(),
            read_commitment: read_commitment.to_string(),
            program_id,
        }
    }

    pub async fn rpc(&self, method: &str, params: Value) -> Result<Value> {
        let response: Value = self
            .http
            .post(&self.url)
            .json(&json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}))
            .send()
            .await
            .map_err(|e| rpc_err(e.to_string()))?
            .json()
            .await
            .map_err(|e| rpc_err(e.to_string()))?;
        if let Some(error) = response.get("error") {
            return Err(rpc_err(format!("{method}: {error}")));
        }
        Ok(response["result"].clone())
    }

    pub async fn slot(&self) -> Result<u64> {
        self.rpc("getSlot", json!([{"commitment": self.read_commitment}]))
            .await?
            .as_u64()
            .ok_or_else(|| rpc_err("getSlot returned no slot"))
    }

    /// The cluster's own clock at the read commitment, which is what the
    /// program's `Clock::unix_timestamp` sees.
    pub async fn chain_time(&self) -> Result<i64> {
        let slot = self.slot().await?;
        self.rpc("getBlockTime", json!([slot]))
            .await?
            .as_i64()
            .ok_or_else(|| rpc_err("getBlockTime returned no time"))
    }

    pub async fn latest_blockhash(&self) -> Result<[u8; 32]> {
        let r = self.rpc("getLatestBlockhash", json!([{"commitment": "confirmed"}])).await?;
        pubkey(r["value"]["blockhash"].as_str().unwrap_or_default())
            .map_err(|_| rpc_err("getLatestBlockhash returned no blockhash"))
    }

    pub async fn account_data(&self, key: &[u8; 32]) -> Result<Option<Vec<u8>>> {
        let r = self
            .rpc(
                "getAccountInfo",
                json!([pubkey_str(key), {"encoding": "base64", "commitment": self.read_commitment}]),
            )
            .await?;
        let value = &r["value"];
        if value.is_null() {
            return Ok(None);
        }
        let b64 = value["data"][0].as_str().ok_or_else(|| rpc_err("account data missing"))?;
        decode_base64(b64).map(Some).ok_or_else(|| rpc_err("account data is not base64"))
    }

    pub async fn vault_state(&self) -> Result<VaultState> {
        let data = self
            .account_data(&vault_pda(&self.program_id))
            .await?
            .ok_or_else(|| RelayerError::ConfigError("the vault account is not initialized".into()))?;
        VaultState::parse(&data)
    }

    /// Signatures touching the program at the read commitment, newest first.
    pub async fn signatures(&self, before: Option<&str>, limit: usize) -> Result<Vec<SignatureInfo>> {
        let mut options = json!({"commitment": self.read_commitment, "limit": limit});
        if let Some(before) = before {
            options["before"] = json!(before);
        }
        let r = self
            .rpc("getSignaturesForAddress", json!([pubkey_str(&self.program_id), options]))
            .await?;
        signature_rows(&r)
    }

    pub async fn transaction(&self, signature: &str) -> Result<Value> {
        let r = self
            .rpc(
                "getTransaction",
                json!([signature, {
                    "encoding": "jsonParsed",
                    "commitment": self.read_commitment,
                    "maxSupportedTransactionVersion": 0
                }]),
            )
            .await?;
        if r.is_null() {
            // A listed signature whose transaction is missing must hold the scan cursor, not read as no events.
            return Err(RelayerError::RpcError(format!(
                "getTransaction returned null for {signature}"
            )));
        }
        Ok(r)
    }

    /// Every vault event in finalized slots `(after_slot, up_to_slot]`, oldest first.
    pub async fn scan_events(&self, after_slot: u64, up_to_slot: u64) -> Result<Vec<(u64, VaultEvent)>> {
        const PAGE: usize = 200;
        let mut found: Vec<(u64, String)> = Vec::new();
        let mut before: Option<String> = None;
        'pages: loop {
            let page = self.signatures(before.as_deref(), PAGE).await?;
            if page.is_empty() {
                break;
            }
            for info in &page {
                if info.slot <= after_slot {
                    break 'pages;
                }
                if info.slot <= up_to_slot && !info.failed {
                    found.push((info.slot, info.signature.clone()));
                }
            }
            if page.len() < PAGE {
                break;
            }
            before = page.last().map(|i| i.signature.clone());
        }
        found.reverse(); // oldest first
        let mut events = Vec::new();
        for (slot, signature) in found {
            let tx = self.transaction(&signature).await?;
            events.extend(parse_events(&tx, &signature, &self.program_id)?.into_iter().map(|e| (slot, e)));
        }
        Ok(events)
    }

    /// Whether an account exists at the client's read commitment.
    pub async fn account_exists(&self, key: &[u8; 32]) -> Result<bool> {
        Ok(self.account_data(key).await?.is_some())
    }

    /// Whether withdrawal `withdrawal_id` is released: its `released` PDA is a `ReleasedMarker` owned by the program.
    /// Anyone can fund the address with lamports, so existence alone proves nothing.
    pub async fn is_released(&self, withdrawal_id: &[u8; 32]) -> Result<bool> {
        let r = self
            .rpc(
                "getAccountInfo",
                json!([pubkey_str(&released_pda(&self.program_id, withdrawal_id)), {"encoding": "base64", "commitment": self.read_commitment}]),
            )
            .await?;
        released_marker(&r["value"], &self.program_id)
    }

    /// The transaction that released withdrawal `withdrawal_id` and its `ReleasedEvent`: the successful transaction
    /// touching the `released` PDA whose inner instructions carry that event, not merely the oldest one touching it.
    pub async fn released_payment(&self, withdrawal_id: &[u8; 32]) -> Result<Option<([u8; 64], ReleasedEvent)>> {
        let released = released_pda(&self.program_id, withdrawal_id);
        let r = self
            .rpc("getSignaturesForAddress", json!([pubkey_str(&released), {"commitment": self.read_commitment}]))
            .await?;
        for row in signature_rows(&r)?.into_iter().filter(|row| !row.failed) {
            let tx = self.transaction(&row.signature).await?;
            let event = parse_events(&tx, &row.signature, &self.program_id)?.into_iter().find_map(|event| match event {
                VaultEvent::Released(event) if event.withdrawal_id == *withdrawal_id => Some(event),
                _ => None,
            });
            if let Some(event) = event {
                let signature = bs58::decode(&row.signature)
                    .into_vec()
                    .ok()
                    .and_then(|v| <[u8; 64]>::try_from(v).ok())
                    .ok_or_else(|| rpc_err(format!("malformed signature {}", row.signature)))?;
                return Ok(Some((signature, event)));
            }
        }
        Ok(None)
    }

    /// Wait until `signature` is finalized (rooted), the point at which ACE may be told it is paid.
    pub async fn wait_finalized(&self, signature: &str, timeout: std::time::Duration) -> Result<()> {
        let started = std::time::Instant::now();
        while started.elapsed() < timeout {
            // Without the history search a node answers only from its recent status cache (L3).
            let r = self
                .rpc("getSignatureStatuses", json!([[signature], {"searchTransactionHistory": true}]))
                .await?;
            let status = &r["value"][0];
            if !status.is_null() {
                if !status["err"].is_null() {
                    return Err(rpc_err(format!("transaction {signature} failed: {}", status["err"])));
                }
                if status["confirmationStatus"].as_str() == Some("finalized") {
                    return Ok(());
                }
            }
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        }
        Err(RelayerError::FinalityError(format!("transaction {signature} did not finalize in time")))
    }

    /// Sign, send (with preflight, so a program error carries its logs) and wait for `confirmed`, and further for
    /// `finalized` when that is the read commitment: a caller reading finalized state records the call as done, which
    /// a confirmed transaction rolled back later would make false.
    pub async fn send(&self, signers: &[&SigningKey], ixs: &[Instruction]) -> Result<String> {
        let tx = build_legacy_tx(signers, ixs, self.latest_blockhash().await?);
        if tx.len() > MAX_TX_BYTES {
            return Err(RelayerError::WithdrawalError(format!(
                "Solana transaction is {} bytes, over the {MAX_TX_BYTES}-byte limit",
                tx.len()
            )));
        }
        let sig = self
            .rpc(
                "sendTransaction",
                json!([encode_base64(&tx), {"encoding": "base64", "preflightCommitment": "confirmed"}]),
            )
            .await?
            .as_str()
            .map(str::to_string)
            .ok_or_else(|| rpc_err("sendTransaction returned no signature"))?;
        for _ in 0..120 {
            let r = self.rpc("getSignatureStatuses", json!([[sig]])).await?;
            let status = &r["value"][0];
            if !status.is_null() {
                if !status["err"].is_null() {
                    return Err(rpc_err(format!("transaction {sig} failed: {}", status["err"])));
                }
                if matches!(
                    status["confirmationStatus"].as_str(),
                    Some("confirmed") | Some("finalized")
                ) {
                    if self.read_commitment == "finalized" {
                        self.wait_finalized(&sig, std::time::Duration::from_secs(180)).await?;
                    }
                    return Ok(sig);
                }
            }
            tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        }
        Err(rpc_err(format!("transaction {sig} was not confirmed in time")))
    }
}

/// Rows of a `getSignaturesForAddress` result. A row missing a field is an error, not a row to drop: dropping it
/// would skip that transaction's events while the scan cursor moves past it.
fn signature_rows(result: &Value) -> Result<Vec<SignatureInfo>> {
    let rows = result.as_array().ok_or_else(|| rpc_err("getSignaturesForAddress returned no list"))?;
    rows.iter()
        .map(|row| {
            Ok(SignatureInfo {
                signature: row["signature"]
                    .as_str()
                    .ok_or_else(|| rpc_err(format!("signature row without a signature: {row}")))?
                    .to_string(),
                slot: row["slot"].as_u64().ok_or_else(|| rpc_err(format!("signature row without a slot: {row}")))?,
                failed: !row["err"].is_null(),
            })
        })
        .collect()
}

/// Whether a `getAccountInfo` value is a `ReleasedMarker` account owned by `program_id`.
fn released_marker(value: &Value, program_id: &[u8; 32]) -> Result<bool> {
    if value.is_null() {
        return Ok(false);
    }
    if value["owner"].as_str() != Some(pubkey_str(program_id).as_str()) {
        return Ok(false);
    }
    let data = value["data"][0]
        .as_str()
        .and_then(decode_base64)
        .ok_or_else(|| rpc_err("released account data is not base64"))?;
    Ok(data.len() >= 8 && data[..8] == sha256(&[b"account:ReleasedMarker"])[..8])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn malformed_signature_rows_and_missing_inner_instructions_are_errors() {
        let ok = json!([{"signature": "abc", "slot": 3, "err": null}]);
        assert_eq!(signature_rows(&ok).unwrap()[0].slot, 3);
        assert!(signature_rows(&json!([{"signature": "abc", "err": null}])).is_err());
        assert!(signature_rows(&json!([{"slot": 3, "err": null}])).is_err());

        assert!(parse_events(&json!({"meta": {"innerInstructions": []}}), "s", &[4u8; 32]).unwrap().is_empty());
        assert!(parse_events(&json!({"meta": {}}), "s", &[4u8; 32]).is_err());
    }

    fn pooled_event() -> (LockEvent, Vec<u8>) {
        let event = LockEvent {
            deposit_id: [1; 32],
            intent_id: [2; 32],
            user: [3; 32],
            mint: [4; 32],
            amount: 99,
            ace_recipient: [5; 32],
            timestamp: 1_700_000_000,
            nonce: 7,
        };
        let mut data = EVENT_IX_TAG_LE.to_vec();
        data.extend_from_slice(&event_discriminator("PooledEvent"));
        data.extend_from_slice(&event.deposit_id);
        data.extend_from_slice(&event.intent_id);
        data.extend_from_slice(&event.user);
        data.extend_from_slice(&event.mint);
        data.extend_from_slice(&event.amount.to_le_bytes());
        data.extend_from_slice(&event.ace_recipient);
        data.extend_from_slice(&event.timestamp.to_le_bytes());
        data.extend_from_slice(&event.nonce.to_le_bytes());
        (event, data)
    }

    /// A `getTransaction` result whose logs end truncated and whose inner instructions are `(program, data)`.
    fn truncated_tx(inner: &[([u8; 32], &[u8])]) -> Value {
        let instructions: Vec<Value> = inner
            .iter()
            .map(|(program, data)| json!({"programId": pubkey_str(program), "accounts": [], "data": bs58::encode(data).into_string(), "stackHeight": 2}))
            .collect();
        json!({"meta": {
            "logMessages": ["Program log: a", "Log truncated"],
            "innerInstructions": [{"index": 0, "instructions": instructions}],
        }})
    }

    /// Truncated logs were an error, so anyone could stall the scan with a transaction that
    /// only references the program and logs at length. Events are read from inner instructions instead.
    #[test]
    fn truncated_logs_neither_fail_the_scan_nor_hide_events() {
        let program = [4u8; 32];
        assert!(parse_events(&truncated_tx(&[]), "s", &program).unwrap().is_empty());
        let (event, data) = pooled_event();
        assert_eq!(
            parse_events(&truncated_tx(&[(program, &data)]), "s", &program).unwrap(),
            vec![VaultEvent::Pooled(event)]
        );
    }

    /// Without `searchTransactionHistory` a node answers only from its recent status cache.
    #[tokio::test]
    async fn finality_wait_searches_transaction_history() {
        let (url, rpc) = crate::ingress::tests::ace_stub(vec![json!({"value": [{"err": null, "confirmationStatus": "finalized"}]})]);
        let client = SolanaVaultClient::new(url, [7u8; 32], "confirmed");
        client.wait_finalized("sig", std::time::Duration::from_secs(5)).await.unwrap();
        assert_eq!(rpc.join().unwrap()[0]["params"][1], json!({"searchTransactionHistory": true}));
    }

    /// A client reading finalized state recorded pool and mark_minted as done once confirmed.
    #[tokio::test]
    async fn send_waits_for_the_read_commitment() {
        let payer = SigningKey::from_bytes(&[3u8; 32]);
        let ix = Instruction { program_id: [7u8; 32], accounts: vec![], data: vec![] };
        let confirmed = json!({"value": [{"err": null, "confirmationStatus": "confirmed"}]});
        let finalized = json!({"value": [{"err": null, "confirmationStatus": "finalized"}]});
        let blockhash = json!({"value": {"blockhash": pubkey_str(&[1u8; 32])}});
        for (commitment, statuses) in [("confirmed", 1usize), ("finalized", 2usize)] {
            let mut answers = vec![blockhash.clone(), json!("sig"), confirmed.clone()];
            if statuses == 2 {
                answers.push(finalized.clone());
            }
            let (url, rpc) = crate::ingress::tests::ace_stub(answers);
            let client = SolanaVaultClient::new(url, [7u8; 32], commitment);
            assert_eq!(client.send(&[&payer], &[ix.clone()]).await.unwrap(), "sig");
            let requests = rpc.join().unwrap();
            assert_eq!(requests.iter().filter(|r| r["method"] == "getSignatureStatuses").count(), statuses, "{commitment}");
        }
    }

    #[test]
    fn a_lamport_funded_released_address_is_not_a_release() {
        let program = [7u8; 32];
        let marker = |owner: [u8; 32], data: Vec<u8>| json!({"owner": pubkey_str(&owner), "data": [encode_base64(&data), "base64"]});
        let mut released = sha256(&[b"account:ReleasedMarker"])[..8].to_vec();
        released.push(254); // bump
        assert!(released_marker(&marker(program, released.clone()), &program).unwrap());
        // Lamports sent to the PDA: a system-owned account with no data.
        assert!(!released_marker(&marker([0u8; 32], vec![]), &program).unwrap());
        // Owned by the program but some other account type.
        assert!(!released_marker(&marker(program, sha256(&[b"account:Vault"])[..8].to_vec()), &program).unwrap());
        assert!(!released_marker(&Value::Null, &program).unwrap());
    }

    #[test]
    fn base64_round_trips() {
        for len in 0..40 {
            let data: Vec<u8> = (0..len as u8).collect();
            assert_eq!(decode_base64(&encode_base64(&data)).unwrap(), data);
        }
    }

    #[test]
    fn discriminators_match_anchor() {
        // sha256("global:pool")[..8] is what `#[program]` emits for `pool`.
        assert_eq!(ix_discriminator("pool"), sha256(&[b"global:pool"])[..8]);
        assert_ne!(ix_discriminator("pool"), ix_discriminator("commit"));
        assert_ne!(event_discriminator("DepositEvent"), event_discriminator("PooledEvent"));
        // `anchor_lang::event::EVENT_IX_TAG_LE`.
        assert_eq!(EVENT_IX_TAG_LE, [0xe4, 0x45, 0xa5, 0x2e, 0x51, 0xcb, 0x9a, 0x1d]);
    }

    #[test]
    fn pda_is_off_curve_and_deterministic() {
        let program = [7u8; 32];
        let (a, bump) = find_program_address(&[b"vault"], &program);
        assert_eq!(a, vault_pda(&program));
        assert!(VerifyingKey::from_bytes(&a).is_err());
        // The first off-curve hash from bump 255 downwards is almost always within a few steps.
        assert!(bump > 200);
        assert_ne!(lock_pda(&program, &[1; 32]), lock_pda(&program, &[2; 32]));
    }

    #[test]
    fn compressed_proof_drops_only_empty_siblings() {
        let zeros = zero_hashes(DEPOSIT_TREE_DEPTH);
        let mut full: Vec<[u8; 32]> = zeros[..DEPOSIT_TREE_DEPTH].to_vec();
        assert_eq!(
            compress_proof(&full).unwrap(),
            CompressedProof { bitmap: [0; 20], siblings: vec![] }
        );
        full[3] = [9; 32];
        full[159] = [8; 32];
        let c = compress_proof(&full).unwrap();
        assert_eq!(c.bitmap[0], 1 << 3);
        assert_eq!(c.bitmap[19], 1 << 7);
        assert_eq!(c.siblings, vec![[9; 32], [8; 32]]);
        assert!(compress_proof(&full[..10]).is_err());
    }

    #[test]
    fn legacy_tx_has_payer_first_and_valid_signature() {
        let payer = SigningKey::from_bytes(&[1; 32]);
        let program = [5u8; 32];
        let ix = pool_instruction(&program, &[3; 32]);
        let tx = build_legacy_tx(&[&payer], &[ix], [9; 32]);
        assert_eq!(tx[0], 1); // one signature
        let signature = Signature::from_slice(&tx[1..65]).unwrap();
        let message = &tx[65..];
        // header: 1 signer, 0 readonly signed, 3 readonly unsigned (vault, event authority, program)
        assert_eq!(&message[..3], &[1, 0, 3]);
        assert_eq!(&message[4..36], &payer.verifying_key().to_bytes());
        payer.verifying_key().verify(message, &signature).unwrap();
    }

    #[test]
    fn events_are_only_trusted_from_the_vault_program() {
        let program = [4u8; 32];
        let other = [6u8; 32];
        let (event, data) = pooled_event();
        assert_eq!(parse_events(&truncated_tx(&[(program, &data)]), "s", &program).unwrap(), vec![VaultEvent::Pooled(event)]);
        // The same bytes in an instruction of another program are ignored.
        assert!(parse_events(&truncated_tx(&[(other, &data)]), "s", &program).unwrap().is_empty());
        // Without the event-instruction tag the data is not an event.
        assert!(parse_events(&truncated_tx(&[(program, &data[8..])]), "s", &program).unwrap().is_empty());
    }

    fn member(seed: u8, stake: u64) -> (SigningKey, CommitteeMember) {
        let key = SigningKey::from_bytes(&[seed; 32]);
        let member = CommitteeMember {
            ace_id: [seed; 32],
            attestor: key.verifying_key().to_bytes(),
            stake,
        };
        (key, member)
    }

    fn state(validators: Vec<CommitteeMember>) -> VaultState {
        VaultState {
            governor: [8; 32],
            ace_chain_id: 5,
            ace_genesis_hash: [6; 32],
            destination_domain: [9; 32],
            rotation_delay: 60,
            hatch_delay: 3600,
            unbond_delay: 7200,
            escape_delay: 100,
            deployed_at: 0,
            epoch: 1,
            quorum_bps: 6_667,
            total_stake: validators.iter().map(|v| v.stake).sum(),
            validators,
            last_commit_at: 0,
            last_commit_height: 0,
            last_withdrawals_root: [0; 32],
            last_deposits_root: [0; 32],
        }
    }

    fn cert() -> SolCertificate {
        SolCertificate {
            epoch: 1,
            height: 3,
            block_hash: [1; 32],
            state_root: [2; 32],
            withdrawals_root: [3; 32],
            deposits_root: [4; 32],
            ace_timestamp_ms: 5,
        }
    }

    const VAULT_ID: [u8; 32] = [0x1D; 32];

    fn vote(key: &SigningKey, state: &VaultState, id: [u8; 32], cert: &SolCertificate) -> ([u8; 32], [u8; 64]) {
        vote_for(key, state, &VAULT_ID, id, cert)
    }

    fn vote_for(key: &SigningKey, state: &VaultState, vault_id: &[u8; 32], id: [u8; 32], cert: &SolCertificate) -> ([u8; 32], [u8; 64]) {
        let header = header_digest(state.ace_chain_id, &state.ace_genesis_hash, &state.destination_domain, vault_id, cert);
        (id, key.sign(&attestation_digest(&header, &id)).to_bytes())
    }

    #[test]
    fn attestations_stop_at_the_smallest_quorum_by_stake() {
        let (k1, m1) = member(1, 50);
        let (k2, m2) = member(2, 30);
        let (k3, m3) = member(3, 20);
        let st = state(vec![m1.clone(), m2.clone(), m3.clone()]);
        let c = cert();
        let votes = vec![
            vote(&k1, &st, m1.ace_id, &c),
            vote(&k2, &st, m2.ace_id, &c),
            vote(&k3, &st, m3.ace_id, &c),
        ];
        // 50 + 30 = 80 of 100 clears 66.67%; the third signature is not needed.
        let chosen = select_attestations(&st, &VAULT_ID, &c, &votes).unwrap();
        assert_eq!(chosen.len(), 2);
        assert_eq!(chosen[0].attestor, m1.attestor);
    }

    #[test]
    fn attestations_over_another_statement_are_not_counted() {
        let (k1, m1) = member(1, 50);
        let (k2, m2) = member(2, 50);
        let st = state(vec![m1.clone(), m2.clone()]);
        let c = cert();
        let mut other_domain = st.clone();
        other_domain.destination_domain = [8; 32];
        let votes = vec![
            vote(&k1, &st, m1.ace_id, &c),
            vote(&k2, &other_domain, m2.ace_id, &c), // signed for a different destination
        ];
        assert!(select_attestations(&st, &VAULT_ID, &c, &votes).is_err());
    }

    /// Votes for another vault instance or another ACE genesis are not counted.
    #[test]
    fn attestations_for_another_vault_or_genesis_are_not_counted() {
        let (k1, m1) = member(1, 100);
        let st = state(vec![m1.clone()]);
        let c = cert();
        assert!(select_attestations(&st, &VAULT_ID, &c, &[vote(&k1, &st, m1.ace_id, &c)]).is_ok());
        assert!(select_attestations(&st, &VAULT_ID, &c, &[vote_for(&k1, &st, &[0x2D; 32], m1.ace_id, &c)]).is_err());
        let other_genesis = VaultState { ace_genesis_hash: [7; 32], ..st.clone() };
        assert!(select_attestations(&st, &VAULT_ID, &c, &[vote(&k1, &other_genesis, m1.ace_id, &c)]).is_err());
    }

    /// The vault id is `phase_b_vault_id(programId, vaultPda)`, the value ACE registers for the destination.
    #[test]
    fn vault_id_binds_the_program_and_its_vault_pda() {
        let program = [7u8; 32];
        assert_eq!(vault_id(&program), ace_defi::phase_b_vault_id(&program, &vault_pda(&program)));
        assert_ne!(vault_id(&program), vault_id(&[8u8; 32]));
    }

    #[test]
    fn attestations_require_the_vault_epoch() {
        let (k1, m1) = member(1, 100);
        let st = state(vec![m1.clone()]);
        let mut c = cert();
        c.epoch = 2;
        let votes = vec![vote(&k1, &st, m1.ace_id, &c)];
        assert!(select_attestations(&st, &VAULT_ID, &c, &votes).is_err());
    }

    #[test]
    fn frozen_follows_the_last_commit() {
        let mut st = state(vec![member(1, 1).1]);
        assert!(!st.frozen(99));
        assert!(st.frozen(100));
        st.last_commit_at = 500;
        assert!(!st.frozen(599));
        assert!(st.frozen(600));
    }

    #[test]
    fn ed25519_instruction_layout_matches_the_native_program() {
        let (k1, m1) = member(1, 1);
        let digest = [7u8; 32];
        let a = SolAttestation {
            attestor: m1.attestor,
            message: digest,
            signature: k1.sign(&digest).to_bytes(),
        };
        let ix = ed25519_instruction(&[a.clone(), a]);
        assert_eq!(ix.data[0], 2);
        // first record: sig at 30+32, pk at 30, msg at 30+96
        let u16_at = |o: usize| u16::from_le_bytes([ix.data[o], ix.data[o + 1]]);
        assert_eq!(u16_at(2), 62); // signature_offset = base 30 + 32
        assert_eq!(u16_at(6), 30); // public_key_offset
        assert_eq!(u16_at(10), 126); // message_data_offset
        assert_eq!(u16_at(12), 32); // message_data_size
        assert_eq!(u16_at(14 + 2), 62 + 128); // second record shifted by one 128-byte block
        assert_eq!(ix.data.len(), 2 + 28 + 256);
    }
}
