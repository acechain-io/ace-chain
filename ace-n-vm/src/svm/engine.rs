//! SvmEngine — Solana-light SVM: built-in programs + SBPF interpreter.
//!
//! Payload formats:
//! - 0x20 invoke (legacy): `[program_id:32][n:u8][n×pubkey:32][data…]`
//!   all accounts writable; signer iff pubkey == tx idcom
//! - 0x20 invoke (v2):     `[program_id:32][0x80|n][n×(pubkey:32‖flags:u8)][data…]`
//!   flags: bit0=is_signer (only on the tx idcom), bit1=is_writable
//! - 0x21 transfer: `[nonce:8 LE][to:32][amount:8 LE]`
//!                  Raw Solana ingress may still use the legacy
//!                  `[to:32][amount:8 LE]` form because replay protection is
//!                  enforced by the signed Solana signature marker.
//! - 0x25 deploy:   `[program_id:32][kind:u8][code…]` (see `bpf.rs`; outside AMM)

use ace_engine::receipt::StateChange;
use ace_engine::VmLog;
use ace_model::account::AccountId;
use ace_model::state_tree::StateTree;
use ace_runtime::types::transaction::RawChainKind;
use ace_runtime::types::transaction::Transaction;

use crate::error::NVmError;
use crate::raw_solana::{extract_first_solana_signature, solana_signature_replay_slot};
use crate::svm::account_layout::{self, SvmAccountMeta};
use crate::svm::bpf::{self, OP_SVM_DEPLOY};
use crate::svm::programs::{ProgramRegistry, TOKEN_PROGRAM_ID};
use crate::vm::{VmEngine, VmExecutionError, VmId, VmReceipt};

/// High bit on the account-count byte selects meta-with-flags encoding.
pub const INVOKE_META_FLAGS_BIT: u8 = 0x80;
const FLAG_SIGNER: u8 = 0x01;
const FLAG_WRITABLE: u8 = 0x02;

/// Parse account metas from an invoke payload body starting at `payload[33]`.
///
/// Returns `(metas, instruction_data_offset)`.
pub fn parse_invoke_metas(
    payload: &[u8],
    caller: &AccountId,
) -> Result<(Vec<SvmAccountMeta>, usize), NVmError> {
    if payload.len() < 34 {
        return Err(NVmError::SvmError("invoke payload too short".into()));
    }
    let count_byte = payload[33];
    let flagged = count_byte & INVOKE_META_FLAGS_BIT != 0;
    let num_accounts = (count_byte & 0x7f) as usize;
    if num_accounts > account_layout::MAX_SBPF_ACCOUNTS {
        return Err(NVmError::SvmError(format!(
            "SBPF invoke exceeds max accounts ({})",
            account_layout::MAX_SBPF_ACCOUNTS
        )));
    }
    if flagged {
        let accounts_end = 34 + num_accounts * 33;
        if payload.len() < accounts_end {
            return Err(NVmError::SvmError(
                "invoke: not enough account meta data".into(),
            ));
        }
        let mut metas = Vec::with_capacity(num_accounts);
        for i in 0..num_accounts {
            let start = 34 + i * 33;
            let mut pubkey = [0u8; 32];
            pubkey.copy_from_slice(&payload[start..start + 32]);
            let flags = payload[start + 32];
            if flags & FLAG_SIGNER != 0 && &pubkey != caller.as_bytes() {
                return Err(NVmError::SvmError(
                    "invoke: signer flag on an account other than the sender".into(),
                ));
            }
            metas.push(SvmAccountMeta {
                pubkey,
                is_signer: flags & FLAG_SIGNER != 0,
                is_writable: flags & FLAG_WRITABLE != 0,
            });
        }
        Ok((metas, accounts_end))
    } else {
        let accounts_end = 34 + num_accounts * 32;
        if payload.len() < accounts_end {
            return Err(NVmError::SvmError("invoke: not enough account data".into()));
        }
        let mut metas = Vec::with_capacity(num_accounts);
        for i in 0..num_accounts {
            let start = 34 + i * 32;
            let mut pubkey = [0u8; 32];
            pubkey.copy_from_slice(&payload[start..start + 32]);
            metas.push(SvmAccountMeta {
                pubkey,
                is_signer: &pubkey == caller.as_bytes(),
                is_writable: true,
            });
        }
        Ok((metas, accounts_end))
    }
}

/// Encode an invoke payload with optional flag metas.
pub fn encode_invoke_payload(
    program_id: &[u8; 32],
    metas: &[SvmAccountMeta],
    instruction_data: &[u8],
    with_flags: bool,
) -> Result<Vec<u8>, String> {
    if metas.len() > account_layout::MAX_SBPF_ACCOUNTS {
        return Err(format!(
            "too many accounts ({})",
            account_layout::MAX_SBPF_ACCOUNTS
        ));
    }
    let n = metas.len() as u8;
    let mut payload = Vec::with_capacity(34 + metas.len() * 33 + instruction_data.len());
    payload.push(0x20);
    payload.extend_from_slice(program_id);
    if with_flags {
        payload.push(INVOKE_META_FLAGS_BIT | n);
        for m in metas {
            payload.extend_from_slice(&m.pubkey);
            let mut flags = 0u8;
            if m.is_signer {
                flags |= FLAG_SIGNER;
            }
            if m.is_writable {
                flags |= FLAG_WRITABLE;
            }
            payload.push(flags);
        }
    } else {
        payload.push(n);
        for m in metas {
            payload.extend_from_slice(&m.pubkey);
        }
    }
    payload.extend_from_slice(instruction_data);
    Ok(payload)
}

/// SVM engine with built-in programs and deployed SBPF execution.
///
/// All state is stored in ACE StateTree, so snapshot/rollback works natively.
pub struct SvmEngine {
    registry: ProgramRegistry,
}

impl Default for SvmEngine {
    fn default() -> Self {
        Self::new()
    }
}

/// TokenProgram `MintToOwner` (`0x01`) — the only permissionless-invoke path
/// that creates supply rather than moving it.
fn is_token_mint_invoke(program_id: &[u8; 32], instruction_data: &[u8]) -> bool {
    *program_id == TOKEN_PROGRAM_ID && instruction_data.first() == Some(&0x01)
}

fn payload_is_length_framed(payload: &[u8]) -> bool {
    const MAX_AMM_PAYLOAD: usize = 64 * 1024;
    if payload.len() < 5 {
        return false;
    }
    let len = u32::from_le_bytes(payload[1..5].try_into().unwrap()) as usize;
    len <= MAX_AMM_PAYLOAD && payload.len() == 5 + len
}

/// Per-sender storage slot marking one mint transaction as already applied.
fn mint_replay_slot(tx_hash: &[u8; 32]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(b"svm:mint-replay:v1");
    h.update(tx_hash);
    let mut slot = [0u8; 32];
    slot.copy_from_slice(&h.finalize());
    slot
}

impl SvmEngine {
    pub fn new() -> Self {
        Self {
            registry: ProgramRegistry::with_defaults(),
        }
    }
}

impl VmEngine for SvmEngine {
    fn vm_id(&self) -> VmId {
        VmId::Svm
    }

    fn name(&self) -> &str {
        "Solana-light SVM (SBPF)"
    }

    fn execute(
        &self,
        state: &mut StateTree,
        tx: &Transaction,
        block_time_ms: u64,
    ) -> Result<VmReceipt, VmExecutionError> {
        self.execute_impl(state, tx, block_time_ms).map_err(Into::into)
    }
}

impl SvmEngine {
    fn execute_impl(
        &self,
        state: &mut StateTree,
        tx: &Transaction,
        block_time_ms: u64,
    ) -> Result<VmReceipt, NVmError> {
        if tx.payload.is_empty() {
            return Err(NVmError::EmptyPayload);
        }
        let sender = AccountId::from_bytes(tx.attestation.idcom);
        let opcode = tx.payload[0];
        let solana_replay_marker = tx
            .raw_chain
            .as_ref()
            .filter(|raw_chain| raw_chain.kind == RawChainKind::Solana)
            .map(|raw_chain| {
                let signature = extract_first_solana_signature(&raw_chain.raw_bytes)
                    .map_err(|e| NVmError::SvmError(e.to_string()))?;
                Ok::<([u8; 32], [u8; 32]), NVmError>((solana_signature_replay_slot(&signature), {
                    let mut marker = [0u8; 32];
                    marker[0] = 1;
                    marker[1..9]
                        .copy_from_slice(&(tx.attestation.domain.slot as u64).to_le_bytes());
                    marker
                }))
            })
            .transpose()?;

        if let Some((replay_slot, _marker)) = &solana_replay_marker {
            if state.get_storage(&sender, replay_slot) != [0u8; 32] {
                return Err(NVmError::SvmError(
                    "solana transaction signature has already been used".into(),
                ));
            }
        }

        let mut return_data: Option<Vec<u8>> = None;
        let mut gas_used: Option<u64> = None;
        let mut mint_replay_marker: Option<[u8; 32]> = None;
        let mut bpf_logs: Vec<Vec<u8>> = Vec::new();

        let mut state_changes = match opcode {
            // Invoke: built-in registry first, else deployed SBPF.
            0x20 => {
                if tx.payload.len() < 34 {
                    return Err(NVmError::SvmError("invoke payload too short".into()));
                }
                let mut program_id = [0u8; 32];
                program_id.copy_from_slice(&tx.payload[1..33]);
                let (metas, accounts_end) = parse_invoke_metas(&tx.payload, &sender)?;
                let accounts: Vec<[u8; 32]> = metas.iter().map(|m| m.pubkey).collect();
                let instruction_data = &tx.payload[accounts_end..];

                // `MintToOwner` creates supply, and a native invoke carries no
                // nonce, so the signed transaction is a bearer credential: any
                // observer can re-broadcast it while its `domain.slot` is still
                // inside the mempool window and mint the same amount again.
                // Ordinary transfers are self-limiting (they spend a balance);
                // mints are not, so they get an explicit replay marker.
                if is_token_mint_invoke(&program_id, instruction_data) {
                    let slot = mint_replay_slot(&tx.tx_hash());
                    if state.get_storage(&sender, &slot) != [0u8; 32] {
                        return Err(NVmError::SvmError(
                            "token mint transaction has already been applied".into(),
                        ));
                    }
                    mint_replay_marker = Some(slot);
                }

                if let Some(program) = self.registry.get(&program_id) {
                    program
                        .execute(state, &sender, &accounts, instruction_data)
                        .map_err(NVmError::SvmError)?
                } else {
                    let sysvars =
                        bpf::SysvarSnapshot::now(state.block_slot(), block_time_ms);
                    let (result, bpf_changes) = bpf::execute_bpf_program_metas_with_sysvars(
                        state,
                        &sender,
                        &program_id,
                        &metas,
                        instruction_data,
                        sysvars,
                    )
                    .map_err(NVmError::SvmError)?;
                    return_data = if result.return_data.is_empty() {
                        Some(result.return_value.to_le_bytes().to_vec())
                    } else {
                        Some(result.return_data)
                    };
                    gas_used = Some(result.instructions.saturating_mul(100));
                    bpf_logs = result.logs;
                    bpf_changes
                }
            }
            // Transfer shorthand (same as ACE native transfer format)
            0x21 => {
                if payload_is_length_framed(tx.payload.as_slice()) {
                    return Err(NVmError::SvmError(
                        "length-framed 0x21 is AMM, not an SVM transfer".into(),
                    ));
                }
                let allow_legacy = matches!(
                    tx.raw_chain.as_ref().map(|raw_chain| raw_chain.kind),
                    Some(RawChainKind::Solana)
                );
                let (expected_nonce, recipient, amount) =
                    parse_transfer_payload(&tx.payload, allow_legacy)?;
                let mut state_changes = Vec::new();

                if !state.contains(&recipient) {
                    return Err(NVmError::AccountNotFound(recipient.0));
                }

                let sender_nonce = state
                    .get(&sender)
                    .ok_or_else(|| NVmError::SvmError("sender account not found".into()))?
                    .nonce;

                let mut transfer_changes = ace_engine::transfer::transfer(
                    state,
                    &sender,
                    &recipient,
                    amount,
                    Some(expected_nonce.unwrap_or(sender_nonce)),
                )
                .map_err(|e| NVmError::SvmError(e.to_string()))?;
                state_changes.append(&mut transfer_changes);
                state_changes
            }
            OP_SVM_DEPLOY => {
                if tx.payload.len() < 34 {
                    return Err(NVmError::SvmError("deploy payload too short".into()));
                }
                let mut program_id = [0u8; 32];
                program_id.copy_from_slice(&tx.payload[1..33]);
                let kind = tx.payload[33];
                let code = &tx.payload[34..];
                bpf::deploy_program(state, &sender, &program_id, kind, code)
                    .map_err(NVmError::SvmError)?
            }
            other => {
                return Err(NVmError::SvmError(format!(
                    "unsupported SVM opcode: 0x{other:02x}"
                )));
            }
        };

        if let Some((replay_slot, marker)) = solana_replay_marker {
            let old_value = [0u8; 32];
            state.set_storage(&sender, replay_slot, marker);
            state_changes.push(StateChange::StorageChange {
                account: sender,
                slot: replay_slot,
                old_value,
                new_value: marker,
            });
        }

        if let Some(slot) = mint_replay_marker {
            let marker = [1u8; 32];
            state.set_storage(&sender, slot, marker);
            state_changes.push(StateChange::StorageChange {
                account: sender,
                slot,
                old_value: [0u8; 32],
                new_value: marker,
            });
        }

        let logs = bpf_logs
            .into_iter()
            .map(|data| VmLog {
                address: [0u8; 20],
                topics: vec![],
                data,
            })
            .collect();

        Ok(VmReceipt {
            vm_id: VmId::Svm,
            tx_hash: tx.tx_hash(),
            success: true,
            sender,
            state_changes,
            error: None,
            simulated: false,
            gas_used,
            contract_address: None,
            return_data,
            logs,
        })
    }
}

fn parse_transfer_payload(
    payload: &[u8],
    allow_legacy: bool,
) -> Result<(Option<u64>, AccountId, u64), NVmError> {
    if payload.len() >= 49 {
        let nonce = u64::from_le_bytes(payload[1..9].try_into().unwrap());
        let mut to = [0u8; 32];
        to.copy_from_slice(&payload[9..41]);
        let amount = u64::from_le_bytes(payload[41..49].try_into().unwrap());
        return Ok((Some(nonce), AccountId::from_bytes(to), amount));
    }

    if allow_legacy && payload.len() >= 41 {
        let mut to = [0u8; 32];
        to.copy_from_slice(&payload[1..33]);
        let amount = u64::from_le_bytes(payload[33..41].try_into().unwrap());
        return Ok((None, AccountId::from_bytes(to), amount));
    }

    Err(NVmError::SvmError(
        "transfer payload too short or missing nonce".into(),
    ))
}

#[cfg(test)]
mod signer_flag_tests {
    use super::*;

    /// The sender cannot mark another account as a signer.
    #[test]
    fn forged_signer_flag_is_rejected() {
        let caller = AccountId::from_bytes([1u8; 32]);
        let mut payload = vec![0x20];
        payload.extend_from_slice(&[7u8; 32]);
        payload.push(INVOKE_META_FLAGS_BIT | 1);
        payload.extend_from_slice(&[2u8; 32]);
        payload.push(FLAG_SIGNER | FLAG_WRITABLE);
        assert!(parse_invoke_metas(&payload, &caller).is_err());
    }
}
