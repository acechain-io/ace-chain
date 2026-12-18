//! Solana-light SBPF program storage and interpreter execution.
//!
//! Follows the Move integration pattern: opcode-routed deploy + invoke over the
//! shared `StateTree`, fail-closed outside the supported subset. Uses
//! `solana-sbpf` (Apache-2.0 / MIT) as the bytecode VM — not a Solana L1 join.
//!
//! Wire opcodes (also see `engine.rs`):
//! - `0x25` deploy: `[0x25][program_id:32][kind:u8][code…]`
//! - `0x20` invoke: built-ins first; otherwise load deployed SBPF and interpret
//!
//! Deploy uses `0x25` (outside AMM `0x21..=0x24` in `ace-defi`) so the serial
//! node path cannot mis-route deploy into `is_amm_payload`.
//!
//! Host syscalls (solana-light):
//! - `ace_token_transfer` — signer-bound runtime mint transfer
//! - `sol_invoke_signed` — CPI to System/Token or nested deployed SBPF; optional PDA seeds
//! - `sol_create_program_address` / `sol_try_find_program_address` — ACE PDA domain
//! - `sol_log` / `sol_log_64` / `sol_log_data` — debug logs
//! - `sol_memcpy` / `sol_memmove` / `sol_memcmp` / `sol_memset` — memory helpers
//! - `sol_sha256` / `sol_keccak256` — contiguous-buffer digests (dialect: not slice-vec)
//! - `sol_set_return_data` / `sol_get_return_data` — CPI return blob
//!
//! When accounts are declared on `0x20`, the input region uses the Solana-style
//! account serialization from `account_layout` (see that module). Empty account
//! lists keep the legacy raw `instruction_data` mapping for `ace_token_transfer`.
//! After CPI, declared-account lamports/data are written back into that region.
//! After a successful top-level invoke, writable custom account **data** is
//! committed from the input region into `StateTree`.
//!
//! `kind`: `0` = raw SBPF text bytes, `1` = ELF.

use std::collections::HashSet;
use std::ptr;
use std::sync::Arc;

use ace_engine::receipt::StateChange;
use ace_model::account::{Account, AccountId};
use ace_model::state_tree::StateTree;
use sha2::{Digest, Sha256};
use solana_sbpf::{
    aligned_memory::AlignedMemory,
    declare_builtin_function,
    ebpf::{self, HOST_ALIGN},
    elf::Executable,
    error::{EbpfError, ProgramResult},
    memory_region::{AccessType, MemoryMapping, MemoryRegion},
    program::{BuiltinProgram, FunctionRegistry, SBPFVersion},
    verifier::RequisiteVerifier,
    vm::{Config, ContextObject, EbpfVm},
};
use tiny_keccak::{Hasher, Keccak};

use crate::svm::account_data;
use crate::svm::account_layout::{self, SvmAccountMeta, MAX_SBPF_ACCOUNTS};
use crate::svm::pda::{create_program_address, find_program_address, parse_seed_list};
use crate::svm::programs::{NFT_PROGRAM_ID, SYSTEM_PROGRAM_ID, TOKEN_PROGRAM_ID};
use crate::token_runtime;

/// Deploy opcode — publish an SBPF program account.
///
/// Must stay outside AMM opcodes `0x21..=0x24` (`ace-defi::is_amm_payload`).
pub const OP_SVM_DEPLOY: u8 = 0x25;

/// Host syscall name registered for solana-light oAsset settlement.
pub const SYSCALL_ACE_TOKEN_TRANSFER: &str = "ace_token_transfer";
/// CPI to System/Token or nested deployed SBPF. Optional PDA seeds elevate `from`.
pub const SYSCALL_SOL_INVOKE_SIGNED: &str = "sol_invoke_signed";
/// Create program address (off-curve); no invoke_signed elevation.
pub const SYSCALL_SOL_CREATE_PROGRAM_ADDRESS: &str = "sol_create_program_address";
/// Find program address with bump seed `255..=0` (off-curve).
pub const SYSCALL_SOL_TRY_FIND_PROGRAM_ADDRESS: &str = "sol_try_find_program_address";
pub const SYSCALL_SOL_LOG: &str = "sol_log_";
pub const SYSCALL_SOL_LOG_64: &str = "sol_log_64_";
pub const SYSCALL_SOL_LOG_DATA: &str = "sol_log_data";
pub const SYSCALL_SOL_MEMCPY: &str = "sol_memcpy_";
pub const SYSCALL_SOL_MEMMOVE: &str = "sol_memmove_";
pub const SYSCALL_SOL_MEMCMP: &str = "sol_memcmp_";
pub const SYSCALL_SOL_MEMSET: &str = "sol_memset_";
pub const SYSCALL_SOL_SHA256: &str = "sol_sha256";
pub const SYSCALL_SOL_KECCAK256: &str = "sol_keccak256";
pub const SYSCALL_SOL_SET_RETURN_DATA: &str = "sol_set_return_data";
pub const SYSCALL_SOL_GET_RETURN_DATA: &str = "sol_get_return_data";
pub const SYSCALL_SOL_GET_CLOCK_SYSVAR: &str = "sol_get_clock_sysvar";
pub const SYSCALL_SOL_GET_RENT_SYSVAR: &str = "sol_get_rent_sysvar";

/// ACE-shaped Clock / Rent snapshot passed into SBPF execution.
///
/// Clock fields mirror Agave's 40-byte `Clock` layout. Values come from ACE
/// consensus slot + host unix time (dialect — not Solana's timestamp oracle).
/// Rent is **disabled**: `lamports_per_byte_year = 0` so exemption math is 0.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SysvarSnapshot {
    pub slot: u64,
    pub epoch_start_timestamp: i64,
    pub epoch: u64,
    pub leader_schedule_epoch: u64,
    pub unix_timestamp: i64,
}

impl Default for SysvarSnapshot {
    fn default() -> Self {
        Self::now(0, 0)
    }
}

impl SysvarSnapshot {
    /// Build from an ACE domain slot and the including block's header timestamp
    /// (unix milliseconds, the same time EVM `block.timestamp` reports).
    pub fn now(slot: u64, block_time_ms: u64) -> Self {
        let unix = (block_time_ms / 1000) as i64;
        // Dialect epoch: 432_000-slot windows (Agave-shaped size, ACE meaning).
        let epoch = slot / 432_000;
        Self {
            slot,
            epoch_start_timestamp: unix,
            epoch,
            leader_schedule_epoch: epoch,
            unix_timestamp: unix,
        }
    }

    pub fn encode_clock(&self) -> [u8; 40] {
        let mut out = [0u8; 40];
        out[0..8].copy_from_slice(&self.slot.to_le_bytes());
        out[8..16].copy_from_slice(&self.epoch_start_timestamp.to_le_bytes());
        out[16..24].copy_from_slice(&self.epoch.to_le_bytes());
        out[24..32].copy_from_slice(&self.leader_schedule_epoch.to_le_bytes());
        out[32..40].copy_from_slice(&self.unix_timestamp.to_le_bytes());
        out
    }

    /// Rent sysvar (17 bytes). All-zero = rent disabled dialect.
    pub fn encode_rent() -> [u8; 17] {
        [0u8; 17]
    }
}

/// Raw eBPF instruction stream (assembled text bytes).
pub const PROGRAM_KIND_TEXT: u8 = 0;
/// ELF object (typical Solana/SBPF deploy artifact).
pub const PROGRAM_KIND_ELF: u8 = 1;

const META_DOMAIN: &[u8] = b"ace-svm:bpf:v1:meta:";
const CHUNK_DOMAIN: &[u8] = b"ace-svm:bpf:v1:chunk:";
const CHUNK_SIZE: usize = 32;
/// Hard cap for `solana-light` (not full Agave program size limits).
pub const MAX_PROGRAM_BYTES: usize = 64 * 1024;
const DEFAULT_INSN_BUDGET: u64 = 200_000;
const HEAP_BYTES: usize = 32 * 1024;
/// Max nested `sol_invoke_signed` depth (root invoke starts at 0).
pub const MAX_CPI_DEPTH: u8 = 4;
const MAX_LOG_BYTES: usize = 1024;
const MAX_RETURN_DATA: usize = 1024;
const MAX_MEM_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeployedProgramMeta {
    pub kind: u8,
    pub len: u32,
    pub code_hash: [u8; 32],
}

/// Interpreter context: instruction meter + optional token settlement.
struct BpfExecContext {
    remaining: u64,
    caller: AccountId,
    /// Deployed program id currently executing (PDA seeds bind to this).
    program_id: [u8; 32],
    /// Non-null only during invoke execution.
    state: *mut StateTree,
    changes: Vec<StateChange>,
    /// Declared account keys from the outer invoke (empty = host mutations
    /// fail closed — no undeclared mint/CPI targets).
    declared: HashSet<[u8; 32]>,
    /// Writable subset of `declared`. Host mutations require membership here.
    writable: HashSet<[u8; 32]>,
    /// Signer subset of `declared`. Spending the account's balance requires
    /// membership here, or a PDA derived for this instruction.
    signers: HashSet<[u8; 32]>,
    cpi_depth: u8,
    /// Mapped input region (`MM_INPUT_START`) for post-CPI writeback.
    input_vm_addr: u64,
    input_len: usize,
    /// True when input uses Solana-style account serialization.
    solana_layout: bool,
    logs: Vec<Vec<u8>>,
    return_data: Vec<u8>,
    /// Program id that last set return_data (Solana-shaped).
    return_data_program: [u8; 32],
    sysvars: SysvarSnapshot,
}

impl ContextObject for BpfExecContext {
    fn trace(&mut self, _state: [u64; 12]) {}
    fn consume(&mut self, amount: u64) {
        self.remaining = self.remaining.saturating_sub(amount);
    }
    fn get_remaining(&self) -> u64 {
        self.remaining
    }
}

unsafe impl Send for BpfExecContext {}

fn read_fixed<const N: usize>(
    memory_mapping: &mut MemoryMapping,
    vm_addr: u64,
) -> Result<[u8; N], Box<dyn std::error::Error>> {
    let host: Result<u64, EbpfError> = memory_mapping
        .map(AccessType::Load, vm_addr, N as u64)
        .into();
    let host = host?;
    let mut out = [0u8; N];
    unsafe {
        ptr::copy_nonoverlapping(host as *const u8, out.as_mut_ptr(), N);
    }
    Ok(out)
}

fn read_bytes(
    memory_mapping: &mut MemoryMapping,
    vm_addr: u64,
    len: usize,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    if len > 4 * 1024 {
        return Err("syscall read exceeds 4KiB".into());
    }
    let host: Result<u64, EbpfError> = memory_mapping
        .map(AccessType::Load, vm_addr, len as u64)
        .into();
    let host = host?;
    let mut out = vec![0u8; len];
    unsafe {
        ptr::copy_nonoverlapping(host as *const u8, out.as_mut_ptr(), len);
    }
    Ok(out)
}

fn require_declared(
    ctx: &BpfExecContext,
    key: &[u8; 32],
) -> Result<(), Box<dyn std::error::Error>> {
    if ctx.declared.is_empty() {
        return Err("account metas required for host mutation (empty declared set)".into());
    }
    if ctx.declared.contains(key) {
        return Ok(());
    }
    Err("account not in declared invoke set".into())
}

fn require_writable(
    ctx: &BpfExecContext,
    key: &[u8; 32],
) -> Result<(), Box<dyn std::error::Error>> {
    require_declared(ctx, key)?;
    if ctx.writable.contains(key) {
        return Ok(());
    }
    Err("account is not writable in invoke metas".into())
}

fn require_signer(
    ctx: &BpfExecContext,
    key: &[u8; 32],
) -> Result<(), Box<dyn std::error::Error>> {
    require_declared(ctx, key)?;
    if ctx.signers.contains(key) {
        return Ok(());
    }
    Err("account is not a signer in invoke metas".into())
}

/// CPI System Allocate/Assign may only touch accounts the CPI authority signs
/// for (the sender, or a PDA elevated by `invoke_signed`) that are still
/// System-owned or already owned by the calling program. A missing owner slot
/// reads as SystemProgram, so ownership alone cannot authorize a stranger.
fn require_system_or_self_owned(
    ctx: &BpfExecContext,
    state: &StateTree,
    key: &[u8; 32],
    elevated_signer: Option<[u8; 32]>,
) -> Result<(), Box<dyn std::error::Error>> {
    if elevated_signer.as_ref() != Some(key) {
        require_signer(ctx, key)?;
    }
    let owner = crate::svm::account_data::get_owner(state, key);
    if owner == SYSTEM_PROGRAM_ID || owner == ctx.program_id {
        return Ok(());
    }
    Err("account is owned by another program".into())
}

declare_builtin_function!(
    /// Transfer shared runtime mint balance from the transaction signer.
    SyscallAceTokenTransfer,
    fn rust(
        ctx: &mut BpfExecContext,
        mint_ptr: u64,
        to_ptr: u64,
        amount: u64,
        _arg4: u64,
        _arg5: u64,
        memory_mapping: &mut MemoryMapping,
    ) -> Result<u64, Box<dyn std::error::Error>> {
        if ctx.state.is_null() {
            return Err("ace_token_transfer: no execution state".into());
        }
        if amount == 0 {
            return Err("ace_token_transfer: amount must be non-zero".into());
        }
        let mint = read_fixed::<32>(memory_mapping, mint_ptr)?;
        let to_bytes = read_fixed::<32>(memory_mapping, to_ptr)?;
        require_writable(ctx, &mint)?;
        require_writable(ctx, &to_bytes)?;
        require_signer(ctx, ctx.caller.as_bytes())?;
        require_writable(ctx, ctx.caller.as_bytes())?;
        let to = AccountId::from_bytes(to_bytes);
        let state = unsafe { &mut *ctx.state };
        let mut changes = token_runtime::transfer_between_owners(
            state,
            &mint,
            &ctx.caller,
            &to,
            amount,
        )?;
        ctx.changes.append(&mut changes);
        Ok(0)
    }
);

declare_builtin_function!(
    /// CPI. Instruction blob:
    /// `[program_id:32][n:u8][n*pubkey:32][data_len:u16 LE][data…]`
    ///
    /// Targets: System Transfer, Token TransferOwnerBalance, or a deployed
    /// SBPF program (nested interpreter, depth-capped).
    ///
    /// Optional PDA signer seeds (`signers_seeds_ptr` / `signers_seeds_len`):
    /// structured seed list (see `pda.rs`). Derived PDA must be off-curve
    /// (`create_program_address`) and appear in the CPI account list.
    SyscallSolInvokeSigned,
    fn rust(
        ctx: &mut BpfExecContext,
        ix_ptr: u64,
        _account_infos_ptr: u64,
        _account_infos_len: u64,
        signers_seeds_ptr: u64,
        signers_seeds_len: u64,
        memory_mapping: &mut MemoryMapping,
    ) -> Result<u64, Box<dyn std::error::Error>> {
        if ctx.state.is_null() {
            return Err("sol_invoke_signed: no execution state".into());
        }
        if ctx.cpi_depth >= MAX_CPI_DEPTH {
            return Err("sol_invoke_signed: CPI depth exceeded".into());
        }

        let elevated_signer = if signers_seeds_len == 0 {
            None
        } else {
            let blob = read_bytes(memory_mapping, signers_seeds_ptr, signers_seeds_len as usize)?;
            let seeds = parse_seed_list(&blob)?;
            let pda = create_program_address(&seeds, &ctx.program_id)?;
            Some(pda)
        };

        // Peek header to know total length: program_id(32)+n(1)+n*32+data_len(2)+data
        let header = read_fixed::<33>(memory_mapping, ix_ptr)?;
        let mut cpi_program_id = [0u8; 32];
        cpi_program_id.copy_from_slice(&header[..32]);
        let n = header[32] as usize;
        if n > MAX_SBPF_ACCOUNTS {
            return Err("sol_invoke_signed: too many metas".into());
        }
        let metas_bytes = n * 32;
        let prefix_len = 33 + metas_bytes + 2;
        let prefix = read_bytes(memory_mapping, ix_ptr, prefix_len)?;
        let data_len = u16::from_le_bytes([prefix[33 + metas_bytes], prefix[34 + metas_bytes]])
            as usize;
        let full = read_bytes(memory_mapping, ix_ptr, prefix_len + data_len)?;
        let mut accounts = Vec::with_capacity(n);
        for i in 0..n {
            let start = 33 + i * 32;
            let mut key = [0u8; 32];
            key.copy_from_slice(&full[start..start + 32]);
            require_declared(ctx, &key)?;
            accounts.push(key);
        }
        let data = &full[prefix_len..];

        if let Some(pda) = &elevated_signer {
            if !accounts.iter().any(|a| a == pda) {
                return Err("sol_invoke_signed: PDA signer must be in CPI accounts".into());
            }
            require_declared(ctx, pda)?;
        }

        ctx.cpi_depth = ctx.cpi_depth.saturating_add(1);
        let state = unsafe { &mut *ctx.state };
        let result =
            dispatch_cpi(ctx, state, &cpi_program_id, &accounts, data, elevated_signer);
        if result.is_ok() && ctx.solana_layout && ctx.input_len > 0 {
            let host: Result<u64, EbpfError> = memory_mapping
                .map(AccessType::Store, ctx.input_vm_addr, ctx.input_len as u64)
                .into();
            let host = host.map_err(|e| format!("writeback map: {e:?}"))?;
            let slice =
                unsafe { std::slice::from_raw_parts_mut(host as *mut u8, ctx.input_len) };
            // Refresh every serialized account (lamports/data), not only CPI metas.
            account_layout::writeback_accounts(slice, state, &[])?;
        }
        ctx.cpi_depth = ctx.cpi_depth.saturating_sub(1);
        result?;
        Ok(0)
    }
);

declare_builtin_function!(
    /// Derive PDA from structured seed list + program_id; write 32 bytes to `result_ptr`.
    /// Fails if the address is on the ed25519 curve.
    SyscallSolCreateProgramAddress,
    fn rust(
        _ctx: &mut BpfExecContext,
        seeds_ptr: u64,
        seeds_len: u64,
        program_id_ptr: u64,
        result_ptr: u64,
        _arg5: u64,
        memory_mapping: &mut MemoryMapping,
    ) -> Result<u64, Box<dyn std::error::Error>> {
        if seeds_len > 1024 {
            return Err("sol_create_program_address: seeds too long".into());
        }
        let blob = read_bytes(memory_mapping, seeds_ptr, seeds_len as usize)?;
        let seeds = parse_seed_list(&blob)?;
        let program_id = read_fixed::<32>(memory_mapping, program_id_ptr)?;
        let addr = create_program_address(&seeds, &program_id)?;
        let host: Result<u64, EbpfError> = memory_mapping
            .map(AccessType::Store, result_ptr, 32)
            .into();
        let host = host?;
        unsafe {
            ptr::copy_nonoverlapping(addr.as_ptr(), host as *mut u8, 32);
        }
        Ok(0)
    }
);

declare_builtin_function!(
    /// Find off-curve PDA with bump `255..=0`. Writes address (32) and bump (1).
    SyscallSolTryFindProgramAddress,
    fn rust(
        _ctx: &mut BpfExecContext,
        seeds_ptr: u64,
        seeds_len: u64,
        program_id_ptr: u64,
        address_ptr: u64,
        bump_ptr: u64,
        memory_mapping: &mut MemoryMapping,
    ) -> Result<u64, Box<dyn std::error::Error>> {
        if seeds_len > 1024 {
            return Err("sol_try_find_program_address: seeds too long".into());
        }
        let blob = read_bytes(memory_mapping, seeds_ptr, seeds_len as usize)?;
        let seeds = parse_seed_list(&blob)?;
        let program_id = read_fixed::<32>(memory_mapping, program_id_ptr)?;
        let (addr, bump) = find_program_address(&seeds, &program_id)?;
        let host_addr: Result<u64, EbpfError> = memory_mapping
            .map(AccessType::Store, address_ptr, 32)
            .into();
        let host_addr = host_addr?;
        unsafe {
            ptr::copy_nonoverlapping(addr.as_ptr(), host_addr as *mut u8, 32);
        }
        let host_bump: Result<u64, EbpfError> =
            memory_mapping.map(AccessType::Store, bump_ptr, 1).into();
        let host_bump = host_bump?;
        unsafe {
            ptr::write(host_bump as *mut u8, bump);
        }
        Ok(0)
    }
);

fn write_bytes(
    memory_mapping: &mut MemoryMapping,
    vm_addr: u64,
    bytes: &[u8],
) -> Result<(), Box<dyn std::error::Error>> {
    if bytes.is_empty() {
        return Ok(());
    }
    let host: Result<u64, EbpfError> = memory_mapping
        .map(AccessType::Store, vm_addr, bytes.len() as u64)
        .into();
    let host = host?;
    unsafe {
        ptr::copy_nonoverlapping(bytes.as_ptr(), host as *mut u8, bytes.len());
    }
    Ok(())
}

declare_builtin_function!(
    SyscallSolLog,
    fn rust(
        ctx: &mut BpfExecContext,
        ptr: u64,
        len: u64,
        _a3: u64,
        _a4: u64,
        _a5: u64,
        memory_mapping: &mut MemoryMapping,
    ) -> Result<u64, Box<dyn std::error::Error>> {
        if len as usize > MAX_LOG_BYTES {
            return Err("sol_log: message too long".into());
        }
        let msg = read_bytes(memory_mapping, ptr, len as usize)?;
        tracing::debug!(target: "ace_svm", log = %String::from_utf8_lossy(&msg), "sol_log");
        ctx.logs.push(msg);
        Ok(0)
    }
);

declare_builtin_function!(
    SyscallSolLog64,
    fn rust(
        ctx: &mut BpfExecContext,
        a: u64,
        b: u64,
        c: u64,
        d: u64,
        e: u64,
        _memory_mapping: &mut MemoryMapping,
    ) -> Result<u64, Box<dyn std::error::Error>> {
        let msg = format!("0x{a:x}, 0x{b:x}, 0x{c:x}, 0x{d:x}, 0x{e:x}");
        tracing::debug!(target: "ace_svm", log = %msg, "sol_log_64");
        ctx.logs.push(msg.into_bytes());
        Ok(0)
    }
);

declare_builtin_function!(
    /// Dialect: one contiguous buffer (not Solana's `&[&[u8]]` vector).
    SyscallSolLogData,
    fn rust(
        ctx: &mut BpfExecContext,
        ptr: u64,
        len: u64,
        _a3: u64,
        _a4: u64,
        _a5: u64,
        memory_mapping: &mut MemoryMapping,
    ) -> Result<u64, Box<dyn std::error::Error>> {
        if len as usize > MAX_LOG_BYTES {
            return Err("sol_log_data: too long".into());
        }
        let msg = read_bytes(memory_mapping, ptr, len as usize)?;
        ctx.logs.push(msg);
        Ok(0)
    }
);

declare_builtin_function!(
    SyscallSolMemcpy,
    fn rust(
        _ctx: &mut BpfExecContext,
        dst: u64,
        src: u64,
        n: u64,
        _a4: u64,
        _a5: u64,
        memory_mapping: &mut MemoryMapping,
    ) -> Result<u64, Box<dyn std::error::Error>> {
        if n as usize > MAX_MEM_BYTES {
            return Err("sol_memcpy: length exceeds cap".into());
        }
        if n == 0 {
            return Ok(0);
        }
        // Reject overlap (Solana memcpy forbids overlap).
        if dst < src.saturating_add(n) && src < dst.saturating_add(n) {
            return Err("sol_memcpy: overlapping regions".into());
        }
        let bytes = read_bytes(memory_mapping, src, n as usize)?;
        write_bytes(memory_mapping, dst, &bytes)?;
        Ok(0)
    }
);

declare_builtin_function!(
    SyscallSolMemmove,
    fn rust(
        _ctx: &mut BpfExecContext,
        dst: u64,
        src: u64,
        n: u64,
        _a4: u64,
        _a5: u64,
        memory_mapping: &mut MemoryMapping,
    ) -> Result<u64, Box<dyn std::error::Error>> {
        if n as usize > MAX_MEM_BYTES {
            return Err("sol_memmove: length exceeds cap".into());
        }
        if n == 0 {
            return Ok(0);
        }
        let bytes = read_bytes(memory_mapping, src, n as usize)?;
        write_bytes(memory_mapping, dst, &bytes)?;
        Ok(0)
    }
);

declare_builtin_function!(
    SyscallSolMemcmp,
    fn rust(
        _ctx: &mut BpfExecContext,
        s1: u64,
        s2: u64,
        n: u64,
        result_ptr: u64,
        _a5: u64,
        memory_mapping: &mut MemoryMapping,
    ) -> Result<u64, Box<dyn std::error::Error>> {
        if n as usize > MAX_MEM_BYTES {
            return Err("sol_memcmp: length exceeds cap".into());
        }
        let a = read_bytes(memory_mapping, s1, n as usize)?;
        let b = read_bytes(memory_mapping, s2, n as usize)?;
        let mut cmp = 0i32;
        for (x, y) in a.iter().zip(b.iter()) {
            if x != y {
                cmp = i32::from(*x) - i32::from(*y);
                break;
            }
        }
        write_bytes(memory_mapping, result_ptr, &cmp.to_le_bytes())?;
        Ok(0)
    }
);

declare_builtin_function!(
    SyscallSolMemset,
    fn rust(
        _ctx: &mut BpfExecContext,
        s: u64,
        c: u64,
        n: u64,
        _a4: u64,
        _a5: u64,
        memory_mapping: &mut MemoryMapping,
    ) -> Result<u64, Box<dyn std::error::Error>> {
        if n as usize > MAX_MEM_BYTES {
            return Err("sol_memset: length exceeds cap".into());
        }
        if n == 0 {
            return Ok(0);
        }
        let fill = vec![c as u8; n as usize];
        write_bytes(memory_mapping, s, &fill)?;
        Ok(0)
    }
);

declare_builtin_function!(
    /// Dialect: hash one contiguous buffer at `ptr` of length `len` into `result`.
    SyscallSolSha256,
    fn rust(
        _ctx: &mut BpfExecContext,
        ptr: u64,
        len: u64,
        result_ptr: u64,
        _a4: u64,
        _a5: u64,
        memory_mapping: &mut MemoryMapping,
    ) -> Result<u64, Box<dyn std::error::Error>> {
        if len as usize > MAX_MEM_BYTES {
            return Err("sol_sha256: length exceeds cap".into());
        }
        let bytes = read_bytes(memory_mapping, ptr, len as usize)?;
        let mut hasher = Sha256::new();
        hasher.update(&bytes);
        let digest: [u8; 32] = hasher.finalize().into();
        write_bytes(memory_mapping, result_ptr, &digest)?;
        Ok(0)
    }
);

declare_builtin_function!(
    /// Dialect: hash one contiguous buffer (same shape as ACE `sol_sha256`).
    SyscallSolKeccak256,
    fn rust(
        _ctx: &mut BpfExecContext,
        ptr: u64,
        len: u64,
        result_ptr: u64,
        _a4: u64,
        _a5: u64,
        memory_mapping: &mut MemoryMapping,
    ) -> Result<u64, Box<dyn std::error::Error>> {
        if len as usize > MAX_MEM_BYTES {
            return Err("sol_keccak256: length exceeds cap".into());
        }
        let bytes = read_bytes(memory_mapping, ptr, len as usize)?;
        let mut hasher = Keccak::v256();
        hasher.update(&bytes);
        let mut digest = [0u8; 32];
        hasher.finalize(&mut digest);
        write_bytes(memory_mapping, result_ptr, &digest)?;
        Ok(0)
    }
);

declare_builtin_function!(
    SyscallSolSetReturnData,
    fn rust(
        ctx: &mut BpfExecContext,
        ptr: u64,
        len: u64,
        _a3: u64,
        _a4: u64,
        _a5: u64,
        memory_mapping: &mut MemoryMapping,
    ) -> Result<u64, Box<dyn std::error::Error>> {
        if len as usize > MAX_RETURN_DATA {
            return Err("sol_set_return_data: exceeds max".into());
        }
        ctx.return_data = read_bytes(memory_mapping, ptr, len as usize)?;
        ctx.return_data_program = ctx.program_id;
        Ok(0)
    }
);

declare_builtin_function!(
    /// Writes return data to `data_ptr` (up to `len`) and program id to `program_ptr`.
    /// Returns the full return-data length.
    SyscallSolGetReturnData,
    fn rust(
        ctx: &mut BpfExecContext,
        data_ptr: u64,
        len: u64,
        program_ptr: u64,
        _a4: u64,
        _a5: u64,
        memory_mapping: &mut MemoryMapping,
    ) -> Result<u64, Box<dyn std::error::Error>> {
        let copy_len = (len as usize).min(ctx.return_data.len());
        if copy_len > 0 {
            write_bytes(memory_mapping, data_ptr, &ctx.return_data[..copy_len])?;
        }
        write_bytes(memory_mapping, program_ptr, &ctx.return_data_program)?;
        Ok(ctx.return_data.len() as u64)
    }
);

declare_builtin_function!(
    /// Write ACE-shaped Clock (40 bytes) to `out_ptr`.
    SyscallSolGetClockSysvar,
    fn rust(
        ctx: &mut BpfExecContext,
        out_ptr: u64,
        _a2: u64,
        _a3: u64,
        _a4: u64,
        _a5: u64,
        memory_mapping: &mut MemoryMapping,
    ) -> Result<u64, Box<dyn std::error::Error>> {
        write_bytes(memory_mapping, out_ptr, &ctx.sysvars.encode_clock())?;
        Ok(0)
    }
);

declare_builtin_function!(
    /// Write Rent sysvar (17 bytes). ACE dialect: all zeros (rent disabled).
    SyscallSolGetRentSysvar,
    fn rust(
        _ctx: &mut BpfExecContext,
        out_ptr: u64,
        _a2: u64,
        _a3: u64,
        _a4: u64,
        _a5: u64,
        memory_mapping: &mut MemoryMapping,
    ) -> Result<u64, Box<dyn std::error::Error>> {
        write_bytes(memory_mapping, out_ptr, &SysvarSnapshot::encode_rent())?;
        Ok(0)
    }
);

fn resolve_authority(
    ctx: &BpfExecContext,
    elevated_signer: Option<[u8; 32]>,
) -> Result<AccountId, Box<dyn std::error::Error>> {
    match elevated_signer {
        None => Ok(ctx.caller),
        Some(pda) => Ok(AccountId::from_bytes(pda)),
    }
}

fn dispatch_cpi(
    ctx: &mut BpfExecContext,
    state: &mut StateTree,
    program_id: &[u8; 32],
    accounts: &[[u8; 32]],
    data: &[u8],
    elevated_signer: Option<[u8; 32]>,
) -> Result<(), Box<dyn std::error::Error>> {
    if data.is_empty() {
        return Err("CPI: empty instruction data".into());
    }
    let from = resolve_authority(ctx, elevated_signer)?;
    if *program_id == SYSTEM_PROGRAM_ID {
        match data[0] {
            0x00 => {
                // Transfer: accounts[0]=to, data = [0x00][amount:u64 LE]
                if accounts.is_empty() || data.len() < 9 {
                    return Err("CPI System transfer: missing args".into());
                }
                let amount = u64::from_le_bytes(data[1..9].try_into().unwrap());
                if amount == 0 {
                    return Err("CPI System transfer: amount must be non-zero".into());
                }
                let to = AccountId::from_bytes(accounts[0]);
                if elevated_signer.is_none() {
                    require_signer(ctx, from.as_bytes())?;
                }
                require_writable(ctx, from.as_bytes())?;
                require_writable(ctx, &accounts[0])?;
                // The outer transaction already consumed the account nonce.
                // This debit moves the native balance only.
                let mut changes = ace_engine::transfer::transfer_with_nonce_policy(
                    state, &from, &to, amount, None, false,
                )
                .map_err(|e| e.to_string())?;
                ctx.changes.append(&mut changes);
                return Ok(());
            }
            0x02 => {
                // Allocate: accounts[0]=account, data=[0x02][space:u64 LE]
                if accounts.is_empty() || data.len() < 9 {
                    return Err("CPI System allocate: missing args".into());
                }
                require_writable(ctx, &accounts[0])?;
                require_system_or_self_owned(ctx, state, &accounts[0], elevated_signer)?;
                let space = u64::from_le_bytes(data[1..9].try_into().unwrap()) as usize;
                let mut changes = account_data::allocate(state, &accounts[0], space)?;
                ctx.changes.append(&mut changes);
                return Ok(());
            }
            0x03 => {
                // Assign: accounts[0]=account, data=[0x03][owner:32]
                if accounts.is_empty() || data.len() < 33 {
                    return Err("CPI System assign: missing args".into());
                }
                require_writable(ctx, &accounts[0])?;
                require_system_or_self_owned(ctx, state, &accounts[0], elevated_signer)?;
                let mut owner = [0u8; 32];
                owner.copy_from_slice(&data[1..33]);
                let mut changes = account_data::assign(state, &accounts[0], &owner)?;
                ctx.changes.append(&mut changes);
                return Ok(());
            }
            other => {
                return Err(format!("CPI System: unsupported ix 0x{other:02x}").into());
            }
        }
    }
    if *program_id == TOKEN_PROGRAM_ID {
        // TransferOwnerBalance: accounts[0]=mint, accounts[1]=to, data=[0x02][amount]
        // `from` is tx signer, or PDA when seeds were supplied.
        if data[0] != 0x02 {
            return Err("CPI Token: only TransferOwnerBalance (0x02) allowed".into());
        }
        if accounts.len() < 2 || data.len() < 9 {
            return Err("CPI Token transfer: missing args".into());
        }
        let amount = u64::from_le_bytes(data[1..9].try_into().unwrap());
        let to = AccountId::from_bytes(accounts[1]);
        require_writable(ctx, &accounts[0])?;
        require_writable(ctx, &accounts[1])?;
        if elevated_signer.is_none() {
            require_signer(ctx, from.as_bytes())?;
        }
        require_writable(ctx, from.as_bytes())?;
        let mut changes =
            token_runtime::transfer_between_owners(state, &accounts[0], &from, &to, amount)?;
        ctx.changes.append(&mut changes);
        return Ok(());
    }
    // Nested CPI into a deployed SBPF program.
    if load_program_bytes(state, program_id)?.is_some() {
        let nested_metas: Vec<crate::svm::account_layout::SvmAccountMeta> = accounts
            .iter()
            .map(|k| crate::svm::account_layout::SvmAccountMeta {
                pubkey: *k,
                is_signer: ctx.signers.contains(k) || elevated_signer.as_ref() == Some(k),
                is_writable: ctx.writable.contains(k),
            })
            .collect();
        let (nested, mut changes) = execute_bpf_program_with_depth(
            state,
            &from,
            program_id,
            &nested_metas,
            data,
            ctx.cpi_depth,
            ctx.remaining,
            ctx.sysvars,
        )?;
        ctx.remaining = ctx.remaining.saturating_sub(nested.instructions);
        ctx.changes.append(&mut changes);
        if !nested.return_data.is_empty() {
            ctx.return_data = nested.return_data;
            ctx.return_data_program = nested.return_data_program;
        }
        ctx.logs.extend(nested.logs);
        return Ok(());
    }
    Err("CPI target not on solana-light whitelist".into())
}

fn make_loader() -> Result<Arc<BuiltinProgram<BpfExecContext>>, String> {
    let mut loader = BuiltinProgram::new_loader(sbpf_config());
    for (name, func) in [
        (SYSCALL_ACE_TOKEN_TRANSFER, SyscallAceTokenTransfer::vm as _),
        (SYSCALL_SOL_INVOKE_SIGNED, SyscallSolInvokeSigned::vm as _),
        (
            SYSCALL_SOL_CREATE_PROGRAM_ADDRESS,
            SyscallSolCreateProgramAddress::vm as _,
        ),
        (
            SYSCALL_SOL_TRY_FIND_PROGRAM_ADDRESS,
            SyscallSolTryFindProgramAddress::vm as _,
        ),
        (SYSCALL_SOL_LOG, SyscallSolLog::vm as _),
        (SYSCALL_SOL_LOG_64, SyscallSolLog64::vm as _),
        (SYSCALL_SOL_LOG_DATA, SyscallSolLogData::vm as _),
        (SYSCALL_SOL_MEMCPY, SyscallSolMemcpy::vm as _),
        (SYSCALL_SOL_MEMMOVE, SyscallSolMemmove::vm as _),
        (SYSCALL_SOL_MEMCMP, SyscallSolMemcmp::vm as _),
        (SYSCALL_SOL_MEMSET, SyscallSolMemset::vm as _),
        (SYSCALL_SOL_SHA256, SyscallSolSha256::vm as _),
        (SYSCALL_SOL_KECCAK256, SyscallSolKeccak256::vm as _),
        (
            SYSCALL_SOL_SET_RETURN_DATA,
            SyscallSolSetReturnData::vm as _,
        ),
        (
            SYSCALL_SOL_GET_RETURN_DATA,
            SyscallSolGetReturnData::vm as _,
        ),
        (
            SYSCALL_SOL_GET_CLOCK_SYSVAR,
            SyscallSolGetClockSysvar::vm as _,
        ),
        (
            SYSCALL_SOL_GET_RENT_SYSVAR,
            SyscallSolGetRentSysvar::vm as _,
        ),
    ] {
        loader
            .register_function(name, func)
            .map_err(|e| format!("register {name}: {e:?}"))?;
    }
    Ok(Arc::new(loader))
}

fn meta_slot(program_id: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(META_DOMAIN);
    hasher.update(program_id);
    hasher.finalize().into()
}

fn chunk_slot(program_id: &[u8; 32], index: u32) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(CHUNK_DOMAIN);
    hasher.update(program_id);
    hasher.update(index.to_le_bytes());
    hasher.finalize().into()
}

fn encode_meta(meta: &DeployedProgramMeta) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[0] = 1; // schema version
    out[1] = meta.kind;
    out[2..6].copy_from_slice(&meta.len.to_le_bytes());
    out
}

fn decode_meta(raw: &[u8; 32]) -> Option<DeployedProgramMeta> {
    if raw[0] != 1 {
        return None;
    }
    let kind = raw[1];
    if kind != PROGRAM_KIND_TEXT && kind != PROGRAM_KIND_ELF {
        return None;
    }
    let len = u32::from_le_bytes(raw[2..6].try_into().ok()?);
    if len == 0 || len as usize > MAX_PROGRAM_BYTES {
        return None;
    }
    Some(DeployedProgramMeta {
        kind,
        len,
        code_hash: [0u8; 32],
    })
}

fn hash_slot(program_id: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"ace-svm:bpf:v1:hash:");
    hasher.update(program_id);
    hasher.finalize().into()
}

/// Deterministic program id bound to deployer + kind + code hash.
pub fn derive_deploy_program_id(deployer: &AccountId, kind: u8, code: &[u8]) -> [u8; 32] {
    let code_hash: [u8; 32] = {
        let mut hasher = Sha256::new();
        hasher.update(code);
        hasher.finalize().into()
    };
    let mut hasher = Sha256::new();
    hasher.update(b"ace-svm:deploy:v1:");
    hasher.update(deployer.as_bytes());
    hasher.update([kind]);
    hasher.update(code_hash);
    hasher.finalize().into()
}

/// Whether `program_id` is reserved for native built-ins.
fn is_builtin_program_id(program_id: &[u8; 32]) -> bool {
    *program_id == SYSTEM_PROGRAM_ID
        || *program_id == TOKEN_PROGRAM_ID
        || *program_id == NFT_PROGRAM_ID
}

/// Deploy SBPF bytecode under `program_id` (immutable; redeploy rejected).
///
/// `program_id` must equal [`derive_deploy_program_id`] so deployers cannot
/// squat arbitrary free account ids.
pub fn deploy_program(
    state: &mut StateTree,
    deployer: &AccountId,
    program_id: &[u8; 32],
    kind: u8,
    code: &[u8],
) -> Result<Vec<StateChange>, String> {
    if program_id.iter().all(|&b| b == 0) {
        return Err("program_id must be non-zero".into());
    }
    if is_builtin_program_id(program_id) {
        return Err("cannot deploy over a built-in program id".into());
    }
    if kind != PROGRAM_KIND_TEXT && kind != PROGRAM_KIND_ELF {
        return Err(format!("unsupported program kind: {kind}"));
    }
    if code.is_empty() {
        return Err("empty program".into());
    }
    if code.len() > MAX_PROGRAM_BYTES {
        return Err(format!(
            "program exceeds solana-light max size ({MAX_PROGRAM_BYTES} bytes)"
        ));
    }
    if kind == PROGRAM_KIND_TEXT && code.len() % ebpf::INSN_SIZE != 0 {
        return Err("SBPF text bytes length must be a multiple of instruction size".into());
    }

    let expected = derive_deploy_program_id(deployer, kind, code);
    if program_id != &expected {
        return Err(
            "program_id must be SHA256(ace-svm:deploy:v1:||deployer||kind||code_hash)".into(),
        );
    }

    // Validate that the blob loads before committing state.
    let _ = load_executable(kind, code)?;

    let owner = AccountId::from_bytes(*program_id);
    // Refuse to attach program storage to an existing account (user or program). A payment may
    // have opened the id with no key (ace_engine::transfer), which anyone can do once the deploy is
    // public; the deploy then keeps that balance instead of being blocked. Such an account holds a
    // balance and nothing else: no storage (System Assign/Allocate would have written some).
    let mut changes = Vec::new();
    match state.get(&owner) {
        None => {
            state.insert(Account::new(owner));
            changes.push(StateChange::AccountCreated { account: owner });
        }
        Some(account)
            if !account.has_provisioned_auth_key()
                && account.nonce == 0
                && account.code.is_none()
                && account.code_hash.is_none()
                && state
                    .get_account_storage(&owner)
                    .map_or(true, |storage| storage.values().all(|value| *value == [0u8; 32])) => {}
        Some(_) => return Err("program account id already exists".into()),
    }

    let code_hash: [u8; 32] = {
        let mut hasher = Sha256::new();
        hasher.update(code);
        hasher.finalize().into()
    };
    let meta = DeployedProgramMeta {
        kind,
        len: code.len() as u32,
        code_hash,
    };

    let meta_key = meta_slot(program_id);
    let old_meta = [0u8; 32];
    let new_meta = encode_meta(&meta);
    state.set_storage(&owner, meta_key, new_meta);
    changes.push(StateChange::StorageChange {
        account: owner,
        slot: meta_key,
        old_value: old_meta,
        new_value: new_meta,
    });

    let hash_key = hash_slot(program_id);
    let old_hash = [0u8; 32];
    state.set_storage(&owner, hash_key, code_hash);
    changes.push(StateChange::StorageChange {
        account: owner,
        slot: hash_key,
        old_value: old_hash,
        new_value: code_hash,
    });

    let mut offset = 0usize;
    let mut index = 0u32;
    while offset < code.len() {
        let end = (offset + CHUNK_SIZE).min(code.len());
        let mut chunk = [0u8; 32];
        chunk[..end - offset].copy_from_slice(&code[offset..end]);
        let slot = chunk_slot(program_id, index);
        let old = state.get_storage(&owner, &slot);
        state.set_storage(&owner, slot, chunk);
        changes.push(StateChange::StorageChange {
            account: owner,
            slot,
            old_value: old,
            new_value: chunk,
        });
        offset = end;
        index = index.saturating_add(1);
    }

    Ok(changes)
}

/// Load deployed program bytes if present.
pub fn load_program_bytes(
    state: &StateTree,
    program_id: &[u8; 32],
) -> Result<Option<(u8, Vec<u8>)>, String> {
    let owner = AccountId::from_bytes(*program_id);
    if !state.contains(&owner) {
        return Ok(None);
    }
    let raw_meta = state.get_storage(&owner, &meta_slot(program_id));
    if raw_meta == [0u8; 32] {
        return Ok(None);
    }
    let meta = decode_meta(&raw_meta).ok_or_else(|| "corrupt bpf program metadata".to_string())?;
    let expected_hash = state.get_storage(&owner, &hash_slot(program_id));
    if expected_hash == [0u8; 32] {
        return Err("missing bpf program hash".into());
    }

    let mut bytes = Vec::with_capacity(meta.len as usize);
    let mut index = 0u32;
    while bytes.len() < meta.len as usize {
        let slot = chunk_slot(program_id, index);
        let chunk = state.get_storage(&owner, &slot);
        let remaining = meta.len as usize - bytes.len();
        let take = remaining.min(CHUNK_SIZE);
        bytes.extend_from_slice(&chunk[..take]);
        index = index.saturating_add(1);
        if index > (MAX_PROGRAM_BYTES / CHUNK_SIZE) as u32 + 2 {
            return Err("bpf program chunk walk overflow".into());
        }
    }

    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    let got: [u8; 32] = hasher.finalize().into();
    if got != expected_hash {
        return Err("bpf program hash mismatch".into());
    }
    Ok(Some((meta.kind, bytes)))
}

fn sbpf_config() -> Config {
    Config {
        enable_instruction_tracing: false,
        enable_instruction_meter: true,
        reject_broken_elfs: true,
        ..Config::default()
    }
}

fn load_executable(kind: u8, code: &[u8]) -> Result<Executable<BpfExecContext>, String> {
    let loader = make_loader()?;
    let executable = match kind {
        PROGRAM_KIND_TEXT => Executable::<BpfExecContext>::from_text_bytes(
            code,
            loader,
            SBPFVersion::V3,
            FunctionRegistry::default(),
        )
        .map_err(|e| format!("invalid SBPF text bytes: {e:?}"))?,
        PROGRAM_KIND_ELF => Executable::<BpfExecContext>::from_elf(code, loader)
            .map_err(|e| format!("invalid SBPF ELF: {e:?}"))?,
        other => return Err(format!("unsupported program kind: {other}")),
    };
    executable
        .verify::<RequisiteVerifier>()
        .map_err(|e| format!("SBPF verify failed: {e:?}"))?;
    Ok(executable)
}

/// Execute a deployed SBPF program with optional declared accounts (legacy:
/// all writable; signer = caller match).
///
/// - Empty `accounts`: legacy input = raw `instruction_data` (for
///   `ace_token_transfer` mint‖recipient layouts).
/// - Non-empty `accounts`: Solana-style account region from `account_layout`.
pub fn execute_bpf_program(
    state: &mut StateTree,
    caller: &AccountId,
    program_id: &[u8; 32],
    accounts: &[[u8; 32]],
    instruction_data: &[u8],
) -> Result<(BpfExecutionResult, Vec<StateChange>), String> {
    let metas = account_layout::metas_from_keys(caller, accounts);
    execute_bpf_program_metas(state, caller, program_id, &metas, instruction_data)
}

/// Execute with explicit signer/writable metas (invoke encoding v2).
pub fn execute_bpf_program_metas(
    state: &mut StateTree,
    caller: &AccountId,
    program_id: &[u8; 32],
    metas: &[SvmAccountMeta],
    instruction_data: &[u8],
) -> Result<(BpfExecutionResult, Vec<StateChange>), String> {
    execute_bpf_program_metas_with_sysvars(
        state,
        caller,
        program_id,
        metas,
        instruction_data,
        SysvarSnapshot::default(),
    )
}

/// Like [`execute_bpf_program_metas`] with an explicit Clock/Rent snapshot.
pub fn execute_bpf_program_metas_with_sysvars(
    state: &mut StateTree,
    caller: &AccountId,
    program_id: &[u8; 32],
    metas: &[SvmAccountMeta],
    instruction_data: &[u8],
    sysvars: SysvarSnapshot,
) -> Result<(BpfExecutionResult, Vec<StateChange>), String> {
    execute_bpf_program_with_depth(
        state,
        caller,
        program_id,
        metas,
        instruction_data,
        0,
        DEFAULT_INSN_BUDGET,
        sysvars,
    )
}

fn execute_bpf_program_with_depth(
    state: &mut StateTree,
    caller: &AccountId,
    program_id: &[u8; 32],
    metas: &[SvmAccountMeta],
    instruction_data: &[u8],
    cpi_depth: u8,
    insn_budget: u64,
    sysvars: SysvarSnapshot,
) -> Result<(BpfExecutionResult, Vec<StateChange>), String> {
    let (kind, code) = load_program_bytes(state, program_id)?
        .ok_or_else(|| format!("unknown program: 0x{}", hex::encode(program_id)))?;
    let executable = load_executable(kind, code.as_slice())?;

    let solana_layout = !metas.is_empty();
    let mut input = if metas.is_empty() {
        let mut raw = instruction_data.to_vec();
        if raw.is_empty() {
            raw.resize(8, 0);
        }
        raw
    } else {
        account_layout::build_solana_input_region(
            state,
            caller,
            program_id,
            metas,
            instruction_data,
        )?
    };

    let mut stack =
        AlignedMemory::<{ HOST_ALIGN }>::zero_filled(executable.get_config().stack_size());
    let mut heap = AlignedMemory::<{ HOST_ALIGN }>::zero_filled(HEAP_BYTES);
    let stack_len = stack.len();

    let config = executable.get_config();
    let sbpf_version = executable.get_sbpf_version();
    let regions = vec![
        executable.get_ro_region(),
        MemoryRegion::new_writable_gapped(
            stack.as_slice_mut(),
            ebpf::MM_STACK_START,
            if !sbpf_version.dynamic_stack_frames() && config.enable_stack_frame_gaps {
                config.stack_frame_size as u64
            } else {
                0
            },
        ),
        MemoryRegion::new_writable(heap.as_slice_mut(), ebpf::MM_HEAP_START),
        MemoryRegion::new_writable(input.as_mut_slice(), ebpf::MM_INPUT_START),
    ];
    let memory_mapping = MemoryMapping::new(regions, config, sbpf_version)
        .map_err(|e| format!("memory mapping: {e:?}"))?;

    let mut declared = HashSet::new();
    let mut writable = HashSet::new();
    let mut signers = HashSet::new();
    for meta in metas {
        declared.insert(meta.pubkey);
        if meta.is_writable {
            writable.insert(meta.pubkey);
        }
        if meta.is_signer {
            signers.insert(meta.pubkey);
        }
    }
    let input_len = input.len();
    let mut ctx = BpfExecContext {
        remaining: insn_budget,
        caller: *caller,
        program_id: *program_id,
        state: state as *mut StateTree,
        changes: Vec::new(),
        declared,
        writable,
        signers,
        cpi_depth,
        input_vm_addr: ebpf::MM_INPUT_START,
        input_len,
        solana_layout,
        logs: Vec::new(),
        return_data: Vec::new(),
        return_data_program: [0u8; 32],
        sysvars,
    };
    let mut vm = EbpfVm::new(
        executable.get_loader().clone(),
        sbpf_version,
        &mut ctx,
        memory_mapping,
        stack_len,
    );
    // Solana-light convention: r1 points at the mapped instruction input.
    vm.registers[1] = ebpf::MM_INPUT_START;
    let (insn_count, result) = vm.execute_program(&executable, true);
    match result {
        ProgramResult::Ok(value) => {
            if solana_layout && cpi_depth == 0 {
                let mut commit =
                    account_layout::commit_writable_account_data(&input, state, metas, program_id)?;
                ctx.changes.append(&mut commit);
            }
            Ok((
                BpfExecutionResult {
                    return_value: value,
                    instructions: insn_count,
                    return_data: ctx.return_data,
                    return_data_program: ctx.return_data_program,
                    logs: ctx.logs,
                },
                ctx.changes,
            ))
        }
        ProgramResult::Err(err) => Err(format!("SBPF execution failed: {err:?}")),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BpfExecutionResult {
    pub return_value: u64,
    pub instructions: u64,
    pub return_data: Vec<u8>,
    pub return_data_program: [u8; 32],
    pub logs: Vec<Vec<u8>>,
}

/// Assemble raw SBPF text using the solana-light loader (includes
/// `ace_token_transfer`). Useful for tests and tooling.
pub fn assemble_text_program(src: &str) -> Result<Vec<u8>, String> {
    use solana_sbpf::assembler::assemble;
    let loader = make_loader()?;
    let executable =
        assemble::<BpfExecContext>(src, loader).map_err(|e| format!("assemble: {e}"))?;
    let (_addr, bytes) = executable.get_text_bytes();
    Ok(bytes.to_vec())
}

/// Encode a deploy payload for `OP_SVM_DEPLOY` (`0x25`).
pub fn build_deploy_payload(program_id: &[u8; 32], kind: u8, code: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 32 + 1 + code.len());
    out.push(OP_SVM_DEPLOY);
    out.extend_from_slice(program_id);
    out.push(kind);
    out.extend_from_slice(code);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn asm_text(src: &str) -> Vec<u8> {
        assemble_text_program(src).expect("assemble")
    }

    fn deploy_text(state: &mut StateTree, deployer: &AccountId, code: &[u8]) -> [u8; 32] {
        let program_id = derive_deploy_program_id(deployer, PROGRAM_KIND_TEXT, code);
        deploy_program(state, deployer, &program_id, PROGRAM_KIND_TEXT, code).unwrap();
        program_id
    }

    /// Empty-data Solana account records are 96 bytes after the 8-byte count.
    fn ix_data_off(num_accounts: usize) -> usize {
        account_layout::ix_data_offset_empty_accounts(num_accounts)
    }

    #[test]
    fn default_insn_budget_is_200k_and_exit_program_consumes_less_than_1k() {
        assert_eq!(DEFAULT_INSN_BUDGET, 200_000);
        let mut state = StateTree::new();
        let deployer = AccountId::from_bytes([0x42; 32]);
        state.insert(Account::new(deployer));
        let code = asm_text(
            "
            mov64 r0, 1
            exit
            ",
        );
        let program_id = deploy_text(&mut state, &deployer, &code);
        let (result, _) =
            execute_bpf_program(&mut state, &deployer, &program_id, &[], &[]).unwrap();
        assert_eq!(result.return_value, 1);
        assert!(
            result.instructions < 1_000,
            "tiny exit program used {} instructions (expected < 1000)",
            result.instructions
        );
    }

    #[test]
    fn deploy_opcode_outside_amm_band() {
        assert!(OP_SVM_DEPLOY < 0x21 || OP_SVM_DEPLOY > 0x24);
        assert_eq!(OP_SVM_DEPLOY, 0x25);
    }

    #[test]
    fn deploy_and_execute_constant_program() {
        let mut state = StateTree::new();
        let deployer = AccountId::from_bytes([0x11; 32]);
        state.insert(Account::new(deployer));
        let code = asm_text(
            "
            mov64 r0, 0x2a
            exit
            ",
        );
        let program_id = deploy_text(&mut state, &deployer, &code);
        let (result, changes) =
            execute_bpf_program(&mut state, &deployer, &program_id, &[], &[]).unwrap();
        assert_eq!(result.return_value, 0x2a);
        assert!(changes.is_empty());
    }

    #[test]
    fn redeploy_is_rejected() {
        let mut state = StateTree::new();
        let deployer = AccountId::from_bytes([0x11; 32]);
        state.insert(Account::new(deployer));
        let code = asm_text("mov64 r0, 1\nexit");
        let program_id = deploy_text(&mut state, &deployer, &code);
        let err = deploy_program(&mut state, &deployer, &program_id, PROGRAM_KIND_TEXT, &code)
            .unwrap_err();
        assert!(err.contains("already exists"));
    }

    #[test]
    fn deploy_rejects_squatted_program_id() {
        let mut state = StateTree::new();
        let deployer = AccountId::from_bytes([0x11; 32]);
        state.insert(Account::new(deployer));
        let code = asm_text("mov64 r0, 1\nexit");
        let err = deploy_program(
            &mut state,
            &deployer,
            &[0xABu8; 32],
            PROGRAM_KIND_TEXT,
            &code,
        )
        .unwrap_err();
        assert!(err.contains("program_id must be SHA256"), "{err}");
    }

    #[test]
    fn builtin_program_id_cannot_be_overridden() {
        let mut state = StateTree::new();
        let deployer = AccountId::from_bytes([0x11; 32]);
        let code = asm_text("mov64 r0, 1\nexit");
        assert!(deploy_program(
            &mut state,
            &deployer,
            &SYSTEM_PROGRAM_ID,
            PROGRAM_KIND_TEXT,
            &code
        )
        .is_err());
    }

    #[test]
    fn cannot_deploy_onto_existing_user_account() {
        let mut state = StateTree::new();
        let deployer = AccountId::from_bytes([0x11; 32]);
        state.insert(Account::new(deployer));
        let code = asm_text("mov64 r0, 1\nexit");
        let program_id = derive_deploy_program_id(&deployer, PROGRAM_KIND_TEXT, &code);
        state.insert(Account::with_auth(
            AccountId::from_bytes(program_id),
            0,
            ace_runtime::crypto::sig_algo::TaggedPubkey::ed25519([0x22; 32]),
        ));
        let err = deploy_program(&mut state, &deployer, &program_id, PROGRAM_KIND_TEXT, &code)
            .unwrap_err();
        assert!(err.contains("already exists"), "{err}");
    }

    /// Anyone who sees a deploy can pay its program id first, which opens it with no key
    /// (ace_engine::transfer, 2026-12-11); the deploy goes ahead and keeps that balance.
    #[test]
    fn deploy_proceeds_onto_an_id_a_payment_opened() {
        let mut state = StateTree::new();
        let deployer = AccountId::from_bytes([0x11; 32]);
        state.insert(Account::new(deployer));
        let code = asm_text("mov64 r0, 1\nexit");
        let program_id = derive_deploy_program_id(&deployer, PROGRAM_KIND_TEXT, &code);
        state.insert(Account::with_balance(AccountId::from_bytes(program_id), 1_000_000_000));
        deploy_program(&mut state, &deployer, &program_id, PROGRAM_KIND_TEXT, &code).unwrap();
        assert!(load_program_bytes(&state, &program_id).unwrap().is_some());
        assert_eq!(state.get(&AccountId::from_bytes(program_id)).unwrap().balance, 1_000_000_000);
        // A second deploy of the same program is still refused.
        let err = deploy_program(&mut state, &deployer, &program_id, PROGRAM_KIND_TEXT, &code)
            .unwrap_err();
        assert!(err.contains("already exists"), "{err}");
    }

    /// An id a payment opened and someone then wrote to (System Assign or Allocate needs no
    /// signature from it) is not taken over by the deploy.
    #[test]
    fn deploy_refuses_an_opened_id_that_holds_storage() {
        let mut state = StateTree::new();
        let deployer = AccountId::from_bytes([0x11; 32]);
        state.insert(Account::new(deployer));
        let code = asm_text("mov64 r0, 1\nexit");
        let program_id = derive_deploy_program_id(&deployer, PROGRAM_KIND_TEXT, &code);
        let id = AccountId::from_bytes(program_id);
        state.insert(Account::with_balance(id, 1_000_000_000));
        state.set_storage(&id, [0x33; 32], [0x44; 32]);
        let err = deploy_program(&mut state, &deployer, &program_id, PROGRAM_KIND_TEXT, &code)
            .unwrap_err();
        assert!(err.contains("already exists"), "{err}");
    }

    #[test]
    fn zero_program_id_rejected() {
        let mut state = StateTree::new();
        let deployer = AccountId::from_bytes([0x11; 32]);
        let code = asm_text("mov64 r0, 1\nexit");
        assert!(
            deploy_program(&mut state, &deployer, &[0u8; 32], PROGRAM_KIND_TEXT, &code).is_err()
        );
    }

    #[test]
    fn misaligned_text_bytes_rejected() {
        let mut state = StateTree::new();
        let deployer = AccountId::from_bytes([0x11; 32]);
        let junk = [0u8; 7];
        let program_id = derive_deploy_program_id(&deployer, PROGRAM_KIND_TEXT, &junk);
        assert!(
            deploy_program(&mut state, &deployer, &program_id, PROGRAM_KIND_TEXT, &junk).is_err()
        );
    }

    #[test]
    fn instruction_meter_stops_infinite_loop() {
        let mut state = StateTree::new();
        let deployer = AccountId::from_bytes([0x11; 32]);
        state.insert(Account::new(deployer));
        let code = asm_text(
            "
            ja -1
            exit
            ",
        );
        let program_id = deploy_text(&mut state, &deployer, &code);
        let err = execute_bpf_program(&mut state, &deployer, &program_id, &[], &[]).unwrap_err();
        assert!(
            err.contains("ExceededMaxInstructions") || err.contains("execution failed"),
            "unexpected err: {err}"
        );
    }

    #[test]
    fn ace_token_transfer_syscall_settles_runtime_mint() {
        let mut state = StateTree::new();
        let alice = AccountId::from_bytes([0x11; 32]);
        let bob = AccountId::from_bytes([0x22; 32]);
        state.insert(Account::new(alice));
        state.insert(Account::new(bob));
        let mint = [0xB7u8; 32];
        token_runtime::create_mint(&mut state, &mint, 8, alice.as_bytes()).unwrap();
        token_runtime::mint_to_owner(&mut state, &mint, alice.as_bytes(), 1_000, &alice).unwrap();

        // Signer + mint + recipient must be declared writable for host settlement.
        let accounts = [*alice.as_bytes(), mint, *bob.as_bytes()];
        let off = ix_data_off(accounts.len());
        let code = asm_text(&format!(
            "
            add64 r1, {off}
            mov64 r2, r1
            add64 r2, 32
            mov64 r3, 500
            syscall {syscall}
            mov64 r0, 0
            exit
            ",
            off = off,
            syscall = SYSCALL_ACE_TOKEN_TRANSFER,
        ));
        let program_id = deploy_text(&mut state, &alice, &code);

        let mut input = Vec::with_capacity(64);
        input.extend_from_slice(&mint);
        input.extend_from_slice(bob.as_bytes());

        let (_result, changes) =
            execute_bpf_program(&mut state, &alice, &program_id, &accounts, &input).unwrap();
        assert!(!changes.is_empty());
        assert_eq!(token_runtime::balance_of(&state, &mint, &alice), 500);
        assert_eq!(token_runtime::balance_of(&state, &mint, &bob), 500);
    }

    #[test]
    fn undeclared_token_transfer_is_rejected() {
        let mut state = StateTree::new();
        let alice = AccountId::from_bytes([0x11; 32]);
        let bob = AccountId::from_bytes([0x22; 32]);
        state.insert(Account::new(alice));
        state.insert(Account::new(bob));
        let mint = [0xB7u8; 32];
        token_runtime::create_mint(&mut state, &mint, 8, alice.as_bytes()).unwrap();
        token_runtime::mint_to_owner(&mut state, &mint, alice.as_bytes(), 1_000, &alice).unwrap();
        let code = asm_text(&format!(
            "
            mov64 r2, r1
            add64 r2, 32
            mov64 r3, 1
            syscall {syscall}
            exit
            ",
            syscall = SYSCALL_ACE_TOKEN_TRANSFER,
        ));
        let program_id = deploy_text(&mut state, &alice, &code);
        let mut input = Vec::new();
        input.extend_from_slice(&mint);
        input.extend_from_slice(bob.as_bytes());
        let err = execute_bpf_program(&mut state, &alice, &program_id, &[], &input).unwrap_err();
        assert!(
            err.contains("account metas required") || err.contains("execution failed"),
            "{err}"
        );
    }

    #[test]
    fn pda_signed_cpi_spends_vault_token_balance() {
        use crate::svm::pda::{encode_seed_list, find_program_address};
        use crate::svm::programs::TOKEN_PROGRAM_ID;

        let mut state = StateTree::new();
        let alice = AccountId::from_bytes([0x11; 32]);
        let bob = AccountId::from_bytes([0x22; 32]);
        state.insert(Account::new(alice));
        state.insert(Account::new(bob));

        let mint = [0xB7u8; 32];
        token_runtime::create_mint(&mut state, &mint, 8, alice.as_bytes()).unwrap();

        // ix: program(32)+n(1)+3*pubkey(96)+data_len(2)+opcode(1)+amount(8) = 140
        let ix_len = 140usize;
        let seeds_len = 9usize; // [2][5][vault][1][bump]
                                // mint, bob, vault (PDA authority) — all must be declared writable.
        let num_accounts = 3usize;
        let off = ix_data_off(num_accounts);
        let code = asm_text(&format!(
            "
            add64 r1, {off}
            mov64 r4, r1
            add64 r4, {ix_len}
            mov64 r5, {seeds_len}
            syscall {syscall}
            mov64 r0, 0
            exit
            ",
            off = off,
            ix_len = ix_len,
            seeds_len = seeds_len,
            syscall = SYSCALL_SOL_INVOKE_SIGNED,
        ));
        let program_id = derive_deploy_program_id(&alice, PROGRAM_KIND_TEXT, &code);
        let (vault, bump) = find_program_address(&[b"vault"], &program_id).unwrap();
        let bump_seed = [bump];
        let seeds_blob = encode_seed_list(&[b"vault", bump_seed.as_slice()]).unwrap();
        assert_eq!(seeds_blob.len(), seeds_len);
        let vault_id = AccountId::from_bytes(vault);
        state.insert(Account::new(vault_id));
        token_runtime::mint_to_owner(&mut state, &mint, &vault, 1_000, &alice).unwrap();

        let mut ix = Vec::new();
        ix.extend_from_slice(&TOKEN_PROGRAM_ID);
        ix.push(3);
        ix.extend_from_slice(&mint);
        ix.extend_from_slice(bob.as_bytes());
        ix.extend_from_slice(&vault);
        ix.extend_from_slice(&9u16.to_le_bytes());
        ix.push(0x02);
        ix.extend_from_slice(&400u64.to_le_bytes());
        assert_eq!(ix.len(), ix_len);

        deploy_program(&mut state, &alice, &program_id, PROGRAM_KIND_TEXT, &code).unwrap();

        let mut input = ix;
        input.extend_from_slice(&seeds_blob);
        let accounts = [mint, *bob.as_bytes(), vault];
        let (_result, changes) =
            execute_bpf_program(&mut state, &alice, &program_id, &accounts, &input).unwrap();
        assert!(!changes.is_empty());
        assert_eq!(token_runtime::balance_of(&state, &mint, &vault_id), 600);
        assert_eq!(token_runtime::balance_of(&state, &mint, &bob), 400);
        assert_eq!(token_runtime::balance_of(&state, &mint, &alice), 0);
    }

    #[test]
    fn pda_signed_cpi_rejects_wrong_seeds() {
        use crate::svm::pda::{encode_seed_list, find_program_address};
        use crate::svm::programs::TOKEN_PROGRAM_ID;

        let mut state = StateTree::new();
        let alice = AccountId::from_bytes([0x11; 32]);
        let bob = AccountId::from_bytes([0x22; 32]);
        state.insert(Account::new(alice));
        state.insert(Account::new(bob));

        let mint = [0xB7u8; 32];
        token_runtime::create_mint(&mut state, &mint, 8, alice.as_bytes()).unwrap();

        let ix_len = 140usize;
        let seeds_len = 9usize;
        let off = ix_data_off(3);
        let code = asm_text(&format!(
            "
            add64 r1, {off}
            mov64 r4, r1
            add64 r4, {ix_len}
            mov64 r5, {seeds_len}
            syscall {syscall}
            exit
            ",
            off = off,
            ix_len = ix_len,
            seeds_len = seeds_len,
            syscall = SYSCALL_SOL_INVOKE_SIGNED,
        ));
        let program_id = derive_deploy_program_id(&alice, PROGRAM_KIND_TEXT, &code);
        let (vault, bump) = find_program_address(&[b"vault"], &program_id).unwrap();
        state.insert(Account::new(AccountId::from_bytes(vault)));
        token_runtime::mint_to_owner(&mut state, &mint, &vault, 1_000, &alice).unwrap();

        let wrong_bump = [bump];
        let seeds_blob = encode_seed_list(&[b"wrong", wrong_bump.as_slice()]).unwrap();
        assert_eq!(seeds_blob.len(), seeds_len);

        let mut ix = Vec::new();
        ix.extend_from_slice(&TOKEN_PROGRAM_ID);
        ix.push(3);
        ix.extend_from_slice(&mint);
        ix.extend_from_slice(bob.as_bytes());
        ix.extend_from_slice(&vault);
        ix.extend_from_slice(&9u16.to_le_bytes());
        ix.push(0x02);
        ix.extend_from_slice(&1u64.to_le_bytes());
        assert_eq!(ix.len(), ix_len);

        deploy_program(&mut state, &alice, &program_id, PROGRAM_KIND_TEXT, &code).unwrap();
        let mut input = ix;
        input.extend_from_slice(&seeds_blob);
        let accounts = [mint, *bob.as_bytes(), vault];
        let err =
            execute_bpf_program(&mut state, &alice, &program_id, &accounts, &input).unwrap_err();
        assert!(
            err.contains("PDA signer must be in CPI accounts")
                || err.contains("on curve")
                || err.contains("execution failed"),
            "unexpected: {err}"
        );
    }

    #[test]
    fn nested_cpi_into_deployed_program_settles_token() {
        use crate::svm::programs::TOKEN_PROGRAM_ID;

        let mut state = StateTree::new();
        let alice = AccountId::from_bytes([0x11; 32]);
        let bob = AccountId::from_bytes([0x22; 32]);
        state.insert(Account::new(alice));
        state.insert(Account::new(bob));
        let mint = [0xB7u8; 32];
        token_runtime::create_mint(&mut state, &mint, 8, alice.as_bytes()).unwrap();
        token_runtime::mint_to_owner(&mut state, &mint, alice.as_bytes(), 1_000, &alice).unwrap();

        let accounts = [*alice.as_bytes(), mint, *bob.as_bytes()];
        let off = ix_data_off(accounts.len());

        let inner_code = asm_text(&format!(
            "
            mov64 r6, 1
            add64 r1, {off}
            mov64 r5, 0
            syscall {syscall}
            mov64 r0, 0
            exit
            ",
            off = off,
            syscall = SYSCALL_SOL_INVOKE_SIGNED,
        ));
        let inner_id = deploy_text(&mut state, &alice, &inner_code);

        let mut token_ix = Vec::new();
        token_ix.extend_from_slice(&TOKEN_PROGRAM_ID);
        token_ix.push(2);
        token_ix.extend_from_slice(&mint);
        token_ix.extend_from_slice(bob.as_bytes());
        token_ix.extend_from_slice(&9u16.to_le_bytes());
        token_ix.push(0x02);
        token_ix.extend_from_slice(&250u64.to_le_bytes());

        let mut outer_ix = Vec::new();
        outer_ix.extend_from_slice(&inner_id);
        outer_ix.push(3);
        outer_ix.extend_from_slice(alice.as_bytes());
        outer_ix.extend_from_slice(&mint);
        outer_ix.extend_from_slice(bob.as_bytes());
        outer_ix.extend_from_slice(&(token_ix.len() as u16).to_le_bytes());
        outer_ix.extend_from_slice(&token_ix);

        let outer_code = asm_text(&format!(
            "
            mov64 r6, 2
            add64 r1, {off}
            mov64 r5, 0
            syscall {syscall}
            mov64 r0, 0
            exit
            ",
            off = off,
            syscall = SYSCALL_SOL_INVOKE_SIGNED,
        ));
        let outer_id = deploy_text(&mut state, &alice, &outer_code);

        let (_result, changes) =
            execute_bpf_program(&mut state, &alice, &outer_id, &accounts, &outer_ix).unwrap();
        assert!(!changes.is_empty());
        assert_eq!(token_runtime::balance_of(&state, &mint, &alice), 750);
        assert_eq!(token_runtime::balance_of(&state, &mint, &bob), 250);
    }

    #[test]
    fn system_cpi_with_accounts_writeback_updates_lamports_view() {
        use crate::svm::programs::SYSTEM_PROGRAM_ID;

        let mut state = StateTree::new();
        let alice = AccountId::from_bytes([0x11; 32]);
        let bob = AccountId::from_bytes([0x22; 32]);
        state.insert(Account::with_balance(alice, 1_000));
        state.insert(Account::with_balance(bob, 0));

        let mut ix = Vec::new();
        ix.extend_from_slice(&SYSTEM_PROGRAM_ID);
        ix.push(1);
        ix.extend_from_slice(bob.as_bytes());
        ix.extend_from_slice(&9u16.to_le_bytes());
        ix.push(0x00);
        ix.extend_from_slice(&300u64.to_le_bytes());

        let ix_data_off = ix_data_off(2);
        let alice_lamports_off = 8 + 8 + 32 + 32;
        let code = asm_text(&format!(
            "
            mov64 r6, r1
            add64 r1, {ix_data_off}
            mov64 r5, 0
            syscall {syscall}
            ldxdw r0, [r6+{alice_lamports_off}]
            exit
            ",
            syscall = SYSCALL_SOL_INVOKE_SIGNED,
            ix_data_off = ix_data_off,
            alice_lamports_off = alice_lamports_off,
        ));
        let program_id = deploy_text(&mut state, &alice, &code);

        let accounts = [*alice.as_bytes(), *bob.as_bytes()];
        let (result, _) =
            execute_bpf_program(&mut state, &alice, &program_id, &accounts, &ix).unwrap();
        assert_eq!(state.get(&alice).unwrap().balance, 700);
        assert_eq!(state.get(&bob).unwrap().balance, 300);
        assert_eq!(
            state.get(&alice).unwrap().nonce, 0,
            "an SVM debit does not consume the account nonce"
        );
        assert_eq!(
            result.return_value, 700,
            "writeback should refresh input lamports"
        );
    }

    #[test]
    fn system_cpi_without_signer_flag_leaves_balance_and_nonce() {
        use crate::svm::programs::SYSTEM_PROGRAM_ID;

        let mut state = StateTree::new();
        let alice = AccountId::from_bytes([0x11; 32]);
        let bob = AccountId::from_bytes([0x22; 32]);
        state.insert(Account::with_balance(alice, 1_000));
        state.insert(Account::with_balance(bob, 0));

        let mut ix = Vec::new();
        ix.extend_from_slice(&SYSTEM_PROGRAM_ID);
        ix.push(1);
        ix.extend_from_slice(bob.as_bytes());
        ix.extend_from_slice(&9u16.to_le_bytes());
        ix.push(0x00);
        ix.extend_from_slice(&1_000u64.to_le_bytes());

        let ix_data_off = ix_data_off(2);
        let code = asm_text(&format!(
            "
            add64 r1, {ix_data_off}
            mov64 r5, 0
            syscall {syscall}
            mov64 r0, 0
            exit
            ",
            syscall = SYSCALL_SOL_INVOKE_SIGNED,
            ix_data_off = ix_data_off,
        ));
        let program_id = deploy_text(&mut state, &alice, &code);
        let metas = vec![
            account_layout::SvmAccountMeta {
                pubkey: *alice.as_bytes(),
                is_signer: false,
                is_writable: true,
            },
            account_layout::SvmAccountMeta {
                pubkey: *bob.as_bytes(),
                is_signer: false,
                is_writable: true,
            },
        ];
        let err = execute_bpf_program_metas(&mut state, &alice, &program_id, &metas, &ix)
            .unwrap_err();
        assert!(err.contains("not a signer"), "{err}");
        assert_eq!(state.get(&alice).unwrap().balance, 1_000);
        assert_eq!(state.get(&alice).unwrap().nonce, 0);
        assert_eq!(state.get(&bob).unwrap().balance, 0);
    }

    #[test]
    fn system_cpi_allocate_and_assign_require_the_account_signer() {
        use crate::svm::account_data::{get_len, get_owner};
        use crate::svm::programs::{SYSTEM_PROGRAM_ID, TOKEN_PROGRAM_ID};

        let mut state = StateTree::new();
        let alice = AccountId::from_bytes([0x11; 32]);
        let fresh = AccountId::from_bytes([0x31; 32]);
        let taken = AccountId::from_bytes([0x32; 32]);
        state.insert(Account::new(alice));
        state.insert(Account::new(fresh));
        state.insert(Account::new(taken));

        let invoke = |account: &[u8; 32], data: &[u8]| {
            let mut ix = Vec::new();
            ix.extend_from_slice(&SYSTEM_PROGRAM_ID);
            ix.push(1);
            ix.extend_from_slice(account);
            ix.extend_from_slice(&(data.len() as u16).to_le_bytes());
            ix.extend_from_slice(data);
            ix
        };
        let code = asm_text(&format!(
            "
            add64 r1, {ix_data_off}
            mov64 r5, 0
            syscall {syscall}
            mov64 r0, 0
            exit
            ",
            syscall = SYSCALL_SOL_INVOKE_SIGNED,
            ix_data_off = ix_data_off(2),
        ));
        let program_id = deploy_text(&mut state, &alice, &code);
        let metas = |account: [u8; 32], signer: bool| {
            vec![
                account_layout::SvmAccountMeta {
                    pubkey: *alice.as_bytes(),
                    is_signer: true,
                    is_writable: true,
                },
                account_layout::SvmAccountMeta {
                    pubkey: account,
                    is_signer: signer,
                    is_writable: true,
                },
            ]
        };
        let mut allocate_ix = vec![0x02];
        allocate_ix.extend_from_slice(&32u64.to_le_bytes());

        let err = execute_bpf_program_metas(
            &mut state,
            &alice,
            &program_id,
            &metas(*fresh.as_bytes(), false),
            &invoke(fresh.as_bytes(), &allocate_ix),
        )
        .unwrap_err();
        assert!(err.contains("not a signer"), "{err}");
        assert_eq!(get_len(&state, fresh.as_bytes()), 0);

        // A zero-length allocate stays inside the serialized account region.
        // Growing the blob is refused by writeback, which is outside this check.
        let mut allocate_zero = vec![0x02];
        allocate_zero.extend_from_slice(&0u64.to_le_bytes());
        execute_bpf_program_metas(
            &mut state,
            &alice,
            &program_id,
            &metas(*fresh.as_bytes(), true),
            &invoke(fresh.as_bytes(), &allocate_zero),
        )
        .unwrap();
        assert_eq!(get_len(&state, fresh.as_bytes()), 0);
        assert_eq!(get_owner(&state, fresh.as_bytes()), SYSTEM_PROGRAM_ID);

        let mut assign = vec![0x03];
        assign.extend_from_slice(&TOKEN_PROGRAM_ID);
        let err = execute_bpf_program_metas(
            &mut state,
            &alice,
            &program_id,
            &metas(*taken.as_bytes(), false),
            &invoke(taken.as_bytes(), &assign),
        )
        .unwrap_err();
        assert!(err.contains("not a signer"), "{err}");
        assert_eq!(get_owner(&state, taken.as_bytes()), SYSTEM_PROGRAM_ID);

        execute_bpf_program_metas(
            &mut state,
            &alice,
            &program_id,
            &metas(*taken.as_bytes(), true),
            &invoke(taken.as_bytes(), &assign),
        )
        .unwrap();
        assert_eq!(get_owner(&state, taken.as_bytes()), TOKEN_PROGRAM_ID);

        let err = execute_bpf_program_metas(
            &mut state,
            &alice,
            &program_id,
            &metas(*taken.as_bytes(), true),
            &invoke(taken.as_bytes(), &allocate_ix),
        )
        .unwrap_err();
        assert!(err.contains("owned by another program"), "{err}");
        assert_eq!(get_len(&state, taken.as_bytes()), 0);
    }

    #[test]
    fn cpi_depth_exceeded_rejects_deep_nesting() {
        use crate::svm::programs::TOKEN_PROGRAM_ID;

        let mut state = StateTree::new();
        let alice = AccountId::from_bytes([0x11; 32]);
        let bob = AccountId::from_bytes([0x22; 32]);
        state.insert(Account::new(alice));
        state.insert(Account::new(bob));
        let mint = [0xB7u8; 32];
        token_runtime::create_mint(&mut state, &mint, 8, alice.as_bytes()).unwrap();
        token_runtime::mint_to_owner(&mut state, &mint, alice.as_bytes(), 100, &alice).unwrap();

        // Distinct bytecode per level so deploy ids do not collide under derive.
        let code_for = |tag: u8| {
            asm_text(&format!(
                "
                mov64 r6, {tag}
                mov64 r5, 0
                syscall {syscall}
                exit
                ",
                tag = tag,
                syscall = SYSCALL_SOL_INVOKE_SIGNED,
            ))
        };

        let mut level_ids = Vec::with_capacity(MAX_CPI_DEPTH as usize + 1);
        for i in 0..=MAX_CPI_DEPTH {
            level_ids.push(deploy_text(&mut state, &alice, &code_for(i)));
        }

        // level_ids[i] CPIs to level_ids[i+1]; last would CPI to token.
        let mut child_input = {
            let mut token_ix = Vec::new();
            token_ix.extend_from_slice(&TOKEN_PROGRAM_ID);
            token_ix.push(2);
            token_ix.extend_from_slice(&mint);
            token_ix.extend_from_slice(bob.as_bytes());
            token_ix.extend_from_slice(&9u16.to_le_bytes());
            token_ix.push(0x02);
            token_ix.extend_from_slice(&1u64.to_le_bytes());
            token_ix
        };
        for i in (0..level_ids.len() - 1).rev() {
            let child = level_ids[i + 1];
            let mut ix = Vec::new();
            ix.extend_from_slice(&child);
            ix.push(0);
            ix.extend_from_slice(&(child_input.len() as u16).to_le_bytes());
            ix.extend_from_slice(&child_input);
            child_input = ix;
        }
        let entry = level_ids[0];
        // Empty declared: depth check fires before Token metas require_declared.
        let err = execute_bpf_program(&mut state, &alice, &entry, &[], &child_input).unwrap_err();
        assert!(
            err.contains("CPI depth exceeded") || err.contains("execution failed"),
            "unexpected: {err}"
        );
    }

    #[test]
    fn counter_program_persists_custom_account_data() {
        use crate::svm::account_data;
        use crate::svm::account_layout::{first_account_data_offset, SvmAccountMeta};

        let mut state = StateTree::new();
        let alice = AccountId::from_bytes([0x11; 32]);
        let counter = AccountId::from_bytes([0xC0; 32]);
        state.insert(Account::new(alice));
        state.insert(Account::new(counter));
        account_data::allocate(&mut state, counter.as_bytes(), 8).unwrap();

        // Increment u64 LE at first account's data offset; also exercise sol_log_64.
        let data_off = first_account_data_offset();
        let code = asm_text(&format!(
            "
            mov64 r6, r1
            ldxdw r7, [r6+{data_off}]
            add64 r7, 1
            stxdw [r6+{data_off}], r7
            mov64 r1, r7
            mov64 r2, 0
            mov64 r3, 0
            mov64 r4, 0
            mov64 r5, 0
            syscall {log64}
            mov64 r0, r7
            exit
            ",
            data_off = data_off,
            log64 = SYSCALL_SOL_LOG_64,
        ));
        let program_id = deploy_text(&mut state, &alice, &code);
        account_data::assign(&mut state, counter.as_bytes(), &program_id).unwrap();

        let metas = [SvmAccountMeta::new(*counter.as_bytes(), false, true)];
        let (result, _) =
            execute_bpf_program_metas(&mut state, &alice, &program_id, &metas, &[]).unwrap();
        assert_eq!(result.return_value, 1);
        assert!(!result.logs.is_empty());
        assert_eq!(
            u64::from_le_bytes(
                account_data::load(&state, counter.as_bytes())[..8]
                    .try_into()
                    .unwrap()
            ),
            1
        );

        let (result2, _) =
            execute_bpf_program_metas(&mut state, &alice, &program_id, &metas, &[]).unwrap();
        assert_eq!(result2.return_value, 2);
    }

    #[test]
    fn readonly_meta_blocks_token_host_mutation() {
        let mut state = StateTree::new();
        let alice = AccountId::from_bytes([0x11; 32]);
        let bob = AccountId::from_bytes([0x22; 32]);
        state.insert(Account::new(alice));
        state.insert(Account::new(bob));
        let mint = [0xB7u8; 32];
        token_runtime::create_mint(&mut state, &mint, 8, alice.as_bytes()).unwrap();
        token_runtime::mint_to_owner(&mut state, &mint, alice.as_bytes(), 1_000, &alice).unwrap();

        let accounts_meta = [
            SvmAccountMeta::new(*alice.as_bytes(), true, true),
            SvmAccountMeta::new(mint, false, false), // read-only mint — must fail
            SvmAccountMeta::new(*bob.as_bytes(), false, true),
        ];
        let off = ix_data_off(3);
        let code = asm_text(&format!(
            "
            add64 r1, {off}
            mov64 r2, r1
            add64 r2, 32
            mov64 r3, 1
            syscall {syscall}
            exit
            ",
            off = off,
            syscall = SYSCALL_ACE_TOKEN_TRANSFER,
        ));
        let program_id = deploy_text(&mut state, &alice, &code);
        let mut input = Vec::new();
        input.extend_from_slice(&mint);
        input.extend_from_slice(bob.as_bytes());
        let err =
            execute_bpf_program_metas(&mut state, &alice, &program_id, &accounts_meta, &input)
                .unwrap_err();
        assert!(
            err.contains("not writable") || err.contains("execution failed"),
            "{err}"
        );
    }

    #[test]
    fn sysvar_snapshot_now_derives_epoch_from_slot() {
        let snap = SysvarSnapshot::now(432_000 * 3 + 7, 1_700_000_000_000);
        assert_eq!(snap.slot, 432_000 * 3 + 7);
        assert_eq!(snap.epoch, 3);
        assert_eq!(snap.leader_schedule_epoch, 3);
        assert!(snap.unix_timestamp > 0);
        assert_eq!(snap.epoch_start_timestamp, snap.unix_timestamp);

        let clock = snap.encode_clock();
        assert_eq!(
            u64::from_le_bytes(clock[0..8].try_into().unwrap()),
            snap.slot
        );
        assert_eq!(
            i64::from_le_bytes(clock[8..16].try_into().unwrap()),
            snap.epoch_start_timestamp
        );
        assert_eq!(u64::from_le_bytes(clock[16..24].try_into().unwrap()), 3);
        assert_eq!(u64::from_le_bytes(clock[24..32].try_into().unwrap()), 3);
        assert_eq!(
            i64::from_le_bytes(clock[32..40].try_into().unwrap()),
            snap.unix_timestamp
        );
        assert_eq!(SysvarSnapshot::encode_rent(), [0u8; 17]);
    }

    #[test]
    fn clock_sysvar_exposes_all_fields_on_heap() {
        let mut state = StateTree::new();
        let alice = AccountId::from_bytes([0x11; 32]);
        state.insert(Account::new(alice));
        let sysvars = SysvarSnapshot {
            slot: 42,
            epoch_start_timestamp: 1_700_000_000,
            epoch: 9,
            leader_schedule_epoch: 10,
            unix_timestamp: 1_700_000_001,
        };
        let metas: [SvmAccountMeta; 0] = [];

        // Sum all five Clock u64/i64 fields so encode layout regressions fail loudly.
        // Clock / Rent → MM_HEAP_START via mov64+hor64 (SBPF V3 disables lddw).
        let clock_code = asm_text(&format!(
            "
            mov64 r1, 0
            hor64 r1, 3
            syscall {clock}
            ldxdw r0, [r1+0]
            ldxdw r2, [r1+8]
            add64 r0, r2
            ldxdw r2, [r1+16]
            add64 r0, r2
            ldxdw r2, [r1+24]
            add64 r0, r2
            ldxdw r2, [r1+32]
            add64 r0, r2
            exit
            ",
            clock = SYSCALL_SOL_GET_CLOCK_SYSVAR,
        ));
        let clock_pid = deploy_text(&mut state, &alice, &clock_code);
        let input = vec![0u8; 64];
        let (result, _) = execute_bpf_program_metas_with_sysvars(
            &mut state, &alice, &clock_pid, &metas, &input, sysvars,
        )
        .unwrap();
        let expected = 42u64
            .wrapping_add(1_700_000_000)
            .wrapping_add(9)
            .wrapping_add(10)
            .wrapping_add(1_700_000_001);
        assert_eq!(result.return_value, expected);
    }

    #[test]
    fn clock_and_rent_sysvars() {
        let mut state = StateTree::new();
        let alice = AccountId::from_bytes([0x11; 32]);
        state.insert(Account::new(alice));
        let sysvars = SysvarSnapshot {
            slot: 42,
            epoch_start_timestamp: 1_700_000_000,
            epoch: 0,
            leader_schedule_epoch: 0,
            unix_timestamp: 1_700_000_001,
        };
        let metas: [SvmAccountMeta; 0] = [];

        // Clock / Rent → MM_HEAP_START via mov64+hor64 (SBPF V3 disables lddw).
        let clock_code = asm_text(&format!(
            "
            mov64 r1, 0
            hor64 r1, 3
            syscall {clock}
            ldxdw r0, [r1+0]
            exit
            ",
            clock = SYSCALL_SOL_GET_CLOCK_SYSVAR,
        ));
        let clock_pid = deploy_text(&mut state, &alice, &clock_code);
        let input = vec![0u8; 64];
        let (result, _) = execute_bpf_program_metas_with_sysvars(
            &mut state, &alice, &clock_pid, &metas, &input, sysvars,
        )
        .unwrap();
        assert_eq!(result.return_value, 42);

        // Rent dialect is all-zero (overwrite a dirty heap scratch).
        let rent_code = asm_text(&format!(
            "
            mov64 r1, 0
            hor64 r1, 3
            stxdw [r1+0], r1
            syscall {rent}
            ldxb r0, [r1+0]
            exit
            ",
            rent = SYSCALL_SOL_GET_RENT_SYSVAR,
        ));
        let rent_pid = deploy_text(&mut state, &alice, &rent_code);
        let dirty = vec![0xFFu8; 32];
        let (r2, _) = execute_bpf_program_metas_with_sysvars(
            &mut state, &alice, &rent_pid, &metas, &dirty, sysvars,
        )
        .unwrap();
        assert_eq!(r2.return_value, 0, "rent dialect is all-zero");
    }

    #[test]
    fn sol_sha256_contiguous_buffer() {
        let mut state = StateTree::new();
        let alice = AccountId::from_bytes([0x11; 32]);
        state.insert(Account::new(alice));
        // Input layout: [0..4)=message, [32..64)=digest out. r1 = MM_INPUT_START.
        let code = asm_text(&format!(
            "
            mov64 r2, 4
            mov64 r3, r1
            add64 r3, 32
            syscall {sha}
            ldxdw r0, [r1+32]
            exit
            ",
            sha = SYSCALL_SOL_SHA256,
        ));
        let program_id = deploy_text(&mut state, &alice, &code);
        let mut input = vec![0u8; 64];
        input[..4].copy_from_slice(b"abcd");
        let (result, _) =
            execute_bpf_program(&mut state, &alice, &program_id, &[], &input).unwrap();
        let mut hasher = Sha256::new();
        hasher.update(b"abcd");
        let digest: [u8; 32] = hasher.finalize().into();
        let expected = u64::from_le_bytes(digest[0..8].try_into().unwrap());
        assert_eq!(result.return_value, expected);
    }
}
