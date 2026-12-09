//! ACE Move Bytecode Format (ACE-MBF) — fail-closed subset interpreter.
//!
//! This is **not** the Aptos/Sui Move VM. It executes a documented ACE-native
//! bytecode so published modules can run real opcodes, host settlement, and
//! resource storage until a full Move runtime is integrated.
//!
//! ## Module layout
//!
//! ### v1 (flat entry)
//! ```text
//! [magic:4 = b"ACEM"][version:u8 = 1][code…]
//! ```
//! Entry names `run` / `main` / `execute` start at code offset 0.
//!
//! ### v2 (named exports)
//! ```text
//! [magic:4 = b"ACEM"][version:u8 = 2]
//! [num_exports:u8]
//!   for each: [name_len:u8][name…][code_off:u16 LE]  // offset into code section
//! [code…]
//! ```
//!
//! ## Opcodes
//! | Op   | Encoding                         | Effect |
//! |------|----------------------------------|--------|
//! | 0x01 | `LdU64` + u64 LE                 | push immediate |
//! | 0x02 | `Add`                            | a+b |
//! | 0x03 | `Ret`                            | return top |
//! | 0x04 | `LdArg` + u8                     | push entry arg[idx] as u64 |
//! | 0x05 | `Sub`                            | a-b (wrapping) |
//! | 0x06 | `Mul`                            | a*b (wrapping) |
//! | 0x07 | `Eq`                             | a==b → 0/1 |
//! | 0x08 | `Lt`                             | a<b → 0/1 |
//! | 0x09 | `Dup`                            | duplicate top |
//! | 0x0A | `Drop`                           | pop |
//! | 0x0B | `Jump` + i16 LE                  | pc += imm (from after imm) |
//! | 0x0C | `BrFalse` + i16 LE               | pop; if 0 then jump |
//! | 0x10 | `HostNativeTransfer` + u8        | amount←stack; recipient=arg[idx] address |
//! | 0x11 | `HostTokenTransfer` + u8 + u8    | amount←stack; recipient/mint = args |
//! | 0x12 | `HostEmit`                       | pop tag → receipt log |
//! | 0x20 | `ResStoreU64` + key              | pop value; store resource at signer |
//! | 0x21 | `ResLoadU64` + key               | push resource u64 (0 if missing) |
//!
//! Resource key encoding: `[key_len:u8][key bytes…]` (`1..=32`).

use ace_engine::receipt::StateChange;
use ace_engine::vm::VmLog;
use ace_model::account::AccountId;
use ace_model::state_tree::StateTree;
use sha2::{Digest, Sha256};

use crate::error::{MoveError, MoveResult};
use crate::state::{load_resource, store_resource};
use crate::token_ledger::TokenLedger;
use crate::types::{ModuleId, MoveValue, Resource, StructId};

pub const ACE_MBF_MAGIC: &[u8; 4] = b"ACEM";
pub const ACE_MBF_VERSION_V1: u8 = 1;
pub const ACE_MBF_VERSION_V2: u8 = 2;
/// Preferred publish version (v2 with optional single default export).
pub const ACE_MBF_VERSION: u8 = ACE_MBF_VERSION_V2;

const OP_LD_U64: u8 = 0x01;
const OP_ADD: u8 = 0x02;
const OP_RET: u8 = 0x03;
const OP_LD_ARG: u8 = 0x04;
const OP_SUB: u8 = 0x05;
const OP_MUL: u8 = 0x06;
const OP_EQ: u8 = 0x07;
const OP_LT: u8 = 0x08;
const OP_DUP: u8 = 0x09;
const OP_DROP: u8 = 0x0A;
const OP_JUMP: u8 = 0x0B;
const OP_BR_FALSE: u8 = 0x0C;
const OP_HOST_NATIVE_TRANSFER: u8 = 0x10;
const OP_HOST_TOKEN_TRANSFER: u8 = 0x11;
const OP_HOST_EMIT: u8 = 0x12;
const OP_RES_STORE_U64: u8 = 0x20;
const OP_RES_LOAD_U64: u8 = 0x21;

const MAX_STACK: usize = 64;
const MAX_CODE: usize = 8 * 1024;
const MAX_STEPS: usize = 10_000;
const MAX_EXPORTS: usize = 32;
const MAX_KEY_LEN: usize = 32;

/// Function names `MoveVmEngine::execute_function` dispatches to built-in
/// operations before resolving the module. An export with one of these names
/// could never run as module code, so publishing it is refused.
const RESERVED_EXPORT_NAMES: [&str; 3] = ["publish_module", "transfer", "token_transfer"];

/// Host capabilities available to ACE-MBF host opcodes.
pub struct AceMbfHost<'a> {
    pub state: &'a mut StateTree,
    pub signer: AccountId,
    pub module_id: ModuleId,
    pub tokens: Option<&'a dyn TokenLedger>,
    pub args: &'a [MoveValue],
    pub changes: Vec<StateChange>,
    pub logs: Vec<VmLog>,
}

/// Returns true when `bytecode` is an ACE-MBF module (v1 or v2).
pub fn is_ace_mbf(bytecode: &[u8]) -> bool {
    bytecode.len() >= 5
        && &bytecode[..4] == ACE_MBF_MAGIC
        && (bytecode[4] == ACE_MBF_VERSION_V1 || bytecode[4] == ACE_MBF_VERSION_V2)
}

/// Verify ACE-MBF structure (magic/version/size/exports).
pub fn verify_ace_mbf(bytecode: &[u8]) -> MoveResult<()> {
    if bytecode.len() < 5 {
        return Err(MoveError::InvalidFormat("ACE-MBF too short".into()));
    }
    if &bytecode[..4] != ACE_MBF_MAGIC {
        return Err(MoveError::InvalidFormat("ACE-MBF bad magic".into()));
    }
    let version = bytecode[4];
    if version != ACE_MBF_VERSION_V1 && version != ACE_MBF_VERSION_V2 {
        return Err(MoveError::InvalidFormat(format!(
            "ACE-MBF unsupported version {version}"
        )));
    }
    if bytecode.len() > MAX_CODE {
        return Err(MoveError::InvalidFormat(
            "ACE-MBF exceeds size limit".into(),
        ));
    }
    let (_code, exports) = parse_module(bytecode)?;
    if version == ACE_MBF_VERSION_V2 && exports.is_empty() {
        return Err(MoveError::InvalidFormat(
            "ACE-MBF v2 requires at least one export".into(),
        ));
    }
    if let Some(ex) = exports
        .iter()
        .find(|e| RESERVED_EXPORT_NAMES.contains(&e.name.as_str()))
    {
        return Err(MoveError::InvalidFormat(format!(
            "ACE-MBF export '{}' is a reserved built-in function name",
            ex.name
        )));
    }
    Ok(())
}

/// Parsed export: name → offset into the code section.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AceMbfExport {
    pub name: String,
    pub code_off: usize,
}

fn parse_module(bytecode: &[u8]) -> MoveResult<(&[u8], Vec<AceMbfExport>)> {
    if bytecode.len() < 5 || &bytecode[..4] != ACE_MBF_MAGIC {
        return Err(MoveError::InvalidFormat("ACE-MBF bad header".into()));
    }
    match bytecode[4] {
        ACE_MBF_VERSION_V1 => Ok((&bytecode[5..], Vec::new())),
        ACE_MBF_VERSION_V2 => {
            if bytecode.len() < 6 {
                return Err(MoveError::InvalidFormat(
                    "ACE-MBF v2 truncated exports".into(),
                ));
            }
            let n = bytecode[5] as usize;
            if n == 0 || n > MAX_EXPORTS {
                return Err(MoveError::InvalidFormat(format!(
                    "ACE-MBF invalid export count {n}"
                )));
            }
            let mut i = 6usize;
            let mut exports = Vec::with_capacity(n);
            for _ in 0..n {
                if i >= bytecode.len() {
                    return Err(MoveError::InvalidFormat("ACE-MBF export truncated".into()));
                }
                let name_len = bytecode[i] as usize;
                i += 1;
                if name_len == 0 || name_len > 64 || i + name_len + 2 > bytecode.len() {
                    return Err(MoveError::InvalidFormat("ACE-MBF bad export name".into()));
                }
                let name = std::str::from_utf8(&bytecode[i..i + name_len])
                    .map_err(|_| MoveError::InvalidFormat("ACE-MBF export name utf8".into()))?
                    .to_string();
                i += name_len;
                let off = u16::from_le_bytes([bytecode[i], bytecode[i + 1]]) as usize;
                i += 2;
                exports.push(AceMbfExport {
                    name,
                    code_off: off,
                });
            }
            let code = &bytecode[i..];
            for ex in &exports {
                if ex.code_off > code.len() {
                    return Err(MoveError::InvalidFormat(format!(
                        "ACE-MBF export '{}' offset out of range",
                        ex.name
                    )));
                }
            }
            Ok((code, exports))
        }
        v => Err(MoveError::InvalidFormat(format!(
            "ACE-MBF unsupported version {v}"
        ))),
    }
}

fn resolve_entry<'a>(
    function_name: &str,
    code: &'a [u8],
    exports: &'a [AceMbfExport],
) -> MoveResult<&'a [u8]> {
    if exports.is_empty() {
        // v1 flat module
        if matches!(function_name, "run" | "main" | "execute") {
            return Ok(code);
        }
        return Err(MoveError::ExecutionFailed(format!(
            "ACE-MBF v1 only supports run/main/execute, got '{function_name}'"
        )));
    }
    if let Some(ex) = exports.iter().find(|e| e.name == function_name) {
        return Ok(&code[ex.code_off..]);
    }
    // Aliases only resolve to an export literally named `main` — never the
    // first export (avoids accidentally running an unrelated entrypoint).
    if matches!(function_name, "run" | "main" | "execute") {
        if let Some(ex) = exports.iter().find(|e| e.name == "main") {
            return Ok(&code[ex.code_off..]);
        }
        return Err(MoveError::ExecutionFailed(format!(
            "ACE-MBF export '{function_name}' not found (no 'main' alias)"
        )));
    }
    Err(MoveError::ExecutionFailed(format!(
        "ACE-MBF export '{function_name}' not found"
    )))
}

fn arg_u64(args: &[MoveValue], idx: usize) -> MoveResult<u64> {
    args.get(idx)
        .and_then(|v| v.as_u64())
        .ok_or_else(|| MoveError::ExecutionFailed(format!("LdArg index {idx} not u64")))
}

fn arg_address(args: &[MoveValue], idx: usize) -> MoveResult<[u8; 32]> {
    args.get(idx)
        .and_then(|v| v.as_address().copied())
        .ok_or_else(|| MoveError::ExecutionFailed(format!("arg[{idx}] must be address")))
}

fn read_key(code: &[u8], pc: &mut usize) -> MoveResult<String> {
    if *pc >= code.len() {
        return Err(MoveError::ExecutionFailed("resource key truncated".into()));
    }
    let len = code[*pc] as usize;
    *pc += 1;
    if len == 0 || len > MAX_KEY_LEN || *pc + len > code.len() {
        return Err(MoveError::ExecutionFailed("resource key invalid".into()));
    }
    let key = std::str::from_utf8(&code[*pc..*pc + len])
        .map_err(|_| MoveError::ExecutionFailed("resource key utf8".into()))?
        .to_string();
    *pc += len;
    Ok(key)
}

fn apply_rel_jump(pc: usize, imm: i16, code_len: usize) -> MoveResult<usize> {
    let next = pc as isize + imm as isize;
    if next < 0 || next as usize > code_len {
        return Err(MoveError::ExecutionFailed("jump out of bounds".into()));
    }
    Ok(next as usize)
}

/// Execute ACE-MBF for `function_name` with optional host (required for host/resource ops).
pub fn execute_ace_mbf_entry(
    bytecode: &[u8],
    function_name: &str,
    args: &[MoveValue],
    host: Option<&mut AceMbfHost<'_>>,
) -> MoveResult<u64> {
    verify_ace_mbf(bytecode)?;
    let (code, exports) = parse_module(bytecode)?;
    let entry = resolve_entry(function_name, code, &exports)?;
    interpret(entry, args, host)
}

/// Back-compat: execute v1/`main` with u64-only args and no host.
pub fn execute_ace_mbf(bytecode: &[u8], args: &[u64]) -> MoveResult<u64> {
    let vals: Vec<MoveValue> = args.iter().copied().map(MoveValue::U64).collect();
    execute_ace_mbf_entry(bytecode, "run", &vals, None)
}

fn interpret(
    code: &[u8],
    args: &[MoveValue],
    mut host: Option<&mut AceMbfHost<'_>>,
) -> MoveResult<u64> {
    let mut stack: Vec<u64> = Vec::with_capacity(8);
    let mut pc = 0usize;
    let mut steps = 0usize;

    while pc < code.len() {
        steps += 1;
        if steps > MAX_STEPS {
            return Err(MoveError::ExecutionFailed("ACE-MBF step limit".into()));
        }
        let op = code[pc];
        pc += 1;
        match op {
            OP_LD_U64 => {
                if pc + 8 > code.len() {
                    return Err(MoveError::ExecutionFailed("LdU64 truncated".into()));
                }
                let v = u64::from_le_bytes(code[pc..pc + 8].try_into().unwrap());
                pc += 8;
                push(&mut stack, v)?;
            }
            OP_ADD => {
                let b = pop(&mut stack)?;
                let a = pop(&mut stack)?;
                push(&mut stack, a.wrapping_add(b))?;
            }
            OP_SUB => {
                let b = pop(&mut stack)?;
                let a = pop(&mut stack)?;
                push(&mut stack, a.wrapping_sub(b))?;
            }
            OP_MUL => {
                let b = pop(&mut stack)?;
                let a = pop(&mut stack)?;
                push(&mut stack, a.wrapping_mul(b))?;
            }
            OP_EQ => {
                let b = pop(&mut stack)?;
                let a = pop(&mut stack)?;
                push(&mut stack, u64::from(a == b))?;
            }
            OP_LT => {
                let b = pop(&mut stack)?;
                let a = pop(&mut stack)?;
                push(&mut stack, u64::from(a < b))?;
            }
            OP_DUP => {
                let v = *stack
                    .last()
                    .ok_or_else(|| MoveError::ExecutionFailed("Dup underflow".into()))?;
                push(&mut stack, v)?;
            }
            OP_DROP => {
                pop(&mut stack)?;
            }
            OP_JUMP => {
                if pc + 2 > code.len() {
                    return Err(MoveError::ExecutionFailed("Jump truncated".into()));
                }
                let imm = i16::from_le_bytes([code[pc], code[pc + 1]]);
                pc += 2;
                pc = apply_rel_jump(pc, imm, code.len())?;
            }
            OP_BR_FALSE => {
                if pc + 2 > code.len() {
                    return Err(MoveError::ExecutionFailed("BrFalse truncated".into()));
                }
                let imm = i16::from_le_bytes([code[pc], code[pc + 1]]);
                pc += 2;
                let cond = pop(&mut stack)?;
                if cond == 0 {
                    pc = apply_rel_jump(pc, imm, code.len())?;
                }
            }
            OP_RET => {
                return pop(&mut stack);
            }
            OP_LD_ARG => {
                if pc >= code.len() {
                    return Err(MoveError::ExecutionFailed("LdArg truncated".into()));
                }
                let idx = code[pc] as usize;
                pc += 1;
                push(&mut stack, arg_u64(args, idx)?)?;
            }
            OP_HOST_NATIVE_TRANSFER => {
                if pc >= code.len() {
                    return Err(MoveError::ExecutionFailed(
                        "HostNativeTransfer truncated".into(),
                    ));
                }
                let recip_idx = code[pc] as usize;
                pc += 1;
                let amount = pop(&mut stack)?;
                if amount == 0 {
                    return Err(MoveError::ExecutionFailed(
                        "HostNativeTransfer amount must be non-zero".into(),
                    ));
                }
                let host = host
                    .as_deref_mut()
                    .ok_or_else(|| MoveError::ExecutionFailed("host required".into()))?;
                let to = AccountId::from_bytes(arg_address(host.args, recip_idx)?);
                let mut changes = native_transfer(host.state, &host.signer, &to, amount)?;
                host.changes.append(&mut changes);
            }
            OP_HOST_TOKEN_TRANSFER => {
                if pc + 2 > code.len() {
                    return Err(MoveError::ExecutionFailed(
                        "HostTokenTransfer truncated".into(),
                    ));
                }
                let recip_idx = code[pc] as usize;
                let mint_idx = code[pc + 1] as usize;
                pc += 2;
                let amount = pop(&mut stack)?;
                if amount == 0 {
                    return Err(MoveError::ExecutionFailed(
                        "HostTokenTransfer amount must be non-zero".into(),
                    ));
                }
                let host = host
                    .as_deref_mut()
                    .ok_or_else(|| MoveError::ExecutionFailed("host required".into()))?;
                let ledger = host.tokens.ok_or_else(|| {
                    MoveError::ExecutionFailed("HostTokenTransfer requires TokenLedger".into())
                })?;
                let to = AccountId::from_bytes(arg_address(host.args, recip_idx)?);
                let mint = arg_address(host.args, mint_idx)?;
                let mut changes = ledger
                    .transfer_between_owners(host.state, &mint, &host.signer, &to, amount)
                    .map_err(MoveError::ExecutionFailed)?;
                host.changes.append(&mut changes);
            }
            OP_HOST_EMIT => {
                let tag = pop(&mut stack)?;
                let host = host
                    .as_deref_mut()
                    .ok_or_else(|| MoveError::ExecutionFailed("host required".into()))?;
                let mut topic = [0u8; 32];
                let mut hasher = Sha256::new();
                hasher.update(b"ace-mbf:event:v1:");
                hasher.update(tag.to_le_bytes());
                topic.copy_from_slice(&hasher.finalize());
                let mut addr = [0u8; 20];
                addr.copy_from_slice(&host.signer.0[..20]);
                host.logs.push(VmLog {
                    address: addr,
                    topics: vec![topic],
                    data: tag.to_le_bytes().to_vec(),
                });
            }
            OP_RES_STORE_U64 => {
                let key = read_key(code, &mut pc)?;
                let value = pop(&mut stack)?;
                let host = host
                    .as_deref_mut()
                    .ok_or_else(|| MoveError::ExecutionFailed("host required".into()))?;
                let struct_id = StructId {
                    module: host.module_id,
                    name: key,
                };
                let resource = Resource {
                    struct_id,
                    data: value.to_le_bytes().to_vec(),
                };
                let mut changes = store_resource(host.state, host.signer.as_bytes(), &resource)?;
                host.changes.append(&mut changes);
            }
            OP_RES_LOAD_U64 => {
                let key = read_key(code, &mut pc)?;
                let host = host
                    .as_deref_mut()
                    .ok_or_else(|| MoveError::ExecutionFailed("host required".into()))?;
                let struct_id = StructId {
                    module: host.module_id,
                    name: key,
                };
                let value = match load_resource(host.state, host.signer.as_bytes(), &struct_id)? {
                    Some(res) if res.data.len() >= 8 => {
                        u64::from_le_bytes(res.data[..8].try_into().unwrap())
                    }
                    _ => 0,
                };
                push(&mut stack, value)?;
            }
            other => {
                return Err(MoveError::ExecutionFailed(format!(
                    "ACE-MBF unknown opcode 0x{other:02x}"
                )));
            }
        }
    }
    Err(MoveError::ExecutionFailed(
        "ACE-MBF fell off end without Ret".into(),
    ))
}

fn push(stack: &mut Vec<u64>, v: u64) -> MoveResult<()> {
    if stack.len() >= MAX_STACK {
        return Err(MoveError::ExecutionFailed("ACE-MBF stack overflow".into()));
    }
    stack.push(v);
    Ok(())
}

fn pop(stack: &mut Vec<u64>) -> MoveResult<u64> {
    stack
        .pop()
        .ok_or_else(|| MoveError::ExecutionFailed("ACE-MBF stack underflow".into()))
}

fn native_transfer(
    state: &mut StateTree,
    from: &AccountId,
    to: &AccountId,
    amount: u64,
) -> MoveResult<Vec<StateChange>> {
    if !state.contains(from) {
        return Err(MoveError::ResourceNotFound(format!(
            "sender account not found: {from}"
        )));
    }
    if to == from {
        return Ok(Vec::new());
    }
    if !state.contains(to) {
        return Err(MoveError::ResourceNotFound(format!(
            "recipient account not found: {to}"
        )));
    }
    ace_engine::receive_policy::check_credit(state, from, to)
        .map_err(|error| MoveError::ExecutionFailed(error.to_string()))?;
    let old_from = state.get(from).map(|a| a.balance).unwrap_or(0);
    if old_from < amount {
        return Err(MoveError::ExecutionFailed(format!(
            "insufficient balance: have {old_from}, need {amount}"
        )));
    }
    let old_to = state.get(to).map(|a| a.balance).unwrap_or(0);
    let new_to = old_to
        .checked_add(amount)
        .ok_or_else(|| MoveError::ExecutionFailed("recipient balance overflow".into()))?;

    let mut changes = Vec::new();
    if let Some(a) = state.get_mut(from) {
        a.balance = old_from - amount;
    }
    if let Some(a) = state.get_mut(to) {
        a.balance = new_to;
    }
    changes.push(StateChange::BalanceChange {
        account: *from,
        old: old_from,
        new: old_from - amount,
    });
    changes.push(StateChange::BalanceChange {
        account: *to,
        old: old_to,
        new: new_to,
    });
    Ok(changes)
}

fn push_u64_imm(out: &mut Vec<u8>, v: u64) {
    out.push(OP_LD_U64);
    out.extend_from_slice(&v.to_le_bytes());
}

fn push_key(out: &mut Vec<u8>, key: &str) {
    let bytes = key.as_bytes();
    assert!(!bytes.is_empty() && bytes.len() <= MAX_KEY_LEN);
    out.push(bytes.len() as u8);
    out.extend_from_slice(bytes);
}

/// Encode a tiny ACE-MBF **v1** program: `LdU64 a; LdU64 b; Add; Ret` → a+b.
pub fn encode_add_program(a: u64, b: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(5 + 1 + 8 + 1 + 8 + 1 + 1);
    out.extend_from_slice(ACE_MBF_MAGIC);
    out.push(ACE_MBF_VERSION_V1);
    push_u64_imm(&mut out, a);
    push_u64_imm(&mut out, b);
    out.push(OP_ADD);
    out.push(OP_RET);
    out
}

/// Encode v1 `LdArg 0; LdArg 1; Add; Ret`.
pub fn encode_add_args_program() -> Vec<u8> {
    let mut out = vec![];
    out.extend_from_slice(ACE_MBF_MAGIC);
    out.push(ACE_MBF_VERSION_V1);
    out.push(OP_LD_ARG);
    out.push(0);
    out.push(OP_LD_ARG);
    out.push(1);
    out.push(OP_ADD);
    out.push(OP_RET);
    out
}

/// Wrap a code body as ACE-MBF v2 with a single named export at offset 0.
pub fn encode_v2_module(export_name: &str, code: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(ACE_MBF_MAGIC);
    out.push(ACE_MBF_VERSION_V2);
    out.push(1); // one export
    let name = export_name.as_bytes();
    out.push(name.len() as u8);
    out.extend_from_slice(name);
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(code);
    out
}

/// v2 module: `HostTokenTransfer` then Ret 1.
/// Args: `[0]=recipient address, [1]=mint address, [2]=amount u64`.
pub fn encode_token_transfer_program() -> Vec<u8> {
    let mut code = Vec::new();
    code.push(OP_LD_ARG);
    code.push(2); // amount
    code.push(OP_HOST_TOKEN_TRANSFER);
    code.push(0); // recipient arg
    code.push(1); // mint arg
    push_u64_imm(&mut code, 1);
    code.push(OP_RET);
    encode_v2_module("settle", &code)
}

/// v2 module: load counter, add arg0, store, return new value.
pub fn encode_counter_program() -> Vec<u8> {
    let mut code = Vec::new();
    code.push(OP_RES_LOAD_U64);
    push_key(&mut code, "Counter");
    code.push(OP_LD_ARG);
    code.push(0);
    code.push(OP_ADD);
    code.push(OP_DUP);
    code.push(OP_RES_STORE_U64);
    push_key(&mut code, "Counter");
    code.push(OP_RET);
    encode_v2_module("bump", &code)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ace_model::account::Account;
    use ace_model::state_tree::StateTree;

    #[test]
    fn add_immediates() {
        let code = encode_add_program(20, 22);
        assert_eq!(execute_ace_mbf(&code, &[]).unwrap(), 42);
    }

    #[test]
    fn add_args() {
        let code = encode_add_args_program();
        assert_eq!(execute_ace_mbf(&code, &[10, 32]).unwrap(), 42);
    }

    #[test]
    fn unknown_opcode_fails() {
        let mut code = ACE_MBF_MAGIC.to_vec();
        code.push(ACE_MBF_VERSION_V1);
        code.push(0xFF);
        assert!(execute_ace_mbf(&code, &[]).is_err());
    }

    #[test]
    fn v2_export_and_branch() {
        // if arg0 == 0 return 7 else return 9
        let mut body = Vec::new();
        body.push(OP_LD_ARG);
        body.push(0);
        body.push(OP_BR_FALSE);
        // skip over LdU64 9; Ret  → jump +11 (1+8+1+1? wait)
        // after BrFalse imm: LdU64(1+8)=9, Ret(1)=10 → jump +10 to after that
        body.extend_from_slice(&10i16.to_le_bytes());
        push_u64_imm(&mut body, 9);
        body.push(OP_RET);
        push_u64_imm(&mut body, 7);
        body.push(OP_RET);
        let modu = encode_v2_module("pick", &body);
        let args0 = [MoveValue::U64(0)];
        assert_eq!(
            execute_ace_mbf_entry(&modu, "pick", &args0, None).unwrap(),
            7
        );
        let args1 = [MoveValue::U64(1)];
        assert_eq!(
            execute_ace_mbf_entry(&modu, "pick", &args1, None).unwrap(),
            9
        );
        // Aliases must not fall back to the first export.
        assert!(execute_ace_mbf_entry(&modu, "run", &args0, None).is_err());
        assert!(execute_ace_mbf_entry(&modu, "main", &args0, None).is_err());
    }

    #[test]
    fn v2_main_alias_resolves_only_named_main() {
        let mut body = Vec::new();
        push_u64_imm(&mut body, 11);
        body.push(OP_RET);
        let modu = encode_v2_module("main", &body);
        assert_eq!(execute_ace_mbf(&modu, &[]).unwrap(), 11);
        assert_eq!(
            execute_ace_mbf_entry(&modu, "execute", &[], None).unwrap(),
            11
        );
    }

    #[test]
    fn v2_rejects_exports_named_like_builtins() {
        let mut body = Vec::new();
        push_u64_imm(&mut body, 1);
        body.push(OP_RET);
        for name in ["publish_module", "transfer", "token_transfer"] {
            assert!(
                verify_ace_mbf(&encode_v2_module(name, &body)).is_err(),
                "export '{name}' must be refused"
            );
        }
        assert!(verify_ace_mbf(&encode_v2_module("transfer_shares", &body)).is_ok());
    }

    #[test]
    fn v1_rejects_unknown_entry_names() {
        let code = encode_add_program(1, 2);
        assert!(execute_ace_mbf_entry(&code, "settle", &[], None).is_err());
        assert_eq!(execute_ace_mbf_entry(&code, "run", &[], None).unwrap(), 3);
        assert_eq!(execute_ace_mbf_entry(&code, "main", &[], None).unwrap(), 3);
        assert_eq!(
            execute_ace_mbf_entry(&code, "execute", &[], None).unwrap(),
            3
        );
    }

    #[test]
    fn settle_helper_export_is_not_run_alias() {
        let code = encode_token_transfer_program();
        assert!(execute_ace_mbf_entry(&code, "run", &[], None).is_err());
        // settle needs host+args; missing args should fail closed, not hit wrong export.
        assert!(execute_ace_mbf_entry(&code, "settle", &[], None).is_err());
    }

    fn native_transfer_module(amount: u64) -> Vec<u8> {
        let mut code = Vec::new();
        push_u64_imm(&mut code, amount);
        code.push(OP_HOST_NATIVE_TRANSFER);
        code.push(0);
        push_u64_imm(&mut code, 1);
        code.push(OP_RET);
        encode_v2_module("run", &code)
    }

    #[test]
    fn native_transfer_refuses_missing_recipient() {
        let mut state = StateTree::new();
        let signer = AccountId::from_bytes([0x11; 32]);
        let to = AccountId::from_bytes([0x22; 32]);
        state.insert(Account::with_balance(signer, 1_000));
        let code = native_transfer_module(10);
        let args = [MoveValue::Address(to.0)];
        let mut host = AceMbfHost {
            state: &mut state,
            signer,
            module_id: ModuleId::new(signer.0, "Pay"),
            tokens: None,
            args: &args,
            changes: Vec::new(),
            logs: Vec::new(),
        };
        let err = execute_ace_mbf_entry(&code, "run", &args, Some(&mut host)).unwrap_err();
        assert!(
            err.to_string().contains("recipient account not found"),
            "{err}"
        );
        assert!(!state.contains(&to));
        assert_eq!(state.get(&signer).unwrap().balance, 1_000);
    }

    #[test]
    fn native_transfer_moves_balance_to_existing_account() {
        let mut state = StateTree::new();
        let signer = AccountId::from_bytes([0x11; 32]);
        let to = AccountId::from_bytes([0x22; 32]);
        state.insert(Account::with_balance(signer, 1_000));
        state.insert(Account::with_balance(to, 5));
        let code = native_transfer_module(10);
        let args = [MoveValue::Address(to.0)];
        let mut host = AceMbfHost {
            state: &mut state,
            signer,
            module_id: ModuleId::new(signer.0, "Pay"),
            tokens: None,
            args: &args,
            changes: Vec::new(),
            logs: Vec::new(),
        };
        assert_eq!(
            execute_ace_mbf_entry(&code, "run", &args, Some(&mut host)).unwrap(),
            1
        );
        assert_eq!(state.get(&signer).unwrap().balance, 990);
        assert_eq!(state.get(&to).unwrap().balance, 15);
    }

    #[test]
    fn native_transfer_respects_receive_policy() {
        let mut state = StateTree::new();
        let signer = AccountId::from_bytes([0x11; 32]);
        let to = AccountId::from_bytes([0x22; 32]);
        state.insert(Account::with_balance(signer, 1_000));
        state.insert(Account::with_balance(to, 5));
        ace_engine::receive_policy::set_mode(
            &mut state,
            &to,
            ace_engine::receive_policy::MODE_DENY_ALL,
            0,
            &ace_engine::receive_policy::StakeParams {
                stake: 0,
                unbond_slots: 0,
            },
        )
        .unwrap();

        let code = native_transfer_module(10);
        let args = [MoveValue::Address(to.0)];
        let mut host = AceMbfHost {
            state: &mut state,
            signer,
            module_id: ModuleId::new(signer.0, "Pay"),
            tokens: None,
            args: &args,
            changes: Vec::new(),
            logs: Vec::new(),
        };
        let error = execute_ace_mbf_entry(&code, "run", &args, Some(&mut host)).unwrap_err();
        assert!(error.to_string().contains("receive policy"), "{error}");
        assert_eq!(state.get(&signer).unwrap().balance, 1_000);
        assert_eq!(state.get(&to).unwrap().balance, 5);
    }

    #[test]
    fn counter_resource_round_trip() {
        let mut state = StateTree::new();
        let signer = AccountId::from_bytes([0x11; 32]);
        state.insert(Account::new(signer));
        let module_id = ModuleId::new(signer.0, "CounterMod");
        let code = encode_counter_program();
        let args = [MoveValue::U64(5)];
        let mut host = AceMbfHost {
            state: &mut state,
            signer,
            module_id,
            tokens: None,
            args: &args,
            changes: Vec::new(),
            logs: Vec::new(),
        };
        assert_eq!(
            execute_ace_mbf_entry(&code, "bump", &args, Some(&mut host)).unwrap(),
            5
        );
        assert_eq!(
            execute_ace_mbf_entry(&code, "bump", &args, Some(&mut host)).unwrap(),
            10
        );
        assert!(!host.changes.is_empty());
    }
}
