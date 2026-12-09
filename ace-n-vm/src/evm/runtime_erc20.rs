//! Contract calls into a runtime ERC-20 alias.
//!
//! A top-level transaction whose `to` is the alias is handled before revm. A
//! Solidity `token.transferFrom` is an inner `CALL`. The alias has no deployed
//! bytecode — `eth_getCode` only advertises a stub — so the inspector below
//! answers the call and journals the ledger change until the frame commits.
//! A reverted frame drops its journal. `AceStateDb` reports the same stub so
//! `EXTCODESIZE` is non-zero; that stub must never be the implementation.

use ace_engine::receipt::StateChange;
use ace_model::account::AccountId;
use ace_model::state_tree::StateTree;
use ace_runtime::crypto::{legacy_idcom_evm, legacy_idcom_tron};
use revm::interpreter::{
    opcode, CallInputs, CallOutcome, CallScheme, CreateInputs, CreateOutcome, EOFCreateInputs,
    Gas, InstructionResult, Interpreter, InterpreterResult,
};
use revm::primitives::{db::Database, Address, Bytes, U256};
use revm::{EvmContext, Inspector};
use tiny_keccak::Hasher;

use crate::evm::database::AddressNamespace;
use crate::token_runtime;
use crate::vm::VmLog;

/// `PUSH1 0; PUSH1 0; RETURN`. Advertised by `eth_getCode`. Not executed.
pub const RUNTIME_ERC20_STUB: &[u8] = b"\x60\x00\x60\x00\xf3";

const TRANSFER: [u8; 4] = [0xa9, 0x05, 0x9c, 0xbb];
const APPROVE: [u8; 4] = [0x09, 0x5e, 0xa7, 0xb3];
const TRANSFER_FROM: [u8; 4] = [0x23, 0xb8, 0x72, 0xdd];
const BALANCE_OF: [u8; 4] = [0x70, 0xa0, 0x82, 0x31];
const ALLOWANCE: [u8; 4] = [0xdd, 0x62, 0xed, 0x3e];
const TOTAL_SUPPLY: [u8; 4] = [0x18, 0x16, 0x0d, 0xdd];
const DECIMALS: [u8; 4] = [0x31, 0x3c, 0xe5, 0x67];
const NAME: [u8; 4] = [0x06, 0xfd, 0xde, 0x03];
const SYMBOL: [u8; 4] = [0x95, 0xd8, 0x9b, 0x41];

#[derive(Clone)]
enum Op {
    Transfer {
        mint: [u8; 32],
        from: AccountId,
        to: AccountId,
        amount: u64,
    },
    Approve {
        mint: [u8; 32],
        owner: AccountId,
        spender: AccountId,
        amount: u64,
    },
}

/// A token log and the number of revm logs emitted before it, so the receipt can
/// interleave both in execution order.
type PositionedLog = (usize, VmLog);

struct Frame {
    ops: Vec<Op>,
    logs: Vec<PositionedLog>,
}

enum Marker {
    /// This call pushed a [`Frame`].
    Frame,
    /// Runtime ERC-20 short-circuit. No frame of its own.
    Leaf,
}

pub struct RuntimeErc20Inspector<'a> {
    state: &'a StateTree,
    namespace: AddressNamespace,
    frames: Vec<Frame>,
    markers: Vec<Marker>,
    create_frames: Vec<bool>,
    committed: Vec<Op>,
    logs: Vec<PositionedLog>,
    /// `ace_runtime::config::rules_2026_11_20_active` for the transaction's domain.
    rules_2026_11_20: bool,
    /// Attestation sender. Native value is credited as coming from this account,
    /// including value a contract forwards.
    tx_sender: AccountId,
}

impl<'a> RuntimeErc20Inspector<'a> {
    /// An inspector under the 2026-11-20 execution rules.
    pub fn new(
        state: &'a StateTree,
        namespace: AddressNamespace,
        rules_2026_11_20: bool,
        tx_sender: AccountId,
    ) -> Self {
        Self {
            state,
            namespace,
            rules_2026_11_20,
            tx_sender,
            frames: Vec::new(),
            markers: Vec::new(),
            create_frames: Vec::new(),
            committed: Vec::new(),
            logs: Vec::new(),
        }
    }

    pub fn into_commit(&mut self) -> RuntimeErc20Commit {
        RuntimeErc20Commit {
            ops: std::mem::take(&mut self.committed),
            logs: std::mem::take(&mut self.logs),
        }
    }

    fn finish_frame(&mut self, ok: bool) {
        let Some(frame) = self.frames.pop() else {
            return;
        };
        if !ok {
            return;
        }
        if let Some(parent) = self.frames.last_mut() {
            parent.ops.extend(frame.ops);
            parent.logs.extend(frame.logs);
        } else {
            self.committed.extend(frame.ops);
            self.logs.extend(frame.logs);
        }
    }

    fn push_op(&mut self, op: Op, log: Option<PositionedLog>) {
        let Some(frame) = self.frames.last_mut() else {
            // No parent frame: the call is the whole transaction. Commit only
            // if that transaction succeeds — `finish` never runs, so hold the
            // op on a synthetic frame that `call_end` of a missing parent
            // cannot see. Treat it as committed solely when we are at depth 0
            // and the outcome we are about to return is success. The caller
            // (`intercept`) only invokes this on success, and a top-level
            // token call never reaches this inspector.
            self.committed.push(op);
            if let Some(log) = log {
                self.logs.push(log);
            }
            return;
        };
        frame.ops.push(op);
        if let Some(log) = log {
            frame.logs.push(log);
        }
    }

    fn balance(&self, mint: &[u8; 32], owner: &AccountId) -> u64 {
        let mut bal = token_runtime::balance_of(self.state, mint, owner) as u128;
        for frame in &self.frames {
            for op in &frame.ops {
                if let Op::Transfer {
                    mint: m,
                    from,
                    to,
                    amount,
                } = op
                {
                    if m != mint || from == to {
                        continue;
                    }
                    if from == owner {
                        bal = bal.saturating_sub(*amount as u128);
                    }
                    if to == owner {
                        bal = bal.saturating_add(*amount as u128);
                    }
                }
            }
        }
        u64::try_from(bal).unwrap_or(u64::MAX)
    }

    fn allowance(&self, mint: &[u8; 32], owner: &AccountId, spender: &AccountId) -> u64 {
        let mut current = None;
        for frame in &self.frames {
            for op in &frame.ops {
                if let Op::Approve {
                    mint: m,
                    owner: o,
                    spender: s,
                    amount,
                } = op
                {
                    if m == mint && o == owner && s == spender {
                        current = Some(*amount);
                    }
                }
            }
        }
        current.unwrap_or_else(|| token_runtime::allowance_of(self.state, mint, owner, spender))
    }

    /// `revm_logs` is the number of logs revm has emitted so far in the transaction.
    fn intercept(&mut self, inputs: &CallInputs, revm_logs: usize) -> Option<CallOutcome> {
        let target = inputs.bytecode_address.0 .0;
        let mint = token_runtime::mint_for_runtime_erc20_address(self.state, &target)?;
        let gas_limit = inputs.gas_limit;
        let memory = inputs.return_memory_offset.clone();
        let fail = |msg: &str| Some(revert_outcome(gas_limit, memory.clone(), msg));

        if !matches!(inputs.scheme, CallScheme::Call | CallScheme::StaticCall) {
            return fail("runtime ERC-20 only supports CALL and STATICCALL");
        }

        if inputs.transfer_value().is_some_and(|v: U256| !v.is_zero()) {
            return fail("runtime ERC-20 calls do not accept native value");
        }
        let data = inputs.input.as_ref();
        let selector = data.get(0..4).unwrap_or(&[]);
        let write = matches!(
            selector,
            s if s == TRANSFER || s == APPROVE || s == TRANSFER_FROM
        );
        if write && inputs.is_static {
            return fail("runtime ERC-20 state change in a static call");
        }

        let cost = match selector {
            s if s == TRANSFER => 50_000,
            s if s == APPROVE => 45_000,
            s if s == TRANSFER_FROM => 60_000,
            s if s == BALANCE_OF || s == ALLOWANCE || s == TOTAL_SUPPLY || s == DECIMALS => 12_000,
            _ => 25_000,
        };
        let mut gas = Gas::new(gas_limit);
        if !gas.record_cost(cost) {
            return Some(CallOutcome::new(
                InterpreterResult::new(InstructionResult::OutOfGas, Bytes::new(), Gas::new_spent(gas_limit)),
                memory,
            ));
        }

        let caller = inputs.caller.0 .0;
        let caller_owner = owner_account(self.state, self.namespace, &caller);
        let result = (|| -> Result<Vec<u8>, String> {
            if selector == TRANSFER {
                let recipient = decode_address(data.get(4..36).ok_or("short calldata")?)?;
                let amount = decode_u64(data.get(36..68).ok_or("short calldata")?)?;
                let recipient_owner = owner_account(self.state, self.namespace, &recipient);
                self.debit_credit(&mint, &caller_owner, &recipient_owner, amount)?;
                self.push_op(
                    Op::Transfer {
                        mint,
                        from: caller_owner,
                        to: recipient_owner,
                        amount,
                    },
                    Some((revm_logs, transfer_log(&target, &caller, &recipient, amount))),
                );
                Ok(encode_bool(true))
            } else if selector == APPROVE {
                let spender = decode_address(data.get(4..36).ok_or("short calldata")?)?;
                let amount = decode_u64(data.get(36..68).ok_or("short calldata")?)?;
                let spender_owner = owner_account(self.state, self.namespace, &spender);
                self.push_op(
                    Op::Approve {
                        mint,
                        owner: caller_owner,
                        spender: spender_owner,
                        amount,
                    },
                    Some((revm_logs, approval_log(&target, &caller, &spender, amount))),
                );
                Ok(encode_bool(true))
            } else if selector == TRANSFER_FROM {
                let owner = decode_address(data.get(4..36).ok_or("short calldata")?)?;
                let recipient = decode_address(data.get(36..68).ok_or("short calldata")?)?;
                let amount = decode_u64(data.get(68..100).ok_or("short calldata")?)?;
                let owner_id = owner_account(self.state, self.namespace, &owner);
                let recipient_id = owner_account(self.state, self.namespace, &recipient);
                let allowance = self.allowance(&mint, &owner_id, &caller_owner);
                if allowance < amount {
                    return Err("allowance too low".into());
                }
                self.debit_credit(&mint, &owner_id, &recipient_id, amount)?;
                self.push_op(
                    Op::Transfer {
                        mint,
                        from: owner_id,
                        to: recipient_id,
                        amount,
                    },
                    Some((revm_logs, transfer_log(&target, &owner, &recipient, amount))),
                );
                self.push_op(
                    Op::Approve {
                        mint,
                        owner: owner_id,
                        spender: caller_owner,
                        amount: allowance - amount,
                    },
                    Some((
                        revm_logs,
                        approval_log(&target, &owner, &caller, allowance - amount),
                    )),
                );
                Ok(encode_bool(true))
            } else if selector == BALANCE_OF {
                let owner = decode_address(data.get(4..36).ok_or("short calldata")?)?;
                let owner_id = owner_account(self.state, self.namespace, &owner);
                Ok(encode_u64(self.balance(&mint, &owner_id)))
            } else if selector == ALLOWANCE {
                let owner = decode_address(data.get(4..36).ok_or("short calldata")?)?;
                let spender = decode_address(data.get(36..68).ok_or("short calldata")?)?;
                let owner_id = owner_account(self.state, self.namespace, &owner);
                let spender_id = owner_account(self.state, self.namespace, &spender);
                Ok(encode_u64(self.allowance(&mint, &owner_id, &spender_id)))
            } else if selector == TOTAL_SUPPLY {
                let meta = token_runtime::get_mint_meta(self.state, &mint)
                    .ok_or_else(|| "runtime ERC-20 mint does not exist".to_string())?;
                Ok(encode_u64(meta.supply))
            } else if selector == DECIMALS {
                let meta = token_runtime::get_mint_meta(self.state, &mint)
                    .ok_or_else(|| "runtime ERC-20 mint does not exist".to_string())?;
                Ok(encode_u8(meta.decimals))
            } else if selector == NAME {
                let value = token_runtime::get_token_metadata(self.state, &mint)
                    .map(|m| m.name)
                    .unwrap_or_default();
                Ok(encode_string(&value))
            } else if selector == SYMBOL {
                let value = token_runtime::get_token_metadata(self.state, &mint)
                    .map(|m| m.symbol)
                    .unwrap_or_default();
                Ok(encode_string(&value))
            } else {
                Err("unsupported runtime ERC-20 selector".into())
            }
        })();

        Some(match result {
            Ok(output) => CallOutcome::new(
                InterpreterResult::new(InstructionResult::Return, Bytes::from(output), gas),
                memory,
            ),
            // Under the 2026-11-20 rules a refused operation costs what its selector was charged.
            Err(msg) if self.rules_2026_11_20 => CallOutcome::new(
                InterpreterResult::new(InstructionResult::Revert, Bytes::from(msg.into_bytes()), gas),
                memory,
            ),
            Err(msg) => revert_outcome(gas_limit, memory, &msg),
        })
    }

    fn debit_credit(
        &self,
        mint: &[u8; 32],
        from: &AccountId,
        to: &AccountId,
        amount: u64,
    ) -> Result<(), String> {
        if amount == 0 {
            return Ok(());
        }
        if token_runtime::get_mint_meta(self.state, mint).is_none() {
            return Err("mint does not exist".into());
        }
        if token_runtime::is_account_frozen(self.state, from) {
            return Err("account is frozen".into());
        }
        ace_engine::receive_policy::check_credit(self.state, from, to)
            .map_err(|e| e.to_string())?;
        let from_bal = self.balance(mint, from);
        if from_bal < amount {
            return Err("insufficient token balance".into());
        }
        if from != to {
            let to_bal = self.balance(mint, to) as u128;
            if to_bal + amount as u128 > u64::MAX as u128 {
                return Err("recipient balance overflow".into());
            }
        }
        Ok(())
    }

    /// Receive policy for native value. `from` is the transaction sender, so a
    /// contract that is itself allowlisted cannot forward a third party's value.
    fn native_credit_allowed(&self, recipient: &Address) -> bool {
        let to = owner_account(self.state, self.namespace, &recipient.0 .0);
        ace_engine::receive_policy::check_credit(self.state, &self.tx_sender, &to).is_ok()
    }
}

impl<DB: Database> Inspector<DB> for RuntimeErc20Inspector<'_> {
    /// A SELFDESTRUCT that would pay a recipient whose receive policy refuses
    /// the transaction sender reverts its frame instead of executing. Under the
    /// 2026-11-20 rules so does one that would pay a runtime ERC-20 alias, which
    /// holds no native ACE: the write-back skips the alias and the value would
    /// be lost.
    fn step(&mut self, interp: &mut Interpreter, context: &mut EvmContext<DB>) {
        if interp.current_opcode() != opcode::SELFDESTRUCT {
            return;
        }
        let payer = interp.contract.target_address;
        let Ok(target) = interp.stack.peek(0) else {
            return;
        };
        let has_value = context
            .journaled_state
            .state
            .get(&payer)
            .is_some_and(|account| !account.info.balance.is_zero());
        let recipient = Address::from_word(target.into());
        let alias = self.rules_2026_11_20
            && token_runtime::mint_for_runtime_erc20_address(self.state, &recipient.0 .0).is_some();
        if has_value && (alias || !self.native_credit_allowed(&recipient)) {
            interp.instruction_result = InstructionResult::Revert;
        }
    }

    fn call(
        &mut self,
        context: &mut EvmContext<DB>,
        inputs: &mut CallInputs,
    ) -> Option<CallOutcome> {
        if let Some(outcome) = self.intercept(inputs, context.journaled_state.logs.len()) {
            self.markers.push(Marker::Leaf);
            return Some(outcome);
        }
        if inputs.transfer_value().is_some_and(|v: U256| !v.is_zero())
            && !self.native_credit_allowed(&inputs.target_address)
        {
            self.markers.push(Marker::Leaf);
            return Some(revert_outcome(
                inputs.gas_limit,
                inputs.return_memory_offset.clone(),
                "receive policy rejected native value",
            ));
        }
        self.frames.push(Frame {
            ops: Vec::new(),
            logs: Vec::new(),
        });
        self.markers.push(Marker::Frame);
        None
    }

    fn call_end(
        &mut self,
        _context: &mut EvmContext<DB>,
        _inputs: &CallInputs,
        outcome: CallOutcome,
    ) -> CallOutcome {
        if matches!(self.markers.pop(), Some(Marker::Frame)) {
            self.finish_frame(outcome.result.is_ok());
        }
        outcome
    }

    fn create(
        &mut self,
        _context: &mut EvmContext<DB>,
        _inputs: &mut CreateInputs,
    ) -> Option<CreateOutcome> {
        self.frames.push(Frame {
            ops: Vec::new(),
            logs: Vec::new(),
        });
        self.create_frames.push(true);
        None
    }

    fn create_end(
        &mut self,
        _context: &mut EvmContext<DB>,
        _inputs: &CreateInputs,
        outcome: CreateOutcome,
    ) -> CreateOutcome {
        if self.create_frames.pop() == Some(true) {
            self.finish_frame(outcome.result.is_ok());
        }
        outcome
    }

    fn eofcreate(
        &mut self,
        _context: &mut EvmContext<DB>,
        _inputs: &mut EOFCreateInputs,
    ) -> Option<CreateOutcome> {
        self.frames.push(Frame {
            ops: Vec::new(),
            logs: Vec::new(),
        });
        self.create_frames.push(true);
        None
    }

    fn eofcreate_end(
        &mut self,
        _context: &mut EvmContext<DB>,
        _inputs: &EOFCreateInputs,
        outcome: CreateOutcome,
    ) -> CreateOutcome {
        if self.create_frames.pop() == Some(true) {
            self.finish_frame(outcome.result.is_ok());
        }
        outcome
    }
}

pub struct RuntimeErc20Commit {
    ops: Vec<Op>,
    /// Committed token logs, each with the number of revm logs that precede it.
    pub logs: Vec<(usize, VmLog)>,
}

/// Replay journaled token ops onto `state`. Call only after the EVM transaction
/// succeeded and the inspector has been dropped.
pub fn apply_runtime_erc20(
    state: &mut StateTree,
    commit: &RuntimeErc20Commit,
) -> Result<Vec<StateChange>, String> {
    let mut changes = Vec::new();
    for op in &commit.ops {
        match op {
            Op::Transfer {
                mint,
                from,
                to,
                amount,
            } => {
                changes.extend(token_runtime::transfer_between_owners(
                    state, mint, from, to, *amount,
                )?);
            }
            Op::Approve {
                mint,
                owner,
                spender,
                amount,
            } => {
                changes.extend(token_runtime::set_allowance(
                    state, mint, owner, spender, *amount,
                )?);
            }
        }
    }
    Ok(changes)
}

fn owner_account(state: &StateTree, namespace: AddressNamespace, address: &[u8; 20]) -> AccountId {
    let resolved = match namespace {
        AddressNamespace::Evm => state.resolve_evm_account_id(address),
        AddressNamespace::Tron => state.resolve_tron_account_id(address),
    };
    resolved.unwrap_or_else(|| match namespace {
        AddressNamespace::Evm => AccountId::from_bytes(legacy_idcom_evm(address)),
        AddressNamespace::Tron => AccountId::from_bytes(legacy_idcom_tron(address)),
    })
}

fn revert_outcome(limit: u64, memory: std::ops::Range<usize>, msg: &str) -> CallOutcome {
    let mut gas = Gas::new(limit);
    if !gas.record_cost(25_000) {
        gas = Gas::new_spent(limit);
    }
    CallOutcome::new(
        InterpreterResult::new(InstructionResult::Revert, Bytes::from(msg.as_bytes().to_vec()), gas),
        memory,
    )
}

fn decode_address(word: &[u8]) -> Result<[u8; 20], String> {
    if word.len() != 32 || word[..12].iter().any(|b| *b != 0) {
        return Err("invalid ABI address".into());
    }
    let mut out = [0u8; 20];
    out.copy_from_slice(&word[12..32]);
    Ok(out)
}

fn decode_u64(word: &[u8]) -> Result<u64, String> {
    if word.len() != 32 {
        return Err("invalid ABI uint256 word".into());
    }
    if word[..24].iter().any(|b| *b != 0) {
        return Err("runtime token amount exceeds u64 range".into());
    }
    Ok(u64::from_be_bytes(word[24..32].try_into().unwrap()))
}

fn encode_bool(value: bool) -> Vec<u8> {
    let mut out = vec![0u8; 32];
    out[31] = u8::from(value);
    out
}

fn encode_u64(value: u64) -> Vec<u8> {
    let mut out = vec![0u8; 32];
    out[24..32].copy_from_slice(&value.to_be_bytes());
    out
}

fn encode_u8(value: u8) -> Vec<u8> {
    let mut out = vec![0u8; 32];
    out[31] = value;
    out
}

fn encode_string(value: &str) -> Vec<u8> {
    let bytes = value.as_bytes();
    let padded = bytes.len().div_ceil(32) * 32;
    let mut out = vec![0u8; 64 + padded];
    out[31] = 32;
    out[56..64].copy_from_slice(&(bytes.len() as u64).to_be_bytes());
    out[64..64 + bytes.len()].copy_from_slice(bytes);
    out
}

fn topic(sig: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut hasher = tiny_keccak::Keccak::v256();
    hasher.update(sig);
    hasher.finalize(&mut out);
    out
}

fn address_topic(address: &[u8; 20]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[12..32].copy_from_slice(address);
    out
}

fn transfer_log(contract: &[u8; 20], from: &[u8; 20], to: &[u8; 20], amount: u64) -> VmLog {
    VmLog {
        address: *contract,
        topics: vec![
            topic(b"Transfer(address,address,uint256)"),
            address_topic(from),
            address_topic(to),
        ],
        data: encode_u64(amount),
    }
}

fn approval_log(contract: &[u8; 20], owner: &[u8; 20], spender: &[u8; 20], amount: u64) -> VmLog {
    VmLog {
        address: *contract,
        topics: vec![
            topic(b"Approval(address,address,uint256)"),
            address_topic(owner),
            address_topic(spender),
        ],
        data: encode_u64(amount),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use revm::interpreter::CallValue;

    #[test]
    fn delegatecall_to_runtime_erc20_is_rejected() {
        let mut state = StateTree::new();
        let mint = [0x44; 32];
        token_runtime::create_mint(&mut state, &mint, 6, &[0x55; 32]).unwrap();
        let alias = token_runtime::runtime_erc20_address_for_mint(&mint);
        let mut inspector = RuntimeErc20Inspector::new(
            &state,
            AddressNamespace::Evm,
            true,
            AccountId::from_bytes([0u8; 32]),
        );
        let inputs = CallInputs {
            input: Bytes::from(BALANCE_OF.to_vec()),
            return_memory_offset: 0..32,
            gas_limit: 100_000,
            bytecode_address: Address::from(alias),
            target_address: Address::from([0x66; 20]),
            caller: Address::from([0x77; 20]),
            value: CallValue::Apparent(U256::ZERO),
            scheme: CallScheme::DelegateCall,
            is_static: false,
            is_eof: false,
        };

        let outcome = inspector.intercept(&inputs, 0).expect("runtime alias");
        assert_eq!(outcome.result.result, InstructionResult::Revert);
        assert!(inspector.into_commit().ops.is_empty());
    }

    fn transfer_call(alias: [u8; 20], caller: [u8; 20], to: [u8; 20], amount: u64) -> CallInputs {
        let mut input = TRANSFER.to_vec();
        input.extend_from_slice(&address_topic(&to));
        input.extend_from_slice(&encode_u64(amount));
        CallInputs {
            input: Bytes::from(input),
            return_memory_offset: 0..32,
            gas_limit: 100_000,
            bytecode_address: Address::from(alias),
            target_address: Address::from(alias),
            caller: Address::from(caller),
            value: CallValue::Transfer(U256::ZERO),
            scheme: CallScheme::Call,
            is_static: false,
            is_eof: false,
        }
    }

    /// A transfer the recipient's receive policy refuses
    /// reverts the inner call (catchable) instead of failing the tx at commit.
    #[test]
    fn inner_transfer_to_deny_all_recipient_reverts() {
        let mut state = StateTree::new();
        let mint = [0x44; 32];
        let payer = [0x10u8; 20];
        let recipient = [0x20u8; 20];
        let payer_id = AccountId::from_bytes(legacy_idcom_evm(&payer));
        let recipient_id = AccountId::from_bytes(legacy_idcom_evm(&recipient));
        let authority = AccountId::from_bytes([0x55; 32]);
        token_runtime::create_mint(&mut state, &mint, 6, authority.as_bytes()).unwrap();
        token_runtime::mint_to_owner(&mut state, &mint, payer_id.as_bytes(), 1_000, &authority)
            .unwrap();
        let params = ace_engine::receive_policy::StakeParams { stake: 0, unbond_slots: 0 };
        ace_engine::receive_policy::set_mode(
            &mut state,
            &recipient_id,
            ace_engine::receive_policy::MODE_DENY_ALL,
            0,
            &params,
        )
        .unwrap();
        let alias = token_runtime::runtime_erc20_address_for_mint(&mint);

        let mut inspector = RuntimeErc20Inspector::new(
            &state,
            AddressNamespace::Evm,
            true,
            AccountId::from_bytes([0u8; 32]),
        );
        let outcome = inspector
            .intercept(&transfer_call(alias, payer, recipient, 10), 0)
            .expect("runtime alias");
        assert_eq!(outcome.result.result, InstructionResult::Revert);
        assert!(inspector.into_commit().ops.is_empty());
    }

    /// A self-transfer does not lower the in-tx balance.
    #[test]
    fn self_transfer_keeps_overlay_balance() {
        let mut state = StateTree::new();
        let mint = [0x44; 32];
        let owner = [0x10u8; 20];
        let owner_id = AccountId::from_bytes(legacy_idcom_evm(&owner));
        let authority = AccountId::from_bytes([0x55; 32]);
        token_runtime::create_mint(&mut state, &mint, 6, authority.as_bytes()).unwrap();
        token_runtime::mint_to_owner(&mut state, &mint, owner_id.as_bytes(), 100, &authority)
            .unwrap();
        let alias = token_runtime::runtime_erc20_address_for_mint(&mint);

        let mut inspector = RuntimeErc20Inspector::new(
            &state,
            AddressNamespace::Evm,
            true,
            AccountId::from_bytes([0u8; 32]),
        );
        inspector.frames.push(Frame { ops: Vec::new(), logs: Vec::new() });
        let to_self = inspector.intercept(&transfer_call(alias, owner, owner, 100), 0).unwrap();
        assert_eq!(to_self.result.result, InstructionResult::Return);
        let onward = inspector.intercept(&transfer_call(alias, owner, [0x30; 20], 100), 0).unwrap();
        assert_eq!(onward.result.result, InstructionResult::Return);
    }
}
