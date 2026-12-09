//! RevmEngine — real EVM execution via embedded revm.
//!
//! Payload formats:
//! - 0x10 call:     `[to:20][value:8 LE][gas_limit:8 LE][calldata...]`
//! - 0x11 create:   `[value:8 LE][gas_limit:8 LE][init_code...]`
//! - 0x12 transfer: `[to:20][value:8 LE]`

use ace_engine::receipt::StateChange;
use ace_model::account::{Account, AccountId};
use ace_model::state_tree::StateTree;
use ace_runtime::crypto::{legacy_idcom_evm, legacy_idcom_tron};
use ace_runtime::types::transaction::{RawChainKind, Transaction};
use revm::primitives::{
    db::Database, Address, Bytes, ExecutionResult, Log, Output, PrecompileError, PrecompileErrors,
    PrecompileOutput, PrecompileResult, SpecId, TxKind, B256, U256,
};
use revm::{
    inspector_handle_register, ContextPrecompile, ContextStatefulPrecompile, Evm, InnerEvmContext,
};
use std::sync::Arc;
use tiny_keccak::{Hasher, Keccak};

use crate::cross_vm::AddressResolver;
use crate::error::NVmError;
use crate::evm::database::{AceStateDb, AddressNamespace, NativeUnits};
use crate::evm::precompile::revm_precompiles;
use crate::evm::runtime_erc20::{apply_runtime_erc20, RuntimeErc20Inspector};
use crate::omni_liquid::{
    OmniAdminOp, OmniLiquidRequest, SharedOmniLiquidHost, OMNI_LIQUID_PRECOMPILE, OP_SWAP_EXACT_IN,
};
use crate::raw_evm::decode_raw_evm_nonce;
use crate::token_runtime;
use crate::vm::{VmEngine, VmExecutionError, VmId, VmLog, VmReceipt};

/// Per-transaction gas limit revm enforces, and the default for a declared limit of zero.
pub const DEFAULT_GAS_LIMIT: u64 = 30_000_000;

const OMNI_LIQUID_BASE_GAS: u64 = 15_000;
const OMNI_LIQUID_PER_BYTE_GAS: u64 = 16;
const OMNI_LIQUID_SWAP_TOPIC: B256 = B256::new([
    0x3d, 0xdd, 0x4d, 0x21, 0x6d, 0xae, 0x3f, 0xd1, 0xb9, 0xd1, 0x93, 0x2e, 0xae, 0x67, 0x1e, 0x32,
    0xae, 0xc5, 0xca, 0xa0, 0xa4, 0x89, 0xb0, 0x03, 0x39, 0x11, 0x0b, 0x1c, 0x6a, 0x72, 0xe5, 0xd6,
]);
/// `sha256("ace-omni-liquid:admin:v1")`.
const OMNI_LIQUID_ADMIN_TOPIC: B256 = B256::new([
    0xaa, 0x55, 0x87, 0x9e, 0xed, 0x76, 0xf4, 0xce, 0x30, 0xbb, 0x19, 0x9f, 0xe5, 0xe2, 0x88, 0x99,
    0x51, 0x76, 0xf4, 0xae, 0x75, 0x46, 0xe0, 0x12, 0xd4, 0x59, 0xd6, 0x06, 0x16, 0xfc, 0x8d, 0x07,
]);
const SET_ASSET_SELECTOR: [u8; 4] = [0xae, 0xbb, 0xa0, 0x32];
const SET_PAIR_SELECTOR: [u8; 4] = [0x66, 0x4f, 0x94, 0x82];
const SET_PAUSED_SELECTOR: [u8; 4] = [0x16, 0xc3, 0x8b, 0x3c];

#[derive(Clone)]
struct OmniLiquidPrecompile {
    host: SharedOmniLiquidHost,
    state: StateTree,
    authorized_swap: Option<OmniLiquidRequest>,
    authorized_admin: Option<Vec<u8>>,
}

impl<DB: Database> ContextStatefulPrecompile<DB> for OmniLiquidPrecompile {
    fn call(
        &self,
        bytes: &Bytes,
        gas_limit: u64,
        evmctx: &mut InnerEvmContext<DB>,
    ) -> PrecompileResult {
        let gas_cost = OMNI_LIQUID_BASE_GAS
            .saturating_add(OMNI_LIQUID_PER_BYTE_GAS.saturating_mul(bytes.len() as u64));
        if gas_cost > gas_limit {
            return Err(PrecompileError::OutOfGas.into());
        }
        if OmniAdminOp::decode(bytes).is_ok() {
            if self.authorized_admin.as_deref() != Some(bytes.as_ref()) {
                return Err(PrecompileError::other(
                    "OmniLiquid policy update is not bound to the signed admin calldata",
                )
                .into());
            }
            evmctx.journaled_state.log(Log::new_unchecked(
                omni_liquid_address(),
                vec![OMNI_LIQUID_ADMIN_TOPIC],
                Bytes::copy_from_slice(bytes),
            ));
            return Ok(PrecompileOutput::new(gas_cost, Bytes::from(vec![0u8; 32])));
        }
        let request = OmniLiquidRequest::decode(bytes)
            .map_err(|error| PrecompileErrors::Error(PrecompileError::other(error)))?;
        if request.operation == OP_SWAP_EXACT_IN && self.authorized_swap.as_ref() != Some(&request)
        {
            return Err(PrecompileError::other(
                "OmniLiquid swap is not bound to the signed top-level router calldata",
            )
            .into());
        }
        let amount_out = self
            .host
            .quote(&self.state, &request)
            .map_err(|error| PrecompileErrors::Error(PrecompileError::other(error)))?;
        if amount_out < request.min_amount_out {
            return Err(PrecompileError::other(format!(
                "OmniLiquid slippage: minimum {}, quote {}",
                request.min_amount_out, amount_out
            ))
            .into());
        }

        if request.operation == OP_SWAP_EXACT_IN {
            evmctx.journaled_state.log(Log::new_unchecked(
                omni_liquid_address(),
                vec![OMNI_LIQUID_SWAP_TOPIC],
                Bytes::from(request.encode()),
            ));
        }

        let mut output = [0u8; 32];
        output[24..].copy_from_slice(&amount_out.to_be_bytes());
        Ok(PrecompileOutput::new(
            gas_cost,
            Bytes::copy_from_slice(&output),
        ))
    }
}

fn omni_liquid_address() -> Address {
    let mut bytes = [0u8; 20];
    bytes[18] = (OMNI_LIQUID_PRECOMPILE >> 8) as u8;
    bytes[19] = OMNI_LIQUID_PRECOMPILE as u8;
    Address::from(bytes)
}

const EXACT_INPUT_SINGLE_SELECTOR: [u8; 4] = [0x02, 0x30, 0x35, 0x8b];

fn authorized_omni_liquid_swap(
    state: &StateTree,
    tx_kind: &TxKind,
    data: &Bytes,
    sender_evm: &[u8; 20],
) -> Option<OmniLiquidRequest> {
    if !matches!(tx_kind, TxKind::Call(_))
        || data.len() != 4 + 7 * 32
        || data.get(..4)? != EXACT_INPUT_SINGLE_SELECTOR
    {
        return None;
    }
    let token_in = abi_decode_address(data.get(4..36)?).ok()?;
    let token_out = abi_decode_address(data.get(36..68)?).ok()?;
    let recipient = abi_decode_address(data.get(68..100)?).ok()?;
    if recipient != *sender_evm {
        return None;
    }
    let amount_in = abi_decode_u64(data.get(132..164)?).ok()?;
    let min_amount_out = abi_decode_u64(data.get(164..196)?).ok()?;
    // Phase 1 deliberately rejects custom sqrt-price limits.
    if data.get(196..228)?.iter().any(|byte| *byte != 0) {
        return None;
    }
    let token_in = token_runtime::mint_for_runtime_erc20_address(state, &token_in)?;
    let token_out = token_runtime::mint_for_runtime_erc20_address(state, &token_out)?;
    Some(OmniLiquidRequest {
        operation: OP_SWAP_EXACT_IN,
        token_in: AccountId::from_bytes(token_in),
        token_out: AccountId::from_bytes(token_out),
        amount_in,
        min_amount_out,
    })
}

fn authorized_omni_admin(state: &StateTree, tx_kind: &TxKind, data: &Bytes) -> Option<Vec<u8>> {
    if !matches!(tx_kind, TxKind::Call(_)) {
        return None;
    }
    let selector = data.get(..4)?;
    if selector == SET_PAUSED_SELECTOR && data.len() == 36 {
        let paused = abi_decode_bool(data.get(4..36)?)?;
        return Some(OmniAdminOp::SetPaused { paused }.encode());
    }
    if selector == SET_ASSET_SELECTOR && data.len() == 4 + 4 * 32 {
        let erc20 = abi_decode_address(data.get(4..36)?).ok()?;
        if data.get(4..16)?.iter().any(|byte| *byte != 0) {
            return None;
        }
        let mut asset_id = [0u8; 32];
        asset_id.copy_from_slice(data.get(36..68)?);
        let max_amount_in = abi_decode_u64(data.get(68..100)?).ok()?;
        let enabled = abi_decode_bool(data.get(100..132)?)?;
        return Some(
            OmniAdminOp::SetAsset {
                erc20,
                asset_id: AccountId::from_bytes(asset_id),
                max_amount_in,
                enabled,
            }
            .encode(),
        );
    }
    if selector == SET_PAIR_SELECTOR && data.len() == 4 + 6 * 32 {
        let asset_a_erc20 = abi_decode_address(data.get(4..36)?).ok()?;
        let asset_b_erc20 = abi_decode_address(data.get(36..68)?).ok()?;
        if data.get(4..16)?.iter().any(|byte| *byte != 0)
            || data.get(36..48)?.iter().any(|byte| *byte != 0)
        {
            return None;
        }
        let asset_a = token_runtime::mint_for_runtime_erc20_address(state, &asset_a_erc20)?;
        let asset_b = token_runtime::mint_for_runtime_erc20_address(state, &asset_b_erc20)?;
        let base_fee_ppm = abi_decode_u24(data.get(68..100)?)?;
        let max_fee_ppm = abi_decode_u24(data.get(100..132)?)?;
        let enabled = abi_decode_bool(data.get(132..164)?)?;
        let paused = abi_decode_bool(data.get(164..196)?)?;
        return Some(
            OmniAdminOp::SetPair {
                asset_a: AccountId::from_bytes(asset_a),
                asset_b: AccountId::from_bytes(asset_b),
                base_fee_ppm,
                max_fee_ppm,
                enabled,
                paused,
            }
            .encode(),
        );
    }
    None
}

/// Real EVM execution engine backed by revm (Cancun).
#[derive(Clone, Default)]
pub struct RevmEngine {
    omni_liquid: Option<SharedOmniLiquidHost>,
}

impl RevmEngine {
    pub fn with_omni_liquid(host: SharedOmniLiquidHost) -> Self {
        Self {
            omni_liquid: Some(host),
        }
    }
}

impl VmEngine for RevmEngine {
    fn vm_id(&self) -> VmId {
        VmId::Evm
    }

    fn name(&self) -> &str {
        "revm (Cancun)"
    }

    fn execute(
        &self,
        state: &mut StateTree,
        tx: &Transaction,
        block_time_ms: u64,
    ) -> Result<VmReceipt, VmExecutionError> {
        let opcode = *tx.payload.first().ok_or(NVmError::EmptyPayload)?;
        self.execute_in_namespace(state, tx, opcode, tx_address_namespace(tx), block_time_ms)
            .map_err(Into::into)
    }
}

impl RevmEngine {
    pub(crate) fn execute_in_namespace(
        &self,
        state: &mut StateTree,
        tx: &Transaction,
        opcode: u8,
        address_namespace: AddressNamespace,
        block_time_ms: u64,
    ) -> Result<VmReceipt, NVmError> {
        let sender_id = AccountId::from_bytes(tx.attestation.idcom);
        let sender_evm = sender_vm_address(state, &sender_id, address_namespace);
        let rules_2026_11_20 = ace_runtime::config::rules_2026_11_20_active(&tx.attestation.domain);
        let units = NativeUnits::new(address_namespace, rules_2026_11_20);
        let raw_evm_nonce = tx
            .raw_chain
            .as_ref()
            .filter(|raw_chain| raw_chain.kind == RawChainKind::Evm)
            .map(|raw_chain| decode_raw_evm_nonce(&raw_chain.raw_bytes))
            .transpose()?;

        // Parse payload into EVM transaction parameters
        let (tx_kind, value, gas_limit, data) = match opcode {
            0x10 => parse_call(&tx.payload)?,
            0x11 => parse_create(&tx.payload)?,
            0x12 => parse_transfer(&tx.payload)?,
            other => {
                return Err(NVmError::EvmError(format!(
                    "unsupported EVM opcode: 0x{other:02x}"
                )));
            }
        };
        // A limit of zero used to stand for the default limit. Under the
        // 2026-11-21 rules gas is paid for as declared, so it declares none.
        if evm_tx_gas_limit(&tx.payload) == 0
            && ace_runtime::config::rules_2026_11_21_active(&tx.attestation.domain)
        {
            return Err(NVmError::EvmError("gas limit is zero".into()));
        }

        if let Some(receipt) = maybe_execute_runtime_erc20_tx(
            state,
            tx,
            &sender_id,
            sender_evm,
            address_namespace,
            &tx_kind,
            value,
            gas_limit,
            &data,
            rules_2026_11_20,
        )? {
            return Ok(receipt);
        }

        // Execute EVM in a scoped block so the immutable borrow is released
        // before we apply state changes. The inspector journals inner calls
        // to runtime ERC-20 aliases and hands that journal back here.
        let (result_and_state, erc20_commit) = {
            let authorized_swap = authorized_omni_liquid_swap(state, &tx_kind, &data, &sender_evm);
            let authorized_admin = authorized_omni_admin(state, &tx_kind, &data);
            let db = AceStateDb::with_namespace(&*state, address_namespace, units);
            let erc20 = RuntimeErc20Inspector::new(
                &*state,
                address_namespace,
                rules_2026_11_20,
                sender_id,
            );
            let ace_precompiles: Vec<(Address, ContextPrecompile<_>)> = revm_precompiles();
            let omni_liquid = self.omni_liquid.as_ref().map(|host| {
                (
                    omni_liquid_address(),
                    ContextPrecompile::ContextStateful(Arc::new(OmniLiquidPrecompile {
                        host: Arc::clone(host),
                        state: state.clone(),
                        authorized_swap,
                        authorized_admin,
                    })),
                )
            });
            let mut evm = Evm::builder()
                .with_db(db)
                .with_external_context(erc20)
                .with_spec_id(SpecId::CANCUN)
                .modify_cfg_env(|cfg| {
                    // `block.chainid` / CHAINID must be the ACE chain id, or every EIP-712 domain
                    // separator contracts derive on-chain would disagree with wallets (revm defaults to 1).
                    cfg.chain_id = u64::from(tx.attestation.domain.chain_id);
                })
                .modify_tx_env(|tx_env| {
                    tx_env.caller = Address::from(sender_evm);
                    tx_env.transact_to = tx_kind;
                    tx_env.value = units.to_vm_amount(value);
                    tx_env.gas_limit = gas_limit;
                    tx_env.gas_price = U256::ZERO;
                    tx_env.data = data;
                    tx_env.nonce = raw_evm_nonce;
                })
                .modify_block_env(|blk| {
                    // ACE slot is the consensus block-height clock exposed to
                    // EVM contracts.  Do not derive this from wall time, nor
                    // from the slot the signer put in the transaction.
                    blk.number = U256::from(state.block_slot());
                    blk.timestamp = U256::from(block_time_ms / 1000);
                    blk.gas_limit = U256::from(DEFAULT_GAS_LIMIT);
                    blk.basefee = U256::ZERO;
                })
                .append_handler_register(inspector_handle_register)
                .append_handler_register_box(Box::new(move |handler| {
                    let prev = handler.pre_execution.load_precompiles();
                    let custom = ace_precompiles.clone();
                    let omni_liquid = omni_liquid.clone();
                    handler.pre_execution.load_precompiles = Arc::new(move || {
                        let mut precompiles = prev.clone();
                        precompiles.extend(custom.clone());
                        if let Some(precompile) = omni_liquid.clone() {
                            precompiles.extend([precompile]);
                        }
                        precompiles
                    });
                }))
                .build();

            let mut result_and_state = evm
                .transact()
                .map_err(|e| NVmError::EvmError(format!("{e:?}")))?;
            // revm bumps the caller's nonce on every call (Ethereum's gas
            // accounting). A call that signs no EVM nonce (native EVM/TVM, raw
            // Tron) carries no sequence number, so it must not move the
            // sender's ACE sequence: every write-back below would consume it
            // and void the sender's signed native transactions at that
            // sequence. A raw EVM transaction consumes the nonce it signs, and
            // a create consumes the nonce that derives the contract address.
            if raw_evm_nonce.is_none() && matches!(tx_kind, TxKind::Call(_)) {
                // The account the write-back resolves the caller's address to.
                let caller_account = runtime_owner_account_id(state, address_namespace, &sender_evm);
                let sequence = state.get(&caller_account).map_or(0, |account| account.nonce);
                if let Some(caller) = result_and_state.state.get_mut(&Address::from(sender_evm)) {
                    caller.info.nonce = sequence;
                }
            }
            let erc20_commit = evm.context.external.into_commit();
            (result_and_state, erc20_commit)
        };

        // Apply every swap request whose precompile log survived EVM call-frame
        // rollback.  Work on an O(1) structural clone and commit it only if all
        // native operations succeed.
        let mut omni_commit = None;
        let mut omni_error = None;
        if let (Some(host), ExecutionResult::Success { logs, .. }) =
            (&self.omni_liquid, &result_and_state.result)
        {
            let mut candidate = state.clone();
            let mut applied = false;
            let mut saw_swap = false;
            let mut saw_admin = false;
            for log in logs {
                if log.address != omni_liquid_address() {
                    continue;
                }
                if log.topics() == [OMNI_LIQUID_SWAP_TOPIC] {
                    if saw_admin {
                        omni_error = Some(
                            "OmniLiquid policy updates and swaps cannot share one transaction"
                                .into(),
                        );
                        break;
                    }
                    saw_swap = true;
                    let request = match OmniLiquidRequest::decode(&log.data.data) {
                        Ok(request) if request.operation == OP_SWAP_EXACT_IN => request,
                        Ok(_) => continue,
                        Err(error) => {
                            omni_error = Some(format!("invalid OmniLiquid commit log: {error}"));
                            break;
                        }
                    };
                    if applied {
                        omni_error = Some(
                            "multiple OmniLiquid swaps in one EVM transaction are disabled".into(),
                        );
                        break;
                    }
                    match host.apply(&mut candidate, &sender_id, &request) {
                        Ok(amount_out) if amount_out >= request.min_amount_out => applied = true,
                        Ok(amount_out) => {
                            omni_error = Some(format!(
                                "OmniLiquid commit slippage: minimum {}, actual {}",
                                request.min_amount_out, amount_out
                            ));
                            break;
                        }
                        Err(error) => {
                            omni_error = Some(format!("OmniLiquid commit failed: {error}"));
                            break;
                        }
                    }
                } else if log.topics() == [OMNI_LIQUID_ADMIN_TOPIC] {
                    if saw_swap {
                        omni_error = Some(
                            "OmniLiquid policy updates and swaps cannot share one transaction"
                                .into(),
                        );
                        break;
                    }
                    saw_admin = true;
                    match host.apply_admin(&mut candidate, &sender_id, &log.data.data) {
                        Ok(()) => applied = true,
                        Err(error) => {
                            omni_error = Some(format!("OmniLiquid policy commit failed: {error}"));
                            break;
                        }
                    }
                }
            }
            if applied && omni_error.is_none() {
                omni_commit = Some(candidate);
            }
        }

        // Extract execution result
        let (mut success, gas_used, mut contract_address, mut return_data, mut logs, mut error) =
            match (&result_and_state.result, omni_error) {
                (ExecutionResult::Success { gas_used, .. }, Some(error)) => {
                    (false, *gas_used, None, Some(vec![]), vec![], Some(error))
                }
                (
                    ExecutionResult::Success {
                        gas_used,
                        logs,
                        output,
                        ..
                    },
                    None,
                ) => {
                    let (ret, contract_address) = match output {
                        Output::Call(data) => (data.to_vec(), None),
                        Output::Create(data, address) => {
                            (data.to_vec(), address.as_ref().map(|address| address.0 .0))
                        }
                    };
                    // Each token log goes after the revm logs emitted before it.
                    let mut token_logs = erc20_commit.logs.iter().peekable();
                    let mut vm_logs: Vec<VmLog> = Vec::with_capacity(logs.len() + erc20_commit.logs.len());
                    for (index, log) in logs.iter().enumerate() {
                        while let Some((_, token_log)) = token_logs.next_if(|(at, _)| *at <= index) {
                            vm_logs.push(token_log.clone());
                        }
                        vm_logs.push(VmLog {
                            address: log.address.0 .0,
                            topics: log.topics().iter().map(|t| t.0).collect(),
                            data: log.data.data.to_vec(),
                        });
                    }
                    vm_logs.extend(token_logs.map(|(_, token_log)| token_log.clone()));
                    (true, *gas_used, contract_address, Some(ret), vm_logs, None)
                }
                (ExecutionResult::Revert { gas_used, output }, _) => (
                    false,
                    *gas_used,
                    None,
                    Some(output.to_vec()),
                    vec![],
                    Some(format!("revert: 0x{}", hex::encode(output))),
                ),
                (ExecutionResult::Halt { reason, gas_used }, _) => (
                    false,
                    *gas_used,
                    None,
                    None,
                    vec![],
                    Some(format!("halt: {reason:?}")),
                ),
            };

        let committed = if success {
            let combined_snapshot = state.snapshot();
            if let Some(candidate) = omni_commit {
                *state = candidate;
            }
            let committed = apply_runtime_erc20(state, &erc20_commit)
                .map_err(|error| {
                    NVmError::EvmError(format!("runtime ERC-20 commit failed: {error}"))
                })
                .and_then(|mut changes| {
                    changes.extend(apply_revm_state_diff(
                        state,
                        &result_and_state.state,
                        address_namespace,
                        units,
                        rules_2026_11_20,
                    )?);
                    Ok(changes)
                });
            if committed.is_err() {
                state.rollback(combined_snapshot);
            }
            Some(committed)
        } else {
            None
        };
        // Under the 2026-11-21 rules an execution whose result cannot be written
        // back fails like a revert: the sender's nonce moves and the fee stays.
        // As an error it rolled back the whole transaction with its fee
        // refunded, so the gas it burned was free and it could be resent.
        let state_changes = match committed {
            Some(Ok(changes)) => changes,
            Some(Err(commit_error))
                if ace_runtime::config::rules_2026_11_21_active(&tx.attestation.domain) =>
            {
                success = false;
                contract_address = None;
                return_data = None;
                logs = vec![];
                error = Some(commit_error.to_string());
                // Only the sender's entry: the diff that failed may not resolve.
                let mut nonce_changes = Vec::new();
                if let (Some(evm_account), Some(acct)) = (
                    result_and_state.state.get(&Address::from(sender_evm)),
                    state.get_mut(&sender_id),
                ) {
                    if acct.nonce != evm_account.info.nonce {
                        acct.nonce = evm_account.info.nonce;
                        nonce_changes.push(StateChange::NonceIncrement {
                            account: sender_id,
                            new_nonce: evm_account.info.nonce,
                        });
                    }
                }
                nonce_changes
            }
            Some(Err(commit_error)) => return Err(commit_error),
            None => {
                // On failure, only apply nonce increments (sender pays for gas)
                let mut nonce_changes = Vec::new();
                for (_, evm_account, ace_id) in
                    resolve_revm_state_diff(state, &result_and_state.state, address_namespace)?
                {
                    if let Some(acct) = state.get_mut(&ace_id) {
                        if acct.nonce != evm_account.info.nonce {
                            acct.nonce = evm_account.info.nonce;
                            nonce_changes.push(StateChange::NonceIncrement {
                                account: ace_id,
                                new_nonce: evm_account.info.nonce,
                            });
                        }
                    }
                }
                nonce_changes
            }
        };

        Ok(VmReceipt {
            vm_id: VmId::Evm,
            tx_hash: tx.tx_hash(),
            success,
            sender: sender_id,
            state_changes,
            error,
            simulated: false,
            gas_used: Some(gas_used),
            contract_address,
            return_data,
            logs,
        })
    }
}

const ERC20_TRANSFER_SELECTOR: [u8; 4] = [0xa9, 0x05, 0x9c, 0xbb];
const ERC20_APPROVE_SELECTOR: [u8; 4] = [0x09, 0x5e, 0xa7, 0xb3];
const ERC20_TRANSFER_FROM_SELECTOR: [u8; 4] = [0x23, 0xb8, 0x72, 0xdd];
const ERC20_BALANCE_OF_SELECTOR: [u8; 4] = [0x70, 0xa0, 0x82, 0x31];
const ERC20_ALLOWANCE_SELECTOR: [u8; 4] = [0xdd, 0x62, 0xed, 0x3e];
const ERC20_TOTAL_SUPPLY_SELECTOR: [u8; 4] = [0x18, 0x16, 0x0d, 0xdd];
const ERC20_DECIMALS_SELECTOR: [u8; 4] = [0x31, 0x3c, 0xe5, 0x67];
const ERC20_NAME_SELECTOR: [u8; 4] = [0x06, 0xfd, 0xde, 0x03];
const ERC20_SYMBOL_SELECTOR: [u8; 4] = [0x95, 0xd8, 0x9b, 0x41];

fn maybe_execute_runtime_erc20_tx(
    state: &mut StateTree,
    tx: &Transaction,
    sender_id: &AccountId,
    sender_evm: [u8; 20],
    address_namespace: AddressNamespace,
    tx_kind: &TxKind,
    value: u64,
    gas_limit: u64,
    data: &Bytes,
    rules_2026_11_20: bool,
) -> Result<Option<VmReceipt>, NVmError> {
    let TxKind::Call(target) = tx_kind else {
        return Ok(None);
    };
    let target_bytes = target.0 .0;
    let Some(mint) = token_runtime::mint_for_runtime_erc20_address(state, &target_bytes) else {
        return Ok(None);
    };
    if let Some(raw) = tx
        .raw_chain
        .as_ref()
        .filter(|raw| raw.kind == RawChainKind::Evm)
    {
        let expected = state
            .get(sender_id)
            .map(|account| account.nonce)
            .unwrap_or(0);
        let actual = decode_raw_evm_nonce(&raw.raw_bytes)?;
        if actual != expected {
            return Err(NVmError::RawChainVerify(format!(
                "EVM nonce mismatch: expected {expected}, got {actual}"
            )));
        }
    }
    if value != 0 {
        return Ok(Some(runtime_erc20_failure_receipt(
            state,
            tx,
            *sender_id,
            "runtime ERC-20 calls do not accept native value".into(),
            gas_limit.min(25_000),
        )));
    }

    let selector = data.get(0..4).unwrap_or(&[]);
    // Same budget rule as a call from a contract (RuntimeErc20Inspector::intercept):
    // the fixed cost is charged before any token state changes.
    if rules_2026_11_20 && gas_limit < runtime_erc20_gas_used(selector, u64::MAX) {
        return Ok(Some(runtime_erc20_failure_receipt(
            state,
            tx,
            *sender_id,
            "out of gas".into(),
            gas_limit,
        )));
    }
    let sender_owner = runtime_owner_account_id(state, address_namespace, &sender_evm);
    let mut state_changes = Vec::new();
    let mut logs = Vec::new();
    let result: Result<Vec<u8>, String> = match selector {
        s if s == ERC20_TRANSFER_SELECTOR => (|| {
            let recipient =
                abi_decode_address(data.get(4..36).unwrap_or(&[])).map_err(|e| e.to_string())?;
            let amount =
                abi_decode_u64(data.get(36..68).unwrap_or(&[])).map_err(|e| e.to_string())?;
            let recipient_owner = runtime_owner_account_id(state, address_namespace, &recipient);
            let mut changes = token_runtime::transfer_between_owners(
                state,
                &mint,
                &sender_owner,
                &recipient_owner,
                amount,
            )
            .map_err(|e| format!("erc20 transfer failed: {e}"))?;
            state_changes.append(&mut changes);
            logs.push(erc20_transfer_log(
                &target_bytes,
                &sender_evm,
                &recipient,
                amount,
            ));
            Ok(abi_encode_bool(true))
        })(),
        s if s == ERC20_APPROVE_SELECTOR => (|| {
            let spender =
                abi_decode_address(data.get(4..36).unwrap_or(&[])).map_err(|e| e.to_string())?;
            let amount =
                abi_decode_u64(data.get(36..68).unwrap_or(&[])).map_err(|e| e.to_string())?;
            let spender_owner = runtime_owner_account_id(state, address_namespace, &spender);
            let mut changes =
                token_runtime::set_allowance(state, &mint, &sender_owner, &spender_owner, amount)
                    .map_err(|e| format!("erc20 approve failed: {e}"))?;
            state_changes.append(&mut changes);
            logs.push(erc20_approval_log(
                &target_bytes,
                &sender_evm,
                &spender,
                amount,
            ));
            Ok(abi_encode_bool(true))
        })(),
        s if s == ERC20_TRANSFER_FROM_SELECTOR => (|| {
            let owner =
                abi_decode_address(data.get(4..36).unwrap_or(&[])).map_err(|e| e.to_string())?;
            let recipient =
                abi_decode_address(data.get(36..68).unwrap_or(&[])).map_err(|e| e.to_string())?;
            let amount =
                abi_decode_u64(data.get(68..100).unwrap_or(&[])).map_err(|e| e.to_string())?;
            let owner_account = runtime_owner_account_id(state, address_namespace, &owner);
            let recipient_account = runtime_owner_account_id(state, address_namespace, &recipient);
            let mut changes = token_runtime::transfer_from(
                state,
                &mint,
                &sender_owner,
                &owner_account,
                &recipient_account,
                amount,
            )
            .map_err(|e| format!("erc20 transferFrom failed: {e}"))?;
            state_changes.append(&mut changes);
            logs.push(erc20_transfer_log(
                &target_bytes,
                &owner,
                &recipient,
                amount,
            ));
            Ok(abi_encode_bool(true))
        })(),
        s if s == ERC20_BALANCE_OF_SELECTOR => (|| {
            let owner =
                abi_decode_address(data.get(4..36).unwrap_or(&[])).map_err(|e| e.to_string())?;
            let owner_account = runtime_owner_account_id(state, address_namespace, &owner);
            Ok(abi_encode_u64(token_runtime::balance_of(
                state,
                &mint,
                &owner_account,
            )))
        })(),
        s if s == ERC20_ALLOWANCE_SELECTOR => (|| {
            let owner =
                abi_decode_address(data.get(4..36).unwrap_or(&[])).map_err(|e| e.to_string())?;
            let spender =
                abi_decode_address(data.get(36..68).unwrap_or(&[])).map_err(|e| e.to_string())?;
            let owner_account = runtime_owner_account_id(state, address_namespace, &owner);
            let spender_account = runtime_owner_account_id(state, address_namespace, &spender);
            Ok(abi_encode_u64(token_runtime::allowance_of(
                state,
                &mint,
                &owner_account,
                &spender_account,
            )))
        })(),
        s if s == ERC20_TOTAL_SUPPLY_SELECTOR => (|| {
            let meta = token_runtime::get_mint_meta(state, &mint)
                .ok_or_else(|| "runtime ERC-20 mint does not exist".to_string())?;
            Ok(abi_encode_u64(meta.supply))
        })(),
        s if s == ERC20_DECIMALS_SELECTOR => (|| {
            let meta = token_runtime::get_mint_meta(state, &mint)
                .ok_or_else(|| "runtime ERC-20 mint does not exist".to_string())?;
            Ok(abi_encode_u8(meta.decimals))
        })(),
        s if s == ERC20_NAME_SELECTOR => {
            let value = token_runtime::get_token_metadata(state, &mint)
                .map(|metadata| metadata.name)
                .unwrap_or_default();
            Ok(abi_encode_string(&value))
        }
        s if s == ERC20_SYMBOL_SELECTOR => {
            let value = token_runtime::get_token_metadata(state, &mint)
                .map(|metadata| metadata.symbol)
                .unwrap_or_default();
            Ok(abi_encode_string(&value))
        }
        _ => {
            return Ok(Some(runtime_erc20_failure_receipt(
                state,
                tx,
                *sender_id,
                "unsupported runtime ERC-20 selector".into(),
                gas_limit.min(25_000),
            )))
        }
    };

    let nonce_change = consume_runtime_erc20_nonce(state, tx, sender_id)?;
    if let Some(change) = nonce_change.clone() {
        state_changes.push(change);
    }
    let return_data = match result {
        Ok(data) => data,
        Err(error) => {
            return Ok(Some(VmReceipt {
                vm_id: VmId::Evm,
                tx_hash: tx.tx_hash(),
                success: false,
                sender: *sender_id,
                state_changes: nonce_change.into_iter().collect(),
                error: Some(error),
                simulated: false,
                gas_used: Some(runtime_erc20_gas_used(selector, gas_limit)),
                contract_address: None,
                return_data: Some(vec![]),
                logs: vec![],
            }))
        }
    };

    Ok(Some(VmReceipt {
        vm_id: VmId::Evm,
        tx_hash: tx.tx_hash(),
        success: true,
        sender: *sender_id,
        state_changes,
        error: None,
        simulated: false,
        gas_used: Some(runtime_erc20_gas_used(selector, gas_limit)),
        contract_address: None,
        return_data: Some(return_data),
        logs,
    }))
}

fn runtime_erc20_failure_receipt(
    state: &mut StateTree,
    tx: &Transaction,
    sender_id: AccountId,
    error: String,
    gas_used: u64,
) -> VmReceipt {
    // Nonce overflow here means the account has executed u64::MAX transactions;
    // treat as no nonce change rather than panicking in the failure path.
    let state_changes = consume_runtime_erc20_nonce(state, tx, &sender_id)
        .unwrap_or(None)
        .into_iter()
        .collect();
    VmReceipt {
        vm_id: VmId::Evm,
        tx_hash: tx.tx_hash(),
        success: false,
        sender: sender_id,
        state_changes,
        error: Some(error),
        simulated: false,
        gas_used: Some(gas_used),
        contract_address: None,
        return_data: Some(vec![]),
        logs: vec![],
    }
}

/// Consume the nonce a raw EVM transaction signs, as revm does on the full
/// path. A call that signs no EVM nonce (native EVM/TVM, raw Tron) consumes no
/// sequence number; the dispatcher's replay marker covers it.
fn consume_runtime_erc20_nonce(
    state: &mut StateTree,
    tx: &Transaction,
    sender_id: &AccountId,
) -> Result<Option<StateChange>, NVmError> {
    if !tx
        .raw_chain
        .as_ref()
        .is_some_and(|raw| raw.kind == RawChainKind::Evm)
    {
        return Ok(None);
    }
    let sender_account = match state.get_mut(sender_id) {
        Some(a) => a,
        None => return Ok(None),
    };
    sender_account.nonce = sender_account
        .nonce
        .checked_add(1)
        .ok_or(NVmError::NonceOverflow)?;
    Ok(Some(StateChange::NonceIncrement {
        account: *sender_id,
        new_nonce: sender_account.nonce,
    }))
}

fn runtime_erc20_gas_used(selector: &[u8], gas_limit: u64) -> u64 {
    let estimate = match selector {
        s if s == ERC20_TRANSFER_SELECTOR => 50_000,
        s if s == ERC20_APPROVE_SELECTOR => 45_000,
        s if s == ERC20_TRANSFER_FROM_SELECTOR => 60_000,
        s if s == ERC20_BALANCE_OF_SELECTOR
            || s == ERC20_ALLOWANCE_SELECTOR
            || s == ERC20_TOTAL_SUPPLY_SELECTOR
            || s == ERC20_DECIMALS_SELECTOR =>
        {
            12_000
        }
        _ => 25_000,
    };
    estimate.min(gas_limit)
}

fn abi_decode_address(word: &[u8]) -> Result<[u8; 20], NVmError> {
    if word.len() != 32 {
        return Err(NVmError::EvmError("invalid ABI address word".into()));
    }
    let mut out = [0u8; 20];
    out.copy_from_slice(&word[12..32]);
    Ok(out)
}

fn abi_decode_bool(word: &[u8]) -> Option<bool> {
    if word.len() != 32 || word[..31].iter().any(|byte| *byte != 0) || word[31] > 1 {
        return None;
    }
    Some(word[31] == 1)
}

fn abi_decode_u24(word: &[u8]) -> Option<u32> {
    if word.len() != 32 || word[..29].iter().any(|byte| *byte != 0) {
        return None;
    }
    let value = u32::from_be_bytes(word[28..32].try_into().ok()?);
    (value <= 1_000_000).then_some(value)
}

fn abi_decode_u64(word: &[u8]) -> Result<u64, NVmError> {
    if word.len() != 32 {
        return Err(NVmError::EvmError("invalid ABI uint256 word".into()));
    }
    if word[..24].iter().any(|byte| *byte != 0) {
        return Err(NVmError::EvmError(
            "runtime token amount exceeds u64 range".into(),
        ));
    }
    Ok(u64::from_be_bytes(word[24..32].try_into().unwrap()))
}

fn abi_encode_bool(value: bool) -> Vec<u8> {
    let mut out = vec![0u8; 32];
    out[31] = u8::from(value);
    out
}

fn abi_encode_u64(value: u64) -> Vec<u8> {
    let mut out = vec![0u8; 32];
    out[24..32].copy_from_slice(&value.to_be_bytes());
    out
}

fn abi_encode_u8(value: u8) -> Vec<u8> {
    let mut out = vec![0u8; 32];
    out[31] = value;
    out
}

fn abi_encode_string(value: &str) -> Vec<u8> {
    let bytes = value.as_bytes();
    let padded_len = bytes.len().div_ceil(32) * 32;
    let mut out = vec![0u8; 64 + padded_len];
    out[31] = 32;
    out[32 + 24..64].copy_from_slice(&(bytes.len() as u64).to_be_bytes());
    out[64..64 + bytes.len()].copy_from_slice(bytes);
    out
}

fn erc20_transfer_log(contract: &[u8; 20], from: &[u8; 20], to: &[u8; 20], amount: u64) -> VmLog {
    VmLog {
        address: *contract,
        topics: vec![
            keccak_topic(b"Transfer(address,address,uint256)"),
            address_topic(from),
            address_topic(to),
        ],
        data: abi_encode_u64(amount),
    }
}

fn erc20_approval_log(
    contract: &[u8; 20],
    owner: &[u8; 20],
    spender: &[u8; 20],
    amount: u64,
) -> VmLog {
    VmLog {
        address: *contract,
        topics: vec![
            keccak_topic(b"Approval(address,address,uint256)"),
            address_topic(owner),
            address_topic(spender),
        ],
        data: abi_encode_u64(amount),
    }
}

fn keccak_topic(signature: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut hasher = Keccak::v256();
    hasher.update(signature);
    hasher.finalize(&mut out);
    out
}

fn address_topic(address: &[u8; 20]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[12..32].copy_from_slice(address);
    out
}

pub(crate) fn tx_address_namespace(tx: &Transaction) -> AddressNamespace {
    match tx.raw_chain.as_ref().map(|raw_chain| raw_chain.kind) {
        Some(RawChainKind::Tron) => AddressNamespace::Tron,
        _ => AddressNamespace::Evm,
    }
}

fn sender_vm_address(
    state: &StateTree,
    sender_id: &AccountId,
    namespace: AddressNamespace,
) -> [u8; 20] {
    match namespace {
        AddressNamespace::Evm => state
            .evm_address(sender_id)
            .unwrap_or_else(|| AddressResolver::to_evm_address(sender_id)),
        AddressNamespace::Tron => state
            .tron_address(sender_id)
            .unwrap_or_else(|| AddressResolver::to_tron_address(sender_id)),
    }
}

fn resolve_account_id(
    state: &StateTree,
    namespace: AddressNamespace,
    address: &[u8; 20],
) -> Option<AccountId> {
    match namespace {
        AddressNamespace::Evm => state.resolve_evm_account_id(address),
        AddressNamespace::Tron => state.resolve_tron_account_id(address),
    }
}

fn runtime_owner_account_id(
    state: &StateTree,
    namespace: AddressNamespace,
    address: &[u8; 20],
) -> AccountId {
    resolve_account_id(state, namespace, address)
        .unwrap_or_else(|| legacy_runtime_owner_account_id(namespace, address))
}

fn legacy_runtime_owner_account_id(namespace: AddressNamespace, address: &[u8; 20]) -> AccountId {
    match namespace {
        AddressNamespace::Evm => AccountId::from_bytes(legacy_idcom_evm(address)),
        AddressNamespace::Tron => AccountId::from_bytes(legacy_idcom_tron(address)),
    }
}

fn bind_namespace_address(account: &mut Account, namespace: AddressNamespace, address: [u8; 20]) {
    match namespace {
        AddressNamespace::Evm => account.evm_address = Some(address),
        AddressNamespace::Tron => account.tron_address = Some(address),
    }
}

/// Pairs each address in a revm state diff with the ACE account it writes,
/// resolved against the state before any write-back, in address order.
///
/// revm's `EvmState` iterates in an order seeded per process, so the
/// write-back follows the sorted order instead. Every entry carries an
/// absolute balance and nonce, so two addresses that resolve to one account
/// (its bound address and the legacy address its id derives from) would
/// overwrite each other; such a diff is rejected.
fn resolve_revm_state_diff<'d>(
    state: &StateTree,
    diff: &'d revm::primitives::EvmState,
    namespace: AddressNamespace,
) -> Result<Vec<([u8; 20], &'d revm::primitives::Account, AccountId)>, NVmError> {
    let mut entries: Vec<_> = diff
        .iter()
        .map(|(evm_addr, evm_account)| {
            let evm_bytes: [u8; 20] = evm_addr.0 .0;
            let ace_id = runtime_owner_account_id(state, namespace, &evm_bytes);
            (evm_bytes, evm_account, ace_id)
        })
        .collect();
    entries.sort_unstable_by_key(|(evm_bytes, _, _)| *evm_bytes);
    let mut seen = std::collections::BTreeSet::new();
    for (_, _, ace_id) in &entries {
        if !seen.insert(*ace_id) {
            return Err(NVmError::EvmError(format!(
                "two EVM addresses in one execution resolve to account {ace_id:?}"
            )));
        }
    }
    Ok(entries)
}

fn apply_revm_state_diff(
    state: &mut StateTree,
    diff: &revm::primitives::EvmState,
    namespace: AddressNamespace,
    units: NativeUnits,
    rules_2026_11_20: bool,
) -> Result<Vec<StateChange>, NVmError> {
    let entries = resolve_revm_state_diff(state, diff, namespace)?;
    let snapshot = state.snapshot();
    let mut state_changes = Vec::new();

    for (evm_bytes, evm_account, ace_id) in entries {
        // The alias is a ledger shim, not an account. Persisting the EXTCODESIZE
        // stub would make later calls execute `PUSH1 0; PUSH1 0; RETURN`.
        if token_runtime::mint_for_runtime_erc20_address(state, &evm_bytes).is_some() {
            continue;
        }
        // EIP-6780: an account created and self-destructed in this transaction
        // keeps no nonce, code or storage. Its balance is written as revm left it.
        let destroyed = rules_2026_11_20 && evm_account.is_selfdestructed();
        let has_code = !destroyed && !evm_account.info.is_empty_code_hash();
        let existed = state.contains(&ace_id);
        let mut account = state
            .get(&ace_id)
            .cloned()
            .unwrap_or_else(|| Account::new(ace_id));
        bind_namespace_address(&mut account, namespace, evm_bytes);

        let new_balance = units.to_base_units(evm_account.info.balance).map_err(|e| {
            state.rollback(snapshot.clone());
            NVmError::EvmError(e)
        })?;

        // Skip materializing no-op touches (revm often includes the zero
        // address / default beneficiary) as brand-new empty ACE accounts.
        // Those ghosts sit outside static `{sender, to}` write sets and break
        // precise parallel merge for EVM `0x12`.
        let storage_dirty = !destroyed
            && evm_account
                .storage
                .values()
                .any(|s| s.present_value != s.original_value);
        let new_nonce = if destroyed { account.nonce } else { evm_account.info.nonce };
        if !existed && new_balance == 0 && new_nonce == 0 && !has_code && !storage_dirty {
            continue;
        }
        // An archived account keeps only its stub; inserting a fresh account would discard the archived state.
        if rules_2026_11_20 && !existed && state.is_stubbed(&ace_id) {
            state.rollback(snapshot);
            return Err(NVmError::EvmError(format!(
                "EVM write to archived account {}",
                hex::encode(ace_id.0)
            )));
        }

        if account.balance != new_balance {
            let old = account.balance;
            account.balance = new_balance;
            state_changes.push(StateChange::BalanceChange {
                account: ace_id,
                old,
                new: new_balance,
            });
        }

        if account.nonce != new_nonce {
            account.nonce = new_nonce;
            state_changes.push(StateChange::NonceIncrement {
                account: ace_id,
                new_nonce,
            });
        }

        state.insert(account);
        if !existed {
            state_changes.push(StateChange::AccountCreated { account: ace_id });
        }

        if has_code {
            if let Some(ref code) = evm_account.info.code {
                // `bytes()` returns revm's *analyzed* bytecode, which appends 33
                // bytes of jump-table padding. Persisting that would make
                // EXTCODESIZE and eth_getCode report the padded length instead
                // of the deployed runtime. `original_bytes()` is the real code.
                let code_bytes = code.original_bytes().to_vec();
                let needs_code_update = !code_bytes.is_empty()
                    && state
                        .get(&ace_id)
                        .and_then(|acct| acct.code.as_ref())
                        .map(|existing| existing.as_slice() != code_bytes.as_slice())
                        .unwrap_or(true);
                if needs_code_update {
                    if let Some(code_hash) = state.set_code(&ace_id, code_bytes) {
                        state_changes.push(StateChange::CodeDeployed {
                            account: ace_id,
                            code_hash,
                        });
                    }
                }
            }
        }

        for (slot, storage_val) in &evm_account.storage {
            if !destroyed && storage_val.present_value != storage_val.original_value {
                let slot_bytes: [u8; 32] = slot.to_be_bytes();
                let old_value: [u8; 32] = storage_val.original_value.to_be_bytes();
                let new_value: [u8; 32] = storage_val.present_value.to_be_bytes();
                state.set_storage(&ace_id, slot_bytes, new_value);
                state_changes.push(StateChange::StorageChange {
                    account: ace_id,
                    slot: slot_bytes,
                    old_value,
                    new_value,
                });
            }
        }
    }

    Ok(state_changes)
}

// ── Payload parsers ──

fn parse_call(payload: &[u8]) -> Result<(TxKind, u64, u64, Bytes), NVmError> {
    // 0x10: [to:20][value:8 LE][gas_limit:8 LE][calldata...]
    if payload.len() < 37 {
        return Err(NVmError::EvmError("call payload too short".into()));
    }
    let mut to = [0u8; 20];
    to.copy_from_slice(&payload[1..21]);
    let value = u64::from_le_bytes(payload[21..29].try_into().unwrap());
    let gas_limit = u64::from_le_bytes(payload[29..37].try_into().unwrap());
    let gas_limit = if gas_limit == 0 {
        DEFAULT_GAS_LIMIT
    } else {
        gas_limit
    };
    let calldata = Bytes::copy_from_slice(&payload[37..]);
    Ok((TxKind::Call(Address::from(to)), value, gas_limit, calldata))
}

fn parse_create(payload: &[u8]) -> Result<(TxKind, u64, u64, Bytes), NVmError> {
    // 0x11: [value:8 LE][gas_limit:8 LE][init_code...]
    if payload.len() < 17 {
        return Err(NVmError::EvmError("create payload too short".into()));
    }
    let value = u64::from_le_bytes(payload[1..9].try_into().unwrap());
    let gas_limit = u64::from_le_bytes(payload[9..17].try_into().unwrap());
    let gas_limit = if gas_limit == 0 {
        DEFAULT_GAS_LIMIT
    } else {
        gas_limit
    };
    let init_code = Bytes::copy_from_slice(&payload[17..]);
    Ok((TxKind::Create, value, gas_limit, init_code))
}

/// EVM gas one block may commit to under the 2026-11-21 rules, summed over its
/// EVM and TVM transactions' declared limits. The fee is flat per transaction,
/// so without it a block could hold thousands of transactions that each burn
/// the full per-transaction limit.
pub const BLOCK_EVM_GAS_LIMIT: u64 = 2 * DEFAULT_GAS_LIMIT;

/// The gas an EVM or TVM transaction declares under the 2026-11-21 rules: its
/// limit, at most the per-transaction limit revm enforces. Zero for a limit of
/// zero (such a transaction is refused at execution), for any other payload,
/// or for one too short to execute.
pub fn evm_tx_gas_limit(payload: &[u8]) -> u64 {
    let declared =
        |bytes: &[u8]| u64::from_le_bytes(bytes.try_into().unwrap()).min(DEFAULT_GAS_LIMIT);
    match payload.first() {
        Some(0x10 | 0x40) if payload.len() >= 37 => declared(&payload[29..37]),
        Some(0x11 | 0x41) if payload.len() >= 17 => declared(&payload[9..17]),
        Some(0x12 | 0x42) if payload.len() >= 29 => 21_000,
        // An atomic batch declares the gas of its EVM and TVM calls together.
        Some(&ace_engine::executor::OP_ATOMIC_BATCH) => crate::atomic_batch::calls(payload)
            .map(|calls| calls.iter().fold(0u64, |sum, call| sum.saturating_add(evm_tx_gas_limit(call))))
            .unwrap_or(0),
        _ => 0,
    }
}

/// ACE base units charged per unit of EVM gas a transaction declares, on top
/// of the flat transaction fee. One base unit is 1 gwei to the EVM.
pub const EVM_GAS_PRICE: u64 = 1;

/// The gas fee an EVM or TVM transaction pays before it executes under the
/// 2026-11-21 rules: its declared gas ([`evm_tx_gas_limit`]) at
/// [`EVM_GAS_PRICE`]. [`evm_tx_gas_refund`] is paid back after execution.
/// Zero for any other transaction.
pub fn evm_tx_gas_fee(tx: &Transaction) -> u64 {
    if !ace_runtime::config::rules_2026_11_21_active(&tx.attestation.domain) {
        return 0;
    }
    evm_tx_gas_limit(&tx.payload).saturating_mul(EVM_GAS_PRICE)
}

/// The part of [`evm_tx_gas_fee`] paid back once the transaction has used
/// `gas_used`: the unused gas, at most a fifth of the declared limit. The
/// block's EVM gas is counted by declared limits before anything executes, so
/// a full refund let two transactions declaring the full limit take a whole
/// block's gas for the price of two transfers.
pub fn evm_tx_gas_refund(tx: &Transaction, gas_used: u64) -> u64 {
    if !ace_runtime::config::rules_2026_11_21_active(&tx.attestation.domain) {
        return 0;
    }
    let declared = evm_tx_gas_limit(&tx.payload);
    declared
        .saturating_sub(gas_used)
        .min(declared / 5)
        .saturating_mul(EVM_GAS_PRICE)
}

fn parse_transfer(payload: &[u8]) -> Result<(TxKind, u64, u64, Bytes), NVmError> {
    // 0x12: [to:20][value:8 LE]
    if payload.len() < 29 {
        return Err(NVmError::EvmError("transfer payload too short".into()));
    }
    let mut to = [0u8; 20];
    to.copy_from_slice(&payload[1..21]);
    let value = u64::from_le_bytes(payload[21..29].try_into().unwrap());
    Ok((TxKind::Call(Address::from(to)), value, 21_000, Bytes::new()))
}

#[cfg(test)]
mod tests {
    use super::{
        maybe_execute_runtime_erc20_tx, AddressNamespace, ERC20_NAME_SELECTOR,
        ERC20_SYMBOL_SELECTOR, ERC20_TRANSFER_SELECTOR,
    };
    use crate::token_runtime;
    use ace_model::account::{Account, AccountId};
    use ace_model::state_tree::StateTree;
    use ace_runtime::crypto::TaggedSignature;
    use ace_runtime::types::attestation::{Attestation, Domain};
    use ace_runtime::types::transaction::Transaction;
    use revm::primitives::{Address, Bytes, TxKind};

    fn dummy_tx(sender: AccountId) -> Transaction {
        Transaction::new(
            vec![],
            Attestation {
                obj_hash: [0u8; 32],
                idcom: sender.0,
                domain: Domain::new(1, 0),
                context_tag: [0u8; 16],
                credential: TaggedSignature::ed25519([0u8; 64]),
            },
        )
    }

    fn abi_encode_transfer(to: [u8; 20], amount: u64) -> Bytes {
        let mut calldata = Vec::with_capacity(68);
        calldata.extend_from_slice(&ERC20_TRANSFER_SELECTOR);
        calldata.extend_from_slice(&[0u8; 12]);
        calldata.extend_from_slice(&to);
        calldata.extend_from_slice(&[0u8; 24]);
        calldata.extend_from_slice(&amount.to_be_bytes());
        Bytes::from(calldata)
    }

    fn abi_string(data: &[u8]) -> String {
        let len = u64::from_be_bytes(data[56..64].try_into().unwrap()) as usize;
        String::from_utf8(data[64..64 + len].to_vec()).unwrap()
    }

    #[test]
    fn runtime_erc20_transfer_uses_alias_bound_accounts() {
        let sender = AccountId::from_bytes([0x11; 32]);
        let recipient = AccountId::from_bytes([0x22; 32]);
        let sender_evm = [0x33; 20];
        let recipient_evm = [0x44; 20];
        let shadow_recipient =
            AccountId::from_bytes(ace_runtime::crypto::legacy_idcom_evm(&recipient_evm));
        assert_ne!(shadow_recipient, recipient);

        let mut state = StateTree::new();
        state.insert(Account::with_evm_address(sender, sender_evm));
        state.insert(Account::with_evm_address(recipient, recipient_evm));

        let mint = [0x55; 32];
        token_runtime::create_mint(&mut state, &mint, 6, sender.as_bytes()).expect("mint");
        token_runtime::mint_to_owner(&mut state, &mint, sender.as_bytes(), 100, &sender)
            .expect("mint to sender");

        let contract = token_runtime::runtime_erc20_address_for_mint(&mint);
        let receipt = maybe_execute_runtime_erc20_tx(
            &mut state,
            &dummy_tx(sender),
            &sender,
            sender_evm,
            AddressNamespace::Evm,
            &TxKind::Call(Address::from(contract)),
            0,
            100_000,
            &abi_encode_transfer(recipient_evm, 25),
            true,
        )
        .expect("runtime erc20 execution")
        .expect("runtime path receipt");

        assert!(receipt.success);
        assert_eq!(token_runtime::balance_of(&state, &mint, &sender), 75);
        assert_eq!(token_runtime::balance_of(&state, &mint, &recipient), 25);
        assert_eq!(
            token_runtime::balance_of(&state, &mint, &shadow_recipient),
            0
        );
    }

    /// A direct transfer whose gas limit is below the fixed cost fails before
    /// any balance moves, as the same call from a contract runs out of gas.
    #[test]
    fn runtime_erc20_direct_transfer_below_its_cost_changes_no_balance() {
        let sender = AccountId::from_bytes([0x11; 32]);
        let recipient = AccountId::from_bytes([0x22; 32]);
        let sender_evm = [0x33; 20];
        let recipient_evm = [0x44; 20];

        let mut state = StateTree::new();
        state.insert(Account::with_evm_address(sender, sender_evm));
        state.insert(Account::with_evm_address(recipient, recipient_evm));

        let mint = [0x55; 32];
        token_runtime::create_mint(&mut state, &mint, 6, sender.as_bytes()).expect("mint");
        token_runtime::mint_to_owner(&mut state, &mint, sender.as_bytes(), 100, &sender)
            .expect("mint to sender");

        let contract = token_runtime::runtime_erc20_address_for_mint(&mint);
        let receipt = maybe_execute_runtime_erc20_tx(
            &mut state,
            &dummy_tx(sender),
            &sender,
            sender_evm,
            AddressNamespace::Evm,
            &TxKind::Call(Address::from(contract)),
            0,
            21_000,
            &abi_encode_transfer(recipient_evm, 25),
            true,
        )
        .expect("runtime erc20 execution")
        .expect("runtime path receipt");

        assert!(!receipt.success);
        assert_eq!(receipt.gas_used, Some(21_000));
        assert_eq!(token_runtime::balance_of(&state, &mint, &sender), 100);
        assert_eq!(token_runtime::balance_of(&state, &mint, &recipient), 0);
    }

    #[test]
    fn runtime_erc20_name_and_symbol_read_token_metadata() {
        let sender = AccountId::from_bytes([0x11; 32]);
        let sender_evm = [0x33; 20];
        let mint = [0x55; 32];

        let mut state = StateTree::new();
        state.insert(Account::with_evm_address(sender, sender_evm));
        token_runtime::create_mint(&mut state, &mint, 6, sender.as_bytes()).expect("mint");
        token_runtime::set_token_metadata(
            &mut state,
            &mint,
            "HFIP",
            "HFI Pay",
            "ipfs://hfip",
            sender.as_bytes(),
            &sender,
        )
        .expect("metadata");

        let contract = token_runtime::runtime_erc20_address_for_mint(&mint);
        for (selector, expected) in [
            (ERC20_NAME_SELECTOR, "HFI Pay"),
            (ERC20_SYMBOL_SELECTOR, "HFIP"),
        ] {
            let receipt = maybe_execute_runtime_erc20_tx(
                &mut state,
                &dummy_tx(sender),
                &sender,
                sender_evm,
                AddressNamespace::Evm,
                &TxKind::Call(Address::from(contract)),
                0,
                100_000,
                &Bytes::from(selector.to_vec()),
                true,
            )
            .expect("runtime erc20 execution")
            .expect("runtime path receipt");

            assert!(receipt.success);
            assert_eq!(
                abi_string(receipt.return_data.as_deref().expect("return data")),
                expected
            );
        }
    }

    #[test]
    fn security_runtime_erc20_rejects_stale_and_future_raw_nonces() {
        use ace_runtime::types::transaction::RawChainKind;
        let sender = AccountId::from_bytes([0x11; 32]);
        let recipient = AccountId::from_bytes([0x22; 32]);
        let sender_evm = [0x33; 20];
        let recipient_evm = [0x44; 20];
        let mint = [0x55; 32];
        let mut state = StateTree::new();
        state.insert(Account::with_evm_address(sender, sender_evm));
        state.insert(Account::with_evm_address(recipient, recipient_evm));
        token_runtime::create_mint(&mut state, &mint, 6, &sender.0).unwrap();
        token_runtime::mint_to_owner(&mut state, &mint, &sender.0, 100, &sender).unwrap();
        let contract = token_runtime::runtime_erc20_address_for_mint(&mint);
        let calldata = abi_encode_transfer(recipient_evm, 25);
        for (nonce, succeeds) in [(0u64, true), (0, false), (2, false), (1, true)] {
            let mut raw = rlp::RlpStream::new_list(9);
            raw.append(&nonce);
            raw.append(&0u64);
            raw.append(&100_000u64);
            raw.append(&contract.as_slice());
            raw.append(&0u64);
            raw.append(&calldata.as_ref());
            raw.append(&37u64);
            raw.append(&1u64);
            raw.append(&1u64);
            let tx = Transaction::with_raw_chain(
                vec![],
                dummy_tx(sender).attestation,
                RawChainKind::Evm,
                raw.out().to_vec(),
            );
            let before = token_runtime::balance_of(&state, &mint, &sender);
            let result = maybe_execute_runtime_erc20_tx(
                &mut state,
                &tx,
                &sender,
                sender_evm,
                AddressNamespace::Evm,
                &TxKind::Call(Address::from(contract)),
                0,
                100_000,
                &calldata,
                true,
            );
            if succeeds {
                assert!(result.unwrap().unwrap().success);
                assert_eq!(
                    token_runtime::balance_of(&state, &mint, &sender),
                    before - 25
                );
            } else {
                assert!(result.is_err());
                assert_eq!(token_runtime::balance_of(&state, &mint, &sender), before);
            }
        }
        assert_eq!(state.get(&sender).unwrap().nonce, 2);
    }
}
