//! Ethereum JSON-RPC compatibility layer.
//!
//! Implements the standard `eth_*`, `net_*`, and `web3_*` methods so that
//! browser wallets (MetaMask, Rabby, etc.) can connect to ACE Chain
//! as if it were an EVM-compatible network.
//!
//! Gas pricing is always zero (ACE handles fees separately via ZK proofs).
//! Slot numbers map to block numbers. Attestation idcoms are truncated to
//! 20-byte Ethereum addresses where needed.

use std::collections::VecDeque;
use std::sync::Arc;

use ace_runtime::crypto::TaggedSignature;

use jsonrpsee::core::{async_trait, RpcResult, SubscriptionResult};
use jsonrpsee::proc_macros::rpc;
use jsonrpsee::server::{PendingSubscriptionSink, SubscriptionMessage};
use parking_lot::{RwLock, RwLockReadGuard};
use revm::primitives::{
    Address, Bytes, ExecutionResult, HaltReason, OutOfGasError, Output, SpecId, SuccessReason,
    TxKind, U256,
};
use revm::{inspector_handle_register, Evm};
use tokio::sync::broadcast;

use crate::error::RpcError;
use crate::methods::{
    check_tx_decoded_len, check_tx_hex_len, reject_unsupported_evm_tx_type, RpcState, TxReceiptStore,
};
use crate::raw_tx::{
    decode_evm_auto, detect_format, evm_tx_hash,
    validate_chain, EvmDecoded, RawTxFormat,
};
use crate::encrypted_lane::{decrypted_tx_count, decrypted_tx_hashes, own_transaction_at};
use crate::types::{EthBlock, EthLog, EthTransactionReceipt, RpcEncryptedInner, RpcTransactionReceipt};
use ace_model::block_store::{BlockStore, HistoryBlocks};
use ace_model::state_tree::StateTree;
use ace_n_vm::evm::database::{AceStateDb, AddressNamespace, NativeUnits};
use ace_n_vm::evm::precompile::revm_precompiles;
use ace_n_vm::evm::runtime_erc20::RuntimeErc20Inspector;
use ace_n_vm::token_runtime;
use ace_runtime::crypto::legacy_idcom_evm;
use ace_runtime::crypto::parse_account_id_loose;
use ace_runtime::types::attestation::{Attestation, Domain};
use ace_runtime::types::transaction::{RawChainKind, Transaction};
use sha2::Digest;
use tiny_keccak::{Hasher, Keccak};

/// Ethereum-compatible JSON-RPC API trait.
///
/// These methods allow standard Ethereum wallets (MetaMask, Rabby) to interact
/// with ACE Chain using the familiar eth_* namespace.
#[rpc(server)]
pub trait EthRpc {
    /// Returns the chain ID (EIP-695).
    #[method(name = "eth_chainId")]
    fn eth_chain_id(&self) -> RpcResult<String>;

    /// Returns the current block number (slot).
    #[method(name = "eth_blockNumber")]
    fn eth_block_number(&self) -> RpcResult<String>;

    /// Returns the balance of an account by Ethereum address (20-byte hex).
    ///
    /// Looks up the account by legacy EVM idcom mapping. Only the latest state
    /// is kept, so a `block` other than latest or pending, including a block
    /// number, is refused.
    #[method(name = "eth_getBalance")]
    fn eth_get_balance(&self, address: String, block: Option<String>) -> RpcResult<String>;

    /// Returns the transaction count (nonce) for an address.
    #[method(name = "eth_getTransactionCount")]
    fn eth_get_transaction_count(
        &self,
        address: String,
        block: Option<String>,
    ) -> RpcResult<String>;

    /// Submit a signed raw transaction (hex-encoded).
    ///
    /// Supports legacy EIP-155, EIP-2930 (Type 1), EIP-1559 (Type 2),
    /// EIP-4844 blob transactions (Type 3), and EIP-7702 (Type 4).
    /// Returns the transaction hash.
    #[method(name = "eth_sendRawTransaction")]
    fn eth_send_raw_transaction(&self, raw_hex: String) -> RpcResult<String>;

    /// Execute a call without creating a transaction (read-only).
    #[method(name = "eth_call", blocking)]
    fn eth_call(&self, call_object: serde_json::Value, block: Option<String>) -> RpcResult<String>;

    /// Estimate gas for a transaction using a read-only EVM execution.
    #[method(name = "eth_estimateGas", blocking)]
    fn eth_estimate_gas(
        &self,
        call_object: serde_json::Value,
        block: Option<String>,
    ) -> RpcResult<String>;

    /// Returns the current gas price (always 0 on ACE — fees handled by ZK proofs).
    #[method(name = "eth_gasPrice")]
    fn eth_gas_price(&self) -> RpcResult<String>;

    /// Returns fee history (EIP-1559). Always returns zero fees on ACE.
    #[method(name = "eth_feeHistory")]
    fn eth_fee_history(
        &self,
        block_count: String,
        newest_block: String,
        reward_percentiles: Option<Vec<f64>>,
    ) -> RpcResult<serde_json::Value>;

    /// Returns a block by number.
    #[method(name = "eth_getBlockByNumber")]
    fn eth_get_block_by_number(
        &self,
        block: String,
        full_transactions: bool,
    ) -> RpcResult<Option<EthBlock>>;

    /// Returns a block by hash.
    #[method(name = "eth_getBlockByHash")]
    fn eth_get_block_by_hash(
        &self,
        hash: String,
        full_transactions: bool,
    ) -> RpcResult<Option<EthBlock>>;

    #[method(name = "eth_getBlockTransactionCountByNumber")]
    fn eth_get_block_transaction_count_by_number(&self, block: String)
        -> RpcResult<Option<String>>;

    #[method(name = "eth_getBlockTransactionCountByHash")]
    fn eth_get_block_transaction_count_by_hash(&self, hash: String) -> RpcResult<Option<String>>;

    /// Returns a transaction receipt by hash.
    #[method(name = "eth_getTransactionReceipt")]
    fn eth_get_transaction_receipt(
        &self,
        tx_hash: String,
    ) -> RpcResult<Option<EthTransactionReceipt>>;

    /// Returns a transaction by hash.
    #[method(name = "eth_getTransactionByHash")]
    fn eth_get_transaction_by_hash(&self, tx_hash: String) -> RpcResult<Option<serde_json::Value>>;

    #[method(name = "eth_getTransactionByBlockNumberAndIndex")]
    fn eth_get_transaction_by_block_number_and_index(
        &self,
        block: String,
        index: String,
    ) -> RpcResult<Option<serde_json::Value>>;

    #[method(name = "eth_getTransactionByBlockHashAndIndex")]
    fn eth_get_transaction_by_block_hash_and_index(
        &self,
        hash: String,
        index: String,
    ) -> RpcResult<Option<serde_json::Value>>;

    #[method(name = "eth_getBlockReceipts")]
    fn eth_get_block_receipts(&self, block: String) -> RpcResult<Vec<EthTransactionReceipt>>;

    /// Returns code at a given address.
    #[method(name = "eth_getCode")]
    fn eth_get_code(&self, address: String, block: Option<String>) -> RpcResult<String>;

    /// Returns storage at a given position.
    #[method(name = "eth_getStorageAt")]
    fn eth_get_storage_at(
        &self,
        address: String,
        position: String,
        block: Option<String>,
    ) -> RpcResult<String>;

    /// Returns the network version (same as chain_id for EIP-155 networks).
    #[method(name = "net_version")]
    fn net_version(&self) -> RpcResult<String>;

    /// Returns true if the node is listening for connections.
    #[method(name = "net_listening")]
    fn net_listening(&self) -> RpcResult<bool>;

    #[method(name = "eth_syncing")]
    fn eth_syncing(&self) -> RpcResult<serde_json::Value>;

    /// Returns the client version string.
    #[method(name = "web3_clientVersion")]
    fn web3_client_version(&self) -> RpcResult<String>;

    /// Returns the number of connected peers.
    #[method(name = "net_peerCount")]
    fn net_peer_count(&self) -> RpcResult<String>;

    /// Returns the list of supported accounts (empty for a non-custodial node).
    #[method(name = "eth_accounts")]
    fn eth_accounts(&self) -> RpcResult<Vec<String>>;

    /// Returns the max priority fee per gas (always 0 on ACE).
    #[method(name = "eth_maxPriorityFeePerGas")]
    fn eth_max_priority_fee_per_gas(&self) -> RpcResult<String>;

    /// Returns logs matching a filter from the persisted receipt index.
    #[method(name = "eth_getLogs")]
    fn eth_get_logs(&self, filter: serde_json::Value) -> RpcResult<Vec<EthLog>>;

    #[method(name = "eth_newFilter")]
    fn eth_new_filter(&self, filter: serde_json::Value) -> RpcResult<String>;

    #[method(name = "eth_newBlockFilter")]
    fn eth_new_block_filter(&self) -> RpcResult<String>;

    #[method(name = "eth_newPendingTransactionFilter")]
    fn eth_new_pending_transaction_filter(&self) -> RpcResult<String>;

    #[method(name = "eth_getFilterChanges")]
    fn eth_get_filter_changes(&self, filter_id: String) -> RpcResult<serde_json::Value>;

    #[method(name = "eth_getFilterLogs")]
    fn eth_get_filter_logs(&self, filter_id: String) -> RpcResult<Vec<EthLog>>;

    #[method(name = "eth_uninstallFilter")]
    fn eth_uninstall_filter(&self, filter_id: String) -> RpcResult<bool>;

    #[subscription(
        name = "eth_subscribe" => "eth_subscription",
        unsubscribe = "eth_unsubscribe",
        item = serde_json::Value
    )]
    async fn eth_subscribe(
        &self,
        kind: String,
        params: Option<serde_json::Value>,
    ) -> SubscriptionResult;

    #[method(name = "debug_traceTransaction")]
    fn debug_trace_transaction(
        &self,
        tx_hash: String,
        options: Option<serde_json::Value>,
    ) -> RpcResult<serde_json::Value>;

    #[method(name = "trace_transaction")]
    fn trace_transaction(&self, tx_hash: String) -> RpcResult<Vec<serde_json::Value>>;
}

/// Implementation of the Ethereum-compatible RPC API.
pub struct EthRpcImpl<B: BlockStore> {
    pub shared: Arc<RpcState<B>>,
}

/// The history floor of this node: the earliest slot from which it holds every block and every receipt.
/// Below it, blocks or receipts may have been evicted or may precede an installed snapshot.
fn history_floor<B: BlockStore>(shared: &RpcState<B>) -> Result<u64, RpcError> {
    let blocks = shared.block_store.read().history_floor().map_err(RpcError::ServerError)?;
    Ok(blocks.max(shared.tx_receipt_store.read().history_floor()))
}

/// Refuses a query by height below the block store's history floor, where this node no longer holds the block
/// or its certificates (pruned, or before an installed snapshot), instead of answering as if none existed.
pub(crate) fn require_block_history<B: BlockStore + ?Sized>(store: &B, slot: u64) -> Result<(), RpcError> {
    let floor = store.history_floor().map_err(RpcError::ServerError)?;
    if slot < floor {
        return Err(RpcError::InvalidParameter(format!(
            "history of block {slot} is not available on this node (history floor: block {floor})"
        )));
    }
    Ok(())
}

/// The stored blocks of `from..=to` and the receipt store to answer from, when this node holds the history
/// of every slot in the range, the one coverage rule of the history queries: no slot is below the history
/// floor of the block store or of the receipt store, and every stored block has all its receipts (a block
/// not yet executed, as while the node replays stored blocks at startup, has none). At or above the floor,
/// a slot without a stored block is an empty slot. The receipts are checked under the returned guard and
/// the answer must be read from it, so an eviction cannot remove them in between.
/// The error names the first slot not held; a block or floor that cannot be read is a server error.
fn held_history<B: BlockStore>(
    shared: &RpcState<B>,
    from: u64,
    to: u64,
) -> Result<(Vec<ace_runtime::types::block::Block>, RwLockReadGuard<'_, TxReceiptStore>), RpcError> {
    let unavailable = |slot: u64, floor: u64| {
        RpcError::InvalidParameter(format!(
            "history of block {slot} is not available on this node (history floor: block {floor})"
        ))
    };
    // The receipt floor is checked before any block is read: a range below it is refused without
    // reading its blocks under the block store lock, which the node needs to commit the next block.
    // A receipt evicted after this check is caught by the per-block check under the guard below.
    let receipt_floor = shared.tx_receipt_store.read().history_floor();
    if from < receipt_floor {
        return Err(unavailable(from, receipt_floor));
    }
    let held = shared.block_store.read().history_blocks(from, to).map_err(RpcError::ServerError)?;
    let (block_floor, blocks) = match held {
        HistoryBlocks::Held { floor, blocks } => (floor, blocks),
        HistoryBlocks::Unavailable { floor } => return Err(unavailable(from, floor.max(receipt_floor))),
    };
    let receipts = shared.tx_receipt_store.read();
    let floor = block_floor.max(receipts.history_floor());
    if let Some(block) = blocks
        .iter()
        .find(|block| {
            receipts.get_receipts_for_slot(block.header.slot).len()
                < decrypted_tx_count(block) + block.transactions.len()
        })
    {
        return Err(unavailable(block.header.slot, floor));
    }
    Ok((blocks, receipts))
}

/// Wei per unit of EVM gas in a block at `slot`: `EVM_GAS_PRICE` base units, each 1 gwei, under the 2026-11-21
/// rules, and zero before them. A transaction pays it on the gas it declares and gets the unused gas back, at most
/// a fifth of its limit (`evm_tx_gas_refund`).
fn evm_gas_price_wei(chain_id: u32, slot: u64) -> u64 {
    let slot = u32::try_from(slot).unwrap_or(u32::MAX);
    if ace_runtime::config::rules_2026_11_21_active(&Domain::new(chain_id, slot)) {
        ace_n_vm::evm::engine::EVM_GAS_PRICE * 1_000_000_000
    } else {
        0
    }
}

/// Whether the 2026-11-20 execution rules apply to a transaction signed now on this chain.
fn rules_2026_11_20_now<B: BlockStore>(shared: &RpcState<B>) -> bool {
    let slot = u32::try_from(shared.current_slot.load(std::sync::atomic::Ordering::Relaxed)).unwrap_or(u32::MAX);
    ace_runtime::config::rules_2026_11_20_active(&Domain::new(shared.chain_id, slot))
}

impl<B: BlockStore + Send + Sync + 'static> EthRpcImpl<B> {
    /// The logs matching `filter` over its block range, read from the receipt store. Shared by
    /// eth_getLogs and eth_getFilterLogs, so both answer from the same history with the same
    /// completeness check.
    fn logs_matching(&self, filter: EthLogFilter) -> RpcResult<Vec<EthLog>> {
        const MAX_LOG_RESULTS: usize = 10_000;
        const MAX_LOG_BLOCK_RANGE: u64 = 1000;
        // `latest` is the stored head, as for eth_getBlockByNumber; current_slot is still being decided.
        let head = self.shared.block_store.read().latest_slot();
        let (from_slot, to_slot) = if let Some(block_hash) = &filter.block_hash {
            let slot = self
                .shared
                .block_store
                .read()
                .read_block_by_hash(&parse_bytes32(block_hash)?)
                .map_err(RpcError::ServerError)?
                .map(|block| block.header.slot);
            // A block this node does not hold may be one evicted below the history floor, so an
            // unknown hash is refused rather than answered as a block without logs; a block that
            // cannot be read is a server error.
            let Some(slot) = slot else {
                return Err(RpcError::InvalidParameter(format!(
                    "block {block_hash} is not held by this node (history floor: block {})",
                    history_floor(&self.shared)?
                ))
                .into());
            };
            (slot, slot)
        } else {
            // Omitted bounds mean "latest", as in Ethereum, so the range check below always applies.
            (filter.from_block.unwrap_or(head), filter.to_block.unwrap_or(head))
        };
        if to_slot.saturating_sub(from_slot) > MAX_LOG_BLOCK_RANGE {
            return Err(RpcError::InvalidParameter(format!(
                "block range too large, max {} slots",
                MAX_LOG_BLOCK_RANGE
            ))
            .into());
        }
        // A range whose history is not all held is refused instead of being returned as if the
        // missing blocks had no logs; the logs come from the receipts the range was checked against.
        let (_, receipts) = held_history(&self.shared, from_slot, to_slot)?;
        let logs = receipts.collect_matching_logs(
            Some(from_slot),
            Some(to_slot),
            MAX_LOG_RESULTS + 1,
            |log| log_matches_filter(log, &filter),
        );
        // Like other Ethereum nodes, refuse a result over the cap instead of returning
        // part of the range as if it were complete.
        if logs.len() > MAX_LOG_RESULTS {
            return Err(RpcError::InvalidParameter(format!(
                "query returned more than {MAX_LOG_RESULTS} results; narrow the block range"
            ))
            .into());
        }
        Ok(logs)
    }
}

#[async_trait]

impl<B: BlockStore + Send + Sync + 'static> EthRpcServer for EthRpcImpl<B> {
    fn eth_chain_id(&self) -> RpcResult<String> {
        Ok(format!("0x{:x}", self.shared.chain_id))
    }

    fn eth_block_number(&self) -> RpcResult<String> {
        // Report the highest stored block, not the in-progress consensus height.
        let slot = self.shared.block_store.read().latest_slot();
        Ok(format!("0x{:x}", slot))
    }

    fn eth_get_balance(&self, address: String, block: Option<String>) -> RpcResult<String> {
        require_latest_state_block(block.as_deref())?;
        let addr = parse_eth_address(&address)?;
        let state = self.shared.state.read();
        match resolve_eth_account_id(&state, &addr).and_then(|ace_id| state.get(&ace_id)) {
            Some(account) => Ok(format!(
                "0x{:x}",
                NativeUnits::new(AddressNamespace::Evm, rules_2026_11_20_now(&self.shared)).to_vm_amount(account.balance)
            )),
            None => Ok("0x0".into()),
        }
    }

    fn eth_get_transaction_count(
        &self,
        address: String,
        block: Option<String>,
    ) -> RpcResult<String> {
        require_latest_state_block(block.as_deref())?;
        let addr = parse_eth_address(&address)?;
        let state = self.shared.state.read();
        match resolve_eth_account_id(&state, &addr).and_then(|ace_id| state.get(&ace_id)) {
            Some(account) => {
                let nonce = if block.as_deref() == Some("pending") {
                    self.shared
                        .mempool
                        .pending_nonce(&account.id_com.0)
                        .map(|pn| pn.max(account.nonce))
                        .unwrap_or(account.nonce)
                } else {
                    account.nonce
                };
                Ok(format!("0x{:x}", nonce))
            }
            None => Ok("0x0".into()),
        }
    }

    fn eth_send_raw_transaction(&self, raw_hex: String) -> RpcResult<String> {
        let hex_str = raw_hex.strip_prefix("0x").unwrap_or(&raw_hex);
        check_tx_hex_len(hex_str)?;
        let raw_bytes = hex::decode(hex_str).map_err(|e| RpcError::InvalidHex(e.to_string()))?;
        check_tx_decoded_len(raw_bytes.len())?;

        let format = detect_format(&raw_bytes);
        if format != RawTxFormat::Evm {
            return Err(RpcError::InvalidParameter(
                "eth_sendRawTransaction only accepts EVM transactions".into(),
            )
            .into());
        }

        let decoded = decode_evm_auto(&raw_bytes)?;
        reject_unsupported_evm_tx_type(decoded.tx_type)?;
        validate_chain(format, self.shared.chain_id, Some(&decoded.parsed))?;

        let current_slot = u32::try_from(
            self.shared
                .current_slot
                .load(std::sync::atomic::Ordering::Relaxed),
        )
        .unwrap_or(u32::MAX);

        // The payload consensus rebuilds from the signed envelope, under the rules for the slot it is signed in.
        let payload = ace_n_vm::raw_evm::canonical_evm_payload_from_raw(
            &raw_bytes,
            ace_runtime::config::rules_2026_11_20_active(&Domain::new(self.shared.chain_id, current_slot)),
        )
        .map_err(|e| RpcError::InvalidParameter(e.to_string()))?;

        let obj_hash = {
            let mut h = [0u8; 32];
            let digest = sha2::Sha256::digest(&payload);
            h.copy_from_slice(&digest);
            h
        };
        let idcom = legacy_idcom_evm(&decoded.parsed.signer);
        let domain = Domain::new(self.shared.chain_id, current_slot);
        let attestation = Attestation {
            obj_hash,
            idcom,
            domain,
            context_tag: [0u8; 16],
            credential: TaggedSignature::ed25519([0u8; 64]),
        };
        let tx =
            Transaction::with_raw_chain(payload, attestation, RawChainKind::Evm, raw_bytes.clone());

        let response_hash = eth_display_tx_hash(&tx);
        self.shared.submit_transaction_to_mempool(tx)?;
        Ok(response_hash)
    }

    fn eth_call(
        &self,
        call_object: serde_json::Value,
        block: Option<String>,
    ) -> RpcResult<String> {
        require_latest_state_block(block.as_deref())?;
        let call = parse_eth_call_object(&call_object)?;
        // O(1) structural clone: run the EVM without holding the global state lock.
        let state = self.shared.state.read().clone();
        let (block_number, block_time_ms) = latest_block_number_and_time_ms(&self.shared);
        let result = execute_eth_call_on_chain(
            &state,
            call,
            u64::from(self.shared.chain_id),
            block_number,
            block_time_ms,
            rules_2026_11_20_now(&self.shared),
        )?;

        match result {
            ExecutionResult::Success { output, .. } => {
                let bytes = match output {
                    Output::Call(data) => data.to_vec(),
                    Output::Create(data, _) => data.to_vec(),
                };
                Ok(format!("0x{}", hex::encode(bytes)))
            }
            ExecutionResult::Revert { output, .. } => Err(RpcError::ExecutionReverted(output.to_vec()).into()),
            ExecutionResult::Halt { reason, .. } => {
                Err(RpcError::InvalidParameter(format!("eth_call halted: {reason:?}")).into())
            }
        }
    }

    fn eth_estimate_gas(
        &self,
        call_object: serde_json::Value,
        block: Option<String>,
    ) -> RpcResult<String> {
        require_latest_state_block(block.as_deref())?;
        let call = parse_eth_call_object(&call_object)?;
        // O(1) structural clone: run the EVM without holding the global state lock.
        let state = self.shared.state.read().clone();
        let (block_number, block_time_ms) = latest_block_number_and_time_ms(&self.shared);
        let gas = estimate_gas_on_chain(
            &state,
            call,
            u64::from(self.shared.chain_id),
            block_number,
            block_time_ms,
            rules_2026_11_20_now(&self.shared),
        )?;
        Ok(format!("0x{gas:x}"))
    }

    fn eth_gas_price(&self) -> RpcResult<String> {
        let slot = self.shared.current_slot.load(std::sync::atomic::Ordering::Relaxed);
        Ok(format!("0x{:x}", evm_gas_price_wei(self.shared.chain_id, slot)))
    }

    fn eth_fee_history(
        &self,
        block_count: String,
        newest_block: String,
        reward_percentiles: Option<Vec<f64>>,
    ) -> RpcResult<serde_json::Value> {
        // The most blocks one request reports, as in geth.
        const MAX_FEE_HISTORY_BLOCKS: u64 = 1024;
        // The most reward percentiles one request reports, as in geth; with the block cap this
        // bounds the reward matrix built below.
        const MAX_FEE_HISTORY_REWARD_PERCENTILES: usize = 100;
        if reward_percentiles
            .as_ref()
            .is_some_and(|percs| percs.len() > MAX_FEE_HISTORY_REWARD_PERCENTILES)
        {
            return Err(RpcError::InvalidParameter(format!(
                "too many reward percentiles, max {MAX_FEE_HISTORY_REWARD_PERCENTILES}"
            ))
            .into());
        }
        let newest = resolve_block_number(&newest_block, &self.shared)?;
        let store = self.shared.block_store.read();
        let head = store.latest_slot();
        if newest > head {
            return Err(RpcError::InvalidParameter(format!(
                "block {newest} is beyond the head block {head}"
            ))
            .into());
        }
        let count = parse_hex_u64(&block_count)?
            .min(MAX_FEE_HISTORY_BLOCKS)
            .min(newest + 1);
        let oldest = newest + 1 - count;
        let mut gas_used_ratio = Vec::with_capacity(count as usize);
        for slot in oldest..oldest + count {
            // The recorded summary is removed with its block, so it also shows the block is
            // stored without reading the block body; only blocks applied before summaries
            // were recorded are read.
            let summary = match store.get_receipt_summary(slot).map_err(RpcError::ServerError)? {
                Some(bytes) => BlockReceiptSummary::decode(slot, &bytes)?,
                None if store
                    .read_block_by_slot(slot)
                    .map_err(RpcError::ServerError)?
                    .is_some() =>
                {
                    block_receipt_summary(&self.shared, &*store, slot)?
                }
                None => {
                    return Err(RpcError::InvalidParameter(format!(
                        "block {slot} is not available on this node"
                    ))
                    .into())
                }
            };
            // Against the gasLimit every block response reports (0x1c9c380).
            gas_used_ratio.push(summary.gas_used as f64 / 30_000_000f64);
        }
        drop(store);
        let oldest_block = format!("0x{:x}", oldest);
        let n = count as usize;

        // The gas price is fixed by the rules in force at each block, the block after the newest included; there
        // is no priority fee, so every reward is 0.
        let base_fee_per_gas: Vec<String> = (oldest..=oldest + count)
            .map(|slot| format!("0x{:x}", evm_gas_price_wei(self.shared.chain_id, slot)))
            .collect();

        let reward = reward_percentiles.map(|percs| {
            (0..n)
                .map(|_| percs.iter().map(|_| "0x0".to_string()).collect::<Vec<_>>())
                .collect::<Vec<_>>()
        });

        let mut result = serde_json::json!({
            "oldestBlock": oldest_block,
            "baseFeePerGas": base_fee_per_gas,
            "gasUsedRatio": gas_used_ratio,
        });
        if let Some(r) = reward {
            result["reward"] = serde_json::json!(r);
        }
        Ok(result)
    }

    fn eth_get_block_by_number(
        &self,
        block: String,
        full_transactions: bool,
    ) -> RpcResult<Option<EthBlock>> {
        let slot = resolve_block_number(&block, &self.shared)?;
        let store = self.shared.block_store.read();
        let Some(b) = store
            .read_block_by_slot(slot)
            .map_err(RpcError::ServerError)?
        else {
            return Ok(None);
        };
        let summary = block_receipt_summary(&self.shared, &*store, slot)?;
        let decrypted = decrypted_tx_values(&*store, &b, &self.shared.tx_receipt_store.read(), full_transactions, self.shared.chain_id)?;
        Ok(Some(build_eth_block(&b, decrypted, &summary, full_transactions, self.shared.chain_id)))
    }

    fn eth_get_block_by_hash(
        &self,
        hash: String,
        full_transactions: bool,
    ) -> RpcResult<Option<EthBlock>> {
        let hash_hex = hash.strip_prefix("0x").unwrap_or(&hash);
        let hash_bytes = hex::decode(hash_hex).map_err(|e| RpcError::InvalidHex(e.to_string()))?;
        if hash_bytes.len() != 32 {
            return Err(RpcError::InvalidParameter("hash must be 32 bytes".into()).into());
        }
        let mut h = [0u8; 32];
        h.copy_from_slice(&hash_bytes);

        let store = self.shared.block_store.read();
        let Some(b) = store
            .read_block_by_hash(&h)
            .map_err(RpcError::ServerError)?
        else {
            return Ok(None);
        };
        let summary = block_receipt_summary(&self.shared, &*store, b.header.slot)?;
        let decrypted = decrypted_tx_values(&*store, &b, &self.shared.tx_receipt_store.read(), full_transactions, self.shared.chain_id)?;
        Ok(Some(build_eth_block(&b, decrypted, &summary, full_transactions, self.shared.chain_id)))
    }

    fn eth_get_block_transaction_count_by_number(
        &self,
        block: String,
    ) -> RpcResult<Option<String>> {
        let slot = resolve_block_number(&block, &self.shared)?;
        let store = self.shared.block_store.read();
        Ok(store
            .read_block_by_slot(slot)
            .map_err(RpcError::ServerError)?
            .map(|block| format!("0x{:x}", decrypted_tx_count(&block) + block.transactions.len())))
    }

    fn eth_get_block_transaction_count_by_hash(&self, hash: String) -> RpcResult<Option<String>> {
        let block_hash = parse_block_hash(&hash)?;
        let store = self.shared.block_store.read();
        Ok(store
            .read_block_by_hash(&block_hash)
            .map_err(RpcError::ServerError)?
            .map(|block| format!("0x{:x}", decrypted_tx_count(&block) + block.transactions.len())))
    }

    fn eth_get_transaction_receipt(
        &self,
        tx_hash: String,
    ) -> RpcResult<Option<EthTransactionReceipt>> {
        let hash_hex = tx_hash.strip_prefix("0x").unwrap_or(&tx_hash);
        let hash_bytes = hex::decode(hash_hex).map_err(|e| RpcError::InvalidHex(e.to_string()))?;
        if hash_bytes.len() != 32 {
            return Err(RpcError::InvalidParameter("tx hash must be 32 bytes".into()).into());
        }
        let mut h = [0u8; 32];
        h.copy_from_slice(&hash_bytes);

        let store = self.shared.tx_receipt_store.read();
        let (slot, index) = match store.get_location(&h) {
            Some(loc) => loc,
            None => return Ok(None),
        };
        let receipt = match store.get_receipt(slot, index) {
            Some(r) => r,
            None => return Ok(None),
        };
        drop(store);

        let block_store = self.shared.block_store.read();
        let block = match block_store
            .read_block_by_slot(slot)
            .map_err(RpcError::ServerError)?
        {
            Some(block) => block,
            None => return Ok(None),
        };
        let tx = match &receipt.encrypted_inner {
            Some(_) => None,
            None => match own_transaction_at(&block, index) {
                Some(tx) => Some(tx),
                None => return Ok(None),
            },
        };
        let cumulative_gas_used = self
            .shared
            .tx_receipt_store
            .read()
            .get_receipts_for_slot(slot)
            .into_iter()
            .take_while(|candidate| candidate.transaction_index <= receipt.transaction_index)
            .map(|candidate| candidate.gas_used.unwrap_or(0))
            .sum();

        Ok(Some(build_eth_receipt(
            &receipt,
            tx,
            slot,
            cumulative_gas_used,
        )))
    }

    fn eth_get_transaction_by_hash(&self, tx_hash: String) -> RpcResult<Option<serde_json::Value>> {
        let hash_hex = tx_hash.strip_prefix("0x").unwrap_or(&tx_hash);
        let hash_bytes = hex::decode(hash_hex).map_err(|e| RpcError::InvalidHex(e.to_string()))?;
        if hash_bytes.len() != 32 {
            return Err(RpcError::InvalidParameter("tx hash must be 32 bytes".into()).into());
        }
        let mut h = [0u8; 32];
        h.copy_from_slice(&hash_bytes);

        // An envelope included but not yet executed has no receipt, so its
        // `env_hash` is not found here.
        let store = self.shared.tx_receipt_store.read();
        let Some((slot, receipt)) = store
            .get_location(&h)
            .and_then(|(slot, index)| Some((slot, store.get_receipt(slot, index)?)))
        else {
            return Ok(None);
        };
        drop(store);
        if let Some(inner) = &receipt.encrypted_inner {
            return Ok(Some(build_encrypted_tx_value(&receipt, inner, self.shared.chain_id)));
        }

        let block_store = self.shared.block_store.read();
        let block = match block_store
            .read_block_by_slot(slot)
            .map_err(RpcError::ServerError)?
        {
            Some(b) => b,
            None => return Ok(None),
        };
        let index = receipt.transaction_index;
        let tx = match own_transaction_at(&block, index) {
            Some(t) => t,
            None => return Ok(None),
        };

        Ok(Some(build_eth_transaction_value(
            tx,
            Some(block.hash()),
            Some(slot),
            Some(index),
        )))
    }

    fn eth_get_transaction_by_block_number_and_index(
        &self,
        block: String,
        index: String,
    ) -> RpcResult<Option<serde_json::Value>> {
        let slot = resolve_block_number(&block, &self.shared)?;
        let index = parse_hex_u64(&index)? as usize;
        let store = self.shared.block_store.read();
        let Some(block) = store
            .read_block_by_slot(slot)
            .map_err(RpcError::ServerError)?
        else {
            return Ok(None);
        };
        Ok(transaction_value_at(&block, index, &self.shared.tx_receipt_store.read(), self.shared.chain_id)?)
    }

    fn eth_get_transaction_by_block_hash_and_index(
        &self,
        hash: String,
        index: String,
    ) -> RpcResult<Option<serde_json::Value>> {
        let block_hash = parse_block_hash(&hash)?;
        let index = parse_hex_u64(&index)? as usize;
        let store = self.shared.block_store.read();
        let Some(block) = store
            .read_block_by_hash(&block_hash)
            .map_err(RpcError::ServerError)?
        else {
            return Ok(None);
        };
        Ok(transaction_value_at(&block, index, &self.shared.tx_receipt_store.read(), self.shared.chain_id)?)
    }

    fn eth_get_block_receipts(&self, block: String) -> RpcResult<Vec<EthTransactionReceipt>> {
        let slot = resolve_block_number(&block, &self.shared)?;
        let (blocks, receipts) = held_history(&self.shared, slot, slot)?;
        let block = blocks
            .first()
            .ok_or_else(|| RpcError::InvalidParameter("block not found".into()))?;
        Ok(build_eth_receipts_for_block(block, &receipts)?)
    }

    fn eth_get_code(&self, address: String, block: Option<String>) -> RpcResult<String> {
        require_latest_state_block(block.as_deref())?;
        let addr = parse_eth_address(&address)?;
        let state = self.shared.state.read();
        if runtime_erc20_ledger_state(&state, &addr).is_some() {
            return Ok(format!("0x{}", hex::encode(runtime_erc20_stub_code())));
        }
        match resolve_eth_account_id(&state, &addr).and_then(|ace_id| state.get(&ace_id)) {
            Some(account) => {
                if let Some(ref code) = account.code {
                    Ok(format!("0x{}", hex::encode(code)))
                } else {
                    Ok("0x".into())
                }
            }
            None => Ok("0x".into()),
        }
    }

    fn eth_get_storage_at(
        &self,
        address: String,
        position: String,
        block: Option<String>,
    ) -> RpcResult<String> {
        require_latest_state_block(block.as_deref())?;
        let addr = parse_eth_address(&address)?;

        // Quantities like "0xd" are valid slot numbers; parse_hex_u256 pads odd-length hex.
        let slot: [u8; 32] = parse_hex_u256(&position)?.to_be_bytes();

        let state = self.shared.state.read();
        let value = resolve_eth_account_id(&state, &addr)
            .map(|ace_id| state.get_storage(&ace_id, &slot))
            .unwrap_or([0u8; 32]);
        Ok(format!("0x{}", hex::encode(value)))
    }

    fn net_version(&self) -> RpcResult<String> {
        Ok(self.shared.chain_id.to_string())
    }

    fn net_listening(&self) -> RpcResult<bool> {
        Ok(true)
    }

    fn eth_syncing(&self) -> RpcResult<serde_json::Value> {
        Ok(serde_json::Value::Bool(false))
    }

    fn web3_client_version(&self) -> RpcResult<String> {
        Ok("ACE-Chain/0.1.0/rust".into())
    }

    fn net_peer_count(&self) -> RpcResult<String> {
        Ok(format!(
            "0x{:x}",
            self.shared
                .peer_count
                .load(std::sync::atomic::Ordering::Relaxed)
        ))
    }

    fn eth_accounts(&self) -> RpcResult<Vec<String>> {
        Ok(vec![])
    }

    fn eth_max_priority_fee_per_gas(&self) -> RpcResult<String> {
        Ok("0x0".into())
    }

    fn eth_get_logs(&self, _filter: serde_json::Value) -> RpcResult<Vec<EthLog>> {
        // `latest` is the stored head, as for eth_getBlockByNumber; current_slot is still being decided.
        let head = self.shared.block_store.read().latest_slot();
        let filter = parse_eth_log_filter(&_filter, head, &|| {
            self.shared.block_store.read().latest_hard_finalized_slot()
        })?;
        self.logs_matching(filter)
    }

    fn eth_new_filter(&self, filter: serde_json::Value) -> RpcResult<String> {
        let current_slot = self
            .shared
            .current_slot
            .load(std::sync::atomic::Ordering::Relaxed);
        let filter = parse_eth_log_filter(&filter, current_slot, &|| {
            self.shared.block_store.read().latest_hard_finalized_slot()
        })?;
        Ok(self.shared.eth_events.install_log_filter(filter)?)
    }

    fn eth_new_block_filter(&self) -> RpcResult<String> {
        Ok(self.shared.eth_events.install_block_filter()?)
    }

    fn eth_new_pending_transaction_filter(&self) -> RpcResult<String> {
        Ok(self.shared.eth_events.install_pending_tx_filter()?)
    }

    fn eth_get_filter_changes(&self, filter_id: String) -> RpcResult<serde_json::Value> {
        Ok(self.shared.eth_events.get_filter_changes(&filter_id)?)
    }

    fn eth_get_filter_logs(&self, filter_id: String) -> RpcResult<Vec<EthLog>> {
        // Like eth_getLogs over the filter's criteria: the event buffer only holds recent logs
        // and cannot tell whether it covers the filter's block range.
        let filter = self.shared.eth_events.log_filter(&filter_id)?;
        self.logs_matching(filter)
    }

    fn eth_uninstall_filter(&self, filter_id: String) -> RpcResult<bool> {
        Ok(self.shared.eth_events.uninstall_filter(&filter_id))
    }

    async fn eth_subscribe(
        &self,
        pending: PendingSubscriptionSink,
        kind: String,
        params: Option<serde_json::Value>,
    ) -> SubscriptionResult {
        validate_subscription_kind(&kind)?;
        let log_filter = if kind == "logs" {
            let current_slot = self
                .shared
                .current_slot
                .load(std::sync::atomic::Ordering::Relaxed);
            Some(parse_eth_log_filter(
                params.as_ref().unwrap_or(&serde_json::Value::Null),
                current_slot,
                &|| self.shared.block_store.read().latest_hard_finalized_slot(),
            )?)
        } else {
            None
        };

        let sink = pending.accept().await?;
        let mut rx = self.shared.eth_events.subscribe();

        tokio::spawn(async move {
            let sink = sink;
            loop {
                let item = match rx.recv().await {
                    Ok(EthEvent::NewHead(head)) if kind == "newHeads" => Some(head),
                    Ok(EthEvent::PendingTx(tx_hash)) if kind == "newPendingTransactions" => {
                        Some(serde_json::Value::String(tx_hash))
                    }
                    Ok(EthEvent::Log(log)) if kind == "logs" => log_filter
                        .as_ref()
                        .filter(|filter| log_matches_filter(&log, filter))
                        .map(|_| serde_json::to_value(log).unwrap_or(serde_json::Value::Null)),
                    Ok(_) => None,
                    Err(_) => break,
                };

                let Some(item) = item else {
                    continue;
                };
                let Ok(message) = SubscriptionMessage::from_json(&item) else {
                    continue;
                };
                if sink.send(message).await.is_err() {
                    break;
                }
            }
        });

        Ok(())
    }

    fn debug_trace_transaction(
        &self,
        tx_hash: String,
        _options: Option<serde_json::Value>,
    ) -> RpcResult<serde_json::Value> {
        let (receipt, tx, slot, _block_hash) = lookup_evm_transaction(&self.shared, &tx_hash)?;
        let decoded = decoded_evm_tx(&tx).ok_or_else(|| {
            RpcError::InvalidParameter("transaction is not an EVM transaction".into())
        })?;

        Ok(serde_json::json!({
            "gas": format!("0x{:x}", receipt.gas_used.unwrap_or(0)),
            "failed": !receipt.status,
            "returnValue": "",
            "structLogs": [],
            "from": format!("0x{}", hex::encode(decoded.parsed.signer)),
            "to": (!decoded.is_create).then(|| format!("0x{}", hex::encode(decoded.to))),
            "type": format!("0x{:x}", decoded.tx_type),
            "blockNumber": format!("0x{:x}", slot),
            "stateChanges": receipt.state_changes,
            "logs": receipt.evm_logs,
        }))
    }

    fn trace_transaction(&self, tx_hash: String) -> RpcResult<Vec<serde_json::Value>> {
        let (receipt, tx, slot, block_hash) = lookup_evm_transaction(&self.shared, &tx_hash)?;
        let decoded = decoded_evm_tx(&tx).ok_or_else(|| {
            RpcError::InvalidParameter("transaction is not an EVM transaction".into())
        })?;

        Ok(vec![serde_json::json!({
            "type": "call",
            "action": {
                "from": format!("0x{}", hex::encode(decoded.parsed.signer)),
                "to": (!decoded.is_create).then(|| format!("0x{}", hex::encode(decoded.to))),
                "gas": format!("0x{:x}", decoded.gas_limit),
                "value": format!("0x{:x}", decoded.value),
                "input": format!("0x{}", hex::encode(decoded.data)),
                "callType": if decoded.is_create { serde_json::Value::Null } else { serde_json::Value::String("call".into()) },
            },
            "result": {
                "gasUsed": format!("0x{:x}", receipt.gas_used.unwrap_or(0)),
                "address": receipt.contract_address.as_ref().map(|addr| format!("0x{}", addr)),
                "output": "0x",
            },
            "error": receipt.error,
            "traceAddress": Vec::<u32>::new(),
            "subtraces": 0,
            "transactionHash": format!("0x{}", tx_hash.strip_prefix("0x").unwrap_or(&tx_hash)),
            "transactionPosition": format!("0x{:x}", receipt.transaction_index),
            "blockHash": format!("0x{}", hex::encode(block_hash)),
            "blockNumber": format!("0x{:x}", slot),
        })])
    }
}

// ── Helpers ──

#[derive(Clone)]
struct ParsedEthCall {
    from: [u8; 20],
    tx_kind: TxKind,
    value: U256,
    gas: Option<u64>,
    data: Bytes,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct EthLogFilter {
    block_hash: Option<String>,
    from_block: Option<u64>,
    to_block: Option<u64>,
    addresses: Option<Vec<String>>,
    topics: Vec<Option<Vec<String>>>,
}

#[derive(Debug, Clone)]
pub(crate) enum EthEvent {
    NewHead(serde_json::Value),
    PendingTx(String),
    Log(EthLog),
}

#[derive(Debug, Clone)]
enum InstalledFilter {
    Blocks {
        cursor: u64,
    },
    PendingTx {
        cursor: u64,
    },
    Logs {
        cursor: u64,
        filter: EthLogFilter,
    },
}

#[derive(Default)]
struct FilterState {
    next_id: u64,
    block_hashes: VecDeque<String>,
    block_hashes_base: u64,
    pending_txs: VecDeque<String>,
    pending_txs_base: u64,
    logs: VecDeque<EthLog>,
    logs_base: u64,
    filters: std::collections::HashMap<u64, InstalledFilter>,
    /// Last install/poll time per filter; idle filters are evicted on install.
    filter_last_used: std::collections::HashMap<u64, std::time::Instant>,
    /// Client address (IPv6 by /64) that installed each filter.
    filter_owner: std::collections::HashMap<u64, std::net::IpAddr>,
}

/// A filter not polled for this long is dropped when a new one is installed.
const FILTER_IDLE_TTL: std::time::Duration = std::time::Duration::from_secs(300);
/// Installed filters one client address may hold, so one client cannot take
/// every slot of the global cap.
const MAX_FILTERS_PER_CLIENT: usize = 64;

pub struct EthEventHub {
    sender: broadcast::Sender<EthEvent>,
    state: RwLock<FilterState>,
    max_events: usize,
    max_filters: usize,
}

impl EthEventHub {
    pub fn new(max_events: usize) -> Self {
        Self::with_limits(max_events, 1024)
    }

    pub fn with_limits(max_events: usize, max_filters: usize) -> Self {
        let (sender, _) = broadcast::channel(512);
        Self {
            sender,
            state: RwLock::new(FilterState::default()),
            max_events,
            max_filters: max_filters.max(1),
        }
    }

    pub(crate) fn subscribe(&self) -> broadcast::Receiver<EthEvent> {
        self.sender.subscribe()
    }

    fn allocate_filter_id(&self, state: &mut FilterState) -> Result<u64, RpcError> {
        let now = std::time::Instant::now();
        let last_used = std::mem::take(&mut state.filter_last_used);
        state.filters.retain(|id, _| {
            last_used
                .get(id)
                .is_some_and(|used| now.duration_since(*used) < FILTER_IDLE_TTL)
        });
        state.filter_last_used = last_used;
        let filters = &state.filters;
        state.filter_last_used.retain(|id, _| filters.contains_key(id));
        state.filter_owner.retain(|id, _| filters.contains_key(id));
        if state.filters.len() >= self.max_filters {
            return Err(RpcError::InvalidParameter(format!(
                "too many installed filters (max {})",
                self.max_filters
            )));
        }
        let owner = crate::server::ip_bucket_key(
            crate::client_ip::current()
                .unwrap_or(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
        );
        if state.filter_owner.values().filter(|o| **o == owner).count() >= MAX_FILTERS_PER_CLIENT {
            return Err(RpcError::InvalidParameter(format!(
                "too many installed filters for this client (max {MAX_FILTERS_PER_CLIENT})"
            )));
        }
        // Unguessable ids: a caller cannot poll or uninstall another client's filter.
        let mut filter_id: u64 = rand::random();
        while filter_id == 0 || state.filters.contains_key(&filter_id) {
            filter_id = rand::random();
        }
        state.next_id = filter_id;
        state.filter_last_used.insert(filter_id, now);
        state.filter_owner.insert(filter_id, owner);
        Ok(filter_id)
    }

    pub fn install_block_filter(&self) -> Result<String, RpcError> {
        let mut state = self.state.write();
        let filter_id = self.allocate_filter_id(&mut state)?;
        let cursor = state.block_hashes_base + state.block_hashes.len() as u64;
        state
            .filters
            .insert(filter_id, InstalledFilter::Blocks { cursor });
        Ok(format!("0x{:x}", filter_id))
    }

    pub fn install_pending_tx_filter(&self) -> Result<String, RpcError> {
        let mut state = self.state.write();
        let filter_id = self.allocate_filter_id(&mut state)?;
        let cursor = state.pending_txs_base + state.pending_txs.len() as u64;
        state
            .filters
            .insert(filter_id, InstalledFilter::PendingTx { cursor });
        Ok(format!("0x{:x}", filter_id))
    }

    pub(crate) fn install_log_filter(&self, filter: EthLogFilter) -> Result<String, RpcError> {
        let mut state = self.state.write();
        let filter_id = self.allocate_filter_id(&mut state)?;
        let cursor = state.logs_base + state.logs.len() as u64;
        state.filters.insert(
            filter_id,
            InstalledFilter::Logs {
                cursor,
                filter,
            },
        );
        Ok(format!("0x{:x}", filter_id))
    }

    pub fn uninstall_filter(&self, filter_id: &str) -> bool {
        parse_filter_id(filter_id)
            .ok()
            .and_then(|filter_id| self.state.write().filters.remove(&filter_id))
            .is_some()
    }

    pub fn get_filter_changes(&self, filter_id: &str) -> Result<serde_json::Value, RpcError> {
        let filter_id = parse_filter_id(filter_id)?;
        let mut state = self.state.write();
        let Some(snapshot) = state.filters.get(&filter_id).cloned() else {
            return Err(RpcError::InvalidParameter("unknown filter id".into()));
        };
        let (cursor, base) = match &snapshot {
            InstalledFilter::Blocks { cursor } => (*cursor, state.block_hashes_base),
            InstalledFilter::PendingTx { cursor } => (*cursor, state.pending_txs_base),
            InstalledFilter::Logs { cursor, .. } => (*cursor, state.logs_base),
        };
        if cursor < base {
            // Events this filter had not read were dropped from the buffer. Returning the
            // rest would hide the gap, so the filter is removed and the caller is told.
            state.filters.remove(&filter_id);
            state.filter_last_used.remove(&filter_id);
            return Err(RpcError::InvalidParameter(
                "filter fell behind the event buffer and was removed; install a new filter and read missed blocks or logs by block range".into(),
            ));
        }
        state
            .filter_last_used
            .insert(filter_id, std::time::Instant::now());
        let result = match &snapshot {
            InstalledFilter::Blocks { cursor } => {
                let start = cursor.saturating_sub(state.block_hashes_base) as usize;
                let values = state
                    .block_hashes
                    .iter()
                    .skip(start.min(state.block_hashes.len()))
                    .cloned()
                    .map(serde_json::Value::String)
                    .collect::<Vec<_>>();
                serde_json::Value::Array(values)
            }
            InstalledFilter::PendingTx { cursor } => {
                let start = cursor.saturating_sub(state.pending_txs_base) as usize;
                let values = state
                    .pending_txs
                    .iter()
                    .skip(start.min(state.pending_txs.len()))
                    .cloned()
                    .map(serde_json::Value::String)
                    .collect::<Vec<_>>();
                serde_json::Value::Array(values)
            }
            InstalledFilter::Logs { cursor, filter, .. } => {
                let start = cursor.saturating_sub(state.logs_base) as usize;
                let values = state
                    .logs
                    .iter()
                    .skip(start.min(state.logs.len()))
                    .filter(|log| log_matches_filter(log, filter))
                    .cloned()
                    .map(serde_json::to_value)
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|e| RpcError::ServerError(format!("failed to encode log: {e}")))?;
                serde_json::Value::Array(values)
            }
        };
        let next_block_cursor = state.block_hashes_base + state.block_hashes.len() as u64;
        let next_pending_cursor = state.pending_txs_base + state.pending_txs.len() as u64;
        let next_logs_cursor = state.logs_base + state.logs.len() as u64;
        if let Some(filter) = state.filters.get_mut(&filter_id) {
            match filter {
                InstalledFilter::Blocks { cursor } => {
                    *cursor = next_block_cursor;
                }
                InstalledFilter::PendingTx { cursor } => {
                    *cursor = next_pending_cursor;
                }
                InstalledFilter::Logs { cursor, .. } => {
                    *cursor = next_logs_cursor;
                }
            }
        }
        Ok(result)
    }

    /// The criteria of an installed log filter, for eth_getFilterLogs.
    pub(crate) fn log_filter(&self, filter_id: &str) -> Result<EthLogFilter, RpcError> {
        let filter_id = parse_filter_id(filter_id)?;
        match self.state.read().filters.get(&filter_id) {
            Some(InstalledFilter::Logs { filter, .. }) => Ok(filter.clone()),
            Some(_) => Err(RpcError::InvalidParameter(
                "filter id is not a log filter".into(),
            )),
            None => Err(RpcError::InvalidParameter("unknown filter id".into())),
        }
    }

    pub fn publish_new_head(&self, head: serde_json::Value) {
        let hash = head
            .get("hash")
            .and_then(serde_json::Value::as_str)
            .map(str::to_string);
        if let Some(hash) = hash {
            let mut state = self.state.write();
            state.block_hashes.push_back(hash);
            while state.block_hashes.len() > self.max_events {
                state.block_hashes.pop_front();
                state.block_hashes_base += 1;
            }
        }
        let _ = self.sender.send(EthEvent::NewHead(head));
    }

    pub fn publish_pending_tx(&self, tx_hash: String) {
        {
            let mut state = self.state.write();
            state.pending_txs.push_back(tx_hash.clone());
            while state.pending_txs.len() > self.max_events {
                state.pending_txs.pop_front();
                state.pending_txs_base += 1;
            }
        }
        let _ = self.sender.send(EthEvent::PendingTx(tx_hash));
    }

    pub fn publish_logs<I>(&self, logs: I)
    where
        I: IntoIterator<Item = EthLog>,
    {
        let mut state = self.state.write();
        for log in logs {
            state.logs.push_back(log.clone());
            while state.logs.len() > self.max_events {
                state.logs.pop_front();
                state.logs_base += 1;
            }
            let _ = self.sender.send(EthEvent::Log(log));
        }
    }

    pub fn publish_removed_logs<I>(&self, logs: I)
    where
        I: IntoIterator<Item = EthLog>,
    {
        self.publish_logs(logs.into_iter().map(|mut log| {
            log.removed = true;
            log
        }));
    }
}

fn parse_filter_id(filter_id: &str) -> Result<u64, RpcError> {
    let filter_id = filter_id.strip_prefix("0x").unwrap_or(filter_id);
    u64::from_str_radix(filter_id, 16)
        .map_err(|e| RpcError::InvalidParameter(format!("invalid filter id: {e}")))
}

fn validate_subscription_kind(kind: &str) -> Result<(), RpcError> {
    match kind {
        "newHeads" | "newPendingTransactions" | "logs" => Ok(()),
        _ => Err(RpcError::InvalidParameter(format!(
            "unsupported subscription kind: {kind}"
        ))),
    }
}

fn parse_eth_call_object(call_object: &serde_json::Value) -> Result<ParsedEthCall, RpcError> {
    let from = call_object
        .get("from")
        .and_then(serde_json::Value::as_str)
        .map(parse_eth_address)
        .transpose()?
        .unwrap_or([0u8; 20]);
    let to = call_object
        .get("to")
        .and_then(serde_json::Value::as_str)
        .map(parse_eth_address)
        .transpose()?;
    let value = call_object
        .get("value")
        .and_then(serde_json::Value::as_str)
        .map(parse_hex_u256)
        .transpose()?
        .unwrap_or(U256::ZERO);
    let gas = call_object
        .get("gas")
        .and_then(serde_json::Value::as_str)
        .map(parse_hex_u64)
        .transpose()?;
    // Ethereum clients send the call data as `input`, some also as `data`; as in geth, both
    // must then be equal.
    let field = |name: &str| {
        call_object
            .get(name)
            .and_then(serde_json::Value::as_str)
            .map(parse_hex_bytes)
            .transpose()
    };
    let data = match (field("input")?, field("data")?) {
        (Some(input), Some(data)) if input != data => {
            return Err(RpcError::InvalidParameter(
                "both \"data\" and \"input\" are set and not equal; use \"input\" to pass the call data".into(),
            ))
        }
        (Some(input), _) => input,
        (None, data) => data.unwrap_or_default(),
    };

    Ok(ParsedEthCall {
        from,
        tx_kind: match to {
            Some(addr) => TxKind::Call(Address::from(addr)),
            None => TxKind::Create,
        },
        value,
        gas,
        data: Bytes::from(data),
    })
}

#[cfg(test)]
fn execute_eth_call(
    state: &ace_model::sharded_state::ShardedState,
    call: ParsedEthCall,
) -> Result<ExecutionResult, RpcError> {
    execute_eth_call_on_chain(state, call, 1, 0, 0, true)
}

/// Gas limit a call without its own `gas` is run with (the block gas limit).
const CALL_GAS_CAP: u64 = 30_000_000;

/// The gas limit a call needs: the smallest that succeeds. `gas_used` is counted after the refund for clearing storage,
/// while a transaction must be given what it spends before the refund, plus what the 63/64 rule and the SSTORE
/// stipend check hold back; so, as geth does, search for the smallest limit that succeeds.
fn estimate_gas_on_chain(
    state: &ace_model::sharded_state::ShardedState,
    call: ParsedEthCall,
    chain_id: u64,
    block_number: u64,
    block_time_ms: u64,
    rules_2026_11_20: bool,
) -> Result<u64, RpcError> {
    let cap = call.gas.unwrap_or(CALL_GAS_CAP);
    let run = |gas: u64| {
        execute_eth_call_on_chain(
            state,
            ParsedEthCall { gas: Some(gas), ..call.clone() },
            chain_id,
            block_number,
            block_time_ms,
            rules_2026_11_20,
        )
    };
    let (used, refunded) = match run(cap)? {
        ExecutionResult::Success { gas_used, gas_refunded, .. } => (gas_used, gas_refunded),
        ExecutionResult::Revert { output, .. } => return Err(RpcError::ExecutionReverted(output.to_vec())),
        ExecutionResult::Halt { reason, .. } => {
            return Err(RpcError::InvalidParameter(format!("eth_estimateGas halted: {reason:?}")))
        }
    };
    let succeeds = |gas: u64| matches!(run(gas), Ok(ExecutionResult::Success { .. }));
    // Most calls succeed with what they spend before the refund; the search then only covers that gap.
    let mut high = used.saturating_add(refunded).min(cap);
    if !succeeds(high) {
        high = cap;
    }
    let mut low = used.saturating_sub(1);
    while low + 1 < high {
        let mid = low + (high - low) / 2;
        if succeeds(mid) {
            high = mid;
        } else {
            low = mid;
        }
    }
    Ok(high)
}

/// `block_number` and `block_time_ms`: the height and header timestamp of the block the call runs on (the latest
/// one), what contracts see as `block.number` and `block.timestamp`.
fn execute_eth_call_on_chain(
    state: &ace_model::sharded_state::ShardedState,
    call: ParsedEthCall,
    chain_id: u64,
    block_number: u64,
    block_time_ms: u64,
    rules_2026_11_20: bool,
) -> Result<ExecutionResult, RpcError> {
    if let Some(result) = maybe_execute_runtime_erc20_call(state, &call, rules_2026_11_20)? {
        return Ok(result);
    }

    let units = NativeUnits::new(AddressNamespace::Evm, rules_2026_11_20);
    let shard = state.default_shard();
    let db = AceStateDb::new(shard, units);
    let tx_sender = resolve_eth_owner_account_id(state, &call.from);
    let erc20 = RuntimeErc20Inspector::new(shard, AddressNamespace::Evm, rules_2026_11_20, tx_sender);

    let mut evm = Evm::builder()
        .with_db(db)
        .with_external_context(erc20)
        .with_spec_id(SpecId::CANCUN)
        .append_handler_register(inspector_handle_register)
        // The ACE precompiles executed transactions register, so calls to them simulate identically.
        .append_handler_register_box(Box::new(|handler| {
            let prev = handler.pre_execution.load_precompiles();
            handler.pre_execution.load_precompiles = Arc::new(move || {
                let mut precompiles = prev.clone();
                precompiles.extend(revm_precompiles());
                precompiles
            });
        }))
        // Same CHAINID as executed transactions, so EIP-712 domains simulate identically.
        .modify_cfg_env(|cfg| {
            cfg.chain_id = chain_id;
            // As on every EVM node, eth_call/estimateGas may name a contract as `from`; relayers may
            // dry-run a batch executor contract with msg.sender = that contract. Executed transactions keep EIP-3607.
            cfg.disable_eip3607 = true;
        })
        .modify_tx_env(|tx_env| {
            tx_env.caller = Address::from(call.from);
            tx_env.transact_to = call.tx_kind;
            tx_env.value = call.value;
            tx_env.gas_limit = call.gas.unwrap_or(CALL_GAS_CAP);
            tx_env.gas_price = U256::ZERO;
            tx_env.data = call.data;
            tx_env.nonce = None;
        })
        .modify_block_env(|blk| {
            blk.gas_limit = U256::from(30_000_000u64);
            blk.basefee = U256::ZERO;
            blk.number = U256::from(block_number);
            blk.timestamp = U256::from(block_time_ms / 1000);
        })
        .build();

    let outcome = evm
        .transact()
        .map_err(|e| RpcError::InvalidParameter(format!("EVM execution failed: {e:?}")))?;
    // An executed transaction fails when a balance it leaves is not a whole number of base units; a
    // simulation reports the same failure.
    for account in outcome.state.values() {
        units
            .to_base_units(account.info.balance)
            .map_err(|e| RpcError::InvalidParameter(format!("EVM execution failed: {e}")))?;
    }
    Ok(outcome.result)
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

fn maybe_execute_runtime_erc20_call(
    state: &ace_model::sharded_state::ShardedState,
    call: &ParsedEthCall,
    rules_2026_11_20: bool,
) -> Result<Option<ExecutionResult>, RpcError> {
    let TxKind::Call(target) = call.tx_kind else {
        return Ok(None);
    };
    let target_bytes = target.0 .0;
    let Some((ledger_state, mint)) = runtime_erc20_ledger_state(state, &target_bytes) else {
        return Ok(None);
    };
    if call.value != U256::ZERO {
        return Ok(Some(ExecutionResult::Revert {
            gas_used: 25_000,
            output: b"runtime ERC-20 calls do not accept native value"
                .to_vec()
                .into(),
        }));
    }
    let selector = call.data.get(0..4).unwrap_or(&[]);
    // Execution fails a call whose gas limit is below the fixed cost; simulate the same.
    if let Some(gas) = call
        .gas
        .filter(|gas| rules_2026_11_20 && *gas < runtime_erc20_estimate_gas(selector, u64::MAX))
    {
        return Ok(Some(ExecutionResult::Halt {
            reason: HaltReason::OutOfGas(OutOfGasError::Basic),
            gas_used: gas,
        }));
    }
    let from_owner = resolve_eth_owner_account_id(state, &call.from);
    let output = match selector {
        s if s == ERC20_TRANSFER_SELECTOR => {
            let recipient = abi_decode_address(call.data.get(4..36).unwrap_or(&[]))?;
            let amount = abi_decode_u64(call.data.get(36..68).unwrap_or(&[]))?;
            let recipient_owner = resolve_eth_owner_account_id(state, &recipient);
            if token_runtime::balance_of(ledger_state, &mint, &from_owner) < amount {
                return Ok(Some(ExecutionResult::Revert {
                    gas_used: 50_000,
                    output: b"insufficient token balance".to_vec().into(),
                }));
            }
            let _ = recipient_owner;
            abi_encode_bool(true)
        }
        s if s == ERC20_APPROVE_SELECTOR => {
            let _spender = abi_decode_address(call.data.get(4..36).unwrap_or(&[]))?;
            let _amount = abi_decode_u64(call.data.get(36..68).unwrap_or(&[]))?;
            abi_encode_bool(true)
        }
        s if s == ERC20_TRANSFER_FROM_SELECTOR => {
            let owner = abi_decode_address(call.data.get(4..36).unwrap_or(&[]))?;
            let recipient = abi_decode_address(call.data.get(36..68).unwrap_or(&[]))?;
            let amount = abi_decode_u64(call.data.get(68..100).unwrap_or(&[]))?;
            let owner_account = resolve_eth_owner_account_id(state, &owner);
            let spender_account = resolve_eth_owner_account_id(state, &call.from);
            let _recipient_account = resolve_eth_owner_account_id(state, &recipient);
            if token_runtime::allowance_of(ledger_state, &mint, &owner_account, &spender_account)
                < amount
            {
                return Ok(Some(ExecutionResult::Revert {
                    gas_used: 60_000,
                    output: b"allowance too low".to_vec().into(),
                }));
            }
            if token_runtime::balance_of(ledger_state, &mint, &owner_account) < amount {
                return Ok(Some(ExecutionResult::Revert {
                    gas_used: 60_000,
                    output: b"insufficient token balance".to_vec().into(),
                }));
            }
            abi_encode_bool(true)
        }
        s if s == ERC20_BALANCE_OF_SELECTOR => {
            let owner = abi_decode_address(call.data.get(4..36).unwrap_or(&[]))?;
            let owner_account = resolve_eth_owner_account_id(state, &owner);
            abi_encode_u64(token_runtime::balance_of(
                ledger_state,
                &mint,
                &owner_account,
            ))
        }
        s if s == ERC20_ALLOWANCE_SELECTOR => {
            let owner = abi_decode_address(call.data.get(4..36).unwrap_or(&[]))?;
            let spender = abi_decode_address(call.data.get(36..68).unwrap_or(&[]))?;
            let owner_account = resolve_eth_owner_account_id(state, &owner);
            let spender_account = resolve_eth_owner_account_id(state, &spender);
            abi_encode_u64(token_runtime::allowance_of(
                ledger_state,
                &mint,
                &owner_account,
                &spender_account,
            ))
        }
        s if s == ERC20_TOTAL_SUPPLY_SELECTOR => {
            let meta = token_runtime::get_mint_meta(ledger_state, &mint).ok_or_else(|| {
                RpcError::InvalidParameter("runtime ERC-20 mint does not exist".into())
            })?;
            abi_encode_u64(meta.supply)
        }
        s if s == ERC20_DECIMALS_SELECTOR => {
            let meta = token_runtime::get_mint_meta(ledger_state, &mint).ok_or_else(|| {
                RpcError::InvalidParameter("runtime ERC-20 mint does not exist".into())
            })?;
            abi_encode_u8(meta.decimals)
        }
        s if s == ERC20_NAME_SELECTOR => {
            let value = token_runtime::get_token_metadata(ledger_state, &mint)
                .map(|metadata| metadata.name)
                .unwrap_or_default();
            abi_encode_string(&value)
        }
        s if s == ERC20_SYMBOL_SELECTOR => {
            let value = token_runtime::get_token_metadata(ledger_state, &mint)
                .map(|metadata| metadata.symbol)
                .unwrap_or_default();
            abi_encode_string(&value)
        }
        _ => {
            return Ok(Some(ExecutionResult::Revert {
                gas_used: 25_000,
                output: b"unsupported runtime ERC-20 selector".to_vec().into(),
            }))
        }
    };

    Ok(Some(ExecutionResult::Success {
        reason: SuccessReason::Return,
        gas_used: runtime_erc20_estimate_gas(selector, call.gas.unwrap_or(30_000_000)),
        gas_refunded: 0,
        logs: vec![],
        output: Output::Call(Bytes::from(output)),
    }))
}

fn runtime_erc20_stub_code() -> &'static [u8] {
    ace_n_vm::evm::runtime_erc20::RUNTIME_ERC20_STUB
}

fn runtime_erc20_estimate_gas(selector: &[u8], gas_limit: u64) -> u64 {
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

fn abi_decode_address(word: &[u8]) -> Result<[u8; 20], RpcError> {
    if word.len() != 32 {
        return Err(RpcError::InvalidParameter(
            "invalid ABI address word".into(),
        ));
    }
    let mut out = [0u8; 20];
    out.copy_from_slice(&word[12..32]);
    Ok(out)
}

fn abi_decode_u64(word: &[u8]) -> Result<u64, RpcError> {
    if word.len() != 32 {
        return Err(RpcError::InvalidParameter(
            "invalid ABI uint256 word".into(),
        ));
    }
    if word[..24].iter().any(|byte| *byte != 0) {
        return Err(RpcError::InvalidParameter(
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

fn eth_display_tx_hash(tx: &Transaction) -> String {
    if let Some(raw_chain) = &tx.raw_chain {
        if raw_chain.kind == RawChainKind::Evm {
            return format!("0x{}", hex::encode(evm_tx_hash(&raw_chain.raw_bytes)));
        }
    }
    format!("0x{}", hex::encode(tx.tx_hash()))
}

fn decoded_evm_tx(tx: &Transaction) -> Option<EvmDecoded> {
    tx.raw_chain.as_ref().and_then(|raw_chain| {
        (raw_chain.kind == RawChainKind::Evm)
            .then(|| decode_evm_auto(&raw_chain.raw_bytes).ok())
            .flatten()
    })
}

pub fn maybe_publish_pending_evm_tx(events: &EthEventHub, tx: &Transaction) {
    if decoded_evm_tx(tx).is_some() {
        events.publish_pending_tx(eth_display_tx_hash(tx));
    }
}

pub fn publish_eth_block_events(
    events: &EthEventHub,
    block: &ace_runtime::types::block::Block,
    receipts: &[crate::types::RpcTransactionReceipt],
    chain_id: u32,
) {
    events.publish_new_head(build_eth_head_value(block, receipts, chain_id));
    events.publish_logs(
        receipts
            .iter()
            .flat_map(|receipt| receipt.evm_logs.iter().cloned()),
    );
}

fn build_eth_transaction_value(
    tx: &Transaction,
    block_hash: Option<[u8; 32]>,
    block_number: Option<u64>,
    index: Option<u32>,
) -> serde_json::Value {
    if let Some(decoded) = decoded_evm_tx(tx) {
        let hash = eth_display_tx_hash(tx);
        let from = format!("0x{}", hex::encode(decoded.parsed.signer));
        let to = (!decoded.is_create).then(|| format!("0x{}", hex::encode(decoded.to)));
        let mut value = serde_json::Map::new();
        value.insert("hash".into(), serde_json::Value::String(hash));
        value.insert(
            "nonce".into(),
            serde_json::Value::String(format!("0x{:x}", decoded.nonce)),
        );
        value.insert(
            "blockHash".into(),
            block_hash
                .map(|hash| serde_json::Value::String(format!("0x{}", hex::encode(hash))))
                .unwrap_or(serde_json::Value::Null),
        );
        value.insert(
            "blockNumber".into(),
            block_number
                .map(|slot| serde_json::Value::String(format!("0x{:x}", slot)))
                .unwrap_or(serde_json::Value::Null),
        );
        value.insert(
            "transactionIndex".into(),
            index
                .map(|idx| serde_json::Value::String(format!("0x{:x}", idx)))
                .unwrap_or(serde_json::Value::Null),
        );
        value.insert("from".into(), serde_json::Value::String(from));
        value.insert(
            "to".into(),
            to.map(serde_json::Value::String)
                .unwrap_or(serde_json::Value::Null),
        );
        value.insert(
            "value".into(),
            serde_json::Value::String(format!("0x{:x}", decoded.value)),
        );
        value.insert(
            "gas".into(),
            serde_json::Value::String(format!("0x{:x}", decoded.gas_limit)),
        );
        value.insert(
            "gasPrice".into(),
            serde_json::Value::String(format!("0x{:x}", decoded.gas_price)),
        );
        value.insert(
            "input".into(),
            serde_json::Value::String(format!("0x{}", hex::encode(decoded.data))),
        );
        value.insert(
            "type".into(),
            serde_json::Value::String(format!("0x{:x}", decoded.tx_type)),
        );
        value.insert(
            "chainId".into(),
            serde_json::Value::String(format!("0x{:x}", decoded.parsed.chain_id)),
        );
        value.insert(
            "v".into(),
            serde_json::Value::String(format!("0x{:x}", decoded.signature_v)),
        );
        value.insert(
            "r".into(),
            serde_json::Value::String(format!("0x{}", hex::encode(decoded.signature_r))),
        );
        value.insert(
            "s".into(),
            serde_json::Value::String(format!("0x{}", hex::encode(decoded.signature_s))),
        );
        if let Some(max_fee_per_gas) = decoded.max_fee_per_gas {
            value.insert(
                "maxFeePerGas".into(),
                serde_json::Value::String(format!("0x{:x}", max_fee_per_gas)),
            );
        }
        if let Some(max_priority_fee_per_gas) = decoded.max_priority_fee_per_gas {
            value.insert(
                "maxPriorityFeePerGas".into(),
                serde_json::Value::String(format!("0x{:x}", max_priority_fee_per_gas)),
            );
        }
        if let Some(access_list) = decoded.access_list {
            value.insert("accessList".into(), access_list);
        }
        if let Some(max_fee_per_blob_gas) = decoded.max_fee_per_blob_gas {
            value.insert(
                "maxFeePerBlobGas".into(),
                serde_json::Value::String(format!("0x{:x}", max_fee_per_blob_gas)),
            );
        }
        if let Some(blob_versioned_hashes) = decoded.blob_versioned_hashes {
            value.insert(
                "blobVersionedHashes".into(),
                serde_json::Value::Array(
                    blob_versioned_hashes
                        .into_iter()
                        .map(|hash| serde_json::Value::String(format!("0x{}", hex::encode(hash))))
                        .collect(),
                ),
            );
        }
        if let Some(authorization_list) = decoded.authorization_list {
            value.insert("authorizationList".into(), authorization_list);
        }
        return serde_json::Value::Object(value);
    }

    let sender_hex = hex::encode(tx.attestation.idcom);
    // VA-DAR SA2 mint envelopes are passphrase-sealed mnemonics. Native ACE
    // RPC refuses them without a DiscoveryID; do not re-publish the ciphertext
    // through the eth compatibility `input` field.
    let input = if ace_n_vm::svm::programs::is_vadar_sa2_mint_payload(&tx.payload) {
        "0x".to_string()
    } else {
        format!("0x{}", hex::encode(&tx.payload))
    };
    serde_json::json!({
        "hash": format!("0x{}", hex::encode(tx.tx_hash())),
        "nonce": "0x0",
        "blockHash": block_hash.map(|hash| format!("0x{}", hex::encode(hash))),
        "blockNumber": block_number.map(|slot| format!("0x{:x}", slot)),
        "transactionIndex": index.map(|idx| format!("0x{:x}", idx)),
        "from": format!("0x{}", &sender_hex[..40]),
        "to": serde_json::Value::Null,
        "value": "0x0",
        "gas": "0x1e8480",
        "gasPrice": "0x0",
        "input": input,
        "type": "0x0",
        "v": "0x0",
        "r": "0x0",
        "s": "0x0",
    })
}

/// An EVM contract call `0x10 ‖ to ‖ value (u64 LE) ‖ gas_limit (u64 LE) ‖ data`,
/// the canonical payload of a decrypted inner EVM call.
struct InnerEvmCall {
    to: [u8; 20],
    value: u64,
    gas_limit: u64,
    data: Vec<u8>,
}

/// The EVM contract call an inner transaction ran as; `None` for an inner
/// payload of another kind (a native transfer or an atomic batch).
fn inner_evm_call(inner: &RpcEncryptedInner) -> Option<InnerEvmCall> {
    let payload = hex::decode(&inner.payload).ok()?;
    if payload.first() != Some(&0x10) || payload.len() < 37 {
        return None;
    }
    Some(InnerEvmCall {
        to: payload[1..21].try_into().ok()?,
        value: u64::from_le_bytes(payload[21..29].try_into().ok()?),
        gas_limit: u64::from_le_bytes(payload[29..37].try_into().ok()?),
        data: payload[37..].to_vec(),
    })
}

/// A decrypted inner transaction in the eth_getTransactionByHash format, from
/// its receipt: hash `env_hash`, sent by the payer's EVM
/// address with the envelope nonce, gas price zero (the fee was paid at
/// inclusion), no signature (`v = r = s = 0`) and `aceEncrypted: true`. An
/// inner payload that is not an EVM call has no `to`, value and gas zero, and
/// the payload as `input`.
fn build_encrypted_tx_value(
    receipt: &RpcTransactionReceipt,
    inner: &RpcEncryptedInner,
    chain_id: u32,
) -> serde_json::Value {
    let call = inner_evm_call(inner);
    let slot = u32::try_from(receipt.block_slot).unwrap_or(u32::MAX);
    let units = NativeUnits::new(
        AddressNamespace::Evm,
        ace_runtime::config::rules_2026_11_20_active(&Domain::new(chain_id, slot)),
    );
    let (to, value, gas, input) = match &call {
        Some(call) => (
            serde_json::Value::String(format!("0x{}", hex::encode(call.to))),
            format!("0x{:x}", units.to_vm_amount(call.value)),
            call.gas_limit,
            hex::encode(&call.data),
        ),
        // A VA-DAR SA2 mint's sealed envelope is not re-published (see `build_eth_transaction_value`).
        None if inner.is_vadar_sa2_mint() => (serde_json::Value::Null, "0x0".to_string(), 0, String::new()),
        None => (serde_json::Value::Null, "0x0".to_string(), 0, inner.payload.clone()),
    };
    serde_json::json!({
        "hash": format!("0x{}", receipt.transaction_hash),
        "nonce": format!("0x{:x}", inner.nonce),
        "blockHash": format!("0x{}", receipt.block_hash),
        "blockNumber": format!("0x{:x}", receipt.block_slot),
        "transactionIndex": format!("0x{:x}", receipt.transaction_index),
        "from": format!("0x{}", inner.evm_from),
        "to": to,
        "value": value,
        "gas": format!("0x{:x}", gas),
        "gasPrice": "0x0",
        "input": format!("0x{input}"),
        "type": "0x0",
        "v": "0x0",
        "r": "0x0",
        "s": "0x0",
        "aceEncrypted": true,
    })
}

/// The receipt at position `index` of `block`, a decrypted inner transaction's
/// (`index` below [`decrypted_tx_count`]). A receipt this node does not hold
/// makes the block's history unavailable.
fn decrypted_receipt(
    block: &ace_runtime::types::block::Block,
    receipts: &TxReceiptStore,
    index: u32,
) -> Result<(RpcTransactionReceipt, RpcEncryptedInner), RpcError> {
    receipts
        .get_receipt(block.header.slot, index)
        .and_then(|receipt| {
            let inner = receipt.encrypted_inner.clone()?;
            Some((receipt, inner))
        })
        .ok_or_else(|| {
            RpcError::InvalidParameter(format!(
                "history of block {} is not available on this node (history floor: block {})",
                block.header.slot,
                receipts.history_floor()
            ))
        })
}

/// The decrypted inner transactions `block` executed, in execution order, as
/// its block response lists them: full objects from their receipts (its first
/// [`decrypted_tx_count`] receipts), or their `env_hash`es, which come from the
/// parent block's envelopes and the block's verdicts alone, so that a block
/// whose receipts were evicted still lists its hashes.
fn decrypted_tx_values<B: BlockStore + ?Sized>(
    store: &B,
    block: &ace_runtime::types::block::Block,
    receipts: &TxReceiptStore,
    full_txs: bool,
    chain_id: u32,
) -> Result<Vec<serde_json::Value>, RpcError> {
    if decrypted_tx_count(block) == 0 {
        return Ok(Vec::new());
    }
    if full_txs {
        return (0..decrypted_tx_count(block) as u32)
            .map(|index| {
                decrypted_receipt(block, receipts, index)
                    .map(|(receipt, inner)| build_encrypted_tx_value(&receipt, &inner, chain_id))
            })
            .collect();
    }
    let parent = store
        .read_block_by_hash(&block.header.parent_hash)
        .map_err(RpcError::ServerError)?
        .ok_or_else(|| {
            RpcError::InvalidParameter(format!(
                "history of block {} is not available on this node (its parent block is not stored)",
                block.header.slot
            ))
        })?;
    Ok(decrypted_tx_hashes(block, &parent)
        .into_iter()
        .map(|hash| serde_json::Value::String(format!("0x{}", hex::encode(hash))))
        .collect())
}

/// The transaction at position `index` of `block` in the eth_getTransactionByHash
/// format: a decrypted inner transaction, from its receipt, before the block's own
/// transactions.
fn transaction_value_at(
    block: &ace_runtime::types::block::Block,
    index: usize,
    receipts: &TxReceiptStore,
    chain_id: u32,
) -> Result<Option<serde_json::Value>, RpcError> {
    let Ok(index) = u32::try_from(index) else {
        return Ok(None);
    };
    if (index as usize) < decrypted_tx_count(block) {
        let (receipt, inner) = decrypted_receipt(block, receipts, index)?;
        return Ok(Some(build_encrypted_tx_value(&receipt, &inner, chain_id)));
    }
    Ok(own_transaction_at(block, index).map(|tx| {
        build_eth_transaction_value(tx, Some(block.hash()), Some(block.header.slot), Some(index))
    }))
}

fn build_eth_head_value(
    block: &ace_runtime::types::block::Block,
    receipts: &[crate::types::RpcTransactionReceipt],
    chain_id: u32,
) -> serde_json::Value {
    serde_json::json!({
        "number": format!("0x{:x}", block.header.slot),
        "hash": format!("0x{}", hex::encode(block.hash())),
        "parentHash": format!("0x{}", hex::encode(block.header.parent_hash)),
        "nonce": "0x0000000000000000",
        "sha3Uncles": "0x1dcc4de8dec75d7aab85b567b6ccd41ad312451b948a7413f0a142fd40d49347",
        "logsBloom": format!("0x{}", hex::encode(compute_logs_bloom(receipts))),
        "transactionsRoot": format!("0x{}", hex::encode(block.header.tx_merkle_root)),
        "stateRoot": format!("0x{}", hex::encode(block.header.state_root)),
        "receiptsRoot": format!("0x{}", hex::encode(compute_receipts_root(receipts))),
        "miner": format!("0x{}", &hex::encode(block.header.leader_idcom)[..40]),
        "difficulty": "0x0",
        "mixHash": format!("0x{}", "00".repeat(32)),
        "extraData": "0x",
        "gasLimit": "0x1c9c380",
        "gasUsed": format!(
            "0x{:x}",
            receipts.iter().map(|receipt| receipt.gas_used.unwrap_or(0)).sum::<u64>()
        ),
        "timestamp": format!("0x{:x}", block.header.timestamp / 1000),
        "baseFeePerGas": format!("0x{:x}", evm_gas_price_wei(chain_id, block.header.slot)),
    })
}

/// Block-level receipt values of an Ethereum block response.
#[derive(Debug, Clone, PartialEq, Eq)]
struct BlockReceiptSummary {
    gas_used: u64,
    logs_bloom: [u8; 256],
    receipts_root: [u8; 32],
}

impl BlockReceiptSummary {
    const ENCODED_LEN: usize = 8 + 256 + 32;

    fn from_receipts(receipts: &[crate::types::RpcTransactionReceipt]) -> Self {
        Self {
            gas_used: receipts
                .iter()
                .map(|receipt| receipt.gas_used.unwrap_or(0))
                .sum::<u64>(),
            logs_bloom: compute_logs_bloom(receipts),
            receipts_root: compute_receipts_root(receipts),
        }
    }

    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::ENCODED_LEN);
        out.extend_from_slice(&self.gas_used.to_be_bytes());
        out.extend_from_slice(&self.logs_bloom);
        out.extend_from_slice(&self.receipts_root);
        out
    }

    /// The summary recorded for the block at `slot`; stored bytes that do not decode are an error.
    fn decode(slot: u64, bytes: &[u8]) -> Result<Self, RpcError> {
        if bytes.len() != Self::ENCODED_LEN {
            return Err(RpcError::ServerError(format!(
                "the receipt summary of block {slot} has {} bytes, not {}",
                bytes.len(),
                Self::ENCODED_LEN
            )));
        }
        let mut gas_used = [0u8; 8];
        let mut logs_bloom = [0u8; 256];
        let mut receipts_root = [0u8; 32];
        gas_used.copy_from_slice(&bytes[..8]);
        logs_bloom.copy_from_slice(&bytes[8..264]);
        receipts_root.copy_from_slice(&bytes[264..]);
        Ok(Self {
            gas_used: u64::from_be_bytes(gas_used),
            logs_bloom,
            receipts_root,
        })
    }
}

/// Receipt summary of a block's complete receipts. The node stores it with
/// the block in one write when it applies the block
/// (`BlockStore::put_block_with_receipt_summary`), so the block response does
/// not change once the receipts are evicted.
pub fn encode_block_receipt_summary(receipts: &[crate::types::RpcTransactionReceipt]) -> Vec<u8> {
    BlockReceiptSummary::from_receipts(receipts).encode()
}

/// The summary recorded with the block. A block applied before summaries were
/// recorded has none and is summarized from the receipts still held. A block
/// below the history floor of the block store without a summary is the anchor
/// block of an installed snapshot (or a block below it), which was not executed
/// on this node and has no receipts here, so its history is reported as
/// unavailable instead of a summary of no receipts. A
/// summary that cannot be read is an error, not a reason to summarize again.
fn block_receipt_summary<B: BlockStore>(
    shared: &RpcState<B>,
    store: &B,
    slot: u64,
) -> Result<BlockReceiptSummary, RpcError> {
    if let Some(bytes) = store.get_receipt_summary(slot).map_err(RpcError::ServerError)? {
        return BlockReceiptSummary::decode(slot, &bytes);
    }
    let floor = store.history_floor().map_err(RpcError::ServerError)?;
    if slot < floor {
        return Err(RpcError::InvalidParameter(format!(
            "history of block {slot} is not available on this node (history floor: block {floor})"
        )));
    }
    Ok(BlockReceiptSummary::from_receipts(
        &shared.tx_receipt_store.read().get_receipts_for_slot(slot),
    ))
}

/// `block` in the Ethereum format. Its transactions list the decrypted inner
/// transactions it executed first, `decrypted` ([`decrypted_tx_values`]), then
/// its own transactions.
fn build_eth_block(
    block: &ace_runtime::types::block::Block,
    decrypted: Vec<serde_json::Value>,
    summary: &BlockReceiptSummary,
    full_txs: bool,
    chain_id: u32,
) -> EthBlock {
    let own_index = |i: usize| (decrypted.len() + i) as u32;
    let own: Vec<serde_json::Value> = if full_txs {
        block
            .transactions
            .iter()
            .enumerate()
            .map(|(i, tx)| {
                build_eth_transaction_value(
                    tx,
                    Some(block.hash()),
                    Some(block.header.slot),
                    Some(own_index(i)),
                )
            })
            .collect()
    } else {
        block
            .transactions
            .iter()
            .map(|tx| serde_json::Value::String(eth_display_tx_hash(tx)))
            .collect()
    };
    let transactions: Vec<serde_json::Value> = decrypted.into_iter().chain(own).collect();
    let size = 256 + transactions.len() * 244;

    EthBlock {
        number: format!("0x{:x}", block.header.slot),
        hash: format!("0x{}", hex::encode(block.hash())),
        parent_hash: format!("0x{}", hex::encode(block.header.parent_hash)),
        nonce: "0x0000000000000000".into(),
        sha3_uncles: "0x1dcc4de8dec75d7aab85b567b6ccd41ad312451b948a7413f0a142fd40d49347".into(),
        logs_bloom: format!("0x{}", hex::encode(summary.logs_bloom)),
        transactions_root: format!("0x{}", hex::encode(block.header.tx_merkle_root)),
        state_root: format!("0x{}", hex::encode(block.header.state_root)),
        receipts_root: format!("0x{}", hex::encode(summary.receipts_root)),
        miner: format!("0x{}", &hex::encode(block.header.leader_idcom)[..40]),
        difficulty: "0x0".into(),
        total_difficulty: "0x0".into(),
        mix_hash: format!("0x{}", "00".repeat(32)),
        extra_data: "0x".into(),
        size: format!("0x{:x}", size),
        gas_limit: "0x1c9c380".into(),
        gas_used: format!("0x{:x}", summary.gas_used),
        timestamp: format!("0x{:x}", block.header.timestamp / 1000),
        transactions,
        uncles: vec![],
        base_fee_per_gas: format!("0x{:x}", evm_gas_price_wei(chain_id, block.header.slot)),
    }
}

/// The Ethereum receipt of `receipt`, for the block's own transaction `tx`, or
/// with `tx` `None` for a decrypted inner transaction, which its receipt
/// describes (`encrypted_inner`): sent by the payer's EVM address at gas price
/// zero, its fee paid at inclusion.
fn build_eth_receipt(
    receipt: &crate::types::RpcTransactionReceipt,
    tx: Option<&Transaction>,
    slot: u64,
    cumulative_gas_used: u64,
) -> EthTransactionReceipt {
    let decoded = tx.and_then(decoded_evm_tx);
    let inner = receipt.encrypted_inner.as_ref();
    let from = match (inner, &decoded) {
        (Some(inner), _) => format!("0x{}", inner.evm_from),
        (None, Some(decoded)) => format!("0x{}", hex::encode(decoded.parsed.signer)),
        (None, None) => eth_address_from_native_account(&receipt.from),
    };
    let to = match inner {
        Some(inner) => inner_evm_call(inner).map(|call| format!("0x{}", hex::encode(call.to))),
        None => decoded
            .as_ref()
            .and_then(|decoded| (!decoded.is_create).then(|| format!("0x{}", hex::encode(decoded.to)))),
    };
    let effective_gas_price = match tx {
        Some(tx) => evm_gas_price_wei(tx.attestation.domain.chain_id, slot),
        None => 0,
    };
    let tx_hash = receipt
        .external_transaction_hash
        .as_ref()
        .unwrap_or(&receipt.transaction_hash);

    EthTransactionReceipt {
        transaction_hash: format!("0x{}", tx_hash),
        transaction_index: format!("0x{:x}", receipt.transaction_index),
        block_hash: format!("0x{}", receipt.block_hash),
        block_number: format!("0x{:x}", slot),
        from,
        to,
        cumulative_gas_used: format!("0x{:x}", cumulative_gas_used),
        gas_used: format!("0x{:x}", receipt.gas_used.unwrap_or(0)),
        contract_address: receipt
            .contract_address
            .as_ref()
            .map(|address| format!("0x{}", address)),
        logs: receipt.evm_logs.clone(),
        logs_bloom: format!(
            "0x{}",
            hex::encode(compute_logs_bloom(std::slice::from_ref(receipt)))
        ),
        status: if receipt.status { "0x1" } else { "0x0" }.into(),
        effective_gas_price: format!("0x{:x}", effective_gas_price),
        tx_type: decoded
            .as_ref()
            .map(|decoded| format!("0x{:x}", decoded.tx_type))
            .unwrap_or_else(|| "0x0".into()),
    }
}

fn keccak256(data: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut hasher = Keccak::v256();
    hasher.update(data);
    hasher.finalize(&mut out);
    out
}

fn bloom_insert_value(bloom: &mut [u8; 256], value: &[u8]) {
    let hash = keccak256(value);
    for chunk in hash[..6].chunks_exact(2) {
        let bit = (((chunk[0] as usize) << 8) | chunk[1] as usize) & 2047;
        let byte_index = 255usize.saturating_sub(bit / 8);
        bloom[byte_index] |= 1u8 << (bit % 8);
    }
}

fn compute_logs_bloom(receipts: &[crate::types::RpcTransactionReceipt]) -> [u8; 256] {
    let mut bloom = [0u8; 256];
    for receipt in receipts {
        for log in &receipt.evm_logs {
            if let Ok(address) = hex::decode(log.address.trim_start_matches("0x")) {
                bloom_insert_value(&mut bloom, &address);
            }
            for topic in &log.topics {
                if let Ok(topic_bytes) = hex::decode(topic.trim_start_matches("0x")) {
                    bloom_insert_value(&mut bloom, &topic_bytes);
                }
            }
        }
    }
    bloom
}

fn compute_receipts_root(receipts: &[crate::types::RpcTransactionReceipt]) -> [u8; 32] {
    if receipts.is_empty() {
        return [0u8; 32];
    }

    let mut hashes: Vec<[u8; 32]> = receipts
        .iter()
        .map(|receipt| {
            let encoded = bincode::serialize(receipt).unwrap_or_default();
            let digest = sha2::Sha256::digest(encoded);
            let mut out = [0u8; 32];
            out.copy_from_slice(&digest);
            out
        })
        .collect();

    while hashes.len() > 1 {
        let mut next = Vec::with_capacity(hashes.len().div_ceil(2));
        for pair in hashes.chunks(2) {
            if pair.len() == 2 {
                let mut hasher = sha2::Sha256::new();
                hasher.update(pair[0]);
                hasher.update(pair[1]);
                let mut out = [0u8; 32];
                out.copy_from_slice(&hasher.finalize());
                next.push(out);
            } else {
                next.push(pair[0]);
            }
        }
        hashes = next;
    }

    hashes[0]
}

fn parse_eth_log_filter(
    filter: &serde_json::Value,
    current_slot: u64,
    finalized_slot: &dyn Fn() -> Option<u64>,
) -> Result<EthLogFilter, RpcError> {
    let block_hash = filter
        .get("blockHash")
        .and_then(serde_json::Value::as_str)
        .map(normalize_0x_hex);
    let from_block = filter
        .get("fromBlock")
        .and_then(|value| match value.as_u64() {
            Some(number) => Some(Ok(number)),
            None => value
                .as_str()
                .map(|value| parse_block_tag_or_number(value, current_slot, finalized_slot)),
        })
        .transpose()?;
    let to_block = filter
        .get("toBlock")
        .and_then(|value| match value.as_u64() {
            Some(number) => Some(Ok(number)),
            None => value
                .as_str()
                .map(|value| parse_block_tag_or_number(value, current_slot, finalized_slot)),
        })
        .transpose()?;
    let addresses = filter
        .get("address")
        .map(parse_address_filter)
        .transpose()?;
    let topics = filter
        .get("topics")
        .and_then(serde_json::Value::as_array)
        .map(|topics| {
            if topics.len() > MAX_LOG_TOPICS {
                return Err(RpcError::InvalidParameter(format!(
                    "a log has at most {MAX_LOG_TOPICS} topics"
                )));
            }
            topics
                .iter()
                .map(parse_topic_filter_entry)
                .collect::<Result<Vec<_>, RpcError>>()
        })
        .transpose()?
        .unwrap_or_default();

    Ok(EthLogFilter {
        block_hash,
        from_block,
        to_block,
        addresses,
        topics,
    })
}

/// Topic positions in an EVM log.
const MAX_LOG_TOPICS: usize = 4;
/// Alternatives one filter position (address or topic) may list. Each filter
/// is kept and matched against every new log, so its size is bounded.
const MAX_LOG_FILTER_ALTERNATIVES: usize = 1_000;

/// A filter value: `bytes` bytes of 0x-prefixed hex, normalized to lowercase.
fn parse_filter_hex(value: &serde_json::Value, bytes: usize, what: &str) -> Result<String, RpcError> {
    value
        .as_str()
        .filter(|text| {
            let digits = text.strip_prefix("0x").unwrap_or(text);
            digits.len() == bytes * 2 && digits.bytes().all(|b| b.is_ascii_hexdigit())
        })
        .map(normalize_0x_hex)
        .ok_or_else(|| RpcError::InvalidParameter(format!("{what} must be {bytes}-byte hex")))
}

fn parse_filter_alternatives(
    values: &[serde_json::Value],
    bytes: usize,
    what: &str,
) -> Result<Vec<String>, RpcError> {
    if values.len() > MAX_LOG_FILTER_ALTERNATIVES {
        return Err(RpcError::InvalidParameter(format!(
            "{what} lists more than {MAX_LOG_FILTER_ALTERNATIVES} values"
        )));
    }
    values.iter().map(|value| parse_filter_hex(value, bytes, what)).collect()
}

fn parse_address_filter(value: &serde_json::Value) -> Result<Vec<String>, RpcError> {
    match value {
        serde_json::Value::String(_) => Ok(vec![parse_filter_hex(value, 20, "address filter")?]),
        serde_json::Value::Array(values) => parse_filter_alternatives(values, 20, "address filter"),
        _ => Err(RpcError::InvalidParameter(
            "address filter must be a hex string or array".into(),
        )),
    }
}

fn parse_topic_filter_entry(value: &serde_json::Value) -> Result<Option<Vec<String>>, RpcError> {
    match value {
        serde_json::Value::Null => Ok(None),
        serde_json::Value::String(_) => Ok(Some(vec![parse_filter_hex(value, 32, "topic filter")?])),
        serde_json::Value::Array(values) => {
            Ok(Some(parse_filter_alternatives(values, 32, "topic filter")?))
        }
        _ => Err(RpcError::InvalidParameter(
            "topic filter must be null, string, or array".into(),
        )),
    }
}

fn log_matches_filter(log: &EthLog, filter: &EthLogFilter) -> bool {
    if let Some(block_hash) = &filter.block_hash {
        if normalize_0x_hex(&log.block_hash) != *block_hash {
            return false;
        }
    }

    let block_number = parse_hex_u64(&log.block_number).unwrap_or_default();
    if let Some(from_block) = filter.from_block {
        if block_number < from_block {
            return false;
        }
    }
    if let Some(to_block) = filter.to_block {
        if block_number > to_block {
            return false;
        }
    }

    if let Some(addresses) = &filter.addresses {
        if !addresses.contains(&normalize_0x_hex(&log.address)) {
            return false;
        }
    }

    for (idx, topic_filter) in filter.topics.iter().enumerate() {
        let Some(expected_topics) = topic_filter else {
            continue;
        };
        let Some(actual_topic) = log.topics.get(idx) else {
            return false;
        };
        if !expected_topics.contains(&normalize_0x_hex(actual_topic)) {
            return false;
        }
    }

    true
}

fn normalize_0x_hex(value: &str) -> String {
    format!(
        "0x{}",
        value
            .strip_prefix("0x")
            .unwrap_or(value)
            .to_ascii_lowercase()
    )
}

fn parse_hex_bytes(value: &str) -> Result<Vec<u8>, RpcError> {
    let value = value.strip_prefix("0x").unwrap_or(value);
    hex::decode(value).map_err(|e| RpcError::InvalidHex(e.to_string()))
}

/// Fake 20-byte miner/from for eth_* receipts. Native ACE receipts now carry
/// Bech32m; decode to the 32-byte id_com first so we never prefix `0xacet1q…`.
fn eth_address_from_native_account(from: &str) -> String {
    let hex = parse_account_id_loose(from)
        .map(hex::encode)
        .unwrap_or_else(|_| {
            let t = from.trim();
            t.strip_prefix("0x")
                .or_else(|| t.strip_prefix("0X"))
                .unwrap_or(t)
                .to_ascii_lowercase()
        });
    format!("0x{}", &hex[..40.min(hex.len())])
}

fn parse_bytes32(value: &str) -> Result<[u8; 32], RpcError> {
    let bytes = parse_hex_bytes(value)?;
    if bytes.len() != 32 {
        return Err(RpcError::InvalidParameter(
            "expected 32-byte hex value".into(),
        ));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

fn parse_hex_u64(value: &str) -> Result<u64, RpcError> {
    let value = value.strip_prefix("0x").unwrap_or(value);
    if value.is_empty() {
        return Ok(0);
    }
    u64::from_str_radix(value, 16)
        .map_err(|e| RpcError::InvalidParameter(format!("invalid hex quantity: {e}")))
}

fn parse_hex_u256(value: &str) -> Result<U256, RpcError> {
    let value = value.strip_prefix("0x").unwrap_or(value);
    if value.is_empty() {
        return Ok(U256::ZERO);
    }
    let padded;
    let even_length = if value.len() % 2 == 0 {
        value
    } else {
        padded = format!("0{value}");
        &padded
    };
    let bytes = hex::decode(even_length).map_err(|e| RpcError::InvalidHex(e.to_string()))?;
    if bytes.len() > 32 {
        return Err(RpcError::InvalidParameter(
            "hex quantity exceeds 32 bytes".into(),
        ));
    }
    let mut padded = [0u8; 32];
    padded[32 - bytes.len()..].copy_from_slice(&bytes);
    Ok(U256::from_be_bytes(padded))
}

/// Header timestamp (unix ms) of the latest block: the time a call simulated on the latest state sees.
pub(crate) fn latest_block_time_ms<B: BlockStore>(shared: &RpcState<B>) -> u64 {
    let store = shared.block_store.read();
    store.get_block_by_slot(store.latest_slot()).map_or(0, |block| block.header.timestamp)
}

/// Height and header timestamp of the stored head (`latest`, as eth_getBlockByNumber resolves it), read together.
fn latest_block_number_and_time_ms<B: BlockStore>(shared: &RpcState<B>) -> (u64, u64) {
    let store = shared.block_store.read();
    let slot = store.latest_slot();
    (slot, store.get_block_by_slot(slot).map_or(0, |block| block.header.timestamp))
}

/// State reads answer from the latest state only, since historical state is
/// not kept. Only an omitted block, `latest` or `pending` is accepted. A block
/// number is refused even when it equals the head, because the head can move
/// between that check and the state read, and the answer would then belong
/// to another height.
fn require_latest_state_block(block: Option<&str>) -> Result<(), RpcError> {
    match block {
        None | Some("latest" | "pending") => Ok(()),
        Some(block) => Err(RpcError::InvalidParameter(format!(
            "block {block}: historical state is not available; use latest or pending"
        ))),
    }
}

fn parse_block_tag_or_number(
    value: &str,
    current_slot: u64,
    finalized_slot: &dyn Fn() -> Option<u64>,
) -> Result<u64, RpcError> {
    match value {
        "earliest" => Ok(0),
        "latest" | "pending" | "safe" => Ok(current_slot),
        "finalized" => finalized_slot()
            .ok_or_else(|| RpcError::InvalidParameter("no hard-finalized block yet".into())),
        other => parse_hex_u64(other),
    }
}

/// Parse a 20-byte Ethereum address from hex string (with or without 0x prefix).
fn parse_eth_address(hex_str: &str) -> Result<[u8; 20], RpcError> {
    let stripped = hex_str.strip_prefix("0x").unwrap_or(hex_str);
    let bytes = hex::decode(stripped).map_err(|e| RpcError::InvalidHex(e.to_string()))?;
    if bytes.len() != 20 {
        return Err(RpcError::InvalidParameter(format!(
            "address must be 20 bytes, got {}",
            bytes.len()
        )));
    }
    let mut addr = [0u8; 20];
    addr.copy_from_slice(&bytes);
    Ok(addr)
}

/// Resolve a block number parameter ("latest", "earliest", "pending", or hex number).
fn resolve_block_number<B: BlockStore>(block: &str, shared: &RpcState<B>) -> Result<u64, RpcError> {
    match block {
        // current_slot is the height still being decided; only stored blocks are queryable.
        "latest" | "pending" | "safe" => Ok(shared.block_store.read().latest_slot()),
        // Finalized means hard finality, as in ace_getFinalityStatus and the Solana
        // confirmationStatus; a stored block is only soft final until its proof is verified.
        "finalized" => shared
            .block_store
            .read()
            .latest_hard_finalized_slot()
            .ok_or_else(|| RpcError::InvalidParameter("no hard-finalized block yet".into())),
        "earliest" => Ok(0),
        other => {
            let stripped = other.strip_prefix("0x").unwrap_or(other);
            u64::from_str_radix(stripped, 16)
                .map_err(|e| RpcError::InvalidParameter(format!("invalid block number: {e}")))
        }
    }
}

fn parse_block_hash(hash: &str) -> Result<[u8; 32], RpcError> {
    let hash_hex = hash.strip_prefix("0x").unwrap_or(hash);
    let hash_bytes = hex::decode(hash_hex).map_err(|e| RpcError::InvalidHex(e.to_string()))?;
    if hash_bytes.len() != 32 {
        return Err(RpcError::InvalidParameter("hash must be 32 bytes".into()));
    }
    let mut block_hash = [0u8; 32];
    block_hash.copy_from_slice(&hash_bytes);
    Ok(block_hash)
}

/// The Ethereum receipts of `block`, read from `receipt_store`.
fn build_eth_receipts_for_block(
    block: &ace_runtime::types::block::Block,
    receipt_store: &TxReceiptStore,
) -> Result<Vec<EthTransactionReceipt>, RpcError> {
    let slot = block.header.slot;
    let receipts = receipt_store.get_receipts_for_slot(slot);
    if receipts.is_empty() {
        return Ok(Vec::new());
    }

    let mut cumulative_gas_used = 0u64;
    let mut out = Vec::with_capacity(receipts.len());
    for receipt in receipts {
        let index = receipt.transaction_index;
        let tx = match &receipt.encrypted_inner {
            Some(_) => None,
            None => Some(own_transaction_at(block, index).ok_or_else(|| {
                RpcError::ServerError(format!(
                    "transaction index {index} missing from block {}",
                    block.header.slot
                ))
            })?),
        };
        cumulative_gas_used = cumulative_gas_used.saturating_add(receipt.gas_used.unwrap_or(0));
        out.push(build_eth_receipt(&receipt, tx, slot, cumulative_gas_used));
    }
    Ok(out)
}

fn resolve_eth_account_id(
    state: &ace_model::sharded_state::ShardedState,
    address: &[u8; 20],
) -> Option<ace_model::account::AccountId> {
    state.resolve_evm_account_id(address)
}

fn resolve_eth_owner_account_id(
    state: &ace_model::sharded_state::ShardedState,
    address: &[u8; 20],
) -> ace_model::account::AccountId {
    resolve_eth_account_id(state, address)
        .unwrap_or_else(|| ace_model::account::AccountId::from_bytes(legacy_idcom_evm(address)))
}

fn runtime_erc20_ledger_state<'a>(
    state: &'a ace_model::sharded_state::ShardedState,
    address: &[u8; 20],
) -> Option<(&'a StateTree, [u8; 32])> {
    state.iter_shards().find_map(|(_, shard)| {
        token_runtime::mint_for_runtime_erc20_address(shard, address).map(|mint| (shard, mint))
    })
}

fn lookup_evm_transaction<B: BlockStore + Send + Sync + 'static>(
    shared: &Arc<RpcState<B>>,
    tx_hash: &str,
) -> Result<
    (
        crate::types::RpcTransactionReceipt,
        Transaction,
        u64,
        [u8; 32],
    ),
    RpcError,
> {
    let hash_hex = tx_hash.strip_prefix("0x").unwrap_or(tx_hash);
    let hash_bytes = hex::decode(hash_hex).map_err(|e| RpcError::InvalidHex(e.to_string()))?;
    if hash_bytes.len() != 32 {
        return Err(RpcError::InvalidParameter(
            "tx hash must be 32 bytes".into(),
        ));
    }
    let mut h = [0u8; 32];
    h.copy_from_slice(&hash_bytes);

    let store = shared.tx_receipt_store.read();
    let (slot, index) = store
        .get_location(&h)
        .ok_or_else(|| RpcError::InvalidParameter("transaction not found".into()))?;
    let receipt = store
        .get_receipt(slot, index)
        .ok_or_else(|| RpcError::InvalidParameter("transaction receipt not found".into()))?;
    drop(store);

    let block_store = shared.block_store.read();
    let block = block_store
        .get_block_by_slot(slot)
        .ok_or_else(|| RpcError::InvalidParameter("block not found".into()))?;
    let tx = own_transaction_at(&block, index)
        .cloned()
        .ok_or_else(|| RpcError::InvalidParameter("transaction is not one of the block's own transactions".into()))?;
    Ok((receipt, tx, slot, block.hash()))
}

#[cfg(test)]
mod tests {
    use super::{
        build_eth_receipt, estimate_gas_on_chain, execute_eth_call, parse_eth_address, parse_hex_u256,
        runtime_erc20_stub_code, validate_subscription_kind, EthEventHub, EthLogFilter,
        ParsedEthCall,
    };
    use crate::types::RpcTransactionReceipt;
    use ace_model::account::{Account, AccountId};
    use ace_model::sharded_state::ShardedState;
    use ace_n_vm::cross_vm::AddressResolver;
    use ace_n_vm::token_runtime;
    use ace_runtime::crypto::TaggedSignature;
    use ace_runtime::types::attestation::{Attestation, Domain};
    use ace_runtime::types::transaction::Transaction;
    use revm::primitives::{Address, Bytes, ExecutionResult, TxKind, U256};

    /// A decrypted inner atomic batch with a VA-DAR SA2 mint is served
    /// without its payload as eth `input`; another inner payload is served as it ran.
    #[test]
    fn decrypted_sa2_batch_is_not_republished_as_eth_input() {
        use crate::types::RpcEncryptedInner;
        use ace_engine::TransactionOp;

        let mut mint = vec![ace_n_vm::svm::OP_SVM_INVOKE];
        mint.extend_from_slice(&ace_n_vm::svm::programs::NFT_PROGRAM_ID);
        mint.extend_from_slice(&[0x00, 0x12, 0xEE]);
        let batch = TransactionOp::AtomicBatch { nonce: 1, calls: vec![mint] }.encode();
        let receipt = RpcTransactionReceipt {
            transaction_hash: "11".repeat(32),
            external_transaction_hash: None,
            block_slot: 3,
            block_hash: "22".repeat(32),
            transaction_index: 0,
            from: "33".repeat(32),
            status: true,
            error: None,
            state_changes: vec![],
            gas_used: None,
            contract_address: None,
            evm_logs: vec![],
            encrypted_inner: None,
        };
        let inner = |payload: &[u8]| RpcEncryptedInner { payload: hex::encode(payload), nonce: 2, evm_from: "44".repeat(20) };
        let sealed = super::build_encrypted_tx_value(&receipt, &inner(&batch), 1);
        assert_eq!(sealed["input"], "0x");
        let plain = super::build_encrypted_tx_value(&receipt, &inner(&[0x01, 0xab]), 1);
        assert_eq!(plain["input"], "0x01ab");
    }

    /// State reads refuse a block other than latest or pending, including
    /// any block number, instead of answering it from the latest state.
    #[test]
    fn state_reads_refuse_blocks_other_than_the_head() {
        use super::{EthRpcImpl, EthRpcServer};
        use crate::methods::{RpcState, TxReceiptStore};
        use ace_mempool::{Mempool, MempoolConfig};
        use ace_model::block_store::InMemoryBlockStore;
        use parking_lot::RwLock;
        use std::sync::atomic::AtomicU64;
        use std::sync::Arc;

        let rpc = EthRpcImpl {
            shared: Arc::new(RpcState {
                state: Arc::new(RwLock::new(ShardedState::new())),
                block_store: Arc::new(RwLock::new(InMemoryBlockStore::new())),
                mempool: Arc::new(Mempool::new(MempoolConfig::default())),
                mempool_notify: None,
                current_slot: Arc::new(AtomicU64::new(0)),
                peer_count: Arc::new(AtomicU64::new(0)),
                peer_snapshot: Arc::new(std::sync::RwLock::new(Vec::new())),
                chain_id: 1,
                genesis_time_ms: 0,
                native_token: None,
                tx_receipt_store: Arc::new(RwLock::new(TxReceiptStore::new())),
                eth_events: Arc::new(EthEventHub::new(16)),
                outbound_tx: None,
                otp_store: Arc::new(RwLock::new(std::collections::HashMap::new())),
                tps_samples: Arc::new(RwLock::new(std::collections::VecDeque::new())),
                validator_admission_policy: String::new(),
                founder_id_com: None,
                validator_count: 1,
                validator: false,
                public_node_roles: Vec::new(),
                public_rpc: true,
                encrypted_lane: None,
            }),
        };
        let address = format!("0x{}", "11".repeat(20));
        let call = serde_json::json!({ "to": format!("0x{}", "22".repeat(20)), "data": "0x" });
        let reads = |block: Option<&str>| {
            let block = || block.map(str::to_string);
            [
                rpc.eth_get_balance(address.clone(), block()).is_ok(),
                rpc.eth_get_transaction_count(address.clone(), block()).is_ok(),
                rpc.eth_get_code(address.clone(), block()).is_ok(),
                rpc.eth_get_storage_at(address.clone(), "0x0".into(), block()).is_ok(),
                rpc.eth_call(call.clone(), block()).is_ok(),
                rpc.eth_estimate_gas(call.clone(), block()).is_ok(),
            ]
        };

        for block in [None, Some("latest"), Some("pending")] {
            assert_eq!(reads(block), [true; 6], "{block:?}");
        }
        // A block number is refused even when it is the head (block 0 of an
        // empty store): the head can move before the state is read.
        for block in ["0x0", "0x1", "earliest", "safe", "finalized", "0"] {
            assert_eq!(reads(Some(block)), [false; 6], "{block}");
        }
    }

    /// `finalized` resolves to the latest hard-finalized block, not the head,
    /// and is refused while no block has hard finality.
    #[test]
    fn finalized_tag_resolves_to_the_latest_hard_final_block() {
        use super::{parse_block_tag_or_number, resolve_block_number};
        use crate::methods::{RpcState, TxReceiptStore};
        use ace_mempool::{Mempool, MempoolConfig};
        use ace_model::block_store::{BlockStore as _, InMemoryBlockStore};
        use ace_runtime::types::finality::FinalityState;
        use parking_lot::RwLock;
        use std::sync::atomic::AtomicU64;
        use std::sync::Arc;

        let shared = RpcState {
            state: Arc::new(RwLock::new(ShardedState::new())),
            block_store: Arc::new(RwLock::new(InMemoryBlockStore::new())),
            mempool: Arc::new(Mempool::new(MempoolConfig::default())),
            mempool_notify: None,
            current_slot: Arc::new(AtomicU64::new(0)),
            peer_count: Arc::new(AtomicU64::new(0)),
            peer_snapshot: Arc::new(std::sync::RwLock::new(Vec::new())),
            chain_id: 1,
            genesis_time_ms: 0,
            native_token: None,
            tx_receipt_store: Arc::new(RwLock::new(TxReceiptStore::new())),
            eth_events: Arc::new(EthEventHub::new(16)),
            outbound_tx: None,
            otp_store: Arc::new(RwLock::new(std::collections::HashMap::new())),
            tps_samples: Arc::new(RwLock::new(std::collections::VecDeque::new())),
            validator_admission_policy: String::new(),
            founder_id_com: None,
            validator_count: 1,
            validator: false,
            public_node_roles: Vec::new(),
            public_rpc: true,
            encrypted_lane: None,
        };
        let finalized = || shared.block_store.read().latest_hard_finalized_slot();

        shared.block_store.write().set_finality_state(2, FinalityState::Soft);
        assert!(resolve_block_number("finalized", &shared).is_err());
        assert!(parse_block_tag_or_number("finalized", 2, &finalized).is_err());

        shared.block_store.write().set_finality_state(1, FinalityState::Hard);
        assert_eq!(resolve_block_number("finalized", &shared).unwrap(), 1);
        assert_eq!(parse_block_tag_or_number("finalized", 2, &finalized).unwrap(), 1);
        assert_eq!(parse_block_tag_or_number("safe", 2, &finalized).unwrap(), 2);
    }

    /// The receipt store keeps a bounded number of receipts. A block applied
    /// with its receipt summary reports the same gasUsed, logsBloom and
    /// receiptsRoot after its receipts are evicted.
    #[test]
    fn block_response_keeps_its_receipt_summary_after_receipts_are_evicted() {
        use super::{encode_block_receipt_summary, EthRpcImpl, EthRpcServer};
        use crate::methods::{RpcState, TxReceiptStore};
        use ace_mempool::{Mempool, MempoolConfig};
        use ace_model::block_store::{BlockStore as _, InMemoryBlockStore};
        use ace_runtime::types::block::{Block, BlockHeader};
        use parking_lot::RwLock;
        use std::sync::atomic::AtomicU64;
        use std::sync::Arc;

        let rpc = EthRpcImpl {
            shared: Arc::new(RpcState {
                state: Arc::new(RwLock::new(ShardedState::new())),
                block_store: Arc::new(RwLock::new(InMemoryBlockStore::new())),
                mempool: Arc::new(Mempool::new(MempoolConfig::default())),
                mempool_notify: None,
                current_slot: Arc::new(AtomicU64::new(0)),
                peer_count: Arc::new(AtomicU64::new(0)),
                peer_snapshot: Arc::new(std::sync::RwLock::new(Vec::new())),
                chain_id: 1,
                genesis_time_ms: 0,
                native_token: None,
                tx_receipt_store: Arc::new(RwLock::new(TxReceiptStore::with_max_receipts(2))),
                eth_events: Arc::new(EthEventHub::new(16)),
                outbound_tx: None,
                otp_store: Arc::new(RwLock::new(std::collections::HashMap::new())),
                tps_samples: Arc::new(RwLock::new(std::collections::VecDeque::new())),
                validator_admission_policy: String::new(),
                founder_id_com: None,
                validator_count: 1,
                validator: false,
                public_node_roles: Vec::new(),
                public_rpc: true,
                encrypted_lane: None,
            }),
        };
        let block = |slot: u64| Block {
            header: BlockHeader {
                slot,
                parent_hash: [0u8; 32],
                state_root: [1u8; 32],
                tx_merkle_root: [2u8; 32],
                attest_merkle_root: [2u8; 32],
                poh_hash: [4u8; 32],
                leader_idcom: [3u8; 32],
                timestamp: 1000 + slot * 400,
                tx_count: 0,
                round: 0,
                next_committee_root: [0u8; 32],
                mev_ace_material_hash: [0u8; 32],
            },
            transactions: vec![],
            mev_ace: Default::default(),
            encrypted: vec![],
            round_timeouts: Vec::new(),
        };
        let receipt = |slot: u64, index: u32, gas_used: u64| RpcTransactionReceipt {
            transaction_hash: hex::encode([slot as u8 * 16 + index as u8 + 1; 32]),
            external_transaction_hash: None,
            block_slot: slot,
            block_hash: hex::encode([slot as u8; 32]),
            transaction_index: index,
            from: hex::encode([4u8; 32]),
            status: true,
            error: None,
            state_changes: vec![],
            gas_used: Some(gas_used),
            contract_address: None,
            evm_logs: vec![crate::types::EthLog {
                address: format!("0x{}", "11".repeat(20)),
                topics: vec![format!("0x{}", hex::encode([index as u8 + 0xa0; 32]))],
                data: "0x".into(),
                block_number: format!("0x{slot:x}"),
                transaction_hash: format!("0x{}", hex::encode([index as u8; 32])),
                transaction_index: format!("0x{index:x}"),
                block_hash: format!("0x{}", hex::encode([slot as u8; 32])),
                log_index: format!("0x{index:x}"),
                removed: false,
            }],
            encrypted_inner: None,
        };

        // What the node does when it applies a block.
        let apply = |slot: u64, receipts: Vec<RpcTransactionReceipt>| {
            let mut store = rpc.shared.block_store.write();
            store
                .put_block_with_receipt_summary(block(slot), encode_block_receipt_summary(&receipts), None)
                .unwrap();
            drop(store);
            rpc.shared.tx_receipt_store.write().put_receipts(receipts);
        };
        apply(1, vec![receipt(1, 0, 21_000), receipt(1, 1, 30_000)]);
        let before = rpc.eth_get_block_by_number("0x1".into(), false).unwrap().unwrap();
        assert_eq!(before.gas_used, "0xc738");

        apply(2, vec![receipt(2, 0, 40_000), receipt(2, 1, 50_000)]);
        assert!(rpc.shared.tx_receipt_store.read().get_receipts_for_slot(1).is_empty());
        let after = rpc.eth_get_block_by_number("0x1".into(), false).unwrap().unwrap();
        assert_eq!(after.gas_used, before.gas_used);
        assert_eq!(after.logs_bloom, before.logs_bloom);
        assert_eq!(after.receipts_root, before.receipts_root);

        // From the moment its hash is queryable, before the node registers its
        // receipts, the block reports the values it keeps after they are registered and evicted.
        let receipts = vec![receipt(3, 0, 60_000), receipt(3, 1, 70_000)];
        rpc.shared
            .block_store
            .write()
            .put_block_with_receipt_summary(block(3), encode_block_receipt_summary(&receipts), None)
            .unwrap();
        let hash = format!("0x{}", hex::encode(block(3).hash()));
        let first = rpc.eth_get_block_by_hash(hash.clone(), false).unwrap().unwrap();
        rpc.shared.tx_receipt_store.write().put_receipts(receipts);
        apply(4, vec![receipt(4, 0, 80_000), receipt(4, 1, 90_000)]);
        assert!(rpc.shared.tx_receipt_store.read().get_receipts_for_slot(3).is_empty());
        let last = rpc.eth_get_block_by_hash(hash, false).unwrap().unwrap();
        assert_eq!(first.gas_used, "0x1fbd0");
        assert_eq!(
            (&first.gas_used, &first.logs_bloom, &first.receipts_root),
            (&last.gas_used, &last.logs_bloom, &last.receipts_root)
        );

        // A recorded summary that does not decode is an error, not summarized again from the receipts.
        rpc.shared.block_store.write().put_block_with_receipt_summary(block(5), vec![1, 2, 3], None).unwrap();
        let err = rpc.eth_get_block_by_number("0x5".into(), false).unwrap_err();
        assert!(err.to_string().contains("receipt summary of block 5"), "{err}");
    }

    /// The anchor block of an installed snapshot was not executed on the snapshot node,
    /// so it is stored without a receipt summary. A block holding gas-using, log-emitting transactions then
    /// never reports a summary different from the one an executing node reports: by number, by hash and in
    /// eth_feeHistory the snapshot node reports its history as unavailable, even when its receipt cache
    /// holds receipts for that slot.
    #[test]
    fn snapshot_anchor_never_reports_a_receipt_summary_other_than_the_executing_node() {
        use super::{encode_block_receipt_summary, EthRpcImpl, EthRpcServer};
        use crate::methods::{RpcState, TxReceiptStore};
        use ace_mempool::{Mempool, MempoolConfig};
        use ace_model::block_store::{BlockStore as _, InMemoryBlockStore};
        use ace_runtime::types::block::{Block, BlockHeader};
        use parking_lot::RwLock;
        use std::sync::atomic::AtomicU64;
        use std::sync::Arc;

        let node = || EthRpcImpl {
            shared: Arc::new(RpcState {
                state: Arc::new(RwLock::new(ShardedState::new())),
                block_store: Arc::new(RwLock::new(InMemoryBlockStore::new())),
                mempool: Arc::new(Mempool::new(MempoolConfig::default())),
                mempool_notify: None,
                current_slot: Arc::new(AtomicU64::new(0)),
                peer_count: Arc::new(AtomicU64::new(0)),
                peer_snapshot: Arc::new(std::sync::RwLock::new(Vec::new())),
                chain_id: 1,
                genesis_time_ms: 0,
                native_token: None,
                tx_receipt_store: Arc::new(RwLock::new(TxReceiptStore::new())),
                eth_events: Arc::new(EthEventHub::new(16)),
                outbound_tx: None,
                otp_store: Arc::new(RwLock::new(std::collections::HashMap::new())),
                tps_samples: Arc::new(RwLock::new(std::collections::VecDeque::new())),
                validator_admission_policy: String::new(),
                founder_id_com: None,
                validator_count: 1,
                validator: false,
                public_node_roles: Vec::new(),
                public_rpc: true,
                encrypted_lane: None,
            }),
        };
        let tx = |index: u8| {
            Transaction::new(
                vec![0x11, index],
                Attestation {
                    obj_hash: [index; 32],
                    idcom: [1u8; 32],
                    domain: Domain::new(1, 9),
                    context_tag: [0u8; 16],
                    credential: TaggedSignature::ed25519([0u8; 64]),
                },
            )
        };
        let anchor = Block {
            header: BlockHeader {
                slot: 9,
                parent_hash: [0u8; 32],
                state_root: [1u8; 32],
                tx_merkle_root: [2u8; 32],
                attest_merkle_root: [2u8; 32],
                poh_hash: [4u8; 32],
                leader_idcom: [3u8; 32],
                timestamp: 4600,
                tx_count: 2,
                round: 0,
                next_committee_root: [0u8; 32],
                mev_ace_material_hash: [0u8; 32],
            },
            transactions: vec![tx(0), tx(1)],
            mev_ace: Default::default(),
            encrypted: vec![],
            round_timeouts: Vec::new(),
        };
        let receipt = |index: u32, gas_used: u64| RpcTransactionReceipt {
            transaction_hash: hex::encode([index as u8 + 1; 32]),
            external_transaction_hash: None,
            block_slot: 9,
            block_hash: hex::encode(anchor.hash()),
            transaction_index: index,
            from: hex::encode([4u8; 32]),
            status: true,
            error: None,
            state_changes: vec![],
            gas_used: Some(gas_used),
            contract_address: None,
            evm_logs: vec![crate::types::EthLog {
                address: format!("0x{}", "11".repeat(20)),
                topics: vec![format!("0x{}", hex::encode([index as u8 + 0xa0; 32]))],
                data: "0x".into(),
                block_number: "0x9".into(),
                transaction_hash: format!("0x{}", hex::encode([index as u8 + 1; 32])),
                transaction_index: format!("0x{index:x}"),
                block_hash: format!("0x{}", hex::encode(anchor.hash())),
                log_index: format!("0x{index:x}"),
                removed: false,
            }],
            encrypted_inner: None,
        };
        let receipts = vec![receipt(0, 21_000), receipt(1, 30_000)];
        let hash = format!("0x{}", hex::encode(anchor.hash()));

        // The executing node applies the block with its receipt summary.
        let executing = node();
        executing
            .shared
            .block_store
            .write()
            .put_block_with_receipt_summary(anchor.clone(), encode_block_receipt_summary(&receipts), None)
            .unwrap();
        executing.shared.tx_receipt_store.write().put_receipts(receipts.clone());
        let executed = executing.eth_get_block_by_hash(hash.clone(), false).unwrap().unwrap();
        assert_eq!(executed.gas_used, "0xc738");

        // The snapshot node stores the same block as its anchor; its receipt cache holds part of the receipts.
        let snapshot = node();
        snapshot.shared.block_store.write().put_snapshot_anchor(anchor.clone(), Vec::new()).unwrap();
        snapshot.shared.tx_receipt_store.write().put_receipts(vec![receipts[0].clone()]);
        let unavailable = |result: Result<_, jsonrpsee::types::ErrorObjectOwned>| {
            let error = result.unwrap_err().to_string();
            assert!(error.contains("history of block 9 is not available"), "{error}");
        };
        unavailable(snapshot.eth_get_block_by_number("0x9".into(), false).map(|_| ()));
        unavailable(snapshot.eth_get_block_by_hash(hash, true).map(|_| ()));
        unavailable(snapshot.eth_fee_history("0x1".into(), "0x9".into(), None).map(|_| ()));
    }

    #[test]
    fn eth_receipt_preserves_contract_address() {
        let tx = Transaction::new(
            vec![0x11, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            Attestation {
                obj_hash: [0u8; 32],
                idcom: [1u8; 32],
                domain: Domain::new(1337, 7),
                context_tag: [0u8; 16],
                credential: TaggedSignature::ed25519([0u8; 64]),
            },
        );
        let receipt = RpcTransactionReceipt {
            transaction_hash: hex::encode([2u8; 32]),
            external_transaction_hash: None,
            block_slot: 7,
            block_hash: hex::encode([3u8; 32]),
            transaction_index: 0,
            from: hex::encode([4u8; 32]),
            status: true,
            error: None,
            state_changes: vec![],
            gas_used: Some(53_000),
            contract_address: Some(hex::encode([5u8; 20])),
            evm_logs: vec![],
            encrypted_inner: None,
        };

        let eth_receipt = build_eth_receipt(&receipt, Some(&tx), 7, 53_000);

        assert_eq!(
            eth_receipt.contract_address,
            Some(format!("0x{}", hex::encode([5u8; 20])))
        );
    }

    /// 2026-11-18: eth_estimateGas returned gas_used, counted after the refund for clearing storage, so a transaction
    /// sent with the estimate ran out of gas (revoking an ERC-20 allowance on the testnet). The estimate is now the
    /// smallest gas limit with which the call succeeds.
    #[test]
    fn estimate_gas_covers_what_clearing_storage_spends_before_its_refund() {
        let mut state = ShardedState::new();
        let contract_addr = [0x63u8; 20];
        let contract_id = AccountId::from_bytes(ace_runtime::crypto::legacy_idcom_evm(&contract_addr));
        // eth_call runs against the default shard.
        let shard = state.default_shard_mut();
        shard.insert(Account::with_evm_address(contract_id, contract_addr));
        // PUSH1 0 PUSH1 0 SSTORE STOP: clear slot 0, which holds 1.
        shard.set_code(&contract_id, vec![0x60, 0x00, 0x60, 0x00, 0x55, 0x00]);
        let mut one = [0u8; 32];
        one[31] = 1;
        shard.set_storage(&contract_id, [0u8; 32], one);
        let call = |gas: Option<u64>| ParsedEthCall {
            from: [0x64u8; 20],
            tx_kind: TxKind::Call(Address::from(contract_addr)),
            value: U256::ZERO,
            gas,
            data: Bytes::new(),
        };

        let used = match execute_eth_call(&state, call(None)).expect("call") {
            ExecutionResult::Success { gas_used, gas_refunded, .. } => {
                assert!(gas_refunded > 0, "clearing storage is refunded");
                gas_used
            }
            other => panic!("{other:?}"),
        };
        let estimate = estimate_gas_on_chain(&state, call(None), 1, 0, 0, true).expect("estimate");
        assert!(estimate > used, "the estimate {estimate} must cover more than gas_used after the refund {used}");
        assert!(matches!(execute_eth_call(&state, call(Some(estimate))).unwrap(), ExecutionResult::Success { .. }));
        assert!(!matches!(execute_eth_call(&state, call(Some(estimate - 1))).unwrap(), ExecutionResult::Success { .. }));
        assert!(!matches!(execute_eth_call(&state, call(Some(used))).unwrap(), ExecutionResult::Success { .. }));
    }

    /// The EVM shows native ACE in wei (10^9 per base unit). A call that would leave a
    /// balance that is not a whole number of base units fails as it would on chain.
    #[test]
    fn eth_call_uses_wei_and_refuses_sub_base_unit_amounts() {
        let mut state = ShardedState::new();
        let from = [0x67u8; 20];
        let from_id = AccountId::from_bytes(ace_runtime::crypto::legacy_idcom_evm(&from));
        let shard = state.default_shard_mut();
        let mut payer = Account::with_evm_address(from_id, from);
        payer.balance = 5;
        shard.insert(payer);
        let call = |value: u64| ParsedEthCall {
            from,
            tx_kind: TxKind::Call(Address::from([0x68u8; 20])),
            value: U256::from(value),
            gas: None,
            data: Bytes::new(),
        };
        assert!(matches!(execute_eth_call(&state, call(5_000_000_000)).unwrap(), ExecutionResult::Success { .. }));
        let err = execute_eth_call(&state, call(1)).unwrap_err();
        assert!(err.to_string().contains("not a whole number of ACE base units"), "{err}");
        // More than the 5 base units the payer holds, in wei, is refused by the EVM itself.
        assert!(execute_eth_call(&state, call(6_000_000_000)).is_err());
    }

    /// A revert is reported as one, with its data, not as an invalid parameter.
    #[test]
    fn estimate_gas_reports_a_revert_with_its_data() {
        let mut state = ShardedState::new();
        let contract_addr = [0x65u8; 20];
        let contract_id = AccountId::from_bytes(ace_runtime::crypto::legacy_idcom_evm(&contract_addr));
        // eth_call runs against the default shard.
        let shard = state.default_shard_mut();
        shard.insert(Account::with_evm_address(contract_id, contract_addr));
        // PUSH1 0xAB PUSH1 0 MSTORE8 PUSH1 1 PUSH1 0 REVERT: revert with the one byte 0xAB.
        shard.set_code(&contract_id, vec![0x60, 0xab, 0x60, 0x00, 0x53, 0x60, 0x01, 0x60, 0x00, 0xfd]);
        let call = ParsedEthCall {
            from: [0x66u8; 20],
            tx_kind: TxKind::Call(Address::from(contract_addr)),
            value: U256::ZERO,
            gas: None,
            data: Bytes::new(),
        };
        match estimate_gas_on_chain(&state, call, 1, 0, 0, true) {
            Err(crate::error::RpcError::ExecutionReverted(data)) => assert_eq!(data, vec![0xab]),
            other => panic!("expected a revert, got {:?}", other.map_err(|e| e.to_string())),
        }
    }

    #[test]
    fn eth_call_accepts_a_contract_as_caller() {
        // A relayer may dry-run a batch executor contract with msg.sender = that contract.
        let mut state = ShardedState::new();
        let contract_addr = [0x61u8; 20];
        let contract_id = AccountId::from_bytes(ace_runtime::crypto::legacy_idcom_evm(&contract_addr));
        state.insert(Account::with_evm_address(contract_id, contract_addr));
        state.set_code(&contract_id, vec![0x00]);

        let result = execute_eth_call(
            &state,
            ParsedEthCall {
                from: contract_addr,
                tx_kind: TxKind::Call(Address::from([0x62u8; 20])),
                value: U256::ZERO,
                gas: Some(100_000),
                data: Bytes::new(),
            },
        )
        .expect("eth_call from a contract");
        assert!(matches!(result, ExecutionResult::Success { .. }), "{result:?}");
    }

    #[test]
    fn runtime_erc20_eth_call_balance_of_reads_token_ledger() {
        let mut state = ShardedState::new();
        let owner = AccountId::from_bytes([7u8; 32]);
        state.insert(Account::new(owner));
        let mint = [8u8; 32];
        // Use owner as the mint authority for test
        token_runtime::create_mint(state.default_shard_mut(), &mint, 6, owner.as_bytes())
            .expect("mint");
        let owner_evm = AddressResolver::to_evm_address(&owner);
        // Credit the canonical AccountId (same as `resolve_evm_account_id` for this EVM address
        // when a native account is registered with `to_evm_address`), not `legacy_idcom_evm` only.
        token_runtime::mint_to_owner(
            state.default_shard_mut(),
            &mint,
            owner.as_bytes(),
            123_456,
            &owner,
        )
        .expect("mint tokens");

        let contract = token_runtime::runtime_erc20_address_for_mint(&mint);
        let mut calldata = vec![0x70, 0xa0, 0x82, 0x31];
        calldata.extend_from_slice(&[0u8; 12]);
        calldata.extend_from_slice(&owner_evm);

        let result = execute_eth_call(
            &state,
            ParsedEthCall {
                from: [0u8; 20],
                tx_kind: TxKind::Call(Address::from(contract)),
                value: U256::ZERO,
                gas: Some(100_000),
                data: Bytes::from(calldata),
            },
        )
        .expect("eth_call");

        match result {
            ExecutionResult::Success { output, .. } => match output {
                revm::primitives::Output::Call(data) => {
                    let bytes = data.to_vec();
                    assert_eq!(&bytes[24..32], &123_456u64.to_be_bytes());
                }
                other => panic!("unexpected output: {other:?}"),
            },
            other => panic!("unexpected result: {other:?}"),
        }

        let _ = parse_eth_address(&format!("0x{}", hex::encode(contract))).expect("address");
        assert!(!runtime_erc20_stub_code().is_empty());
    }

    /// A simulated runtime ERC-20 call below its fixed cost runs out of gas,
    /// as the executed transaction does.
    #[test]
    fn runtime_erc20_eth_call_below_its_cost_runs_out_of_gas() {
        let mut state = ShardedState::new();
        let owner = AccountId::from_bytes([7u8; 32]);
        state.insert(Account::new(owner));
        let mint = [8u8; 32];
        token_runtime::create_mint(state.default_shard_mut(), &mint, 6, owner.as_bytes())
            .expect("mint");
        let contract = token_runtime::runtime_erc20_address_for_mint(&mint);
        let mut calldata = vec![0x70, 0xa0, 0x82, 0x31];
        calldata.extend_from_slice(&[0u8; 32]);

        let call = |gas| {
            execute_eth_call(
                &state,
                ParsedEthCall {
                    from: [0u8; 20],
                    tx_kind: TxKind::Call(Address::from(contract)),
                    value: U256::ZERO,
                    gas: Some(gas),
                    data: Bytes::from(calldata.clone()),
                },
            )
            .expect("eth_call")
        };
        assert!(matches!(call(11_999), ExecutionResult::Halt { .. }));
        assert!(matches!(call(12_000), ExecutionResult::Success { .. }));
    }

    #[test]
    fn runtime_erc20_eth_call_name_and_symbol_read_metadata() {
        let mut state = ShardedState::new();
        let owner = AccountId::from_bytes([7u8; 32]);
        state.insert(Account::new(owner));
        let mint = [8u8; 32];
        token_runtime::create_mint(state.default_shard_mut(), &mint, 6, owner.as_bytes())
            .expect("mint");
        token_runtime::set_token_metadata(
            state.default_shard_mut(),
            &mint,
            "HFIP",
            "HFI Pay",
            "ipfs://hfip",
            owner.as_bytes(),
            &owner,
        )
        .expect("metadata");

        let contract = token_runtime::runtime_erc20_address_for_mint(&mint);
        for (selector, expected) in [
            ([0x06, 0xfd, 0xde, 0x03], "HFI Pay"),
            ([0x95, 0xd8, 0x9b, 0x41], "HFIP"),
        ] {
            let result = execute_eth_call(
                &state,
                ParsedEthCall {
                    from: [0u8; 20],
                    tx_kind: TxKind::Call(Address::from(contract)),
                    value: U256::ZERO,
                    gas: Some(100_000),
                    data: Bytes::from(selector.to_vec()),
                },
            )
            .expect("eth_call");

            match result {
                ExecutionResult::Success { output, .. } => match output {
                    revm::primitives::Output::Call(data) => {
                        let bytes = data.to_vec();
                        let len = u64::from_be_bytes(bytes[56..64].try_into().unwrap()) as usize;
                        assert_eq!(
                            String::from_utf8(bytes[64..64 + len].to_vec()).unwrap(),
                            expected
                        );
                    }
                    other => panic!("unexpected output: {other:?}"),
                },
                other => panic!("unexpected result: {other:?}"),
            }
        }
    }

    #[test]
    fn runtime_erc20_eth_call_balance_of_uses_alias_and_nondefault_shard_ledger() {
        let mut state = ShardedState::new();
        let owner = AccountId::from_bytes([9u8; 32]);
        let owner_evm = [0xabu8; 20];
        let shard = ace_model::sharded_state::ShardId(7);

        state.insert_into_shard(shard, Account::with_evm_address(owner, owner_evm));

        let mint = [0xacu8; 32];
        token_runtime::create_mint(state.shard_mut(shard), &mint, 6, owner.as_bytes())
            .expect("mint");
        token_runtime::mint_to_owner(
            state.shard_mut(shard),
            &mint,
            owner.as_bytes(),
            654_321,
            &owner,
        )
        .expect("mint tokens");

        let contract = token_runtime::runtime_erc20_address_for_mint(&mint);
        let mut calldata = vec![0x70, 0xa0, 0x82, 0x31];
        calldata.extend_from_slice(&[0u8; 12]);
        calldata.extend_from_slice(&owner_evm);

        let result = execute_eth_call(
            &state,
            ParsedEthCall {
                from: [0u8; 20],
                tx_kind: TxKind::Call(Address::from(contract)),
                value: U256::ZERO,
                gas: Some(100_000),
                data: Bytes::from(calldata),
            },
        )
        .expect("eth_call");

        match result {
            ExecutionResult::Success { output, .. } => match output {
                revm::primitives::Output::Call(data) => {
                    let bytes = data.to_vec();
                    assert_eq!(&bytes[24..32], &654_321u64.to_be_bytes());
                }
                other => panic!("unexpected output: {other:?}"),
            },
            other => panic!("unexpected result: {other:?}"),
        }
    }

    /// A log filter is kept and matched against every new log, so the number
    /// and size of its values are bounded.
    #[test]
    fn log_filter_values_are_bounded_and_well_formed() {
        let address = format!("0x{}", "ab".repeat(20));
        let topic = format!("0x{}", "cd".repeat(32));
        let parse = |filter: serde_json::Value| super::parse_eth_log_filter(&filter, 10, &|| None);
        assert!(parse(serde_json::json!({ "address": address, "topics": [topic, null] })).is_ok());

        let many = vec![address.clone(); super::MAX_LOG_FILTER_ALTERNATIVES + 1];
        assert!(parse(serde_json::json!({ "address": many })).is_err());
        let many = vec![topic.clone(); super::MAX_LOG_FILTER_ALTERNATIVES + 1];
        assert!(parse(serde_json::json!({ "topics": [many] })).is_err());
        assert!(parse(serde_json::json!({ "topics": [null, null, null, null, null] })).is_err());
        let huge = format!("0x{}", "a".repeat(1 << 20));
        assert!(parse(serde_json::json!({ "address": huge })).is_err());
        assert!(parse(serde_json::json!({ "topics": [address] })).is_err());
    }

    #[test]
    fn event_hub_log_filter_tracks_changes_and_history() {
        let hub = EthEventHub::new(16);
        let filter_id = hub
            .install_log_filter(EthLogFilter {
                addresses: Some(vec!["0x1111111111111111111111111111111111111111".into()]),
                ..EthLogFilter::default()
            })
            .unwrap();
        let log = crate::types::EthLog {
            address: "0x1111111111111111111111111111111111111111".into(),
            topics: vec![
                "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
            ],
            data: "0x".into(),
            block_number: "0x2".into(),
            transaction_hash: "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
                .into(),
            transaction_index: "0x0".into(),
            block_hash: "0xcccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc".into(),
            log_index: "0x0".into(),
            removed: false,
        };

        hub.publish_logs([log.clone()]);

        let changes = hub.get_filter_changes(&filter_id).unwrap();

        assert_eq!(changes.as_array().map(Vec::len), Some(1));
    }

    #[test]
    fn event_hub_block_and_pending_filters_are_incremental() {
        let hub = EthEventHub::new(16);
        let block_filter = hub.install_block_filter().unwrap();
        let pending_filter = hub.install_pending_tx_filter().unwrap();

        hub.publish_new_head(serde_json::json!({
            "hash": "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        }));
        hub.publish_pending_tx(
            "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".into(),
        );

        let block_changes = hub.get_filter_changes(&block_filter).unwrap();
        let pending_changes = hub.get_filter_changes(&pending_filter).unwrap();

        assert_eq!(block_changes.as_array().map(Vec::len), Some(1));
        assert_eq!(pending_changes.as_array().map(Vec::len), Some(1));

        let second_block_changes = hub.get_filter_changes(&block_filter).unwrap();
        let second_pending_changes = hub.get_filter_changes(&pending_filter).unwrap();
        assert_eq!(second_block_changes.as_array().map(Vec::len), Some(0));
        assert_eq!(second_pending_changes.as_array().map(Vec::len), Some(0));
    }

    #[test]
    fn event_hub_rejects_filter_install_when_limit_reached() {
        let hub = EthEventHub::with_limits(16, 1);
        let _first = hub.install_block_filter().unwrap();
        let err = hub.install_pending_tx_filter().unwrap_err();
        assert!(err.to_string().contains("too many installed filters"));
    }

    /// One client address cannot take every slot of the global filter cap.
    #[tokio::test]
    async fn filter_quota_is_per_client_ip() {
        let hub = EthEventHub::with_limits(16, 1024);
        let a = std::net::IpAddr::from([203, 0, 113, 1]);
        let b = std::net::IpAddr::from([203, 0, 113, 2]);
        crate::client_ip::scope(a, async {
            for _ in 0..crate::eth_rpc::MAX_FILTERS_PER_CLIENT {
                hub.install_block_filter().unwrap();
            }
            let err = hub.install_block_filter().unwrap_err();
            assert!(err.to_string().contains("for this client"));
        })
        .await;
        crate::client_ip::scope(b, async {
            hub.install_block_filter().expect("another client still gets a filter");
        })
        .await;
    }

    #[test]
    fn unsupported_subscription_kind_is_rejected() {
        let err = validate_subscription_kind("syncing").unwrap_err();
        assert!(err
            .to_string()
            .contains("unsupported subscription kind: syncing"));
    }

    #[test]
    fn hex_u256_accepts_canonical_odd_length_quantities() {
        assert_eq!(parse_hex_u256("0x0").unwrap(), U256::ZERO);
        assert_eq!(parse_hex_u256("0x1").unwrap(), U256::from(1));
        assert_eq!(parse_hex_u256("0xabc").unwrap(), U256::from(0xabc));
    }

    fn log_test_rpc() -> super::EthRpcImpl<ace_model::block_store::InMemoryBlockStore> {
        use crate::methods::{RpcState, TxReceiptStore};
        use ace_mempool::{Mempool, MempoolConfig};
        use ace_model::block_store::InMemoryBlockStore;
        use parking_lot::RwLock;
        use std::sync::atomic::AtomicU64;
        use std::sync::Arc;

        super::EthRpcImpl {
            shared: Arc::new(RpcState {
                state: Arc::new(RwLock::new(ShardedState::new())),
                block_store: Arc::new(RwLock::new(InMemoryBlockStore::new())),
                mempool: Arc::new(Mempool::new(MempoolConfig::default())),
                mempool_notify: None,
                current_slot: Arc::new(AtomicU64::new(0)),
                peer_count: Arc::new(AtomicU64::new(0)),
                peer_snapshot: Arc::new(std::sync::RwLock::new(Vec::new())),
                chain_id: 1,
                genesis_time_ms: 0,
                native_token: None,
                tx_receipt_store: Arc::new(RwLock::new(TxReceiptStore::new())),
                eth_events: Arc::new(EthEventHub::new(16)),
                outbound_tx: None,
                otp_store: Arc::new(RwLock::new(std::collections::HashMap::new())),
                tps_samples: Arc::new(RwLock::new(std::collections::VecDeque::new())),
                validator_admission_policy: String::new(),
                founder_id_com: None,
                validator_count: 1,
                validator: false,
                public_node_roles: Vec::new(),
                public_rpc: true,
                encrypted_lane: None,
            }),
        }
    }

    /// Stores block `slot` with one receipt that used `gas_used` and emitted `logs` logs.
    fn store_block_with_logs(
        rpc: &super::EthRpcImpl<ace_model::block_store::InMemoryBlockStore>,
        slot: u64,
        gas_used: u64,
        logs: usize,
    ) {
        use super::encode_block_receipt_summary;
        use ace_model::block_store::BlockStore as _;
        use ace_runtime::types::block::{Block, BlockHeader};

        let log = |index: usize| crate::types::EthLog {
            address: format!("0x{}", "11".repeat(20)),
            topics: vec![],
            data: "0x".into(),
            block_number: format!("0x{slot:x}"),
            transaction_hash: format!("0x{}", hex::encode([slot as u8; 32])),
            transaction_index: "0x0".into(),
            block_hash: format!("0x{}", hex::encode([slot as u8; 32])),
            log_index: format!("0x{index:x}"),
            removed: false,
        };
        let receipts = vec![RpcTransactionReceipt {
            transaction_hash: hex::encode([slot as u8; 32]),
            external_transaction_hash: None,
            block_slot: slot,
            block_hash: hex::encode([slot as u8; 32]),
            transaction_index: 0,
            from: hex::encode([4u8; 32]),
            status: true,
            error: None,
            state_changes: vec![],
            gas_used: Some(gas_used),
            contract_address: None,
            evm_logs: (0..logs).map(log).collect(),
            encrypted_inner: None,
        }];
        let mut store = rpc.shared.block_store.write();
        store
            .put_block_with_receipt_summary(Block {
                header: BlockHeader {
                    slot,
                    parent_hash: [0u8; 32],
                    state_root: [1u8; 32],
                    tx_merkle_root: [2u8; 32],
                    attest_merkle_root: [2u8; 32],
                    poh_hash: [4u8; 32],
                    leader_idcom: [3u8; 32],
                    timestamp: 1000 + slot * 400,
                    tx_count: 0,
                    round: 0,
                    next_committee_root: [0u8; 32],
                    mev_ace_material_hash: [0u8; 32],
                },
                transactions: vec![],
                mev_ace: Default::default(),
                encrypted: vec![],
                round_timeouts: Vec::new(),
            }, encode_block_receipt_summary(&receipts), None)
            .unwrap();
        drop(store);
        rpc.shared.tx_receipt_store.write().put_receipts(receipts);
    }

    /// A range holding more logs than the result cap is refused, not returned cut short.
    #[test]
    fn get_logs_refuses_a_range_over_the_result_cap() {
        use super::EthRpcServer;

        let rpc = log_test_rpc();
        store_block_with_logs(&rpc, 1, 0, 6_000);
        store_block_with_logs(&rpc, 2, 0, 4_000);
        let range = |to: &str| serde_json::json!({ "fromBlock": "0x1", "toBlock": to });
        assert_eq!(rpc.eth_get_logs(range("0x2")).unwrap().len(), 10_000);

        store_block_with_logs(&rpc, 3, 0, 1);
        let err = rpc.eth_get_logs(range("0x3")).unwrap_err();
        assert!(err.to_string().contains("query returned more than 10000 results"), "{err}");
    }

    /// `latest` and omitted bounds mean the stored head, as for
    /// eth_getBlockByNumber, while consensus decides the next height.
    #[test]
    fn get_logs_latest_is_the_stored_head() {
        use super::EthRpcServer;

        let rpc = log_test_rpc();
        store_block_with_logs(&rpc, 1, 0, 1);
        store_block_with_logs(&rpc, 2, 0, 2);
        rpc.shared.current_slot.store(3, std::sync::atomic::Ordering::Relaxed);

        let latest = serde_json::json!({ "fromBlock": "latest", "toBlock": "latest" });
        assert_eq!(rpc.eth_get_logs(latest).unwrap().len(), 2);
        assert_eq!(rpc.eth_get_logs(serde_json::json!({})).unwrap().len(), 2);
    }

    /// A filter whose unread events were dropped from the buffer is refused
    /// and removed, instead of returning the remaining events as complete.
    #[test]
    fn filter_behind_the_event_buffer_is_refused_and_removed() {
        let hub = EthEventHub::new(2);
        let block_filter = hub.install_block_filter().unwrap();
        let head = |n: u8| serde_json::json!({ "hash": format!("0x{}", hex::encode([n; 32])) });
        hub.publish_new_head(head(1));
        assert_eq!(hub.get_filter_changes(&block_filter).unwrap().as_array().map(Vec::len), Some(1));

        for n in 2..=4 {
            hub.publish_new_head(head(n));
        }
        let err = hub.get_filter_changes(&block_filter).unwrap_err();
        assert!(err.to_string().contains("fell behind the event buffer"), "{err}");
        let err = hub.get_filter_changes(&block_filter).unwrap_err();
        assert!(err.to_string().contains("unknown filter id"), "{err}");
    }

    /// eth_feeHistory reports the requested blocks and their gas use.
    /// Under the 2026-11-21 rules an EVM transaction pays 1 gwei for each unit of gas, so the gas price, the base
    /// fee of a block and the effective gas price of a receipt report it; they were all zero, and a wallet showed
    /// a fee of zero for a transaction that was charged one.
    #[test]
    fn the_gas_price_in_force_is_reported() {
        use super::EthRpcServer;

        assert_eq!(super::evm_gas_price_wei(122_776, 1), 1_000_000_000);
        // The testnet applies the 2026-11-21 rules from genesis.
        assert_eq!(super::evm_gas_price_wei(122_766, 1), 1_000_000_000);

        let mut rpc = log_test_rpc();
        std::sync::Arc::get_mut(&mut rpc.shared).unwrap().chain_id = 122_776;
        store_block_with_logs(&rpc, 0, 0, 0);
        store_block_with_logs(&rpc, 1, 0, 0);
        assert_eq!(rpc.eth_gas_price().unwrap(), "0x3b9aca00");
        let history = rpc.eth_fee_history("0x1".into(), "0x1".into(), None).unwrap();
        assert_eq!(history["baseFeePerGas"], serde_json::json!(["0x3b9aca00", "0x3b9aca00"]));
        let block = rpc.eth_get_block_by_number("0x1".into(), false).unwrap().unwrap();
        assert_eq!(block.base_fee_per_gas, "0x3b9aca00");
    }

    #[test]
    fn fee_history_reports_the_requested_blocks() {
        use super::EthRpcServer;

        let rpc = log_test_rpc();
        for (slot, gas_used) in [(0, 0), (1, 3_000_000), (2, 15_000_000), (3, 0)] {
            store_block_with_logs(&rpc, slot, gas_used, 0);
        }
        rpc.shared.current_slot.store(4, std::sync::atomic::Ordering::Relaxed);

        let history = rpc.eth_fee_history("0x2".into(), "0x2".into(), Some(vec![50.0])).unwrap();
        assert_eq!(history["oldestBlock"], "0x1");
        assert_eq!(history["gasUsedRatio"], serde_json::json!([0.1, 0.5]));
        assert_eq!(history["baseFeePerGas"], serde_json::json!(["0x3b9aca00", "0x3b9aca00", "0x3b9aca00"]));
        assert_eq!(history["reward"], serde_json::json!([["0x0"], ["0x0"]]));

        // More blocks than exist back to genesis are cut at block 0, as in geth.
        let history = rpc.eth_fee_history("0x10".into(), "latest".into(), None).unwrap();
        assert_eq!(history["oldestBlock"], "0x0");
        assert_eq!(history["gasUsedRatio"], serde_json::json!([0.0, 0.1, 0.5, 0.0]));

        assert!(rpc.eth_fee_history("0x1".into(), "0x4".into(), None).is_err());
    }

    /// eth_feeHistory refuses more reward percentiles than it reports, before it
    /// builds the blocks-by-percentiles reward matrix.
    #[test]
    fn fee_history_refuses_too_many_reward_percentiles() {
        use super::EthRpcServer;

        let rpc = log_test_rpc();
        store_block_with_logs(&rpc, 0, 0, 0);
        let history = rpc.eth_fee_history("0x1".into(), "0x0".into(), Some(vec![50.0; 100])).unwrap();
        assert_eq!(history["reward"][0].as_array().map(Vec::len), Some(100));
        let err = rpc.eth_fee_history("0x1".into(), "0x0".into(), Some(vec![50.0; 101])).unwrap_err();
        assert!(err.to_string().contains("too many reward percentiles"), "{err}");
    }

    /// eth_getFilterLogs answers the filter's whole block range from the receipt store, so
    /// a filter installed with a fromBlock older than the event buffer gets those logs.
    #[test]
    fn filter_logs_cover_a_from_block_older_than_the_event_buffer() {
        use super::EthRpcServer;

        let rpc = log_test_rpc();
        // Blocks applied before the filter was installed; the event buffer never saw them.
        store_block_with_logs(&rpc, 1, 21_000, 1);
        store_block_with_logs(&rpc, 2, 21_000, 2);
        let filter_id = rpc
            .eth_new_filter(serde_json::json!({ "fromBlock": "0x1", "toBlock": "0x2" }))
            .unwrap();
        assert_eq!(rpc.eth_get_filter_logs(filter_id).unwrap().len(), 3);
    }

    /// A native transaction's receipt has no EVM gas. Its gasUsed is the 0 that the
    /// cumulative value and the block's gasUsed count for it, so they reconcile.
    #[test]
    fn native_receipt_gas_used_matches_the_cumulative_value() {
        let tx = Transaction::new(
            vec![0x01],
            Attestation {
                obj_hash: [0u8; 32],
                idcom: [1u8; 32],
                domain: Domain::new(1337, 7),
                context_tag: [0u8; 16],
                credential: TaggedSignature::ed25519([0u8; 64]),
            },
        );
        let receipt = RpcTransactionReceipt {
            transaction_hash: hex::encode([2u8; 32]),
            external_transaction_hash: None,
            block_slot: 7,
            block_hash: hex::encode([3u8; 32]),
            transaction_index: 0,
            from: hex::encode([4u8; 32]),
            status: true,
            error: None,
            state_changes: vec![],
            gas_used: None,
            contract_address: None,
            evm_logs: vec![],
            encrypted_inner: None,
        };
        let block_gas_used = super::BlockReceiptSummary::from_receipts(std::slice::from_ref(&receipt)).gas_used;

        let eth_receipt = build_eth_receipt(&receipt, Some(&tx), 7, block_gas_used);

        assert_eq!(eth_receipt.gas_used, eth_receipt.cumulative_gas_used);
        assert_eq!(eth_receipt.gas_used, format!("0x{block_gas_used:x}"));
    }

    /// eth_call and eth_estimateGas register the ACE precompiles that executed
    /// transactions register, so a call to one returns its output and gas.
    #[test]
    fn eth_call_runs_the_ace_precompiles() {
        let state = ShardedState::new();
        let id_com = [0x6au8; 32];
        let mut resolve_svm_address = [0u8; 20];
        resolve_svm_address[18] = 0x01;
        resolve_svm_address[19] = 0x07;
        let call = ParsedEthCall {
            from: [0x6bu8; 20],
            tx_kind: TxKind::Call(Address::from(resolve_svm_address)),
            value: U256::ZERO,
            gas: None,
            data: Bytes::copy_from_slice(&id_com),
        };

        match execute_eth_call(&state, call.clone()).expect("eth_call") {
            ExecutionResult::Success { output, .. } => assert_eq!(
                output.data().to_vec(),
                AddressResolver::to_svm_address(&AccountId::from_bytes(id_com)).to_vec()
            ),
            other => panic!("{other:?}"),
        }
        // 21000 intrinsic + 32 bytes of calldata at 16 + the precompile's 100 + 3 per byte.
        let estimate = estimate_gas_on_chain(&state, call, 1, 0, 0, true).expect("estimate");
        assert_eq!(estimate, 21_000 + 32 * 16 + 100 + 3 * 32);
    }

    /// eth_call and eth_estimateGas run on the stored head, so a contract sees its
    /// height as `block.number`, as executed transactions see their slot.
    #[test]
    fn eth_call_and_estimate_gas_see_the_head_as_the_block_number() {
        use super::EthRpcServer;

        let rpc = log_test_rpc();
        store_block_with_logs(&rpc, 5, 0, 0);
        rpc.shared.current_slot.store(6, std::sync::atomic::Ordering::Relaxed);
        let deploy = |addr: [u8; 20], code: Vec<u8>| {
            let id = AccountId::from_bytes(ace_runtime::crypto::legacy_idcom_evm(&addr));
            let mut state = rpc.shared.state.write();
            let shard = state.default_shard_mut();
            shard.insert(Account::with_evm_address(id, addr));
            shard.set_code(&id, code);
        };
        // NUMBER PUSH1 0 MSTORE PUSH1 32 PUSH1 0 RETURN: return block.number.
        deploy([0x71; 20], vec![0x43, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3]);
        // NUMBER PUSH1 8 JUMPI PUSH1 0 DUP1 REVERT JUMPDEST STOP: revert at block 0.
        deploy([0x72; 20], vec![0x43, 0x60, 0x08, 0x57, 0x60, 0x00, 0x80, 0xfd, 0x5b, 0x00]);

        let call = |to: u8| serde_json::json!({ "to": format!("0x{}", hex::encode([to; 20])) });
        assert_eq!(rpc.eth_call(call(0x71), None).unwrap(), format!("0x{:064x}", 5));
        assert!(rpc.eth_estimate_gas(call(0x72), None).is_ok());
    }

    /// The call object takes its call data from the standard `input` field, or
    /// from `data`; when both are set they must be equal, as in geth.
    #[test]
    fn call_object_reads_input_and_data() {
        use super::parse_eth_call_object;

        let to = format!("0x{}", "22".repeat(20));
        let parse = |object: serde_json::Value| parse_eth_call_object(&object).map(|call| (call.tx_kind, call.data));
        let called = TxKind::Call(Address::from([0x22; 20]));
        let selector = Bytes::from(vec![0x70, 0xa0, 0x82, 0x31]);

        assert_eq!(parse(serde_json::json!({ "to": to, "input": "0x70a08231" })).unwrap(), (called, selector.clone()));
        assert_eq!(parse(serde_json::json!({ "to": to, "data": "0x70a08231" })).unwrap(), (called, selector.clone()));
        assert_eq!(
            parse(serde_json::json!({ "to": to, "input": "0x70a08231", "data": "0x70a08231" })).unwrap(),
            (called, selector.clone())
        );
        assert_eq!(parse(serde_json::json!({ "to": to })).unwrap(), (called, Bytes::new()));
        assert_eq!(parse(serde_json::json!({ "input": "0x6000" })).unwrap(), (TxKind::Create, Bytes::from(vec![0x60, 0x00])));
        let err = parse(serde_json::json!({ "to": to, "input": "0x70a08231", "data": "0x" })).unwrap_err();
        assert!(err.to_string().contains("not equal"), "{err}");
    }

    /// eth_getLogs refuses a range reaching a block whose receipts were evicted
    /// from the bounded receipt store, instead of returning the rest as complete.
    #[test]
    fn get_logs_refuses_a_range_with_evicted_receipts() {
        use super::{encode_block_receipt_summary, EthRpcServer};
        use crate::methods::TxReceiptStore;
        use ace_model::block_store::BlockStore as _;
        use ace_runtime::types::block::{Block, BlockHeader};

        let rpc = log_test_rpc();
        *rpc.shared.tx_receipt_store.write() = TxReceiptStore::with_max_receipts(1);
        // What the node does when it applies a block with one transaction that emits one log.
        let apply = |slot: u64| {
            let tx = Transaction::new(
                vec![slot as u8],
                Attestation {
                    obj_hash: [0u8; 32],
                    idcom: [1u8; 32],
                    domain: Domain::new(1, slot as u32),
                    context_tag: [0u8; 16],
                    credential: TaggedSignature::ed25519([0u8; 64]),
                },
            );
            let receipts = vec![RpcTransactionReceipt {
                transaction_hash: hex::encode([slot as u8; 32]),
                external_transaction_hash: None,
                block_slot: slot,
                block_hash: hex::encode([slot as u8; 32]),
                transaction_index: 0,
                from: hex::encode([4u8; 32]),
                status: true,
                error: None,
                state_changes: vec![],
                gas_used: Some(21_000),
                contract_address: None,
                evm_logs: vec![crate::types::EthLog {
                    address: format!("0x{}", "11".repeat(20)),
                    topics: vec![],
                    data: "0x".into(),
                    block_number: format!("0x{slot:x}"),
                    transaction_hash: format!("0x{}", hex::encode([slot as u8; 32])),
                    transaction_index: "0x0".into(),
                    block_hash: format!("0x{}", hex::encode([slot as u8; 32])),
                    log_index: "0x0".into(),
                    removed: false,
                }],
                encrypted_inner: None,
            }];
            let mut store = rpc.shared.block_store.write();
            store
                .put_block_with_receipt_summary(Block {
                    header: BlockHeader {
                        slot,
                        parent_hash: [0u8; 32],
                        state_root: [1u8; 32],
                        tx_merkle_root: [2u8; 32],
                        attest_merkle_root: [2u8; 32],
                        poh_hash: [4u8; 32],
                        leader_idcom: [3u8; 32],
                        timestamp: 1000 + slot * 400,
                        tx_count: 1,
                        round: 0,
                        next_committee_root: [0u8; 32],
                        mev_ace_material_hash: [0u8; 32],
                    },
                    transactions: vec![tx],
                    mev_ace: Default::default(),
                    encrypted: vec![],
                    round_timeouts: Vec::new(),
                }, encode_block_receipt_summary(&receipts), None)
                .unwrap();
            drop(store);
            rpc.shared.tx_receipt_store.write().put_receipts(receipts);
        };
        apply(1);
        apply(2);
        assert!(rpc.shared.tx_receipt_store.read().get_receipts_for_slot(1).is_empty());

        let range = |from: &str| serde_json::json!({ "fromBlock": from, "toBlock": "0x2" });
        assert_eq!(rpc.eth_get_logs(range("0x2")).unwrap().len(), 1);
        let err = rpc.eth_get_logs(range("0x1")).unwrap_err();
        assert!(err.to_string().contains("history of block 1 is not available"), "{err}");
        // A log filter over the same range is refused the same way.
        let filter_id = rpc.eth_new_filter(range("0x1")).unwrap();
        let err = rpc.eth_get_filter_logs(filter_id).unwrap_err();
        assert!(err.to_string().contains("history of block 1 is not available"), "{err}");
    }

    /// A history range below the receipt floor is refused without reading the block store. It used
    /// to read every block of the range under the block store lock first, which held up the node's
    /// next block commit for seconds when an indexer polled eth_getLogs over an evicted 1,000-slot range.
    #[test]
    fn history_below_the_receipt_floor_is_refused_without_the_block_store() {
        let rpc = log_test_rpc();
        rpc.shared.tx_receipt_store.write().raise_history_floor(2);
        let block_store = rpc.shared.block_store.clone();
        // The node holds the block store while it commits a block.
        let commit = block_store.write();
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let held = super::held_history(&rpc.shared, 1, 1_000).map(|_| ()).map_err(|e| e.to_string());
            let _ = done_tx.send(held);
        });
        let result = done_rx.recv_timeout(std::time::Duration::from_secs(5));
        drop(commit);
        let err = result.expect("the history check waited for the block store").unwrap_err();
        assert!(err.contains("history of block 1 is not available"), "{err}");
    }

    /// A node without persistent storage evicts old block bodies as well as
    /// old receipts. History queries reaching below the history floor are refused, by range, by block
    /// hash and per block, instead of skipping the slots without a body and returning the rest as
    /// complete; an empty slot above the floor still answers with no logs.
    #[test]
    fn history_below_the_floor_is_refused_when_bodies_and_receipts_are_evicted() {
        use super::EthRpcServer;
        use crate::methods::TxReceiptStore;
        use ace_model::block_store::{BlockStore as _, InMemoryBlockStore};
        use ace_runtime::types::block::{Block, BlockHeader};

        let rpc = log_test_rpc();
        *rpc.shared.block_store.write() = InMemoryBlockStore::with_max_blocks(1);
        *rpc.shared.tx_receipt_store.write() = TxReceiptStore::with_max_receipts(1);
        // A block with one transaction that emits one log, applied as the node applies it.
        let apply = |slot: u64| -> Block {
            let tx = Transaction::new(
                vec![slot as u8],
                Attestation {
                    obj_hash: [0u8; 32],
                    idcom: [1u8; 32],
                    domain: Domain::new(1, slot as u32),
                    context_tag: [0u8; 16],
                    credential: TaggedSignature::ed25519([0u8; 64]),
                },
            );
            let block = Block {
                header: BlockHeader {
                    slot,
                    parent_hash: [0u8; 32],
                    state_root: [1u8; 32],
                    tx_merkle_root: [2u8; 32],
                    attest_merkle_root: [2u8; 32],
                    poh_hash: [4u8; 32],
                    leader_idcom: [3u8; 32],
                    timestamp: 1000 + slot * 400,
                    tx_count: 1,
                    round: 0,
                    next_committee_root: [0u8; 32],
                    mev_ace_material_hash: [0u8; 32],
                },
                transactions: vec![tx],
                mev_ace: Default::default(),
                encrypted: vec![],
                round_timeouts: Vec::new(),
            };
            let hash = format!("0x{}", hex::encode(block.hash()));
            let receipt = RpcTransactionReceipt {
                transaction_hash: hex::encode([slot as u8; 32]),
                external_transaction_hash: None,
                block_slot: slot,
                block_hash: hash.clone(),
                transaction_index: 0,
                from: hex::encode([4u8; 32]),
                status: true,
                error: None,
                state_changes: vec![],
                gas_used: Some(21_000),
                contract_address: None,
                evm_logs: vec![crate::types::EthLog {
                    address: format!("0x{}", "11".repeat(20)),
                    topics: vec![],
                    data: "0x".into(),
                    block_number: format!("0x{slot:x}"),
                    transaction_hash: format!("0x{}", hex::encode([slot as u8; 32])),
                    transaction_index: "0x0".into(),
                    block_hash: hash,
                    log_index: "0x0".into(),
                    removed: false,
                }],
                encrypted_inner: None,
            };
            rpc.shared.block_store.write().put_block(block.clone()).unwrap();
            rpc.shared.tx_receipt_store.write().put_receipts(vec![receipt]);
            block
        };
        let evicted = apply(1);
        apply(3);
        assert!(rpc.shared.block_store.read().get_block_by_slot(1).is_none());
        assert!(rpc.shared.tx_receipt_store.read().get_receipts_for_slot(1).is_empty());

        let range = |from: &str, to: &str| serde_json::json!({ "fromBlock": from, "toBlock": to });
        // Slot 1 lost its body and its receipts: the range is refused, not answered from slot 3 alone.
        let err = rpc.eth_get_logs(range("0x1", "0x3")).unwrap_err();
        assert!(err.to_string().contains("history of block 1 is not available"), "{err}");
        let filter_id = rpc.eth_new_filter(range("0x1", "0x3")).unwrap();
        assert!(rpc.eth_get_filter_logs(filter_id).is_err());
        let by_hash = serde_json::json!({ "blockHash": format!("0x{}", hex::encode(evicted.hash())) });
        assert!(rpc.eth_get_logs(by_hash).is_err());
        let err = rpc.eth_get_block_receipts("0x1".into()).unwrap_err();
        assert!(err.to_string().contains("history of block 1 is not available"), "{err}");
        // Slot 2 is above the floor and holds no block: an empty slot without logs.
        assert!(rpc.eth_get_logs(range("0x2", "0x2")).unwrap().is_empty());
        assert_eq!(rpc.eth_get_logs(range("0x2", "0x3")).unwrap().len(), 1);
        assert_eq!(rpc.eth_get_block_receipts("0x3".into()).unwrap().len(), 1);
    }

    /// The coverage check and the answer of a history query read the same receipts.
    /// While the node keeps applying blocks and evicting the oldest receipts, a query over the oldest held
    /// blocks either succeeds with every log and receipt of its range or is refused; it never succeeds
    /// with receipts evicted between the check and the answer.
    #[test]
    fn history_queries_answer_from_the_receipts_they_checked_while_receipts_are_evicted() {
        use super::{encode_block_receipt_summary, EthRpcServer};
        use crate::methods::TxReceiptStore;
        use ace_model::block_store::BlockStore as _;
        use ace_runtime::types::block::{Block, BlockHeader};
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;

        const HELD: u64 = 8;
        const BLOCKS: u64 = 5_000;
        let rpc = log_test_rpc();
        *rpc.shared.tx_receipt_store.write() = TxReceiptStore::with_max_receipts(HELD as usize);
        // A block with one transaction that emits one log, applied as the node applies it.
        let apply = |shared: &crate::methods::RpcState<ace_model::block_store::InMemoryBlockStore>, slot: u64| {
            let mut tx_hash = [0u8; 32];
            tx_hash[..8].copy_from_slice(&slot.to_be_bytes());
            let tx = Transaction::new(
                slot.to_be_bytes().to_vec(),
                Attestation {
                    obj_hash: [0u8; 32],
                    idcom: [1u8; 32],
                    domain: Domain::new(1, slot as u32),
                    context_tag: [0u8; 16],
                    credential: TaggedSignature::ed25519([0u8; 64]),
                },
            );
            let block = Block {
                header: BlockHeader {
                    slot,
                    parent_hash: [0u8; 32],
                    state_root: [1u8; 32],
                    tx_merkle_root: [2u8; 32],
                    attest_merkle_root: [2u8; 32],
                    poh_hash: [4u8; 32],
                    leader_idcom: [3u8; 32],
                    timestamp: 1000 + slot * 400,
                    tx_count: 1,
                    round: 0,
                    next_committee_root: [0u8; 32],
                    mev_ace_material_hash: [0u8; 32],
                },
                transactions: vec![tx],
                mev_ace: Default::default(),
                encrypted: vec![],
                round_timeouts: Vec::new(),
            };
            let hash = format!("0x{}", hex::encode(block.hash()));
            let receipt = RpcTransactionReceipt {
                transaction_hash: hex::encode(tx_hash),
                external_transaction_hash: None,
                block_slot: slot,
                block_hash: hash.clone(),
                transaction_index: 0,
                from: hex::encode([4u8; 32]),
                status: true,
                error: None,
                state_changes: vec![],
                gas_used: Some(21_000),
                contract_address: None,
                evm_logs: vec![crate::types::EthLog {
                    address: format!("0x{}", "11".repeat(20)),
                    topics: vec![],
                    data: "0x".into(),
                    block_number: format!("0x{slot:x}"),
                    transaction_hash: format!("0x{}", hex::encode(tx_hash)),
                    transaction_index: "0x0".into(),
                    block_hash: hash,
                    log_index: "0x0".into(),
                    removed: false,
                }],
                encrypted_inner: None,
            };
            let summary = encode_block_receipt_summary(std::slice::from_ref(&receipt));
            shared.block_store.write().put_block_with_receipt_summary(block, summary, None).unwrap();
            shared.tx_receipt_store.write().put_receipts(vec![receipt]);
        };
        for slot in 1..=HELD {
            apply(&rpc.shared, slot);
        }

        let done = Arc::new(AtomicBool::new(false));
        let writer = {
            let shared = Arc::clone(&rpc.shared);
            let done = Arc::clone(&done);
            std::thread::spawn(move || {
                for slot in HELD + 1..=BLOCKS {
                    apply(&shared, slot);
                }
                done.store(true, Ordering::SeqCst);
            })
        };
        let (mut answered, mut refused) = (0u64, 0u64);
        while !done.load(Ordering::SeqCst) {
            let head = rpc.shared.block_store.read().latest_slot();
            let from = head + 1 - HELD;
            let range = serde_json::json!({ "fromBlock": format!("0x{from:x}"), "toBlock": format!("0x{head:x}") });
            match rpc.eth_get_logs(range) {
                Ok(logs) => {
                    assert_eq!(logs.len() as u64, HELD, "logs of blocks {from}..={head}");
                    answered += 1;
                }
                Err(err) => {
                    assert!(err.to_string().contains("is not available"), "{err}");
                    refused += 1;
                }
            }
            match rpc.eth_get_block_receipts(format!("0x{from:x}")) {
                Ok(receipts) => assert_eq!(receipts.len(), 1, "receipts of block {from}"),
                Err(err) => assert!(err.to_string().contains("is not available"), "{err}"),
            }
        }
        writer.join().unwrap();
        assert!(answered + refused > 0);
    }

    /// Block 6 executes the decrypted inner transactions of two Valid envelopes of block 5 (an
    /// EVM contract call and a native transfer that failed) before its own transaction. The eth_*
    /// methods serve them under their `env_hash` from their receipts, listed before the block's
    /// own transaction, whose receipt position follows them.
    #[test]
    fn decrypted_inner_transactions_are_served_under_env_hash_before_the_block_transactions() {
        use super::{encode_block_receipt_summary, EthRpcServer};
        use crate::types::RpcEncryptedInner;
        use ace_model::block_store::BlockStore as _;
        use ace_runtime::types::block::{Block, BlockHeader, EncryptedLaneResolution, EnvelopeVerdict};

        let rpc = log_test_rpc();
        // Block 5 carries the three envelopes (a block lists its decrypted transactions'
        // hashes from them).
        let members = (0..4u8)
            .map(|i| {
                let (ek, _) = ace_te::derive_member_keypair(&[i; 32], &[0x6e; 32], 1, 0);
                ace_te::Member { id_com: [i + 1; 32], signing_pubkey: vec![i; 1312], ek, key_period: 0 }
            })
            .collect();
        let committee = ace_te::Committee::new([0x6e; 32], 1, members).unwrap();
        let mut parent = Block {
            header: BlockHeader {
                slot: 5,
                parent_hash: [4u8; 32],
                state_root: [1u8; 32],
                tx_merkle_root: [2u8; 32],
                attest_merkle_root: [2u8; 32],
                poh_hash: [4u8; 32],
                leader_idcom: [3u8; 32],
                timestamp: 3000,
                tx_count: 0,
                round: 0,
                next_committee_root: [0u8; 32],
                mev_ace_material_hash: [0u8; 32],
            },
            transactions: vec![],
            mev_ace: EncryptedLaneResolution::default(),
            encrypted: vec![],
            round_timeouts: Vec::new(),
        };
        parent.encrypted = (0..3u8)
            .map(|i| ace_runtime::types::block::EncryptedEnvelope {
                envelope: ace_te::encrypt(&committee, [0x33; 32], [5, 9, 6][usize::from(i)], 0, &[i + 7; 32], b"inner").unwrap(),
                credential: TaggedSignature::ed25519([0u8; 64]),
            })
            .collect();
        let own_tx = Transaction::new(
            vec![0x11, 7],
            Attestation {
                obj_hash: [7u8; 32],
                idcom: [1u8; 32],
                domain: Domain::new(1, 6),
                context_tag: [0u8; 16],
                credential: TaggedSignature::ed25519([0u8; 64]),
            },
        );
        let block = Block {
            header: BlockHeader {
                slot: 6,
                parent_hash: parent.hash(),
                state_root: [1u8; 32],
                tx_merkle_root: [2u8; 32],
                attest_merkle_root: [2u8; 32],
                poh_hash: [4u8; 32],
                leader_idcom: [3u8; 32],
                timestamp: 3400,
                tx_count: 1,
                round: 0,
                next_committee_root: [0u8; 32],
                mev_ace_material_hash: [0u8; 32],
            },
            transactions: vec![own_tx.clone()],
            // Verdicts for block 5's three envelopes: two Valid, one Undecryptable.
            mev_ace: EncryptedLaneResolution {
                verdicts: vec![
                    EnvelopeVerdict::Valid { k: [1u8; 32] },
                    EnvelopeVerdict::Undecryptable,
                    EnvelopeVerdict::Valid { k: [2u8; 32] },
                ],
                responses: vec![],
            },
            encrypted: vec![],
            round_timeouts: Vec::new(),
        };
        let block_hash = hex::encode(block.hash());
        let [env_call, env_transfer]: [[u8; 32]; 2] =
            crate::encrypted_lane::decrypted_tx_hashes(&block, &parent).try_into().unwrap();
        let to = [0x22u8; 20];
        let mut call_payload = vec![0x10];
        call_payload.extend_from_slice(&to);
        call_payload.extend_from_slice(&3u64.to_le_bytes());
        call_payload.extend_from_slice(&50_000u64.to_le_bytes());
        call_payload.extend_from_slice(&[0xa9, 0x05, 0x9c, 0xbb]);
        let log = crate::types::EthLog {
            address: format!("0x{}", hex::encode(to)),
            topics: vec![format!("0x{}", "dd".repeat(32))],
            data: "0x01".into(),
            block_number: "0x6".into(),
            transaction_hash: format!("0x{}", hex::encode(env_call)),
            transaction_index: "0x0".into(),
            block_hash: format!("0x{block_hash}"),
            log_index: "0x0".into(),
            removed: false,
        };
        let receipt = |index: u32, hash: [u8; 32], status: bool, gas_used: u64, inner: Option<RpcEncryptedInner>| {
            RpcTransactionReceipt {
                transaction_hash: hex::encode(hash),
                external_transaction_hash: None,
                block_slot: 6,
                block_hash: block_hash.clone(),
                transaction_index: index,
                from: hex::encode([9u8; 32]),
                status,
                error: None,
                state_changes: vec![],
                gas_used: Some(gas_used),
                contract_address: None,
                evm_logs: if index == 0 { vec![log.clone()] } else { vec![] },
                encrypted_inner: inner,
            }
        };
        let receipts = vec![
            receipt(
                0,
                env_call,
                true,
                31_000,
                Some(RpcEncryptedInner {
                    payload: hex::encode(&call_payload),
                    nonce: 5,
                    evm_from: "33".repeat(20),
                }),
            ),
            receipt(
                1,
                env_transfer,
                false,
                0,
                Some(RpcEncryptedInner {
                    payload: "01ab".into(),
                    nonce: 6,
                    evm_from: "33".repeat(20),
                }),
            ),
            receipt(2, own_tx.tx_hash(), true, 21_000, None),
        ];
        rpc.shared
            .block_store
            .write()
            .put_block_with_receipt_summary(parent, encode_block_receipt_summary(&[]), None)
            .unwrap();
        rpc.shared
            .block_store
            .write()
            .put_block_with_receipt_summary(block.clone(), encode_block_receipt_summary(&receipts), None)
            .unwrap();
        rpc.shared.tx_receipt_store.write().put_receipts(receipts);
        let hash = |h: [u8; 32]| format!("0x{}", hex::encode(h));

        // The receipt and logs under env_hash are those of the execution.
        let r = rpc.eth_get_transaction_receipt(hash(env_call)).unwrap().unwrap();
        assert_eq!(r.transaction_hash, hash(env_call));
        assert_eq!(r.transaction_index, "0x0");
        assert_eq!(r.block_number, "0x6");
        assert_eq!(r.status, "0x1");
        assert_eq!(r.gas_used, "0x7918");
        assert_eq!(r.logs, vec![log.clone()]);
        assert_eq!(r.from, format!("0x{}", "33".repeat(20)));
        assert_eq!(r.to, Some(format!("0x{}", hex::encode(to))));
        assert_eq!(r.effective_gas_price, "0x0");
        let failed = rpc.eth_get_transaction_receipt(hash(env_transfer)).unwrap().unwrap();
        assert_eq!((failed.status.as_str(), failed.to), ("0x0", None));
        // The block's own transaction follows the decrypted ones.
        let own = rpc.eth_get_transaction_receipt(hash(own_tx.tx_hash())).unwrap().unwrap();
        assert_eq!(own.transaction_index, "0x2");
        assert_eq!(own.cumulative_gas_used, format!("0x{:x}", 31_000 + 21_000));
        assert_eq!(rpc.eth_get_block_receipts("0x6".into()).unwrap().len(), 3);

        // eth_getTransactionByHash: the payer's EVM address, the envelope nonce, gas price zero,
        // no signature, aceEncrypted.
        let tx = rpc.eth_get_transaction_by_hash(hash(env_call)).unwrap().unwrap();
        assert_eq!(
            tx,
            serde_json::json!({
                "hash": hash(env_call),
                "nonce": "0x5",
                "blockHash": format!("0x{block_hash}"),
                "blockNumber": "0x6",
                "transactionIndex": "0x0",
                "from": format!("0x{}", "33".repeat(20)),
                "to": format!("0x{}", hex::encode(to)),
                "value": format!("0x{:x}", 3u64 * 1_000_000_000),
                "gas": "0xc350",
                "gasPrice": "0x0",
                "input": "0xa9059cbb",
                "type": "0x0",
                "v": "0x0",
                "r": "0x0",
                "s": "0x0",
                "aceEncrypted": true,
            })
        );
        let transfer = rpc.eth_get_transaction_by_hash(hash(env_transfer)).unwrap().unwrap();
        assert_eq!(transfer["input"], "0x01ab");
        assert_eq!(transfer["to"], serde_json::Value::Null);
        assert_eq!(transfer["nonce"], "0x6");
        let own = rpc.eth_get_transaction_by_hash(hash(own_tx.tx_hash())).unwrap().unwrap();
        assert_eq!(own["transactionIndex"], "0x2");
        assert!(own.get("aceEncrypted").is_none());

        // The block lists the decrypted transactions first, in execution order.
        let listed = rpc.eth_get_block_by_number("0x6".into(), false).unwrap().unwrap();
        assert_eq!(
            listed.transactions,
            vec![
                serde_json::json!(hash(env_call)),
                serde_json::json!(hash(env_transfer)),
                serde_json::json!(hash(own_tx.tx_hash())),
            ]
        );
        let full = rpc.eth_get_block_by_hash(format!("0x{block_hash}"), true).unwrap().unwrap();
        assert_eq!(full.transactions[0], tx);
        assert_eq!(full.transactions[2]["hash"], hash(own_tx.tx_hash()));
        assert_eq!(full.transactions[2]["transactionIndex"], "0x2");
        assert_eq!(rpc.eth_get_block_transaction_count_by_number("0x6".into()).unwrap(), Some("0x3".into()));
        assert_eq!(
            rpc.eth_get_block_transaction_count_by_hash(format!("0x{block_hash}")).unwrap(),
            Some("0x3".into())
        );
        let at = |index: &str| rpc.eth_get_transaction_by_block_number_and_index("0x6".into(), index.into()).unwrap();
        assert_eq!(at("0x0"), Some(tx.clone()));
        assert_eq!(at("0x2").unwrap()["hash"], hash(own_tx.tx_hash()));
        assert_eq!(at("0x3"), None);

        // eth_getLogs includes the logs of the decrypted transactions.
        let logs = rpc.eth_get_logs(serde_json::json!({ "fromBlock": "0x6", "toBlock": "0x6" })).unwrap();
        assert_eq!(logs, vec![log]);
    }

    /// Between the inclusion of an envelope in block N and its execution in block N+1 the
    /// envelope has no receipt: eth_getTransactionByHash and eth_getTransactionReceipt return
    /// null for its `env_hash`, while eth_getTransactionCount already reports the nonce the
    /// inclusion consumed.
    #[test]
    fn an_included_envelope_is_null_until_it_executes_and_its_nonce_is_consumed() {
        use super::EthRpcServer;

        let rpc = log_test_rpc();
        let evm_address = [0x33u8; 20];
        let payer = AccountId::from_bytes([0x44u8; 32]);
        let mut account = Account::with_evm_address(payer, evm_address);
        // The inclusion of the envelope with nonce 5 consumed it.
        account.nonce = 6;
        rpc.shared.state.write().default_shard_mut().insert(account);

        let env_hash = format!("0x{}", "e1".repeat(32));
        assert_eq!(rpc.eth_get_transaction_by_hash(env_hash.clone()).unwrap(), None);
        assert!(rpc.eth_get_transaction_receipt(env_hash).unwrap().is_none());
        let address = format!("0x{}", hex::encode(evm_address));
        assert_eq!(rpc.eth_get_transaction_count(address.clone(), None).unwrap(), "0x6");
        assert_eq!(rpc.eth_get_transaction_count(address, Some("pending".into())).unwrap(), "0x6");
    }

    /// A block whose decrypted inner transactions' receipts this node
    /// no longer holds still lists their hashes (`full = false`), from the parent block's
    /// envelopes and its verdicts in execution order. Full transaction objects, an index lookup
    /// of a decrypted transaction and its logs need the receipts and report the history
    /// unavailable instead of listing only the block's own transactions.
    #[test]
    fn a_block_without_the_receipts_of_its_decrypted_transactions_lists_their_hashes() {
        use super::{encode_block_receipt_summary, EthRpcServer};
        use ace_model::block_store::BlockStore as _;
        use ace_runtime::types::block::{Block, BlockHeader, EncryptedEnvelope, EncryptedLaneResolution, EnvelopeVerdict};

        let rpc = log_test_rpc();
        let header = |slot: u64, parent_hash: [u8; 32]| BlockHeader {
            slot,
            parent_hash,
            state_root: [1u8; 32],
            tx_merkle_root: [2u8; 32],
            attest_merkle_root: [2u8; 32],
            poh_hash: [4u8; 32],
            leader_idcom: [3u8; 32],
            timestamp: 3400,
            tx_count: 0,
            round: 0,
            next_committee_root: [0u8; 32],
            mev_ace_material_hash: [0u8; 32],
        };
        let members = (0..4u8)
            .map(|i| {
                let (ek, _) = ace_te::derive_member_keypair(&[i; 32], &[0x6e; 32], 1, 0);
                ace_te::Member { id_com: [i + 1; 32], signing_pubkey: vec![i; 1312], ek, key_period: 0 }
            })
            .collect();
        let committee = ace_te::Committee::new([0x6e; 32], 1, members).unwrap();
        let encrypted: Vec<EncryptedEnvelope> = (0..3u8)
            .map(|i| EncryptedEnvelope {
                envelope: ace_te::encrypt(&committee, [i + 1; 32], 0, 0, &[i + 7; 32], b"inner payload").unwrap(),
                credential: TaggedSignature::ed25519([0u8; 64]),
            })
            .collect();
        let parent = Block {
            header: header(5, [4u8; 32]),
            transactions: vec![],
            mev_ace: EncryptedLaneResolution::default(),
            encrypted,
            round_timeouts: Vec::new(),
        };
        let block = Block {
            header: header(6, parent.hash()),
            transactions: vec![],
            mev_ace: EncryptedLaneResolution {
                verdicts: vec![
                    EnvelopeVerdict::Valid { k: [1u8; 32] },
                    EnvelopeVerdict::Undecryptable,
                    EnvelopeVerdict::Valid { k: [2u8; 32] },
                ],
                responses: vec![],
            },
            encrypted: vec![],
            round_timeouts: Vec::new(),
        };
        let expected: Vec<String> = crate::encrypted_lane::decrypted_tx_hashes(&block, &parent)
            .iter()
            .map(|hash| format!("0x{}", hex::encode(hash)))
            .collect();
        assert_eq!(expected.len(), 2);
        let valid = [parent.encrypted[0].env_hash(), parent.encrypted[2].env_hash()].map(|h| format!("0x{}", hex::encode(h)));
        assert!(valid.iter().all(|h| expected.contains(h)), "the Valid envelopes only");
        for b in [parent.clone(), block.clone()] {
            rpc.shared
                .block_store
                .write()
                .put_block_with_receipt_summary(b, encode_block_receipt_summary(&[]), None)
                .unwrap();
        }

        let listed = rpc.eth_get_block_by_number("0x6".into(), false).unwrap().unwrap().transactions;
        assert_eq!(listed, expected.iter().map(|h| serde_json::json!(h)).collect::<Vec<_>>());
        let by_hash = rpc.eth_get_block_by_hash(format!("0x{}", hex::encode(block.hash())), false).unwrap().unwrap();
        assert_eq!(by_hash.transactions, listed);
        for result in [
            rpc.eth_get_block_by_number("0x6".into(), true).map(|_| ()),
            rpc.eth_get_transaction_by_block_number_and_index("0x6".into(), "0x0".into()).map(|_| ()),
            rpc.eth_get_logs(serde_json::json!({ "fromBlock": "0x6", "toBlock": "0x6" })).map(|_| ()),
        ] {
            let error = result.unwrap_err().to_string();
            assert!(error.contains("history of block 6 is not available"), "{error}");
        }
    }
}
