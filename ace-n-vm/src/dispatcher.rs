//! n-VM dispatcher — routes transactions to the appropriate engine.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use ace_engine::executor::{
    TransactionOp, OP_HFI_PAY_CLAIM, OP_HFI_PAY_CREATE, OP_HFI_PAY_EXPIRE, OP_HFI_PAY_FUND,
    OP_HFI_PAY_REFUND, OP_HFI_PAY_REGISTER_RECIPIENT, OP_PRIVATE_NOTE,
};
use ace_engine::receipt::StateChange;
use ace_model::account::AccountId;
use ace_model::state_tree::StateTree;
use ace_runtime::types::transaction::{RawChainKind, Transaction};
use sha2::{Digest, Sha256};

use crate::bvm::engine::BvmEngine;
use crate::bvm::MockBvmEngine;
use crate::error::NVmError;
use crate::evm::engine::RevmEngine;
use crate::evm::MockEvmEngine;
use crate::native::AceNativeEngine;
use crate::omni_liquid::SharedOmniLiquidHost;
use crate::raw_btc::verify_raw_btc_against_state;
use crate::raw_evm::{canonical_evm_payload_from_raw, verify_raw_evm_recover_signer_and_chain_id};
use crate::raw_solana::verify_raw_solana_transfer_for_slot;
use crate::raw_tron::{tron_replay_state, verify_raw_tron_against_state};
use crate::svm::engine::SvmEngine;
use crate::svm::MockSvmEngine;
use crate::tvm::engine::TvmEngine;
use crate::tvm::MockTvmEngine;
use crate::vm::{HfiPayHook, PrivateNoteHook, VmEngine, VmId, VmReceipt};
use ace_mvm::{MoveVmEngine, TokenLedger};

/// Forwards Move `token_transfer` into the shared `token_runtime` mint ledger.
struct NvmTokenLedger;

impl TokenLedger for NvmTokenLedger {
    fn transfer_between_owners(
        &self,
        state: &mut StateTree,
        mint: &[u8; 32],
        from: &AccountId,
        to: &AccountId,
        amount: u64,
    ) -> Result<Vec<StateChange>, String> {
        crate::token_runtime::transfer_between_owners(state, mint, from, to, amount)
    }
}

fn move_engine_with_tokens() -> MoveVmEngine {
    MoveVmEngine::with_token_ledger(Arc::new(NvmTokenLedger))
}

/// Value stored at [`native_vm_replay_slot`] once a native VM tx is included.
pub const NATIVE_VM_REPLAY_MARKER: [u8; 32] = [1u8; 32];

/// Sender storage slot that marks a native VM tx as included.
///
/// Native EVM/SVM/TVM payloads do not carry a sequence nonce; the signed bytes
/// are a bearer credential inside the domain.slot window. TVM 0x40..=0x42 is
/// remapped to EVM 0x10..=0x12 for execution, so it shares this marker. HFI Pay
/// claim (0x06) and expire (0x09) carry no nonce either and use the same marker.
/// The node's fee path uses the same slot as the replay key of a failed tx.
pub fn native_vm_replay_slot(tx: &Transaction) -> Option<[u8; 32]> {
    if tx.raw_chain.is_some()
        || !matches!(
            tx.payload.first().copied(),
            Some(OP_HFI_PAY_CLAIM | OP_HFI_PAY_EXPIRE | 0x10..=0x12 | 0x20 | 0x40..=0x42)
        )
    {
        return None;
    }
    let mut hasher = Sha256::new();
    hasher.update(b"ACE-NATIVE-VM-REPLAY-V1");
    hasher.update(tx.tx_hash());
    Some(hasher.finalize().into())
}

/// The unified n-VM dispatcher.
///
/// Holds registered execution engines and routes each transaction
/// to the appropriate VM based on its opcode prefix byte.
pub struct NVm {
    engines: HashMap<VmId, Box<dyn VmEngine>>,
    /// When set, native `0x06` HFI Pay claim txs apply here instead of `ace_engine`.
    hfi_claim: Option<Arc<dyn HfiPayHook>>,
    /// When set, native `0x60` private-note transactions are verified and
    /// executed by this dedicated consensus hook.
    private_note: Option<Arc<dyn PrivateNoteHook>>,
    /// Genesis `enabled_vm_surfaces` allowlist. `None` = all registered surfaces
    /// remain reachable (testnet / legacy genesis). When `Some`, opcodes that
    /// map to a surface outside the set fail with [`NVmError::SurfaceDisabled`].
    enabled_surfaces: Option<HashSet<VmId>>,
}

impl NVm {
    /// Create a NVm with no engines registered.
    pub fn new() -> Self {
        Self {
            engines: HashMap::new(),
            hfi_claim: None,
            private_note: None,
            enabled_surfaces: None,
        }
    }

    /// Genesis founder gate for `OP_APPROVE_VALIDATOR` at execution time.
    pub fn set_founder_id_com(&mut self, founder: Option<AccountId>) {
        let mut native = AceNativeEngine::new();
        native.set_founder_id_com(founder);
        self.engines.insert(VmId::AceNative, Box::new(native));
    }

    /// Attach on-chain HFI Pay claim execution (native opcode 0x06). Required for
    /// mainnet-style HFI claims that mutate intent/relay state.
    pub fn set_hfi_claim_hook(&mut self, hook: Option<Arc<dyn HfiPayHook>>) {
        self.hfi_claim = hook;
    }

    /// Attach the sole execution path for production private-note operations.
    pub fn set_private_note_hook(&mut self, hook: Option<Arc<dyn PrivateNoteHook>>) {
        self.private_note = hook;
    }

    /// Restrict which VM surfaces may execute (genesis `enabled_vm_surfaces`).
    ///
    /// Pass `None` to allow every registered surface. Pass `Some(set)` to hard-reject
    /// opcodes whose [`VmId`] is not in the set. Consensus-critical: every validator
    /// must install the same allowlist from the same genesis.
    pub fn set_enabled_surfaces(&mut self, surfaces: Option<HashSet<VmId>>) {
        self.enabled_surfaces = surfaces;
    }

    fn ensure_surface_enabled(&self, vm_id: VmId) -> Result<(), NVmError> {
        if let Some(ref allowed) = self.enabled_surfaces {
            if !allowed.contains(&vm_id) {
                return Err(NVmError::SurfaceDisabled(vm_id));
            }
        }
        Ok(())
    }

    /// Create a NVm with real execution engines (ACE native + EVM + SVM + BVM + TVM + Move).
    pub fn with_defaults() -> Self {
        let mut vm = Self::new();
        vm.register(Box::new(AceNativeEngine::new()));
        vm.register(Box::new(move_engine_with_tokens()));
        vm.register(Box::new(RevmEngine::default()));
        vm.register(Box::new(SvmEngine::new()));
        vm.register(Box::new(BvmEngine));
        vm.register(Box::new(TvmEngine));
        vm
    }

    /// Create a NVm with test-only stub engines (for backward-compatible tests).
    pub fn with_test_stubs() -> Self {
        let mut vm = Self::new();
        vm.register(Box::new(AceNativeEngine::new()));
        vm.register(Box::new(move_engine_with_tokens()));
        vm.register(Box::new(MockEvmEngine));
        vm.register(Box::new(MockSvmEngine));
        vm.register(Box::new(MockBvmEngine));
        vm.register(Box::new(MockTvmEngine));
        vm.hfi_claim = None;
        vm.private_note = None;
        vm
    }

    /// Register a VM engine.
    pub fn register(&mut self, engine: Box<dyn VmEngine>) {
        self.engines.insert(engine.vm_id(), engine);
    }

    /// Install the consensus-approved OmniLiquid host on the EVM surface.
    pub fn set_omni_liquid_host(&mut self, host: Option<SharedOmniLiquidHost>) {
        let engine = host.map(RevmEngine::with_omni_liquid).unwrap_or_default();
        self.engines.insert(VmId::Evm, Box::new(engine));
    }

    pub fn prepare_raw_chain_accounts(
        state: &mut StateTree,
        tx: &Transaction,
    ) -> Result<(), NVmError> {
        let Some(raw) = &tx.raw_chain else {
            return Ok(());
        };

        let sender = AccountId::from_bytes(tx.attestation.idcom);
        match raw.kind {
            RawChainKind::Evm => {
                let (signer, chain_id) =
                    verify_raw_evm_recover_signer_and_chain_id(&raw.raw_bytes)?;
                if chain_id != tx.attestation.domain.chain_id as u64 {
                    return Err(NVmError::RawChainVerify(format!(
                        "evm chain_id {} does not match attestation domain {}",
                        chain_id, tx.attestation.domain.chain_id
                    )));
                }
                let expected_idcom = ace_runtime::crypto::legacy_idcom_evm(&signer);
                if tx.attestation.idcom != expected_idcom {
                    return Err(NVmError::InvalidCredential(tx.attestation.idcom));
                }
                let expected_payload = canonical_evm_payload_from_raw(
                    &raw.raw_bytes,
                    ace_runtime::config::rules_2026_11_20_active(&tx.attestation.domain),
                )?;
                if tx.payload != expected_payload {
                    return Err(NVmError::RawChainVerify(
                        "evm raw payload does not match canonical reconstruction".into(),
                    ));
                }
                bind_evm_alias_account(state, sender, signer)?;
            }
            RawChainKind::Solana => {
                let verified = verify_raw_solana_transfer_for_slot(
                    state,
                    &raw.raw_bytes,
                    tx.attestation.domain.chain_id,
                    tx.attestation.domain.slot as u64,
                )?;
                let expected_sender_idcom = verified.sender_idcom;
                if tx.attestation.idcom != expected_sender_idcom {
                    return Err(NVmError::InvalidCredential(tx.attestation.idcom));
                }
                if tx.payload != verified.canonical_payload {
                    return Err(NVmError::RawChainVerify(
                        "solana raw payload does not match canonical reconstruction".into(),
                    ));
                }
                let recipient = AccountId::from_bytes(verified.recipient_idcom);
                if !state.contains(&recipient) {
                    return Err(NVmError::AccountNotFound(recipient.0));
                }
            }
            RawChainKind::Btc => {
                let verified = verify_raw_btc_against_state(state, &raw.raw_bytes)?;
                if tx.attestation.idcom != verified.sender_idcom {
                    return Err(NVmError::InvalidCredential(tx.attestation.idcom));
                }
                if tx.payload != verified.payload {
                    return Err(NVmError::RawChainVerify(
                        "btc raw payload does not match canonical reconstruction".into(),
                    ));
                }
            }
            RawChainKind::Tron => {
                let verified = verify_raw_tron_against_state(state, &raw.raw_bytes)?;
                if tx.attestation.idcom != verified.sender_idcom {
                    return Err(NVmError::InvalidCredential(tx.attestation.idcom));
                }
                if tx.payload != verified.canonical_payload {
                    return Err(NVmError::RawChainVerify(
                        "tron raw payload does not match canonical reconstruction".into(),
                    ));
                }
                if tx.attestation.domain.slot != verified.domain_slot {
                    return Err(NVmError::RawChainVerify(
                        "tron attestation slot does not match canonical ACE domain slot".into(),
                    ));
                }
                bind_tron_alias_account(state, sender, verified.signer)?;
            }
        }

        Ok(())
    }

    /// `block_slot` is the consensus block slot when applying a block; pass `0` for
    /// mempool simulation or tests if the transaction is not an HFI Pay 0x06 claim.
    /// `block_time_ms` is that block's header timestamp (unix milliseconds): the time
    /// contracts see.
    pub fn execute_transaction(
        &self,
        state: &mut StateTree,
        tx: &Transaction,
        block_slot: u64,
        block_time_ms: u64,
    ) -> Result<VmReceipt, NVmError> {
        self.execute_transaction_pre_verified(state, tx, block_slot, block_time_ms, false)
    }

    /// Like [`execute_transaction`](Self::execute_transaction), but when
    /// `pre_verified` is true the caller has already verified the credential
    /// and/or ZK proof for these exact tx bytes (e.g. node Phase 2).
    ///
    /// Crypto verification is skipped; structural checks (opcode allowlists,
    /// account / auth-key presence, nonce / balance during apply) still run.
    pub fn execute_transaction_pre_verified(
        &self,
        state: &mut StateTree,
        tx: &Transaction,
        block_slot: u64,
        block_time_ms: u64,
        pre_verified: bool,
    ) -> Result<VmReceipt, NVmError> {
        if tx.payload.is_empty() {
            return Err(NVmError::EmptyPayload);
        }
        if tx.raw_chain.is_some() && tx.zk_auth.is_some() {
            return Err(NVmError::InternalError(
                "raw_chain and zk_auth are mutually exclusive".into(),
            ));
        }

        // Surface allowlist (genesis): reject before credential / hook work so
        // disabled VMs cannot be probed for side effects.
        if let Some(vm_id) = VmId::from_opcode(tx.payload[0]) {
            self.ensure_surface_enabled(vm_id)?;
        }

        let sender = AccountId::from_bytes(tx.attestation.idcom);
        let snapshot = state.snapshot();
        let result = (|| {
            let native_vm_replay_slot = if let Some(slot) = native_vm_replay_slot(tx) {
                if state.get_storage(&sender, &slot) != [0u8; 32] {
                    return Err(NVmError::InternalError(
                        "native VM transaction already executed".into(),
                    ));
                }
                Some(slot)
            } else {
                None
            };
            let tron_replay_marker = tx
                .raw_chain
                .as_ref()
                .filter(|raw_chain| raw_chain.kind == RawChainKind::Tron)
                .map(|raw_chain| {
                    tron_replay_state(&raw_chain.raw_bytes, tx.attestation.domain.slot as u64)
                })
                .transpose()?;

            if let Some(ref raw) = tx.raw_chain {
                // Verify committee certificate for raw chain transactions that require it.
                // Full certificate signature verification is done at the node layer
                // (capability::verify_certificate) before reaching the dispatcher;
                // here we verify the certificate exists and has correct domain binding.
                if let Some(domain) = raw.kind.committee_domain() {
                    match &raw.committee_certificate {
                        None => {
                            tracing::warn!(
                                "Rejecting raw {:?} tx: missing committee certificate",
                                raw.kind
                            );
                            return Err(NVmError::RawChainVerify(format!(
                                "raw {:?} transaction requires a committee certificate",
                                raw.kind
                            )));
                        }
                        Some(cert) => {
                            if cert.domain != domain {
                                return Err(NVmError::RawChainVerify(
                                    "committee certificate domain mismatch".into(),
                                ));
                            }
                        }
                    }
                }

                Self::prepare_raw_chain_accounts(state, tx)?;
            } else if tx.is_zk_auth() {
                let decoded_op = TransactionOp::decode(&tx.payload)
                    .map_err(|e| NVmError::NativeError(e.to_string()))?;
                if !ace_engine::zk_identity_authorizes(&decoded_op) {
                    return Err(NVmError::InvalidCredential(tx.attestation.idcom));
                }
                let zk_auth = tx.zk_auth.as_ref().ok_or_else(|| {
                    NVmError::InternalError("is_zk_auth() true but zk_auth field is None".into())
                })?;
                match &decoded_op {
                    TransactionOp::CreateAccount { id_com, .. } => {
                        // Node Phase 2 verifies both the proof and the sponsor
                        // credential (key staleness is re-checked before
                        // `pre_verified` is set); the key is still resolved here.
                        if !pre_verified {
                            ace_runtime::crypto::verify_zk_auth_for_idcom(tx, zk_auth, id_com.0)
                                .map_err(|e| NVmError::InternalError(format!("ZK-ACE: {e}")))?;
                        }
                        let sponsor_account = state
                            .get(&sender)
                            .ok_or(NVmError::AccountNotFound(tx.attestation.idcom))?;
                        let sig_alg = tx.attestation.credential.algorithm;
                        let auth_key = ace_engine::credential_verify_pubkey(
                            sponsor_account,
                            sender,
                            &decoded_op,
                            sig_alg,
                        )
                        .map_err(|_| NVmError::InvalidCredential(tx.attestation.idcom))?;
                        if !pre_verified
                            && !ace_runtime::crypto::attestation::verify_credential(
                                &tx.attestation,
                                &tx.payload,
                                &auth_key,
                            )
                        {
                            return Err(NVmError::InvalidCredential(tx.attestation.idcom));
                        }
                    }
                    _ => {
                        if !pre_verified {
                            ace_runtime::crypto::verify_zk_auth(tx, zk_auth)
                                .map_err(|e| NVmError::InternalError(format!("ZK-ACE: {e}")))?;
                        }
                    }
                }
            } else {
                // Credential path for non-raw-chain, non-ZK-auth transactions.
                let opcode = tx.payload[0];
                let is_native = matches!(VmId::from_opcode(opcode), Some(VmId::AceNative));

                if is_native {
                    // Native ACE: existing accounts verify with an on-chain key.
                    // CreateAccount is dual-auth (sponsor credential + user ZK)
                    // and is handled above when `zk_auth` is present.
                    let decoded_op = TransactionOp::decode(&tx.payload)
                        .map_err(|e| NVmError::NativeError(e.to_string()))?;
                    let sig_alg = tx.attestation.credential.algorithm;
                    let auth_key = if let Some(sender_account) = state.get(&sender) {
                        ace_engine::credential_verify_pubkey(
                            sender_account,
                            sender,
                            &decoded_op,
                            sig_alg,
                        )
                        .map_err(|_| NVmError::InvalidCredential(tx.attestation.idcom))?
                    } else {
                        return Err(NVmError::AccountNotFound(tx.attestation.idcom));
                    };

                    if !pre_verified
                        && !ace_runtime::crypto::attestation::verify_credential(
                            &tx.attestation,
                            &tx.payload,
                            &auth_key,
                        )
                    {
                        return Err(NVmError::InvalidCredential(tx.attestation.idcom));
                    }
                } else {
                    // Non-native VM (EVM/SVM/BVM/TVM): resolve auth key (presence
                    // check); skip crypto verify when pre_verified.
                    if let Some(sender_account) = state.get(&sender) {
                        let sig_alg = tx.attestation.credential.algorithm;
                        let auth_key = sender_account
                            .auth_key_for_algorithm(sig_alg)
                            .ok_or(NVmError::InvalidCredential(tx.attestation.idcom))?;
                        if !pre_verified
                            && !ace_runtime::crypto::attestation::verify_credential(
                                &tx.attestation,
                                &tx.payload,
                                auth_key,
                            )
                        {
                            return Err(NVmError::InvalidCredential(tx.attestation.idcom));
                        }
                    } else {
                        return Err(NVmError::AccountNotFound(tx.attestation.idcom));
                    }
                }
            }

            if matches!(
                tx.payload[0],
                OP_HFI_PAY_CLAIM
                    | OP_HFI_PAY_CREATE
                    | OP_HFI_PAY_FUND
                    | OP_HFI_PAY_EXPIRE
                    | OP_HFI_PAY_REFUND
                    | OP_HFI_PAY_REGISTER_RECIPIENT
            ) {
                if let Some(ref hook) = self.hfi_claim {
                    let mut receipt = hook
                        .execute(state, tx, block_slot)
                        .map_err(NVmError::HfiPayClaim)?;
                    if let Some(slot) = native_vm_replay_slot {
                        let marker = NATIVE_VM_REPLAY_MARKER;
                        state.set_storage(&sender, slot, marker);
                        receipt.state_changes.push(StateChange::StorageChange {
                            account: sender,
                            slot,
                            old_value: [0u8; 32],
                            new_value: marker,
                        });
                    }
                    if let Some((replay_slot, marker)) = tron_replay_marker {
                        let old_value = [0u8; 32];
                        state.set_storage(&sender, replay_slot, marker);
                        receipt.state_changes.push(StateChange::StorageChange {
                            account: sender,
                            slot: replay_slot,
                            old_value,
                            new_value: marker,
                        });
                    }
                    return Ok(receipt);
                }
                return Err(NVmError::HfiPayClaimNotConfigured);
            }

            if tx.payload[0] == OP_PRIVATE_NOTE {
                if let Some(ref hook) = self.private_note {
                    return hook.execute(state, tx).map_err(NVmError::NativeError);
                }
                return Err(NVmError::PrivateNoteNotConfigured);
            }

            if let Ok(TransactionOp::AtomicBatch { nonce, calls }) = TransactionOp::decode(&tx.payload) {
                return self.execute_atomic_batch(state, tx, nonce, &calls, block_time_ms);
            }

            let opcode = tx.payload[0];
            let vm_id = VmId::from_opcode(opcode).ok_or(NVmError::UnknownOpcode(opcode))?;

            let engine = self.engines.get(&vm_id).ok_or(NVmError::NoEngine(vm_id))?;
            let mut receipt = if pre_verified {
                engine.execute_pre_verified(state, tx, block_time_ms)?
            } else {
                engine.execute(state, tx, block_time_ms)?
            };

            if let Some(slot) = native_vm_replay_slot {
                let marker = NATIVE_VM_REPLAY_MARKER;
                state.set_storage(&sender, slot, marker);
                receipt.state_changes.push(StateChange::StorageChange {
                    account: sender,
                    slot,
                    old_value: [0u8; 32],
                    new_value: marker,
                });
            }

            if let Some((replay_slot, marker)) = tron_replay_marker {
                let old_value = [0u8; 32];
                state.set_storage(&sender, replay_slot, marker);
                receipt.state_changes.push(StateChange::StorageChange {
                    account: sender,
                    slot: replay_slot,
                    old_value,
                    new_value: marker,
                });
            }

            Ok(receipt)
        })();

        match result {
            Ok(receipt) => Ok(receipt),
            Err(error) => {
                state.rollback(snapshot);
                Err(error)
            }
        }
    }

    /// Execute an envelope's decrypted inner transaction, an already-authorized, already-sequenced payload: a native
    /// `Transfer` or an unsigned EVM call (`0x10`). The
    /// envelope credential authorized it and its inclusion consumed the sender's nonce, so no credential is checked,
    /// no replay key is consumed and the account nonce neither is checked nor changes. An EVM call runs on revm as
    /// the sender's EVM address; it signs no EVM nonce, so revm leaves the account nonce as it found it, and no gas
    /// fee is charged or refunded here (inclusion prepaid it). An error leaves the state as it was.
    pub fn execute_sequenced_transaction(
        &self,
        state: &mut StateTree,
        tx: &Transaction,
        block_time_ms: u64,
    ) -> Result<VmReceipt, NVmError> {
        if tx.payload.is_empty() {
            return Err(NVmError::EmptyPayload);
        }
        if let Some(vm_id) = VmId::from_opcode(tx.payload[0]) {
            self.ensure_surface_enabled(vm_id)?;
        }
        let snapshot = state.snapshot();
        let result = if tx.payload[0] == crate::evm::OP_EVM_CALL {
            self.engines
                .get(&VmId::Evm)
                .ok_or(NVmError::NoEngine(VmId::Evm))
                .and_then(|engine| engine.execute_pre_verified(state, tx, block_time_ms).map_err(NVmError::from))
        } else {
            ace_engine::executor::execute_sequenced_transaction(state, tx)
                .map(AceNativeEngine::receipt_from_engine)
                .map_err(|e| NVmError::NativeError(e.to_string()))
        };
        if result.is_err() {
            state.rollback(snapshot);
        }
        result
    }

    /// Run the calls of an atomic batch in order. The caller
    /// (`execute_transaction_pre_verified`) has checked the batch's credential or ZK-ACE proof and holds the snapshot
    /// that an error here rolls back, so every call takes effect or none does. A call that fails reports `Ok` with
    /// `success == false` from some engines (an EVM revert, a Move error): that fails the batch too.
    fn execute_atomic_batch(
        &self,
        state: &mut StateTree,
        tx: &Transaction,
        nonce: u64,
        calls: &[Vec<u8>],
        block_time_ms: u64,
    ) -> Result<VmReceipt, NVmError> {
        let sender = AccountId::from_bytes(tx.attestation.idcom);
        // Replay: a ZK-ACE batch consumes its replay commitment, a credential-signed one the account nonce.
        let mut state_changes = Vec::new();
        if let Some(zk_auth) = tx.zk_auth.as_ref() {
            if !state.zk_replay_consume(zk_auth.rp_com, sender.0) {
                return Err(NVmError::InternalError("ZK-ACE replay commitment already consumed".into()));
            }
            state_changes.push(StateChange::ZkReplayConsumed { rp_com: zk_auth.rp_com, account: sender });
        } else {
            let account = state.get_mut(&sender).ok_or(NVmError::AccountNotFound(sender.0))?;
            if account.nonce != nonce {
                return Err(NVmError::NativeError(format!(
                    "invalid nonce: expected {}, got {nonce}",
                    account.nonce
                )));
            }
            account.nonce = nonce
                .checked_add(1)
                .ok_or_else(|| NVmError::NativeError("nonce overflow".into()))?;
            state_changes.push(StateChange::NonceIncrement { account: sender, new_nonce: account.nonce });
        }

        let mut logs = Vec::new();
        let mut gas_used: Option<u64> = None;
        let mut contract_address = None;
        let mut return_data = None;
        for (index, call) in calls.iter().enumerate() {
            let opcode = call[0];
            let vm_id = VmId::from_opcode(opcode).ok_or(NVmError::UnknownOpcode(opcode))?;
            self.ensure_surface_enabled(vm_id)?;
            let engine = self.engines.get(&vm_id).ok_or(NVmError::NoEngine(vm_id))?;
            let receipt = engine.execute_pre_verified(state, &crate::atomic_batch::call_tx(tx, call), block_time_ms)?;
            if !receipt.success {
                return Err(NVmError::InternalError(format!(
                    "atomic batch call {index} ({}) failed: {}",
                    vm_id.surface_name(),
                    receipt.error.unwrap_or_default()
                )));
            }
            state_changes.extend(receipt.state_changes);
            logs.extend(receipt.logs);
            // Only EVM and TVM gas is charged and refunded; other engines report it for information.
            if matches!(vm_id, VmId::Evm | VmId::Tvm) {
                gas_used = Some(gas_used.unwrap_or(0).saturating_add(receipt.gas_used.unwrap_or(0)));
            }
            contract_address = contract_address.or(receipt.contract_address);
            return_data = receipt.return_data;
        }

        Ok(VmReceipt {
            vm_id: VmId::AceNative,
            tx_hash: tx.tx_hash(),
            success: true,
            sender,
            state_changes,
            error: None,
            simulated: false,
            gas_used,
            contract_address,
            return_data,
            logs,
        })
    }

    /// Execute a block of transactions, collecting receipts.
    ///
    /// Failed transactions produce failure receipts but do not halt
    /// execution of subsequent transactions.
    pub fn execute_block(
        &self,
        state: &mut StateTree,
        txs: &[Transaction],
        block_slot: u64,
        block_time_ms: u64,
    ) -> Vec<VmReceipt> {
        let mut receipts = Vec::with_capacity(txs.len());

        for tx in txs {
            let receipt = match self.execute_transaction(state, tx, block_slot, block_time_ms) {
                Ok(r) => r,
                Err(e) => {
                    let sender = ace_model::account::AccountId::from_bytes(tx.attestation.idcom);
                    VmReceipt {
                        vm_id: tx
                            .payload
                            .first()
                            .and_then(|&op| VmId::from_opcode(op))
                            .unwrap_or(VmId::AceNative),
                        tx_hash: tx.tx_hash(),
                        success: false,
                        sender,
                        state_changes: vec![],
                        error: Some(e.to_string()),
                        simulated: false,
                        gas_used: None,
                        contract_address: None,
                        return_data: None,
                        logs: vec![],
                    }
                }
            };
            receipts.push(receipt);
        }

        receipts
    }
}

fn bind_evm_alias_account(
    state: &mut StateTree,
    id: AccountId,
    evm_address: [u8; 20],
) -> Result<(), NVmError> {
    let mut account = state
        .get(&id)
        .cloned()
        .ok_or(NVmError::AccountNotFound(id.0))?;
    if account.evm_address != Some(evm_address) {
        account.evm_address = Some(evm_address);
        state.insert(account);
    }
    Ok(())
}

fn bind_tron_alias_account(
    state: &mut StateTree,
    id: AccountId,
    tron_address: [u8; 20],
) -> Result<(), NVmError> {
    let mut account = state
        .get(&id)
        .cloned()
        .ok_or(NVmError::AccountNotFound(id.0))?;
    if account.tron_address != Some(tron_address) {
        account.tron_address = Some(tron_address);
        state.insert(account);
    }
    Ok(())
}

impl Default for NVm {
    fn default() -> Self {
        Self::with_defaults()
    }
}

#[cfg(test)]
mod tests {
    use super::NVm;
    use ace_model::account::{Account, AccountId};
    use ace_model::state_tree::StateTree;
    use ace_runtime::crypto::attestation::{auth_public_key_from_seed, make_credential};
    use ace_runtime::types::attestation::{Attestation, Domain};
    use ace_runtime::types::transaction::Transaction;
    use sha2::{Digest, Sha256};

    fn make_signed_svm_transfer_tx(
        auth_seed: [u8; 32],
        sender_idcom: [u8; 32],
        recipient_idcom: [u8; 32],
        amount: u64,
    ) -> Transaction {
        let mut payload = Vec::with_capacity(49);
        payload.push(0x01);
        payload.extend_from_slice(&0u64.to_le_bytes());
        payload.extend_from_slice(&recipient_idcom);
        payload.extend_from_slice(&amount.to_le_bytes());

        let mut obj_hash = [0u8; 32];
        obj_hash.copy_from_slice(&Sha256::digest(&payload));
        let domain = Domain::new(1, 0);

        Transaction::new(
            payload,
            Attestation {
                obj_hash,
                idcom: sender_idcom,
                domain,
                context_tag: [0u8; 16],
                credential: make_credential(
                    &auth_seed,
                    &obj_hash,
                    &sender_idcom,
                    &domain,
                    &[0u8; 16],
                ),
            },
        )
    }

    #[test]
    fn failed_execution_rolls_back_state() {
        let sender = AccountId([0x11; 32]);
        let recipient = AccountId([0x22; 32]);
        let auth_seed = [0x33; 32];

        let mut state = StateTree::new();
        state.insert(Account::with_auth(
            sender,
            1,
            auth_public_key_from_seed(&auth_seed),
        ));

        let tx = make_signed_svm_transfer_tx(auth_seed, sender.0, recipient.0, 2);
        let n_vm = NVm::with_defaults();
        let err = n_vm
            .execute_transaction(&mut state, &tx, 0, 0)
            .expect_err("transfer should fail");

        println!("ERROR WAS: {}", err.to_string());
        assert!(err.to_string().contains("insufficient"));
        assert!(state.get(&recipient).is_none());
        assert_eq!(state.get(&sender).expect("sender").balance, 1);
    }

    #[test]
    fn enabled_surfaces_rejects_disabled_vm() {
        use crate::vm::VmId;
        use std::collections::HashSet;

        let sender = AccountId([0x51; 32]);
        let auth_seed = [0x52; 32];
        let mut state = StateTree::new();
        state.insert(Account::with_auth(
            sender,
            1_000,
            auth_public_key_from_seed(&auth_seed),
        ));

        // EVM CALL-shaped opcode 0x10 — surface "evm".
        let mut payload = vec![0x10];
        payload.extend_from_slice(&[0u8; 20]); // to
        payload.extend_from_slice(&0u64.to_le_bytes()); // value
        payload.extend_from_slice(&0u32.to_le_bytes()); // data len
        let mut obj_hash = [0u8; 32];
        obj_hash.copy_from_slice(&Sha256::digest(&payload));
        let domain = Domain::new(1, 0);
        let tx = Transaction::new(
            payload,
            Attestation {
                obj_hash,
                idcom: sender.0,
                domain,
                context_tag: [0u8; 16],
                credential: make_credential(&auth_seed, &obj_hash, &sender.0, &domain, &[0u8; 16]),
            },
        );

        let mut n_vm = NVm::with_defaults();
        n_vm.set_enabled_surfaces(Some(HashSet::from([VmId::AceNative])));
        let err = n_vm
            .execute_transaction(&mut state, &tx, 0, 0)
            .expect_err("evm must be refused when only native is listed");
        assert!(
            matches!(err, crate::error::NVmError::SurfaceDisabled(VmId::Evm)),
            "got {err}"
        );
    }
}
