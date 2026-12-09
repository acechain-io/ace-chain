//! Base-like Bitcoin UX helpers.
//!
//! Goal: one Bitcoin address / key surface, one BTC balance number, default
//! spends settle on ACE (BVM / raw Bitcoin tx), while L1 is only used for
//! peg-in and peg-out. This module does not broadcast or sign; it plans the
//! payloads wallets and RPC need.

use ace_defi::bitcoin::{
    active_vault, check_deposit_enabled, deposit_intent_commitment, effective_bridge_controls, represented_balance,
    BitcoinBridgeControls, BitcoinNetwork, BitcoinVaultDescriptor, BtcDepositProof,
};
use ace_defi::canonical::{oasset_mint_id, CanonicalAssetId, CanonicalAssetRegistry};
use ace_defi::wire::{
    build_bitcoin_deposit_payload, build_bitcoin_system_payload, BitcoinWithdrawRequest,
    BvmToObtcRequest, ObtcToBvmRequest, ScriptAuthorizedBvmRedemption, OP_BITCOIN_WITHDRAW,
    OP_BVM_TO_OBTC, OP_OBTC_TO_BVM,
};
use ace_model::account::AccountId;
use ace_model::state_tree::StateTree;
use ace_n_vm::bvm::utxo::{Utxo, UtxoState};
use ace_n_vm::raw_btc::{
    bvm_account_lock, bvm_redemption_prevtx, bvm_redemption_transaction, verified_bitcoin_payment_lock,
    verify_bvm_redemption, BvmScriptDescriptor,
};
use ace_n_vm::token_runtime;
use bitcoin::address::NetworkUnchecked;
use bitcoin::consensus::{deserialize, serialize};
use bitcoin::hashes::Hash as _;
use bitcoin::{Address, Block, ScriptBuf, Txid};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::{deposit_policy, AssetSafetyDomain, DepositPolicy, WalletError};

/// Dust floor used by BVM / Bitcoin payment scripts.
pub const DUST_SATS: u64 = 546;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum UxError {
    #[error(transparent)]
    Wallet(#[from] WalletError),
    #[error("{0}")]
    Bridge(String),
    #[error("insufficient balance: need {need} sats, have {have}")]
    Insufficient { need: u64, have: u64 },
    #[error("invalid destination: {0}")]
    InvalidDestination(String),
    #[error("canonical oBTC is not registered")]
    ObtcMissing,
    #[error("no active Bitcoin vault")]
    NoVault,
    #[error("bridge controls block this action: {0}")]
    BridgePaused(&'static str),
}

impl From<ace_defi::error::BridgeError> for UxError {
    fn from(value: ace_defi::error::BridgeError) -> Self {
        Self::Bridge(value.to_string())
    }
}

/// Unified BTC balance as a user should see it on ACE (Base-like).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BitcoinUxBalances {
    pub owner: AccountId,
    pub canonical_asset: CanonicalAssetId,
    pub symbol: String,
    /// Account-token oBTC (spendable after converting to BVM, or via withdraw).
    pub obtc_account_sats: u64,
    /// oBTC currently represented as BVM UTXOs owned by this account.
    pub bvm_obtc_sats: u64,
    /// Native (untagged) BVM UTXOs — not oBTC; surfaced for diagnostics only.
    pub bvm_native_sats: u64,
    /// What the wallet should show as "BTC on ACE".
    pub spendable_sats: u64,
    pub domains: BitcoinUxDomains,
    pub bridge: Option<BitcoinBridgeControls>,
    pub vault: Option<BitcoinVaultDescriptor>,
    pub global_bvm_represented_sats: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BitcoinUxDomains {
    pub obtc_account: AssetSafetyDomain,
    pub bvm_obtc: AssetSafetyDomain,
    pub pending_deposit: AssetSafetyDomain,
    pub pending_withdrawal: AssetSafetyDomain,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DepositPlan {
    pub network: BitcoinNetwork,
    pub vault_version: u32,
    pub amount_sats: u64,
    pub max_fee_sats: u64,
    pub intent: [u8; 32],
    pub recipient: AccountId,
    pub vault_script_pubkey_hex: String,
    pub commitment_script_pubkey_hex: String,
    pub commitment_digest_hex: String,
    pub unilateral_reclaim: bool,
    /// Human-oriented steps for a Base-like deposit.
    pub steps: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AceTransferPlan {
    pub amount_sats: u64,
    pub selected: Vec<UtxoView>,
    pub change_sats: u64,
    /// JSON accepted by ACE-GF `bitcoin_sign_transaction`.
    pub unsigned_tx_json: String,
    pub recipient_script_pubkey_hex: String,
    pub change_script_pubkey_hex: Option<String>,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UtxoView {
    pub txid_hex: String,
    pub vout: u32,
    pub value: u64,
    pub script_pubkey_hex: String,
    pub asset_hex: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WithdrawPlan {
    pub amount_sats: u64,
    pub fee_budget_sats: u64,
    pub destination_script_hex: String,
    pub intent_id: [u8; 32],
    pub canonical_asset: CanonicalAssetId,
    pub payload_hex: String,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActivateBvmPlan {
    pub amount_sats: u64,
    pub script_pubkey_hex: String,
    pub conversion_id: [u8; 32],
    pub canonical_asset: CanonicalAssetId,
    pub payload_hex: String,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedeemBvmPlan {
    pub recipient: AccountId,
    pub chain_id: u32,
    pub prevout: UtxoView,
    pub unsigned_tx_json: Option<String>,
    pub psbt_hex: Option<String>,
    pub payload_hex: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BvmScriptRegistrationPlan {
    pub script_pubkey_hex: String,
    pub already_registered: bool,
    pub payload_hex: String,
}

pub fn plan_bvm_script_registration(
    state: &StateTree,
    script: &[u8],
    redeem: &[u8],
    witness: &[u8],
    nonce: u64,
) -> Result<BvmScriptRegistrationPlan, UxError> {
    let payload = BvmScriptDescriptor { script, redeem, witness }.payload(nonce)
        .map_err(|error| UxError::InvalidDestination(error.to_string()))?;
    Ok(BvmScriptRegistrationPlan {
        script_pubkey_hex: hex::encode(script),
        already_registered: UtxoState::script_registered(state, script),
        payload_hex: hex::encode(payload),
    })
}

fn require_verified_payment_lock(state: &StateTree, script: &[u8]) -> Result<(), UxError> {
    if !verified_bitcoin_payment_lock(state, script) {
        return Err(UxError::InvalidDestination(
            "unsupported Bitcoin payment lock or missing registration; register supported P2SH/P2WSH scripts before funding".into(),
        ));
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClaimPlan {
    pub amount_sats: u64,
    pub txid_hex: String,
    pub vout: u32,
    pub block_hash_hex: String,
    pub tx_index: u32,
    pub vault_version: u32,
    pub deposit_intent: [u8; 32],
    pub recipient: AccountId,
    pub payload_hex: String,
    pub notes: Vec<String>,
}

/// Resolve the canonical oBTC asset used by the Bitcoin bridge.
pub fn resolve_obtc_asset(state: &StateTree) -> Result<CanonicalAssetId, UxError> {
    ace_defi::resolve_obtc_asset(state).map_err(|_| UxError::ObtcMissing)
}

pub fn compute_balances(
    state: &StateTree,
    owner: &AccountId,
) -> Result<BitcoinUxBalances, UxError> {
    let canonical_asset = resolve_obtc_asset(state)?;
    let canonical = CanonicalAssetRegistry::get_canonical_asset(state, &canonical_asset)?
        .ok_or(UxError::ObtcMissing)?;
    let mint = oasset_mint_id(&canonical_asset);
    let obtc_account_sats = token_runtime::balance_of(state, mint.as_bytes(), owner);
    let bvm_obtc_sats = UtxoState::asset_balance(state, owner, Some(canonical_asset.0));
    let bvm_native_sats = UtxoState::asset_balance(state, owner, None);
    let spendable_sats = obtc_account_sats.saturating_add(bvm_obtc_sats);
    Ok(BitcoinUxBalances {
        owner: *owner,
        canonical_asset,
        symbol: canonical.symbol,
        obtc_account_sats,
        bvm_obtc_sats,
        bvm_native_sats,
        spendable_sats,
        domains: BitcoinUxDomains {
            obtc_account: AssetSafetyDomain::AceObtc,
            bvm_obtc: AssetSafetyDomain::BvmSyntheticUtxo,
            pending_deposit: AssetSafetyDomain::PendingDeposit,
            pending_withdrawal: AssetSafetyDomain::PendingWithdrawal,
        },
        bridge: effective_bridge_controls(state)?,
        vault: active_vault(state)?,
        global_bvm_represented_sats: represented_balance(state, &canonical_asset)?,
    })
}

pub fn plan_deposit(
    state: &StateTree,
    amount_sats: u64,
    max_fee_sats: u64,
    recipient: AccountId,
    intent: Option<[u8; 32]>,
    refund_xonly: Option<[u8; 32]>,
) -> Result<(DepositPlan, DepositPolicy), UxError> {
    let vault = active_vault(state)?.ok_or(UxError::NoVault)?;
    if effective_bridge_controls(state)?.is_none_or(|controls| controls.deposit_paused) {
        return Err(UxError::BridgePaused("deposits paused"));
    }
    check_deposit_enabled(state, amount_sats)?;
    let intent = intent.unwrap_or_else(|| {
        let mut h = Sha256::new();
        h.update(b"ace-btc-ux-deposit-intent:v1:");
        h.update(recipient.as_bytes());
        h.update(amount_sats.to_le_bytes());
        h.update(max_fee_sats.to_le_bytes());
        h.finalize().into()
    });
    let policy = deposit_policy(
        &vault,
        amount_sats,
        max_fee_sats,
        intent,
        recipient,
        refund_xonly,
    )?;
    let commitment = deposit_intent_commitment(&intent, &recipient);
    let plan = DepositPlan {
        network: vault.network,
        vault_version: vault.version,
        amount_sats,
        max_fee_sats,
        intent,
        recipient,
        vault_script_pubkey_hex: hex::encode(&policy.vault_output.script_pubkey),
        commitment_script_pubkey_hex: hex::encode(
            policy.commitment_output.script_pubkey.as_bytes(),
        ),
        commitment_digest_hex: hex::encode(commitment),
        unilateral_reclaim: policy.unilateral_reclaim,
        steps: vec![
            "Build a Bitcoin L1 transaction paying the vault output exactly.".into(),
            "Include the OP_RETURN commitment output (zero value).".into(),
            "Broadcast on Bitcoin; wait for ACE light-client confirmations.".into(),
            "Submit the SPV deposit claim on ACE to mint oBTC to the recipient.".into(),
            "Optionally convert oBTC → BVM to spend with Bitcoin-style signatures on ACE.".into(),
        ],
    };
    Ok((plan, policy))
}

/// Plan an ACE-side BTC payment that looks like a normal Bitcoin tx.
///
/// oBTC-tagged BVM UTXOs must conserve value exactly (no miner fee on ACE).
pub fn plan_ace_transfer(
    state: &StateTree,
    owner: &AccountId,
    recipient_script: &[u8],
    change_script: &[u8],
    amount_sats: u64,
) -> Result<AceTransferPlan, UxError> {
    if amount_sats < DUST_SATS {
        return Err(UxError::InvalidDestination(format!(
            "amount must be at least {DUST_SATS} sats"
        )));
    }
    require_verified_payment_lock(state, recipient_script)?;
    validate_payment_script(change_script)?;
    let canonical = resolve_obtc_asset(state)?;
    let balances = compute_balances(state, owner)?;
    if balances.bvm_obtc_sats < amount_sats {
        return Err(UxError::Insufficient {
            need: amount_sats,
            have: balances.bvm_obtc_sats,
        });
    }
    let mut candidates: Vec<Utxo> = UtxoState::list_utxos(state, owner)
        .into_iter()
        .filter(|u| u.asset == Some(canonical.0) && validate_payment_script(&u.script_pubkey).is_ok())
        .collect();
    candidates.sort_by_key(|u| u.value);

    let mut selected = Vec::new();
    let mut total = 0u64;
    for utxo in candidates {
        total = total.saturating_add(utxo.value);
        selected.push(utxo);
        if total >= amount_sats && (total == amount_sats || total - amount_sats >= DUST_SATS) {
            break;
        }
    }
    if total < amount_sats {
        return Err(UxError::Insufficient {
            need: amount_sats,
            have: total,
        });
    }
    let change_sats = total - amount_sats;
    if change_sats > 0 && change_sats < DUST_SATS {
        return Err(UxError::Insufficient {
            need: amount_sats + (DUST_SATS - change_sats),
            have: total,
        });
    }

    let mut outputs = vec![serde_json::json!({
        "value": amount_sats,
        "script_pubkey": hex::encode(recipient_script),
    })];
    let change_hex = if change_sats > 0 {
        require_verified_payment_lock(state, change_script)?;
        outputs.push(serde_json::json!({
            "value": change_sats,
            "script_pubkey": hex::encode(change_script),
        }));
        Some(hex::encode(change_script))
    } else {
        None
    };

    let inputs: Vec<serde_json::Value> = selected
        .iter()
        .map(|u| {
            // ACE-GF expects display-order txid hex and reverses to LE internally.
            serde_json::json!({
                "txid": hex::encode(display_txid(&u.txid)),
                "vout": u.vout,
                "value": u.value,
                "sequence": 0xfffffffd_u32,
                "script_pubkey": hex::encode(&u.script_pubkey),
            })
        })
        .collect();

    let unsigned = serde_json::json!({
        "version": 2,
        "locktime": 0,
        "inputs": inputs,
        "outputs": outputs,
    });

    Ok(AceTransferPlan {
        amount_sats,
        selected: selected.iter().map(UtxoView::from).collect(),
        change_sats,
        unsigned_tx_json: unsigned.to_string(),
        recipient_script_pubkey_hex: hex::encode(recipient_script),
        change_script_pubkey_hex: change_hex,
        notes: vec![
            "Sign unsigned_tx_json with ACE-GF bitcoin_sign_transaction.".into(),
            "Submit the signed raw hex via ace_sendRawTransaction (ACE path, not Bitcoin mempool)."
                .into(),
            "Value is conserved exactly; ACE BVM does not take a miner fee for oBTC UTXOs.".into(),
        ],
    })
}

pub fn plan_activate_bvm(
    state: &StateTree,
    owner: &AccountId,
    amount_sats: u64,
    script_pubkey: &[u8],
    nonce: u64,
    conversion_id: Option<[u8; 32]>,
) -> Result<ActivateBvmPlan, UxError> {
    if amount_sats < DUST_SATS {
        return Err(UxError::InvalidDestination(format!(
            "amount must be at least {DUST_SATS} sats"
        )));
    }
    if script_pubkey != bvm_account_lock(owner) {
        require_verified_payment_lock(state, script_pubkey)?;
    }
    let canonical = resolve_obtc_asset(state)?;
    let balances = compute_balances(state, owner)?;
    if balances.obtc_account_sats < amount_sats {
        return Err(UxError::Insufficient {
            need: amount_sats,
            have: balances.obtc_account_sats,
        });
    }
    let conversion_id = conversion_id.unwrap_or_else(|| {
        let mut h = Sha256::new();
        h.update(b"ace-btc-ux-activate-bvm:v1:");
        h.update(owner.as_bytes());
        h.update(amount_sats.to_le_bytes());
        h.update(nonce.to_le_bytes());
        h.finalize().into()
    });
    let request = ObtcToBvmRequest {
        nonce,
        canonical_asset: canonical,
        amount_sats,
        script_pubkey: script_pubkey.to_vec(),
        conversion_id,
    };
    let payload = build_bitcoin_system_payload(OP_OBTC_TO_BVM, &request)?;
    Ok(ActivateBvmPlan {
        amount_sats,
        script_pubkey_hex: hex::encode(script_pubkey),
        conversion_id,
        canonical_asset: canonical,
        payload_hex: hex::encode(payload),
        notes: vec![
            "Sign and submit payload_hex with ace_submitSignedPayload from the owner account."
                .into(),
            "After confirmation, BVM UTXOs appear under ace_getBitcoinBalances / ace_getBvmUtxos."
                .into(),
        ],
    })
}

/// With a Bitcoin lock, return a signing template first. Pass the finalized
/// raw transaction on the second call to verify it and build the ACE payload.
pub fn plan_redeem_bvm(
    state: &StateTree,
    recipient: &AccountId,
    chain_id: u32,
    txid: [u8; 32],
    vout: u32,
    nonce: u64,
    signed_transaction: Option<&[u8]>,
) -> Result<RedeemBvmPlan, UxError> {
    let canonical_asset = resolve_obtc_asset(state)?;
    let (owner, utxo) = UtxoState::registered_owner(state, &txid, vout)
        .and_then(|owner| UtxoState::get_utxo(state, &owner, &txid, vout).map(|u| (owner, u)))
        .filter(|(_, u)| u.asset == Some(canonical_asset.0))
        .ok_or_else(|| UxError::InvalidDestination("missing live oBTC outpoint".into()))?;
    let request = BvmToObtcRequest {
        nonce,
        canonical_asset,
        txid,
        vout,
    };
    let mut plan = RedeemBvmPlan {
        recipient: *recipient,
        chain_id,
        prevout: UtxoView::from(&utxo),
        unsigned_tx_json: None,
        psbt_hex: None,
        payload_hex: None,
    };
    if utxo.script_pubkey == bvm_account_lock(&owner) {
        if &owner != recipient || signed_transaction.is_some() {
            return Err(UxError::InvalidDestination("account lock requires its named ACE signer".into()));
        }
        plan.payload_hex = Some(hex::encode(build_bitcoin_system_payload(OP_BVM_TO_OBTC, &request)?));
        return Ok(plan);
    }
    let unsigned = bvm_redemption_transaction(&utxo, &canonical_asset.0, recipient, chain_id);
    let legacy_raw;
    let raw = if utxo.script_pubkey == [0x51] && signed_transaction.is_none() {
        legacy_raw = serialize(&unsigned);
        Some(legacy_raw.as_slice())
    } else {
        signed_transaction
    };
    if let Some(raw) = raw {
        verify_bvm_redemption(raw, &utxo, &owner, &canonical_asset.0, recipient, chain_id)
            .map_err(|e| UxError::InvalidDestination(e.to_string()))?;
        let spend = ScriptAuthorizedBvmRedemption {
            request,
            signed_transaction: raw.to_vec(),
        };
        plan.payload_hex = Some(hex::encode(build_bitcoin_system_payload(OP_BVM_TO_OBTC, &spend)?));
        return Ok(plan);
    }
    validate_payment_script(&utxo.script_pubkey)?;
    plan.unsigned_tx_json = Some(serde_json::json!({
        "version": unsigned.version.0, "locktime": unsigned.lock_time.to_consensus_u32(),
        "inputs": [{ "txid": unsigned.input[0].previous_output.txid.to_string(),
            "vout": unsigned.input[0].previous_output.vout, "value": utxo.value,
            "sequence": unsigned.input[0].sequence.0, "script_pubkey": plan.prevout.script_pubkey_hex }],
        "outputs": [{ "value": unsigned.output[0].value.to_sat(),
            "script_pubkey": hex::encode(unsigned.output[0].script_pubkey.as_bytes()) }],
    }).to_string());
    let mut psbt = bitcoin::psbt::Psbt::from_unsigned_tx(unsigned)
        .map_err(|e| UxError::InvalidDestination(e.to_string()))?;
    let parent = bvm_redemption_prevtx(&utxo, &canonical_asset.0, chain_id);
    psbt.inputs[0].witness_utxo = Some(parent.output[0].clone());
    psbt.inputs[0].non_witness_utxo = Some(parent);
    plan.psbt_hex = Some(hex::encode(psbt.serialize()));
    Ok(plan)
}

pub fn plan_withdraw(
    state: &StateTree,
    owner: &AccountId,
    amount_sats: u64,
    fee_budget_sats: u64,
    destination_script: &[u8],
    nonce: u64,
    intent_id: Option<[u8; 32]>,
) -> Result<WithdrawPlan, UxError> {
    if effective_bridge_controls(state)?.is_none_or(|controls| controls.withdraw_requests_paused) {
        return Err(UxError::BridgePaused("withdrawals paused"));
    }
    let _vault = active_vault(state)?.ok_or(UxError::NoVault)?;
    validate_payment_script(destination_script)?;
    if fee_budget_sats == 0
        || amount_sats
            .checked_sub(fee_budget_sats)
            .is_none_or(|net| net < DUST_SATS)
    {
        return Err(UxError::InvalidDestination(
            "amount/fee_budget must leave at least the dust limit after the fee budget".into(),
        ));
    }
    let canonical = resolve_obtc_asset(state)?;
    let balances = compute_balances(state, owner)?;
    // Withdraw burns account oBTC; if funds sit in BVM, convert back first.
    if balances.obtc_account_sats < amount_sats {
        return Err(UxError::Insufficient {
            need: amount_sats,
            have: balances.obtc_account_sats,
        });
    }
    let intent_id = intent_id.unwrap_or_else(|| {
        let mut h = Sha256::new();
        h.update(b"ace-btc-ux-withdraw-intent:v1:");
        h.update(owner.as_bytes());
        h.update(amount_sats.to_le_bytes());
        h.update(nonce.to_le_bytes());
        h.finalize().into()
    });
    let request = BitcoinWithdrawRequest {
        nonce,
        intent_id,
        canonical_asset: canonical,
        amount_sats,
        fee_budget_sats,
        destination_script: destination_script.to_vec(),
    };
    let payload = build_bitcoin_system_payload(OP_BITCOIN_WITHDRAW, &request)?;
    Ok(WithdrawPlan {
        amount_sats,
        fee_budget_sats,
        destination_script_hex: hex::encode(destination_script),
        intent_id,
        canonical_asset: canonical,
        payload_hex: hex::encode(payload),
        notes: vec![
            "Requires account-form oBTC; convert BVM → oBTC first if needed.".into(),
            "Sign and submit payload_hex; coordinator/signers complete the Bitcoin L1 payout."
                .into(),
        ],
    })
}

/// Build a permissionless `0x16` SPV claim payload from a raw Bitcoin block.
pub fn plan_claim(
    state: &StateTree,
    raw_block: &[u8],
    txid: &Txid,
    vout: u32,
    nonce: u64,
    deposit_intent: [u8; 32],
    recipient: AccountId,
) -> Result<ClaimPlan, UxError> {
    let vault = active_vault(state)?.ok_or(UxError::NoVault)?;
    if vault.reclaim_csv_delta > 0 {
        return Err(UxError::Bridge(
            "hatch vault claims need the refund key and sweep proof".into(),
        ));
    }
    if effective_bridge_controls(state)?.is_none_or(|controls| controls.deposit_paused) {
        return Err(UxError::BridgePaused("deposits are paused"));
    }
    let block: Block =
        deserialize(raw_block).map_err(|e| UxError::Bridge(format!("invalid raw block: {e}")))?;
    let tx_index = block
        .txdata
        .iter()
        .position(|tx| tx.compute_txid() == *txid)
        .ok_or_else(|| UxError::Bridge("txid not found in block".into()))?
        as u32;
    let tx = &block.txdata[tx_index as usize];
    let output = tx
        .output
        .get(vout as usize)
        .ok_or_else(|| UxError::Bridge("vout missing from transaction".into()))?;
    let amount_sats = output.value.to_sat();
    check_deposit_enabled(state, amount_sats)?;
    let txids: Vec<[u8; 32]> = block
        .txdata
        .iter()
        .map(|t| t.compute_txid().to_byte_array())
        .collect();
    let merkle_branch = merkle_branch_for_index(&txids, tx_index as usize)?;
    let coinbase_merkle_branch = merkle_branch_for_index(&txids, 0)?;
    let proof = BtcDepositProof {
        network: vault.network,
        vault_version: vault.version,
        block_hash: block.block_hash().to_byte_array(),
        tx_index,
        merkle_branch,
        raw_transaction: serialize(tx),
        vout,
        deposit_intent,
        recipient,
        refund_xonly: [0; 32],
        sweep_block_hash: [0; 32],
        sweep_tx_index: 0,
        sweep_merkle_branch: vec![],
        sweep_raw_transaction: vec![],
        sweep_vin: 0,
        coinbase_raw_transaction: serialize(&block.txdata[0]),
        coinbase_merkle_branch,
    };
    let payload = build_bitcoin_deposit_payload(nonce, &proof)?;
    Ok(ClaimPlan {
        amount_sats,
        txid_hex: txid.to_string(),
        vout,
        block_hash_hex: block.block_hash().to_string(),
        tx_index,
        vault_version: vault.version,
        deposit_intent,
        recipient,
        payload_hex: hex::encode(payload),
        notes: vec![
            "Headers for this block must already be finalized on ACE.".into(),
            "Sign and submit payload_hex (opcode 0x16) from any funded account.".into(),
            format!(
                "Commitment OP_RETURN must bind intent+recipient ({})",
                hex::encode(deposit_intent_commitment(&deposit_intent, &recipient))
            ),
        ],
    })
}

fn merkle_branch_for_index(txids: &[[u8; 32]], index: usize) -> Result<Vec<[u8; 32]>, UxError> {
    if txids.is_empty() || index >= txids.len() {
        return Err(UxError::Bridge("invalid Merkle tree input".into()));
    }
    let mut level = txids.to_vec();
    let mut cursor = index;
    let mut branch = Vec::new();
    while level.len() > 1 {
        if level.len() % 2 == 1 {
            level.push(*level.last().expect("non-empty"));
        }
        branch.push(level[cursor ^ 1]);
        level = level
            .chunks_exact(2)
            .map(|pair| {
                let mut bytes = [0u8; 64];
                bytes[..32].copy_from_slice(&pair[0]);
                bytes[32..].copy_from_slice(&pair[1]);
                bitcoin::hashes::sha256d::Hash::hash(&bytes).to_byte_array()
            })
            .collect();
        cursor /= 2;
    }
    Ok(branch)
}

/// Hex returned by Bitcoin Core's getrawtransaction and single-txid gettxoutproof.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BitcoinCoreTxProof {
    pub raw_tx_hex: String,
    pub txoutproof_hex: String,
}

struct ProvenTransaction {
    raw: Vec<u8>,
    txid: Txid,
    block: bitcoin::BlockHash,
    index: u32,
    branch: Vec<[u8; 32]>,
}

impl BitcoinCoreTxProof {
    fn inclusion(&self) -> Result<ProvenTransaction, UxError> {
        let parse = |hex: &str| hex::decode(hex.trim()).map_err(|e| UxError::Bridge(e.to_string()));
        let raw = parse(&self.raw_tx_hex)?;
        let tx: bitcoin::Transaction =
            deserialize(&raw).map_err(|e| UxError::Bridge(e.to_string()))?;
        let txid = tx.compute_txid();
        let proof: bitcoin::MerkleBlock = deserialize(&parse(&self.txoutproof_hex)?)
            .map_err(|e| UxError::Bridge(format!("invalid gettxoutproof: {e}")))?;
        let mut matches = Vec::new();
        let mut indices = Vec::new();
        proof
            .extract_matches(&mut matches, &mut indices)
            .map_err(|e| UxError::Bridge(e.to_string()))?;
        if matches != [txid] {
            return Err(UxError::Bridge(
                "gettxoutproof must match only the supplied transaction".into(),
            ));
        }
        let index = indices[0];
        let bad_path = || UxError::Bridge("expected a single-transaction Merkle path".into());
        // Bitcoin Core serializes the left siblings before the matched leaf (root first)
        // and the right siblings after it (leaf first). An odd last node duplicates itself.
        let hashes = proof.txn.hashes();
        let leaf = index.count_ones() as usize;
        if hashes.get(leaf).map(|h| h.to_byte_array()) != Some(txid.to_byte_array()) {
            return Err(bad_path());
        }
        let mut left = hashes[..leaf].iter().rev();
        let mut right = hashes[leaf + 1..].iter();
        let mut pos = index;
        let mut width = proof.txn.num_transactions();
        let mut current = txid.to_byte_array();
        let mut branch = Vec::new();
        while width > 1 {
            let sibling = if pos % 2 == 1 {
                left.next().ok_or_else(bad_path)?.to_byte_array()
            } else if pos + 1 < width {
                right.next().ok_or_else(bad_path)?.to_byte_array()
            } else {
                current
            };
            branch.push(sibling);
            let pair = if pos % 2 == 1 {
                [sibling, current]
            } else {
                [current, sibling]
            };
            current = bitcoin::TxMerkleNode::hash(pair.as_flattened()).to_byte_array();
            pos /= 2;
            width = width.div_ceil(2);
        }
        if left.next().is_some()
            || right.next().is_some()
            || current != proof.header.merkle_root.to_byte_array()
        {
            return Err(bad_path());
        }
        Ok(ProvenTransaction {
            raw,
            txid,
            block: proof.header.block_hash(),
            index,
            branch,
        })
    }
}

/// Build and preview a hatch claim against the same consensus rules used by opcode 0x16.
pub fn plan_hatch_claim(
    state: &StateTree,
    deposit: &BitcoinCoreTxProof,
    sweep: &BitcoinCoreTxProof,
    vault_version: u32,
    vout: u32,
    refund_xonly: [u8; 32],
    deposit_intent: [u8; 32],
    recipient: AccountId,
    nonce: u64,
    current_slot: u64,
) -> Result<ClaimPlan, UxError> {
    if effective_bridge_controls(state)?.is_none_or(|controls| controls.deposit_paused) {
        return Err(UxError::BridgePaused("deposits are paused"));
    }
    let vault = ace_defi::bitcoin::vault_by_version(state, vault_version)?
        .ok_or_else(|| UxError::Bridge("unknown Bitcoin vault version".into()))?;
    let deposit = deposit.inclusion()?;
    let sweep = sweep.inclusion()?;
    let proof = BtcDepositProof {
        network: vault.network,
        vault_version,
        vout,
        refund_xonly,
        deposit_intent,
        recipient,
        block_hash: deposit.block.to_byte_array(),
        tx_index: deposit.index,
        merkle_branch: deposit.branch,
        raw_transaction: deposit.raw,
        sweep_block_hash: sweep.block.to_byte_array(),
        sweep_tx_index: sweep.index,
        sweep_merkle_branch: sweep.branch,
        sweep_raw_transaction: sweep.raw,
        // The vault accepts only a single-input key-path sweep.
        sweep_vin: 0,
        // Hatch claims do not carry the coinbase depth proof.
        coinbase_raw_transaction: vec![],
        coinbase_merkle_branch: vec![],
    };
    let receipt = ace_defi::bitcoin::claim_deposit(&mut state.clone(), &proof, current_slot)?;
    let payload = build_bitcoin_deposit_payload(nonce, &proof)?;
    Ok(ClaimPlan {
        amount_sats: receipt.amount_sats,
        txid_hex: deposit.txid.to_string(),
        vout,
        block_hash_hex: deposit.block.to_string(),
        tx_index: deposit.index,
        vault_version,
        deposit_intent,
        recipient,
        payload_hex: hex::encode(payload),
        notes: vec![
            "The mint amount is the confirmed pooled output after the Bitcoin sweep fee.".into(),
        ],
    })
}

/// Decode a Bitcoin address into scriptPubKey bytes for the vault's network.
pub fn script_from_address(address: &str, network: BitcoinNetwork) -> Result<Vec<u8>, UxError> {
    let addr: Address<NetworkUnchecked> = address
        .parse()
        .map_err(|e| UxError::InvalidDestination(format!("parse address: {e}")))?;
    let addr = addr
        .require_network(bitcoin_network(network))
        .map_err(|e| UxError::InvalidDestination(format!("network mismatch: {e}")))?;
    Ok(addr.script_pubkey().into_bytes())
}

fn bitcoin_network(network: BitcoinNetwork) -> bitcoin::Network {
    match network {
        BitcoinNetwork::Mainnet => bitcoin::Network::Bitcoin,
        BitcoinNetwork::Testnet3 => bitcoin::Network::Testnet,
        BitcoinNetwork::Testnet4 => bitcoin::Network::Testnet4,
        BitcoinNetwork::Signet => bitcoin::Network::Signet,
        BitcoinNetwork::Regtest => bitcoin::Network::Regtest,
    }
}

fn validate_payment_script(script: &[u8]) -> Result<(), UxError> {
    let script = ScriptBuf::from(script.to_vec());
    if script.is_p2pkh()
        || script.is_p2sh()
        || script.is_p2wpkh()
        || script.is_p2wsh()
        || script.is_p2tr()
    {
        Ok(())
    } else {
        Err(UxError::InvalidDestination(
            "destination must be a standard payment scriptPubKey".into(),
        ))
    }
}

fn display_txid(le_txid: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, b) in le_txid.iter().enumerate() {
        out[31 - i] = *b;
    }
    out
}

impl From<&Utxo> for UtxoView {
    fn from(utxo: &Utxo) -> Self {
        Self {
            txid_hex: hex::encode(display_txid(&utxo.txid)),
            vout: utxo.vout,
            value: utxo.value,
            script_pubkey_hex: hex::encode(&utxo.script_pubkey),
            asset_hex: utxo.asset.map(hex::encode),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ace_defi::bitcoin::{
        set_active_vault, set_bridge_controls, BitcoinBridgeControls, BitcoinLightClient,
        BitcoinLightClientConfig,
    };
    use ace_defi::risk::{RiskConfig, RiskTier};
    use ace_defi::types::{ExternalAsset, ExternalChain};
    use ace_model::account::Account;
    use bitcoin::hashes::Hash;

    fn setup_obtc(state: &mut StateTree) -> (AccountId, CanonicalAssetId, Vec<u8>) {
        let owner = AccountId::from_bytes([0x11; 32]);
        state.insert(Account::new(owner));
        BitcoinLightClient::initialize(
            state,
            BitcoinLightClientConfig {
                network: BitcoinNetwork::Regtest,
                confirmation_depth: 1,
                max_reorg_depth: 5,
                checkpoint: None,
            },
        )
        .unwrap();
        let canonical =
            CanonicalAssetRegistry::register_canonical_asset(state, "oBTC", 8, RiskTier::Tier1)
                .unwrap();
        CanonicalAssetRegistry::map_external_asset(
            state,
            ExternalAsset::Native(ExternalChain::Bitcoin),
            canonical.id,
            8,
            RiskConfig::tier1_stablecoin(),
        )
        .unwrap();
        set_active_vault(
            state,
            &BitcoinVaultDescriptor {
                version: 1,
                network: BitcoinNetwork::Regtest,
                script_pubkey: [vec![0x51, 0x20], vec![5; 32]].concat(),
                max_deposit_sats: 5_000_000,
                coordinator: AccountId::from_bytes([3; 32]),
                taproot_output_key: [5; 32],
                signer_threshold: 2,
                signer_count: 3,
                reclaim_csv_delta: 0,
                max_hatch_sweep_fee_sats: 0,
            },
        )
        .unwrap();
        set_bridge_controls(
            state,
            &BitcoinBridgeControls {
                authority: AccountId::from_bytes([4; 32]),
                deposit_paused: false,
                withdraw_requests_paused: false,
                signing_paused: false,
                tvl_cap_sats: 10_000_000,
            },
        )
        .unwrap();
        let script = ScriptBuf::new_p2wpkh(&bitcoin::WPubkeyHash::from_byte_array([9; 20]));
        (owner, canonical.id, script.into_bytes())
    }

    #[test]
    fn balances_sum_account_and_bvm_obtc() {
        let mut state = StateTree::new();
        let (owner, asset, script) = setup_obtc(&mut state);
        let mint = oasset_mint_id(&asset);
        let authority = ace_defi::types::bridge_authority_id();
        token_runtime::mint_to_owner(
            &mut state,
            mint.as_bytes(),
            owner.as_bytes(),
            80_000,
            &authority,
        )
        .unwrap();
        UtxoState::add_utxo(
            &mut state,
            &owner,
            &Utxo {
                txid: [1; 32],
                vout: 0,
                value: 20_000,
                script_pubkey: script.clone(),
                asset: Some(asset.0),
            },
            true,
        )
        .unwrap();
        let bal = compute_balances(&state, &owner).unwrap();
        assert_eq!(bal.obtc_account_sats, 80_000);
        assert_eq!(bal.bvm_obtc_sats, 20_000);
        assert_eq!(bal.spendable_sats, 100_000);
        assert_eq!(bal.symbol, "oBTC");
    }

    #[test]
    fn hatch_claim_from_core_proofs_mints_only_the_pooled_amount() {
        use bitcoin::key::TapTweak;
        use bitcoin::secp256k1::{Keypair, Message, Secp256k1, SecretKey};
        use bitcoin::sighash::{Prevouts, SighashCache, TapSighashType};
        use bitcoin::{Amount, OutPoint, TxIn, TxOut, Witness};

        let mut state = StateTree::new();
        let (recipient, _, _) = setup_obtc(&mut state);
        let secp = Secp256k1::new();
        let key = Keypair::from_secret_key(&secp, &SecretKey::from_slice(&[7; 32]).unwrap());
        let internal = key.x_only_public_key().0.serialize();
        let refund = Keypair::from_secret_key(&secp, &SecretKey::from_slice(&[8; 32]).unwrap())
            .x_only_public_key()
            .0
            .serialize();
        let vault = BitcoinVaultDescriptor {
            version: 2,
            reclaim_csv_delta: 144,
            max_hatch_sweep_fee_sats: 1_000,
            taproot_output_key: internal,
            script_pubkey: ace_defi::bitcoin::pooled_key_path_script_pubkey(&internal)
                .unwrap()
                .into_bytes(),
            ..active_vault(&state).unwrap().unwrap()
        };
        set_active_vault(&mut state, &vault).unwrap();
        let intent = [9; 32];
        let (_, policy) =
            plan_deposit(&state, 50_000, 1_000, recipient, Some(intent), Some(refund)).unwrap();
        let mut block = bitcoin::constants::genesis_block(bitcoin::Network::Regtest);
        let mut deposit = block.txdata[0].clone();
        deposit.output = vec![policy.vault_output.clone(), policy.commitment_output];
        let mut sweep = bitcoin::Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::new(deposit.compute_txid(), 0),
                ..Default::default()
            }],
            output: vec![TxOut {
                value: Amount::from_sat(49_600),
                script_pubkey: ScriptBuf::from_bytes(vault.script_pubkey.clone()),
            }],
        };
        let spend =
            ace_defi::bitcoin::hatch_spend_info(&internal, &refund, vault.reclaim_csv_delta)
                .unwrap();
        let tweaked = key.tap_tweak(&secp, spend.merkle_root());
        let sighash = SighashCache::new(&sweep)
            .taproot_key_spend_signature_hash(
                0,
                &Prevouts::All(&[policy.vault_output]),
                TapSighashType::Default,
            )
            .unwrap();
        let sig = secp.sign_schnorr_no_aux_rand(
            &Message::from_digest(sighash.to_byte_array()),
            &tweaked.to_keypair(),
        );
        sweep.input[0].witness = Witness::from_slice(&[sig.as_ref()]);
        block.header.prev_blockhash = block.block_hash();
        block.header.time += 1;
        block.txdata.push(deposit.clone());
        block.txdata.push(sweep.clone());
        block.header.merkle_root = block.compute_merkle_root().unwrap();
        block.header.nonce = 0;
        while block.header.validate_pow(block.header.target()).is_err() {
            block.header.nonce += 1;
        }
        BitcoinLightClient::submit_headers(
            &mut state,
            &[serialize(&block.header)],
            block.header.time.into(),
        )
        .unwrap();
        let core_proof = |tx: &bitcoin::Transaction| BitcoinCoreTxProof {
            raw_tx_hex: hex::encode(serialize(tx)),
            txoutproof_hex: hex::encode(serialize(
                &bitcoin::MerkleBlock::from_block_with_predicate(&block, |id| {
                    *id == tx.compute_txid()
                }),
            )),
        };
        let deposit = core_proof(&deposit);
        let mut sweep = core_proof(&sweep);
        let before = state.compute_root();
        let plan = plan_hatch_claim(
            &state, &deposit, &sweep, 2, 0, refund, intent, recipient, 1, 10,
        )
        .unwrap();
        assert_eq!(plan.amount_sats, 49_600);
        assert_eq!(before, state.compute_root());
        let submission =
            ace_defi::wire::decode_bitcoin_deposit_payload(&hex::decode(plan.payload_hex).unwrap())
                .unwrap();
        assert_eq!(submission.nonce, 1);
        assert_eq!(
            ace_defi::bitcoin::claim_deposit(&mut state, &submission.proof, 11)
                .unwrap()
                .amount_sats,
            49_600
        );
        sweep.txoutproof_hex = deposit.txoutproof_hex;
        assert!(sweep.inclusion().is_err());
    }

    #[test]
    fn deposit_and_transfer_plans_are_buildable() {
        let mut state = StateTree::new();
        let (owner, asset, script) = setup_obtc(&mut state);
        let chain = ExternalChain::Bitcoin.id();
        ace_defi::ChainRegistry::set_flags(&mut state, chain, true, false).unwrap();
        assert!(compute_balances(&state, &owner).unwrap().bridge.unwrap().deposit_paused);
        assert!(matches!(
            plan_deposit(&state, 50_000, 1_000, owner, Some([8; 32]), None),
            Err(UxError::BridgePaused(_))
        ));
        ace_defi::ChainRegistry::set_flags(&mut state, chain, false, false).unwrap();
        let (plan, policy) =
            plan_deposit(&state, 50_000, 1_000, owner, Some([8; 32]), None).unwrap();
        assert_eq!(plan.amount_sats, 50_000);
        assert!(!policy.unilateral_reclaim);
        assert_eq!(plan.vault_version, 1);

        UtxoState::add_utxo(
            &mut state,
            &owner,
            &Utxo {
                txid: [2; 32],
                vout: 1,
                value: 30_000,
                script_pubkey: script.clone(),
                asset: Some(asset.0),
            },
            true,
        )
        .unwrap();
        let dest = ScriptBuf::new_p2wpkh(&bitcoin::WPubkeyHash::from_byte_array([7; 20]));
        let transfer = plan_ace_transfer(&state, &owner, dest.as_bytes(), &script, 10_000).unwrap();
        assert_eq!(transfer.amount_sats, 10_000);
        assert_eq!(transfer.change_sats, 20_000);
        assert!(transfer.unsigned_tx_json.contains("inputs"));
    }

    #[test]
    fn bitcoin_locked_redemptions_require_the_signed_commitment_and_conserve_value() {
        use ace_defi::bitcoin::{account_to_bvm, bvm_escrow_account, bvm_to_account, redeem_bvm_output};
        use bitcoin::secp256k1::{Message, Secp256k1, SecretKey};
        use bitcoin::sighash::{EcdsaSighashType, SighashCache};
        let secp = Secp256k1::new();
        let keys = [SecretKey::from_slice(&[31; 32]).unwrap(), SecretKey::from_slice(&[32; 32]).unwrap()];
        let pubs = keys.map(|k| bitcoin::PublicKey::new(k.public_key(&secp)));
        let multisig = bitcoin::script::Builder::new().push_int(2).push_key(&pubs[0])
            .push_key(&pubs[1]).push_int(2).push_opcode(bitcoin::opcodes::all::OP_CHECKMULTISIG).into_script();
        let single = ScriptBuf::new_p2wpkh(&pubs[0].wpubkey_hash().unwrap());
        for (index, lock) in [single, multisig.to_p2wsh()].into_iter().enumerate() {
            let mut state = StateTree::new();
            let (funding, asset, _) = setup_obtc(&mut state);
            let receiver = AccountId([45; 32]);
            state.insert(Account::new(receiver));
            let mint = oasset_mint_id(&asset);
            token_runtime::mint_to_owner(&mut state, mint.as_bytes(), funding.as_bytes(), 8000,
                &ace_defi::types::bridge_authority_id()).unwrap();
            if index == 1 {
                let root = state.compute_root();
                assert!(plan_activate_bvm(&state, &funding, 4000, lock.as_bytes(), 0, None).is_err());
                assert!(account_to_bvm(&mut state, &funding, asset, 4000, lock.to_bytes(), [1; 32]).is_err());
                let unsupported = bitcoin::script::Builder::new().push_key(&pubs[0])
                    .push_opcode(bitcoin::opcodes::all::OP_CHECKSIG).into_script();
                let dest = unsupported.to_p2wsh();
                assert!(plan_bvm_script_registration(&state, dest.as_bytes(), &[], unsupported.as_bytes(), 0).is_err());
                assert!(account_to_bvm(&mut state, &funding, asset, 4000, dest.to_bytes(), [1; 32]).is_err());
                assert_eq!(state.compute_root(), root);
                let registration = plan_bvm_script_registration(&state, lock.as_bytes(), &[], multisig.as_bytes(), 0).unwrap();
                assert!(!registration.already_registered);
                let bytes = hex::decode(&registration.payload_hex).unwrap();
                let (_, descriptor) = ace_n_vm::raw_btc::decode_bvm_script_registration(&bytes).unwrap();
                descriptor.register(&mut state).unwrap();
                assert!(plan_activate_bvm(&state, &funding, 4000, lock.as_bytes(), 0, None).is_ok());
            }
            let prev = account_to_bvm(&mut state, &funding, asset, 4000, lock.to_bytes(), [1; 32]).unwrap();
            let root = state.compute_root();
            assert!(bvm_to_account(&mut state, &funding, asset, prev.txid, 0).is_err());
            let plan = plan_redeem_bvm(&state, &receiver, 7, prev.txid, 0, 3, None).unwrap();
            assert!(plan.payload_hex.is_none());
            let psbt = bitcoin::psbt::Psbt::deserialize(&hex::decode(plan.psbt_hex.unwrap()).unwrap()).unwrap();
            let value = psbt.inputs[0].witness_utxo.as_ref().unwrap().value;
            let mut tx = psbt.unsigned_tx;
            let parent = psbt.inputs[0].non_witness_utxo.as_ref().unwrap();
            assert_eq!(parent.compute_txid(), tx.input[0].previous_output.txid);
            assert!(!parent.is_coinbase());
            assert_eq!(parent.input[0].script_sig.as_bytes()[0], 0x6a);
            assert_ne!(tx.input[0].previous_output.txid.to_byte_array(), prev.txid);
            let json: serde_json::Value = serde_json::from_str(&plan.unsigned_tx_json.unwrap()).unwrap();
            assert_eq!(json["inputs"][0]["txid"], tx.input[0].previous_output.txid.to_string());
            let mut cache = SighashCache::new(&tx);
            let digest = if index == 0 {
                cache.p2wpkh_signature_hash(0, &lock, value, EcdsaSighashType::All).unwrap()
            } else {
                cache.p2wsh_signature_hash(0, &multisig, value, EcdsaSighashType::All).unwrap()
            };
            let signature = |key| bitcoin::ecdsa::Signature::sighash_all(
                secp.sign_ecdsa(&Message::from_digest(digest.to_byte_array()), key)).to_vec();
            if index == 0 {
                tx.input[0].witness.push(signature(&keys[0]));
                tx.input[0].witness.push(pubs[0].to_bytes());
            } else {
                tx.input[0].witness = bitcoin::Witness::from_slice(&[
                    vec![], signature(&keys[0]), multisig.to_bytes(),
                ]);
                assert!(redeem_bvm_output(&mut state, &receiver, asset, prev.txid, 0, Some((7, &serialize(&tx)))).is_err());
                tx.input[0].witness = bitcoin::Witness::from_slice(&[
                    vec![], signature(&keys[0]), signature(&keys[1]), multisig.to_bytes(),
                ]);
            }
            let raw = serialize(&tx);
            for (wrong_recipient, domain) in [(&funding, 7), (&receiver, 8)] {
                assert!(redeem_bvm_output(&mut state, wrong_recipient, asset, prev.txid, 0, Some((domain, &raw))).is_err());
            }
            assert_eq!(state.compute_root(), root);
            let plan = plan_redeem_bvm(&state, &receiver, 7, prev.txid, 0, 3, Some(&raw)).unwrap();
            let (req, auth) = ace_defi::wire::decode_bvm_redemption(&hex::decode(plan.payload_hex.unwrap()).unwrap()).unwrap();
            assert_eq!(req.nonce, 3);
            assert_eq!(redeem_bvm_output(&mut state, &receiver, req.canonical_asset, req.txid, req.vout, auth.as_deref().map(|raw| (7, raw))).unwrap(), 4000);
            assert_eq!(token_runtime::balance_of(&state, mint.as_bytes(), &receiver), 4000);
            assert_eq!(token_runtime::balance_of(&state, mint.as_bytes(), &funding), 4000);
            assert_eq!(token_runtime::balance_of(&state, mint.as_bytes(), &bvm_escrow_account(&asset)), 0);
            assert_eq!(represented_balance(&state, &asset).unwrap(), 0);
            assert!(redeem_bvm_output(&mut state, &receiver, asset, prev.txid, 0, Some((7, &raw))).is_err());
        }
    }

    #[test]
    fn account_and_legacy_bvm_outputs_produce_distinct_redemption_payloads() {
        let mut state = StateTree::new();
        let (owner, asset, _) = setup_obtc(&mut state);
        let other = AccountId([90; 32]);
        for (i, script) in [bvm_account_lock(&owner), vec![0x51], vec![0x00]].into_iter().enumerate() {
            let utxo = Utxo { txid: [i as u8 + 1; 32], vout: 3, value: 200, script_pubkey: script, asset: Some(asset.0) };
            UtxoState::add_utxo(&mut state, &owner, &utxo, true).unwrap();
            assert!(plan_redeem_bvm(&state, &other, 7, utxo.txid, 3, 1, None).is_err());
            let result = plan_redeem_bvm(&state, &owner, 7, utxo.txid, 3, 1, None);
            if i == 2 {
                assert!(result.is_err());
                continue;
            }
            let payload = hex::decode(result.unwrap().payload_hex.unwrap()).unwrap();
            let (req, auth) = ace_defi::wire::decode_bvm_redemption(&payload).unwrap();
            assert_eq!(req.vout, 3);
            assert_eq!(auth.is_some(), i == 1);
            if let Some(raw) = auth {
                verify_bvm_redemption(&raw, &utxo, &owner, &asset.0, &owner, 7).unwrap();
                assert!(verify_bvm_redemption(&raw, &utxo, &owner, &asset.0, &other, 7).is_err());
            }
        }
    }

    #[test]
    fn activate_and_withdraw_payloads_encode() {
        let mut state = StateTree::new();
        let (owner, asset, script) = setup_obtc(&mut state);
        let mint = oasset_mint_id(&asset);
        let authority = ace_defi::types::bridge_authority_id();
        token_runtime::mint_to_owner(
            &mut state,
            mint.as_bytes(),
            owner.as_bytes(),
            100_000,
            &authority,
        )
        .unwrap();
        let activate =
            plan_activate_bvm(&state, &owner, 25_000, &script, 1, Some([4; 32])).unwrap();
        assert!(activate.payload_hex.starts_with("1c"));
        let withdraw =
            plan_withdraw(&state, &owner, 40_000, 1_000, &script, 2, Some([5; 32])).unwrap();
        assert!(withdraw.payload_hex.starts_with("17"));
    }
}
