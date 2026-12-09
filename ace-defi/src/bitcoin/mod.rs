//! Consensus-verified Bitcoin bridge primitives.

pub mod anchor;
pub mod controls;
pub mod deposit;
pub mod exit_accumulator;
pub mod hatch;
pub mod light_client;
pub mod representation;
pub mod withdrawal;

pub use anchor::{
    accept_anchor, anchor_payload, latest_anchor, AnchorCommitment, BitcoinAnchorProof,
    ConfirmedAnchor,
};
pub use controls::{
    authorize_bitcoin_controls_update, authorize_bitcoin_vault_rotation, bridge_controls,
    check_deposit_enabled, check_signing_enabled, check_withdraw_requests_enabled, effective_bridge_controls,
    placeholder_bridge_authority, set_bridge_controls, BitcoinBridgeControls,
};
pub use deposit::{
    active_vault, claim_deposit, deposit_intent_commitment, is_deposit_claimed, live_vault_utxos,
    live_vault_utxos_limited, set_active_vault, vault_by_version, vault_retired_at_height,
    vault_utxos,
    BitcoinDepositReceipt, BitcoinHatchClaimability, BitcoinVaultDescriptor, BtcDepositProof,
    VaultUtxo, BITCOIN_DUST_SATS,
    VAULT_RETIREMENT_GRACE_BLOCKS,
};
pub use exit_accumulator::{
    accumulator_slots, exit_accumulator, record_exit_finalized, record_exit_requested,
    transition_root as exit_transition_root, BitcoinExitAccumulator,
};
pub use hatch::{
    hatch_merkle_root, hatch_script_path_control_block, hatch_script_pubkey,
    hatch_script_pubkey_parts, hatch_spend_info, is_taproot_key_path_witness,
    pooled_key_path_script_pubkey, reclaim_leaf_script, vault_uses_hatch,
    verify_taproot_key_path_schnorr,
};
pub use light_client::{
    BitcoinLightClient, BitcoinLightClientConfig, BitcoinNetwork, BitcoinTip, StoredHeader,
};
pub use representation::{
    account_to_bvm, bvm_escrow_account, bvm_to_account, check_representation_invariant,
    redeem_bvm_output, represented_balance, BvmRepresentation,
};
pub use withdrawal::{
    bitcoin_withdrawal, bitcoin_withdrawal_batch, bitcoin_withdrawal_commitment,
    build_withdrawal_batch, expire_unsigned_batch, finalize_withdrawal_batch,
    replace_withdrawal_batch, request_bitcoin_withdrawal, select_vault_inputs, set_batch_status,
    BitcoinWithdrawal,
    BitcoinWithdrawalBatch, BitcoinWithdrawalStatus, BtcWithdrawalProof,
    UNSIGNED_BATCH_EXPIRY_SLOTS,
};
