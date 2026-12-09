//! ACE DeFi — bridge + swap primitives on the unified state tree.
//!
//! # Bridge (dual-mode VM)
//!
//! Each non-native VM (EVM, SVM, BVM, TVM) runs in two modes:
//!
//! - **L1 mode**: Part of ACE Chain's unified state, cross-VM atomic.
//! - **L2 mode**: Acts as a bridge entry point for its parent L1 chain.
//!
//! When a user deposits ETH via the L2 bridge, the bridge auto-wraps it
//! into ACE-wETH — a wrapped token on the unified token ledger.  The user
//! can then use ACE-wETH across all VMs with full cross-VM atomicity.
//!
//! # Swap (runtime-native AMM)
//!
//! Because all wrapped assets share the same StateTree, swaps are deterministic
//! balance mutations inside the ACE execution boundary. External-chain ingress
//! and egress still carry relayer/custody trust in Phase A.
//!
//! A user can swap ACE-wSOL → ACE-wUSDC(ETH) in a single transaction,
//! effectively performing a **cross-chain swap** at near-zero cost:
//!
//! ```text
//! SOL on Solana
//!   → deposit to ACE (auto-wrap to ACE-wSOL)
//!   → swap ACE-wSOL → ACE-wUSDC    ← runtime-internal execution
//!   → withdraw ACE-wUSDC to Ethereum
//! = SOL on Solana → USDC on Ethereum, single user intent
//! ```

pub mod amm_wire;
pub mod bitcoin;
pub mod bridge;
pub mod canonical;
pub mod chain_registry;
pub mod compartment;
pub mod deposit;
pub use deposit::is_deposit_processed;
pub mod destination;
pub mod error;
pub mod intent;
pub mod intent_settle;
pub mod obtc;
pub mod omni_route;
pub mod phase_b_accumulator;
pub mod phase_b_ed25519;
pub mod phase_b_egress;
pub mod phase_b_finality;
pub mod registry;
pub mod reserve;
pub mod risk;
pub mod runtime;
pub mod settle;
pub mod swap;
pub mod types;
pub mod wire;
pub mod withdraw;

#[cfg(test)]
mod chain_compat_tests;

pub use amm_wire::{
    build_amm_payload, decode_amm_add_liquidity, decode_amm_create_pool,
    decode_amm_remove_liquidity, decode_amm_swap, is_amm_length_framed, is_amm_payload,
    AmmAddLiquidityRequest, AmmCreatePoolRequest, AmmRemoveLiquidityRequest, AmmSwapRequest,
    OP_AMM_ADD_LIQUIDITY, OP_AMM_CREATE_POOL, OP_AMM_REMOVE_LIQUIDITY, OP_AMM_SWAP,
};
pub use bridge::BridgeState;
pub use canonical::{
    apply_bridge_admin, canonical_asset_id, normalize_amount, oasset_mint_id, CanonicalAsset,
    CanonicalAssetId, CanonicalAssetRegistry, ExternalAssetMapping,
};
pub use chain_registry::{
    build_chain_admin_payload, build_chain_flags_payload, build_chain_vault_payload, builtin_chains, chain_id_hash_bytes, external_decimals,
    AddressRule, AssetKindSpec, ChainAdminRequest, ChainFamily, ChainFlagsRequest, ChainId, ChainRecord,
    ChainVaultRequest, BRIDGE_ADMIN_SET_CHAIN_VAULT,
    ChainRegistry, PhaseBSpec, BRIDGE_ADMIN_REGISTER_CHAIN, BRIDGE_ADMIN_SET_CHAIN_FLAGS,
    FIRST_DYNAMIC_CHAIN_ID,
};
pub use compartment::{
    canonical_asset_compartment_id, external_asset_mapping_compartment_id, risk_compartment_id,
    withdrawal_route_compartment_id, RiskCompartmentId, RiskCompartmentKind,
};
pub use destination::{
    apply_account_admin, apply_amm_admin, apply_destination_admin, build_account_admin_payload,
    build_amm_admin_payload, build_intent_payload, build_destination_admin_payload,
    decode_bridge_admin_action, AccountControlRequest, AmmAdminRequest,
    BridgeAdminAction, DestinationAdminRequest, DestinationProfile, DestinationRegistry,
};
pub use error::{BridgeError, SwapError};
pub use intent::{compute_intent_id, ConvertIntent};
pub use intent_settle::{
    get_intent, intent_escrow_id, intent_view, refund_intent, register_intent, settle_intent, IntentError,
    IntentOutcome, IntentRecord, IntentRequest, IntentStatus, IntentView,
};
pub use obtc::{
    check_shared_liquidity_invariants, ensure_erc20_alias, obtc_canonical_id, owner_balances,
    product_view as obtc_product_view, resolve_obtc_asset, ObtcOwnerBalances, ObtcProductView,
    OBTC_DECIMALS, OBTC_SYMBOL,
};
pub use omni_route::{
    dynamic_fee_ppm, quote_omni_route, set_omni_route_asset, set_omni_route_pair,
    set_omni_route_paused, swap_omni_route, OmniAssetRoute, OmniPairRoute, OmniRouteControls,
};
pub use phase_b_accumulator::{
    phase_b_dynamic_destinations, phase_b_destination_in, deposit_proof_destination,
    withdrawal_proof_destination,
    deposit_exclusion_proof as phase_b_deposit_exclusion_proof,
    deposit_exclusion_proof_at as phase_b_deposit_exclusion_proof_at,
    deposit_leaf_count as phase_b_deposit_leaf_count, deposit_proof as phase_b_deposit_proof,
    deposit_proof_at as phase_b_deposit_proof_at, deposits_root as phase_b_deposits_root,
    destination_domain_by_name, leaf_count as phase_b_leaf_count, phase_b_deposit_empty_root,
    phase_b_destination, phase_b_empty_root, record_deposit as phase_b_record_deposit,
    withdrawal_proof as phase_b_withdrawal_proof,
    withdrawal_proof_at as phase_b_withdrawal_proof_at,
    withdrawals_root as phase_b_withdrawals_root,
    PhaseBDepositMintProof, PhaseBDepositProof, PhaseBDestination, PhaseBEgressStatement,
    PhaseBReleaseProof, PhaseBWithdrawalProof, PHASE_B_DEPOSIT_TREE_DEPTH, PHASE_B_TREE_DEPTH,
};
pub use phase_b_ed25519::{
    ed25519_pubkey_of, sign_ed25519_attestation, verify_ed25519_attestation,
    ATTESTATION_SIZE as PHASE_B_ED25519_ATTESTATION_SIZE,
};
pub use phase_b_egress::{
    eth_deposit_leaf, eth_l2_header_digest, is_evm_l2_destination, is_l2_vault_destination,
    is_tron_l2_destination, phase_b_header_digest_for_destination, tron_deposit_leaf,
    phase_b_header_digest_for_destination_with, phase_b_vault_id, DynamicDestinations, PhaseBVaultBinding,
    tron_l2_header_digest, ETH_L2_STATEMENT_DOMAIN_STR, EVM_L2_VAULT_CHAINS, L2_VAULT_CHAINS,
    NATIVE_ETH_TOKEN, NATIVE_TRX_TOKEN, TRON_L2_STATEMENT_DOMAIN_STR,
};
pub use phase_b_finality::{
    eth_signed_message_hash, parse_phase_b_attestor_scheme, parse_phase_b_committee_member,
    phase_b_certificate_binding, phase_b_certificate_header_digest, phase_b_committee_matches,
    phase_b_certificate_header_digest_with, phase_b_finality_attestation_digest,
    phase_b_finality_attestation_digest_with, recover_attestor, verify_phase_b_attestation,
    verify_phase_b_attestation_with, verify_phase_b_finality_certificate_with,
    verify_phase_b_finality_certificate, verify_phase_b_finality_certificate_signatures,
};
pub use registry::AssetRegistry;
pub use reserve::{
    BridgeReservesReport, CanonicalLiability, CanonicalReserveTotal, CanonicalSnapshot,
    CanonicalSupply, ReserveAccounting, ReservePosition, ReserveSnapshot,
};
pub use risk::{RiskConfig, RiskTier};
pub use runtime::{build_settle_payload, DefiRuntime, OP_CROSS_VM_SETTLE};
pub use settle::{cross_vm_settle, CrossVmSettleParams, SettleError, SettleResult};
pub use swap::{
    add_liquidity, amm_controls, create_pool, list_pools, list_pools_limited, load_pool, lp_mint_id,
    open_amm_for_tests, pool_id, quote, quote_with_fee_ppm, remove_liquidity, set_amm_controls,
    swap, swap_with_fee_ppm, AmmControls, Pool, PoolRecord, SwapEngine, FEE_DENOMINATOR,
    FEE_NUMERATOR,
};
pub use types::{
    ace_defi_deposit_id_v1, bridge_authority_id, hash_deposit_record, hash_withdrawal_completion,
    wrapped_mint_id, DepositRecord, ExternalAsset, ExternalChain, SignedDepositRecord,
    WithdrawalCompletionRecord, WithdrawalRecord,
};
pub use wire::{
    approve_relayer_in_state, bridge_deposit_tx_idcom, build_bitcoin_deposit_payload,
    build_bitcoin_headers_payload, build_bitcoin_system_payload, build_oasset_withdraw_payload,
    complete_indexed_withdrawal, decode_bitcoin_anchor_payload,
    decode_bitcoin_batch_status_payload, decode_bitcoin_build_batch_payload,
    decode_bitcoin_controls_payload, decode_bitcoin_deposit_payload,
    decode_bitcoin_headers_payload, decode_bitcoin_replace_batch_payload,
    decode_bitcoin_rewind_finality_payload, decode_bitcoin_vault_rotation_payload,
    decode_bitcoin_withdraw_payload,
    decode_bitcoin_withdrawal_proof_payload, decode_bridge_admin_payload,
    decode_bvm_to_obtc_payload, decode_oasset_withdraw_payload, decode_obtc_to_bvm_payload,
    decode_signed_deposit_payload, decode_withdrawal_completion_payload,
    encode_signed_deposit_payload, encode_withdrawal_completion_payload, is_bitcoin_anchor_payload,
    is_bitcoin_batch_status_payload, is_bitcoin_build_batch_payload, is_bitcoin_controls_payload,
    is_bitcoin_deposit_payload, is_bitcoin_headers_payload, is_bitcoin_replace_batch_payload,
    is_bitcoin_rewind_finality_payload, is_bitcoin_vault_rotation_payload, is_bitcoin_withdraw_payload,
    is_bitcoin_withdrawal_proof_payload, is_bridge_admin_payload, is_bridge_deposit_payload,
    is_bvm_to_obtc_payload, is_oasset_withdraw_payload, is_obtc_to_bvm_payload,
    is_relayer_approved_in_state, is_withdrawal_completion_payload, list_pending_withdrawals,
    list_pending_withdrawals_page, revoke_relayer_in_state, verify_signed_deposit_against_state,
    verify_signed_deposit_signature, verify_withdrawal_completion_against_state,
    bridge_chain_id, set_bridge_chain_id,
    withdrawal_completion_tx_idcom, BitcoinAnchorRequest, BitcoinBatchStatusRequest,
    BitcoinBuildBatchRequest, BitcoinControlsRequest, BitcoinDepositSubmission,
    BitcoinHeadersSubmission, BitcoinReplaceBatchRequest, BitcoinRewindFinalityRequest, BitcoinVaultRotationRequest,
    BitcoinWithdrawRequest, BitcoinWithdrawalProofRequest, BridgeAdminRequest, BvmToObtcRequest,
    OAssetWithdrawRequest, ObtcToBvmRequest, PendingWithdrawalsPage, BRIDGE_ADMIN_APPROVE_RELAYER,
    BRIDGE_ADMIN_MAP, BRIDGE_ADMIN_REGISTER, BRIDGE_ADMIN_REVOKE_RELAYER, BRIDGE_ADMIN_SET_FLAGS,
    BRIDGE_ADMIN_SET_RISK,
    MAX_BITCOIN_DEPOSIT_PROOF_BYTES,
    MAX_BITCOIN_HEADERS_PER_TX, OP_BITCOIN_ANCHOR, OP_BITCOIN_BATCH_STATUS, OP_BITCOIN_BUILD_BATCH,
    OP_BITCOIN_CONTROLS, OP_BITCOIN_DEPOSIT, OP_BITCOIN_HEADERS, OP_BITCOIN_REPLACE_BATCH,
    OP_BITCOIN_REWIND_FINALITY, OP_BITCOIN_VAULT_ROTATION, OP_BITCOIN_WITHDRAW, OP_BITCOIN_WITHDRAWAL_PROOF, OP_BRIDGE_ADMIN,
    OP_BRIDGE_DEPOSIT, OP_BVM_TO_OBTC, OP_OASSET_WITHDRAW, OP_OBTC_TO_BVM, OP_WITHDRAWAL_COMPLETED,
};
