//! Destination profile registry.
//!
//! A destination profile says how Phase B encodes leaves and statements for an
//! external chain that is *not* one of the built-in vault families (Ethereum, BSC,
//! Base, Tron). It lives in the state tree under the bridge authority, so it is
//! committed by the state root and replays from genesis: a chain that never
//! registered a profile behaves exactly as before, and the block that registers one
//! is the activation point.
//!
//! Registering a profile changes nothing by itself. The accumulator and the
//! finality code consult the registry in later steps of the plan.
//!
//! Profiles are immutable once registered: a leaf encoding that changed under
//! existing leaves would invalidate every root built with it.

use ace_model::account::AccountId;
use ace_model::state_tree::StateTree;
use serde::{Deserialize, Serialize};

use crate::canonical::{domain_slot, get_record, put_record};
use crate::error::BridgeError;
use crate::types::{ExternalAsset, ExternalChain};

const DESTINATION_PROFILE_DOMAIN: &[u8] = b"ace-defi:destination-profile:v1:";

fn keccak256(data: &[u8]) -> [u8; 32] {
    use tiny_keccak::{Hasher, Keccak};
    let mut hasher = Keccak::v256();
    hasher.update(data);
    let mut out = [0u8; 32];
    hasher.finalize(&mut out);
    out
}

/// `BRIDGE_ADMIN` kind that registers a destination profile. Kinds 1 to 4 are the
/// existing `BridgeAdminRequest` kinds.
pub const BRIDGE_ADMIN_REGISTER_DESTINATION: u8 = 5;
/// Founder-only: open or pause the native AMM (`AmmAdminRequest`).
pub const BRIDGE_ADMIN_SET_AMM_CONTROLS: u8 = 6;
/// Founder-only: freeze or unfreeze one account (`AccountControlRequest`). Kinds 7 to 9 belong to intents and 10 to 11 to the chain registry.
pub const BRIDGE_ADMIN_SET_ACCOUNT_FROZEN: u8 = 12;

/// Leaf layout: `keccak(key ‖ token32 ‖ account32 ‖ u256(amount))` for withdrawals and
/// `keccak(id ‖ token32 ‖ depositor32 ‖ u256(amount) ‖ aceRecipient32)` for deposits,
/// i.e. the EVM `abi.encode` layout with 32-byte address words (a Solana public key
/// fills a word exactly). `1` is reserved for the built-in 20-byte EVM layout, which
/// is never stored in the registry.
pub const LEAF_SCHEME_WORD32: u8 = 2;

/// Attestation key family, same numbering as `PhaseBSigScheme`.
pub const SIG_SCHEME_SECP256K1: u8 = 0;
pub const SIG_SCHEME_ED25519: u8 = 1;

/// The 32-byte `external_tx_hash` of a completion record is the external hash itself.
pub const TX_HASH_SCHEME_RAW: u8 = 1;
/// `sha256("ACE-SOL-TX-V1" ‖ signature)`: for chains whose transaction id is longer than 32 bytes.
pub const TX_HASH_SCHEME_SHA256_SIGNATURE: u8 = 2;

/// Chains whose Phase B behaviour is fixed in code. A profile can never shadow them.
const BUILT_IN_CHAINS: &[&str] = &["ethereum", "bsc", "base", "tron", "bitcoin"];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DestinationProfile {
    /// Must be the `name()` of an [`ExternalChain`] the binary already knows.
    pub chain_name: String,
    /// Width of token, depositor and recipient addresses in the leaves.
    pub address_len: u8,
    pub leaf_scheme: u8,
    /// Domain tag hashed into the header digest the validators sign.
    pub statement_domain: [u8; 32],
    pub sig_scheme: u8,
    pub tx_hash_scheme: u8,
    /// Whether the destination vault keeps a deposits tree (`markMinted` / `unbond`).
    pub deposit_tree: bool,
}

impl DestinationProfile {
    pub fn validate(&self) -> Result<(), BridgeError> {
        let bad = |why: &str| Err(BridgeError::Serialization(format!("destination profile `{}`: {why}", self.chain_name)));
        if BUILT_IN_CHAINS.contains(&self.chain_name.as_str()) {
            return bad("built-in chains cannot be re-registered");
        }
        if !ExternalChain::all().iter().any(|chain| chain.builtin_name() == Some(self.chain_name.as_str())) {
            return bad("unknown external chain");
        }
        // The validators sign the statement for a chain's vault family, and the vault hardcodes the
        // same tag, so a profile can only restate it.
        let Some(tag) = crate::phase_b_egress::word32_statement_domain_str(&self.chain_name) else {
            return bad("no 32-byte-word vault family is built in for this chain");
        };
        if self.statement_domain != keccak256(tag) {
            return bad("statement domain does not match the chain's vault family");
        }
        if self.leaf_scheme != LEAF_SCHEME_WORD32 {
            return bad("unsupported leaf scheme");
        }
        if self.address_len != 32 {
            return bad("the 32-byte word scheme needs address_len 32");
        }
        if self.statement_domain == [0u8; 32] {
            return bad("statement domain must not be empty");
        }
        if !matches!(self.sig_scheme, SIG_SCHEME_SECP256K1 | SIG_SCHEME_ED25519) {
            return bad("unknown signature scheme");
        }
        if !matches!(self.tx_hash_scheme, TX_HASH_SCHEME_RAW | TX_HASH_SCHEME_SHA256_SIGNATURE) {
            return bad("unknown tx hash scheme");
        }
        Ok(())
    }
}

/// The statement domain a profile for `chain_name` must carry: `keccak256` of the vault family's tag.
pub fn statement_domain_for(chain_name: &str) -> Option<[u8; 32]> {
    crate::phase_b_egress::word32_statement_domain_str(chain_name).map(keccak256)
}

fn profile_slot(chain_name: &str) -> [u8; 32] {
    domain_slot(DESTINATION_PROFILE_DOMAIN, chain_name.as_bytes())
}

pub struct DestinationRegistry;

impl DestinationRegistry {
    /// Register a profile. Registering the identical profile again is a no-op; a
    /// different one for the same chain is refused.
    pub fn register(state: &mut StateTree, profile: &DestinationProfile) -> Result<(), BridgeError> {
        profile.validate()?;
        if let Some(existing) = Self::get(state, &profile.chain_name)? {
            if &existing == profile {
                return Ok(());
            }
            return Err(BridgeError::Serialization(format!(
                "destination `{}` is already registered with a different profile",
                profile.chain_name
            )));
        }
        put_record(state, &profile_slot(&profile.chain_name), profile)
    }

    pub fn get(state: &StateTree, chain_name: &str) -> Result<Option<DestinationProfile>, BridgeError> {
        get_record(state, &profile_slot(chain_name))
    }

    /// The profile for the chain an asset settles on, if one is registered.
    pub fn for_asset(state: &StateTree, asset: &ExternalAsset) -> Result<Option<DestinationProfile>, BridgeError> {
        match asset.chain().builtin_name() {
            Some(name) => Self::get(state, name),
            // A registered chain carries its own Phase B parameters in its registry record.
            None => Ok(None),
        }
    }
}

/// Founder-only request carried by `OP_BRIDGE_ADMIN` with `kind = 5`.
///
/// The first nine bytes (`nonce`, `kind`) match the prefix of `BridgeAdminRequest`, so
/// the two are told apart by the kind byte without changing how any existing request
/// is encoded.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DestinationAdminRequest {
    pub nonce: u64,
    pub kind: u8,
    pub profile: DestinationProfile,
}

impl DestinationAdminRequest {
    pub fn register(nonce: u64, profile: DestinationProfile) -> Self {
        Self { nonce, kind: BRIDGE_ADMIN_REGISTER_DESTINATION, profile }
    }
}

/// Founder-only request carried by `OP_BRIDGE_ADMIN` with `kind = 12`: freeze or unfreeze an account.
///
/// A frozen account cannot send tokens or request bridge withdrawals; it can still receive, and unfreezing
/// restores everything. Consensus-critical: every node must run a binary that knows this kind.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountControlRequest {
    pub nonce: u64,
    pub kind: u8,
    pub account: [u8; 32],
    pub frozen: bool,
}

impl AccountControlRequest {
    pub fn new(nonce: u64, account: [u8; 32], frozen: bool) -> Self {
        Self { nonce, kind: BRIDGE_ADMIN_SET_ACCOUNT_FROZEN, account, frozen }
    }
}

/// Founder-only request carried by `OP_BRIDGE_ADMIN` with `kind = 6`.
///
/// The native AMM starts fully paused and nothing else can open it on a live chain, so the genesis founder
/// sets the three switches here. The control authority stays the bridge authority account (immutable).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AmmAdminRequest {
    pub nonce: u64,
    pub kind: u8,
    pub create_paused: bool,
    pub liquidity_paused: bool,
    pub swap_paused: bool,
}

impl AmmAdminRequest {
    pub fn set_controls(nonce: u64, create_paused: bool, liquidity_paused: bool, swap_paused: bool) -> Self {
        Self { nonce, kind: BRIDGE_ADMIN_SET_AMM_CONTROLS, create_paused, liquidity_paused, swap_paused }
    }
}

/// A decoded `OP_BRIDGE_ADMIN` payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BridgeAdminAction {
    /// Kinds 1 to 4 and 13: canonical assets, mappings, relayers and mapping limits.
    Legacy(crate::wire::BridgeAdminRequest),
    /// Kind 5: destination profiles.
    Destination(DestinationAdminRequest),
    /// Kind 6: native AMM pause switches.
    Amm(AmmAdminRequest),
    /// Kind 12: freeze or unfreeze one account.
    Account(AccountControlRequest),
    /// Kinds 7 to 9: intent registration, settlement and refund. Permissionless: the intent is the authority.
    Intent(crate::intent_settle::IntentRequest),
    /// Kind 10: register an external chain in the chain registry.
    Chain(crate::chain_registry::ChainAdminRequest),
    /// Kind 11: pause or resume a chain's deposits and withdrawals.
    ChainFlags(crate::chain_registry::ChainFlagsRequest),
    /// Kind 15: register a chain's Phase B vault instance.
    ChainVault(crate::chain_registry::ChainVaultRequest),
    /// Kind 16: record that a chain's vault froze, with its last committed withdrawals root.
    VaultFrozen(crate::chain_registry::VaultFrozenRequest),
    /// Kind 17: refund a withdrawal past a frozen vault's last committed root. Permissionless.
    FrozenRefund(crate::withdraw::FrozenWithdrawalRefundRequest),
}

impl BridgeAdminAction {
    pub fn nonce(&self) -> u64 {
        match self {
            Self::Legacy(request) => request.nonce,
            Self::Destination(request) => request.nonce,
            Self::Amm(request) => request.nonce,
            Self::Account(request) => request.nonce,
            Self::Intent(request) => request.nonce,
            Self::Chain(request) => request.nonce,
            Self::ChainFlags(request) => request.nonce,
            Self::ChainVault(request) => request.nonce,
            Self::VaultFrozen(request) => request.nonce,
            Self::FrozenRefund(request) => request.nonce,
        }
    }

    pub fn kind(&self) -> u8 {
        match self {
            Self::Legacy(request) => request.kind,
            Self::Destination(request) => request.kind,
            Self::Amm(request) => request.kind,
            Self::Account(request) => request.kind,
            Self::Intent(request) => request.kind,
            Self::Chain(request) => request.kind,
            Self::ChainFlags(request) => request.kind,
            Self::ChainVault(request) => request.kind,
            Self::VaultFrozen(request) => request.kind,
            Self::FrozenRefund(request) => request.kind,
        }
    }

    /// Apply the action and return the receipt's return data: the kind byte, followed by the withdrawal id
    /// and amount (both little-endian `u64`) for a settlement, an intent refund or a frozen-vault refund.
    pub fn apply(
        &self,
        state: &mut StateTree,
        sender: &AccountId,
        founder: Option<AccountId>,
        current_slot: u64,
    ) -> Result<Vec<u8>, BridgeError> {
        match self {
            Self::Legacy(request) => {
                crate::canonical::apply_bridge_admin(state, sender, founder, request)?;
            }
            Self::Destination(request) => apply_destination_admin(state, sender, founder, request)?,
            Self::Amm(request) => apply_amm_admin(state, sender, founder, request)?,
            Self::Account(request) => apply_account_admin(state, sender, founder, request)?,
            Self::Intent(request) => return apply_intent_request(state, request, current_slot),
            Self::Chain(request) => {
                crate::chain_registry::apply_chain_admin(state, sender, founder, request, current_slot)?
            }
            Self::ChainFlags(request) => crate::chain_registry::apply_chain_flags(state, sender, founder, request)?,
            Self::ChainVault(request) => crate::chain_registry::apply_chain_vault(state, sender, founder, request)?,
            Self::VaultFrozen(request) => crate::chain_registry::apply_vault_frozen(state, sender, founder, request)?,
            Self::FrozenRefund(request) => {
                if request.kind != crate::withdraw::BRIDGE_ADMIN_REFUND_FROZEN_WITHDRAWAL {
                    return Err(BridgeError::Serialization("unknown bridge admin kind".into()));
                }
                let amount = crate::withdraw::refund_frozen_withdrawal(state, request.withdrawal_id, current_slot)?;
                let mut data = vec![request.kind];
                data.extend_from_slice(&request.withdrawal_id.to_le_bytes());
                data.extend_from_slice(&amount.to_le_bytes());
                return Ok(data);
            }
        }
        Ok(vec![self.kind()])
    }
}

fn apply_intent_request(
    state: &mut StateTree,
    request: &crate::intent_settle::IntentRequest,
    current_slot: u64,
) -> Result<Vec<u8>, BridgeError> {
    use crate::intent_settle as intents;
    let describe = |error: intents::IntentError| BridgeError::Serialization(error.to_string());
    let outcome = match request.kind {
        intents::BRIDGE_ADMIN_REGISTER_INTENT => {
            let intent = request
                .intent
                .as_ref()
                .ok_or_else(|| BridgeError::Serialization("register needs the intent".into()))?;
            if intent.intent_id != request.intent_id {
                return Err(BridgeError::Serialization("intent_id does not match the intent".into()));
            }
            intents::register_intent(state, intent, current_slot).map_err(describe)?;
            return Ok(vec![request.kind]);
        }
        intents::BRIDGE_ADMIN_SETTLE_INTENT => {
            intents::settle_intent(state, &request.intent_id, current_slot).map_err(describe)?
        }
        intents::BRIDGE_ADMIN_REFUND_INTENT => {
            intents::refund_intent(state, &request.intent_id, current_slot).map_err(describe)?
        }
        _ => return Err(BridgeError::Serialization("unknown bridge admin kind".into())),
    };
    let mut data = vec![request.kind];
    data.extend_from_slice(&outcome.withdrawal_id.to_le_bytes());
    data.extend_from_slice(&outcome.amount.to_le_bytes());
    Ok(data)
}

/// Decode an `OP_BRIDGE_ADMIN` payload, routing on the kind byte that follows the nonce.
pub fn decode_bridge_admin_action(payload: &[u8]) -> Result<BridgeAdminAction, BridgeError> {
    // Frame: opcode (1) + length (4) + body; the body starts with nonce (8) + kind (1).
    let kind = payload.get(5 + 8).copied();
    if kind == Some(BRIDGE_ADMIN_REGISTER_DESTINATION) {
        let request: DestinationAdminRequest =
            crate::wire::decode_bitcoin_system_payload(payload, crate::wire::OP_BRIDGE_ADMIN)?;
        return Ok(BridgeAdminAction::Destination(request));
    }
    if matches!(
        kind,
        Some(crate::intent_settle::BRIDGE_ADMIN_REGISTER_INTENT)
            | Some(crate::intent_settle::BRIDGE_ADMIN_SETTLE_INTENT)
            | Some(crate::intent_settle::BRIDGE_ADMIN_REFUND_INTENT)
    ) {
        let request: crate::intent_settle::IntentRequest =
            crate::wire::decode_bitcoin_system_payload(payload, crate::wire::OP_BRIDGE_ADMIN)?;
        return Ok(BridgeAdminAction::Intent(request));
    }
    if kind == Some(BRIDGE_ADMIN_SET_ACCOUNT_FROZEN) {
        let request: AccountControlRequest =
            crate::wire::decode_bitcoin_system_payload(payload, crate::wire::OP_BRIDGE_ADMIN)?;
        return Ok(BridgeAdminAction::Account(request));
    }
    if kind == Some(crate::chain_registry::BRIDGE_ADMIN_REGISTER_CHAIN) {
        let request: crate::chain_registry::ChainAdminRequest =
            crate::wire::decode_bitcoin_system_payload(payload, crate::wire::OP_BRIDGE_ADMIN)?;
        return Ok(BridgeAdminAction::Chain(request));
    }
    if kind == Some(crate::chain_registry::BRIDGE_ADMIN_SET_CHAIN_FLAGS) {
        let request: crate::chain_registry::ChainFlagsRequest =
            crate::wire::decode_bitcoin_system_payload(payload, crate::wire::OP_BRIDGE_ADMIN)?;
        return Ok(BridgeAdminAction::ChainFlags(request));
    }
    if kind == Some(crate::chain_registry::BRIDGE_ADMIN_SET_CHAIN_VAULT) {
        let request: crate::chain_registry::ChainVaultRequest =
            crate::wire::decode_bitcoin_system_payload(payload, crate::wire::OP_BRIDGE_ADMIN)?;
        return Ok(BridgeAdminAction::ChainVault(request));
    }
    if kind == Some(crate::chain_registry::BRIDGE_ADMIN_SET_VAULT_FROZEN) {
        let request: crate::chain_registry::VaultFrozenRequest =
            crate::wire::decode_bitcoin_system_payload(payload, crate::wire::OP_BRIDGE_ADMIN)?;
        return Ok(BridgeAdminAction::VaultFrozen(request));
    }
    if kind == Some(crate::withdraw::BRIDGE_ADMIN_REFUND_FROZEN_WITHDRAWAL) {
        let request: crate::withdraw::FrozenWithdrawalRefundRequest =
            crate::wire::decode_bitcoin_system_payload(payload, crate::wire::OP_BRIDGE_ADMIN)?;
        return Ok(BridgeAdminAction::FrozenRefund(request));
    }
    if kind == Some(BRIDGE_ADMIN_SET_AMM_CONTROLS) {
        let request: AmmAdminRequest =
            crate::wire::decode_bitcoin_system_payload(payload, crate::wire::OP_BRIDGE_ADMIN)?;
        return Ok(BridgeAdminAction::Amm(request));
    }
    crate::wire::decode_bridge_admin_payload(payload).map(BridgeAdminAction::Legacy)
}

pub fn build_intent_payload(request: &crate::intent_settle::IntentRequest) -> Result<Vec<u8>, BridgeError> {
    crate::wire::build_bitcoin_system_payload(crate::wire::OP_BRIDGE_ADMIN, request)
}

pub fn build_amm_admin_payload(request: &AmmAdminRequest) -> Result<Vec<u8>, BridgeError> {
    crate::wire::build_bitcoin_system_payload(crate::wire::OP_BRIDGE_ADMIN, request)
}

pub fn apply_amm_admin(
    state: &mut StateTree,
    sender: &AccountId,
    founder: Option<AccountId>,
    request: &AmmAdminRequest,
) -> Result<(), BridgeError> {
    let founder = founder.ok_or(BridgeError::AuthorityMismatch)?;
    if sender != &founder {
        return Err(BridgeError::AuthorityMismatch);
    }
    match request.kind {
        BRIDGE_ADMIN_SET_AMM_CONTROLS => {
            let authority = crate::types::bridge_authority_id();
            crate::swap::set_amm_controls(
                state,
                &authority,
                &crate::swap::AmmControls {
                    authority,
                    create_paused: request.create_paused,
                    liquidity_paused: request.liquidity_paused,
                    swap_paused: request.swap_paused,
                },
            )
            .map_err(|error| BridgeError::Serialization(error.to_string()))
        }
        _ => Err(BridgeError::Serialization("unknown bridge admin kind".into())),
    }
}

pub fn build_account_admin_payload(request: &AccountControlRequest) -> Result<Vec<u8>, BridgeError> {
    crate::wire::build_bitcoin_system_payload(crate::wire::OP_BRIDGE_ADMIN, request)
}

pub fn apply_account_admin(
    state: &mut StateTree,
    sender: &AccountId,
    founder: Option<AccountId>,
    request: &AccountControlRequest,
) -> Result<(), BridgeError> {
    let founder = founder.ok_or(BridgeError::AuthorityMismatch)?;
    if sender != &founder {
        return Err(BridgeError::AuthorityMismatch);
    }
    if request.kind != BRIDGE_ADMIN_SET_ACCOUNT_FROZEN {
        return Err(BridgeError::Serialization("unknown bridge admin kind".into()));
    }
    let target = AccountId::from_bytes(request.account);
    // The authority account is the burn address for withdrawals; freezing it would halt every exit.
    if target == crate::types::bridge_authority_id() || target == founder {
        return Err(BridgeError::Serialization("this account cannot be frozen".into()));
    }
    ace_n_vm::token_runtime::set_account_frozen(state, &target, request.frozen);
    Ok(())
}

pub fn build_destination_admin_payload(request: &DestinationAdminRequest) -> Result<Vec<u8>, BridgeError> {
    crate::wire::build_bitcoin_system_payload(crate::wire::OP_BRIDGE_ADMIN, request)
}

pub fn apply_destination_admin(
    state: &mut StateTree,
    sender: &AccountId,
    founder: Option<AccountId>,
    request: &DestinationAdminRequest,
) -> Result<(), BridgeError> {
    let founder = founder.ok_or(BridgeError::AuthorityMismatch)?;
    if sender != &founder {
        return Err(BridgeError::AuthorityMismatch);
    }
    match request.kind {
        BRIDGE_ADMIN_REGISTER_DESTINATION => DestinationRegistry::register(state, &request.profile),
        _ => Err(BridgeError::Serialization("unknown bridge admin kind".into())),
    }
}

#[cfg(test)]
mod account_freeze_tests {
    use super::*;
    use ace_model::state_tree::StateTree;

    fn id(b: u8) -> AccountId {
        AccountId::from_bytes([b; 32])
    }

    #[test]
    fn only_the_founder_can_freeze_and_a_frozen_account_cannot_send() {
        let mut state = StateTree::new();
        let founder = id(1);
        let user = id(2);
        let other = id(3);
        let mint = [9u8; 32];
        ace_n_vm::token_runtime::create_mint(&mut state, &mint, 6, founder.as_bytes()).unwrap();
        ace_n_vm::token_runtime::mint_to_owner(&mut state, &mint, user.as_bytes(), 100, &founder).unwrap();
        let freeze = AccountControlRequest::new(1, *user.as_bytes(), true);
        assert!(apply_account_admin(&mut state, &other, Some(founder), &freeze).is_err());
        assert!(apply_account_admin(&mut state, &founder, None, &freeze).is_err());
        apply_account_admin(&mut state, &founder, Some(founder), &freeze).unwrap();
        assert!(ace_n_vm::token_runtime::is_account_frozen(&state, &user));
        let err = ace_n_vm::token_runtime::transfer_between_owners(&mut state, &mint, &user, &other, 1).unwrap_err();
        assert_eq!(err, "account is frozen");
        apply_account_admin(&mut state, &founder, Some(founder), &AccountControlRequest::new(2, *user.as_bytes(), false)).unwrap();
        assert!(!ace_n_vm::token_runtime::is_account_frozen(&state, &user));
        ace_n_vm::token_runtime::transfer_between_owners(&mut state, &mint, &user, &other, 40).unwrap();
        assert_eq!(ace_n_vm::token_runtime::balance_of(&state, &mint, &other), 40);
    }

    #[test]
    fn admin_kinds_do_not_collide() {
        let kinds = [
            crate::wire::BRIDGE_ADMIN_SET_FLAGS,
            crate::wire::BRIDGE_ADMIN_REGISTER,
            crate::wire::BRIDGE_ADMIN_MAP,
            crate::wire::BRIDGE_ADMIN_APPROVE_RELAYER,
            crate::wire::BRIDGE_ADMIN_SET_RISK,
            crate::wire::BRIDGE_ADMIN_REVOKE_RELAYER,
            BRIDGE_ADMIN_REGISTER_DESTINATION,
            BRIDGE_ADMIN_SET_AMM_CONTROLS,
            crate::intent_settle::BRIDGE_ADMIN_REGISTER_INTENT,
            crate::intent_settle::BRIDGE_ADMIN_SETTLE_INTENT,
            crate::intent_settle::BRIDGE_ADMIN_REFUND_INTENT,
            crate::chain_registry::BRIDGE_ADMIN_REGISTER_CHAIN,
            crate::chain_registry::BRIDGE_ADMIN_SET_CHAIN_FLAGS,
            crate::chain_registry::BRIDGE_ADMIN_SET_CHAIN_VAULT,
            crate::chain_registry::BRIDGE_ADMIN_SET_VAULT_FROZEN,
            crate::withdraw::BRIDGE_ADMIN_REFUND_FROZEN_WITHDRAWAL,
            BRIDGE_ADMIN_SET_ACCOUNT_FROZEN,
        ];
        let mut sorted = kinds.to_vec();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted.len(), kinds.len(), "two bridge-admin kinds share a number");
    }

    #[test]
    fn the_burn_authority_and_founder_cannot_be_frozen() {
        let mut state = StateTree::new();
        let founder = id(1);
        let auth = AccountControlRequest::new(1, *crate::types::bridge_authority_id().as_bytes(), true);
        assert!(apply_account_admin(&mut state, &founder, Some(founder), &auth).is_err());
        let me = AccountControlRequest::new(2, *founder.as_bytes(), true);
        assert!(apply_account_admin(&mut state, &founder, Some(founder), &me).is_err());
    }

    #[test]
    fn the_request_round_trips_through_the_admin_payload() {
        let request = AccountControlRequest::new(7, [4u8; 32], true);
        let payload = build_account_admin_payload(&request).unwrap();
        match decode_bridge_admin_action(&payload).unwrap() {
            BridgeAdminAction::Account(decoded) => assert_eq!(decoded, request),
            other => panic!("decoded as {other:?}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::phase_b_accumulator::{leaf_count, phase_b_destination, withdrawals_root};
    use crate::phase_b_egress::phase_b_destination_domain;

    fn solana() -> DestinationProfile {
        DestinationProfile {
            chain_name: "solana".into(),
            address_len: 32,
            leaf_scheme: LEAF_SCHEME_WORD32,
            statement_domain: {
                use tiny_keccak::{Hasher, Keccak};
                let mut hasher = Keccak::v256();
                hasher.update(b"ACE-SOL-L2-COMMIT-V1");
                let mut out = [0u8; 32];
                hasher.finalize(&mut out);
                out
            },
            sig_scheme: SIG_SCHEME_ED25519,
            tx_hash_scheme: TX_HASH_SCHEME_SHA256_SIGNATURE,
            deposit_tree: true,
        }
    }

    fn founder() -> AccountId {
        AccountId::from_bytes([9; 32])
    }

    #[test]
    fn a_registered_profile_is_stored_and_read_back() {
        let mut state = StateTree::new();
        assert_eq!(DestinationRegistry::get(&state, "solana").unwrap(), None);
        DestinationRegistry::register(&mut state, &solana()).unwrap();
        assert_eq!(DestinationRegistry::get(&state, "solana").unwrap(), Some(solana()));
        assert_eq!(
            DestinationRegistry::for_asset(&state, &ExternalAsset::SplToken([1; 32])).unwrap(),
            Some(solana())
        );
        // Other chains stay unregistered.
        assert_eq!(DestinationRegistry::get(&state, "tron").unwrap(), None);
    }

    #[test]
    fn registration_is_idempotent_but_never_rewrites_a_profile() {
        let mut state = StateTree::new();
        DestinationRegistry::register(&mut state, &solana()).unwrap();
        DestinationRegistry::register(&mut state, &solana()).unwrap();
        let mut changed = solana();
        changed.deposit_tree = false;
        let err = DestinationRegistry::register(&mut state, &changed).unwrap_err();
        assert!(err.to_string().contains("already registered"), "{err}");
        assert_eq!(DestinationRegistry::get(&state, "solana").unwrap(), Some(solana()));
    }

    #[test]
    fn built_in_and_unknown_chains_cannot_be_registered() {
        let mut state = StateTree::new();
        for name in ["ethereum", "bsc", "base", "tron", "bitcoin", "not-a-chain", ""] {
            let mut profile = solana();
            profile.chain_name = name.into();
            assert!(DestinationRegistry::register(&mut state, &profile).is_err(), "{name}");
        }
    }

    #[test]
    fn malformed_profiles_are_refused() {
        let mut state = StateTree::new();
        for mutate in [
            (|p: &mut DestinationProfile| p.address_len = 20) as fn(&mut DestinationProfile),
            |p| p.leaf_scheme = 1,
            |p| p.leaf_scheme = 9,
            |p| p.statement_domain = [0; 32],
            |p| p.sig_scheme = 7,
            |p| p.tx_hash_scheme = 0,
        ] {
            let mut profile = solana();
            mutate(&mut profile);
            assert!(DestinationRegistry::register(&mut state, &profile).is_err());
        }
        assert_eq!(DestinationRegistry::get(&state, "solana").unwrap(), None);
    }

    #[test]
    fn the_statement_domain_must_be_the_vault_familys() {
        let mut state = StateTree::new();
        let mut profile = solana();
        profile.statement_domain = [0x77; 32];
        let err = DestinationRegistry::register(&mut state, &profile).unwrap_err();
        assert!(err.to_string().contains("statement domain"), "{err}");
    }

    #[test]
    fn only_the_founder_registers_destinations() {
        let mut state = StateTree::new();
        let request = DestinationAdminRequest::register(0, solana());
        let stranger = AccountId::from_bytes([1; 32]);
        assert!(apply_destination_admin(&mut state, &stranger, Some(founder()), &request).is_err());
        assert!(apply_destination_admin(&mut state, &founder(), None, &request).is_err());
        assert_eq!(DestinationRegistry::get(&state, "solana").unwrap(), None);
        apply_destination_admin(&mut state, &founder(), Some(founder()), &request).unwrap();
        assert_eq!(DestinationRegistry::get(&state, "solana").unwrap(), Some(solana()));
    }

    #[test]
    fn the_payload_round_trips_and_is_told_apart_from_legacy_requests() {
        let request = DestinationAdminRequest::register(41, solana());
        let payload = build_destination_admin_payload(&request).unwrap();
        assert!(crate::wire::is_bridge_admin_payload(&payload));
        match decode_bridge_admin_action(&payload).unwrap() {
            BridgeAdminAction::Destination(decoded) => assert_eq!(decoded, request),
            other => panic!("decoded as {other:?}"),
        }
        assert_eq!(decode_bridge_admin_action(&payload).unwrap().nonce(), 41);

        // A legacy request still decodes as a legacy request.
        let legacy = crate::wire::BridgeAdminRequest {
            nonce: 7,
            kind: crate::wire::BRIDGE_ADMIN_APPROVE_RELAYER,
            symbol: String::new(),
            decimals: 0,
            asset: ExternalAsset::Native(ExternalChain::Ethereum),
            external_decimals: 0,
            deposit_paused: false,
            withdraw_paused: false,
            mint_enabled: false,
            withdraw_enabled: false,
            risk_tier: crate::RiskTier::Tier2,
            risk: crate::RiskConfig::tier1_stablecoin(),
            relayer_pubkey_hex: "00".repeat(32),
        };
        let legacy_payload = crate::wire::build_bitcoin_system_payload(crate::wire::OP_BRIDGE_ADMIN, &legacy).unwrap();
        match decode_bridge_admin_action(&legacy_payload).unwrap() {
            BridgeAdminAction::Legacy(decoded) => assert_eq!(decoded, legacy),
            other => panic!("decoded as {other:?}"),
        }
    }

    #[test]
    fn truncated_or_padded_destination_payloads_are_refused() {
        let payload = build_destination_admin_payload(&DestinationAdminRequest::register(0, solana())).unwrap();
        assert!(decode_bridge_admin_action(&payload[..payload.len() - 1]).is_err());
        let mut padded = payload.clone();
        padded.push(0);
        assert!(decode_bridge_admin_action(&padded).is_err());
        assert!(decode_bridge_admin_action(&[]).is_err());
    }

    #[test]
    fn registering_a_profile_does_not_change_phase_b_behaviour_yet() {
        let mut state = StateTree::new();
        let spl = ExternalAsset::SplToken([0x47; 32]);
        let tron = phase_b_destination_domain("tron");
        let before = (withdrawals_root(&state, &tron), leaf_count(&state, &tron));
        DestinationRegistry::register(&mut state, &solana()).unwrap();
        // Step 1 only stores the profile: the accumulator still treats SPL as unreleasable.
        assert!(phase_b_destination(&spl).is_none());
        assert_eq!((withdrawals_root(&state, &tron), leaf_count(&state, &tron)), before);
    }

    #[test]
    fn only_the_founder_can_open_the_amm_and_it_is_closed_until_then() {
        let founder = AccountId::from_bytes([0xF0; 32]);
        let intruder = AccountId::from_bytes([0xF1; 32]);
        let mut state = StateTree::new();
        // A fresh chain is fully paused.
        let closed = crate::swap::amm_controls(&state).unwrap();
        assert!(closed.create_paused && closed.liquidity_paused && closed.swap_paused);

        let open = AmmAdminRequest::set_controls(0, false, false, false);
        assert!(apply_amm_admin(&mut state, &intruder, Some(founder), &open).is_err());
        assert!(apply_amm_admin(&mut state, &founder, None, &open).is_err());
        assert!(crate::swap::amm_controls(&state).unwrap().swap_paused);

        apply_amm_admin(&mut state, &founder, Some(founder), &open).unwrap();
        let controls = crate::swap::amm_controls(&state).unwrap();
        assert!(!controls.create_paused && !controls.liquidity_paused && !controls.swap_paused);

        // The founder can pause again, and the control authority never changes.
        let pause = AmmAdminRequest::set_controls(1, false, false, true);
        apply_amm_admin(&mut state, &founder, Some(founder), &pause).unwrap();
        let paused = crate::swap::amm_controls(&state).unwrap();
        assert!(paused.swap_paused);
        assert_eq!(paused.authority, crate::types::bridge_authority_id());
    }

    #[test]
    fn amm_admin_payload_round_trips_and_is_told_apart_from_other_kinds() {
        let request = AmmAdminRequest::set_controls(7, false, true, false);
        let payload = build_amm_admin_payload(&request).unwrap();
        match decode_bridge_admin_action(&payload).unwrap() {
            BridgeAdminAction::Amm(decoded) => assert_eq!(decoded, request),
            other => panic!("decoded as {other:?}"),
        }
        assert!(decode_bridge_admin_action(&payload[..payload.len() - 1]).is_err());
        assert_eq!(BridgeAdminAction::Amm(request).kind(), BRIDGE_ADMIN_SET_AMM_CONTROLS);
    }

    /// `integration/uniswap-v4/scripts/seed-pools.mjs` builds this payload by hand.
    #[test]
    fn amm_admin_payload_bytes_match_the_seed_script_encoding() {
        let payload = build_amm_admin_payload(&AmmAdminRequest::set_controls(5, false, false, false)).unwrap();
        let mut expected = vec![crate::wire::OP_BRIDGE_ADMIN];
        expected.extend_from_slice(&12u32.to_le_bytes());
        expected.extend_from_slice(&5u64.to_le_bytes());
        expected.extend_from_slice(&[BRIDGE_ADMIN_SET_AMM_CONTROLS, 0, 0, 0]);
        assert_eq!(payload, expected);
    }
}
