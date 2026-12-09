//! OmniLiquid canonical oAsset registry.

use ace_model::account::{Account, AccountId};
use ace_model::state_tree::StateTree;
use ace_runtime::crypto::TaggedPubkey;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::compartment::{
    canonical_asset_compartment_id, external_asset_mapping_compartment_id, RiskCompartmentId,
};
use crate::error::BridgeError;
use crate::risk::{RiskConfig, RiskTier};
use crate::types::{bridge_authority_id, wrapped_mint_id, ExternalAsset};

const CANONICAL_ASSET_DOMAIN: &[u8] = b"omni:canonical-asset:v1:";
const EXTERNAL_MAPPING_DOMAIN: &[u8] = b"omni:external-mapping:v1:";
const OASSET_MINT_DOMAIN: &[u8] = b"omni-oasset-mint:v1:";
const CANONICAL_ID_DOMAIN: &[u8] = b"omni-canonical-asset:v1:";
const RECORD_CHUNKS_DOMAIN: &[u8] = b"omni:record-chunks:v1:";
const RECORD_LEN_DOMAIN: &[u8] = b"omni:record-len:v1:";
const RECORD_CHUNK_DOMAIN: &[u8] = b"omni:record-chunk:v1:";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct CanonicalAssetId(pub [u8; 32]);

impl CanonicalAssetId {
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn risk_compartment_id(&self) -> RiskCompartmentId {
        canonical_asset_compartment_id(self)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanonicalAsset {
    pub id: CanonicalAssetId,
    pub symbol: String,
    pub decimals: u8,
    pub mint: AccountId,
    pub active: bool,
    pub risk_tier: RiskTier,
}

impl CanonicalAsset {
    pub fn risk_compartment_id(&self) -> RiskCompartmentId {
        self.id.risk_compartment_id()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternalAssetMapping {
    pub external_asset: ExternalAsset,
    pub reserve_mint: AccountId,
    pub canonical_asset: CanonicalAssetId,
    pub external_decimals: u8,
    pub canonical_decimals: u8,
    pub mint_enabled: bool,
    pub withdraw_enabled: bool,
    pub risk: RiskConfig,
}

impl ExternalAssetMapping {
    pub fn risk_compartment_id(&self) -> RiskCompartmentId {
        external_asset_mapping_compartment_id(&self.external_asset)
    }
}

pub struct CanonicalAssetRegistry;

impl CanonicalAssetRegistry {
    pub fn register_canonical_asset(
        state: &mut StateTree,
        symbol: &str,
        decimals: u8,
        risk_tier: RiskTier,
    ) -> Result<CanonicalAsset, BridgeError> {
        validate_symbol(symbol)?;
        validate_decimals(decimals)?;

        let id = canonical_asset_id(symbol, decimals)?;
        if Self::get_canonical_asset(state, &id)?.is_some() {
            return Err(BridgeError::CanonicalAssetAlreadyExists(symbol.to_string()));
        }

        let mint = oasset_mint_id(&id);
        ensure_bridge_authority(state);
        ace_n_vm::token_runtime::create_mint(
            state,
            mint.as_bytes(),
            decimals,
            bridge_authority_id().as_bytes(),
        )
        .map_err(BridgeError::MintError)?;

        let asset = CanonicalAsset {
            id,
            symbol: symbol.to_string(),
            decimals,
            mint,
            active: true,
            risk_tier,
        };
        put_record(state, &canonical_slot(&id), &asset)?;
        crate::reserve::ReserveAccounting::init_supply(state, &id)?;
        Ok(asset)
    }

    pub fn get_canonical_asset(
        state: &StateTree,
        id: &CanonicalAssetId,
    ) -> Result<Option<CanonicalAsset>, BridgeError> {
        get_record(state, &canonical_slot(id))
    }

    pub fn set_canonical_asset_active(
        state: &mut StateTree,
        id: &CanonicalAssetId,
        active: bool,
    ) -> Result<(), BridgeError> {
        let mut asset = Self::get_canonical_asset(state, id)?.ok_or(
            BridgeError::CanonicalAssetNotFound(hex::encode(id.as_bytes())),
        )?;
        asset.active = active;
        put_record(state, &canonical_slot(id), &asset)
    }

    pub fn map_external_asset(
        state: &mut StateTree,
        external_asset: ExternalAsset,
        canonical_asset: CanonicalAssetId,
        external_decimals: u8,
        risk: RiskConfig,
    ) -> Result<ExternalAssetMapping, BridgeError> {
        validate_decimals(external_decimals)?;
        // The asset must be in canonical form on a registered chain, with a kind and identifier the chain defines.
        crate::chain_registry::ChainRegistry::check_asset(state, &external_asset)?;
        let canonical = Self::get_canonical_asset(state, &canonical_asset)?.ok_or(
            BridgeError::CanonicalAssetNotFound(hex::encode(canonical_asset.as_bytes())),
        )?;
        if !canonical.active {
            return Err(BridgeError::CanonicalAssetInactive(canonical.symbol));
        }
        if Self::get_mapping(state, &external_asset)?.is_some() {
            return Err(BridgeError::ExternalAssetAlreadyMapped(format!(
                "{external_asset:?}"
            )));
        }

        let reserve_mint = wrapped_mint_id(&external_asset);
        if let Some(meta) = ace_n_vm::token_runtime::get_mint_meta(state, reserve_mint.as_bytes())
        {
            if meta.authority != *bridge_authority_id().as_bytes() {
                return Err(BridgeError::AuthorityMismatch);
            }
        } else {
            ensure_bridge_authority(state);
            ace_n_vm::token_runtime::create_mint(
                state,
                reserve_mint.as_bytes(),
                external_decimals,
                bridge_authority_id().as_bytes(),
            )
            .map_err(BridgeError::MintError)?;
        }

        let mapping = ExternalAssetMapping {
            external_asset: external_asset.clone(),
            reserve_mint,
            canonical_asset,
            external_decimals,
            canonical_decimals: canonical.decimals,
            mint_enabled: true,
            withdraw_enabled: true,
            risk,
        };
        put_mapping_with_new_risk(state, &mapping)?;
        crate::reserve::ReserveAccounting::init_position(state, &external_asset, &canonical_asset)?;
        Ok(mapping)
    }

    pub fn get_mapping(
        state: &StateTree,
        external_asset: &ExternalAsset,
    ) -> Result<Option<ExternalAssetMapping>, BridgeError> {
        get_record(state, &mapping_slot(external_asset))
    }

    pub fn set_mapping_mint_enabled(
        state: &mut StateTree,
        external_asset: &ExternalAsset,
        enabled: bool,
    ) -> Result<(), BridgeError> {
        let mut mapping = Self::get_mapping(state, external_asset)?
            .ok_or(BridgeError::AssetNotMapped(format!("{external_asset:?}")))?;
        mapping.mint_enabled = enabled;
        put_record(state, &mapping_slot(external_asset), &mapping)
    }

    pub fn set_mapping_withdraw_enabled(
        state: &mut StateTree,
        external_asset: &ExternalAsset,
        enabled: bool,
    ) -> Result<(), BridgeError> {
        let mut mapping = Self::get_mapping(state, external_asset)?
            .ok_or(BridgeError::AssetNotMapped(format!("{external_asset:?}")))?;
        mapping.withdraw_enabled = enabled;
        put_record(state, &mapping_slot(external_asset), &mapping)
    }

    pub fn set_mapping_admin(
        state: &mut StateTree,
        external_asset: &ExternalAsset,
        deposit_paused: bool,
        withdraw_paused: bool,
        mint_enabled: bool,
        withdraw_enabled: bool,
    ) -> Result<(), BridgeError> {
        let mut mapping = Self::get_mapping(state, external_asset)?
            .ok_or(BridgeError::AssetNotMapped(format!("{external_asset:?}")))?;
        mapping.mint_enabled = mint_enabled;
        mapping.withdraw_enabled = withdraw_enabled;
        mapping.risk.deposit_paused = deposit_paused;
        mapping.risk.withdraw_paused = withdraw_paused;
        put_record(state, &mapping_slot(external_asset), &mapping)
    }

    /// New limits for an existing mapping. The pause switches stay as they are: `set_mapping_admin` owns them.
    pub fn set_mapping_risk(
        state: &mut StateTree,
        external_asset: &ExternalAsset,
        risk: &RiskConfig,
    ) -> Result<(), BridgeError> {
        let mut mapping = Self::get_mapping(state, external_asset)?
            .ok_or(BridgeError::AssetNotMapped(format!("{external_asset:?}")))?;
        mapping.risk = RiskConfig {
            deposit_paused: mapping.risk.deposit_paused,
            withdraw_paused: mapping.risk.withdraw_paused,
            ..risk.clone()
        };
        put_mapping_with_new_risk(state, &mapping)
    }
}

/// Store a mapping whose risk configuration is new (`BRIDGE_ADMIN_MAP` and `BRIDGE_ADMIN_SET_RISK`). A relayer
/// quorum the signature format cannot meet is refused, since it would stop every deposit and withdrawal on the
/// mapping.
fn put_mapping_with_new_risk(state: &mut StateTree, mapping: &ExternalAssetMapping) -> Result<(), BridgeError> {
    mapping.risk.check_supported_quorum()?;
    put_record(state, &mapping_slot(&mapping.external_asset), mapping)
}

/// Founder-only registration and pause for chains the binary already knows.
/// A chain that is not in [`ExternalChain`] still needs a software upgrade.
pub fn apply_bridge_admin(
    state: &mut StateTree,
    sender: &AccountId,
    founder: Option<AccountId>,
    request: &crate::wire::BridgeAdminRequest,
) -> Result<(), BridgeError> {
    let founder = founder.ok_or(BridgeError::AuthorityMismatch)?;
    if sender != &founder {
        return Err(BridgeError::AuthorityMismatch);
    }
    match request.kind {
        crate::wire::BRIDGE_ADMIN_SET_FLAGS => CanonicalAssetRegistry::set_mapping_admin(
            state,
            &request.asset,
            request.deposit_paused,
            request.withdraw_paused,
            request.mint_enabled,
            request.withdraw_enabled,
        ),
        crate::wire::BRIDGE_ADMIN_REGISTER => {
            CanonicalAssetRegistry::register_canonical_asset(
                state,
                &request.symbol,
                request.decimals,
                request.risk_tier,
            )?;
            Ok(())
        }
        crate::wire::BRIDGE_ADMIN_MAP => {
            let canonical_id = canonical_asset_id(&request.symbol, request.decimals)?;
            CanonicalAssetRegistry::map_external_asset(
                state,
                request.asset.clone(),
                canonical_id,
                request.external_decimals,
                request.risk.clone(),
            )?;
            Ok(())
        }
        crate::wire::BRIDGE_ADMIN_APPROVE_RELAYER | crate::wire::BRIDGE_ADMIN_REVOKE_RELAYER => {
            let raw = request.relayer_pubkey_hex.trim().trim_start_matches("0x");
            let bytes = hex::decode(raw).map_err(|e| {
                BridgeError::Serialization(format!("invalid relayer_pubkey_hex: {e}"))
            })?;
            if bytes.len() != 32 {
                return Err(BridgeError::Serialization(format!(
                    "relayer_pubkey_hex must be 32 bytes, got {}",
                    bytes.len()
                )));
            }
            let mut pubkey = [0u8; 32];
            pubkey.copy_from_slice(&bytes);
            if request.kind == crate::wire::BRIDGE_ADMIN_APPROVE_RELAYER {
                crate::wire::approve_relayer_in_state(state, pubkey);
            } else {
                crate::wire::revoke_relayer_in_state(state, pubkey);
            }
            Ok(())
        }
        crate::wire::BRIDGE_ADMIN_SET_RISK => {
            CanonicalAssetRegistry::set_mapping_risk(state, &request.asset, &request.risk)
        }
        _ => Err(BridgeError::Serialization(
            "unknown bridge admin kind".into(),
        )),
    }
}

pub fn canonical_asset_id(symbol: &str, decimals: u8) -> Result<CanonicalAssetId, BridgeError> {
    validate_symbol(symbol)?;
    validate_decimals(decimals)?;
    let mut hasher = Sha256::new();
    hasher.update(CANONICAL_ID_DOMAIN);
    hasher.update((symbol.len() as u16).to_le_bytes());
    hasher.update(symbol.as_bytes());
    hasher.update([decimals]);
    let result = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&result);
    Ok(CanonicalAssetId(out))
}

pub fn oasset_mint_id(id: &CanonicalAssetId) -> AccountId {
    let mut hasher = Sha256::new();
    hasher.update(OASSET_MINT_DOMAIN);
    hasher.update(id.as_bytes());
    let result = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&result);
    AccountId::from_bytes(out)
}

/// Rescale `amount` between decimal precisions.
///
/// Scaling down must be exact. Rejecting a remainder prevents callers from
/// burning or reserving more canonical units than the external chain can pay.
pub fn normalize_amount(
    amount: u128,
    from_decimals: u8,
    to_decimals: u8,
) -> Result<u128, BridgeError> {
    validate_decimals(from_decimals)?;
    validate_decimals(to_decimals)?;
    if amount == 0 {
        return Err(BridgeError::InvalidAmount);
    }
    if from_decimals == to_decimals {
        return Ok(amount);
    }
    if from_decimals < to_decimals {
        let scale = 10u128
            .checked_pow((to_decimals - from_decimals) as u32)
            .ok_or(BridgeError::ArithmeticOverflow)?;
        amount
            .checked_mul(scale)
            .ok_or(BridgeError::ArithmeticOverflow)
    } else {
        let scale = 10u128
            .checked_pow((from_decimals - to_decimals) as u32)
            .ok_or(BridgeError::ArithmeticOverflow)?;
        let normalized = amount / scale;
        if normalized == 0 {
            return Err(BridgeError::AmountTooSmall);
        }
        if amount % scale != 0 {
            return Err(BridgeError::InexactAmount);
        }
        Ok(normalized)
    }
}

pub(crate) fn put_record<T: Serialize>(
    state: &mut StateTree,
    key: &[u8; 32],
    value: &T,
) -> Result<(), BridgeError> {
    let bytes = bincode::serialize(value).map_err(|e| BridgeError::Serialization(e.to_string()))?;
    let owner = bridge_authority_id();
    let chunks = bytes.len().div_ceil(32) as u64;
    write_u64(state, &record_slot(RECORD_CHUNKS_DOMAIN, key, 0), chunks);
    write_u64(
        state,
        &record_slot(RECORD_LEN_DOMAIN, key, 0),
        bytes.len() as u64,
    );
    for (idx, chunk) in bytes.chunks(32).enumerate() {
        let mut slot_value = [0u8; 32];
        slot_value[..chunk.len()].copy_from_slice(chunk);
        state.set_storage(
            &owner,
            record_slot(RECORD_CHUNK_DOMAIN, key, idx as u64),
            slot_value,
        );
    }
    Ok(())
}

/// Remove a record so that `get_record` returns `None` for it again.
pub(crate) fn delete_record(state: &mut StateTree, key: &[u8; 32]) {
    let owner = bridge_authority_id();
    let chunks = read_u64(state, &record_slot(RECORD_CHUNKS_DOMAIN, key, 0));
    for idx in 0..chunks {
        state.set_storage(&owner, record_slot(RECORD_CHUNK_DOMAIN, key, idx), [0u8; 32]);
    }
    write_u64(state, &record_slot(RECORD_CHUNKS_DOMAIN, key, 0), 0);
    write_u64(state, &record_slot(RECORD_LEN_DOMAIN, key, 0), 0);
}

/// Reassemble a record's raw bincode bytes without decoding them.
///
/// Callers that must stay compatible with an older on-disk layout need the raw
/// bytes: bincode is not self-describing, so `#[serde(default)]` cannot recover
/// fields appended to a struct after records were already written.
pub(crate) fn get_record_bytes(
    state: &StateTree,
    key: &[u8; 32],
) -> Result<Option<Vec<u8>>, BridgeError> {
    let chunks = read_u64(state, &record_slot(RECORD_CHUNKS_DOMAIN, key, 0));
    if chunks == 0 {
        return Ok(None);
    }
    let byte_len = read_u64(state, &record_slot(RECORD_LEN_DOMAIN, key, 0));
    let mut bytes = Vec::with_capacity(chunks as usize * 32);
    let owner = bridge_authority_id();
    for idx in 0..chunks {
        bytes.extend_from_slice(
            &state.get_storage(&owner, &record_slot(RECORD_CHUNK_DOMAIN, key, idx)),
        );
    }
    let byte_len = usize::try_from(byte_len)
        .map_err(|_| BridgeError::Serialization("record byte length overflow".into()))?;
    if byte_len > bytes.len() {
        return Err(BridgeError::Serialization(
            "record byte length exceeds stored chunks".into(),
        ));
    }
    bytes.truncate(byte_len);
    Ok(Some(bytes))
}

pub(crate) fn get_record<T: for<'de> Deserialize<'de>>(
    state: &StateTree,
    key: &[u8; 32],
) -> Result<Option<T>, BridgeError> {
    let Some(bytes) = get_record_bytes(state, key)? else {
        return Ok(None);
    };
    bincode::deserialize(&bytes)
        .map(Some)
        .map_err(|e| BridgeError::Serialization(e.to_string()))
}

pub(crate) fn domain_slot(domain: &[u8], data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(domain);
    hasher.update(data);
    let result = hasher.finalize();
    let mut slot = [0u8; 32];
    slot.copy_from_slice(&result);
    slot
}

fn canonical_slot(id: &CanonicalAssetId) -> [u8; 32] {
    domain_slot(CANONICAL_ASSET_DOMAIN, id.as_bytes())
}

fn mapping_slot(asset: &ExternalAsset) -> [u8; 32] {
    domain_slot(EXTERNAL_MAPPING_DOMAIN, &asset.label())
}

fn record_slot(domain: &[u8], key: &[u8; 32], idx: u64) -> [u8; 32] {
    let mut data = Vec::with_capacity(40);
    data.extend_from_slice(key);
    data.extend_from_slice(&idx.to_le_bytes());
    domain_slot(domain, &data)
}

fn read_u64(state: &StateTree, slot: &[u8; 32]) -> u64 {
    let value = state.get_storage(&bridge_authority_id(), slot);
    u64::from_le_bytes(value[0..8].try_into().unwrap())
}

fn write_u64(state: &mut StateTree, slot: &[u8; 32], value: u64) {
    let mut encoded = [0u8; 32];
    encoded[0..8].copy_from_slice(&value.to_le_bytes());
    state.set_storage(&bridge_authority_id(), *slot, encoded);
}

fn ensure_bridge_authority(state: &mut StateTree) {
    let authority = bridge_authority_id();
    if !state.contains(&authority) {
        let mut account = Account::new(authority);
        account.auth_pubkey = TaggedPubkey::ed25519([0u8; 32]);
        state.insert(account);
    }
}

fn validate_symbol(symbol: &str) -> Result<(), BridgeError> {
    if symbol.is_empty() || symbol.len() > 16 {
        return Err(BridgeError::InvalidCanonicalSymbol(symbol.to_string()));
    }
    if !symbol.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return Err(BridgeError::InvalidCanonicalSymbol(symbol.to_string()));
    }
    Ok(())
}

fn validate_decimals(decimals: u8) -> Result<(), BridgeError> {
    if decimals > 18 {
        return Err(BridgeError::InvalidDecimals(decimals));
    }
    Ok(())
}

#[cfg(test)]
mod admin_tests {
    use super::*;
    use crate::{ExternalAsset, ExternalChain, RiskConfig, RiskTier};

    fn request(kind: u8) -> crate::wire::BridgeAdminRequest {
        crate::wire::BridgeAdminRequest {
            nonce: 0,
            kind,
            symbol: "oTRX".into(),
            decimals: 6,
            asset: ExternalAsset::Native(ExternalChain::Tron),
            external_decimals: 6,
            deposit_paused: false,
            withdraw_paused: false,
            mint_enabled: true,
            withdraw_enabled: true,
            risk_tier: RiskTier::Tier2,
            risk: RiskConfig::tier1_stablecoin(),
            relayer_pubkey_hex: String::new(),
        }
    }

    #[test]
    fn founder_approves_relayer_pubkey() {
        let mut state = StateTree::new();
        let founder = AccountId::from_bytes([9; 32]);
        let relayer = [0xAB; 32];
        let mut req = request(crate::wire::BRIDGE_ADMIN_APPROVE_RELAYER);
        req.relayer_pubkey_hex = hex::encode(relayer);
        apply_bridge_admin(&mut state, &founder, Some(founder), &req).unwrap();
        assert!(crate::wire::is_relayer_approved_in_state(&state, &relayer));
    }

    /// An approved relayer could not be revoked, so a retired or compromised key kept
    /// authorizing deposits and withdrawal completions. Only the founder revokes; the revoked key is
    /// refused for both, and a newly approved key works.
    #[test]
    fn founder_revokes_a_relayer_for_deposits_and_withdrawal_completions() {
        use crate::types::{DepositRecord, SignedDepositRecord, WithdrawalCompletionRecord, WithdrawalRecord};
        use ed25519_dalek::{Signer, SigningKey};

        let mut state = StateTree::new();
        crate::wire::set_bridge_chain_id(&mut state, 122_766);
        let founder = AccountId::from_bytes([9; 32]);
        let stranger = AccountId::from_bytes([2; 32]);
        let record = WithdrawalRecord {
            withdrawal_id: 9,
            intent_id: [1; 32],
            asset: ExternalAsset::Native(ExternalChain::Ethereum),
            amount: 42,
            sender: AccountId::from_bytes([2; 32]),
            external_dest: vec![3; 20],
            requested_at: 10,
            completed: false,
        };
        crate::wire::index_withdrawal_record(&mut state, &record).unwrap();
        let signed = |key: &SigningKey| {
            let deposit = DepositRecord {
                deposit_id: [1; 32],
                intent_id: [2; 32],
                asset: ExternalAsset::Native(ExternalChain::Ethereum),
                amount: 10,
                recipient: AccountId::from_bytes([3; 32]),
                processed_at: 4,
                source_sender: vec![],
                source_chain_id: 0,
                source_contract: vec![],
                source_nonce: 0,
            };
            let deposit_signature = key.sign(&crate::hash_deposit_record(&deposit, 122_766));
            let mut completion = WithdrawalCompletionRecord {
                withdrawal_id: record.withdrawal_id,
                destination_chain: ExternalChain::Ethereum,
                external_tx_hash: [4; 32],
                withdrawal_record_hash: crate::withdraw::hash_withdrawal_record(&record),
                released_asset: record.asset.clone(),
                released_recipient: record.external_dest.clone(),
                released_amount: record.amount,
                gateway_address: vec![5; 20],
                relayer_pubkey: key.verifying_key().to_bytes(),
                relayer_signature: [0; 64],
            };
            completion.relayer_signature = key
                .sign(&crate::hash_withdrawal_completion(&completion, 122_766))
                .to_bytes();
            let deposit = SignedDepositRecord {
                deposit,
                relayer_pubkey: key.verifying_key().to_bytes(),
                mint_deadline: 0,
                relayer_signature: deposit_signature.to_bytes(),
            };
            (deposit, completion)
        };
        let admin = |kind: u8, key: &SigningKey| {
            let mut req = request(kind);
            req.relayer_pubkey_hex = hex::encode(key.verifying_key().to_bytes());
            req
        };

        let old_key = SigningKey::from_bytes(&[8; 32]);
        let new_key = SigningKey::from_bytes(&[7; 32]);
        apply_bridge_admin(&mut state, &founder, Some(founder), &admin(crate::wire::BRIDGE_ADMIN_APPROVE_RELAYER, &old_key)).unwrap();
        let (old_deposit, old_completion) = signed(&old_key);
        assert!(crate::wire::verify_signed_deposit_against_state(&state, &old_deposit).is_ok());
        assert!(crate::wire::verify_withdrawal_completion_against_state(&state, &old_completion).is_ok());

        let revoke = admin(crate::wire::BRIDGE_ADMIN_REVOKE_RELAYER, &old_key);
        assert!(apply_bridge_admin(&mut state, &stranger, Some(founder), &revoke).is_err());
        assert!(crate::wire::is_relayer_approved_in_state(&state, &old_key.verifying_key().to_bytes()));
        apply_bridge_admin(&mut state, &founder, Some(founder), &revoke).unwrap();
        assert!(crate::wire::verify_signed_deposit_against_state(&state, &old_deposit).is_err());
        assert!(crate::wire::verify_withdrawal_completion_against_state(&state, &old_completion).is_err());

        apply_bridge_admin(&mut state, &founder, Some(founder), &admin(crate::wire::BRIDGE_ADMIN_APPROVE_RELAYER, &new_key)).unwrap();
        let (new_deposit, new_completion) = signed(&new_key);
        assert!(crate::wire::verify_signed_deposit_against_state(&state, &new_deposit).is_ok());
        assert!(crate::wire::verify_withdrawal_completion_against_state(&state, &new_completion).is_ok());
    }

    #[test]
    fn founder_changes_the_limits_of_an_existing_mapping_and_keeps_its_switches() {
        let mut state = StateTree::new();
        let founder = AccountId::from_bytes([9; 32]);
        let stranger = AccountId::from_bytes([2; 32]);
        let asset = ExternalAsset::Native(ExternalChain::Tron);
        let mut set = request(crate::wire::BRIDGE_ADMIN_SET_RISK);
        set.risk.max_single_deposit = 500_000_000;
        set.risk.daily_deposit_limit = 10_000_000_000;
        // No mapping yet.
        assert!(apply_bridge_admin(&mut state, &founder, Some(founder), &set).is_err());
        apply_bridge_admin(&mut state, &founder, Some(founder), &request(crate::wire::BRIDGE_ADMIN_REGISTER)).unwrap();
        apply_bridge_admin(&mut state, &founder, Some(founder), &request(crate::wire::BRIDGE_ADMIN_MAP)).unwrap();
        let mut pause = request(crate::wire::BRIDGE_ADMIN_SET_FLAGS);
        pause.deposit_paused = true;
        apply_bridge_admin(&mut state, &founder, Some(founder), &pause).unwrap();
        // Only the founder.
        assert!(apply_bridge_admin(&mut state, &stranger, Some(founder), &set).is_err());
        set.risk.deposit_paused = false;
        apply_bridge_admin(&mut state, &founder, Some(founder), &set).unwrap();
        let risk = CanonicalAssetRegistry::get_mapping(&state, &asset).unwrap().unwrap().risk;
        assert_eq!(risk.max_single_deposit, 500_000_000);
        assert_eq!(risk.daily_deposit_limit, 10_000_000_000);
        assert!(risk.deposit_paused, "the pause switch is not this request's to change");
        assert!(risk.check_deposit(500_000_001).is_err());
    }

    /// Kind 13 stored any risk configuration, so a relayer quorum other than 1 (which the
    /// single-signature format cannot meet) would stop every deposit and withdrawal on the mapping.
    #[test]
    fn set_risk_refuses_a_relayer_quorum_the_signature_format_cannot_meet() {
        let mut state = StateTree::new();
        let founder = AccountId::from_bytes([9; 32]);
        let asset = ExternalAsset::Native(ExternalChain::Tron);
        apply_bridge_admin(&mut state, &founder, Some(founder), &request(crate::wire::BRIDGE_ADMIN_REGISTER)).unwrap();
        apply_bridge_admin(&mut state, &founder, Some(founder), &request(crate::wire::BRIDGE_ADMIN_MAP)).unwrap();
        let mut set = request(crate::wire::BRIDGE_ADMIN_SET_RISK);
        set.risk.required_relayer_quorum = 2;
        set.risk.max_single_deposit = 1;
        assert!(apply_bridge_admin(&mut state, &founder, Some(founder), &set).is_err());
        let risk = CanonicalAssetRegistry::get_mapping(&state, &asset).unwrap().unwrap().risk;
        assert_eq!(risk.required_relayer_quorum, 1);
        assert_ne!(risk.max_single_deposit, 1, "a refused request changes nothing");
    }

    #[test]
    fn decimal_downscaling_rejects_value_losing_remainders() {
        assert!(matches!(
            normalize_amount(1_000_000_000_001, 18, 6),
            Err(BridgeError::InexactAmount)
        ));
        assert_eq!(
            normalize_amount(1_000_000_000_000, 18, 6).unwrap(),
            1
        );
    }

    #[test]
    fn founder_registers_and_pauses_a_supported_chain() {
        let mut state = StateTree::new();
        let founder = AccountId::from_bytes([9; 32]);
        let stranger = AccountId::from_bytes([2; 32]);
        apply_bridge_admin(
            &mut state,
            &founder,
            Some(founder),
            &request(crate::wire::BRIDGE_ADMIN_REGISTER),
        )
        .unwrap();
        apply_bridge_admin(
            &mut state,
            &founder,
            Some(founder),
            &request(crate::wire::BRIDGE_ADMIN_MAP),
        )
        .unwrap();
        let asset = ExternalAsset::Native(ExternalChain::Tron);
        let mapped = CanonicalAssetRegistry::get_mapping(&state, &asset)
            .unwrap()
            .unwrap();
        assert!(mapped.mint_enabled);
        let mut pause = request(crate::wire::BRIDGE_ADMIN_SET_FLAGS);
        pause.deposit_paused = true;
        pause.mint_enabled = false;
        apply_bridge_admin(&mut state, &founder, Some(founder), &pause).unwrap();
        let mapped = CanonicalAssetRegistry::get_mapping(&state, &asset)
            .unwrap()
            .unwrap();
        assert!(!mapped.mint_enabled);
        assert!(mapped.risk.deposit_paused);
        assert!(apply_bridge_admin(
            &mut state,
            &stranger,
            Some(founder),
            &request(crate::wire::BRIDGE_ADMIN_REGISTER),
        )
        .is_err());
    }
}
