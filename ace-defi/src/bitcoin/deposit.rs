//! Permissionless Bitcoin SPV deposits into canonical oBTC.

use ace_model::account::{Account, AccountId};
use ace_model::state_tree::StateTree;
use bitcoin::consensus::deserialize;
use bitcoin::hashes::{sha256d, Hash as _};
use bitcoin::{Amount, ScriptBuf, Transaction, TxOut, Txid};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::canonical::{
    domain_slot, get_record, get_record_bytes, put_record, CanonicalAssetRegistry,
};
use crate::error::BridgeError;
use crate::reserve::ReserveAccounting;
use crate::types::{bridge_authority_id, ExternalAsset, ExternalChain};

use super::{BitcoinLightClient, BitcoinNetwork};

const ACTIVE_VAULT_DOMAIN: &[u8] = b"btc:vault:active:v1";
const VAULT_VERSION_DOMAIN: &[u8] = b"btc:vault:version:v1:";
const CLAIM_DOMAIN: &[u8] = b"btc:deposit:claim:v1:";
/// Bitcoin dust limit used to reject fee-drained hatch peg-ins and sweeps.
pub const BITCOIN_DUST_SATS: u64 = 546;
const INTENT_DOMAIN: &[u8] = b"ace-btc-deposit-intent-v1:";
/// Bitcoin height at which a vault version was superseded by a rotation.
const VAULT_RETIRED_AT_DOMAIN: &[u8] = b"btc:vault:retired-at:v1:";
/// Bitcoin blocks a superseded vault keeps accepting peg-ins after a rotation.
///
/// Long enough for deposits that were already broadcast when the rotation
/// landed; short enough that a retired address does not stay mintable forever.
/// An unbounded window would let anyone mint oBTC against a key set that may
/// have been rotated out precisely because it was compromised.
pub const VAULT_RETIREMENT_GRACE_BLOCKS: u32 = 144;
const VAULT_UTXO_COUNT_DOMAIN: &[u8] = b"btc:vault-utxo-count:v1";
const VAULT_UTXO_DOMAIN: &[u8] = b"btc:vault-utxo:v1:";
/// Outpoint -> `index + 1` into the append-only UTXO array. Zero means absent.
const VAULT_UTXO_LOOKUP_DOMAIN: &[u8] = b"btc:vault-utxo-lookup:v1:";
/// Compact set of UTXO indices that are not yet confirmed spent. Batch input
/// selection reads only this set, so its cost tracks the live vault rather
/// than every deposit ever claimed.
const VAULT_LIVE_COUNT_DOMAIN: &[u8] = b"btc:vault-utxo-live-count:v1";
const VAULT_LIVE_SLOT_DOMAIN: &[u8] = b"btc:vault-utxo-live-slot:v1:";
/// UTXO index -> `live slot + 1`. Zero means the UTXO left the live set.
const VAULT_LIVE_POS_DOMAIN: &[u8] = b"btc:vault-utxo-live-pos:v1:";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BitcoinVaultDescriptor {
    pub version: u32,
    pub network: BitcoinNetwork,
    pub script_pubkey: Vec<u8>,
    pub max_deposit_sats: u64,
    /// ACE account authorized to construct batches and advance signing state.
    /// Deposit and confirmation proof submission remain permissionless.
    pub coordinator: AccountId,
    /// FROST x-only **internal** key `P`. For `reclaim_csv_delta == 0` the
    /// pooled `script_pubkey` is the historical `OP_1 || P` encoding (tests
    /// may use a non-curve 32-byte tag). For hatch vaults it is BIP-341
    /// `P2TR(P, merkle_root = None)` so the on-chain key is `Q = tweak(P, None)`,
    /// matching FROST `sign_with_tweak(None)`. Hatch trees use the same `P`.
    pub taproot_output_key: [u8; 32],
    pub signer_threshold: u16,
    pub signer_count: u16,
    /// Bitcoin-block CSV on the peg-in sender refund leaf. Zero keeps the
    /// legacy pooled address with no unilateral reclaim. Non-zero requires
    /// new deposits to pay [`super::hatch::hatch_script_pubkey`] and a
    /// key-path sweep into `script_pubkey` before oBTC is minted.
    #[serde(default)]
    pub reclaim_csv_delta: u16,
    /// Maximum sats the hatch→pool sweep may consume as Bitcoin fee.
    #[serde(default)]
    pub max_hatch_sweep_fee_sats: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BtcDepositProof {
    pub network: BitcoinNetwork,
    pub vault_version: u32,
    pub block_hash: [u8; 32],
    pub tx_index: u32,
    pub merkle_branch: Vec<[u8; 32]>,
    pub raw_transaction: Vec<u8>,
    pub vout: u32,
    pub deposit_intent: [u8; 32],
    pub recipient: AccountId,
    /// X-only pubkey committed in the hatch CSV leaf. Ignored when the active
    /// vault has `reclaim_csv_delta == 0`.
    pub refund_xonly: [u8; 32],
    pub sweep_block_hash: [u8; 32],
    pub sweep_tx_index: u32,
    pub sweep_merkle_branch: Vec<[u8; 32]>,
    pub sweep_raw_transaction: Vec<u8>,
    pub sweep_vin: u32,
    /// Pooled vaults: the block's coinbase transaction (leaf 0) and its Merkle
    /// branch, which must be as long as `merkle_branch`. Empty for hatch vaults.
    pub coinbase_raw_transaction: Vec<u8>,
    pub coinbase_merkle_branch: Vec<[u8; 32]>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BitcoinDepositReceipt {
    pub claim_id: [u8; 32],
    pub txid: [u8; 32],
    pub vout: u32,
    pub amount_sats: u64,
    pub recipient: AccountId,
    pub vault_version: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultUtxo {
    pub txid: [u8; 32],
    pub vout: u32,
    pub value_sats: u64,
    pub script_pubkey: Vec<u8>,
    pub vault_version: u32,
    pub spent_by: Option<[u8; 32]>,
    pub confirmed_spent: bool,
}

pub fn vault_utxos(state: &StateTree) -> Result<Vec<VaultUtxo>, BridgeError> {
    let count: Option<u64> = get_record(state, &vault_utxo_count_slot())?;
    (0..count.unwrap_or(0))
        .map(|index| {
            get_record(state, &vault_utxo_slot(index))?
                .ok_or_else(|| invalid(format!("vault UTXO index {index} is missing")))
        })
        .collect()
}

/// The live set (outputs whose spend Bitcoin has not confirmed), refused when
/// it holds more than `limit` entries. Confirmed-spent history does not count.
pub fn live_vault_utxos_limited(
    state: &StateTree,
    limit: u64,
) -> Result<Vec<VaultUtxo>, BridgeError> {
    let live: u64 = get_record(state, &vault_live_count_slot())?.unwrap_or(0);
    if live > limit {
        return Err(BridgeError::RiskLimitExceeded(format!(
            "vault has {live} unspent UTXOs; RPC limit is {limit}"
        )));
    }
    live_vault_utxos(state)
}

/// Vault UTXOs whose spend is not yet confirmed on Bitcoin.
///
/// Deterministically ordered by outpoint so every validator selects the same
/// batch inputs regardless of live-set slot churn.
pub fn live_vault_utxos(state: &StateTree) -> Result<Vec<VaultUtxo>, BridgeError> {
    let mut utxos = live_vault_utxos_unsorted(state)?;
    utxos.sort_by_key(|utxo| (utxo.txid, utxo.vout));
    Ok(utxos)
}

pub(crate) fn live_vault_utxos_unsorted(
    state: &StateTree,
) -> Result<Vec<VaultUtxo>, BridgeError> {
    let live: u64 = get_record(state, &vault_live_count_slot())?.unwrap_or(0);
    let mut utxos: Vec<VaultUtxo> = Vec::with_capacity(live as usize);
    for slot in 0..live {
        let index: u64 = get_record(state, &vault_live_slot_slot(slot))?
            .ok_or_else(|| invalid(format!("vault live slot {slot} is missing")))?;
        utxos.push(
            get_record(state, &vault_utxo_slot(index))?
                .ok_or_else(|| invalid(format!("vault UTXO index {index} is missing")))?,
        );
    }
    Ok(utxos)
}

pub fn is_deposit_claimed(state: &StateTree, txid: [u8; 32], vout: u32) -> bool {
    let txid = Txid::from_byte_array(txid);
    state.get_storage(&bridge_authority_id(), &claim_slot(&claim_id(&txid, vout)))[0] == 1
}

/// O(1) outpoint lookup into the append-only vault UTXO array.
fn vault_utxo_index(
    state: &StateTree,
    txid: [u8; 32],
    vout: u32,
) -> Result<Option<u64>, BridgeError> {
    Ok(
        get_record::<u64>(state, &vault_utxo_lookup_slot(&txid, vout))?
            .filter(|encoded| *encoded != 0)
            .map(|encoded| encoded - 1),
    )
}

fn load_vault_utxo(
    state: &StateTree,
    txid: [u8; 32],
    vout: u32,
) -> Result<(u64, VaultUtxo), BridgeError> {
    let index =
        vault_utxo_index(state, txid, vout)?.ok_or_else(|| invalid("vault UTXO is not tracked"))?;
    let utxo = get_record(state, &vault_utxo_slot(index))?
        .ok_or_else(|| invalid(format!("vault UTXO index {index} is missing")))?;
    Ok((index, utxo))
}

pub(crate) fn mark_vault_utxo_spent(
    state: &mut StateTree,
    txid: [u8; 32],
    vout: u32,
    spending_txid: [u8; 32],
) -> Result<(), BridgeError> {
    let (index, mut utxo) = load_vault_utxo(state, txid, vout)?;
    if utxo.spent_by.is_some() && utxo.spent_by != Some(spending_txid) {
        return Err(invalid("vault UTXO is already spent by another batch"));
    }
    utxo.spent_by = Some(spending_txid);
    put_record(state, &vault_utxo_slot(index), &utxo)
}

pub(crate) fn replace_vault_utxo_spender(
    state: &mut StateTree,
    txid: [u8; 32],
    vout: u32,
    expected_spender: [u8; 32],
    replacement: [u8; 32],
) -> Result<(), BridgeError> {
    let (index, mut utxo) = load_vault_utxo(state, txid, vout)?;
    if utxo.spent_by != Some(expected_spender) {
        return Err(invalid("vault UTXO is not reserved by the replaced batch"));
    }
    utxo.spent_by = Some(replacement);
    put_record(state, &vault_utxo_slot(index), &utxo)
}

pub(crate) fn release_vault_utxo(
    state: &mut StateTree,
    txid: [u8; 32],
    vout: u32,
    expected_spender: [u8; 32],
) -> Result<(), BridgeError> {
    let (index, mut utxo) = load_vault_utxo(state, txid, vout)?;
    if utxo.spent_by != Some(expected_spender) {
        return Err(invalid("vault UTXO is not reserved by the expiring batch"));
    }
    utxo.spent_by = None;
    put_record(state, &vault_utxo_slot(index), &utxo)
}

/// `spender` is the transaction Bitcoin confirmed, which may be an earlier
/// member of the RBF family than the one the reservation points to.
pub(crate) fn confirm_vault_utxo_spent(
    state: &mut StateTree,
    txid: [u8; 32],
    vout: u32,
    spender: [u8; 32],
) -> Result<(), BridgeError> {
    let (index, mut utxo) = load_vault_utxo(state, txid, vout)?;
    if utxo.spent_by.is_none() {
        return Err(invalid("confirmed spend was never authorized by a batch"));
    }
    if utxo.confirmed_spent {
        return Err(invalid("vault UTXO spend is already confirmed"));
    }
    utxo.spent_by = Some(spender);
    utxo.confirmed_spent = true;
    put_record(state, &vault_utxo_slot(index), &utxo)?;
    remove_live_vault_utxo(state, index)
}

pub(crate) fn append_vault_utxo(state: &mut StateTree, utxo: VaultUtxo) -> Result<(), BridgeError> {
    if vault_utxo_index(state, utxo.txid, utxo.vout)?.is_some() {
        return Err(invalid("vault UTXO outpoint is already tracked"));
    }
    let count: u64 = get_record(state, &vault_utxo_count_slot())?.unwrap_or(0);
    let next = count
        .checked_add(1)
        .ok_or(BridgeError::ArithmeticOverflow)?;
    let lookup = vault_utxo_lookup_slot(&utxo.txid, utxo.vout);
    put_record(state, &vault_utxo_slot(count), &utxo)?;
    put_record(state, &vault_utxo_count_slot(), &next)?;
    put_record(state, &lookup, &next)?;
    insert_live_vault_utxo(state, count)
}

fn insert_live_vault_utxo(state: &mut StateTree, index: u64) -> Result<(), BridgeError> {
    let live: u64 = get_record(state, &vault_live_count_slot())?.unwrap_or(0);
    put_record(state, &vault_live_slot_slot(live), &index)?;
    put_record(state, &vault_live_pos_slot(index), &(live + 1))?;
    put_record(
        state,
        &vault_live_count_slot(),
        &live.checked_add(1).ok_or(BridgeError::ArithmeticOverflow)?,
    )
}

/// Swap-remove so the live set stays compact and removal stays O(1).
fn remove_live_vault_utxo(state: &mut StateTree, index: u64) -> Result<(), BridgeError> {
    let encoded: u64 = get_record::<u64>(state, &vault_live_pos_slot(index))?.unwrap_or(0);
    if encoded == 0 {
        return Err(invalid("vault UTXO is not in the live set"));
    }
    let slot = encoded - 1;
    let live: u64 = get_record(state, &vault_live_count_slot())?.unwrap_or(0);
    let last = live
        .checked_sub(1)
        .ok_or_else(|| invalid("vault live set underflow"))?;
    if slot != last {
        let moved: u64 = get_record(state, &vault_live_slot_slot(last))?
            .ok_or_else(|| invalid(format!("vault live slot {last} is missing")))?;
        put_record(state, &vault_live_slot_slot(slot), &moved)?;
        put_record(state, &vault_live_pos_slot(moved), &(slot + 1))?;
    }
    put_record(state, &vault_live_slot_slot(last), &0u64)?;
    put_record(state, &vault_live_pos_slot(index), &0u64)?;
    put_record(state, &vault_live_count_slot(), &last)
}

pub(crate) fn verify_transaction_inclusion(
    state: &StateTree,
    network: BitcoinNetwork,
    block_hash: [u8; 32],
    tx_index: u32,
    merkle_branch: &[[u8; 32]],
    raw_transaction: &[u8],
) -> Result<Transaction, BridgeError> {
    let config = BitcoinLightClient::config(state)?
        .ok_or_else(|| invalid("Bitcoin light client is not initialized"))?;
    if network != config.network {
        return Err(invalid("proof is for a different Bitcoin network"));
    }
    if !BitcoinLightClient::is_finalized(state, &block_hash)? {
        return Err(invalid("proof block is not finalized on the best chain"));
    }
    let stored = BitcoinLightClient::header(state, &block_hash)?
        .ok_or_else(|| invalid("proof block header is unknown"))?;
    let header: bitcoin::block::Header = deserialize(&stored.header)
        .map_err(|error| invalid(format!("stored Bitcoin header is corrupt: {error}")))?;
    let tx: Transaction = deserialize(raw_transaction)
        .map_err(|error| invalid(format!("invalid Bitcoin transaction: {error}")))?;
    if compute_merkle_root(tx.compute_txid(), tx_index, merkle_branch)?
        != header.merkle_root.to_byte_array()
    {
        return Err(invalid(
            "transaction Merkle proof does not match block header",
        ));
    }
    Ok(tx)
}

pub fn set_active_vault(
    state: &mut StateTree,
    descriptor: &BitcoinVaultDescriptor,
) -> Result<(), BridgeError> {
    if descriptor.max_deposit_sats == 0
        || descriptor.signer_threshold == 0
        || descriptor.signer_threshold > descriptor.signer_count
    {
        return Err(invalid("vault script and deposit limit must be non-zero"));
    }
    if descriptor.reclaim_csv_delta > 0 {
        super::hatch::parse_xonly(&descriptor.taproot_output_key)?;
        let expected = super::hatch::pooled_key_path_script_pubkey(&descriptor.taproot_output_key)?;
        if descriptor.script_pubkey != expected.as_bytes() {
            return Err(invalid(
                "hatch vault script must be BIP-341 P2TR of the FROST internal key",
            ));
        }
        if descriptor.max_hatch_sweep_fee_sats == 0 {
            return Err(invalid("hatch sweep fee bound must be non-zero"));
        }
        if descriptor
            .max_hatch_sweep_fee_sats
            .saturating_add(BITCOIN_DUST_SATS)
            >= descriptor.max_deposit_sats
        {
            return Err(invalid(
                "hatch sweep fee bound plus dust must be below max deposit",
            ));
        }
    } else {
        let expected_script = [vec![0x51, 0x20], descriptor.taproot_output_key.to_vec()].concat();
        if descriptor.script_pubkey != expected_script {
            return Err(invalid(
                "vault script is not P2TR for the configured FROST output key",
            ));
        }
    }
    let config = BitcoinLightClient::config(state)?
        .ok_or_else(|| invalid("Bitcoin light client is not initialized"))?;
    if descriptor.network != config.network {
        return Err(invalid("vault and light-client networks differ"));
    }
    if let Some(existing) = vault_by_version(state, descriptor.version)? {
        if existing != *descriptor {
            return Err(invalid("a vault version is immutable once registered"));
        }
    }
    if let Some(current) = active_vault(state)? {
        if descriptor.version < current.version {
            return Err(invalid("vault versions must increase monotonically"));
        }
        if descriptor.version == current.version && current != *descriptor {
            return Err(invalid("active vault descriptor cannot be rewritten"));
        }
        if descriptor.version > current.version {
            // Stamp the outgoing vault so `claim_deposit` can bound how long it
            // keeps accepting peg-ins.
            let tip = BitcoinLightClient::tip(state)?
                .ok_or_else(|| invalid("Bitcoin light client has no tip"))?;
            put_record(state, &vault_retired_at_slot(current.version), &tip.height)?;
        }
    }
    put_record(state, &vault_version_slot(descriptor.version), descriptor)?;
    put_record(state, &active_vault_slot(), descriptor)
}

/// Pre-hatch on-disk layout of [`BitcoinVaultDescriptor`].
///
/// `reclaim_csv_delta` and `max_hatch_sweep_fee_sats` were appended when
/// per-deposit hatch vaults landed. Records are stored with bincode, which is
/// not self-describing, so `#[serde(default)]` on those fields does **not**
/// make an old record decode — it runs out of bytes and fails. Chains that
/// already have a vault registered would lose every deposit, withdrawal and
/// batch path on upgrade, so the old layout is decoded explicitly instead.
#[derive(Deserialize)]
struct LegacyVaultDescriptorV0 {
    version: u32,
    network: BitcoinNetwork,
    script_pubkey: Vec<u8>,
    max_deposit_sats: u64,
    coordinator: AccountId,
    taproot_output_key: [u8; 32],
    signer_threshold: u16,
    signer_count: u16,
}

impl From<LegacyVaultDescriptorV0> for BitcoinVaultDescriptor {
    fn from(legacy: LegacyVaultDescriptorV0) -> Self {
        Self {
            version: legacy.version,
            network: legacy.network,
            script_pubkey: legacy.script_pubkey,
            max_deposit_sats: legacy.max_deposit_sats,
            coordinator: legacy.coordinator,
            taproot_output_key: legacy.taproot_output_key,
            signer_threshold: legacy.signer_threshold,
            signer_count: legacy.signer_count,
            // A pre-hatch vault is a pooled vault by definition.
            reclaim_csv_delta: 0,
            max_hatch_sweep_fee_sats: 0,
        }
    }
}

/// Decode a stored vault, accepting both the current and the pre-hatch layout.
///
/// Order matters and is unambiguous: bincode ignores trailing bytes, so the
/// current layout must be tried first (a current record would otherwise decode
/// as legacy and silently drop the hatch fields), while a legacy record is 10
/// bytes short and always fails the current layout before falling through.
fn read_vault_descriptor(
    state: &StateTree,
    slot: &[u8; 32],
) -> Result<Option<BitcoinVaultDescriptor>, BridgeError> {
    let Some(bytes) = get_record_bytes(state, slot)? else {
        return Ok(None);
    };
    if let Ok(descriptor) = bincode::deserialize::<BitcoinVaultDescriptor>(&bytes) {
        return Ok(Some(descriptor));
    }
    bincode::deserialize::<LegacyVaultDescriptorV0>(&bytes)
        .map(|legacy| Some(legacy.into()))
        .map_err(|error| {
            BridgeError::Serialization(format!("stored Bitcoin vault is undecodable: {error}"))
        })
}

pub fn active_vault(state: &StateTree) -> Result<Option<BitcoinVaultDescriptor>, BridgeError> {
    read_vault_descriptor(state, &active_vault_slot())
}

pub fn vault_by_version(
    state: &StateTree,
    version: u32,
) -> Result<Option<BitcoinVaultDescriptor>, BridgeError> {
    read_vault_descriptor(state, &vault_version_slot(version))
}

/// Bitcoin height at which `version` was superseded, or `None` while it is the
/// active vault (or was never registered).
pub fn vault_retired_at_height(
    state: &StateTree,
    version: u32,
) -> Result<Option<u32>, BridgeError> {
    get_record(state, &vault_retired_at_slot(version))
}

/// What a hatch sweep is checked against before it spends a peg-in: the
/// conditions under which `claim_deposit` refuses the claim for good. A sweep
/// that cannot be claimed would cost the sender the CSV refund path.
/// Pauses, the TVL cap and daily limits lift again, so they are not included;
/// a vault version's `max_deposit_sats` never changes after registration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BitcoinHatchClaimability {
    /// Bitcoin height at which the vault version was superseded, if it was.
    pub retired_at_height: Option<u32>,
    pub retirement_grace_blocks: u32,
    pub recipient_archived: bool,
    /// The oBTC mapping's single-deposit risk limit.
    pub max_single_deposit_sats: u64,
}

impl BitcoinHatchClaimability {
    pub fn read(
        state: &StateTree,
        vault_version: u32,
        recipient: &AccountId,
    ) -> Result<Self, BridgeError> {
        let mapping = CanonicalAssetRegistry::get_mapping(
            state,
            &ExternalAsset::Native(ExternalChain::Bitcoin),
        )?
        .ok_or_else(|| BridgeError::AssetNotMapped("bitcoin:native".into()))?;
        Ok(Self {
            retired_at_height: vault_retired_at_height(state, vault_version)?,
            retirement_grace_blocks: VAULT_RETIREMENT_GRACE_BLOCKS,
            recipient_archived: state.is_stubbed(recipient),
            max_single_deposit_sats: mapping.risk.max_single_deposit,
        })
    }

    /// Why a claim crediting `credited_sats` for a peg-in mined at
    /// `peg_in_height` can never succeed, if it cannot. `peg_in_height` is
    /// `None` when the caller cannot establish it; the retirement window is
    /// then not checked.
    pub fn permanent_blocker(&self, peg_in_height: Option<u32>, credited_sats: u64) -> Option<String> {
        if let (Some(retired_at), Some(height)) = (self.retired_at_height, peg_in_height) {
            if height > retired_at.saturating_add(self.retirement_grace_blocks) {
                return Some("the vault version was retired before this peg-in's grace window ended".into());
            }
        }
        if self.recipient_archived {
            return Some("the recipient account is archived".into());
        }
        if credited_sats > self.max_single_deposit_sats {
            return Some(format!(
                "the deposit exceeds the single-deposit limit of {} sats",
                self.max_single_deposit_sats
            ));
        }
        None
    }
}

pub fn deposit_intent_commitment(intent: &[u8; 32], recipient: &AccountId) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(INTENT_DOMAIN);
    hasher.update(intent);
    hasher.update(recipient.as_bytes());
    hasher.finalize().into()
}

pub fn claim_deposit(
    state: &mut StateTree,
    proof: &BtcDepositProof,
    current_slot: u64,
) -> Result<BitcoinDepositReceipt, BridgeError> {
    let snapshot = state.snapshot();
    match claim_deposit_inner(state, proof, current_slot) {
        Ok(receipt) => Ok(receipt),
        Err(error) => {
            state.rollback(snapshot);
            Err(error)
        }
    }
}

fn claim_deposit_inner(
    state: &mut StateTree,
    proof: &BtcDepositProof,
    current_slot: u64,
) -> Result<BitcoinDepositReceipt, BridgeError> {
    let external_asset = ExternalAsset::Native(ExternalChain::Bitcoin);
    if !crate::chain_registry::ChainRegistry::deposit_open(state, &external_asset)? {
        return Err(BridgeError::DepositPaused);
    }
    let tx = verify_transaction_inclusion(
        state,
        proof.network,
        proof.block_hash,
        proof.tx_index,
        &proof.merkle_branch,
        &proof.raw_transaction,
    )?;
    let txid = tx.compute_txid();
    let output = tx
        .output
        .get(proof.vout as usize)
        .ok_or_else(|| invalid("deposit vout does not exist"))?;
    let hatch_sats = output.value.to_sat();
    // Every claimed output stays in the live set each batch build reads.
    if hatch_sats < BITCOIN_DUST_SATS {
        return Err(invalid("deposit output is below the dust limit"));
    }
    let vault = vault_by_version(state, proof.vault_version)?
        .ok_or_else(|| invalid("unknown Bitcoin vault version"))?;
    if vault.network != proof.network {
        return Err(invalid("deposit targets a different Bitcoin network"));
    }
    // Claims against a superseded vault are allowed only for peg-ins that were
    // already in flight when the rotation landed. Without this bound a retired
    // address stays mintable forever, including one rotated out because its
    // key set was compromised.
    if let Some(retired_at) = vault_retired_at_height(state, vault.version)? {
        let peg_in_height = BitcoinLightClient::header(state, &proof.block_hash)?
            .ok_or_else(|| invalid("proof block header is unknown"))?
            .height;
        if peg_in_height > retired_at.saturating_add(VAULT_RETIREMENT_GRACE_BLOCKS) {
            return Err(invalid(
                "deposit targets a retired Bitcoin vault version outside its grace window",
            ));
        }
    }
    let inventory = if super::hatch::vault_uses_hatch(&vault) {
        if hatch_sats
            <= vault
                .max_hatch_sweep_fee_sats
                .saturating_add(BITCOIN_DUST_SATS)
        {
            return Err(invalid(
                "hatch peg-in must exceed sweep fee bound plus dust",
            ));
        }
        let expected = super::hatch::hatch_script_pubkey(&vault, &proof.refund_xonly)?;
        if output.script_pubkey != expected {
            return Err(invalid(
                "deposit output does not pay the per-sender hatch address",
            ));
        }
        verify_hatch_key_path_sweep(state, proof, &txid, hatch_sats, &vault)?
    } else {
        if !proof.sweep_raw_transaction.is_empty() {
            return Err(invalid(
                "pooled vault claims must not include a hatch sweep",
            ));
        }
        if output.script_pubkey.as_bytes() != vault.script_pubkey {
            return Err(invalid("deposit output does not pay the active vault"));
        }
        verify_merkle_depth(state, proof)?;
        VaultUtxo {
            txid: txid.to_byte_array(),
            vout: proof.vout,
            value_sats: hatch_sats,
            script_pubkey: vault.script_pubkey.clone(),
            vault_version: vault.version,
            spent_by: None,
            confirmed_spent: false,
        }
    };
    let amount_sats = inventory.value_sats;
    super::check_deposit_enabled(state, amount_sats)?;
    if amount_sats > vault.max_deposit_sats {
        return Err(BridgeError::RiskLimitExceeded(format!(
            "Bitcoin deposit {amount_sats} exceeds vault limit {}",
            vault.max_deposit_sats
        )));
    }
    let commitment = deposit_intent_commitment(&proof.deposit_intent, &proof.recipient);
    if !tx.output.iter().any(|candidate| {
        candidate.value.to_sat() == 0
            && candidate.script_pubkey
                == ScriptBuf::new_op_return(
                    bitcoin::script::PushBytesBuf::try_from(commitment.to_vec())
                        .expect("32-byte commitment is pushable"),
                )
    }) {
        return Err(invalid(
            "transaction does not commit to deposit intent and recipient",
        ));
    }

    let claim_id = claim_id(&txid, proof.vout);
    if state.get_storage(&bridge_authority_id(), &claim_slot(&claim_id))[0] == 1 {
        return Err(BridgeError::DepositAlreadyProcessed(hex::encode(claim_id)));
    }
    let mapping = CanonicalAssetRegistry::get_mapping(state, &external_asset)?
        .ok_or_else(|| BridgeError::AssetNotMapped("bitcoin:native".into()))?;
    if !mapping.mint_enabled || mapping.external_decimals != 8 || mapping.canonical_decimals != 8 {
        return Err(invalid(
            "canonical oBTC mapping must be active with 8 decimals",
        ));
    }
    mapping.risk.check_and_record_permissionless_deposit(
        state,
        &external_asset,
        amount_sats,
        current_slot,
    )?;
    let canonical = CanonicalAssetRegistry::get_canonical_asset(state, &mapping.canonical_asset)?
        .ok_or_else(|| {
        BridgeError::CanonicalAssetNotFound(hex::encode(mapping.canonical_asset.0))
    })?;
    if !canonical.active {
        return Err(BridgeError::CanonicalAssetInactive(canonical.symbol));
    }
    // An archived account keeps only its stub; inserting a fresh account would discard the archived state.
    if state.is_stubbed(&proof.recipient) {
        return Err(BridgeError::InvalidDestination(format!(
            "recipient {} is archived",
            hex::encode(proof.recipient.as_bytes())
        )));
    }
    if !state.contains(&proof.recipient) {
        state.insert(Account::new(proof.recipient));
    }
    ReserveAccounting::record_deposit(
        state,
        &external_asset,
        &mapping.canonical_asset,
        amount_sats,
        current_slot,
    )?;
    ace_n_vm::token_runtime::mint_to_owner(
        state,
        canonical.mint.as_bytes(),
        proof.recipient.as_bytes(),
        amount_sats,
        &bridge_authority_id(),
    )
    .map_err(BridgeError::MintError)?;
    ReserveAccounting::increase_supply(state, &mapping.canonical_asset, amount_sats)?;
    let mut marker = [0u8; 32];
    marker[0] = 1;
    state.set_storage(&bridge_authority_id(), claim_slot(&claim_id), marker);
    append_vault_utxo(state, inventory)?;
    ReserveAccounting::check_invariant(state, &mapping.canonical_asset)?;

    Ok(BitcoinDepositReceipt {
        claim_id,
        txid: txid.to_byte_array(),
        vout: proof.vout,
        amount_sats,
        recipient: proof.recipient,
        vault_version: vault.version,
    })
}

fn verify_hatch_key_path_sweep(
    state: &StateTree,
    proof: &BtcDepositProof,
    hatch_txid: &Txid,
    hatch_sats: u64,
    vault: &BitcoinVaultDescriptor,
) -> Result<VaultUtxo, BridgeError> {
    if proof.sweep_raw_transaction.is_empty() {
        return Err(invalid(
            "hatch deposits mint only after a key-path sweep into the pooled vault",
        ));
    }
    let sweep = verify_transaction_inclusion(
        state,
        proof.network,
        proof.sweep_block_hash,
        proof.sweep_tx_index,
        &proof.sweep_merkle_branch,
        &proof.sweep_raw_transaction,
    )?;
    let input = sweep
        .input
        .get(proof.sweep_vin as usize)
        .ok_or_else(|| invalid("hatch sweep vin does not exist"))?;
    if input.previous_output.txid != *hatch_txid || input.previous_output.vout != proof.vout {
        return Err(invalid("hatch sweep does not spend the peg-in outpoint"));
    }
    if sweep.input.len() != 1 || proof.sweep_vin != 0 {
        return Err(invalid(
            "hatch sweep must be a single-input spend of the peg-in outpoint",
        ));
    }
    if !super::hatch::is_taproot_key_path_witness(&input.witness) {
        return Err(invalid(
            "hatch sweep must be a Taproot key-path spend; the CSV timeout leaf cannot mint",
        ));
    }
    let hatch_prevout = TxOut {
        value: Amount::from_sat(hatch_sats),
        script_pubkey: super::hatch::hatch_script_pubkey(vault, &proof.refund_xonly)?,
    };
    super::hatch::verify_taproot_key_path_schnorr(&sweep, 0, std::slice::from_ref(&hatch_prevout))?;
    let pool = ScriptBuf::from_bytes(vault.script_pubkey.clone());
    if sweep.output.len() != 1 || sweep.output[0].script_pubkey != pool {
        return Err(invalid(
            "hatch sweep must create exactly one pooled vault output",
        ));
    }
    let vout = 0u32;
    let paid = sweep.output[0].value.to_sat();
    if paid > hatch_sats {
        return Err(invalid(
            "hatch sweep pool output cannot exceed the peg-in amount",
        ));
    }
    if paid < BITCOIN_DUST_SATS {
        return Err(invalid(
            "hatch sweep left less than dust in the pooled vault",
        ));
    }
    let min_paid = hatch_sats.saturating_sub(vault.max_hatch_sweep_fee_sats);
    if paid < min_paid {
        return Err(invalid(
            "hatch sweep fee exceeds vault max_hatch_sweep_fee_sats",
        ));
    }
    Ok(VaultUtxo {
        txid: sweep.compute_txid().to_byte_array(),
        vout,
        value_sats: paid,
        script_pubkey: vault.script_pubkey.clone(),
        vault_version: vault.version,
        spent_by: None,
        confirmed_spent: false,
    })
}

/// CVE-2017-12842: a 64-byte transaction is also a valid inner Merkle node,
/// so a branch through it can "prove" a forged transaction one level deeper.
/// Every leaf of a Bitcoin Merkle tree has the same depth, so the coinbase
/// (leaf 0) proven with a branch of the same length fixes the depth. Hatch
/// claims do not need this: their sweep carries a vault signature.
fn verify_merkle_depth(state: &StateTree, proof: &BtcDepositProof) -> Result<(), BridgeError> {
    let coinbase: Transaction = deserialize(&proof.coinbase_raw_transaction)
        .map_err(|error| invalid(format!("invalid coinbase transaction: {error}")))?;
    if !coinbase.is_coinbase() {
        return Err(invalid("coinbase proof is not a coinbase transaction"));
    }
    if proof.coinbase_merkle_branch.len() != proof.merkle_branch.len() {
        return Err(invalid("coinbase proof depth differs from the deposit proof"));
    }
    let stored = BitcoinLightClient::header(state, &proof.block_hash)?
        .ok_or_else(|| invalid("proof block header is unknown"))?;
    let header: bitcoin::block::Header = deserialize(&stored.header)
        .map_err(|error| invalid(format!("stored Bitcoin header is corrupt: {error}")))?;
    if compute_merkle_root(coinbase.compute_txid(), 0, &proof.coinbase_merkle_branch)?
        != header.merkle_root.to_byte_array()
    {
        return Err(invalid("coinbase Merkle proof does not match block header"));
    }
    Ok(())
}

fn compute_merkle_root(
    txid: Txid,
    tx_index: u32,
    branch: &[[u8; 32]],
) -> Result<[u8; 32], BridgeError> {
    if branch.len() > 32 || (u64::from(tx_index) >> branch.len()) != 0 {
        return Err(invalid("invalid transaction index or Merkle branch depth"));
    }
    let mut current = txid.to_byte_array();
    for (depth, sibling) in branch.iter().enumerate() {
        let mut pair = [0u8; 64];
        if (tx_index >> depth) & 1 == 0 {
            pair[..32].copy_from_slice(&current);
            pair[32..].copy_from_slice(sibling);
        } else {
            pair[..32].copy_from_slice(sibling);
            pair[32..].copy_from_slice(&current);
        }
        current = sha256d::Hash::hash(&pair).to_byte_array();
    }
    Ok(current)
}

fn claim_id(txid: &Txid, vout: u32) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(CLAIM_DOMAIN);
    hasher.update(txid.to_byte_array());
    hasher.update(vout.to_le_bytes());
    hasher.finalize().into()
}

fn active_vault_slot() -> [u8; 32] {
    domain_slot(ACTIVE_VAULT_DOMAIN, &[])
}

fn vault_version_slot(version: u32) -> [u8; 32] {
    domain_slot(VAULT_VERSION_DOMAIN, &version.to_le_bytes())
}

fn vault_retired_at_slot(version: u32) -> [u8; 32] {
    domain_slot(VAULT_RETIRED_AT_DOMAIN, &version.to_le_bytes())
}

fn claim_slot(id: &[u8; 32]) -> [u8; 32] {
    domain_slot(CLAIM_DOMAIN, id)
}

fn vault_utxo_count_slot() -> [u8; 32] {
    domain_slot(VAULT_UTXO_COUNT_DOMAIN, &[])
}

fn vault_utxo_slot(index: u64) -> [u8; 32] {
    domain_slot(VAULT_UTXO_DOMAIN, &index.to_le_bytes())
}

fn vault_utxo_lookup_slot(txid: &[u8; 32], vout: u32) -> [u8; 32] {
    let mut key = [0u8; 36];
    key[..32].copy_from_slice(txid);
    key[32..].copy_from_slice(&vout.to_le_bytes());
    domain_slot(VAULT_UTXO_LOOKUP_DOMAIN, &key)
}

fn vault_live_count_slot() -> [u8; 32] {
    domain_slot(VAULT_LIVE_COUNT_DOMAIN, &[])
}

fn vault_live_slot_slot(slot: u64) -> [u8; 32] {
    domain_slot(VAULT_LIVE_SLOT_DOMAIN, &slot.to_le_bytes())
}

fn vault_live_pos_slot(index: u64) -> [u8; 32] {
    domain_slot(VAULT_LIVE_POS_DOMAIN, &index.to_le_bytes())
}

fn invalid(message: impl Into<String>) -> BridgeError {
    BridgeError::InvalidDepositProof(message.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::absolute::LockTime;
    use bitcoin::block::{Header, Version as BlockVersion};
    use bitcoin::consensus::serialize;
    use bitcoin::hash_types::TxMerkleNode;
    use bitcoin::pow::CompactTarget;
    use bitcoin::script::PushBytesBuf;
    use bitcoin::transaction::Version;
    use bitcoin::{Amount, TxOut};

    use crate::bitcoin::{set_bridge_controls, BitcoinBridgeControls};
    use crate::risk::{RiskConfig, RiskTier};

    fn setup_with_depth(
        confirmation_depth: u32,
    ) -> (StateTree, BitcoinVaultDescriptor, crate::CanonicalAssetId) {
        let mut state = StateTree::new();
        BitcoinLightClient::initialize(
            &mut state,
            super::super::BitcoinLightClientConfig {
                network: BitcoinNetwork::Regtest,
                confirmation_depth,
                max_reorg_depth: 5,
                checkpoint: None,
            },
        )
        .unwrap();
        let vault = BitcoinVaultDescriptor {
            version: 1,
            network: BitcoinNetwork::Regtest,
            script_pubkey: [vec![0x51, 0x20], vec![5; 32]].concat(),
            max_deposit_sats: 1_000_000,
            coordinator: AccountId::from_bytes([3; 32]),
            taproot_output_key: [5; 32],
            signer_threshold: 2,
            signer_count: 3,
            reclaim_csv_delta: 0,
            max_hatch_sweep_fee_sats: 0,
        };
        set_active_vault(&mut state, &vault).unwrap();
        let canonical = CanonicalAssetRegistry::register_canonical_asset(
            &mut state,
            "oBTC",
            8,
            RiskTier::Tier1,
        )
        .unwrap();
        CanonicalAssetRegistry::map_external_asset(
            &mut state,
            ExternalAsset::Native(ExternalChain::Bitcoin),
            canonical.id,
            8,
            RiskConfig::tier1_stablecoin(),
        )
        .unwrap();
        set_bridge_controls(
            &mut state,
            &BitcoinBridgeControls {
                authority: AccountId::from_bytes([4; 32]),
                deposit_paused: false,
                withdraw_requests_paused: false,
                signing_paused: false,
                tvl_cap_sats: 1_000_000,
            },
        )
        .unwrap();
        (state, vault, canonical.id)
    }

    fn mine_deposit(
        state: &mut StateTree,
        vault: &BitcoinVaultDescriptor,
        intent: [u8; 32],
        recipient: AccountId,
    ) -> BtcDepositProof {
        mine_deposit_of(state, vault, intent, recipient, 50_000)
    }

    fn mine_deposit_of(
        state: &mut StateTree,
        vault: &BitcoinVaultDescriptor,
        intent: [u8; 32],
        recipient: AccountId,
        value_sats: u64,
    ) -> BtcDepositProof {
        let commitment = deposit_intent_commitment(&intent, &recipient);
        let tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![],
            output: vec![
                TxOut {
                    value: Amount::from_sat(value_sats),
                    script_pubkey: ScriptBuf::from_bytes(vault.script_pubkey.clone()),
                },
                TxOut {
                    value: Amount::ZERO,
                    script_pubkey: ScriptBuf::new_op_return(
                        PushBytesBuf::try_from(commitment.to_vec()).unwrap(),
                    ),
                },
            ],
        };
        // A block of the coinbase and the deposit.
        let coinbase = coinbase_tx();
        let (coinbase_txid, txid) =
            (coinbase.compute_txid().to_byte_array(), tx.compute_txid().to_byte_array());
        let genesis = bitcoin::constants::genesis_block(bitcoin::Network::Regtest).header;
        let mut header = Header {
            version: BlockVersion::ONE,
            prev_blockhash: genesis.block_hash(),
            merkle_root: TxMerkleNode::from_byte_array(merkle_parent(coinbase_txid, txid)),
            time: genesis.time + 1,
            bits: CompactTarget::from_consensus(genesis.bits.to_consensus()),
            nonce: 0,
        };
        while header.validate_pow(header.target()).is_err() {
            header.nonce += 1;
        }
        BitcoinLightClient::submit_headers(state, &[serialize(&header)], u64::from(header.time))
            .unwrap();
        BtcDepositProof {
            network: BitcoinNetwork::Regtest,
            vault_version: vault.version,
            block_hash: header.block_hash().to_byte_array(),
            tx_index: 1,
            merkle_branch: vec![coinbase_txid],
            raw_transaction: serialize(&tx),
            vout: 0,
            deposit_intent: intent,
            recipient,
            refund_xonly: [0; 32],
            sweep_block_hash: [0; 32],
            sweep_tx_index: 0,
            sweep_merkle_branch: vec![],
            sweep_raw_transaction: vec![],
            sweep_vin: 0,
            coinbase_raw_transaction: serialize(&coinbase),
            coinbase_merkle_branch: vec![txid],
        }
    }

    fn coinbase_tx() -> Transaction {
        Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![bitcoin::TxIn {
                previous_output: bitcoin::OutPoint::null(),
                script_sig: ScriptBuf::from_bytes(vec![0x01, 0x01]),
                sequence: bitcoin::Sequence::MAX,
                witness: bitcoin::Witness::new(),
            }],
            output: vec![TxOut { value: Amount::ZERO, script_pubkey: ScriptBuf::new() }],
        }
    }

    fn merkle_parent(left: [u8; 32], right: [u8; 32]) -> [u8; 32] {
        let mut pair = [0u8; 64];
        pair[..32].copy_from_slice(&left);
        pair[32..].copy_from_slice(&right);
        sha256d::Hash::hash(&pair).to_byte_array()
    }

    /// The sweep precheck reports exactly the conditions
    /// under which a claim fails for good.
    #[test]
    fn hatch_claim_blockers_are_the_permanent_claim_failures() {
        let (mut state, vault, _) = setup_with_depth(1);
        let recipient = AccountId::from_bytes([7; 32]);
        let facts = BitcoinHatchClaimability::read(&state, vault.version, &recipient).unwrap();
        assert_eq!(facts.retired_at_height, None);
        assert!(!facts.recipient_archived);
        assert_eq!(facts.permanent_blocker(Some(10), 50_000), None);
        put_record(&mut state, &vault_retired_at_slot(vault.version), &100u32).unwrap();
        let retired = BitcoinHatchClaimability::read(&state, vault.version, &recipient).unwrap();
        assert_eq!(retired.permanent_blocker(Some(100 + VAULT_RETIREMENT_GRACE_BLOCKS), 50_000), None);
        assert!(retired.permanent_blocker(Some(101 + VAULT_RETIREMENT_GRACE_BLOCKS), 50_000).is_some());
        assert_eq!(retired.permanent_blocker(None, 50_000), None);
        let limited = BitcoinHatchClaimability { max_single_deposit_sats: 49_999, ..facts.clone() };
        assert!(limited.permanent_blocker(None, 50_000).unwrap().contains("single-deposit limit"));
        let archived = BitcoinHatchClaimability { recipient_archived: true, ..facts };
        assert!(archived.permanent_blocker(None, 1).unwrap().contains("archived"));
    }

    /// CVE-2017-12842: a pooled claim must prove the
    /// block's coinbase at the depth of the deposit, which fixes the tree depth.
    #[test]
    fn pooled_claim_requires_a_coinbase_proof_of_the_same_depth() {
        let (mut state, vault, _) = setup_with_depth(1);
        let proof = mine_deposit(&mut state, &vault, [8; 32], AccountId::from_bytes([7; 32]));
        let refused = |proof: &BtcDepositProof, reason: &str| {
            let error = claim_deposit(&mut state.clone(), proof, 4).unwrap_err().to_string();
            assert!(error.contains(reason), "{error}");
        };
        let mut missing = proof.clone();
        missing.coinbase_raw_transaction.clear();
        missing.coinbase_merkle_branch.clear();
        refused(&missing, "invalid coinbase transaction");
        let mut deeper = proof.clone();
        deeper.coinbase_merkle_branch.push([0; 32]);
        refused(&deeper, "depth differs");
        let mut not_coinbase = proof.clone();
        not_coinbase.coinbase_raw_transaction = proof.raw_transaction.clone();
        refused(&not_coinbase, "not a coinbase");
        let mut wrong_branch = proof.clone();
        wrong_branch.coinbase_merkle_branch = vec![[1; 32]];
        refused(&wrong_branch, "coinbase Merkle proof");
        claim_deposit(&mut state, &proof, 4).unwrap();
    }

    #[test]
    fn finalized_spv_deposit_mints_exact_satoshis_once() {
        let (mut state, vault, canonical_id) = setup_with_depth(1);
        let recipient = AccountId::from_bytes([7; 32]);
        let proof = mine_deposit(&mut state, &vault, [8; 32], recipient);
        let chain = ExternalChain::Bitcoin.id();
        crate::chain_registry::ChainRegistry::set_flags(&mut state, chain, true, false).unwrap();
        let before = state.compute_root();
        assert!(matches!(claim_deposit(&mut state, &proof, 4), Err(BridgeError::DepositPaused)));
        assert_eq!(state.compute_root(), before);
        crate::chain_registry::ChainRegistry::set_flags(&mut state, chain, false, false).unwrap();
        let receipt = claim_deposit(&mut state, &proof, 4).unwrap();
        assert_eq!(receipt.amount_sats, 50_000);
        let canonical = CanonicalAssetRegistry::get_canonical_asset(&state, &canonical_id)
            .unwrap()
            .unwrap();
        assert_eq!(
            ace_n_vm::token_runtime::balance_of(&state, canonical.mint.as_bytes(), &recipient),
            50_000
        );
        assert_eq!(
            ReserveAccounting::active_supply(&state, &canonical_id).unwrap(),
            50_000
        );
        assert!(claim_deposit(&mut state, &proof, 5).is_err());
        assert_eq!(
            ReserveAccounting::active_supply(&state, &canonical_id).unwrap(),
            50_000
        );
    }

    /// A claim for an archived recipient inserted a fresh account over its stub, discarding the
    /// archived state. The claim must be refused and the stub kept.
    #[test]
    fn deposit_to_an_archived_recipient_keeps_the_stub() {
        let (mut state, vault, _) = setup_with_depth(1);
        let recipient = AccountId::from_bytes([7; 32]);
        let proof = mine_deposit(&mut state, &vault, [8; 32], recipient);
        state.insert(Account::new(recipient));
        state.expire_account(&recipient, 5).expect("archive recipient");

        assert!(claim_deposit(&mut state, &proof, 4).is_err());
        assert!(state.is_stubbed(&recipient), "archived stub must survive");
        assert!(!state.contains(&recipient));
    }

    #[test]
    fn rejects_changed_recipient_and_wrong_vault_output() {
        let (mut state, vault, _) = setup_with_depth(1);
        let mut proof = mine_deposit(&mut state, &vault, [8; 32], AccountId::from_bytes([7; 32]));
        proof.recipient = AccountId::from_bytes([9; 32]);
        assert!(claim_deposit(&mut state, &proof, 4).is_err());

        let mut wrong_vout = proof;
        wrong_vout.recipient = AccountId::from_bytes([7; 32]);
        wrong_vout.vout = 1;
        assert!(claim_deposit(&mut state, &wrong_vout, 4).is_err());
    }

    #[test]
    fn pooled_deposit_below_dust_is_refused() {
        // Sub-dust outputs would grow the live UTXO set
        // that every batch build reads.
        let (mut state, vault, _) = setup_with_depth(1);
        let recipient = AccountId::from_bytes([7; 32]);
        let dust = mine_deposit_of(&mut state, &vault, [8; 32], recipient, BITCOIN_DUST_SATS - 1);
        let error = claim_deposit(&mut state, &dust, 4).unwrap_err();
        assert!(error.to_string().contains("dust"), "{error}");
    }

    #[test]
    fn rejects_deposit_before_confirmation_depth() {
        let (mut state, vault, _) = setup_with_depth(2);
        let proof = mine_deposit(&mut state, &vault, [8; 32], AccountId::from_bytes([7; 32]));
        assert!(claim_deposit(&mut state, &proof, 4).is_err());
    }

    fn tracked_utxo(txid: u8, vout: u32, value: u64) -> VaultUtxo {
        VaultUtxo {
            txid: [txid; 32],
            vout,
            value_sats: value,
            script_pubkey: vec![0x51, 0x20],
            vault_version: 1,
            spent_by: None,
            confirmed_spent: false,
        }
    }

    #[test]
    fn vault_utxo_live_set_excludes_confirmed_spends() {
        let mut state = StateTree::new();
        for id in 1..=4u8 {
            append_vault_utxo(&mut state, tracked_utxo(id, 0, 1_000 * u64::from(id))).unwrap();
        }
        assert_eq!(live_vault_utxos(&state).unwrap().len(), 4);

        // The same outpoint may never be tracked twice.
        assert!(append_vault_utxo(&mut state, tracked_utxo(2, 0, 999)).is_err());

        // Reserving an input for a batch keeps it live; it can still be
        // released or replaced until Bitcoin confirms the spend.
        mark_vault_utxo_spent(&mut state, [2; 32], 0, [9; 32]).unwrap();
        assert_eq!(live_vault_utxos(&state).unwrap().len(), 4);

        confirm_vault_utxo_spent(&mut state, [2; 32], 0, [9; 32]).unwrap();
        let live = live_vault_utxos(&state).unwrap();
        assert_eq!(live.len(), 3);
        assert!(live.iter().all(|utxo| utxo.txid != [2; 32]));
        // Spent history is still retained for inventory and audit.
        assert_eq!(vault_utxos(&state).unwrap().len(), 4);

        // A confirmation with no authorizing batch is rejected.
        assert!(confirm_vault_utxo_spent(&mut state, [1; 32], 0, [9; 32]).is_err());

        // Swap-removal must leave every remaining entry reachable and ordered.
        mark_vault_utxo_spent(&mut state, [1; 32], 0, [9; 32]).unwrap();
        confirm_vault_utxo_spent(&mut state, [1; 32], 0, [9; 32]).unwrap();
        assert_eq!(
            live_vault_utxos(&state)
                .unwrap()
                .iter()
                .map(|utxo| utxo.txid[0])
                .collect::<Vec<_>>(),
            vec![3, 4]
        );

        assert!(mark_vault_utxo_spent(&mut state, [7; 32], 0, [9; 32]).is_err());
        assert!(release_vault_utxo(&mut state, [7; 32], 0, [9; 32]).is_err());
    }

    /// The RPC limit counted every UTXO ever tracked, so
    /// once the history passed it the bridge service could no longer read the
    /// prevouts of a batch in Signing. Only unspent outputs count now.
    #[test]
    fn live_vault_utxo_rpc_limit_counts_only_unspent_outputs() {
        let mut state = StateTree::new();
        for id in 1..=3u8 {
            append_vault_utxo(&mut state, tracked_utxo(id, 0, 1_000)).unwrap();
        }
        for id in 1..=2u8 {
            mark_vault_utxo_spent(&mut state, [id; 32], 0, [9; 32]).unwrap();
            confirm_vault_utxo_spent(&mut state, [id; 32], 0, [9; 32]).unwrap();
        }
        let live = live_vault_utxos_limited(&state, 1).unwrap();
        assert_eq!(live.iter().map(|u| u.txid[0]).collect::<Vec<_>>(), vec![3]);
        append_vault_utxo(&mut state, tracked_utxo(4, 0, 1_000)).unwrap();
        assert!(live_vault_utxos_limited(&state, 1).is_err());
    }

    /// bincode is not self-describing: a record written before the hatch fields
    /// existed is 10 bytes short of the current layout. If that record stopped
    /// decoding, every deposit, withdrawal and batch path on an already-running
    /// chain would break on upgrade.
    #[test]
    fn pre_hatch_vault_records_still_decode_after_upgrade() {
        #[derive(serde::Serialize)]
        struct LegacyWire {
            version: u32,
            network: BitcoinNetwork,
            script_pubkey: Vec<u8>,
            max_deposit_sats: u64,
            coordinator: AccountId,
            taproot_output_key: [u8; 32],
            signer_threshold: u16,
            signer_count: u16,
        }

        let mut state = StateTree::new();
        let legacy = LegacyWire {
            version: 1,
            network: BitcoinNetwork::Regtest,
            script_pubkey: [vec![0x51, 0x20], vec![5; 32]].concat(),
            max_deposit_sats: 1_000_000,
            coordinator: AccountId::from_bytes([3; 32]),
            taproot_output_key: [5; 32],
            signer_threshold: 2,
            signer_count: 3,
        };
        // Write the record exactly as the pre-hatch binary would have.
        put_record(&mut state, &vault_version_slot(1), &legacy).unwrap();
        put_record(&mut state, &active_vault_slot(), &legacy).unwrap();

        let decoded = active_vault(&state).unwrap().expect("legacy vault decodes");
        assert_eq!(decoded.version, 1);
        assert_eq!(decoded.max_deposit_sats, 1_000_000);
        assert_eq!(decoded.taproot_output_key, [5; 32]);
        // A pre-hatch vault is pooled by definition.
        assert_eq!(decoded.reclaim_csv_delta, 0);
        assert_eq!(decoded.max_hatch_sweep_fee_sats, 0);
        assert!(!super::super::hatch::vault_uses_hatch(&decoded));
        assert_eq!(vault_by_version(&state, 1).unwrap().unwrap(), decoded);

        // A current-layout record must still decode as itself, hatch fields
        // intact — bincode ignores trailing bytes, so the order of the two
        // decode attempts is what keeps this unambiguous.
        let mut current = decoded.clone();
        current.version = 2;
        current.reclaim_csv_delta = 144;
        current.max_hatch_sweep_fee_sats = 1_000;
        put_record(&mut state, &vault_version_slot(2), &current).unwrap();
        assert_eq!(vault_by_version(&state, 2).unwrap().unwrap(), current);
    }

    fn xonly(secret: u8) -> [u8; 32] {
        let secp = bitcoin::secp256k1::Secp256k1::new();
        let sk = bitcoin::secp256k1::SecretKey::from_slice(&[secret; 32]).unwrap();
        bitcoin::secp256k1::Keypair::from_secret_key(&secp, &sk)
            .x_only_public_key()
            .0
            .serialize()
    }

    fn mine_tx(
        state: &mut StateTree,
        prev: bitcoin::BlockHash,
        time: u32,
        tx: &Transaction,
    ) -> [u8; 32] {
        let genesis = bitcoin::constants::genesis_block(bitcoin::Network::Regtest).header;
        let mut header = Header {
            version: BlockVersion::ONE,
            prev_blockhash: prev,
            merkle_root: TxMerkleNode::from_byte_array(tx.compute_txid().to_byte_array()),
            time,
            bits: CompactTarget::from_consensus(genesis.bits.to_consensus()),
            nonce: 0,
        };
        while header.validate_pow(header.target()).is_err() {
            header.nonce += 1;
        }
        BitcoinLightClient::submit_headers(state, &[serialize(&header)], u64::from(header.time))
            .unwrap();
        header.block_hash().to_byte_array()
    }

    fn sign_hatch_key_path(
        vault_secret: u8,
        refund: [u8; 32],
        csv: u16,
        hatch_txid: bitcoin::Txid,
        hatch_spk: ScriptBuf,
        hatch_sats: u64,
        paid_sats: u64,
        pool_spk: ScriptBuf,
    ) -> Transaction {
        use bitcoin::key::TapTweak;
        use bitcoin::secp256k1::{Keypair, Message, Secp256k1, SecretKey};
        use bitcoin::sighash::{Prevouts, SighashCache, TapSighashType};
        use bitcoin::taproot::TaprootBuilder;
        use bitcoin::{OutPoint, Sequence, TxIn, Witness};

        let secp = Secp256k1::new();
        let sk = SecretKey::from_slice(&[vault_secret; 32]).unwrap();
        let keypair = Keypair::from_secret_key(&secp, &sk);
        let refund_pk = bitcoin::XOnlyPublicKey::from_slice(&refund).unwrap();
        let spend_info = TaprootBuilder::new()
            .add_leaf(0, super::super::hatch::reclaim_leaf_script(&refund_pk, csv))
            .unwrap()
            .finalize(&secp, keypair.x_only_public_key().0)
            .unwrap();
        let mut sweep = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint {
                    txid: hatch_txid,
                    vout: 0,
                },
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(paid_sats),
                script_pubkey: pool_spk,
            }],
        };
        let prevout = TxOut {
            value: Amount::from_sat(hatch_sats),
            script_pubkey: hatch_spk,
        };
        let sighash = SighashCache::new(&sweep)
            .taproot_key_spend_signature_hash(
                0,
                &Prevouts::All(std::slice::from_ref(&prevout)),
                TapSighashType::Default,
            )
            .unwrap();
        let tweaked = keypair.tap_tweak(&secp, spend_info.merkle_root());
        let sig = secp.sign_schnorr_no_aux_rand(
            &Message::from_digest(sighash.to_byte_array()),
            &tweaked.to_keypair(),
        );
        sweep.input[0].witness = Witness::from_slice(&[sig.as_ref()]);
        sweep
    }

    #[test]
    fn hatch_key_path_sweep_mints_and_script_path_cannot() {
        let secp = bitcoin::secp256k1::Secp256k1::new();
        let sk = bitcoin::secp256k1::SecretKey::from_slice(&[21u8; 32]).unwrap();
        let key = bitcoin::secp256k1::Keypair::from_secret_key(&secp, &sk)
            .x_only_public_key()
            .0
            .serialize();
        let mut state = StateTree::new();
        BitcoinLightClient::initialize(
            &mut state,
            super::super::BitcoinLightClientConfig {
                network: BitcoinNetwork::Regtest,
                confirmation_depth: 1,
                max_reorg_depth: 5,
                checkpoint: None,
            },
        )
        .unwrap();
        let vault = BitcoinVaultDescriptor {
            version: 1,
            network: BitcoinNetwork::Regtest,
            script_pubkey: super::super::hatch::pooled_key_path_script_pubkey(&key)
                .unwrap()
                .to_bytes(),
            max_deposit_sats: 1_000_000,
            coordinator: AccountId::from_bytes([3; 32]),
            taproot_output_key: key,
            signer_threshold: 2,
            signer_count: 3,
            reclaim_csv_delta: 144,
            max_hatch_sweep_fee_sats: 1_000,
        };
        set_active_vault(&mut state, &vault).unwrap();
        let canonical = CanonicalAssetRegistry::register_canonical_asset(
            &mut state,
            "oBTC",
            8,
            crate::risk::RiskTier::Tier1,
        )
        .unwrap();
        CanonicalAssetRegistry::map_external_asset(
            &mut state,
            ExternalAsset::Native(ExternalChain::Bitcoin),
            canonical.id,
            8,
            crate::risk::RiskConfig::tier1_stablecoin(),
        )
        .unwrap();
        set_bridge_controls(
            &mut state,
            &BitcoinBridgeControls {
                authority: AccountId::from_bytes([4; 32]),
                deposit_paused: false,
                withdraw_requests_paused: false,
                signing_paused: false,
                tvl_cap_sats: 1_000_000,
            },
        )
        .unwrap();

        let recipient = AccountId::from_bytes([7; 32]);
        let intent = [8; 32];
        let refund = xonly(22);
        let hatch_spk = super::super::hatch::hatch_script_pubkey(&vault, &refund).unwrap();
        let commitment = deposit_intent_commitment(&intent, &recipient);
        let peg_in = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![],
            output: vec![
                TxOut {
                    value: Amount::from_sat(50_000),
                    script_pubkey: hatch_spk.clone(),
                },
                TxOut {
                    value: Amount::ZERO,
                    script_pubkey: ScriptBuf::new_op_return(
                        PushBytesBuf::try_from(commitment.to_vec()).unwrap(),
                    ),
                },
            ],
        };
        let genesis = bitcoin::constants::genesis_block(bitcoin::Network::Regtest).header;
        let peg_hash = mine_tx(&mut state, genesis.block_hash(), genesis.time + 1, &peg_in);
        let mut no_sweep = BtcDepositProof {
            network: BitcoinNetwork::Regtest,
            vault_version: 1,
            block_hash: peg_hash,
            tx_index: 0,
            merkle_branch: vec![],
            raw_transaction: serialize(&peg_in),
            vout: 0,
            deposit_intent: intent,
            recipient,
            refund_xonly: refund,
            sweep_block_hash: [0; 32],
            sweep_tx_index: 0,
            sweep_merkle_branch: vec![],
            sweep_raw_transaction: vec![],
            sweep_vin: 0,
            coinbase_raw_transaction: vec![],
            coinbase_merkle_branch: vec![],
        };
        assert!(claim_deposit(&mut state, &no_sweep, 4).is_err());

        let sweep = sign_hatch_key_path(
            21,
            refund,
            144,
            peg_in.compute_txid(),
            hatch_spk,
            50_000,
            50_000,
            ScriptBuf::from_bytes(vault.script_pubkey.clone()),
        );
        let sweep_hash = mine_tx(
            &mut state,
            bitcoin::BlockHash::from_byte_array(peg_hash),
            genesis.time + 2,
            &sweep,
        );
        no_sweep.sweep_block_hash = sweep_hash;
        no_sweep.sweep_raw_transaction = serialize(&sweep);
        let receipt = claim_deposit(&mut state, &no_sweep, 4).unwrap();
        assert_eq!(receipt.amount_sats, 50_000);
        assert_eq!(
            ace_n_vm::token_runtime::balance_of(
                &state,
                CanonicalAssetRegistry::get_canonical_asset(&state, &canonical.id)
                    .unwrap()
                    .unwrap()
                    .mint
                    .as_bytes(),
                &recipient
            ),
            50_000
        );
        assert!(claim_deposit(&mut state, &no_sweep, 5).is_err());
    }

    #[test]
    fn hatch_sweep_that_overpays_fees_is_rejected() {
        let secp = bitcoin::secp256k1::Secp256k1::new();
        let sk = bitcoin::secp256k1::SecretKey::from_slice(&[21u8; 32]).unwrap();
        let key = bitcoin::secp256k1::Keypair::from_secret_key(&secp, &sk)
            .x_only_public_key()
            .0
            .serialize();
        let mut state = StateTree::new();
        BitcoinLightClient::initialize(
            &mut state,
            super::super::BitcoinLightClientConfig {
                network: BitcoinNetwork::Regtest,
                confirmation_depth: 1,
                max_reorg_depth: 5,
                checkpoint: None,
            },
        )
        .unwrap();
        let vault = BitcoinVaultDescriptor {
            version: 1,
            network: BitcoinNetwork::Regtest,
            script_pubkey: super::super::hatch::pooled_key_path_script_pubkey(&key)
                .unwrap()
                .to_bytes(),
            max_deposit_sats: 1_000_000,
            coordinator: AccountId::from_bytes([3; 32]),
            taproot_output_key: key,
            signer_threshold: 2,
            signer_count: 3,
            reclaim_csv_delta: 144,
            max_hatch_sweep_fee_sats: 1_000,
        };
        set_active_vault(&mut state, &vault).unwrap();
        let canonical = CanonicalAssetRegistry::register_canonical_asset(
            &mut state,
            "oBTC",
            8,
            crate::risk::RiskTier::Tier1,
        )
        .unwrap();
        CanonicalAssetRegistry::map_external_asset(
            &mut state,
            ExternalAsset::Native(ExternalChain::Bitcoin),
            canonical.id,
            8,
            crate::risk::RiskConfig::tier1_stablecoin(),
        )
        .unwrap();
        set_bridge_controls(
            &mut state,
            &BitcoinBridgeControls {
                authority: AccountId::from_bytes([4; 32]),
                deposit_paused: false,
                withdraw_requests_paused: false,
                signing_paused: false,
                tvl_cap_sats: 1_000_000,
            },
        )
        .unwrap();

        let recipient = AccountId::from_bytes([7; 32]);
        let intent = [8; 32];
        let refund = xonly(22);
        let hatch_spk = super::super::hatch::hatch_script_pubkey(&vault, &refund).unwrap();
        let commitment = deposit_intent_commitment(&intent, &recipient);
        let peg_in = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![],
            output: vec![
                TxOut {
                    value: Amount::from_sat(50_000),
                    script_pubkey: hatch_spk.clone(),
                },
                TxOut {
                    value: Amount::ZERO,
                    script_pubkey: ScriptBuf::new_op_return(
                        PushBytesBuf::try_from(commitment.to_vec()).unwrap(),
                    ),
                },
            ],
        };
        let genesis = bitcoin::constants::genesis_block(bitcoin::Network::Regtest).header;
        let peg_hash = mine_tx(&mut state, genesis.block_hash(), genesis.time + 1, &peg_in);
        let sweep = sign_hatch_key_path(
            21,
            refund,
            144,
            peg_in.compute_txid(),
            hatch_spk,
            50_000,
            40_000,
            ScriptBuf::from_bytes(vault.script_pubkey.clone()),
        );
        let sweep_hash = mine_tx(
            &mut state,
            bitcoin::BlockHash::from_byte_array(peg_hash),
            genesis.time + 2,
            &sweep,
        );
        let proof = BtcDepositProof {
            network: BitcoinNetwork::Regtest,
            vault_version: 1,
            block_hash: peg_hash,
            tx_index: 0,
            merkle_branch: vec![],
            raw_transaction: serialize(&peg_in),
            vout: 0,
            deposit_intent: intent,
            recipient,
            refund_xonly: refund,
            sweep_block_hash: sweep_hash,
            sweep_tx_index: 0,
            sweep_merkle_branch: vec![],
            sweep_raw_transaction: serialize(&sweep),
            sweep_vin: 0,
            coinbase_raw_transaction: vec![],
            coinbase_merkle_branch: vec![],
        };
        let err = claim_deposit(&mut state, &proof, 4).unwrap_err();
        assert!(
            err.to_string().contains("max_hatch_sweep_fee_sats"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn hatch_sweep_at_exact_fee_bound_mints_min_paid() {
        let secp = bitcoin::secp256k1::Secp256k1::new();
        let sk = bitcoin::secp256k1::SecretKey::from_slice(&[21u8; 32]).unwrap();
        let key = bitcoin::secp256k1::Keypair::from_secret_key(&secp, &sk)
            .x_only_public_key()
            .0
            .serialize();
        let mut state = StateTree::new();
        BitcoinLightClient::initialize(
            &mut state,
            super::super::BitcoinLightClientConfig {
                network: BitcoinNetwork::Regtest,
                confirmation_depth: 1,
                max_reorg_depth: 5,
                checkpoint: None,
            },
        )
        .unwrap();
        let vault = BitcoinVaultDescriptor {
            version: 1,
            network: BitcoinNetwork::Regtest,
            script_pubkey: super::super::hatch::pooled_key_path_script_pubkey(&key)
                .unwrap()
                .to_bytes(),
            max_deposit_sats: 1_000_000,
            coordinator: AccountId::from_bytes([3; 32]),
            taproot_output_key: key,
            signer_threshold: 2,
            signer_count: 3,
            reclaim_csv_delta: 144,
            max_hatch_sweep_fee_sats: 1_000,
        };
        set_active_vault(&mut state, &vault).unwrap();
        let canonical = CanonicalAssetRegistry::register_canonical_asset(
            &mut state,
            "oBTC",
            8,
            crate::risk::RiskTier::Tier1,
        )
        .unwrap();
        CanonicalAssetRegistry::map_external_asset(
            &mut state,
            ExternalAsset::Native(ExternalChain::Bitcoin),
            canonical.id,
            8,
            crate::risk::RiskConfig::tier1_stablecoin(),
        )
        .unwrap();
        set_bridge_controls(
            &mut state,
            &BitcoinBridgeControls {
                authority: AccountId::from_bytes([4; 32]),
                deposit_paused: false,
                withdraw_requests_paused: false,
                signing_paused: false,
                tvl_cap_sats: 1_000_000,
            },
        )
        .unwrap();

        let recipient = AccountId::from_bytes([7; 32]);
        let intent = [8; 32];
        let refund = xonly(22);
        let hatch_spk = super::super::hatch::hatch_script_pubkey(&vault, &refund).unwrap();
        let commitment = deposit_intent_commitment(&intent, &recipient);
        let peg_in = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![],
            output: vec![
                TxOut {
                    value: Amount::from_sat(50_000),
                    script_pubkey: hatch_spk.clone(),
                },
                TxOut {
                    value: Amount::ZERO,
                    script_pubkey: ScriptBuf::new_op_return(
                        PushBytesBuf::try_from(commitment.to_vec()).unwrap(),
                    ),
                },
            ],
        };
        let genesis = bitcoin::constants::genesis_block(bitcoin::Network::Regtest).header;
        let peg_hash = mine_tx(&mut state, genesis.block_hash(), genesis.time + 1, &peg_in);
        let sweep = sign_hatch_key_path(
            21,
            refund,
            144,
            peg_in.compute_txid(),
            hatch_spk,
            50_000,
            49_000,
            ScriptBuf::from_bytes(vault.script_pubkey.clone()),
        );
        let sweep_hash = mine_tx(
            &mut state,
            bitcoin::BlockHash::from_byte_array(peg_hash),
            genesis.time + 2,
            &sweep,
        );
        let proof = BtcDepositProof {
            network: BitcoinNetwork::Regtest,
            vault_version: 1,
            block_hash: peg_hash,
            tx_index: 0,
            merkle_branch: vec![],
            raw_transaction: serialize(&peg_in),
            vout: 0,
            deposit_intent: intent,
            recipient,
            refund_xonly: refund,
            sweep_block_hash: sweep_hash,
            sweep_tx_index: 0,
            sweep_merkle_branch: vec![],
            sweep_raw_transaction: serialize(&sweep),
            sweep_vin: 0,
            coinbase_raw_transaction: vec![],
            coinbase_merkle_branch: vec![],
        };
        let receipt = claim_deposit(&mut state, &proof, 4).unwrap();
        assert_eq!(receipt.amount_sats, 49_000);
    }

    /// The rotation grace window has to actually close. A peg-in confirmed long
    /// after the rotation must not mint against the superseded vault — that is
    /// the case where the old key set may no longer be trustworthy.
    #[test]
    fn retired_vault_stops_accepting_peg_ins_after_the_grace_window() {
        let secp = bitcoin::secp256k1::Secp256k1::new();
        let sk = bitcoin::secp256k1::SecretKey::from_slice(&[21u8; 32]).unwrap();
        let key = bitcoin::secp256k1::Keypair::from_secret_key(&secp, &sk)
            .x_only_public_key()
            .0
            .serialize();
        let mut state = StateTree::new();
        BitcoinLightClient::initialize(
            &mut state,
            super::super::BitcoinLightClientConfig {
                network: BitcoinNetwork::Regtest,
                confirmation_depth: 1,
                max_reorg_depth: 5,
                checkpoint: None,
            },
        )
        .unwrap();
        let vault = BitcoinVaultDescriptor {
            version: 1,
            network: BitcoinNetwork::Regtest,
            script_pubkey: super::super::hatch::pooled_key_path_script_pubkey(&key)
                .unwrap()
                .to_bytes(),
            max_deposit_sats: 1_000_000,
            coordinator: AccountId::from_bytes([3; 32]),
            taproot_output_key: key,
            signer_threshold: 2,
            signer_count: 3,
            reclaim_csv_delta: 144,
            max_hatch_sweep_fee_sats: 1_000,
        };
        set_active_vault(&mut state, &vault).unwrap();
        let canonical = CanonicalAssetRegistry::register_canonical_asset(
            &mut state,
            "oBTC",
            8,
            crate::risk::RiskTier::Tier1,
        )
        .unwrap();
        CanonicalAssetRegistry::map_external_asset(
            &mut state,
            ExternalAsset::Native(ExternalChain::Bitcoin),
            canonical.id,
            8,
            crate::risk::RiskConfig::tier1_stablecoin(),
        )
        .unwrap();
        set_bridge_controls(
            &mut state,
            &BitcoinBridgeControls {
                authority: AccountId::from_bytes([4; 32]),
                deposit_paused: false,
                withdraw_requests_paused: false,
                signing_paused: false,
                tvl_cap_sats: 1_000_000,
            },
        )
        .unwrap();

        // Rotate immediately: v1 is stamped retired at the current tip height.
        let mut vault_v2 = vault.clone();
        vault_v2.version = 2;
        set_active_vault(&mut state, &vault_v2).unwrap();
        let retired_at = vault_retired_at_height(&state, 1).unwrap().unwrap();
        assert!(vault_retired_at_height(&state, 2).unwrap().is_none());

        // Bury the rotation under more than the grace window of Bitcoin blocks.
        let genesis = bitcoin::constants::genesis_block(bitcoin::Network::Regtest).header;
        let mut prev = genesis.block_hash();
        let mut time = genesis.time;
        let filler = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![],
            output: vec![TxOut {
                value: Amount::from_sat(1),
                script_pubkey: ScriptBuf::new_op_return(
                    PushBytesBuf::try_from(vec![0u8; 4]).unwrap(),
                ),
            }],
        };
        for _ in 0..=VAULT_RETIREMENT_GRACE_BLOCKS {
            time += 1;
            prev = bitcoin::BlockHash::from_byte_array(mine_tx(&mut state, prev, time, &filler));
        }

        // Now a fresh peg-in to the retired v1 hatch address, confirmed outside
        // the window.
        let recipient = AccountId::from_bytes([7; 32]);
        let intent = [8; 32];
        let refund = xonly(22);
        let hatch_spk = super::super::hatch::hatch_script_pubkey(&vault, &refund).unwrap();
        let commitment = deposit_intent_commitment(&intent, &recipient);
        let peg_in = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![],
            output: vec![
                TxOut {
                    value: Amount::from_sat(50_000),
                    script_pubkey: hatch_spk.clone(),
                },
                TxOut {
                    value: Amount::ZERO,
                    script_pubkey: ScriptBuf::new_op_return(
                        PushBytesBuf::try_from(commitment.to_vec()).unwrap(),
                    ),
                },
            ],
        };
        time += 1;
        let peg_hash = mine_tx(&mut state, prev, time, &peg_in);
        let peg_height = BitcoinLightClient::header(&state, &peg_hash)
            .unwrap()
            .unwrap()
            .height;
        assert!(peg_height > retired_at + VAULT_RETIREMENT_GRACE_BLOCKS);

        let sweep = sign_hatch_key_path(
            21,
            refund,
            144,
            peg_in.compute_txid(),
            hatch_spk,
            50_000,
            49_000,
            ScriptBuf::from_bytes(vault.script_pubkey.clone()),
        );
        time += 1;
        let sweep_hash = mine_tx(
            &mut state,
            bitcoin::BlockHash::from_byte_array(peg_hash),
            time,
            &sweep,
        );
        let proof = BtcDepositProof {
            network: BitcoinNetwork::Regtest,
            vault_version: 1,
            block_hash: peg_hash,
            tx_index: 0,
            merkle_branch: vec![],
            raw_transaction: serialize(&peg_in),
            vout: 0,
            deposit_intent: intent,
            recipient,
            refund_xonly: refund,
            sweep_block_hash: sweep_hash,
            sweep_tx_index: 0,
            sweep_merkle_branch: vec![],
            sweep_raw_transaction: serialize(&sweep),
            sweep_vin: 0,
            coinbase_raw_transaction: vec![],
            coinbase_merkle_branch: vec![],
        };
        let err = claim_deposit(&mut state, &proof, 4).unwrap_err();
        assert!(
            err.to_string().contains("grace window"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn hatch_claim_still_mints_after_vault_rotation() {
        let secp = bitcoin::secp256k1::Secp256k1::new();
        let sk = bitcoin::secp256k1::SecretKey::from_slice(&[21u8; 32]).unwrap();
        let key = bitcoin::secp256k1::Keypair::from_secret_key(&secp, &sk)
            .x_only_public_key()
            .0
            .serialize();
        let mut state = StateTree::new();
        BitcoinLightClient::initialize(
            &mut state,
            super::super::BitcoinLightClientConfig {
                network: BitcoinNetwork::Regtest,
                confirmation_depth: 1,
                max_reorg_depth: 5,
                checkpoint: None,
            },
        )
        .unwrap();
        let vault = BitcoinVaultDescriptor {
            version: 1,
            network: BitcoinNetwork::Regtest,
            script_pubkey: super::super::hatch::pooled_key_path_script_pubkey(&key)
                .unwrap()
                .to_bytes(),
            max_deposit_sats: 1_000_000,
            coordinator: AccountId::from_bytes([3; 32]),
            taproot_output_key: key,
            signer_threshold: 2,
            signer_count: 3,
            reclaim_csv_delta: 144,
            max_hatch_sweep_fee_sats: 1_000,
        };
        set_active_vault(&mut state, &vault).unwrap();
        let canonical = CanonicalAssetRegistry::register_canonical_asset(
            &mut state,
            "oBTC",
            8,
            crate::risk::RiskTier::Tier1,
        )
        .unwrap();
        CanonicalAssetRegistry::map_external_asset(
            &mut state,
            ExternalAsset::Native(ExternalChain::Bitcoin),
            canonical.id,
            8,
            crate::risk::RiskConfig::tier1_stablecoin(),
        )
        .unwrap();
        set_bridge_controls(
            &mut state,
            &BitcoinBridgeControls {
                authority: AccountId::from_bytes([4; 32]),
                deposit_paused: false,
                withdraw_requests_paused: false,
                signing_paused: false,
                tvl_cap_sats: 1_000_000,
            },
        )
        .unwrap();

        let recipient = AccountId::from_bytes([7; 32]);
        let intent = [8; 32];
        let refund = xonly(22);
        let hatch_spk = super::super::hatch::hatch_script_pubkey(&vault, &refund).unwrap();
        let commitment = deposit_intent_commitment(&intent, &recipient);
        let peg_in = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![],
            output: vec![
                TxOut {
                    value: Amount::from_sat(50_000),
                    script_pubkey: hatch_spk.clone(),
                },
                TxOut {
                    value: Amount::ZERO,
                    script_pubkey: ScriptBuf::new_op_return(
                        PushBytesBuf::try_from(commitment.to_vec()).unwrap(),
                    ),
                },
            ],
        };
        let genesis = bitcoin::constants::genesis_block(bitcoin::Network::Regtest).header;
        let peg_hash = mine_tx(&mut state, genesis.block_hash(), genesis.time + 1, &peg_in);
        let sweep = sign_hatch_key_path(
            21,
            refund,
            144,
            peg_in.compute_txid(),
            hatch_spk,
            50_000,
            49_000,
            ScriptBuf::from_bytes(vault.script_pubkey.clone()),
        );
        let sweep_hash = mine_tx(
            &mut state,
            bitcoin::BlockHash::from_byte_array(peg_hash),
            genesis.time + 2,
            &sweep,
        );

        let mut vault_v2 = vault.clone();
        vault_v2.version = 2;
        set_active_vault(&mut state, &vault_v2).unwrap();
        assert_eq!(active_vault(&state).unwrap().unwrap().version, 2);

        let proof = BtcDepositProof {
            network: BitcoinNetwork::Regtest,
            vault_version: 1,
            block_hash: peg_hash,
            tx_index: 0,
            merkle_branch: vec![],
            raw_transaction: serialize(&peg_in),
            vout: 0,
            deposit_intent: intent,
            recipient,
            refund_xonly: refund,
            sweep_block_hash: sweep_hash,
            sweep_tx_index: 0,
            sweep_merkle_branch: vec![],
            sweep_raw_transaction: serialize(&sweep),
            sweep_vin: 0,
            coinbase_raw_transaction: vec![],
            coinbase_merkle_branch: vec![],
        };
        let receipt = claim_deposit(&mut state, &proof, 4).unwrap();
        assert_eq!(receipt.amount_sats, 49_000);
        assert_eq!(receipt.vault_version, 1);
    }

    #[test]
    fn hatch_sweep_with_two_inputs_cannot_mint_once_per_hatch() {
        use bitcoin::{OutPoint, Sequence, TxIn, Witness};

        let secp = bitcoin::secp256k1::Secp256k1::new();
        let sk = bitcoin::secp256k1::SecretKey::from_slice(&[21u8; 32]).unwrap();
        let key = bitcoin::secp256k1::Keypair::from_secret_key(&secp, &sk)
            .x_only_public_key()
            .0
            .serialize();
        let mut state = StateTree::new();
        BitcoinLightClient::initialize(
            &mut state,
            super::super::BitcoinLightClientConfig {
                network: BitcoinNetwork::Regtest,
                confirmation_depth: 1,
                max_reorg_depth: 5,
                checkpoint: None,
            },
        )
        .unwrap();
        let vault = BitcoinVaultDescriptor {
            version: 1,
            network: BitcoinNetwork::Regtest,
            script_pubkey: super::super::hatch::pooled_key_path_script_pubkey(&key)
                .unwrap()
                .to_bytes(),
            max_deposit_sats: 1_000_000,
            coordinator: AccountId::from_bytes([3; 32]),
            taproot_output_key: key,
            signer_threshold: 2,
            signer_count: 3,
            reclaim_csv_delta: 144,
            max_hatch_sweep_fee_sats: 1_000,
        };
        set_active_vault(&mut state, &vault).unwrap();
        let canonical = CanonicalAssetRegistry::register_canonical_asset(
            &mut state,
            "oBTC",
            8,
            crate::risk::RiskTier::Tier1,
        )
        .unwrap();
        CanonicalAssetRegistry::map_external_asset(
            &mut state,
            ExternalAsset::Native(ExternalChain::Bitcoin),
            canonical.id,
            8,
            crate::risk::RiskConfig::tier1_stablecoin(),
        )
        .unwrap();
        set_bridge_controls(
            &mut state,
            &BitcoinBridgeControls {
                authority: AccountId::from_bytes([4; 32]),
                deposit_paused: false,
                withdraw_requests_paused: false,
                signing_paused: false,
                tvl_cap_sats: 1_000_000,
            },
        )
        .unwrap();

        let recipient = AccountId::from_bytes([7; 32]);
        let refund_a = xonly(22);
        let refund_b = xonly(23);
        let hatch_a = super::super::hatch::hatch_script_pubkey(&vault, &refund_a).unwrap();
        let hatch_b = super::super::hatch::hatch_script_pubkey(&vault, &refund_b).unwrap();
        let commitment = deposit_intent_commitment(&[8; 32], &recipient);
        let peg_a = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![],
            output: vec![
                TxOut {
                    value: Amount::from_sat(50_000),
                    script_pubkey: hatch_a,
                },
                TxOut {
                    value: Amount::ZERO,
                    script_pubkey: ScriptBuf::new_op_return(
                        PushBytesBuf::try_from(commitment.to_vec()).unwrap(),
                    ),
                },
            ],
        };
        let peg_b = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![],
            output: vec![
                TxOut {
                    value: Amount::from_sat(50_000),
                    script_pubkey: hatch_b,
                },
                TxOut {
                    value: Amount::ZERO,
                    script_pubkey: ScriptBuf::new_op_return(
                        PushBytesBuf::try_from(commitment.to_vec()).unwrap(),
                    ),
                },
            ],
        };
        let genesis = bitcoin::constants::genesis_block(bitcoin::Network::Regtest).header;
        let hash_a = mine_tx(&mut state, genesis.block_hash(), genesis.time + 1, &peg_a);
        let hash_b = mine_tx(
            &mut state,
            bitcoin::BlockHash::from_byte_array(hash_a),
            genesis.time + 2,
            &peg_b,
        );
        let pooled = ScriptBuf::from_bytes(vault.script_pubkey.clone());
        let batched = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![
                TxIn {
                    previous_output: OutPoint {
                        txid: peg_a.compute_txid(),
                        vout: 0,
                    },
                    script_sig: ScriptBuf::new(),
                    sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                    witness: Witness::from_slice(&[&[1u8; 64][..]]),
                },
                TxIn {
                    previous_output: OutPoint {
                        txid: peg_b.compute_txid(),
                        vout: 0,
                    },
                    script_sig: ScriptBuf::new(),
                    sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                    witness: Witness::from_slice(&[&[1u8; 64][..]]),
                },
            ],
            output: vec![TxOut {
                value: Amount::from_sat(99_000),
                script_pubkey: pooled,
            }],
        };
        let sweep_hash = mine_tx(
            &mut state,
            bitcoin::BlockHash::from_byte_array(hash_b),
            genesis.time + 3,
            &batched,
        );
        let proof = BtcDepositProof {
            network: BitcoinNetwork::Regtest,
            vault_version: 1,
            block_hash: hash_a,
            tx_index: 0,
            merkle_branch: vec![],
            raw_transaction: serialize(&peg_a),
            vout: 0,
            deposit_intent: [8; 32],
            recipient,
            refund_xonly: refund_a,
            sweep_block_hash: sweep_hash,
            sweep_tx_index: 0,
            sweep_merkle_branch: vec![],
            sweep_raw_transaction: serialize(&batched),
            sweep_vin: 0,
            coinbase_raw_transaction: vec![],
            coinbase_merkle_branch: vec![],
        };
        assert!(claim_deposit(&mut state, &proof, 4).is_err());
        let mut proof_b = proof;
        proof_b.block_hash = hash_b;
        proof_b.raw_transaction = serialize(&peg_b);
        proof_b.refund_xonly = refund_b;
        proof_b.sweep_vin = 1;
        assert!(claim_deposit(&mut state, &proof_b, 4).is_err());
    }
}
