//! UTXO state management for BVM.
//!
//! Maps Bitcoin's UTXO model onto ACE's account-based StateTree by storing
//! UTXO sets in account storage slots. Each account's UTXOs are tracked as
//! storage entries keyed by `outpoint_hash` (SHA-256 of txid || vout).
//!
//! ## Storage layout
//!
//! For a given ACE `AccountId`:
//! - Storage slot `SHA-256("utxo:" || txid || vout)` → header:
//!   `[value:8 LE][live:1][script_len:4 LE][reserved:19]`
//! - Storage slot `SHA-256("utxo_script:" || txid || vout || chunk_idx)` →
//!   `script_pubkey` chunk (32 bytes per chunk)
//! - Storage slot `SHA-256("utxo_count")` → number of live UTXOs
//! - Storage slot `SHA-256("utxo_asset_balance:" || asset)` → total value of the
//!   owner's live UTXOs of that asset (all-zero asset for native ACE); maintained
//!   under the 2026-11-20 rules
//! - Global registry account slot `SHA-256("utxo:" || txid || vout)` → owner
//!
//! The global outpoint registry makes UTXO-creating transactions global writes
//! until the scheduler supports storage-slot-level conflict detection.

use ace_engine::receipt::StateChange;
use ace_model::account::{Account, AccountId};
use ace_model::state_tree::StateTree;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// A Bitcoin-style unspent transaction output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Utxo {
    /// Transaction hash that created this output.
    pub txid: [u8; 32],
    /// Output index within the transaction.
    pub vout: u32,
    /// Value in satoshis.
    pub value: u64,
    /// Locking script (scriptPubKey).
    pub script_pubkey: Vec<u8>,
    /// None for native ACE; otherwise the canonical represented asset id.
    pub asset: Option<[u8; 32]>,
}

impl Utxo {
    /// Compute the outpoint hash: SHA-256(txid || vout_le).
    pub fn outpoint_hash(&self) -> [u8; 32] {
        compute_outpoint_hash(&self.txid, self.vout)
    }

    /// Serialize to bytes: txid(32) || vout(4 LE) || value(8 LE) || script_len(4 LE) || script.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(48 + self.script_pubkey.len());
        buf.extend_from_slice(&self.txid);
        buf.extend_from_slice(&self.vout.to_le_bytes());
        buf.extend_from_slice(&self.value.to_le_bytes());
        buf.extend_from_slice(&(self.script_pubkey.len() as u32).to_le_bytes());
        buf.extend_from_slice(&self.script_pubkey);
        if let Some(asset) = self.asset {
            buf.push(1);
            buf.extend_from_slice(&asset);
        }
        buf
    }

    /// Deserialize from bytes.
    pub fn from_bytes(data: &[u8]) -> Option<Self> {
        if data.len() < 48 {
            return None;
        }
        let mut txid = [0u8; 32];
        txid.copy_from_slice(&data[..32]);
        let vout = u32::from_le_bytes([data[32], data[33], data[34], data[35]]);
        let value = u64::from_le_bytes(data[36..44].try_into().ok()?);
        let script_len = u32::from_le_bytes(data[44..48].try_into().ok()?) as usize;
        if data.len() < 48 + script_len {
            return None;
        }
        let script_pubkey = data[48..48 + script_len].to_vec();
        let asset_offset = 48 + script_len;
        let asset = match data.get(asset_offset) {
            None | Some(0) => None,
            Some(1) if data.len() >= asset_offset + 33 => {
                Some(data[asset_offset + 1..asset_offset + 33].try_into().ok()?)
            }
            _ => return None,
        };
        Some(Self {
            txid,
            vout,
            value,
            script_pubkey,
            asset,
        })
    }
}

/// Compute outpoint hash from txid and vout.
pub fn compute_outpoint_hash(txid: &[u8; 32], vout: u32) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"utxo:");
    hasher.update(txid);
    hasher.update(vout.to_le_bytes());
    let result = hasher.finalize();
    let mut hash = [0u8; 32];
    hash.copy_from_slice(&result);
    hash
}

/// Storage slot key for a `script_pubkey` chunk.
fn utxo_script_slot(txid: &[u8; 32], vout: u32, chunk_idx: u32) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"utxo_script:");
    hasher.update(txid);
    hasher.update(vout.to_le_bytes());
    hasher.update(chunk_idx.to_le_bytes());
    let result = hasher.finalize();
    let mut hash = [0u8; 32];
    hash.copy_from_slice(&result);
    hash
}

fn utxo_asset_slot(txid: &[u8; 32], vout: u32) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"utxo_asset:");
    hasher.update(txid);
    hasher.update(vout.to_le_bytes());
    hasher.finalize().into()
}

/// Storage slot key for UTXO count.
fn utxo_count_slot() -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"utxo_count");
    let result = hasher.finalize();
    let mut hash = [0u8; 32];
    hash.copy_from_slice(&result);
    hash
}

/// Storage slot for the owner's live UTXO total of `asset` (`None` is native ACE; canonical
/// asset ids are never zero, so the all-zero key cannot collide).
fn utxo_asset_balance_slot(asset: Option<[u8; 32]>) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"utxo_asset_balance:");
    hasher.update(asset.unwrap_or([0u8; 32]));
    hasher.finalize().into()
}

fn utxo_sequence_slot() -> [u8; 32] {
    Sha256::digest(b"utxo_sequence").into()
}

fn utxo_index_txid_slot(index: u64) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"utxo_index_txid:");
    hasher.update(index.to_le_bytes());
    hasher.finalize().into()
}

fn utxo_index_meta_slot(index: u64) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"utxo_index_meta:");
    hasher.update(index.to_le_bytes());
    hasher.finalize().into()
}

fn utxo_outpoint_index_slot(txid: &[u8; 32], vout: u32) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"utxo_outpoint_index:");
    hasher.update(txid);
    hasher.update(vout.to_le_bytes());
    hasher.finalize().into()
}

/// Synthetic account whose storage makes outpoint identity global rather than
/// per owner. Registry entries are never deleted: a spent Bitcoin outpoint can
/// never become valid again.
fn utxo_registry_account() -> AccountId {
    let mut hasher = Sha256::new();
    hasher.update(b"ace:bvm:utxo-registry:v1");
    let mut id = [0u8; 32];
    id.copy_from_slice(&hasher.finalize());
    AccountId::from_bytes(id)
}

/// UTXO state manager — reads and writes UTXOs via ACE StateTree storage.
pub struct UtxoState;

impl UtxoState {
    fn script_registration_slot(script: &[u8]) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(b"ace:bvm:verified-script:v1:");
        hasher.update(script);
        hasher.finalize().into()
    }

    pub fn script_registered(state: &StateTree, script: &[u8]) -> bool {
        state.get_storage(&utxo_registry_account(), &Self::script_registration_slot(script)) == [1; 32]
    }

    pub(crate) fn record_script_registration(state: &mut StateTree, script: &[u8]) -> Vec<StateChange> {
        let registry = utxo_registry_account();
        let slot = Self::script_registration_slot(script);
        let old_value = state.get_storage(&registry, &slot);
        if old_value == [1; 32] {
            return vec![];
        }
        let mut changes = Vec::new();
        if state.get(&registry).is_none() {
            state.insert(Account::new(registry));
            changes.push(StateChange::AccountCreated { account: registry });
        }
        state.set_storage(&registry, slot, [1; 32]);
        changes.push(StateChange::StorageChange { account: registry, slot, old_value, new_value: [1; 32] });
        changes
    }

    /// Load a full UTXO, including its `script_pubkey`, from account storage.
    pub fn get_utxo(
        state: &StateTree,
        owner: &AccountId,
        txid: &[u8; 32],
        vout: u32,
    ) -> Option<Utxo> {
        let header_slot = compute_outpoint_hash(txid, vout);
        let header = state.get_storage(owner, &header_slot);
        if header[8] != 0x01 {
            return None;
        }

        let value = u64::from_le_bytes(header[..8].try_into().unwrap());
        let script_len = u32::from_le_bytes(header[9..13].try_into().unwrap()) as usize;
        let mut script_pubkey = Vec::with_capacity(script_len);

        for chunk_idx in 0..script_len.div_ceil(32) {
            let slot = utxo_script_slot(txid, vout, chunk_idx as u32);
            let chunk = state.get_storage(owner, &slot);
            let remaining = script_len - script_pubkey.len();
            let take = remaining.min(32);
            script_pubkey.extend_from_slice(&chunk[..take]);
        }

        Some(Utxo {
            txid: *txid,
            vout,
            value,
            script_pubkey,
            asset: {
                let stored = state.get_storage(owner, &utxo_asset_slot(txid, vout));
                (stored != [0u8; 32]).then_some(stored)
            },
        })
    }

    /// Add a UTXO to an account's UTXO set. `rules_2026_11_20`
    /// (`ace_runtime::config::rules_2026_11_20_active`) maintains the per-asset balance counter.
    pub fn add_utxo(
        state: &mut StateTree,
        owner: &AccountId,
        utxo: &Utxo,
        rules_2026_11_20: bool,
    ) -> Result<Vec<StateChange>, String> {
        if utxo.asset == Some([0u8; 32]) {
            return Err("canonical UTXO asset id cannot be zero".into());
        }
        // An archived account keeps only its stub; inserting a fresh account would discard the archived state.
        if state.is_stubbed(owner) {
            return Err(format!("UTXO owner {} is archived", hex::encode(owner.0)));
        }
        let header_slot = utxo.outpoint_hash();
        let registry = utxo_registry_account();
        if state
            .get_account_storage(&registry)
            .is_some_and(|storage| storage.contains_key(&header_slot))
        {
            return Err(format!(
                "UTXO outpoint already registered: {}:{}",
                hex::encode(utxo.txid),
                utxo.vout
            ));
        }
        let script_len = u32::try_from(utxo.script_pubkey.len())
            .map_err(|_| "UTXO script_pubkey exceeds u32 length".to_string())?;
        let old_count_val = state.get_storage(owner, &utxo_count_slot());
        let old_count = u64::from_le_bytes(old_count_val[..8].try_into().unwrap());
        let new_count = old_count
            .checked_add(1)
            .ok_or_else(|| "UTXO count overflow".to_string())?;
        let asset_balance_slot = utxo_asset_balance_slot(utxo.asset);
        let old_asset_balance_val = state.get_storage(owner, &asset_balance_slot);
        let new_asset_balance = if rules_2026_11_20 {
            let old = u64::from_le_bytes(old_asset_balance_val[..8].try_into().unwrap());
            Some(old.checked_add(utxo.value).ok_or_else(|| "UTXO asset balance overflow".to_string())?)
        } else {
            None
        };
        let old_balance = state.get(owner).map(|account| account.balance).unwrap_or(0);
        let new_balance = if utxo.asset.is_none() {
            old_balance
                .checked_add(utxo.value)
                .ok_or_else(|| format!("balance overflow: {old_balance} + {}", utxo.value))?
        } else {
            old_balance
        };
        let sequence_slot = utxo_sequence_slot();
        let old_sequence_value = state.get_storage(owner, &sequence_slot);
        let sequence = u64::from_le_bytes(old_sequence_value[..8].try_into().unwrap());
        let next_sequence = sequence
            .checked_add(1)
            .ok_or_else(|| "UTXO sequence overflow".to_string())?;

        let mut changes = Vec::new();

        // Ensure the account exists
        if state.get(owner).is_none() {
            state.insert(Account::new(*owner));
            changes.push(StateChange::AccountCreated { account: *owner });
        }
        if state.get(&registry).is_none() {
            state.insert(Account::new(registry));
            changes.push(StateChange::AccountCreated { account: registry });
        }

        let old_registry_value = state.get_storage(&registry, &header_slot);
        state.set_storage(&registry, header_slot, owner.0);
        changes.push(StateChange::StorageChange {
            account: registry,
            slot: header_slot,
            old_value: old_registry_value,
            new_value: owner.0,
        });

        let txid_slot = utxo_index_txid_slot(sequence);
        let old_txid = state.get_storage(owner, &txid_slot);
        state.set_storage(owner, txid_slot, utxo.txid);
        changes.push(StateChange::StorageChange {
            account: *owner,
            slot: txid_slot,
            old_value: old_txid,
            new_value: utxo.txid,
        });
        let meta_slot = utxo_index_meta_slot(sequence);
        let old_meta = state.get_storage(owner, &meta_slot);
        let mut meta = [0u8; 32];
        meta[..4].copy_from_slice(&utxo.vout.to_le_bytes());
        meta[4] = 1;
        state.set_storage(owner, meta_slot, meta);
        changes.push(StateChange::StorageChange {
            account: *owner,
            slot: meta_slot,
            old_value: old_meta,
            new_value: meta,
        });
        let lookup_slot = utxo_outpoint_index_slot(&utxo.txid, utxo.vout);
        let old_lookup = state.get_storage(owner, &lookup_slot);
        let mut lookup = [0u8; 32];
        lookup[..8].copy_from_slice(&next_sequence.to_le_bytes());
        state.set_storage(owner, lookup_slot, lookup);
        changes.push(StateChange::StorageChange {
            account: *owner,
            slot: lookup_slot,
            old_value: old_lookup,
            new_value: lookup,
        });
        let mut next_sequence_value = [0u8; 32];
        next_sequence_value[..8].copy_from_slice(&next_sequence.to_le_bytes());
        state.set_storage(owner, sequence_slot, next_sequence_value);
        changes.push(StateChange::StorageChange {
            account: *owner,
            slot: sequence_slot,
            old_value: old_sequence_value,
            new_value: next_sequence_value,
        });

        // Header slot stores value + live flag + script length.
        let mut header_value = [0u8; 32];
        header_value[..8].copy_from_slice(&utxo.value.to_le_bytes());
        header_value[8] = 0x01;
        header_value[9..13].copy_from_slice(&script_len.to_le_bytes());

        let old_header = state.get_storage(owner, &header_slot);
        state.set_storage(owner, header_slot, header_value);
        changes.push(StateChange::StorageChange {
            account: *owner,
            slot: header_slot,
            old_value: old_header,
            new_value: header_value,
        });

        // Store the locking script in fixed-width 32-byte chunks.
        for (chunk_idx, chunk) in utxo.script_pubkey.chunks(32).enumerate() {
            let slot = utxo_script_slot(&utxo.txid, utxo.vout, chunk_idx as u32);
            let old_value = state.get_storage(owner, &slot);
            let mut chunk_value = [0u8; 32];
            chunk_value[..chunk.len()].copy_from_slice(chunk);
            state.set_storage(owner, slot, chunk_value);
            changes.push(StateChange::StorageChange {
                account: *owner,
                slot,
                old_value,
                new_value: chunk_value,
            });
        }
        if let Some(asset) = utxo.asset {
            let slot = utxo_asset_slot(&utxo.txid, utxo.vout);
            let old_value = state.get_storage(owner, &slot);
            state.set_storage(owner, slot, asset);
            changes.push(StateChange::StorageChange {
                account: *owner,
                slot,
                old_value,
                new_value: asset,
            });
        }

        // Increment UTXO count
        let count_slot = utxo_count_slot();
        let mut new_count_val = [0u8; 32];
        new_count_val[..8].copy_from_slice(&new_count.to_le_bytes());
        state.set_storage(owner, count_slot, new_count_val);
        changes.push(StateChange::StorageChange {
            account: *owner,
            slot: count_slot,
            old_value: old_count_val,
            new_value: new_count_val,
        });

        if let Some(new_asset_balance) = new_asset_balance {
            let mut new_asset_balance_val = [0u8; 32];
            new_asset_balance_val[..8].copy_from_slice(&new_asset_balance.to_le_bytes());
            state.set_storage(owner, asset_balance_slot, new_asset_balance_val);
            changes.push(StateChange::StorageChange {
                account: *owner,
                slot: asset_balance_slot,
                old_value: old_asset_balance_val,
                new_value: new_asset_balance_val,
            });
        }

        if utxo.asset.is_none() {
            let acct = state.get_mut(owner).expect("owner exists");
            acct.balance = new_balance;
            changes.push(StateChange::BalanceChange {
                account: *owner,
                old: old_balance,
                new: acct.balance,
            });
        }

        Ok(changes)
    }

    /// Spend (remove) a UTXO from an account's UTXO set.
    ///
    /// Returns the UTXO value if found, or None if the UTXO doesn't exist.
    /// `rules_2026_11_20` maintains the per-asset balance counter, as in [`Self::add_utxo`].
    pub fn spend_utxo(
        state: &mut StateTree,
        owner: &AccountId,
        txid: &[u8; 32],
        vout: u32,
        rules_2026_11_20: bool,
    ) -> Option<(Utxo, Vec<StateChange>)> {
        let utxo = Self::get_utxo(state, owner, txid, vout)?;
        let slot = compute_outpoint_hash(txid, vout);
        let registry = utxo_registry_account();
        let registered_owner = state.get_storage(&registry, &slot);
        if registered_owner != owner.0 {
            return None;
        }
        let stored = state.get_storage(owner, &slot);
        let count_slot = utxo_count_slot();
        let old_count_val = state.get_storage(owner, &count_slot);
        let old_count = u64::from_le_bytes(old_count_val[..8].try_into().unwrap());
        let old_balance = state.get(owner)?.balance;
        let new_count = old_count.checked_sub(1)?;
        let asset_balance_slot = utxo_asset_balance_slot(utxo.asset);
        let old_asset_balance_val = state.get_storage(owner, &asset_balance_slot);
        let new_asset_balance = if rules_2026_11_20 {
            Some(u64::from_le_bytes(old_asset_balance_val[..8].try_into().unwrap()).checked_sub(utxo.value)?)
        } else {
            None
        };
        let new_balance = if utxo.asset.is_none() {
            old_balance.checked_sub(utxo.value)?
        } else {
            old_balance
        };
        let mut changes = Vec::new();
        let zeroed = [0u8; 32];

        let lookup = state.get_storage(owner, &utxo_outpoint_index_slot(txid, vout));
        let encoded_index = u64::from_le_bytes(lookup[..8].try_into().ok()?);
        if encoded_index == 0 {
            return None;
        }
        let meta_slot = utxo_index_meta_slot(encoded_index - 1);
        let old_meta = state.get_storage(owner, &meta_slot);
        let mut spent_meta = old_meta;
        spent_meta[4] = 0;
        state.set_storage(owner, meta_slot, spent_meta);
        changes.push(StateChange::StorageChange {
            account: *owner,
            slot: meta_slot,
            old_value: old_meta,
            new_value: spent_meta,
        });

        // Zero out the storage slot (mark as spent)
        state.set_storage(owner, slot, zeroed);
        changes.push(StateChange::StorageChange {
            account: *owner,
            slot,
            old_value: stored,
            new_value: zeroed,
        });

        // Zero out all script chunks belonging to the UTXO.
        for chunk_idx in 0..utxo.script_pubkey.len().div_ceil(32) {
            let chunk_slot = utxo_script_slot(txid, vout, chunk_idx as u32);
            let chunk_exists = state
                .get_account_storage(owner)
                .is_some_and(|storage| storage.contains_key(&chunk_slot));
            if !chunk_exists {
                continue;
            }
            let old_value = state.get_storage(owner, &chunk_slot);
            state.set_storage(owner, chunk_slot, zeroed);
            changes.push(StateChange::StorageChange {
                account: *owner,
                slot: chunk_slot,
                old_value,
                new_value: zeroed,
            });
        }
        if utxo.asset.is_some() {
            let asset_slot = utxo_asset_slot(txid, vout);
            let old_value = state.get_storage(owner, &asset_slot);
            state.set_storage(owner, asset_slot, zeroed);
            changes.push(StateChange::StorageChange {
                account: *owner,
                slot: asset_slot,
                old_value,
                new_value: zeroed,
            });
        }

        // Decrement UTXO count
        let mut new_count_val = [0u8; 32];
        new_count_val[..8].copy_from_slice(&new_count.to_le_bytes());
        state.set_storage(owner, count_slot, new_count_val);
        changes.push(StateChange::StorageChange {
            account: *owner,
            slot: count_slot,
            old_value: old_count_val,
            new_value: new_count_val,
        });

        if let Some(new_asset_balance) = new_asset_balance {
            let mut new_asset_balance_val = [0u8; 32];
            new_asset_balance_val[..8].copy_from_slice(&new_asset_balance.to_le_bytes());
            state.set_storage(owner, asset_balance_slot, new_asset_balance_val);
            changes.push(StateChange::StorageChange {
                account: *owner,
                slot: asset_balance_slot,
                old_value: old_asset_balance_val,
                new_value: new_asset_balance_val,
            });
        }

        if utxo.asset.is_none() {
            let acct = state.get_mut(owner)?;
            acct.balance = new_balance;
            changes.push(StateChange::BalanceChange {
                account: *owner,
                old: old_balance,
                new: acct.balance,
            });
        }

        Some((utxo, changes))
    }

    /// Check if a UTXO exists and is unspent.
    /// Owner recorded for an outpoint in the global registry, if any.
    pub fn registered_owner(state: &StateTree, txid: &[u8; 32], vout: u32) -> Option<AccountId> {
        let owner = state.get_storage(&utxo_registry_account(), &compute_outpoint_hash(txid, vout));
        if owner == [0u8; 32] {
            return None;
        }
        Some(AccountId::from_bytes(owner))
    }

    pub fn is_unspent(state: &StateTree, owner: &AccountId, txid: &[u8; 32], vout: u32) -> bool {
        let slot = compute_outpoint_hash(txid, vout);
        let stored = state.get_storage(owner, &slot);
        stored[8] == 0x01
    }

    /// Get the total UTXO count for an account.
    pub fn utxo_count(state: &StateTree, owner: &AccountId) -> u64 {
        let count_slot = utxo_count_slot();
        let val = state.get_storage(owner, &count_slot);
        u64::from_le_bytes(val[..8].try_into().unwrap())
    }

    /// Total value of the owner's live UTXOs of `asset` (`None` is native ACE), read from the
    /// counter maintained under the 2026-11-20 rules. Chains whose BVM history predates those
    /// rules have no BVM outputs: the testnet genesis enables only the native and EVM surfaces.
    pub fn asset_balance(state: &StateTree, owner: &AccountId, asset: Option<[u8; 32]>) -> u64 {
        let val = state.get_storage(owner, &utxo_asset_balance_slot(asset));
        u64::from_le_bytes(val[..8].try_into().unwrap())
    }

    /// Enumerate live UTXOs for wallet/RPC use. Synthetic asset tags remain
    /// explicit so callers cannot confuse these with Bitcoin-network UTXOs.
    pub fn list_utxos(state: &StateTree, owner: &AccountId) -> Vec<Utxo> {
        Self::list_utxos_page(state, owner, 0, u64::MAX).0
    }

    /// Live UTXOs among the owner's output index entries `start..start + limit` (in creation
    /// order), and the index to continue from, or `None` after the last entry. Spent entries
    /// count toward `limit`, so the work per page is bounded and a page may hold fewer than
    /// `limit` outputs.
    pub fn list_utxos_page(
        state: &StateTree,
        owner: &AccountId,
        start: u64,
        limit: u64,
    ) -> (Vec<Utxo>, Option<u64>) {
        let sequence_value = state.get_storage(owner, &utxo_sequence_slot());
        let sequence = u64::from_le_bytes(sequence_value[..8].try_into().unwrap());
        let end = start.saturating_add(limit).min(sequence);
        let utxos = (start.min(end)..end)
            .filter_map(|index| {
                let meta = state.get_storage(owner, &utxo_index_meta_slot(index));
                if meta[4] != 1 {
                    return None;
                }
                let txid = state.get_storage(owner, &utxo_index_txid_slot(index));
                let vout = u32::from_le_bytes(meta[..4].try_into().ok()?);
                Self::get_utxo(state, owner, &txid, vout)
            })
            .collect();
        (utxos, (end < sequence).then_some(end))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_utxo() -> Utxo {
        Utxo {
            txid: [0xAA; 32],
            vout: 0,
            value: 100_000,
            script_pubkey: vec![0x76, 0xa9], // OP_DUP OP_HASH160 (truncated)
            asset: None,
        }
    }

    #[test]
    fn test_utxo_serialization() {
        let utxo = test_utxo();
        let bytes = utxo.to_bytes();
        let decoded = Utxo::from_bytes(&bytes).unwrap();
        assert_eq!(utxo, decoded);
    }

    #[test]
    fn test_add_and_spend_utxo() {
        let mut state = StateTree::new();
        let owner = AccountId::from_bytes([0x01; 32]);

        let utxo = test_utxo();
        let changes = UtxoState::add_utxo(&mut state, &owner, &utxo, true).unwrap();
        assert!(!changes.is_empty());
        assert!(UtxoState::is_unspent(&state, &owner, &utxo.txid, utxo.vout));
        assert_eq!(UtxoState::utxo_count(&state, &owner), 1);
        assert_eq!(state.get(&owner).unwrap().balance, 100_000);
        assert_eq!(
            UtxoState::get_utxo(&state, &owner, &utxo.txid, utxo.vout),
            Some(utxo.clone())
        );
        assert_eq!(UtxoState::list_utxos(&state, &owner), vec![utxo.clone()]);

        // Spend it
        let (spent_utxo, spend_changes) =
            UtxoState::spend_utxo(&mut state, &owner, &utxo.txid, utxo.vout, true).unwrap();
        assert_eq!(spent_utxo, utxo);
        assert!(!spend_changes.is_empty());
        assert!(!UtxoState::is_unspent(
            &state, &owner, &utxo.txid, utxo.vout
        ));
        assert_eq!(UtxoState::utxo_count(&state, &owner), 0);
        assert!(UtxoState::list_utxos(&state, &owner).is_empty());
        assert_eq!(state.get(&owner).unwrap().balance, 0);
    }

    #[test]
    fn test_double_spend_fails() {
        let mut state = StateTree::new();
        let owner = AccountId::from_bytes([0x01; 32]);

        let utxo = test_utxo();
        UtxoState::add_utxo(&mut state, &owner, &utxo, true).unwrap();
        UtxoState::spend_utxo(&mut state, &owner, &utxo.txid, utxo.vout, true).unwrap();

        // Second spend should fail
        assert!(UtxoState::spend_utxo(&mut state, &owner, &utxo.txid, utxo.vout, true).is_none());
    }

    #[test]
    fn canonical_asset_utxo_does_not_change_native_balance() {
        let mut state = StateTree::new();
        let owner = AccountId::from_bytes([0x01; 32]);
        state.insert(Account::with_balance(owner, 77));
        let mut utxo = test_utxo();
        utxo.asset = Some([9; 32]);

        UtxoState::add_utxo(&mut state, &owner, &utxo, true).unwrap();
        assert_eq!(state.get(&owner).unwrap().balance, 77);
        assert_eq!(
            UtxoState::get_utxo(&state, &owner, &utxo.txid, 0),
            Some(utxo.clone())
        );
        UtxoState::spend_utxo(&mut state, &owner, &utxo.txid, 0, true).unwrap();
        assert_eq!(state.get(&owner).unwrap().balance, 77);
    }

    #[test]
    fn duplicate_live_outpoint_is_rejected_without_changing_balance() {
        let mut state = StateTree::new();
        let owner = AccountId::from_bytes([0x01; 32]);
        let utxo = test_utxo();

        UtxoState::add_utxo(&mut state, &owner, &utxo, true).unwrap();
        let error = UtxoState::add_utxo(&mut state, &owner, &utxo, true)
            .expect_err("duplicate outpoint must fail");

        assert!(error.contains("already registered"));
        assert_eq!(UtxoState::utxo_count(&state, &owner), 1);
        assert_eq!(state.get(&owner).unwrap().balance, utxo.value);
    }

    #[test]
    fn outpoint_is_unique_across_owners() {
        let mut state = StateTree::new();
        let first_owner = AccountId::from_bytes([0x01; 32]);
        let second_owner = AccountId::from_bytes([0x02; 32]);
        let utxo = test_utxo();

        UtxoState::add_utxo(&mut state, &first_owner, &utxo, true).unwrap();
        assert!(UtxoState::add_utxo(&mut state, &second_owner, &utxo, true).is_err());

        assert_eq!(UtxoState::utxo_count(&state, &first_owner), 1);
        assert_eq!(UtxoState::utxo_count(&state, &second_owner), 0);
        assert!(state.get(&second_owner).is_none());
    }

    #[test]
    fn spent_outpoint_cannot_be_registered_again() {
        let mut state = StateTree::new();
        let owner = AccountId::from_bytes([0x01; 32]);
        let utxo = test_utxo();

        UtxoState::add_utxo(&mut state, &owner, &utxo, true).unwrap();
        UtxoState::spend_utxo(&mut state, &owner, &utxo.txid, utxo.vout, true).unwrap();

        assert!(UtxoState::add_utxo(&mut state, &owner, &utxo, true).is_err());
        assert_eq!(UtxoState::utxo_count(&state, &owner), 0);
        assert_eq!(state.get(&owner).unwrap().balance, 0);
    }
}
