//! Durable relayer checkpoint storage.
//!
//! Phase A uses a simple local JSON file. This is not a production database,
//! but it makes scan checkpoints and idempotency survive process restarts.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::Result;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ChainCheckpoint {
    pub last_scanned_block: u64,
    pub processed_deposits: HashSet<String>,
    #[serde(default)]
    pub last_tron_deposits_root: Option<String>,
    /// Next event sequence number to read from a vault's second event stream (Aptos reads
    /// `deposit_events` and `pooled_events` through separate cursors). Unused by other chains.
    #[serde(default)]
    pub pooled_cursor: u64,
    /// Pooled vault deposits ACE has not minted yet, keyed by deposit id (EVM and Tron vaults). They are driven every
    /// round apart from the scan, so one awaiting its mint does not hold the scan cursor.
    #[serde(default)]
    pub awaiting_mint: BTreeMap<String, crate::types::DepositEvent>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct EgressCheckpoint {
    pub last_checked_slot: u64,
    pub processed_withdrawals: HashSet<u64>,
    #[serde(default)]
    pub external_tx_hashes: HashMap<u64, String>,
    /// Signed EVM transaction bytes keyed by withdrawal id. Re-broadcasting
    /// the same bytes after a crash is idempotent because the hash is stable.
    #[serde(default)]
    pub external_raw_txs: HashMap<u64, String>,
}

/// The ACE chain and the destination vaults the egress section was written for. Withdrawal ids restart on a
/// new ACE chain, so egress state written for another chain or vault names other withdrawals.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EgressOwner {
    pub ace_chain_id: u64,
    pub vaults: BTreeMap<String, Option<String>>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RelayerCheckpoints {
    pub chains: HashMap<String, ChainCheckpoint>,
    pub egress: EgressCheckpoint,
    #[serde(default)]
    pub egress_owner: Option<EgressOwner>,
}

pub struct CheckpointStore {
    path: PathBuf,
    checkpoints: RelayerCheckpoints,
}

/// Every ingress task and the egress task hold their own `CheckpointStore` over the same file. Writes are
/// serialized here and re-read the file first, so a task only ever replaces its own section.
static WRITE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

impl CheckpointStore {
    pub fn load(path: impl Into<PathBuf>) -> Result<Self> {
        let path = path.into();
        let checkpoints = if Path::new(&path).exists() {
            let bytes = std::fs::read(&path)?;
            serde_json::from_slice(&bytes)?
        } else {
            RelayerCheckpoints::default()
        };
        Ok(Self { path, checkpoints })
    }

    pub fn chain(&self, chain: &str) -> ChainCheckpoint {
        self.checkpoints
            .chains
            .get(chain)
            .cloned()
            .unwrap_or_default()
    }

    pub fn egress(&self) -> EgressCheckpoint {
        self.checkpoints.egress.clone()
    }

    /// Keep the egress section only if it was written for `owner`; otherwise start it empty for `owner`.
    pub fn bind_egress(&mut self, owner: EgressOwner) -> Result<()> {
        let _guard = WRITE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        self.reload()?;
        if self.checkpoints.egress_owner.as_ref() == Some(&owner) {
            return Ok(());
        }
        tracing::warn!(
            "Egress checkpoint was written for {:?}, not {:?}; starting egress state empty",
            self.checkpoints.egress_owner,
            owner
        );
        self.checkpoints.egress = EgressCheckpoint::default();
        self.checkpoints.egress_owner = Some(owner);
        self.write_file()
    }

    pub fn set_chain(&mut self, chain: &str, checkpoint: ChainCheckpoint) -> Result<()> {
        let _guard = WRITE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        self.reload()?;
        self.checkpoints
            .chains
            .insert(chain.to_string(), checkpoint);
        self.write_file()
    }

    pub fn set_egress(&mut self, checkpoint: EgressCheckpoint) -> Result<()> {
        let _guard = WRITE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        self.reload()?;
        self.checkpoints.egress = checkpoint;
        self.write_file()
    }

    pub fn flush(&self) -> Result<()> {
        let _guard = WRITE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        self.write_file()
    }

    fn reload(&mut self) -> Result<()> {
        if Path::new(&self.path).exists() {
            let bytes = std::fs::read(&self.path)?;
            self.checkpoints = serde_json::from_slice(&bytes)?;
        }
        Ok(())
    }

    fn write_file(&self) -> Result<()> {
        if let Some(parent) = self.path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let bytes = serde_json::to_vec_pretty(&self.checkpoints)?;
        let temp_path = self
            .path
            .with_extension(format!("tmp.{}", std::process::id()));
        std::fs::write(&temp_path, bytes)?;
        std::fs::rename(temp_path, &self.path)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_path(name: &str) -> PathBuf {
        let unique = format!(
            "{}-{}-{}.json",
            name,
            std::process::id(),
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or_default()
        );
        std::env::temp_dir().join(unique)
    }

    #[test]
    fn checkpoint_store_survives_restart() {
        let path = temp_path("ace-defi-checkpoint");
        let mut first = CheckpointStore::load(&path).unwrap();
        let mut checkpoint = ChainCheckpoint {
            last_scanned_block: 123,
            processed_deposits: HashSet::new(),
            last_tron_deposits_root: None,
            pooled_cursor: 0,
            awaiting_mint: BTreeMap::new(),
        };
        checkpoint
            .processed_deposits
            .insert("deposit-1".to_string());
        first.set_chain("ethereum", checkpoint).unwrap();
        let mut egress = EgressCheckpoint::default();
        egress.external_tx_hashes.insert(7, "0xabc".into());
        egress.external_raw_txs.insert(7, "0xdeadbeef".into());
        first.set_egress(egress).unwrap();

        let restarted = CheckpointStore::load(&path).unwrap();
        let restored = restarted.chain("ethereum");
        assert_eq!(restored.last_scanned_block, 123);
        assert!(restored.processed_deposits.contains("deposit-1"));
        let restored_egress = restarted.egress();
        assert_eq!(restored_egress.external_tx_hashes.get(&7).unwrap(), "0xabc");
        assert_eq!(
            restored_egress.external_raw_txs.get(&7).unwrap(),
            "0xdeadbeef"
        );

        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn stores_over_one_file_keep_each_others_sections() {
        let path = temp_path("ace-defi-checkpoint-shared");
        let mut ingress = CheckpointStore::load(&path).unwrap();
        let mut egress_store = CheckpointStore::load(&path).unwrap();
        let mut egress = EgressCheckpoint::default();
        egress.external_raw_txs.insert(7, "0xdeadbeef".into());
        egress_store.set_egress(egress).unwrap();
        ingress
            .set_chain(
                "ethereum",
                ChainCheckpoint {
                    last_scanned_block: 5,
                    ..Default::default()
                },
            )
            .unwrap();
        egress_store.set_egress(egress_store.egress()).unwrap();

        let restarted = CheckpointStore::load(&path).unwrap();
        assert_eq!(restarted.chain("ethereum").last_scanned_block, 5);
        assert!(restarted.egress().external_raw_txs.contains_key(&7));

        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn egress_state_from_another_ace_chain_or_vault_is_dropped() {
        let path = temp_path("ace-defi-checkpoint-owner");
        let owner = |ace_chain_id: u64, vault: &str| EgressOwner {
            ace_chain_id,
            vaults: [("solana".to_string(), Some(vault.to_string()))].into_iter().collect(),
        };
        // A file kept across a testnet reset: no owner, and withdrawal 1 paid by the old chain.
        let mut old = CheckpointStore::load(&path).unwrap();
        let mut egress = EgressCheckpoint::default();
        egress.processed_withdrawals.insert(5);
        egress.external_tx_hashes.insert(1, "0xold".into());
        old.set_egress(egress).unwrap();
        old.set_chain("solana", ChainCheckpoint { last_scanned_block: 9, ..Default::default() }).unwrap();

        let mut store = CheckpointStore::load(&path).unwrap();
        store.bind_egress(owner(122766, "VaultB")).unwrap();
        assert!(store.egress().external_tx_hashes.is_empty());
        assert!(store.egress().processed_withdrawals.is_empty());
        assert_eq!(store.chain("solana").last_scanned_block, 9, "ingress state is kept");

        let mut egress = store.egress();
        egress.external_tx_hashes.insert(1, "0xnew".into());
        store.set_egress(egress).unwrap();
        let mut same = CheckpointStore::load(&path).unwrap();
        same.bind_egress(owner(122766, "VaultB")).unwrap();
        assert_eq!(same.egress().external_tx_hashes.get(&1).unwrap(), "0xnew");

        let mut other_chain = CheckpointStore::load(&path).unwrap();
        other_chain.bind_egress(owner(122575, "VaultB")).unwrap();
        assert!(other_chain.egress().external_tx_hashes.is_empty());
        let mut other_vault = CheckpointStore::load(&path).unwrap();
        other_vault.bind_egress(owner(122575, "VaultC")).unwrap();
        assert!(other_vault.egress().external_tx_hashes.is_empty());

        let _ = std::fs::remove_file(path);
    }
}
