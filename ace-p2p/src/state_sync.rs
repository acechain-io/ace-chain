//! State-sync protocol for fast catch-up.
//!
//! When a node is far behind (> STATE_SYNC_THRESHOLD heights), it can
//! request a state snapshot from peers to jump directly to a recent
//! committed height, bypassing individual block replay.
//!
//! Wire format v1 carries accounts + stubs only. Callers must verify
//! `state_root` after applying before accepting the snapshot as canonical.

use std::io::{self, Write};

use serde::{Deserialize, Serialize};

use ace_model::account::{Account, AccountStub};
use ace_model::sharded_state::ShardedState;

/// Number of heights a node must be behind before triggering fast-sync mode.
pub const STATE_SYNC_THRESHOLD: u64 = 256;

/// Batch limit used during fast-sync (larger than normal to catch up faster).
pub const FAST_SYNC_BATCH_LIMIT: u16 = 1024;

/// Maximum serialized snapshot payload accepted from the network (64 MiB).
pub const STATE_SYNC_MAX_BYTES: usize = 64 * 1024 * 1024;

/// Wire magic / version for state-sync account dumps.
pub const STATE_SYNC_WIRE_VERSION: u32 = 1;

/// Conservative lower-bound bytes per serialized [`Account`] for early reject.
/// Real accounts are larger once optional aliases are set; underestimating is
/// fine for the early check (false negatives still hit the capped encode).
const STATE_SYNC_ACCOUNT_MIN_BYTES: usize = 96;
/// Lower-bound bytes per serialized [`AccountStub`].
const STATE_SYNC_STUB_MIN_BYTES: usize = 56;
/// Fixed bincode overhead for version + vec headers.
const STATE_SYNC_WIRE_OVERHEAD: usize = 32;

/// Serializable account dump used inside [`crate::messages::StateSyncResponse`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StateSyncWireV1 {
    pub version: u32,
    pub accounts: Vec<Account>,
    pub stubs: Vec<AccountStub>,
}

/// Writer that aborts once the buffer would exceed `max`.
struct CappedWriter {
    buf: Vec<u8>,
    max: usize,
}

impl Write for CappedWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let next =
            self.buf.len().checked_add(data.len()).ok_or_else(|| {
                io::Error::new(io::ErrorKind::Other, "state sync payload too large")
            })?;
        if next > self.max {
            return Err(io::Error::new(
                io::ErrorKind::Other,
                format!(
                    "state sync payload too large: would exceed {} bytes",
                    self.max
                ),
            ));
        }
        self.buf.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl StateSyncWireV1 {
    /// Export a live sharded state into a wire payload.
    pub fn from_state(state: &ShardedState) -> Self {
        Self {
            version: STATE_SYNC_WIRE_VERSION,
            accounts: state.iter().map(|(_, a)| a.clone()).collect(),
            stubs: state.iter_stubs().map(|(_, s)| s.clone()).collect(),
        }
    }

    /// Lower-bound encoded size from account/stub counts (no cloning).
    ///
    /// Used to refuse obviously oversized snapshots before `from_state` clones
    /// every account. Still pair with [`Self::encode_capped`] after building.
    pub fn encoded_len_estimate(state: &ShardedState) -> usize {
        STATE_SYNC_WIRE_OVERHEAD
            .saturating_add(
                state
                    .total_account_count()
                    .saturating_mul(STATE_SYNC_ACCOUNT_MIN_BYTES),
            )
            .saturating_add(state.stub_count().saturating_mul(STATE_SYNC_STUB_MIN_BYTES))
    }

    pub fn encode(&self) -> Result<Vec<u8>, bincode::Error> {
        bincode::serialize(self)
    }

    /// Encode while aborting as soon as the buffer would exceed `max_bytes`.
    pub fn encode_capped(&self, max_bytes: usize) -> Result<Vec<u8>, String> {
        let mut writer = CappedWriter {
            buf: Vec::with_capacity(max_bytes.min(1024 * 1024)),
            max: max_bytes,
        };
        bincode::serialize_into(&mut writer, self)
            .map_err(|e| format!("state sync encode failed: {e}"))?;
        Ok(writer.buf)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, String> {
        use bincode::Options;
        if bytes.len() > STATE_SYNC_MAX_BYTES {
            return Err(format!(
                "state sync payload too large: {} > {}",
                bytes.len(),
                STATE_SYNC_MAX_BYTES
            ));
        }
        let wire: Self = bincode::DefaultOptions::new()
            .with_fixint_encoding()
            .with_limit(STATE_SYNC_MAX_BYTES as u64)
            .reject_trailing_bytes()
            .deserialize(bytes)
            .map_err(|e| format!("state sync decode failed: {e}"))?;
        if wire.version != STATE_SYNC_WIRE_VERSION {
            return Err(format!(
                "unsupported state sync wire version {} (expected {})",
                wire.version, STATE_SYNC_WIRE_VERSION
            ));
        }
        Ok(wire)
    }

    /// Rebuild a fresh [`ShardedState`] from this dump.
    ///
    /// Placement uses [`ShardedState::insert`] so accounts land in their
    /// deterministic shards. Callers must compare `compute_root()` against the
    /// advertised `state_root` before accepting the result.
    pub fn apply_to_new_state(&self) -> ShardedState {
        let mut state = ShardedState::new();
        for account in &self.accounts {
            state.insert(account.clone());
        }
        for stub in &self.stubs {
            state.insert_stub(stub.clone());
        }
        state
    }
}

/// Complete snapshot. Shard placement and every authoritative side table are
/// preserved; derived indexes are rebuilt through StateTree mutation APIs.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StateSyncWireV2 {
    pub version: u32,
    pub shards: Vec<ShardWireV2>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShardWireV2 {
    pub shard: u64,
    pub accounts: Vec<Account>,
    pub stubs: Vec<AccountStub>,
    pub storage: Vec<(ace_model::account::AccountId, Vec<([u8; 32], [u8; 32])>)>,
    pub hfi_intents: Vec<([u8; 32], Vec<u8>)>,
    pub hfi_recipients: Vec<([u8; 32], Vec<u8>)>,
    pub zk_replay: Vec<([u8; 32], [u8; 32])>,
    pub note_commitments: Vec<(u64, [u8; 32])>,
    pub note_nullifiers: Vec<([u8; 32], [u8; 32])>,
    /// Contract bytecode. `Account::code` is not serialized and the state
    /// root commits only `code_hash`, so the code travels here (wire version 3).
    pub codes: Vec<(ace_model::account::AccountId, Vec<u8>)>,
}

impl StateSyncWireV2 {
    pub fn encoded_len_estimate(state: &ShardedState) -> usize {
        state.iter_shards().fold(
            StateSyncWireV1::encoded_len_estimate(state),
            |total, (_, tree)| {
                let storage = tree.iter_contract_storage().fold(0usize, |n, (_, slots)| {
                    n.saturating_add(slots.len().saturating_mul(64))
                });
                let records = tree
                    .hfi_intents_iter()
                    .chain(tree.hfi_recipients_iter())
                    .fold(0usize, |n, (_, bytes)| {
                        n.saturating_add(bytes.len().saturating_add(40))
                    });
                total
                    .saturating_add(storage)
                    .saturating_add(records)
                    .saturating_add(tree.zk_replay_count().saturating_mul(64))
                    .saturating_add(
                        (tree.private_note_commitment_count() as usize).saturating_mul(40),
                    )
                    .saturating_add(
                        tree.iter_private_note_nullifiers()
                            .count()
                            .saturating_mul(64),
                    )
            },
        )
    }

    pub fn from_state(state: &ShardedState) -> Self {
        Self {
            version: 3,
            shards: state
                .iter_shards()
                .map(|(id, tree)| ShardWireV2 {
                    shard: id.0,
                    accounts: tree.iter().map(|(_, a)| a.clone()).collect(),
                    stubs: tree.iter_stubs().map(|(_, a)| a.clone()).collect(),
                    storage: tree
                        .iter_contract_storage()
                        .map(|(id, slots)| (*id, slots.iter().map(|(k, v)| (*k, *v)).collect()))
                        .collect(),
                    hfi_intents: tree
                        .hfi_intents_iter()
                        .map(|(k, v)| (*k, v.to_vec()))
                        .collect(),
                    hfi_recipients: tree
                        .hfi_recipients_iter()
                        .map(|(k, v)| (*k, v.to_vec()))
                        .collect(),
                    zk_replay: tree
                        .iter_zk_replay_registry()
                        .map(|(k, v)| (*k, *v))
                        .collect(),
                    note_commitments: tree
                        .iter_private_note_commitments()
                        .map(|(k, v)| (*k, *v))
                        .collect(),
                    note_nullifiers: tree
                        .iter_private_note_nullifiers()
                        .map(|(k, v)| (*k, *v))
                        .collect(),
                    codes: tree
                        .iter()
                        .filter_map(|(id, a)| a.code.as_ref().map(|code| (*id, code.clone())))
                        .collect(),
                })
                .collect(),
        }
    }

    pub fn encode_capped(&self, max_bytes: usize) -> Result<Vec<u8>, String> {
        let mut writer = CappedWriter {
            buf: Vec::with_capacity(max_bytes.min(1024 * 1024)),
            max: max_bytes,
        };
        bincode::serialize_into(&mut writer, self)
            .map_err(|e| format!("state sync encode failed: {e}"))?;
        Ok(writer.buf)
    }

    pub fn decode_state(bytes: &[u8]) -> Result<ShardedState, String> {
        use bincode::Options;
        if bytes.len() > STATE_SYNC_MAX_BYTES {
            return Err("state sync payload too large".into());
        }
        let version = bytes.get(..4).ok_or("truncated state sync version")?;
        if version == 1u32.to_le_bytes() {
            return Ok(StateSyncWireV1::decode(bytes)?.apply_to_new_state());
        }
        // Version 2 has no contract code: a node restored from it cannot
        // execute contract calls, so it is refused like any unknown version.
        if version != 3u32.to_le_bytes() {
            return Err("unsupported state sync wire version".into());
        }
        let wire: Self = bincode::DefaultOptions::new()
            .with_fixint_encoding()
            .with_limit(STATE_SYNC_MAX_BYTES as u64)
            .reject_trailing_bytes()
            .deserialize(bytes)
            .map_err(|e| format!("state sync decode failed: {e}"))?;
        let mut state = ShardedState::new();
        let mut seen = std::collections::BTreeSet::new();
        for shard in wire.shards {
            if !seen.insert(shard.shard) {
                return Err("duplicate snapshot shard".into());
            }
            let tree = state.shard_mut(ace_model::sharded_state::ShardId(shard.shard));
            for account in shard.accounts {
                tree.insert(account);
            }
            // `set_code` recomputes `code_hash`, so code that does not match
            // the account fails the caller's state-root check.
            for (id, code) in shard.codes {
                tree.set_code(&id, code)
                    .ok_or("snapshot code for a missing account")?;
            }
            for stub in shard.stubs {
                tree.insert_stub(stub);
            }
            for (id, slots) in shard.storage {
                for (key, value) in slots {
                    tree.set_storage(&id, key, value);
                }
            }
            for (key, value) in shard.hfi_intents {
                tree.hfi_intent_put(key, value);
            }
            for (key, value) in shard.hfi_recipients {
                let idcom = value
                    .get(64..96)
                    .ok_or("invalid snapshot HFI recipient")?
                    .try_into()
                    .unwrap();
                tree.hfi_recipient_put(key, idcom, value);
            }
            for (key, value) in shard.zk_replay {
                if !tree.zk_replay_consume(key, value) {
                    return Err("duplicate replay key".into());
                }
            }
            // Ordered positions avoid repeatedly rebuilding the note tree.
            for (expected, (position, commitment)) in shard.note_commitments.into_iter().enumerate()
            {
                if position != expected as u64 {
                    return Err("non-contiguous note commitments".into());
                }
                tree.private_note_commitment_restore(position, commitment)?;
            }
            for (key, value) in shard.note_nullifiers {
                if !tree.private_note_nullifier_consume(key, value) {
                    return Err("duplicate nullifier".into());
                }
            }
            tree.commit();
        }
        if !seen.contains(&0) {
            return Err("snapshot missing default shard".into());
        }
        Ok(state)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ace_model::account::{Account, AccountId, AccountStub};

    #[test]
    fn complete_snapshot_preserves_shards_storage_and_side_tables() {
        use ace_model::sharded_state::ShardId;
        let mut state = ShardedState::new();
        let id = AccountId([7; 32]);
        let tree = state.shard_mut(ShardId(0));
        tree.insert(Account::new(id));
        tree.set_storage(&id, [1; 32], [2; 32]);
        tree.hfi_intent_put([3; 32], vec![4; 120]);
        tree.hfi_recipient_put([5; 32], [6; 32], vec![6; 128]);
        tree.zk_replay_consume([8; 32], [9; 32]);
        tree.private_note_commitment_append([10; 32]).unwrap();
        tree.private_note_nullifier_consume([11; 32], [12; 32]);
        tree.commit();
        state
            .shard_mut(ShardId(17))
            .insert(Account::new(AccountId([13; 32])));
        let bytes = StateSyncWireV2::from_state(&state)
            .encode_capped(STATE_SYNC_MAX_BYTES)
            .unwrap();
        assert!(StateSyncWireV2::encoded_len_estimate(&state) <= bytes.len());
        let restored = StateSyncWireV2::decode_state(&bytes).unwrap();
        assert_eq!(restored.compute_root(), state.compute_root());
        let reencoded = StateSyncWireV2::from_state(&restored)
            .encode_capped(STATE_SYNC_MAX_BYTES)
            .unwrap();
        assert_eq!(bytes, reencoded);
        let mut bad = StateSyncWireV2::from_state(&state);
        bad.shards.push(bad.shards[0].clone());
        assert!(
            StateSyncWireV2::decode_state(&bad.encode_capped(STATE_SYNC_MAX_BYTES).unwrap())
                .is_err()
        );
        let mut trailing = bytes;
        trailing.push(0);
        assert!(StateSyncWireV2::decode_state(&trailing).is_err());
    }

    /// A node restored from a snapshot had contract accounts with a
    /// `code_hash` but no code, and diverged at the first contract call.
    #[test]
    fn snapshot_carries_contract_code() {
        use ace_model::sharded_state::ShardId;
        let mut state = ShardedState::new();
        let id = AccountId([7; 32]);
        let code = vec![0x60, 0x2A, 0x60, 0x00, 0x52];
        let tree = state.shard_mut(ShardId(0));
        tree.insert(Account::new(id));
        tree.set_code(&id, code.clone()).unwrap();
        tree.commit();
        let wire = StateSyncWireV2::from_state(&state);
        let restored =
            StateSyncWireV2::decode_state(&wire.encode_capped(STATE_SYNC_MAX_BYTES).unwrap())
                .unwrap();
        assert_eq!(restored.compute_root(), state.compute_root());
        assert_eq!(restored.get_code(&id), Some(&code[..]));

        let mut tampered = wire;
        tampered.shards[0].codes[0].1 = vec![0x00];
        let restored = StateSyncWireV2::decode_state(
            &tampered.encode_capped(STATE_SYNC_MAX_BYTES).unwrap(),
        )
        .unwrap();
        assert_ne!(restored.compute_root(), state.compute_root());
    }

    #[test]
    fn wire_roundtrip_preserves_accounts_and_root() {
        let mut state = ShardedState::new();
        state.insert(Account::new(AccountId([0x11; 32])));
        state.insert(Account::new(AccountId([0x22; 32])));
        let expected_root = state.compute_root();

        let wire = StateSyncWireV1::from_state(&state);
        let bytes = wire.encode().expect("encode");
        let decoded = StateSyncWireV1::decode(&bytes).expect("decode");
        let restored = decoded.apply_to_new_state();
        assert_eq!(restored.total_account_count(), 2);
        assert_eq!(restored.compute_root(), expected_root);
    }

    #[test]
    fn decode_rejects_oversized_payload() {
        let huge = vec![0u8; STATE_SYNC_MAX_BYTES + 1];
        assert!(StateSyncWireV1::decode(&huge).is_err());
    }

    #[test]
    fn encode_capped_rejects_when_limit_is_tiny() {
        let mut state = ShardedState::new();
        for i in 0..32u8 {
            state.insert(Account::new(AccountId([i; 32])));
        }
        let wire = StateSyncWireV1::from_state(&state);
        let full = wire.encode().expect("encode");
        assert!(full.len() > 64);
        let err = wire.encode_capped(64).expect_err("must refuse");
        assert!(
            err.contains("too large") || err.contains("encode failed"),
            "{err}"
        );
    }

    #[test]
    fn encoded_len_estimate_is_a_lower_bound() {
        let mut state = ShardedState::new();
        for i in 0..8u8 {
            state.insert(Account::new(AccountId([i; 32])));
        }
        state.insert_stub(AccountStub {
            id_com: AccountId([0xFE; 32]),
            hash: [0xAB; 32],
            expired_at_slot: 9,
        });
        let estimate = StateSyncWireV1::encoded_len_estimate(&state);
        let actual = StateSyncWireV1::from_state(&state)
            .encode()
            .expect("encode")
            .len();
        assert!(
            estimate <= actual,
            "estimate {estimate} should not exceed actual {actual}"
        );
    }

    #[test]
    fn encode_capped_matches_encode_under_limit() {
        let mut state = ShardedState::new();
        state.insert(Account::new(AccountId([0x33; 32])));
        let wire = StateSyncWireV1::from_state(&state);
        let a = wire.encode().unwrap();
        let b = wire.encode_capped(STATE_SYNC_MAX_BYTES).unwrap();
        assert_eq!(a, b);
    }
}
