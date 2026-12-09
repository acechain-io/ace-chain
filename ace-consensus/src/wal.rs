//! Write-Ahead Log for Tendermint consensus crash recovery.
//!
//! Persists consensus messages (proposals received, votes cast, locks)
//! so that after a crash the node can reconstruct its pre-crash state
//! and avoid violating safety (e.g., voting for a different block).

use std::collections::VecDeque;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};

/// A WAL entry representing a consensus action that must survive crashes.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum WalEntry {
    /// We received a valid proposal at this height/round.
    Proposal {
        height: u64,
        round: u32,
        block_hash: [u8; 32],
    },
    /// We cast a prevote.
    Prevote {
        height: u64,
        round: u32,
        block_hash: [u8; 32],
    },
    /// We cast a precommit.
    Precommit {
        height: u64,
        round: u32,
        block_hash: [u8; 32],
    },
    /// We locked on a block.
    Lock {
        height: u64,
        round: u32,
        block_hash: [u8; 32],
    },
    /// A block reached ⅔ prevotes (`validValue`) and must be re-proposed after
    /// a crash. The block body is stored beside the WAL under
    /// `{wal_stem}.blocks/{block_hash_hex}` so a JSON line log stays small.
    /// Without the body, restoring only the hash leaves the proposer unable to
    /// re-propose the locked/valid value and the height can stall forever.
    ValidBlock {
        height: u64,
        round: u32,
        block_hash: [u8; 32],
        /// Hex of the signed prevotes that made this block `validValue`. A
        /// restarted node re-proposes the block with `valid_round`; peers that
        /// lost or never saw those prevotes only accept it with this proof.
        #[serde(default)]
        proof: String,
    },
    /// Height advanced (safe to truncate older entries).
    HeightAdvance { new_height: u64 },
}

/// Proposal bodies kept beside the WAL. Crash recovery only needs the
/// uncommitted valid block plus a few recent proposals; older files are
/// deleted. A long-running node otherwise accumulates one file per height.
const RECENT_BLOCK_BODIES: usize = 8;

struct RetainedBodies {
    pinned: Vec<[u8; 32]>,
    recent: VecDeque<[u8; 32]>,
}

impl RetainedBodies {
    fn contains(&self, hash: &[u8; 32]) -> bool {
        self.pinned.iter().any(|kept| kept == hash) || self.recent.iter().any(|kept| kept == hash)
    }
}

/// Write-ahead log for consensus state.
pub struct ConsensusWal {
    path: PathBuf,
    file: Option<File>,
    retained_bodies: Arc<Mutex<RetainedBodies>>,
}

impl ConsensusWal {
    /// Open or create a WAL file at the given path.
    pub fn open(path: impl AsRef<Path>) -> io::Result<Self> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        drop_incomplete_tail(&path)?;
        let file = OpenOptions::new().create(true).append(true).open(&path)?;
        Ok(Self {
            path,
            file: Some(file),
            retained_bodies: Arc::new(Mutex::new(RetainedBodies {
                pinned: Vec::new(),
                recent: VecDeque::new(),
            })),
        })
    }

    /// Directory that holds bincode block bodies for [`WalEntry::ValidBlock`].
    pub fn blocks_dir(&self) -> PathBuf {
        let mut dir = self.path.clone();
        let stem = self
            .path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("consensus.wal");
        dir.set_file_name(format!("{stem}.blocks"));
        dir
    }

    fn block_body_path(&self, block_hash: &[u8; 32]) -> PathBuf {
        self.blocks_dir().join(hex::encode(block_hash))
    }

    /// Keep `block_hash` across pruning. Used for a valid block restored at
    /// startup, before the background prune runs.
    pub fn note_live_body(&self, block_hash: &[u8; 32]) {
        if self.file.is_none() {
            return;
        }
        let mut kept = self
            .retained_bodies
            .lock()
            .unwrap_or_else(|err| err.into_inner());
        if !kept.pinned.iter().any(|hash| hash == block_hash) {
            kept.pinned.push(*block_hash);
        }
    }

    /// Delete block-body files that crash recovery no longer names.
    ///
    /// A hash is recorded before its file is created, and this pass re-checks
    /// that set before each unlink.
    pub fn prune_unreferenced_bodies(&self) {
        if self.file.is_none() {
            return;
        }
        prune_body_dir(&self.blocks_dir(), &self.retained_bodies);
    }

    /// Run [`Self::prune_unreferenced_bodies`] off the consensus thread.
    pub fn spawn_prune_unreferenced_bodies(&self) {
        if self.file.is_none() {
            return;
        }
        let dir = self.blocks_dir();
        let retained = Arc::clone(&self.retained_bodies);
        let _ = std::thread::Builder::new()
            .name("wal-body-prune".into())
            .spawn(move || prune_body_dir(&dir, &retained));
    }

    /// Persist a block body beside the WAL (content-addressed). Safe to call for
    /// every locally retained proposal; [`Self::write_valid_block_meta`] later
    /// marks which hash is Tendermint `validValue`.
    pub fn persist_block_body(&self, block_hash: &[u8; 32], block_bytes: &[u8]) -> io::Result<()> {
        if self.file.is_none() {
            return Ok(());
        }
        self.remember_recent_body(*block_hash);
        let dir = self.blocks_dir();
        fs::create_dir_all(&dir)?;
        let path = self.block_body_path(block_hash);
        if !path.exists() {
            let tmp = path.with_extension("tmp");
            {
                let mut f = File::create(&tmp)?;
                f.write_all(block_bytes)?;
                f.sync_data()?;
            }
            fs::rename(&tmp, &path)?;
        }
        self.trim_recent_bodies();
        Ok(())
    }

    fn remember_recent_body(&self, block_hash: [u8; 32]) {
        let mut kept = self
            .retained_bodies
            .lock()
            .unwrap_or_else(|err| err.into_inner());
        if kept.contains(&block_hash) {
            return;
        }
        kept.recent.push_back(block_hash);
    }

    fn trim_recent_bodies(&self) {
        let mut kept = self
            .retained_bodies
            .lock()
            .unwrap_or_else(|err| err.into_inner());
        while kept.recent.len() > RECENT_BLOCK_BODIES {
            let old = kept.recent.pop_front().expect("len checked");
            if kept.contains(&old) {
                continue;
            }
            let path = self.block_body_path(&old);
            drop(kept);
            let _ = fs::remove_file(path);
            kept = self
                .retained_bodies
                .lock()
                .unwrap_or_else(|err| err.into_inner());
        }
    }

    /// Record that `block_hash` is the Tendermint `validValue` for this height/round.
    /// The body must already be on disk via [`Self::persist_block_body`].
    pub fn write_valid_block_meta(
        &mut self,
        height: u64,
        round: u32,
        block_hash: [u8; 32],
    ) -> io::Result<()> {
        self.write(&WalEntry::ValidBlock {
            height,
            round,
            block_hash,
            proof: String::new(),
        })
    }

    /// Persist a Tendermint `validValue` (hash + body) before voting/committing.
    pub fn write_valid_block(
        &mut self,
        height: u64,
        round: u32,
        block_hash: [u8; 32],
        block_bytes: &[u8],
    ) -> io::Result<()> {
        self.persist_block_body(&block_hash, block_bytes)?;
        self.write_valid_block_meta(height, round, block_hash)
    }

    /// Load a previously persisted valid-block body, if present.
    pub fn load_valid_block_bytes(&self, block_hash: &[u8; 32]) -> io::Result<Option<Vec<u8>>> {
        let path = self.block_body_path(block_hash);
        match fs::read(&path) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Create a no-op WAL (for nodes without data_dir).
    pub fn noop() -> Self {
        Self {
            path: PathBuf::new(),
            file: None,
            retained_bodies: Arc::new(Mutex::new(RetainedBodies {
                pinned: Vec::new(),
                recent: VecDeque::new(),
            })),
        }
    }

    /// Append an entry to the WAL (one `flush` + `sync_data`).
    pub fn write(&mut self, entry: &WalEntry) -> io::Result<()> {
        self.write_batch(std::slice::from_ref(entry))
    }

    /// Append multiple entries then perform a single `flush` + `sync_data`.
    ///
    /// Used on the non-empty precommit path so Precommit + Lock + ValidBlock
    /// share one fsync instead of three sequential syncs.
    pub fn write_batch(&mut self, entries: &[WalEntry]) -> io::Result<()> {
        if entries.is_empty() {
            return Ok(());
        }
        let Some(ref mut file) = self.file else {
            return Ok(());
        };
        for entry in entries {
            let line = serde_json::to_string(entry)
                .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
            writeln!(file, "{}", line)?;
        }
        file.flush()?;
        file.sync_data()?;
        Ok(())
    }

    /// Read all entries from the WAL.
    ///
    /// A malformed record is an error, like any other read failure: skipping it
    /// could drop a vote or lock the validator already cast. An incomplete final
    /// record has already been removed by [`Self::open`].
    pub fn read_all(&self) -> io::Result<Vec<WalEntry>> {
        if self.file.is_none() {
            return Ok(Vec::new());
        }
        let file = File::open(&self.path)?;
        let reader = BufReader::new(file);
        let mut entries = Vec::new();
        for line in reader.lines() {
            let line = line?;
            if line.trim().is_empty() {
                continue;
            }
            let entry = serde_json::from_str::<WalEntry>(&line)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            entries.push(entry);
        }
        Ok(entries)
    }

    /// Truncate the WAL (called after height advance to keep it small).
    pub fn truncate(&mut self) -> io::Result<()> {
        let Some(_) = self.file else {
            return Ok(());
        };
        // Close, truncate, reopen
        self.file = None;
        let file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&self.path)?;
        self.file = Some(file);
        let expired = {
            let mut kept = self
                .retained_bodies
                .lock()
                .unwrap_or_else(|err| err.into_inner());
            let mut expired = Vec::new();
            expired.extend(kept.pinned.drain(..));
            expired.extend(kept.recent.drain(..));
            expired
        };
        for hash in expired {
            let _ = fs::remove_file(self.block_body_path(&hash));
        }
        Ok(())
    }

    /// Recover the latest consensus state from WAL entries.
    ///
    /// A read error is returned rather than treated as an empty log: an empty
    /// recovery would let a validator sign votes that conflict with ones it
    /// already cast.
    pub fn recover(&self) -> io::Result<WalRecovery> {
        let entries = self.read_all()?;
        let mut recovery = WalRecovery::default();

        for entry in entries {
            // A record for a higher height starts a fresh recovery even without a
            // HeightAdvance (block sync advances the height without writing one):
            // locks and votes of a lower height never carry over.
            let entry_height = match &entry {
                WalEntry::HeightAdvance { .. } => None,
                WalEntry::Proposal { height, .. }
                | WalEntry::Prevote { height, .. }
                | WalEntry::Precommit { height, .. }
                | WalEntry::Lock { height, .. }
                | WalEntry::ValidBlock { height, .. } => Some(*height),
            };
            if let Some(height) = entry_height.filter(|height| *height > recovery.height) {
                recovery = WalRecovery {
                    height,
                    ..Default::default()
                };
            }
            match entry {
                WalEntry::HeightAdvance { new_height } => {
                    recovery = WalRecovery {
                        height: new_height,
                        ..Default::default()
                    };
                }
                WalEntry::Lock {
                    height,
                    round,
                    block_hash,
                } => {
                    if height >= recovery.height {
                        recovery.height = height;
                        recovery.locked_round = Some(round);
                        recovery.locked_hash = Some(block_hash);
                    }
                }
                WalEntry::Prevote {
                    height,
                    round,
                    block_hash,
                } => {
                    if height >= recovery.height {
                        recovery.height = height;
                        recovery.prevoted_round = Some(round);
                        recovery.prevoted_hash = Some(block_hash);
                    }
                }
                WalEntry::Precommit {
                    height,
                    round,
                    block_hash,
                } => {
                    if height >= recovery.height {
                        recovery.height = height;
                        recovery.precommitted_round = Some(round);
                        recovery.precommitted_hash = Some(block_hash);
                    }
                }
                WalEntry::Proposal { height, .. } => {
                    if height >= recovery.height {
                        recovery.height = height;
                    }
                }
                WalEntry::ValidBlock {
                    height,
                    round,
                    block_hash,
                    proof,
                } => {
                    if height >= recovery.height {
                        recovery.height = height;
                        recovery.valid_round = Some(round);
                        recovery.valid_hash = Some(block_hash);
                        recovery.valid_proof = hex::decode(proof).unwrap_or_default();
                    }
                }
            }
        }
        // The restored lock and validValue are re-proposed from these bodies, so
        // pruning must keep them until the height advances.
        for hash in recovery.locked_hash.iter().chain(recovery.valid_hash.iter()) {
            self.note_live_body(hash);
        }
        Ok(recovery)
    }
}

/// Cut a final record that a crash left half-written, recognised by its
/// missing trailing newline. Each record is synced only after its newline, so
/// the vote it describes was never sent. Removing it keeps later appends from
/// joining onto the fragment. Every newline-terminated record is complete, so
/// a malformed one, including the last, is left in place for `read_all` to
/// reject.
fn drop_incomplete_tail(path: &Path) -> io::Result<()> {
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    if bytes.is_empty() || bytes.last() == Some(&b'\n') {
        return Ok(());
    }
    let start = bytes.iter().rposition(|b| *b == b'\n').map_or(0, |i| i + 1);
    tracing::warn!(
        bytes = bytes.len() - start,
        "Dropping incomplete final WAL record"
    );
    let file = OpenOptions::new().write(true).open(path)?;
    file.set_len(start as u64)?;
    file.sync_data()
}

fn prune_body_dir(dir: &Path, retained: &Mutex<RetainedBodies>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut deleted = 0u64;
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        if name.ends_with(".tmp") {
            let _ = fs::remove_file(entry.path());
            continue;
        }
        let Ok(bytes) = hex::decode(name) else {
            continue;
        };
        if bytes.len() != 32 {
            continue;
        }
        let mut hash = [0u8; 32];
        hash.copy_from_slice(&bytes);
        let mut kept = retained.lock().unwrap_or_else(|err| err.into_inner());
        if kept.contains(&hash) {
            continue;
        }
        // Hold the lock across unlink so a persist that records this hash
        // cannot create the file in the gap and then lose it.
        let path = entry.path();
        let _ = fs::remove_file(&path);
        drop(kept);
        deleted += 1;
        if deleted % 200 == 0 {
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    }
}

/// Recovered consensus state from WAL.
#[derive(Debug, Default)]
pub struct WalRecovery {
    pub height: u64,
    pub locked_round: Option<u32>,
    pub locked_hash: Option<[u8; 32]>,
    pub valid_round: Option<u32>,
    pub valid_hash: Option<[u8; 32]>,
    /// Signed prevotes recorded with `valid_hash`; empty if none were stored.
    pub valid_proof: Vec<u8>,
    pub prevoted_round: Option<u32>,
    pub prevoted_hash: Option<[u8; 32]>,
    pub precommitted_round: Option<u32>,
    pub precommitted_hash: Option<[u8; 32]>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn valid_block_body_round_trips_beside_wal() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("consensus.wal");
        let mut wal = ConsensusWal::open(&path).unwrap();
        let hash = [0x11u8; 32];
        let body = b"bincode-block-bytes".to_vec();
        wal.write_valid_block(5, 1, hash, &body).unwrap();
        let recovery = wal.recover().unwrap();
        assert_eq!(recovery.height, 5);
        assert_eq!(recovery.valid_round, Some(1));
        assert_eq!(recovery.valid_hash, Some(hash));
        assert_eq!(
            wal.load_valid_block_bytes(&hash).unwrap().as_deref(),
            Some(body.as_slice())
        );
    }

    #[test]
    fn recent_block_bodies_are_capped_and_pinned_bodies_stay() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("consensus.wal");
        let wal = ConsensusWal::open(&path).unwrap();
        let pinned = [0xABu8; 32];
        wal.note_live_body(&pinned);
        wal.persist_block_body(&pinned, b"pinned").unwrap();
        for i in 0..12u8 {
            let mut hash = [0u8; 32];
            hash[0] = i;
            wal.persist_block_body(&hash, &[i]).unwrap();
        }
        assert!(wal.load_valid_block_bytes(&pinned).unwrap().is_some());
        assert!(wal.load_valid_block_bytes(&[0u8; 32]).unwrap().is_none());
        let mut newest = [0u8; 32];
        newest[0] = 11;
        assert_eq!(
            wal.load_valid_block_bytes(&newest).unwrap().as_deref(),
            Some(&[11u8][..])
        );
        wal.prune_unreferenced_bodies();
        assert!(wal.load_valid_block_bytes(&pinned).unwrap().is_some());
        assert!(wal.load_valid_block_bytes(&newest).unwrap().is_some());
    }

    /// After a restart the startup prune runs with no recent bodies in
    /// memory. It must keep the bodies of the recovered lock and validValue and
    /// delete only the rest.
    #[test]
    fn startup_prune_keeps_the_recovered_locked_body() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("consensus.wal");
        let locked = [0x5Au8; 32];
        let unrelated = [0x5Bu8; 32];
        {
            let mut wal = ConsensusWal::open(&path).unwrap();
            wal.persist_block_body(&unrelated, b"unrelated").unwrap();
            wal.persist_block_body(&locked, b"locked").unwrap();
            wal.write_batch(&[
                WalEntry::Lock {
                    height: 6,
                    round: 2,
                    block_hash: locked,
                },
                WalEntry::ValidBlock {
                    height: 6,
                    round: 2,
                    block_hash: locked,
                    proof: String::new(),
                },
            ])
            .unwrap();
        }

        let wal = ConsensusWal::open(&path).unwrap();
        let recovery = wal.recover().unwrap();
        assert_eq!(recovery.locked_hash, Some(locked));
        wal.prune_unreferenced_bodies();
        assert_eq!(
            wal.load_valid_block_bytes(&locked).unwrap().as_deref(),
            Some(&b"locked"[..])
        );
        assert!(wal.load_valid_block_bytes(&unrelated).unwrap().is_none());
    }

    #[test]
    fn height_advance_resets_lock_and_vote_recovery() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("consensus.wal");
        let mut wal = ConsensusWal::open(&path).unwrap();

        let hash_a = [0xAAu8; 32];
        wal.write(&WalEntry::Lock {
            height: 3,
            round: 2,
            block_hash: hash_a,
        })
        .unwrap();
        wal.write(&WalEntry::Prevote {
            height: 3,
            round: 2,
            block_hash: hash_a,
        })
        .unwrap();
        wal.write(&WalEntry::Precommit {
            height: 3,
            round: 2,
            block_hash: hash_a,
        })
        .unwrap();

        let mid = wal.recover().unwrap();
        assert_eq!(mid.height, 3);
        assert_eq!(mid.locked_round, Some(2));
        assert_eq!(mid.locked_hash, Some(hash_a));
        assert_eq!(mid.prevoted_round, Some(2));
        assert_eq!(mid.precommitted_round, Some(2));

        // HeightAdvance must clear prior lock/vote memory for the new height.
        wal.write(&WalEntry::HeightAdvance { new_height: 4 })
            .unwrap();
        let after = wal.recover().unwrap();
        assert_eq!(after.height, 4);
        assert!(after.locked_round.is_none());
        assert!(after.locked_hash.is_none());
        assert!(after.prevoted_round.is_none());
        assert!(after.prevoted_hash.is_none());
        assert!(after.precommitted_round.is_none());
        assert!(after.precommitted_hash.is_none());
    }

    /// Block sync advances the height without a HeightAdvance record; the lock
    /// and votes of the earlier height must not be recovered at the later one.
    #[test]
    fn recover_drops_lower_height_state_without_height_advance() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("consensus.wal");
        let mut wal = ConsensusWal::open(&path).unwrap();
        let old_hash = [0x05u8; 32];
        let new_hash = [0x09u8; 32];
        wal.write(&WalEntry::Lock {
            height: 5,
            round: 1,
            block_hash: old_hash,
        })
        .unwrap();
        wal.write(&WalEntry::Precommit {
            height: 5,
            round: 1,
            block_hash: old_hash,
        })
        .unwrap();
        wal.write(&WalEntry::Prevote {
            height: 9,
            round: 0,
            block_hash: new_hash,
        })
        .unwrap();

        let recovery = wal.recover().unwrap();
        assert_eq!(recovery.height, 9);
        assert!(recovery.locked_round.is_none());
        assert!(recovery.locked_hash.is_none());
        assert!(recovery.precommitted_round.is_none());
        assert!(recovery.precommitted_hash.is_none());
        assert_eq!(recovery.prevoted_round, Some(0));
        assert_eq!(recovery.prevoted_hash, Some(new_hash));
    }

    #[test]
    fn truncate_after_height_advance_drops_persisted_entries() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("consensus.wal");
        let mut wal = ConsensusWal::open(&path).unwrap();
        wal.write(&WalEntry::Proposal {
            height: 1,
            round: 0,
            block_hash: [1u8; 32],
        })
        .unwrap();
        wal.write(&WalEntry::HeightAdvance { new_height: 2 })
            .unwrap();
        assert!(!wal.read_all().unwrap().is_empty());

        wal.truncate().unwrap();
        assert!(wal.read_all().unwrap().is_empty());

        // Fresh open must also see an empty log after truncate.
        let reopened = ConsensusWal::open(&path).unwrap();
        assert!(reopened.read_all().unwrap().is_empty());
        assert_eq!(reopened.recover().unwrap().height, 0);
    }

    /// An unreadable WAL must surface as an error. Treating it as an empty
    /// log would let a restarted validator vote again in a round it already
    /// voted in.
    #[test]
    fn recover_reports_an_unreadable_wal() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("consensus.wal");
        let mut wal = ConsensusWal::open(&path).unwrap();
        wal.write(&WalEntry::Prevote {
            height: 4,
            round: 0,
            block_hash: [0x44; 32],
        })
        .unwrap();
        fs::remove_file(&path).unwrap();
        fs::create_dir(&path).unwrap();
        assert!(wal.recover().is_err());
    }

    #[test]
    fn open_drops_an_incomplete_final_record() {
        for tail in ["{\"Precommit\":{\"height\":4,", "{\"Precommit\":{\"height\":4,\"round\":0"] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("consensus.wal");
            let mut wal = ConsensusWal::open(&path).unwrap();
            wal.write(&WalEntry::Prevote {
                height: 4,
                round: 0,
                block_hash: [0x44; 32],
            })
            .unwrap();
            drop(wal);
            let mut file = OpenOptions::new().append(true).open(&path).unwrap();
            write!(file, "{tail}").unwrap();
            drop(file);

            let mut wal = ConsensusWal::open(&path).unwrap();
            let recovery = wal.recover().unwrap();
            assert_eq!(recovery.prevoted_hash, Some([0x44; 32]));
            assert_eq!(recovery.precommitted_hash, None);
            // A record appended afterwards starts on its own line.
            wal.write(&WalEntry::HeightAdvance { new_height: 5 })
                .unwrap();
            assert_eq!(wal.recover().unwrap().height, 5);
        }
    }

    #[test]
    fn recover_reports_a_malformed_newline_terminated_final_record() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("consensus.wal");
        let mut wal = ConsensusWal::open(&path).unwrap();
        wal.write(&WalEntry::Prevote {
            height: 4,
            round: 0,
            block_hash: [0x44; 32],
        })
        .unwrap();
        drop(wal);
        let mut file = OpenOptions::new().append(true).open(&path).unwrap();
        writeln!(file, "{{\"Precommit\":{{\"height\":4,").unwrap();
        drop(file);
        let before = fs::read(&path).unwrap();

        let err = ConsensusWal::open(&path).unwrap().recover().unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert_eq!(fs::read(&path).unwrap(), before, "the WAL is left in place");
    }

    #[test]
    fn recover_reports_a_malformed_record() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("consensus.wal");
        let mut wal = ConsensusWal::open(&path).unwrap();
        wal.write(&WalEntry::Prevote {
            height: 4,
            round: 0,
            block_hash: [0x44; 32],
        })
        .unwrap();
        let mut file = OpenOptions::new().append(true).open(&path).unwrap();
        writeln!(file, "{{\"Precommit\":{{\"height\":4,").unwrap();
        wal.write(&WalEntry::HeightAdvance { new_height: 5 })
            .unwrap();
        drop(wal);
        let err = ConsensusWal::open(&path).unwrap().recover().unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn noop_wal_write_and_recover_are_inert() {
        let mut wal = ConsensusWal::noop();
        wal.write(&WalEntry::HeightAdvance { new_height: 9 })
            .unwrap();
        assert!(wal.read_all().unwrap().is_empty());
        assert_eq!(wal.recover().unwrap().height, 0);
    }

    #[test]
    fn write_batch_recovers_precommit_lock_and_valid_block() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("consensus.wal");
        let mut wal = ConsensusWal::open(&path).unwrap();
        let hash = [0x42u8; 32];

        wal.write_batch(&[
            WalEntry::Precommit {
                height: 7,
                round: 3,
                block_hash: hash,
            },
            WalEntry::Lock {
                height: 7,
                round: 3,
                block_hash: hash,
            },
            WalEntry::ValidBlock {
                height: 7,
                round: 3,
                block_hash: hash,
                proof: hex::encode([0xAB, 0xCD]),
            },
        ])
        .unwrap();

        let recovery = wal.recover().unwrap();
        assert_eq!(recovery.height, 7);
        assert_eq!(recovery.precommitted_round, Some(3));
        assert_eq!(recovery.precommitted_hash, Some(hash));
        assert_eq!(recovery.locked_round, Some(3));
        assert_eq!(recovery.locked_hash, Some(hash));
        assert_eq!(recovery.valid_round, Some(3));
        assert_eq!(recovery.valid_hash, Some(hash));
        // The prevote proof survives the restart with the valid block.
        assert_eq!(recovery.valid_proof, vec![0xAB, 0xCD]);

        // Empty batch is a no-op.
        wal.write_batch(&[]).unwrap();
        assert_eq!(wal.read_all().unwrap().len(), 3);
    }
}
