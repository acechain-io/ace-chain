//! Durable highest-nonce store for identity takeover anti-replay.
//!
//! `TakeoverManager` keeps the watermark in memory; without a sidecar file a
//! restart inside the 5-minute signature window would accept the same takeover
//! message again and force another shutdown.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

/// On-disk watermark for the highest accepted takeover nonce.
#[derive(Debug, Clone)]
pub struct TakeoverNonceStore {
    path: PathBuf,
}

impl TakeoverNonceStore {
    pub fn open(path: impl AsRef<Path>) -> io::Result<Self> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        Ok(Self { path })
    }

    /// Only an absent file is a first start at zero. `store` always writes a
    /// number, so an existing file that is empty or not a number is corrupt.
    pub fn load(&self) -> io::Result<u64> {
        match File::open(&self.path) {
            Ok(mut file) => {
                let mut buf = String::new();
                file.read_to_string(&mut buf)?;
                buf.trim().parse::<u64>().map_err(|e| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("corrupt takeover nonce file {}: {e}", self.path.display()),
                    )
                })
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(0),
            Err(e) => Err(e),
        }
    }

    pub fn store(&self, nonce: u64) -> io::Result<()> {
        let tmp = self.path.with_extension("tmp");
        {
            let mut file = OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(&tmp)?;
            write!(file, "{nonce}")?;
            file.sync_data()?;
        }
        fs::rename(&tmp, &self.path)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn round_trip_and_missing_file() {
        let tmp = TempDir::new().unwrap();
        let store = TakeoverNonceStore::open(tmp.path().join("takeover.nonce")).unwrap();
        assert_eq!(store.load().unwrap(), 0);
        store.store(7).unwrap();
        assert_eq!(store.load().unwrap(), 7);
        let reopened = TakeoverNonceStore::open(tmp.path().join("takeover.nonce")).unwrap();
        assert_eq!(reopened.load().unwrap(), 7);
    }

    #[test]
    fn existing_empty_or_garbage_file_is_corrupt() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("takeover.nonce");
        let store = TakeoverNonceStore::open(&path).unwrap();
        for contents in ["", " \n\t", "not-a-nonce"] {
            fs::write(&path, contents).unwrap();
            let err = store.load().unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData, "{contents:?}");
        }
    }
}
