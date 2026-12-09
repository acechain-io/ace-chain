//! Password-sealed node keystore in the data directory.
//!
//! `identity.words` holds the node's ACE-GF identity: the words are the identity sealed under the
//! operator's password, so the file is useless without it. `validator.secrets` holds a validator's
//! consensus signing seed and encrypted-lane KEM root, two independent random secrets,
//! encrypted to the identity's own hybrid X25519 + ML-KEM-768 key. The node and `ace-join` both use this module
//! on the same data directory.

use std::fs::OpenOptions;
use std::io::Write;
use std::path::Path;

use rand::rngs::OsRng;
use rand::RngCore;
use zeroize::Zeroizing;

use crate::{HybridEncryptedPayload, LoadedIdentity, Session, ACEGF};

pub const IDENTITY_FILE: &str = "identity.words";
pub const VALIDATOR_SECRETS_FILE: &str = "validator.secrets";

/// A validator's consensus signing seed and encrypted-lane KEM root.
pub struct ValidatorSecrets {
    pub signing_seed: Zeroizing<[u8; 32]>,
    pub kem_root: Zeroizing<[u8; 32]>,
}

/// Opens the identity in `data_dir/identity.words`, or creates a new one sealed under `passphrase`
/// when the file does not exist. Returns the identity and whether it was created.
pub fn open_or_create_identity(
    data_dir: &Path,
    passphrase: &str,
    chain_id: u32,
) -> Result<(LoadedIdentity, bool), String> {
    let path = data_dir.join(IDENTITY_FILE);
    let (words, created) = if path.exists() {
        let text = Zeroizing::new(
            std::fs::read_to_string(&path)
                .map_err(|e| format!("cannot read {}: {e}", path.display()))?,
        );
        (Zeroizing::new(text.trim().to_string()), false)
    } else {
        let generated = ACEGF::generate_wallet(passphrase, None)
            .map_err(|e| format!("cannot create the node identity: {e}"))?;
        let words = Zeroizing::new(generated.mnemonic);
        std::fs::create_dir_all(data_dir)
            .map_err(|e| format!("cannot create {}: {e}", data_dir.display()))?;
        write_new_private_file(&path, words.as_bytes())?;
        (words, true)
    };
    let identity = LoadedIdentity::open(&words, passphrase, None, chain_id, b"").map_err(|_| {
        "cannot unlock the node identity: wrong password or damaged identity.words".to_string()
    })?;
    Ok((identity, created))
}

/// Loads the validator secrets from `data_dir/validator.secrets`, or generates them and stores
/// them encrypted to `identity` when the file does not exist. Returns the secrets and whether they
/// were created.
pub fn load_or_create_validator_secrets(
    data_dir: &Path,
    identity: &LoadedIdentity,
) -> Result<(ValidatorSecrets, bool), String> {
    let path = data_dir.join(VALIDATOR_SECRETS_FILE);
    let mut secrets = ValidatorSecrets {
        signing_seed: Zeroizing::new([0u8; 32]),
        kem_root: Zeroizing::new([0u8; 32]),
    };
    if path.exists() {
        let bytes = std::fs::read(&path)
            .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        let payload: HybridEncryptedPayload = serde_json::from_slice(&bytes)
            .map_err(|e| format!("damaged {}: {e}", path.display()))?;
        let plain = Zeroizing::new(
            identity
                .decrypt_pq_payload(&payload)
                .map_err(|e| format!("cannot decrypt {}: {e}", path.display()))?,
        );
        if plain.len() != 64 {
            return Err(format!("damaged {}: expected 64 bytes", path.display()));
        }
        secrets.signing_seed.copy_from_slice(&plain[..32]);
        secrets.kem_root.copy_from_slice(&plain[32..]);
        return Ok((secrets, false));
    }

    OsRng.fill_bytes(&mut *secrets.signing_seed);
    OsRng.fill_bytes(&mut *secrets.kem_root);
    let mut plain = Zeroizing::new([0u8; 64]);
    plain[..32].copy_from_slice(&*secrets.signing_seed);
    plain[32..].copy_from_slice(&*secrets.kem_root);
    let payload =
        Session::encrypt_for_recipient_pq(identity.x25519(), &identity.wallet().xkem, &*plain)
            .map_err(|e| format!("cannot encrypt the validator secrets: {e}"))?;
    let json = serde_json::to_vec(&payload)
        .map_err(|e| format!("cannot encode the validator secrets: {e}"))?;
    write_new_private_file(&path, &json)?;
    Ok((secrets, true))
}

/// Writes `contents` to a file that must not exist yet, readable by the owner only, and syncs it.
fn write_new_private_file(path: &Path, contents: &[u8]) -> Result<(), String> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options
        .open(path)
        .map_err(|e| format!("cannot create {}: {e}", path.display()))?;
    file.write_all(contents)
        .and_then(|()| file.sync_all())
        .map_err(|e| format!("cannot write {}: {e}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("ace-keystore-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn keystore_create_then_reopen_returns_the_same_identity_and_secrets() {
        let dir = temp_dir("reopen");
        let (identity, created) = open_or_create_identity(&dir, "pw-1", 122766).unwrap();
        assert!(created);
        let (secrets, created) = load_or_create_validator_secrets(&dir, &identity).unwrap();
        assert!(created);
        assert_ne!(*secrets.signing_seed, *secrets.kem_root);

        let (reopened, created) = open_or_create_identity(&dir, "pw-1", 122766).unwrap();
        assert!(!created);
        assert_eq!(reopened.chain_identity().idcom, identity.chain_identity().idcom);
        let (reloaded, created) = load_or_create_validator_secrets(&dir, &reopened).unwrap();
        assert!(!created);
        assert_eq!(*reloaded.signing_seed, *secrets.signing_seed);
        assert_eq!(*reloaded.kem_root, *secrets.kem_root);

        #[cfg(unix)]
        for file in [IDENTITY_FILE, VALIDATOR_SECRETS_FILE] {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir.join(file)).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn keystore_wrong_password_fails() {
        let dir = temp_dir("wrong-password");
        open_or_create_identity(&dir, "pw-1", 122766).unwrap();
        let err = open_or_create_identity(&dir, "pw-2", 122766).unwrap_err();
        assert!(err.contains("wrong password"), "got {err}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn keystore_validator_secrets_file_is_not_plaintext() {
        let dir = temp_dir("not-plaintext");
        let (identity, _) = open_or_create_identity(&dir, "pw-1", 122766).unwrap();
        let (secrets, _) = load_or_create_validator_secrets(&dir, &identity).unwrap();
        let stored = std::fs::read(dir.join(VALIDATOR_SECRETS_FILE)).unwrap();
        let envelope: HybridEncryptedPayload = serde_json::from_slice(&stored).unwrap();
        assert_eq!(envelope.v, HybridEncryptedPayload::VERSION);
        for secret in [&*secrets.signing_seed, &*secrets.kem_root] {
            assert!(!stored.windows(32).any(|window| window == secret));
            assert!(!String::from_utf8_lossy(&stored).contains(&hex::encode(secret)));
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
