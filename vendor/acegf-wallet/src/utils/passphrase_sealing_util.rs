// src/utils/passphrase_sealing_util.rs
//
// Passphrase utilities for canonical REV32-only ACE-GF flow.

use crate::acegf_structs::AcegfError;
use crate::utils::acegf_rev_generator::SealedPayload32;
use crate::utils::kdf_profile;
use aes_gcm_siv::{
    aead::{Aead, KeyInit, Payload},
    Aes256GcmSiv, Nonce,
};
use argon2::{Algorithm, Argon2, Params, Version};
use hkdf::Hkdf;
use sha2::Sha256;
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

#[allow(dead_code)]
#[derive(Debug, Error)]
pub enum MnemonicSealError {
    #[error("Invalid word in mnemonic: {0}")]
    InvalidWord(String),
    #[error("Invalid mnemonic format or length")]
    InvalidFormat,
    #[error("Invalid entropy length")]
    InvalidEntropy,
    #[error("Mnemonic parse error: {0}")]
    Bip39(#[from] bip39::Error),
    #[error("UTF-8 conversion error: {0}")]
    Utf8(#[from] std::str::Utf8Error),
}

pub struct PassphraseSealingUtil;

impl PassphraseSealingUtil {
    pub const SALT_GLOBAL: &'static [u8] = b"ACEGF-KDF-GLOBAL-V1";
    pub const SALT_REV32: &'static [u8] = b"ACEGF-KDF-REV32-V1";
    pub const SALT_SEALED: &'static [u8] = b"ACEGF-KDF-NATIVE-V1";

    const INFO_IDENTITY_ROOT: &'static [u8] = b"acegf:identity:root";
    const INFO_KMASTER_FROM_BASE_KEY: &'static [u8] = b"acegf:rev32:kmaster";
    const PROTOCOL_VERSION_AD: &'static [u8] = &[0x01];

    /// Argon2id configured from the build-time profile.
    ///
    /// The parameters are part of the derivation, not a tunable: changing them
    /// changes every derived address. See `utils::kdf_profile` for why the
    /// profile is selected at build time and how to detect a mismatch between
    /// the WASM and native builds.
    ///
    /// PROD's memory cost is reachable on the tightest target. Measured against
    /// wasm32-unknown-unknown under Node 22: DEV's 4 MiB costs 12.9 ms/hash,
    /// the OWASP floor of 19 MiB costs 50.1 ms, PROD's 64 MiB costs 266 ms and
    /// grows linear memory to 88 MiB, and 256 MiB still completes. So the
    /// "4 MB - WASM 兼容" constraint that justified the old hardcoded 4096
    /// (removed in bf52b5f) does not bind. `p=1` is the WASM limit that does
    /// bind, and `kdf_profile` already holds it there. The one figure still
    /// unmeasured is mobile — iOS WKWebView under memory pressure — which
    /// wants a check on target hardware rather than in Node.
    fn argon2_for(profile: kdf_profile::KdfProfile) -> Result<Argon2<'static>, AcegfError> {
        let params = Params::new(
            profile.m_cost,
            profile.t_cost,
            profile.p_cost,
            Some(profile.out_len),
        )
        .map_err(|_| AcegfError::KdfError)?;
        Ok(Argon2::new(Algorithm::Argon2id, Version::V0x13, params))
    }

    /// Derive the base key for the sealed-mnemonic path, salted with the
    /// compile-time constant [`SALT_GLOBAL`](Self::SALT_GLOBAL).
    ///
    /// The global salt is forced by the format rather than chosen. Recovery
    /// has exactly two inputs, the 24-word mnemonic and the passphrase, and
    /// the mnemonic is already full: it carries `sealed`, which is 16 bytes of
    /// AES-256-GCM-SIV ciphertext plus a 16-byte tag, consuming all 256 bits
    /// BIP39 offers at that length. There is no room to store a per-wallet
    /// salt, and neither candidate for deriving one closes:
    ///
    /// - `salt = f(sealed)` — sealing needs the key, the key needs the salt,
    ///   the salt needs `sealed`.
    /// - `salt = f(material)` — `material` is the secret that unsealing is
    ///   trying to recover in the first place.
    ///
    /// So the cost is real and structural: `base_key` is a pure function of
    /// the passphrase, one precomputed Argon2 table applies to every wallet,
    /// and the GCM-SIV tag hands an attacker holding a leaked mnemonic an
    /// exact offline oracle for guesses. What stands between that and a loss
    /// is the work factor in `argon2_config` and the
    /// entropy of the passphrase itself — which is why callers should enforce
    /// passphrase strength rather than treating it as a user preference.
    ///
    /// The path that does get an independent salt pays for it elsewhere, and
    /// that is not available here:
    /// [`VADAR::derive_vadar_base_key`](crate::vadar::VADAR) salts with a
    /// normalized email — it has a third input this path does not.
    pub fn derive_base_key(passphrase: &[u8]) -> Result<Zeroizing<[u8; 32]>, AcegfError> {
        Self::derive_base_key_with_salt(passphrase, Self::SALT_GLOBAL)
    }

    pub fn derive_base_key_with_salt(
        passphrase: &[u8],
        salt: &[u8],
    ) -> Result<Zeroizing<[u8; 32]>, AcegfError> {
        Self::derive_base_key_with_salt_and_profile(passphrase, salt, kdf_profile::ACTIVE)
    }

    pub fn derive_base_key_with_salt_and_profile(
        passphrase: &[u8],
        salt: &[u8],
        profile: kdf_profile::KdfProfile,
    ) -> Result<Zeroizing<[u8; 32]>, AcegfError> {
        let mut base_key = [0u8; 32];
        Self::argon2_for(profile)?
            .hash_password_into(passphrase, salt, &mut base_key)
            .map_err(|_| AcegfError::KdfError)?;
        Ok(Zeroizing::new(base_key))
    }

    fn expand_key(base_key: &[u8; 32], info: &[u8]) -> Result<Zeroizing<[u8; 32]>, AcegfError> {
        let mut okm = [0u8; 32];
        let h = Hkdf::<Sha256>::new(None, base_key);
        h.expand(info, &mut okm).map_err(|_| AcegfError::KdfError)?;
        Ok(Zeroizing::new(okm))
    }

    fn encrypt_internal(data: &[u8; 16], key: &[u8; 32]) -> Result<[u8; 32], AcegfError> {
        let cipher = Aes256GcmSiv::new_from_slice(key).map_err(|_| AcegfError::Internal)?;
        let nonce = Nonce::from_slice(&[0u8; 12]);
        let payload = Payload {
            msg: data,
            aad: Self::PROTOCOL_VERSION_AD,
        };
        let ciphertext = cipher
            .encrypt(nonce, payload)
            .map_err(|_| AcegfError::Internal)?;
        ciphertext.try_into().map_err(|_| AcegfError::Internal)
    }

    fn decrypt_internal(
        sealed: &[u8; 32],
        key: &[u8; 32],
    ) -> Result<Zeroizing<[u8; 16]>, AcegfError> {
        let cipher = Aes256GcmSiv::new_from_slice(key).map_err(|_| AcegfError::Internal)?;
        let nonce = Nonce::from_slice(&[0u8; 12]);
        let payload = Payload {
            msg: sealed,
            aad: Self::PROTOCOL_VERSION_AD,
        };
        let mut plaintext = cipher
            .decrypt(nonce, payload)
            .map_err(|_| AcegfError::InvalidPassphrase)?;
        if plaintext.len() != 16 {
            plaintext.zeroize();
            return Err(AcegfError::Internal);
        }
        let mut out = [0u8; 16];
        out.copy_from_slice(&plaintext);
        plaintext.zeroize();
        Ok(Zeroizing::new(out))
    }

    pub(crate) fn seal_identity_material(
        material: &[u8; 16],
        passphrase: &[u8],
    ) -> Result<[u8; 32], AcegfError> {
        let base_key = Self::derive_base_key(passphrase)?;
        let key = Self::expand_key(&base_key, Self::SALT_SEALED)?;
        Self::encrypt_internal(material, &key)
    }

    pub(crate) fn unseal_identity_material(
        sealed: &[u8; 32],
        passphrase: &[u8],
    ) -> Result<Zeroizing<[u8; 16]>, AcegfError> {
        let primary = Self::derive_base_key(passphrase)?;
        match Self::unseal_identity_material_with_base_key(sealed, &primary) {
            Ok(material) => Ok(material),
            Err(AcegfError::InvalidPassphrase) if kdf_profile::FALLBACK != kdf_profile::ACTIVE => {
                let fallback = Self::derive_base_key_with_salt_and_profile(
                    passphrase,
                    Self::SALT_GLOBAL,
                    kdf_profile::FALLBACK,
                )?;
                Self::unseal_identity_material_with_base_key(sealed, &fallback)
            }
            Err(err) => Err(err),
        }
    }

    #[cfg(test)]
    pub(crate) fn seal_identity_material_with_profile(
        material: &[u8; 16],
        passphrase: &[u8],
        profile: kdf_profile::KdfProfile,
    ) -> Result<[u8; 32], AcegfError> {
        let base_key =
            Self::derive_base_key_with_salt_and_profile(passphrase, Self::SALT_GLOBAL, profile)?;
        let key = Self::expand_key(&base_key, Self::SALT_SEALED)?;
        Self::encrypt_internal(material, &key)
    }

    pub(crate) fn unseal_identity_material_with_base_key(
        sealed: &[u8; 32],
        base_key: &[u8; 32],
    ) -> Result<Zeroizing<[u8; 16]>, AcegfError> {
        let key = Self::expand_key(base_key, Self::SALT_SEALED)?;
        Self::decrypt_internal(sealed, &key)
    }

    pub fn combine_passphrase(primary: &str, secondary: Option<&str>) -> String {
        match secondary {
            None => primary.to_string(),
            Some(s) => format!("{primary}\0{s}"),
        }
    }

    /// Unseals the identity material under `base_key` and folds it into
    /// `kmaster` as the HKDF secret, so vault-context keys inherit the full
    /// entropy of the identity material rather than the passphrase alone.
    ///
    /// Before this, `kmaster` was `HKDF(salt = sealed, IKM = base_key, ...)`:
    /// `sealed` — the public ciphertext persisted in the mnemonic — entered
    /// only as a salt, and the material it encrypts never entered the
    /// derivation at all. Vault-context security was therefore exactly the
    /// passphrase's entropy, and there was no check that `base_key` was even
    /// the right one — a wrong passphrase silently produced a different, but
    /// equally well-formed, vault rather than an error. Unsealing first
    /// restores both: the material's entropy is mixed in, and a wrong
    /// `base_key` now fails closed via the AEAD tag instead of failing open.
    pub(crate) fn derive_kmaster_from_base_key_and_rev32(
        base_key: &[u8; 32],
        sealed: &SealedPayload32,
    ) -> Result<Zeroizing<[u8; 32]>, AcegfError> {
        let material = Self::unseal_identity_material_with_base_key(sealed, base_key)?;
        let mut kmaster = [0u8; 32];
        let hkdf = Hkdf::<Sha256>::new(Some(sealed), &*material);
        hkdf.expand(Self::INFO_KMASTER_FROM_BASE_KEY, &mut kmaster)
            .map_err(|_| AcegfError::KdfError)?;
        Ok(Zeroizing::new(kmaster))
    }

    /// The single definition of the vault-context identity root.
    ///
    /// Every context-aware derivation in this crate — `view_wallet_unified_with_context`,
    /// the `*_with_context` and `*_with_context_base_key` signer entry points,
    /// and the WASM `*_with_context_prf` exports — routes through here, so
    /// they agree by construction rather than by four separate implementations
    /// happening to line up. They previously did not: the passphrase entry
    /// points ran a second Argon2 as `Argon2id(passphrase, HKDF(sealed))`
    /// while the `base_key` ones used `HKDF(base_key)` and never read the
    /// mnemonic at all, so the same wallet and context produced different
    /// addresses depending on which door the caller came through.
    ///
    /// ```text
    /// material      = Unseal(sealed, base_key)   // AEAD-verified, fails closed on a wrong base_key
    /// kmaster       = HKDF(salt = sealed, IKM = material, info = "acegf:rev32:kmaster")
    /// identity_root = HKDF(IKM = kmaster, info = "acegf:identity:root")
    /// ```
    ///
    /// `sealed` enters as the HKDF salt, which is what binds the result to a
    /// specific wallet: without it, `material` alone decides the vault keys,
    /// and any two wallets opened by the same secret collide. `material` —
    /// not `base_key` — is the HKDF secret, so vault-context keys inherit the
    /// full entropy of the identity material rather than just the passphrase.
    ///
    /// Expressing this over `base_key` rather than the raw passphrase is what
    /// lets the passkey path reach the same root — it has a PRF key, never a
    /// passphrase string. Both paths unseal the same way: `base_key` (from
    /// Argon2 or from a PRF) is only ever used to open `sealed`; the entropy
    /// and the AEAD verification both come from that unseal, not from
    /// `base_key` appearing directly in `kmaster`.
    pub(crate) fn derive_context_identity_root(
        base_key: &[u8; 32],
        sealed: &SealedPayload32,
    ) -> Result<Zeroizing<[u8; 32]>, AcegfError> {
        let kmaster = Self::derive_kmaster_from_base_key_and_rev32(base_key, sealed)?;
        Self::derive_identity_root(&kmaster)
    }

    /// [`Self::derive_context_identity_root`] for callers holding a passphrase
    /// rather than a `base_key`. Runs the one Argon2 the `base_key` path has
    /// already paid for, then hands off to the shared definition.
    pub(crate) fn derive_context_identity_root_from_passphrase(
        passphrase: &[u8],
        sealed: &SealedPayload32,
    ) -> Result<Zeroizing<[u8; 32]>, AcegfError> {
        let base_key = Self::derive_base_key(passphrase)?;
        Self::derive_context_identity_root(&base_key, sealed)
    }

    pub(crate) fn derive_identity_root(kmaster: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>, AcegfError> {
        let mut root = [0u8; 32];
        let hkdf = Hkdf::<Sha256>::new(None, kmaster);
        hkdf.expand(Self::INFO_IDENTITY_ROOT, &mut root)
            .map_err(|_| AcegfError::KdfError)?;
        Ok(Zeroizing::new(root))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::kdf_profile;

    #[test]
    fn test_base_key_deterministic() {
        let k1 = PassphraseSealingUtil::derive_base_key(b"test_password").unwrap();
        let k2 = PassphraseSealingUtil::derive_base_key(b"test_password").unwrap();
        assert_eq!(*k1, *k2);
    }

    #[test]
    fn test_combine_passphrase() {
        assert_eq!(PassphraseSealingUtil::combine_passphrase("a", None), "a");
        assert_eq!(
            PassphraseSealingUtil::combine_passphrase("a", Some("b")),
            "a\0b"
        );
    }

    #[test]
    fn test_kmaster_from_base_key_depends_on_sealed_material() {
        let passphrase = b"base";
        let base_key = PassphraseSealingUtil::derive_base_key(passphrase).unwrap();
        let sealed_a = PassphraseSealingUtil::seal_identity_material(&[1u8; 16], passphrase).unwrap();
        let sealed_b = PassphraseSealingUtil::seal_identity_material(&[2u8; 16], passphrase).unwrap();

        let k1 = PassphraseSealingUtil::derive_kmaster_from_base_key_and_rev32(&base_key, &sealed_a)
            .unwrap();
        let k2 = PassphraseSealingUtil::derive_kmaster_from_base_key_and_rev32(&base_key, &sealed_b)
            .unwrap();
        assert_ne!(
            *k1, *k2,
            "kmaster must depend on the identity material, not just base_key"
        );
    }

    /// The bug this guards against: `kmaster` used to be `HKDF(salt = sealed,
    /// IKM = base_key, ...)`, which never verified `base_key` against `sealed`
    /// at all — a wrong passphrase silently produced a different, equally
    /// well-formed vault instead of an error. Unsealing first means a wrong
    /// `base_key` now fails the AEAD tag and returns `Err`.
    #[test]
    fn test_context_derivation_fails_closed_on_wrong_base_key() {
        let passphrase = b"correct-passphrase";
        let sealed = PassphraseSealingUtil::seal_identity_material(&[7u8; 16], passphrase).unwrap();

        let base_key = PassphraseSealingUtil::derive_base_key(passphrase).unwrap();
        let wrong_base_key = PassphraseSealingUtil::derive_base_key(b"wrong-passphrase").unwrap();

        assert!(
            PassphraseSealingUtil::derive_kmaster_from_base_key_and_rev32(&base_key, &sealed)
                .is_ok()
        );
        assert!(
            PassphraseSealingUtil::derive_kmaster_from_base_key_and_rev32(
                &wrong_base_key,
                &sealed
            )
            .is_err(),
            "a wrong base_key must fail closed, not silently derive a different vault"
        );
    }

    /// Known-answer test pinning the entire base-key derivation: the Argon2id
    /// algorithm and version, the (m=4096 KiB, t=3, p=1) work factor, the
    /// `SALT_GLOBAL` value, and the 32-byte output length.
    ///
    /// This vector is load-bearing in two directions. Downward, every address
    /// this library derives hangs off `base_key`, so a change here silently
    /// orphans every existing wallet. Upward, the work factor is the entire
    /// cost an attacker pays to test one passphrase guess against a leaked
    /// mnemonic — lowering it re-prices offline cracking for every user at
    /// once. Neither may happen as a drive-by edit.
    #[test]
    fn test_base_key_derivation_matches_known_answer() {
        // One vector per profile, selected the same way `kdf_profile::ACTIVE`
        // is, so a build that silently swapped profiles fails here rather than
        // at a user's "my passphrase stopped working".
        let expected = if cfg!(feature = "kdf-dev") {
            "8a2d63ee15cb09d899b13891a0a4cacf63342729d7db99e67cfd0f1eb09e80e6"
        } else {
            "786e40b0222f8929e8016e1a8beb74ad31bbac65b47bf6aed4bb0666c8c66b25"
        };
        let key = PassphraseSealingUtil::derive_base_key(b"correct horse battery staple").unwrap();
        assert_eq!(
            hex::encode(&*key),
            expected,
            "base_key derivation changed under the {} profile — this breaks \
             every existing wallet and/or alters the offline cracking cost; \
             update this vector only alongside a deliberate, reviewed migration",
            kdf_profile::ACTIVE.name
        );
    }

    /// `SALT_GLOBAL` is a compile-time constant, so `base_key` depends on the
    /// passphrase alone: two unrelated users who choose the same passphrase
    /// derive the same key, and one precomputed Argon2 table applies to every
    /// wallet whose mnemonic leaks.
    ///
    /// That is a property of the sealed format, not a defect to be fixed here
    /// — see [`derive_base_key`](PassphraseSealingUtil::derive_base_key) for
    /// why a per-wallet salt cannot close. The test exists so the property is
    /// asserted somewhere rather than merely implied by a constant, and so a
    /// future format that *can* carry a salt has to come here and say so.
    #[test]
    fn test_base_key_salt_is_global_not_per_wallet() {
        let a = PassphraseSealingUtil::derive_base_key(b"shared-passphrase").unwrap();
        let b = PassphraseSealingUtil::derive_base_key(b"shared-passphrase").unwrap();
        assert_eq!(
            *a, *b,
            "documented property: base_key is a pure function of the passphrase"
        );
    }

    #[test]
    fn test_identity_root_deterministic() {
        let kmaster = [7u8; 32];
        let r1 = PassphraseSealingUtil::derive_identity_root(&kmaster).unwrap();
        let r2 = PassphraseSealingUtil::derive_identity_root(&kmaster).unwrap();
        assert_eq!(*r1, *r2);
    }

    #[test]
    fn unseal_falls_back_to_the_other_argon2_profile() {
        let material = [9u8; 16];
        let pass = b"other-profile-pass";
        let sealed = PassphraseSealingUtil::seal_identity_material_with_profile(
            &material,
            pass,
            kdf_profile::FALLBACK,
        )
        .unwrap();
        let opened = PassphraseSealingUtil::unseal_identity_material(&sealed, pass).unwrap();
        assert_eq!(&*opened, &material);
    }

    #[test]
    fn unseal_accepts_empty_passphrase() {
        // Recovery must not have been tightened along with creation: a wallet
        // sealed under an empty passphrase still unseals.
        let sealed = PassphraseSealingUtil::seal_identity_material(&[0x5au8; 16], b"").unwrap();
        let recovered = PassphraseSealingUtil::unseal_identity_material(&sealed, b"").unwrap();
        assert_eq!(*recovered, [0x5au8; 16]);
    }

    #[test]
    fn wrong_passphrase_still_fails_after_trying_fallback() {
        let sealed =
            PassphraseSealingUtil::seal_identity_material(&[9u8; 16], b"right-pass").unwrap();
        assert!(matches!(
            PassphraseSealingUtil::unseal_identity_material(&sealed, b"wrong-pass"),
            Err(AcegfError::InvalidPassphrase)
        ));
    }
}
